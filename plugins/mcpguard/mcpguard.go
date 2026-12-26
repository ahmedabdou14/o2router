// Package mcpguard provides an opt-in Bifrost MCP plugin that guards outbound
// tenant MCP connections through an in-process loopback SSRF-validating HTTP
// relay (blocking stdio and openapi by default, validating DNS and CIDR
// policies at connect and dial time to eliminate DNS rebinding) and enforces
// per-scope client and tool allowlists and denylists with per-call timeouts
// and secret-free audit logs.
package mcpguard

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/maximhq/bifrost/core/schemas"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"

	"github.com/ahmedabdou14/o2router/internal/egress"
	"github.com/ahmedabdou14/o2router/internal/identity"
	"github.com/ahmedabdou14/o2router/plugin"
)

// PluginName is the Bifrost plugin name for mcpguard.
const PluginName = "o2router.mcpguard"

const (
	defaultDialTimeout = 5 * time.Second
	defaultToolTimeout = 30 * time.Second

	errCodeStdioBlocked     = "mcp_stdio_blocked"
	errCodeConnBlocked      = "mcp_connection_blocked"
	errCodeSSRFBlocked      = "mcp_ssrf_blocked"
	errCodeDNSLookupFailed  = "mcp_dns_lookup_failed"
	errCodeRelayUnavailable = "mcp_relay_unavailable"
	errCodeToolDenied       = "mcp_tool_denied"
)

// Config configures the mcpguard plugin.
type Config struct {
	Enabled              bool          `json:"enabled,omitempty" yaml:"enabled,omitempty"`
	BlockStdio           *bool         `json:"block_stdio,omitempty" yaml:"block_stdio,omitempty"`
	AllowOpenAPI         bool          `json:"allow_openapi,omitempty" yaml:"allow_openapi,omitempty"`
	AllowHTTP            bool          `json:"allow_http,omitempty" yaml:"allow_http,omitempty"`
	AllowedCIDRs         []string      `json:"allowed_cidrs,omitempty" yaml:"allowed_cidrs,omitempty"`
	AllowedHosts         []string      `json:"allowed_hosts,omitempty" yaml:"allowed_hosts,omitempty"`
	DeniedCIDRs          []string      `json:"denied_cidrs,omitempty" yaml:"denied_cidrs,omitempty"`
	DialTimeout          time.Duration `json:"dial_timeout,omitempty" yaml:"dial_timeout,omitempty"`
	ToolTimeout          time.Duration `json:"tool_timeout,omitempty" yaml:"tool_timeout,omitempty"`
	TokenExchangeTimeout time.Duration `json:"token_exchange_timeout,omitempty" yaml:"token_exchange_timeout,omitempty"`
	MaxRedirects         int           `json:"max_redirects,omitempty" yaml:"max_redirects,omitempty"`
	StripCallerHeaders   *bool         `json:"strip_caller_headers,omitempty" yaml:"strip_caller_headers,omitempty"`
	DefaultToolPolicy    string        `json:"default_tool_policy,omitempty" yaml:"default_tool_policy,omitempty"`
	Rules                []ToolRule    `json:"rules,omitempty" yaml:"rules,omitempty"`
}

// ToolRule defines per-scope MCP client and tool allowlists and denylists.
type ToolRule struct {
	Scope        string   `json:"scope" yaml:"scope"`
	ID           string   `json:"id,omitempty" yaml:"id,omitempty"`
	AllowClients []string `json:"allow_clients,omitempty" yaml:"allow_clients,omitempty"`
	DenyClients  []string `json:"deny_clients,omitempty" yaml:"deny_clients,omitempty"`
	AllowTools   []string `json:"allow_tools,omitempty" yaml:"allow_tools,omitempty"`
	DenyTools    []string `json:"deny_tools,omitempty" yaml:"deny_tools,omitempty"`
}

type pluginOptions struct {
	egress     egress.Options
	maxRoutes  int
	maxTickets int
	exchanger  TokenExchanger
	meter      metric.Meter
}

// Option customizes a Plugin constructed by New.
type Option func(*pluginOptions)

// WithEgress sets the process outbound settings the relay transport builds
// on, such as the CA bundle and resolver. mcpguard's own allowlists replace
// the SSRF fields, and the proxy settings are dropped (see relayEgress).
func WithEgress(opts egress.Options) Option {
	return func(o *pluginOptions) { o.egress = opts }
}

// WithMaxRoutes bounds the maximum number of active route tokens kept by the relay.
func WithMaxRoutes(n int) Option {
	return func(o *pluginOptions) { o.maxRoutes = n }
}

// WithMaxCallTickets bounds the maximum number of concurrent per-call routes
// held in the relay when token exchange is enabled.
func WithMaxCallTickets(n int) Option {
	return func(o *pluginOptions) { o.maxTickets = n }
}

// WithTokenExchanger enables opt-in per-call MCP credential injection via ex
// over Bifrost's native per-call HTTP connections. When configured,
// StripCallerHeaders defaults to true, SSE connections are refused, and shared
// discovery routes reject non-discovery requests.
func WithTokenExchanger(ex TokenExchanger) Option {
	return func(o *pluginOptions) { o.exchanger = ex }
}

// WithMeter records MCP connection and tool call allow/block metrics on m.
func WithMeter(m metric.Meter) Option {
	return func(o *pluginOptions) { o.meter = m }
}

type mcpguardMetrics struct {
	connections metric.Int64Counter
	calls       metric.Int64Counter
	optAllowed  metric.AddOption
	optBlocked  metric.AddOption
}

func newMCPGuardMetrics(m metric.Meter) mcpguardMetrics {
	if m == nil {
		return mcpguardMetrics{}
	}
	gm := mcpguardMetrics{
		optAllowed: metric.WithAttributes(attribute.String("outcome", "allowed")),
		optBlocked: metric.WithAttributes(attribute.String("outcome", "blocked")),
	}
	gm.connections, _ = m.Int64Counter("o2router.mcpguard.connections", metric.WithUnit("{connection}"))
	gm.calls, _ = m.Int64Counter("o2router.mcpguard.calls", metric.WithUnit("{call}"))
	return gm
}

type mcpCallKey struct{}

type mcpPendingRouteKey struct{}

type mcpPendingRoute struct {
	client    string
	closeOnly func()
	revoke    func()
	claimed   atomic.Bool
}

type mcpCallState struct {
	client           string
	tool             string
	scope            string
	allowed          bool
	expectExchange   bool
	isCodeModeParent bool
	id               identity.Info
	caller           CallerIdentity
	authReq          CallAuthRequest
	startedAt        time.Time
	timedOut         atomic.Bool
	logged           atomic.Bool
	exchanged        atomic.Bool
	exchangeFailed   atomic.Bool

	stopMu       sync.Mutex
	timer        *time.Timer
	stopCancel   func() bool
	stopRoute    func() bool
	revokeRoute  func()
	childRevokes []func()
	stopped      bool
}

func (s *mcpCallState) addChildRevoke(revoke func()) bool {
	s.stopMu.Lock()
	if s.stopped {
		s.stopMu.Unlock()
		return false
	}
	s.childRevokes = append(s.childRevokes, revoke)
	s.stopMu.Unlock()
	return true
}

func (s *mcpCallState) setCallRoute(ctx *schemas.BifrostContext, revoke func()) bool {
	s.stopMu.Lock()
	if s.stopped {
		s.stopMu.Unlock()
		if revoke != nil {
			revoke()
		}
		return false
	}
	prev := s.revokeRoute
	s.revokeRoute = revoke
	if s.stopRoute == nil && ctx != nil && revoke != nil {
		if root := ctx.Root(); root != nil {
			s.stopRoute = context.AfterFunc(root, s.revokeCallRoute)
		}
	}
	s.stopMu.Unlock()
	if prev != nil {
		prev()
	}
	return true
}

func (s *mcpCallState) revokeCallRoute() {
	s.stopMu.Lock()
	revoke := s.revokeRoute
	stopRoute := s.stopRoute
	s.revokeRoute = nil
	s.stopRoute = nil
	s.stopMu.Unlock()
	if stopRoute != nil {
		stopRoute()
	}
	if revoke != nil {
		revoke()
	}
}

func (s *mcpCallState) armTimeout(root *schemas.BifrostContext, d time.Duration) {
	if root == nil || d <= 0 {
		return
	}
	if deadline, ok := root.Deadline(); ok && time.Until(deadline) <= d {
		return
	}
	s.stopMu.Lock()
	if s.stopped {
		s.stopMu.Unlock()
		return
	}
	s.timer = time.AfterFunc(d, func() {
		s.timedOut.Store(true)
		root.Cancel()
	})
	s.stopCancel = context.AfterFunc(root, s.stopTimeout)
	s.stopMu.Unlock()
}

func (s *mcpCallState) stopTimeout() {
	s.stopMu.Lock()
	if s.stopped {
		s.stopMu.Unlock()
		return
	}
	s.stopped = true
	timer := s.timer
	stopCancel := s.stopCancel
	revoke := s.revokeRoute
	stopRoute := s.stopRoute
	children := s.childRevokes
	s.timer = nil
	s.stopCancel = nil
	s.revokeRoute = nil
	s.stopRoute = nil
	s.childRevokes = nil
	s.stopMu.Unlock()

	if timer != nil {
		timer.Stop()
	}
	if stopCancel != nil {
		stopCancel()
	}
	if stopRoute != nil {
		stopRoute()
	}
	if revoke != nil {
		revoke()
	}
	for _, fn := range children {
		if fn != nil {
			fn()
		}
	}
}

type mcpConnKey struct{}

type mcpConnState struct {
	client         string
	connectionType string
	targetHost     string
	allowed        bool
	startedAt      time.Time
	logged         atomic.Bool
}

// Plugin implements Bifrost BasePlugin, MCPConnectionPlugin, and MCPPlugin.
type Plugin struct {
	blockStdio         bool
	allowOpenAPI       bool
	stripCallerHeaders bool
	dialTimeout        time.Duration
	toolTimeout        time.Duration
	exchangeTimeout    time.Duration
	exchanger          TokenExchanger
	validator          *ssrfValidator
	policy             *toolPolicy
	relay              *relay
	log                *slog.Logger
	metrics            mcpguardMetrics

	connectionsAllowed   atomic.Int64
	connectionsBlocked   atomic.Int64
	toolsAllowed         atomic.Int64
	toolsBlocked         atomic.Int64
	tokenExchangesTotal  atomic.Int64
	tokenExchangesFailed atomic.Int64
}

func (p *Plugin) recordConnAllowed() {
	p.connectionsAllowed.Add(1)
	if p.metrics.connections != nil {
		p.metrics.connections.Add(context.Background(), 1, p.metrics.optAllowed)
	}
}

func (p *Plugin) recordConnBlocked() {
	p.connectionsBlocked.Add(1)
	if p.metrics.connections != nil {
		p.metrics.connections.Add(context.Background(), 1, p.metrics.optBlocked)
	}
}

func (p *Plugin) recordToolAllowed() {
	p.toolsAllowed.Add(1)
	if p.metrics.calls != nil {
		p.metrics.calls.Add(context.Background(), 1, p.metrics.optAllowed)
	}
}

func (p *Plugin) recordToolBlocked() {
	p.toolsBlocked.Add(1)
	if p.metrics.calls != nil {
		p.metrics.calls.Add(context.Background(), 1, p.metrics.optBlocked)
	}
}

var (
	_ schemas.BasePlugin          = (*Plugin)(nil)
	_ schemas.MCPPlugin           = (*Plugin)(nil)
	_ schemas.MCPConnectionPlugin = (*Plugin)(nil)
)

// New validates cfg, starts the loopback SSRF relay, and builds an mcpguard Plugin.
func New(cfg Config, log *slog.Logger, opts ...Option) (*Plugin, error) {
	if log == nil {
		log = slog.Default()
	}
	var o pluginOptions
	for _, fn := range opts {
		if fn != nil {
			fn(&o)
		}
	}

	dialTimeout, toolTimeout, exchangeTimeout, err := validateDurationsAndRedirects(cfg)
	if err != nil {
		return nil, err
	}
	eg := relayEgress(cfg, o.egress, dialTimeout, toolTimeout)
	validator, err := newSSRFValidator(cfg.AllowHTTP, eg)
	if err != nil {
		return nil, err
	}
	transport, err := egress.NewTransport(eg)
	if err != nil {
		return nil, fmt.Errorf("mcpguard: %w", err)
	}
	policy, err := newToolPolicy(cfg)
	if err != nil {
		return nil, err
	}

	blockStdio := true
	if cfg.BlockStdio != nil {
		blockStdio = *cfg.BlockStdio
	}
	stripCaller := o.exchanger != nil
	if cfg.StripCallerHeaders != nil {
		stripCaller = *cfg.StripCallerHeaders
	}

	p := &Plugin{
		blockStdio:         blockStdio,
		allowOpenAPI:       cfg.AllowOpenAPI,
		stripCallerHeaders: stripCaller,
		dialTimeout:        dialTimeout,
		toolTimeout:        toolTimeout,
		exchangeTimeout:    exchangeTimeout,
		exchanger:          o.exchanger,
		validator:          validator,
		policy:             policy,
		log:                log,
		metrics:            newMCPGuardMetrics(o.meter),
	}

	r, err := newRelay(relayConfig{
		validator:                validator,
		transport:                transport,
		maxRedirects:             cfg.MaxRedirects,
		maxRoutes:                o.maxRoutes,
		maxCallRoutes:            o.maxTickets,
		stripMaintenanceAlways:   cfg.StripCallerHeaders != nil && *cfg.StripCallerHeaders,
		stripMaintenanceIfNoAuth: o.exchanger != nil && cfg.StripCallerHeaders == nil,
		requireCallRoutes:        o.exchanger != nil,
		log:                      log,
		onBlocked:                p.recordConnBlocked,
	})
	if err != nil {
		return nil, err
	}
	p.relay = r
	return p, nil
}

func validateDurationsAndRedirects(cfg Config) (dialTimeout, toolTimeout, exchangeTimeout time.Duration, err error) {
	dialTimeout = cfg.DialTimeout
	if dialTimeout < 0 {
		return 0, 0, 0, errors.New("mcpguard: dial_timeout must be non-negative")
	}
	if dialTimeout == 0 {
		dialTimeout = defaultDialTimeout
	}

	toolTimeout = cfg.ToolTimeout
	if toolTimeout < 0 {
		return 0, 0, 0, errors.New("mcpguard: tool_timeout must be non-negative")
	}
	if toolTimeout == 0 {
		toolTimeout = defaultToolTimeout
	}

	exchangeTimeout = cfg.TokenExchangeTimeout
	if exchangeTimeout < 0 {
		return 0, 0, 0, errors.New("mcpguard: token_exchange_timeout must be non-negative")
	}
	if exchangeTimeout == 0 {
		exchangeTimeout = defaultExchangeTimeout
	}

	if cfg.MaxRedirects < 0 {
		return 0, 0, 0, errors.New("mcpguard: max_redirects must be non-negative")
	}
	return dialTimeout, toolTimeout, exchangeTimeout, nil
}

// Factory returns the plugin.Factory registering mcpguard at PostBuiltin (-400)
// so it runs after Bifrost governance resolves caller identity.
func Factory() plugin.Factory {
	return plugin.Factory{
		Name:      "mcpguard",
		Placement: schemas.PluginPlacementPostBuiltin,
		Order:     -400,
		New: func(_ context.Context, raw any, deps plugin.Deps) (schemas.BasePlugin, error) {
			var cfg Config
			if err := deps.DecodeSection(raw, &cfg); err != nil {
				return nil, fmt.Errorf("mcpguard config: %w", err)
			}
			p, err := New(cfg, deps.Logger, WithEgress(deps.Egress), WithMeter(deps.Meter))
			if err != nil {
				return nil, err
			}
			deps.Status.Register("mcpguard", func() any { return p.Status() })
			return p, nil
		},
	}
}

func (p *Plugin) GetName() string { return PluginName }

// Cleanup shuts down the loopback relay server and releases idle connections.
func (p *Plugin) Cleanup() error {
	if p.relay != nil {
		return p.relay.Close()
	}
	return nil
}

// Status returns a secret-free runtime snapshot for /api/o2router/status.
func (p *Plugin) Status() map[string]any {
	return map[string]any{
		"enabled":                true,
		"block_stdio":            p.blockStdio,
		"allow_openapi":          p.allowOpenAPI,
		"connections_allowed":    p.connectionsAllowed.Load(),
		"connections_blocked":    p.connectionsBlocked.Load(),
		"tools_allowed":          p.toolsAllowed.Load(),
		"tools_blocked":          p.toolsBlocked.Load(),
		"token_exchange_enabled": p.exchanger != nil,
		"strip_caller_headers":   p.stripCallerHeaders,
		"token_exchanges_total":  p.tokenExchangesTotal.Load(),
		"token_exchanges_failed": p.tokenExchangesFailed.Load(),
		"relay_active":           p.relay != nil && p.relay.Active(),
	}
}

// PreMCPConnectionHook validates outbound MCP connection targets against the
// stdio and SSRF policies, runs per-call token exchange for caller-driven
// ephemeral HTTP dials, and rewrites allowed targets through the loopback relay.
func (p *Plugin) PreMCPConnectionHook(
	ctx *schemas.BifrostContext,
	req *schemas.BifrostMCPConnectRequest,
) (*schemas.BifrostMCPConnectRequest, *schemas.MCPConnectionShortCircuit, error) {
	if req == nil {
		return nil, nil, nil
	}

	st := &mcpConnState{
		client:         req.ClientName,
		connectionType: string(req.ConnectionType),
		startedAt:      time.Now(),
	}
	if ctx != nil {
		ctx.SetValue(mcpConnKey{}, st)
	}

	if isUnsupportedRelayAuthType(req.AuthType) {
		return p.blockConnection(req, st, errCodeConnBlocked, "MCP authentication mode is not supported by the relay.")
	}
	if p.exchanger != nil && req.ConnectionType == schemas.MCPConnectionTypeSSE {
		return p.blockConnection(req, st, errCodeConnBlocked, "MCP SSE connections are not supported with per-call token exchange.")
	}

	hasTarget := req.ConnectionString != nil && strings.TrimSpace(*req.ConnectionString) != ""
	if handled, outReq, sc := p.handleNonRelayedConnection(req, st, hasTarget); handled {
		return outReq, sc, nil
	}
	if !hasTarget {
		return p.blockConnection(req, st, errCodeSSRFBlocked, "MCP connection string is required.")
	}

	target, sc := p.validateRelayTarget(ctx, req, st)
	if sc != nil {
		return req, sc, nil
	}
	st.targetHost = target.Hostname()

	if p.exchanger != nil && !isHealthCheckContext(ctx) {
		if callSt, ok := ctxCallState(ctx); ok {
			return p.exchangeForCall(ctx, callSt, req, st, target)
		}
	}

	return p.registerSharedRoute(req, st, target)
}

func (p *Plugin) registerSharedRoute(
	req *schemas.BifrostMCPConnectRequest,
	st *mcpConnState,
	target *url.URL,
) (*schemas.BifrostMCPConnectRequest, *schemas.MCPConnectionShortCircuit, error) {
	preserveAuth := (req.AuthType != "" && req.AuthType != schemas.MCPAuthTypeNone) || hasAnyCallerAuthHeader(req.Headers)
	isSSE := req.ConnectionType == schemas.MCPConnectionTypeSSE
	relayURL, err := p.relay.Register(req.ClientName, target, preserveAuth, isSSE)
	if err != nil {
		return p.failConnectionTransient(req, st, http.StatusServiceUnavailable, errCodeRelayUnavailable, "MCP relay unavailable.")
	}
	*req.ConnectionString = relayURL
	st.allowed = true
	p.recordConnAllowed()
	return req, nil, nil
}

func (p *Plugin) validateRelayTarget(
	ctx *schemas.BifrostContext,
	req *schemas.BifrostMCPConnectRequest,
	st *mcpConnState,
) (*url.URL, *schemas.MCPConnectionShortCircuit) {
	target, err := p.validator.parseAndValidateURL(ctxOrBackground(ctx), *req.ConnectionString)
	if err == nil {
		return target, nil
	}
	if errors.Is(err, egress.ErrLookupFailed) {
		_, sc, _ := p.failConnectionTransient(req, st, http.StatusBadGateway, errCodeDNSLookupFailed, "MCP connection target DNS lookup failed.")
		return nil, sc
	}
	_, sc, _ := p.blockConnection(req, st, errCodeSSRFBlocked, "MCP connection target blocked by SSRF policy.")
	return nil, sc
}

func (p *Plugin) exchangeForCall(
	ctx *schemas.BifrostContext,
	callSt *mcpCallState,
	req *schemas.BifrostMCPConnectRequest,
	st *mcpConnState,
	target *url.URL,
) (*schemas.BifrostMCPConnectRequest, *schemas.MCPConnectionShortCircuit, error) {
	if callSt.isCodeModeParent {
		return p.exchangeForCodeModeCall(ctx, callSt, req, st, target)
	}
	if !callSt.allowed || !callSt.expectExchange || callSt.client != req.ClientName {
		p.tokenExchangesTotal.Add(1)
		return p.failCallExchange(callSt, req, st, "client_mismatch")
	}

	route, reason := p.mintCallRoute(ctx, callSt.authReq, target)
	if reason != "" {
		return p.failCallExchange(callSt, req, st, reason)
	}
	if !callSt.setCallRoute(ctx, route.revoke) {
		return p.failCallExchange(callSt, req, st, "canceled")
	}

	callSt.exchanged.Store(true)
	*req.ConnectionString = route.url
	st.allowed = true
	p.recordConnAllowed()
	return req, nil, nil
}

func (p *Plugin) exchangeForCodeModeCall(
	ctx *schemas.BifrostContext,
	outerSt *mcpCallState,
	req *schemas.BifrostMCPConnectRequest,
	st *mcpConnState,
	target *url.URL,
) (*schemas.BifrostMCPConnectRequest, *schemas.MCPConnectionShortCircuit, error) {
	if !outerSt.allowed {
		p.tokenExchangesTotal.Add(1)
		return p.blockCodeModeExchange(outerSt, req, st, "client_mismatch")
	}
	if decision := p.policy.mayAllowClient(outerSt.id, req.ClientName); !decision.allowed {
		return p.blockConnection(req, st, errCodeToolDenied, "MCP tool call denied by policy.")
	}

	authReq := CallAuthRequest{
		ClientName:  req.ClientName,
		RequestType: string(schemas.MCPRequestTypeChatToolCall),
		Caller:      outerSt.caller,
	}
	route, reason := p.mintCallRoute(ctx, authReq, target)
	if reason != "" {
		return p.blockCodeModeExchange(outerSt, req, st, reason)
	}

	stopWatch := context.AfterFunc(ctxOrBackground(ctx), route.revoke)
	guardedRevoke := func() {
		stopWatch()
		route.revoke()
	}
	if !outerSt.addChildRevoke(guardedRevoke) {
		guardedRevoke()
		return p.blockCodeModeExchange(outerSt, req, st, "canceled")
	}
	if ctx != nil {
		ctx.SetValue(mcpPendingRouteKey{}, &mcpPendingRoute{
			client:    req.ClientName,
			closeOnly: route.closeOnly,
			revoke:    guardedRevoke,
		})
	}
	*req.ConnectionString = route.url
	st.allowed = true
	p.recordConnAllowed()
	return req, nil, nil
}

func (p *Plugin) mintCallRoute(
	ctx *schemas.BifrostContext,
	authReq CallAuthRequest,
	target *url.URL,
) (route callRouteHandle, failReason string) {
	p.tokenExchangesTotal.Add(1)
	authReq.TargetURL = sanitizeTargetURL(target)

	exchangeCtx, cancel := context.WithTimeout(ctxOrBackground(ctx), p.exchangeTimeout)
	creds, err := p.exchanger.Exchange(exchangeCtx, authReq)
	cancel()
	if err != nil {
		if creds.Cleanup != nil {
			creds.Cleanup()
		}
		return callRouteHandle{}, classifyExchangeError(err)
	}

	validated, err := validateInjectedHeaders(creds.Headers)
	if err != nil {
		if creds.Cleanup != nil {
			creds.Cleanup()
		}
		return callRouteHandle{}, "invalid_credentials"
	}
	if ctx != nil && ctx.Err() != nil {
		clear(validated)
		if creds.Cleanup != nil {
			creds.Cleanup()
		}
		return callRouteHandle{}, "canceled"
	}

	ttl := p.callRouteTTL(creds.TTL)
	route, err = p.relay.RegisterCallRoute(target, validated, ttl, creds.Cleanup)
	clear(validated)
	if err != nil {
		if creds.Cleanup != nil {
			creds.Cleanup()
		}
		return callRouteHandle{}, "relay_unavailable"
	}
	return route, ""
}

func (p *Plugin) blockCodeModeExchange(
	outerSt *mcpCallState,
	req *schemas.BifrostMCPConnectRequest,
	st *mcpConnState,
	reason string,
) (*schemas.BifrostMCPConnectRequest, *schemas.MCPConnectionShortCircuit, error) {
	p.tokenExchangesFailed.Add(1)
	p.log.Warn("mcpguard: token exchange failed",
		"client", req.ClientName,
		"tool", "",
		"scope", outerSt.scope,
		"reason", reason,
	)
	return p.blockConnection(req, st, errCodeTokenExchangeFailed, "MCP credential exchange failed.")
}

func (p *Plugin) failCallExchange(
	callSt *mcpCallState,
	req *schemas.BifrostMCPConnectRequest,
	st *mcpConnState,
	reason string,
) (*schemas.BifrostMCPConnectRequest, *schemas.MCPConnectionShortCircuit, error) {
	callSt.exchangeFailed.Store(true)
	callSt.revokeCallRoute()
	p.tokenExchangesFailed.Add(1)
	p.log.Warn("mcpguard: token exchange failed",
		"client", callSt.client,
		"tool", callSt.tool,
		"scope", callSt.scope,
		"reason", reason,
	)
	return p.blockConnection(req, st, errCodeTokenExchangeFailed, "MCP credential exchange failed.")
}

func (p *Plugin) callRouteTTL(credTTL time.Duration) time.Duration {
	ceiling := defaultMaxCallRouteTTL
	if p.toolTimeout > 0 {
		ceiling = p.toolTimeout + callRouteTTLSlack
	}
	if credTTL > 0 && credTTL < ceiling {
		return credTTL
	}
	return ceiling
}

func isHealthCheckContext(ctx *schemas.BifrostContext) bool {
	if ctx == nil {
		return false
	}
	v, ok := ctx.Value(schemas.BifrostContextKeyMCPHealthCheckRequest).(bool)
	return ok && v
}

func ctxCallState(ctx *schemas.BifrostContext) (*mcpCallState, bool) {
	if ctx == nil {
		return nil, false
	}
	st, ok := ctx.Value(mcpCallKey{}).(*mcpCallState)
	return st, ok && st != nil
}

func isUnsupportedRelayAuthType(authType schemas.MCPAuthType) bool {
	return authType == schemas.MCPAuthTypeClientCredentials ||
		authType == schemas.MCPAuthTypeAWSSigV4 ||
		authType == schemas.MCPAuthTypeTokenExchange
}

func (p *Plugin) handleNonRelayedConnection(
	req *schemas.BifrostMCPConnectRequest,
	st *mcpConnState,
	hasTarget bool,
) (bool, *schemas.BifrostMCPConnectRequest, *schemas.MCPConnectionShortCircuit) {
	switch req.ConnectionType {
	case schemas.MCPConnectionTypeSTDIO:
		if p.blockStdio {
			out, sc, _ := p.blockConnection(req, st, errCodeStdioBlocked, "MCP stdio connections are blocked by policy.")
			return true, out, sc
		}
	case schemas.MCPConnectionTypeOpenAPI:
		if !p.allowOpenAPI {
			out, sc, _ := p.blockConnection(req, st, errCodeConnBlocked, "MCP openapi connections are blocked by policy.")
			return true, out, sc
		}
	case schemas.MCPConnectionTypeInProcess:
		if hasTarget {
			return false, nil, nil
		}
	default:
		return false, nil, nil
	}
	st.allowed = true
	p.recordConnAllowed()
	return true, req, nil
}

func (p *Plugin) blockConnection(
	req *schemas.BifrostMCPConnectRequest,
	st *mcpConnState,
	code, msg string,
) (*schemas.BifrostMCPConnectRequest, *schemas.MCPConnectionShortCircuit, error) {
	st.allowed = false
	p.recordConnBlocked()
	if st.logged.CompareAndSwap(false, true) {
		p.log.Warn("mcpguard: connection audit",
			"client", st.client,
			"connection_type", st.connectionType,
			"allowed", false,
			"duration_ms", int64(0),
			"error_type", code,
		)
	}
	return req, &schemas.MCPConnectionShortCircuit{
		Error: newBifrostError(http.StatusForbidden, code, msg),
	}, nil
}

func (p *Plugin) failConnectionTransient(
	req *schemas.BifrostMCPConnectRequest,
	st *mcpConnState,
	status int,
	code, msg string,
) (*schemas.BifrostMCPConnectRequest, *schemas.MCPConnectionShortCircuit, error) {
	st.allowed = false
	if st.logged.CompareAndSwap(false, true) {
		p.log.Warn("mcpguard: connection audit",
			"client", st.client,
			"connection_type", st.connectionType,
			"allowed", false,
			"duration_ms", time.Since(st.startedAt).Milliseconds(),
			"error_type", code,
		)
	}
	return req, &schemas.MCPConnectionShortCircuit{
		Error: newBifrostError(status, code, msg),
	}, nil
}

// PostMCPConnectionHook emits a structured, secret-free audit log for allowed
// MCP connection attempts once the handshake completes.
func (p *Plugin) PostMCPConnectionHook(
	ctx *schemas.BifrostContext,
	resp *schemas.BifrostMCPConnectResponse,
	bifrostErr *schemas.BifrostError,
) (*schemas.BifrostMCPConnectResponse, *schemas.BifrostError, error) {
	if ctx == nil {
		return resp, bifrostErr, nil
	}
	st, ok := ctx.Value(mcpConnKey{}).(*mcpConnState)
	if !ok || st == nil || !st.logged.CompareAndSwap(false, true) {
		return resp, bifrostErr, nil
	}
	p.log.Info("mcpguard: connection audit",
		"client", st.client,
		"connection_type", st.connectionType,
		"target_host", st.targetHost,
		"allowed", st.allowed,
		"duration_ms", time.Since(st.startedAt).Milliseconds(),
		"error_type", classifyBifrostError(bifrostErr),
	)
	return resp, bifrostErr, nil
}

// PreMCPHook enforces per-scope client and tool allowlist/denylist rules across
// MCP requests, strips caller auth headers when configured, records per-call
// auth context for PreMCPConnectionHook, and bounds the per-tool deadline.
func (p *Plugin) PreMCPHook(
	ctx *schemas.BifrostContext,
	req *schemas.BifrostMCPRequest,
) (*schemas.BifrostMCPRequest, *schemas.MCPPluginShortCircuit, error) {
	if req == nil {
		return nil, nil, nil
	}
	if p.stripCallerHeaders {
		stripMCPExtraAuthHeaders(ctx)
	}

	pending := claimPendingRoute(ctx)

	clientName, bareTool, rawTool, displayTool, isTool, skip := resolveMCPRequestTarget(req)
	if skip {
		if pending != nil {
			pending.revoke()
		}
		// Shadow any parent call state (e.g. tools/list inside per-user connect)
		// so this skipped hook's PostMCPHook does not revoke the parent's route.
		if ctx != nil {
			ctx.SetValue(mcpCallKey{}, (*mcpCallState)(nil))
		}
		return req, nil, nil
	}

	id := identity.FromContext(ctx)
	decision := p.policy.evaluate(id, clientName, bareTool, rawTool, isTool)

	st := &mcpCallState{
		client:    clientName,
		tool:      displayTool,
		scope:     decision.scope,
		allowed:   decision.allowed,
		startedAt: time.Now(),
	}
	if ctx != nil {
		ctx.SetValue(mcpCallKey{}, st)
	}
	if !decision.allowed {
		if pending != nil {
			pending.closeOnly()
		}
		return req, p.denyMCPRequest(st, isTool), nil
	}

	if sc := p.configureCallExchange(ctx, id, st, req, isTool, pending); sc != nil {
		return req, sc, nil
	}

	if isTool && ctx != nil && p.toolTimeout > 0 {
		st.armTimeout(ctx.Root(), p.toolTimeout)
	}
	return req, nil, nil
}

func claimPendingRoute(ctx *schemas.BifrostContext) *mcpPendingRoute {
	if ctx == nil {
		return nil
	}
	if pr, ok := ctx.Value(mcpPendingRouteKey{}).(*mcpPendingRoute); ok && pr != nil && pr.claimed.CompareAndSwap(false, true) {
		return pr
	}
	return nil
}

func (p *Plugin) configureCallExchange(
	ctx *schemas.BifrostContext,
	id identity.Info,
	st *mcpCallState,
	req *schemas.BifrostMCPRequest,
	isTool bool,
	pending *mcpPendingRoute,
) *schemas.MCPPluginShortCircuit {
	if pending != nil {
		if pending.client != st.client || !st.setCallRoute(ctx, pending.closeOnly) {
			pending.revoke()
			st.allowed = false
			p.recordToolBlocked()
			if st.logged.CompareAndSwap(false, true) {
				p.log.Warn("mcpguard: tool audit",
					"client", st.client,
					"tool", st.tool,
					"scope", st.scope,
					"allowed", false,
					"duration_ms", int64(0),
					"error_type", errCodeTokenExchangeFailed,
				)
			}
			return &schemas.MCPPluginShortCircuit{
				Error: newBifrostError(http.StatusForbidden, errCodeTokenExchangeFailed, "MCP credential exchange failed."),
			}
		}
		st.expectExchange = true
		st.authReq = buildCallAuthRequest(ctx, id, st, req, isTool)
		st.exchanged.Store(true)
		return nil
	}
	if p.exchanger != nil && st.client == "" && st.tool == "executeToolCode" {
		st.isCodeModeParent = true
		st.id = id
		st.caller = callerIdentityFromContext(ctx, id)
		p.recordToolAllowed()
		return nil
	}
	if p.exchanger != nil && st.client != "" {
		st.expectExchange = true
		st.authReq = buildCallAuthRequest(ctx, id, st, req, isTool)
		return nil
	}
	p.recordToolAllowed()
	return nil
}

func buildCallAuthRequest(
	ctx *schemas.BifrostContext,
	id identity.Info,
	st *mcpCallState,
	req *schemas.BifrostMCPRequest,
	isTool bool,
) CallAuthRequest {
	authReq := CallAuthRequest{
		ClientName:  st.client,
		RequestType: string(req.RequestType),
		Caller:      callerIdentityFromContext(ctx, id),
	}
	if isTool {
		authReq.ToolName = st.tool
	}
	if req.BifrostMCPGetPromptRequest != nil {
		authReq.PromptName = req.BifrostMCPGetPromptRequest.Name
	}
	if req.BifrostMCPReadResourceRequest != nil {
		authReq.ResourceURI = req.URI
	}
	return authReq
}

func resolveMCPRequestTarget(req *schemas.BifrostMCPRequest) (clientName, bareTool, rawTool, displayTool string, isTool, skip bool) {
	if isToolExecutionRequest(req) {
		clientName, bareTool, rawTool = extractClientAndTool(req)
		displayTool = bareTool
		if displayTool == "" {
			displayTool = rawTool
		}
		return clientName, bareTool, rawTool, displayTool, true, false
	}
	if isMaintenanceMCPRequest(req.RequestType) {
		return "", "", "", "", false, true
	}
	clientName = strings.TrimSpace(req.ClientName)
	if clientName == "" {
		return "", "", "", "", false, true
	}
	return clientName, "", "", string(req.RequestType), false, false
}

func (p *Plugin) denyMCPRequest(st *mcpCallState, isTool bool) *schemas.MCPPluginShortCircuit {
	p.recordToolBlocked()
	if st.logged.CompareAndSwap(false, true) {
		p.log.Warn("mcpguard: tool audit",
			"client", st.client,
			"tool", st.tool,
			"scope", st.scope,
			"allowed", false,
			"duration_ms", int64(0),
			"error_type", errCodeToolDenied,
		)
	}
	msg := "MCP tool call denied by policy."
	if !isTool {
		msg = "MCP request denied by policy."
	}
	return &schemas.MCPPluginShortCircuit{
		Error: newBifrostError(http.StatusForbidden, errCodeToolDenied, msg),
	}
}

// PostMCPHook clears any per-call timeout timer, revokes ephemeral per-call
// relay credentials, and emits a structured secret-free audit log.
func (p *Plugin) PostMCPHook(
	ctx *schemas.BifrostContext,
	resp *schemas.BifrostMCPResponse,
	bifrostErr *schemas.BifrostError,
) (*schemas.BifrostMCPResponse, *schemas.BifrostError, error) {
	st, ok := ctxCallState(ctx)
	if !ok {
		return resp, bifrostErr, nil
	}
	st.stopTimeout()
	if !st.logged.CompareAndSwap(false, true) {
		return resp, bifrostErr, nil
	}

	resp, bifrostErr = p.reconcileExchangeOutcome(st, resp, bifrostErr)

	errType := ""
	if st.timedOut.Load() {
		errType = "timeout"
	} else {
		errType = classifyBifrostError(bifrostErr)
	}
	p.log.Info("mcpguard: tool audit",
		"client", st.client,
		"tool", st.tool,
		"scope", st.scope,
		"allowed", st.allowed,
		"duration_ms", time.Since(st.startedAt).Milliseconds(),
		"error_type", errType,
	)
	return resp, bifrostErr, nil
}

func (p *Plugin) reconcileExchangeOutcome(
	st *mcpCallState,
	resp *schemas.BifrostMCPResponse,
	bifrostErr *schemas.BifrostError,
) (*schemas.BifrostMCPResponse, *schemas.BifrostError) {
	if !st.expectExchange {
		return resp, bifrostErr
	}
	if st.exchangeFailed.Load() {
		st.allowed = false
		p.recordToolBlocked()
		return nil, newBifrostError(http.StatusForbidden, errCodeTokenExchangeFailed, "MCP credential exchange failed.")
	}
	if !st.exchanged.Load() && bifrostErr != nil && strings.Contains(bifrostErrorMessage(bifrostErr), "mcp call credential required") {
		st.allowed = false
		p.recordToolBlocked()
		p.tokenExchangesTotal.Add(1)
		p.tokenExchangesFailed.Add(1)
		return nil, newBifrostError(http.StatusForbidden, errCodeTokenExchangeFailed, "MCP credential exchange failed.")
	}
	p.recordToolAllowed()
	return resp, bifrostErr
}

func bifrostErrorMessage(bifrostErr *schemas.BifrostError) string {
	if bifrostErr == nil {
		return ""
	}
	return strings.ToLower(bifrostErr.GetErrorString())
}

func ctxOrBackground(ctx *schemas.BifrostContext) context.Context {
	if ctx != nil {
		return ctx
	}
	return context.Background()
}

func isMaintenanceMCPRequest(rt schemas.MCPRequestType) bool {
	switch rt {
	case schemas.MCPRequestTypePing,
		schemas.MCPRequestTypeListTools,
		schemas.MCPRequestTypeListResources,
		schemas.MCPRequestTypeListResourceTemplates,
		schemas.MCPRequestTypeListPrompts:
		return true
	default:
		return false
	}
}

func isToolExecutionRequest(req *schemas.BifrostMCPRequest) bool {
	return req.RequestType.IsExecuteTool() ||
		req.ChatAssistantMessageToolCall != nil ||
		req.ResponsesToolMessage != nil ||
		req.BifrostMCPExecuteToolRequest != nil
}

func classifyBifrostError(bifrostErr *schemas.BifrostError) string {
	if bifrostErr == nil {
		return ""
	}
	if bifrostErr.Error != nil {
		if bifrostErr.Error.Code != nil && *bifrostErr.Error.Code != "" {
			return *bifrostErr.Error.Code
		}
		if bifrostErr.Error.Type != nil && *bifrostErr.Error.Type != "" {
			return *bifrostErr.Error.Type
		}
		if errors.Is(bifrostErr.Error.Error, context.DeadlineExceeded) {
			return "timeout"
		}
		if errors.Is(bifrostErr.Error.Error, context.Canceled) {
			return "canceled"
		}
	}
	if bifrostErr.Type != nil && *bifrostErr.Type != "" {
		return *bifrostErr.Type
	}
	return "mcp_error"
}

func newBifrostError(status int, code, msg string) *schemas.BifrostError {
	return &schemas.BifrostError{
		StatusCode:     new(status),
		Type:           new(code),
		AllowFallbacks: new(false),
		Error: &schemas.ErrorField{
			Code:    new(code),
			Type:    new(code),
			Message: msg,
		},
	}
}
