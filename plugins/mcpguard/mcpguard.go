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

// WithMaxCallTickets bounds the maximum number of concurrent per-call credential
// tickets held in the relay.
func WithMaxCallTickets(n int) Option {
	return func(o *pluginOptions) { o.maxTickets = n }
}

// WithTokenExchanger enables opt-in per-call MCP credential injection via ex.
// When configured, StripCallerHeaders defaults to true (unless explicitly set
// in Config) and the loopback relay rejects unticketed non-maintenance calls.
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

type mcpCallState struct {
	client    string
	tool      string
	scope     string
	allowed   bool
	startedAt time.Time
	timedOut  atomic.Bool
	logged    atomic.Bool

	stopMu       sync.Mutex
	timer        *time.Timer
	stopCancel   func() bool
	stopTicket   func() bool
	revokeTicket func()
	ticketEntry  *callTicket
	baseExtras   map[string][]string
	ticketSet    bool
	stopped      bool
}

func (s *mcpCallState) setTicket(ctx *schemas.BifrostContext, base map[string][]string, entry *callTicket, revoke func()) {
	s.stopMu.Lock()
	if s.stopped {
		s.stopMu.Unlock()
		if revoke != nil {
			revoke()
		}
		return
	}
	s.ticketEntry = entry
	s.revokeTicket = revoke
	s.baseExtras = base
	s.ticketSet = true
	if ctx != nil && revoke != nil {
		if root := ctx.Root(); root != nil {
			s.stopTicket = context.AfterFunc(root, func() {
				s.revokeCallTicket()
			})
		}
	}
	s.stopMu.Unlock()
}

func (s *mcpCallState) getTicketEntry() *callTicket {
	s.stopMu.Lock()
	entry := s.ticketEntry
	s.stopMu.Unlock()
	return entry
}

func (s *mcpCallState) revokeCallTicket() {
	s.stopMu.Lock()
	revoke := s.revokeTicket
	stopTicket := s.stopTicket
	s.revokeTicket = nil
	s.stopTicket = nil
	s.stopMu.Unlock()

	if stopTicket != nil {
		stopTicket()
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
	s.stopCancel = context.AfterFunc(root, func() {
		s.stopTimeout()
	})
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
	revoke := s.revokeTicket
	stopTicket := s.stopTicket
	s.timer = nil
	s.stopCancel = nil
	s.revokeTicket = nil
	s.stopTicket = nil
	s.stopMu.Unlock()

	if timer != nil {
		timer.Stop()
	}
	if stopCancel != nil {
		stopCancel()
	}
	if stopTicket != nil {
		stopTicket()
	}
	if revoke != nil {
		revoke()
	}
}

func (s *mcpCallState) takeBaseExtras() (map[string][]string, bool) {
	s.stopMu.Lock()
	defer s.stopMu.Unlock()
	if !s.ticketSet {
		return nil, false
	}
	base := s.baseExtras
	s.baseExtras = nil
	s.ticketSet = false
	return base, true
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

	nonRelayedMu sync.RWMutex
	nonRelayed   map[string]bool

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
		nonRelayed:         make(map[string]bool),
	}

	stripMaintenanceAlways := cfg.StripCallerHeaders != nil && *cfg.StripCallerHeaders
	stripMaintenanceIfNoAuth := o.exchanger != nil && cfg.StripCallerHeaders == nil

	r, err := newRelay(relayConfig{
		validator:                validator,
		transport:                transport,
		maxRedirects:             cfg.MaxRedirects,
		maxRoutes:                o.maxRoutes,
		maxTickets:               o.maxTickets,
		stripMaintenanceAlways:   stripMaintenanceAlways,
		stripMaintenanceIfNoAuth: stripMaintenanceIfNoAuth,
		exchanger:                o.exchanger,
		exchangeTimeout:          exchangeTimeout,
		log:                      log,
		onBlocked:                p.recordConnBlocked,
		onExchangeStart:          func() { p.tokenExchangesTotal.Add(1) },
		onExchangeFail:           p.onRelayExchangeFailure,
	})
	if err != nil {
		return nil, err
	}
	p.relay = r
	return p, nil
}

func (p *Plugin) setNonRelayed(clientName string, nonRelayed bool) {
	if clientName == "" {
		return
	}
	p.nonRelayedMu.Lock()
	if nonRelayed {
		p.nonRelayed[clientName] = true
	} else {
		delete(p.nonRelayed, clientName)
	}
	p.nonRelayedMu.Unlock()
}

func (p *Plugin) isNonRelayed(clientName string) bool {
	if clientName == "" {
		return false
	}
	p.nonRelayedMu.RLock()
	v := p.nonRelayed[clientName]
	p.nonRelayedMu.RUnlock()
	return v
}

func (p *Plugin) onRelayExchangeFailure(client, tool, scope, reason string) {
	p.tokenExchangesFailed.Add(1)
	p.log.Warn("mcpguard: token exchange failed",
		"client", client,
		"tool", tool,
		"scope", scope,
		"reason", reason,
	)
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
// stdio and SSRF policies and rewrites allowed HTTP/SSE targets through the
// loopback SSRF-validating relay.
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

	// The relay cannot set the OAuth token transport, sign for the final
	// upstream URL, or compose with Bifrost's native token_exchange auth mode.
	// This gate covers the MCP dial, not config-time discovery.
	if isUnsupportedRelayAuthType(req.AuthType) {
		return p.blockConnection(req, st, errCodeConnBlocked, "MCP authentication mode is not supported by the relay.")
	}

	hasTarget := req.ConnectionString != nil && strings.TrimSpace(*req.ConnectionString) != ""
	if handled, outReq, sc := p.handleNonRelayedConnection(req, st, hasTarget); handled {
		return outReq, sc, nil
	}
	if !hasTarget {
		return p.blockConnection(req, st, errCodeSSRFBlocked, "MCP connection string is required.")
	}

	target, err := p.validator.parseAndValidateURL(ctxOrBackground(ctx), *req.ConnectionString)
	if err != nil {
		if errors.Is(err, egress.ErrLookupFailed) {
			return p.failConnectionTransient(req, st, http.StatusBadGateway, errCodeDNSLookupFailed, "MCP connection target DNS lookup failed.")
		}
		return p.blockConnection(req, st, errCodeSSRFBlocked, "MCP connection target blocked by SSRF policy.")
	}
	st.targetHost = target.Hostname()

	preserveAuth := (req.AuthType != "" && req.AuthType != schemas.MCPAuthTypeNone) || hasAnyCallerAuthHeader(req.Headers)
	relayURL, err := p.relay.Register(req.ClientName, target, preserveAuth)
	if err != nil {
		return p.failConnectionTransient(req, st, http.StatusServiceUnavailable, errCodeRelayUnavailable, "MCP relay unavailable.")
	}
	p.setNonRelayed(req.ClientName, false)
	*req.ConnectionString = relayURL
	st.allowed = true
	p.recordConnAllowed()
	return req, nil, nil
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
	p.setNonRelayed(req.ClientName, true)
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
// MCP requests, runs the optional per-call TokenExchanger, and bounds the
// per-tool-call context deadline.
func (p *Plugin) PreMCPHook(
	ctx *schemas.BifrostContext,
	req *schemas.BifrostMCPRequest,
) (*schemas.BifrostMCPRequest, *schemas.MCPPluginShortCircuit, error) {
	if req == nil {
		return nil, nil, nil
	}

	// Always strip any caller-supplied relay ticket header (and caller auth
	// headers when strip_caller_headers is active) before early returns.
	baseExtras := sanitizeMCPExtraHeaders(ctx, p.stripCallerHeaders)

	clientName, bareTool, rawTool, displayTool, isTool, skip := resolveMCPRequestTarget(req)
	if skip {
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
		return req, p.denyMCPRequest(st, isTool), nil
	}

	ticketAttached := false
	if p.exchanger != nil && st.client != "" && !p.isNonRelayed(st.client) {
		if sc := p.prepareCallTicket(ctx, st, id, req, isTool, baseExtras); sc != nil {
			return req, sc, nil
		}
		ticketAttached = true
	}

	if !ticketAttached {
		p.recordToolAllowed()
	}
	if isTool && ctx != nil && p.toolTimeout > 0 {
		st.armTimeout(ctx.Root(), p.toolTimeout)
	}
	return req, nil, nil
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
	// Bifrost sends ping and list_* discovery calls without caller identity during
	// client connect and health checks; exempt maintenance traffic so default-deny
	// does not break MCP connections, while keeping client rules on caller-driven
	// prompts/get, resources/read, and completion/complete.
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

func (p *Plugin) prepareCallTicket(
	ctx *schemas.BifrostContext,
	st *mcpCallState,
	id identity.Info,
	req *schemas.BifrostMCPRequest,
	isTool bool,
	baseExtras map[string][]string,
) *schemas.MCPPluginShortCircuit {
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

	maxTTL := defaultMaxTicketTTL
	if p.toolTimeout > 0 {
		maxTTL = p.toolTimeout + ticketTTLSlack
	}
	ticket, entry, revoke, err := p.relay.RegisterCall(st.client, st.tool, st.scope, authReq, maxTTL)
	if err != nil {
		return p.failTokenExchange(st)
	}
	st.setTicket(ctx, baseExtras, entry, revoke)
	attachCallTicketHeader(ctx, baseExtras, ticket)
	return nil
}

func (p *Plugin) failTokenExchange(st *mcpCallState) *schemas.MCPPluginShortCircuit {
	st.allowed = false
	p.tokenExchangesFailed.Add(1)
	p.recordToolBlocked()
	if st.logged.CompareAndSwap(false, true) {
		p.log.Warn("mcpguard: tool audit",
			"client", st.client,
			"tool", st.tool,
			"scope", st.scope,
			"allowed", false,
			"duration_ms", time.Since(st.startedAt).Milliseconds(),
			"error_type", errCodeTokenExchangeFailed,
		)
	}
	return &schemas.MCPPluginShortCircuit{
		Error: newBifrostError(http.StatusForbidden, errCodeTokenExchangeFailed, "MCP credential exchange failed."),
	}
}

// PostMCPHook clears any per-call timeout timer, revokes per-call relay
// credentials, and emits a structured secret-free audit log for the tool call.
func (p *Plugin) PostMCPHook(
	ctx *schemas.BifrostContext,
	resp *schemas.BifrostMCPResponse,
	bifrostErr *schemas.BifrostError,
) (*schemas.BifrostMCPResponse, *schemas.BifrostError, error) {
	if ctx == nil {
		return resp, bifrostErr, nil
	}
	st, ok := ctx.Value(mcpCallKey{}).(*mcpCallState)
	if !ok || st == nil {
		return resp, bifrostErr, nil
	}
	st.stopTimeout()
	if baseExtras, ticketSet := st.takeBaseExtras(); ticketSet {
		restoreMCPExtraHeaders(ctx, baseExtras)
	}
	if !st.logged.CompareAndSwap(false, true) {
		return resp, bifrostErr, nil
	}

	resp, bifrostErr = p.reconcileTicketOutcome(st, resp, bifrostErr)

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

func (p *Plugin) reconcileTicketOutcome(
	st *mcpCallState,
	resp *schemas.BifrostMCPResponse,
	bifrostErr *schemas.BifrostError,
) (*schemas.BifrostMCPResponse, *schemas.BifrostError) {
	entry := st.getTicketEntry()
	if entry == nil {
		return resp, bifrostErr
	}
	resolved, failed, _ := entry.outcome()
	if failed && !resolved {
		st.allowed = false
		p.recordToolBlocked()
		return nil, newBifrostError(http.StatusForbidden, errCodeTokenExchangeFailed, "MCP credential exchange failed.")
	}
	if !resolved && bifrostErr != nil && strings.Contains(bifrostErrorMessage(bifrostErr), "mcp call credential required") {
		st.allowed = false
		p.tokenExchangesFailed.Add(1)
		p.recordToolBlocked()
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
