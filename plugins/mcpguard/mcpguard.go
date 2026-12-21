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

	errCodeStdioBlocked = "mcp_stdio_blocked"
	errCodeConnBlocked  = "mcp_connection_blocked"
	errCodeSSRFBlocked  = "mcp_ssrf_blocked"
	errCodeToolDenied   = "mcp_tool_denied"
)

// Config configures the mcpguard plugin.
type Config struct {
	Enabled           bool          `json:"enabled,omitempty" yaml:"enabled,omitempty"`
	BlockStdio        *bool         `json:"block_stdio,omitempty" yaml:"block_stdio,omitempty"`
	AllowOpenAPI      bool          `json:"allow_openapi,omitempty" yaml:"allow_openapi,omitempty"`
	AllowHTTP         bool          `json:"allow_http,omitempty" yaml:"allow_http,omitempty"`
	AllowedCIDRs      []string      `json:"allowed_cidrs,omitempty" yaml:"allowed_cidrs,omitempty"`
	AllowedHosts      []string      `json:"allowed_hosts,omitempty" yaml:"allowed_hosts,omitempty"`
	DeniedCIDRs       []string      `json:"denied_cidrs,omitempty" yaml:"denied_cidrs,omitempty"`
	DialTimeout       time.Duration `json:"dial_timeout,omitempty" yaml:"dial_timeout,omitempty"`
	ToolTimeout       time.Duration `json:"tool_timeout,omitempty" yaml:"tool_timeout,omitempty"`
	MaxRedirects      int           `json:"max_redirects,omitempty" yaml:"max_redirects,omitempty"`
	DefaultToolPolicy string        `json:"default_tool_policy,omitempty" yaml:"default_tool_policy,omitempty"`
	Rules             []ToolRule    `json:"rules,omitempty" yaml:"rules,omitempty"`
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
	egress    egress.Options
	maxRoutes int
	meter     metric.Meter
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

	stopMu     sync.Mutex
	timer      *time.Timer
	stopCancel func() bool
	stopped    bool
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
	s.timer = nil
	s.stopCancel = nil
	s.stopMu.Unlock()

	if timer != nil {
		timer.Stop()
	}
	if stopCancel != nil {
		stopCancel()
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
	blockStdio   bool
	allowOpenAPI bool
	dialTimeout  time.Duration
	toolTimeout  time.Duration
	validator    *ssrfValidator
	policy       *toolPolicy
	relay        *relay
	log          *slog.Logger
	metrics      mcpguardMetrics

	connectionsAllowed atomic.Int64
	connectionsBlocked atomic.Int64
	toolsAllowed       atomic.Int64
	toolsBlocked       atomic.Int64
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

	dialTimeout, toolTimeout, err := validateDurationsAndRedirects(cfg)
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

	p := &Plugin{
		blockStdio:   blockStdio,
		allowOpenAPI: cfg.AllowOpenAPI,
		dialTimeout:  dialTimeout,
		toolTimeout:  toolTimeout,
		validator:    validator,
		policy:       policy,
		log:          log,
		metrics:      newMCPGuardMetrics(o.meter),
	}

	r, err := newRelay(
		validator,
		transport,
		cfg.MaxRedirects,
		o.maxRoutes,
		log,
		p.recordConnBlocked,
	)
	if err != nil {
		return nil, err
	}
	p.relay = r
	return p, nil
}

func validateDurationsAndRedirects(cfg Config) (dialTimeout, toolTimeout time.Duration, err error) {
	dialTimeout = cfg.DialTimeout
	if dialTimeout < 0 {
		return 0, 0, errors.New("mcpguard: dial_timeout must be non-negative")
	}
	if dialTimeout == 0 {
		dialTimeout = defaultDialTimeout
	}

	toolTimeout = cfg.ToolTimeout
	if toolTimeout < 0 {
		return 0, 0, errors.New("mcpguard: tool_timeout must be non-negative")
	}
	if toolTimeout == 0 {
		toolTimeout = defaultToolTimeout
	}

	if cfg.MaxRedirects < 0 {
		return 0, 0, errors.New("mcpguard: max_redirects must be non-negative")
	}
	return dialTimeout, toolTimeout, nil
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
		"enabled":             true,
		"connections_allowed": p.connectionsAllowed.Load(),
		"connections_blocked": p.connectionsBlocked.Load(),
		"tools_allowed":       p.toolsAllowed.Load(),
		"tools_blocked":       p.toolsBlocked.Load(),
		"relay_active":        p.relay != nil && p.relay.Active(),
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

	// The relay cannot set the OAuth token transport or sign for the final
	// upstream URL. This gate covers the MCP dial, not config-time discovery.
	if req.AuthType == schemas.MCPAuthTypeClientCredentials || req.AuthType == schemas.MCPAuthTypeAWSSigV4 {
		return p.blockConnection(req, st, errCodeConnBlocked, "MCP authentication mode is not supported by the relay.")
	}

	if req.ConnectionType == schemas.MCPConnectionTypeSTDIO {
		if p.blockStdio {
			return p.blockConnection(req, st, errCodeStdioBlocked, "MCP stdio connections are blocked by policy.")
		}
		st.allowed = true
		p.recordConnAllowed()
		return req, nil, nil
	}

	if req.ConnectionType == schemas.MCPConnectionTypeOpenAPI {
		if !p.allowOpenAPI {
			return p.blockConnection(req, st, errCodeConnBlocked, "MCP openapi connections are blocked by policy.")
		}
		st.allowed = true
		p.recordConnAllowed()
		return req, nil, nil
	}

	hasTarget := req.ConnectionString != nil && strings.TrimSpace(*req.ConnectionString) != ""
	if req.ConnectionType == schemas.MCPConnectionTypeInProcess && !hasTarget {
		st.allowed = true
		p.recordConnAllowed()
		return req, nil, nil
	}
	if !hasTarget {
		return p.blockConnection(req, st, errCodeSSRFBlocked, "MCP connection string is required.")
	}

	target, err := p.validator.parseAndValidateURL(ctxOrBackground(ctx), *req.ConnectionString)
	if err != nil {
		return p.blockConnection(req, st, errCodeSSRFBlocked, "MCP connection target blocked by SSRF policy.")
	}
	st.targetHost = target.Hostname()

	relayURL, err := p.relay.Register(req.ClientName, target)
	if err != nil {
		return p.blockConnection(req, st, errCodeSSRFBlocked, "MCP relay unavailable.")
	}
	*req.ConnectionString = relayURL
	st.allowed = true
	p.recordConnAllowed()
	return req, nil, nil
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
// MCP requests and bounds the per-tool-call context deadline.
func (p *Plugin) PreMCPHook(
	ctx *schemas.BifrostContext,
	req *schemas.BifrostMCPRequest,
) (*schemas.BifrostMCPRequest, *schemas.MCPPluginShortCircuit, error) {
	if req == nil {
		return nil, nil, nil
	}

	isTool := isToolExecutionRequest(req)
	var clientName, bareTool, rawTool, displayTool string
	if isTool {
		clientName, bareTool, rawTool = extractClientAndTool(req)
		displayTool = bareTool
		if displayTool == "" {
			displayTool = rawTool
		}
	} else {
		// Bifrost sends ping and list_* discovery calls without caller identity during
		// client connect and health checks; exempt maintenance traffic so default-deny
		// does not break MCP connections, while keeping client rules on caller-driven
		// prompts/get, resources/read, and completion/complete.
		if isMaintenanceMCPRequest(req.RequestType) {
			return req, nil, nil
		}
		clientName = strings.TrimSpace(req.ClientName)
		if clientName == "" {
			return req, nil, nil
		}
		displayTool = string(req.RequestType)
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
		return req, &schemas.MCPPluginShortCircuit{
			Error: newBifrostError(http.StatusForbidden, errCodeToolDenied, msg),
		}, nil
	}

	p.recordToolAllowed()
	if isTool && ctx != nil && p.toolTimeout > 0 {
		st.armTimeout(ctx.Root(), p.toolTimeout)
	}
	return req, nil, nil
}

// PostMCPHook clears any per-call timeout timer and emits a structured
// secret-free audit log for the tool call.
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
	if !st.logged.CompareAndSwap(false, true) {
		return resp, bifrostErr, nil
	}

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
