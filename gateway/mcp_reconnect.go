package gateway

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/framework/livestore/registry"
	"github.com/valyala/fasthttp"
)

const (
	jwtauthPluginName   = "o2router.jwtauth"
	mcpguardPluginName  = "o2router.mcpguard"
	mcpPolicyPluginName = "o2router.mcp_policy"

	errCodeForbiddenExtraHeader    = "mcp_exchanger_forbidden_extra_header"
	errCodeAwaitingPluginReconnect = "mcp_awaiting_plugin_reconnect"

	bootReconnectConcurrency = 8
	bootReconnectWait        = 3 * time.Second
	bootDialRaceWait         = 1500 * time.Millisecond
	bootWithholdWatchWindow  = 2 * time.Second
)

type pluginStatusReporter interface {
	Status() map[string]any
}

type bootMCPTarget struct {
	id   string
	name string
}

type bootReconnectItem struct {
	target   bootMCPTarget
	tornDown bool
}

type bootWithholdItem struct {
	target            bootMCPTarget
	prePluginUnclosed bool
}

type (
	mcpPolicyKey    struct{}
	mcpListToolsKey struct{}
)

type mcpListToolsToken struct {
	client string
	gen    uint64
}

type mcpConnAttempt struct {
	seq                 uint64
	inFlight            int
	listInFlight        int
	closedGen           uint64
	bootName            string
	preHookSeen         bool
	prePluginAborted    bool
	prePluginClosed     bool
	teardownPending     bool
	awaitingListTools   bool
	connectedWithPlugin bool
	policyBlocked       bool
	needsReauth         bool
	mustConnectViaHook  bool
}

// mcpBootPolicyPlugin sits outermost in Bifrost's MCP hook pipeline so every
// connect, reconnect, checker retry, OAuth token refresh, and per-call dial
// enforces the token-exchange allowed_extra_headers guard, aborts any pre-plugin
// boot dial before its connection can be installed, and reports typed plugin
// policy decisions to boot recovery and cluster sync without matching raw error text.
//
// State in clients is keyed by client ID whenever the gateway LiveStore is
// available (falling back to client name in isolated unit tests), so deleting
// or renaming a boot client can never leak its pre-plugin connection or lock
// out a replacement client created under the same name.
type mcpBootPolicyPlugin struct {
	gw *Gateway

	mu                sync.Mutex
	clients           map[string]mcpConnAttempt
	unclosedBootCount int
	changed           chan struct{}
}

func newMCPBootPolicyPlugin(gw *Gateway) *mcpBootPolicyPlugin {
	p := &mcpBootPolicyPlugin{
		gw:      gw,
		clients: make(map[string]mcpConnAttempt),
		changed: make(chan struct{}),
	}
	if gw.hasLiveStore() {
		withhold, reconnect := gw.collectBootMCPTargets(false)
		for _, t := range withhold {
			p.markBootTarget(t.id, t.name)
		}
		for _, t := range reconnect {
			p.markBootTarget(t.id, t.name)
		}
	}
	return p
}

func (p *mcpBootPolicyPlugin) setEntryLocked(key string, cur mcpConnAttempt) {
	prev := p.clients[key]
	wasUnclosed := prev.mustConnectViaHook && !prev.prePluginClosed
	nowUnclosed := cur.mustConnectViaHook && !cur.prePluginClosed
	if wasUnclosed != nowUnclosed {
		if nowUnclosed {
			p.unclosedBootCount++
		} else {
			p.unclosedBootCount--
		}
	}
	p.clients[key] = cur
}

func (p *mcpBootPolicyPlugin) keyForName(clientName string) (string, *schemas.MCPClientConfig) {
	if clientName == "" {
		return "", nil
	}
	if p.gw != nil && p.gw.hasLiveStore() {
		if cfg, ok := p.gw.liveMCPClientConfigByName(clientName); ok && cfg.ID != "" {
			return cfg.ID, cfg
		}
		return "name:" + clientName, nil
	}
	return clientName, nil
}

func (p *mcpBootPolicyPlugin) markBootTarget(clientID, clientName string) {
	key := clientID
	if key == "" {
		key = clientName
	}
	if p == nil || key == "" {
		return
	}
	p.mu.Lock()
	cur := p.clients[key]
	cur.mustConnectViaHook = true
	if clientName != "" {
		cur.bootName = clientName
	}
	p.setEntryLocked(key, cur)
	p.mu.Unlock()
}

// markPrePluginClosed records that no pre-plugin connection handle exists for
// clientKey (after CloseAndMarkNeedsReauth, RemoveMCPClient, a preserved
// Conn==nil state, or observing the client absent from clientMap after
// registerPlugins). Resetting connectedWithPlugin ensures a freshly closed
// client always redials instead of staying in NeedsReauth.
func (p *mcpBootPolicyPlugin) markPrePluginClosed(clientKey string, teardownPending bool) {
	if p == nil || clientKey == "" {
		return
	}
	p.mu.Lock()
	cur := p.clients[clientKey]
	cur.closedGen++
	cur.prePluginClosed = true
	cur.teardownPending = teardownPending
	cur.awaitingListTools = false
	cur.connectedWithPlugin = false
	cur.prePluginAborted = false
	cur.mustConnectViaHook = true
	p.setEntryLocked(clientKey, cur)
	p.notifyLocked()
	p.mu.Unlock()
}

// markBootIDClosed idempotently marks clientKey closed without bumping
// closedGen if it was already marked closed.
func (p *mcpBootPolicyPlugin) markBootIDClosed(clientKey string) {
	if p == nil || clientKey == "" {
		return
	}
	p.mu.Lock()
	cur := p.clients[clientKey]
	if !cur.prePluginClosed {
		cur.closedGen++
		cur.prePluginClosed = true
		cur.teardownPending = false
		cur.awaitingListTools = false
		cur.connectedWithPlugin = false
		cur.prePluginAborted = false
		p.setEntryLocked(clientKey, cur)
		p.notifyLocked()
	}
	p.mu.Unlock()
}

// markConnectedIfAwaiting opens the boot gate when a close-first connect was
// short-circuited with a success response by a plugin (externalClient == nil),
// in which case Bifrost skips tools/list and commits State == Healthy directly.
func (p *mcpBootPolicyPlugin) markConnectedIfAwaiting(clientKey string, expectedGen uint64) {
	if p == nil || clientKey == "" {
		return
	}
	p.mu.Lock()
	cur := p.clients[clientKey]
	if cur.prePluginClosed && cur.closedGen == expectedGen && cur.awaitingListTools && cur.inFlight == 0 && cur.listInFlight == 0 {
		cur.awaitingListTools = false
		cur.connectedWithPlugin = true
		cur.mustConnectViaHook = false
		cur.prePluginAborted = false
		p.setEntryLocked(clientKey, cur)
		p.notifyLocked()
	}
	p.mu.Unlock()
}

func (p *mcpBootPolicyPlugin) clearTeardownPending(clientKey string) {
	if p == nil || clientKey == "" {
		return
	}
	p.mu.Lock()
	cur := p.clients[clientKey]
	if cur.teardownPending {
		cur.teardownPending = false
		p.setEntryLocked(clientKey, cur)
	}
	p.mu.Unlock()
}

func (p *mcpBootPolicyPlugin) notifyLocked() {
	close(p.changed)
	p.changed = make(chan struct{})
}

func (p *mcpBootPolicyPlugin) GetName() string { return mcpPolicyPluginName }

func (p *mcpBootPolicyPlugin) Cleanup() error { return nil }

func (p *mcpBootPolicyPlugin) PreMCPHook(
	ctx *schemas.BifrostContext,
	req *schemas.BifrostMCPRequest,
) (*schemas.BifrostMCPRequest, *schemas.MCPPluginShortCircuit, error) {
	clientName := mcpRequestClientName(req)
	if clientName == "" {
		return req, nil, nil
	}
	key, cfg := p.keyForName(clientName)
	if sc := p.checkForbiddenExtraHeaderCall(cfg); sc != nil {
		return req, sc, nil
	}
	if p.hasUnclosedBootAlias(clientName, key) {
		return req, newMCPPluginShortCircuit(
			http.StatusServiceUnavailable,
			errCodeAwaitingPluginReconnect,
			"MCP client is reconnecting through connection policy plugins.",
		), nil
	}
	if !p.needsPrePluginGate(key) {
		return req, nil, nil
	}
	if p.liveClientExemptFromBootGate(cfg) {
		return req, nil, nil
	}
	if req.RequestType == schemas.MCPRequestTypeListTools {
		return p.gateListTools(ctx, req, key)
	}
	if p.tryOpenShortCircuitedConnect(key, cfg) {
		return req, nil, nil
	}
	// Let preserved states (NeedsReauth, Disabled, PendingVerification, all
	// guaranteed Conn==nil in Bifrost) reach Bifrost so callers receive the
	// native re-authorization or permission error instead of a generic 503.
	if p.isPreservedRuntimeState(key, cfg) {
		return req, nil, nil
	}
	return req, newMCPPluginShortCircuit(
		http.StatusServiceUnavailable,
		errCodeAwaitingPluginReconnect,
		"MCP client is reconnecting through connection policy plugins.",
	), nil
}

// hasUnclosedBootAlias blocks an in-flight call that captured an unclosed boot
// client's original name just before an admin renamed it. If that boot client
// is already gone from clientMap (deleted rather than renamed), it is marked
// closed immediately so a replacement client under the same name is never gated.
func (p *mcpBootPolicyPlugin) hasUnclosedBootAlias(clientName, excludeKey string) bool {
	if p.gw == nil || !p.gw.hasLiveStore() {
		return false
	}
	p.mu.Lock()
	if p.unclosedBootCount == 0 {
		p.mu.Unlock()
		return false
	}
	var matches []string
	for id, cur := range p.clients {
		if id != excludeKey && cur.mustConnectViaHook && !cur.prePluginClosed && cur.bootName == clientName {
			matches = append(matches, id)
		}
	}
	p.mu.Unlock()
	for _, id := range matches {
		state, found := p.gw.mcpClientState(id)
		if !found || isPreservedBootState(state) {
			p.markBootIDClosed(id)
			continue
		}
		return true
	}
	return false
}

func (p *mcpBootPolicyPlugin) tryOpenShortCircuitedConnect(clientKey string, cfg *schemas.MCPClientConfig) bool {
	if p.gw == nil || cfg == nil {
		return false
	}
	p.mu.Lock()
	cur := p.clients[clientKey]
	eligible := cur.prePluginClosed && cur.awaitingListTools && cur.inFlight == 0 && cur.listInFlight == 0
	gen := cur.closedGen
	p.mu.Unlock()
	if !eligible {
		return false
	}
	if state, found := p.gw.mcpClientState(cfg.ID); found && state == schemas.MCPConnectionStateHealthy {
		p.markConnectedIfAwaiting(clientKey, gen)
		return true
	}
	return false
}

func (p *mcpBootPolicyPlugin) gateListTools(
	ctx *schemas.BifrostContext,
	req *schemas.BifrostMCPRequest,
	clientKey string,
) (*schemas.BifrostMCPRequest, *schemas.MCPPluginShortCircuit, error) {
	var isHealthCheck bool
	if ctx != nil {
		isHealthCheck, _ = ctx.Value(schemas.BifrostContextKeyMCPHealthCheckRequest).(bool)
	}
	p.mu.Lock()
	cur := p.clients[clientKey]
	stillGated := cur.mustConnectViaHook && !cur.connectedWithPlugin
	allowList := stillGated && !isHealthCheck && cur.prePluginClosed && cur.awaitingListTools
	gen := cur.closedGen
	if allowList {
		// Consume the one-shot ListTools permit minted by PostMCPConnectionHook.
		cur.awaitingListTools = false
		cur.listInFlight++
		p.setEntryLocked(clientKey, cur)
	} else if stillGated && !isHealthCheck {
		cur.prePluginAborted = true
		p.setEntryLocked(clientKey, cur)
		p.notifyLocked()
	}
	p.mu.Unlock()
	if !stillGated || allowList {
		if allowList && ctx != nil {
			ctx.SetValue(mcpListToolsKey{}, mcpListToolsToken{client: clientKey, gen: gen})
		}
		return req, nil, nil
	}
	return req, newMCPPluginShortCircuit(
		http.StatusServiceUnavailable,
		errCodeAwaitingPluginReconnect,
		"MCP client is reconnecting through connection policy plugins.",
	), nil
}

func (p *mcpBootPolicyPlugin) PostMCPHook(
	ctx *schemas.BifrostContext,
	resp *schemas.BifrostMCPResponse,
	bifrostErr *schemas.BifrostError,
) (*schemas.BifrostMCPResponse, *schemas.BifrostError, error) {
	if ctx == nil {
		return resp, bifrostErr, nil
	}
	tok, ok := ctx.Value(mcpListToolsKey{}).(mcpListToolsToken)
	if !ok || tok.client == "" {
		return resp, bifrostErr, nil
	}
	p.mu.Lock()
	cur := p.clients[tok.client]
	if cur.listInFlight > 0 {
		cur.listInFlight--
	}
	cur.awaitingListTools = false
	if bifrostErr == nil && cur.prePluginClosed && cur.closedGen == tok.gen {
		cur.connectedWithPlugin = true
		cur.mustConnectViaHook = false
		cur.prePluginAborted = false
	}
	p.setEntryLocked(tok.client, cur)
	p.notifyLocked()
	p.mu.Unlock()
	return resp, bifrostErr, nil
}

func (p *mcpBootPolicyPlugin) isPreservedRuntimeState(clientKey string, cfg *schemas.MCPClientConfig) bool {
	if p.gw == nil || cfg == nil {
		return false
	}
	state, found := p.gw.mcpClientState(cfg.ID)
	if !found || !isPreservedBootState(state) {
		return false
	}
	if state == schemas.MCPConnectionStateNeedsReauth {
		p.mu.Lock()
		pending := p.clients[clientKey].teardownPending
		p.mu.Unlock()
		if pending {
			return false
		}
	}
	return true
}

func (p *mcpBootPolicyPlugin) checkForbiddenExtraHeaderCall(cfg *schemas.MCPClientConfig) *schemas.MCPPluginShortCircuit {
	if p.gw == nil || cfg == nil || !p.gw.mcpTokenExchangeEnabled() {
		return nil
	}
	if cfg.Disabled || !isHTTPOrSSEConnectionType(cfg.ConnectionType) {
		return nil
	}
	if bad, forbidden := forbiddenExchangerExtraHeader(cfg.AllowedExtraHeaders); forbidden {
		msg := fmt.Sprintf("MCP client allowed_extra_headers may not permit %q while mcpguard token exchange is active.", bad)
		return newMCPPluginShortCircuit(http.StatusForbidden, errCodeForbiddenExtraHeader, msg)
	}
	return nil
}

func (p *mcpBootPolicyPlugin) needsPrePluginGate(clientKey string) bool {
	p.mu.Lock()
	cur := p.clients[clientKey]
	p.mu.Unlock()
	return cur.mustConnectViaHook && !cur.connectedWithPlugin
}

func (p *mcpBootPolicyPlugin) liveClientExemptFromBootGate(cfg *schemas.MCPClientConfig) bool {
	if p.gw == nil || p.gw.srv == nil || cfg == nil {
		return false
	}
	return p.gw.srv.RequiresPerCallConnection(cfg)
}

func (p *mcpBootPolicyPlugin) PreMCPConnectionHook(
	ctx *schemas.BifrostContext,
	req *schemas.BifrostMCPConnectRequest,
) (*schemas.BifrostMCPConnectRequest, *schemas.MCPConnectionShortCircuit, error) {
	if req == nil {
		return nil, nil, nil
	}
	key, cfg := p.keyForName(req.ClientName)
	if ctx != nil && key != "" {
		ctx.SetValue(mcpPolicyKey{}, key)
	}
	if key != "" {
		p.mu.Lock()
		cur := p.clients[key]
		cur.preHookSeen = true
		cur.inFlight++
		cur.teardownPending = false
		cur.awaitingListTools = false
		p.setEntryLocked(key, cur)
		p.notifyLocked()
		p.mu.Unlock()
	}
	if p.gw == nil || cfg == nil || cfg.Disabled || !p.gw.mcpTokenExchangeEnabled() || !isHTTPOrSSEConnectionType(req.ConnectionType) {
		return req, nil, nil
	}
	if bad, forbidden := forbiddenExchangerExtraHeader(cfg.AllowedExtraHeaders); forbidden {
		msg := fmt.Sprintf("MCP client allowed_extra_headers may not permit %q while mcpguard token exchange is active.", bad)
		return req, &schemas.MCPConnectionShortCircuit{
			Error: newMCPPolicyError(http.StatusForbidden, errCodeForbiddenExtraHeader, msg),
		}, nil
	}
	return req, nil, nil
}

func (p *mcpBootPolicyPlugin) PostMCPConnectionHook(
	ctx *schemas.BifrostContext,
	resp *schemas.BifrostMCPConnectResponse,
	bifrostErr *schemas.BifrostError,
) (*schemas.BifrostMCPConnectResponse, *schemas.BifrostError, error) {
	if ctx == nil {
		return resp, bifrostErr, nil
	}
	key, _ := ctx.Value(mcpPolicyKey{}).(string)
	if key == "" {
		return resp, bifrostErr, nil
	}
	blocked := isPermanentMCPConnectionBlock(bifrostErr)
	needsReauth := bifrostErr != nil && bifrostErr.Error != nil && errors.Is(bifrostErr.Error.Error, schemas.ErrOAuth2TokenExpired)
	p.mu.Lock()
	cur := p.clients[key]
	cur.seq++
	if cur.inFlight > 0 {
		cur.inFlight--
	}
	cur.policyBlocked = blocked
	cur.needsReauth = needsReauth
	if needsReauth && !cur.prePluginClosed {
		// Bifrost's failConnectAttempt always closes oldConn on NeedsReauth.
		cur.closedGen++
		cur.prePluginClosed = true
	}
	// Never open the boot gate on PostMCPConnectionHook alone: Bifrost only
	// swaps client.Conn after tools/list succeeds, and on make-before-break a
	// failed tools/list restores the old Conn in State=Unstable. Only allow
	// tools/list once prePluginClosed proves no pre-plugin Conn remains.
	cur.awaitingListTools = bifrostErr == nil && cur.prePluginClosed
	p.setEntryLocked(key, cur)
	p.notifyLocked()
	p.mu.Unlock()
	return resp, bifrostErr, nil
}

func (p *mcpBootPolicyPlugin) snapshotAndNotify(clientKey string) (mcpConnAttempt, <-chan struct{}) {
	if p == nil || clientKey == "" {
		return mcpConnAttempt{}, nil
	}
	p.mu.Lock()
	cur := p.clients[clientKey]
	ch := p.changed
	p.mu.Unlock()
	return cur, ch
}

func (p *mcpBootPolicyPlugin) attemptSeq(clientKey string) uint64 {
	if p == nil || clientKey == "" {
		return 0
	}
	p.mu.Lock()
	seq := p.clients[clientKey].seq
	p.mu.Unlock()
	return seq
}

func (p *mcpBootPolicyPlugin) wasConnectedWithPlugins(clientKey string) bool {
	if p == nil || clientKey == "" {
		return false
	}
	p.mu.Lock()
	ok := p.clients[clientKey].connectedWithPlugin
	p.mu.Unlock()
	return ok
}

func (p *mcpBootPolicyPlugin) isPolicyBlocked(clientKey string) bool {
	if p == nil || clientKey == "" {
		return false
	}
	p.mu.Lock()
	blocked := p.clients[clientKey].policyBlocked
	p.mu.Unlock()
	return blocked
}

func (p *mcpBootPolicyPlugin) outcomeSince(clientKey string, prevSeq uint64) (policyBlocked, needsReauth bool) {
	if p == nil || clientKey == "" {
		return false, false
	}
	p.mu.Lock()
	cur := p.clients[clientKey]
	p.mu.Unlock()
	if cur.seq <= prevSeq {
		return false, false
	}
	return cur.policyBlocked, cur.needsReauth
}

func newMCPPolicyError(status int, code, msg string) *schemas.BifrostError {
	return &schemas.BifrostError{
		IsBifrostError: true,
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

func newMCPPluginShortCircuit(status int, code, msg string) *schemas.MCPPluginShortCircuit {
	return &schemas.MCPPluginShortCircuit{
		Error: newMCPPolicyError(status, code, msg),
	}
}

func mcpRequestClientName(req *schemas.BifrostMCPRequest) string {
	if req == nil {
		return ""
	}
	if name := strings.TrimSpace(req.ClientName); name != "" {
		return name
	}
	rawTool := strings.TrimSpace(req.GetToolName())
	if rawTool == "" {
		return ""
	}
	if idx := strings.IndexAny(rawTool, "-/"); idx > 0 {
		return rawTool[:idx]
	}
	return ""
}

// isPermanentMCPConnectionBlock classifies typed plugin connection errors.
// Upstream transport and handshake errors arrive with StatusCode==nil and
// Error.Code==nil, so untrusted upstream error text cannot trigger permanent
// client removal.
func isPermanentMCPConnectionBlock(bifrostErr *schemas.BifrostError) bool {
	if bifrostErr == nil {
		return false
	}
	if bifrostErr.Error != nil && bifrostErr.Error.Code != nil {
		switch *bifrostErr.Error.Code {
		case "mcp_dns_lookup_failed", "mcp_relay_unavailable":
			return false
		case "mcp_stdio_blocked", "mcp_connection_blocked", "mcp_ssrf_blocked", errCodeForbiddenExtraHeader:
			return true
		}
	}
	if bifrostErr.StatusCode != nil {
		return *bifrostErr.StatusCode == http.StatusForbidden || *bifrostErr.StatusCode == http.StatusBadRequest
	}
	return false
}

func (g *Gateway) hasPlugin(name string) bool {
	for _, entry := range g.opts.plugins {
		if entry.plugin.GetName() == name {
			return true
		}
	}
	return false
}

func (g *Gateway) pluginStatusBool(pluginName, key string) bool {
	for _, entry := range g.opts.plugins {
		if entry.plugin.GetName() != pluginName {
			continue
		}
		rep, ok := entry.plugin.(pluginStatusReporter)
		if !ok {
			return false
		}
		v, _ := rep.Status()[key].(bool)
		return v
	}
	return false
}

func (g *Gateway) jwtauthRequiresMTLS() bool {
	return g.pluginStatusBool(jwtauthPluginName, "mtls_binding_required")
}

func (g *Gateway) mcpTokenExchangeEnabled() bool {
	return g.pluginStatusBool(mcpguardPluginName, "token_exchange_enabled")
}

func (g *Gateway) mcpBlockStdioEnabled() bool {
	return g.pluginStatusBool(mcpguardPluginName, "block_stdio")
}

func (g *Gateway) mcpBlockOpenAPIEnabled() bool {
	return g.hasPlugin(mcpguardPluginName) && !g.pluginStatusBool(mcpguardPluginName, "allow_openapi")
}

func (g *Gateway) isBootWithheldConfig(cfg *schemas.MCPClientConfig) (reason string, withheld bool) {
	if cfg == nil {
		return "", false
	}
	if g.mcpTokenExchangeEnabled() && isHTTPOrSSEConnectionType(cfg.ConnectionType) {
		if bad, found := forbiddenExchangerExtraHeader(cfg.AllowedExtraHeaders); found {
			return fmt.Sprintf("forbidden allowed_extra_headers %q", bad), true
		}
	}
	if g.mcpBlockStdioEnabled() && cfg.ConnectionType == schemas.MCPConnectionTypeSTDIO {
		return "stdio blocked by mcpguard", true
	}
	if g.mcpBlockOpenAPIEnabled() && cfg.ConnectionType == schemas.MCPConnectionTypeOpenAPI {
		return "openapi blocked by mcpguard", true
	}
	return "", false
}

func (g *Gateway) isMCPPolicyBlocked(clientKey string) bool {
	return g.mcpPolicy.isPolicyBlocked(clientKey)
}

func (g *Gateway) mcpPolicyAttemptSeq(clientKey string) uint64 {
	return g.mcpPolicy.attemptSeq(clientKey)
}

func (g *Gateway) isMCPPolicyBlockedSince(clientKey string, prevSeq uint64) bool {
	blocked, _ := g.mcpPolicy.outcomeSince(clientKey, prevSeq)
	return blocked
}

func (g *Gateway) hasLiveStore() bool {
	return g != nil && g.srv != nil && g.srv.Config != nil && g.srv.Config.LiveStore != nil
}

func (g *Gateway) hasMCPConnectionPlugin() bool {
	for _, entry := range g.opts.plugins {
		if _, ok := entry.plugin.(schemas.MCPConnectionPlugin); ok {
			return true
		}
	}
	return false
}

func isHTTPOrSSEConnectionType(ct schemas.MCPConnectionType) bool {
	return ct == schemas.MCPConnectionTypeHTTP || ct == schemas.MCPConnectionTypeSSE
}

func shouldBootReconnectType(cfg *schemas.MCPClientConfig) bool {
	switch cfg.ConnectionType {
	case schemas.MCPConnectionTypeHTTP,
		schemas.MCPConnectionTypeSSE,
		schemas.MCPConnectionTypeSTDIO,
		schemas.MCPConnectionTypeOpenAPI:
		return true
	case schemas.MCPConnectionTypeInProcess:
		return cfg.ConnectionString != nil && strings.TrimSpace(cfg.ConnectionString.GetValue()) != ""
	default:
		return false
	}
}

// prepareMCPConnections runs after registerPlugins so every stored persistent
// MCP client dialed by Bifrost during Bootstrap has its pre-plugin connection
// closed synchronously before the gateway reports ready, then reconnects
// close-first through all registered MCPConnectionPlugins (including
// mcpBootPolicyPlugin and mcpguard). Clients with forbidden allowed_extra_headers
// are withheld and blocked on every future connect attempt; unreachable
// upstreams and DNS lookup failures stay registered in Unstable so Bifrost's
// interruptible ClientConnectionChecker retries them without blocking admin edits.
func (g *Gateway) prepareMCPConnections(ctx context.Context) {
	if !g.hasMCPConnectionPlugin() || g.srv == nil || g.srv.Config == nil || g.srv.Config.LiveStore == nil {
		return
	}

	withholdTargets, reconnectTargets := g.collectBootMCPTargets(true)
	if len(withholdTargets)+len(reconnectTargets) == 0 {
		return
	}

	bgCtx := ctx
	if g.srv.Ctx != nil {
		bgCtx = g.srv.Ctx
	}

	// Synchronous close-first teardown before Bootstrap returns: close every
	// pre-plugin connection handle via CloseAndMarkNeedsReauth so the runtime
	// entry and its connection checker stay intact while Bifrost's
	// make-before-break reconnect cannot keep serving un-relayed calls.
	lateWithhold := g.teardownPrePluginWithheld(bgCtx, withholdTargets)
	pendingReconnect := g.teardownPrePluginReconnects(bgCtx, reconnectTargets)

	for _, target := range lateWithhold {
		g.launchBootWithholdCleanup(bgCtx, target)
	}
	if len(pendingReconnect) == 0 {
		return
	}

	sem := make(chan struct{}, bootReconnectConcurrency)
	var settledWG sync.WaitGroup
	for _, item := range pendingReconnect {
		g.launchBootReconnect(bgCtx, item, sem, &settledWG)
	}

	allSettled := make(chan struct{})
	go func() {
		settledWG.Wait()
		close(allSettled)
	}()

	timer := time.NewTimer(bootReconnectWait)
	defer timer.Stop()
	select {
	case <-allSettled:
	case <-timer.C:
	case <-ctx.Done():
	}
}

func (g *Gateway) collectBootMCPTargets(logWithheld bool) (withholdTargets, reconnectTargets []bootMCPTarget) {
	g.srv.Config.LiveStore.Collections.MCPClients.Range(func(client *registry.MCPClient) bool {
		if client == nil || client.Config.Disabled {
			return true
		}
		cfg := &client.Config
		target := bootMCPTarget{id: cfg.ID, name: cfg.Name}
		if reason, withheld := g.isBootWithheldConfig(cfg); withheld {
			if logWithheld {
				g.log.Error("o2router: withholding MCP client blocked by connection policy",
					"client_id", cfg.ID,
					"client", cfg.Name,
					"reason", reason,
				)
			}
			withholdTargets = append(withholdTargets, target)
			return true
		}
		if !cfg.PendingVerification && !g.srv.RequiresPerCallConnection(cfg) && shouldBootReconnectType(cfg) {
			reconnectTargets = append(reconnectTargets, target)
		}
		return true
	})
	return withholdTargets, reconnectTargets
}

func (g *Gateway) teardownPrePluginWithheld(ctx context.Context, targets []bootMCPTarget) []bootWithholdItem {
	var late []bootWithholdItem
	for _, target := range targets {
		if err := g.srv.Client.RemoveMCPClient(target.id); err == nil {
			g.mcpPolicy.markBootIDClosed(target.id)
			g.srv.SyncMCPServersAfterToolsChange(ctx, target.id)
			continue
		}
		_, found := g.mcpClientState(target.id)
		if !found {
			g.mcpPolicy.markBootIDClosed(target.id)
		}
		late = append(late, bootWithholdItem{target: target, prePluginUnclosed: found})
	}
	return late
}

func (g *Gateway) teardownPrePluginReconnects(ctx context.Context, targets []bootMCPTarget) []bootReconnectItem {
	pending := make([]bootReconnectItem, 0, len(targets))
	for _, target := range targets {
		if item, needsWork := g.teardownPrePluginReconnect(ctx, target); needsWork {
			pending = append(pending, item)
		}
	}
	return pending
}

func (g *Gateway) teardownPrePluginReconnect(ctx context.Context, target bootMCPTarget) (bootReconnectItem, bool) {
	snap, _ := g.mcpPolicy.snapshotAndNotify(target.id)
	state, found := g.mcpClientState(target.id)
	if found && isPreservedBootState(state) {
		g.mcpPolicy.markBootIDClosed(target.id)
		return bootReconnectItem{}, false
	}
	if !found {
		// RegisterPlugins has already completed and DialBootMCPClients has
		// not inserted this client into clientMap yet, so its first dial
		// will snapshot the full plugin pipeline with no pre-plugin Conn.
		g.mcpPolicy.markBootIDClosed(target.id)
		return bootReconnectItem{target: target}, true
	}
	if snap.preHookSeen && snap.inFlight == 0 && snap.policyBlocked {
		if g.removePolicyBlockedBootClient(ctx, target, true) {
			return bootReconnectItem{}, false
		}
		return bootReconnectItem{target: target}, true
	}
	if snap.prePluginClosed && snap.connectedWithPlugin && state == schemas.MCPConnectionStateHealthy {
		return bootReconnectItem{}, false
	}
	// Any client already present in clientMap (Healthy or Unstable) may
	// still hold a live pre-plugin Conn (including after a failed
	// make-before-break reconnect). CloseAndMarkNeedsReauth preempts any
	// checker reconnect and closes Conn synchronously before Bootstrap
	// returns, forcing the subsequent plugin-gated reconnect close-first.
	err := g.srv.Client.CloseAndMarkNeedsReauth(target.id)
	if err == nil {
		g.mcpPolicy.markPrePluginClosed(target.id, true)
		g.srv.SyncMCPServersAfterToolsChange(ctx, target.id)
		return bootReconnectItem{target: target, tornDown: true}, true
	}
	return bootReconnectItem{target: target}, true
}

func (g *Gateway) removePolicyBlockedBootClient(ctx context.Context, target bootMCPTarget, markClosed bool) bool {
	err := g.srv.Client.RemoveMCPClient(target.id)
	if err != nil && isBootReconnectBusy(target.id, target.name, err) {
		return false
	}
	if err == nil {
		g.srv.SyncMCPServersAfterToolsChange(ctx, target.id)
	}
	if markClosed {
		g.mcpPolicy.markBootIDClosed(target.id)
	}
	g.log.Warn("o2router: removed stored MCP client blocked by connection plugins", "client_id", target.id)
	return true
}

// launchBootWithholdCleanup sweeps any Unstable placeholder left behind when a
// late DialBootMCPClients attempt runs after teardownPrePluginWithheld, and
// retries removing any pre-plugin withheld handle that was busy during boot
// teardown until it is closed.
func (g *Gateway) launchBootWithholdCleanup(bgCtx context.Context, item bootWithholdItem) {
	g.bootMCPWG.Go(func() {
		deadline := time.Now().Add(bootWithholdWatchWindow)
		for item.prePluginUnclosed || time.Now().Before(deadline) {
			if !sleepWithContext(bgCtx, 25*time.Millisecond) {
				return
			}
			if g.stepBootWithholdCleanup(bgCtx, item) {
				return
			}
		}
	})
}

func (g *Gateway) stepBootWithholdCleanup(bgCtx context.Context, item bootWithholdItem) bool {
	target := item.target
	cfg, ok := g.liveMCPClientConfig(target.id)
	if !ok || cfg.Disabled {
		if !item.prePluginUnclosed {
			return true
		}
		done, _ := g.closeInactiveBootClient(bgCtx, target)
		return done
	}
	if _, withheld := g.isBootWithheldConfig(cfg); !withheld {
		if !item.prePluginUnclosed {
			return true
		}
		return g.closeFixedWithheldClient(bgCtx, target)
	}
	if err := g.srv.Client.RemoveMCPClient(target.id); err == nil {
		g.mcpPolicy.markBootIDClosed(target.id)
		g.srv.SyncMCPServersAfterToolsChange(bgCtx, target.id)
		return true
	}
	return false
}

func (g *Gateway) closeFixedWithheldClient(ctx context.Context, target bootMCPTarget) bool {
	if _, found := g.mcpClientState(target.id); !found {
		g.mcpPolicy.markBootIDClosed(target.id)
		return true
	}
	err := g.srv.Client.CloseAndMarkNeedsReauth(target.id)
	if errors.Is(err, schemas.ErrMCPReconnectNotApplicable) {
		done, _ := g.closeInactiveBootClient(ctx, target)
		return done
	}
	if err != nil {
		return false
	}
	g.srv.SyncMCPServersAfterToolsChange(ctx, target.id)
	if g.isBootTargetActive(target) {
		g.mcpPolicy.markPrePluginClosed(target.id, true)
		g.runSinglePluginReconnect(ctx, target)
		return true
	}
	g.mcpPolicy.markBootIDClosed(target.id)
	return true
}

func (g *Gateway) closeInactiveBootClient(ctx context.Context, target bootMCPTarget) (done, wait bool) {
	state, found := g.mcpClientState(target.id)
	if !found || isPreservedBootState(state) {
		g.mcpPolicy.markBootIDClosed(target.id)
		return true, false
	}
	cfg, ok := g.liveMCPClientConfig(target.id)
	switch {
	case !ok:
		return g.removeInactiveBootClient(ctx, target)
	case cfg.Disabled:
		// Disable via UpdateMCPClient rather than CloseAndMarkNeedsReauth so
		// Bifrost closes Conn and transitions State to Disabled (otherwise a
		// later UpdateMCPClient enabling the client sees State==NeedsReauth and
		// skips enableClient).
		return g.applyInactiveBootUpdate(target, func() bool {
			st, exists := g.mcpClientState(target.id)
			return !exists || isPreservedBootState(st)
		})
	case g.srv.RequiresPerCallConnection(cfg):
		// Apply the sticky->per-call transition via UpdateMCPClient so any
		// lingering pre-plugin sticky Conn is closed instead of masked by
		// CloseAndMarkNeedsReauth's ErrMCPReconnectNotApplicable check.
		return g.applyInactiveBootUpdate(target, func() bool {
			now, exists := g.liveMCPClientConfig(target.id)
			return !exists || g.srv.RequiresPerCallConnection(now)
		})
	default:
		if _, withheld := g.isBootWithheldConfig(cfg); withheld {
			return g.removeInactiveBootClient(ctx, target)
		}
		if g.closeFixedWithheldClient(ctx, target) {
			return true, false
		}
		return false, true
	}
}

func (g *Gateway) removeInactiveBootClient(ctx context.Context, target bootMCPTarget) (done, wait bool) {
	if err := g.srv.Client.RemoveMCPClient(target.id); err != nil {
		return false, true
	}
	g.mcpPolicy.markBootIDClosed(target.id)
	g.srv.SyncMCPServersAfterToolsChange(ctx, target.id)
	return true, false
}

func (g *Gateway) applyInactiveBootUpdate(target bootMCPTarget, closed func() bool) (done, wait bool) {
	if err := g.srv.Client.UpdateMCPClient(target.id); err != nil {
		return false, true
	}
	if closed() {
		g.mcpPolicy.markBootIDClosed(target.id)
		return true, false
	}
	return false, false
}

func (g *Gateway) launchBootReconnect(bgCtx context.Context, item bootReconnectItem, sem chan struct{}, settledWG *sync.WaitGroup) {
	settledWG.Add(1)
	g.bootMCPWG.Go(func() {
		var settleOnce, semOnce sync.Once
		markSettled := func() { settleOnce.Do(settledWG.Done) }
		defer markSettled()

		select {
		case sem <- struct{}{}:
			releaseSem := func() { semOnce.Do(func() { <-sem }) }
			defer releaseSem()
			g.reconcileBootMCPClient(bgCtx, item, markSettled, releaseSem)
		case <-bgCtx.Done():
			return
		}
	})
}

// forbiddenExchangerExtraHeader reports whether wl permits any caller auth
// header (Authorization, Proxy-Authorization, Cookie, or wildcard) using
// Bifrost's own WhiteList matching semantics (including regex: entries).
func forbiddenExchangerExtraHeader(wl schemas.WhiteList) (string, bool) {
	for _, raw := range wl {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "*" {
			return trimmed, true
		}
		for _, hdr := range []string{"Authorization", "Proxy-Authorization", "Cookie"} {
			if schemas.MatchEntry(raw, hdr) || (trimmed != raw && schemas.MatchEntry(trimmed, hdr)) {
				return hdr, true
			}
		}
	}
	return "", false
}

func (g *Gateway) reconcileBootMCPClient(ctx context.Context, item bootReconnectItem, markSettled, releaseSem func()) {
	if item.tornDown {
		g.runSinglePluginReconnect(ctx, item.target)
		return
	}

	raceDeadline := time.Now().Add(bootDialRaceWait)
	poll := 25 * time.Millisecond

	for ctx.Err() == nil {
		snap, ch := g.mcpPolicy.snapshotAndNotify(item.target.id)
		active := g.isBootTargetActive(item.target)
		if !active && snap.prePluginClosed {
			return
		}
		var done, wait bool
		switch {
		case !active:
			done, wait = g.stepInactiveUnclosedBootClient(ctx, item.target, raceDeadline, &poll, markSettled, releaseSem)
		case snap.prePluginClosed:
			done, wait = g.stepClosedBootClient(ctx, item.target, snap, raceDeadline, &poll, markSettled, releaseSem)
		default:
			done, wait = g.stepUnclosedBootClient(ctx, item.target, snap, raceDeadline, &poll, markSettled, releaseSem)
		}
		if done {
			return
		}
		if wait && !waitForChangeOrPoll(ctx, ch, poll) {
			return
		}
	}
}

func (g *Gateway) stepInactiveUnclosedBootClient(
	ctx context.Context,
	target bootMCPTarget,
	raceDeadline time.Time,
	poll *time.Duration,
	markSettled, releaseSem func(),
) (done, wait bool) {
	done, wait = g.closeInactiveBootClient(ctx, target)
	if done || !wait {
		return done, wait
	}
	g.releaseBootWaitIfExpired(raceDeadline, poll, markSettled, releaseSem)
	return false, true
}

func (g *Gateway) stepClosedBootClient(
	ctx context.Context,
	target bootMCPTarget,
	snap mcpConnAttempt,
	raceDeadline time.Time,
	poll *time.Duration,
	markSettled, releaseSem func(),
) (done, wait bool) {
	if snap.inFlight > 0 || snap.listInFlight > 0 {
		g.releaseBootWaitIfExpired(raceDeadline, poll, markSettled, releaseSem)
		return false, true
	}
	if snap.awaitingListTools {
		if state, found := g.mcpClientState(target.id); found && state == schemas.MCPConnectionStateHealthy {
			g.mcpPolicy.markConnectedIfAwaiting(target.id, snap.closedGen)
			return true, false
		}
		g.releaseBootWaitIfExpired(raceDeadline, poll, markSettled, releaseSem)
		return false, true
	}
	if snap.preHookSeen && snap.policyBlocked {
		if !g.removePolicyBlockedBootClient(ctx, target, false) {
			g.releaseBootWaitIfExpired(raceDeadline, poll, markSettled, releaseSem)
			return false, true
		}
		return true, false
	}
	if snap.preHookSeen {
		if snap.prePluginAborted && !snap.connectedWithPlugin {
			g.runSinglePluginReconnect(ctx, target)
		}
		return true, false
	}
	if state, found := g.mcpClientState(target.id); found && isPreservedBootState(state) {
		return true, false
	}
	g.releaseBootWaitIfExpired(raceDeadline, poll, markSettled, releaseSem)
	return false, true
}

func (g *Gateway) stepUnclosedBootClient(
	ctx context.Context,
	target bootMCPTarget,
	snap mcpConnAttempt,
	raceDeadline time.Time,
	poll *time.Duration,
	markSettled, releaseSem func(),
) (done, wait bool) {
	state, found := g.mcpClientState(target.id)
	if !found || isPreservedBootState(state) {
		g.mcpPolicy.markBootIDClosed(target.id)
		return true, false
	}
	if snap.preHookSeen && snap.inFlight == 0 && snap.policyBlocked {
		if !g.removePolicyBlockedBootClient(ctx, target, true) {
			g.releaseBootWaitIfExpired(raceDeadline, poll, markSettled, releaseSem)
			return false, true
		}
		return true, false
	}
	err := g.srv.Client.CloseAndMarkNeedsReauth(target.id)
	if errors.Is(err, schemas.ErrMCPReconnectNotApplicable) {
		return false, false
	}
	if err != nil {
		g.releaseBootWaitIfExpired(raceDeadline, poll, markSettled, releaseSem)
		return false, true
	}
	g.mcpPolicy.markPrePluginClosed(target.id, true)
	g.srv.SyncMCPServersAfterToolsChange(ctx, target.id)
	g.runSinglePluginReconnect(ctx, target)
	return true, false
}

func (g *Gateway) releaseBootWaitIfExpired(raceDeadline time.Time, poll *time.Duration, markSettled, releaseSem func()) {
	if !time.Now().Before(raceDeadline) {
		releaseSem()
		markSettled()
		*poll = 250 * time.Millisecond
	}
}

// runSinglePluginReconnect runs one close-first reconnect through all
// registered MCPConnectionPlugins after the pre-plugin handle was closed.
// Permanent policy blocks remove the runtime entry; NeedsReauth and transient
// failures keep the entry registered so OAuth reauth and Bifrost's
// interruptible ClientConnectionChecker work normally.
func (g *Gateway) runSinglePluginReconnect(ctx context.Context, target bootMCPTarget) {
	defer g.mcpPolicy.clearTeardownPending(target.id)
	deadline := time.Now().Add(bootDialRaceWait)
	backoff := 25 * time.Millisecond

	for ctx.Err() == nil && g.isBootTargetActive(target) {
		if g.mcpPolicy.wasConnectedWithPlugins(target.id) {
			if state, found := g.mcpClientState(target.id); found && state == schemas.MCPConnectionStateHealthy {
				return
			}
		}
		seq := g.mcpPolicy.attemptSeq(target.id)
		err := g.srv.ReconnectMCPClient(ctx, target.id)
		if err == nil {
			if snap, _ := g.mcpPolicy.snapshotAndNotify(target.id); snap.awaitingListTools {
				g.mcpPolicy.markConnectedIfAwaiting(target.id, snap.closedGen)
			}
			g.srv.SyncMCPServersAfterToolsChange(ctx, target.id)
			return
		}
		if errors.Is(err, schemas.ErrMCPReconnectNotApplicable) {
			return
		}
		if blocked, needsReauth := g.mcpPolicy.outcomeSince(target.id, seq); blocked || needsReauth {
			if blocked {
				_ = g.srv.Client.RemoveMCPClient(target.id)
				g.srv.SyncMCPServersAfterToolsChange(ctx, target.id)
				g.log.Warn("o2router: removed stored MCP client blocked by connection plugins", "client_id", target.id, "error", err)
			}
			return
		}
		if isBootReconnectBusy(target.id, target.name, err) && time.Now().Before(deadline) {
			if !sleepWithContext(ctx, backoff) {
				return
			}
			backoff = min(backoff*2, 200*time.Millisecond)
			continue
		}
		g.log.Warn("o2router: boot MCP reconnect deferred to connection checker after transient error", "client_id", target.id, "error", err)
		return
	}
}

func (g *Gateway) isBootTargetActive(target bootMCPTarget) bool {
	cfg, ok := g.liveMCPClientConfig(target.id)
	if !ok || cfg.Disabled || cfg.PendingVerification || g.srv.RequiresPerCallConnection(cfg) {
		return false
	}
	_, withheld := g.isBootWithheldConfig(cfg)
	return !withheld
}

func (g *Gateway) mcpClientState(id string) (schemas.MCPConnectionState, bool) {
	if g.srv == nil || g.srv.Client == nil {
		return "", false
	}
	clients, err := g.srv.Client.GetMCPClients()
	if err != nil {
		return "", false
	}
	for _, c := range clients {
		if c.Config != nil && c.Config.ID == id {
			return c.State, true
		}
	}
	return "", false
}

func (g *Gateway) liveMCPClientConfig(id string) (*schemas.MCPClientConfig, bool) {
	if g.srv == nil || g.srv.Config == nil || g.srv.Config.LiveStore == nil {
		return nil, false
	}
	entry, ok := g.srv.Config.LiveStore.Collections.MCPClients.Get(id)
	if !ok || entry == nil {
		return nil, false
	}
	cfg := entry.Config
	return &cfg, true
}

func (g *Gateway) liveMCPClientConfigByName(name string) (*schemas.MCPClientConfig, bool) {
	if name == "" || g.srv == nil || g.srv.Config == nil || g.srv.Config.LiveStore == nil {
		return nil, false
	}
	var found *schemas.MCPClientConfig
	g.srv.Config.LiveStore.Collections.MCPClients.Range(func(entry *registry.MCPClient) bool {
		if entry != nil && entry.Config.Name == name {
			cfg := entry.Config
			found = &cfg
			return false
		}
		return true
	})
	return found, found != nil
}

func isPreservedBootState(state schemas.MCPConnectionState) bool {
	return state == schemas.MCPConnectionStateNeedsReauth ||
		state == schemas.MCPConnectionStateDisabled ||
		state == schemas.MCPConnectionStatePendingVerification
}

func isBootReconnectBusy(clientID, clientName string, err error) bool {
	if err == nil {
		return false
	}
	msg := err.Error()
	return msg == "reconnect already in progress for this client" ||
		msg == "reconnect or connection credential update already in progress for MCP client "+clientID ||
		msg == "client "+clientName+": conflicting operation already in progress" ||
		msg == "client "+clientName+" already exists" ||
		msg == "mcp is not configured in this bifrost instance"
}

func waitForChangeOrPoll(ctx context.Context, ch <-chan struct{}, d time.Duration) bool {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-ch:
		return true
	case <-timer.C:
		return true
	}
}

func sleepWithContext(ctx context.Context, d time.Duration) bool {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

// mcpExchangerHeaderGuard refuses runtime MCP client create, update, and
// reconnect calls that would permit caller auth headers on an enabled HTTP/SSE
// client while mcpguard per-call token exchange is active.
func (g *Gateway) mcpExchangerHeaderGuard(next fasthttp.RequestHandler) fasthttp.RequestHandler {
	return func(ctx *fasthttp.RequestCtx) {
		if ctx.IsGet() || ctx.IsHead() || ctx.IsOptions() {
			next(ctx)
			return
		}
		path := strings.TrimRight(string(ctx.Path()), "/")
		if path != "/api/mcp/client" && !strings.HasPrefix(path, "/api/mcp/client/") {
			next(ctx)
			return
		}
		if status, code, msg := g.checkMCPExchangerWrite(ctx, path); status != 0 {
			writeJSONError(ctx, status, code, msg)
			return
		}
		next(ctx)
	}
}

func (g *Gateway) checkMCPExchangerWrite(ctx *fasthttp.RequestCtx, path string) (status int, code, msg string) {
	switch {
	case ctx.IsPost() && path == "/api/mcp/client":
		return g.checkMCPClientCreate(ctx)
	case ctx.IsPut() && strings.HasPrefix(path, "/api/mcp/client/"):
		id := strings.TrimPrefix(path, "/api/mcp/client/")
		if id == "" || strings.Contains(id, "/") {
			return 0, "", ""
		}
		return g.checkMCPClientUpdate(ctx, id)
	case ctx.IsPost() && strings.HasPrefix(path, "/api/mcp/client/"):
		rest := strings.TrimPrefix(path, "/api/mcp/client/")
		id, action, hasAction := strings.Cut(rest, "/")
		if !hasAction || id == "" || action == "" || strings.Contains(action, "/") {
			return 0, "", ""
		}
		return g.checkMCPClientAction(id)
	default:
		return 0, "", ""
	}
}

func (g *Gateway) checkMCPClientCreate(ctx *fasthttp.RequestCtx) (int, string, string) {
	if encoded(&ctx.Request.Header) {
		return fasthttp.StatusUnsupportedMediaType, "unsupported_content_encoding",
			"Compressed request bodies are not accepted on guarded MCP client endpoints while mcpguard token exchange is active."
	}
	var body struct {
		ConnectionType      string            `json:"connection_type"`
		AllowedExtraHeaders schemas.WhiteList `json:"allowed_extra_headers"`
	}
	if err := json.Unmarshal(ctx.PostBody(), &body); err != nil {
		return 0, "", ""
	}
	ct := schemas.MCPConnectionType(strings.ToLower(strings.TrimSpace(body.ConnectionType)))
	if !isHTTPOrSSEConnectionType(ct) {
		return 0, "", ""
	}
	if bad, forbidden := forbiddenExchangerExtraHeader(body.AllowedExtraHeaders); forbidden {
		return fasthttp.StatusBadRequest, errCodeForbiddenExtraHeader,
			fmt.Sprintf("MCP client allowed_extra_headers may not permit %q while mcpguard token exchange is active.", bad)
	}
	return 0, "", ""
}

func (g *Gateway) checkMCPClientUpdate(ctx *fasthttp.RequestCtx, rawID string) (int, string, string) {
	if encoded(&ctx.Request.Header) {
		return fasthttp.StatusUnsupportedMediaType, "unsupported_content_encoding",
			"Compressed request bodies are not accepted on guarded MCP client endpoints while mcpguard token exchange is active."
	}
	var body struct {
		Disabled            *bool              `json:"disabled"`
		AllowedExtraHeaders *schemas.WhiteList `json:"allowed_extra_headers"`
	}
	if err := json.Unmarshal(ctx.PostBody(), &body); err != nil {
		return 0, "", ""
	}
	existing, found := g.lookupLiveMCPClientByPathID(rawID)
	isHTTPOrSSE := true
	disabled := false
	var effectiveHeaders schemas.WhiteList
	if found {
		isHTTPOrSSE = isHTTPOrSSEConnectionType(existing.ConnectionType)
		disabled = existing.Disabled
		effectiveHeaders = existing.AllowedExtraHeaders
	}
	if body.Disabled != nil {
		disabled = *body.Disabled
	}
	if body.AllowedExtraHeaders != nil {
		effectiveHeaders = *body.AllowedExtraHeaders
	}
	if !isHTTPOrSSE || disabled {
		return 0, "", ""
	}
	if bad, forbidden := forbiddenExchangerExtraHeader(effectiveHeaders); forbidden {
		return fasthttp.StatusBadRequest, errCodeForbiddenExtraHeader,
			fmt.Sprintf("MCP client allowed_extra_headers may not permit %q while mcpguard token exchange is active.", bad)
	}
	return 0, "", ""
}

func (g *Gateway) checkMCPClientAction(rawID string) (int, string, string) {
	existing, found := g.lookupLiveMCPClientByPathID(rawID)
	if !found || existing.Disabled || !isHTTPOrSSEConnectionType(existing.ConnectionType) {
		return 0, "", ""
	}
	if bad, forbidden := forbiddenExchangerExtraHeader(existing.AllowedExtraHeaders); forbidden {
		return fasthttp.StatusBadRequest, errCodeForbiddenExtraHeader,
			fmt.Sprintf("MCP client allowed_extra_headers may not permit %q while mcpguard token exchange is active.", bad)
	}
	return 0, "", ""
}

func (g *Gateway) lookupLiveMCPClientByPathID(rawID string) (*schemas.MCPClientConfig, bool) {
	if cfg, ok := g.liveMCPClientConfig(rawID); ok {
		return cfg, true
	}
	if decoded, err := url.PathUnescape(rawID); err == nil && decoded != rawID {
		return g.liveMCPClientConfig(decoded)
	}
	return nil, false
}
