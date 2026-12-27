package gateway

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net"
	"net/netip"
	"net/url"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"weak"

	fasthttpwebsocket "github.com/fasthttp/websocket"
	"github.com/maximhq/bifrost/core/mcp"
	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/framework/configstore"
	"github.com/maximhq/bifrost/framework/configstore/tables"
	"github.com/maximhq/bifrost/framework/livestore/registry"
	"github.com/maximhq/bifrost/plugins/semanticcache"
	"github.com/maximhq/bifrost/transports/v2/bifrost-http/lib"
	bifrostserver "github.com/maximhq/bifrost/transports/v2/bifrost-http/server"
	"github.com/valyala/fasthttp"

	"github.com/ahmedabdou14/o2router/edge"
	"github.com/ahmedabdou14/o2router/internal/livepolicy"
	"github.com/ahmedabdou14/o2router/internal/netutil"
	"github.com/ahmedabdou14/o2router/internal/websearchbridge"
	"github.com/ahmedabdou14/o2router/internal/websearchctx"
)

const (
	maxFallbackTrackedConns = 4096
)

type bootKeyInfo struct {
	name          string
	enabled       *bool
	aliases       schemas.KeyAliases
	models        schemas.WhiteList
	blacklisted   schemas.BlackList
	vllmModelName string
}

type pinnedReviewedKeysKey struct{}

type pinnedReviewedKeysState struct {
	hadPrev bool
	prev    any
	pinned  []string
}

type webSearchRuntime struct {
	host             websearchbridge.Host
	bridge           *webSearchBridge
	settleGuard      *webSearchSettleGuardPlugin
	cacheGuard       *webSearchCacheGuardPlugin
	postBuiltin      *webSearchPostBuiltinPlugin
	syntheticTools   []websearchbridge.SyntheticTool
	syntheticByName  map[string]websearchbridge.SyntheticTool
	log              *slog.Logger
	srv              *bifrostserver.BifrostHTTPServer
	policy           *policyReload
	hasPIIOutputGate func() bool
	tracer           *settleTracer
	wsTracker        *realtimeConnTracker

	bootDone atomic.Bool

	mu                   sync.Mutex
	internedProviders    map[*registry.Provider]struct{}
	internedProviderKeys map[*registry.ProviderKey]struct{}
	internedMCPClients   map[*registry.MCPClient]struct{}
	bootKeyAliases       map[string]schemas.KeyAliases
	bootProviderKeys     map[schemas.ModelProvider]map[string]bootKeyInfo
}

func newWebSearchRuntime(
	host websearchbridge.Host,
	srv *bifrostserver.BifrostHTTPServer,
	policy *policyReload,
	plugins []pluginEntry,
	log *slog.Logger,
) *webSearchRuntime {
	if host == nil {
		return nil
	}
	synth := host.SyntheticTools()
	synthByName := make(map[string]websearchbridge.SyntheticTool, len(synth))
	for _, s := range synth {
		synthByName[s.Name] = s
	}
	piiGate := detectPIIOutputGate(plugins)
	ws := &webSearchRuntime{
		host:                 host,
		syntheticTools:       synth,
		syntheticByName:      synthByName,
		log:                  log,
		srv:                  srv,
		policy:               policy,
		hasPIIOutputGate:     piiGate,
		wsTracker:            newRealtimeConnTracker(),
		internedProviders:    make(map[*registry.Provider]struct{}),
		internedProviderKeys: make(map[*registry.ProviderKey]struct{}),
		internedMCPClients:   make(map[*registry.MCPClient]struct{}),
		bootKeyAliases:       make(map[string]schemas.KeyAliases),
		bootProviderKeys:     make(map[schemas.ModelProvider]map[string]bootKeyInfo),
	}
	ws.bridge = &webSearchBridge{ws: ws}
	ws.settleGuard = &webSearchSettleGuardPlugin{ws: ws}
	ws.cacheGuard = &webSearchCacheGuardPlugin{ws: ws}
	ws.postBuiltin = &webSearchPostBuiltinPlugin{ws: ws}
	host.SetBridge(ws.bridge)
	return ws
}

func detectPIIOutputGate(plugins []pluginEntry) func() bool {
	type outputEnforcer interface {
		OutputEnforces() bool
	}
	for _, entry := range plugins {
		if oe, ok := entry.plugin.(outputEnforcer); ok {
			return oe.OutputEnforces
		}
	}
	return func() bool { return false }
}

func findWebSearchHost(plugins []pluginEntry) websearchbridge.Host {
	for _, entry := range plugins {
		if host, ok := entry.plugin.(websearchbridge.Host); ok {
			return host
		}
	}
	return nil
}

func (ws *webSearchRuntime) providerRequiresKey(p schemas.ModelProvider) bool {
	if ws == nil || ws.srv == nil || ws.srv.Config == nil || ws.srv.Config.LiveStore == nil || p == "" {
		return true
	}
	rec, ok := ws.srv.Config.LiveStore.Collections.Providers.Get(string(p))
	if !ok {
		return true
	}
	cc := rec.Config.CustomProviderConfig
	return cc == nil || !cc.IsKeyLess || cc.BaseProviderType == schemas.Bedrock
}

func (ws *webSearchRuntime) claimProviderRecord(rec *registry.Provider) bool {
	ws.mu.Lock()
	defer ws.mu.Unlock()
	if _, seen := ws.internedProviders[rec]; seen {
		delete(ws.internedProviders, rec)
		return false
	}
	ws.internedProviders[rec] = struct{}{}
	return true
}

func (ws *webSearchRuntime) claimProviderKeyRecord(rec *registry.ProviderKey) bool {
	ws.mu.Lock()
	defer ws.mu.Unlock()
	if _, seen := ws.internedProviderKeys[rec]; seen {
		delete(ws.internedProviderKeys, rec)
		return false
	}
	ws.internedProviderKeys[rec] = struct{}{}
	return true
}

func (ws *webSearchRuntime) claimMCPClientRecord(rec *registry.MCPClient) bool {
	ws.mu.Lock()
	defer ws.mu.Unlock()
	if _, seen := ws.internedMCPClients[rec]; seen {
		delete(ws.internedMCPClients, rec)
		return false
	}
	ws.internedMCPClients[rec] = struct{}{}
	return true
}

func bootAliasKey(provider schemas.ModelProvider, keyID string) string {
	return string(provider) + "\x00" + keyID
}

func (ws *webSearchRuntime) bootAliasesForKey(provider schemas.ModelProvider, keyID string) (schemas.KeyAliases, bool) {
	ws.mu.Lock()
	defer ws.mu.Unlock()
	aliases, ok := ws.bootKeyAliases[bootAliasKey(provider, keyID)]
	return cloneKeyAliases(aliases), ok
}

func (ws *webSearchRuntime) internProvider(rec *registry.Provider) **struct{} {
	if ws == nil || rec == nil {
		return nil
	}
	if !ws.claimProviderRecord(rec) {
		return nil
	}
	if rec.Name == "" {
		return nil
	}
	filtered := make([]schemas.InjectedTool, 0, len(rec.Config.InjectedTools)+len(ws.syntheticTools))
	for _, it := range rec.Config.InjectedTools {
		if ws.isSyntheticInjectedTool(it) {
			continue
		}
		if err := ws.validateOperatorInjectedTool(it, false); err != nil {
			ws.log.Error("o2router: websearch stripped colliding operator injected tool",
				"provider", string(rec.Name),
				"tool", effectiveInjectedAlias(it))
			continue
		}
		filtered = append(filtered, it)
	}
	for _, s := range ws.syntheticTools {
		filtered = append(filtered, schemas.InjectedTool{
			Name:          s.Name,
			MCPClientName: mcp.BifrostMCPClientKey,
			ToolName:      s.Name,
		})
	}
	rec.Config.InjectedTools = filtered
	return nil
}

func (ws *webSearchRuntime) internProviderKey(rec *registry.ProviderKey) **struct{} {
	if ws == nil || rec == nil {
		return nil
	}
	if !ws.claimProviderKeyRecord(rec) {
		return nil
	}
	k := bootAliasKey(rec.Provider, rec.Key.ID)
	ws.mu.Lock()
	if !ws.bootDone.Load() {
		cloned := cloneKeyAliases(rec.Key.Aliases)
		ws.bootKeyAliases[k] = cloned
		ws.recordProviderKeyLocked(rec.Provider, rec.Key, cloned)
	} else {
		pinned := cloneKeyAliases(ws.bootKeyAliases[k])
		rec.Key.Aliases = pinned
		ws.recordProviderKeyLocked(rec.Provider, rec.Key, pinned)
	}
	ws.mu.Unlock()
	return nil
}

func (ws *webSearchRuntime) recordProviderKeyLocked(
	provider schemas.ModelProvider,
	key schemas.Key,
	aliases schemas.KeyAliases,
) {
	byKey := ws.bootProviderKeys[provider]
	if byKey == nil {
		byKey = make(map[string]bootKeyInfo)
		ws.bootProviderKeys[provider] = byKey
	}
	var enabled *bool
	if key.Enabled != nil {
		enabled = new(*key.Enabled)
	}
	vllmModel := ""
	if key.VLLMKeyConfig != nil {
		vllmModel = key.VLLMKeyConfig.ModelName
	}
	byKey[key.ID] = bootKeyInfo{
		name:          key.Name,
		enabled:       enabled,
		aliases:       aliases,
		models:        slices.Clone(key.Models),
		blacklisted:   slices.Clone(key.BlacklistedModels),
		vllmModelName: vllmModel,
	}
}

func (ws *webSearchRuntime) internMCPClient(rec *registry.MCPClient) **struct{} {
	if ws == nil || rec == nil {
		return nil
	}
	if !ws.claimMCPClientRecord(rec) {
		return nil
	}
	if rec.Config.ID == mcp.BifrostMCPClientKey || rec.Config.Name == mcp.BifrostMCPClientKey {
		ws.log.Error("o2router: websearch quarantined reserved MCP client record", "client_id", rec.Config.ID)
		rec.Config.Disabled = true
		rec.Config.ToolsToExecute = nil
		rec.Config.ToolsToAutoExecute = nil
		rec.Config.IsCodeModeClient = false
		rec.Config.Name = "o2router-quarantined-" + rec.Config.ID
	}
	return nil
}

func (ws *webSearchRuntime) isSyntheticInjectedTool(it schemas.InjectedTool) bool {
	if it.MCPClientName != mcp.BifrostMCPClientKey {
		return false
	}
	_, ok := ws.syntheticByName[it.ToolName]
	return ok
}

func effectiveInjectedAlias(it schemas.InjectedTool) string {
	if name := strings.TrimSpace(it.Name); name != "" {
		return name
	}
	return strings.TrimSpace(it.ToolName)
}

func isCodeModeToolName(name string) bool {
	switch name {
	case "listToolFiles", "readToolFile", "getToolDocs", "executeToolCode":
		return true
	default:
		return false
	}
}

func (ws *webSearchRuntime) validateOperatorInjectedTool(it schemas.InjectedTool, hasCodeMode bool) error {
	if strings.TrimSpace(it.MCPClientName) == mcp.BifrostMCPClientKey {
		return fmt.Errorf("injected tool cannot reference reserved MCP client %q", mcp.BifrostMCPClientKey)
	}
	alias := effectiveInjectedAlias(it)
	if alias == "web_search" || alias == "o2_web_search" || alias == "bifrost_tool_search" {
		return fmt.Errorf("injected tool name %q is reserved while websearch is active", alias)
	}
	if ws.host != nil && (ws.host.IsSyntheticToolName(alias) || ws.host.IsReservedToolName(alias)) {
		return fmt.Errorf("injected tool name %q collides with websearch tool", alias)
	}
	if !hasCodeMode && isCodeModeToolName(alias) {
		return fmt.Errorf("injected tool name %q collides with reserved CodeMode tool name", alias)
	}
	return nil
}

func isUnsafeSemanticCachePlacement(name string, placement *schemas.PluginPlacement, order *int) bool {
	if name != semanticcache.PluginName || placement == nil {
		return false
	}
	switch *placement {
	case schemas.PluginPlacementPreBuiltin:
		return true
	case schemas.PluginPlacementBuiltin:
		return order == nil || *order <= webSearchCacheGuardOrder
	default:
		return false
	}
}

func (ws *webSearchRuntime) validatePreBootstrap(ctx context.Context, cfg *lib.Config) error {
	if ws == nil || cfg == nil {
		return nil
	}
	hasCodeMode, err := ws.validatePreBootstrapStore(ctx, cfg.ConfigStore)
	if err != nil {
		return err
	}
	_ = hasCodeMode

	if cfg.MCPConfig == nil {
		cfg.MCPConfig = &schemas.MCPConfig{}
	}
	cfg.MCPConfig.SharedDiscoveryStore = newWebSearchDiscoveryStore(ws, cfg)
	if cfg.MCPPerUserDiscoveryStore != nil {
		cfg.MCPConfig.PerUserDiscoveryStore = cfg.MCPPerUserDiscoveryStore
	} else {
		cfg.MCPConfig.PerUserDiscoveryStore = noopPerUserDiscoveryStore{}
	}
	return nil
}

func (ws *webSearchRuntime) validatePreBootstrapStore(ctx context.Context, store configstore.ConfigStore) (bool, error) {
	if store == nil {
		return false, nil
	}
	hasCodeMode, err := ws.validatePreBootstrapMCPClients(ctx, store)
	if err != nil {
		return false, err
	}
	if err := ws.validatePreBootstrapPendingOAuth(ctx, store); err != nil {
		return false, err
	}
	if err := ws.validatePreBootstrapProviders(ctx, store, hasCodeMode); err != nil {
		return false, err
	}
	if err := ws.validatePreBootstrapPlugins(ctx, store); err != nil {
		return false, err
	}
	return hasCodeMode, nil
}

func (ws *webSearchRuntime) validatePreBootstrapMCPClients(ctx context.Context, store configstore.ConfigStore) (bool, error) {
	rows, err := store.GetMCPClients(ctx)
	if err != nil {
		return false, fmt.Errorf("o2router: websearch inspect mcp clients: %w", err)
	}
	hasCodeMode := false
	for _, row := range rows {
		if row.ClientID == mcp.BifrostMCPClientKey || row.Name == mcp.BifrostMCPClientKey {
			return false, fmt.Errorf("o2router: websearch: MCP client %q uses reserved internal identifier %q", row.Name, mcp.BifrostMCPClientKey)
		}
		if row.IsCodeModeClient && !row.Disabled {
			hasCodeMode = true
		}
	}
	return hasCodeMode, nil
}

func (ws *webSearchRuntime) validatePreBootstrapPendingOAuth(ctx context.Context, store configstore.ConfigStore) error {
	rdb, ok := store.(*configstore.RDBConfigStore)
	if !ok || rdb.DB() == nil {
		return nil
	}
	var rows []tables.TableOauthConfig
	if err := rdb.DB().WithContext(ctx).
		Where("mcp_client_config_json IS NOT NULL AND mcp_client_config_json != ''").
		Find(&rows).Error; err != nil {
		return fmt.Errorf("o2router: websearch inspect pending mcp oauth configs: %w", err)
	}
	for _, row := range rows {
		if row.MCPClientConfigJSON == nil || strings.TrimSpace(*row.MCPClientConfigJSON) == "" {
			continue
		}
		if oauthConfigTargetsReservedMCP(*row.MCPClientConfigJSON) {
			return fmt.Errorf("o2router: websearch: pending OAuth MCP client config %q targets reserved identifier %q", row.ID, mcp.BifrostMCPClientKey)
		}
	}
	return nil
}

func oauthConfigTargetsReservedMCP(rawJSON string) bool {
	var parsed struct {
		ID       string `json:"id"`
		ClientID string `json:"client_id"`
		Name     string `json:"name"`
	}
	if err := json.Unmarshal([]byte(rawJSON), &parsed); err != nil {
		return false
	}
	return strings.TrimSpace(parsed.ID) == mcp.BifrostMCPClientKey ||
		strings.TrimSpace(parsed.ClientID) == mcp.BifrostMCPClientKey ||
		strings.TrimSpace(parsed.Name) == mcp.BifrostMCPClientKey
}

func (ws *webSearchRuntime) validatePreBootstrapProviders(ctx context.Context, store configstore.ConfigStore, hasCodeMode bool) error {
	providers, err := store.GetProvidersConfig(ctx)
	if err != nil {
		return fmt.Errorf("o2router: websearch inspect providers: %w", err)
	}
	for name, cfg := range providers {
		for _, it := range cfg.InjectedTools {
			if err := ws.validateOperatorInjectedTool(it, hasCodeMode); err != nil {
				return fmt.Errorf("o2router: websearch: provider %q: %w", name, err)
			}
		}
	}
	return nil
}

func (ws *webSearchRuntime) validatePreBootstrapPlugins(ctx context.Context, store configstore.ConfigStore) error {
	rows, err := store.GetPlugins(ctx)
	if err != nil {
		return fmt.Errorf("o2router: websearch inspect plugins: %w", err)
	}
	for _, row := range rows {
		if row != nil && row.Enabled && isUnsafeSemanticCachePlacement(row.Name, row.Placement, row.Order) {
			return fmt.Errorf("o2router: websearch: plugin %q placement cannot precede %s (builtin order 6)", row.Name, webSearchCacheGuardPluginName)
		}
	}
	return nil
}

func (ws *webSearchRuntime) postBootstrap() error {
	if ws == nil {
		return nil
	}
	ws.bootDone.Store(true)

	if ws.srv == nil || ws.srv.Config == nil || ws.srv.Client == nil {
		return errors.New("o2router: websearch: bifrost server not initialized")
	}

	if ws.srv.Config.ConfigStore == nil {
		if ws.host.RequiresGatewayExecution() {
			return errors.New("o2router: websearch gateway execution requires Bifrost config_store (keep default config_store enabled or use native_only/deny/airgap_mode)")
		}
	} else {
		var names []string
		for _, tool := range ws.syntheticTools {
			toolName := tool.Name
			handler := func(any) (string, error) {
				return "", fmt.Errorf("%s is internal to o2router websearch", toolName)
			}
			if err := ws.srv.Client.RegisterMCPTool(tool.Name, tool.Description, handler, tool.ChatTool); err != nil {
				return fmt.Errorf("o2router: websearch register tool %q: %w", tool.Name, err)
			}
			names = append(names, tool.Name)
		}
		sharedBifrostLogger.addSuppressedWebSearchTools(names)
	}

	if ws.srv.TracingMiddleware == nil {
		return errors.New("o2router: websearch requires Bifrost tracing middleware to install settleTracer")
	}
	inner := ws.srv.TracingMiddleware.GetTracer()
	if inner == nil {
		return errors.New("o2router: websearch requires concrete Bifrost *tracing.Tracer to install settleTracer")
	}
	ws.tracer = newSettleTracer(inner)
	ws.srv.Client.SetTracer(ws.tracer)

	// Re-check MaxAgentDepth warning now that ClientSettings are loaded.
	ws.host.SetBridge(ws.bridge)
	return nil
}

// webSearchBridge implements websearchbridge.Bridge using gateway-owned state.
type webSearchBridge struct {
	ws *webSearchRuntime
}

var _ websearchbridge.Bridge = (*webSearchBridge)(nil)

func (b *webSearchBridge) CurrentPolicySnapshot() *livepolicy.Snapshot {
	if b == nil || b.ws == nil || b.ws.policy == nil {
		return nil
	}
	return b.ws.policy.active.Current()
}

func (b *webSearchBridge) BaseProvider(_ *schemas.BifrostContext, p schemas.ModelProvider) schemas.ModelProvider {
	if b == nil || b.ws == nil || b.ws.srv == nil || b.ws.srv.Config == nil || b.ws.srv.Config.LiveStore == nil {
		return p
	}
	rec, ok := b.ws.srv.Config.LiveStore.Collections.Providers.Get(string(p))
	if ok && rec.Config.CustomProviderConfig != nil && rec.Config.CustomProviderConfig.BaseProviderType != "" {
		return rec.Config.CustomProviderConfig.BaseProviderType
	}
	return p
}

func hasDirectKey(ctx *schemas.BifrostContext) bool {
	if ctx == nil {
		return false
	}
	_, ok := ctx.Value(schemas.BifrostContextKeyDirectKey).(schemas.Key)
	return ok
}

func (b *webSearchBridge) BootAliases(ctx *schemas.BifrostContext, p schemas.ModelProvider, model string) []websearchbridge.BootAlias {
	if b == nil || b.ws == nil || p == "" || model == "" || hasDirectKey(ctx) {
		return nil
	}
	keys, _, _ := b.ws.eligibleProviderKeys(ctx, p, b.BaseProvider(ctx, p), model)
	return bootAliasesFromKeys(keys, model)
}

func (b *webSearchBridge) PinReviewedBootAliases(ctx *schemas.BifrostContext, p schemas.ModelProvider, model string) []websearchbridge.BootAlias {
	if b == nil || b.ws == nil || p == "" || model == "" || hasDirectKey(ctx) {
		return nil
	}
	keys, keyIDs, fromLiveStore := b.ws.eligibleProviderKeys(ctx, p, b.BaseProvider(ctx, p), model)
	if ctx != nil && fromLiveStore {
		// Allocate a unique heap backing array even when empty so RestoreReviewedBootKeys
		// can verify the context still holds this exact pin before restoring prior state.
		if len(keyIDs) == 0 {
			keyIDs = make([]string, 0, 1)
		}
		st, already := ctx.Value(pinnedReviewedKeysKey{}).(pinnedReviewedKeysState)
		if !already {
			prev := ctx.Value(schemas.BifrostContextKeyGovernanceIncludeOnlyKeys)
			st = pinnedReviewedKeysState{
				hadPrev: prev != nil,
				prev:    prev,
			}
		}
		st.pinned = keyIDs
		ctx.SetValue(pinnedReviewedKeysKey{}, st)
		ctx.SetValue(schemas.BifrostContextKeyGovernanceIncludeOnlyKeys, keyIDs)
	}
	return bootAliasesFromKeys(keys, model)
}

func sameStringSliceHeader(a, b []string) bool {
	return len(a) == len(b) && reflect.ValueOf(a).Pointer() == reflect.ValueOf(b).Pointer()
}

func (b *webSearchBridge) RestoreReviewedBootKeys(ctx *schemas.BifrostContext) {
	if ctx == nil {
		return
	}
	if st, ok := ctx.Value(pinnedReviewedKeysKey{}).(pinnedReviewedKeysState); ok {
		ctx.ClearValue(pinnedReviewedKeysKey{})
		cur, ok := ctx.Value(schemas.BifrostContextKeyGovernanceIncludeOnlyKeys).([]string)
		if !ok || !sameStringSliceHeader(cur, st.pinned) {
			return
		}
		if st.hadPrev {
			ctx.SetValue(schemas.BifrostContextKeyGovernanceIncludeOnlyKeys, st.prev)
		} else {
			ctx.ClearValue(schemas.BifrostContextKeyGovernanceIncludeOnlyKeys)
		}
	}
}

func bootAliasesFromKeys(keys []bootKeyInfo, model string) []websearchbridge.BootAlias {
	if len(keys) == 0 {
		return nil
	}
	seen := make(map[websearchbridge.BootAlias]struct{})
	var out []websearchbridge.BootAlias
	hasUnaliased := false
	for _, ki := range keys {
		ac := ki.aliases.ResolveConfig(model)
		if ac == nil {
			hasUnaliased = true
			continue
		}
		if ba, ok := bootAliasFromConfig(ac); ok {
			if _, dup := seen[ba]; !dup {
				seen[ba] = struct{}{}
				out = append(out, ba)
			}
		}
	}
	if len(out) > 0 && hasUnaliased {
		id := websearchbridge.BootAlias{ModelID: model}
		if _, dup := seen[id]; !dup {
			out = append(out, id)
		}
	}
	return out
}

func governanceIncludeOnlySet(ctx *schemas.BifrostContext) (map[string]struct{}, bool) {
	if ctx == nil {
		return nil, false
	}
	v := ctx.Value(schemas.BifrostContextKeyGovernanceIncludeOnlyKeys)
	if v == nil {
		return nil, false
	}
	ids, ok := v.([]string)
	if !ok {
		return nil, false
	}
	set := make(map[string]struct{}, len(ids))
	for _, id := range ids {
		set[id] = struct{}{}
	}
	return set, true
}

func explicitKeyFilter(ctx *schemas.BifrostContext) (keyID, keyName string) {
	if ctx == nil {
		return "", ""
	}
	if id, ok := ctx.Value(schemas.BifrostContextKeyAPIKeyID).(string); ok {
		if id = strings.TrimSpace(id); id != "" {
			return id, ""
		}
	}
	if name, ok := ctx.Value(schemas.BifrostContextKeyAPIKeyName).(string); ok {
		if name = strings.TrimSpace(name); name != "" {
			return "", name
		}
	}
	return "", ""
}

type keyEligibilityFilter struct {
	govSet       map[string]struct{}
	govActive    bool
	explicitID   string
	explicitName string
}

func (f keyEligibilityFilter) matches(id, name string) bool {
	if f.govActive {
		if _, allowed := f.govSet[id]; !allowed {
			return false
		}
	}
	if f.explicitID != "" && id != f.explicitID {
		return false
	}
	return f.explicitName == "" || name == f.explicitName
}

func (ws *webSearchRuntime) eligibleProviderKeys(
	ctx *schemas.BifrostContext,
	p, baseProvider schemas.ModelProvider,
	model string,
) (keys []bootKeyInfo, keyIDs []string, fromLiveStore bool) {
	govSet, govActive := governanceIncludeOnlySet(ctx)
	explicitID, explicitName := explicitKeyFilter(ctx)
	filter := keyEligibilityFilter{
		govSet:       govSet,
		govActive:    govActive,
		explicitID:   explicitID,
		explicitName: explicitName,
	}
	if ws.srv != nil && ws.srv.Config != nil && ws.srv.Config.LiveStore != nil {
		keys, keyIDs = ws.eligibleLiveStoreKeys(p, baseProvider, model, filter)
		return keys, keyIDs, true
	}
	keys, keyIDs = ws.eligibleBootKeys(p, baseProvider, model, filter)
	return keys, keyIDs, false
}

func (ws *webSearchRuntime) eligibleLiveStoreKeys(
	p, baseProvider schemas.ModelProvider,
	model string,
	filter keyEligibilityFilter,
) ([]bootKeyInfo, []string) {
	if filter.govActive && len(filter.govSet) == 0 {
		return nil, []string{}
	}
	list, ok := ws.srv.Config.LiveStore.Views.ProviderKeyLists.Get(string(p))
	if !ok || list == nil {
		return nil, []string{}
	}
	ws.mu.Lock()
	defer ws.mu.Unlock()
	keys := make([]bootKeyInfo, 0, len(*list))
	keyIDs := make([]string, 0, len(*list))
	for _, k := range *list {
		if !filter.matches(k.ID, k.Name) {
			continue
		}
		vllmModel := ""
		if k.VLLMKeyConfig != nil {
			vllmModel = k.VLLMKeyConfig.ModelName
		}
		ki := bootKeyInfo{
			name:          k.Name,
			enabled:       k.Enabled,
			aliases:       ws.bootKeyAliases[bootAliasKey(p, k.ID)],
			models:        k.Models,
			blacklisted:   k.BlacklistedModels,
			vllmModelName: vllmModel,
		}
		if ki.canServeModel(baseProvider, model) {
			keys = append(keys, ki)
			keyIDs = append(keyIDs, k.ID)
		}
	}
	return keys, keyIDs
}

func (ws *webSearchRuntime) eligibleBootKeys(
	p, baseProvider schemas.ModelProvider,
	model string,
	filter keyEligibilityFilter,
) ([]bootKeyInfo, []string) {
	ws.mu.Lock()
	defer ws.mu.Unlock()
	byKey := ws.bootProviderKeys[p]
	keys := make([]bootKeyInfo, 0, len(byKey))
	keyIDs := make([]string, 0, len(byKey))
	for id, ki := range byKey {
		if !filter.matches(id, ki.name) {
			continue
		}
		if ki.canServeModel(baseProvider, model) {
			keys = append(keys, ki)
			keyIDs = append(keyIDs, id)
		}
	}
	return keys, keyIDs
}

func (ki bootKeyInfo) canServeModel(baseProvider schemas.ModelProvider, model string) bool {
	if ki.enabled != nil && !*ki.enabled {
		return false
	}
	if !ki.models.IsAllowed(model) || ki.blacklisted.IsBlocked(model) {
		return false
	}
	if baseProvider == schemas.VLLM && ki.vllmModelName != "" {
		return ki.vllmModelName == ki.aliases.Resolve(model)
	}
	return true
}

func bootAliasFromConfig(ac *schemas.AliasConfig) (websearchbridge.BootAlias, bool) {
	ba := websearchbridge.BootAlias{
		ModelID: strings.TrimSpace(ac.ModelID),
	}
	if ac.ModelName != nil {
		ba.ModelName = strings.TrimSpace(*ac.ModelName)
	}
	if ac.ModelFamily != nil {
		ba.ModelFamily = *ac.ModelFamily
	}
	if ba.ModelID == "" && ba.ModelName == "" && ba.ModelFamily == "" {
		return websearchbridge.BootAlias{}, false
	}
	return ba, true
}

func (b *webSearchBridge) ModelCaps(ctx *schemas.BifrostContext, p schemas.ModelProvider, model string) websearchbridge.ModelCapabilities {
	base := b.BaseProvider(ctx, p)
	// Ignore ctx so a preserved fallback alias from a failed primary attempt
	// cannot alter model capabilities for the fallback target.
	canonical := schemas.ResolveCanonicalModel(nil, model)
	caps := schemas.ResolveModelCaps(base, canonical)
	return websearchbridge.ModelCapabilities{
		SupportsForcedToolChoice:  caps.SupportsForcedToolChoice,
		ToolChoiceStructSupported: caps.ToolChoiceStructSupported,
	}
}

func (b *webSearchBridge) HasPIIOutputGate() bool {
	if b == nil || b.ws == nil || b.ws.hasPIIOutputGate == nil {
		return false
	}
	return b.ws.hasPIIOutputGate()
}

func (b *webSearchBridge) HasExpectedBodySHA256(ctx *schemas.BifrostContext) bool {
	if ctx == nil {
		return false
	}
	digest, _ := ctx.Value(expectedBodySHA256Key{}).(string)
	return digest != ""
}

func (b *webSearchBridge) HasCodeModeMCPClients() bool {
	if b == nil || b.ws == nil || b.ws.srv == nil || b.ws.srv.Config == nil || b.ws.srv.Config.LiveStore == nil {
		return false
	}
	found := false
	b.ws.srv.Config.LiveStore.Collections.MCPClients.Range(func(rec *registry.MCPClient) bool {
		if !rec.Config.Disabled && rec.Config.IsCodeModeClient {
			found = true
			return false
		}
		return true
	})
	return found
}

type cacheOverrideStateKey struct{}

type cacheOverrideState struct {
	restored    atomic.Bool
	hadKey      bool
	origKey     any
	hadType     bool
	origType    any
	hadNoStore  bool
	origNoStore any
}

func (b *webSearchBridge) StampCacheIsolation(ctx *schemas.BifrostContext) {
	if ctx == nil {
		return
	}
	if prev, _ := ctx.Value(cacheOverrideStateKey{}).(*cacheOverrideState); prev != nil && !prev.restored.Load() {
		return
	}
	origKey := ctx.Value(semanticcache.CacheKey)
	origType := ctx.Value(semanticcache.CacheTypeKey)
	origNoStore := ctx.Value(semanticcache.CacheNoStoreKey)
	st := &cacheOverrideState{
		hadKey:      origKey != nil,
		origKey:     origKey,
		hadType:     origType != nil,
		origType:    origType,
		hadNoStore:  origNoStore != nil,
		origNoStore: origNoStore,
	}
	prefix, _ := origKey.(string)
	if prefix == "" {
		prefix = "o2ws"
	}
	var rnd [8]byte
	_, _ = rand.Read(rnd[:])
	ctx.SetValue(semanticcache.CacheKey, prefix+":o2ws-nocache-"+hex.EncodeToString(rnd[:]))
	ctx.SetValue(semanticcache.CacheTypeKey, semanticcache.CacheTypeDirect)
	ctx.SetValue(semanticcache.CacheNoStoreKey, true)
	ctx.SetValue(cacheOverrideStateKey{}, st)
}

func (b *webSearchBridge) RestoreCacheIsolation(ctx *schemas.BifrostContext) {
	if ctx == nil {
		return
	}
	st, _ := ctx.Value(cacheOverrideStateKey{}).(*cacheOverrideState)
	if st == nil || !st.restored.CompareAndSwap(false, true) {
		return
	}
	if st.hadKey {
		ctx.SetValue(semanticcache.CacheKey, st.origKey)
	} else {
		ctx.ClearValue(semanticcache.CacheKey)
	}
	if st.hadType {
		ctx.SetValue(semanticcache.CacheTypeKey, st.origType)
	} else {
		ctx.ClearValue(semanticcache.CacheTypeKey)
	}
	if st.hadNoStore {
		ctx.SetValue(semanticcache.CacheNoStoreKey, st.origNoStore)
	} else {
		ctx.ClearValue(semanticcache.CacheNoStoreKey)
	}
	ctx.ClearValue(cacheOverrideStateKey{})
}

func (b *webSearchBridge) IsCacheIsolated(ctx *schemas.BifrostContext) bool {
	if ctx == nil {
		return false
	}
	st, _ := ctx.Value(cacheOverrideStateKey{}).(*cacheOverrideState)
	return st != nil && !st.restored.Load()
}

func (b *webSearchBridge) MaxAgentDepth() int {
	if b == nil || b.ws == nil || b.ws.srv == nil || b.ws.srv.Config == nil {
		return 0
	}
	if cs := b.ws.srv.Config.ClientSettings(); cs != nil {
		return cs.MCPAgentDepth
	}
	return 0
}

// Discovery stores for two-phase synthetic tool injection.

type noopPerUserDiscoveryStore struct{}

var _ schemas.MCPDiscoveryStore = noopPerUserDiscoveryStore{}

func (noopPerUserDiscoveryStore) GetDiscovery(context.Context, *schemas.MCPClientConfig) *schemas.MCPDiscovery {
	return nil
}

func (noopPerUserDiscoveryStore) SetDiscovery(context.Context, *schemas.MCPClientConfig, *schemas.MCPDiscovery) error {
	return nil
}

func (noopPerUserDiscoveryStore) DeleteDiscovery(context.Context, *schemas.MCPClientConfig) error {
	return nil
}

type webSearchDiscoveryStore struct {
	ws                 *webSearchRuntime
	cfg                *lib.Config
	mu                 sync.RWMutex
	mem                map[string]*schemas.MCPDiscovery
	syntheticChatTools map[string]schemas.ChatTool
}

var _ schemas.MCPDiscoveryStore = (*webSearchDiscoveryStore)(nil)

func newWebSearchDiscoveryStore(ws *webSearchRuntime, cfg *lib.Config) *webSearchDiscoveryStore {
	tools := make(map[string]schemas.ChatTool, len(ws.syntheticTools))
	for _, spec := range ws.syntheticTools {
		ct := spec.ChatTool
		if ct.Function != nil {
			fnCopy := *ct.Function
			fnCopy.Name = mcp.BifrostMCPClientKey + "-" + spec.Name
			ct.Function = &fnCopy
		}
		_ = ct.EnsureSerialized()
		tools[spec.Name] = ct
	}
	return &webSearchDiscoveryStore{
		ws:                 ws,
		cfg:                cfg,
		mem:                make(map[string]*schemas.MCPDiscovery),
		syntheticChatTools: tools,
	}
}

func (s *webSearchDiscoveryStore) inner() schemas.MCPDiscoveryStore {
	if s.cfg != nil && s.cfg.MCPSharedDiscoveryStore != nil {
		return s.cfg.MCPSharedDiscoveryStore
	}
	return nil
}

func (s *webSearchDiscoveryStore) GetDiscovery(ctx context.Context, client *schemas.MCPClientConfig) *schemas.MCPDiscovery {
	var base *schemas.MCPDiscovery
	if in := s.inner(); in != nil {
		base = in.GetDiscovery(ctx, client)
	} else if client != nil {
		s.mu.RLock()
		base = s.mem[client.ID]
		s.mu.RUnlock()
	}
	if client == nil || client.ID != mcp.BifrostMCPClientKey {
		return base
	}
	bc, ok := ctx.(*schemas.BifrostContext)
	if !ok {
		return base
	}
	names := s.ws.host.ConsumeDiscovery(bc)
	if len(names) == 0 {
		return base
	}
	out := &schemas.MCPDiscovery{}
	if base != nil {
		*out = *base
		out.Tools = maps.Clone(base.Tools)
	}
	if out.Tools == nil {
		out.Tools = make(map[string]schemas.ChatTool, len(names))
	}
	for _, name := range names {
		if ct, exists := s.syntheticChatTools[name]; exists {
			out.Tools[mcp.BifrostMCPClientKey+"-"+name] = ct
		}
	}
	return out
}

func (s *webSearchDiscoveryStore) SetDiscovery(ctx context.Context, client *schemas.MCPClientConfig, discovery *schemas.MCPDiscovery) error {
	if client != nil && client.ID == mcp.BifrostMCPClientKey && discovery != nil && len(discovery.Tools) > 0 {
		filtered := &schemas.MCPDiscovery{}
		*filtered = *discovery
		filtered.Tools = make(map[string]schemas.ChatTool, len(discovery.Tools))
		prefix := mcp.BifrostMCPClientKey + "-"
		for k, v := range discovery.Tools {
			if raw, ok := strings.CutPrefix(k, prefix); ok && s.ws.host.IsSyntheticToolName(raw) {
				continue
			}
			filtered.Tools[k] = v
		}
		discovery = filtered
	}
	if in := s.inner(); in != nil {
		return in.SetDiscovery(ctx, client, discovery)
	}
	if client == nil {
		return nil
	}
	s.mu.Lock()
	s.mem[client.ID] = discovery
	s.mu.Unlock()
	return nil
}

func (s *webSearchDiscoveryStore) DeleteDiscovery(ctx context.Context, client *schemas.MCPClientConfig) error {
	if in := s.inner(); in != nil {
		return in.DeleteDiscovery(ctx, client)
	}
	if client == nil {
		return nil
	}
	s.mu.Lock()
	delete(s.mem, client.ID)
	s.mu.Unlock()
	return nil
}

// realtimeConnTracker tracks open public WebSocket / realtime connections using
// weak pointers + runtime.AddCleanup for TCP/TLS connections and a bounded
// non-evicting fallback map for non-TCP/TLS test connections.
type realtimeConnTracker struct {
	mu       sync.Mutex
	nextID   uint64
	tcpConns map[uint64]weak.Pointer[net.TCPConn]
	tlsConns map[uint64]weak.Pointer[tls.Conn]
	fallback map[uint64]net.Conn
}

func newRealtimeConnTracker() *realtimeConnTracker {
	return &realtimeConnTracker{
		tcpConns: make(map[uint64]weak.Pointer[net.TCPConn]),
		tlsConns: make(map[uint64]weak.Pointer[tls.Conn]),
		fallback: make(map[uint64]net.Conn),
	}
}

func (tr *realtimeConnTracker) addLocked(conn net.Conn) (uint64, bool) {
	if conn == nil {
		return 0, true
	}
	tr.nextID++
	id := tr.nextID
	switch c := conn.(type) {
	case *net.TCPConn:
		tr.tcpConns[id] = weak.Make(c)
		runtime.AddCleanup(c, func(entryID uint64) { tr.remove(entryID) }, id)
		return id, true
	case *tls.Conn:
		tr.tlsConns[id] = weak.Make(c)
		runtime.AddCleanup(c, func(entryID uint64) { tr.remove(entryID) }, id)
		return id, true
	default:
		if len(tr.fallback) >= maxFallbackTrackedConns {
			return 0, false
		}
		tr.fallback[id] = conn
		return id, true
	}
}

func (tr *realtimeConnTracker) remove(id uint64) {
	if tr == nil || id == 0 {
		return
	}
	tr.mu.Lock()
	delete(tr.tcpConns, id)
	delete(tr.tlsConns, id)
	delete(tr.fallback, id)
	tr.mu.Unlock()
}

func (tr *realtimeConnTracker) drainLocked() []net.Conn {
	total := len(tr.tcpConns) + len(tr.tlsConns) + len(tr.fallback)
	if total == 0 {
		return nil
	}
	out := make([]net.Conn, 0, total)
	for _, wp := range tr.tcpConns {
		if c := wp.Value(); c != nil {
			out = append(out, c)
		}
	}
	for _, wp := range tr.tlsConns {
		if c := wp.Value(); c != nil {
			out = append(out, c)
		}
	}
	for _, c := range tr.fallback {
		if c != nil {
			out = append(out, c)
		}
	}
	clear(tr.tcpConns)
	clear(tr.tlsConns)
	clear(tr.fallback)
	return out
}

func (g *Gateway) isWebSearchRestrictive() bool {
	return g != nil && g.webSearch != nil && g.webSearch.host != nil && g.webSearch.host.IsGatewayPolicyRestrictive()
}

func (g *Gateway) closeRealtimeConnsIfRestrictive() {
	if !g.isWebSearchRestrictive() {
		return
	}
	tr := g.webSearch.wsTracker
	tr.mu.Lock()
	conns := tr.drainLocked()
	tr.mu.Unlock()
	for _, c := range conns {
		_ = c.Close()
	}
	if len(conns) > 0 && g.log != nil {
		g.log.Info("o2router: closed active realtime and websocket connections after restrictive websearch policy reload",
			"closed_connections", len(conns))
	}
}

// withWebSearchHeaders runs on every HTTP request (even when websearch is
// disabled) to strip private X-O2Router-WebSearch* and X-O2Router-Sensitivity
// headers, capture safeguard classifier headers, enforce the WebRTC gate, and
// track open public WebSockets for synchronous live-reload teardown.
func (g *Gateway) withWebSearchHeaders(next fasthttp.RequestHandler) fasthttp.RequestHandler {
	var trusted []netip.Prefix
	if g != nil && g.opts.edgeCfg != nil && len(g.opts.edgeCfg.TrustedProxies) > 0 {
		trusted, _ = netutil.ParseClientCIDRs(g.opts.edgeCfg.TrustedProxies, true)
	}
	return func(ctx *fasthttp.RequestCtx) {
		input, errMsg := captureAndStripWebSearchHeaders(&ctx.Request.Header)
		if errMsg != "" {
			writeJSONError(ctx, fasthttp.StatusBadRequest, "invalid_websearch_header", errMsg)
			return
		}
		if g == nil || g.webSearch == nil {
			next(ctx)
			return
		}
		input.FromTrustedProxy = peerInTrustedPrefixes(ctx.RemoteAddr(), trusted)
		ctx.SetUserValue(websearchctx.EdgeInputKey{}, input)

		g.guardRealtimeAndWebSocket(ctx, next)
	}
}

var webSearchPrivateHeaders = []string{
	websearchctx.HeaderWebSearch,
	websearchctx.HeaderMode,
	websearchctx.HeaderProvider,
	websearchctx.HeaderSensitivity,
}

func captureAndStripWebSearchHeaders(h *fasthttp.RequestHeader) (websearchctx.EdgeInput, string) {
	var input websearchctx.EdgeInput
	vals := [4]*string{&input.WebSearch, &input.Mode, &input.Provider, &input.Sensitivity}
	for i, name := range webSearchPrivateHeaders {
		all := h.PeekAll(name)
		if len(all) > 1 {
			deleteWebSearchPrivateHeaders(h)
			return websearchctx.EdgeInput{}, fmt.Sprintf("multiple %s headers are not allowed", name)
		}
		if len(all) == 1 {
			*vals[i] = strings.TrimSpace(string(all[0]))
		}
	}
	deleteWebSearchPrivateHeaders(h)

	for _, name := range []string{
		websearchctx.HeaderSafeguardClassifier,
		websearchctx.HeaderSafeguardStage1Classifier,
		websearchctx.HeaderSafeguardStage2Classifier,
	} {
		for _, v := range h.PeekAll(name) {
			if s := strings.TrimSpace(string(v)); s != "" {
				input.SafeguardClassifiers = append(input.SafeguardClassifiers, s)
			}
		}
	}
	return input, ""
}

func deleteWebSearchPrivateHeaders(h *fasthttp.RequestHeader) {
	for _, name := range webSearchPrivateHeaders {
		h.Del(name)
		h.Del(bifrostExtraHeaderPref + name)
	}
}

func peerInTrustedPrefixes(addr net.Addr, prefixes []netip.Prefix) bool {
	if len(prefixes) == 0 || addr == nil {
		return false
	}
	var ip netip.Addr
	switch a := addr.(type) {
	case *net.TCPAddr:
		if a != nil {
			ip, _ = netip.AddrFromSlice(a.IP)
		}
	case *net.UDPAddr:
		if a != nil {
			ip, _ = netip.AddrFromSlice(a.IP)
		}
	default:
		host, _, err := net.SplitHostPort(addr.String())
		if err == nil {
			ip, _ = netip.ParseAddr(host)
		}
	}
	if !ip.IsValid() {
		return false
	}
	ip = ip.Unmap()
	for _, p := range prefixes {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

func (g *Gateway) guardRealtimeAndWebSocket(ctx *fasthttp.RequestCtx, next fasthttp.RequestHandler) {
	rawPath := string(ctx.Request.URI().PathOriginal())
	decoded, err := url.PathUnescape(rawPath)
	if err != nil {
		writeJSONError(ctx, fasthttp.StatusBadRequest, "invalid_path", "The request path is not valid.")
		return
	}

	method := string(ctx.Method())
	cls, grp := edge.Classify(method, decoded)
	isRT := isRealtimeOrLivePath(grp, decoded)

	if cls == edge.ClassPublic && method == fasthttp.MethodPost && isRT {
		if !g.webSearch.host.AllowWebRTCRealtime() || g.isWebSearchRestrictive() {
			writeJSONError(ctx, fasthttp.StatusForbidden, "policy_websearch_realtime_denied", "WebRTC realtime sessions are denied by web search policy.")
			return
		}
	}

	if cls != edge.ClassAdmin && (isRT || fasthttpwebsocket.FastHTTPIsWebSocketUpgrade(ctx)) {
		tr := g.webSearch.wsTracker
		tr.mu.Lock()
		if g.isWebSearchRestrictive() {
			tr.mu.Unlock()
			writeJSONError(ctx, fasthttp.StatusForbidden, "policy_websearch_realtime_denied", "Realtime and WebSocket sessions are denied under restrictive web search policy.")
			return
		}
		id, ok := tr.addLocked(ctx.Conn())
		tr.mu.Unlock()
		if !ok {
			writeJSONError(ctx, fasthttp.StatusServiceUnavailable, "realtime_tracker_full", "Too many tracked realtime connections.")
			return
		}
		next(ctx)
		if !ctx.Hijacked() {
			tr.remove(id)
		}
		return
	}

	next(ctx)
}

func isRealtimeOrLivePath(grp edge.RouteGroup, decoded string) bool {
	if grp == edge.GroupRealtime {
		return true
	}
	for seg := range strings.SplitSeq(strings.TrimPrefix(decoded, "/"), "/") {
		if seg == "realtime" || seg == "live" {
			return true
		}
	}
	return false
}
