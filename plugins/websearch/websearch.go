package websearch

import (
	"context"
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	bifrost "github.com/maximhq/bifrost/core"
	"github.com/maximhq/bifrost/core/schemas"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"

	"github.com/ahmedabdou14/o2router/internal/compactapi"
	"github.com/ahmedabdou14/o2router/internal/identity"
	"github.com/ahmedabdou14/o2router/internal/livepolicy"
	"github.com/ahmedabdou14/o2router/internal/settle"
	"github.com/ahmedabdou14/o2router/internal/websearchbridge"
	"github.com/ahmedabdou14/o2router/internal/websearchctx"
	"github.com/ahmedabdou14/o2router/plugin"
)

// Bridge connects plugins/websearch to gateway-owned services without violating
// package import boundaries.
type Bridge = websearchbridge.Bridge

type (
	requestStateKey    struct{}
	attemptDecisionKey struct{}
	attemptOutcomeKey  struct{}
	nativeFilterKey    struct{}
)

const (
	outcomeModeGateway      = "gateway"
	outcomeModeNative       = "native"
	outcomeModeExtraPending = "extra_pending"
	outcomeModeStripped     = "stripped"
	outcomeModeDenied       = "denied"
)

type attemptOutcomeState struct {
	mode        string
	otelEmitted bool
}

type nativeDomainFilter struct {
	allowedDomains []string
	allowedDenyAll bool
	blockedDomains []string
}

type requestState struct {
	edge      websearchctx.EdgeInput
	wire      wireProtocol
	usesCount atomic.Int32

	mu       sync.Mutex
	mode     string
	provider string
	tool     string
}

func (s *requestState) setOutcome(mode, provider, tool string) {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.mode = mode
	s.provider = provider
	s.tool = tool
	s.mu.Unlock()
}

func (s *requestState) outcome() (mode, provider, tool string) {
	if s == nil {
		return "", "", ""
	}
	s.mu.Lock()
	mode, provider, tool = s.mode, s.provider, s.tool
	s.mu.Unlock()
	return mode, provider, tool
}

// attemptDecision is a passive per-attempt authorization token pinned directly
// on the inference BifrostContext. It registers zero context.AfterFunc callbacks.
type attemptDecision struct {
	fallbackIdx       int
	active            atomic.Bool
	committed         atomic.Bool
	rootCanceled      func() bool // nil when BifrostIsAsyncRequest == true
	syntheticRowCount int

	authorizedTools   map[string]SyntheticToolSpec
	authorizedNames   []string
	pinnedPolicy      EffectivePolicy
	clientOpts        clientSearchOptions
	actualProvider    string
	baseProvider      string
	useGateway        bool
	useNative         bool
	hasHostedWebFetch atomic.Bool
	jwtSensitivity    string
	edgeInput         websearchctx.EdgeInput
	overrideChain     []string
	fallbackUses      atomic.Int32

	mu                   sync.Mutex
	epochSeen            bool
	lastRetryCount       int
	remainingLookups     int
	searchCalls          []executedSearchCall
	resultCatalog        map[string]SearchResult
	streamText           map[int]*strings.Builder
	streamTextCapped     map[int]bool
	emittedStreamChoices map[int]bool
	lastScanText         string
	lastScanCites        []groundedCitation
}

func (d *attemptDecision) recordSearchCall(callID, query, status string, results []SearchResult) {
	if d == nil {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	d.searchCalls = append(d.searchCalls, executedSearchCall{
		callID:  callID,
		query:   query,
		status:  status,
		results: slices.Clone(results),
	})
	d.lastScanText = ""
	d.lastScanCites = nil
	if len(results) == 0 {
		return
	}
	if d.resultCatalog == nil {
		d.resultCatalog = make(map[string]SearchResult, len(results)*2)
	}
	for _, r := range results {
		if r.URL == "" {
			continue
		}
		if _, exists := d.resultCatalog[r.URL]; !exists {
			d.resultCatalog[r.URL] = r
		}
		if canon := canonicalCitationURL(r.URL); canon != "" {
			if _, exists := d.resultCatalog[canon]; !exists {
				d.resultCatalog[canon] = r
			}
		}
	}
}

func (d *attemptDecision) extractGroundedCitationsCached(text string, catalog map[string]SearchResult) []groundedCitation {
	if text == "" || len(catalog) == 0 {
		return nil
	}
	if d == nil {
		return extractGroundedCitations(text, catalog)
	}
	d.mu.Lock()
	if d.lastScanText == text && d.lastScanCites != nil {
		cites := d.lastScanCites
		d.mu.Unlock()
		return cites
	}
	d.mu.Unlock()

	cites := extractGroundedCitations(text, catalog)
	if cites == nil {
		cites = []groundedCitation{}
	}
	d.mu.Lock()
	d.lastScanText = text
	d.lastScanCites = cites
	d.mu.Unlock()
	return cites
}

func (d *attemptDecision) snapshotSearchExecution() ([]executedSearchCall, map[string]SearchResult) {
	if d == nil {
		return nil, nil
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if len(d.searchCalls) == 0 {
		return nil, nil
	}
	calls := make([]executedSearchCall, len(d.searchCalls))
	for i, c := range d.searchCalls {
		c.results = slices.Clone(c.results)
		calls[i] = c
	}
	var catalog map[string]SearchResult
	if len(d.resultCatalog) > 0 {
		catalog = make(map[string]SearchResult, len(d.resultCatalog))
		maps.Copy(catalog, d.resultCatalog)
	}
	return calls, catalog
}

func (d *attemptDecision) appendStreamText(choiceIdx int, delta string) {
	if d == nil || delta == "" {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.streamTextCapped[choiceIdx] {
		return
	}
	if d.streamText == nil {
		d.streamText = map[int]*strings.Builder{}
	}
	b := d.streamText[choiceIdx]
	if b == nil {
		b = &strings.Builder{}
		d.streamText[choiceIdx] = b
	}
	rem := maxStreamCitationBytes - b.Len()
	if rem <= 0 {
		if d.streamTextCapped == nil {
			d.streamTextCapped = map[int]bool{}
		}
		d.streamTextCapped[choiceIdx] = true
		return
	}
	if len(delta) > rem {
		delta = truncateUTF8(delta, rem)
		if d.streamTextCapped == nil {
			d.streamTextCapped = map[int]bool{}
		}
		d.streamTextCapped[choiceIdx] = true
	}
	_, _ = b.WriteString(delta)
}

func (d *attemptDecision) streamTextFor(choiceIdx int) string {
	if d == nil {
		return ""
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if b := d.streamText[choiceIdx]; b != nil {
		return b.String()
	}
	return ""
}

func (d *attemptDecision) markStreamChoiceEmitted(choiceIdx int) bool {
	if d == nil {
		return false
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.emittedStreamChoices[choiceIdx] {
		return false
	}
	if d.emittedStreamChoices == nil {
		d.emittedStreamChoices = map[int]bool{}
	}
	d.emittedStreamChoices[choiceIdx] = true
	return true
}

func (d *attemptDecision) deactivate() {
	if d == nil {
		return
	}
	d.active.Store(false)
	d.committed.Store(true)
}

func (d *attemptDecision) isExecutable(ctx *schemas.BifrostContext) bool {
	if d == nil || !d.active.Load() || ctx == nil {
		return false
	}
	if d.fallbackIdx != currentFallbackIdx(ctx) {
		return false
	}
	if ctx.Err() != nil {
		return false
	}
	if d.rootCanceled != nil && d.rootCanceled() {
		return false
	}
	return true
}

func (d *attemptDecision) consumeDiscovery(ctx *schemas.BifrostContext) bool {
	if !d.isExecutable(ctx) || d.committed.Load() {
		return false
	}
	if lc := settle.LifecycleFromContext(ctx); lc != nil && lc.StreamHandedOff() {
		return false
	}
	retryCount, hasRetries := ctx.Value(schemas.BifrostContextKeyNumberOfRetries).(int)
	if !hasRetries {
		return false
	}

	d.mu.Lock()
	defer d.mu.Unlock()
	if !d.epochSeen {
		if retryCount != 0 {
			return false
		}
		d.epochSeen = true
		d.lastRetryCount = 0
		d.remainingLookups = d.syntheticRowCount
	} else if retryCount > d.lastRetryCount {
		d.lastRetryCount = retryCount
		d.remainingLookups = d.syntheticRowCount
	}
	if d.remainingLookups <= 0 {
		return false
	}
	d.remainingLookups--
	return true
}

func currentFallbackIdx(ctx *schemas.BifrostContext) int {
	if ctx == nil {
		return 0
	}
	v, _ := ctx.Value(schemas.BifrostContextKeyFallbackIndex).(int)
	return v
}

type websearchMetrics struct {
	requestsTotal         metric.Int64Counter
	backendCallsTotal     metric.Int64Counter
	backendLatency        metric.Float64Histogram
	backendAbandonedTotal metric.Int64Counter
	inFlight              metric.Int64UpDownCounter
}

var failClosedPolicy = &CompiledPolicy{
	mode:               ModeDeny,
	onDenied:           OnDeniedReject,
	gatewayRestrictive: true,
}

// Plugin implements first-class web search governance, provider-native
// normalization, and gateway-managed search execution.
type Plugin struct {
	cfg            Config
	initialPolicy  *CompiledPolicy
	knownProviders map[string]bool
	backends       map[string]registeredBackend
	cooldowns      *backendCooldowns
	chainExec      Backend
	now            func() time.Time
	toolSpecs      []SyntheticToolSpec
	extraToolSpecs []SyntheticToolSpec
	toolByName     map[string]SyntheticToolSpec
	searchSem      chan struct{}
	logger         *slog.Logger
	metrics        websearchMetrics

	bridgeMu sync.RWMutex
	bridge   Bridge

	requestsCount  atomic.Int64
	deniedCount    atomic.Int64
	gatewayCount   atomic.Int64
	nativeCount    atomic.Int64
	strippedCount  atomic.Int64
	abandonedCount atomic.Int64
	inFlightCount  atomic.Int64
}

var (
	_ schemas.BasePlugin          = (*Plugin)(nil)
	_ schemas.HTTPTransportPlugin = (*Plugin)(nil)
	_ schemas.LLMPlugin           = (*Plugin)(nil)
	_ schemas.MCPPlugin           = (*Plugin)(nil)
	_ plugin.PolicyCompiler       = (*Plugin)(nil)
	_ websearchbridge.Host        = (*Plugin)(nil)
)

// Factory returns the plugin.Factory registering websearch at PreBuiltin (-190).
func Factory(opts ...Option) plugin.Factory {
	return plugin.Factory{
		Name:      SectionName,
		Placement: schemas.PluginPlacementPreBuiltin,
		Order:     -190,
		New: func(_ context.Context, raw any, deps plugin.Deps) (schemas.BasePlugin, error) {
			var cfg Config
			if err := deps.DecodeSection(raw, &cfg); err != nil {
				return nil, fmt.Errorf("websearch config: %w", err)
			}
			p, err := New(cfg, deps, opts...)
			if err != nil {
				return nil, err
			}
			deps.Status.Register(SectionName, func() any { return p.Status() })
			return p, nil
		},
	}
}

// New validates cfg and constructs a websearch Plugin.
func New(cfg Config, deps plugin.Deps, opts ...Option) (*Plugin, error) {
	applyConfigDefaults(&cfg)
	var fopts factoryOptions
	for _, opt := range opts {
		if opt != nil {
			opt(&fopts)
		}
	}

	nowFn := fopts.now
	if nowFn == nil {
		nowFn = time.Now
	}

	backends, err := buildRegisteredBackends(cfg.SearchProviders, deps, fopts, nowFn)
	if err != nil {
		return nil, err
	}
	knownProviders := make(map[string]bool, len(backends))
	for name := range backends {
		knownProviders[name] = true
	}

	toolSpecs, err := validateExtraTools(cfg.Tools, knownProviders)
	if err != nil {
		return nil, err
	}
	toolByName := make(map[string]SyntheticToolSpec, len(toolSpecs))
	for _, s := range toolSpecs {
		toolByName[s.Name] = s
	}

	compiled, err := compilePolicy(cfg.PolicyConfig, knownProviders)
	if err != nil {
		return nil, err
	}

	logger := deps.Logger
	if logger == nil {
		logger = slog.Default()
	}

	cooldowns := newBackendCooldowns(nowFn)
	chainExec := applyMiddlewares(&chainDispatcher{cooldowns: cooldowns, now: nowFn}, fopts.chainMWs)

	p := &Plugin{
		cfg:            cfg,
		initialPolicy:  compiled,
		knownProviders: knownProviders,
		backends:       backends,
		cooldowns:      cooldowns,
		chainExec:      chainExec,
		now:            nowFn,
		toolSpecs:      toolSpecs,
		extraToolSpecs: toolSpecs[1:],
		toolByName:     toolByName,
		searchSem:      make(chan struct{}, cfg.MaxConcurrentSearches),
		logger:         logger,
	}
	p.initMetrics(deps.Meter)
	return p, nil
}

func (p *Plugin) initMetrics(m metric.Meter) {
	if m == nil {
		return
	}
	p.metrics.requestsTotal, _ = m.Int64Counter("o2router.websearch.requests", metric.WithUnit("{request}"))
	p.metrics.backendCallsTotal, _ = m.Int64Counter("o2router.websearch.backend.calls", metric.WithUnit("{call}"))
	p.metrics.backendLatency, _ = m.Float64Histogram("o2router.websearch.backend.latency", metric.WithUnit("s"))
	p.metrics.backendAbandonedTotal, _ = m.Int64Counter("o2router.websearch.backend.abandoned", metric.WithUnit("{call}"))
	p.metrics.inFlight, _ = m.Int64UpDownCounter("o2router.websearch.in_flight", metric.WithUnit("{call}"))
}

func (p *Plugin) recordInFlight(delta int64) {
	p.inFlightCount.Add(delta)
	if p.metrics.inFlight != nil {
		p.metrics.inFlight.Add(context.Background(), delta)
	}
}

// SetBridge wires gateway-owned services into the plugin after construction.
func (p *Plugin) SetBridge(b Bridge) {
	p.bridgeMu.Lock()
	p.bridge = b
	p.bridgeMu.Unlock()
	if b != nil {
		if maxDepth := b.MaxAgentDepth(); maxDepth > 0 && p.cfg.GatewayMaxUses > maxDepth {
			p.logger.Warn("websearch gateway_max_uses exceeds Bifrost MaxAgentDepth",
				"gateway_max_uses", p.cfg.GatewayMaxUses,
				"max_agent_depth", maxDepth)
		}
	}
}

func (p *Plugin) getBridge() Bridge {
	p.bridgeMu.RLock()
	b := p.bridge
	p.bridgeMu.RUnlock()
	return b
}

func (p *Plugin) GetName() string { return PluginName }
func (p *Plugin) Cleanup() error  { return nil }

// AllowWebRTCRealtime reports whether opt-in WebRTC session creation is enabled.
func (p *Plugin) AllowWebRTCRealtime() bool { return p.cfg.AllowWebRTCRealtime }

// RequiresGatewayExecution reports whether the configured policy or extra tools
// require gateway-managed search execution (requiring ConfigStore in Bifrost).
func (p *Plugin) RequiresGatewayExecution() bool {
	return len(p.extraToolSpecs) > 0 || p.initialPolicy.allowsGatewayExecution
}

// SyntheticTools returns the gateway-bridge descriptors and JSON schemas for
// all registered synthetic tools.
func (p *Plugin) SyntheticTools() []websearchbridge.SyntheticTool {
	out := make([]websearchbridge.SyntheticTool, 0, len(p.toolSpecs))
	for _, spec := range p.toolSpecs {
		out = append(out, websearchbridge.SyntheticTool{
			Name:        spec.Name,
			Description: spec.Description,
			ChatTool:    buildSyntheticChatTool(spec),
		})
	}
	return out
}

const (
	jsonFieldType        = "type"
	jsonFieldDescription = "description"
	jsonTypeString       = "string"
)

func buildSyntheticChatTool(spec SyntheticToolSpec) schemas.ChatTool {
	props := schemas.NewOrderedMapFromPairs(
		schemas.KV("query", map[string]any{
			jsonFieldType:        jsonTypeString,
			jsonFieldDescription: "Search query string.",
		}),
		schemas.KV("max_results", map[string]any{
			jsonFieldType:        "integer",
			jsonFieldDescription: "Maximum number of search results to return.",
		}),
		schemas.KV("domains", map[string]any{
			jsonFieldType:        "array",
			jsonFieldDescription: "Optional list of domains to restrict search results to.",
			"items":              map[string]any{jsonFieldType: jsonTypeString},
		}),
		schemas.KV("time_range", map[string]any{
			jsonFieldType:        jsonTypeString,
			jsonFieldDescription: "Optional recency filter.",
			"enum":               []string{timeRangeDay, timeRangeWeek, timeRangeMonth, timeRangeYear},
		}),
		schemas.KV("country", map[string]any{
			jsonFieldType:        jsonTypeString,
			jsonFieldDescription: "Optional ISO-3166-1 alpha-2 country code.",
		}),
	)
	return schemas.ChatTool{
		Type: schemas.ChatToolTypeFunction,
		Function: &schemas.ChatToolFunction{
			Name:        spec.Name,
			Description: new(spec.Description),
			Parameters: &schemas.ToolFunctionParameters{
				Type:       "object",
				Properties: props,
				Required:   []string{"query"},
			},
		},
	}
}

// IsSyntheticToolName reports whether name is one of this plugin's synthetic tools.
func (p *Plugin) IsSyntheticToolName(name string) bool {
	_, ok := p.toolByName[name]
	return ok
}

// IsReservedToolName reports whether name collides with any reserved websearch tool name.
func (p *Plugin) IsReservedToolName(name string) bool {
	return buildReservedToolNames(p.toolSpecs, p.hasCodeModeMCPClients())[name]
}

// IsGatewayPolicyRestrictive reports whether the active policy is restrictive on
// global scope, any llm_provider_modes entry, or any scoped rule.
func (p *Plugin) IsGatewayPolicyRestrictive() bool {
	return p.currentPolicyStrict().gatewayRestrictive
}

// AllowsGatewayExecutionAnyPolicy reports whether any active policy rule or
// provider override permits gateway-managed search execution.
func (p *Plugin) AllowsGatewayExecutionAnyPolicy(ctx *schemas.BifrostContext) bool {
	if len(p.extraToolSpecs) > 0 {
		return true
	}
	return p.policyForContext(ctx).allowsGatewayExecution
}

// ConsumeDiscovery returns the authorized synthetic tool names for ctx during
// Bifrost's post-PreLLMHook injected tool discovery window.
func (p *Plugin) ConsumeDiscovery(ctx *schemas.BifrostContext) []string {
	d := decisionFromContext(ctx)
	if d == nil || !d.consumeDiscovery(ctx) {
		return nil
	}
	return slices.Clone(d.authorizedNames)
}

// Status returns a secret-free runtime summary for /api/o2router/status.
func (p *Plugin) Status() map[string]any {
	return p.PolicyStatus(nil)
}

// PolicyStatus renders status pinned to snap when non-nil.
func (p *Plugin) PolicyStatus(snap *livepolicy.Snapshot) map[string]any {
	var cp *CompiledPolicy
	if snap != nil {
		if cp = compiledPolicyFromSnapshot(snap); cp == nil {
			cp = failClosedPolicy
		}
	} else {
		cp = p.currentPolicyStrict()
	}
	cooldowns := p.cooldowns.activeCooldowns()
	providers := make([]map[string]any, 0, len(p.backends))
	names := make([]string, 0, len(p.backends))
	for name := range p.backends {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		b := p.backends[name]
		entry := map[string]any{
			"name":        b.name,
			jsonFieldType: b.typ,
			"vpc_safe":    b.vpcSafe,
		}
		if until, ok := cooldowns[name]; ok {
			entry["cooldown_until"] = until.UTC().Format(time.RFC3339)
		}
		providers = append(providers, entry)
	}
	tools := make([]string, 0, len(p.toolSpecs))
	for _, s := range p.toolSpecs {
		tools = append(tools, s.Name)
	}
	return map[string]any{
		"enabled":                 true,
		"mode":                    cp.mode,
		"airgap_mode":             cp.airgapMode,
		"vpc_only":                cp.vpcOnly,
		"allow_webrtc_realtime":   p.cfg.AllowWebRTCRealtime,
		"per_call_timeout":        p.cfg.PerCallTimeout.String(),
		"max_concurrent_searches": p.cfg.MaxConcurrentSearches,
		"in_flight":               p.inFlightCount.Load(),
		"providers":               providers,
		"tools":                   tools,
		"requests_total":          p.requestsCount.Load(),
		"denied_total":            p.deniedCount.Load(),
		"gateway_total":           p.gatewayCount.Load(),
		"native_total":            p.nativeCount.Load(),
		"stripped_total":          p.strippedCount.Load(),
		"abandoned_total":         p.abandonedCount.Load(),
	}
}

func (p *Plugin) currentPolicyStrict() *CompiledPolicy {
	b := p.getBridge()
	if b == nil {
		return p.initialPolicy
	}
	snap := b.CurrentPolicySnapshot()
	if snap == nil {
		return p.initialPolicy
	}
	if cp := compiledPolicyFromSnapshot(snap); cp != nil {
		return cp
	}
	return failClosedPolicy
}

func (p *Plugin) policyForContext(ctx *schemas.BifrostContext) *CompiledPolicy {
	if ctx != nil {
		if snap := livepolicy.From(ctx); snap != nil {
			if cp := compiledPolicyFromSnapshot(snap); cp != nil {
				return cp
			}
			return failClosedPolicy
		}
	}
	return p.currentPolicyStrict()
}

func compiledPolicyFromSnapshot(snap *livepolicy.Snapshot) *CompiledPolicy {
	if snap == nil {
		return nil
	}
	raw, ok := snap.Lookup(livepolicy.SectionKey(SectionName))
	if !ok {
		return nil
	}
	cp, _ := raw.(*CompiledPolicy)
	return cp
}

func (p *Plugin) baseProvider(ctx *schemas.BifrostContext, prov schemas.ModelProvider) schemas.ModelProvider {
	if b := p.getBridge(); b != nil {
		if bp := b.BaseProvider(ctx, prov); bp != "" {
			return bp
		}
	}
	return schemas.ResolveBaseProvider(ctx, prov)
}

func (p *Plugin) bootAliases(ctx *schemas.BifrostContext, prov schemas.ModelProvider, model string) []websearchbridge.BootAlias {
	if b := p.getBridge(); b != nil {
		return b.BootAliases(ctx, prov, model)
	}
	return nil
}

func (p *Plugin) pinReviewedBootAliases(ctx *schemas.BifrostContext, req *schemas.BifrostRequest, prov schemas.ModelProvider, model string) []websearchbridge.BootAlias {
	b := p.getBridge()
	if b == nil {
		return nil
	}
	if shouldPinReviewedKeys(req, model) {
		return b.PinReviewedBootAliases(ctx, prov, model)
	}
	return b.BootAliases(ctx, prov, model)
}

func (p *Plugin) restoreReviewedBootKeys(ctx *schemas.BifrostContext) {
	if b := p.getBridge(); b != nil {
		b.RestoreReviewedBootKeys(ctx)
	}
}

func shouldPinReviewedKeys(req *schemas.BifrostRequest, model string) bool {
	if req == nil || strings.TrimSpace(model) == "" || req.ListModelsRequest != nil {
		return false
	}
	switch req.RequestType {
	case schemas.ListModelsRequest,
		schemas.CountTokensRequest,
		schemas.ResponsesRetrieveRequest,
		schemas.ResponsesRetrieveStreamRequest,
		schemas.ResponsesDeleteRequest,
		schemas.ResponsesCancelRequest,
		schemas.ResponsesInputItemsRequest:
		return false
	default:
		return true
	}
}

func (p *Plugin) modelCaps(ctx *schemas.BifrostContext, prov schemas.ModelProvider, model string) ModelCapabilities {
	if b := p.getBridge(); b != nil {
		return b.ModelCaps(ctx, prov, model)
	}
	return ModelCapabilities{}
}

func (p *Plugin) hasPIIOutputGate() bool {
	if b := p.getBridge(); b != nil {
		return b.HasPIIOutputGate()
	}
	return false
}

func (p *Plugin) hasExpectedBodySHA256(ctx *schemas.BifrostContext) bool {
	if b := p.getBridge(); b != nil {
		return b.HasExpectedBodySHA256(ctx)
	}
	return false
}

func (p *Plugin) hasCodeModeMCPClients() bool {
	if b := p.getBridge(); b != nil {
		return b.HasCodeModeMCPClients()
	}
	return false
}

func (p *Plugin) stampCacheIsolation(ctx *schemas.BifrostContext) {
	if b := p.getBridge(); b != nil {
		b.StampCacheIsolation(ctx)
	}
}

func (p *Plugin) restoreCacheIsolation(ctx *schemas.BifrostContext) {
	if b := p.getBridge(); b != nil {
		b.RestoreCacheIsolation(ctx)
	}
}

func (p *Plugin) isCacheIsolated(ctx *schemas.BifrostContext) bool {
	if b := p.getBridge(); b != nil {
		return b.IsCacheIsolated(ctx)
	}
	return false
}

// HTTPTransportPreAuthHook is a no-op; edge middleware captures headers before Bifrost auth.
func (p *Plugin) HTTPTransportPreAuthHook(_ *schemas.BifrostContext, _ *schemas.HTTPRequest) (*schemas.HTTPResponse, error) {
	return nil, nil
}

// HTTPTransportPreHook allocates one shared parent-context requestState for HTTP requests.
func (p *Plugin) HTTPTransportPreHook(ctx *schemas.BifrostContext, req *schemas.HTTPRequest) (*schemas.HTTPResponse, error) {
	if ctx == nil {
		return nil, nil
	}
	var wire wireProtocol
	if req != nil {
		wire = detectWireProtocol(req.Path)
	}
	// Bifrost hides pooled fasthttp.RequestCtx values behind BifrostContext.Value during
	// transport hooks; read through GetParentCtxWithUserValues just like gateway/policy_pin.go.
	state := &requestState{
		edge: websearchctx.EdgeInputFrom(ctx.Root().GetParentCtxWithUserValues()),
		wire: wire,
	}
	ctx.SetValue(requestStateKey{}, state)
	return nil, nil
}

// HTTPTransportPostHook deactivates any synchronous decision and restores cache overrides.
func (p *Plugin) HTTPTransportPostHook(ctx *schemas.BifrostContext, _ *schemas.HTTPRequest, _ *schemas.HTTPResponse) error {
	if ctx == nil {
		return nil
	}
	if isAsync, _ := ctx.Value(schemas.BifrostIsAsyncRequest).(bool); isAsync {
		return nil
	}
	deactivateDecision(ctx)
	p.restoreCacheIsolation(ctx)
	return nil
}

// HTTPTransportResponseHeadersHook stamps low-cardinality search outcome headers.
func (p *Plugin) HTTPTransportResponseHeadersHook(ctx *schemas.BifrostContext, _ *schemas.HTTPRequest, resp *schemas.HTTPResponseMetadata) error {
	if ctx == nil || resp == nil {
		return nil
	}
	state, _ := ctx.Value(requestStateKey{}).(*requestState)
	mode, provider, tool := state.outcome()
	if mode != "" {
		resp.SetHeader(websearchctx.HeaderMode, mode)
	}
	if provider != "" {
		resp.SetHeader(websearchctx.HeaderProvider, provider)
	}
	if tool != "" {
		resp.SetHeader(websearchctx.HeaderTool, tool)
	}
	return nil
}

// HTTPTransportStreamChunkHook passes chunks through unchanged.
func (p *Plugin) HTTPTransportStreamChunkHook(_ *schemas.BifrostContext, _ *schemas.HTTPRequest, chunk *schemas.BifrostStreamChunk) (*schemas.BifrostStreamChunk, error) {
	return chunk, nil
}

// PreRequestHook resets per-request decision, prompt, cache-override, shadow, and tracker state.
func (p *Plugin) PreRequestHook(ctx *schemas.BifrostContext, _ *schemas.BifrostRequest) error {
	if ctx == nil {
		return nil
	}
	deactivateDecision(ctx)
	ctx.ClearValue(nativeFilterKey{})
	websearchctx.SetRetryRestore(ctx, nil)
	websearchctx.ResetShadowSuppressed(ctx)
	clearSelectedPromptKeys(ctx)
	p.restoreCacheIsolation(ctx)
	websearchctx.ResetTracker(ctx)
	return nil
}

func clearSelectedPromptKeys(ctx *schemas.BifrostContext) {
	ctx.ClearValue(schemas.BifrostContextKeySelectedPromptID)
	ctx.ClearValue(schemas.BifrostContextKeySelectedPromptName)
	ctx.ClearValue(schemas.BifrostContextKeySelectedPromptVersion)
}

func deactivateDecision(ctx *schemas.BifrostContext) {
	if d := decisionFromContext(ctx); d != nil {
		d.deactivate()
	}
	if ctx != nil {
		ctx.ClearValue(attemptDecisionKey{})
	}
}

func decisionFromContext(ctx *schemas.BifrostContext) *attemptDecision {
	if ctx == nil {
		return nil
	}
	d, _ := ctx.Value(attemptDecisionKey{}).(*attemptDecision)
	return d
}

type attemptPlan struct {
	provider     schemas.ModelProvider
	baseProvider schemas.ModelProvider
	model        string
	aliases      []websearchbridge.BootAlias
	eff          EffectivePolicy
	fetchEff     EffectivePolicy
	edge         websearchctx.EdgeInput
	jwtSens      string
	rep          surfaceReport
	clientOpts   clientSearchOptions
}

// PreLLMHook evaluates search policy, enforces fail-closed surface guards, and
// rewrites/normalizes/authorizes native or gateway-managed search.
func (p *Plugin) PreLLMHook(ctx *schemas.BifrostContext, req *schemas.BifrostRequest) (*schemas.BifrostRequest, *schemas.LLMPluginShortCircuit, error) {
	if ctx == nil || req == nil || req.ListModelsRequest != nil {
		return req, nil, nil
	}
	p.prepareAttemptState(ctx)

	if req.CountTokensRequest != nil || req.RequestType == schemas.CountTokensRequest {
		return req, nil, nil
	}

	cp := p.policyForContext(ctx)
	provider, model, _ := req.GetRequestFields()
	baseProvider := p.baseProvider(ctx, provider)
	eff, edge, jwtSens := p.resolveEffectivePolicy(ctx, cp, provider, baseProvider)

	if sc := p.checkPreScanGates(ctx, req, eff, edge, jwtSens); sc != nil {
		return req, sc, nil
	}

	aliases := p.bootAliases(ctx, provider, model)
	rep := scanRequestSurface(ctx, req, scanOptions{
		eff:           eff,
		baseProvider:  baseProvider,
		restrictive:   eff.IsRestrictive(),
		isNova2Target: isNova2BedrockTarget(baseProvider, model, aliases),
		reservedNames: buildReservedToolNames(p.toolSpecs, p.hasCodeModeMCPClients()),
		aliases:       aliases,
		model:         model,
	})
	if rep.denied() {
		return req, p.denyShortCircuit(rep.denyStatus, rep.denyCode, rep.denyMsg), nil
	}
	if eff.IdentityUnresolved && (rep.hasSearchSurface || rep.hasHostedFetchOrX() || len(p.extraToolSpecs) > 0) {
		return req, p.denyShortCircuit(http.StatusForbidden, "policy_websearch_identity_required",
			"Caller identity is required when scoped websearch rules are configured."), nil
	}

	plan := attemptPlan{
		provider:     provider,
		baseProvider: baseProvider,
		model:        model,
		aliases:      aliases,
		eff:          eff,
		fetchEff:     eff,
		edge:         edge,
		jwtSens:      jwtSens,
		rep:          rep,
	}

	if req.SafeguardStage() != 0 || compactapi.IsSummaryCall(ctx) {
		return p.handleSummaryOrSafeguard(ctx, req, plan)
	}

	return p.dispatchSearchBranch(ctx, req, plan)
}

func (p *Plugin) prepareAttemptState(ctx *schemas.BifrostContext) {
	if websearchctx.Tracker(ctx) == nil {
		websearchctx.ResetTracker(ctx)
	}
	deactivateDecision(ctx)
	ctx.ClearValue(attemptOutcomeKey{})
	ctx.ClearValue(nativeFilterKey{})
	websearchctx.SetRetryRestore(ctx, nil)
	websearchctx.ResetShadowSuppressed(ctx)
	clearSelectedPromptKeys(ctx)
	p.restoreCacheIsolation(ctx)
	p.restoreReviewedBootKeys(ctx)
	if state, _ := ctx.Value(requestStateKey{}).(*requestState); state != nil {
		state.setOutcome("", "", "")
	}
	if lc := settle.LifecycleFromContext(ctx); lc != nil {
		lc.RegisterCleanup(func() {
			deactivateDecision(ctx)
			ctx.ClearValue(attemptOutcomeKey{})
			ctx.ClearValue(nativeFilterKey{})
			websearchctx.SetRetryRestore(ctx, nil)
			websearchctx.ResetShadowSuppressed(ctx)
			p.restoreCacheIsolation(ctx)
			p.restoreReviewedBootKeys(ctx)
		})
	}
}

func resolvePolicyTarget(cp *CompiledPolicy, actualProvider, baseProvider string) string {
	if cp != nil {
		if _, ok := cp.llmProviderModes[strings.ToLower(strings.TrimSpace(actualProvider))]; ok {
			return actualProvider
		}
	}
	return baseProvider
}

func (p *Plugin) resolveEffectivePolicy(
	ctx *schemas.BifrostContext,
	cp *CompiledPolicy,
	provider, baseProvider schemas.ModelProvider,
) (EffectivePolicy, websearchctx.EdgeInput, string) {
	target := resolvePolicyTarget(cp, string(provider), string(baseProvider))
	eff := cp.Evaluate(identity.Resolved(ctx), target)
	edge := edgeInputForContext(ctx)
	jwtSens, _ := websearchctx.JWTSensitivity(ctx)
	return eff, edge, jwtSens
}

func edgeInputForContext(ctx *schemas.BifrostContext) websearchctx.EdgeInput {
	if state, _ := ctx.Value(requestStateKey{}).(*requestState); state != nil {
		return state.edge
	}
	return websearchctx.EdgeInputFrom(ctx)
}

func (p *Plugin) checkPreScanGates(
	ctx *schemas.BifrostContext,
	req *schemas.BifrostRequest,
	eff EffectivePolicy,
	edge websearchctx.EdgeInput,
	jwtSens string,
) *schemas.LLMPluginShortCircuit {
	if eff.IdentityUnresolved && eff.HasAnyRestrictiveRule {
		return p.denyShortCircuit(http.StatusForbidden, "policy_websearch_identity_required",
			"Caller identity is required under restrictive scoped websearch rules.")
	}
	if _, unknownLabel := CheckSensitivity(eff, jwtSens, edge); unknownLabel {
		return p.denyShortCircuit(http.StatusForbidden, "policy_websearch_sensitivity_denied",
			"Unrecognized sensitivity label.")
	}
	if eff.IsRestrictive() && isRealtimeRequestType(req.RequestType) {
		return p.denyShortCircuit(http.StatusForbidden, "policy_websearch_realtime_denied",
			"Realtime and WebSocket requests are denied under restrictive websearch policy.")
	}
	if req.SafeguardStage() == 0 && (eff.IsRestrictive() || eff.SearchDenied()) {
		if sc := p.checkSafeguardClassifierHeaders(ctx, eff, edge); sc != nil {
			return sc
		}
	}
	return nil
}

func (p *Plugin) checkSafeguardClassifierHeaders(ctx *schemas.BifrostContext, eff EffectivePolicy, edge websearchctx.EdgeInput) *schemas.LLMPluginShortCircuit {
	for _, raw := range edge.SafeguardClassifiers {
		prov, mod := schemas.ParseModelString(strings.TrimSpace(raw), "")
		if isImplicitSearchModel(raw, eff.AdditionalImplicit) || isImplicitSearchModel(mod, eff.AdditionalImplicit) {
			return p.denyShortCircuit(http.StatusForbidden, "policy_websearch_denied",
				"Safeguard classifier cannot target an implicit web search model under restrictive policy.")
		}
		for _, alias := range p.bootAliases(ctx, prov, mod) {
			if (alias.ModelID != "" && isImplicitSearchModel(alias.ModelID, eff.AdditionalImplicit)) ||
				(alias.ModelName != "" && isImplicitSearchModel(alias.ModelName, eff.AdditionalImplicit)) {
				return p.denyShortCircuit(http.StatusForbidden, "policy_websearch_denied",
					"Safeguard classifier alias cannot target an implicit web search model under restrictive policy.")
			}
		}
	}
	return nil
}

func hasUnsuppressibleNativeSearch(plan attemptPlan, isResponses bool) bool {
	if !plan.rep.hasSearchSurface {
		return false
	}
	if plan.rep.hasNativeToolSearch {
		return true
	}
	return plan.rep.hasImplicitModelSearch && !plan.rep.hasColonOnline &&
		!canSuppressImplicitSearch(plan.baseProvider, isResponses, plan.model, plan.aliases)
}

func (p *Plugin) handleSummaryOrSafeguard(
	ctx *schemas.BifrostContext,
	req *schemas.BifrostRequest,
	plan attemptPlan,
) (*schemas.BifrostRequest, *schemas.LLMPluginShortCircuit, error) {
	if sc := p.checkSummaryOrSafeguardSearch(req, plan); sc != nil {
		return req, sc, nil
	}
	out, sc := p.applyHostedWebFetchPolicy(ctx, req, plan.baseProvider, plan.model, plan.aliases, plan.eff, plan.rep)
	if sc != nil {
		return req, sc, nil
	}
	return p.sanitizeSummaryOrSafeguardRequest(ctx, req, out, plan)
}

func (p *Plugin) checkSummaryOrSafeguardSearch(req *schemas.BifrostRequest, plan attemptPlan) *schemas.LLMPluginShortCircuit {
	if !plan.rep.hasSearchSurface {
		return nil
	}
	if plan.eff.SearchDenied() {
		return p.denyShortCircuit(http.StatusForbidden, "policy_websearch_denied",
			"Web search is denied by policy.")
	}
	if plan.eff.IsRestrictive() && (plan.rep.hasUnrewritableRawSearch || hasUnsuppressibleNativeSearch(plan, req.ResponsesRequest != nil)) {
		return p.denyShortCircuit(http.StatusForbidden, "policy_websearch_denied",
			"Native web search is denied on summary/safeguard calls under restrictive websearch policy.")
	}
	return nil
}

func (p *Plugin) sanitizeSummaryOrSafeguardRequest(
	ctx *schemas.BifrostContext,
	req, out *schemas.BifrostRequest,
	plan attemptPlan,
) (*schemas.BifrostRequest, *schemas.LLMPluginShortCircuit, error) {
	if !plan.eff.IsRestrictive() && (!plan.eff.SearchDenied() || !isPerplexityProvider(plan.baseProvider)) {
		return out, nil, nil
	}
	if out == req {
		out = cloneBifrostRequest(req)
	}
	if (isPerplexityProvider(plan.baseProvider) || plan.rep.hasColonOnline) &&
		stripSearchSurfaces(ctx, out, plan.baseProvider, plan.model, false, false) {
		return req, p.denyShortCircuit(http.StatusForbidden, "policy_websearch_denied",
			"Embedded raw web search tool cannot be stripped on summary/safeguard calls."), nil
	}
	clearRawPassthrough(ctx, out, true)
	if plan.eff.IsRestrictive() {
		p.stampCacheIsolation(ctx)
	}
	return out, nil, nil
}

func (p *Plugin) dispatchSearchBranch(
	ctx *schemas.BifrostContext,
	req *schemas.BifrostRequest,
	plan attemptPlan,
) (*schemas.BifrostRequest, *schemas.LLMPluginShortCircuit, error) {
	sensDenied, _ := CheckSensitivity(plan.eff, plan.jwtSens, plan.edge)
	if sensDenied {
		plan.eff.Denied = true
		plan.eff.Mode = ModeDeny
	}
	webSearchOff := strings.EqualFold(strings.TrimSpace(plan.edge.WebSearch), "off")

	var overrideChain []string
	if !plan.eff.SearchDenied() && !webSearchOff {
		var sc *schemas.LLMPluginShortCircuit
		plan.eff, overrideChain, sc = p.applyClientOverrides(plan.eff, plan.edge)
		if sc != nil {
			return req, sc, nil
		}
	}
	plan.fetchEff = plan.eff
	if webSearchOff {
		plan.eff.Denied = true
		plan.eff.Mode = ModeDeny
	}

	activeExtras := p.resolveActiveExtraTools(req, plan.eff, plan.edge, overrideChain)
	if !plan.rep.hasSearchSurface && len(activeExtras) == 0 {
		return p.handleNoSearchBranch(ctx, req, plan)
	}

	if plan.eff.SearchDenied() {
		return p.handleDeniedBranch(ctx, req, plan, sensDenied)
	}

	return p.handleAllowedBranch(ctx, req, plan, overrideChain, activeExtras)
}

func (p *Plugin) handleNoSearchBranch(
	ctx *schemas.BifrostContext,
	req *schemas.BifrostRequest,
	plan attemptPlan,
) (*schemas.BifrostRequest, *schemas.LLMPluginShortCircuit, error) {
	out, sc := p.applyHostedWebFetchPolicy(ctx, req, plan.baseProvider, plan.model, plan.aliases, plan.fetchEff, plan.rep)
	if sc != nil {
		return req, sc, nil
	}
	if plan.eff.IsRestrictive() || (plan.eff.SearchDenied() && isPerplexityProvider(plan.baseProvider)) {
		if out == req {
			out = cloneBifrostRequest(req)
		}
		if isPerplexityProvider(plan.baseProvider) {
			stampPerplexityDisableSearch(ctx, out, plan.baseProvider, plan.model)
		}
		clearRawPassthrough(ctx, out, true)
		if plan.eff.IsRestrictive() {
			p.stampCacheIsolation(ctx)
		}
		return out, nil, nil
	}
	if hasPromptHeaderOrSelection(ctx) {
		p.stampCacheIsolation(ctx)
	}
	return out, nil, nil
}

func nativeSupportsHostedWebFetchFilters(
	baseProvider schemas.ModelProvider,
	model string,
	aliases []websearchbridge.BootAlias,
	eff EffectivePolicy,
	rep surfaceReport,
) bool {
	if !rep.hasHostedWebFetch {
		return true
	}
	if !needsHostedWebFetchFilter(baseProvider, model, aliases, eff, rep) {
		return true
	}
	if rep.hasUnrewritableWebFetch {
		return false
	}
	if len(eff.AllowedDomains) > 0 && len(eff.BlockedDomains) > 0 {
		return false
	}
	if effectiveSearchWireProvider(baseProvider, model, aliases) != schemas.Anthropic {
		return false
	}
	for _, a := range aliases {
		if aliasEffectiveWireProvider(baseProvider, model, a) != schemas.Anthropic {
			return false
		}
	}
	return true
}

func needsHostedWebFetchFilter(
	baseProvider schemas.ModelProvider,
	model string,
	aliases []websearchbridge.BootAlias,
	eff EffectivePolicy,
	rep surfaceReport,
) bool {
	if !rep.hasHostedWebFetch {
		return false
	}
	return len(eff.AllowedDomains) > 0 || len(eff.BlockedDomains) > 0 || eff.ExplicitMaxUses != nil ||
		(effectiveSearchWireProvider(baseProvider, model, aliases) == schemas.Anthropic && !eff.AllowCodeExecSearch)
}

func (p *Plugin) applyNativeFiltersOrDeny(
	ctx *schemas.BifrostContext,
	req *schemas.BifrostRequest,
	spec nativeFilterSpec,
) (bool, *schemas.LLMPluginShortCircuit) {
	res := applyNativeFilters(ctx, req, spec)
	switch {
	case res.malformed:
		return false, p.denyShortCircuit(http.StatusBadRequest, "policy_websearch_invalid_request",
			"Malformed web_search_options payload.")
	case res.invalidDomain != "":
		return false, p.denyShortCircuit(http.StatusBadRequest, "policy_websearch_invalid_domain", res.invalidDomain)
	case res.unsupported:
		return false, p.denyShortCircuit(http.StatusForbidden, "policy_websearch_filter_unsupported",
			"Target provider cannot enforce configured websearch policy filters on hosted web_fetch.")
	case res.denyAll:
		return false, p.denyShortCircuit(http.StatusForbidden, "policy_websearch_denied",
			"Intersecting request domain filters with policy produced an empty set.")
	default:
		return res.modified, nil
	}
}

func (p *Plugin) applyHostedWebFetchPolicy(
	ctx *schemas.BifrostContext,
	req *schemas.BifrostRequest,
	baseProvider schemas.ModelProvider,
	model string,
	aliases []websearchbridge.BootAlias,
	eff EffectivePolicy,
	rep surfaceReport,
) (*schemas.BifrostRequest, *schemas.LLMPluginShortCircuit) {
	if !rep.hasHostedFetchOrX() {
		return req, nil
	}
	if rep.hasHostedWebFetch && !eff.AllowWebFetchEffective() {
		return req, p.denyShortCircuit(http.StatusForbidden, "policy_websearch_egress_tool_denied",
			"Hosted web_fetch tool is denied by websearch policy.")
	}
	if rep.hasHostedXSearch && !eff.AllowXSearchEffective() {
		return req, p.denyShortCircuit(http.StatusForbidden, "policy_websearch_egress_tool_denied",
			"Hosted x_search tool is denied by websearch policy.")
	}
	p.stampCacheIsolation(ctx)
	websearchctx.SuppressShadow(ctx)
	if !rep.hasHostedWebFetch {
		return req, nil
	}
	if !nativeSupportsHostedWebFetchFilters(baseProvider, model, aliases, eff, rep) {
		return req, p.denyShortCircuit(http.StatusForbidden, "policy_websearch_filter_unsupported",
			"Target provider cannot enforce configured websearch policy filters on hosted web_fetch.")
	}
	setNativeDomainFilter(ctx, eff)
	if !needsHostedWebFetchFilter(baseProvider, model, aliases, eff, rep) {
		return req, nil
	}
	cloned := cloneBifrostRequest(req)
	modified, sc := p.applyNativeFiltersOrDeny(ctx, cloned, nativeFilterSpec{
		baseProvider: baseProvider,
		model:        model,
		aliases:      aliases,
		eff:          eff,
		fetchEff:     eff,
	})
	if sc != nil {
		return req, sc
	}
	if modified {
		clearRawPassthrough(ctx, cloned, true)
		rebindRequestExtraParams(ctx, cloned)
		return cloned, nil
	}
	return req, nil
}

func hasPromptHeaderOrSelection(ctx *schemas.BifrostContext) bool {
	if ctx == nil {
		return false
	}
	if id, _ := ctx.Value(schemas.BifrostContextKeySelectedPromptID).(string); id != "" {
		return true
	}
	if extra, _ := ctx.Value(schemas.BifrostContextKeyExtraHeaders).(map[string][]string); len(extra) > 0 {
		for k := range extra {
			if strings.EqualFold(k, "x-bf-prompt-id") {
				return true
			}
		}
	}
	return false
}

func (p *Plugin) handleDeniedBranch(
	ctx *schemas.BifrostContext,
	req *schemas.BifrostRequest,
	plan attemptPlan,
	sensDenied bool,
) (*schemas.BifrostRequest, *schemas.LLMPluginShortCircuit, error) {
	eff := plan.eff
	rep := plan.rep
	unstrippable := rep.forcedSearch || rep.hasNova2History || rep.hasUnrewritableRawSearch ||
		(rep.hasImplicitModelSearch && !rep.hasColonOnline) ||
		(rep.hasHostedWebFetch && !plan.fetchEff.AllowWebFetchEffective()) ||
		(rep.hasHostedXSearch && !plan.fetchEff.AllowXSearchEffective())
	if eff.OnDenied != OnDeniedStrip || unstrippable {
		code := "policy_websearch_denied"
		msg := "Web search is denied by policy."
		if sensDenied {
			code = "policy_websearch_sensitivity_denied"
			msg = "Web search is denied because request sensitivity exceeds max_sensitivity."
		}
		return req, p.denyShortCircuit(http.StatusForbidden, code, msg), nil
	}

	cloned := cloneBifrostRequest(req)
	if stripSearchSurfaces(ctx, cloned, plan.baseProvider, plan.model, false, true) {
		return req, p.denyShortCircuit(http.StatusForbidden, "policy_websearch_denied",
			"Embedded raw web search tool cannot be stripped under websearch policy."), nil
	}
	if rep.hasHostedWebFetch {
		var sc *schemas.LLMPluginShortCircuit
		cloned, sc = p.applyHostedWebFetchPolicy(ctx, cloned, plan.baseProvider, plan.model, plan.aliases, plan.fetchEff, rep)
		if sc != nil {
			return req, sc, nil
		}
	}
	clearRawPassthrough(ctx, cloned, true)
	websearchctx.SuppressShadow(ctx)
	p.stampCacheIsolation(ctx)
	p.recordRequestOutcome(ctx, outcomeModeStripped, "", "")
	return cloned, nil, nil
}

func (p *Plugin) handleAllowedBranch(
	ctx *schemas.BifrostContext,
	req *schemas.BifrostRequest,
	plan attemptPlan,
	overrideChain []string,
	activeExtras []SyntheticToolSpec,
) (*schemas.BifrostRequest, *schemas.LLMPluginShortCircuit, error) {
	websearchctx.SuppressShadow(ctx)

	clientOpts, err := extractClientSearchOptions(req, wireProtocolFromContext(ctx), p.now)
	if err != nil {
		return req, p.denyShortCircuit(http.StatusBadRequest, "policy_websearch_invalid_domain", err.Error()), nil
	}
	plan.clientOpts = clientOpts
	if clientOpts.externalWebAccessFalse {
		// Offline cache-only search requests must never expose live gateway search tools.
		activeExtras = nil
	}

	mergedEff, denyAll := mergeClientFiltersIntoPolicy(plan.eff, clientOpts)
	if denyAll {
		return req, p.denyShortCircuit(http.StatusForbidden, "policy_websearch_denied",
			"Intersecting request domain filters with policy produced an empty set."), nil
	}
	plan.eff = mergedEff

	useNative, useGateway, sc := p.chooseExecutionMode(req, plan, overrideChain)
	if sc != nil {
		return req, sc, nil
	}

	if sc := p.validateAllowedSurfaceConstraints(ctx, req, plan, useNative, useGateway); sc != nil {
		return req, sc, nil
	}

	authSpecs := buildAuthorizedTools(p.toolSpecs[0], useGateway, activeExtras)
	if len(authSpecs) > 0 {
		return p.activateGatewayTools(ctx, req, plan, overrideChain, useNative, useGateway, authSpecs)
	}
	return p.activatePureNative(ctx, req, plan)
}

func (p *Plugin) validateAllowedSurfaceConstraints(
	ctx *schemas.BifrostContext,
	req *schemas.BifrostRequest,
	plan attemptPlan,
	useNative, useGateway bool,
) *schemas.LLMPluginShortCircuit {
	if sc := p.validateHostedFetchAndXConstraints(plan); sc != nil {
		return sc
	}
	if useGateway && plan.rep.hasUnrewritableRawSearch {
		return p.denyShortCircuit(http.StatusForbidden, "policy_websearch_denied",
			"Embedded raw web search tool cannot be stripped for gateway execution.")
	}
	if useNative && plan.rep.hasUnrewritableRawSearch && needsNativeFilter(plan.baseProvider, plan.model, plan.aliases, plan.eff) {
		return p.denyShortCircuit(http.StatusForbidden, "policy_websearch_denied",
			"Embedded raw web search tool cannot be rewritten to enforce websearch policy filters.")
	}
	if useGateway && plan.rep.hasImplicitModelSearch && !plan.rep.hasColonOnline &&
		!canSuppressImplicitSearch(plan.baseProvider, req.ResponsesRequest != nil, plan.model, plan.aliases) {
		return p.denyShortCircuit(http.StatusForbidden, "policy_websearch_denied",
			"Implicit web search model cannot be remapped to gateway search.")
	}
	if plan.rep.ambiguousWebSearchChoice && useGateway {
		return p.denyShortCircuit(http.StatusBadRequest, "policy_websearch_ambiguous_tool_choice",
			"Ambiguous tool_choice \"web_search\" when both hosted web_search and client function \"web_search\" are declared.")
	}
	if ok, reason := validateForcedChoice(plan.baseProvider, req, plan.model, plan.aliases, plan.rep, p.modelCaps(ctx, plan.provider, plan.model), useGateway); !ok {
		return p.denyShortCircuit(http.StatusBadRequest, "policy_websearch_forced_choice_unsupported", reason)
	}
	return nil
}

func (p *Plugin) validateHostedFetchAndXConstraints(plan attemptPlan) *schemas.LLMPluginShortCircuit {
	if plan.rep.hasHostedWebFetch && !plan.fetchEff.AllowWebFetchEffective() {
		return p.denyShortCircuit(http.StatusForbidden, "policy_websearch_egress_tool_denied",
			"Hosted web_fetch tool is denied by websearch policy.")
	}
	if plan.rep.hasHostedXSearch && !plan.fetchEff.AllowXSearchEffective() {
		return p.denyShortCircuit(http.StatusForbidden, "policy_websearch_egress_tool_denied",
			"Hosted x_search tool is denied by websearch policy.")
	}
	if plan.rep.hasHostedWebFetch && !nativeSupportsHostedWebFetchFilters(plan.baseProvider, plan.model, plan.aliases, plan.fetchEff, plan.rep) {
		return p.denyShortCircuit(http.StatusForbidden, "policy_websearch_filter_unsupported",
			"Target provider cannot enforce configured websearch policy filters on hosted web_fetch.")
	}
	return nil
}

func (p *Plugin) applyClientOverrides(eff EffectivePolicy, edge websearchctx.EdgeInput) (EffectivePolicy, []string, *schemas.LLMPluginShortCircuit) {
	var overrideChain []string
	if !eff.AllowClientOverride {
		return eff, nil, nil
	}
	if requestedMode := strings.ToLower(strings.TrimSpace(edge.Mode)); requestedMode != "" {
		if err := validateMode(requestedMode); err != nil {
			return eff, nil, p.denyShortCircuit(http.StatusBadRequest, "policy_websearch_invalid_override", err.Error())
		}
		narrowed := intersectModes(eff.Mode, requestedMode, eff.VPCOnly)
		if narrowed == ModeDeny && requestedMode != ModeDeny {
			return eff, nil, p.denyShortCircuit(http.StatusForbidden, "policy_websearch_denied",
				"Requested websearch mode conflicts with policy.")
		}
		eff.Mode = narrowed
		if narrowed == ModeDeny {
			eff.Denied = true
		}
	}
	if requestedProv := strings.TrimSpace(edge.Provider); requestedProv != "" {
		if !slices.Contains(eff.Chain, requestedProv) {
			return eff, nil, p.denyShortCircuit(http.StatusForbidden, "policy_websearch_provider_denied",
				fmt.Sprintf("Requested search provider %q is not allowed by policy.", requestedProv))
		}
		overrideChain = []string{requestedProv}
	}
	return eff, overrideChain, nil
}

func (p *Plugin) chooseExecutionMode(
	req *schemas.BifrostRequest,
	plan attemptPlan,
	overrideChain []string,
) (useNative, useGateway bool, sc *schemas.LLMPluginShortCircuit) {
	if !plan.rep.hasSearchSurface {
		return false, false, nil
	}
	if plan.clientOpts.externalWebAccessFalse {
		if plan.eff.VPCOnly || plan.eff.Mode == ModeGatewayOnly {
			return false, false, p.denyShortCircuit(http.StatusForbidden, "policy_websearch_denied",
				"external_web_access=false cannot be satisfied by gateway search.")
		}
		return p.chooseNonVPCMode(req.ResponsesRequest != nil, plan, false)
	}
	eligibleGateway := p.hasEligibleGatewayBackend(plan.eff, overrideChain)
	if plan.eff.VPCOnly {
		if !eligibleGateway {
			return false, false, p.denyShortCircuit(http.StatusForbidden, "policy_websearch_vpc_backend_unavailable",
				"No VPC-safe gateway search backend is available under vpc_only policy.")
		}
		return false, true, nil
	}
	return p.chooseNonVPCMode(req.ResponsesRequest != nil, plan, eligibleGateway)
}

func (p *Plugin) chooseNonVPCMode(
	isResponses bool,
	plan attemptPlan,
	eligibleGateway bool,
) (useNative, useGateway bool, sc *schemas.LLMPluginShortCircuit) {
	caps := resolveNativeCapabilities(plan.baseProvider, isResponses, plan.model, plan.aliases, plan.rep.hasPreviewWebSearchTool)
	aliasesOK := aliasesPreserveNative(plan.baseProvider, isResponses, plan.model, plan.aliases, plan.eff, plan.rep.hasPreviewWebSearchTool, plan.clientOpts.externalWebAccessFalse)
	filtersOK := nativeSupportsEffectiveFilters(caps, plan.eff, plan.clientOpts.externalWebAccessFalse) &&
		((!plan.rep.hasLegacyWebPlugins && !plan.rep.hasLegacySearchParams) || !needsNativeFilter(plan.baseProvider, plan.model, plan.aliases, plan.eff))

	switch plan.eff.Mode {
	case ModeGatewayOnly:
		if !eligibleGateway {
			return false, false, p.denyShortCircuit(http.StatusForbidden, "policy_websearch_denied",
				"Gateway-only search mode requires an available gateway search backend.")
		}
		return false, true, nil
	case ModeNativeOnly:
		return p.chooseNativeOnlyMode(caps.supported && aliasesOK, filtersOK)
	default: // ModeNativeWithFallback
		if caps.supported && aliasesOK && filtersOK {
			return true, false, nil
		}
		if !eligibleGateway {
			return false, false, p.denyShortCircuit(http.StatusForbidden, "policy_websearch_denied",
				"Native search is unavailable or cannot enforce policy filters and no gateway backend is enabled.")
		}
		return false, true, nil
	}
}

func (p *Plugin) chooseNativeOnlyMode(nativeOK, filtersOK bool) (bool, bool, *schemas.LLMPluginShortCircuit) {
	if !nativeOK {
		return false, false, p.denyShortCircuit(http.StatusForbidden, "policy_websearch_native_unavailable",
			"Native web search is not supported by the target provider/model.")
	}
	if !filtersOK {
		return false, false, p.denyShortCircuit(http.StatusForbidden, "policy_websearch_filter_unsupported",
			"Target provider cannot enforce all configured websearch policy filters natively.")
	}
	return true, false, nil
}

func aliasesPreserveNative(
	baseProvider schemas.ModelProvider,
	isResponses bool,
	model string,
	aliases []websearchbridge.BootAlias,
	eff EffectivePolicy,
	hasPreviewTool, externalWebAccessFalse bool,
) bool {
	for _, a := range aliases {
		wire := aliasEffectiveWireProvider(baseProvider, model, a)
		targetModel := aliasEffectiveModel(model, a)
		if a.ModelID != "" && (wire == schemas.Perplexity || ((wire == schemas.Gemini || wire == schemas.Vertex) && isGeminiInteractionsAgentModel(a.ModelID))) {
			targetModel = a.ModelID
		}
		caps := resolveNativeCapabilitiesForWire(wire, isResponses, targetModel, hasPreviewTool)
		if !nativeSupportsEffectiveFilters(caps, eff, externalWebAccessFalse) {
			return false
		}
	}
	return true
}

func needsNativeFilter(
	baseProvider schemas.ModelProvider,
	model string,
	aliases []websearchbridge.BootAlias,
	eff EffectivePolicy,
) bool {
	return len(eff.AllowedDomains) > 0 || len(eff.BlockedDomains) > 0 ||
		eff.ExplicitMaxUses != nil ||
		(effectiveSearchWireProvider(baseProvider, model, aliases) == schemas.Anthropic && !eff.AllowCodeExecSearch)
}

func resolveToolChainFor(effChain []string, spec SyntheticToolSpec, overrideChain []string) []string {
	chain := effChain
	if !spec.IsCanonical && len(spec.Chain) > 0 {
		chain = intersectChain(spec.Chain, effChain)
	}
	if len(overrideChain) > 0 {
		chain = intersectChain(chain, overrideChain)
	}
	return chain
}

func (p *Plugin) resolveActiveExtraTools(req *schemas.BifrostRequest, eff EffectivePolicy, edge websearchctx.EdgeInput, overrideChain []string) []SyntheticToolSpec {
	if len(p.extraToolSpecs) == 0 || eff.SearchDenied() || eff.Mode == ModeNativeOnly {
		return nil
	}
	if req.ChatRequest == nil && req.ResponsesRequest == nil {
		return nil
	}
	if strings.EqualFold(strings.TrimSpace(edge.WebSearch), "off") {
		return nil
	}
	var out []SyntheticToolSpec
	for _, spec := range p.extraToolSpecs {
		chain := resolveToolChainFor(eff.Chain, spec, overrideChain)
		if len(p.filterEligibleBackends(chain, eff.VPCOnly)) > 0 {
			out = append(out, spec)
		}
	}
	return out
}

func (p *Plugin) hasEligibleGatewayBackend(eff EffectivePolicy, overrideChain []string) bool {
	chain := eff.Chain
	if len(overrideChain) > 0 {
		chain = intersectChain(eff.Chain, overrideChain)
	}
	return len(p.filterEligibleBackends(chain, eff.VPCOnly)) > 0
}

func (p *Plugin) filterEligibleBackends(chain []string, vpcOnly bool) []registeredBackend {
	out := make([]registeredBackend, 0, len(chain))
	for _, name := range chain {
		b, ok := p.backends[name]
		if !ok {
			continue
		}
		if vpcOnly && !b.vpcSafe {
			continue
		}
		out = append(out, b)
	}
	return out
}

func buildAuthorizedTools(canonical SyntheticToolSpec, useGateway bool, extras []SyntheticToolSpec) []SyntheticToolSpec {
	out := make([]SyntheticToolSpec, 0, 1+len(extras))
	if useGateway {
		out = append(out, canonical)
	}
	out = append(out, extras...)
	return out
}

func (p *Plugin) activateGatewayTools(
	ctx *schemas.BifrostContext,
	req *schemas.BifrostRequest,
	plan attemptPlan,
	overrideChain []string,
	useNative, useGateway bool,
	authSpecs []SyntheticToolSpec,
) (*schemas.BifrostRequest, *schemas.LLMPluginShortCircuit, error) {
	if sc := p.checkGatewayGuards(ctx, req); sc != nil {
		return req, sc, nil
	}

	cloned := cloneBifrostRequest(req)
	if sc := p.prepareGatewayAttemptRequest(ctx, cloned, plan, useNative, useGateway); sc != nil {
		return req, sc, nil
	}
	clearRawPassthrough(ctx, cloned, true)
	p.stampCacheIsolation(ctx)

	decision := p.newAttemptDecision(ctx, plan, overrideChain, useNative, useGateway, authSpecs)
	ctx.SetValue(attemptDecisionKey{}, decision)

	if !useGateway && !useNative {
		// Extra-tool-only attempts may still be promoted to native by a post--190
		// builtin plugin; hold OTEL emission until VerifyPostBuiltin finalizes.
		p.recordPendingExtraOutcome(ctx)
		return cloned, nil, nil
	}
	modeLabel := outcomeModeGateway
	if useNative && !useGateway {
		modeLabel = outcomeModeNative
	}
	p.recordRequestOutcome(ctx, modeLabel, "", "")
	return cloned, nil, nil
}

func (p *Plugin) prepareGatewayAttemptRequest(
	ctx *schemas.BifrostContext,
	cloned *schemas.BifrostRequest,
	plan attemptPlan,
	useNative, useGateway bool,
) *schemas.LLMPluginShortCircuit {
	switch {
	case useGateway:
		if stripSearchSurfaces(ctx, cloned, plan.baseProvider, plan.model, plan.rep.hasNova2History, false) {
			return p.denyShortCircuit(http.StatusForbidden, "policy_websearch_denied",
				"Embedded raw web search tool cannot be stripped for gateway execution.")
		}
		remapSearchToolChoice(cloned, plan.rep.hasClientWebSearchFunc)
		return p.applyHostedWebFetchAttemptFilter(ctx, cloned, plan)
	case useNative:
		if _, sc := p.applyNativeFiltersOrDeny(ctx, cloned, nativeFilterSpec{
			baseProvider: plan.baseProvider,
			model:        plan.model,
			aliases:      plan.aliases,
			eff:          plan.eff,
			fetchEff:     plan.fetchEff,
		}); sc != nil {
			return sc
		}
		setNativeResponseFilterForAttempt(ctx, plan.eff, plan.fetchEff, plan.rep.hasHostedWebFetch)
		return nil
	default:
		if sc := p.applyHostedWebFetchAttemptFilter(ctx, cloned, plan); sc != nil {
			return sc
		}
		if isPerplexityProvider(plan.baseProvider) && (plan.eff.IsRestrictive() || plan.eff.SearchDenied()) {
			stampPerplexityDisableSearch(ctx, cloned, plan.baseProvider, plan.model)
		}
		return nil
	}
}

func (p *Plugin) applyHostedWebFetchAttemptFilter(
	ctx *schemas.BifrostContext,
	cloned *schemas.BifrostRequest,
	plan attemptPlan,
) *schemas.LLMPluginShortCircuit {
	if !plan.rep.hasHostedWebFetch {
		return nil
	}
	setNativeDomainFilter(ctx, plan.fetchEff)
	if !needsHostedWebFetchFilter(plan.baseProvider, plan.model, plan.aliases, plan.fetchEff, plan.rep) {
		return nil
	}
	_, sc := p.applyNativeFiltersOrDeny(ctx, cloned, nativeFilterSpec{
		baseProvider: plan.baseProvider,
		model:        plan.model,
		aliases:      plan.aliases,
		eff:          plan.fetchEff,
		fetchEff:     plan.fetchEff,
	})
	return sc
}

func (p *Plugin) checkGatewayGuards(ctx *schemas.BifrostContext, req *schemas.BifrostRequest) *schemas.LLMPluginShortCircuit {
	if hasUnsupportedChatGatewayParam(req.ChatRequest) {
		return p.denyShortCircuit(http.StatusBadRequest, "policy_websearch_unsupported_param",
			"Gateway web search does not support Chat completions with n > 1.")
	}
	if hasUnsupportedResponsesGatewayParam(req.ResponsesRequest) {
		return p.denyShortCircuit(http.StatusBadRequest, "policy_websearch_unsupported_param",
			"Gateway web search does not support previous_response_id, conversation, or background Responses requests.")
	}
	if p.hasExpectedBodySHA256(ctx) {
		return p.denyShortCircuit(http.StatusBadRequest, "policy_websearch_unsupported_param",
			"Gateway web search cannot be combined with provider_relay expected_body_sha256 pinning.")
	}
	if req.RequestType == schemas.ResponsesStreamRequest && p.hasPIIOutputGate() {
		return p.denyShortCircuit(http.StatusBadRequest, "policy_websearch_responses_stream_pii_unsupported",
			"Gateway web search on streaming Responses requests is not supported while PII output redaction is enabled.")
	}
	return nil
}

func hasUnsupportedChatGatewayParam(cr *schemas.BifrostChatRequest) bool {
	return cr != nil && cr.Params != nil && cr.Params.N != nil && *cr.Params.N > 1
}

func hasUnsupportedResponsesGatewayParam(rr *schemas.BifrostResponsesRequest) bool {
	if rr == nil || rr.Params == nil {
		return false
	}
	rp := rr.Params
	return (rp.PreviousResponseID != nil && strings.TrimSpace(*rp.PreviousResponseID) != "") ||
		rp.Conversation != nil ||
		(rp.Background != nil && *rp.Background) ||
		rp.BackgroundOptions != nil
}

func (p *Plugin) newAttemptDecision(
	ctx *schemas.BifrostContext,
	plan attemptPlan,
	overrideChain []string,
	useNative, useGateway bool,
	authSpecs []SyntheticToolSpec,
) *attemptDecision {
	authMap := make(map[string]SyntheticToolSpec, len(authSpecs))
	authNames := make([]string, 0, len(authSpecs))
	for _, s := range authSpecs {
		authMap[s.Name] = s
		authNames = append(authNames, s.Name)
	}
	var rootCanceled func() bool
	if isAsync, _ := ctx.Value(schemas.BifrostIsAsyncRequest).(bool); !isAsync {
		root := ctx.Root()
		rootCanceled = func() bool { return root.Err() != nil }
	}
	d := &attemptDecision{
		fallbackIdx:       currentFallbackIdx(ctx),
		rootCanceled:      rootCanceled,
		syntheticRowCount: len(p.toolSpecs),
		authorizedTools:   authMap,
		authorizedNames:   authNames,
		pinnedPolicy:      plan.eff,
		clientOpts:        plan.clientOpts,
		actualProvider:    string(plan.provider),
		baseProvider:      string(plan.baseProvider),
		useGateway:        useGateway,
		useNative:         useNative,
		jwtSensitivity:    plan.jwtSens,
		edgeInput:         plan.edge,
		overrideChain:     slices.Clone(overrideChain),
	}
	d.hasHostedWebFetch.Store(plan.rep.hasHostedWebFetch)
	d.active.Store(true)
	return d
}

func wireProtocolFromContext(ctx *schemas.BifrostContext) wireProtocol {
	if ctx == nil {
		return wireOpenAI
	}
	if state, _ := ctx.Value(requestStateKey{}).(*requestState); state != nil {
		return state.wire
	}
	return wireOpenAI
}

func setNativeDomainFilter(ctx *schemas.BifrostContext, eff EffectivePolicy) {
	if ctx == nil || (!eff.AllowedDomainsDenyAll && len(eff.AllowedDomains) == 0 && len(eff.BlockedDomains) == 0) {
		return
	}
	ctx.SetValue(nativeFilterKey{}, &nativeDomainFilter{
		allowedDomains: slices.Clone(eff.AllowedDomains),
		allowedDenyAll: eff.AllowedDomainsDenyAll,
		blockedDomains: slices.Clone(eff.BlockedDomains),
	})
}

func nativeDomainFilterFromContext(ctx *schemas.BifrostContext) *nativeDomainFilter {
	if ctx == nil {
		return nil
	}
	nf, _ := ctx.Value(nativeFilterKey{}).(*nativeDomainFilter)
	return nf
}

func setNativeResponseFilterForAttempt(ctx *schemas.BifrostContext, searchEff, fetchEff EffectivePolicy, hasHostedWebFetch bool) {
	if hasHostedWebFetch {
		setNativeDomainFilter(ctx, fetchEff)
		return
	}
	setNativeDomainFilter(ctx, searchEff)
}

func (p *Plugin) activatePureNative(
	ctx *schemas.BifrostContext,
	req *schemas.BifrostRequest,
	plan attemptPlan,
) (*schemas.BifrostRequest, *schemas.LLMPluginShortCircuit, error) {
	cloned := cloneBifrostRequest(req)
	modified, sc := p.applyNativeFiltersOrDeny(ctx, cloned, nativeFilterSpec{
		baseProvider: plan.baseProvider,
		model:        plan.model,
		aliases:      plan.aliases,
		eff:          plan.eff,
		fetchEff:     plan.fetchEff,
	})
	if sc != nil {
		return req, sc, nil
	}
	setNativeResponseFilterForAttempt(ctx, plan.eff, plan.fetchEff, plan.rep.hasHostedWebFetch)
	out := req
	if modified || plan.eff.IsRestrictive() {
		out = cloned
		clearRawPassthrough(ctx, out, true)
	}
	p.stampCacheIsolation(ctx)
	p.recordRequestOutcome(ctx, outcomeModeNative, string(plan.baseProvider), "")
	return out, nil, nil
}

// PostLLMHook observes pre-PII accounting, synthesizes grounded gateway URL
// citations / web_search_call items, filters disallowed native citation domains,
// cleans up decision and cache isolation on terminal completion, and prevents
// post-search fallback.
func hasResponsesAnnotationAdded(resp *schemas.BifrostResponse) bool {
	return resp != nil && resp.ResponsesStreamResponse != nil &&
		resp.ResponsesStreamResponse.Type == schemas.ResponsesStreamResponseTypeOutputTextAnnotationAdded &&
		resp.ResponsesStreamResponse.Annotation != nil
}

func isDroppedAnnotationAdded(origHadAnn bool, resp *schemas.BifrostResponse) bool {
	return origHadAnn && resp != nil && resp.ResponsesStreamResponse != nil &&
		resp.ResponsesStreamResponse.Annotation == nil
}

func isStreamingPostResp(lc *settle.Lifecycle, resp *schemas.BifrostResponse) bool {
	return (lc != nil && lc.IsStream()) || (resp != nil && resp.ResponsesStreamResponse != nil)
}

func (p *Plugin) PostLLMHook(
	ctx *schemas.BifrostContext,
	resp *schemas.BifrostResponse,
	bifrostErr *schemas.BifrostError,
) (*schemas.BifrostResponse, *schemas.BifrostError, error) {
	settle.ObservePrePII(ctx, resp, bifrostErr)

	lc := settle.LifecycleFromContext(ctx)
	d := decisionFromContext(ctx)
	isStream := isStreamingPostResp(lc, resp)
	isFinal := bifrost.IsFinalChunk(ctx)
	origAnnAdded := hasResponsesAnnotationAdded(resp)

	if bifrostErr == nil && resp != nil {
		resp = applyPostResponseCitations(ctx, resp, d, isStream, isFinal)
	}

	if isStream && bifrostErr == nil && !isFinal {
		if isDroppedAnnotationAdded(origAnnAdded, resp) {
			return nil, &schemas.BifrostError{
				StreamControl: &schemas.StreamControl{SkipStream: new(true)},
			}, nil
		}
		if d != nil && d.active.Load() && settle.HasOutput(resp) {
			d.committed.Store(true)
		}
		return resp, bifrostErr, nil
	}

	committed := (lc != nil && lc.IsStreamCommitted()) || (d != nil && d.active.Load() && d.committed.Load())
	if !shouldDeferAttemptCleanup(ctx, committed, resp, bifrostErr) {
		p.cleanupAttemptContext(ctx)
	}
	return resp, blockPostSearchFallback(ctx, bifrostErr), nil
}

func applyPostResponseCitations(
	ctx *schemas.BifrostContext,
	resp *schemas.BifrostResponse,
	d *attemptDecision,
	isStream, isFinal bool,
) *schemas.BifrostResponse {
	if d != nil && d.active.Load() {
		resp = applyGatewayCitations(resp, d, isStream, isFinal)
	}
	if nf := nativeDomainFilterFromContext(ctx); nf != nil {
		resp = filterNativeResponseCitations(resp, nf.allowedDomains, nf.allowedDenyAll, nf.blockedDomains)
	}
	return resp
}

func (p *Plugin) cleanupAttemptContext(ctx *schemas.BifrostContext) {
	deactivateDecision(ctx)
	if ctx != nil {
		ctx.ClearValue(nativeFilterKey{})
		websearchctx.SetRetryRestore(ctx, nil)
	}
	p.restoreCacheIsolation(ctx)
	p.restoreReviewedBootKeys(ctx)
}

func shouldDeferAttemptCleanup(
	ctx *schemas.BifrostContext,
	committed bool,
	resp *schemas.BifrostResponse,
	bifrostErr *schemas.BifrostError,
) bool {
	return settle.ShouldDeferStreamStartupError(ctx, committed, bifrostErr) ||
		settle.ShouldDeferStreamStartupSuccess(ctx, resp, bifrostErr)
}

func blockPostSearchFallback(ctx *schemas.BifrostContext, bifrostErr *schemas.BifrostError) *schemas.BifrostError {
	if bifrostErr == nil || !websearchctx.Executed(ctx) {
		return bifrostErr
	}
	if bifrostErr.AllowFallbacks != nil && !*bifrostErr.AllowFallbacks {
		return bifrostErr
	}
	cp := *bifrostErr
	cp.AllowFallbacks = new(false)
	return &cp
}

// InspectCacheGuard runs at Builtin 6 (after prompts/governance/routing, before
// semanticcache) to stamp cache isolation if a post--190 builtin introduced search
// or prompt state or resolved a restrictive policy.
func (p *Plugin) InspectCacheGuard(ctx *schemas.BifrostContext, req *schemas.BifrostRequest) {
	if ctx == nil || req == nil || req.ListModelsRequest != nil || p.isCacheIsolated(ctx) {
		return
	}
	if id, _ := ctx.Value(schemas.BifrostContextKeySelectedPromptID).(string); id != "" {
		p.stampCacheIsolation(ctx)
		return
	}
	if ver, _ := ctx.Value(schemas.BifrostContextKeySelectedPromptVersion).(string); ver != "" {
		p.stampCacheIsolation(ctx)
		return
	}
	cp := p.policyForContext(ctx)
	provider, model, _ := req.GetRequestFields()
	baseProvider := p.baseProvider(ctx, provider)
	eff, _, _ := p.resolveEffectivePolicy(ctx, cp, provider, baseProvider)
	if eff.IsRestrictive() {
		p.stampCacheIsolation(ctx)
		return
	}
	aliases := p.bootAliases(ctx, provider, model)
	rep := scanRequestSurface(ctx, req, scanOptions{
		eff:           eff,
		baseProvider:  baseProvider,
		restrictive:   false,
		isNova2Target: isNova2BedrockTarget(baseProvider, model, aliases),
		reservedNames: buildReservedToolNames(p.toolSpecs, p.hasCodeModeMCPClients()),
		aliases:       aliases,
		model:         model,
	})
	if rep.hasSearchSurface || rep.hasHostedFetchOrX() {
		p.stampCacheIsolation(ctx)
		websearchctx.SuppressShadow(ctx)
	}
}

// VerifyPostBuiltin runs at PostBuiltin -520 (after all Builtin plugins) and
// short-circuits any policy violation or enforces native filters copy-on-write
// if a post--190 builtin mutated the request.
func (p *Plugin) VerifyPostBuiltin(ctx *schemas.BifrostContext, req *schemas.BifrostRequest) (*schemas.BifrostRequest, *schemas.LLMPluginShortCircuit) {
	if shouldSkipPostBuiltinCheck(ctx, req) {
		return req, nil
	}
	cp := p.policyForContext(ctx)
	provider, model, _ := req.GetRequestFields()
	baseProvider := p.baseProvider(ctx, provider)
	eff, edge, jwtSens := p.resolveEffectivePolicy(ctx, cp, provider, baseProvider)

	if sc := p.checkPreScanGates(ctx, req, eff, edge, jwtSens); sc != nil {
		p.unwindPendingExtraOutcome(ctx)
		return req, sc
	}
	sensDenied, _ := CheckSensitivity(eff, jwtSens, edge)
	if sensDenied {
		eff.Denied = true
		eff.Mode = ModeDeny
	}
	scanRestrictive := eff.IsRestrictive()
	webSearchOff := strings.EqualFold(strings.TrimSpace(edge.WebSearch), "off")
	if !eff.SearchDenied() && !webSearchOff {
		var sc *schemas.LLMPluginShortCircuit
		eff, _, sc = p.applyClientOverrides(eff, edge)
		if sc != nil {
			p.unwindPendingExtraOutcome(ctx)
			return req, sc
		}
	}
	out, sc := p.verifyPostBuiltinSurface(ctx, req, provider, baseProvider, model, eff, scanRestrictive, sensDenied, webSearchOff)
	if sc != nil {
		p.unwindPendingExtraOutcome(ctx)
	}
	return out, sc
}

func shouldSkipPostBuiltinCheck(ctx *schemas.BifrostContext, req *schemas.BifrostRequest) bool {
	return ctx == nil || req == nil || req.ListModelsRequest != nil ||
		req.CountTokensRequest != nil || req.RequestType == schemas.CountTokensRequest
}

func (p *Plugin) verifyProtectedDisableSearch(ctx *schemas.BifrostContext, req *schemas.BifrostRequest) *schemas.LLMPluginShortCircuit {
	if !websearchctx.IsProtectedExtraParam(ctx, extraParamDisableSearch, true) {
		return nil
	}
	if !hasPerplexityDisableSearch(req) {
		return p.denyShortCircuit(http.StatusForbidden, "policy_websearch_denied",
			"Perplexity disable_search cannot be removed after websearch policy evaluation.")
	}
	if extra := requestExtraParams(req); extra != nil {
		websearchctx.RebindProtectedExtraParams(ctx, extra)
	}
	return nil
}

func (p *Plugin) verifyNoNativeSearchForGateway(
	ctx *schemas.BifrostContext,
	req *schemas.BifrostRequest,
	baseProvider schemas.ModelProvider,
	model string,
	aliases []websearchbridge.BootAlias,
	rep surfaceReport,
	nativeMsg, implicitMsg string,
) *schemas.LLMPluginShortCircuit {
	if rep.hasNativeToolSearch {
		return p.denyShortCircuit(http.StatusForbidden, "policy_websearch_denied", nativeMsg)
	}
	if rep.hasImplicitModelSearch {
		if !canSuppressImplicitSearch(baseProvider, req.ResponsesRequest != nil, model, aliases) || !hasPerplexityDisableSearch(req) {
			return p.denyShortCircuit(http.StatusForbidden, "policy_websearch_denied", implicitMsg)
		}
		// Re-bind protected ExtraParams to the final post-builtin map.
		setPerplexityExtraParam(ctx, req, extraParamDisableSearch, true)
	}
	return nil
}

func (p *Plugin) verifyPostBuiltinPolicy(
	ctx *schemas.BifrostContext,
	req *schemas.BifrostRequest,
	baseProvider schemas.ModelProvider,
	model string,
	aliases []websearchbridge.BootAlias,
	eff EffectivePolicy,
	rep surfaceReport,
	sensDenied, webSearchOff bool,
) *schemas.LLMPluginShortCircuit {
	if rep.denied() {
		return p.denyShortCircuit(rep.denyStatus, rep.denyCode, rep.denyMsg)
	}
	if eff.IdentityUnresolved && (rep.hasSearchSurface || rep.hasHostedFetchOrX() || len(p.extraToolSpecs) > 0) {
		return p.denyShortCircuit(http.StatusForbidden, "policy_websearch_identity_required",
			"Caller identity is required when scoped websearch rules are configured.")
	}
	if (eff.SearchDenied() || webSearchOff) && rep.hasSearchSurface {
		code := "policy_websearch_denied"
		if sensDenied {
			code = "policy_websearch_sensitivity_denied"
		}
		return p.denyShortCircuit(http.StatusForbidden, code, "Web search is denied by policy.")
	}
	if sc := p.verifyProtectedDisableSearch(ctx, req); sc != nil {
		return sc
	}
	if !eff.VPCOnly && eff.Mode != ModeGatewayOnly {
		return nil
	}
	return p.verifyNoNativeSearchForGateway(
		ctx, req, baseProvider, model, aliases, rep,
		"Native web search is denied under gateway_only or vpc_only policy.",
		"Implicit web search cannot be guaranteed disabled under gateway_only or vpc_only policy.",
	)
}

func (p *Plugin) verifyActiveGatewayPostBuiltin(
	ctx *schemas.BifrostContext,
	req *schemas.BifrostRequest,
	baseProvider schemas.ModelProvider,
	model string,
	aliases []websearchbridge.BootAlias,
	rep surfaceReport,
	d *attemptDecision,
) (handled bool, sc *schemas.LLMPluginShortCircuit) {
	if d == nil || !d.active.Load() {
		return false, nil
	}
	if sc := p.checkGatewayGuards(ctx, req); sc != nil {
		return true, sc
	}
	if !d.useGateway {
		return false, nil
	}
	if sc := p.verifyNoNativeSearchForGateway(
		ctx, req, baseProvider, model, aliases, rep,
		"Native web search cannot be re-enabled on a gateway-selected attempt.",
		"Implicit web search cannot be re-enabled on a gateway-selected attempt.",
	); sc != nil {
		return true, sc
	}
	if extra := requestExtraParams(req); extra != nil {
		websearchctx.RebindProtectedExtraParams(ctx, extra)
	}
	return true, nil
}

func (p *Plugin) verifySummaryOrSafeguardPostBuiltin(
	ctx *schemas.BifrostContext,
	req *schemas.BifrostRequest,
	baseProvider schemas.ModelProvider,
	model string,
	aliases []websearchbridge.BootAlias,
	eff EffectivePolicy,
	rep surfaceReport,
) *schemas.LLMPluginShortCircuit {
	if !eff.IsRestrictive() || !rep.hasSearchSurface {
		return nil
	}
	if rep.hasUnrewritableRawSearch || rep.hasNativeToolSearch {
		return p.denyShortCircuit(http.StatusForbidden, "policy_websearch_denied",
			"Native web search is denied on summary/safeguard calls under restrictive websearch policy.")
	}
	if rep.hasImplicitModelSearch && (!canSuppressImplicitSearch(baseProvider, req.ResponsesRequest != nil, model, aliases) || !hasPerplexityDisableSearch(req)) {
		return p.denyShortCircuit(http.StatusForbidden, "policy_websearch_denied",
			"Native web search is denied on summary/safeguard calls under restrictive websearch policy.")
	}
	if isPerplexityProvider(baseProvider) && hasPerplexityDisableSearch(req) {
		setPerplexityExtraParam(ctx, req, extraParamDisableSearch, true)
	}
	return nil
}

func (p *Plugin) verifyPostBuiltinSurface(
	ctx *schemas.BifrostContext,
	req *schemas.BifrostRequest,
	provider, baseProvider schemas.ModelProvider,
	model string,
	eff EffectivePolicy,
	scanRestrictive, sensDenied, webSearchOff bool,
) (*schemas.BifrostRequest, *schemas.LLMPluginShortCircuit) {
	aliases := p.pinReviewedBootAliases(ctx, req, provider, model)
	rep := scanRequestSurface(ctx, req, scanOptions{
		eff:           eff,
		baseProvider:  baseProvider,
		restrictive:   scanRestrictive,
		isNova2Target: isNova2BedrockTarget(baseProvider, model, aliases),
		reservedNames: buildReservedToolNames(p.toolSpecs, p.hasCodeModeMCPClients()),
		aliases:       aliases,
		model:         model,
	})
	if sc := p.verifyPostBuiltinPolicy(ctx, req, baseProvider, model, aliases, eff, rep, sensDenied, webSearchOff); sc != nil {
		return req, sc
	}
	if handled, sc := p.verifyActiveGatewayPostBuiltin(ctx, req, baseProvider, model, aliases, rep, decisionFromContext(ctx)); handled {
		if sc != nil {
			return req, sc
		}
		if d := decisionFromContext(ctx); d != nil && rep.hasHostedWebFetch {
			d.hasHostedWebFetch.Store(true)
		}
		out, fsc := p.applyHostedWebFetchPolicy(ctx, req, baseProvider, model, aliases, eff, rep)
		if fsc != nil {
			return req, fsc
		}
		rebindRequestExtraParams(ctx, out)
		p.finalizePendingExtraOutcome(ctx)
		return out, nil
	}
	if req.SafeguardStage() != 0 || compactapi.IsSummaryCall(ctx) {
		if sc := p.verifySummaryOrSafeguardPostBuiltin(ctx, req, baseProvider, model, aliases, eff, rep); sc != nil {
			return req, sc
		}
		out, fsc := p.applyHostedWebFetchPolicy(ctx, req, baseProvider, model, aliases, eff, rep)
		if fsc != nil {
			return req, fsc
		}
		rebindRequestExtraParams(ctx, out)
		p.finalizePendingExtraOutcome(ctx)
		return out, nil
	}
	if !rep.hasSearchSurface {
		out, sc := p.applyHostedWebFetchPolicy(ctx, req, baseProvider, model, aliases, eff, rep)
		if sc != nil {
			return req, sc
		}
		p.finalizePendingExtraOutcome(ctx)
		return out, nil
	}
	websearchctx.SuppressShadow(ctx)
	return p.verifyPostBuiltinNative(ctx, req, baseProvider, model, aliases, eff, rep)
}

func (p *Plugin) verifyPostBuiltinNative(
	ctx *schemas.BifrostContext,
	req *schemas.BifrostRequest,
	baseProvider schemas.ModelProvider,
	model string,
	aliases []websearchbridge.BootAlias,
	eff EffectivePolicy,
	rep surfaceReport,
) (*schemas.BifrostRequest, *schemas.LLMPluginShortCircuit) {
	clientOpts, err := extractClientSearchOptions(req, wireProtocolFromContext(ctx), p.now)
	if err != nil {
		return req, p.denyShortCircuit(http.StatusBadRequest, "policy_websearch_invalid_domain", err.Error())
	}
	mergedEff, denyAll := mergeClientFiltersIntoPolicy(eff, clientOpts)
	if denyAll {
		return req, p.denyShortCircuit(http.StatusForbidden, "policy_websearch_denied",
			"Intersecting request domain filters with policy produced an empty set.")
	}
	if !postBuiltinNativeSupportsFilters(baseProvider, req.ResponsesRequest != nil, model, aliases, eff, mergedEff, rep, clientOpts) {
		return req, p.denyShortCircuit(http.StatusForbidden, "policy_websearch_filter_unsupported",
			"Target provider cannot enforce all configured websearch policy filters natively.")
	}
	if !needsNativeFilter(baseProvider, model, aliases, mergedEff) && !needsHostedWebFetchFilter(baseProvider, model, aliases, eff, rep) {
		p.reconcilePostBuiltinNativeDecision(ctx, baseProvider, mergedEff, clientOpts)
		setNativeResponseFilterForAttempt(ctx, mergedEff, eff, rep.hasHostedWebFetch)
		rebindRequestExtraParams(ctx, req)
		return req, nil
	}
	if rep.hasUnrewritableRawSearch {
		return req, p.denyShortCircuit(http.StatusForbidden, "policy_websearch_denied",
			"Embedded raw web search tool cannot be rewritten to enforce websearch policy filters.")
	}
	cloned := cloneBifrostRequest(req)
	modified, sc := p.applyNativeFiltersOrDeny(ctx, cloned, nativeFilterSpec{
		baseProvider: baseProvider,
		model:        model,
		aliases:      aliases,
		eff:          mergedEff,
		fetchEff:     eff,
	})
	if sc != nil {
		return req, sc
	}
	p.reconcilePostBuiltinNativeDecision(ctx, baseProvider, mergedEff, clientOpts)
	setNativeResponseFilterForAttempt(ctx, mergedEff, eff, rep.hasHostedWebFetch)
	if modified {
		clearRawPassthrough(ctx, cloned, true)
		rebindRequestExtraParams(ctx, cloned)
		return cloned, nil
	}
	rebindRequestExtraParams(ctx, req)
	return req, nil
}

func postBuiltinNativeSupportsFilters(
	baseProvider schemas.ModelProvider,
	isResponses bool,
	model string,
	aliases []websearchbridge.BootAlias,
	eff, mergedEff EffectivePolicy,
	rep surfaceReport,
	clientOpts clientSearchOptions,
) bool {
	caps := resolveNativeCapabilities(baseProvider, isResponses, model, aliases, rep.hasPreviewWebSearchTool)
	if !nativeSupportsEffectiveFilters(caps, mergedEff, clientOpts.externalWebAccessFalse) {
		return false
	}
	if !aliasesPreserveNative(baseProvider, isResponses, model, aliases, mergedEff, rep.hasPreviewWebSearchTool, clientOpts.externalWebAccessFalse) {
		return false
	}
	if (rep.hasLegacyWebPlugins || rep.hasLegacySearchParams) && needsNativeFilter(baseProvider, model, aliases, mergedEff) {
		return false
	}
	return !rep.hasHostedWebFetch || nativeSupportsHostedWebFetchFilters(baseProvider, model, aliases, eff, rep)
}

func rebindRequestExtraParams(ctx *schemas.BifrostContext, req *schemas.BifrostRequest) {
	if extra := requestExtraParams(req); extra != nil {
		websearchctx.RebindProtectedExtraParams(ctx, extra)
	}
}

func (p *Plugin) reconcilePostBuiltinNativeDecision(
	ctx *schemas.BifrostContext,
	baseProvider schemas.ModelProvider,
	mergedEff EffectivePolicy,
	clientOpts clientSearchOptions,
) {
	d := decisionFromContext(ctx)
	if d == nil || !d.active.Load() {
		p.promoteAttemptOutcomeToNative(ctx, baseProvider)
		return
	}
	if clientOpts.externalWebAccessFalse {
		deactivateDecision(ctx)
		p.promoteAttemptOutcomeToNative(ctx, baseProvider)
		return
	}
	updated := &attemptDecision{
		fallbackIdx:       d.fallbackIdx,
		rootCanceled:      d.rootCanceled,
		syntheticRowCount: d.syntheticRowCount,
		authorizedTools:   d.authorizedTools,
		authorizedNames:   d.authorizedNames,
		pinnedPolicy:      mergedEff,
		clientOpts:        clientOpts,
		actualProvider:    d.actualProvider,
		baseProvider:      d.baseProvider,
		useGateway:        d.useGateway,
		useNative:         true,
		jwtSensitivity:    d.jwtSensitivity,
		edgeInput:         d.edgeInput,
		overrideChain:     d.overrideChain,
	}
	updated.hasHostedWebFetch.Store(d.hasHostedWebFetch.Load())
	updated.active.Store(true)
	d.deactivate()
	ctx.SetValue(attemptDecisionKey{}, updated)
	if !d.useGateway && !d.useNative {
		p.promoteAttemptOutcomeToNative(ctx, baseProvider)
	}
}

func (p *Plugin) promoteAttemptOutcomeToNative(ctx *schemas.BifrostContext, baseProvider schemas.ModelProvider) {
	if ctx == nil {
		return
	}
	st, _ := ctx.Value(attemptOutcomeKey{}).(*attemptOutcomeState)
	if st == nil {
		p.recordRequestOutcome(ctx, outcomeModeNative, string(baseProvider), "")
		return
	}
	if st.mode != outcomeModeNative {
		if st.mode == outcomeModeExtraPending || st.mode == outcomeModeGateway {
			p.gatewayCount.Add(-1)
			p.nativeCount.Add(1)
		}
		st.mode = outcomeModeNative
		if !st.otelEmitted {
			st.otelEmitted = true
			p.addRequestMetric(outcomeModeNative, "allowed", "")
		}
	}
	if state, _ := ctx.Value(requestStateKey{}).(*requestState); state != nil {
		state.setOutcome(outcomeModeNative, string(baseProvider), "")
	}
}

func (p *Plugin) recordPendingExtraOutcome(ctx *schemas.BifrostContext) {
	p.requestsCount.Add(1)
	p.gatewayCount.Add(1)
	if ctx != nil {
		ctx.SetValue(attemptOutcomeKey{}, &attemptOutcomeState{
			mode:        outcomeModeExtraPending,
			otelEmitted: false,
		})
		if state, _ := ctx.Value(requestStateKey{}).(*requestState); state != nil {
			state.setOutcome(outcomeModeGateway, "", "")
		}
	}
}

func (p *Plugin) finalizePendingExtraOutcome(ctx *schemas.BifrostContext) {
	if ctx == nil {
		return
	}
	st, _ := ctx.Value(attemptOutcomeKey{}).(*attemptOutcomeState)
	if st == nil || st.mode != outcomeModeExtraPending || st.otelEmitted {
		return
	}
	st.mode = outcomeModeGateway
	st.otelEmitted = true
	p.addRequestMetric(outcomeModeGateway, "allowed", "")
}

func (p *Plugin) unwindPendingExtraOutcome(ctx *schemas.BifrostContext) {
	if ctx == nil {
		return
	}
	st, _ := ctx.Value(attemptOutcomeKey{}).(*attemptOutcomeState)
	if st == nil || st.mode != outcomeModeExtraPending || st.otelEmitted {
		return
	}
	st.mode = outcomeModeDenied
	st.otelEmitted = true
	p.requestsCount.Add(-1)
	p.gatewayCount.Add(-1)
}

func (p *Plugin) denyShortCircuit(status int, code, msg string) *schemas.LLMPluginShortCircuit {
	p.requestsCount.Add(1)
	p.deniedCount.Add(1)
	p.addRequestMetric(outcomeModeDenied, "denied", code)
	return &schemas.LLMPluginShortCircuit{
		Error: &schemas.BifrostError{
			IsBifrostError: true,
			StatusCode:     new(status),
			AllowFallbacks: new(false),
			Error: &schemas.ErrorField{
				Type:    new(code),
				Code:    new(code),
				Message: msg,
			},
		},
	}
}

func (p *Plugin) recordRequestOutcome(ctx *schemas.BifrostContext, mode, provider, tool string) {
	p.requestsCount.Add(1)
	switch mode {
	case outcomeModeGateway:
		p.gatewayCount.Add(1)
	case outcomeModeNative:
		p.nativeCount.Add(1)
	case outcomeModeStripped:
		p.strippedCount.Add(1)
	}
	p.addRequestMetric(mode, "allowed", "")
	if ctx != nil {
		ctx.SetValue(attemptOutcomeKey{}, &attemptOutcomeState{
			mode:        mode,
			otelEmitted: true,
		})
		if state, _ := ctx.Value(requestStateKey{}).(*requestState); state != nil {
			state.setOutcome(mode, provider, tool)
		}
	}
}

func (p *Plugin) addRequestMetric(mode, outcome, reason string) {
	if p.metrics.requestsTotal != nil {
		attrs := []attribute.KeyValue{
			attribute.String("mode", mode),
			attribute.String("outcome", outcome),
		}
		if reason != "" {
			attrs = append(attrs, attribute.String("reason", reason))
		}
		p.metrics.requestsTotal.Add(context.Background(), 1, metric.WithAttributes(attrs...))
	}
}
