package websearch

import (
	"context"
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	bifrost "github.com/maximhq/bifrost/core"
	"github.com/maximhq/bifrost/core/schemas"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
	"golang.org/x/sync/semaphore"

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
	clientWebSearchName          = "web_search"
	toolTypeFunction             = "function"
	defaultPerCallTimeout        = 15 * time.Second
	defaultMaxConcurrentSearches = 128

	outcomeModeGateway      = "gateway"
	outcomeModeNative       = "native"
	outcomeModeExtraPending = "extra_pending"
	outcomeModeStripped     = "stripped"
	outcomeModeDenied       = "denied"

	jsonFieldType        = "type"
	jsonFieldDescription = "description"
	jsonTypeString       = "string"
)

var (
	toolNameRe        = regexp.MustCompile(`^[a-z][a-z0-9_]{1,63}$`)
	codeModeToolNames = map[string]bool{
		"listToolFiles": true, "readToolFile": true, "getToolDocs": true, "executeToolCode": true,
	}
	livePolicyFields = []string{
		"mode", "default_chain", "llm_provider_modes", "rules", "airgap_mode",
		"vpc_only", "on_denied", "allow_upstream_state", "allowed_domains",
		"blocked_domains", "gateway_max_uses", "max_uses", "sensitivity_levels",
		"default_sensitivity", "max_sensitivity", "allow_client_raise_sensitivity",
		"allow_client_override", "allow_code_execution_search", "allow_web_fetch",
		"allow_x_search", "additional_implicit_search_models", "allowed_extra_params",
	}
	failClosedPolicy = &CompiledPolicy{mode: ModeDeny, onDenied: OnDeniedReject, gatewayRestrictive: true}
)

type noopBridge struct{}

func (noopBridge) CurrentPolicySnapshot() *livepolicy.Snapshot { return nil }
func (noopBridge) BaseProvider(ctx *schemas.BifrostContext, p schemas.ModelProvider) schemas.ModelProvider {
	return schemas.ResolveBaseProvider(ctx, p)
}

func (noopBridge) BootAliases(*schemas.BifrostContext, schemas.ModelProvider, string) []websearchbridge.BootAlias {
	return nil
}

func (noopBridge) PinReviewedBootAliases(*schemas.BifrostContext, schemas.ModelProvider, string) []websearchbridge.BootAlias {
	return nil
}
func (noopBridge) RestoreReviewedBootKeys(*schemas.BifrostContext) {}
func (noopBridge) ModelCaps(*schemas.BifrostContext, schemas.ModelProvider, string) ModelCapabilities {
	return ModelCapabilities{}
}
func (noopBridge) HasPIIOutputGate() bool                             { return false }
func (noopBridge) HasExpectedBodySHA256(*schemas.BifrostContext) bool { return false }
func (noopBridge) HasCodeModeMCPClients() bool                        { return false }
func (noopBridge) StampCacheIsolation(*schemas.BifrostContext)        {}
func (noopBridge) RestoreCacheIsolation(*schemas.BifrostContext)      {}
func (noopBridge) IsCacheIsolated(*schemas.BifrostContext) bool       { return false }
func (noopBridge) MaxAgentDepth() int                                 { return 0 }

type attemptOutcomeState struct {
	mu          sync.Mutex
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
	s.mode, s.provider, s.tool = mode, provider, tool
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

// attemptDecision is a passive per-attempt authorization token pinned on the
// inference BifrostContext. It registers zero context.AfterFunc callbacks.
type attemptDecision struct {
	fallbackIdx       int
	isStream          bool
	active            atomic.Bool
	committed         atomic.Bool
	rootCanceled      func() bool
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
		callID: callID, query: query, status: status, results: slices.Clone(results),
	})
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
	d.lastScanText, d.lastScanCites = "", nil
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
		cached := d.lastScanCites
		d.mu.Unlock()
		return cached
	}
	d.mu.Unlock()

	cites := extractGroundedCitations(text, catalog)
	if cites == nil {
		cites = []groundedCitation{}
	}
	d.mu.Lock()
	d.lastScanText, d.lastScanCites = text, cites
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
	return calls, maps.Clone(d.resultCatalog)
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
	b.WriteString(delta)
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
	if d != nil {
		d.active.Store(false)
		d.committed.Store(true)
	}
}

func (d *attemptDecision) isExecutable(ctx *schemas.BifrostContext) bool {
	if d == nil || !d.active.Load() || ctx == nil || d.fallbackIdx != currentFallbackIdx(ctx) || ctx.Err() != nil {
		return false
	}
	return d.rootCanceled == nil || !d.rootCanceled()
}

func (d *attemptDecision) consumeDiscovery(ctx *schemas.BifrostContext) bool {
	if !d.isExecutable(ctx) || d.committed.Load() {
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
		d.epochSeen, d.lastRetryCount, d.remainingLookups = true, 0, d.syntheticRowCount
	} else if retryCount > d.lastRetryCount {
		d.lastRetryCount, d.remainingLookups = retryCount, d.syntheticRowCount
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

// Plugin implements first-class web search governance, provider-native
// normalization, and gateway-managed search execution.
type Plugin struct {
	cfg            Config
	initialPolicy  *CompiledPolicy
	knownProviders map[string]bool
	registry       *BackendRegistry
	toolSpecs      []SyntheticToolSpec
	extraToolSpecs []SyntheticToolSpec
	toolByName     map[string]SyntheticToolSpec
	searchSem      *semaphore.Weighted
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
	registry, err := NewBackendRegistry(cfg.SearchProviders, deps, opts...)
	if err != nil {
		return nil, err
	}
	knownProviders := registry.ProviderNames()
	toolSpecs, err := validateExtraTools(cfg.Tools, knownProviders)
	if err != nil {
		return nil, err
	}
	toolByName := make(map[string]SyntheticToolSpec, len(toolSpecs))
	for _, s := range toolSpecs {
		toolByName[s.Name] = s
	}
	compiled, err := CompilePolicy(cfg.PolicyConfig, knownProviders)
	if err != nil {
		return nil, err
	}
	logger := deps.Logger
	if logger == nil {
		logger = slog.Default()
	}
	p := &Plugin{
		cfg:            cfg,
		initialPolicy:  compiled,
		knownProviders: knownProviders,
		registry:       registry,
		toolSpecs:      toolSpecs,
		extraToolSpecs: toolSpecs[1:],
		toolByName:     toolByName,
		searchSem:      semaphore.NewWeighted(int64(cfg.MaxConcurrentSearches)),
		logger:         logger,
	}
	if m := deps.Meter; m != nil {
		p.metrics.requestsTotal, _ = m.Int64Counter("o2router.websearch.requests", metric.WithUnit("{request}"))
		p.metrics.backendCallsTotal, _ = m.Int64Counter("o2router.websearch.backend.calls", metric.WithUnit("{call}"))
		p.metrics.backendLatency, _ = m.Float64Histogram("o2router.websearch.backend.latency", metric.WithUnit("s"))
		p.metrics.backendAbandonedTotal, _ = m.Int64Counter("o2router.websearch.backend.abandoned", metric.WithUnit("{call}"))
		p.metrics.inFlight, _ = m.Int64UpDownCounter("o2router.websearch.in_flight", metric.WithUnit("{call}"))
	}
	return p, nil
}

func applyConfigDefaults(cfg *Config) {
	if cfg.MaxResults <= 0 {
		cfg.MaxResults = defaultMaxResults
	}
	cfg.MaxResults = min(cfg.MaxResults, hardMaxResults)
	if cfg.MaxOutputBytes <= 0 {
		cfg.MaxOutputBytes = defaultMaxOutputBytes
	}
	if cfg.PerCallTimeout <= 0 {
		cfg.PerCallTimeout = defaultPerCallTimeout
	}
	if cfg.MaxConcurrentSearches <= 0 {
		cfg.MaxConcurrentSearches = defaultMaxConcurrentSearches
	}
	applyPolicyDefaults(&cfg.PolicyConfig)
}

func validateExtraTools(tools []ToolConfig, knownProviders map[string]bool) ([]SyntheticToolSpec, error) {
	seen := map[string]bool{CanonicalToolName: true}
	specs := make([]SyntheticToolSpec, 0, 1+len(tools))
	specs = append(specs, SyntheticToolSpec{
		Name:        CanonicalToolName,
		Description: "Search the public or configured internal web for current information and return structured results. Cite factual claims inline using markdown links with the exact returned URLs (for example [Title](https://example.com)). Never invent URLs.",
		IsCanonical: true,
	})
	for i, tc := range tools {
		if !toolNameRe.MatchString(tc.Name) {
			return nil, fmt.Errorf("tools[%d]: invalid tool name %q", i, tc.Name)
		}
		if isForbiddenExtraToolName(tc.Name) {
			return nil, fmt.Errorf("tools[%d]: tool name %q is reserved", i, tc.Name)
		}
		if seen[tc.Name] {
			return nil, fmt.Errorf("tools[%d]: duplicate tool name %q", i, tc.Name)
		}
		seen[tc.Name] = true
		if err := validateChainRefs(tc.Chain, knownProviders); err != nil {
			return nil, fmt.Errorf("tools[%d].chain: %w", i, err)
		}
		if tc.MaxUses != nil && *tc.MaxUses < 0 {
			return nil, fmt.Errorf("tools[%d].max_uses must be >= 0", i)
		}
		allowed, blocked, err := validateDomainPair(tc.AllowedDomains, tc.BlockedDomains)
		if err != nil {
			return nil, fmt.Errorf("tools[%d].%w", i, err)
		}
		desc := strings.TrimSpace(tc.Description)
		if desc == "" {
			desc = "Search configured web sources using " + tc.Name + "."
		}
		specs = append(specs, SyntheticToolSpec{
			Name: tc.Name, Description: desc, Chain: slices.Clone(tc.Chain),
			AllowedDomains: allowed, BlockedDomains: blocked, MaxUses: clonePtr(tc.MaxUses),
		})
	}
	return specs, nil
}

func isForbiddenExtraToolName(name string) bool {
	return name == clientWebSearchName || name == CanonicalToolName || name == "bifrost_tool_search" ||
		name == websearchctx.ReservedMCPClientKey ||
		strings.HasPrefix(name, websearchctx.ReservedMCPClientKey+"-") ||
		codeModeToolNames[name]
}

// PolicySection implements plugin.PolicyCompiler.
func (p *Plugin) PolicySection() string { return SectionName }

// PolicyFields implements plugin.PolicyCompiler.
func (p *Plugin) PolicyFields() []string { return slices.Clone(livePolicyFields) }

// CompilePolicy implements plugin.PolicyCompiler.
func (p *Plugin) CompilePolicy(_ context.Context, raw any) (any, error) {
	var pc PolicyConfig
	if err := (plugin.Deps{}).DecodeSection(raw, &pc); err != nil {
		return nil, fmt.Errorf("websearch policy: %w", err)
	}
	return CompilePolicy(pc, p.knownProviders)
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
				"gateway_max_uses", p.cfg.GatewayMaxUses, "max_agent_depth", maxDepth)
		}
	}
}

func (p *Plugin) bridgeOrNoop() Bridge {
	p.bridgeMu.RLock()
	b := p.bridge
	p.bridgeMu.RUnlock()
	if b == nil {
		return noopBridge{}
	}
	return b
}

func (p *Plugin) baseProvider(ctx *schemas.BifrostContext, prov schemas.ModelProvider) schemas.ModelProvider {
	if bp := p.bridgeOrNoop().BaseProvider(ctx, prov); bp != "" {
		return bp
	}
	return schemas.ResolveBaseProvider(ctx, prov)
}

func (p *Plugin) pinReviewedBootAliases(ctx *schemas.BifrostContext, req *schemas.BifrostRequest, prov schemas.ModelProvider, model string) []websearchbridge.BootAlias {
	b := p.bridgeOrNoop()
	if req != nil && strings.TrimSpace(model) != "" && req.ListModelsRequest == nil && !isNonInferenceModelReq(req.RequestType) {
		return b.PinReviewedBootAliases(ctx, prov, model)
	}
	return b.BootAliases(ctx, prov, model)
}

func isNonInferenceModelReq(rt schemas.RequestType) bool {
	switch rt {
	case schemas.ListModelsRequest, schemas.CountTokensRequest, schemas.ResponsesRetrieveRequest,
		schemas.ResponsesRetrieveStreamRequest, schemas.ResponsesDeleteRequest,
		schemas.ResponsesCancelRequest, schemas.ResponsesInputItemsRequest:
		return true
	default:
		return false
	}
}

func (p *Plugin) GetName() string           { return PluginName }
func (p *Plugin) Cleanup() error            { return nil }
func (p *Plugin) AllowWebRTCRealtime() bool { return p.cfg.AllowWebRTCRealtime }
func (p *Plugin) RequiresGatewayExecution() bool {
	return len(p.extraToolSpecs) > 0 || p.initialPolicy.AllowsGatewayExecution()
}

func (p *Plugin) IsSyntheticToolName(n string) bool {
	_, ok := p.toolByName[n]
	return ok
}

func (p *Plugin) IsReservedToolName(n string) bool {
	return buildReservedToolNames(p.toolSpecs, p.bridgeOrNoop().HasCodeModeMCPClients())[n]
}

func (p *Plugin) IsGatewayPolicyRestrictive() bool {
	return p.currentPolicyStrict().IsGatewayRestrictive()
}

func (p *Plugin) AllowsGatewayExecutionAnyPolicy(ctx *schemas.BifrostContext) bool {
	return len(p.extraToolSpecs) > 0 || p.policyForContext(ctx).AllowsGatewayExecution()
}

// SyntheticTools returns the descriptors and JSON schemas for all registered synthetic tools.
func (p *Plugin) SyntheticTools() []websearchbridge.SyntheticTool {
	out := make([]websearchbridge.SyntheticTool, 0, len(p.toolSpecs))
	for _, spec := range p.toolSpecs {
		props := schemas.NewOrderedMapFromPairs(
			schemas.KV("query", map[string]any{jsonFieldType: jsonTypeString, jsonFieldDescription: "Search query string."}),
			schemas.KV("max_results", map[string]any{jsonFieldType: "integer", jsonFieldDescription: "Maximum number of search results to return."}),
			schemas.KV("domains", map[string]any{jsonFieldType: "array", jsonFieldDescription: "Optional list of domains to restrict search results to.", "items": map[string]any{jsonFieldType: jsonTypeString}}),
			schemas.KV("time_range", map[string]any{jsonFieldType: jsonTypeString, jsonFieldDescription: "Optional recency filter.", "enum": []string{timeRangeDay, timeRangeWeek, timeRangeMonth, timeRangeYear}}),
			schemas.KV("country", map[string]any{jsonFieldType: jsonTypeString, jsonFieldDescription: "Optional ISO-3166-1 alpha-2 country code."}),
		)
		out = append(out, websearchbridge.SyntheticTool{
			Name:        spec.Name,
			Description: spec.Description,
			ChatTool: schemas.ChatTool{
				Type: schemas.ChatToolTypeFunction,
				Function: &schemas.ChatToolFunction{
					Name:        spec.Name,
					Description: new(spec.Description),
					Parameters:  &schemas.ToolFunctionParameters{Type: "object", Properties: props, Required: []string{"query"}},
				},
			},
		})
	}
	return out
}

// ConsumeDiscovery returns authorized synthetic tool names during Bifrost's discovery window.
func (p *Plugin) ConsumeDiscovery(ctx *schemas.BifrostContext) []string {
	if d := decisionFromContext(ctx); d != nil && d.consumeDiscovery(ctx) {
		return slices.Clone(d.authorizedNames)
	}
	return nil
}

// Status returns a secret-free runtime summary for /api/o2router/status.
func (p *Plugin) Status() map[string]any { return p.PolicyStatus(nil) }

// PolicyStatus renders status pinned to snap when non-nil.
func (p *Plugin) PolicyStatus(snap *livepolicy.Snapshot) map[string]any {
	cp := p.currentPolicyStrict()
	if snap != nil {
		if cp = compiledPolicyFromSnapshot(snap); cp == nil {
			cp = failClosedPolicy
		}
	}
	tools := make([]string, 0, len(p.toolSpecs))
	for _, s := range p.toolSpecs {
		tools = append(tools, s.Name)
	}
	return map[string]any{
		"enabled": true, "mode": cp.mode, "airgap_mode": cp.airgapMode, "vpc_only": cp.vpcOnly,
		"allow_webrtc_realtime": p.cfg.AllowWebRTCRealtime, "per_call_timeout": p.cfg.PerCallTimeout.String(),
		"max_concurrent_searches": p.cfg.MaxConcurrentSearches, "in_flight": p.inFlightCount.Load(),
		"providers": p.registry.StatusEntries(), "tools": tools,
		"requests_total": p.requestsCount.Load(), "denied_total": p.deniedCount.Load(),
		"gateway_total": p.gatewayCount.Load(), "native_total": p.nativeCount.Load(),
		"stripped_total": p.strippedCount.Load(), "abandoned_total": p.abandonedCount.Load(),
	}
}

func (p *Plugin) currentPolicyStrict() *CompiledPolicy {
	if snap := p.bridgeOrNoop().CurrentPolicySnapshot(); snap != nil {
		if cp := compiledPolicyFromSnapshot(snap); cp != nil {
			return cp
		}
		return failClosedPolicy
	}
	return p.initialPolicy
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
	raw, _ := snap.Lookup(livepolicy.SectionKey(SectionName))
	cp, _ := raw.(*CompiledPolicy)
	return cp
}

func (p *Plugin) HTTPTransportPreAuthHook(_ *schemas.BifrostContext, _ *schemas.HTTPRequest) (*schemas.HTTPResponse, error) {
	return nil, nil
}

func (p *Plugin) HTTPTransportPreHook(ctx *schemas.BifrostContext, req *schemas.HTTPRequest) (*schemas.HTTPResponse, error) {
	if ctx == nil {
		return nil, nil
	}
	var wire wireProtocol
	if req != nil {
		wire = detectWireProtocol(req.Path)
	}
	ctx.SetValue(requestStateKey{}, &requestState{
		edge: websearchctx.EdgeInputFrom(ctx.Root().GetParentCtxWithUserValues()),
		wire: wire,
	})
	return nil, nil
}

func (p *Plugin) HTTPTransportPostHook(ctx *schemas.BifrostContext, _ *schemas.HTTPRequest, _ *schemas.HTTPResponse) error {
	if ctx == nil {
		return nil
	}
	if isAsync, _ := ctx.Value(schemas.BifrostIsAsyncRequest).(bool); !isAsync {
		p.cleanupAttemptContext(ctx)
	}
	return nil
}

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
	p.bridgeOrNoop().RestoreCacheIsolation(ctx)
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

func (p *Plugin) scanRequest(ctx *schemas.BifrostContext, req *schemas.BifrostRequest, eff EffectivePolicy, baseProvider schemas.ModelProvider, restrictive bool, model string, aliases []websearchbridge.BootAlias) surfaceReport {
	return scanRequestSurface(ctx, req, scanOptions{
		eff: eff, baseProvider: baseProvider, restrictive: restrictive,
		isNova2Target: isNova2BedrockTarget(baseProvider, model, aliases),
		reservedNames: buildReservedToolNames(p.toolSpecs, p.bridgeOrNoop().HasCodeModeMCPClients()),
		aliases:       aliases, model: model,
	})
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
	aliases := p.bridgeOrNoop().BootAliases(ctx, provider, model)
	rep := p.scanRequest(ctx, req, eff, baseProvider, eff.IsRestrictive(), model, aliases)
	if rep.denied() {
		return req, p.denyShortCircuit(rep.denyStatus, rep.denyCode, rep.denyMsg), nil
	}
	if eff.IdentityUnresolved && (rep.has(flagSearchSurface) || rep.hasHostedFetchOrX() || len(p.extraToolSpecs) > 0) {
		return req, p.denyShortCircuit(http.StatusForbidden, "policy_websearch_identity_required",
			"Caller identity is required when scoped websearch rules are configured."), nil
	}
	plan := attemptPlan{
		provider: provider, baseProvider: baseProvider, model: model, aliases: aliases,
		eff: eff, fetchEff: eff, edge: edge, jwtSens: jwtSens, rep: rep,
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
	p.cleanupAttemptContext(ctx)
	websearchctx.ResetShadowSuppressed(ctx)
	clearSelectedPromptKeys(ctx)
	if state, _ := ctx.Value(requestStateKey{}).(*requestState); state != nil {
		state.setOutcome("", "", "")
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

func (p *Plugin) resolveEffectivePolicy(ctx *schemas.BifrostContext, cp *CompiledPolicy, provider, baseProvider schemas.ModelProvider) (EffectivePolicy, websearchctx.EdgeInput, string) {
	eff := cp.Evaluate(identity.Resolved(ctx), resolvePolicyTarget(cp, string(provider), string(baseProvider)))
	var edge websearchctx.EdgeInput
	if state, _ := ctx.Value(requestStateKey{}).(*requestState); state != nil {
		edge = state.edge
	} else {
		edge = websearchctx.EdgeInputFrom(ctx)
	}
	jwtSens, _ := websearchctx.JWTSensitivity(ctx)
	return eff, edge, jwtSens
}

func (p *Plugin) checkPreScanGates(ctx *schemas.BifrostContext, req *schemas.BifrostRequest, eff EffectivePolicy, edge websearchctx.EdgeInput, jwtSens string) *schemas.LLMPluginShortCircuit {
	if eff.IdentityUnresolved && eff.HasAnyRestrictiveRule {
		return p.denyShortCircuit(http.StatusForbidden, "policy_websearch_identity_required", "Caller identity is required under restrictive scoped websearch rules.")
	}
	if _, unknownLabel := CheckSensitivity(eff, jwtSens, edge); unknownLabel {
		return p.denyShortCircuit(http.StatusForbidden, "policy_websearch_sensitivity_denied", "Unrecognized sensitivity label.")
	}
	if eff.IsRestrictive() && isRealtimeRequestType(req.RequestType) {
		return p.denyShortCircuit(http.StatusForbidden, "policy_websearch_realtime_denied", "Realtime and WebSocket requests are denied under restrictive websearch policy.")
	}
	if req.SafeguardStage() == 0 && (eff.IsRestrictive() || eff.SearchDenied()) {
		return p.checkSafeguardClassifiers(ctx, eff, edge.SafeguardClassifiers)
	}
	return nil
}

func (p *Plugin) checkSafeguardClassifiers(ctx *schemas.BifrostContext, eff EffectivePolicy, classifiers []string) *schemas.LLMPluginShortCircuit {
	isImplicit := func(m string) bool { return isImplicitSearchModel(m, eff.AdditionalImplicit) }
	for _, raw := range classifiers {
		prov, mod := schemas.ParseModelString(strings.TrimSpace(raw), "")
		if isImplicit(raw) || isImplicit(mod) {
			return p.denyShortCircuit(http.StatusForbidden, errCodePolicyDenied, "Safeguard classifier cannot target an implicit web search model under restrictive policy.")
		}
		if slices.ContainsFunc(p.bridgeOrNoop().BootAliases(ctx, prov, mod), func(a websearchbridge.BootAlias) bool { return aliasMatchesModel(a, isImplicit) }) {
			return p.denyShortCircuit(http.StatusForbidden, errCodePolicyDenied, "Safeguard classifier alias cannot target an implicit web search model under restrictive policy.")
		}
	}
	return nil
}

func hasUnsuppressibleSearch(req *schemas.BifrostRequest, baseProvider schemas.ModelProvider, model string, aliases []websearchbridge.BootAlias, rep surfaceReport, requireStampedDisable bool) bool {
	if rep.has(flagUnrewritableRawSearch | flagNativeToolSearch) {
		return true
	}
	if !rep.has(flagImplicitModelSearch) {
		return false
	}
	if !requireStampedDisable && rep.has(flagColonOnline) {
		return false
	}
	if !canSuppressImplicitSearch(baseProvider, req.ResponsesRequest != nil, model, aliases) {
		return true
	}
	return requireStampedDisable && !hasPerplexityDisableSearch(req)
}

func (p *Plugin) handleSummaryOrSafeguard(ctx *schemas.BifrostContext, req *schemas.BifrostRequest, plan attemptPlan) (*schemas.BifrostRequest, *schemas.LLMPluginShortCircuit, error) {
	if plan.rep.has(flagSearchSurface) {
		if plan.eff.SearchDenied() {
			return req, p.denyShortCircuit(http.StatusForbidden, errCodePolicyDenied, "Web search is denied by policy."), nil
		}
		if plan.eff.IsRestrictive() && hasUnsuppressibleSearch(req, plan.baseProvider, plan.model, plan.aliases, plan.rep, false) {
			return req, p.denyShortCircuit(http.StatusForbidden, errCodePolicyDenied, "Native web search is denied on summary/safeguard calls under restrictive websearch policy."), nil
		}
	}
	out, sc := p.applyHostedWebFetchPolicy(ctx, req, plan.baseProvider, plan.model, plan.aliases, plan.eff, plan.rep)
	if sc != nil {
		return req, sc, nil
	}
	if !plan.eff.IsRestrictive() && (!plan.eff.SearchDenied() || !isPerplexityProvider(plan.baseProvider)) {
		return out, nil, nil
	}
	if out == req {
		out = cloneBifrostRequest(req)
	}
	if (isPerplexityProvider(plan.baseProvider) || plan.rep.has(flagColonOnline)) && stripSearchSurfaces(ctx, out, plan.baseProvider, plan.model, false, false) {
		return req, p.denyShortCircuit(http.StatusForbidden, errCodePolicyDenied, "Embedded raw web search tool cannot be stripped on summary/safeguard calls."), nil
	}
	clearRawPassthrough(ctx, out, true)
	if plan.eff.IsRestrictive() {
		p.bridgeOrNoop().StampCacheIsolation(ctx)
	}
	return out, nil, nil
}

func (p *Plugin) dispatchSearchBranch(ctx *schemas.BifrostContext, req *schemas.BifrostRequest, plan attemptPlan) (*schemas.BifrostRequest, *schemas.LLMPluginShortCircuit, error) {
	sensDenied, _ := CheckSensitivity(plan.eff, plan.jwtSens, plan.edge)
	if sensDenied {
		plan.eff.Denied, plan.eff.Mode = true, ModeDeny
	}
	var overrideChain []string
	if !plan.eff.SearchDenied() {
		var sc *schemas.LLMPluginShortCircuit
		plan.eff, overrideChain, sc = p.applyClientOverrides(plan.eff, plan.edge)
		if sc != nil {
			return req, sc, nil
		}
	}
	plan.fetchEff = plan.eff
	if strings.EqualFold(strings.TrimSpace(plan.edge.WebSearch), "off") {
		plan.eff.Denied, plan.eff.Mode = true, ModeDeny
	}
	activeExtras := p.resolveActiveExtraTools(req, plan.eff, plan.edge, overrideChain)
	if !plan.rep.has(flagSearchSurface) && len(activeExtras) == 0 {
		return p.handleNoSearchBranch(ctx, req, plan)
	}
	if plan.eff.SearchDenied() {
		return p.handleDeniedBranch(ctx, req, plan, sensDenied)
	}
	return p.handleAllowedBranch(ctx, req, plan, overrideChain, activeExtras)
}

func isStoredResponsesReadRequest(req *schemas.BifrostRequest) bool {
	if req == nil {
		return false
	}
	if req.ResponsesRetrieveRequest != nil || req.ResponsesCancelRequest != nil || req.ResponsesInputItemsRequest != nil {
		return true
	}
	switch req.RequestType {
	case schemas.ResponsesRetrieveRequest, schemas.ResponsesRetrieveStreamRequest,
		schemas.ResponsesCancelRequest, schemas.ResponsesInputItemsRequest:
		return true
	default:
		return false
	}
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

func setNativeResponseFilterForAttempt(ctx *schemas.BifrostContext, searchEff, fetchEff EffectivePolicy, hasHostedWebFetch bool) {
	if hasHostedWebFetch {
		setNativeDomainFilter(ctx, fetchEff)
		return
	}
	setNativeDomainFilter(ctx, searchEff)
}

func (p *Plugin) handleNoSearchBranch(ctx *schemas.BifrostContext, req *schemas.BifrostRequest, plan attemptPlan) (*schemas.BifrostRequest, *schemas.LLMPluginShortCircuit, error) {
	out, sc := p.applyHostedWebFetchPolicy(ctx, req, plan.baseProvider, plan.model, plan.aliases, plan.fetchEff, plan.rep)
	if sc != nil {
		return req, sc, nil
	}
	if isStoredResponsesReadRequest(req) {
		setNativeDomainFilter(ctx, plan.fetchEff)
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
			p.bridgeOrNoop().StampCacheIsolation(ctx)
		}
		return out, nil, nil
	}
	if hasPromptHeaderOrSelection(ctx) {
		p.bridgeOrNoop().StampCacheIsolation(ctx)
	}
	return out, nil, nil
}

func needsHostedWebFetchFilter(baseProvider schemas.ModelProvider, model string, aliases []websearchbridge.BootAlias, eff EffectivePolicy, rep surfaceReport) bool {
	return rep.has(flagHostedWebFetch) && (len(eff.AllowedDomains) > 0 || len(eff.BlockedDomains) > 0 || eff.ExplicitMaxUses != nil ||
		(effectiveSearchWireProvider(baseProvider, model, aliases) == schemas.Anthropic && !eff.AllowCodeExecSearch))
}

func nativeSupportsHostedWebFetchFilters(baseProvider schemas.ModelProvider, model string, aliases []websearchbridge.BootAlias, eff EffectivePolicy, rep surfaceReport) bool {
	if !needsHostedWebFetchFilter(baseProvider, model, aliases, eff, rep) {
		return true
	}
	if rep.has(flagUnrewritableWebFetch) || (len(eff.AllowedDomains) > 0 && len(eff.BlockedDomains) > 0) ||
		effectiveSearchWireProvider(baseProvider, model, aliases) != schemas.Anthropic {
		return false
	}
	return !slices.ContainsFunc(aliases, func(a websearchbridge.BootAlias) bool {
		return aliasEffectiveWireProvider(baseProvider, model, a) != schemas.Anthropic
	})
}

func (p *Plugin) checkHostedFetchAndXAllowed(baseProvider schemas.ModelProvider, model string, aliases []websearchbridge.BootAlias, eff EffectivePolicy, rep surfaceReport) *schemas.LLMPluginShortCircuit {
	if rep.has(flagHostedWebFetch) && !eff.AllowWebFetchEffective() {
		return p.denyShortCircuit(http.StatusForbidden, errCodeEgressToolDenied, "Hosted web_fetch tool is denied by websearch policy.")
	}
	if rep.has(flagHostedXSearch) && !eff.AllowXSearchEffective() {
		return p.denyShortCircuit(http.StatusForbidden, errCodeEgressToolDenied, "Hosted x_search tool is denied by websearch policy.")
	}
	if rep.has(flagHostedWebFetch) && !nativeSupportsHostedWebFetchFilters(baseProvider, model, aliases, eff, rep) {
		return p.denyShortCircuit(http.StatusForbidden, "policy_websearch_filter_unsupported", "Target provider cannot enforce configured websearch policy filters on hosted web_fetch.")
	}
	return nil
}

func (p *Plugin) applyNativeFiltersOrDeny(ctx *schemas.BifrostContext, req *schemas.BifrostRequest, spec nativeFilterSpec) (bool, *schemas.LLMPluginShortCircuit) {
	res := applyNativeFilters(ctx, req, spec)
	switch {
	case res.malformed:
		return false, p.denyShortCircuit(http.StatusBadRequest, "policy_websearch_invalid_request", "Malformed web_search_options payload.")
	case res.invalidDomain != "":
		return false, p.denyShortCircuit(http.StatusBadRequest, "policy_websearch_invalid_domain", res.invalidDomain)
	case res.unsupported:
		return false, p.denyShortCircuit(http.StatusForbidden, "policy_websearch_filter_unsupported", "Target provider cannot enforce configured websearch policy filters on hosted web_fetch.")
	case res.denyAll:
		return false, p.denyShortCircuit(http.StatusForbidden, errCodePolicyDenied, "Intersecting request domain filters with policy produced an empty set.")
	default:
		return res.modified, nil
	}
}

func (p *Plugin) applyHostedWebFetchPolicy(ctx *schemas.BifrostContext, req *schemas.BifrostRequest, baseProvider schemas.ModelProvider, model string, aliases []websearchbridge.BootAlias, eff EffectivePolicy, rep surfaceReport) (*schemas.BifrostRequest, *schemas.LLMPluginShortCircuit) {
	if !rep.hasHostedFetchOrX() {
		return req, nil
	}
	if sc := p.checkHostedFetchAndXAllowed(baseProvider, model, aliases, eff, rep); sc != nil {
		return req, sc
	}
	p.bridgeOrNoop().StampCacheIsolation(ctx)
	websearchctx.SuppressShadow(ctx)
	setNativeDomainFilter(ctx, eff)
	if !needsHostedWebFetchFilter(baseProvider, model, aliases, eff, rep) {
		return req, nil
	}
	cloned := cloneBifrostRequest(req)
	modified, sc := p.applyNativeFiltersOrDeny(ctx, cloned, nativeFilterSpec{baseProvider: baseProvider, model: model, aliases: aliases, eff: eff, fetchEff: eff})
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

func (p *Plugin) handleDeniedBranch(ctx *schemas.BifrostContext, req *schemas.BifrostRequest, plan attemptPlan, sensDenied bool) (*schemas.BifrostRequest, *schemas.LLMPluginShortCircuit, error) {
	rep := plan.rep
	unstrippable := rep.has(flagForcedSearch|flagNova2History|flagUnrewritableRawSearch) ||
		(rep.has(flagImplicitModelSearch) && !rep.has(flagColonOnline)) ||
		(rep.has(flagHostedWebFetch) && !plan.fetchEff.AllowWebFetchEffective()) ||
		(rep.has(flagHostedXSearch) && !plan.fetchEff.AllowXSearchEffective())
	if plan.eff.OnDenied != OnDeniedStrip || unstrippable {
		code, msg := errCodePolicyDenied, "Web search is denied by policy."
		if sensDenied {
			code, msg = "policy_websearch_sensitivity_denied", "Web search is denied because request sensitivity exceeds max_sensitivity."
		}
		return req, p.denyShortCircuit(http.StatusForbidden, code, msg), nil
	}
	cloned := cloneBifrostRequest(req)
	if stripSearchSurfaces(ctx, cloned, plan.baseProvider, plan.model, false, true) {
		return req, p.denyShortCircuit(http.StatusForbidden, errCodePolicyDenied, "Embedded raw web search tool cannot be stripped under websearch policy."), nil
	}
	if rep.has(flagHostedWebFetch) {
		var sc *schemas.LLMPluginShortCircuit
		if cloned, sc = p.applyHostedWebFetchPolicy(ctx, cloned, plan.baseProvider, plan.model, plan.aliases, plan.fetchEff, rep); sc != nil {
			return req, sc, nil
		}
	}
	clearRawPassthrough(ctx, cloned, true)
	websearchctx.SuppressShadow(ctx)
	p.bridgeOrNoop().StampCacheIsolation(ctx)
	p.recordRequestOutcome(ctx, outcomeModeStripped, "", "")
	return cloned, nil, nil
}

func (p *Plugin) handleAllowedBranch(ctx *schemas.BifrostContext, req *schemas.BifrostRequest, plan attemptPlan, overrideChain []string, activeExtras []SyntheticToolSpec) (*schemas.BifrostRequest, *schemas.LLMPluginShortCircuit, error) {
	websearchctx.SuppressShadow(ctx)
	clientOpts, err := extractClientSearchOptions(req, wireProtocolFromContext(ctx), p.registry.Now)
	if err != nil {
		return req, p.denyShortCircuit(http.StatusBadRequest, "policy_websearch_invalid_domain", err.Error()), nil
	}
	plan.clientOpts = clientOpts
	if clientOpts.externalWebAccessFalse {
		activeExtras = nil
	}
	mergedEff, denyAll := mergeClientFiltersIntoPolicy(plan.eff, clientOpts)
	if denyAll {
		return req, p.denyShortCircuit(http.StatusForbidden, errCodePolicyDenied, "Intersecting request domain filters with policy produced an empty set."), nil
	}
	plan.eff = mergedEff
	useNative, useGateway, sc := p.chooseExecutionMode(req, plan, overrideChain)
	if sc != nil {
		return req, sc, nil
	}
	if sc := p.validateAllowedSurfaceConstraints(ctx, req, plan, useNative, useGateway); sc != nil {
		return req, sc, nil
	}
	authSpecs := make([]SyntheticToolSpec, 0, 1+len(activeExtras))
	if useGateway {
		authSpecs = append(authSpecs, p.toolSpecs[0])
	}
	authSpecs = append(authSpecs, activeExtras...)
	if len(authSpecs) > 0 {
		return p.activateGatewayTools(ctx, req, plan, overrideChain, useNative, useGateway, authSpecs)
	}
	return p.activatePureNative(ctx, req, plan)
}

func (p *Plugin) validateAllowedSurfaceConstraints(ctx *schemas.BifrostContext, req *schemas.BifrostRequest, plan attemptPlan, useNative, useGateway bool) *schemas.LLMPluginShortCircuit {
	if sc := p.checkHostedFetchAndXAllowed(plan.baseProvider, plan.model, plan.aliases, plan.fetchEff, plan.rep); sc != nil {
		return sc
	}
	if useGateway && plan.rep.has(flagUnrewritableRawSearch) {
		return p.denyShortCircuit(http.StatusForbidden, errCodePolicyDenied, "Embedded raw web search tool cannot be stripped for gateway execution.")
	}
	if useNative && plan.rep.has(flagUnrewritableRawSearch) && needsNativeFilter(plan.baseProvider, plan.model, plan.aliases, plan.eff) {
		return p.denyShortCircuit(http.StatusForbidden, errCodePolicyDenied, "Embedded raw web search tool cannot be rewritten to enforce websearch policy filters.")
	}
	if useGateway && plan.rep.has(flagImplicitModelSearch) && !plan.rep.has(flagColonOnline) && !canSuppressImplicitSearch(plan.baseProvider, req.ResponsesRequest != nil, plan.model, plan.aliases) {
		return p.denyShortCircuit(http.StatusForbidden, errCodePolicyDenied, "Implicit web search model cannot be remapped to gateway search.")
	}
	if plan.rep.has(flagAmbiguousWebSearchChoice) && useGateway {
		return p.denyShortCircuit(http.StatusBadRequest, "policy_websearch_ambiguous_tool_choice", "Ambiguous tool_choice \"web_search\" when both hosted web_search and client function \"web_search\" are declared.")
	}
	if ok, reason := validateForcedChoice(plan.baseProvider, req, plan.model, plan.aliases, plan.rep, p.bridgeOrNoop().ModelCaps(ctx, plan.provider, plan.model), useGateway); !ok {
		return p.denyShortCircuit(http.StatusBadRequest, "policy_websearch_forced_choice_unsupported", reason)
	}
	return nil
}

func intersectModes(a, b string, vpcOnly bool) string {
	return modeFromBits(modeBits(a, vpcOnly) & modeBits(b, vpcOnly))
}

func (p *Plugin) applyClientOverrides(eff EffectivePolicy, edge websearchctx.EdgeInput) (EffectivePolicy, []string, *schemas.LLMPluginShortCircuit) {
	if !eff.AllowClientOverride {
		return eff, nil, nil
	}
	if requestedMode := strings.ToLower(strings.TrimSpace(edge.Mode)); requestedMode != "" {
		if err := validateMode(requestedMode); err != nil {
			return eff, nil, p.denyShortCircuit(http.StatusBadRequest, "policy_websearch_invalid_override", err.Error())
		}
		narrowed := intersectModes(eff.Mode, requestedMode, eff.VPCOnly)
		if narrowed == ModeDeny && requestedMode != ModeDeny {
			return eff, nil, p.denyShortCircuit(http.StatusForbidden, errCodePolicyDenied, "Requested websearch mode conflicts with policy.")
		}
		eff.Mode = narrowed
		eff.Denied = eff.Denied || narrowed == ModeDeny
	}
	if requestedProv := strings.TrimSpace(edge.Provider); requestedProv != "" {
		if !slices.Contains(eff.Chain, requestedProv) {
			return eff, nil, p.denyShortCircuit(http.StatusForbidden, "policy_websearch_provider_denied", fmt.Sprintf("Requested search provider %q is not allowed by policy.", requestedProv))
		}
		return eff, []string{requestedProv}, nil
	}
	return eff, nil, nil
}

func (p *Plugin) chooseExecutionMode(req *schemas.BifrostRequest, plan attemptPlan, overrideChain []string) (useNative, useGateway bool, sc *schemas.LLMPluginShortCircuit) {
	if !plan.rep.has(flagSearchSurface) {
		return false, false, nil
	}
	if plan.clientOpts.externalWebAccessFalse {
		if plan.eff.VPCOnly || plan.eff.Mode == ModeGatewayOnly {
			return false, false, p.denyShortCircuit(http.StatusForbidden, errCodePolicyDenied, "external_web_access=false cannot be satisfied by gateway search.")
		}
		return p.chooseNonVPCMode(req.ResponsesRequest != nil, plan, false)
	}
	eligibleGateway := p.hasEligibleGatewayBackend(plan.eff, overrideChain)
	if plan.eff.VPCOnly {
		if !eligibleGateway {
			return false, false, p.denyShortCircuit(http.StatusForbidden, "policy_websearch_vpc_backend_unavailable", "No VPC-safe gateway search backend is available under vpc_only policy.")
		}
		return false, true, nil
	}
	return p.chooseNonVPCMode(req.ResponsesRequest != nil, plan, eligibleGateway)
}

func (p *Plugin) chooseNonVPCMode(isResponses bool, plan attemptPlan, eligibleGateway bool) (useNative, useGateway bool, sc *schemas.LLMPluginShortCircuit) {
	hasPreview := plan.rep.has(flagPreviewWebSearchTool)
	caps := resolveNativeCapabilities(plan.baseProvider, isResponses, plan.model, plan.aliases, hasPreview)
	aliasesOK := aliasesPreserveNative(plan.baseProvider, isResponses, plan.model, plan.aliases, plan.eff, hasPreview, plan.clientOpts.externalWebAccessFalse)
	filtersOK := nativeSupportsEffectiveFilters(caps, plan.eff, plan.clientOpts.externalWebAccessFalse) &&
		(!plan.rep.has(flagLegacyWebPlugins|flagLegacySearchParams) || !needsNativeFilter(plan.baseProvider, plan.model, plan.aliases, plan.eff))
	switch plan.eff.Mode {
	case ModeGatewayOnly:
		if !eligibleGateway {
			return false, false, p.denyShortCircuit(http.StatusForbidden, errCodePolicyDenied, "Gateway-only search mode requires an available gateway search backend.")
		}
		return false, true, nil
	case ModeNativeOnly:
		if !caps.supported || !aliasesOK {
			return false, false, p.denyShortCircuit(http.StatusForbidden, "policy_websearch_native_unavailable", "Native web search is not supported by the target provider/model.")
		}
		if !filtersOK {
			return false, false, p.denyShortCircuit(http.StatusForbidden, "policy_websearch_filter_unsupported", "Target provider cannot enforce all configured websearch policy filters natively.")
		}
		return true, false, nil
	default:
		if caps.supported && aliasesOK && filtersOK {
			return true, false, nil
		}
		if !eligibleGateway {
			return false, false, p.denyShortCircuit(http.StatusForbidden, errCodePolicyDenied, "Native search is unavailable or cannot enforce policy filters and no gateway backend is enabled.")
		}
		return false, true, nil
	}
}

func aliasesPreserveNative(baseProvider schemas.ModelProvider, isResponses bool, model string, aliases []websearchbridge.BootAlias, eff EffectivePolicy, hasPreviewTool, externalWebAccessFalse bool) bool {
	for _, a := range aliases {
		wire := aliasEffectiveWireProvider(baseProvider, model, a)
		targetModel := aliasEffectiveModel(model, a)
		if a.ModelID != "" && (wire == schemas.Perplexity || (isGeminiOrVertexProvider(wire) && isGeminiInteractionsAgentModel(a.ModelID))) {
			targetModel = a.ModelID
		}
		if !nativeSupportsEffectiveFilters(resolveNativeCapabilitiesForWire(wire, isResponses, targetModel, hasPreviewTool), eff, externalWebAccessFalse) {
			return false
		}
	}
	return true
}

func needsNativeFilter(baseProvider schemas.ModelProvider, model string, aliases []websearchbridge.BootAlias, eff EffectivePolicy) bool {
	return len(eff.AllowedDomains) > 0 || len(eff.BlockedDomains) > 0 || eff.ExplicitMaxUses != nil ||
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
	if len(p.extraToolSpecs) == 0 || eff.SearchDenied() || eff.Mode == ModeNativeOnly ||
		(req.ChatRequest == nil && req.ResponsesRequest == nil) || strings.EqualFold(strings.TrimSpace(edge.WebSearch), "off") {
		return nil
	}
	var out []SyntheticToolSpec
	for _, spec := range p.extraToolSpecs {
		if p.registry.HasEligible(resolveToolChainFor(eff.Chain, spec, overrideChain), eff.VPCOnly) {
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
	return p.registry.HasEligible(chain, eff.VPCOnly)
}

func (p *Plugin) activateGatewayTools(ctx *schemas.BifrostContext, req *schemas.BifrostRequest, plan attemptPlan, overrideChain []string, useNative, useGateway bool, authSpecs []SyntheticToolSpec) (*schemas.BifrostRequest, *schemas.LLMPluginShortCircuit, error) {
	if sc := p.checkGatewayGuards(ctx, req); sc != nil {
		return req, sc, nil
	}
	cloned := cloneBifrostRequest(req)
	switch {
	case useGateway:
		if stripSearchSurfaces(ctx, cloned, plan.baseProvider, plan.model, plan.rep.has(flagNova2History), false) {
			return req, p.denyShortCircuit(http.StatusForbidden, errCodePolicyDenied, "Embedded raw web search tool cannot be stripped for gateway execution."), nil
		}
		remapSearchToolChoice(cloned, plan.rep.has(flagClientWebSearchFunc))
		if sc := p.applyHostedWebFetchAttemptFilter(ctx, cloned, plan); sc != nil {
			return req, sc, nil
		}
	case useNative:
		if _, sc := p.applyNativeFiltersOrDeny(ctx, cloned, nativeFilterSpec{baseProvider: plan.baseProvider, model: plan.model, aliases: plan.aliases, eff: plan.eff, fetchEff: plan.fetchEff}); sc != nil {
			return req, sc, nil
		}
		setNativeResponseFilterForAttempt(ctx, plan.eff, plan.fetchEff, plan.rep.has(flagHostedWebFetch))
	default:
		if sc := p.applyHostedWebFetchAttemptFilter(ctx, cloned, plan); sc != nil {
			return req, sc, nil
		}
		if isPerplexityProvider(plan.baseProvider) && (plan.eff.IsRestrictive() || plan.eff.SearchDenied()) {
			stampPerplexityDisableSearch(ctx, cloned, plan.baseProvider, plan.model)
		}
	}
	clearRawPassthrough(ctx, cloned, true)
	p.bridgeOrNoop().StampCacheIsolation(ctx)
	ctx.SetValue(attemptDecisionKey{}, p.newAttemptDecision(ctx, req.RequestType, plan, overrideChain, useNative, useGateway, authSpecs))
	if !useGateway && !useNative {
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

func (p *Plugin) applyHostedWebFetchAttemptFilter(ctx *schemas.BifrostContext, cloned *schemas.BifrostRequest, plan attemptPlan) *schemas.LLMPluginShortCircuit {
	if !plan.rep.has(flagHostedWebFetch) {
		return nil
	}
	setNativeDomainFilter(ctx, plan.fetchEff)
	if !needsHostedWebFetchFilter(plan.baseProvider, plan.model, plan.aliases, plan.fetchEff, plan.rep) {
		return nil
	}
	_, sc := p.applyNativeFiltersOrDeny(ctx, cloned, nativeFilterSpec{baseProvider: plan.baseProvider, model: plan.model, aliases: plan.aliases, eff: plan.fetchEff, fetchEff: plan.fetchEff})
	return sc
}

func hasUnsupportedResponsesGatewayParams(rp *schemas.ResponsesParameters) bool {
	if rp == nil {
		return false
	}
	return (rp.PreviousResponseID != nil && strings.TrimSpace(*rp.PreviousResponseID) != "") ||
		rp.Conversation != nil || (rp.Background != nil && *rp.Background) || rp.BackgroundOptions != nil
}

func (p *Plugin) checkGatewayGuards(ctx *schemas.BifrostContext, req *schemas.BifrostRequest) *schemas.LLMPluginShortCircuit {
	if req.ChatRequest != nil && req.ChatRequest.Params != nil && req.ChatRequest.Params.N != nil && *req.ChatRequest.Params.N > 1 {
		return p.denyShortCircuit(http.StatusBadRequest, "policy_websearch_unsupported_param", "Gateway web search does not support Chat completions with n > 1.")
	}
	if req.ResponsesRequest != nil && hasUnsupportedResponsesGatewayParams(req.ResponsesRequest.Params) {
		return p.denyShortCircuit(http.StatusBadRequest, "policy_websearch_unsupported_param", "Gateway web search does not support previous_response_id, conversation, or background Responses requests.")
	}
	b := p.bridgeOrNoop()
	if b.HasExpectedBodySHA256(ctx) {
		return p.denyShortCircuit(http.StatusBadRequest, "policy_websearch_unsupported_param", "Gateway web search cannot be combined with provider_relay expected_body_sha256 pinning.")
	}
	if req.RequestType == schemas.ResponsesStreamRequest && b.HasPIIOutputGate() {
		return p.denyShortCircuit(http.StatusBadRequest, "policy_websearch_responses_stream_pii_unsupported", "Gateway web search on streaming Responses requests is not supported while PII output redaction is enabled.")
	}
	return nil
}

func (p *Plugin) newAttemptDecision(ctx *schemas.BifrostContext, rt schemas.RequestType, plan attemptPlan, overrideChain []string, useNative, useGateway bool, authSpecs []SyntheticToolSpec) *attemptDecision {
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
		fallbackIdx: currentFallbackIdx(ctx), isStream: bifrost.IsStreamRequestType(rt),
		rootCanceled: rootCanceled, syntheticRowCount: len(p.toolSpecs),
		authorizedTools: authMap, authorizedNames: authNames, pinnedPolicy: plan.eff,
		clientOpts: plan.clientOpts, actualProvider: string(plan.provider), baseProvider: string(plan.baseProvider),
		useGateway: useGateway, useNative: useNative, jwtSensitivity: plan.jwtSens,
		edgeInput: plan.edge, overrideChain: slices.Clone(overrideChain),
	}
	d.hasHostedWebFetch.Store(plan.rep.has(flagHostedWebFetch))
	d.active.Store(true)
	return d
}

func wireProtocolFromContext(ctx *schemas.BifrostContext) wireProtocol {
	if state, _ := ctx.Value(requestStateKey{}).(*requestState); state != nil {
		return state.wire
	}
	return wireOpenAI
}

func (p *Plugin) activatePureNative(ctx *schemas.BifrostContext, req *schemas.BifrostRequest, plan attemptPlan) (*schemas.BifrostRequest, *schemas.LLMPluginShortCircuit, error) {
	cloned := cloneBifrostRequest(req)
	modified, sc := p.applyNativeFiltersOrDeny(ctx, cloned, nativeFilterSpec{baseProvider: plan.baseProvider, model: plan.model, aliases: plan.aliases, eff: plan.eff, fetchEff: plan.fetchEff})
	if sc != nil {
		return req, sc, nil
	}
	setNativeResponseFilterForAttempt(ctx, plan.eff, plan.fetchEff, plan.rep.has(flagHostedWebFetch))
	out := req
	if modified || plan.eff.IsRestrictive() {
		out = cloned
		clearRawPassthrough(ctx, out, true)
	}
	p.bridgeOrNoop().StampCacheIsolation(ctx)
	p.recordRequestOutcome(ctx, outcomeModeNative, string(plan.baseProvider), "")
	return out, nil, nil
}

func detectStreamFilterTargets(resp *schemas.BifrostResponse) (annAdded, renderedPart bool) {
	if resp == nil || resp.ResponsesStreamResponse == nil {
		return false, false
	}
	ev := resp.ResponsesStreamResponse
	annAdded = ev.Type == schemas.ResponsesStreamResponseTypeOutputTextAnnotationAdded && ev.Annotation != nil
	renderedPart = ev.Part != nil && isRenderedContentBlock(*ev.Part)
	return annAdded, renderedPart
}

func streamFilterTargetDropped(origAnnAdded, origRenderedPart bool, resp *schemas.BifrostResponse) bool {
	if resp == nil || resp.ResponsesStreamResponse == nil {
		return false
	}
	ev := resp.ResponsesStreamResponse
	return (origAnnAdded && ev.Annotation == nil) || (origRenderedPart && ev.Part == nil)
}

func isStreamResponse(d *attemptDecision, resp *schemas.BifrostResponse, bifrostErr *schemas.BifrostError) bool {
	return (d != nil && d.isStream) ||
		(resp != nil && resp.ResponsesStreamResponse != nil) ||
		(bifrostErr != nil && bifrost.IsStreamRequestType(bifrostErr.ExtraFields.RequestType))
}

// PostLLMHook synthesizes grounded gateway URL citations and web_search_call
// items, filters disallowed native citation domains, commits streaming
// decisions, cleans up attempt state on terminal completion, and prevents
// post-search fallback.
func (p *Plugin) PostLLMHook(ctx *schemas.BifrostContext, resp *schemas.BifrostResponse, bifrostErr *schemas.BifrostError) (*schemas.BifrostResponse, *schemas.BifrostError, error) {
	d := decisionFromContext(ctx)
	isStream := isStreamResponse(d, resp, bifrostErr)
	isFinal := bifrost.IsFinalChunk(ctx)
	origAnnAdded, origRenderedPart := detectStreamFilterTargets(resp)

	if bifrostErr == nil && resp != nil {
		if d != nil && d.active.Load() {
			resp = applyGatewayCitations(resp, d, isStream, isFinal)
		}
		if nf, _ := ctx.Value(nativeFilterKey{}).(*nativeDomainFilter); nf != nil {
			resp = filterNativeResponseCitations(resp, nf.allowedDomains, nf.allowedDenyAll, nf.blockedDomains)
		}
	}
	if isStream && bifrostErr == nil && !isFinal {
		if streamFilterTargetDropped(origAnnAdded, origRenderedPart, resp) {
			return nil, &schemas.BifrostError{StreamControl: &schemas.StreamControl{SkipStream: new(true)}}, nil
		}
		if d != nil && d.active.Load() && settle.HasOutput(resp) {
			d.committed.Store(true)
		}
		return resp, bifrostErr, nil
	}
	p.cleanupAttemptContext(ctx)
	return resp, blockPostSearchFallback(ctx, bifrostErr), nil
}

func (p *Plugin) cleanupAttemptContext(ctx *schemas.BifrostContext) {
	p.finalizePendingExtraOutcome(ctx)
	deactivateDecision(ctx)
	if ctx != nil {
		ctx.ClearValue(attemptOutcomeKey{})
		ctx.ClearValue(nativeFilterKey{})
		websearchctx.SetRetryRestore(ctx, nil)
	}
	b := p.bridgeOrNoop()
	b.RestoreCacheIsolation(ctx)
	b.RestoreReviewedBootKeys(ctx)
}

func blockPostSearchFallback(ctx *schemas.BifrostContext, bifrostErr *schemas.BifrostError) *schemas.BifrostError {
	if bifrostErr == nil || !websearchctx.Executed(ctx) || (bifrostErr.AllowFallbacks != nil && !*bifrostErr.AllowFallbacks) {
		return bifrostErr
	}
	cp := *bifrostErr
	cp.AllowFallbacks = new(false)
	return &cp
}

// InspectCacheGuard runs after builtin prompts/governance/routing and before
// semanticcache to stamp cache isolation if a post--190 builtin introduced
// search or prompt state or resolved a restrictive policy.
func (p *Plugin) InspectCacheGuard(ctx *schemas.BifrostContext, req *schemas.BifrostRequest) {
	b := p.bridgeOrNoop()
	if ctx == nil || req == nil || req.ListModelsRequest != nil || b.IsCacheIsolated(ctx) {
		return
	}
	if id, _ := ctx.Value(schemas.BifrostContextKeySelectedPromptID).(string); id != "" {
		b.StampCacheIsolation(ctx)
		return
	}
	if ver, _ := ctx.Value(schemas.BifrostContextKeySelectedPromptVersion).(string); ver != "" {
		b.StampCacheIsolation(ctx)
		return
	}
	cp := p.policyForContext(ctx)
	provider, model, _ := req.GetRequestFields()
	baseProvider := p.baseProvider(ctx, provider)
	eff, _, _ := p.resolveEffectivePolicy(ctx, cp, provider, baseProvider)
	if eff.IsRestrictive() {
		b.StampCacheIsolation(ctx)
		return
	}
	aliases := b.BootAliases(ctx, provider, model)
	rep := p.scanRequest(ctx, req, eff, baseProvider, false, model, aliases)
	if rep.has(flagSearchSurface) || rep.hasHostedFetchOrX() {
		b.StampCacheIsolation(ctx)
		websearchctx.SuppressShadow(ctx)
	}
}

// VerifyPostBuiltin runs at PostBuiltin (-520) and short-circuits any policy
// violation or enforces native filters copy-on-write after builtin mutations.
func (p *Plugin) VerifyPostBuiltin(ctx *schemas.BifrostContext, req *schemas.BifrostRequest) (*schemas.BifrostRequest, *schemas.LLMPluginShortCircuit) {
	if ctx == nil || req == nil || req.ListModelsRequest != nil || req.CountTokensRequest != nil || req.RequestType == schemas.CountTokensRequest {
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
		eff.Denied, eff.Mode = true, ModeDeny
	}
	scanRestrictive := eff.IsRestrictive()
	webSearchOff := strings.EqualFold(strings.TrimSpace(edge.WebSearch), "off")
	if !eff.SearchDenied() {
		var sc *schemas.LLMPluginShortCircuit
		if eff, _, sc = p.applyClientOverrides(eff, edge); sc != nil {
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

func (p *Plugin) verifyNoNativeSearchForGateway(ctx *schemas.BifrostContext, req *schemas.BifrostRequest, baseProvider schemas.ModelProvider, model string, aliases []websearchbridge.BootAlias, rep surfaceReport, nativeMsg, implicitMsg string) *schemas.LLMPluginShortCircuit {
	if rep.has(flagNativeToolSearch) {
		return p.denyShortCircuit(http.StatusForbidden, errCodePolicyDenied, nativeMsg)
	}
	if rep.has(flagImplicitModelSearch) {
		if !canSuppressImplicitSearch(baseProvider, req.ResponsesRequest != nil, model, aliases) || !hasPerplexityDisableSearch(req) {
			return p.denyShortCircuit(http.StatusForbidden, errCodePolicyDenied, implicitMsg)
		}
		setPerplexityExtraParam(ctx, req, extraParamDisableSearch, true)
	}
	return nil
}

func (p *Plugin) verifyPostBuiltinPolicy(ctx *schemas.BifrostContext, req *schemas.BifrostRequest, baseProvider schemas.ModelProvider, model string, aliases []websearchbridge.BootAlias, eff EffectivePolicy, rep surfaceReport, sensDenied, webSearchOff bool) *schemas.LLMPluginShortCircuit {
	if rep.denied() {
		return p.denyShortCircuit(rep.denyStatus, rep.denyCode, rep.denyMsg)
	}
	if eff.IdentityUnresolved && (rep.has(flagSearchSurface) || rep.hasHostedFetchOrX() || len(p.extraToolSpecs) > 0) {
		return p.denyShortCircuit(http.StatusForbidden, "policy_websearch_identity_required", "Caller identity is required when scoped websearch rules are configured.")
	}
	if (eff.SearchDenied() || webSearchOff) && rep.has(flagSearchSurface) {
		code := errCodePolicyDenied
		if sensDenied {
			code = "policy_websearch_sensitivity_denied"
		}
		return p.denyShortCircuit(http.StatusForbidden, code, "Web search is denied by policy.")
	}
	if websearchctx.IsProtectedExtraParam(ctx, extraParamDisableSearch, true) {
		if !hasPerplexityDisableSearch(req) {
			return p.denyShortCircuit(http.StatusForbidden, errCodePolicyDenied, "Perplexity disable_search cannot be removed after websearch policy evaluation.")
		}
		rebindRequestExtraParams(ctx, req)
	}
	if eff.VPCOnly || eff.Mode == ModeGatewayOnly {
		return p.verifyNoNativeSearchForGateway(ctx, req, baseProvider, model, aliases, rep,
			"Native web search is denied under gateway_only or vpc_only policy.",
			"Implicit web search cannot be guaranteed disabled under gateway_only or vpc_only policy.")
	}
	return nil
}

func (p *Plugin) verifyPostBuiltinSurface(ctx *schemas.BifrostContext, req *schemas.BifrostRequest, provider, baseProvider schemas.ModelProvider, model string, eff EffectivePolicy, scanRestrictive, sensDenied, webSearchOff bool) (*schemas.BifrostRequest, *schemas.LLMPluginShortCircuit) {
	aliases := p.pinReviewedBootAliases(ctx, req, provider, model)
	rep := p.scanRequest(ctx, req, eff, baseProvider, scanRestrictive, model, aliases)
	if sc := p.verifyPostBuiltinPolicy(ctx, req, baseProvider, model, aliases, eff, rep, sensDenied, webSearchOff); sc != nil {
		return req, sc
	}
	if out, sc, handled := p.verifyPostBuiltinActiveDecision(ctx, req, baseProvider, model, aliases, eff, rep); handled {
		return out, sc
	}
	if req.SafeguardStage() != 0 || compactapi.IsSummaryCall(ctx) {
		return p.verifyPostBuiltinSummaryOrSafeguard(ctx, req, baseProvider, model, aliases, eff, rep)
	}
	if !rep.has(flagSearchSurface) {
		out, sc := p.applyHostedWebFetchPolicy(ctx, req, baseProvider, model, aliases, eff, rep)
		if sc == nil {
			if isStoredResponsesReadRequest(req) {
				setNativeDomainFilter(ctx, eff)
			}
			p.finalizePendingExtraOutcome(ctx)
		}
		return out, sc
	}
	websearchctx.SuppressShadow(ctx)
	return p.verifyPostBuiltinNative(ctx, req, baseProvider, model, aliases, eff, rep)
}

func (p *Plugin) verifyPostBuiltinActiveDecision(ctx *schemas.BifrostContext, req *schemas.BifrostRequest, baseProvider schemas.ModelProvider, model string, aliases []websearchbridge.BootAlias, eff EffectivePolicy, rep surfaceReport) (*schemas.BifrostRequest, *schemas.LLMPluginShortCircuit, bool) {
	d := decisionFromContext(ctx)
	if d == nil || !d.active.Load() {
		return req, nil, false
	}
	if rep.has(flagHostedWebFetch) {
		d.hasHostedWebFetch.Store(true)
	}
	if sc := p.checkGatewayGuards(ctx, req); sc != nil {
		return req, sc, true
	}
	if !d.useGateway {
		return req, nil, false
	}
	if sc := p.verifyNoNativeSearchForGateway(ctx, req, baseProvider, model, aliases, rep,
		"Native web search cannot be re-enabled on a gateway-selected attempt.",
		"Implicit web search cannot be re-enabled on a gateway-selected attempt."); sc != nil {
		return req, sc, true
	}
	out, fsc := p.applyHostedWebFetchPolicy(ctx, req, baseProvider, model, aliases, eff, rep)
	if fsc != nil {
		return req, fsc, true
	}
	rebindRequestExtraParams(ctx, out)
	p.finalizePendingExtraOutcome(ctx)
	return out, nil, true
}

func (p *Plugin) verifyPostBuiltinSummaryOrSafeguard(ctx *schemas.BifrostContext, req *schemas.BifrostRequest, baseProvider schemas.ModelProvider, model string, aliases []websearchbridge.BootAlias, eff EffectivePolicy, rep surfaceReport) (*schemas.BifrostRequest, *schemas.LLMPluginShortCircuit) {
	if eff.IsRestrictive() && rep.has(flagSearchSurface) && hasUnsuppressibleSearch(req, baseProvider, model, aliases, rep, true) {
		return req, p.denyShortCircuit(http.StatusForbidden, errCodePolicyDenied, "Native web search is denied on summary/safeguard calls under restrictive websearch policy.")
	}
	if isPerplexityProvider(baseProvider) && hasPerplexityDisableSearch(req) {
		setPerplexityExtraParam(ctx, req, extraParamDisableSearch, true)
	}
	out, fsc := p.applyHostedWebFetchPolicy(ctx, req, baseProvider, model, aliases, eff, rep)
	if fsc != nil {
		return req, fsc
	}
	rebindRequestExtraParams(ctx, out)
	p.finalizePendingExtraOutcome(ctx)
	return out, nil
}

func (p *Plugin) verifyPostBuiltinNative(ctx *schemas.BifrostContext, req *schemas.BifrostRequest, baseProvider schemas.ModelProvider, model string, aliases []websearchbridge.BootAlias, eff EffectivePolicy, rep surfaceReport) (*schemas.BifrostRequest, *schemas.LLMPluginShortCircuit) {
	clientOpts, err := extractClientSearchOptions(req, wireProtocolFromContext(ctx), p.registry.Now)
	if err != nil {
		return req, p.denyShortCircuit(http.StatusBadRequest, "policy_websearch_invalid_domain", err.Error())
	}
	mergedEff, denyAll := mergeClientFiltersIntoPolicy(eff, clientOpts)
	if denyAll {
		return req, p.denyShortCircuit(http.StatusForbidden, errCodePolicyDenied, "Intersecting request domain filters with policy produced an empty set.")
	}
	isResp := req.ResponsesRequest != nil
	hasPreview := rep.has(flagPreviewWebSearchTool)
	caps := resolveNativeCapabilities(baseProvider, isResp, model, aliases, hasPreview)
	if !nativeSupportsEffectiveFilters(caps, mergedEff, clientOpts.externalWebAccessFalse) ||
		!aliasesPreserveNative(baseProvider, isResp, model, aliases, mergedEff, hasPreview, clientOpts.externalWebAccessFalse) ||
		(rep.has(flagLegacyWebPlugins|flagLegacySearchParams) && needsNativeFilter(baseProvider, model, aliases, mergedEff)) ||
		(rep.has(flagHostedWebFetch) && !nativeSupportsHostedWebFetchFilters(baseProvider, model, aliases, eff, rep)) {
		return req, p.denyShortCircuit(http.StatusForbidden, "policy_websearch_filter_unsupported", "Target provider cannot enforce all configured websearch policy filters natively.")
	}
	if !needsNativeFilter(baseProvider, model, aliases, mergedEff) && !needsHostedWebFetchFilter(baseProvider, model, aliases, eff, rep) {
		p.reconcilePostBuiltinNativeDecision(ctx, baseProvider, mergedEff, clientOpts)
		setNativeResponseFilterForAttempt(ctx, mergedEff, eff, rep.has(flagHostedWebFetch))
		rebindRequestExtraParams(ctx, req)
		return req, nil
	}
	if rep.has(flagUnrewritableRawSearch) {
		return req, p.denyShortCircuit(http.StatusForbidden, errCodePolicyDenied, "Embedded raw web search tool cannot be rewritten to enforce websearch policy filters.")
	}
	cloned := cloneBifrostRequest(req)
	modified, sc := p.applyNativeFiltersOrDeny(ctx, cloned, nativeFilterSpec{baseProvider: baseProvider, model: model, aliases: aliases, eff: mergedEff, fetchEff: eff})
	if sc != nil {
		return req, sc
	}
	p.reconcilePostBuiltinNativeDecision(ctx, baseProvider, mergedEff, clientOpts)
	setNativeResponseFilterForAttempt(ctx, mergedEff, eff, rep.has(flagHostedWebFetch))
	if modified {
		clearRawPassthrough(ctx, cloned, true)
		rebindRequestExtraParams(ctx, cloned)
		return cloned, nil
	}
	rebindRequestExtraParams(ctx, req)
	return req, nil
}

func rebindRequestExtraParams(ctx *schemas.BifrostContext, req *schemas.BifrostRequest) {
	if extra := requestExtraParams(req); extra != nil {
		websearchctx.RebindProtectedExtraParams(ctx, extra)
	}
}

func (p *Plugin) reconcilePostBuiltinNativeDecision(ctx *schemas.BifrostContext, baseProvider schemas.ModelProvider, mergedEff EffectivePolicy, clientOpts clientSearchOptions) {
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
		fallbackIdx: d.fallbackIdx, isStream: d.isStream, rootCanceled: d.rootCanceled,
		syntheticRowCount: d.syntheticRowCount, authorizedTools: d.authorizedTools,
		authorizedNames: d.authorizedNames, pinnedPolicy: mergedEff, clientOpts: clientOpts,
		actualProvider: d.actualProvider, baseProvider: d.baseProvider,
		useGateway: d.useGateway, useNative: true, jwtSensitivity: d.jwtSensitivity,
		edgeInput: d.edgeInput, overrideChain: d.overrideChain,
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
	emitNative := false
	st.mu.Lock()
	if st.mode != outcomeModeNative {
		if st.mode == outcomeModeExtraPending || st.mode == outcomeModeGateway {
			p.gatewayCount.Add(-1)
			p.nativeCount.Add(1)
		}
		st.mode = outcomeModeNative
		if !st.otelEmitted {
			st.otelEmitted, emitNative = true, true
		}
	}
	st.mu.Unlock()
	if emitNative {
		p.addRequestMetric(outcomeModeNative, "allowed", "")
	}
	if state, _ := ctx.Value(requestStateKey{}).(*requestState); state != nil {
		state.setOutcome(outcomeModeNative, string(baseProvider), "")
	}
}

func (p *Plugin) recordPendingExtraOutcome(ctx *schemas.BifrostContext) {
	p.requestsCount.Add(1)
	p.gatewayCount.Add(1)
	if ctx != nil {
		ctx.SetValue(attemptOutcomeKey{}, &attemptOutcomeState{mode: outcomeModeExtraPending})
		if state, _ := ctx.Value(requestStateKey{}).(*requestState); state != nil {
			state.setOutcome(outcomeModeGateway, "", "")
		}
	}
}

func (p *Plugin) finalizePendingExtraOutcome(ctx *schemas.BifrostContext) {
	st, _ := ctx.Value(attemptOutcomeKey{}).(*attemptOutcomeState)
	if st == nil {
		return
	}
	st.mu.Lock()
	if st.mode != outcomeModeExtraPending || st.otelEmitted {
		st.mu.Unlock()
		return
	}
	st.mode, st.otelEmitted = outcomeModeGateway, true
	st.mu.Unlock()
	p.addRequestMetric(outcomeModeGateway, "allowed", "")
}

func (p *Plugin) unwindPendingExtraOutcome(ctx *schemas.BifrostContext) {
	st, _ := ctx.Value(attemptOutcomeKey{}).(*attemptOutcomeState)
	if st == nil {
		return
	}
	st.mu.Lock()
	if st.mode != outcomeModeExtraPending || st.otelEmitted {
		st.mu.Unlock()
		return
	}
	st.mode, st.otelEmitted = outcomeModeDenied, true
	st.mu.Unlock()
	p.requestsCount.Add(-1)
	p.gatewayCount.Add(-1)
}

func (p *Plugin) denyShortCircuit(status int, code, msg string) *schemas.LLMPluginShortCircuit {
	p.requestsCount.Add(1)
	p.deniedCount.Add(1)
	p.addRequestMetric(outcomeModeDenied, "denied", code)
	return &schemas.LLMPluginShortCircuit{
		Error: &schemas.BifrostError{
			IsBifrostError: true, StatusCode: new(status), AllowFallbacks: new(false),
			Error: &schemas.ErrorField{Type: new(code), Code: new(code), Message: msg},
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
		ctx.SetValue(attemptOutcomeKey{}, &attemptOutcomeState{mode: mode, otelEmitted: true})
		if state, _ := ctx.Value(requestStateKey{}).(*requestState); state != nil {
			state.setOutcome(mode, provider, tool)
		}
	}
}

func (p *Plugin) addRequestMetric(mode, outcome, reason string) {
	if p.metrics.requestsTotal == nil {
		return
	}
	attrs := []attribute.KeyValue{attribute.String("mode", mode), attribute.String("outcome", outcome)}
	if reason != "" {
		attrs = append(attrs, attribute.String("reason", reason))
	}
	p.metrics.requestsTotal.Add(context.Background(), 1, metric.WithAttributes(attrs...))
}
