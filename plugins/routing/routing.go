// Package routing provides OpenRouter-class smart routing, request-level fallback
// chains, named @preset/<name> expansion, weighted canary and sticky rollouts with
// metric-gated auto-demotion, opt-in non-blocking shadow mirroring, provider routing
// preferences (order, only, ignore, allow_fallbacks, data_collection: "deny" ZDR
// filtering, latency/error_rate sorting), TTFT fallback cutoffs, and an adaptive
// EWMA + Closed/Open/Half-Open circuit breaker with optional Valkey state sharing
// as a standard Bifrost plugin.
package routing

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"io"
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
	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"

	"github.com/ahmedabdou14/o2router/internal/cfgutil"
	"github.com/ahmedabdou14/o2router/internal/compactapi"
	"github.com/ahmedabdou14/o2router/internal/egress"
	"github.com/ahmedabdou14/o2router/internal/keypolicy"
	"github.com/ahmedabdou14/o2router/internal/livepolicy"
	"github.com/ahmedabdou14/o2router/internal/settle"
	"github.com/ahmedabdou14/o2router/internal/websearchctx"
	"github.com/ahmedabdou14/o2router/plugin"
)

// PluginName is the Bifrost plugin name for routing.
const PluginName = "o2router.routing"

const (
	defaultMaxChain = 5
	presetPrefix    = "@preset/"
)

// ProviderPrefs expresses OpenRouter-compatible per-request or preset provider constraints.
type ProviderPrefs struct {
	Order          []string `json:"order,omitempty" yaml:"order,omitempty"`
	Only           []string `json:"only,omitempty" yaml:"only,omitempty"`
	Ignore         []string `json:"ignore,omitempty" yaml:"ignore,omitempty"`
	AllowFallbacks *bool    `json:"allow_fallbacks,omitempty" yaml:"allow_fallbacks,omitempty"`
	DataCollection string   `json:"data_collection,omitempty" yaml:"data_collection,omitempty"` // "allow" or "deny" (ZDR-only)
	Sort           string   `json:"sort,omitempty" yaml:"sort,omitempty"`                       // "order" (default), "latency", "error_rate"
}

// Preset is a named routing profile invoked by setting model to "@preset/<name>".
type Preset struct {
	Models            []string           `json:"models" yaml:"models"`
	Weights           []float64          `json:"weights,omitempty" yaml:"weights,omitempty"`
	StickyBy          string             `json:"sticky_by,omitempty" yaml:"sticky_by,omitempty"`
	CanaryGuard       *CanaryGuardConfig `json:"canary_guard,omitempty" yaml:"canary_guard,omitempty"`
	Shadow            *ShadowConfig      `json:"shadow,omitempty" yaml:"shadow,omitempty"`
	Provider          *ProviderPrefs     `json:"provider,omitempty" yaml:"provider,omitempty"`
	FirstTokenTimeout time.Duration      `json:"first_token_timeout,omitempty" yaml:"first_token_timeout,omitempty"`
}

// Config configures the routing and circuit breaker plugin.
type Config struct {
	Enabled                    bool              `json:"enabled,omitempty" yaml:"enabled,omitempty"`
	MaxChain                   int               `json:"max_chain,omitempty" yaml:"max_chain,omitempty"`
	FirstTokenTimeout          time.Duration     `json:"first_token_timeout,omitempty" yaml:"first_token_timeout,omitempty"`
	Presets                    map[string]Preset `json:"presets,omitempty" yaml:"presets,omitempty"`
	Shadow                     *ShadowConfig     `json:"shadow,omitempty" yaml:"shadow,omitempty"`
	ZeroDataRetentionProviders []string          `json:"zdr_providers,omitempty" yaml:"zdr_providers,omitempty"`
	CircuitBreaker             BreakerConfig     `json:"circuit_breaker,omitzero" yaml:"circuit_breaker,omitempty"`
}

type pluginOptions struct {
	shadowSender ShadowSender
	shadowClient *http.Client
	breakerStore BreakerStore
	meter        metric.Meter
}

// Option customizes a Plugin constructed by New.
type Option func(*pluginOptions)

// WithShadowSender injects a custom ShadowSender for shadow traffic mirroring.
func WithShadowSender(sender ShadowSender) Option {
	return func(o *pluginOptions) { o.shadowSender = sender }
}

// WithShadowHTTPClient injects a custom http.Client for default HTTP shadow mirroring.
func WithShadowHTTPClient(client *http.Client) Option {
	return func(o *pluginOptions) { o.shadowClient = client }
}

// WithBreakerStore injects a custom BreakerStore for shared circuit breaker state.
func WithBreakerStore(store BreakerStore) Option {
	return func(o *pluginOptions) { o.breakerStore = store }
}

// WithMeter records routing rewrites, circuit breaker trips/rejections, and
// shadow drops on m.
func WithMeter(m metric.Meter) Option {
	return func(o *pluginOptions) { o.meter = m }
}

type routingMetrics struct {
	rewrites          metric.Int64Counter
	breakerTrips      metric.Int64Counter
	breakerRejections metric.Int64Counter
	shadowDropped     metric.Int64Counter
	optRouted         metric.AddOption
	optFallback       metric.AddOption
	optCanaryDemotion metric.AddOption
}

func newRoutingMetrics(m metric.Meter) routingMetrics {
	if m == nil {
		return routingMetrics{}
	}
	rm := routingMetrics{
		optRouted:         metric.WithAttributes(attribute.String("kind", "routed")),
		optFallback:       metric.WithAttributes(attribute.String("kind", "fallback")),
		optCanaryDemotion: metric.WithAttributes(attribute.String("kind", "canary_demotion")),
	}
	rm.rewrites, _ = m.Int64Counter("o2router.routing.rewrites", metric.WithUnit("{request}"))
	rm.breakerTrips, _ = m.Int64Counter("o2router.routing.breaker.trips", metric.WithUnit("{transition}"))
	rm.breakerRejections, _ = m.Int64Counter("o2router.routing.breaker.rejections", metric.WithUnit("{request}"))
	rm.shadowDropped, _ = m.Int64Counter("o2router.routing.shadow.dropped", metric.WithUnit("{request}"))
	return rm
}

type routeCtxKey struct{}

type attemptMeta struct {
	mu           sync.Mutex
	provider     schemas.ModelProvider
	model        string
	startedAt    time.Time
	wasProbe     bool
	isStream     bool
	recorded     bool
	stopAbandon  func() bool
	shadowTarget *shadowTarget
	shadowReq    *schemas.BifrostRequest
}

func (a *attemptMeta) markRecordedLocked() {
	a.recorded = true
	if a.stopAbandon != nil {
		a.stopAbandon()
	}
}

func (a *attemptMeta) releaseIfUnrecorded(tr *Tracker) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.recorded {
		return
	}
	a.markRecordedLocked()
	a.shadowTarget, a.shadowReq = nil, nil
	if a.wasProbe {
		tr.ReleaseProbe(a.provider, a.model)
	}
}

type routeState struct {
	models           []string
	prefs            *ProviderPrefs
	only, ignore     map[string]struct{}
	ttft             time.Duration
	presetName       string
	preset           *Preset
	usedPresetModels bool
	stickyKey        string
	shortCircuit     *schemas.LLMPluginShortCircuit
	currentAttempt   *attemptMeta
	shadowDispatched atomic.Bool
}

func (st *routeState) allowFallbacks() bool {
	return st == nil || st.prefs == nil || st.prefs.AllowFallbacks == nil || *st.prefs.AllowFallbacks
}

func (st *routeState) setPrefs(prefs *ProviderPrefs) {
	st.prefs = prefs
	if prefs != nil {
		st.only = toLowerSet(prefs.Only)
		st.ignore = toLowerSet(prefs.Ignore)
	}
}

// Plugin implements smart routing and adaptive circuit breaking over Bifrost hooks.
type Plugin struct {
	cfg           Config
	maxChain      int
	zdrSet        map[string]struct{}
	presets       map[string]*Preset
	tracker       *Tracker
	canary        *canaryGuardState
	shadow        *shadowDispatcher
	globalShadow  *shadowTarget
	presetShadows map[string]*shadowTarget
	breakerSync   *breakerSyncer
	log           *slog.Logger
	metrics       routingMetrics

	routedTotal     atomic.Int64
	fallbacksTotal  atomic.Int64
	circuitRejects  atomic.Int64
	canaryDemotions atomic.Int64
}

var (
	_ schemas.HTTPTransportPlugin = (*Plugin)(nil)
	_ schemas.LLMPlugin           = (*Plugin)(nil)
)

// New validates cfg and creates a routing Plugin.
func New(cfg Config, log *slog.Logger, opts ...Option) (*Plugin, error) {
	if log == nil {
		log = slog.Default()
	}
	var po pluginOptions
	for _, fn := range opts {
		if fn != nil {
			fn(&po)
		}
	}
	maxChain := cfg.MaxChain
	if maxChain <= 0 {
		maxChain = defaultMaxChain
	}
	if err := validateConfig(cfg, maxChain); err != nil {
		return nil, err
	}

	presets, presetShadows := compilePresets(cfg.Presets)
	zdr := make(map[string]struct{}, len(cfg.ZeroDataRetentionProviders))
	for _, p := range cfg.ZeroDataRetentionProviders {
		if lp := strings.ToLower(strings.TrimSpace(p)); lp != "" {
			zdr[lp] = struct{}{}
		}
	}

	store, err := resolveBreakerStore(cfg.CircuitBreaker, po.breakerStore)
	if err != nil {
		return nil, err
	}

	rm := newRoutingMetrics(po.meter)
	tracker := NewTracker(cfg.CircuitBreaker)
	if rm.breakerTrips != nil {
		trips := rm.breakerTrips
		tracker.onTrip = func() { trips.Add(context.Background(), 1) }
	}
	var syncer *breakerSyncer
	if store != nil {
		syncer = newBreakerSyncer(
			store,
			tracker,
			cfg.CircuitBreaker.SyncInterval,
			cfg.CircuitBreaker.ValkeyTimeout,
			log,
		)
	}
	shadow := newShadowDispatcher(po.shadowSender, po.shadowClient, log)
	shadow.droppedMetric = rm.shadowDropped

	return &Plugin{
		cfg:           cfg,
		maxChain:      maxChain,
		zdrSet:        zdr,
		presets:       presets,
		tracker:       tracker,
		canary:        newCanaryGuardState(),
		shadow:        shadow,
		globalShadow:  newShadowTarget(cfg.Shadow),
		presetShadows: presetShadows,
		breakerSync:   syncer,
		log:           log,
		metrics:       rm,
	}, nil
}

func validateConfig(cfg Config, maxChain int) error {
	for name, pr := range cfg.Presets {
		if strings.TrimSpace(name) == "" {
			return errors.New("routing: preset name cannot be empty")
		}
		if len(pr.Models) == 0 {
			return fmt.Errorf("routing: preset %q must specify at least one model", name)
		}
		if len(pr.Models) > maxChain {
			return fmt.Errorf("routing: preset %q lists %d models (max %d)", name, len(pr.Models), maxChain)
		}
		if err := validatePresetRollout(name, pr); err != nil {
			return err
		}
		if err := validateShadowConfig("preset "+name, pr.Shadow); err != nil {
			return err
		}
	}
	if err := validateShadowConfig("global", cfg.Shadow); err != nil {
		return err
	}
	if cfg.CircuitBreaker.SyncInterval < 0 {
		return errors.New("routing: circuit_breaker.sync_interval must be non-negative")
	}
	if cfg.CircuitBreaker.ValkeyTimeout < 0 {
		return errors.New("routing: circuit_breaker.valkey_timeout must be non-negative")
	}
	return nil
}

func compilePresets(raw map[string]Preset) (map[string]*Preset, map[string]*shadowTarget) {
	presets := make(map[string]*Preset, len(raw))
	shadows := make(map[string]*shadowTarget)
	for name, pr := range raw {
		cp := clonePreset(pr)
		presets[name] = &cp
		if tgt := newShadowTarget(cp.Shadow); tgt != nil {
			shadows[name] = tgt
		}
	}
	return presets, shadows
}

// CompilePolicy changes only the target lists of existing aliases. Shadow
// credentials, rollout settings and the breaker remain owned by the plugin.
func (p *Plugin) CompilePolicy(_ context.Context, raw any) (any, error) {
	var targets map[string][]string
	if err := cfgutil.DecodeLiteral(raw, &targets); err != nil {
		return nil, err
	}
	if len(targets) != len(p.presets) {
		return nil, errors.New("changing the set of routing presets requires a restart")
	}
	out := make(map[string]*Preset, len(targets))
	for name, models := range targets {
		base := p.presets[name]
		if base == nil || len(models) == 0 || len(models) > p.maxChain {
			return nil, errors.New("unknown preset or invalid target count")
		}
		for _, model := range models {
			if strings.TrimSpace(model) == "" {
				return nil, errors.New("empty routing target")
			}
		}
		if err := validatePresetWeights(name, models, base.Weights); err != nil {
			return nil, err
		}
		next := *base
		next.Models = models
		out[name] = &next
	}
	return out, nil
}

func clonePreset(pr Preset) Preset {
	cp := pr
	cp.Models = slices.Clone(pr.Models)
	cp.Weights = slices.Clone(pr.Weights)
	if pr.Provider != nil {
		prov := *pr.Provider
		prov.Order = slices.Clone(pr.Provider.Order)
		prov.Only = slices.Clone(pr.Provider.Only)
		prov.Ignore = slices.Clone(pr.Provider.Ignore)
		if pr.Provider.AllowFallbacks != nil {
			af := *pr.Provider.AllowFallbacks
			prov.AllowFallbacks = &af
		}
		cp.Provider = &prov
	}
	if pr.CanaryGuard != nil {
		cg := *pr.CanaryGuard
		cp.CanaryGuard = &cg
	}
	if pr.Shadow != nil {
		sh := *pr.Shadow
		sh.Headers = maps.Clone(pr.Shadow.Headers)
		cp.Shadow = &sh
	}
	return cp
}

func resolveBreakerStore(cfg BreakerConfig, injected BreakerStore) (BreakerStore, error) {
	if injected != nil {
		return injected, nil
	}
	if strings.TrimSpace(cfg.ValkeyURL) == "" {
		return nil, nil
	}
	return NewValkeyBreakerStore(cfg.ValkeyURL, cfg.ValkeyPrefix, cfg.ValkeyTimeout)
}

// Factory returns the plugin.Factory registering routing at PreBuiltin (-300).
func Factory() plugin.Factory {
	return plugin.Factory{
		Name:      "routing",
		Placement: schemas.PluginPlacementPreBuiltin,
		Order:     -300,
		New: func(_ context.Context, raw any, deps plugin.Deps) (schemas.BasePlugin, error) {
			var cfg Config
			if err := deps.DecodeSection(raw, &cfg); err != nil {
				return nil, fmt.Errorf("routing config: %w", err)
			}
			client, err := egress.NewClient(egress.ApplyOperator(deps.Egress, 30*time.Second))
			if err != nil {
				return nil, err
			}
			p, err := New(cfg, deps.Logger, WithShadowHTTPClient(client), WithMeter(deps.Meter))
			if err != nil {
				return nil, err
			}
			deps.Status.Register("routing", func() any { return p.Status() })
			return p, nil
		},
	}
}

func (p *Plugin) GetName() string   { return PluginName }
func (p *Plugin) Tracker() *Tracker { return p.tracker }

// SetShadowSender replaces the ShadowSender used to dispatch mirrored requests.
func (p *Plugin) SetShadowSender(sender ShadowSender) {
	p.shadow.SetSender(sender)
}

// SetShadowHTTPClient replaces the http.Client used by the default HTTP shadow sender.
func (p *Plugin) SetShadowHTTPClient(client *http.Client) {
	p.shadow.SetHTTPClient(client)
}

// Cleanup stops background shadow workers and any shared breaker sync loop.
func (p *Plugin) Cleanup() error {
	if p.shadow != nil {
		p.shadow.Close()
	}
	if p.breakerSync != nil {
		return p.breakerSync.Close()
	}
	return nil
}

// Status returns a secret-free runtime summary including live circuit breaker state
// and EWMA latency/error rates for /api/o2router/status and the UI Circuit Breaker view.
func (p *Plugin) Status() map[string]any {
	presetNames := make([]string, 0, len(p.presets))
	for k := range p.presets {
		presetNames = append(presetNames, k)
	}
	slices.Sort(presetNames)

	zdr := make([]string, 0, len(p.zdrSet))
	for k := range p.zdrSet {
		zdr = append(zdr, k)
	}
	slices.Sort(zdr)

	var valkeyErrors int64
	if p.breakerSync != nil {
		valkeyErrors = p.breakerSync.ErrorsTotal()
	}

	return map[string]any{
		"enabled":                true,
		"max_chain":              p.maxChain,
		"first_token_timeout_ms": p.cfg.FirstTokenTimeout.Milliseconds(),
		"presets":                presetNames,
		"zdr_providers":          zdr,
		"routed_total":           p.routedTotal.Load(),
		"fallbacks_configured":   p.fallbacksTotal.Load(),
		"circuit_rejects_total":  p.circuitRejects.Load(),
		"canary_demotions":       p.canaryDemotions.Load(),
		"shadow_sent":            p.shadow.sent.Load(),
		"shadow_dropped":         p.shadow.dropped.Load(),
		"shadow_errors":          p.shadow.errors.Load(),
		"valkey_errors":          valkeyErrors,
		"valkey_shared":          p.breakerSync != nil,
		"endpoints":              p.tracker.Snapshot(),
	}
}

func (p *Plugin) HTTPTransportPreAuthHook(_ *schemas.BifrostContext, _ *schemas.HTTPRequest) (*schemas.HTTPResponse, error) {
	return nil, nil
}

// HTTPTransportPreHook parses optional OpenRouter-compatible "models", "provider",
// and "@preset/<name>" directives out of the JSON body before Bifrost parses it,
// and refuses a body that Bifrost could read differently.
func (p *Plugin) HTTPTransportPreHook(ctx *schemas.BifrostContext, req *schemas.HTTPRequest) (*schemas.HTTPResponse, error) {
	if req == nil || req.Path == compactapi.Path || len(req.Body) == 0 {
		return nil, nil
	}
	hasModels := bytes.Contains(req.Body, []byte(`"models"`))
	hasProvider := bytes.Contains(req.Body, []byte(`"provider"`))
	hasPreset := bytes.Contains(req.Body, []byte(presetPrefix))
	if !hasModels && !hasProvider && !hasPreset {
		return nil, nil
	}
	if trimmed := bytes.TrimLeft(req.Body, " \t\r\n"); len(trimmed) == 0 || trimmed[0] != '{' {
		return nil, nil
	}
	if !unambiguousRoutingMembers(req.Body) {
		return jsonErrorResponse(http.StatusBadRequest, "invalid_request",
			"Request body must be valid JSON with unique member names, and model, models and provider must be spelled in lowercase."), nil
	}

	st := &routeState{}
	body := req.Body

	if hasModels {
		var errResp *schemas.HTTPResponse
		body, st.models, errResp = p.extractModels(body)
		if errResp != nil {
			return errResp, nil
		}
	}

	if hasProvider {
		var errResp *schemas.HTTPResponse
		var prefs *ProviderPrefs
		body, prefs, errResp = extractProviderPrefs(body)
		if errResp != nil {
			return errResp, nil
		}
		st.setPrefs(prefs)
	}

	// Expand @preset/<name> if present in model field or first element of models.
	body, errResp := p.resolvePresetOrPrimaryModel(ctx, req, body, st)
	if errResp != nil {
		return errResp, nil
	}

	req.Body = body
	ctx.SetValue(routeCtxKey{}, st)
	return nil, nil
}

var routingMemberNames = [...]string{"model", "models", "provider"}

// unambiguousRoutingMembers reports whether Bifrost will read body's routing
// members exactly as gjson and sjson do. Those read and edit the first member
// with the exact name, while Bifrost's decoder takes the last member whose name
// matches ignoring case. The decoder below rejects invalid JSON and repeated
// names at any depth; the loop rejects any other spelling of a routing member.
// Invalid UTF-8 and lone surrogates pass, as they do in Bifrost.
func unambiguousRoutingMembers(body []byte) bool {
	dec := jsontext.NewDecoder(bytes.NewReader(body), jsontext.AllowInvalidUTF8(true))
	if tok, err := dec.ReadToken(); err != nil || tok.Kind() != '{' {
		return false
	}
	for dec.PeekKind() == '"' {
		raw, err := dec.ReadValue()
		if err != nil {
			return false
		}
		// raw is a valid string, so the only possible error is invalid UTF-8.
		name, _ := jsontext.AppendUnquote(nil, raw)
		for _, field := range routingMemberNames {
			if strings.EqualFold(string(name), field) && string(raw) != `"`+field+`"` {
				return false
			}
		}
		if err := dec.SkipValue(); err != nil {
			return false
		}
	}
	if _, err := dec.ReadToken(); err != nil {
		return false
	}
	_, err := dec.ReadToken()
	return errors.Is(err, io.EOF)
}

func (p *Plugin) shadowTargetFor(presetName string) *shadowTarget {
	if presetName != "" {
		if target := p.presetShadows[presetName]; target != nil {
			return target
		}
	}
	return p.globalShadow
}

func (p *Plugin) resolvePresetOrPrimaryModel(ctx *schemas.BifrostContext, req *schemas.HTTPRequest, body []byte, st *routeState) ([]byte, *schemas.HTTPResponse) {
	modelRes := gjson.GetBytes(body, "model")
	if modelRes.Type == gjson.String && strings.HasPrefix(modelRes.Str, presetPrefix) {
		// Transport Value deliberately skips the pooled fasthttp parent. Read
		// its pin only in this synchronous pre-hook, never keep the parent.
		s := livepolicy.From(ctx.Root().GetParentCtxWithUserValues())
		presets := livepolicy.Part(s, PluginName, p.presets)
		return applyPreset(req, body, st, strings.TrimPrefix(modelRes.Str, presetPrefix), presets)
	}
	if !modelRes.Exists() && len(st.models) > 0 {
		updated, err := sjson.SetBytes(body, "model", st.models[0])
		if err != nil {
			return nil, jsonErrorResponse(http.StatusBadRequest, "invalid_request", "Could not select primary model from models list.")
		}
		return updated, nil
	}
	return body, nil
}

func applyPreset(req *schemas.HTTPRequest, body []byte, st *routeState, presetName string, presets map[string]*Preset) ([]byte, *schemas.HTTPResponse) {
	pr, ok := presets[presetName]
	if !ok {
		return nil, jsonErrorResponse(http.StatusBadRequest, "unknown_preset", fmt.Sprintf("Unknown routing preset %q.", presetName))
	}
	st.presetName = presetName
	st.preset = pr
	if len(st.models) == 0 {
		st.models = append([]string(nil), pr.Models...)
		st.usedPresetModels = true
	}
	if pr.StickyBy != "" {
		st.stickyKey = extractStickyValue(pr.StickyBy, req, body)
	}
	if st.prefs == nil && pr.Provider != nil {
		st.setPrefs(pr.Provider)
	}
	if pr.FirstTokenTimeout > 0 {
		st.ttft = pr.FirstTokenTimeout
	}
	updated, err := sjson.SetBytes(body, "model", st.models[0])
	if err != nil {
		return nil, jsonErrorResponse(http.StatusBadRequest, "invalid_request", "Could not expand routing preset into request body.")
	}
	return updated, nil
}

func (p *Plugin) HTTPTransportPostHook(_ *schemas.BifrostContext, _ *schemas.HTTPRequest, _ *schemas.HTTPResponse) error {
	return nil
}

func (p *Plugin) HTTPTransportResponseHeadersHook(_ *schemas.BifrostContext, _ *schemas.HTTPRequest, _ *schemas.HTTPResponseMetadata) error {
	return nil
}

func (p *Plugin) HTTPTransportStreamChunkHook(_ *schemas.BifrostContext, _ *schemas.HTTPRequest, chunk *schemas.BifrostStreamChunk) (*schemas.BifrostStreamChunk, error) {
	return chunk, nil
}

// PreRequestHook computes the final ordered fallback chain using provider preferences,
// ZDR filtering, EWMA sorting, and circuit breaker states, then commits it onto req.
func (p *Plugin) PreRequestHook(ctx *schemas.BifrostContext, req *schemas.BifrostRequest) error {
	if req == nil || compactapi.IsSummaryCall(ctx) || !supportsFallbacks(req.RequestType) {
		return nil
	}
	p.planRoute(ctx, req)
	return nil
}

func (p *Plugin) planRoute(ctx *schemas.BifrostContext, req *schemas.BifrostRequest) {
	st := getOrInitRouteState(ctx)

	reqProvider, reqModel, reqFallbacks := req.GetRequestFields()
	provider, model, existingFallbacks := applyKeyPolicy(ctx, st, reqProvider, reqModel, reqFallbacks)
	candidates, noEligible := p.resolveCandidates(st, provider, model, existingFallbacks)
	if noEligible {
		st.shortCircuit = noEligibleProvider(false)
		logDecision(ctx, schemas.LogLevelWarn, "No candidate meets the request's provider preferences")
		return
	}
	if len(candidates) == 0 {
		return
	}

	// Filter candidates with read-only breaker availability so probe slots are
	// reserved only in PreLLMHook when an attempt actually runs.
	admitted, open := p.applyCircuitBreaker(candidates)
	if len(admitted) == 0 {
		p.circuitRejects.Add(1)
		if p.metrics.breakerRejections != nil {
			p.metrics.breakerRejections.Add(context.Background(), 1)
		}
		st.shortCircuit = routingError(http.StatusServiceUnavailable, "circuit_open",
			"All eligible upstream providers are temporarily circuit-broken; retry shortly.", false)
		logDecision(ctx, schemas.LogLevelError, "Every candidate is circuit-open: "+formatTargets(open))
		return
	}

	if !st.allowFallbacks() {
		admitted = admitted[:1]
	}
	if len(open) > 0 || !sameRoute(admitted, reqProvider, reqModel, reqFallbacks) {
		logDecision(ctx, schemas.LogLevelInfo, describeRoute(st.presetName, admitted, open))
	}

	req.SetProvider(admitted[0].Provider)
	req.SetModel(admitted[0].Model)
	if len(admitted) > 1 {
		req.SetFallbacks(slices.Clone(admitted[1:]))
		p.fallbacksTotal.Add(1)
		if p.metrics.rewrites != nil {
			p.metrics.rewrites.Add(context.Background(), 1, p.metrics.optFallback)
		}
	} else {
		req.SetFallbacks(nil)
	}

	p.applyFirstTokenTimeout(ctx, st, req)
	p.routedTotal.Add(1)
	if p.metrics.rewrites != nil {
		p.metrics.rewrites.Add(context.Background(), 1, p.metrics.optRouted)
	}
}

func (p *Plugin) applyFirstTokenTimeout(ctx *schemas.BifrostContext, st *routeState, req *schemas.BifrostRequest) {
	ttft := st.ttft
	if ttft <= 0 {
		ttft = p.cfg.FirstTokenTimeout
	}
	if ttft > 0 && bifrost.IsStreamRequestType(req.RequestType) {
		ctx.SetValue(schemas.BifrostContextKeyStreamFirstTokenTimeout, ttft)
	}
}

// applyKeyPolicy fills in what the request left out from the caller's API key
// policy. It runs in PreRequestHook because Bifrost's transport hooks cannot
// read values set during pre-auth, and PreRequestHook only sees request types
// that take fallbacks. An explicit models list or @preset turns it off. A
// missing or blank model becomes the first dedicated model and the rest become
// fallbacks. Without dedicated models a missing model is left for Bifrost to
// reject, so a default fallback is never promoted to primary. When the request
// names no fallbacks, DefaultFallbacks follow them.
// Targets without a provider are skipped rather than guessed. buildCandidates
// then deduplicates the chain and caps it at max_chain, and provider
// preferences, ZDR, the circuit breaker and allow_fallbacks apply as for any
// other candidate.
func applyKeyPolicy(ctx *schemas.BifrostContext, st *routeState, provider schemas.ModelProvider, model string, existing []schemas.Fallback) (schemas.ModelProvider, string, []schemas.Fallback) {
	pol, ok := keypolicy.From(ctx)
	if !ok || st.preset != nil || len(st.models) > 0 {
		return provider, model, existing
	}
	dedicated := keyTargets(pol.DedicatedModels)
	keyModel := strings.TrimSpace(model) == "" && len(dedicated) > 0
	if keyModel {
		provider, model = dedicated[0].Provider, dedicated[0].Model
	}
	if strings.TrimSpace(model) == "" {
		return provider, model, existing
	}
	if len(existing) > 0 {
		return provider, model, existing
	}
	if keyModel {
		existing = append(existing, dedicated[1:]...)
	}
	return provider, model, append(existing, keyTargets(pol.DefaultFallbacks)...)
}

func keyTargets(raw []string) []schemas.Fallback {
	out := make([]schemas.Fallback, 0, len(raw))
	for _, r := range raw {
		if provider, model, ok := keypolicy.ParseTarget(r); ok {
			out = append(out, schemas.Fallback{Provider: schemas.ModelProvider(provider), Model: model})
		}
	}
	return out
}

func (p *Plugin) resolveCandidates(st *routeState, provider schemas.ModelProvider, model string, existing []schemas.Fallback) ([]schemas.Fallback, bool) {
	if st.preset != nil && st.usedPresetModels {
		candidates := p.resolvePresetCandidates(st, provider)
		return candidates, len(candidates) == 0 && st.prefs != nil
	}
	candidates := buildCandidates(provider, model, existing, st.models, p.maxChain)
	if len(candidates) == 0 || st.prefs == nil {
		return candidates, false
	}
	candidates = slices.DeleteFunc(candidates, func(c schemas.Fallback) bool {
		return !p.providerAllowed(st, c.Provider)
	})
	if len(candidates) == 0 {
		return nil, true
	}
	return p.sortByPrefs(candidates, st.prefs), false
}

// PreLLMHook short-circuits when routing left zero eligible/healthy endpoints,
// checks live circuit breaker admission for the executing attempt, stamps
// attempt start time for EWMA latency measurement, and captures eligible
// non-streaming typed requests for post-response shadow mirroring.
func (p *Plugin) PreLLMHook(ctx *schemas.BifrostContext, req *schemas.BifrostRequest) (*schemas.BifrostRequest, *schemas.LLMPluginShortCircuit, error) {
	if req == nil {
		return req, nil, nil
	}
	st := getOrInitRouteState(ctx)
	if prev := st.currentAttempt; prev != nil {
		prev.releaseIfUnrecorded(p.tracker)
		st.currentAttempt = nil
	}
	provider, model, _ := req.GetRequestFields()
	if sc := p.checkAttempt(ctx, st, req, provider); sc != nil {
		return req, sc, nil
	}
	ok, isProbe := p.tracker.Allow(provider, model)
	if !ok {
		p.circuitRejects.Add(1)
		if p.metrics.breakerRejections != nil {
			p.metrics.breakerRejections.Add(context.Background(), 1)
		}
		logDecision(ctx, schemas.LogLevelWarn, "Rejected attempt on circuit-open "+string(provider)+"/"+model)
		return req, routingError(http.StatusServiceUnavailable, "circuit_open",
			"Upstream provider is temporarily circuit-broken; retry shortly.", st.allowFallbacks()), nil
	}
	isStream := bifrost.IsStreamRequestType(req.RequestType)
	att := &attemptMeta{
		provider:  provider,
		model:     model,
		startedAt: time.Now(),
		wasProbe:  isProbe,
		isStream:  isStream,
	}
	if !isStream && !compactapi.IsSummaryCall(ctx) && isShadowEligibleRequest(req) && !isZDRDenied(st) {
		if target := p.shadowTargetFor(st.presetName); target != nil {
			att.shadowTarget = target
			att.shadowReq = req
		}
	}
	if isProbe && ctx != nil && isStream {
		if root := ctx.Root(); root != nil {
			att.mu.Lock()
			att.stopAbandon = context.AfterFunc(root, func() {
				att.releaseIfUnrecorded(p.tracker)
			})
			att.mu.Unlock()
		}
	}
	st.currentAttempt = att
	return req, nil, nil
}

func isSkipStreamControl(err *schemas.BifrostError) bool {
	return err != nil && err.StreamControl != nil &&
		err.StreamControl.SkipStream != nil && *err.StreamControl.SkipStream
}

func isUnscoredStreamDefer(att *attemptMeta, streamEnd bool, resp *schemas.BifrostResponse) bool {
	return att.isStream && !streamEnd && !isRealStreamOutput(resp)
}

// PostLLMHook feeds observed attempt latency (or TTFT on first real stream output)
// and upstream health outcomes into the adaptive EWMA tracker and circuit breaker,
// and dispatches opt-in non-streaming shadow mirroring after a successful response.
func (p *Plugin) PostLLMHook(ctx *schemas.BifrostContext, resp *schemas.BifrostResponse, bifrostErr *schemas.BifrostError) (*schemas.BifrostResponse, *schemas.BifrostError, error) {
	if ctx == nil || isSkipStreamControl(bifrostErr) {
		return resp, bifrostErr, nil
	}
	st, _ := ctx.Value(routeCtxKey{}).(*routeState)
	if st == nil || st.currentAttempt == nil {
		return resp, bifrostErr, nil
	}
	att := st.currentAttempt
	att.mu.Lock()
	if att.recorded {
		att.mu.Unlock()
		return resp, bifrostErr, nil
	}

	if isCancelledAttempt(ctx, bifrostErr) || isGatewayPolicyRejection(bifrostErr) {
		p.finishUnscoredAttemptLocked(att)
		return resp, bifrostErr, nil
	}
	if bifrostErr != nil {
		provider, model, startedAt, wasProbe := att.finishLocked()
		reason, retryAfter := breakerFailure(bifrostErr)
		p.tracker.recordOutcome(provider, model, time.Since(startedAt), reason, wasProbe, retryAfter)
		return resp, bifrostErr, nil
	}
	if resp == nil {
		att.mu.Unlock()
		return resp, bifrostErr, nil
	}

	streamEnd, _ := ctx.Value(schemas.BifrostContextKeyStreamEndIndicator).(bool)
	if isUnscoredStreamDefer(att, streamEnd, resp) {
		att.mu.Unlock()
		return resp, bifrostErr, nil
	}
	if att.isStream && streamEnd && isResponsesFailureEvent(resp) {
		p.finishUnscoredAttemptLocked(att)
		return resp, bifrostErr, nil
	}

	isStream := att.isStream
	shadowTarget, shadowReq := att.takeShadowLocked()
	provider, model, startedAt, wasProbe := att.finishLocked()
	p.tracker.RecordOutcome(provider, model, time.Since(startedAt), "", wasProbe)
	p.maybeDispatchShadow(ctx, st, isStream, shadowTarget, shadowReq)
	return resp, bifrostErr, nil
}

func (a *attemptMeta) finishLocked() (provider schemas.ModelProvider, model string, startedAt time.Time, wasProbe bool) {
	a.markRecordedLocked()
	provider, model, startedAt, wasProbe = a.provider, a.model, a.startedAt, a.wasProbe
	a.shadowTarget, a.shadowReq = nil, nil
	a.mu.Unlock()
	return provider, model, startedAt, wasProbe
}

func (a *attemptMeta) takeShadowLocked() (*shadowTarget, *schemas.BifrostRequest) {
	target, req := a.shadowTarget, a.shadowReq
	a.shadowTarget, a.shadowReq = nil, nil
	return target, req
}

func (p *Plugin) finishUnscoredAttemptLocked(att *attemptMeta) {
	provider, model, _, wasProbe := att.finishLocked()
	if wasProbe {
		p.tracker.ReleaseProbe(provider, model)
	}
}

func (p *Plugin) maybeDispatchShadow(ctx *schemas.BifrostContext, st *routeState, isStream bool, target *shadowTarget, req *schemas.BifrostRequest) {
	if isStream || target == nil || req == nil {
		return
	}
	if websearchctx.ShadowSuppressed(ctx) {
		return
	}
	if lc := settle.LifecycleFromContext(ctx); lc != nil {
		if lc.ExecutedInjectedToolsThisAttempt(ctx) {
			return
		}
	} else if executed, _ := ctx.Value(schemas.BifrostContextKeyInjectedToolsExecuted).(bool); executed {
		return
	}
	if st.shadowDispatched.CompareAndSwap(false, true) {
		p.shadow.DispatchRequest(target, req)
	}
}

func isZDRDenied(st *routeState) bool {
	if st == nil {
		return false
	}
	if st.prefs != nil && strings.EqualFold(strings.TrimSpace(st.prefs.DataCollection), "deny") {
		return true
	}
	if st.preset != nil && st.preset.Provider != nil && strings.EqualFold(strings.TrimSpace(st.preset.Provider.DataCollection), "deny") {
		return true
	}
	return false
}

func isRealStreamOutput(resp *schemas.BifrostResponse) bool {
	if resp == nil {
		return false
	}
	switch {
	case resp.ResponsesStreamResponse != nil:
		return responsesStreamHasRealOutput(resp.ResponsesStreamResponse)
	case resp.ChatResponse != nil:
		return chatResponseHasRealOutput(resp.ChatResponse)
	case resp.TextCompletionResponse != nil:
		return textCompletionHasRealOutput(resp.TextCompletionResponse)
	default:
		return true
	}
}

func responsesStreamHasRealOutput(rs *schemas.BifrostResponsesStreamResponse) bool {
	switch rs.Type {
	case schemas.ResponsesStreamResponseTypeCompleted,
		schemas.ResponsesStreamResponseTypeIncomplete,
		schemas.ResponsesStreamResponseTypeOutputItemDone,
		schemas.ResponsesStreamResponseTypeContentPartDone,
		schemas.ResponsesStreamResponseTypeOutputTextDelta,
		schemas.ResponsesStreamResponseTypeOutputTextDone,
		schemas.ResponsesStreamResponseTypeRefusalDelta,
		schemas.ResponsesStreamResponseTypeRefusalDone,
		schemas.ResponsesStreamResponseTypeFunctionCallArgumentsDelta,
		schemas.ResponsesStreamResponseTypeFunctionCallArgumentsDone,
		schemas.ResponsesStreamResponseTypeFileSearchCallResultsAdded,
		schemas.ResponsesStreamResponseTypeFileSearchCallResultsCompleted,
		schemas.ResponsesStreamResponseTypeWebSearchCallCompleted,
		schemas.ResponsesStreamResponseTypeWebSearchCallResultsAdded,
		schemas.ResponsesStreamResponseTypeWebSearchCallResultsCompleted,
		schemas.ResponsesStreamResponseTypeWebFetchCallCompleted,
		schemas.ResponsesStreamResponseTypeReasoningSummaryPartDone,
		schemas.ResponsesStreamResponseTypeReasoningSummaryTextDelta,
		schemas.ResponsesStreamResponseTypeReasoningSummaryTextDone,
		schemas.ResponsesStreamResponseTypeReasoningTextDelta,
		schemas.ResponsesStreamResponseTypeReasoningTextDone,
		schemas.ResponsesStreamResponseTypeImageGenerationCallCompleted,
		schemas.ResponsesStreamResponseTypeImageGenerationCallPartialImage,
		schemas.ResponsesStreamResponseTypeMCPCallArgumentsDelta,
		schemas.ResponsesStreamResponseTypeMCPCallArgumentsDone,
		schemas.ResponsesStreamResponseTypeMCPCallCompleted,
		schemas.ResponsesStreamResponseTypeMCPListToolsCompleted,
		schemas.ResponsesStreamResponseTypeCodeInterpreterCallCompleted,
		schemas.ResponsesStreamResponseTypeCodeInterpreterCallCodeDelta,
		schemas.ResponsesStreamResponseTypeCodeInterpreterCallCodeDone,
		schemas.ResponsesStreamResponseTypeOutputTextAnnotationAdded,
		schemas.ResponsesStreamResponseTypeOutputTextAnnotationDone,
		schemas.ResponsesStreamResponseTypeCustomToolCallInputDelta,
		schemas.ResponsesStreamResponseTypeCustomToolCallInputDone,
		schemas.ResponsesStreamResponseTypeShellCallCommandAdded,
		schemas.ResponsesStreamResponseTypeShellCallCommandDelta,
		schemas.ResponsesStreamResponseTypeShellCallCommandDone,
		schemas.ResponsesStreamResponseTypeShellCallOutputContentDelta,
		schemas.ResponsesStreamResponseTypeShellCallOutputContentDone,
		schemas.ResponsesStreamResponseTypeApplyPatchCallOperationDiffDelta,
		schemas.ResponsesStreamResponseTypeApplyPatchCallOperationDiffDone:
		return true
	default:
		return false
	}
}

func isResponsesFailureEvent(resp *schemas.BifrostResponse) bool {
	if resp == nil || resp.ResponsesStreamResponse == nil {
		return false
	}
	switch resp.ResponsesStreamResponse.Type {
	case schemas.ResponsesStreamResponseTypeFailed, schemas.ResponsesStreamResponseTypeError:
		return true
	default:
		return false
	}
}

func chatResponseHasRealOutput(cr *schemas.BifrostChatResponse) bool {
	if len(cr.Choices) == 0 {
		return false
	}
	for i := range cr.Choices {
		ch := cr.Choices[i]
		if ch.FinishReason != nil && *ch.FinishReason != "" {
			return true
		}
		if ch.ChatNonStreamResponseChoice != nil {
			return true
		}
		if ch.ChatStreamResponseChoice != nil && ch.Delta != nil &&
			chatDeltaHasRealOutput(ch.Delta) {
			return true
		}
	}
	return false
}

func chatDeltaHasRealOutput(dl *schemas.ChatStreamResponseChoiceDelta) bool {
	return (dl.Content != nil && *dl.Content != "") ||
		(dl.Refusal != nil && *dl.Refusal != "") ||
		(dl.Reasoning != nil && *dl.Reasoning != "") ||
		len(dl.ReasoningDetails) > 0 ||
		len(dl.ToolCalls) > 0 ||
		dl.Audio != nil
}

func textCompletionHasRealOutput(tr *schemas.BifrostTextCompletionResponse) bool {
	if len(tr.Choices) == 0 {
		return false
	}
	for i := range tr.Choices {
		ch := tr.Choices[i]
		if ch.FinishReason != nil && *ch.FinishReason != "" {
			return true
		}
		if ch.TextCompletionResponseChoice != nil && ch.Text != nil && *ch.Text != "" {
			return true
		}
	}
	return false
}

func getOrInitRouteState(ctx *schemas.BifrostContext) *routeState {
	if ctx == nil {
		return &routeState{}
	}
	if st, _ := ctx.Value(routeCtxKey{}).(*routeState); st != nil {
		return st
	}
	st := &routeState{}
	ctx.Root().SetValue(routeCtxKey{}, st)
	return st
}

func isCancelledAttempt(ctx *schemas.BifrostContext, err *schemas.BifrostError) bool {
	if isCancelledError(err) {
		return true
	}
	return ctx != nil && ctx.Err() != nil
}

func (p *Plugin) extractModels(body []byte) ([]byte, []string, *schemas.HTTPResponse) {
	res := gjson.GetBytes(body, "models")
	if !res.Exists() {
		return body, nil, nil
	}
	if !res.IsArray() {
		return nil, nil, jsonErrorResponse(http.StatusBadRequest, "invalid_models", "models must be a JSON array of model identifiers.")
	}
	var names []string
	valid := true
	res.ForEach(func(_, item gjson.Result) bool {
		if item.Type != gjson.String || strings.TrimSpace(item.Str) == "" || len(item.Str) > 256 {
			valid = false
			return false
		}
		if !slices.Contains(names, item.Str) {
			names = append(names, item.Str)
		}
		return true
	})
	if !valid {
		return nil, nil, jsonErrorResponse(http.StatusBadRequest, "invalid_models", "models must contain non-empty model name strings.")
	}
	if len(names) > p.maxChain {
		return nil, nil, jsonErrorResponse(http.StatusBadRequest, "too_many_models", fmt.Sprintf("models accepts at most %d entries.", p.maxChain))
	}
	cleaned, err := sjson.DeleteBytes(body, "models")
	if err != nil {
		return nil, nil, jsonErrorResponse(http.StatusBadRequest, "invalid_models", "Could not strip models field from request body.")
	}
	return cleaned, names, nil
}

func extractProviderPrefs(body []byte) ([]byte, *ProviderPrefs, *schemas.HTTPResponse) {
	res := gjson.GetBytes(body, "provider")
	if !res.Exists() {
		return body, nil, nil
	}
	if !res.IsObject() {
		return nil, nil, jsonErrorResponse(http.StatusBadRequest, "invalid_provider", "provider must be a JSON object.")
	}
	var prefs ProviderPrefs
	if err := json.Unmarshal([]byte(res.Raw), &prefs); err != nil {
		return nil, nil, jsonErrorResponse(http.StatusBadRequest, "invalid_provider", "provider object is malformed.")
	}
	cleaned, err := sjson.DeleteBytes(body, "provider")
	if err != nil {
		return nil, nil, jsonErrorResponse(http.StatusBadRequest, "invalid_provider", "Could not strip provider field from request body.")
	}
	return cleaned, &prefs, nil
}

func buildCandidates(primaryProvider schemas.ModelProvider, primaryModel string, existing []schemas.Fallback, requestedModels []string, maxChain int) []schemas.Fallback {
	var out []schemas.Fallback
	seen := map[endpointKey]bool{}
	add := func(fb schemas.Fallback) {
		if fb.Model == "" || len(out) >= maxChain {
			return
		}
		if fb.Provider == "" {
			fb.Provider = primaryProvider
		}
		k := endpointKey{provider: fb.Provider, model: fb.Model}
		if seen[k] {
			return
		}
		seen[k] = true
		out = append(out, fb)
	}

	if len(requestedModels) > 0 {
		// If primaryModel was explicitly sent alongside models[], honor primaryModel first
		// unless it came from models[0].
		if primaryModel != "" && !strings.HasPrefix(primaryModel, presetPrefix) {
			add(schemas.Fallback{Provider: primaryProvider, Model: primaryModel})
		}
		for _, raw := range requestedModels {
			fb := parseModelTarget(raw, primaryProvider)
			add(fb)
		}
	} else {
		add(schemas.Fallback{Provider: primaryProvider, Model: primaryModel})
		for _, fb := range existing {
			add(fb)
		}
	}
	return out
}

func parseModelTarget(raw string, fallbackProvider schemas.ModelProvider) schemas.Fallback {
	if idx := strings.IndexByte(raw, '/'); idx > 0 && idx < len(raw)-1 {
		return schemas.Fallback{
			Provider: schemas.ModelProvider(raw[:idx]),
			Model:    raw[idx+1:],
		}
	}
	return schemas.Fallback{Provider: fallbackProvider, Model: raw}
}

func (p *Plugin) providerAllowed(st *routeState, provider schemas.ModelProvider) bool {
	name := strings.ToLower(string(provider))
	_, listed := st.only[name]
	_, ignored := st.ignore[name]
	_, zdr := p.zdrSet[name]
	return (len(st.only) == 0 || listed) && !ignored && (zdr || !isZDRDenied(st))
}

// Native routing can replace the primary or add fallbacks after PreRequestHook.
func (p *Plugin) checkAttempt(ctx *schemas.BifrostContext, st *routeState, req *schemas.BifrostRequest, provider schemas.ModelProvider) *schemas.LLMPluginShortCircuit {
	if st.shortCircuit != nil || st.prefs == nil || !supportsFallbacks(req.RequestType) {
		return st.shortCircuit
	}
	if !st.allowFallbacks() {
		if index, _ := ctx.Value(schemas.BifrostContextKeyFallbackIndex).(int); index > 0 {
			return noEligibleProvider(false)
		}
		// Core re-reads the primary's chain before deciding whether to retry.
		req.SetFallbacks(nil)
	}
	if !p.providerAllowed(st, provider) {
		return noEligibleProvider(st.allowFallbacks())
	}
	return nil
}

func noEligibleProvider(allowFallbacks bool) *schemas.LLMPluginShortCircuit {
	return routingError(http.StatusBadRequest, "no_eligible_provider",
		"No configured provider satisfies the request's routing constraints.", allowFallbacks)
}

func (p *Plugin) sortByPrefs(candidates []schemas.Fallback, prefs *ProviderPrefs) []schemas.Fallback {
	out := slices.Clone(candidates)
	if len(prefs.Order) > 0 {
		sortByProviderOrder(out, prefs.Order)
	}
	switch strings.ToLower(strings.TrimSpace(prefs.Sort)) {
	case "latency":
		p.sortByLatency(out)
	case "error_rate":
		p.sortByErrorRate(out)
	}
	return out
}

func sortByProviderOrder(out []schemas.Fallback, order []string) {
	rank := make(map[string]int, len(order))
	for i, prov := range order {
		rank[strings.ToLower(strings.TrimSpace(prov))] = i
	}
	slices.SortStableFunc(out, func(a, b schemas.Fallback) int {
		ra, oka := rank[strings.ToLower(string(a.Provider))]
		rb, okb := rank[strings.ToLower(string(b.Provider))]
		switch {
		case oka && okb:
			return cmp.Compare(ra, rb)
		case oka:
			return -1
		case okb:
			return 1
		default:
			return 0
		}
	})
}

func (p *Plugin) sortByLatency(out []schemas.Fallback) {
	slices.SortStableFunc(out, func(a, b schemas.Fallback) int {
		la, _, sa := p.tracker.Stats(a.Provider, a.Model)
		lb, _, sb := p.tracker.Stats(b.Provider, b.Model)
		// Endpoints with no latency history stay neutral until measured.
		if sa == 0 || sb == 0 {
			return 0
		}
		return cmp.Compare(la, lb)
	})
}

func (p *Plugin) sortByErrorRate(out []schemas.Fallback) {
	slices.SortStableFunc(out, func(a, b schemas.Fallback) int {
		_, ea, sa := p.tracker.Stats(a.Provider, a.Model)
		_, eb, sb := p.tracker.Stats(b.Provider, b.Model)
		if sa == 0 && sb == 0 {
			return 0
		}
		return cmp.Compare(ea, eb)
	})
}

func (p *Plugin) applyCircuitBreaker(candidates []schemas.Fallback) (admitted, open []schemas.Fallback) {
	for _, c := range candidates {
		if p.tracker.IsAvailable(c.Provider, c.Model) {
			admitted = append(admitted, c)
		} else {
			open = append(open, c)
		}
	}
	return admitted, open
}

// routingEngine names O2 Router routing in Bifrost's routing engine logs and the
// routing engines recorded for logs, traces and metrics.
const routingEngine = "o2router-routing"

func logDecision(ctx *schemas.BifrostContext, level schemas.LogLevel, msg string) {
	schemas.AppendToContextList(ctx, schemas.BifrostContextKeyRoutingEnginesUsed, routingEngine)
	ctx.AppendRoutingEngineLog(routingEngine, level, msg)
}

func sameRoute(chain []schemas.Fallback, provider schemas.ModelProvider, model string, fallbacks []schemas.Fallback) bool {
	return len(chain) == len(fallbacks)+1 &&
		chain[0] == schemas.Fallback{Provider: provider, Model: model} &&
		slices.Equal(chain[1:], fallbacks)
}

func describeRoute(preset string, chain, open []schemas.Fallback) string {
	msg := "Routed to " + formatTargets(chain)
	if preset != "" {
		msg = "Preset " + preset + ": " + msg
	}
	if len(open) > 0 {
		msg += "; skipped circuit-open " + formatTargets(open)
	}
	return msg
}

func formatTargets(targets []schemas.Fallback) string {
	parts := make([]string, len(targets))
	for i, t := range targets {
		parts[i] = string(t.Provider) + "/" + t.Model
	}
	return strings.Join(parts, " > ")
}

func supportsFallbacks(rt schemas.RequestType) bool {
	switch rt {
	case schemas.ChatCompletionRequest, schemas.ChatCompletionStreamRequest,
		schemas.TextCompletionRequest, schemas.TextCompletionStreamRequest,
		schemas.ResponsesRequest, schemas.ResponsesStreamRequest:
		return true
	default:
		return false
	}
}

func toLowerSet(items []string) map[string]struct{} {
	if len(items) == 0 {
		return nil
	}
	out := make(map[string]struct{}, len(items))
	for _, s := range items {
		if ls := strings.ToLower(strings.TrimSpace(s)); ls != "" {
			out[ls] = struct{}{}
		}
	}
	return out
}

func jsonErrorResponse(status int, code, msg string) *schemas.HTTPResponse {
	b, _ := json.Marshal(map[string]any{
		"error": map[string]any{
			"code":    code,
			"type":    code,
			"message": msg,
		},
	})
	return &schemas.HTTPResponse{
		StatusCode: status,
		Headers:    map[string]string{"Content-Type": "application/json"},
		Body:       b,
	}
}

func routingError(status int, code, msg string, allowFallbacks bool) *schemas.LLMPluginShortCircuit {
	return &schemas.LLMPluginShortCircuit{
		Error: &schemas.BifrostError{
			StatusCode:     new(status),
			Type:           new(code),
			AllowFallbacks: new(allowFallbacks),
			Error: &schemas.ErrorField{
				Code:    new(code),
				Type:    new(code),
				Message: msg,
			},
		},
	}
}
