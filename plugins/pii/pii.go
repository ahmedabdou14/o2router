// Package pii provides reversible <ENTITY_N> PII/secret masking in prompts and
// restoration in responses (including streaming chunks, JSON tool arguments, and
// reasoning fields) plus block mode as a standard Bifrost plugin.
//
// It MUST run at schemas.PluginPlacementPreBuiltin (before Bifrost's built-in
// logging and semantic cache plugins) so raw PII is masked before Bifrost logs
// or caches prompts.
package pii

import (
	"context"
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	bifrost "github.com/maximhq/bifrost/core"
	"github.com/maximhq/bifrost/core/schemas"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"

	"github.com/ahmedabdou14/o2router/internal/egress"
	"github.com/ahmedabdou14/o2router/internal/identity"
	"github.com/ahmedabdou14/o2router/internal/livepolicy"
	"github.com/ahmedabdou14/o2router/internal/usagemeta"
	"github.com/ahmedabdou14/o2router/plugin"
)

// PluginName is the Bifrost plugin name for pii.
const PluginName = "o2router.pii"

const (
	defaultMaxChars   = 256000
	defaultHeaderName = "X-O2Router-PII-Masked"
)

// Config configures the PII/Guardrails plugin.
type Config struct {
	Enabled         bool                   `json:"enabled,omitempty" yaml:"enabled,omitempty"`
	Mode            Mode                   `json:"mode,omitempty" yaml:"mode,omitempty"`       // "mask_restore" (default) or "block"
	Backend         string                 `json:"backend,omitempty" yaml:"backend,omitempty"` // "regex" (default) or "presidio"
	Entities        []Entity               `json:"entities,omitempty" yaml:"entities,omitempty"`
	Overrides       map[string]ScopePolicy `json:"overrides,omitempty" yaml:"overrides,omitempty"`
	SecretScanner   bool                   `json:"secret_scanner,omitempty" yaml:"secret_scanner,omitempty"`
	PromptInjection PromptInjectionConfig  `json:"prompt_injection,omitzero" yaml:"prompt_injection,omitempty"`
	MaxChars        int                    `json:"max_chars,omitempty" yaml:"max_chars,omitempty"`     // default 256000
	FailClosed      *bool                  `json:"fail_closed,omitempty" yaml:"fail_closed,omitempty"` // default true
	AllowNonText    bool                   `json:"allow_non_text,omitempty" yaml:"allow_non_text,omitempty"`
	EmitHeader      *bool                  `json:"emit_header,omitempty" yaml:"emit_header,omitempty"` // default true
	PresidioURLs    map[string]string      `json:"presidio_endpoints,omitempty" yaml:"presidio_endpoints,omitempty"`
	DefaultLanguage string                 `json:"default_language,omitempty" yaml:"default_language,omitempty"`
	Timeout         time.Duration          `json:"timeout,omitempty" yaml:"timeout,omitempty"`
	Concurrency     int                    `json:"concurrency,omitempty" yaml:"concurrency,omitempty"`
	MaxInFlight     int                    `json:"max_in_flight,omitempty" yaml:"max_in_flight,omitempty"`
	PartChars       int                    `json:"part_chars,omitempty" yaml:"part_chars,omitempty"`
	Output          OutputConfig           `json:"output,omitzero" yaml:"output,omitempty"`
}

type maskingCtxKey struct{}

type maskingHolder struct {
	mu                    sync.Mutex
	m                     *Masking
	injectionSeen         map[[32]byte]struct{}
	injectionMatchedRules uint64
	flag                  string
	release               outputRelease
}

func (h *maskingHolder) get() *Masking {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.m
}

func (h *maskingHolder) getOrCreate(tenant string, mode Mode, entities []Entity) *Masking {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.m == nil {
		h.m = newMasking(tenant, mode, entities)
	}
	return h.m
}

func (h *maskingHolder) unseenInjectionParts(parts []textPart, maxChars int) ([]injectionCandidate, uint64) {
	maxHashBytes := maxHashableBytes(maxChars)
	var candidates []injectionCandidate
	for _, p := range parts {
		if p.trusted || p.text == nil || strings.TrimSpace(*p.text) == "" {
			continue
		}
		text := *p.text
		if len(text) > maxHashBytes {
			candidates = append(candidates, injectionCandidate{text: text})
			continue
		}
		candidates = append(candidates, injectionCandidate{
			text:      text,
			hash:      hashString(text),
			cacheable: true,
		})
	}
	if len(candidates) == 0 {
		return nil, 0
	}

	h.mu.Lock()
	defer h.mu.Unlock()
	prevRules := h.injectionMatchedRules
	if len(h.injectionSeen) == 0 && len(candidates) == 1 {
		return candidates, prevRules
	}

	out := candidates[:0]
	var batchSeen map[[32]byte]struct{}
	if len(candidates) > 1 {
		batchSeen = make(map[[32]byte]struct{}, len(candidates))
	}
	for _, c := range candidates {
		if c.cacheable {
			if _, ok := h.injectionSeen[c.hash]; ok {
				continue
			}
			if batchSeen != nil {
				if _, dup := batchSeen[c.hash]; dup {
					continue
				}
				batchSeen[c.hash] = struct{}{}
			}
		}
		out = append(out, c)
	}
	return out, prevRules
}

func (h *maskingHolder) recordInjectionScan(hashes [][32]byte, newRules uint64, threshold float64, flag string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if flag != "" {
		h.flag = flag
	} else if newRules != 0 {
		merged := h.injectionMatchedRules | newRules
		if scoreOfRuleMask(merged) < threshold {
			h.injectionMatchedRules = merged
		}
	}
	h.markHashesLocked(hashes)
}

func (h *maskingHolder) markUntrustedPartsSeen(parts []textPart, maxChars int) {
	maxHashBytes := maxHashableBytes(maxChars)
	var hashes [][32]byte
	for _, p := range parts {
		if p.trusted || p.text == nil || strings.TrimSpace(*p.text) == "" {
			continue
		}
		if len(*p.text) > maxHashBytes {
			continue
		}
		hashes = append(hashes, hashString(*p.text))
	}
	if len(hashes) == 0 {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.markHashesLocked(hashes)
}

func (h *maskingHolder) markHashesLocked(hashes [][32]byte) {
	if len(hashes) == 0 {
		return
	}
	if h.injectionSeen == nil {
		h.injectionSeen = make(map[[32]byte]struct{}, min(len(hashes), maxInjectionSeenHashes))
	}
	for _, sum := range hashes {
		if len(h.injectionSeen) >= maxInjectionSeenHashes {
			break
		}
		h.injectionSeen[sum] = struct{}{}
	}
}

func (h *maskingHolder) guardrailFlag() string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.flag
}

// Masking holds per-request placeholder mappings and streaming carry buffers.
// Nothing found leaves the request: values are never logged or stored.
type Masking struct {
	tenant              string
	mode                Mode
	entities            []Entity
	mapping             mapping
	known               map[string]string
	plain, inJSON       *strings.Replacer
	plainMap, inJSONMap map[string]string
	restores            int
	jsonAnswer          bool
	streaming           bool
	mu                  sync.Mutex
	carried             map[carryKey]string
	chatReasoning       map[chatReasoningKey]chatReasoningIdentity
	streamEdits         map[carryKey][]textEdit
	streamOrigLen       map[carryKey]int
	streamNewLen        map[carryKey]int
}

func newMasking(tenant string, mode Mode, entities []Entity) *Masking {
	return &Masking{
		tenant:   tenant,
		mode:     mode,
		entities: entities,
		mapping:  newMapping(),
		known:    map[string]string{},
		carried:  map[carryKey]string{},
	}
}

func (m *Masking) maskCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.mapping.order)
}

// Counts returns how many values of each entity type were masked in this request.
func (m *Masking) Counts() map[Entity]int {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := map[Entity]int{}
	for _, v := range m.mapping.order {
		out[v.entity]++
	}
	return out
}

// Header formats entity counts as "EMAIL_ADDRESS=1, SSN=2", empty when none were masked.
func (m *Masking) Header() string {
	counts := m.Counts()
	if len(counts) == 0 {
		return ""
	}
	parts := make([]string, 0, len(counts))
	for _, e := range slices.Sorted(maps.Keys(counts)) {
		parts = append(parts, fmt.Sprintf("%s=%d", e, counts[e]))
	}
	return strings.Join(parts, ", ")
}

// Option customizes a PII Plugin.
type Option func(*pluginOptions)

type pluginOptions struct {
	meter metric.Meter
}

// WithMeter records PII inspection, entity detection, and prompt injection metrics on m.
func WithMeter(m metric.Meter) Option {
	return func(o *pluginOptions) { o.meter = m }
}

type piiMetrics struct {
	requests       metric.Int64Counter
	detections     metric.Int64Counter
	injection      metric.Int64Counter
	optChecked     metric.AddOption
	optMasked      metric.AddOption
	optBlocked     metric.AddOption
	optError       metric.AddOption
	optInjBlocked  metric.AddOption
	optInjFlagged  metric.AddOption
	optInjError    metric.AddOption
	entityOpts     map[Entity]metric.AddOption
	entityOtherOpt metric.AddOption
}

func newPIIMetrics(m metric.Meter, entities []Entity) piiMetrics {
	if m == nil {
		return piiMetrics{}
	}
	pm := piiMetrics{
		optChecked:     metric.WithAttributes(attribute.String("action", "checked")),
		optMasked:      metric.WithAttributes(attribute.String("action", "masked")),
		optBlocked:     metric.WithAttributes(attribute.String("action", "blocked")),
		optError:       metric.WithAttributes(attribute.String("action", "error")),
		optInjBlocked:  metric.WithAttributes(attribute.String("action", "blocked")),
		optInjFlagged:  metric.WithAttributes(attribute.String("action", "flagged")),
		optInjError:    metric.WithAttributes(attribute.String("action", "error")),
		entityOpts:     make(map[Entity]metric.AddOption, len(entities)),
		entityOtherOpt: metric.WithAttributes(attribute.String("entity", "OTHER")),
	}
	pm.requests, _ = m.Int64Counter("o2router.pii.requests", metric.WithUnit("{request}"))
	pm.detections, _ = m.Int64Counter("o2router.pii.detections", metric.WithUnit("{detection}"))
	pm.injection, _ = m.Int64Counter("o2router.pii.injection", metric.WithUnit("{request}"))
	for _, e := range entities {
		pm.entityOpts[e] = metric.WithAttributes(attribute.String("entity", string(e)))
	}
	return pm
}

func (p *Plugin) recordDetection(e Entity) {
	if p.metrics.detections == nil {
		return
	}
	opt, ok := p.metrics.entityOpts[e]
	if !ok {
		opt = p.metrics.entityOtherOpt
	}
	p.metrics.detections.Add(context.Background(), 1, opt)
}

// Plugin implements PII masking/blocking in PreLLMHook and restoration in PostLLMHook.
type Plugin struct {
	*privacyPolicy
	defaultEntities []Entity
	secretPack      bool
	maxChars        int
	failClosed      bool
	allowNonText    bool
	emitHeader      bool
	analyzer        Analyzer
	injection       *promptInjectionGuardrail
	output          *outputGuard
	log             *slog.Logger
	metrics         piiMetrics

	checkedTotal     atomic.Int64
	maskedTotal      atomic.Int64
	blockedTotal     atomic.Int64
	errorsTotal      atomic.Int64
	injectionBlocked atomic.Int64
	injectionFlagged atomic.Int64
	injectionErrors  atomic.Int64

	countsMu     sync.Mutex
	entityCounts map[Entity]int64
}

var (
	_ schemas.LLMPlugin           = (*Plugin)(nil)
	_ schemas.HTTPTransportPlugin = (*Plugin)(nil)
	_ schemas.MCPPlugin           = (*Plugin)(nil)
)

// New validates cfg and builds a PII Plugin with either RegexAnalyzer or
// Presidio for the entities that have no local detector.
func New(cfg Config, client *http.Client, log *slog.Logger, opts ...Option) (*Plugin, error) {
	return newFromConfig(context.Background(), cfg, client, log, opts...)
}

func newFromConfig(ctx context.Context, cfg Config, client *http.Client, log *slog.Logger, opts ...Option) (*Plugin, error) {
	if log == nil {
		log = slog.Default()
	}
	backend := strings.ToLower(strings.TrimSpace(cfg.Backend))
	if backend == "" {
		if len(cfg.PresidioURLs) > 0 {
			backend = backendPresidio
		} else {
			backend = backendRegex
		}
	}
	var analyzer Analyzer
	var entities []Entity
	var outputEntities []Entity
	if cfg.Output.Mode != "" {
		outputEntities = cfg.Output.Entities
	}
	switch backend {
	case backendRegex:
		entities = resolveConfiguredEntities(cfg.Entities, DefaultRegexEntities, cfg.SecretScanner)
		if _, remote := splitLocalEntities(unionEntities(policyEntities(entities, cfg.Overrides), outputEntities)); len(remote) > 0 {
			return nil, fmt.Errorf("pii: entities %v have no local detector; use backend presidio to detect them", remote)
		}
		analyzer = NewRegexAnalyzer()
	case backendPresidio:
		entities = resolveConfiguredEntities(cfg.Entities, defaultPresidioEntities, cfg.SecretScanner)
		_, remote := splitLocalEntities(unionEntities(policyEntities(entities, cfg.Overrides), outputEntities))
		if len(remote) == 0 {
			return nil, errors.New("pii: backend presidio has no entity to send: local entities never go to Presidio, so add PERSON, LOCATION or another Presidio entity")
		}
		pa, err := NewPresidioAnalyzer(PresidioConfig{
			Endpoints:       cfg.PresidioURLs,
			DefaultLanguage: cfg.DefaultLanguage,
			Timeout:         cfg.Timeout,
			Concurrency:     cfg.Concurrency,
			MaxInFlight:     cfg.MaxInFlight,
			PartChars:       cfg.PartChars,
		}, client)
		if err != nil {
			return nil, err
		}
		if err := pa.checkEntities(ctx, remote); errors.Is(err, errPresidioUnsupported) {
			return nil, fmt.Errorf("pii: %w", err)
		} else if err != nil {
			// Presidio may start after the gateway; every endpoint is checked
			// again before its first analyze call.
			log.Warn("pii: could not check presidio entities at startup", "error", err)
		}
		analyzer = &localFirstAnalyzer{local: NewRegexAnalyzer(), remote: pa}
	default:
		return nil, fmt.Errorf("pii: unknown backend %q (want %s or %s)", backend, backendRegex, backendPresidio)
	}
	return newPlugin(cfg, entities, analyzer, client, log, opts...)
}

// NewWithAnalyzer builds a PII Plugin using any custom Analyzer implementation.
func NewWithAnalyzer(cfg Config, analyzer Analyzer, log *slog.Logger, opts ...Option) (*Plugin, error) {
	if log == nil {
		log = slog.Default()
	}
	return newPlugin(cfg, resolveConfiguredEntities(cfg.Entities, DefaultRegexEntities, cfg.SecretScanner), analyzer, nil, log, opts...)
}

func newPlugin(cfg Config, entities []Entity, analyzer Analyzer, client *http.Client, log *slog.Logger, opts ...Option) (*Plugin, error) {
	if analyzer == nil {
		return nil, errors.New("pii: analyzer is required")
	}
	var po pluginOptions
	for _, fn := range opts {
		if fn != nil {
			fn(&po)
		}
	}
	policy, err := newPrivacyPolicy(cfg, entities)
	if err != nil {
		return nil, err
	}
	maxChars := cfg.MaxChars
	if maxChars <= 0 {
		maxChars = defaultMaxChars
	}
	failClosed := true
	if cfg.FailClosed != nil {
		failClosed = *cfg.FailClosed
	}
	emitHeader := true
	if cfg.EmitHeader != nil {
		emitHeader = *cfg.EmitHeader
	}
	var injection *promptInjectionGuardrail
	if cfg.PromptInjection.Enabled {
		var err error
		injection, err = newPromptInjectionGuardrail(cfg.PromptInjection, client)
		if err != nil {
			return nil, err
		}
	}
	output, err := newOutputGuard(cfg.Output, po.meter)
	if err != nil {
		return nil, err
	}
	defaults := DefaultRegexEntities
	if _, ok := analyzer.(*localFirstAnalyzer); ok {
		defaults = defaultPresidioEntities
	}
	return &Plugin{
		privacyPolicy:   policy,
		defaultEntities: slices.Clone(defaults),
		secretPack:      cfg.SecretScanner,
		maxChars:        maxChars,
		failClosed:      failClosed,
		allowNonText:    cfg.AllowNonText,
		emitHeader:      emitHeader,
		analyzer:        analyzer,
		injection:       injection,
		output:          output,
		log:             log,
		metrics:         newPIIMetrics(po.meter, entities),
		entityCounts:    map[Entity]int64{},
	}, nil
}

func resolveConfiguredEntities(configured, defaults []Entity, secretScanner bool) []Entity {
	entities := slices.Clone(configured)
	if len(entities) == 0 {
		entities = slices.Clone(defaults)
	}
	if secretScanner {
		for _, e := range SecretScannerEntities {
			if !slices.Contains(entities, e) {
				entities = append(entities, e)
			}
		}
	}
	return entities
}

// Factory returns the plugin.Factory registering pii at PreBuiltin (-200),
// strictly BEFORE Bifrost's built-in logging and semantic cache plugins.
func Factory() plugin.Factory {
	return plugin.Factory{
		Name:      "pii",
		Placement: schemas.PluginPlacementPreBuiltin,
		Order:     -200,
		New: func(ctx context.Context, raw any, deps plugin.Deps) (schemas.BasePlugin, error) {
			var cfg Config
			if err := deps.DecodeSection(raw, &cfg); err != nil {
				return nil, fmt.Errorf("pii config: %w", err)
			}
			client, err := egress.NewClient(egress.ApplyOperator(deps.Egress, 15*time.Second))
			if err != nil {
				return nil, err
			}
			p, err := newFromConfig(ctx, cfg, client, deps.Logger, WithMeter(deps.Meter))
			if err != nil {
				return nil, err
			}
			deps.Status.Register("pii", func() any { return p.Status() })
			return p, nil
		},
	}
}

func (p *Plugin) GetName() string { return PluginName }
func (p *Plugin) Cleanup() error  { return nil }

func resolveMode(mode Mode) (Mode, error) {
	switch mode {
	case "":
		return ModeMaskRestore, nil
	case ModeMaskRestore, ModeBlock:
		return mode, nil
	default:
		return "", fmt.Errorf("pii: unknown mode %q (want %q or %q)", mode, ModeMaskRestore, ModeBlock)
	}
}

// Status returns a secret-free runtime summary for /api/o2router/status and the Guardrails UI overlay.
func (p *Plugin) Status() map[string]any {
	return p.PolicyStatus(nil)
}

func (p *Plugin) PolicyStatus(s *livepolicy.Snapshot) map[string]any {
	p.countsMu.Lock()
	byEntity := make(map[string]int64, len(p.entityCounts))
	for k, v := range p.entityCounts {
		byEntity[string(k)] = v
	}
	p.countsMu.Unlock()

	policy := livepolicy.Part(s, PluginName, p.privacyPolicy)
	entNames := make([]string, len(policy.entities))
	for i, e := range policy.entities {
		entNames[i] = string(e)
	}
	status := map[string]any{
		"enabled":                  true,
		"mode":                     string(policy.mode),
		"backend":                  p.analyzer.Name(),
		"fail_closed":              p.failClosed,
		"max_chars":                p.maxChars,
		"entities":                 entNames,
		"requests_checked_total":   p.checkedTotal.Load(),
		"entities_masked_total":    p.maskedTotal.Load(),
		"requests_blocked_total":   p.blockedTotal.Load(),
		"analyzer_errors_total":    p.errorsTotal.Load(),
		"entity_counts":            byEntity,
		"secret_scanner_enabled":   p.secretPack || hasSecretScannerEntity(policy.entities),
		"prompt_injection_enabled": p.injection != nil,
		"prompt_injection_blocked": p.injectionBlocked.Load(),
		"prompt_injection_flagged": p.injectionFlagged.Load(),
		"prompt_injection_errors":  p.injectionErrors.Load(),
	}
	if p.output != nil {
		status["output"] = p.output.status()
	}
	return status
}

func (p *Plugin) HTTPTransportPreAuthHook(_ *schemas.BifrostContext, _ *schemas.HTTPRequest) (*schemas.HTTPResponse, error) {
	return nil, nil
}

// HTTPTransportPreHook installs a shared maskingHolder pointer before Bifrost forks
// the inference context so HTTPTransportResponseHeadersHook can read entity counts.
func (p *Plugin) HTTPTransportPreHook(ctx *schemas.BifrostContext, _ *schemas.HTTPRequest) (*schemas.HTTPResponse, error) {
	ctx.SetValue(maskingCtxKey{}, &maskingHolder{})
	return nil, nil
}

// HTTPTransportPostHook replaces a response body that output inspection did not
// clear.
func (p *Plugin) HTTPTransportPostHook(ctx *schemas.BifrostContext, _ *schemas.HTTPRequest, resp *schemas.HTTPResponse) error {
	if p.output != nil && p.output.gated() && resp != nil {
		p.releaseBody(ctx, resp)
	}
	return nil
}

// HTTPTransportStreamChunkHook ends a stream that output inspection withheld.
func (p *Plugin) HTTPTransportStreamChunkHook(ctx *schemas.BifrostContext, _ *schemas.HTTPRequest, chunk *schemas.BifrostStreamChunk) (*schemas.BifrostStreamChunk, error) {
	if p.output == nil || !p.output.enforces() || chunk == nil {
		return chunk, nil
	}
	return p.releaseChunk(ctx, chunk)
}

// HTTPTransportResponseHeadersHook emits X-O2Router-PII-Masked with entity counts
// (never values) and X-O2Router-Guardrail-Flag when prompt injection is flagged.
func (p *Plugin) HTTPTransportResponseHeadersHook(ctx *schemas.BifrostContext, _ *schemas.HTTPRequest, resp *schemas.HTTPResponseMetadata) error {
	if ctx == nil || resp == nil {
		return nil
	}
	holder, ok := ctx.Value(maskingCtxKey{}).(*maskingHolder)
	if !ok || holder == nil {
		return nil
	}
	if p.emitHeader {
		if m := holder.get(); m != nil {
			if hdr := m.Header(); hdr != "" {
				resp.SetHeader(defaultHeaderName, hdr)
			}
		}
	}
	if flag := holder.guardrailFlag(); flag != "" {
		resp.SetHeader(HeaderGuardrailFlag, flag)
	}
	return nil
}

func (p *Plugin) PreRequestHook(ctx *schemas.BifrostContext, req *schemas.BifrostRequest) error {
	p.expectRelease(ctx, req)
	return nil
}

// PreLLMHook inspects and masks (or blocks) sensitive text in req before Bifrost's
// built-in logging, semantic cache, or provider plugins ever observe raw PII.
func (p *Plugin) PreLLMHook(ctx *schemas.BifrostContext, req *schemas.BifrostRequest) (*schemas.BifrostRequest, *schemas.LLMPluginShortCircuit, error) {
	if req == nil || req.ListModelsRequest != nil {
		return req, nil, nil
	}

	holder, m := p.maskingFor(ctx)
	if m == nil {
		return req, piiShortCircuit(http.StatusServiceUnavailable, "pii_identity_unavailable", "Scoped privacy policy requires a resolved identity."), nil
	}
	if sc := p.openOutput(ctx, req); sc != nil {
		return req, sc, nil
	}
	if large, _ := ctx.Value(schemas.BifrostContextKeyLargePayloadMode).(bool); large {
		if p.failClosed {
			return req, piiShortCircuit(http.StatusBadRequest, "pii_unsupported_request", ErrNotSupported.Error()), nil
		}
		return req, nil, nil
	}
	m.mu.Lock()
	m.streaming = bifrost.IsStreamRequestType(req.RequestType)
	m.mu.Unlock()
	noteJSONResponseFormat(m, req)

	p.checkedTotal.Add(1)
	if p.metrics.requests != nil {
		p.metrics.requests.Add(context.Background(), 1, p.metrics.optChecked)
	}
	parts, err := partsOf(req, p.allowNonText)
	if err != nil {
		return req, p.handleMaskError(err), nil
	}
	if sc := p.checkPromptInjection(ctx, holder, parts); sc != nil {
		return req, sc, nil
	}
	if err := p.maskRequestParts(ctx, m, parts); err != nil {
		return req, p.handleMaskError(err), nil
	}
	if n := m.maskCount(); n > 0 {
		ctx.SetValue(usagemeta.MaskCountKey{}, n)
		disableRawBodyPassthrough(ctx)
		if p.injection != nil {
			// Record post-mask hashes so fallback retries and later agent turns do
			// not re-scan text that only changed due to placeholder substitution.
			holder.markUntrustedPartsSeen(parts, p.maxChars)
		}
	}
	return req, nil, nil
}

// maskingFor returns the request's mapping, or nil when its policy depends on an
// identity that is not resolved.
func (p *Plugin) maskingFor(ctx *schemas.BifrostContext) (*maskingHolder, *Masking) {
	holder, ok := ctx.Value(maskingCtxKey{}).(*maskingHolder)
	if !ok || holder == nil {
		holder = &maskingHolder{}
		ctx.Root().SetValue(maskingCtxKey{}, holder)
	}
	if m := holder.get(); m != nil {
		return holder, m
	}
	rules := livepolicy.Part(livepolicy.From(ctx), PluginName, p.privacyPolicy)
	effective, ok := rules.resolve(ctx)
	if !ok {
		return holder, nil
	}
	// Never bucket Presidio fairness slots on caller-chosen unverified x-bf-vk headers.
	return holder, holder.getOrCreate(identity.FromContext(ctx).VerifiedTenant(), effective.Mode, effective.Entities)
}

func (p *Plugin) handleMaskError(err error) *schemas.LLMPluginShortCircuit {
	if detected, ok := errors.AsType[*DetectedError](err); ok {
		p.blockedTotal.Add(1)
		if p.metrics.requests != nil {
			p.metrics.requests.Add(context.Background(), 1, p.metrics.optBlocked)
		}
		for _, e := range detected.Entities {
			p.recordDetection(e)
		}
		return piiShortCircuit(http.StatusBadRequest, "pii_detected", detected.Error())
	}
	if tooLong, ok := errors.AsType[*TooLongError](err); ok {
		return piiShortCircuit(http.StatusRequestEntityTooLarge, "pii_input_too_long", tooLong.Error())
	}
	if errors.Is(err, ErrNotSupported) {
		if p.failClosed {
			return piiShortCircuit(http.StatusBadRequest, "pii_unsupported_request", err.Error())
		}
		return nil
	}

	p.errorsTotal.Add(1)
	if p.metrics.requests != nil {
		p.metrics.requests.Add(context.Background(), 1, p.metrics.optError)
	}
	p.log.Warn("pii: analyzer error during prompt inspection", "backend", p.analyzer.Name(), "error", err)
	if p.failClosed {
		return piiShortCircuit(http.StatusServiceUnavailable, "pii_unavailable", "Personal data inspection is temporarily unavailable.")
	}
	return nil
}

func (p *Plugin) checkPromptInjection(ctx *schemas.BifrostContext, holder *maskingHolder, parts []textPart) *schemas.LLMPluginShortCircuit {
	if p.injection == nil {
		return nil
	}
	unseen, prevRules := holder.unseenInjectionParts(parts, p.maxChars)
	if len(unseen) == 0 {
		return nil
	}
	res, err := p.injection.checkParts(ctx, unseen, prevRules, p.maxChars)
	if err != nil {
		p.injectionErrors.Add(1)
		if p.metrics.injection != nil {
			p.metrics.injection.Add(context.Background(), 1, p.metrics.optInjError)
		}
		p.log.Warn("pii: prompt injection classifier error", "error", err)
		if p.failClosed {
			return piiShortCircuit(http.StatusServiceUnavailable, "prompt_injection_unavailable", "Prompt injection inspection is temporarily unavailable.")
		}
		holder.recordInjectionScan(res.scannedHashes, res.matchedRules, p.injection.threshold, "")
		return nil
	}
	if !res.detected {
		holder.recordInjectionScan(res.scannedHashes, res.matchedRules, p.injection.threshold, "")
		return nil
	}
	if p.injection.mode == injectionModeBlock {
		p.injectionBlocked.Add(1)
		p.blockedTotal.Add(1)
		if p.metrics.injection != nil {
			p.metrics.injection.Add(context.Background(), 1, p.metrics.optInjBlocked)
		}
		if p.metrics.requests != nil {
			p.metrics.requests.Add(context.Background(), 1, p.metrics.optBlocked)
		}
		return piiShortCircuit(http.StatusBadRequest, "prompt_injection_detected", "Potential prompt injection detected in request.")
	}
	p.injectionFlagged.Add(1)
	if p.metrics.injection != nil {
		p.metrics.injection.Add(context.Background(), 1, p.metrics.optInjFlagged)
	}
	holder.recordInjectionScan(res.scannedHashes, 0, p.injection.threshold, guardrailFlagPromptInjection)
	return nil
}

// PostLLMHook restores placeholders back to caller values in responses and stream
// chunks, after inspecting what the model wrote when output inspection is on.
func (p *Plugin) PostLLMHook(ctx *schemas.BifrostContext, resp *schemas.BifrostResponse, bifrostErr *schemas.BifrostError) (*schemas.BifrostResponse, *schemas.BifrostError, error) {
	if p.output != nil {
		resp, bifrostErr = p.guardOutput(ctx, resp, bifrostErr)
		return resp, bifrostErr, nil
	}
	return p.restoreOutput(ctx, resp), bifrostErr, nil
}

func (p *Plugin) restoreOutput(ctx *schemas.BifrostContext, resp *schemas.BifrostResponse) *schemas.BifrostResponse {
	return p.restoreOutputPending(ctx, resp, nil)
}

func (p *Plugin) restoreOutputPending(ctx *schemas.BifrostContext, resp *schemas.BifrostResponse, pending map[carryKey]string) *schemas.BifrostResponse {
	if resp == nil {
		return nil
	}
	holder, ok := ctx.Value(maskingCtxKey{}).(*maskingHolder)
	if !ok || holder == nil {
		return resp
	}
	m := holder.get()
	if m == nil || m.mode != ModeMaskRestore {
		return resp
	}
	streamEnd, _ := ctx.Value(schemas.BifrostContextKeyStreamEndIndicator).(bool)
	m.mu.Lock()
	streaming := m.streaming
	m.mu.Unlock()
	return m.restoreWithPending(resp, !streaming || streamEnd, pending)
}

func (p *Plugin) maskRequestParts(ctx context.Context, m *Masking, parts []textPart) error {
	if m.uncheckedChars(parts) > p.maxChars {
		return &TooLongError{Max: p.maxChars}
	}
	plain, structured, texts := splitParts(parts)
	unknown := m.unknownTexts(texts)
	if len(unknown) == 0 {
		// Still apply known masks to any repeated fallback attempt strings.
		return m.applyKnown(plain, structured)
	}

	found, err := p.analyzer.Analyze(ctx, m.tenant, unknown, m.entities)
	if err != nil {
		return err
	}

	if m.mode == ModeBlock {
		if det := findBlockedEntities(found); det != nil {
			return det
		}
		m.mu.Lock()
		for _, text := range unknown {
			m.known[text] = text
		}
		m.mu.Unlock()
		return nil
	}

	m.mu.Lock()
	madeBefore := len(m.mapping.order)
	for _, text := range unknown {
		m.mapping.noteTaken(text)
	}
	for i, text := range unknown {
		masked := m.mapping.replace(text, found[i])
		m.known[text] = masked
		m.known[masked] = masked
	}
	err = applyKnownLocked(m.known, plain, structured)
	if m.restores != len(m.mapping.order) {
		m.plain, m.inJSON = m.mapping.restorers()
		m.plainMap, m.inJSONMap = m.mapping.restoreMaps()
		m.restores = len(m.mapping.order)
	}
	newValues := slices.Clone(m.mapping.order[madeBefore:])
	m.mu.Unlock()

	if len(newValues) > 0 {
		p.maskedTotal.Add(int64(len(newValues)))
		if p.metrics.requests != nil {
			p.metrics.requests.Add(context.Background(), 1, p.metrics.optMasked)
		}
		p.countsMu.Lock()
		for _, v := range newValues {
			p.entityCounts[v.entity]++
		}
		p.countsMu.Unlock()
		for _, v := range newValues {
			p.recordDetection(v.entity)
		}
	}
	return err
}

func (m *Masking) applyKnown(plain []textPart, structured []jsonPart) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return applyKnownLocked(m.known, plain, structured)
}

func applyKnownLocked(known map[string]string, plain []textPart, structured []jsonPart) error {
	for _, part := range plain {
		if masked, ok := known[*part.text]; ok {
			*part.text = masked
		}
	}
	for _, j := range structured {
		masked, err := j.mask(known)
		if err != nil {
			return err
		}
		*j.part.text = masked
	}
	return nil
}

func (m *Masking) uncheckedChars(parts []textPart) int {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := 0
	for _, part := range parts {
		if _, ok := m.known[*part.text]; !ok {
			n += utf8.RuneCountInString(*part.text)
		}
	}
	return n
}

func (m *Masking) unknownTexts(texts []string) []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []string
	seen := map[string]bool{}
	for _, t := range texts {
		if _, ok := m.known[t]; ok || seen[t] || strings.TrimSpace(t) == "" {
			continue
		}
		seen[t] = true
		out = append(out, t)
	}
	return out
}

func findBlockedEntities(found [][]Span) *DetectedError {
	types := map[Entity]bool{}
	for _, spans := range found {
		for _, s := range spans {
			types[s.Entity] = true
		}
	}
	if len(types) == 0 {
		return nil
	}
	return &DetectedError{Entities: slices.Sorted(maps.Keys(types))}
}

type jsonPart struct {
	part    textPart
	value   any
	strings []string
}

func splitParts(parts []textPart) (plain []textPart, structured []jsonPart, texts []string) {
	for _, p := range parts {
		if p.json {
			if j, ok := decodeJSONPart(p); ok {
				structured = append(structured, j)
				texts = append(texts, j.strings...)
				continue
			}
		}
		plain = append(plain, p)
		texts = append(texts, *p.text)
	}
	return plain, structured, texts
}

// decodeJSONPart decodes a part that holds exactly one RFC 7493 JSON value:
// valid UTF-8, no lone surrogates, no duplicate names at any depth, nothing
// after it. Anything else is masked as plain text, since rewriting it would
// change the bytes or drop a duplicate key the model would read.
func decodeJSONPart(p textPart) (jsonPart, bool) {
	if !jsontext.Value(*p.text).IsValid() {
		return jsonPart{}, false
	}
	d := json.NewDecoder(strings.NewReader(*p.text))
	d.UseNumber()
	var v any
	if err := d.Decode(&v); err != nil {
		return jsonPart{}, false
	}
	j := jsonPart{part: p, value: v}
	walkJSON(v, func(s string) string {
		j.strings = append(j.strings, s)
		return s
	})
	return j, true
}

func (j jsonPart) mask(known map[string]string) (string, error) {
	changed := false
	v := walkJSON(j.value, func(s string) string {
		if masked, ok := known[s]; ok && masked != s {
			changed = true
			return masked
		}
		return s
	})
	if !changed {
		return *j.part.text, nil
	}
	return encodeJSON(v)
}

func walkJSON(v any, fn func(string) string) any {
	switch t := v.(type) {
	case string:
		return fn(t)
	case json.Number:
		if s := fn(string(t)); s != string(t) {
			return s
		}
	case []any:
		for i := range t {
			t[i] = walkJSON(t[i], fn)
		}
	case map[string]any:
		out := make(map[string]any, len(t))
		for _, k := range slices.Sorted(maps.Keys(t)) {
			out[fn(k)] = walkJSON(t[k], fn)
		}
		return out
	}
	return v
}

func noteJSONResponseFormat(m *Masking, req *schemas.BifrostRequest) {
	if req.ChatRequest != nil && req.ChatRequest.Params != nil && req.ChatRequest.Params.ResponseFormat != nil {
		if rf, ok := (*req.ChatRequest.Params.ResponseFormat).(map[string]any); ok {
			if t, _ := rf["type"].(string); t == "json_object" || t == "json_schema" {
				m.mu.Lock()
				m.jsonAnswer = true
				m.mu.Unlock()
			}
		}
	}
}

func disableRawBodyPassthrough(ctx *schemas.BifrostContext) {
	if useRaw, _ := ctx.Value(schemas.BifrostContextKeyUseRawRequestBody).(bool); !useRaw {
		return
	}
	// Disable raw-body passthrough so Bifrost serializes the masked typed request
	// instead of forwarding the caller's unmasked raw bytes upstream.
	ctx.SetValue(schemas.BifrostContextKeyUseRawRequestBody, false)
	ctx.ClearValue(schemas.BifrostContextKeyRawRequestBodyTextRewriter)
	ctx.SetValue(schemas.BifrostContextKeySendBackRawResponse, false)
	ctx.SetValue(schemas.BifrostContextKeyPassthroughOverridesPresent, false)
}

func piiShortCircuit(status int, code, msg string) *schemas.LLMPluginShortCircuit {
	return &schemas.LLMPluginShortCircuit{
		Error: &schemas.BifrostError{
			StatusCode:     new(status),
			Type:           new(code),
			AllowFallbacks: new(false),
			Error: &schemas.ErrorField{
				Code:    new(code),
				Type:    new(code),
				Message: msg,
			},
		},
	}
}
