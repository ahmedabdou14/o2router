// Package cachesalt provides tenant prompt-cache salt isolation for shared GPU
// inference engines (such as vLLM and SGLang), strict ExtraParams filtering,
// and a Zero Data Retention (ZDR) guard blocking Bifrost async execution paths.
package cachesalt

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"path"
	"strings"
	"sync/atomic"

	"github.com/maximhq/bifrost/core/schemas"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"

	"github.com/ahmedabdou14/o2router/internal/identity"
	"github.com/ahmedabdou14/o2router/internal/websearchctx"
	"github.com/ahmedabdou14/o2router/plugin"
)

// PluginName is the Bifrost plugin name for cachesalt.
const PluginName = "o2router.cachesalt"

const (
	scopeAuto     = "auto"
	scopeCustomer = "customer"
	scopeTeam     = "team"
	scopeVK       = "vk"
	scopeUser     = "user"

	policyRandom = "random"
	policyReject = "reject"
	policySkip   = "skip"

	onDisallowedReject = "reject"
	onDisallowedStrip  = "strip"

	defaultSaltParam  = "cache_salt"
	asyncPathPrefix   = "/v1/async"
	asyncHeaderName   = schemas.AsyncHeaderCreate
	asyncIDHeaderName = schemas.AsyncHeaderGetID

	saltBytes       = 16
	defaultKeyBytes = 32
)

var strictBlockedExtraParams = []string{
	"priority",
	"kv_transfer_params",
	"chat_template",
	"chat_template_kwargs",
	"mm_processor_kwargs",
	"guided_decoding_backend",
	defaultSaltParam,
}

// Config configures the cachesalt plugin.
type Config struct {
	Enabled            bool     `json:"enabled,omitempty" yaml:"enabled,omitempty"`
	Scope              string   `json:"scope,omitempty" yaml:"scope,omitempty"`
	HMACSecret         string   `json:"hmac_secret,omitempty" yaml:"hmac_secret,omitempty"`
	SaltParam          string   `json:"salt_param,omitempty" yaml:"salt_param,omitempty"`
	AnonymousPolicy    string   `json:"anonymous_policy,omitempty" yaml:"anonymous_policy,omitempty"`
	Providers          []string `json:"providers,omitempty" yaml:"providers,omitempty"`
	StrictExtraParams  bool     `json:"strict_extra_params,omitempty" yaml:"strict_extra_params,omitempty"`
	AllowedExtraParams []string `json:"allowed_extra_params,omitempty" yaml:"allowed_extra_params,omitempty"`
	BlockedExtraParams []string `json:"blocked_extra_params,omitempty" yaml:"blocked_extra_params,omitempty"`
	OnDisallowed       string   `json:"on_disallowed,omitempty" yaml:"on_disallowed,omitempty"`
	BlockAsync         bool     `json:"block_async,omitempty" yaml:"block_async,omitempty"`
}

type stampedSaltCtxKey struct{}

// Option customizes a cachesalt Plugin.
type Option func(*Plugin)

// WithMeter records cache salt stamping, refusals, and stripped ExtraParams on m.
func WithMeter(m metric.Meter) Option {
	return func(p *Plugin) {
		if m == nil {
			return
		}
		p.metrics.stamped, _ = m.Int64Counter("o2router.cachesalt.stamped", metric.WithUnit("{request}"))
		p.metrics.refusals, _ = m.Int64Counter("o2router.cachesalt.refusals", metric.WithUnit("{request}"))
		p.metrics.stripped, _ = m.Int64Counter("o2router.cachesalt.extra_params_stripped", metric.WithUnit("{parameter}"))
		p.metrics.optAsyncBlocked = metric.WithAttributes(attribute.String("reason", "zdr_async_blocked"))
		p.metrics.optDisallowedExtra = metric.WithAttributes(attribute.String("reason", "disallowed_extra_param"))
		p.metrics.optMissingTenant = metric.WithAttributes(attribute.String("reason", "missing_tenant_identity"))
	}
}

type cachesaltMetrics struct {
	stamped            metric.Int64Counter
	refusals           metric.Int64Counter
	stripped           metric.Int64Counter
	optAsyncBlocked    metric.AddOption
	optDisallowedExtra metric.AddOption
	optMissingTenant   metric.AddOption
}

// Plugin stamps deterministic tenant salts into ExtraParams, guards engine-level
// ExtraParams, and optionally blocks async execution endpoints under ZDR.
type Plugin struct {
	scope             string
	hmacKey           []byte
	saltParam         string
	anonymousPolicy   string
	providers         map[string]struct{}
	strictExtraParams bool
	allowedExtra      map[string]struct{}
	blockedExtra      map[string]struct{}
	onDisallowed      string
	blockAsync        bool
	metrics           cachesaltMetrics

	saltedTotal         atomic.Int64
	extraParamsRejected atomic.Int64
	extraParamsStripped atomic.Int64
	asyncBlocked        atomic.Int64
}

var (
	_ schemas.BasePlugin          = (*Plugin)(nil)
	_ schemas.HTTPTransportPlugin = (*Plugin)(nil)
	_ schemas.LLMPlugin           = (*Plugin)(nil)
)

// New validates cfg and constructs a cachesalt Plugin.
func New(cfg Config, opts ...Option) (*Plugin, error) {
	scope, err := normalizeScope(cfg.Scope)
	if err != nil {
		return nil, err
	}
	saltParam := strings.TrimSpace(cfg.SaltParam)
	if saltParam == "" {
		saltParam = defaultSaltParam
	}
	anonPolicy, err := normalizeAnonymousPolicy(cfg.AnonymousPolicy)
	if err != nil {
		return nil, err
	}
	onDisallowed, err := normalizeOnDisallowed(cfg.OnDisallowed)
	if err != nil {
		return nil, err
	}
	providers := buildLowerSet(cfg.Providers)
	allowed := buildExactSet(cfg.AllowedExtraParams)
	blocked := buildLowerSet(cfg.BlockedExtraParams)
	if cfg.StrictExtraParams {
		for _, k := range strictBlockedExtraParams {
			blocked[k] = struct{}{}
		}
		blocked[strings.ToLower(saltParam)] = struct{}{}
	}

	p := &Plugin{
		scope:             scope,
		hmacKey:           resolveHMACKey(cfg.HMACSecret),
		saltParam:         saltParam,
		anonymousPolicy:   anonPolicy,
		providers:         providers,
		strictExtraParams: cfg.StrictExtraParams,
		allowedExtra:      allowed,
		blockedExtra:      blocked,
		onDisallowed:      onDisallowed,
		blockAsync:        cfg.BlockAsync,
	}
	for _, fn := range opts {
		if fn != nil {
			fn(p)
		}
	}
	return p, nil
}

// Factory returns the plugin.Factory registering cachesalt at PostBuiltin (-450)
// so Bifrost governance has already resolved virtual key, team, and customer identity.
func Factory() plugin.Factory {
	return plugin.Factory{
		Name:      "cachesalt",
		Placement: schemas.PluginPlacementPostBuiltin,
		Order:     -450,
		New: func(_ context.Context, raw any, deps plugin.Deps) (schemas.BasePlugin, error) {
			var cfg Config
			if err := deps.DecodeSection(raw, &cfg); err != nil {
				return nil, fmt.Errorf("cachesalt config: %w", err)
			}
			p, err := New(cfg, WithMeter(deps.Meter))
			if err != nil {
				return nil, err
			}
			deps.Status.Register("cachesalt", func() any { return p.Status() })
			return p, nil
		},
	}
}

func (p *Plugin) GetName() string { return PluginName }
func (p *Plugin) Cleanup() error  { return nil }

// Status returns a secret-free runtime summary for /api/o2router/status.
func (p *Plugin) Status() map[string]any {
	return map[string]any{
		"enabled":               true,
		"scope":                 p.scope,
		"salt_param":            p.saltParam,
		"block_async":           p.blockAsync,
		"strict_extra_params":   p.strictExtraParams,
		"salted_total":          p.saltedTotal.Load(),
		"extra_params_rejected": p.extraParamsRejected.Load(),
		"extra_params_stripped": p.extraParamsStripped.Load(),
		"async_blocked":         p.asyncBlocked.Load(),
	}
}

func (p *Plugin) HTTPTransportPreAuthHook(_ *schemas.BifrostContext, _ *schemas.HTTPRequest) (*schemas.HTTPResponse, error) {
	return nil, nil
}

// HTTPTransportPreHook enforces the strict ZDR async guard before Bifrost handles
// async execution endpoints or x-bf-async / x-bf-async-id headers.
func (p *Plugin) HTTPTransportPreHook(_ *schemas.BifrostContext, req *schemas.HTTPRequest) (*schemas.HTTPResponse, error) {
	if !p.blockAsync || req == nil {
		return nil, nil
	}
	if isAsyncPath(req.Path) || hasAsyncHeader(req.Headers) {
		p.recordAsyncRefusal()
		return jsonErrorResponse(http.StatusForbidden, asyncBlockedCode, asyncBlockedMessage), nil
	}
	return nil, nil
}

const (
	asyncBlockedCode    = "zdr_async_blocked"
	asyncBlockedMessage = "Async execution is disabled under Zero Data Retention policy."
)

func (p *Plugin) recordAsyncRefusal() {
	p.asyncBlocked.Add(1)
	if p.metrics.refusals != nil {
		p.metrics.refusals.Add(context.Background(), 1, p.metrics.optAsyncBlocked)
	}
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

func (p *Plugin) PreRequestHook(_ *schemas.BifrostContext, _ *schemas.BifrostRequest) error {
	return nil
}

// PreLLMHook guards ExtraParams and injects a tenant-isolated prompt-cache salt
// across chat, text completion, Responses, embedding, and rerank requests.
func (p *Plugin) PreLLMHook(ctx *schemas.BifrostContext, req *schemas.BifrostRequest) (*schemas.BifrostRequest, *schemas.LLMPluginShortCircuit, error) {
	if req == nil {
		return req, nil, nil
	}
	if p.blocksBackgroundResponse(req.ResponsesRequest) {
		p.recordAsyncRefusal()
		return req, shortCircuitError(http.StatusForbidden, asyncBlockedCode, asyncBlockedMessage), nil
	}
	provider, extra, supported := getExtraParams(req)
	if !supported || !p.matchesProvider(provider) {
		return req, nil, nil
	}

	priorSalt := priorStampedSalt(ctx)
	disallowed := p.findDisallowedExtraParams(ctx, extra, priorSalt)
	if len(disallowed) > 0 && p.onDisallowed == onDisallowedReject {
		p.extraParamsRejected.Add(1)
		if p.metrics.refusals != nil {
			p.metrics.refusals.Add(context.Background(), 1, p.metrics.optDisallowedExtra)
		}
		return req, shortCircuitError(http.StatusBadRequest, "disallowed_extra_param", "The request contains a disallowed extra parameter."), nil
	}

	salt, sc := p.resolveSalt(ctx)
	if sc != nil {
		if p.metrics.refusals != nil {
			p.metrics.refusals.Add(context.Background(), 1, p.metrics.optMissingTenant)
		}
		return req, sc, nil
	}

	if len(disallowed) == 0 && salt == "" {
		return req, nil, nil
	}
	req, extra = p.writableExtraParams(req)
	if len(disallowed) > 0 {
		p.stripExtraParams(extra, disallowed)
	}

	if salt != "" {
		p.stampSalt(ctx, extra, salt)
	}
	websearchctx.RebindProtectedExtraParams(ctx, extra)

	disableRawBodyPassthrough(ctx)
	return req, nil, nil
}

func (p *Plugin) stripExtraParams(extra map[string]any, disallowed []string) {
	for _, k := range disallowed {
		delete(extra, k)
	}
	n := int64(len(disallowed))
	p.extraParamsStripped.Add(n)
	if p.metrics.stripped != nil {
		p.metrics.stripped.Add(context.Background(), n)
	}
}

func (p *Plugin) blocksBackgroundResponse(r *schemas.BifrostResponsesRequest) bool {
	return p.blockAsync && r != nil && r.Params != nil && r.Params.Background != nil && *r.Params.Background
}

func (p *Plugin) stampSalt(ctx *schemas.BifrostContext, targetExtra map[string]any, salt string) {
	for k := range targetExtra {
		if k != p.saltParam && strings.EqualFold(k, p.saltParam) {
			delete(targetExtra, k)
		}
	}
	targetExtra[p.saltParam] = salt
	if ctx != nil {
		ctx.Root().SetValue(stampedSaltCtxKey{}, salt)
		// Ensure Bifrost merges ExtraParams into the serialized JSON body for
		// OpenAI-compatible providers that do not enable passthrough automatically.
		ctx.SetValue(schemas.BifrostContextKeyPassthroughExtraParams, true)
	}
	p.saltedTotal.Add(1)
	if p.metrics.stamped != nil {
		p.metrics.stamped.Add(context.Background(), 1)
	}
}

func priorStampedSalt(ctx *schemas.BifrostContext) string {
	if ctx == nil {
		return ""
	}
	s, _ := ctx.Value(stampedSaltCtxKey{}).(string)
	return s
}

func (p *Plugin) PostLLMHook(_ *schemas.BifrostContext, resp *schemas.BifrostResponse, bifrostErr *schemas.BifrostError) (*schemas.BifrostResponse, *schemas.BifrostError, error) {
	return resp, bifrostErr, nil
}

func (p *Plugin) matchesProvider(provider schemas.ModelProvider) bool {
	if len(p.providers) == 0 {
		return true
	}
	_, ok := p.providers[strings.ToLower(strings.TrimSpace(string(provider)))]
	return ok
}

func (p *Plugin) findDisallowedExtraParams(ctx *schemas.BifrostContext, extra map[string]any, priorSalt string) []string {
	if len(extra) == 0 || (len(p.blockedExtra) == 0 && len(p.allowedExtra) == 0) {
		return nil
	}
	var disallowed []string
	for k, v := range extra {
		// Allow our own stamped salt across fallback attempts of the same request.
		if priorSalt != "" && k == p.saltParam {
			if sv, ok := v.(string); ok && sv == priorSalt {
				continue
			}
		}
		// Preserve gateway-enforced websearch controls (e.g. Perplexity disable_search
		// or search_domain_filter) stamped with exact verified values for this attempt.
		if websearchctx.IsProtectedExtraParam(ctx, k, v) {
			continue
		}
		if _, blocked := p.blockedExtra[strings.ToLower(k)]; blocked {
			disallowed = append(disallowed, k)
			continue
		}
		if len(p.allowedExtra) > 0 && k != p.saltParam {
			if _, allowed := p.allowedExtra[k]; !allowed {
				disallowed = append(disallowed, k)
			}
		}
	}
	return disallowed
}

func (p *Plugin) resolveSalt(ctx *schemas.BifrostContext) (string, *schemas.LLMPluginShortCircuit) {
	info := identity.FromContext(ctx)
	resolvedScope, tenantID := resolveTenantScope(p.scope, info)
	if tenantID != "" {
		return p.deriveSalt(resolvedScope, tenantID), nil
	}
	switch p.anonymousPolicy {
	case policyReject:
		return "", shortCircuitError(http.StatusForbidden, "missing_tenant_identity", "Tenant identity is required for prompt-cache isolation.")
	case policySkip:
		return "", nil
	default:
		return randomSalt(), nil
	}
}

func (p *Plugin) deriveSalt(scope, tenantID string) string {
	mac := hmac.New(sha256.New, p.hmacKey)
	_, _ = mac.Write([]byte(scope))
	_, _ = mac.Write([]byte(":"))
	_, _ = mac.Write([]byte(tenantID))
	sum := mac.Sum(nil)
	return hex.EncodeToString(sum[:saltBytes])
}

func resolveTenantScope(configuredScope string, info identity.Info) (scope, tenantID string) {
	if configuredScope == scopeAuto {
		for _, candidate := range []string{scopeCustomer, scopeTeam, scopeVK, scopeUser} {
			if id := strings.TrimSpace(info.ScopeKey(candidate)); id != "" {
				return candidate, id
			}
		}
		return "", ""
	}
	if id := strings.TrimSpace(info.ScopeKey(configuredScope)); id != "" {
		return configuredScope, id
	}
	return "", ""
}

func getExtraParams(req *schemas.BifrostRequest) (provider schemas.ModelProvider, extra map[string]any, supported bool) {
	switch {
	case req.ChatRequest != nil:
		if req.ChatRequest.Params != nil {
			extra = req.ChatRequest.Params.ExtraParams
		}
		return req.ChatRequest.Provider, extra, true
	case req.TextCompletionRequest != nil:
		if req.TextCompletionRequest.Params != nil {
			extra = req.TextCompletionRequest.Params.ExtraParams
		}
		return req.TextCompletionRequest.Provider, extra, true
	case req.ResponsesRequest != nil:
		if req.ResponsesRequest.Params != nil {
			extra = req.ResponsesRequest.Params.ExtraParams
		}
		return req.ResponsesRequest.Provider, extra, true
	case req.EmbeddingRequest != nil:
		if req.EmbeddingRequest.Params != nil {
			extra = req.EmbeddingRequest.Params.ExtraParams
		}
		return req.EmbeddingRequest.Provider, extra, true
	case req.RerankRequest != nil:
		if req.RerankRequest.Params != nil {
			extra = req.RerankRequest.Params.ExtraParams
		}
		return req.RerankRequest.Provider, extra, true
	default:
		return "", nil, false
	}
}

func (p *Plugin) writableExtraParams(req *schemas.BifrostRequest) (*schemas.BifrostRequest, map[string]any) {
	// Bifrost builds each fallback from a shallow copy of the original.
	// Keep provider-specific edits off the parameters shared with other attempts.
	_, _, fallbacks := req.GetRequestFields()
	detach := len(p.providers) != 0 && len(fallbacks) != 0
	if detach {
		req = new(*req)
	}
	var extra *map[string]any
	switch {
	case req.ChatRequest != nil:
		r := writable(&req.ChatRequest, detach)
		extra = &writable(&r.Params, detach).ExtraParams
	case req.TextCompletionRequest != nil:
		r := writable(&req.TextCompletionRequest, detach)
		extra = &writable(&r.Params, detach).ExtraParams
	case req.ResponsesRequest != nil:
		r := writable(&req.ResponsesRequest, detach)
		extra = &writable(&r.Params, detach).ExtraParams
	case req.EmbeddingRequest != nil:
		r := writable(&req.EmbeddingRequest, detach)
		extra = &writable(&r.Params, detach).ExtraParams
	case req.RerankRequest != nil:
		r := writable(&req.RerankRequest, detach)
		extra = &writable(&r.Params, detach).ExtraParams
	default:
		return req, nil
	}
	if *extra == nil {
		*extra = make(map[string]any)
	} else if detach {
		*extra = maps.Clone(*extra)
	}
	return req, *extra
}

func writable[T any](p **T, detach bool) *T {
	if *p == nil {
		*p = new(T)
	} else if detach {
		*p = new(**p)
	}
	return *p
}

func disableRawBodyPassthrough(ctx *schemas.BifrostContext) {
	if ctx == nil {
		return
	}
	if useRaw, _ := ctx.Value(schemas.BifrostContextKeyUseRawRequestBody).(bool); !useRaw {
		return
	}
	// Disable raw-body passthrough so Bifrost serializes the mutated typed request
	// instead of forwarding the caller's unsalted or unfiltered raw body upstream.
	ctx.SetValue(schemas.BifrostContextKeyUseRawRequestBody, false)
	ctx.ClearValue(schemas.BifrostContextKeyRawRequestBodyTextRewriter)
	ctx.SetValue(schemas.BifrostContextKeyPassthroughOverridesPresent, false)
}

func isAsyncPath(rawPath string) bool {
	if rawPath == "" {
		return false
	}
	if strings.ContainsAny(rawPath, "\\\x00") {
		return true
	}
	pathOnly, _, _ := strings.Cut(rawPath, "?")
	if !strings.HasPrefix(pathOnly, "/") {
		return true
	}
	unescaped, err := url.PathUnescape(pathOnly)
	if err != nil || strings.ContainsAny(unescaped, "\\\x00") {
		return true
	}
	cleaned := strings.ToLower(path.Clean(unescaped))
	return cleaned == asyncPathPrefix || strings.HasPrefix(cleaned, asyncPathPrefix+"/")
}

func hasAsyncHeader(headers map[string]string) bool {
	for k, v := range headers {
		if strings.EqualFold(k, asyncHeaderName) || strings.EqualFold(k, asyncIDHeaderName) {
			// Block on key presence regardless of value: fasthttp reads the first
			// duplicate header while Bifrost's map keeps the last, so an empty
			// trailing duplicate or Unicode whitespace could otherwise slip past.
			return true
		}
		if strings.EqualFold(k, "trailer") && trailerNamesAsyncHeader(v) {
			return true
		}
	}
	return false
}

func trailerNamesAsyncHeader(raw string) bool {
	for part := range strings.SplitSeq(raw, ",") {
		name := strings.TrimSpace(part)
		if strings.EqualFold(name, asyncHeaderName) || strings.EqualFold(name, asyncIDHeaderName) {
			return true
		}
	}
	return false
}

func normalizeScope(raw string) (string, error) {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" {
		return scopeAuto, nil
	}
	switch s {
	case scopeAuto, scopeCustomer, scopeTeam, scopeVK, scopeUser:
		return s, nil
	default:
		return "", fmt.Errorf("cachesalt: unknown scope %q (want auto, customer, team, vk, or user)", raw)
	}
}

func normalizeAnonymousPolicy(raw string) (string, error) {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" {
		return policyRandom, nil
	}
	switch s {
	case policyRandom, policyReject, policySkip:
		return s, nil
	default:
		return "", fmt.Errorf("cachesalt: unknown anonymous_policy %q (want random, reject, or skip)", raw)
	}
}

func normalizeOnDisallowed(raw string) (string, error) {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" {
		return onDisallowedReject, nil
	}
	switch s {
	case onDisallowedReject, onDisallowedStrip:
		return s, nil
	default:
		return "", fmt.Errorf("cachesalt: unknown on_disallowed %q (want reject or strip)", raw)
	}
}

func resolveHMACKey(secret string) []byte {
	if secret != "" {
		return []byte(secret)
	}
	key := make([]byte, defaultKeyBytes)
	_, _ = rand.Read(key)
	return key
}

func randomSalt() string {
	var buf [saltBytes]byte
	_, _ = rand.Read(buf[:])
	return hex.EncodeToString(buf[:])
}

func buildLowerSet(items []string) map[string]struct{} {
	out := make(map[string]struct{}, len(items))
	for _, item := range items {
		if v := strings.ToLower(strings.TrimSpace(item)); v != "" {
			out[v] = struct{}{}
		}
	}
	return out
}

func buildExactSet(items []string) map[string]struct{} {
	out := make(map[string]struct{}, len(items))
	for _, item := range items {
		if v := strings.TrimSpace(item); v != "" {
			out[v] = struct{}{}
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

func shortCircuitError(status int, code, msg string) *schemas.LLMPluginShortCircuit {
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
