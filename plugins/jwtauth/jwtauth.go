// Package jwtauth provides a Bifrost HTTPTransportPreAuthHook plugin that verifies
// OIDC/JWKS bearer JWTs from one or more configured issuers (via internal/oidcutil)
// and maps verified claims to virtual keys, user identity or USD budget subjects.
package jwtauth

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"sync/atomic"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/maximhq/bifrost/core/schemas"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"

	"github.com/ahmedabdou14/o2router/internal/budgetsubject"
	"github.com/ahmedabdou14/o2router/internal/egress"
	"github.com/ahmedabdou14/o2router/internal/oidcutil"
	"github.com/ahmedabdou14/o2router/internal/websearchctx"
	"github.com/ahmedabdou14/o2router/plugin"
)

// PluginName is the Bifrost plugin name for jwtauth.
const PluginName = "o2router.jwtauth"

// IssuerMapping configures one OIDC/JWKS issuer and how its verified claims map to
// a Bifrost virtual key and user identity.
type IssuerMapping struct {
	Issuer          string            `json:"issuer" yaml:"issuer"`
	Audience        string            `json:"audience,omitempty" yaml:"audience,omitempty"`
	ClientID        string            `json:"client_id,omitempty" yaml:"client_id,omitempty"`
	SkipClientCheck bool              `json:"skip_client_check,omitempty" yaml:"skip_client_check,omitempty"`
	AllowedAlgs     []string          `json:"allowed_algs,omitempty" yaml:"allowed_algs,omitempty"`
	VKClaim         string            `json:"vk_claim,omitempty" yaml:"vk_claim,omitempty"`
	StaticVK        string            `json:"static_vk,omitempty" yaml:"static_vk,omitempty"`
	ClaimToVKClaim  string            `json:"claim_to_vk_claim,omitempty" yaml:"claim_to_vk_claim,omitempty"`
	ClaimToVK       map[string]string `json:"claim_to_vk,omitempty" yaml:"claim_to_vk,omitempty"`
	// SubjectClaim requires a verified string claim to resolve to a budget
	// subject ID. Empty leaves this off.
	SubjectClaim string            `json:"subject_claim,omitempty" yaml:"subject_claim,omitempty"`
	Subjects     map[string]string `json:"subjects,omitempty" yaml:"subjects,omitempty"`
	UserClaim    string            `json:"user_claim,omitempty" yaml:"user_claim,omitempty"`
	UserIDPrefix string            `json:"user_id_prefix,omitempty" yaml:"user_id_prefix,omitempty"`
	EmailClaim   string            `json:"email_claim,omitempty" yaml:"email_claim,omitempty"`
	// SensitivityClaim names a verified JWT claim whose string value is
	// recorded on the request context for websearch sensitivity ceilings.
	SensitivityClaim string `json:"sensitivity_claim,omitempty" yaml:"sensitivity_claim,omitempty"`
	// AdmitUsersWithoutVK serves a verified user that no virtual key covers
	// as a key-less request, which no grant restricts, even when Bifrost
	// enforces auth on inference. Off, Bifrost refuses such a user.
	AdmitUsersWithoutVK bool `json:"admit_users_without_vk,omitempty" yaml:"admit_users_without_vk,omitempty"`

	JWKSRefreshInterval time.Duration `json:"jwks_refresh_interval,omitempty" yaml:"jwks_refresh_interval,omitempty"`
	UnknownKIDCooldown  time.Duration `json:"unknown_kid_cooldown,omitempty" yaml:"unknown_kid_cooldown,omitempty"`
	StaticJWKSPath      string        `json:"static_jwks_path,omitempty" yaml:"static_jwks_path,omitempty"`
	JWKSCachePath       string        `json:"jwks_cache_path,omitempty" yaml:"jwks_cache_path,omitempty"`
	// MaxTokenLifetime bounds exp-iat so a revoked user's tokens expire within it.
	MaxTokenLifetime time.Duration `json:"max_token_lifetime,omitempty" yaml:"max_token_lifetime,omitempty"`
	// MTLSBinding overrides Config.MTLSBinding for this issuer ("off", "optional", or "required").
	MTLSBinding string `json:"mtls_binding,omitempty" yaml:"mtls_binding,omitempty"`
}

// Config configures the multi-issuer jwtauth plugin.
type Config struct {
	Enabled           bool            `json:"enabled,omitempty" yaml:"enabled,omitempty"`
	Issuers           []IssuerMapping `json:"issuers" yaml:"issuers"`
	RequireAuth       bool            `json:"require_auth,omitempty" yaml:"require_auth,omitempty"`
	PassthroughNonJWT bool            `json:"passthrough_non_jwt,omitempty" yaml:"passthrough_non_jwt,omitempty"`
	StripBearer       *bool           `json:"strip_bearer,omitempty" yaml:"strip_bearer,omitempty"`
	VerifyTimeout     time.Duration   `json:"verify_timeout,omitempty" yaml:"verify_timeout,omitempty"`
	// MTLSBinding sets the default RFC 8705 cnf["x5t#S256"] validation mode across
	// issuers: "off" (default), "optional", or "required".
	MTLSBinding string `json:"mtls_binding,omitempty" yaml:"mtls_binding,omitempty"`
}

type issuerEntry struct {
	cfg         IssuerMapping
	mtlsBinding string
	verifier    *oidcutil.Verifier
}

// SubjectStore looks up a non-secret budget subject ID by verified issuer and
// claim value. A miss or error refuses the request.
type SubjectStore interface {
	Lookup(ctx context.Context, issuer, claimValue string) (subject string, ok bool, err error)
}

// Option configures a jwtauth Plugin.
type Option func(*Plugin)

// WithSubjectStore replaces the per-issuer subjects maps. Use it when the set
// of subject ids changes without a config edit. The store returns ids, not
// virtual keys.
func WithSubjectStore(store SubjectStore) Option {
	return func(p *Plugin) { p.subjects = store }
}

// WithMeter records JWT verification and rejection metrics on m.
func WithMeter(m metric.Meter) Option {
	return func(p *Plugin) {
		if m == nil {
			return
		}
		p.metrics.requests, _ = m.Int64Counter("o2router.jwtauth.requests", metric.WithUnit("{request}"))
		p.metrics.rejections, _ = m.Int64Counter("o2router.jwtauth.rejections", metric.WithUnit("{request}"))
		p.metrics.verifiedOpt = metric.WithAttributes(attribute.String("outcome", "verified"))
		p.metrics.rejectedOpt = metric.WithAttributes(attribute.String("outcome", "rejected"))
		p.metrics.reasonOpts = map[string]metric.AddOption{
			"missing_token":           metric.WithAttributes(attribute.String("reason", "missing_token")),
			"invalid_token":           metric.WithAttributes(attribute.String("reason", "invalid_token")),
			"unknown_issuer":          metric.WithAttributes(attribute.String("reason", "unknown_issuer")),
			"token_lifetime_exceeded": metric.WithAttributes(attribute.String("reason", "token_lifetime_exceeded")),
			"subject_lookup_failed":   metric.WithAttributes(attribute.String("reason", "subject_lookup_failed")),
			"mtls_binding_failed":     metric.WithAttributes(attribute.String("reason", "mtls_binding_failed")),
		}
		p.metrics.reasonOtherOpt = metric.WithAttributes(attribute.String("reason", "other"))
	}
}

type jwtMetrics struct {
	requests       metric.Int64Counter
	rejections     metric.Int64Counter
	verifiedOpt    metric.AddOption
	rejectedOpt    metric.AddOption
	reasonOpts     map[string]metric.AddOption
	reasonOtherOpt metric.AddOption
}

// Plugin verifies inbound bearer JWTs in HTTPTransportPreAuthHook before Bifrost auth runs.
type Plugin struct {
	issuers           map[string]*issuerEntry
	issuerURLs        []string
	requireAuth       bool
	passthroughNonJWT bool
	stripBearer       bool
	verifyTimeout     time.Duration
	mtlsBinding       string
	subjects          SubjectStore
	log               *slog.Logger
	metrics           jwtMetrics

	verifiedTotal atomic.Int64
	rejectedTotal atomic.Int64
}

var _ schemas.HTTPTransportPlugin = (*Plugin)(nil)

// New validates cfg and builds a jwtauth Plugin.
func New(cfg Config, client *http.Client, log *slog.Logger, opts ...Option) (*Plugin, error) {
	if log == nil {
		log = slog.Default()
	}
	if len(cfg.Issuers) == 0 {
		return nil, errors.New("jwtauth: at least one issuer must be configured")
	}
	if client == nil {
		var err error
		client, err = egress.NewClient(egress.ApplyOperator(egress.Options{}, 10*time.Second))
		if err != nil {
			return nil, err
		}
	}
	strip := true
	if cfg.StripBearer != nil {
		strip = *cfg.StripBearer
	}
	timeout := cfg.VerifyTimeout
	if timeout <= 0 {
		timeout = 5 * time.Second
	}

	mtlsBinding, err := normalizeMTLSBinding(cfg.MTLSBinding, MTLSBindingOff)
	if err != nil {
		return nil, err
	}

	p := &Plugin{
		issuers:           make(map[string]*issuerEntry, len(cfg.Issuers)),
		issuerURLs:        make([]string, 0, len(cfg.Issuers)),
		requireAuth:       cfg.RequireAuth,
		passthroughNonJWT: cfg.PassthroughNonJWT,
		stripBearer:       strip,
		verifyTimeout:     timeout,
		mtlsBinding:       mtlsBinding,
		log:               log,
	}
	for _, fn := range opts {
		if fn != nil {
			fn(p)
		}
	}
	for _, im := range cfg.Issuers {
		if err := p.addIssuer(im, client); err != nil {
			_ = p.Cleanup()
			return nil, err
		}
	}
	return p, nil
}

func (p *Plugin) addIssuer(im IssuerMapping, client *http.Client) error {
	iss := strings.TrimSpace(im.Issuer)
	if iss == "" {
		return errors.New("jwtauth: issuer URL cannot be empty")
	}
	if _, dup := p.issuers[iss]; dup {
		return fmt.Errorf("jwtauth: duplicate issuer %q", iss)
	}
	if im.UserIDPrefix != "" && !validSubjectText(im.UserIDPrefix) {
		return errors.New("jwtauth: user_id_prefix must be valid UTF-8 without surrounding whitespace or control characters")
	}
	for _, other := range p.issuers {
		prefix := other.cfg.UserIDPrefix
		if strings.HasPrefix(prefix, im.UserIDPrefix) || strings.HasPrefix(im.UserIDPrefix, prefix) {
			return fmt.Errorf("jwtauth: issuers %q and %q need nonempty, non-overlapping user_id_prefix values", other.cfg.Issuer, iss)
		}
	}
	if im.SubjectClaim != strings.TrimSpace(im.SubjectClaim) {
		return errors.New("jwtauth: subject_claim must not have surrounding whitespace")
	}
	if im.UserClaim == "" {
		im.UserClaim = "sub"
	}
	if im.EmailClaim == "" {
		im.EmailClaim = "email"
	}
	issuerMTLS, err := normalizeMTLSBinding(im.MTLSBinding, p.mtlsBinding)
	if err != nil {
		return err
	}
	ver, err := oidcutil.NewVerifier(oidcutil.IssuerConfig{
		Issuer:              iss,
		ClientID:            im.ClientID,
		Audience:            im.Audience,
		SkipClientCheck:     im.SkipClientCheck,
		AllowedAlgs:         im.AllowedAlgs,
		JWKSRefreshInterval: im.JWKSRefreshInterval,
		UnknownKIDCooldown:  im.UnknownKIDCooldown,
		StaticJWKSPath:      im.StaticJWKSPath,
		JWKSCachePath:       im.JWKSCachePath,
		MaxTokenLifetime:    im.MaxTokenLifetime,
	}, client, oidcutil.WithLogger(p.log))
	if err != nil {
		return fmt.Errorf("jwtauth: init issuer %q: %w", iss, err)
	}
	p.issuers[iss] = &issuerEntry{cfg: im, mtlsBinding: issuerMTLS, verifier: ver}
	p.issuerURLs = append(p.issuerURLs, iss)
	return nil
}

// Factory returns the plugin.Factory for jwtauth.
func Factory() plugin.Factory {
	return plugin.Factory{
		Name:      "jwtauth",
		Placement: schemas.PluginPlacementPreBuiltin,
		Order:     -1000,
		New: func(_ context.Context, raw any, deps plugin.Deps) (schemas.BasePlugin, error) {
			var cfg Config
			if err := deps.DecodeSection(raw, &cfg); err != nil {
				return nil, fmt.Errorf("jwtauth config: %w", err)
			}
			client, err := egress.NewClient(egress.ApplyOperator(deps.Egress, 10*time.Second))
			if err != nil {
				return nil, err
			}
			p, err := New(cfg, client, deps.Logger, WithMeter(deps.Meter))
			if err != nil {
				return nil, err
			}
			deps.Status.Register("jwtauth", func() any { return p.Status() })
			return p, nil
		},
	}
}

func (p *Plugin) GetName() string { return PluginName }

// Cleanup stops every issuer's background JWKS refresh.
func (p *Plugin) Cleanup() error {
	for _, e := range p.issuers {
		_ = e.verifier.Close()
	}
	return nil
}

// Status returns a secret-free runtime summary for /api/o2router/status.
func (p *Plugin) Status() map[string]any {
	issuerModes := make(map[string]string, len(p.issuers))
	mtlsRequired := p.mtlsBinding == MTLSBindingRequired
	for iss, entry := range p.issuers {
		issuerModes[iss] = entry.mtlsBinding
		if entry.mtlsBinding == MTLSBindingRequired {
			mtlsRequired = true
		}
	}
	return map[string]any{
		"enabled":               true,
		"require_auth":          p.requireAuth,
		"mtls_binding":          p.mtlsBinding,
		"mtls_binding_required": mtlsRequired,
		"mtls_binding_issuers":  issuerModes,
		"issuer_count":          len(p.issuerURLs),
		"issuers":               p.issuerURLs,
		"verified_total":        p.verifiedTotal.Load(),
		"rejected_total":        p.rejectedTotal.Load(),
	}
}

// HTTPTransportPreAuthHook verifies bearer JWTs and maps claims to x-bf-vk and user identity.
func (p *Plugin) HTTPTransportPreAuthHook(ctx *schemas.BifrostContext, req *schemas.HTTPRequest) (*schemas.HTTPResponse, error) {
	if req == nil {
		return nil, nil
	}
	peerThumb, peerOK := extractAndBlankClientCert(ctx, req)

	authHeaderKey, token := extractBearer(req.Headers)
	if token == "" {
		if p.requireAuth {
			return p.reject("missing_token", "Bearer token required."), nil
		}
		return nil, nil
	}

	unverifiedIss, isJWT := peekUnverifiedIssuer(token)
	if !isJWT {
		if p.passthroughNonJWT {
			return nil, nil
		}
		return p.reject("invalid_token", "Bearer token is not a valid JWT."), nil
	}

	entry, ok := p.issuers[unverifiedIss]
	if !ok {
		return p.reject("unknown_issuer", "Token issuer is not allowed."), nil
	}

	verifyCtx, cancel := context.WithTimeout(ctx, p.verifyTimeout)
	defer cancel()
	claims, rejectResp := p.verifyToken(verifyCtx, entry, unverifiedIss, token)
	if rejectResp != nil {
		return rejectResp, nil
	}

	if reason, ok := verifyMTLSBinding(entry.mtlsBinding, claims, peerThumb, peerOK); !ok {
		p.log.Warn("jwtauth: mTLS token binding failed", "issuer", unverifiedIss, "reason", reason)
		return p.reject("mtls_binding_failed", "Client certificate does not match token confirmation."), nil
	}

	subject, ok := p.budgetSubject(verifyCtx, entry.cfg, claims)
	if !ok {
		return p.rejectSubjectMapping(), nil
	}
	if subject != "" {
		budgetsubject.Set(ctx, subject)
	}
	p.applyClaims(ctx, req, entry.cfg, authHeaderKey, claims)
	p.verifiedTotal.Add(1)
	if p.metrics.requests != nil {
		p.metrics.requests.Add(context.Background(), 1, p.metrics.verifiedOpt)
	}
	return nil, nil
}

func (p *Plugin) verifyToken(ctx context.Context, entry *issuerEntry, issuer, token string) (oidcutil.Claims, *schemas.HTTPResponse) {
	strictClaims := entry.cfg.SubjectClaim != "" || entry.cfg.SensitivityClaim != "" || entry.mtlsBinding != MTLSBindingOff
	verify := entry.verifier.Verify
	if strictClaims {
		verify = entry.verifier.VerifyStrictClaims
	}
	claims, err := verify(ctx, token)
	if errors.Is(err, oidcutil.ErrTokenLifetime) {
		return oidcutil.Claims{}, p.reject("token_lifetime_exceeded", "Bearer token lifetime is missing or exceeds the allowed maximum.")
	}
	if errors.Is(err, oidcutil.ErrInvalidClaimEncoding) {
		if entry.cfg.SubjectClaim != "" {
			return oidcutil.Claims{}, p.rejectSubjectMapping()
		}
		return oidcutil.Claims{}, p.reject("invalid_token", "Bearer token claims are malformed.")
	}
	if err != nil {
		// Upstream verification errors can quote registered claim values.
		p.log.Warn("jwtauth: bearer token verification failed", "issuer", issuer)
		return oidcutil.Claims{}, p.reject("invalid_token", "Bearer token verification failed.")
	}
	return claims, nil
}

func (p *Plugin) rejectSubjectMapping() *schemas.HTTPResponse {
	return p.reject("subject_lookup_failed", "A valid budget subject mapping is required.")
}

func (p *Plugin) applyClaims(ctx *schemas.BifrostContext, req *schemas.HTTPRequest, cfg IssuerMapping, authHeaderKey string, claims oidcutil.Claims) {
	if vk := resolveVirtualKey(cfg, claims); vk != "" {
		if req.Headers == nil {
			req.Headers = map[string]string{}
		}
		// Overwrite every caller-supplied x-bf-vk casing directly with vk so Go's
		// random map iteration order cannot clobber the value when Bifrost copies
		// req.Headers back to fasthttp, and blank alternate sk-bf- key headers.
		setExisting := false
		for k, v := range req.Headers {
			lower := strings.ToLower(k)
			if lower == "x-bf-vk" {
				req.Headers[k] = vk
				setExisting = true
				continue
			}
			if isAlternateVKHeader(lower, v) {
				req.Headers[k] = ""
			}
		}
		if !setExisting {
			req.Headers["x-bf-vk"] = vk
		}
	}
	if p.stripBearer && authHeaderKey != "" {
		// Bifrost copies set header values back to fasthttp and ignores deleted map entries.
		req.Headers[authHeaderKey] = ""
	}
	if userID := claims.StringClaim(cfg.UserClaim); userID != "" {
		ctx.SetValue(schemas.BifrostContextKeyUserID, cfg.UserIDPrefix+userID) //nolint:staticcheck // consumed by Bifrost attribution and O2 Router plugins
		if cfg.AdmitUsersWithoutVK {
			ctx.SetValue(schemas.BifrostContextKeyAdmitUngrantedUser, true)
		}
	}
	if email := claims.StringClaim(cfg.EmailClaim); email != "" {
		ctx.SetValue(schemas.BifrostContextKeyUserEmail, email) //nolint:staticcheck // consumed by Bifrost attribution and O2 Router plugins
	}
	if cfg.SensitivityClaim != "" {
		if sens := strings.TrimSpace(claims.StringClaim(cfg.SensitivityClaim)); sens != "" {
			websearchctx.SetJWTSensitivity(ctx, sens)
		}
	}
}

func (p *Plugin) budgetSubject(ctx context.Context, cfg IssuerMapping, claims oidcutil.Claims) (string, bool) {
	if cfg.SubjectClaim == "" {
		return "", true
	}
	value := claims.StringClaim(cfg.SubjectClaim)
	if !validSubjectText(value) {
		return "", false
	}
	var subject string
	if p.subjects == nil {
		subject = cfg.Subjects[value]
	} else {
		id, found, err := p.subjects.Lookup(ctx, claims.Issuer, value)
		if err != nil {
			// A store error can include the lookup value or backend credentials.
			p.log.Warn("jwtauth: budget subject store lookup failed")
			return "", false
		}
		if !found {
			return "", false
		}
		subject = id
	}
	if len(subject) > 256 || !validSubjectText(subject) {
		return "", false
	}
	return subject, true
}

func validSubjectText(s string) bool {
	return s != "" && utf8.ValidString(s) && strings.TrimSpace(s) == s && !strings.ContainsFunc(s, unicode.IsControl)
}

func isAlternateVKHeader(lowerName, value string) bool {
	switch lowerName {
	case "x-api-key", "api-key", "xi-api-key", "x-goog-api-key", "authorization":
		v := strings.TrimSpace(value)
		if len(v) >= 7 && strings.EqualFold(v[:7], "bearer ") {
			v = strings.TrimSpace(v[7:])
		}
		return len(v) >= 6 && strings.EqualFold(v[:6], "sk-bf-")
	default:
		return false
	}
}

func (p *Plugin) HTTPTransportPreHook(_ *schemas.BifrostContext, _ *schemas.HTTPRequest) (*schemas.HTTPResponse, error) {
	return nil, nil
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

func (p *Plugin) reject(code, message string) *schemas.HTTPResponse {
	p.rejectedTotal.Add(1)
	if p.metrics.requests != nil {
		p.metrics.requests.Add(context.Background(), 1, p.metrics.rejectedOpt)
	}
	if p.metrics.rejections != nil {
		opt, ok := p.metrics.reasonOpts[code]
		if !ok {
			opt = p.metrics.reasonOtherOpt
		}
		p.metrics.rejections.Add(context.Background(), 1, opt)
	}
	body, _ := json.Marshal(map[string]any{
		"error": map[string]any{
			"code":    code,
			"message": message,
			"type":    "authentication_error",
		},
	})
	return &schemas.HTTPResponse{
		StatusCode: http.StatusUnauthorized,
		Headers: map[string]string{
			"Content-Type":     "application/json",
			"WWW-Authenticate": `Bearer error="invalid_token"`,
		},
		Body: body,
	}
}

func extractBearer(headers map[string]string) (headerKey, token string) {
	for k, v := range headers {
		if !strings.EqualFold(k, "authorization") {
			continue
		}
		trimmed := strings.TrimSpace(v)
		if len(trimmed) > 7 && strings.EqualFold(trimmed[:7], "bearer ") {
			return k, strings.TrimSpace(trimmed[7:])
		}
	}
	return "", ""
}

// peekUnverifiedIssuer parses the unverified payload's iss claim solely to select
// which configured OIDC verifier (and its pinned JWKS) validates the signature.
func peekUnverifiedIssuer(compactJWT string) (string, bool) {
	first := strings.IndexByte(compactJWT, '.')
	if first <= 0 {
		return "", false
	}
	rest := compactJWT[first+1:]
	second := strings.IndexByte(rest, '.')
	if second <= 0 || strings.IndexByte(rest[second+1:], '.') >= 0 {
		return "", false
	}
	payloadB64 := rest[:second]
	raw, err := base64.RawURLEncoding.DecodeString(payloadB64)
	if err != nil {
		return "", false
	}
	var payload struct {
		Iss string `json:"iss"`
	}
	if err := json.Unmarshal(raw, &payload); err != nil {
		return "", false
	}
	return payload.Iss, true
}

func resolveVirtualKey(cfg IssuerMapping, claims oidcutil.Claims) string {
	if cfg.VKClaim != "" {
		if v := strings.TrimSpace(claims.StringClaim(cfg.VKClaim)); v != "" {
			return v
		}
	}
	if cfg.ClaimToVKClaim != "" && len(cfg.ClaimToVK) > 0 {
		for _, val := range claims.StringSliceClaim(cfg.ClaimToVKClaim) {
			if vk := strings.TrimSpace(cfg.ClaimToVK[val]); vk != "" {
				return vk
			}
		}
	}
	return strings.TrimSpace(cfg.StaticVK)
}
