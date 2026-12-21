// Package oidcutil provides a shared OIDC discovery and ID/access token verifier
// backed by coreos/go-oidc. Both dashboard/auth and plugins/jwtauth use it so JWT and JWKS
// verification lives in one audited place.
//
// Signing keys live in a managed JWKS store rather than go-oidc's remote key
// set: every successful fetch replaces the key set so rotated out keys stop
// verifying, a failed fetch keeps the last known good keys, and unknown kid
// reloads are rate limited so random kid values cannot hammer the IdP.
package oidcutil

import (
	"context"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/go-jose/go-jose/v4"

	"github.com/ahmedabdou14/o2router/internal/egress"
)

const (
	// DefaultJWKSRefreshInterval applies when IssuerConfig.JWKSRefreshInterval is zero.
	DefaultJWKSRefreshInterval = 15 * time.Minute
	// DefaultUnknownKIDCooldown applies when IssuerConfig.UnknownKIDCooldown is zero.
	DefaultUnknownKIDCooldown = 30 * time.Second

	refreshTimeout = 30 * time.Second
)

// ErrTokenLifetime reports a token rejected by IssuerConfig.MaxTokenLifetime.
var ErrTokenLifetime = errors.New("oidcutil: token lifetime missing or above the allowed maximum")

// ErrInvalidClaimEncoding reports a claim set that cannot be decoded strictly.
var ErrInvalidClaimEncoding = errors.New("oidcutil: invalid claim encoding")

// IssuerConfig configures one OIDC/JWKS token issuer.
type IssuerConfig struct {
	Issuer          string   `json:"issuer" yaml:"issuer"`
	ClientID        string   `json:"client_id,omitempty" yaml:"client_id,omitempty"`
	Audience        string   `json:"audience,omitempty" yaml:"audience,omitempty"`
	SkipClientCheck bool     `json:"skip_client_check,omitempty" yaml:"skip_client_check,omitempty"`
	SkipExpiryCheck bool     `json:"skip_expiry_check,omitempty" yaml:"skip_expiry_check,omitempty"`
	AllowedAlgs     []string `json:"allowed_algs,omitempty" yaml:"allowed_algs,omitempty"`

	JWKSRefreshInterval time.Duration `json:"jwks_refresh_interval,omitempty" yaml:"jwks_refresh_interval,omitempty"`
	UnknownKIDCooldown  time.Duration `json:"unknown_kid_cooldown,omitempty" yaml:"unknown_kid_cooldown,omitempty"`
	// StaticJWKSPath verifies against a local JWKS file with no discovery or refresh.
	StaticJWKSPath string `json:"static_jwks_path,omitempty" yaml:"static_jwks_path,omitempty"`
	// JWKSCachePath persists the last known good JWKS and discovery metadata so
	// verification survives an IdP outage across restarts.
	JWKSCachePath string `json:"jwks_cache_path,omitempty" yaml:"jwks_cache_path,omitempty"`
	// MaxTokenLifetime, when positive, requires iat and exp with exp-iat at most this value.
	MaxTokenLifetime time.Duration `json:"max_token_lifetime,omitempty" yaml:"max_token_lifetime,omitempty"`
}

// Claims holds verified JWT claims.
type Claims struct {
	Issuer        string
	Subject       string
	Email         string
	EmailVerified bool
	IssuedAt      time.Time
	Expiry        time.Time
	Raw           map[string]any
}

// Option customizes a Verifier.
type Option func(*Verifier)

// WithLogger sets the logger for background JWKS refresh and cache failures.
func WithLogger(log *slog.Logger) Option {
	return func(v *Verifier) {
		if log != nil {
			v.log = log
		}
	}
}

// WithJWKSURL verifies against this JWKS endpoint and skips OIDC discovery, for
// issuers such as Cloudflare Access that publish keys but no discovery document.
func WithJWKSURL(url string) Option {
	return func(v *Verifier) { v.jwksURL = url }
}

// metadata is the subset of OIDC discovery the verifier needs and caches.
type metadata struct {
	JWKSURI            string   `json:"jwks_uri"`
	EndSessionEndpoint string   `json:"end_session_endpoint,omitempty"`
	Algorithms         []string `json:"id_token_signing_alg_values_supported,omitempty"`
}

// Verifier verifies signed JWTs against an issuer's JWKS. Call Close to stop
// its background JWKS refresh.
type Verifier struct {
	cfg     IssuerConfig
	client  *http.Client
	log     *slog.Logger
	jwksURL string

	mu       sync.Mutex
	provider *oidc.Provider
	meta     metadata
	verifier *oidc.IDTokenVerifier
	closed   bool
	stop     context.CancelFunc // stops the refresh loop; nil if never started
	done     chan struct{}      // closed when the refresh loop exits
}

// NewVerifier creates a verifier. With a remote JWKS, discovery runs on the
// first call so startup does not fail transiently if the IdP is warming up.
// Unless SkipClientCheck is explicitly set, either Audience or ClientID is required.
func NewVerifier(cfg IssuerConfig, client *http.Client, opts ...Option) (*Verifier, error) {
	if err := validate(cfg); err != nil {
		return nil, err
	}
	if cfg.JWKSRefreshInterval == 0 {
		cfg.JWKSRefreshInterval = DefaultJWKSRefreshInterval
	}
	if cfg.UnknownKIDCooldown == 0 {
		cfg.UnknownKIDCooldown = DefaultUnknownKIDCooldown
	}
	if client == nil {
		var err error
		client, err = egress.NewClient(egress.ApplyOperator(egress.Options{}, 10*time.Second))
		if err != nil {
			return nil, err
		}
	}
	v := &Verifier{cfg: cfg, client: client, log: slog.Default()}
	for _, opt := range opts {
		opt(v)
	}
	if v.jwksURL != "" {
		if err := checkURL("jwks_url", v.jwksURL); err != nil {
			return nil, err
		}
	}
	if cfg.StaticJWKSPath != "" {
		set, err := readJWKSFile(cfg.StaticJWKSPath)
		if err != nil {
			return nil, fmt.Errorf("oidcutil: load static_jwks_path: %w", err)
		}
		ks := newKeySet("", client, cfg.UnknownKIDCooldown)
		ks.set(set.Keys)
		v.verifier = oidc.NewVerifier(cfg.Issuer, ks, v.oidcConfig(nil))
	}
	return v, nil
}

func validate(cfg IssuerConfig) error {
	if strings.TrimSpace(cfg.Issuer) == "" {
		return errors.New("oidcutil: issuer is required")
	}
	if strings.TrimSpace(cfg.Audience) == "" && strings.TrimSpace(cfg.ClientID) == "" && !cfg.SkipClientCheck {
		return errors.New("oidcutil: audience or client_id is required unless skip_client_check is true")
	}
	if err := checkURL("issuer", cfg.Issuer); err != nil {
		return err
	}
	if cfg.StaticJWKSPath != "" && cfg.JWKSCachePath != "" {
		return errors.New("oidcutil: static_jwks_path and jwks_cache_path are mutually exclusive")
	}
	if cfg.JWKSRefreshInterval < 0 || cfg.UnknownKIDCooldown < 0 || cfg.MaxTokenLifetime < 0 {
		return errors.New("oidcutil: durations must not be negative")
	}
	return nil
}

// Close stops background JWKS refresh and waits for it to exit. Verification
// keeps working with the current keys. Close is idempotent.
func (v *Verifier) Close() error {
	v.mu.Lock()
	v.closed = true
	stop, done := v.stop, v.done
	v.mu.Unlock()
	if stop != nil {
		stop()
		<-done
	}
	return nil
}

// Provider returns the discovered OIDC provider, initializing it once.
func (v *Verifier) Provider(ctx context.Context) (*oidc.Provider, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.discoverLocked(ctx)
}

func (v *Verifier) discoverLocked(ctx context.Context) (*oidc.Provider, error) {
	if v.provider != nil {
		return v.provider, nil
	}
	p, err := oidc.NewProvider(oidc.ClientContext(ctx, v.client), v.cfg.Issuer)
	if err != nil {
		return nil, fmt.Errorf("oidcutil: discover %s: %w", v.cfg.Issuer, err)
	}
	var meta metadata
	if err := p.Claims(&meta); err != nil {
		return nil, fmt.Errorf("oidcutil: decode discovery %s: %w", v.cfg.Issuer, err)
	}
	if err := checkURL("jwks_uri", meta.JWKSURI); err != nil {
		return nil, err
	}
	v.provider = p
	v.meta = meta
	return p, nil
}

// EndSessionEndpoint returns the IdP's discovered end_session_endpoint, or ""
// when it advertises none. It falls back to the JWKS cache while the IdP is down.
func (v *Verifier) EndSessionEndpoint(ctx context.Context) (string, error) {
	v.mu.Lock()
	_, err := v.discoverLocked(ctx)
	meta := v.meta
	v.mu.Unlock()
	if err != nil && meta.JWKSURI == "" {
		return "", err
	}
	if meta.EndSessionEndpoint == "" {
		return "", nil
	}
	if err := checkURL("end_session_endpoint", meta.EndSessionEndpoint); err != nil {
		return "", err
	}
	return meta.EndSessionEndpoint, nil
}

// Verify validates a raw compact JWT and returns its parsed claims.
func (v *Verifier) Verify(ctx context.Context, rawToken string) (Claims, error) {
	return v.verify(ctx, rawToken, false)
}

// VerifyStrictClaims decodes the verified claim bytes without replacing invalid
// Unicode or accepting duplicate claim names.
func (v *Verifier) VerifyStrictClaims(ctx context.Context, rawToken string) (Claims, error) {
	return v.verify(ctx, rawToken, true)
}

func (v *Verifier) verify(ctx context.Context, rawToken string, strict bool) (Claims, error) {
	ver, err := v.idTokenVerifier(ctx)
	if err != nil {
		return Claims{}, err
	}
	tok, err := ver.Verify(ctx, rawToken)
	if err != nil {
		return Claims{}, fmt.Errorf("oidcutil: verify token: %w", err)
	}
	if err := v.checkLifetime(tok.IssuedAt, tok.Expiry); err != nil {
		return Claims{}, err
	}
	var raw map[string]any
	if strict {
		var payload json.RawMessage
		if err := tok.Claims(&payload); err != nil {
			return Claims{}, ErrInvalidClaimEncoding
		}
		raw, err = decodeStrictClaims(payload)
		if err != nil {
			return Claims{}, err
		}
	} else if err := tok.Claims(&raw); err != nil {
		return Claims{}, fmt.Errorf("oidcutil: decode claims: %w", err)
	}
	email, _ := raw["email"].(string)
	emailVerified, _ := raw["email_verified"].(bool)
	return Claims{
		Issuer:        tok.Issuer,
		Subject:       tok.Subject,
		Email:         email,
		EmailVerified: emailVerified,
		IssuedAt:      tok.IssuedAt,
		Expiry:        tok.Expiry,
		Raw:           raw,
	}, nil
}

func decodeStrictClaims(payload []byte) (map[string]any, error) {
	var raw map[string]any
	if err := jsonv2.Unmarshal(payload, &raw); err != nil || raw == nil {
		return nil, ErrInvalidClaimEncoding
	}
	return raw, nil
}

func (v *Verifier) checkLifetime(iat, exp time.Time) error {
	limit := v.cfg.MaxTokenLifetime
	if limit <= 0 {
		return nil
	}
	if iat.IsZero() || exp.IsZero() || !exp.After(iat) || exp.Sub(iat) > limit {
		return ErrTokenLifetime
	}
	return nil
}

// idTokenVerifier returns the go-oidc verifier, loading remote keys on first
// use: from the IdP when reachable, else from the JWKS cache.
func (v *Verifier) idTokenVerifier(ctx context.Context) (*oidc.IDTokenVerifier, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.verifier != nil {
		return v.verifier, nil
	}
	var err error
	if v.jwksURL != "" {
		v.meta = metadata{JWKSURI: v.jwksURL}
	} else {
		_, err = v.discoverLocked(ctx)
	}
	if err == nil {
		meta := v.meta
		ks := v.remoteKeySet(meta)
		if err = ks.refresh(ctx); err == nil {
			v.installLocked(ks, meta)
			return v.verifier, nil
		}
	}
	if v.cfg.JWKSCachePath == "" {
		return nil, err
	}
	c, cerr := readCache(v.cfg.JWKSCachePath, v.cfg.Issuer)
	if cerr != nil {
		return nil, errors.Join(err, fmt.Errorf("oidcutil: load jwks_cache_path: %w", cerr))
	}
	v.log.Warn("oidcutil: IdP unavailable, using cached JWKS", "issuer", v.cfg.Issuer, "error", err)
	if v.meta.JWKSURI == "" {
		v.meta = c.Metadata
	}
	ks := v.remoteKeySet(v.meta)
	ks.set(c.JWKS.Keys)
	v.installLocked(ks, v.meta)
	return v.verifier, nil
}

func (v *Verifier) remoteKeySet(meta metadata) *keySet {
	ks := newKeySet(meta.JWKSURI, v.client, v.cfg.UnknownKIDCooldown)
	if path := v.cfg.JWKSCachePath; path != "" {
		ks.saved = func(set jose.JSONWebKeySet) {
			if err := writeCache(path, cacheFile{Issuer: v.cfg.Issuer, Metadata: meta, JWKS: set}); err != nil {
				v.log.Warn("oidcutil: persist JWKS cache failed", "issuer", v.cfg.Issuer, "error", err)
			}
		}
	}
	return ks
}

func (v *Verifier) installLocked(ks *keySet, meta metadata) {
	v.verifier = oidc.NewVerifier(v.cfg.Issuer, ks, v.oidcConfig(meta.Algorithms))
	if v.closed {
		return
	}
	var loopCtx context.Context
	loopCtx, v.stop = context.WithCancel(context.Background())
	v.done = make(chan struct{})
	go v.refreshLoop(loopCtx, ks, v.done)
}

func (v *Verifier) refreshLoop(loopCtx context.Context, ks *keySet, done chan<- struct{}) {
	defer close(done)
	t := time.NewTicker(v.cfg.JWKSRefreshInterval)
	defer t.Stop()
	for {
		select {
		case <-loopCtx.Done():
			return
		case <-t.C:
		}
		// select picks at random when Close and a tick race; never start a
		// fetch once Close has begun.
		if loopCtx.Err() != nil {
			return
		}
		ctx, cancel := context.WithTimeout(loopCtx, refreshTimeout)
		err := ks.refresh(ctx)
		cancel()
		if err != nil && loopCtx.Err() == nil {
			v.log.Warn("oidcutil: JWKS refresh failed, keeping last known good keys", "issuer", v.cfg.Issuer, "error", err)
		}
	}
}

func (v *Verifier) oidcConfig(discovered []string) *oidc.Config {
	aud := strings.TrimSpace(v.cfg.Audience)
	if aud == "" {
		aud = strings.TrimSpace(v.cfg.ClientID)
	}
	algs := v.cfg.AllowedAlgs
	if len(algs) == 0 {
		for _, a := range discovered {
			if slices.Contains(signingAlgs, jose.SignatureAlgorithm(a)) {
				algs = append(algs, a)
			}
		}
	}
	return &oidc.Config{
		ClientID:             aud,
		SkipClientIDCheck:    v.cfg.SkipClientCheck,
		SkipExpiryCheck:      v.cfg.SkipExpiryCheck,
		SupportedSigningAlgs: algs,
	}
}

func checkURL(field, raw string) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return fmt.Errorf("oidcutil: %s %q is not an absolute URL", field, raw)
	}
	if s := strings.ToLower(u.Scheme); s != "https" && s != "http" {
		return fmt.Errorf("oidcutil: %s %q must use http or https", field, raw)
	}
	return nil
}

// StringClaim extracts a top-level or dot-separated nested string claim.
func (c Claims) StringClaim(path string) string {
	val, ok := lookupClaim(c.Raw, path)
	if !ok {
		return ""
	}
	s, _ := val.(string)
	return s
}

// StringSliceClaim extracts a string or []string claim (e.g., groups or roles).
func (c Claims) StringSliceClaim(path string) []string {
	val, ok := lookupClaim(c.Raw, path)
	if !ok || val == nil {
		return nil
	}
	switch v := val.(type) {
	case string:
		if v == "" {
			return nil
		}
		return []string{v}
	case []any:
		out := make([]string, 0, len(v))
		for _, item := range v {
			if s, ok := item.(string); ok && s != "" {
				out = append(out, s)
			}
		}
		return out
	case []string:
		return v
	default:
		return nil
	}
}

func lookupClaim(raw map[string]any, path string) (any, bool) {
	if raw == nil || path == "" {
		return nil, false
	}
	if v, ok := raw[path]; ok {
		return v, true
	}
	parts := strings.Split(path, ".")
	var cur any = raw
	for _, p := range parts {
		m, ok := cur.(map[string]any)
		if !ok {
			return nil, false
		}
		cur, ok = m[p]
		if !ok {
			return nil, false
		}
	}
	return cur, true
}
