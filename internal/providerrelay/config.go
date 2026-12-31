// Package providerrelay implements an opt-in loopback send-boundary relay for
// upstream LLM provider HTTP traffic.
//
// It enforces per-attempt capability token authentication (with a per-provider
// process token for internal Bifrost calls that skip the plugin pipeline),
// per-request duplicate POST suppression on fresh single-use HTTP/1.1 sockets,
// optional pre-send body SHA-256 verification, hardened SSRF and redirect
// controls via internal/egress, origin-pinned send-boundary credential
// injection, and incremental SSE streaming with cancellation propagation.
package providerrelay

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/textproto"
	"strings"
	"time"

	"github.com/ahmedabdou14/o2router/internal/egress"
)

const (
	// HeaderToken carries the per-attempt capability token from Bifrost's
	// provider client to the loopback relay. The -Token suffix ensures Bifrost
	// redacts it in trace spans.
	HeaderToken = "X-O2Router-Relay-Token" //nolint:gosec // Header name constant, not a credential value.

	// HeaderProviderToken carries a per-provider process-scoped token in
	// NetworkConfig.ExtraHeaders so Bifrost internal calls that skip the plugin
	// pipeline (boot model discovery, sweepers, semantic embeddings, routing
	// classification) still authenticate to the loopback relay. The -Token
	// suffix ensures Bifrost redacts it in trace spans.
	HeaderProviderToken = "X-O2Router-Relay-Provider-Token" //nolint:gosec // Header name constant, not a credential value.

	// HeaderPrefix is stripped on incoming public requests and before
	// forwarding requests upstream so callers cannot smuggle relay headers.
	HeaderPrefix = "X-O2Router-Relay-"

	defaultAttemptTTL            = 10 * time.Minute
	defaultMaxActiveAttempts     = 8192
	defaultMaxBodyBytes          = 32 << 20 // 32 MiB
	maxDedupBodyBytes            = 4 << 20  // 4 MiB
	maxCABundleBytes             = 1 << 20  // 1 MiB
	maxSeenSendsPerAttempt       = 256
	defaultDialTimeout           = 30 * time.Second
	defaultResponseHeaderTimeout = 300 * time.Second
	defaultShutdownTimeout       = 5 * time.Second
	maxAllowedRedirects          = 5
	streamCopyChunkSize          = 32 * 1024
	routePrefix                  = "/r/"
	overrideRoutePrefix          = "/o/"
)

var (
	// ErrClosed is returned when attempting to register or begin an attempt on a closed relay.
	ErrClosed = errors.New("providerrelay: relay is closed")
	// ErrTooManyAttempts is returned when active in-flight attempts hit MaxActiveAttempts.
	ErrTooManyAttempts = errors.New("providerrelay: active attempt limit reached")
	// ErrInvalidDigest is returned when an expected body SHA-256 hex digest is malformed.
	ErrInvalidDigest = errors.New("providerrelay: expected body sha256 must be 64 hex characters")
	// ErrInvalidOptions is returned when other AttemptOptions are malformed.
	ErrInvalidOptions = errors.New("providerrelay: invalid attempt options")
	// ErrDuplicateDial is returned if net/http attempts more than one upstream dial per hop.
	ErrDuplicateDial = errors.New("providerrelay: duplicate upstream dial blocked")
	// ErrRedirectBlocked is returned when an upstream redirect is disallowed by policy.
	ErrRedirectBlocked = errors.New("providerrelay: upstream redirect blocked")

	errCredentialOrigin = errors.New("providerrelay: provider credential cannot be sent to another origin")
	errNoURL            = errors.New("providerrelay: request has no URL")
)

// Config configures a loopback provider send-boundary Relay.
type Config struct {
	AllowHTTP             bool
	AllowPrivate          bool
	AllowedHosts          []string
	AllowCIDRs            []string
	DenyCIDRs             []string
	MaxRedirects          int
	MaxBodyBytes          int64
	MaxResponseBytes      int64 // 0 means unlimited.
	RequireAttempt        bool  // Refuse the per-provider process token.
	AttemptTTL            time.Duration
	MaxActiveAttempts     int
	DialTimeout           time.Duration
	ResponseHeaderTimeout time.Duration
	Egress                egress.Options
	Logger                *slog.Logger
	Now                   func() time.Time
}

// CredentialConfig configures optional provider credential injection at the
// validated send boundary.
type CredentialConfig struct {
	Header       string
	Prefix       string
	Value        string
	StripHeaders []string
}

// ProviderOptions carries optional per-provider transport and dispatch settings.
type ProviderOptions struct {
	CACertPEM                 string
	ResponseHeaderTimeout     time.Duration
	DisableDuplicatePOSTCheck bool
	// AllowPrivate admits private addresses for this provider's registered URLs,
	// not for a redirect to another origin. DenyCIDRs, link-local and metadata
	// addresses stay blocked.
	AllowPrivate bool
}

// ProviderRegistration is returned by SetProvider with the loopback base URL
// and the per-provider process token for internal Bifrost calls.
type ProviderRegistration struct {
	RouteURL      string
	ProviderToken string
}

// AttemptOptions carries optional per-attempt invariants enforced by the relay.
type AttemptOptions struct {
	// ExpectedBodySHA256, when non-empty, requires non-idempotent outgoing HTTP
	// request bodies (POST, PUT, PATCH, DELETE) to match this 64-character hex
	// SHA-256 digest before any upstream dial occurs. Intended for single-send
	// requests rather than multi-step operations or payload-mutating retries.
	ExpectedBodySHA256 string

	// MaxResponseBytes tightens Config.MaxResponseBytes and can never raise it.
	// 0 inherits it.
	MaxResponseBytes int64

	// UpstreamURL replaces the provider's URL, path and query included. A
	// configured provider credential still only goes to the provider's origin.
	UpstreamURL string
	// AllowPrivate admits private addresses on every redirect hop. DenyCIDRs,
	// link-local and metadata addresses stay blocked.
	AllowPrivate bool
	// AllowHTTP admits plain HTTP to an UpstreamURL that resolves only to
	// private addresses. AllowPrivate must still admit those.
	AllowHTTP bool

	// WrapTransport decorates the transport of each redirect hop, after its
	// egress checks. The request it sees is final and may carry the provider
	// credential. Check its URL before adding a secret: a redirect can leave the
	// first origin. To refuse the send, return a response or an error without
	// calling the wrapped transport. A second call on one hop fails with
	// ErrDuplicateDial.
	WrapTransport func(http.RoundTripper) http.RoundTripper
}

// Status is a secret-free snapshot exposed on /api/o2router/status.
type Status struct {
	Enabled           bool     `json:"enabled"`
	Active            bool     `json:"active"`
	Providers         []string `json:"providers"`
	SkippedProviders  []string `json:"skipped_providers,omitempty"`
	ActiveAttempts    int      `json:"active_attempts"`
	RequestsSent      int64    `json:"requests_sent"`
	DuplicatesBlocked int64    `json:"duplicates_blocked"`
	SSRFBlocked       int64    `json:"ssrf_blocked"`
	RedirectsBlocked  int64    `json:"redirects_blocked"`
	DigestMismatches  int64    `json:"digest_mismatches"`
	AuthRejected      int64    `json:"auth_rejected"`
	ResponsesTooLarge uint64   `json:"responses_too_large"`
}

// ValidateConfig checks cfg and returns a normalized copy with defaults applied.
func ValidateConfig(cfg Config) (Config, error) {
	if strings.TrimSpace(cfg.Egress.ProxyURL) != "" {
		return Config{}, errors.New("providerrelay: egress.proxy_url is not supported with provider_relay because forward proxies bypass send-boundary DNS pinning")
	}
	if err := egress.CheckTenantCIDRs(cfg.AllowCIDRs); err != nil {
		return Config{}, fmt.Errorf("providerrelay: allow_cidrs: %w", err)
	}
	if err := validateLimitsConfig(&cfg); err != nil {
		return Config{}, err
	}
	if err := validateTimeoutConfig(&cfg); err != nil {
		return Config{}, err
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.New(slog.DiscardHandler)
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	// Validate egress policy options upfront so bad CIDRs or hosts fail fast.
	if _, err := egress.NewPolicy(buildEgressOptions(cfg, nil)); err != nil {
		return Config{}, fmt.Errorf("providerrelay: %w", err)
	}
	return cfg, nil
}

func validateLimitsConfig(cfg *Config) error {
	if cfg.MaxRedirects < 0 || cfg.MaxRedirects > maxAllowedRedirects {
		return fmt.Errorf("providerrelay: max_redirects must be between 0 and %d", maxAllowedRedirects)
	}
	if cfg.MaxBodyBytes < 0 {
		return errors.New("providerrelay: max_body_bytes must not be negative")
	}
	if cfg.MaxBodyBytes == 0 {
		cfg.MaxBodyBytes = defaultMaxBodyBytes
	}
	if cfg.MaxResponseBytes < 0 {
		return errors.New("providerrelay: max_response_bytes must not be negative")
	}
	if cfg.MaxActiveAttempts < 0 {
		return errors.New("providerrelay: max_active_attempts must not be negative")
	}
	if cfg.MaxActiveAttempts == 0 {
		cfg.MaxActiveAttempts = defaultMaxActiveAttempts
	}
	return nil
}

func validateTimeoutConfig(cfg *Config) error {
	if cfg.AttemptTTL < 0 {
		return errors.New("providerrelay: attempt_ttl must not be negative")
	}
	if cfg.AttemptTTL == 0 {
		cfg.AttemptTTL = defaultAttemptTTL
	}
	if cfg.DialTimeout < 0 {
		return errors.New("providerrelay: dial_timeout must not be negative")
	}
	if cfg.DialTimeout == 0 {
		cfg.DialTimeout = defaultDialTimeout
	}
	if cfg.ResponseHeaderTimeout < 0 {
		return errors.New("providerrelay: response_header_timeout must not be negative")
	}
	if cfg.ResponseHeaderTimeout == 0 {
		cfg.ResponseHeaderTimeout = defaultResponseHeaderTimeout
	}
	return nil
}

// ValidateCredential validates and normalizes a CredentialConfig.
func ValidateCredential(c *CredentialConfig) (*CredentialConfig, error) {
	if c == nil {
		return nil, nil
	}
	out := &CredentialConfig{
		Header:       strings.TrimSpace(c.Header),
		Prefix:       c.Prefix,
		Value:        c.Value,
		StripHeaders: make([]string, 0, len(c.StripHeaders)),
	}
	if out.Value == "" {
		return nil, errors.New("providerrelay: credential value must not be empty")
	}
	if out.Header == "" {
		out.Header = "Authorization"
		if out.Prefix == "" {
			out.Prefix = "Bearer "
		}
	}
	if !validHeaderName(out.Header) {
		return nil, fmt.Errorf("providerrelay: invalid credential header name %q", out.Header)
	}
	if hasHeaderControlChars(out.Prefix) || hasHeaderControlChars(out.Value) {
		return nil, errors.New("providerrelay: credential contains control characters")
	}
	out.Header = textproto.CanonicalMIMEHeaderKey(out.Header)
	if hasRelayHeaderPrefix(out.Header) {
		return nil, fmt.Errorf("providerrelay: credential header %q uses reserved relay prefix", out.Header)
	}
	for _, h := range c.StripHeaders {
		trimmed := strings.TrimSpace(h)
		if trimmed == "" {
			continue
		}
		if !validHeaderName(trimmed) {
			return nil, fmt.Errorf("providerrelay: invalid strip_headers entry %q", h)
		}
		out.StripHeaders = append(out.StripHeaders, textproto.CanonicalMIMEHeaderKey(trimmed))
	}
	return out, nil
}

func buildEgressOptions(cfg Config, resolver egress.Resolver) egress.Options {
	opts := cfg.Egress
	opts.AllowPrivate = cfg.AllowPrivate
	if len(cfg.AllowedHosts) > 0 {
		opts.AllowedHosts = make([]string, len(cfg.AllowedHosts))
		for i, h := range cfg.AllowedHosts {
			opts.AllowedHosts[i] = normalizeAllowedHostPattern(h)
		}
	}
	opts.AllowCIDRs = append([]string(nil), cfg.AllowCIDRs...)
	opts.DenyCIDRs = append([]string(nil), cfg.DenyCIDRs...)
	opts.DialTimeout = cfg.DialTimeout
	opts.ResponseHeaderTimeout = cfg.ResponseHeaderTimeout
	opts.MaxRedirects = 0
	if resolver != nil {
		opts.Resolver = resolver
	}
	return opts
}

func normalizeAllowedHostPattern(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if rest, ok := strings.CutPrefix(trimmed, "*."); ok {
		return "*." + canonicalLookupHost(rest)
	}
	return canonicalLookupHost(trimmed)
}

func parseExpectedDigest(raw string) ([sha256.Size]byte, bool, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return [sha256.Size]byte{}, false, nil
	}
	if len(trimmed) != sha256.Size*2 {
		return [sha256.Size]byte{}, false, ErrInvalidDigest
	}
	decoded, err := hex.DecodeString(trimmed)
	if err != nil || len(decoded) != sha256.Size {
		return [sha256.Size]byte{}, false, ErrInvalidDigest
	}
	var out [sha256.Size]byte
	copy(out[:], decoded)
	return out, true, nil
}

func validHeaderName(name string) bool {
	if name == "" {
		return false
	}
	for i := range len(name) {
		c := name[i]
		isToken := (c >= 'A' && c <= 'Z') ||
			(c >= 'a' && c <= 'z') ||
			(c >= '0' && c <= '9') ||
			c == '-' || c == '_' || c == '.'
		if !isToken {
			return false
		}
	}
	return true
}

func hasHeaderControlChars(s string) bool {
	for i := range len(s) {
		c := s[i]
		if c == '\r' || c == '\n' || c == 0 || c == 0x7f || (c < 0x20 && c != '\t') {
			return true
		}
	}
	return false
}

// HasRelayHeaderPrefix reports whether name starts with X-O2Router-Relay-
// (case-insensitively).
func HasRelayHeaderPrefix(name string) bool {
	return hasRelayHeaderPrefix(name)
}

func hasRelayHeaderPrefix(name string) bool {
	return len(name) >= len(HeaderPrefix) && strings.EqualFold(name[:len(HeaderPrefix)], HeaderPrefix)
}

func isRedirectStatus(code int) bool {
	switch code {
	case http.StatusMovedPermanently,
		http.StatusFound,
		http.StatusSeeOther,
		http.StatusTemporaryRedirect,
		http.StatusPermanentRedirect:
		return true
	default:
		return false
	}
}

func isIdempotentMethod(method string) bool {
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return true
	default:
		return false
	}
}
