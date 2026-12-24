package mcpguard

import (
	"context"
	"crypto/subtle"
	"crypto/x509"
	"encoding/json/v2"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/net/http/httpguts"

	"github.com/ahmedabdou14/o2router/internal/egress"
)

const (
	// GrantTypeTokenExchange is the RFC 8693 OAuth 2.0 Token Exchange grant type.
	GrantTypeTokenExchange = "urn:ietf:params:oauth:grant-type:token-exchange" //nolint:gosec // RFC 8693 URN constant, not a credential
	// TokenTypeAccessToken is the RFC 8693 access token type identifier.
	TokenTypeAccessToken = "urn:ietf:params:oauth:token-type:access_token" //nolint:gosec // RFC 8693 URN constant, not a credential
	// TokenTypeJWT is the RFC 8693 JWT token type identifier.
	TokenTypeJWT = "urn:ietf:params:oauth:token-type:jwt" //nolint:gosec // RFC 8693 URN constant, not a credential

	maxSTSResponseBytes   = 64 << 10
	maxAuthTokenFileBytes = 16 << 10
	maxExpiresInSeconds   = 86400
)

// RFC8693Config configures NewRFC8693Exchanger, a reference RFC 8693 OAuth 2.0
// Token Exchange client built on Go's net/http and O2 Router's hardened
// internal/egress transport.
type RFC8693Config struct {
	// TokenEndpoint is the STS token endpoint URL (https required unless AllowHTTP is true).
	TokenEndpoint string
	// AllowHTTP permits an http:// TokenEndpoint for local testing only.
	AllowHTTP bool

	// ClientID and ClientSecret authenticate to the STS using RFC 6749 Section
	// 2.3.1 HTTP Basic auth (form-encoded). Mutually exclusive with AuthTokenFile.
	ClientID     string
	ClientSecret string
	// AuthTokenFile points to a rotating bearer token file (for example a
	// Kubernetes projected service account token) used as Authorization: Bearer
	// when calling the STS. Mutually exclusive with ClientSecret.
	AuthTokenFile string

	// SubjectTokenFunc supplies the per-call subject token and its RFC 8693
	// token type URI (defaulting to TokenTypeAccessToken when tokenType is empty).
	// Required so no shared static subject token is ever exchanged across callers.
	SubjectTokenFunc func(ctx context.Context, req CallAuthRequest) (token, tokenType string, err error)
	// ActorTokenFunc optionally supplies a per-call actor token and token type URI.
	ActorTokenFunc func(ctx context.Context, req CallAuthRequest) (token, tokenType string, err error)

	// ResourceFunc optionally computes the RFC 8693 resource parameter; defaults
	// to req.TargetURL (with userinfo, query, and fragment removed) when nil.
	ResourceFunc func(ctx context.Context, req CallAuthRequest) string
	// Audience sets a static RFC 8693 audience parameter when AudienceFunc is nil.
	Audience string
	// AudienceFunc optionally computes a per-call RFC 8693 audience parameter.
	AudienceFunc func(ctx context.Context, req CallAuthRequest) string
	// Scope sets a static RFC 8693 scope parameter when ScopeFunc is nil.
	Scope string
	// ScopeFunc optionally computes a per-call RFC 8693 scope parameter.
	ScopeFunc func(ctx context.Context, req CallAuthRequest) string
	// RequestedTokenType defaults to TokenTypeAccessToken.
	RequestedTokenType string

	// HeaderName selects the outbound MCP header populated with the exchanged
	// token (defaults to "Authorization").
	HeaderName string
	// HeaderPrefix is prepended to the exchanged access_token (defaults to
	// "Bearer " when HeaderName is "Authorization" or empty; empty otherwise
	// unless explicitly set).
	HeaderPrefix string
	// NoHeaderPrefix disables the default "Bearer " prefix on Authorization.
	NoHeaderPrefix bool

	// Timeout bounds each STS request (defaults to 5s).
	Timeout time.Duration
	// CAFile and RootCAs optionally customize the default internal/egress trust pool.
	CAFile  string
	RootCAs *x509.CertPool
	// HTTPClient overrides the default hardened internal/egress client when set.
	// A shallow copy is made with redirects disabled so subject and actor tokens
	// are never forwarded across 3xx redirects.
	HTTPClient *http.Client
}

// RFC8693Exchanger performs a live per-call RFC 8693 OAuth 2.0 Token Exchange
// against an STS token endpoint without caching credentials across calls.
type RFC8693Exchanger struct {
	cfg          RFC8693Config
	endpoint     string
	headerName   string
	headerPrefix string
	reqTokenType string
	client       *http.Client
}

var _ TokenExchanger = (*RFC8693Exchanger)(nil)

// NewRFC8693Exchanger validates cfg and constructs an RFC8693Exchanger.
func NewRFC8693Exchanger(cfg RFC8693Config) (*RFC8693Exchanger, error) {
	endpoint, err := validateRFC8693Config(&cfg)
	if err != nil {
		return nil, err
	}
	headerName, headerPrefix, err := resolveRFC8693Header(cfg)
	if err != nil {
		return nil, err
	}

	reqTokenType := strings.TrimSpace(cfg.RequestedTokenType)
	if reqTokenType == "" {
		reqTokenType = TokenTypeAccessToken
	}

	client, err := buildRFC8693Client(cfg)
	if err != nil {
		return nil, err
	}

	return &RFC8693Exchanger{
		cfg:          cfg,
		endpoint:     endpoint,
		headerName:   http.CanonicalHeaderKey(headerName),
		headerPrefix: headerPrefix,
		reqTokenType: reqTokenType,
		client:       client,
	}, nil
}

func buildRFC8693Client(cfg RFC8693Config) (*http.Client, error) {
	if cfg.HTTPClient != nil {
		copied := *cfg.HTTPClient
		// Refuse redirects so 307/308 never resends subject_token or actor_token.
		copied.CheckRedirect = func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		}
		return &copied, nil
	}
	egOpts := egress.ApplyOperator(egress.Options{
		CAFile:  strings.TrimSpace(cfg.CAFile),
		RootCAs: cfg.RootCAs,
	}, cfg.Timeout)
	client, err := egress.NewClient(egOpts)
	if err != nil {
		return nil, fmt.Errorf("mcpguard: rfc8693 client: %w", err)
	}
	return client, nil
}

func validateRFC8693Config(cfg *RFC8693Config) (string, error) {
	endpoint, err := validateSTSEndpoint(cfg.TokenEndpoint, cfg.AllowHTTP)
	if err != nil {
		return "", err
	}
	if cfg.SubjectTokenFunc == nil {
		return "", errors.New("mcpguard: rfc8693 SubjectTokenFunc is required")
	}
	cfg.AuthTokenFile = strings.TrimSpace(cfg.AuthTokenFile)
	cfg.ClientID = strings.TrimSpace(cfg.ClientID)
	if cfg.ClientSecret != "" && cfg.AuthTokenFile != "" {
		return "", errors.New("mcpguard: rfc8693 ClientSecret and AuthTokenFile are mutually exclusive")
	}
	if cfg.ClientSecret != "" && cfg.ClientID == "" {
		return "", errors.New("mcpguard: rfc8693 ClientSecret requires ClientID")
	}
	if cfg.Timeout < 0 {
		return "", errors.New("mcpguard: rfc8693 Timeout must be non-negative")
	}
	if cfg.Timeout == 0 {
		cfg.Timeout = defaultExchangeTimeout
	}
	return endpoint, nil
}

func resolveRFC8693Header(cfg RFC8693Config) (name, prefix string, err error) {
	name = strings.TrimSpace(cfg.HeaderName)
	if name == "" {
		name = "Authorization"
	}
	if !httpguts.ValidHeaderFieldName(name) || isForbiddenInjectedHeader(strings.ToLower(name)) {
		return "", "", fmt.Errorf("mcpguard: rfc8693 invalid HeaderName %q", name)
	}
	prefix = cfg.HeaderPrefix
	if prefix == "" && !cfg.NoHeaderPrefix && strings.EqualFold(name, "authorization") {
		prefix = "Bearer "
	}
	if !validHeaderValue(prefix) {
		return "", "", errors.New("mcpguard: rfc8693 invalid HeaderPrefix")
	}
	return name, prefix, nil
}

func validateSTSEndpoint(raw string, allowHTTP bool) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", errors.New("mcpguard: rfc8693 TokenEndpoint is required")
	}
	u, err := url.Parse(trimmed)
	if err != nil || u.Hostname() == "" || u.Opaque != "" {
		return "", errors.New("mcpguard: rfc8693 invalid TokenEndpoint URL")
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
	case "http":
		if !allowHTTP {
			return "", errors.New("mcpguard: rfc8693 TokenEndpoint requires https (set AllowHTTP for local tests)")
		}
	default:
		return "", fmt.Errorf("mcpguard: rfc8693 unsupported TokenEndpoint scheme %q", u.Scheme)
	}
	return u.String(), nil
}

type rfc8693Response struct {
	AccessToken     string `json:"access_token"`
	IssuedTokenType string `json:"issued_token_type"`
	TokenType       string `json:"token_type"`
	ExpiresIn       int64  `json:"expires_in"`
	Error           string `json:"error"`
}

// Exchange performs a single RFC 8693 token exchange for req and returns
// per-call credentials scoped to that call. Returned errors never echo tokens
// or raw STS response bodies.
func (e *RFC8693Exchanger) Exchange(ctx context.Context, req CallAuthRequest) (CallCredentials, error) {
	reqCtx, cancel := context.WithTimeout(ctx, e.cfg.Timeout)
	defer cancel()

	subjectToken, subjectType, err := e.cfg.SubjectTokenFunc(reqCtx, req)
	if err != nil {
		return CallCredentials{}, errors.New("mcpguard: rfc8693 subject token unavailable")
	}
	subjectToken = strings.TrimSpace(subjectToken)
	if !validTokenValue(subjectToken) {
		return CallCredentials{}, errors.New("mcpguard: rfc8693 invalid subject token")
	}
	if strings.TrimSpace(subjectType) == "" {
		subjectType = TokenTypeAccessToken
	}

	form, actorToken, err := e.buildForm(reqCtx, req, subjectToken, subjectType)
	if err != nil {
		return CallCredentials{}, err
	}

	httpReq, err := http.NewRequestWithContext(reqCtx, http.MethodPost, e.endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return CallCredentials{}, errors.New("mcpguard: rfc8693 build request failed")
	}
	httpReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	httpReq.Header.Set("Accept", "application/json")
	if err := e.applyClientAuth(httpReq); err != nil {
		return CallCredentials{}, err
	}

	resp, err := e.client.Do(httpReq)
	if err != nil {
		return CallCredentials{}, errors.New("mcpguard: rfc8693 token exchange request failed")
	}
	defer func() { _ = resp.Body.Close() }()

	body, err := egress.ReadAllLimit(resp.Body, maxSTSResponseBytes)
	if err != nil {
		return CallCredentials{}, errors.New("mcpguard: rfc8693 token exchange response invalid")
	}
	return e.parseResponse(resp.StatusCode, body, subjectToken, actorToken)
}

func (e *RFC8693Exchanger) buildForm(ctx context.Context, req CallAuthRequest, subjectToken, subjectType string) (url.Values, string, error) {
	form := url.Values{
		"grant_type":           {GrantTypeTokenExchange},
		"subject_token":        {subjectToken},
		"subject_token_type":   {strings.TrimSpace(subjectType)},
		"requested_token_type": {e.reqTokenType},
	}

	actorToken, err := e.appendActorToken(ctx, req, form)
	if err != nil {
		return nil, "", err
	}

	resource := sanitizeResourceURL(req.TargetURL)
	if e.cfg.ResourceFunc != nil {
		resource = strings.TrimSpace(e.cfg.ResourceFunc(ctx, req))
	}
	if resource != "" {
		form.Set("resource", resource)
	}

	audience := e.cfg.Audience
	if e.cfg.AudienceFunc != nil {
		audience = e.cfg.AudienceFunc(ctx, req)
	}
	if a := strings.TrimSpace(audience); a != "" {
		form.Set("audience", a)
	}

	scope := e.cfg.Scope
	if e.cfg.ScopeFunc != nil {
		scope = e.cfg.ScopeFunc(ctx, req)
	}
	if s := strings.TrimSpace(scope); s != "" {
		form.Set("scope", s)
	}

	if e.cfg.ClientID != "" && e.cfg.ClientSecret == "" {
		form.Set("client_id", e.cfg.ClientID)
	}
	return form, actorToken, nil
}

func (e *RFC8693Exchanger) appendActorToken(ctx context.Context, req CallAuthRequest, form url.Values) (string, error) {
	if e.cfg.ActorTokenFunc == nil {
		return "", nil
	}
	actorToken, actorType, err := e.cfg.ActorTokenFunc(ctx, req)
	if err != nil {
		return "", errors.New("mcpguard: rfc8693 actor token unavailable")
	}
	actorToken = strings.TrimSpace(actorToken)
	if actorToken == "" {
		return "", nil
	}
	if !validTokenValue(actorToken) {
		return "", errors.New("mcpguard: rfc8693 invalid actor token")
	}
	if strings.TrimSpace(actorType) == "" {
		actorType = TokenTypeAccessToken
	}
	form.Set("actor_token", actorToken)
	form.Set("actor_token_type", strings.TrimSpace(actorType))
	return actorToken, nil
}

func (e *RFC8693Exchanger) applyClientAuth(httpReq *http.Request) error {
	if e.cfg.ClientSecret != "" {
		// RFC 6749 Section 2.3.1 requires application/x-www-form-urlencoded encoding
		// of client_id and client_secret before HTTP Basic base64 encoding.
		httpReq.SetBasicAuth(url.QueryEscape(e.cfg.ClientID), url.QueryEscape(e.cfg.ClientSecret))
		return nil
	}
	if e.cfg.AuthTokenFile == "" {
		return nil
	}
	f, err := os.Open(filepath.Clean(e.cfg.AuthTokenFile))
	if err != nil {
		return errors.New("mcpguard: rfc8693 auth token file unavailable")
	}
	defer func() { _ = f.Close() }()
	raw, err := egress.ReadAllLimit(f, maxAuthTokenFileBytes)
	if err != nil {
		return errors.New("mcpguard: rfc8693 auth token file invalid")
	}
	tok := strings.TrimSpace(string(raw))
	if !validTokenValue(tok) {
		return errors.New("mcpguard: rfc8693 auth token file contains invalid token")
	}
	httpReq.Header.Set("Authorization", "Bearer "+tok)
	return nil
}

func (e *RFC8693Exchanger) parseResponse(status int, body []byte, subjectToken, actorToken string) (CallCredentials, error) {
	var parsed rfc8693Response
	decErr := json.Unmarshal(body, &parsed)

	if status != http.StatusOK {
		if decErr == nil && isSafeOAuthErrorCode(parsed.Error) {
			return CallCredentials{}, fmt.Errorf("mcpguard: rfc8693 sts rejected exchange: status=%d error=%s", status, parsed.Error)
		}
		return CallCredentials{}, fmt.Errorf("mcpguard: rfc8693 sts rejected exchange: status=%d", status)
	}
	if decErr != nil {
		return CallCredentials{}, errors.New("mcpguard: rfc8693 invalid sts response JSON")
	}

	accessToken := strings.TrimSpace(parsed.AccessToken)
	if !validTokenValue(accessToken) {
		return CallCredentials{}, errors.New("mcpguard: rfc8693 sts returned missing or invalid access_token")
	}
	if err := e.validateTokenTypes(parsed); err != nil {
		return CallCredentials{}, err
	}
	if subtle.ConstantTimeCompare([]byte(accessToken), []byte(subjectToken)) == 1 || strings.Contains(accessToken, subjectToken) {
		return CallCredentials{}, errors.New("mcpguard: rfc8693 sts echoed subject token")
	}
	if actorToken != "" && (subtle.ConstantTimeCompare([]byte(accessToken), []byte(actorToken)) == 1 || strings.Contains(accessToken, actorToken)) {
		return CallCredentials{}, errors.New("mcpguard: rfc8693 sts echoed actor token")
	}

	headerVal := e.headerPrefix + accessToken
	if !validHeaderValue(headerVal) {
		return CallCredentials{}, errors.New("mcpguard: rfc8693 exchanged header value is invalid")
	}

	var ttl time.Duration
	if parsed.ExpiresIn > 0 {
		secs := min(parsed.ExpiresIn, maxExpiresInSeconds)
		ttl = time.Duration(secs) * time.Second
	}
	return CallCredentials{
		Headers: map[string]string{e.headerName: headerVal},
		TTL:     ttl,
	}, nil
}

// validateTokenTypes enforces RFC 8693 Section 2.2.1 required response fields
// (issued_token_type and token_type) and ensures a non-Bearer token_type (such
// as DPoP or N_A) is never sent with a Bearer Authorization prefix.
func (e *RFC8693Exchanger) validateTokenTypes(parsed rfc8693Response) error {
	issuedType := strings.TrimSpace(parsed.IssuedTokenType)
	if !validTokenValue(issuedType) {
		return errors.New("mcpguard: rfc8693 sts returned missing or invalid issued_token_type")
	}
	tokenType := strings.TrimSpace(parsed.TokenType)
	if !validTokenValue(tokenType) {
		return errors.New("mcpguard: rfc8693 sts returned missing or invalid token_type")
	}
	if strings.EqualFold(e.headerName, "authorization") && strings.EqualFold(strings.TrimSpace(e.headerPrefix), "bearer") {
		if !strings.EqualFold(tokenType, "bearer") {
			return errors.New("mcpguard: rfc8693 sts returned non-bearer token_type for Bearer Authorization header")
		}
	}
	return nil
}

func validTokenValue(s string) bool {
	if s == "" {
		return false
	}
	for i := range len(s) {
		c := s[i]
		// Printable non-whitespace ASCII only (RFC 6750 b64token / visible ASCII).
		if c <= 0x20 || c >= 0x7f {
			return false
		}
	}
	return true
}

func isSafeOAuthErrorCode(code string) bool {
	if code == "" || len(code) > 64 {
		return false
	}
	for i := range len(code) {
		c := code[i]
		isLower := c >= 'a' && c <= 'z'
		isDigit := c >= '0' && c <= '9'
		if !isLower && !isDigit && c != '_' && c != '-' {
			return false
		}
	}
	return true
}
