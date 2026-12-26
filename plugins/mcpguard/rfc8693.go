package mcpguard

import (
	"context"
	"crypto/subtle"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	tokenexchange "github.com/hstern/go-token-exchange"
	"golang.org/x/net/http/httpguts"

	"github.com/ahmedabdou14/o2router/internal/egress"
)

const (
	// GrantTypeTokenExchange is the RFC 8693 OAuth 2.0 Token Exchange grant type.
	GrantTypeTokenExchange = tokenexchange.GrantTypeTokenExchange
	// TokenTypeAccessToken is the RFC 8693 access token type identifier.
	TokenTypeAccessToken = tokenexchange.TokenTypeAccessToken
	// TokenTypeJWT is the RFC 8693 JWT token type identifier.
	TokenTypeJWT = tokenexchange.TokenTypeJWT

	maxSTSResponseBytes   = 64 << 10
	maxAuthTokenFileBytes = 16 << 10
	maxExpiresInSeconds   = 86400
)

// RFC8693Config configures NewRFC8693Exchanger, a reference RFC 8693 OAuth 2.0
// Token Exchange client built on github.com/hstern/go-token-exchange and O2
// Router's hardened internal/egress transport.
type RFC8693Config struct {
	TokenEndpoint string
	AllowHTTP     bool

	// ClientID and ClientSecret authenticate via RFC 6749 Section 2.3.1 HTTP
	// Basic auth (form-encoded). Mutually exclusive with AuthTokenFile.
	ClientID      string
	ClientSecret  string
	AuthTokenFile string

	// SubjectTokenFunc supplies the per-call subject token and its RFC 8693
	// token type URI (defaulting to TokenTypeAccessToken when empty). Required.
	SubjectTokenFunc func(ctx context.Context, req CallAuthRequest) (token, tokenType string, err error)
	ActorTokenFunc   func(ctx context.Context, req CallAuthRequest) (token, tokenType string, err error)

	ResourceFunc       func(ctx context.Context, req CallAuthRequest) string
	Audience           string
	AudienceFunc       func(ctx context.Context, req CallAuthRequest) string
	Scope              string
	ScopeFunc          func(ctx context.Context, req CallAuthRequest) string
	RequestedTokenType string

	HeaderName     string
	HeaderPrefix   string
	NoHeaderPrefix bool

	Timeout    time.Duration
	CAFile     string
	RootCAs    *x509.CertPool
	HTTPClient *http.Client
}

// RFC8693Exchanger performs a live per-call RFC 8693 OAuth 2.0 Token Exchange
// against an STS token endpoint without caching credentials across calls.
type RFC8693Exchanger struct {
	cfg          RFC8693Config
	headerName   string
	headerPrefix string
	reqTokenType string
	client       tokenexchange.Client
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
	probe := &tokenexchange.TokenExchangeRequest{
		GrantType:          GrantTypeTokenExchange,
		SubjectToken:       "x",
		SubjectTokenType:   TokenTypeAccessToken,
		RequestedTokenType: reqTokenType,
	}
	if err := probe.Validate(); err != nil {
		return nil, errors.New("mcpguard: rfc8693 invalid RequestedTokenType URI")
	}
	hc, err := buildRFC8693HTTPClient(cfg)
	if err != nil {
		return nil, err
	}
	return &RFC8693Exchanger{
		cfg:          cfg,
		headerName:   http.CanonicalHeaderKey(headerName),
		headerPrefix: headerPrefix,
		reqTokenType: reqTokenType,
		client:       tokenexchange.NewClient(endpoint, tokenexchange.WithHTTPClient(hc)),
	}, nil
}

func validateRFC8693Config(cfg *RFC8693Config) (string, error) {
	trimmed := strings.TrimSpace(cfg.TokenEndpoint)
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
		if !cfg.AllowHTTP {
			return "", errors.New("mcpguard: rfc8693 TokenEndpoint requires https (set AllowHTTP for local tests)")
		}
	default:
		return "", fmt.Errorf("mcpguard: rfc8693 unsupported TokenEndpoint scheme %q", u.Scheme)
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
	return u.String(), nil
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

func buildRFC8693HTTPClient(cfg RFC8693Config) (*http.Client, error) {
	var hc http.Client
	if cfg.HTTPClient != nil {
		hc = *cfg.HTTPClient
	} else {
		client, err := egress.NewClient(egress.ApplyOperator(egress.Options{
			CAFile:  strings.TrimSpace(cfg.CAFile),
			RootCAs: cfg.RootCAs,
		}, cfg.Timeout))
		if err != nil {
			return nil, fmt.Errorf("mcpguard: rfc8693 client: %w", err)
		}
		hc = *client
	}
	base := hc.Transport
	if base == nil {
		var err error
		base, err = egress.NewTransport(egress.ApplyOperator(egress.Options{
			CAFile:  strings.TrimSpace(cfg.CAFile),
			RootCAs: cfg.RootCAs,
		}, cfg.Timeout))
		if err != nil {
			return nil, fmt.Errorf("mcpguard: rfc8693 transport: %w", err)
		}
	}
	// Refuse redirects so 307/308 never resends subject_token or actor_token.
	hc.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}
	hc.Transport = &stsRoundTripper{
		base:          base,
		clientID:      cfg.ClientID,
		clientSecret:  cfg.ClientSecret,
		authTokenFile: cfg.AuthTokenFile,
	}
	return &hc, nil
}

// stsRoundTripper injects RFC 6749 client auth, enforces HTTP 200 on success,
// and caps STS response bodies so go-token-exchange's io.ReadAll cannot OOM.
type stsRoundTripper struct {
	base          http.RoundTripper
	clientID      string
	clientSecret  string
	authTokenFile string
}

type stsHTTPStatusError struct{ status int }

func (e stsHTTPStatusError) Error() string {
	return fmt.Sprintf("mcpguard: rfc8693 sts returned HTTP %d", e.status)
}

type authTokenFileError struct{ msg string }

func (e authTokenFileError) Error() string { return e.msg }

func (rt *stsRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	out := req.Clone(req.Context())
	if rt.clientSecret != "" {
		out.SetBasicAuth(url.QueryEscape(rt.clientID), url.QueryEscape(rt.clientSecret))
	} else if rt.authTokenFile != "" {
		tok, err := readAuthTokenFile(rt.authTokenFile)
		if err != nil {
			return nil, err
		}
		out.Header.Set("Authorization", "Bearer "+tok)
	}
	resp, err := rt.base.RoundTrip(out)
	if err != nil {
		return nil, err
	}
	// RFC 8693 allows HTTP 200 on success and JSON 4xx for structured OAuth
	// errors; reject other 2xx, 3xx redirects, 5xx, and non-JSON 4xx cleanly
	// without exposing raw bodies.
	if resp.StatusCode != http.StatusOK && !isJSON4xxResponse(resp) {
		_ = resp.Body.Close()
		return nil, stsHTTPStatusError{status: resp.StatusCode}
	}
	resp.Body = &cappedReadCloser{rc: resp.Body, limit: maxSTSResponseBytes}
	return resp, nil
}

func isJSON4xxResponse(resp *http.Response) bool {
	if resp.StatusCode < 400 || resp.StatusCode >= 500 {
		return false
	}
	mt, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	return err == nil && mt == "application/json"
}

type cappedReadCloser struct {
	rc    io.ReadCloser
	limit int64
	read  int64
}

func (c *cappedReadCloser) Read(p []byte) (int, error) {
	if c.read > c.limit {
		return 0, egress.ErrResponseTooLarge
	}
	rem := c.limit - c.read + 1
	if int64(len(p)) > rem {
		p = p[:rem]
	}
	n, err := c.rc.Read(p)
	c.read += int64(n)
	if c.read > c.limit {
		return 0, egress.ErrResponseTooLarge
	}
	return n, err
}

func (c *cappedReadCloser) Close() error { return c.rc.Close() }

func readAuthTokenFile(path string) (string, error) {
	f, err := os.Open(filepath.Clean(path))
	if err != nil {
		return "", authTokenFileError{msg: "mcpguard: rfc8693 auth token file unavailable"}
	}
	defer func() { _ = f.Close() }()
	raw, err := egress.ReadAllLimit(f, maxAuthTokenFileBytes)
	if err != nil {
		return "", authTokenFileError{msg: "mcpguard: rfc8693 auth token file invalid"}
	}
	tok := strings.TrimSpace(string(raw))
	if !validTokenValue(tok) {
		return "", authTokenFileError{msg: "mcpguard: rfc8693 auth token file contains invalid token"}
	}
	return tok, nil
}

// Exchange performs a single RFC 8693 token exchange for req and returns
// per-call credentials scoped to that call. Returned errors never echo tokens
// or raw STS response bodies.
func (e *RFC8693Exchanger) Exchange(ctx context.Context, req CallAuthRequest) (CallCredentials, error) {
	reqCtx, cancel := context.WithTimeout(ctx, e.cfg.Timeout)
	defer cancel()

	teReq, subjectToken, actorToken, err := e.buildRequest(reqCtx, req)
	if err != nil {
		return CallCredentials{}, err
	}
	resp, err := e.client.Exchange(reqCtx, teReq)
	if err != nil {
		return CallCredentials{}, mapSTSExchangeError(err)
	}
	return e.validateResponse(resp, subjectToken, actorToken)
}

func mapSTSExchangeError(err error) error {
	if teErr, ok := errors.AsType[*tokenexchange.TokenExchangeError](err); ok && isSafeOAuthErrorCode(teErr.Code) {
		return fmt.Errorf("mcpguard: rfc8693 sts rejected exchange: error=%s", teErr.Code)
	}
	if statusErr, ok := errors.AsType[stsHTTPStatusError](err); ok {
		return statusErr
	}
	if fileErr, ok := errors.AsType[authTokenFileError](err); ok {
		return fileErr
	}
	if errors.Is(err, egress.ErrResponseTooLarge) {
		return errors.New("mcpguard: rfc8693 sts response exceeded limit")
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return fmt.Errorf("mcpguard: rfc8693 token exchange timed out: %w", context.DeadlineExceeded)
	}
	if errors.Is(err, context.Canceled) {
		return fmt.Errorf("mcpguard: rfc8693 token exchange canceled: %w", context.Canceled)
	}
	return errors.New("mcpguard: rfc8693 token exchange request failed")
}

func (e *RFC8693Exchanger) buildRequest(ctx context.Context, req CallAuthRequest) (*tokenexchange.TokenExchangeRequest, string, string, error) {
	subjectToken, subjectType, err := e.cfg.SubjectTokenFunc(ctx, req)
	if err != nil {
		return nil, "", "", errors.New("mcpguard: rfc8693 subject token unavailable")
	}
	subjectToken = strings.TrimSpace(subjectToken)
	if !validTokenValue(subjectToken) {
		return nil, "", "", errors.New("mcpguard: rfc8693 invalid subject token")
	}
	if subjectType = strings.TrimSpace(subjectType); subjectType == "" {
		subjectType = TokenTypeAccessToken
	}

	teReq := &tokenexchange.TokenExchangeRequest{
		GrantType:          GrantTypeTokenExchange,
		SubjectToken:       subjectToken,
		SubjectTokenType:   subjectType,
		RequestedTokenType: e.reqTokenType,
	}

	actorToken, actorType, err := e.resolveActorToken(ctx, req)
	if err != nil {
		return nil, "", "", err
	}
	if actorToken != "" {
		teReq.ActorToken = actorToken
		teReq.ActorTokenType = actorType
	}

	if resource := e.resolveResource(ctx, req); resource != "" {
		teReq.Resource = []string{resource}
	}
	if audience := e.resolveAudience(ctx, req); audience != "" {
		teReq.Audience = []string{audience}
	}
	if fields := strings.Fields(e.resolveScope(ctx, req)); len(fields) > 0 {
		teReq.Scope = fields
	}
	if e.cfg.ClientID != "" && e.cfg.ClientSecret == "" {
		teReq.Extra = url.Values{"client_id": {e.cfg.ClientID}}
	}
	return teReq, subjectToken, actorToken, nil
}

func (e *RFC8693Exchanger) resolveActorToken(ctx context.Context, req CallAuthRequest) (string, string, error) {
	if e.cfg.ActorTokenFunc == nil {
		return "", "", nil
	}
	at, atType, err := e.cfg.ActorTokenFunc(ctx, req)
	if err != nil {
		return "", "", errors.New("mcpguard: rfc8693 actor token unavailable")
	}
	actorToken := strings.TrimSpace(at)
	if actorToken == "" {
		return "", "", nil
	}
	if !validTokenValue(actorToken) {
		return "", "", errors.New("mcpguard: rfc8693 invalid actor token")
	}
	if atType = strings.TrimSpace(atType); atType == "" {
		atType = TokenTypeAccessToken
	}
	return actorToken, atType, nil
}

func (e *RFC8693Exchanger) resolveResource(ctx context.Context, req CallAuthRequest) string {
	if e.cfg.ResourceFunc != nil {
		return strings.TrimSpace(e.cfg.ResourceFunc(ctx, req))
	}
	return sanitizeResourceURL(req.TargetURL)
}

func (e *RFC8693Exchanger) resolveAudience(ctx context.Context, req CallAuthRequest) string {
	if e.cfg.AudienceFunc != nil {
		return strings.TrimSpace(e.cfg.AudienceFunc(ctx, req))
	}
	return strings.TrimSpace(e.cfg.Audience)
}

func (e *RFC8693Exchanger) resolveScope(ctx context.Context, req CallAuthRequest) string {
	if e.cfg.ScopeFunc != nil {
		return e.cfg.ScopeFunc(ctx, req)
	}
	return e.cfg.Scope
}

func (e *RFC8693Exchanger) validateResponse(resp *tokenexchange.TokenExchangeResponse, subjectToken, actorToken string) (CallCredentials, error) {
	if resp == nil || resp.Validate() != nil {
		return CallCredentials{}, errors.New("mcpguard: rfc8693 invalid sts response")
	}
	accessToken := strings.TrimSpace(resp.AccessToken)
	issuedType := strings.TrimSpace(resp.IssuedTokenType)
	tokenType := strings.TrimSpace(resp.TokenType)
	if !validTokenValue(accessToken) || !validTokenValue(issuedType) || !validTokenValue(tokenType) {
		return CallCredentials{}, errors.New("mcpguard: rfc8693 invalid sts token fields")
	}
	if e.requiresBearerTokenType() && !strings.EqualFold(tokenType, "bearer") {
		return CallCredentials{}, errors.New("mcpguard: rfc8693 non-bearer token_type for Bearer Authorization header")
	}
	if tokenEchoesSecret(accessToken, subjectToken) {
		return CallCredentials{}, errors.New("mcpguard: rfc8693 sts echoed subject token")
	}
	if actorToken != "" && tokenEchoesSecret(accessToken, actorToken) {
		return CallCredentials{}, errors.New("mcpguard: rfc8693 sts echoed actor token")
	}
	headerVal := e.headerPrefix + accessToken
	if !validHeaderValue(headerVal) {
		return CallCredentials{}, errors.New("mcpguard: rfc8693 exchanged header value is invalid")
	}
	var ttl time.Duration
	if resp.ExpiresIn > 0 {
		ttl = time.Duration(min(resp.ExpiresIn, maxExpiresInSeconds)) * time.Second
	}
	return CallCredentials{
		Headers: map[string]string{e.headerName: headerVal},
		TTL:     ttl,
	}, nil
}

func (e *RFC8693Exchanger) requiresBearerTokenType() bool {
	return strings.EqualFold(e.headerName, "authorization") &&
		strings.EqualFold(strings.TrimSpace(e.headerPrefix), "bearer")
}

func tokenEchoesSecret(issued, candidate string) bool {
	return subtle.ConstantTimeCompare([]byte(issued), []byte(candidate)) == 1 || strings.Contains(issued, candidate)
}

func validTokenValue(s string) bool {
	if s == "" {
		return false
	}
	for i := range len(s) {
		if s[i] <= 0x20 || s[i] >= 0x7f {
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
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '_' && c != '-' {
			return false
		}
	}
	return true
}
