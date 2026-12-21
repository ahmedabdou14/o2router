// Package auth is the Backend-for-Frontend that cmd/o2router-ui puts in front of
// the dashboard and its upstream management API. It signs users in with any
// standards-compliant OIDC provider (PKCE, nonce, verified email) and keeps the
// session in an encrypted cookie, or reads them from a trusted forward-auth
// proxy's headers. It is the only holder of the upstream admin credential:
// browsers never see it.
//
// Role bindings map emails, subjects, claims or groups to roles, and every /api
// and /ws request is checked against the role's permissions (internal/adminrbac)
// before it goes upstream. Roles without virtual_keys:read_secrets get virtual
// key values redacted from governance responses, and a response that cannot be
// redacted is withheld. Mutating /api calls must pass a Sec-Fetch-Site check.
// Every forwarded request carries X-O2Router-Actor-Sub, X-O2Router-Actor-Email and
// X-O2Router-Actor-Roles from the verified user, and inbound copies of those
// headers are always dropped.
package auth

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/valyala/fasthttp"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
	"golang.org/x/oauth2"

	"github.com/ahmedabdou14/o2router/internal/adminrbac"
	"github.com/ahmedabdou14/o2router/internal/egress"
	"github.com/ahmedabdou14/o2router/internal/oidcutil"
)

const (
	defaultSessionTTL   = 8 * time.Hour
	defaultFlowTTL      = 10 * time.Minute
	defaultRedirectPath = "/workspace/dashboard"
	loginPath           = "/login"
	callbackPath        = "/auth/callback"
	logoutPath          = "/auth/logout"
	httpsCookieName     = "__Host-o2router_session"
	httpCookieName      = "o2router_session"
	httpsFlowCookie     = "__Host-o2router_oidc_flow"
	httpFlowCookie      = "o2router_oidc_flow"

	wsPath       = "/ws"
	wsTicketPath = "/api/session/ws-ticket"

	// ActorSubHeader, ActorEmailHeader and ActorRolesHeader (comma-joined,
	// sorted) carry the signed-in user to the upstream, which records them as
	// claimed attribution in its audit log.
	ActorSubHeader   = "X-O2Router-Actor-Sub"
	ActorEmailHeader = "X-O2Router-Actor-Email"
	ActorRolesHeader = "X-O2Router-Actor-Roles"
	actorPrefix      = "x-o2router-actor-"

	// maxRedactBytes caps a response held in memory for virtual key redaction.
	maxRedactBytes = 32 << 20

	setupTokenHeader = "X-Bifrost-Setup-Token" //nolint:gosec // a header name, not a credential
)

// Config configures the optional dashboard BFF.
type Config struct {
	Enabled bool `json:"enabled,omitempty" yaml:"enabled,omitempty"`
	// AuthMode is "oidc" (the default) or "trusted_headers". The OIDC fields below
	// apply only to oidc and are refused with trusted_headers.
	AuthMode       string                `json:"auth_mode,omitempty" yaml:"auth_mode,omitempty"`
	TrustedHeaders *TrustedHeadersConfig `json:"trusted_headers,omitempty" yaml:"trusted_headers,omitempty"`

	// Issuer is the OIDC provider discovery URL (e.g. https://accounts.google.com).
	Issuer       string   `json:"issuer" yaml:"issuer"`
	ClientID     string   `json:"client_id" yaml:"client_id"`
	ClientSecret string   `json:"client_secret" yaml:"client_secret"`
	RedirectURL  string   `json:"redirect_url" yaml:"redirect_url"`
	Scopes       []string `json:"scopes,omitempty" yaml:"scopes,omitempty"`

	// CookieSecret encrypts session and OIDC flow cookies and WebSocket tickets
	// with AES-256-GCM (min 16 chars). UI servers behind one load balancer share
	// it. With trusted headers it is optional and seals only WebSocket tickets.
	CookieSecret string        `json:"cookie_secret" yaml:"cookie_secret"`
	SessionTTL   time.Duration `json:"session_ttl,omitempty" yaml:"session_ttl,omitempty"`
	// CapSessionToIDToken ends a session at the verified ID token's exp when
	// that comes before session_ttl. Nothing refreshes it: the user signs in again.
	CapSessionToIDToken bool `json:"cap_session_to_id_token,omitempty" yaml:"cap_session_to_id_token,omitempty"`
	// SecureCookies forces Secure + __Host- cookie prefix. When nil, defaults to true
	// whenever RedirectURL uses https:// and false only for local http:// dev.
	SecureCookies *bool `json:"secure_cookies,omitempty" yaml:"secure_cookies,omitempty"`
	// StrictCSRF accepts mutating /api calls only with Sec-Fetch-Site:
	// same-origin, also refusing the "none" sent for user-initiated requests.
	StrictCSRF bool `json:"strict_csrf,omitempty" yaml:"strict_csrf,omitempty"`

	// WSTicketValkeyURL records used WebSocket tickets in Valkey, so a ticket
	// opens /ws once across every UI server instead of once per UI server.
	WSTicketValkeyURL string `json:"ws_ticket_valkey_url,omitempty" yaml:"ws_ticket_valkey_url,omitempty"`

	// RPInitiatedLogout sends /auth/logout on to the IdP's end_session_endpoint
	// when discovery advertises one, so signing out also ends the IdP session.
	RPInitiatedLogout bool `json:"rp_initiated_logout,omitempty" yaml:"rp_initiated_logout,omitempty"`
	// PostLogoutRedirectURI is where the IdP sends the browser after logout. It
	// defaults to /login on redirect_url's origin and must be registered at the IdP.
	PostLogoutRedirectURI string `json:"post_logout_redirect_uri,omitempty" yaml:"post_logout_redirect_uri,omitempty"`

	// RoleBindings grant roles; CustomRoles define roles beyond the built-in
	// admin, operator, auditor and viewer. At least one binding or allowlist is required.
	RoleBindings []RoleBinding       `json:"role_bindings,omitempty" yaml:"role_bindings,omitempty"`
	CustomRoles  map[string][]string `json:"custom_roles,omitempty" yaml:"custom_roles,omitempty"`

	// Admin allowlists: each grants the admin role.
	AllowedEmails   []string `json:"allowed_emails,omitempty" yaml:"allowed_emails,omitempty"`
	AllowedSubjects []string `json:"allowed_subjects,omitempty" yaml:"allowed_subjects,omitempty"`
	AdminClaim      string   `json:"admin_claim,omitempty" yaml:"admin_claim,omitempty"`
	AdminValues     []string `json:"admin_values,omitempty" yaml:"admin_values,omitempty"`

	// Upstream admin credential held only by the BFF. SetupToken is for an upstream
	// whose dashboard auth is off (setup lock active); AdminUsername and
	// AdminPassword are for one with dashboard auth on.
	SetupToken    string `json:"setup_token,omitempty" yaml:"setup_token,omitempty"`
	AdminUsername string `json:"admin_username,omitempty" yaml:"admin_username,omitempty"`
	AdminPassword string `json:"admin_password,omitempty" yaml:"admin_password,omitempty"`
}

// RenamedKeys maps retired auth keys to their replacements. The o2router-ui.yaml
// loader rejects them on the parsed tree before strict decoding.
var RenamedKeys = map[string]string{
	"bifrost_setup_token":    "setup_token",
	"bifrost_admin_username": "admin_username",
	"bifrost_admin_password": "admin_password",
}

// Option customizes a BFF Middleware built by New.
type Option func(*Middleware)

// WithScopedMCPConsent keeps the shared admin credential out of native consent flows.
func WithScopedMCPConsent(enabled bool) Option {
	return func(m *Middleware) { m.scopedMCPConsent = enabled }
}

// WithMeter records dashboard authentication and RBAC denial metrics on m.
func WithMeter(m metric.Meter) Option {
	return func(mw *Middleware) {
		if m == nil {
			return
		}
		mw.metrics.denials, _ = m.Int64Counter("o2router.dashboard.auth.denials", metric.WithUnit("{request}"))
		mw.metrics.rbacDenied = metric.WithAttributes(attribute.String("reason", "rbac_denied"))
		mw.metrics.untrustedProxy = metric.WithAttributes(attribute.String("reason", "untrusted_proxy"))
		mw.metrics.scrubFailed = metric.WithAttributes(attribute.String("reason", "scrub_failed"))
	}
}

type authMetrics struct {
	denials        metric.Int64Counter
	rbacDenied     metric.AddOption
	untrustedProxy metric.AddOption
	scrubFailed    metric.AddOption
}

func (m *Middleware) recordDenial(opt metric.AddOption) {
	if m.metrics.denials != nil {
		m.metrics.denials.Add(context.Background(), 1, opt)
	}
}

// Middleware puts dashboard auth, role checks, CSRF checks and upstream
// credential bridging in front of a handler that serves the UI and proxies /api
// and /ws.
type Middleware struct {
	cfg              Config
	policy           *adminrbac.Policy
	bindings         []RoleBinding
	trusted          *trustedHeaders // nil in OIDC mode
	secureCookies    bool
	verifier         *oidcutil.Verifier
	cipher           *cookieCipher
	client           *http.Client
	tickets          *wsTickets
	log              *slog.Logger
	postLogoutURL    string
	metrics          authMetrics
	scopedMCPConsent bool

	sessionMu     sync.Mutex
	upstreamToken string

	rbacDenied, untrustedProxy, scrubFailed atomic.Int64
}

// New validates cfg and creates a BFF Middleware. client reaches the identity
// provider; nil builds one from the egress defaults.
func New(cfg Config, client *http.Client, log *slog.Logger, opts ...Option) (*Middleware, error) {
	if log == nil {
		log = slog.Default()
	}
	m := &Middleware{log: log}
	for _, fn := range opts {
		if fn != nil {
			fn(m)
		}
	}
	if err := m.init(cfg, client); err != nil {
		_ = m.Close()
		return nil, err
	}
	return m, nil
}

// init builds what m holds. On error, Close releases whatever it built.
func (m *Middleware) init(cfg Config, client *http.Client) error {
	if err := m.configure(&cfg); err != nil {
		return err
	}
	m.cfg = cfg
	var err error
	if m.tickets, err = newWSTickets(cfg.CookieSecret, cfg.WSTicketValkeyURL); err != nil {
		return err
	}
	if m.trusted != nil && m.trusted.preset != presetCloudflare {
		return nil
	}
	if client == nil {
		if client, err = egress.NewClient(egress.ApplyOperator(egress.Options{}, 10*time.Second)); err != nil {
			return err
		}
	}
	if m.trusted != nil {
		m.trusted.access, err = newAccessVerifier(cfg.TrustedHeaders, client, m.log)
		return err
	}
	if m.verifier, err = oidcutil.NewVerifier(oidcutil.IssuerConfig{
		Issuer:   cfg.Issuer,
		ClientID: cfg.ClientID,
	}, client, oidcutil.WithLogger(m.log)); err != nil {
		return err
	}
	if m.cipher, err = newCookieCipher(cfg.CookieSecret); err != nil {
		return err
	}
	m.client = client
	m.postLogoutURL = postLogoutURL(cfg)
	return nil
}

// Close stops the background IdP key refresh and closes the ticket replay
// store. Sign-in keeps working on the current keys, so Close belongs at
// shutdown.
func (m *Middleware) Close() error {
	var err error
	if m.tickets != nil {
		err = m.tickets.close()
	}
	switch {
	case m.verifier != nil:
		err = errors.Join(err, m.verifier.Close())
	case m.trusted != nil && m.trusted.access != nil:
		err = errors.Join(err, m.trusted.access.Close())
	}
	return err
}

func postLogoutURL(cfg Config) string {
	if cfg.PostLogoutRedirectURI != "" {
		return strings.TrimSpace(cfg.PostLogoutRedirectURI)
	}
	u, _ := url.Parse(strings.TrimSpace(cfg.RedirectURL)) // validateConfig checked it
	return (&url.URL{Scheme: u.Scheme, Host: u.Host, Path: loginPath}).String()
}

// configure validates cfg, fills its defaults, and sets the policy, bindings,
// trusted headers and cookie mode.
func (m *Middleware) configure(cfg *Config) error {
	oidc := cfg.AuthMode == "" || cfg.AuthMode == AuthModeOIDC
	switch {
	case oidc:
		cfg.AuthMode = AuthModeOIDC
		if cfg.TrustedHeaders != nil {
			return errors.New("auth: trusted_headers needs auth_mode: trusted_headers")
		}
		if err := validateOIDC(cfg); err != nil {
			return err
		}
	case cfg.AuthMode == AuthModeTrustedHeaders:
		if f := oidcOnlyField(cfg); f != "" {
			return fmt.Errorf("auth: %s applies only to auth_mode: oidc", f)
		}
		var err error
		if m.trusted, err = newTrustedHeaders(cfg.TrustedHeaders); err != nil {
			return err
		}
	default:
		return fmt.Errorf("auth: unknown auth_mode %q (want oidc or trusted_headers)", cfg.AuthMode)
	}
	hasSetupToken := strings.TrimSpace(cfg.SetupToken) != ""
	hasAdminCreds := strings.TrimSpace(cfg.AdminUsername) != "" && strings.TrimSpace(cfg.AdminPassword) != ""
	if !hasSetupToken && !hasAdminCreds {
		return errors.New("auth: upstream admin credential required (set setup_token, or admin_username and admin_password)")
	}
	var err error
	if m.policy, err = adminrbac.NewPolicy(cfg.CustomRoles); err != nil {
		return fmt.Errorf("auth: %w", err)
	}
	if m.bindings, err = compileBindings(cfg, m.policy, oidc, m.trusted != nil && m.trusted.groups != ""); err != nil {
		return err
	}
	m.secureCookies = strings.HasPrefix(strings.ToLower(strings.TrimSpace(cfg.RedirectURL)), "https://")
	if cfg.SecureCookies != nil {
		m.secureCookies = *cfg.SecureCookies
	}
	return nil
}

// oidcOnlyField names the first OIDC-only setting cfg sets, or "".
func oidcOnlyField(cfg *Config) string {
	set := []struct {
		name string
		on   bool
	}{
		{"issuer", cfg.Issuer != ""},
		{"client_id", cfg.ClientID != ""},
		{"client_secret", cfg.ClientSecret != ""},
		{"redirect_url", cfg.RedirectURL != ""},
		{"scopes", len(cfg.Scopes) > 0},
		{"session_ttl", cfg.SessionTTL != 0},
		{"cap_session_to_id_token", cfg.CapSessionToIDToken},
		{"rp_initiated_logout", cfg.RPInitiatedLogout},
		{"post_logout_redirect_uri", cfg.PostLogoutRedirectURI != ""},
		{"admin_claim", cfg.AdminClaim != ""},
		{"admin_values", len(cfg.AdminValues) > 0},
	}
	for _, f := range set {
		if f.on {
			return f.name
		}
	}
	return ""
}

func validateOIDC(cfg *Config) error {
	if strings.TrimSpace(cfg.Issuer) == "" {
		return errors.New("auth: issuer is required")
	}
	if strings.TrimSpace(cfg.ClientID) == "" {
		return errors.New("auth: client_id is required")
	}
	if strings.TrimSpace(cfg.RedirectURL) == "" {
		return errors.New("auth: redirect_url is required")
	}
	if err := validateRedirectURLs(cfg); err != nil {
		return err
	}
	if cfg.SessionTTL <= 0 {
		cfg.SessionTTL = defaultSessionTTL
	}
	if len(cfg.Scopes) == 0 {
		cfg.Scopes = []string{"openid", "email", "profile"}
	}
	return nil
}

func validateRedirectURLs(cfg *Config) error {
	if err := checkURL("redirect_url", cfg.RedirectURL); err != nil {
		return err
	}
	if cfg.PostLogoutRedirectURI == "" {
		return nil
	}
	return checkURL("post_logout_redirect_uri", cfg.PostLogoutRedirectURI)
}

// Status returns a secret-free summary of BFF state and enforcement counters
// for /api/o2router/status.
func (m *Middleware) Status() map[string]any {
	mode := "setup_token"
	if m.cfg.SetupToken == "" {
		mode = "admin_session"
	}
	st := map[string]any{
		"enabled":        true,
		"auth_mode":      m.cfg.AuthMode,
		"secure_cookies": m.secureCookies,
		"upstream_auth":  mode,
		"strict_csrf":    m.cfg.StrictCSRF,
		"rbac_roles":     slices.Sorted(slices.Values(m.policy.Roles())),
		// Refusals of signed-in users for their roles, of peers outside
		// trusted_proxies, and of governance answers that could not be redacted.
		"rbac_denied_total":     m.rbacDenied.Load(),
		"untrusted_proxy_total": m.untrustedProxy.Load(),
		"scrub_failed_total":    m.scrubFailed.Load(),
		"ws_tickets":            m.tickets.mode,
	}
	if m.trusted != nil {
		if m.trusted.preset != "" {
			st["trusted_headers_preset"] = m.trusted.preset
		}
		return st
	}
	st["issuer"] = m.cfg.Issuer
	st["session_ttl_sec"] = int(m.cfg.SessionTTL.Seconds())
	st["rp_initiated_logout"] = m.cfg.RPInitiatedLogout
	return st
}

// Wrap returns a handler that requires a signed-in user with a role for every
// route except sign-in, sign-out and static assets, checks each /api and /ws
// request against the user's permissions, and forwards it to next with the
// upstream credential and actor headers. With trusted headers, a request from
// any peer outside trusted_proxies is refused.
func (m *Middleware) Wrap(next fasthttp.RequestHandler) fasthttp.RequestHandler {
	return func(ctx *fasthttp.RequestCtx) {
		StripActorHeaders(&ctx.Request.Header)
		rawPath := string(ctx.Request.URI().PathOriginal())
		if hasEncodedPathTraversal(rawPath) {
			writeJSONError(ctx, fasthttp.StatusBadRequest, "invalid_path", "Malformed request path.")
			return
		}
		if m.trusted != nil && !m.trusted.fromProxy(ctx) {
			m.untrustedProxy.Add(1)
			m.recordDenial(m.metrics.untrustedProxy)
			m.log.Warn("auth: untrusted proxy peer", "peer", ctx.RemoteAddr().String(), "path", rawPath)
			writeJSONError(ctx, fasthttp.StatusForbidden, "untrusted_proxy", "Requests must come through the trusted authentication proxy.")
			return
		}
		p, authed := m.principal(ctx)
		// A user without a role is signed out as far as sign-in goes, so /login
		// does not bounce them back to a page that refuses them.
		if m.handlePublicRoute(ctx, rawPath, authed && len(p.Roles) > 0) {
			return
		}
		if !authed {
			m.handleUnauthenticated(ctx, rawPath, next)
			return
		}
		if len(p.Roles) == 0 {
			m.rbacDenied.Add(1)
			m.recordDenial(m.metrics.rbacDenied)
			m.log.Warn("auth: denied user without a role", "subject", p.Subject)
			writeJSONError(ctx, fasthttp.StatusForbidden, "forbidden", "This account is not authorized to access the admin dashboard.")
			return
		}
		m.handleAuthenticated(ctx, rawPath, p, next)
	}
}

// principal returns the signed-in user: from the session cookie with OIDC, or
// from the proxy's headers, which it removes, with trusted headers.
func (m *Middleware) principal(ctx *fasthttp.RequestCtx) (principal, bool) {
	if m.trusted == nil {
		return m.readSession(ctx)
	}
	id, err := m.trusted.read(&ctx.Request.Header)
	if err != nil {
		m.log.Warn("auth: rejected Cloudflare Access assertion", "path", string(ctx.Path()), "error", err)
	}
	if id.subject == "" {
		return principal{}, false
	}
	return principal{Subject: id.subject, Email: id.email, Roles: m.rolesFor(id)}, true
}

func (m *Middleware) handlePublicRoute(ctx *fasthttp.RequestCtx, path string, authed bool) bool {
	switch path {
	case loginPath, callbackPath:
		switch {
		case m.trusted != nil:
			redirect(ctx, sanitizeGoto(string(ctx.QueryArgs().Peek("goto"))))
		case path == loginPath:
			m.handleLogin(ctx, authed)
		default:
			m.handleCallback(ctx)
		}
	case logoutPath:
		m.handleLogout(ctx, false)
	case "/api/session/is-auth-enabled":
		m.handleIsAuthEnabled(ctx, authed)
	case "/api/session/logout":
		m.handleLogout(ctx, true)
	case "/api/session/login", "/api/session/setup":
		writeJSONError(ctx, fasthttp.StatusForbidden, "sso_enabled", "Dashboard password login is disabled while dashboard SSO is enabled.")
	default:
		return false
	}
	return true
}

func (m *Middleware) handleUnauthenticated(ctx *fasthttp.RequestCtx, path string, next fasthttp.RequestHandler) {
	if isAPIPath(path) || path == wsPath {
		writeJSONError(ctx, fasthttp.StatusUnauthorized, "unauthorized", "Authentication required.")
		return
	}
	// Allow static UI assets to render so the browser does not stall during redirect,
	// but redirect document navigations to /login.
	if isStaticAssetPath(path) {
		next(ctx)
		return
	}
	if m.trusted != nil {
		writeJSONError(ctx, fasthttp.StatusUnauthorized, "unauthorized", "The authentication proxy sent no user.")
		return
	}
	gotoParam := sanitizeGoto(string(ctx.Request.URI().RequestURI()))
	redirect(ctx, loginPath+"?goto="+url.QueryEscape(gotoParam))
}

func (m *Middleware) handleAuthenticated(ctx *fasthttp.RequestCtx, path string, p principal, next fasthttp.RequestHandler) {
	if !isAPIPath(path) && path != wsPath {
		next(ctx)
		return
	}
	// Protect mutating /api calls against cross-site request forgery.
	if isAPIPath(path) && isMutatingMethod(ctx.Method()) && !m.sameOriginFetch(ctx) {
		writeJSONError(ctx, fasthttp.StatusForbidden, "csrf_rejected", "Cross-origin mutating requests are not allowed.")
		return
	}
	grants := m.policy.Grants(p.Roles)
	if path == "/api/o2router/me" {
		writeJSON(ctx, fasthttp.StatusOK, map[string]any{
			"authenticated": true,
			"auth_mode":     m.cfg.AuthMode,
			"subject":       p.Subject,
			"email":         p.Email,
			"role":          p.Roles[0],
			"roles":         p.Roles,
			"permissions":   grants.List(),
		})
		return
	}
	d := grants.Decide(string(ctx.Method()), path)
	if !d.Allowed {
		m.rbacDenied.Add(1)
		m.recordDenial(m.metrics.rbacDenied)
		m.log.Warn("auth: rbac denied", "subject", p.Subject, "roles", p.Roles, "method", string(ctx.Method()), "path", path, "required", string(d.Required))
		writeJSONError(ctx, fasthttp.StatusForbidden, "forbidden", "Your role does not allow this action.")
		return
	}
	switch path {
	case wsTicketPath:
		m.issueWSTicket(ctx, p)
		return
	case wsPath:
		ok, err := m.consumeWSTicket(ctx, p)
		if err != nil {
			m.log.Warn("auth: refused a WebSocket ticket that could not be checked for reuse", "subject", p.Subject, "error", err)
			writeJSONError(ctx, fasthttp.StatusServiceUnavailable, "ticket_store_unavailable", "WebSocket tickets cannot be checked right now.")
			return
		}
		if !ok {
			writeJSONError(ctx, fasthttp.StatusUnauthorized, "invalid_ticket", "WebSocket ticket is invalid or expired.")
			return
		}
	}
	m.forwardUpstream(ctx, next, p, d.RedactVirtualKeys)
}

// issueWSTicket answers the dashboard's ticket request locally, so the upstream
// session token never reaches the browser. The /ws handshake still needs the
// session cookie; the ticket only has to match it.
func (m *Middleware) issueWSTicket(ctx *fasthttp.RequestCtx, p principal) {
	if !ctx.IsPost() {
		writeJSONError(ctx, fasthttp.StatusMethodNotAllowed, "method_not_allowed", "Use POST.")
		return
	}
	ticket, err := m.tickets.issue(p.Subject, time.Now())
	if err != nil {
		writeJSONError(ctx, fasthttp.StatusInternalServerError, "internal_error", "Failed to issue WebSocket ticket.")
		return
	}
	writeJSON(ctx, fasthttp.StatusOK, map[string]string{"ticket": ticket})
}

// consumeWSTicket checks and removes a ?ticket= on /ws. A handshake without one
// is accepted on the session cookie alone.
func (m *Middleware) consumeWSTicket(ctx *fasthttp.RequestCtx, p principal) (bool, error) {
	args := ctx.Request.URI().QueryArgs()
	ticket := string(args.Peek("ticket"))
	if !args.Has("ticket") {
		return true, nil
	}
	args.Del("ticket")
	return m.tickets.consume(ctx, ticket, p.Subject, time.Now())
}

// forwardUpstream sends an /api or /ws request on with the BFF's upstream
// credential and the user's actor headers, retrying once with a fresh admin
// session when the upstream rejects a cached one. With redact, the upstream is
// asked for an uncompressed answer and virtual key values are removed from it.
func (m *Middleware) forwardUpstream(ctx *fasthttp.RequestCtx, next fasthttp.RequestHandler, p principal, redact bool) {
	stripClientCreds(&ctx.Request.Header)
	ctx.Request.Header.Set(ActorSubHeader, p.Subject)
	if p.Email != "" {
		ctx.Request.Header.Set(ActorEmailHeader, p.Email)
	}
	ctx.Request.Header.Set(ActorRolesHeader, strings.Join(slices.Sorted(slices.Values(p.Roles)), ","))
	if redact {
		ctx.Request.Header.Del(fasthttp.HeaderAcceptEncoding)
	}
	// The browser's flow token is scoped to one consent. A shared admin
	// session here would offer Bifrost session-mode grants to the consenter.
	defer ctx.Response.Header.Del(fasthttp.HeaderSetCookie)
	if m.scopedMCPConsent && strings.HasPrefix(string(ctx.Request.URI().PathOriginal()), "/api/oauth2/consent/flows/") {
		if len(ctx.Request.Header.Peek("X-Bifrost-Temp-Token")) == 0 {
			writeJSONError(ctx, fasthttp.StatusUnauthorized, "missing_flow_token", "Restart MCP authorization to obtain a consent link.")
			return
		}
		next(ctx)
		return
	}
	if err := m.authorize(&ctx.Request, next, false); err != nil {
		m.log.Error("auth: failed to authenticate with the upstream admin API", "error", err)
		writeJSONError(ctx, fasthttp.StatusBadGateway, "upstream_auth_failed", "Failed to authenticate with the gateway admin API.")
		return
	}
	next(ctx)
	if m.cfg.SetupToken == "" && !ctx.Hijacked() && ctx.Response.StatusCode() == fasthttp.StatusUnauthorized {
		if err := m.authorize(&ctx.Request, next, true); err == nil {
			ctx.Response.Reset()
			next(ctx)
		}
	}
	if redact {
		m.redactVirtualKeys(ctx)
	}
}

// redactVirtualKeys rewrites an answer without virtual key values: every 2xx
// JSON answer, and any other answer that holds a virtual key. An answer it
// cannot read, decompress or parse is withheld, never passed through, so an
// error answer without a key passes unchanged.
func (m *Middleware) redactVirtualKeys(ctx *fasthttp.RequestCtx) {
	status := ctx.Response.StatusCode()
	body, err := readBody(&ctx.Response)
	if enc := ctx.Response.Header.ContentEncoding(); err == nil && len(enc) > 0 && !bytes.EqualFold(enc, []byte("identity")) {
		err = fmt.Errorf("unexpected content-encoding %q", enc)
	}
	ok := status >= 200 && status <= 299
	if err == nil && (ok || adminrbac.HasVirtualKey(body)) && len(bytes.TrimSpace(body)) > 0 {
		body, err = adminrbac.RedactVirtualKeys(body)
	}
	if err != nil {
		m.scrubFailed.Add(1)
		m.recordDenial(m.metrics.scrubFailed)
		m.log.Error("auth: withheld a response that could not be redacted", "path", string(ctx.Path()), "error", err)
		ctx.Response.Reset()
		writeJSONError(ctx, fasthttp.StatusBadGateway, "scrub_failed", "The gateway response could not be redacted for your role.")
		return
	}
	ctx.Response.Header.Del(fasthttp.HeaderContentEncoding)
	ctx.Response.SetBody(body)
}

func readBody(resp *fasthttp.Response) ([]byte, error) {
	r := resp.BodyStream()
	if r == nil {
		if b := resp.Body(); len(b) <= maxRedactBytes {
			return b, nil
		}
		return nil, egress.ErrResponseTooLarge
	}
	b, err := egress.ReadAllLimit(r, maxRedactBytes)
	_ = resp.CloseBodyStream()
	return b, err
}

// SecureCookies reports whether the session cookie is Secure, which means the
// dashboard is served over https.
func (m *Middleware) SecureCookies() bool { return m.secureCookies }

// authorize sets the upstream credential on req: the setup token, or a Bearer
// admin session, which the upstream also accepts on /ws.
func (m *Middleware) authorize(req *fasthttp.Request, next fasthttp.RequestHandler, refresh bool) error {
	if m.cfg.SetupToken != "" {
		req.Header.Set(setupTokenHeader, m.cfg.SetupToken)
		return nil
	}
	tok, err := m.upstreamSession(next, refresh)
	if err != nil {
		return err
	}
	req.Header.Set(fasthttp.HeaderAuthorization, "Bearer "+tok)
	return nil
}

func (m *Middleware) upstreamSession(next fasthttp.RequestHandler, refresh bool) (string, error) {
	m.sessionMu.Lock()
	defer m.sessionMu.Unlock()

	if !refresh && m.upstreamToken != "" {
		return m.upstreamToken, nil
	}
	var loginCtx fasthttp.RequestCtx
	defer loginCtx.Response.Reset()
	loginCtx.Request.Header.SetMethod(fasthttp.MethodPost)
	loginCtx.Request.SetRequestURI("/api/session/login")
	loginCtx.Request.Header.SetContentType("application/json")
	body, _ := json.Marshal(map[string]string{
		"username": m.cfg.AdminUsername,
		"password": m.cfg.AdminPassword,
	})
	loginCtx.Request.SetBody(body)
	next(&loginCtx)

	if loginCtx.Response.StatusCode() < 200 || loginCtx.Response.StatusCode() >= 300 {
		return "", fmt.Errorf("upstream /api/session/login returned %d", loginCtx.Response.StatusCode())
	}
	var tokenVal string
	if raw := loginCtx.Response.Header.PeekCookie("token"); len(raw) > 0 {
		c := fasthttp.AcquireCookie()
		if err := c.ParseBytes(raw); err == nil {
			tokenVal = string(c.Value())
		}
		fasthttp.ReleaseCookie(c)
	}
	if tokenVal == "" {
		return "", errors.New("upstream /api/session/login returned no token cookie")
	}
	m.upstreamToken = tokenVal
	return tokenVal, nil
}

func (m *Middleware) handleIsAuthEnabled(ctx *fasthttp.RequestCtx, authed bool) {
	writeJSON(ctx, fasthttp.StatusOK, map[string]any{
		"is_auth_enabled":         true,
		"has_valid_token":         authed,
		"auth_type":               "sso",
		"setup_required":          false,
		"setup_token_configured":  false,
		"inference_auth_enforced": false,
	})
}

func (m *Middleware) handleLogin(ctx *fasthttp.RequestCtx, authed bool) {
	gotoPath := sanitizeGoto(string(ctx.QueryArgs().Peek("goto")))
	if authed {
		redirect(ctx, gotoPath)
		return
	}
	oc, err := m.oauth2Config(context.Background())
	if err != nil {
		m.log.Error("auth: OIDC discovery failed", "error", err)
		writeJSONError(ctx, fasthttp.StatusBadGateway, "oidc_unavailable", "Identity provider discovery failed.")
		return
	}
	state, nonce := randomToken(), randomToken()
	verifier := oauth2.GenerateVerifier()
	flowCookie, err := m.cipher.sealFlow(oidcFlowPayload{
		State:     state,
		Nonce:     nonce,
		Verifier:  verifier,
		Goto:      gotoPath,
		ExpiresAt: time.Now().Add(defaultFlowTTL),
	})
	if err != nil {
		writeJSONError(ctx, fasthttp.StatusInternalServerError, "internal_error", "Failed to seal sign-in state.")
		return
	}
	m.setCookie(ctx, m.flowCookieName(), flowCookie, time.Now().Add(defaultFlowTTL))
	authURL := oc.AuthCodeURL(state,
		oauth2.S256ChallengeOption(verifier),
		oauth2.SetAuthURLParam("nonce", nonce),
	)
	redirect(ctx, authURL)
}

func (m *Middleware) handleCallback(ctx *fasthttp.RequestCtx) {
	rawFlow := string(ctx.Request.Header.Cookie(m.flowCookieName()))
	m.clearCookie(ctx, m.flowCookieName())
	if rawFlow == "" {
		writeJSONError(ctx, fasthttp.StatusBadRequest, "invalid_state", "Missing sign-in state cookie.")
		return
	}
	var flow oidcFlowPayload
	if err := m.cipher.openFlow(rawFlow, &flow); err != nil || time.Now().After(flow.ExpiresAt) {
		writeJSONError(ctx, fasthttp.StatusBadRequest, "invalid_state", "Expired or invalid sign-in state.")
		return
	}
	gotState := string(ctx.QueryArgs().Peek("state"))
	if subtle.ConstantTimeCompare([]byte(gotState), []byte(flow.State)) != 1 {
		writeJSONError(ctx, fasthttp.StatusBadRequest, "state_mismatch", "OIDC state mismatch.")
		return
	}
	code := string(ctx.QueryArgs().Peek("code"))
	if code == "" {
		writeJSONError(ctx, fasthttp.StatusBadRequest, "missing_code", "Missing authorization code.")
		return
	}

	reqCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	reqCtx = context.WithValue(reqCtx, oauth2.HTTPClient, m.client)

	oc, err := m.oauth2Config(reqCtx)
	if err != nil {
		writeJSONError(ctx, fasthttp.StatusBadGateway, "oidc_unavailable", "Identity provider discovery failed.")
		return
	}
	tok, err := oc.Exchange(reqCtx, code, oauth2.VerifierOption(flow.Verifier))
	if err != nil {
		m.log.Warn("auth: token exchange failed", "error", err)
		writeJSONError(ctx, fasthttp.StatusUnauthorized, "token_exchange_failed", "Failed to complete OIDC token exchange.")
		return
	}
	rawIDToken, _ := tok.Extra("id_token").(string)
	if rawIDToken == "" {
		writeJSONError(ctx, fasthttp.StatusUnauthorized, "missing_id_token", "Identity provider did not return an ID token.")
		return
	}
	claims, err := m.verifier.Verify(reqCtx, rawIDToken)
	if err != nil {
		m.log.Warn("auth: ID token verification failed", "error", err)
		writeJSONError(ctx, fasthttp.StatusUnauthorized, "invalid_id_token", "ID token verification failed.")
		return
	}
	gotNonce := claims.StringClaim("nonce")
	if subtle.ConstantTimeCompare([]byte(gotNonce), []byte(flow.Nonce)) != 1 {
		writeJSONError(ctx, fasthttp.StatusUnauthorized, "nonce_mismatch", "ID token nonce mismatch.")
		return
	}
	// An unverified email never names the actor or matches a binding.
	email := ""
	if claims.EmailVerified {
		email = claims.Email
	}
	roles := m.rolesFor(identity{subject: claims.Subject, email: email, claim: claims.StringSliceClaim})
	if len(roles) == 0 {
		m.log.Warn("auth: denied sign-in without a role", "subject", claims.Subject)
		writeJSONError(ctx, fasthttp.StatusForbidden, "forbidden", "This account is not authorized to access the admin dashboard.")
		return
	}
	exp := m.sessionExpiry(claims.Expiry)
	sealed, err := m.cipher.sealSession(sessionPayload{
		Subject:   claims.Subject,
		Email:     email,
		Roles:     roles,
		ExpiresAt: exp,
	})
	if err != nil {
		writeJSONError(ctx, fasthttp.StatusInternalServerError, "internal_error", "Failed to issue session.")
		return
	}
	m.setCookie(ctx, m.sessionCookieName(), sealed, exp)
	redirect(ctx, sanitizeGoto(flow.Goto))
}

// sessionExpiry is session_ttl from now, or the ID token's expiry when the
// session is capped to it and that comes first.
func (m *Middleware) sessionExpiry(idTokenExpiry time.Time) time.Time {
	exp := time.Now().Add(m.cfg.SessionTTL)
	if m.cfg.CapSessionToIDToken && idTokenExpiry.Before(exp) {
		return idTokenExpiry
	}
	return exp
}

func (m *Middleware) handleLogout(ctx *fasthttp.RequestCtx, api bool) {
	m.clearCookie(ctx, m.sessionCookieName())
	m.clearCookie(ctx, m.flowCookieName())
	target := m.endSessionURL()
	if api {
		body := map[string]string{"message": "Logout successful"}
		if target != "" {
			body["logout_url"] = target
		}
		writeJSON(ctx, fasthttp.StatusOK, body)
		return
	}
	if target == "" {
		target = loginPath
	}
	redirect(ctx, target)
}

// endSessionURL returns the IdP logout URL when RP-initiated logout is on and
// discovery advertises an end_session_endpoint, else "" so logout stays local.
// It sends client_id rather than id_token_hint so the session cookie never has
// to carry the raw ID token.
func (m *Middleware) endSessionURL() string {
	if !m.cfg.RPInitiatedLogout {
		return ""
	}
	reqCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	endpoint, err := m.verifier.EndSessionEndpoint(reqCtx)
	if err != nil {
		m.log.Warn("auth: IdP logout unavailable, signing out locally", "error", err)
		return ""
	}
	u, err := url.Parse(endpoint)
	if endpoint == "" || err != nil {
		return ""
	}
	q := u.Query()
	q.Set("client_id", m.cfg.ClientID)
	q.Set("post_logout_redirect_uri", m.postLogoutURL)
	u.RawQuery = q.Encode()
	return u.String()
}

func redirect(ctx *fasthttp.RequestCtx, location string) {
	ctx.Response.Header.Set("Location", location)
	ctx.SetStatusCode(fasthttp.StatusFound)
}

func asciiLower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + ('a' - 'A')
		}
	}
	return string(b)
}

func (m *Middleware) oauth2Config(ctx context.Context) (*oauth2.Config, error) {
	p, err := m.verifier.Provider(ctx)
	if err != nil {
		return nil, err
	}
	// The client secret and authorization code go to the token endpoint.
	ep := p.Endpoint()
	if err := checkURL("token_endpoint", ep.TokenURL); err != nil {
		return nil, err
	}
	return &oauth2.Config{
		ClientID:     m.cfg.ClientID,
		ClientSecret: m.cfg.ClientSecret,
		RedirectURL:  m.cfg.RedirectURL,
		Endpoint:     ep,
		Scopes:       m.cfg.Scopes,
	}, nil
}

// readSession drops roles no longer defined by the current policy.
func (m *Middleware) readSession(ctx *fasthttp.RequestCtx) (principal, bool) {
	raw := string(ctx.Request.Header.Cookie(m.sessionCookieName()))
	if raw == "" {
		return principal{}, false
	}
	var s sessionPayload
	if err := m.cipher.openSession(raw, &s); err != nil {
		return principal{}, false
	}
	if !time.Now().Before(s.ExpiresAt) || s.Subject == "" {
		return principal{}, false
	}
	return principal{Subject: s.Subject, Email: s.Email, Roles: m.policy.Normalize(s.Roles)}, true
}

func (m *Middleware) sessionCookieName() string {
	if m.secureCookies {
		return httpsCookieName
	}
	return httpCookieName
}

func (m *Middleware) flowCookieName() string {
	if m.secureCookies {
		return httpsFlowCookie
	}
	return httpFlowCookie
}

func (m *Middleware) setCookie(ctx *fasthttp.RequestCtx, name, value string, expires time.Time) {
	c := fasthttp.AcquireCookie()
	defer fasthttp.ReleaseCookie(c)
	c.SetKey(name)
	c.SetValue(value)
	c.SetPath("/")
	c.SetExpire(expires)
	c.SetHTTPOnly(true)
	c.SetSameSite(fasthttp.CookieSameSiteLaxMode)
	if m.secureCookies {
		c.SetSecure(true)
	}
	ctx.Response.Header.SetCookie(c)
}

func (m *Middleware) clearCookie(ctx *fasthttp.RequestCtx, name string) {
	m.setCookie(ctx, name, "", time.Unix(0, 0))
}

// StripActorHeaders removes every inbound X-O2Router-Actor-* header, so only a
// verified session can name the actor.
func StripActorHeaders(h *fasthttp.RequestHeader) {
	var names [][]byte
	for name := range h.All() {
		if len(name) >= len(actorPrefix) && bytes.EqualFold(name[:len(actorPrefix)], []byte(actorPrefix)) {
			names = append(names, bytes.Clone(name))
		}
	}
	for _, name := range names {
		h.DelBytes(name)
	}
}

// stripClientCreds drops every browser credential, including the BFF's own
// session cookie, so only the BFF-held upstream credential goes upstream.
func stripClientCreds(h *fasthttp.RequestHeader) {
	h.Del(fasthttp.HeaderAuthorization)
	h.Del(setupTokenHeader)
	h.Del(fasthttp.HeaderCookie)
}

// sameOriginFetch accepts Sec-Fetch-Site: same-origin, and "none" (typed URL or
// bookmark) unless strict_csrf is on. A missing header is always refused.
func (m *Middleware) sameOriginFetch(ctx *fasthttp.RequestCtx) bool {
	switch asciiLower(strings.TrimSpace(string(ctx.Request.Header.Peek("Sec-Fetch-Site")))) {
	case "same-origin":
		return true
	case "none":
		return !m.cfg.StrictCSRF
	}
	return false
}

func checkURL(field, raw string) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return fmt.Errorf("auth: %s must be an absolute URL", field)
	}
	if s := asciiLower(u.Scheme); s != "https" && s != "http" {
		return fmt.Errorf("auth: %s must use http or https", field)
	}
	return nil
}

func isAPIPath(path string) bool {
	return path == "/api" || strings.HasPrefix(path, "/api/")
}

func isStaticAssetPath(path string) bool {
	if strings.HasPrefix(path, "/assets/") {
		return true
	}
	for _, ext := range []string{".js", ".css", ".png", ".webp", ".svg", ".ico", ".woff2", ".json"} {
		if strings.HasSuffix(path, ext) {
			return true
		}
	}
	return false
}

func isMutatingMethod(method []byte) bool {
	return !bytes.Equal(method, []byte(fasthttp.MethodGet)) &&
		!bytes.Equal(method, []byte(fasthttp.MethodHead)) &&
		!bytes.Equal(method, []byte(fasthttp.MethodOptions))
}

func hasEncodedPathTraversal(raw string) bool {
	if strings.Contains(raw, "..") || strings.ContainsAny(raw, "\\\x00") {
		return true
	}
	lower := asciiLower(raw)
	return strings.Contains(lower, "%2f") || strings.Contains(lower, "%5c") || strings.Contains(lower, "%2e")
}

func sanitizeGoto(raw string) string {
	if raw == "" || !strings.HasPrefix(raw, "/") || strings.HasPrefix(raw, "//") {
		return defaultRedirectPath
	}
	for i := range len(raw) {
		b := raw[i]
		if b < 0x20 || b == 0x7f || b == '\\' {
			return defaultRedirectPath
		}
	}
	if raw == loginPath || strings.HasPrefix(raw, loginPath+"?") || strings.HasPrefix(raw, "/auth/") {
		return defaultRedirectPath
	}
	return raw
}

func writeJSON(ctx *fasthttp.RequestCtx, status int, v any) {
	ctx.SetStatusCode(status)
	ctx.SetContentType("application/json")
	b, _ := json.Marshal(v)
	ctx.SetBody(b)
}

func writeJSONError(ctx *fasthttp.RequestCtx, status int, code, message string) {
	writeJSON(ctx, status, map[string]any{
		"error": map[string]any{
			"code":    code,
			"message": message,
		},
	})
}
