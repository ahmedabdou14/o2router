package auth_test

import (
	"crypto/fips140"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/oauth2-proxy/mockoidc"
	"github.com/valyala/fasthttp"

	"github.com/ahmedabdou14/o2router/dashboard/auth"
)

type mockOIDC struct {
	srv    *httptest.Server
	key    *rsa.PrivateKey
	kid    string
	mu     sync.Mutex
	nonces map[string]string // authCode -> nonce
	email  string
	groups []string
	// unverified makes the IdP report email_verified: false.
	unverified bool
	// endSession makes discovery advertise an end_session_endpoint.
	endSession bool
	// tokenURL overrides the advertised token_endpoint.
	tokenURL string
	// idTokenTTL, when set, replaces the ID token's one-hour lifetime.
	idTokenTTL time.Duration
	// forge, when set, makes the ID token in place of the IdP's own signature.
	forge func(claims map[string]any) (string, error)
}

func newMockOIDC(t *testing.T, email string, groups []string) *mockOIDC {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa key: %v", err)
	}
	m := &mockOIDC{
		key:    key,
		kid:    "test-kid-1",
		nonces: map[string]string{},
		email:  email,
		groups: groups,
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		doc := map[string]any{
			"issuer":                                m.srv.URL,
			"authorization_endpoint":                m.srv.URL + "/authorize",
			"token_endpoint":                        m.srv.URL + "/token",
			"jwks_uri":                              m.srv.URL + "/jwks",
			"id_token_signing_alg_values_supported": []string{"RS256"},
		}
		if m.endSession {
			doc["end_session_endpoint"] = m.srv.URL + "/logout?tenant=t1"
		}
		if m.tokenURL != "" {
			doc["token_endpoint"] = m.tokenURL
		}
		_ = json.NewEncoder(w).Encode(doc)
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, _ *http.Request) {
		jwk := jose.JSONWebKey{Key: &m.key.PublicKey, KeyID: m.kid, Algorithm: string(jose.RS256), Use: "sig"}
		_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{jwk}})
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		code := r.FormValue("code")
		m.mu.Lock()
		nonce, forge, ttl := m.nonces[code], m.forge, m.idTokenTTL
		m.mu.Unlock()
		if forge == nil {
			forge = signWith(jose.RS256, m.key, m.kid)
		}
		if ttl == 0 {
			ttl = time.Hour
		}
		now := time.Now()
		idTok, err := forge(map[string]any{
			"iss":            m.srv.URL,
			"sub":            "user-123",
			"aud":            "o2router-client",
			"email":          m.email,
			"email_verified": !m.unverified,
			"groups":         m.groups,
			"nonce":          nonce,
			"iat":            now.Unix(),
			"exp":            now.Add(ttl).Unix(),
		})
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": "mock-access",
			"token_type":   "Bearer",
			"expires_in":   60, // access-token lifetime, not the signed ID token's exp
			"id_token":     idTok,
		})
	})
	m.srv = httptest.NewTestServer(t, mux)
	m.srv.Client() // starts the in-memory server and sets its URL
	return m
}

// signWith makes an ID token signed with key, naming kid when it is set.
func signWith(alg jose.SignatureAlgorithm, key any, kid string) func(map[string]any) (string, error) {
	return func(claims map[string]any) (string, error) {
		opts := &jose.SignerOptions{}
		if kid != "" {
			opts = opts.WithHeader("kid", kid)
		}
		signer, err := jose.NewSigner(jose.SigningKey{Algorithm: alg, Key: key}, opts)
		if err != nil {
			return "", err
		}
		return jwt.Signed(signer).Claims(claims).Serialize()
	}
}

// login starts a sign-in and returns the flow cookie and the redirect to the IdP.
func login(t *testing.T, handler fasthttp.RequestHandler) (string, *url.URL) {
	t.Helper()
	c := do(handler, fasthttp.MethodGet, "/login?goto=/workspace/guardrails", "", nil)
	if c.Response.StatusCode() != fasthttp.StatusFound {
		t.Fatalf("expected 302 from /login, got %d", c.Response.StatusCode())
	}
	loc, err := url.Parse(string(c.Response.Header.Peek("Location")))
	if err != nil {
		t.Fatalf("parse redirect: %v", err)
	}
	q := loc.Query()
	if q.Get("state") == "" || q.Get("nonce") == "" || q.Get("code_challenge") == "" || q.Get("code_challenge_method") != "S256" {
		t.Fatalf("missing PKCE/state/nonce params: %s", loc.String())
	}
	flow := extractCookieValue(&c.Response.Header, "o2router_oidc_flow")
	if flow == "" {
		t.Fatal("missing encrypted flow cookie")
	}
	return flow, loc
}

// callback delivers the IdP's redirect back to the dashboard.
func callback(handler fasthttp.RequestHandler, flow, code, state string) *fasthttp.RequestCtx {
	var c fasthttp.RequestCtx
	c.Request.Header.SetMethod(fasthttp.MethodGet)
	c.Request.SetRequestURI("/auth/callback?" + url.Values{"code": {code}, "state": {state}}.Encode())
	c.Request.Header.SetCookie("o2router_oidc_flow", flow)
	handler(&c)
	return &c
}

// signIn runs the OIDC login and callback against idp and returns the session cookie.
func signIn(t *testing.T, idp *mockOIDC, handler fasthttp.RequestHandler, code string) string {
	t.Helper()
	sess, _ := signInCookie(t, idp, handler, code)
	return sess
}

// signInCookie is signIn that also returns the session cookie's expiry.
func signInCookie(t *testing.T, idp *mockOIDC, handler fasthttp.RequestHandler, code string) (string, time.Time) {
	t.Helper()
	flow, loc := login(t, handler)
	idp.mu.Lock()
	idp.nonces[code] = loc.Query().Get("nonce")
	idp.mu.Unlock()
	cbCtx := callback(handler, flow, code, loc.Query().Get("state"))
	if cbCtx.Response.StatusCode() != fasthttp.StatusFound {
		t.Fatalf("expected 302 from /auth/callback, got %d: %s", cbCtx.Response.StatusCode(), cbCtx.Response.Body())
	}
	if gotLoc := string(cbCtx.Response.Header.Peek("Location")); gotLoc != "/workspace/guardrails" {
		t.Fatalf("expected redirect to /workspace/guardrails, got %q", gotLoc)
	}
	c := fasthttp.AcquireCookie()
	defer fasthttp.ReleaseCookie(c)
	if err := c.ParseBytes(cbCtx.Response.Header.PeekCookie("o2router_session")); err != nil || len(c.Value()) == 0 {
		t.Fatal("missing encrypted session cookie")
	}
	return string(c.Value()), c.Expire()
}

func do(handler fasthttp.RequestHandler, method, uri, session string, headers map[string]string) *fasthttp.RequestCtx {
	var ctx fasthttp.RequestCtx
	ctx.Request.Header.SetMethod(method)
	ctx.Request.SetRequestURI(uri)
	if session != "" {
		ctx.Request.Header.SetCookie("o2router_session", session)
	}
	for k, v := range headers {
		ctx.Request.Header.Set(k, v)
	}
	handler(&ctx)
	return &ctx
}

func testConfig(issuer string) auth.Config {
	return auth.Config{
		Enabled:       true,
		Issuer:        issuer,
		ClientID:      "o2router-client",
		ClientSecret:  "secret",
		RedirectURL:   "http://localhost:8082/auth/callback",
		CookieSecret:  "super-secret-cookie-encryption-key",
		AllowedEmails: []string{"admin@example.com"},
		SetupToken:    "bff-held-setup-token",
	}
}

func TestBFF_LoginCSRFAndUpstreamCredential(t *testing.T) {
	t.Parallel()

	idp := newMockOIDC(t, "admin@example.com", []string{"platform-admins"})
	m, err := auth.New(testConfig(idp.srv.URL), idp.srv.Client(), slog.Default())
	if err != nil {
		t.Fatalf("auth.New: %v", err)
	}

	var seen fasthttp.RequestHeader
	upstream := func(ctx *fasthttp.RequestCtx) {
		ctx.Request.Header.CopyTo(&seen)
		ctx.SetStatusCode(fasthttp.StatusOK)
		ctx.SetBodyString(`{"ok":true}`)
	}
	handler := m.Wrap(upstream)

	// Unauthenticated /api, /ws and pages never reach the upstream.
	if c := do(handler, fasthttp.MethodGet, "/api/providers", "", nil); c.Response.StatusCode() != fasthttp.StatusUnauthorized {
		t.Fatalf("unauthenticated /api: got %d, want 401", c.Response.StatusCode())
	}
	if c := do(handler, fasthttp.MethodGet, "/ws", "", nil); c.Response.StatusCode() != fasthttp.StatusUnauthorized {
		t.Fatalf("unauthenticated /ws: got %d, want 401", c.Response.StatusCode())
	}
	if c := do(handler, fasthttp.MethodGet, "/v1/chat/completions", "", nil); c.Response.StatusCode() != fasthttp.StatusFound {
		t.Fatalf("unauthenticated page: got %d, want a redirect to /login", c.Response.StatusCode())
	}

	sess := signIn(t, idp, handler, "code-abc")

	// A cross-site mutation is refused.
	if c := do(handler, fasthttp.MethodPost, "/api/providers", sess, map[string]string{"Sec-Fetch-Site": "cross-site"}); c.Response.StatusCode() != fasthttp.StatusForbidden {
		t.Fatalf("cross-site POST: got %d, want 403", c.Response.StatusCode())
	}

	// A same-origin mutation reaches the upstream with only the BFF credential and
	// the verified actor, whatever the browser sent.
	c := do(handler, fasthttp.MethodPost, "/api/providers", sess, map[string]string{
		"Sec-Fetch-Site":         "same-origin",
		"Authorization":          "Bearer spoofed-client-token",
		"X-O2Router-Actor-Sub":   "spoofed-sub",
		"X-O2Router-Actor-Email": "spoofed@example.com",
		"X-O2Router-Actor-Role":  "owner",
	})
	if c.Response.StatusCode() != fasthttp.StatusOK {
		t.Fatalf("authenticated POST: got %d", c.Response.StatusCode())
	}
	if got := string(seen.Peek("X-Bifrost-Setup-Token")); got != "bff-held-setup-token" {
		t.Fatalf("setup token = %q", got)
	}
	if got := string(seen.Peek("Authorization")); got != "" {
		t.Fatalf("client Authorization forwarded: %q", got)
	}
	if got := string(seen.Peek(fasthttp.HeaderCookie)); got != "" {
		t.Fatalf("browser cookies forwarded: %q", got)
	}
	if sub, email := string(seen.Peek(auth.ActorSubHeader)), string(seen.Peek(auth.ActorEmailHeader)); sub != "user-123" || email != "admin@example.com" {
		t.Fatalf("actor headers = %q %q, want the verified session", sub, email)
	}
	if got := seen.Peek("X-O2Router-Actor-Role"); len(got) != 0 {
		t.Fatalf("inbound actor header survived: %q", got)
	}

	// /api/o2router/me answers from the session; /api/o2router/status and audit go upstream.
	if c := do(handler, fasthttp.MethodGet, "/api/o2router/me", sess, nil); !strings.Contains(string(c.Response.Body()), `"auth_mode":"oidc"`) {
		t.Fatalf("/api/o2router/me: %s", c.Response.Body())
	}
	for _, p := range []string{"/api/o2router/status", "/api/o2router/audit"} {
		if c := do(handler, fasthttp.MethodGet, p, sess, nil); string(c.Response.Body()) != `{"ok":true}` {
			t.Fatalf("%s did not reach the upstream: %s", p, c.Response.Body())
		}
	}

	// Encoded path traversal is refused before auth.
	if c := do(handler, fasthttp.MethodGet, "/api/providers/x%2F..%2F..%2F..%2Fv1%2Fmodels", "", nil); c.Response.StatusCode() != fasthttp.StatusBadRequest {
		t.Fatalf("encoded traversal: got %d, want 400", c.Response.StatusCode())
	}

	// A TAB in goto cannot create an open redirect.
	if c := do(handler, fasthttp.MethodGet, "/login?goto=/%09/evil.example", sess, nil); string(c.Response.Header.Peek("Location")) != "/workspace/dashboard" {
		t.Fatalf("TAB goto: got %q", c.Response.Header.Peek("Location"))
	}
}

// The dashboard must sign users in when Go enforces FIPS 140-3. That mode is
// set only at process start, so the test runs itself again with it on.
func TestBFF_FIPS140Only(t *testing.T) {
	t.Parallel()
	if !fips140.Enforced() {
		if os.Getenv("O2ROUTER_FIPS140_CHILD") != "" {
			t.Fatal("GODEBUG=fips140=only did not take effect")
		}
		cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestBFF_FIPS140Only$", "-test.count=1")
		cmd.Env = append(os.Environ(), "GODEBUG=fips140=only", "O2ROUTER_FIPS140_CHILD=1")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("under GODEBUG=fips140=only: %v\n%s", err, out)
		}
		return
	}
	idp := newMockOIDC(t, "admin@example.com", nil)
	m, err := auth.New(testConfig(idp.srv.URL), idp.srv.Client(), slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatalf("auth.New: %v", err)
	}
	handler := m.Wrap(func(*fasthttp.RequestCtx) {})
	sess := signIn(t, idp, handler, "code-fips")
	if c := do(handler, fasthttp.MethodPost, "/api/session/ws-ticket", sess, map[string]string{"Sec-Fetch-Site": "same-origin"}); c.Response.StatusCode() != fasthttp.StatusOK {
		t.Fatalf("ws-ticket: %d %s", c.Response.StatusCode(), c.Response.Body())
	}
}

func TestBFF_WebSocketTicket(t *testing.T) {
	t.Parallel()

	idp := newMockOIDC(t, "admin@example.com", nil)
	m, err := auth.New(testConfig(idp.srv.URL), idp.srv.Client(), slog.Default())
	if err != nil {
		t.Fatalf("auth.New: %v", err)
	}
	var reached int
	var seenURI string
	handler := m.Wrap(func(ctx *fasthttp.RequestCtx) {
		reached++
		seenURI = string(ctx.Request.RequestURI())
	})
	sess := signIn(t, idp, handler, "code-ws")

	c := do(handler, fasthttp.MethodPost, "/api/session/ws-ticket", sess, map[string]string{"Sec-Fetch-Site": "same-origin"})
	var body struct{ Ticket string }
	if err := json.Unmarshal(c.Response.Body(), &body); err != nil || body.Ticket == "" {
		t.Fatalf("ws-ticket: %d %s", c.Response.StatusCode(), c.Response.Body())
	}
	if reached != 0 {
		t.Fatal("ws-ticket reached the upstream")
	}

	c = do(handler, fasthttp.MethodGet, "/ws?ticket="+url.QueryEscape(body.Ticket), sess, nil)
	if reached != 1 || seenURI != "/ws" {
		t.Fatalf("ticketed /ws: status %d, upstream saw %q", c.Response.StatusCode(), seenURI)
	}
	if c := do(handler, fasthttp.MethodGet, "/ws?ticket="+url.QueryEscape(body.Ticket), sess, nil); c.Response.StatusCode() != fasthttp.StatusUnauthorized || reached != 1 {
		t.Fatalf("reused ticket: got %d", c.Response.StatusCode())
	}
	if c := do(handler, fasthttp.MethodGet, "/ws?ticket=forged", sess, nil); c.Response.StatusCode() != fasthttp.StatusUnauthorized || reached != 1 {
		t.Fatalf("forged ticket: got %d", c.Response.StatusCode())
	}
	if do(handler, fasthttp.MethodGet, "/ws", sess, nil); reached != 2 {
		t.Fatal("session cookie alone did not open /ws")
	}
}

// UI servers that share cookie_secret accept each other's sessions and
// WebSocket tickets, with no shared store and no sticky sessions.
func TestBFF_WebSocketTicketAcrossReplicas(t *testing.T) {
	t.Parallel()

	idp := newMockOIDC(t, "admin@example.com", nil)
	var replicas [2]fasthttp.RequestHandler
	var reached int
	for i := range replicas {
		m, err := auth.New(testConfig(idp.srv.URL), idp.srv.Client(), slog.Default())
		if err != nil {
			t.Fatalf("auth.New: %v", err)
		}
		t.Cleanup(func() { _ = m.Close() })
		if got := m.Status()["ws_tickets"]; got != auth.TicketsStateless {
			t.Fatalf("ws_tickets = %v", got)
		}
		replicas[i] = m.Wrap(func(*fasthttp.RequestCtx) { reached++ })
	}
	sess := signIn(t, idp, replicas[0], "code-replicas")
	c := do(replicas[0], fasthttp.MethodPost, "/api/session/ws-ticket", sess, map[string]string{"Sec-Fetch-Site": "same-origin"})
	var body struct{ Ticket string }
	if err := json.Unmarshal(c.Response.Body(), &body); err != nil || body.Ticket == "" {
		t.Fatalf("ws-ticket: %d %s", c.Response.StatusCode(), c.Response.Body())
	}
	if c := do(replicas[1], fasthttp.MethodGet, "/ws?ticket="+url.QueryEscape(body.Ticket), sess, nil); reached != 1 {
		t.Fatalf("replica B refused replica A's ticket: %d %s", c.Response.StatusCode(), c.Response.Body())
	}
	if c := do(replicas[1], fasthttp.MethodGet, "/ws?ticket="+url.QueryEscape(body.Ticket), sess, nil); c.Response.StatusCode() != fasthttp.StatusUnauthorized || reached != 1 {
		t.Fatalf("replica B accepted a replay: %d", c.Response.StatusCode())
	}
}

func TestBFF_AdminSessionBearerAndRefresh(t *testing.T) {
	t.Parallel()

	idp := newMockOIDC(t, "admin@example.com", nil)
	cfg := testConfig(idp.srv.URL)
	cfg.SetupToken = ""
	cfg.AdminUsername = "admin"
	cfg.AdminPassword = "pw"
	m, err := auth.New(cfg, idp.srv.Client(), slog.Default())
	if err != nil {
		t.Fatalf("auth.New: %v", err)
	}

	var mu sync.Mutex
	logins := 0
	valid := ""
	var seenAuth []string
	handler := m.Wrap(func(ctx *fasthttp.RequestCtx) {
		mu.Lock()
		defer mu.Unlock()
		if string(ctx.Path()) == "/api/session/login" {
			logins++
			valid = "tok-" + string(rune('0'+logins))
			ck := fasthttp.AcquireCookie()
			ck.SetKey("token")
			ck.SetValue(valid)
			ctx.Response.Header.SetCookie(ck)
			fasthttp.ReleaseCookie(ck)
			return
		}
		seenAuth = append(seenAuth, string(ctx.Request.Header.Peek("Authorization")))
		if string(ctx.Request.Header.Peek("Authorization")) != "Bearer "+valid {
			ctx.SetStatusCode(fasthttp.StatusUnauthorized)
		}
	})
	sess := signIn(t, idp, handler, "code-pw")

	if c := do(handler, fasthttp.MethodGet, "/api/providers", sess, nil); c.Response.StatusCode() != fasthttp.StatusOK {
		t.Fatalf("first call: got %d", c.Response.StatusCode())
	}
	// Expire the cached upstream session: the BFF logs in again and retries once.
	mu.Lock()
	valid = "rotated"
	mu.Unlock()
	if c := do(handler, fasthttp.MethodGet, "/api/providers", sess, nil); c.Response.StatusCode() != fasthttp.StatusOK {
		t.Fatalf("after expiry: got %d", c.Response.StatusCode())
	}
	if logins != 2 || len(seenAuth) != 3 || seenAuth[0] != "Bearer tok-1" || seenAuth[2] != "Bearer tok-2" {
		t.Fatalf("logins=%d auth=%v", logins, seenAuth)
	}
}

func TestBFF_SecurityDefaultsAndUnverifiedEmailRejected(t *testing.T) {
	t.Parallel()

	// Missing upstream credential must fail closed at startup.
	if _, err := auth.New(auth.Config{
		Enabled:       true,
		Issuer:        "https://idp.example.com",
		ClientID:      "o2router",
		RedirectURL:   "https://gw.example.com/auth/callback",
		CookieSecret:  "super-secret-cookie-encryption-key",
		AllowedEmails: []string{"admin@example.com"},
	}, nil, slog.Default()); err == nil {
		t.Fatal("expected auth.New to reject missing upstream credential")
	}

	// HTTPS redirect_url defaults secure_cookies to true when unset.
	httpsMW, err := auth.New(auth.Config{
		Enabled:       true,
		Issuer:        "https://idp.example.com",
		ClientID:      "o2router",
		RedirectURL:   "https://gw.example.com/auth/callback",
		CookieSecret:  "super-secret-cookie-encryption-key",
		AllowedEmails: []string{"admin@example.com"},
		SetupToken:    "tok",
	}, nil, slog.Default())
	if err != nil {
		t.Fatalf("auth.New https: %v", err)
	}
	if sc, _ := httpsMW.Status()["secure_cookies"].(bool); !sc {
		t.Fatal("expected secure_cookies to default true for https redirect_url")
	}

	// Unverified email claim must NOT match AllowedEmails.
	idp := newMockOIDC(t, "admin@example.com", nil)
	idp.unverified = true
	m, err := auth.New(testConfig(idp.srv.URL), idp.srv.Client(), slog.Default())
	if err != nil {
		t.Fatalf("auth.New: %v", err)
	}
	h := m.Wrap(func(ctx *fasthttp.RequestCtx) { ctx.SetStatusCode(fasthttp.StatusOK) })
	flow, loc := login(t, h)
	idp.mu.Lock()
	idp.nonces["c1"] = loc.Query().Get("nonce")
	idp.mu.Unlock()
	cb := callback(h, flow, "c1", loc.Query().Get("state"))
	if cb.Response.StatusCode() != fasthttp.StatusForbidden {
		t.Fatalf("expected 403 for unverified email claim, got %d: %s", cb.Response.StatusCode(), string(cb.Response.Body()))
	}
}

// The callback refuses a response from another sign-in and ID tokens made
// without the IdP's private key.
func TestBFF_CallbackRejectsForgeries(t *testing.T) {
	t.Parallel()
	idp := newMockOIDC(t, "admin@example.com", nil)
	m, err := auth.New(testConfig(idp.srv.URL), idp.srv.Client(), slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatalf("auth.New: %v", err)
	}
	handler := m.Wrap(func(*fasthttp.RequestCtx) {})

	der, err := x509.MarshalPKIXPublicKey(&idp.key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	publicPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
	other, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	unsigned := func(claims map[string]any) (string, error) {
		payload, err := json.Marshal(claims)
		enc := base64.RawURLEncoding.EncodeToString
		return enc([]byte(`{"alg":"none"}`)) + "." + enc(payload) + ".", err
	}
	for name, tc := range map[string]struct {
		state, nonce string // replace the real ones when set
		forge        func(map[string]any) (string, error)
		want         string
	}{
		"state mismatch":                      {state: "another-sign-in", want: "state_mismatch"},
		"nonce mismatch":                      {nonce: "another-sign-in", want: "nonce_mismatch"},
		"alg none":                            {forge: unsigned, want: "invalid_id_token"},
		"HS256 keyed with the RSA public key": {forge: signWith(jose.HS256, publicPEM, idp.kid), want: "invalid_id_token"},
		"no kid, signed by another key":       {forge: signWith(jose.RS256, other, ""), want: "invalid_id_token"},
	} {
		flow, loc := login(t, handler)
		state, nonce := loc.Query().Get("state"), loc.Query().Get("nonce")
		if tc.state != "" {
			state = tc.state
		}
		if tc.nonce != "" {
			nonce = tc.nonce
		}
		idp.mu.Lock()
		idp.nonces[name], idp.forge = nonce, tc.forge
		idp.mu.Unlock()
		c := callback(handler, flow, name, state)
		var body struct {
			Error struct{ Code string } `json:"error"`
		}
		_ = json.Unmarshal(c.Response.Body(), &body)
		if body.Error.Code != tc.want || extractCookieValue(&c.Response.Header, "o2router_session") != "" {
			t.Errorf("%s: %d %s, want %s and no session", name, c.Response.StatusCode(), c.Response.Body(), tc.want)
		}
	}
}

// mockoidc acts as an independent OP: it validates the authorization request
// and checks the PKCE verifier against the challenge at its token endpoint.
func TestBFF_PKCECompletesWithAnIndependentOP(t *testing.T) {
	t.Parallel()
	op, err := mockoidc.Run()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = op.Shutdown() })
	cfg := testConfig(op.Issuer())
	cfg.ClientID, cfg.ClientSecret = op.ClientID, op.ClientSecret
	m, err := auth.New(cfg, http.DefaultClient, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatalf("auth.New: %v", err)
	}
	handler := m.Wrap(func(*fasthttp.RequestCtx) {})

	// authorize sends the browser to the OP and returns where the OP sends it back.
	authorize := func(loc *url.URL) url.Values {
		t.Helper()
		op.QueueUser(&mockoidc.MockUser{Subject: "user-123", Email: "admin@example.com", EmailVerified: true})
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, loc.String(), nil)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := http.DefaultTransport.RoundTrip(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		back, err := url.Parse(resp.Header.Get("Location"))
		if err != nil || resp.StatusCode != http.StatusFound || !strings.HasPrefix(back.String(), cfg.RedirectURL+"?") {
			t.Fatalf("OP refused the authorization request: %d %q", resp.StatusCode, back)
		}
		return back.Query()
	}

	flow, loc := login(t, handler)
	back := authorize(loc)
	c := callback(handler, flow, back.Get("code"), back.Get("state"))
	if c.Response.StatusCode() != fasthttp.StatusFound || extractCookieValue(&c.Response.Header, "o2router_session") == "" {
		t.Fatalf("sign-in: %d %s", c.Response.StatusCode(), c.Response.Body())
	}

	// A code issued to one sign-in cannot finish another: its verifier does not
	// match the challenge the code was bound to.
	flowA, locA := login(t, handler)
	_, locB := login(t, handler)
	backB := authorize(locB)
	c = callback(handler, flowA, backB.Get("code"), locA.Query().Get("state"))
	if !strings.Contains(string(c.Response.Body()), "token_exchange_failed") {
		t.Fatalf("code from another sign-in: %d %s", c.Response.StatusCode(), c.Response.Body())
	}
}

func extractCookieValue(h *fasthttp.ResponseHeader, name string) string {
	raw := h.PeekCookie(name)
	if len(raw) == 0 {
		return ""
	}
	c := fasthttp.AcquireCookie()
	defer fasthttp.ReleaseCookie(c)
	if err := c.ParseBytes(raw); err != nil {
		return ""
	}
	return string(c.Value())
}

func TestBFF_UnverifiedEmailNeverNamesActor(t *testing.T) {
	t.Parallel()

	idp := newMockOIDC(t, "cfo@example.com", []string{"platform-admins"})
	idp.unverified = true
	cfg := testConfig(idp.srv.URL)
	cfg.AllowedEmails = nil
	cfg.AdminClaim = "groups"
	cfg.AdminValues = []string{"platform-admins"}
	m, err := auth.New(cfg, idp.srv.Client(), slog.Default())
	if err != nil {
		t.Fatalf("auth.New: %v", err)
	}
	var seen fasthttp.RequestHeader
	handler := m.Wrap(func(ctx *fasthttp.RequestCtx) { ctx.Request.Header.CopyTo(&seen) })
	sess := signIn(t, idp, handler, "code-unverified")

	do(handler, fasthttp.MethodGet, "/api/providers", sess, nil)
	if sub, email := string(seen.Peek(auth.ActorSubHeader)), seen.Peek(auth.ActorEmailHeader); sub != "user-123" || len(email) != 0 {
		t.Fatalf("actor = %q %q, want the subject only", sub, email)
	}
}

func TestBFF_StrictCSRF(t *testing.T) {
	t.Parallel()

	idp := newMockOIDC(t, "admin@example.com", nil)
	for _, strict := range []bool{false, true} {
		cfg := testConfig(idp.srv.URL)
		cfg.StrictCSRF = strict
		m, err := auth.New(cfg, idp.srv.Client(), slog.Default())
		if err != nil {
			t.Fatalf("auth.New: %v", err)
		}
		handler := m.Wrap(func(*fasthttp.RequestCtx) {})
		sess := signIn(t, idp, handler, "code-csrf")
		none := fasthttp.StatusOK
		if strict {
			none = fasthttp.StatusForbidden
		}
		for site, want := range map[string]int{
			"same-origin": fasthttp.StatusOK,
			"none":        none,
			"same-site":   fasthttp.StatusForbidden,
			"cross-site":  fasthttp.StatusForbidden,
			"":            fasthttp.StatusForbidden,
		} {
			headers := map[string]string{}
			if site != "" {
				headers["Sec-Fetch-Site"] = site
			}
			if c := do(handler, fasthttp.MethodPost, "/api/providers", sess, headers); c.Response.StatusCode() != want {
				t.Errorf("strict=%v Sec-Fetch-Site %q: got %d, want %d", strict, site, c.Response.StatusCode(), want)
			}
		}
	}
}

func TestBFF_RPInitiatedLogout(t *testing.T) {
	t.Parallel()

	logout := func(t *testing.T, m *auth.Middleware) (string, string) {
		t.Helper()
		handler := m.Wrap(func(*fasthttp.RequestCtx) {})
		c := do(handler, fasthttp.MethodGet, "/auth/logout", "", nil)
		if c.Response.StatusCode() != fasthttp.StatusFound {
			t.Fatalf("/auth/logout: got %d", c.Response.StatusCode())
		}
		if raw := c.Response.Header.PeekCookie("o2router_session"); !strings.Contains(string(raw), "expires=") {
			t.Fatalf("session cookie not cleared: %q", raw)
		}
		api := do(handler, fasthttp.MethodPost, "/api/session/logout", "", nil)
		var body struct {
			LogoutURL string `json:"logout_url"`
		}
		_ = json.Unmarshal(api.Response.Body(), &body)
		return string(c.Response.Header.Peek("Location")), body.LogoutURL
	}

	t.Run("redirects to the IdP", func(t *testing.T) {
		t.Parallel()
		idp := newMockOIDC(t, "admin@example.com", nil)
		idp.endSession = true
		cfg := testConfig(idp.srv.URL)
		cfg.RPInitiatedLogout = true
		m, err := auth.New(cfg, idp.srv.Client(), slog.Default())
		if err != nil {
			t.Fatal(err)
		}
		loc, apiURL := logout(t, m)
		u, err := url.Parse(loc)
		if err != nil || !strings.HasPrefix(loc, idp.srv.URL+"/logout?") {
			t.Fatalf("Location = %q, want the end_session_endpoint", loc)
		}
		q := u.Query()
		if q.Get("tenant") != "t1" || q.Get("client_id") != "o2router-client" || q.Get("post_logout_redirect_uri") != "http://localhost:8082/login" || q.Has("id_token_hint") {
			t.Fatalf("logout query = %v", q)
		}
		if apiURL != loc {
			t.Fatalf("API logout_url = %q, want %q", apiURL, loc)
		}
	})

	t.Run("explicit post_logout_redirect_uri", func(t *testing.T) {
		t.Parallel()
		idp := newMockOIDC(t, "admin@example.com", nil)
		idp.endSession = true
		cfg := testConfig(idp.srv.URL)
		cfg.RPInitiatedLogout = true
		cfg.PostLogoutRedirectURI = "https://dash.example.com/bye"
		m, err := auth.New(cfg, idp.srv.Client(), slog.Default())
		if err != nil {
			t.Fatal(err)
		}
		loc, _ := logout(t, m)
		if u, _ := url.Parse(loc); u.Query().Get("post_logout_redirect_uri") != "https://dash.example.com/bye" {
			t.Fatalf("Location = %q", loc)
		}
	})

	t.Run("stays local", func(t *testing.T) {
		t.Parallel()
		cases := map[string]func(*mockOIDC, *auth.Config){
			"off":             func(idp *mockOIDC, _ *auth.Config) { idp.endSession = true },
			"not advertised":  func(_ *mockOIDC, cfg *auth.Config) { cfg.RPInitiatedLogout = true },
			"IdP unreachable": func(idp *mockOIDC, cfg *auth.Config) { cfg.RPInitiatedLogout = true; idp.srv.Close() },
		}
		for name, setup := range cases {
			synctest.Test(t, func(t *testing.T) {
				idp := newMockOIDC(t, "admin@example.com", nil)
				cfg := testConfig(idp.srv.URL)
				setup(idp, &cfg)
				m, err := auth.New(cfg, idp.srv.Client(), slog.New(slog.DiscardHandler))
				if err != nil {
					t.Fatal(err)
				}
				if loc, apiURL := logout(t, m); loc != "/login" || apiURL != "" {
					t.Errorf("%s: Location %q, logout_url %q, want a local /login", name, loc, apiURL)
				}
			})
		}
	})
}

func TestBFF_URLScheme(t *testing.T) {
	t.Parallel()

	base := auth.Config{
		Enabled:       true,
		Issuer:        "https://idp.example.com",
		ClientID:      "o2router",
		RedirectURL:   "https://dash.example.com/auth/callback",
		CookieSecret:  "super-secret-cookie-encryption-key",
		AllowedEmails: []string{"admin@example.com"},
		SetupToken:    "tok",
	}
	for name, c := range map[string]struct {
		edit func(*auth.Config)
		ok   bool
	}{
		"https":                         {func(*auth.Config) {}, true},
		"http issuer":                   {func(c *auth.Config) { c.Issuer = "http://idp.internal" }, true},
		"http redirect_url":             {func(c *auth.Config) { c.RedirectURL = "http://dash.internal/auth/callback" }, true},
		"http post_logout_redirect_uri": {func(c *auth.Config) { c.PostLogoutRedirectURI = "http://dash.internal/" }, true},
		"relative redirect_url":         {func(c *auth.Config) { c.RedirectURL = "/auth/callback" }, false},
		"ftp post_logout_redirect_uri":  {func(c *auth.Config) { c.PostLogoutRedirectURI = "ftp://dash.internal/" }, false},
	} {
		cfg := base
		c.edit(&cfg)
		_, err := auth.New(cfg, nil, slog.Default())
		if (err == nil) != c.ok {
			t.Errorf("%s: err = %v, want ok=%v", name, err, c.ok)
		}
	}
}

func TestBFF_RefusesNonHTTPTokenEndpoint(t *testing.T) {
	t.Parallel()

	idp := newMockOIDC(t, "admin@example.com", nil)
	idp.tokenURL = "ftp://idp.example.com/token"
	m, err := auth.New(testConfig(idp.srv.URL), idp.srv.Client(), slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	if c := do(m.Wrap(func(*fasthttp.RequestCtx) {}), fasthttp.MethodGet, "/login", "", nil); c.Response.StatusCode() != fasthttp.StatusBadGateway {
		t.Fatalf("/login with an ftp token_endpoint: got %d, want 502", c.Response.StatusCode())
	}
}

func TestBFF_CapSessionToIDToken(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name       string
		capOn      bool
		sessionTTL time.Duration
		idTokenTTL time.Duration
		want       time.Duration
	}{
		{"off keeps session_ttl", false, 0, 5 * time.Minute, 8 * time.Hour},
		{"short ID token wins", true, 0, 5 * time.Minute, 5 * time.Minute},
		{"short session_ttl wins", true, time.Hour, 24 * time.Hour, time.Hour},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				idp := newMockOIDC(t, "admin@example.com", nil)
				idp.idTokenTTL = tc.idTokenTTL
				cfg := testConfig(idp.srv.URL)
				cfg.SessionTTL = tc.sessionTTL
				cfg.CapSessionToIDToken = tc.capOn
				m, err := auth.New(cfg, idp.srv.Client(), slog.Default())
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = m.Close() })
				handler := m.Wrap(func(*fasthttp.RequestCtx) {})

				want := time.Now().Add(tc.want)
				sess, exp := signInCookie(t, idp, handler, "code-cap")
				if !exp.Equal(want) {
					t.Fatalf("cookie expires at %v, want %v", exp, want)
				}
				time.Sleep(time.Until(want) - time.Nanosecond)
				if got := do(handler, fasthttp.MethodGet, "/api/providers", sess, nil).Response.StatusCode(); got != fasthttp.StatusOK {
					t.Fatalf("just before expiry: got %d, want 200", got)
				}
				time.Sleep(time.Nanosecond)
				if got := do(handler, fasthttp.MethodGet, "/api/providers", sess, nil).Response.StatusCode(); got != fasthttp.StatusUnauthorized {
					t.Fatalf("at expiry: got %d, want 401", got)
				}
			})
		})
	}
}
