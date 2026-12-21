package auth_test

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"net"
	"strings"
	"testing"

	"github.com/valyala/fasthttp"
	"go.opentelemetry.io/otel/attribute"

	"github.com/ahmedabdou14/o2router/dashboard/auth"
	"github.com/ahmedabdou14/o2router/internal/cfgutil"
	"github.com/ahmedabdou14/o2router/internal/metrictest"
)

func trustedConfig() auth.Config {
	return auth.Config{
		Enabled:  true,
		AuthMode: auth.AuthModeTrustedHeaders,
		TrustedHeaders: &auth.TrustedHeadersConfig{
			Preset:         "authelia",
			TrustedProxies: []string{"10.0.0.0/8"},
		},
		RoleBindings: []auth.RoleBinding{
			{Roles: []string{"auditor"}, Groups: []string{"auditors"}},
			{Roles: []string{"viewer"}, Emails: []string{"viewer@example.com"}},
			{Roles: []string{"secret-reader"}, Subjects: []string{"vault-admin"}},
		},
		CustomRoles:   map[string][]string{"secret-reader": {"governance:read", "virtual_keys:read_secrets"}},
		AllowedEmails: []string{"root@example.com"},
		SetupToken:    "bff-held-setup-token",
	}
}

func fromPeer(handler fasthttp.RequestHandler, ip, method, uri string, headers map[string]string, repeated ...[2]string) *fasthttp.RequestCtx {
	var ctx fasthttp.RequestCtx
	ctx.Init(&fasthttp.Request{}, &net.TCPAddr{IP: net.ParseIP(ip), Port: 40000}, nil)
	ctx.Request.Header.SetMethod(method)
	ctx.Request.SetRequestURI(uri)
	for k, v := range headers {
		ctx.Request.Header.Set(k, v)
	}
	for _, kv := range repeated {
		ctx.Request.Header.Add(kv[0], kv[1])
	}
	handler(&ctx)
	return &ctx
}

func errCode(ctx *fasthttp.RequestCtx) string {
	var body struct {
		Error struct{ Code string } `json:"error"`
	}
	_ = json.Unmarshal(ctx.Response.Body(), &body)
	return body.Error.Code
}

func TestTrustedHeaders_PrincipalRolesAndStripping(t *testing.T) {
	t.Parallel()
	rec := metrictest.New(t)
	m, err := auth.New(trustedConfig(), nil, slog.New(slog.DiscardHandler), auth.WithMeter(rec))
	if err != nil {
		t.Fatal(err)
	}
	var seen fasthttp.RequestHeader
	reached := 0
	h := m.Wrap(func(ctx *fasthttp.RequestCtx) {
		reached++
		ctx.Request.Header.CopyTo(&seen)
		ctx.SetBodyString(`{"ok":true}`)
	})
	auditor := map[string]string{"Remote-User": "alice", "Remote-Email": "alice@example.com"}

	// Identity headers from a peer outside trusted_proxies are refused, whatever
	// X-Forwarded-For claims.
	untrusted := map[string]string{"Remote-User": "alice", "Remote-Groups": "auditors", "X-Forwarded-For": "10.1.1.1"}
	if c := fromPeer(h, "192.168.1.5", "GET", "/api/logs", untrusted); c.Response.StatusCode() != 403 || errCode(c) != "untrusted_proxy" {
		t.Fatalf("untrusted peer: %d %s", c.Response.StatusCode(), c.Response.Body())
	}
	if c := fromPeer(h, "10.1.2.3", "GET", "/api/logs", nil); c.Response.StatusCode() != 401 {
		t.Fatalf("no user: %d", c.Response.StatusCode())
	}
	if c := fromPeer(h, "10.1.2.3", "GET", "/workspace/logs", nil); c.Response.StatusCode() != 401 {
		t.Fatalf("no user on a page: %d", c.Response.StatusCode())
	}
	if c := fromPeer(h, "10.1.2.3", "GET", "/api/logs", map[string]string{"Remote-User": "mallory"}); c.Response.StatusCode() != 403 || errCode(c) != "forbidden" {
		t.Fatalf("user without a role: %d", c.Response.StatusCode())
	}
	if reached != 0 {
		t.Fatalf("refused requests reached the upstream %d times", reached)
	}

	// Groups arrive comma-separated and on repeated lines; the identity headers
	// are removed and the actor headers carry the user.
	c := fromPeer(h, "10.1.2.3", "GET", "/api/logs", auditor, [2]string{"Remote-Groups", "dev, qa"}, [2]string{"Remote-Groups", "auditors"})
	if c.Response.StatusCode() != 200 {
		t.Fatalf("auditor GET /api/logs: %d %s", c.Response.StatusCode(), c.Response.Body())
	}
	for _, hdr := range []string{"Remote-User", "Remote-Email", "Remote-Groups"} {
		if v := seen.Peek(hdr); len(v) > 0 {
			t.Errorf("%s reached the upstream: %q", hdr, v)
		}
	}
	if sub, email, roles := string(seen.Peek(auth.ActorSubHeader)), string(seen.Peek(auth.ActorEmailHeader)), string(seen.Peek(auth.ActorRolesHeader)); sub != "alice" || email != "alice@example.com" || roles != "auditor" {
		t.Fatalf("actor headers = %q %q %q", sub, email, roles)
	}
	if got := string(seen.Peek("X-Bifrost-Setup-Token")); got != "bff-held-setup-token" {
		t.Fatalf("setup token = %q", got)
	}

	// /api/o2router/me reports the mode, roles and permissions.
	c = fromPeer(h, "10.1.2.3", "GET", "/api/o2router/me", map[string]string{"Remote-User": "bob", "Remote-Email": "bob@example.com", "Remote-Groups": "auditors"})
	var me struct {
		AuthMode    string   `json:"auth_mode"`
		Email       string   `json:"email"`
		Role        string   `json:"role"`
		Roles       []string `json:"roles"`
		Permissions []string `json:"permissions"`
	}
	if err := json.Unmarshal(c.Response.Body(), &me); err != nil || me.AuthMode != "trusted_headers" || me.Email != "bob@example.com" ||
		me.Role != "auditor" || len(me.Roles) != 1 || !strings.Contains(strings.Join(me.Permissions, ","), "audit:read") {
		t.Fatalf("/api/o2router/me: %s", c.Response.Body())
	}

	// With an email header configured, a username shaped like an email is not
	// an email, so it cannot match the admin allowlist.
	if c := fromPeer(h, "10.1.2.3", "GET", "/api/plugins", map[string]string{"Remote-User": "root@example.com"}); c.Response.StatusCode() != 403 {
		t.Fatalf("email-shaped username without an email: %d", c.Response.StatusCode())
	}

	// The legacy allowlist still grants admin, and roles combine.
	c = fromPeer(h, "10.1.2.3", "POST", "/api/plugins", map[string]string{"Remote-User": "root", "Remote-Email": "ROOT@example.com", "Remote-Groups": "auditors", "Sec-Fetch-Site": "same-origin"})
	if c.Response.StatusCode() != 200 || string(seen.Peek(auth.ActorRolesHeader)) != "admin,auditor" {
		t.Fatalf("admin POST /api/plugins: %d roles %q", c.Response.StatusCode(), seen.Peek(auth.ActorRolesHeader))
	}

	// CSRF still applies to header-authenticated mutations.
	if c := fromPeer(h, "10.1.2.3", "POST", "/api/plugins", map[string]string{"Remote-User": "root", "Remote-Email": "root@example.com"}); c.Response.StatusCode() != 403 || errCode(c) != "csrf_rejected" {
		t.Fatalf("cross-site POST: %d", c.Response.StatusCode())
	}

	// Sign-in routes have nothing to do.
	if c := fromPeer(h, "10.1.2.3", "GET", "/login?goto=/workspace/logs", auditor); string(c.Response.Header.Peek("Location")) != "/workspace/logs" {
		t.Fatalf("/login: %d %q", c.Response.StatusCode(), c.Response.Header.Peek("Location"))
	}

	st := m.Status()
	if st["auth_mode"] != "trusted_headers" || st["trusted_headers_preset"] != "authelia" || st["issuer"] != nil {
		t.Fatalf("status = %v", st)
	}
	if st["untrusted_proxy_total"] != int64(1) || st["rbac_denied_total"] != int64(2) || st["scrub_failed_total"] != int64(0) {
		t.Fatalf("counters = %v %v %v", st["untrusted_proxy_total"], st["rbac_denied_total"], st["scrub_failed_total"])
	}
	rec.Sum(t, "o2router.dashboard.auth.denials", "{request}", 1, attribute.String("reason", "untrusted_proxy"))
	rec.Sum(t, "o2router.dashboard.auth.denials", "{request}", 2, attribute.String("reason", "rbac_denied"))
}

// A signed-in user without a role is signed out as far as sign-in goes, so
// /login starts a new sign-in instead of bouncing back to a refused page.
func TestRBAC_UserWithoutRoleIsNotSignedIn(t *testing.T) {
	t.Parallel()
	idp := newMockOIDC(t, "ops@example.com", nil)
	cfg := testConfig(idp.srv.URL)
	cfg.CustomRoles = map[string][]string{"ops": {"logs:read"}}
	cfg.RoleBindings = []auth.RoleBinding{{Roles: []string{"ops"}, Emails: []string{"ops@example.com"}}}
	before, err := auth.New(cfg, idp.srv.Client(), slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	sess := signIn(t, idp, before.Wrap(func(*fasthttp.RequestCtx) {}), "code-ops")

	// The role is removed from the configuration.
	cfg.CustomRoles, cfg.RoleBindings = nil, nil
	m, err := auth.New(cfg, idp.srv.Client(), slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	h := m.Wrap(func(*fasthttp.RequestCtx) {})
	if c := do(h, "GET", "/login?goto=/workspace/logs", sess, nil); !strings.HasPrefix(string(c.Response.Header.Peek("Location")), idp.srv.URL) {
		t.Fatalf("/login: %d %q", c.Response.StatusCode(), c.Response.Header.Peek("Location"))
	}
	if c := do(h, "GET", "/api/session/is-auth-enabled", sess, nil); !strings.Contains(string(c.Response.Body()), `"has_valid_token":false`) {
		t.Fatalf("is-auth-enabled: %s", c.Response.Body())
	}
	for _, p := range []string{"/api/logs", "/workspace/logs"} {
		if c := do(h, "GET", p, sess, nil); c.Response.StatusCode() != 403 || errCode(c) != "forbidden" {
			t.Fatalf("GET %s: %d %s", p, c.Response.StatusCode(), c.Response.Body())
		}
	}
}

func TestRBAC_DeniesByRole(t *testing.T) {
	t.Parallel()
	m, err := auth.New(trustedConfig(), nil, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	reached := 0
	h := m.Wrap(func(_ *fasthttp.RequestCtx) { reached++ })
	viewer := map[string]string{"Remote-User": "v", "Remote-Email": "viewer@example.com", "Sec-Fetch-Site": "same-origin"}
	for _, c := range []struct{ method, path string }{
		{"GET", "/api/logs"},
		{"GET", "/api/logs/log-1"},
		{"GET", "/api/o2router/audit"},
		{"GET", "/api/governance/virtual-keys"},
		{"POST", "/api/session/ws-ticket"},
		{"GET", "/ws"},
		{"PUT", "/api/providers/openai"},
		{"GET", "/api/brand-new-route"},
	} {
		if got := fromPeer(h, "10.0.0.1", c.method, c.path, viewer); got.Response.StatusCode() != 403 || errCode(got) != "forbidden" {
			t.Errorf("viewer %s %s: %d %s", c.method, c.path, got.Response.StatusCode(), got.Response.Body())
		}
	}
	if reached != 0 {
		t.Fatalf("denied requests reached the upstream %d times", reached)
	}
	if got := m.Status()["rbac_denied_total"]; got != int64(8) {
		t.Fatalf("rbac_denied_total = %v", got)
	}
	// The UI shell calls these on every page, so a viewer must reach them.
	boot := []string{
		"/api/session/is-auth-enabled", "/api/o2router/me", "/api/version", "/api/config?from_db=false",
		"/api/notifications", "/api/logs/dashboard",
	}
	for _, p := range append(boot, "/api/providers", "/workspace/dashboard") {
		if got := fromPeer(h, "10.0.0.1", "GET", p, viewer); got.Response.StatusCode() != 200 {
			t.Errorf("viewer GET %s: %d %s", p, got.Response.StatusCode(), got.Response.Body())
		}
	}
	if got := fromPeer(h, "10.0.0.1", "PUT", "/api/config", viewer); got.Response.StatusCode() != 403 {
		t.Errorf("viewer PUT /api/config: %d", got.Response.StatusCode())
	}
}

func TestRBAC_RedactsVirtualKeys(t *testing.T) {
	t.Parallel()
	m, err := auth.New(trustedConfig(), nil, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	const vks = `{"virtual_keys":[{"id":"vk1","name":"ci","value":"sk-bf-live-secret"}],"count":1}`
	var acceptEncoding string
	body, encoding, status, stream := vks, "", 200, false
	h := m.Wrap(func(ctx *fasthttp.RequestCtx) {
		acceptEncoding = string(ctx.Request.Header.Peek(fasthttp.HeaderAcceptEncoding))
		ctx.SetStatusCode(status)
		ctx.SetContentType("application/json")
		if encoding != "" {
			ctx.Response.Header.Set(fasthttp.HeaderContentEncoding, encoding)
		}
		if stream {
			ctx.Response.SetBodyStream(bytes.NewReader([]byte(body)), len(body))
		} else {
			ctx.SetBodyString(body)
		}
	})
	auditor := map[string]string{"Remote-User": "a", "Remote-Groups": "auditors", "Accept-Encoding": "gzip, br"}
	secrets := map[string]string{"Remote-User": "vault-admin", "Accept-Encoding": "gzip"}

	for _, s := range []bool{false, true} {
		stream = s
		c := fromPeer(h, "10.0.0.1", "GET", "/api/governance/virtual-keys?from_memory=true", auditor)
		got := string(c.Response.Body())
		if c.Response.StatusCode() != 200 || strings.Contains(got, "sk-bf-") || !strings.Contains(got, `"value":"<redacted>"`) || !strings.Contains(got, `"name":"ci"`) {
			t.Fatalf("auditor (stream %v): %d %s", s, c.Response.StatusCode(), got)
		}
		if acceptEncoding != "" {
			t.Fatalf("Accept-Encoding reached the upstream: %q", acceptEncoding)
		}
	}
	stream = false

	if c := fromPeer(h, "10.0.0.1", "GET", "/api/governance/virtual-keys", secrets); !strings.Contains(string(c.Response.Body()), "sk-bf-live-secret") || acceptEncoding != "gzip" {
		t.Fatalf("read_secrets role: %s (Accept-Encoding %q)", c.Response.Body(), acceptEncoding)
	}

	// Anything that cannot be redacted is withheld.
	for name, tc := range map[string]struct{ body, encoding string }{
		"not json":   {body: `sk-bf-live-secret`},
		"compressed": {body: vks, encoding: "gzip"},
	} {
		body, encoding = tc.body, tc.encoding
		c := fromPeer(h, "10.0.0.1", "GET", "/api/governance/teams", auditor)
		if c.Response.StatusCode() != 502 || errCode(c) != "scrub_failed" || strings.Contains(string(c.Response.Body()), "sk-bf-") {
			t.Errorf("%s: %d %s", name, c.Response.StatusCode(), c.Response.Body())
		}
	}

	// Error answers without a key pass through unchanged.
	body, encoding, status = `{"error": {"message": "not found"}}`, "", 404
	if c := fromPeer(h, "10.0.0.1", "GET", "/api/governance/teams/t1", auditor); c.Response.StatusCode() != 404 || string(c.Response.Body()) != body {
		t.Fatalf("404: %d %s", c.Response.StatusCode(), c.Response.Body())
	}
	// Error answers holding a key are redacted, or withheld when not JSON.
	body, status = `{"error":{"message":"duplicate key sk-bf-secret"}}`, 500
	if c := fromPeer(h, "10.0.0.1", "GET", "/api/governance/teams", auditor); c.Response.StatusCode() != 500 || strings.Contains(string(c.Response.Body()), "sk-bf-") {
		t.Fatalf("500 JSON: %d %s", c.Response.StatusCode(), c.Response.Body())
	}
	body = `duplicate key sk-bf-secret`
	if c := fromPeer(h, "10.0.0.1", "GET", "/api/governance/teams", auditor); c.Response.StatusCode() != 502 || errCode(c) != "scrub_failed" {
		t.Fatalf("500 text: %d %s", c.Response.StatusCode(), c.Response.Body())
	}
	if got := m.Status()["scrub_failed_total"]; got != int64(3) {
		t.Fatalf("scrub_failed_total = %v", got)
	}
}

func TestConfigValidation(t *testing.T) {
	t.Parallel()
	cases := map[string]func(*auth.Config){
		"unknown auth_mode":       func(c *auth.Config) { c.AuthMode = "saml" },
		"missing trusted_proxies": func(c *auth.Config) { c.TrustedHeaders.TrustedProxies = nil },
		"mapped proxy CIDR":       func(c *auth.Config) { c.TrustedHeaders.TrustedProxies = []string{"::ffff:10.0.0.0/104"} },
		"proxy CIDR host bits":    func(c *auth.Config) { c.TrustedHeaders.TrustedProxies = []string{"10.0.0.1/8"} },
		"catch-all proxy":         func(c *auth.Config) { c.TrustedHeaders.TrustedProxies = []string{"0.0.0.0/0"} },
		"unknown preset":          func(c *auth.Config) { c.TrustedHeaders.Preset = "nginx" },
		"no subject header":       func(c *auth.Config) { c.TrustedHeaders.Preset = "" },
		"actor header as subject": func(c *auth.Config) { c.TrustedHeaders.SubjectHeader = "X-O2Router-Actor-Sub" },
		"missing block":           func(c *auth.Config) { c.TrustedHeaders = nil },
		"oidc field":              func(c *auth.Config) { c.Issuer = "https://idp.example.com" },
		"admin_claim":             func(c *auth.Config) { c.AdminClaim, c.AdminValues = "groups", []string{"x"} },
		"cap_session_to_id_token": func(c *auth.Config) { c.CapSessionToIDToken = true },
		"claim binding": func(c *auth.Config) {
			c.RoleBindings[0] = auth.RoleBinding{Roles: []string{"viewer"}, Claim: "groups", Values: []string{"x"}}
		},
		"unknown role":            func(c *auth.Config) { c.RoleBindings[0].Roles = []string{"superuser"} },
		"binding without roles":   func(c *auth.Config) { c.RoleBindings[0].Roles = nil },
		"binding matches nobody":  func(c *auth.Config) { c.RoleBindings[0].Groups = nil },
		"custom role reuses name": func(c *auth.Config) { c.CustomRoles = map[string][]string{"viewer": {"status:read"}} },
		"custom role bad perm":    func(c *auth.Config) { c.CustomRoles["secret-reader"] = []string{"vk:read"} },
		"no bindings":             func(c *auth.Config) { c.RoleBindings, c.AllowedEmails, c.CustomRoles = nil, nil, nil },
		"no upstream credential":  func(c *auth.Config) { c.SetupToken = "" },
		"groups without a groups header": func(c *auth.Config) {
			c.TrustedHeaders.Preset = "tailscale"
		},
		"cloudflare fields on another preset": func(c *auth.Config) { c.TrustedHeaders.CloudflareAudience = "aud" },
	}
	for name, mutate := range cases {
		cfg := trustedConfig()
		mutate(&cfg)
		if _, err := auth.New(cfg, nil, slog.New(slog.DiscardHandler)); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}

	oidc := map[string]func(*auth.Config){
		"trusted_headers block": func(c *auth.Config) { c.TrustedHeaders = &auth.TrustedHeadersConfig{Preset: "tailscale"} },
		"groups binding": func(c *auth.Config) {
			c.RoleBindings = []auth.RoleBinding{{Roles: []string{"viewer"}, Groups: []string{"x"}}}
		},
		"claim without values": func(c *auth.Config) {
			c.RoleBindings = []auth.RoleBinding{{Roles: []string{"viewer"}, Claim: "groups"}}
		},
	}
	for name, mutate := range oidc {
		cfg := testConfig("http://127.0.0.1:1")
		mutate(&cfg)
		if _, err := auth.New(cfg, nil, slog.New(slog.DiscardHandler)); err == nil {
			t.Errorf("oidc %s: expected an error", name)
		}
	}

	var cfg auth.Config
	if err := cfgutil.DecodeYAML([]byte(`{"auth_mode":"trusted_headers","trusted_headers":{"preset":"tailscale","trusted_proxie":["127.0.0.1/32"]}}`), &cfg); err == nil {
		t.Error("misspelled nested key decoded")
	}
}

func TestOIDC_RoleBindingsFromClaims(t *testing.T) {
	t.Parallel()
	idp := newMockOIDC(t, "someone@example.com", []string{"sre"})
	cfg := testConfig(idp.srv.URL)
	cfg.AllowedEmails = nil
	cfg.RoleBindings = []auth.RoleBinding{{Roles: []string{"operator"}, Claim: "groups", Values: []string{"sre"}}}
	m, err := auth.New(cfg, idp.srv.Client(), slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	var roles string
	h := m.Wrap(func(ctx *fasthttp.RequestCtx) { roles = string(ctx.Request.Header.Peek(auth.ActorRolesHeader)) })
	sess := signIn(t, idp, h, "code-op")

	if c := do(h, "PUT", "/api/providers/openai", sess, map[string]string{"Sec-Fetch-Site": "same-origin"}); c.Response.StatusCode() != 200 || roles != "operator" {
		t.Fatalf("operator PUT provider: %d roles %q", c.Response.StatusCode(), roles)
	}
	if c := do(h, "GET", "/api/plugins", sess, nil); c.Response.StatusCode() != 403 {
		t.Fatalf("operator GET plugins: %d", c.Response.StatusCode())
	}
	c := do(h, "GET", "/api/o2router/me", sess, nil)
	if !strings.Contains(string(c.Response.Body()), `"role":"operator","roles":["operator"]`) {
		t.Fatalf("/api/o2router/me: %s", c.Response.Body())
	}
}

// With trusted headers cookie_secret only seals WebSocket tickets, so UI
// servers that share it accept each other's tickets.
func TestTrustedHeaders_WebSocketTicketKey(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		secret, valkey, want string
	}{
		{"", "", auth.TicketsPerNode},
		{"super-secret-cookie-encryption-key", "", auth.TicketsStateless},
		{"super-secret-cookie-encryption-key", "redis://127.0.0.1:6379", auth.TicketsStatelessValkey},
	} {
		cfg := trustedConfig()
		cfg.CookieSecret, cfg.WSTicketValkeyURL = c.secret, c.valkey
		m, err := auth.New(cfg, nil, slog.New(slog.DiscardHandler))
		if err != nil {
			t.Fatalf("%+v: %v", c, err)
		}
		if got := m.Status()["ws_tickets"]; got != c.want {
			t.Errorf("%+v: ws_tickets = %v", c, got)
		}
		_ = m.Close()
	}
	cfg := trustedConfig()
	cfg.WSTicketValkeyURL = "redis://127.0.0.1:6379"
	if _, err := auth.New(cfg, nil, slog.New(slog.DiscardHandler)); err == nil {
		t.Fatal("ws_ticket_valkey_url without cookie_secret was accepted")
	}
}
