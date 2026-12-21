package gateway_test

import (
	"io"
	"net"
	"net/http"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/tidwall/gjson"
	"github.com/valyala/fasthttp"
	"golang.org/x/oauth2"

	"github.com/ahmedabdou14/o2router/dashboard"
	"github.com/ahmedabdou14/o2router/dashboard/auth"
	"github.com/ahmedabdou14/o2router/edge"
	"github.com/ahmedabdou14/o2router/gateway"
	"github.com/ahmedabdou14/o2router/testkit"
)

func consentListener(t *testing.T) (net.Listener, string) {
	t.Helper()
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	return ln, "http://" + ln.Addr().String()
}

func serveConsent(t *testing.T, ln net.Listener, h fasthttp.RequestHandler) {
	t.Helper()
	s := &fasthttp.Server{Handler: h}
	go func() { _ = s.Serve(ln) }()
	t.Cleanup(func() { _ = s.Shutdown() })
}

func TestSplitMCPOAuthConsent(t *testing.T) {
	pub, issuer := consentListener(t)
	admin, private := consentListener(t)
	browser, origin := consentListener(t)
	h := testkit.Prepare(t, nil, gateway.WithAdminAPI(gateway.AdminAPIConfig{
		Enabled: true, Listen: admin.Addr().String(), MCPOAuthConsent: true,
	}), gateway.WithEdge(edge.Config{
		Mode: edge.ModeAllowlist, AllowedGroups: []edge.RouteGroup{edge.GroupMCP},
		ExtraRoutes: []string{"GET /.well-known/oauth-authorization-server", "POST /oauth2/register", "POST /oauth2/token"},
	}))
	editBifrostConfig(t, h, func(cfg map[string]any) {
		asMockProvider(cfg)
		cfg["config_store"] = map[string]any{"enabled": true, "type": "sqlite", "config": map[string]string{"path": filepath.Join(h.AppDir, "config.db")}}
		cfg["governance"] = map[string]any{
			"auth_config":  map[string]any{"is_enabled": true, "admin_username": "admin", "admin_password": "test-password"},
			"virtual_keys": []map[string]any{{"id": "test-vk", "name": "consent", "value": "sk-bf-test-consent", "is_active": true}},
		}
		client := cfg["client"].(map[string]any)
		client["mcp_server_auth_mode"] = "oauth"
		client["mcp_enable_temp_token_auth"] = true
		client["mcp_server_max_protocol_version"] = "2025-06-18"
		client["oauth2_server_config"] = map[string]string{"issuer_url": issuer, "browser_base_url": origin}
	})
	if err := h.Gateway.Bootstrap(t.Context()); err != nil {
		t.Fatal(err)
	}
	// Both sockets use the production handler, including its LocalAddr selection.
	serveConsent(t, pub, h.Gateway.Handler())
	serveConsent(t, admin, h.Gateway.Handler())
	ui, err := dashboard.New(dashboard.FileConfig{APIURL: private, MCPOAuthConsent: true, Auth: &auth.Config{
		Enabled: true, AuthMode: auth.AuthModeTrustedHeaders,
		TrustedHeaders: &auth.TrustedHeadersConfig{Preset: "oauth2_proxy", TrustedProxies: []string{"127.0.0.1/32"}},
		RoleBindings: []auth.RoleBinding{
			{Roles: []string{"admin"}, Subjects: []string{"operator"}},
			{Roles: []string{"viewer"}, Subjects: []string{"viewer"}},
		}, AdminUsername: "admin", AdminPassword: "test-password",
	}}, dashboard.Options{UI: fstest.MapFS{"index.html": {Data: []byte("<html>test consent shell</html>")}}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ui.Close() })
	serveConsent(t, browser, ui.Handler())

	call := func(status int, method, address, subject, temp, body string) (gjson.Result, string) {
		t.Helper()
		req, err := http.NewRequestWithContext(t.Context(), method, address, strings.NewReader(body))
		if err != nil {
			t.Fatal("invalid mock request")
		}
		req.Header.Set("Content-Type", "application/json")
		if req.URL.Path == "/oauth2/token" {
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		if subject != "" {
			req.Header.Set("X-Auth-Request-User", subject)
		}
		if temp != "" {
			req.Header.Set("X-Bifrost-Temp-Token", temp)
		}
		resp, err := http.DefaultTransport.RoundTrip(req)
		if err != nil {
			t.Fatalf("%s %s: request failed", method, req.URL.Path)
		}
		defer func() { _ = resp.Body.Close() }()
		data, err := io.ReadAll(resp.Body)
		if err != nil || resp.StatusCode != status {
			t.Fatalf("%s %s: got %d, want %d (read error %v)", method, req.URL.Path, resp.StatusCode, status, err)
		}
		if req.URL.Path == "/oauth/consent" && !strings.Contains(string(data), "test consent shell") {
			t.Fatal("consent page did not reach the dashboard bundle")
		}
		return gjson.ParseBytes(data), resp.Header.Get("Location")
	}
	doc, _ := call(200, "GET", issuer+"/.well-known/oauth-authorization-server", "", "", "")
	if doc.Get("issuer").Str != issuer || doc.Get("authorization_endpoint").Str != origin+"/oauth2/authorize" ||
		doc.Get("token_endpoint").Str != issuer+"/oauth2/token" {
		t.Fatal("discovery did not separate the browser and issuer")
	}
	reg, _ := call(201, "POST", issuer+"/oauth2/register", "", "", `{"client_name":"Mock MCP","redirect_uris":["http://localhost/cb"]}`)
	id := reg.Get("client_id").Str
	verifier := oauth2.GenerateVerifier()
	q := url.Values{
		"client_id": {id}, "redirect_uri": {"http://localhost/cb"}, "response_type": {"code"}, "state": {"client-state"},
		"code_challenge": {oauth2.S256ChallengeFromVerifier(verifier)}, "code_challenge_method": {"S256"}, "resource": {issuer + "/mcp"},
	}
	_, location := call(302, "GET", doc.Get("authorization_endpoint").Str+"?"+q.Encode(), "operator", "", "")
	link, err := url.Parse(location)
	if err != nil || !strings.HasPrefix(location, origin+"/oauth/consent?") || link.Query().Get("flow") == "" {
		t.Fatal("expected a flow on the dashboard origin")
	}
	temp, ok := strings.CutPrefix(link.Fragment, "t=")
	if !ok || temp == "" {
		t.Fatal("missing native consent credential in fragment")
	}
	call(200, "GET", origin+link.RequestURI(), "operator", "", "")
	flow := "/api/oauth2/consent/flows/" + link.Query().Get("flow")
	call(404, "GET", issuer+flow, "", temp, "")
	call(404, "PUT", issuer+flow, "", temp, "{}")
	call(404, "GET", issuer+"/api/oauth/callback", "", "", "")
	call(404, "GET", issuer+"/api/providers", "", "", "")
	call(404, "GET", issuer+"/oauth2/authorize", "", "", "")
	call(404, "POST", private+"/oauth2/token", "", "", "")
	call(401, "GET", origin+flow, "", temp, "")
	call(401, "GET", origin+flow, "operator", "", "")
	call(401, "GET", origin+flow, "operator", "unrecognized-test-token", "")
	detail, _ := call(200, "GET", origin+flow, "operator", temp, "")
	if detail.Get("client_name").Str != "Mock MCP" || detail.Get("available_modes").Raw != `["vk"]` {
		t.Fatal("expected virtual key consent, not a dashboard service identity")
	}
	submit := `{"mode":"vk","value":"sk-bf-test-consent"}`
	call(403, "PUT", origin+flow, "viewer", temp, submit)
	result, _ := call(200, "PUT", origin+flow, "operator", temp, submit)
	clientRedirect, err := url.Parse(result.Get("redirect_url").Str)
	if err != nil || clientRedirect.Host != "localhost" || clientRedirect.Path != "/cb" {
		t.Fatal("expected the registered client redirect")
	}
	params := clientRedirect.Query()
	if params.Get("code") == "" || params.Get("state") != "client-state" || params.Get("iss") != issuer {
		t.Fatal("missing code, issuer or client state")
	}
	tokenRequest := url.Values{
		"client_id": {id}, "grant_type": {"authorization_code"}, "redirect_uri": {"http://localhost/cb"},
		"code": {params.Get("code")}, "code_verifier": {verifier},
	}
	token, _ := call(200, "POST", doc.Get("token_endpoint").Str, "", "", tokenRequest.Encode())
	if token.Get("access_token").Str == "" || token.Get("token_type").Str != "Bearer" {
		t.Fatal("native code exchange did not issue a bearer token")
	}
	audit, _ := call(200, "GET", origin+"/api/o2router/audit", "operator", "", "")
	entry := audit.Get(`entries.#(event_name=="oauth2_consent.granted")`)
	if entry.Get("credential").Str != "oauth2_consent" || entry.Get("actor_sub").Str != "operator" ||
		strings.Contains(entry.Raw, "sk-bf-test-consent") || strings.Contains(entry.Raw, temp) {
		t.Fatal("consent audit entry lacked scoped attribution or included a credential")
	}
	// A mock provider declines an upstream flow. This is not the MCP client's /cb.
	call(403, "GET", origin+"/api/oauth/callback?error=access_denied", "viewer", "", "")
	_, landing := call(302, "GET", origin+"/api/oauth/callback?error=access_denied", "operator", "", "")
	if !strings.HasPrefix(landing, "/workspace/mcp-sessions/auth-failed?") {
		t.Fatal("provider callback did not return to the dashboard origin")
	}
}
