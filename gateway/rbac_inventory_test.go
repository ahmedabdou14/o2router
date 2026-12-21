package gateway_test

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/valyala/fasthttp"

	"github.com/ahmedabdou14/o2router/dashboard"
	"github.com/ahmedabdou14/o2router/dashboard/auth"
	"github.com/ahmedabdou14/o2router/edge"
	"github.com/ahmedabdou14/o2router/gateway"
	"github.com/ahmedabdou14/o2router/internal/adminrbac"
)

const e2eSetupToken = "e2e-setup-token-0123456789"

// startStoredGateway boots a gateway with the config and log stores on, so
// governance, logs, prompts and the other store-backed routes are registered.
func startStoredGateway(t *testing.T) *gateway.Gateway {
	t.Helper()
	dir := t.TempDir()
	pricing := filepath.Join(dir, "pricing.json")
	if err := os.WriteFile(pricing, []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := map[string]any{
		"config_store": map[string]any{"enabled": true, "type": "sqlite", "config": map[string]any{"path": filepath.Join(dir, "config.db")}},
		"logs_store":   map[string]any{"enabled": true, "type": "sqlite", "config": map[string]any{"path": filepath.Join(dir, "logs.db")}},
		"setup_token":  e2eSetupToken,
		"plugins":      []map[string]any{{"name": "telemetry", "enabled": false}},
		"client":       map[string]any{"enable_logging": true},
		"framework": map[string]any{"pricing": map[string]any{
			"pricing_url": "file://" + pricing, "model_parameters_url": "file://" + pricing,
			"mcp_library_sync_interval": 0, "live_models_sync_interval": 0,
		}},
	}
	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "config.json"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	gw, err := gateway.New(gateway.WithAppDir(dir), quiet, adminOn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = gw.Close() })
	if err := gw.Bootstrap(context.Background()); err != nil {
		t.Fatal(err)
	}
	return gw
}

// TestRBACInventory_EveryAdminRouteIsClassified fails when Bifrost registers a
// management route internal/adminrbac does not know. Such a route needs the
// admin role until it is added to the table.
func TestRBACInventory_EveryAdminRouteIsClassified(t *testing.T) {
	routes := startStoredGateway(t).Server().Router.List()
	// Registered only in dev builds, or with an enterprise user governance reader.
	routes["GET"] = append(routes["GET"], "/api/dev/pprof", "/api/dev/pprof/goroutines",
		"/api/governance/users/me/limits", "/api/governance/users/{user_id}/limits")
	checked := 0
	for method, paths := range routes {
		for _, p := range paths {
			if class, _ := edge.Classify(method, p); class != edge.ClassAdmin || p == "/metrics" {
				continue // the UI server proxies only /api and /ws
			}
			// An exact template match keeps a new static route from passing
			// as a sibling parameter (/api/agents/new under /api/agents/{name}).
			if !adminrbac.HasTemplate(p) {
				t.Errorf("%s %s is not a route template in internal/adminrbac", method, p)
			}
			sample := param.ReplaceAllString(catchAllParam.ReplaceAllString(p, "s4mple/s4mple"), "s4mple")
			if _, _, known := adminrbac.Classify(method, sample); !known {
				t.Errorf("%s %s is not classified by internal/adminrbac", method, sample)
			}
			checked++
		}
	}
	if checked < 300 {
		t.Fatalf("only %d admin routes checked; the store-backed routes did not register", checked)
	}
}

// TestRBAC_VirtualKeyRedactionEndToEnd runs the UI server with trusted headers
// in front of a real gateway holding a real virtual key.
func TestRBAC_VirtualKeyRedactionEndToEnd(t *testing.T) {
	gw := startStoredGateway(t)
	adminAddr := serveHandler(t, gw.AdminHandler())

	ui, err := dashboard.New(dashboard.FileConfig{
		APIURL: "http://" + adminAddr,
		Auth: &auth.Config{
			Enabled:  true,
			AuthMode: auth.AuthModeTrustedHeaders,
			TrustedHeaders: &auth.TrustedHeadersConfig{
				Preset:         "oauth2_proxy",
				TrustedProxies: []string{"127.0.0.1/32", "::1/128"},
			},
			RoleBindings: []auth.RoleBinding{
				{Roles: []string{"admin"}, Groups: []string{"platform"}},
				{Roles: []string{"auditor"}, Groups: []string{"audit"}},
				{Roles: []string{"viewer"}, Groups: []string{"everyone"}},
			},
			SetupToken: e2eSetupToken,
		},
	}, dashboard.Options{UI: fstest.MapFS{"index.html": {Data: []byte("<html></html>")}}, Logger: slog.New(slog.DiscardHandler)})
	if err != nil {
		t.Fatal(err)
	}
	uiAddr := serveHandler(t, ui.Handler())
	t.Cleanup(func() { _ = ui.Close() })

	call := func(group, method, path, body string) (int, string) {
		t.Helper()
		req, err := http.NewRequestWithContext(t.Context(), method, "http://"+uiAddr+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("X-Auth-Request-User", group+"-user")
		req.Header.Set("X-Auth-Request-Groups", group)
		req.Header.Set("Accept-Encoding", "gzip")
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultTransport.RoundTrip(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		b, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatal(err)
		}
		return resp.StatusCode, string(b)
	}

	status, body := call("platform", "POST", "/api/governance/teams", `{"name":"payments"}`)
	var team struct {
		Team struct{ ID string } `json:"team"`
	}
	if err := json.Unmarshal([]byte(body), &team); status != 200 || err != nil || team.Team.ID == "" {
		t.Fatalf("create team: %d %s", status, body)
	}
	status, body = call("platform", "POST", "/api/governance/virtual-keys", `{"name":"ci","team_id":"`+team.Team.ID+`"}`)
	if status != 200 || !strings.Contains(body, "sk-bf-") {
		t.Fatalf("create virtual key: %d %s", status, body)
	}

	paths := []string{
		"/api/governance/virtual-keys",
		"/api/governance/virtual-keys?from_memory=true",
		"/api/governance/teams",
		"/api/governance/teams/" + team.Team.ID,
	}
	for _, p := range paths[:2] {
		if status, body := call("platform", "GET", p, ""); status != 200 || !strings.Contains(body, "sk-bf-") {
			t.Fatalf("admin GET %s: %d %s", p, status, body)
		}
	}
	for _, p := range paths {
		status, body := call("audit", "GET", p, "")
		if status != 200 || strings.Contains(body, "sk-bf-") {
			t.Errorf("auditor GET %s: %d %s", p, status, body)
		}
	}
	if _, body := call("audit", "GET", paths[0], ""); !strings.Contains(body, `"value":"<redacted>"`) || !strings.Contains(body, `"name":"ci"`) {
		t.Errorf("auditor list lost its shape: %s", body)
	}
	for _, p := range paths {
		if status, body := call("everyone", "GET", p, ""); status != 403 || !strings.Contains(body, `"forbidden"`) {
			t.Errorf("viewer GET %s: %d %s", p, status, body)
		}
	}
}

func serveHandler(t *testing.T, h fasthttp.RequestHandler) string {
	t.Helper()
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &fasthttp.Server{Handler: h}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Shutdown() })
	return ln.Addr().String()
}
