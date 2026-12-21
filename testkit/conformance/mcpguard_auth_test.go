package conformance_test

import (
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/maximhq/bifrost/core/schemas"

	"github.com/ahmedabdou14/o2router/gateway"
	"github.com/ahmedabdou14/o2router/plugins/mcpguard"
	"github.com/ahmedabdou14/o2router/testkit"
)

// This exercises a sticky dial after plugin registration. Neither admin
// save-time discovery nor Bifrost's boot dials have that ordering guarantee.
func TestMCPGuardRefusesRegisteredClientCredentialsDial(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(server.Close)

	var audit syncLogBuffer
	p, err := mcpguard.New(mcpguard.Config{AllowHTTP: true, AllowedCIDRs: []string{"127.0.0.1/32"}}, slog.New(slog.NewTextHandler(&audit, nil)))
	if err != nil {
		t.Fatal(err)
	}
	f := mcpguard.Factory()
	h := testkit.Prepare(t, nil, gateway.WithPlugin(p, f.Placement, f.Order))
	// Bifrost serves MCP clients from its config store, so the row goes there first.
	path := filepath.Join(h.AppDir, "config.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var bifrostCfg map[string]any
	if err := json.Unmarshal(raw, &bifrostCfg); err != nil {
		t.Fatal(err)
	}
	bifrostCfg["config_store"] = map[string]any{"enabled": true, "type": "sqlite", "config": map[string]any{"path": filepath.Join(h.AppDir, "config.db")}}
	if err := os.WriteFile(path, marshalTestJSON(t, bifrostCfg), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := h.Gateway.Bootstrap(t.Context()); err != nil {
		t.Fatal(err)
	}
	const secret = "local-fixture-client-secret"
	cfg := &schemas.MCPClientConfig{
		ID: "local", Name: "local", AuthType: schemas.MCPAuthTypeClientCredentials,
		ConnectionType: schemas.MCPConnectionTypeHTTP, ConnectionString: schemas.NewSecretVar(server.URL + "/mcp"),
		NeedsSessionStickiness: new(true),
		ClientCredentials: &schemas.MCPClientCredentialsConfig{
			ClientID: schemas.NewSecretVar("local"), ClientSecret: schemas.NewSecretVar(secret), TokenURL: server.URL + "/token",
		},
	}
	srv := h.Gateway.Server()
	if err := srv.Config.ConfigStore.CreateMCPClientConfig(t.Context(), cfg, nil); err != nil {
		t.Fatal(err)
	}
	if err := srv.AddMCPClient(t.Context(), cfg); err == nil {
		t.Fatal("expected the registered guard to refuse the sticky dial")
	}
	if n := calls.Load(); n != 0 {
		t.Fatalf("local endpoint received %d requests", n)
	}
	if record := audit.String(); !strings.Contains(record, "mcp_connection_blocked") || strings.Contains(record, secret) {
		t.Fatal("missing or non-redacted connection refusal")
	}
}
