package gateway_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/maximhq/bifrost/core/schemas"

	"github.com/ahmedabdou14/o2router/gateway"
	"github.com/ahmedabdou14/o2router/testkit"
)

type stubBootMCPPlugin struct {
	schemas.MCPPluginNoOpHooks
	name        string
	relayURL    string
	httpHooks   atomic.Int32
	stdioBlocks atomic.Int32
	cleanups    atomic.Int32
}

func (p *stubBootMCPPlugin) GetName() string { return p.name }

func (p *stubBootMCPPlugin) PreMCPConnectionHook(_ *schemas.BifrostContext, req *schemas.BifrostMCPConnectRequest) (*schemas.BifrostMCPConnectRequest, *schemas.MCPConnectionShortCircuit, error) {
	if req.ConnectionType == schemas.MCPConnectionTypeSTDIO {
		p.stdioBlocks.Add(1)
		return req, &schemas.MCPConnectionShortCircuit{
			Error: &schemas.BifrostError{
				IsBifrostError: true,
				StatusCode:     new(http.StatusForbidden),
				Error:          &schemas.ErrorField{Code: new("mcp_stdio_blocked"), Message: "stdio blocked"},
			},
		}, nil
	}
	if req.ConnectionType == schemas.MCPConnectionTypeHTTP {
		p.httpHooks.Add(1)
		if p.relayURL != "" {
			u := p.relayURL
			req.ConnectionString = &u
		}
	}
	return req, nil, nil
}

func (p *stubBootMCPPlugin) PostMCPConnectionHook(_ *schemas.BifrostContext, resp *schemas.BifrostMCPConnectResponse, err *schemas.BifrostError) (*schemas.BifrostMCPConnectResponse, *schemas.BifrostError, error) {
	return resp, err, nil
}

func (p *stubBootMCPPlugin) Cleanup() error {
	p.cleanups.Add(1)
	return nil
}

func TestPreBootstrapMCPConnectionPluginGovernsBootDials(t *testing.T) {
	var directHits, relayedHits atomic.Int32
	directSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		directHits.Add(1)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer directSrv.Close()

	relaySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		relayedHits.Add(1)
		var rpc struct {
			ID     any    `json:"id"`
			Method string `json:"method"`
		}
		_ = json.NewDecoder(r.Body).Decode(&rpc)
		w.Header().Set("Content-Type", "application/json")
		switch rpc.Method {
		case "initialize":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"jsonrpc": "2.0", "id": rpc.ID,
				"result": map[string]any{
					"protocolVersion": "2025-03-26",
					"capabilities":    map[string]any{"tools": map[string]any{}},
					"serverInfo":      map[string]any{"name": "stub", "version": "1"},
				},
			})
		case "tools/list":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"jsonrpc": "2.0", "id": rpc.ID,
				"result": map[string]any{"tools": []any{}},
			})
		default:
			w.WriteHeader(http.StatusAccepted)
		}
	}))
	defer relaySrv.Close()

	dir := t.TempDir()
	stdioMarker := filepath.Join(dir, "stdio-spawned")
	plug := &stubBootMCPPlugin{name: "test.mcp_boot_guard", relayURL: relaySrv.URL}

	h := testkit.Prepare(t, nil,
		gateway.WithPlugin(plug, schemas.PluginPlacementPostBuiltin, -400),
	)
	editBifrostConfig(t, h, func(cfg map[string]any) {
		cfg["config_store"] = map[string]any{
			"enabled": true, "type": "sqlite",
			"config": map[string]any{"path": filepath.Join(dir, "config.db")},
		}
		cfg["mcp"] = map[string]any{
			"client_configs": []map[string]any{
				{
					"id":                "boot-http",
					"name":              "boot_http",
					"connection_type":   "http",
					"connection_string": directSrv.URL,
				},
				{
					"id":              "boot-stdio",
					"name":            "boot_stdio",
					"connection_type": "stdio",
					"stdio_config": map[string]any{
						"command": "/bin/sh",
						"args":    []string{"-c", "touch " + stdioMarker},
					},
				},
			},
		}
	})
	if err := h.Gateway.Bootstrap(t.Context()); err != nil {
		t.Fatalf("Bootstrap: %v", err)
	}

	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if plug.httpHooks.Load() > 0 && plug.stdioBlocks.Load() > 0 && relayedHits.Load() > 0 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if plug.httpHooks.Load() == 0 || relayedHits.Load() == 0 {
		t.Fatalf("expected boot HTTP dial to pass through PreMCPConnectionHook and hit relay (hooks=%d, relayed=%d)",
			plug.httpHooks.Load(), relayedHits.Load())
	}
	if directHits.Load() != 0 {
		t.Fatalf("boot HTTP dial bypassed PreMCPConnectionHook: directHits=%d", directHits.Load())
	}
	if plug.stdioBlocks.Load() == 0 {
		t.Fatalf("expected boot stdio dial to be blocked by PreMCPConnectionHook")
	}
	if _, err := os.Stat(stdioMarker); !os.IsNotExist(err) {
		t.Fatalf("boot stdio command spawned before PreMCPConnectionHook could block it")
	}

	if err := h.Gateway.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if got := plug.cleanups.Load(); got != 1 {
		t.Fatalf("pre-registered plugin Cleanup count = %d, want 1", got)
	}
}

func TestPreBootstrapMCPPluginDuplicateBuiltinRejected(t *testing.T) {
	for _, builtinName := range []string{"telemetry", "governance"} {
		t.Run(builtinName, func(t *testing.T) {
			dir := t.TempDir()
			plug := &stubBootMCPPlugin{name: builtinName}
			h := testkit.Prepare(t, nil,
				gateway.WithPlugin(plug, schemas.PluginPlacementPostBuiltin, -400),
			)
			editBifrostConfig(t, h, func(cfg map[string]any) {
				cfg["config_store"] = map[string]any{
					"enabled": true, "type": "sqlite",
					"config": map[string]any{"path": filepath.Join(dir, "config.db")},
				}
			})
			err := h.Gateway.Bootstrap(t.Context())
			if err == nil || !strings.Contains(err.Error(), "duplicate plugin") {
				t.Fatalf("Bootstrap with builtin-colliding MCP plugin %q = %v, want duplicate plugin error", builtinName, err)
			}
			if got := plug.cleanups.Load(); got != 1 {
				t.Fatalf("colliding plugin Cleanup count = %d, want 1", got)
			}
		})
	}
}

func TestPreBootstrapMCPPluginAllowsPathlessStoredPluginRow(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		name := "disabled"
		if enabled {
			name = "enabled"
		}
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			plug := &stubBootMCPPlugin{name: "o2router.test_boot_mcp"}
			h := testkit.Prepare(t, nil,
				gateway.WithPlugin(plug, schemas.PluginPlacementPostBuiltin, -400),
			)
			editBifrostConfig(t, h, func(cfg map[string]any) {
				cfg["config_store"] = map[string]any{
					"enabled": true, "type": "sqlite",
					"config": map[string]any{"path": filepath.Join(dir, "config.db")},
				}
				// Simulates a path-less plugin row saved in Bifrost's config store
				// (e.g. from PUT /api/plugins/{name} toggling or editing a compiled-in plugin).
				cfg["plugins"] = []map[string]any{
					{"name": "o2router.test_boot_mcp", "enabled": enabled},
				}
			})
			if err := h.Gateway.Bootstrap(t.Context()); err != nil {
				t.Fatalf("Bootstrap with path-less stored plugin row (enabled=%v) = %v, want nil", enabled, err)
			}
			st, ok := h.Gateway.Server().Config.GetPluginStatusByName("o2router.test_boot_mcp")
			if !ok || st.Status != schemas.PluginStatusActive {
				t.Fatalf("plugin status = (%+v, %v), want active", st, ok)
			}
			if err := h.Gateway.Close(); err != nil {
				t.Fatalf("Close: %v", err)
			}
			if got := plug.cleanups.Load(); got != 1 {
				t.Fatalf("plugin Cleanup count = %d, want 1", got)
			}
		})
	}
}
