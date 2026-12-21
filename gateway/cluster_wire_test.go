package gateway_test

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"maps"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/valyala/fasthttp"

	"github.com/ahmedabdou14/o2router/cluster"
	"github.com/ahmedabdou14/o2router/gateway"
	"github.com/ahmedabdou14/o2router/testkit"
)

const testEncryptionKey = "o2router-cluster-test-encryption-key"

// editBifrostConfig rewrites the harness's config.json before Bootstrap.
func editBifrostConfig(t *testing.T, h *testkit.Harness, edit func(map[string]any)) {
	t.Helper()
	path := filepath.Join(h.AppDir, "config.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var cfg map[string]any
	if err := json.Unmarshal(raw, &cfg); err != nil {
		t.Fatal(err)
	}
	edit(cfg)
	if raw, err = json.Marshal(cfg); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
}

func gzipBytes(t *testing.T, s string) []byte {
	t.Helper()
	var b bytes.Buffer
	w := gzip.NewWriter(&b)
	if _, err := w.Write([]byte(s)); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func clusterStatus(t *testing.T, h *testkit.Harness) (map[string]any, string) {
	t.Helper()
	resp := h.DoAdmin("GET", "/api/o2router/status", nil, nil)
	if resp.StatusCode() != fasthttp.StatusOK {
		t.Fatalf("status: %d %s", resp.StatusCode(), resp.Body())
	}
	var body struct {
		Modules map[string]json.RawMessage `json:"modules"`
	}
	if err := json.Unmarshal(resp.Body(), &body); err != nil {
		t.Fatal(err)
	}
	var c map[string]any
	if err := json.Unmarshal(body.Modules["cluster"], &c); err != nil {
		t.Fatalf("modules.cluster: %v", err)
	}
	return c, string(resp.Body())
}

func TestCluster_OffByDefault(t *testing.T) {
	t.Parallel()
	h := testkit.Start(t, nil, adminOn)
	c, _ := clusterStatus(t, h)
	if _, ok := c["node_id"]; ok || c["enabled"] != false || c["backend"] != "noop" || c["block_single_node_governance"] != false {
		t.Fatalf("modules.cluster = %v", c)
	}
	resp := h.DoAdmin("GET", "/api/o2router/cluster/events", nil, nil)
	if resp.StatusCode() != fasthttp.StatusOK || !strings.Contains(string(resp.Body()), `"events":[]`) || strings.Contains(string(resp.Body()), "node_id") {
		t.Fatalf("events: %d %s", resp.StatusCode(), resp.Body())
	}
}

func TestCluster_SQLiteConfigStore(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{"fail", "warn"} {
		t.Run(mode, func(t *testing.T) {
			t.Parallel()
			h := testkit.Prepare(t, nil, adminOn, gateway.WithCluster(cluster.Config{Enabled: true, Backend: "noop", OnNonScalable: mode}))
			dbPath := filepath.Join(h.AppDir, "config.db")
			editBifrostConfig(t, h, func(cfg map[string]any) {
				cfg["encryption_key"] = testEncryptionKey
				cfg["config_store"] = map[string]any{"enabled": true, "type": "sqlite", "config": map[string]any{"path": dbPath}}
				asMockProvider(cfg)
			})
			err := h.Gateway.Bootstrap(t.Context())
			if mode == "warn" {
				if err != nil {
					t.Fatalf("warn mode: %v", err)
				}
				// A config store turns on Bifrost's setup lock, so read the registry directly.
				c, _ := h.Gateway.Status().Snapshot()["cluster"].(map[string]any)
				blocking := c["readiness"].(cluster.ReadinessReport).Blocking
				if len(blocking) != 1 || !strings.HasPrefix(blocking[0], "storage_config:") {
					t.Fatalf("readiness.blocking = %v", blocking)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), "storage_config") || !strings.Contains(err.Error(), "SQLite") {
				t.Fatalf("Bootstrap = %v, want a storage_config SQLite error", err)
			}
		})
	}
}

func TestCluster_CustomBusEndToEnd(t *testing.T) {
	t.Parallel()
	bus := cluster.NewMemoryBus("node-x", 10)
	h := testkit.Prepare(t, nil, adminOn,
		gateway.WithCluster(cluster.Config{Enabled: true, NodeID: "node-x", ValkeyURL: "redis://:hunter2@db:6379"}),
		gateway.WithClusterBus(bus))
	editBifrostConfig(t, h, func(cfg map[string]any) { cfg["encryption_key"] = testEncryptionKey })
	if err := h.Gateway.Bootstrap(t.Context()); err != nil {
		t.Fatalf("Bootstrap: %v", err)
	}
	if _, err := bus.Publish(t.Context(), cluster.TopicConfig, cluster.Event{Type: "provider.updated", TargetID: "openai"}); err != nil {
		t.Fatal(err)
	}

	c, raw := clusterStatus(t, h)
	readiness, _ := c["readiness"].(map[string]any)
	budgets, _ := readiness["components"].(map[string]any)["budgets"].(map[string]any)
	if c["enabled"] != true || c["backend"] != "custom" || c["node_id"] != "node-x" || readiness["ready"] != true || budgets["status"] != "blocked" {
		t.Fatalf("modules.cluster = %v", c)
	}
	for _, secret := range []string{"hunter2", testEncryptionKey, "valkey_url"} {
		if strings.Contains(raw, secret) {
			t.Fatalf("status leaks %q", secret)
		}
	}

	resp := h.DoAdmin("GET", "/api/o2router/cluster/events?topic=config&limit=500", nil, nil)
	var events struct {
		Topic  string          `json:"topic"`
		NodeID string          `json:"node_id"`
		Events []cluster.Event `json:"events"`
	}
	if err := json.Unmarshal(resp.Body(), &events); err != nil || resp.StatusCode() != fasthttp.StatusOK {
		t.Fatalf("events: %d %s", resp.StatusCode(), resp.Body())
	}
	if events.Topic != "config" || events.NodeID != "node-x" || len(events.Events) != 1 || events.Events[0].TargetID != "openai" {
		t.Fatalf("events = %+v", events)
	}
	for _, q := range []string{"?topic=bogus", "?limit=x"} {
		if resp := h.DoAdmin("GET", "/api/o2router/cluster/events"+q, nil, nil); resp.StatusCode() != fasthttp.StatusBadRequest {
			t.Errorf("%s: %d", q, resp.StatusCode())
		}
	}
	if resp := h.Do("GET", "/api/o2router/cluster/events", nil, nil); resp.StatusCode() != fasthttp.StatusNotFound {
		t.Fatalf("public listener served cluster events: %d", resp.StatusCode())
	}
}

// Bifrost registers its governance routes only with a config store, so this
// runs in warn mode over SQLite with the guard switched on explicitly.
func TestCluster_GovernanceGuardOnAdminListener(t *testing.T) {
	t.Parallel()
	blocked := []struct{ method, path, body string }{
		{"PUT", "/api/governance/virtual-keys/vk-1/budgets/b-1/override", `{}`},
		{"DELETE", "/api/governance/virtual-keys/vk-1/budgets/b-1/override", ``},
		{"POST", "/api/governance/virtual-keys", `{"name":"a","budgets":[{"max_limit":10,"reset_duration":"1d"}]}`},
		{"POST", "/api/governance/virtual-keys", `{"name":"a","rate_limit":{"request_max_limit":5,"request_reset_duration":"1m"}}`},
		{"POST", "/api/governance/virtual-keys", `{"name":"a","provider_configs":[{"provider":"mock"},{"provider":"anthropic","budgets":[{"max_limit":1,"reset_duration":"1d"}]}]}`},
		{"POST", "/api/governance/virtual-keys", `{"name":"a","provider_configs":[{"provider":"mock","model_budgets":[{"model":"gpt-4o","rate_limit":{"token_max_limit":9}}]}]}`},
		{"PUT", "/api/governance/virtual-keys/vk-1", `{"reset_budget_usage":true}`},
		{"PUT", "/api/governance/virtual-keys/vk-1", `{"rate_limit":null,"rate_limit":{"request_max_limit":5}}`},
		{"PUT", "/api/governance/virtual-keys/vk-1", `{"Rate_Limit":{"request_max_limit":5}}`},
		{"PUT", "/api/governance/virtual-keys/vk-1", `{"budg\u0065ts":[{"max_limit":1}]}`},
		{"POST", "/api/governance/teams", `{"name":"t","budgets":[{"max_limit":10,"reset_duration":"1d"}]}`},
		{"PUT", "/api/governance/customers/c-1", `{"budget":{"max_limit":10}}`},
		{"POST", "/api/governance/model-configs", `{"model_name":"gpt-4o","rate_limit":{"request_max_limit":5}}`},
		{"PUT", "/api/governance/providers/mock", `{"budgets":[{"max_limit":10,"reset_duration":"1d"}]}`},
	}
	passed := []struct {
		method, path, body string
		status             int
	}{
		{"GET", "/api/governance/budgets", ``, 200},
		{"GET", "/api/governance/rate-limits", ``, 200},
		{"POST", "/api/governance/virtual-keys", `{"name":"vk-clean","provider_configs":[{"provider":"mock"}]}`, 200},
		{"POST", "/api/governance/virtual-keys", `{"name":"vk-empty","budgets":[],"rate_limit":null,"provider_configs":[{"provider":"mock","budgets":[],"rate_limit":{},"model_budgets":[]}]}`, 200},
		{"POST", "/api/governance/teams", `{"name":"team-clean","reset_budget_usage":false}`, 200},
		{"POST", "/api/governance/customers", `{not json`, 400},
	}
	for _, block := range []bool{true, false} {
		t.Run(strconv.FormatBool(block), func(t *testing.T) {
			t.Parallel()
			h := testkit.Prepare(t, nil, adminOn, gateway.WithCluster(cluster.Config{
				Enabled: true, Backend: "noop", OnNonScalable: "warn", BlockSingleNodeGovernance: &block,
			}))
			dbPath := filepath.Join(h.AppDir, "config.db")
			editBifrostConfig(t, h, func(cfg map[string]any) {
				cfg["config_store"] = map[string]any{"enabled": true, "type": "sqlite", "config": map[string]any{"path": dbPath}}
				cfg["setup_token"] = "setup-token"
				asMockProvider(cfg)
			})
			if err := h.Gateway.Bootstrap(t.Context()); err != nil {
				t.Fatal(err)
			}
			json := map[string]string{"Content-Type": "application/json", "X-Bifrost-Setup-Token": "setup-token"}
			for _, r := range blocked {
				resp := h.DoAdmin(r.method, r.path, json, []byte(r.body))
				got := resp.StatusCode() == fasthttp.StatusConflict && strings.Contains(string(resp.Body()), `"code":"single_node_feature_blocked"`)
				if got != block {
					t.Errorf("%s %s %s: %d %s", r.method, r.path, r.body, resp.StatusCode(), resp.Body())
				}
			}
			for _, r := range passed {
				resp := h.DoAdmin(r.method, r.path, json, []byte(r.body))
				if resp.StatusCode() != r.status {
					t.Errorf("%s %s %s: %d %s", r.method, r.path, r.body, resp.StatusCode(), resp.Body())
				}
			}

			// Bifrost decompresses bodies after the guard has run, so the guard
			// cannot read a compressed one and must refuse it.
			gz := map[string]string{"Content-Encoding": "gzip"}
			maps.Copy(gz, json)
			resp := h.DoAdmin("POST", "/api/governance/virtual-keys", gz, gzipBytes(t, `{"name":"vk-gz","budgets":[{"max_limit":10,"reset_duration":"1d"}]}`))
			refused := resp.StatusCode() == fasthttp.StatusUnsupportedMediaType && strings.Contains(string(resp.Body()), `"code":"unsupported_content_encoding"`)
			if refused != block || (!block && resp.StatusCode() != fasthttp.StatusOK) {
				t.Errorf("gzip virtual key with a budget: %d %s", resp.StatusCode(), resp.Body())
			}
			// The guard reads identity bodies as plain JSON and leaves the
			// coding to Bifrost, which refuses identity itself.
			id := map[string]string{"Content-Encoding": "identity"}
			maps.Copy(id, json)
			resp = h.DoAdmin("POST", "/api/governance/virtual-keys", id, []byte(`{"name":"vk-identity"}`))
			if code := resp.StatusCode(); code == fasthttp.StatusUnsupportedMediaType || code == fasthttp.StatusConflict {
				t.Errorf("identity clean virtual key: %d %s", code, resp.Body())
			}
			keys := h.DoAdmin("GET", "/api/governance/virtual-keys", json, nil)
			budgets := h.DoAdmin("GET", "/api/governance/budgets", json, nil)
			keyMade := strings.Contains(string(keys.Body()), `"vk-gz"`)
			budgetMade := strings.Contains(string(budgets.Body()), `"max_limit":10`)
			if keys.StatusCode() != fasthttp.StatusOK || budgets.StatusCode() != fasthttp.StatusOK || keyMade == block || (block && budgetMade) {
				t.Errorf("after gzip write: keys %d %s budgets %d %s", keys.StatusCode(), keys.Body(), budgets.StatusCode(), budgets.Body())
			}
		})
	}
}

// encrypt keeps its key process wide, so readiness must read each gateway's
// own config rather than whether any gateway in the process set a key.
func TestCluster_EncryptionKeyIsPerGateway(t *testing.T) {
	t.Parallel()
	keyed := testkit.Prepare(t, nil, adminOn)
	editBifrostConfig(t, keyed, func(cfg map[string]any) { cfg["encryption_key"] = testEncryptionKey })
	if err := keyed.Gateway.Bootstrap(t.Context()); err != nil {
		t.Fatal(err)
	}
	h := testkit.Prepare(t, nil, adminOn,
		gateway.WithCluster(cluster.Config{Enabled: true}), gateway.WithClusterBus(cluster.NewMemoryBus("n", 1)))
	err := h.Gateway.Bootstrap(t.Context())
	if err == nil || !strings.Contains(err.Error(), "ws_tickets") {
		t.Fatalf("Bootstrap = %v, want a ws_tickets error", err)
	}
}

func TestCluster_UnreachableValkeyFailsStartup(t *testing.T) {
	t.Parallel()
	h := testkit.Prepare(t, nil, adminOn,
		gateway.WithCluster(cluster.Config{Enabled: true, Backend: "valkey", ValkeyURL: "redis://:hunter2@127.0.0.1:1/0"}))
	editBifrostConfig(t, h, func(cfg map[string]any) { cfg["encryption_key"] = testEncryptionKey })
	err := h.Gateway.Bootstrap(t.Context())
	if err == nil || !strings.Contains(err.Error(), "event_bus") || strings.Contains(err.Error(), "hunter2") {
		t.Fatalf("Bootstrap = %v, want an event_bus error", err)
	}
	if err := h.Gateway.Close(); err != nil {
		t.Fatalf("Close after failed Bootstrap: %v", err)
	}
}

func TestCluster_StatusReportsLiveBusState(t *testing.T) {
	t.Parallel()
	h := testkit.Prepare(t, nil, adminOn,
		gateway.WithCluster(cluster.Config{Enabled: true, Backend: "valkey", ValkeyURL: "redis://127.0.0.1:1/0", OnNonScalable: "warn"}))
	editBifrostConfig(t, h, func(cfg map[string]any) { cfg["encryption_key"] = testEncryptionKey })
	if err := h.Gateway.Bootstrap(t.Context()); err != nil {
		t.Fatal(err)
	}
	c, _ := h.Gateway.Status().Snapshot()["cluster"].(map[string]any)
	report := c["readiness"].(cluster.ReadinessReport)
	if c["bus"].(cluster.Stats).Connected || report.Components["event_bus"].Status != cluster.StatusSingleNodeOnly || report.Ready {
		t.Fatalf("modules.cluster = %+v", c)
	}
}

func TestCluster_StartupValidation(t *testing.T) {
	t.Parallel()
	for name, cfg := range map[string]cluster.Config{
		"no backend":      {Enabled: true},
		"unknown backend": {Enabled: true, Backend: "etcd"},
		"valkey sans url": {Enabled: true, Backend: "valkey"},
	} {
		if _, err := gateway.New(quiet, gateway.WithCluster(cfg)); err == nil {
			t.Errorf("%s: New accepted %+v", name, cfg)
		}
	}
	if _, err := gateway.New(quiet, gateway.WithCluster(cluster.Config{Enabled: true}), gateway.WithClusterBus(cluster.NoopBus{})); err != nil {
		t.Fatalf("a supplied bus needs no backend: %v", err)
	}
	for name, cfg := range map[string]cluster.Config{
		"bus and backend": {Enabled: true, Backend: "noop"},
		"bus while off":   {},
	} {
		if _, err := gateway.New(quiet, gateway.WithCluster(cfg), gateway.WithClusterBus(cluster.NoopBus{})); err == nil {
			t.Errorf("%s: New accepted a bus with %+v", name, cfg)
		}
	}
}

func TestParseConfigBytes_Cluster(t *testing.T) {
	t.Parallel()
	cfg, err := gateway.ParseConfigBytes([]byte("cluster:\n  enabled: true\n  backend: valkey\n  valkey_url: redis://db:6379\n  read_block: 3s\n"))
	if err != nil || cfg.Cluster == nil || !cfg.Cluster.Enabled || cfg.Cluster.ReadBlock.String() != "3s" {
		t.Fatalf("cluster = %+v, %v", cfg.Cluster, err)
	}
	if _, err := gateway.ParseConfigBytes([]byte("cluster:\n  enabled: true\n  bogus: 1\n")); err == nil {
		t.Fatal("unknown cluster key accepted")
	}
}
