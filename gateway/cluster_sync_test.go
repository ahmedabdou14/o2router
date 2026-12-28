package gateway_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/v2/bifrost-http/lib"
	"github.com/valyala/fasthttp"

	"github.com/ahmedabdou14/o2router/cluster"
	"github.com/ahmedabdou14/o2router/gateway"
	"github.com/ahmedabdou14/o2router/testkit"
)

const mockProvider = "mock"

var setupJSON = map[string]string{"Content-Type": "application/json", "X-Bifrost-Setup-Token": "setup-token"}

// clusterNodes boots one gateway per bus from base, all sharing one config
// database, the way replicas share Postgres and Valkey.
func clusterNodes(t *testing.T, base cluster.Config, buses ...cluster.EventBus) []*testkit.Harness {
	t.Helper()
	return clusterNodesWithLogs(t, base, "", buses...)
}

func clusterNodesWithLogs(t *testing.T, base cluster.Config, logsPath string, buses ...cluster.EventBus) []*testkit.Harness {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "config.db")
	var nodes []*testkit.Harness
	for i, bus := range buses {
		node := base
		node.Enabled, node.NodeID, node.OnNonScalable = true, "node-"+string(rune('a'+i)), cluster.OnNonScalableWarn
		h := testkit.Prepare(t, nil, adminOn, gateway.WithCluster(node), gateway.WithClusterBus(bus))
		editBifrostConfig(t, h, func(cfg map[string]any) {
			cfg["encryption_key"] = testEncryptionKey
			cfg["config_store"] = map[string]any{"enabled": true, "type": "sqlite", "config": map[string]any{"path": dbPath}}
			if logsPath != "" {
				cfg["logs_store"] = map[string]any{
					"enabled": true, "type": "sqlite", "config": map[string]any{"path": logsPath},
					"writer": map[string]any{"max_batch_size": 1},
				}
				cfg["client"].(map[string]any)["enable_logging"] = true
			}
			cfg["setup_token"] = "setup-token"
			asMockProvider(cfg)
		})
		if err := h.Gateway.Bootstrap(t.Context()); err != nil {
			t.Fatalf("Bootstrap %s: %v", node.NodeID, err)
		}
		nodes = append(nodes, h)
	}
	return nodes
}

// asMockProvider serves the mock upstream as a custom provider named
// mockProvider, so provider writes in these tests cannot touch a built-in one.
func asMockProvider(cfg map[string]any) {
	providers := cfg["providers"].(map[string]any)
	mock := providers["openai"].(map[string]any)
	mock["custom_provider_config"] = map[string]any{"base_provider_type": "openai"}
	cfg["providers"] = map[string]any{mockProvider: mock}
}

func clusterPair(t *testing.T) (a, b *testkit.Harness, bus *cluster.MemoryBus) {
	t.Helper()
	bus = cluster.NewMemoryBus("", 1000)
	nodes := clusterNodes(t, cluster.Config{}, bus, bus)
	return nodes[0], nodes[1], bus
}

func chat(h *testkit.Harness, vk string) int {
	return h.Do("POST", "/v1/chat/completions", map[string]string{"Content-Type": "application/json", "x-bf-vk": vk},
		[]byte(`{"model":"mock/gpt-4o-mini","messages":[{"role":"user","content":"hi"}]}`)).StatusCode()
}

func admin(t *testing.T, h *testkit.Harness, method, path, body string) []byte {
	t.Helper()
	resp := h.DoAdmin(method, path, setupJSON, []byte(body))
	if resp.StatusCode()/100 != 2 {
		t.Fatalf("%s %s: %d %s", method, path, resp.StatusCode(), resp.Body())
	}
	return resp.Body()
}

type virtualKey struct {
	ID    string `json:"id"`
	Value string `json:"value"`
}

func createVirtualKey(t *testing.T, h *testkit.Harness, name string) virtualKey {
	t.Helper()
	var out struct {
		VirtualKey virtualKey `json:"virtual_key"`
	}
	body := admin(t, h, "POST", "/api/governance/virtual-keys", `{"name":"`+name+`","provider_configs":[{"provider":"`+mockProvider+`","allowed_models":["*"],"key_ids":["*"]}]}`)
	if err := json.Unmarshal(body, &out); err != nil || out.VirtualKey.Value == "" {
		t.Fatalf("create virtual key: %s", body)
	}
	return out.VirtualKey
}

func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !ok() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func syncCounters(t *testing.T, h *testkit.Harness) map[string]int64 {
	t.Helper()
	c, _ := h.Gateway.Status().Snapshot()["cluster"].(map[string]any)
	s, ok := c["sync"].(map[string]any)
	if !ok {
		t.Fatalf("modules.cluster.sync missing: %v", c)
	}
	return s["counters"].(map[string]int64)
}

func TestClusterSync_VirtualKeyLifecycleAcrossNodes(t *testing.T) {
	t.Parallel()
	a, b, _ := clusterPair(t)
	vk := createVirtualKey(t, a, "vk-life")
	eventually(t, "b to accept the new key", func() bool { return chat(b, vk.Value) == fasthttp.StatusOK })

	admin(t, a, "PUT", "/api/governance/virtual-keys/"+vk.ID, `{"is_active":false}`)
	eventually(t, "b to refuse the deactivated key", func() bool { return chat(b, vk.Value) == fasthttp.StatusForbidden })
	admin(t, a, "PUT", "/api/governance/virtual-keys/"+vk.ID, `{"is_active":true}`)
	eventually(t, "b to accept the reactivated key", func() bool { return chat(b, vk.Value) == fasthttp.StatusOK })

	var rotated struct {
		VirtualKey virtualKey `json:"virtual_key"`
	}
	if err := json.Unmarshal(admin(t, a, "POST", "/api/governance/virtual-keys/"+vk.ID+"/rotate", ""), &rotated); err != nil || rotated.VirtualKey.Value == vk.Value {
		t.Fatalf("rotate: %+v %v", rotated, err)
	}
	eventually(t, "b to refuse the rotated-out value", func() bool { return chat(b, vk.Value) == fasthttp.StatusUnauthorized })
	if code := chat(b, rotated.VirtualKey.Value); code != fasthttp.StatusOK {
		t.Fatalf("b with the rotated value: %d", code)
	}

	admin(t, a, "DELETE", "/api/governance/virtual-keys/"+vk.ID, "")
	eventually(t, "b to refuse the deleted key", func() bool { return chat(b, rotated.VirtualKey.Value) == fasthttp.StatusUnauthorized })

	// A node never replays its own events, and no event carries a key value.
	if got := syncCounters(t, a); got["config_applied"] != 0 || got["config_published"] != 5 {
		t.Errorf("a counters = %v", got)
	}
	if got := syncCounters(t, b); got["config_applied"] != 5 || got["config_errors"] != 0 {
		t.Errorf("b counters = %v", got)
	}
	raw := a.DoAdmin("GET", "/api/o2router/cluster/events?topic=config&limit=200", setupJSON, nil).Body()
	for _, v := range []string{vk.Value, rotated.VirtualKey.Value, "sk-mock-test-key"} {
		if bytes.Contains(raw, []byte(v)) {
			t.Fatalf("cluster events leak %q: %s", v, raw)
		}
	}
}

func TestClusterSync_PublishesSuccessfulWritesOnly(t *testing.T) {
	t.Parallel()
	a, b, bus := clusterPair(t)
	for _, r := range []struct{ method, path, body string }{
		{"POST", "/api/governance/virtual-keys", `{not json`},
		{"PUT", "/api/governance/virtual-keys/missing", `{"is_active":false}`},
		{"DELETE", "/api/governance/teams/missing", ``},
		{"GET", "/api/governance/virtual-keys", ``},
	} {
		if resp := a.DoAdmin(r.method, r.path, setupJSON, []byte(r.body)); resp.StatusCode() == fasthttp.StatusOK && r.method != "GET" {
			t.Fatalf("%s %s unexpectedly succeeded", r.method, r.path)
		}
	}
	if events, _ := bus.Recent(t.Context(), cluster.TopicConfig, 10); len(events) != 0 {
		t.Fatalf("failed or read-only requests published %+v", events)
	}

	var team struct {
		Team struct {
			ID string `json:"id"`
		} `json:"team"`
	}
	_ = json.Unmarshal(admin(t, a, "POST", "/api/governance/teams", `{"name":"team-x"}`), &team)
	var customer struct {
		Customer struct {
			ID string `json:"id"`
		} `json:"customer"`
	}
	_ = json.Unmarshal(admin(t, a, "POST", "/api/governance/customers", `{"name":"customer-x"}`), &customer)
	loaded := func() (bool, bool) {
		d := b.Gateway.Server().GetGovernanceData(t.Context())
		return d.Teams[team.Team.ID] != nil, d.Customers[customer.Customer.ID] != nil
	}
	eventually(t, "b to load the team and customer", func() bool { tm, c := loaded(); return tm && c })
	admin(t, a, "DELETE", "/api/governance/teams/"+team.Team.ID, "")
	admin(t, a, "DELETE", "/api/governance/customers/"+customer.Customer.ID, "")
	eventually(t, "b to drop the team and customer", func() bool { tm, c := loaded(); return !tm && !c })

	// A provider key added on a reaches b's live provider config.
	var key struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal(admin(t, a, "POST", "/api/providers/"+mockProvider+"/keys", `{"name":"second-key","value":"sk-second-secret","models":["gpt-4o"],"weight":1}`), &key)
	hasKey := func(h *testkit.Harness) bool {
		keys := h.Gateway.Server().Config.GetProviderKeys(mockProvider)
		return slices.ContainsFunc(keys, func(k schemas.Key) bool { return k.ID == key.ID })
	}
	eventually(t, "b to load the new provider key", func() bool { return key.ID != "" && hasKey(b) })
	admin(t, a, "DELETE", "/api/providers/"+mockProvider+"/keys/"+key.ID, "")
	eventually(t, "b to drop the provider key", func() bool { return !hasKey(b) })

	events, _ := bus.Recent(t.Context(), cluster.TopicConfig, 50)
	raw, _ := json.Marshal(events)
	if bytes.Contains(raw, []byte("sk-second-secret")) || bytes.Contains(raw, []byte("second-key")) {
		t.Fatalf("events leak the provider key: %s", raw)
	}
	// b drops the key before it counts the event as applied.
	eventually(t, "b to count every event applied", func() bool { return syncCounters(t, b)["config_applied"] == int64(len(events)) })
	if got := syncCounters(t, b); got["config_errors"] != 0 {
		t.Fatalf("b counters = %v for %d events", got, len(events))
	}
}

func TestClusterSync_ClientConfigReachesPeers(t *testing.T) {
	t.Parallel()
	a, b, _ := clusterPair(t)
	var current struct {
		ClientConfig map[string]any `json:"client_config"`
	}
	if err := json.Unmarshal(admin(t, a, "GET", "/api/config", ""), &current); err != nil {
		t.Fatal(err)
	}
	current.ClientConfig["mcp_agent_depth"] = 7
	current.ClientConfig["log_retention_days"] = 7
	body, _ := json.Marshal(map[string]any{"client_config": current.ClientConfig, "framework_config": map[string]any{"pricing_sync_interval": 7200}})
	admin(t, a, "PUT", "/api/config", string(body))

	c := b.Gateway.Server().Config
	eventually(t, "b to apply the client and framework config", func() bool { return syncCounters(t, b)["config_applied"] == 2 })
	if got := *c.FrameworkSettings().Pricing.PricingSyncInterval; got != 7200 {
		t.Errorf("b pricing sync interval = %d", got)
	}
	if got := c.ClientSettings().MCPAgentDepth; got != 7 {
		t.Errorf("b MCP max agent depth = %d", got)
	}
}

func TestClusterSync_MCPCacheEvictionsReachPeers(t *testing.T) {
	t.Parallel()
	a, b, bus := clusterPair(t)
	ref := json.RawMessage(`{"mcp_client_id":"mcp-1"}`)
	for _, ev := range []cluster.Event{
		{NodeID: "node-a", Type: "mcp_session.revoked", TargetType: "mcp_session", TargetID: "token-1", Payload: ref},
		{NodeID: "node-a", Type: "mcp_header_credential.revoked", TargetType: "mcp_header_credential", TargetID: "cred-1", Payload: ref},
		{NodeID: "node-a", Type: "oauth_config.token_revoked", TargetType: "oauth_config", TargetID: "oauth-1"},
		{NodeID: "node-b", Type: "mcp_session.revoked", TargetType: "mcp_session", TargetID: "self"},
		{NodeID: "node-a", Type: "logs.deleted", TargetType: "logs"},
	} {
		if _, err := bus.Publish(t.Context(), cluster.TopicConfig, ev); err != nil {
			t.Fatal(err)
		}
	}
	eventually(t, "b to process the final logs.deleted event", func() bool { return syncCounters(t, b)["config_ignored"] == 1 })
	if got := syncCounters(t, b); got["config_applied"] != 3 || got["config_errors"] != 0 {
		t.Fatalf("b counters = %v", got)
	}
	eventually(t, "a to apply b's eviction", func() bool { return syncCounters(t, a)["config_applied"] == 1 })
}

// Provider and key writes on one node change what a peer serves: each step's
// request is sent to b only after b applied a's write.
func TestClusterSync_ProviderWritesReachPeers(t *testing.T) {
	t.Parallel()
	a, b, _ := clusterPair(t)
	const p = "mock-peer"
	admin(t, a, "POST", "/api/providers", `{"provider":"`+p+`","custom_provider_config":{"base_provider_type":"openai"},`+
		`"network_config":{"base_url":"`+a.Upstream.URL+`","allow_private_network":true,"max_retries":0}}`)
	var key struct {
		ID string `json:"id"`
	}
	vkBody := `{"name":"vk-peer","provider_configs":[{"provider":"` + p + `","allowed_models":["*"],"key_ids":["*"]}]}`
	var vk struct {
		VirtualKey virtualKey `json:"virtual_key"`
	}
	ask := func() int {
		return b.Do("POST", "/v1/chat/completions", map[string]string{"Content-Type": "application/json", "x-bf-vk": vk.VirtualKey.Value},
			[]byte(`{"model":"`+p+`/gpt-4o-mini","messages":[{"role":"user","content":"hi"}]}`)).StatusCode()
	}
	for _, step := range []struct {
		name  string
		write func()
		ok    bool
	}{
		{"key added", func() {
			_ = json.Unmarshal(admin(t, a, "POST", "/api/providers/"+p+"/keys", `{"name":"k","value":"sk-peer","models":["gpt-4o-mini"],"weight":1}`), &key)
			_ = json.Unmarshal(admin(t, a, "POST", "/api/governance/virtual-keys", vkBody), &vk)
		}, true},
		{"key narrowed", func() {
			admin(t, a, "PUT", "/api/providers/"+p+"/keys/"+key.ID, `{"name":"k","value":"sk-peer","models":["gpt-4o"],"weight":1}`)
		}, false},
		{"key widened", func() {
			admin(t, a, "PUT", "/api/providers/"+p+"/keys/"+key.ID, `{"name":"k","value":"sk-peer","models":["gpt-4o-mini"],"weight":1}`)
		}, true},
		{"provider deleted", func() { admin(t, a, "DELETE", "/api/providers/"+p, "") }, false},
	} {
		applied := syncCounters(t, b)["config_applied"]
		step.write()
		eventually(t, "b to apply "+step.name, func() bool { return syncCounters(t, b)["config_applied"] > applied })
		eventually(t, "b to serve the provider after "+step.name, func() bool { return (ask() == fasthttp.StatusOK) == step.ok })
	}
	if got := syncCounters(t, b); got["config_errors"] != 0 {
		t.Fatalf("b counters = %v", got)
	}
}

func TestClusterSync_RelayWritesReachPeers(t *testing.T) {
	t.Parallel()
	a, b, _ := clusterPair(t)
	admin(t, a, "POST", "/api/relays", `{"name":"peer","base_url":"`+a.Upstream.URL+`","auth":{"type":"none"},"skip_route_check":true}`)
	relay := func() int {
		return b.Do("POST", "/relay/peer/v1/chat/completions", map[string]string{"Content-Type": "application/json"},
			[]byte(`{"model":"gpt-4o-mini","messages":[{"role":"user","content":"hi"}]}`)).StatusCode()
	}
	eventually(t, "b to serve the relay", func() bool { return relay() == fasthttp.StatusOK })
	admin(t, a, "DELETE", "/api/relays/peer", "")
	eventually(t, "b to stop serving the relay", func() bool { return relay() == fasthttp.StatusNotFound })
}

// An update can reach a peer after the row was deleted, or for a row the peer
// never loaded. It is applied as a delete at once, not after Bifrost's wait
// for a row written elsewhere to become readable.
func TestClusterSync_UpdateOfAMissingRowDoesNotWait(t *testing.T) {
	t.Parallel()
	bus := cluster.NewMemoryBus("", 1000)
	receiver := clusterNodes(t, cluster.Config{}, bus)[0]
	kinds := []string{"virtual_key", "team", "customer", "model_config", "routing_rule", "webhook", "pricing_override"}
	start := time.Now()
	for _, kind := range kinds {
		ev := cluster.Event{NodeID: "peer", Type: kind + ".updated", TargetType: kind, TargetID: "missing-" + kind}
		if _, err := bus.Publish(t.Context(), cluster.TopicConfig, ev); err != nil {
			t.Fatal(err)
		}
	}
	eventually(t, "every update to be applied", func() bool { return syncCounters(t, receiver)["config_applied"] == int64(len(kinds)) })
	if elapsed := time.Since(start); elapsed >= lib.DBLookupMaxRetries*lib.DBLookupDelay {
		t.Fatalf("applying %d updates of missing rows took %s", len(kinds), elapsed)
	}
	if got := syncCounters(t, receiver); got["config_errors"] != 0 {
		t.Fatalf("receiver counters = %v", got)
	}
}

// stallBus, once armed, holds its node's next config event until gate
// closes, so the shared ring can trim past that node's cursor.
type stallBus struct {
	*cluster.MemoryBus
	armed      atomic.Bool
	gate, held chan struct{}
	once       sync.Once
}

func (s *stallBus) Subscribe(ctx context.Context, topic, cursor string, onEvent func(context.Context, cluster.Event) error, onGap func(context.Context, string)) error {
	if topic != cluster.TopicConfig {
		return s.MemoryBus.Subscribe(ctx, topic, cursor, onEvent, onGap)
	}
	return s.MemoryBus.Subscribe(ctx, topic, cursor, func(ctx context.Context, ev cluster.Event) error {
		if s.armed.Load() {
			s.once.Do(func() {
				close(s.held)
				<-s.gate
			})
		}
		return onEvent(ctx, ev)
	}, onGap)
}

func TestClusterSync_GapTriggersFullResync(t *testing.T) {
	t.Parallel()
	bus := cluster.NewMemoryBus("", 3)
	stall := &stallBus{MemoryBus: bus, gate: make(chan struct{}), held: make(chan struct{})}
	nodes := clusterNodes(t, cluster.Config{}, bus, stall)
	a, b := nodes[0], nodes[1]

	// b caches both keys before anything is stalled, so the resync has to
	// evict one from memory, not merely never load it.
	doomed := createVirtualKey(t, a, "vk-doomed")
	revoked := createVirtualKey(t, a, "vk-revoked")
	eventually(t, "b to accept both keys", func() bool {
		return chat(b, doomed.Value) == fasthttp.StatusOK && chat(b, revoked.Value) == fasthttp.StatusOK
	})

	stall.armed.Store(true)
	admin(t, a, "POST", "/api/governance/teams", `{"name":"decoy"}`)
	<-stall.held
	admin(t, a, "DELETE", "/api/governance/virtual-keys/"+doomed.ID, "")
	admin(t, a, "PUT", "/api/governance/virtual-keys/"+revoked.ID, `{"is_active":false}`)
	fresh := createVirtualKey(t, a, "vk-fresh")
	for i := range 4 {
		admin(t, a, "POST", "/api/governance/teams", `{"name":"filler-`+strconv.Itoa(i)+`"}`)
	}
	close(stall.gate)

	eventually(t, "b to resync", func() bool { return syncCounters(t, b)["config_resyncs"] == 1 })
	if code := chat(b, fresh.Value); code != fasthttp.StatusOK {
		t.Errorf("b with a key only the resync loaded: %d", code)
	}
	if code := chat(b, revoked.Value); code != fasthttp.StatusForbidden {
		t.Errorf("b with a key deactivated during the gap: %d", code)
	}
	if code := chat(b, doomed.Value); code != fasthttp.StatusUnauthorized {
		t.Errorf("b with a cached key deleted during the gap: %d", code)
	}
	if n := len(b.Gateway.Server().GetGovernanceData(t.Context()).Teams); n != 5 {
		t.Errorf("b teams = %d, want 5", n)
	}
	if got := syncCounters(t, b); got["config_gaps"] != 1 || got["config_errors"] != 0 {
		t.Errorf("b counters = %v", got)
	}
}

// lossyBus, once armed, fails every config publish.
type lossyBus struct {
	*cluster.MemoryBus
	armed atomic.Bool
}

func (l *lossyBus) Publish(ctx context.Context, topic string, ev cluster.Event) (string, error) {
	if topic == cluster.TopicConfig && l.armed.Load() {
		return "", errors.New("bus unavailable")
	}
	return l.MemoryBus.Publish(ctx, topic, ev)
}

func TestClusterSync_ReconcileCatchesAFailedPublish(t *testing.T) {
	t.Parallel()
	bus := cluster.NewMemoryBus("", 1000)
	lossy := &lossyBus{MemoryBus: bus}
	nodes := clusterNodes(t, cluster.Config{ReconcileInterval: time.Second}, lossy, bus)
	a, b := nodes[0], nodes[1]
	vk := createVirtualKey(t, a, "vk-unpublished-delete")
	eventually(t, "b to accept the key", func() bool { return chat(b, vk.Value) == fasthttp.StatusOK })

	before := syncCounters(t, b)["config_reconciles"]
	lossy.armed.Store(true)
	admin(t, a, "DELETE", "/api/governance/virtual-keys/"+vk.ID, "")
	if syncCounters(t, a)["config_errors"] == 0 {
		t.Fatal("the delete's publish did not fail")
	}
	eventually(t, "b to refuse the deleted key", func() bool { return chat(b, vk.Value) == fasthttp.StatusUnauthorized })
	// Key eviction is visible before the periodic reload records completion.
	eventually(t, "b to complete periodic reconciliation", func() bool { return syncCounters(t, b)["config_reconciles"] > before })
	if got := syncCounters(t, b); got["config_errors"] != 0 || got["config_gaps"] != 0 || got["config_resyncs"] != 0 {
		t.Fatalf("b counters = %v", got)
	}
}

func TestClusterSync_KVReplicatesSealed(t *testing.T) {
	t.Parallel()
	a, b, bus := clusterPair(t)
	kvA, kvB := a.Gateway.Server().Config.SharedTables.RealtimeKeys, b.Gateway.Server().Config.SharedTables.RealtimeKeys
	const key = "realtime:ephemeral-key:ek_bf_feedfacecafe"
	value := lib.RealtimeKeyMapping{KeyID: "mock-key-1", VirtualKey: "sk-bf-kv-secret", ProviderToken: "ek_upstream_secret"}
	kvA.PutWithTTL(key, value, time.Minute)
	eventually(t, "b to receive the entry", func() bool { v, ok := kvB.Get(key); return ok && v == value })
	kvA.Delete(key)
	eventually(t, "b to drop the entry", func() bool { _, ok := kvB.Get(key); return !ok })

	events, _ := bus.Recent(t.Context(), cluster.TopicKV, 50)
	if len(events) != 2 || events[0].NodeID != "node-a" || events[1].NodeID != "node-a" {
		t.Fatalf("kv events = %+v (a peer's replay must not publish again)", events)
	}
	stored, _ := json.Marshal(events)
	served := a.DoAdmin("GET", "/api/o2router/cluster/events?topic=kv", setupJSON, nil).Body()
	for _, s := range []string{"ek_bf_feedfacecafe", "sk-bf-kv-secret", "ek_upstream_secret", "realtime:"} {
		if bytes.Contains(stored, []byte(s)) || bytes.Contains(served, []byte(s)) {
			t.Fatalf("kv events carry %q in the clear", s)
		}
	}
	if len(events[0].Payload) == 0 || bytes.Contains(served, []byte(`"payload"`)) || !bytes.Contains(served, []byte(`"kv.delete"`)) {
		t.Fatalf("stored events must be sealed and served ones stripped: %s", served)
	}
	if got := syncCounters(t, b); got["kv_applied"] != 2 || got["kv_errors"] != 0 || got["kv_published"] != 0 {
		t.Fatalf("b counters = %v", got)
	}
}

func TestClusterSync_Readiness(t *testing.T) {
	t.Parallel()
	a := clusterNodes(t, cluster.Config{}, cluster.NewMemoryBus("", 1000))[0]
	var noop []*testkit.Harness
	for range 2 {
		h := testkit.Prepare(t, nil, adminOn, gateway.WithCluster(cluster.Config{Enabled: true, Backend: "noop", OnNonScalable: "warn"}))
		editBifrostConfig(t, h, func(cfg map[string]any) { cfg["encryption_key"] = testEncryptionKey })
		if err := h.Gateway.Bootstrap(t.Context()); err != nil {
			t.Fatal(err)
		}
		noop = append(noop, h)
	}
	h := noop[0]
	// Gateways in one process with no node_id must not share the generated one.
	id := func(h *testkit.Harness) any {
		return h.Gateway.Status().Snapshot()["cluster"].(map[string]any)["node_id"]
	}
	if id(noop[0]) == "" || id(noop[0]) == id(noop[1]) {
		t.Errorf("generated node IDs = %v, %v", id(noop[0]), id(noop[1]))
	}
	for _, c := range []struct {
		h    *testkit.Harness
		want string
	}{{a, cluster.StatusDistributed}, {h, cluster.StatusSingleNodeOnly}} {
		st, _ := c.h.Gateway.Status().Snapshot()["cluster"].(map[string]any)
		report := st["readiness"].(cluster.ReadinessReport)
		for _, name := range []string{"config_sync", "kv_sync", "mcp_cache", "ws_logs", "audit"} {
			if got := report.Components[name].Status; got != c.want {
				t.Errorf("%s = %q, want %q", name, got, c.want)
			}
		}
		_, syncing := st["sync"]
		if syncing != (c.want == cluster.StatusDistributed) {
			t.Errorf("sync reported = %v for %s", syncing, c.want)
		}
	}
	if s := a.Gateway.Status().Snapshot()["cluster"].(map[string]any)["sync"].(map[string]any); s["config"] != true || s["kv"] != true || s["kv_encrypted"] != true {
		t.Errorf("sync = %v", s)
	}
}

// Not parallel: it reads every goroutine's stack, so no other gateway may run.
func TestClusterSync_CloseStopsSyncGoroutines(t *testing.T) {
	a, b, bus := clusterPair(t)
	for _, h := range []*testkit.Harness{a, b} {
		if err := h.Gateway.Close(); err != nil {
			t.Fatal(err)
		}
	}
	if bus.Healthy(t.Context()) {
		t.Fatal("Close left the supplied bus open")
	}
	buf := make([]byte, 1<<22)
	stacks := string(buf[:runtime.Stack(buf, true)])
	for _, fn := range []string{"gateway.(*clusterSync)", "gateway.(*kvSync)"} {
		if strings.Contains(stacks, fn) {
			t.Fatalf("%s still running after Close:\n%s", fn, stacks)
		}
	}
}
