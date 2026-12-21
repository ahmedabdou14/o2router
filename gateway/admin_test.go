package gateway_test

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ahmedabdou14/o2router/edge"
	"github.com/ahmedabdou14/o2router/gateway"
	"github.com/ahmedabdou14/o2router/testkit"
)

var (
	adminOn = gateway.WithAdminAPI(gateway.AdminAPIConfig{Enabled: true})
	quiet   = gateway.WithLogger(slog.New(slog.DiscardHandler))
)

func TestAdminAPI_ListenersServeSeparateSurfaces(t *testing.T) {
	h := testkit.Start(t, nil, adminOn)
	chat := []byte(`{"model":"openai/gpt-4o-mini","messages":[{"role":"user","content":"hi"}]}`)
	jsonCT := map[string]string{"Content-Type": "application/json"}

	if got := h.Do("POST", "/v1/chat/completions", jsonCT, chat).StatusCode(); got != 200 {
		t.Fatalf("public chat completion: got %d, want 200", got)
	}
	for _, p := range []string{"/api/o2router/status", "/api/providers", "/metrics", "/ws", "/"} {
		if got := h.Do("GET", p, nil, nil).StatusCode(); got != 404 {
			t.Errorf("public GET %s: got %d, want 404", p, got)
		}
	}

	if got := h.DoAdmin("GET", "/api/o2router/status", nil, nil).StatusCode(); got != 200 {
		t.Fatalf("admin GET /api/o2router/status: got %d, want 200", got)
	}
	if got := h.DoAdmin("GET", "/health", nil, nil).StatusCode(); got != 200 {
		t.Fatalf("admin GET /health: got %d, want 200", got)
	}
	if got := h.DoAdmin("POST", "/v1/chat/completions", jsonCT, chat).StatusCode(); got != 404 {
		t.Fatalf("admin chat completion: got %d, want 404", got)
	}
	for _, p := range []string{"/mcp", "/v1/mcp"} {
		if got := h.DoAdmin("POST", p, jsonCT, []byte(`{}`)).StatusCode(); got != 404 {
			t.Errorf("admin POST %s: got %d, want 404", p, got)
		}
	}
}

func TestAdminAPI_OffByDefault(t *testing.T) {
	h := testkit.Start(t, nil)
	if h.Gateway.AdminHandler() != nil {
		t.Fatal("admin handler must be nil when admin_api is off")
	}
	if got := h.Do("GET", "/api/o2router/status", nil, nil).StatusCode(); got != 404 {
		t.Fatalf("public GET /api/o2router/status: got %d, want 404", got)
	}
}

// Edge's passthrough mode never reopens admin or UI routes on the public listener.
func TestAdminAPI_PublicDenyIgnoresEdgeMode(t *testing.T) {
	h := testkit.Start(t, nil, gateway.WithEdge(edge.Config{Mode: edge.ModePassthrough}))
	for _, p := range []string{"/api/providers", "/ws", "/metrics", "/robots.txt", "/v1/mcp"} {
		if got := h.Do("GET", p, nil, nil).StatusCode(); got != 404 {
			t.Errorf("public GET %s: got %d, want 404", p, got)
		}
	}
}

func TestAdminAPI_AuditRecordsMutationsWithClaimedActor(t *testing.T) {
	h := testkit.Start(t, nil, adminOn)
	// Bifrost applied the openai provider from config.json while it started.
	if entries, total := auditTotal(t, h); total != 1 || entries[0].EventName != "config.file_applied" ||
		entries[0].TargetID != "openai" || entries[0].Credential != "config_file" {
		t.Fatalf("startup audit entries: %+v", entries)
	}

	h.DoAdmin("POST", "/api/session/logout", map[string]string{
		"X-O2Router-Actor-Sub":   "user-123",
		"X-O2Router-Actor-Email": "ops@example.com",
	}, nil)

	resp := h.DoAdmin("GET", "/api/o2router/audit", nil, nil)
	if resp.StatusCode() != 200 {
		t.Fatalf("GET /api/o2router/audit: got %d", resp.StatusCode())
	}
	var body struct {
		Total   int64                `json:"total"`
		Entries []gateway.AuditEntry `json:"entries"`
	}
	if err := json.Unmarshal(resp.Body(), &body); err != nil {
		t.Fatalf("decode audit: %v", err)
	}
	if body.Total != 2 || len(body.Entries) != 2 {
		t.Fatalf("audit entries: %+v", body)
	}
	e := body.Entries[0]
	if e.ActorSub != "user-123" || e.ActorEmail != "ops@example.com" || e.Path != "/api/session/logout" || e.Method != http.MethodPost || e.Credential == "" {
		t.Fatalf("audit entry: %+v", e)
	}

	// Reads are off by default. The public listener never audits.
	h.DoAdmin("GET", "/api/providers", nil, nil)
	h.Do("POST", "/api/session/logout", nil, nil)
	if _, total := auditTotal(t, h); total != 2 {
		t.Fatalf("audit total after reads: got %d, want 2", total)
	}
}

func TestAdminAPI_DurableGovernanceAudit(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.jsonl")
	boot := func(t *testing.T) *testkit.Harness {
		t.Helper()
		h := testkit.Prepare(t, nil, gateway.WithAdminAPI(gateway.AdminAPIConfig{
			Enabled: true, Audit: &gateway.AuditConfig{FilePath: path, AuditReads: true},
		}))
		editBifrostConfig(t, h, func(cfg map[string]any) {
			cfg["setup_token"] = setupJSON["X-Bifrost-Setup-Token"]
			cfg["encryption_key"] = testEncryptionKey
			cfg["config_store"] = map[string]any{"enabled": true, "type": "sqlite", "config": map[string]any{"path": filepath.Join(dir, "config.db")}}
			asMockProvider(cfg)
		})
		if err := h.Gateway.Bootstrap(t.Context()); err != nil {
			t.Fatal(err)
		}
		return h
	}
	var team, customer, key string
	t.Run("write", func(t *testing.T) {
		h := boot(t)
		create := func(path, kind, body string) string {
			var obj map[string]json.RawMessage
			if err := json.Unmarshal(admin(t, h, "POST", path, body), &obj); err != nil {
				t.Fatal(err)
			}
			var entity struct{ ID string }
			if err := json.Unmarshal(obj[kind], &entity); err != nil || entity.ID == "" {
				t.Fatalf("create %s: missing ID (%v)", kind, err)
			}
			return entity.ID
		}
		team = create("/api/governance/teams", "team", `{"name":"payments"}`)
		customer = create("/api/governance/customers", "customer", `{"name":"retail"}`)
		key = create("/api/governance/virtual-keys", "virtual_key", `{"name":"automation","team_id":"`+team+`"}`)
		admin(t, h, "PUT", "/api/governance/virtual-keys/"+key, `{"customer_id":"`+customer+`"}`)
	})
	t.Run("restart and read", func(t *testing.T) {
		h := boot(t)
		if resp := h.DoAdmin("GET", "/api/governance/teams", nil, nil); resp.StatusCode() < 400 {
			t.Fatalf("unauthenticated read: %d", resp.StatusCode())
		}
		admin(t, h, "GET", "/api/governance/teams?q=private-query", "")
	})
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(b, []byte("private-query")) || bytes.Contains(b, []byte("sk-bf-")) ||
		bytes.Contains(b, []byte(setupJSON["X-Bifrost-Setup-Token"])) {
		t.Fatal("audit file contains a query or a credential")
	}
	var moves, reads int
	for line := range bytes.Lines(b) {
		var e gateway.AuditEntry
		if err := json.Unmarshal(line, &e); err != nil {
			t.Fatal(err)
		}
		switch {
		case e.EventName == "virtual_key.updated":
			moves++
			if e.TargetID != key || e.OldOwner == nil || e.OldOwner.TeamID != team || e.NewOwner == nil || e.NewOwner.CustomerID != customer {
				t.Fatalf("move lost its ownership: %+v", e)
			}
		case e.Method == http.MethodGet:
			reads++
			if e.Path != "/api/governance/teams" || e.Status != 200 {
				t.Fatalf("unexpected read: %+v", e)
			}
		default:
			continue
		}
		if e.Credential != "setup_token" || e.Principal != "setup" || e.ActorSub != "" || e.Before != nil || e.After != nil {
			t.Fatalf("unexpected attribution or snapshots: %+v", e)
		}
	}
	if moves != 1 || reads != 1 {
		t.Fatalf("after restart: %d moves, %d reads; want one of each", moves, reads)
	}
}

// LOG_LEVEL never hides an audit line, while other info lines stay filtered.
func TestAdminAPI_AuditLinesIgnoreLogLevel(t *testing.T) {
	var buf syncBuffer
	log := slog.New(slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: slog.LevelError}))
	h := testkit.Start(t, nil, adminOn, gateway.WithLogger(log))
	h.DoAdmin("POST", "/api/session/logout", nil, nil)

	out := buf.String()
	if strings.Count(out, `"msg":"admin audit event"`) != 2 || !strings.Contains(out, `"event_name":"config.file_applied"`) {
		t.Fatalf("want the startup and logout audit lines at LOG_LEVEL=error, got:\n%s", out)
	}
	for line := range strings.Lines(out) {
		if strings.Contains(line, `"level":"INFO"`) && !strings.Contains(line, `"msg":"admin audit event"`) {
			t.Fatalf("an info line other than audit passed LOG_LEVEL=error: %s", line)
		}
	}
}

type syncBuffer struct {
	mu sync.Mutex
	b  strings.Builder
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func auditTotal(t *testing.T, h *testkit.Harness) ([]gateway.AuditEntry, int64) {
	t.Helper()
	var body struct {
		Total   int64                `json:"total"`
		Entries []gateway.AuditEntry `json:"entries"`
	}
	if err := json.Unmarshal(h.DoAdmin("GET", "/api/o2router/audit", nil, nil).Body(), &body); err != nil {
		t.Fatalf("decode audit: %v", err)
	}
	return body.Entries, body.Total
}

func TestAdminAPI_RefusesBasePath(t *testing.T) {
	h := testkit.Prepare(t, nil)
	h.Gateway.Server().BasePath = "/llm"
	err := h.Gateway.Bootstrap(context.Background())
	if err == nil || !strings.Contains(err.Error(), "base_path") {
		t.Fatalf("Bootstrap with base_path: got %v, want a base_path error", err)
	}
}

func TestAdminAPI_StartupValidation(t *testing.T) {
	t.Setenv("TMPDIR", t.TempDir())
	cases := map[string]gateway.AdminAPIConfig{
		"same port as public":      {Enabled: true, Listen: "127.0.0.1:8080"},
		"wildcard on public port":  {Enabled: true, Listen: "0.0.0.0:8080", AllowNonLoopback: true},
		"non-loopback not allowed": {Enabled: true, Listen: "0.0.0.0:8081"},
		"bad address":              {Enabled: true, Listen: "8081"},
		"server-wide edge bound":   {Enabled: true, Edge: &edge.Config{MaxConnections: 10}},
		"plain http audit webhook": {Enabled: true, Audit: &gateway.AuditConfig{WebhookURL: "http://siem.example/hook"}},
		"negative webhook timeout": {Enabled: true, Audit: &gateway.AuditConfig{WebhookTimeout: -time.Second}},
	}
	for name, cfg := range cases {
		if _, err := gateway.New(quiet, gateway.WithListen("0.0.0.0", 8080), gateway.WithAdminAPI(cfg)); err == nil {
			t.Errorf("%s: expected startup error", name)
		}
	}

	ok := map[string]gateway.AdminAPIConfig{
		"disabled collides harmlessly": {Listen: "0.0.0.0:8080"},
		"default loopback":             {Enabled: true},
		"allowed non-loopback":         {Enabled: true, Listen: "0.0.0.0:8081", AllowNonLoopback: true},
		"loopback audit webhook":       {Enabled: true, Audit: &gateway.AuditConfig{WebhookURL: "http://127.0.0.1:9/audit"}},
	}
	for name, cfg := range ok {
		gw, err := gateway.New(quiet, gateway.WithListen("0.0.0.0", 8080), gateway.WithAdminAPI(cfg))
		if err != nil {
			t.Errorf("%s: unexpected error %v", name, err)
			continue
		}
		if err := gw.Close(); err != nil {
			t.Errorf("%s: close: %v", name, err)
		}
	}
}
