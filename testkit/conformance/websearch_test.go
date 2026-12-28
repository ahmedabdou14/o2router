package conformance_test

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/maximhq/bifrost/core/mcp"
	"github.com/maximhq/bifrost/core/schemas"

	"github.com/ahmedabdou14/o2router/edge"
	"github.com/ahmedabdou14/o2router/gateway"
	"github.com/ahmedabdou14/o2router/internal/egress"
	"github.com/ahmedabdou14/o2router/internal/websearchctx"
	"github.com/ahmedabdou14/o2router/plugin"
	"github.com/ahmedabdou14/o2router/plugins/pii"
	"github.com/ahmedabdou14/o2router/plugins/usage"
	"github.com/ahmedabdou14/o2router/plugins/websearch"
	"github.com/ahmedabdou14/o2router/testkit"
)

type funcSearchBackend struct {
	name string
	fn   func(context.Context, websearch.SearchRequest) (websearch.SearchResponse, error)
}

func (b *funcSearchBackend) Name() string { return b.name }
func (b *funcSearchBackend) Search(ctx context.Context, req websearch.SearchRequest) (websearch.SearchResponse, error) {
	return b.fn(ctx, req)
}

func writeSQLiteBifrostConfig(t *testing.T, dir, upstreamURL string) {
	t.Helper()
	pricingPath := filepath.Join(dir, "pricing.json")
	if err := os.WriteFile(pricingPath, []byte(`{}`), 0o600); err != nil {
		t.Fatalf("write pricing.json: %v", err)
	}
	cfg := map[string]any{
		"$schema":     "https://www.getbifrost.ai/schema",
		"setup_token": "test-setup-token",
		"config_store": map[string]any{
			"enabled": true,
			"type":    "sqlite",
			"config":  map[string]any{"path": filepath.Join(dir, "config.db")},
		},
		"logs_store": map[string]any{"enabled": false},
		"plugins":    []map[string]any{{"name": "telemetry", "enabled": false}},
		"client": map[string]any{
			"drop_excess_requests":      false,
			"enable_logging":            false,
			"disable_content_logging":   true,
			"initial_pool_size":         8,
			"max_request_body_size_mb":  10,
			"enforce_governance_header": false,
			"enforce_auth_on_inference": false,
			"allow_direct_keys":         false,
		},
		"framework": map[string]any{
			"pricing": map[string]any{
				"pricing_url":               "file://" + pricingPath,
				"model_parameters_url":      "file://" + pricingPath,
				"mcp_library_sync_interval": 0,
				"live_models_sync_interval": 0,
			},
		},
		"providers": map[string]any{
			"openai": map[string]any{
				"keys": []map[string]any{{
					"id": "mock-key-1", "name": "mock-key", "value": "sk-mock-test-key",
					"models": []string{"gpt-4o-mini", "gpt-4o"}, "weight": 1.0,
				}},
				"network_config": map[string]any{
					"base_url":                           upstreamURL,
					"allow_private_network":              true,
					"default_request_timeout_in_seconds": 10,
					"max_retries":                        0,
				},
			},
		},
	}
	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "config.json"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
}

func startWebSearchGateway(t *testing.T, upstream http.Handler, wsPlugin *websearch.Plugin, extra ...gateway.Option) (*gateway.Gateway, *captureSink, *syncLogBuffer) {
	t.Helper()
	srv := httptest.NewServer(upstream)
	t.Cleanup(srv.Close)

	dir := t.TempDir()
	writeSQLiteBifrostConfig(t, dir, srv.URL)

	logBuf := &syncLogBuffer{}
	logger := slog.New(slog.NewTextHandler(logBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))

	sink := &captureSink{}
	uPlugin, err := usage.NewWithSinks(t.Context(), usage.Config{
		Enabled:      true,
		FlushEvery:   10 * time.Millisecond,
		DrainTimeout: 2 * time.Second,
	}, []usage.NamedSink{{Name: "capture", Sink: sink}}, logger)
	if err != nil {
		t.Fatal(err)
	}

	edgeCfg := edge.Config{
		Mode:                 edge.ModeAllowlist,
		AllowedGroups:        []edge.RouteGroup{edge.GroupHealth, edge.GroupInference, edge.GroupAnthropic},
		HardenHeaders:        true,
		StripUpstreamHeaders: true,
	}
	opts := []gateway.Option{
		gateway.WithAppDir(dir),
		gateway.WithLogger(logger),
		gateway.WithEdge(edgeCfg),
		gateway.WithAdminAPI(gateway.AdminAPIConfig{Enabled: true}),
		gateway.WithPlugin(wsPlugin, schemas.PluginPlacementPreBuiltin, -190),
		gateway.WithPlugin(uPlugin, schemas.PluginPlacementPostBuiltin, math.MaxInt),
	}
	opts = append(opts, extra...)

	gw, err := gateway.New(opts...)
	if err != nil {
		t.Fatalf("gateway.New: %v", err)
	}
	if err := gw.Bootstrap(context.Background()); err != nil {
		t.Fatalf("gateway.Bootstrap: %v", err)
	}
	t.Cleanup(func() { _ = gw.Close() })
	return gw, sink, logBuf
}

func TestWebSearchGatewayLoopUsageAndAdminGuards(t *testing.T) {
	var turns atomic.Int32
	var sawSanitizedToolResult atomic.Bool
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || !strings.HasSuffix(r.URL.Path, "/chat/completions") {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"object":"list","data":[]}`)
			return
		}
		body, _ := io.ReadAll(r.Body)
		turn := turns.Add(1)
		w.Header().Set("Content-Type", "application/json")
		if turn == 1 {
			if strings.Contains(string(body), "web_search_options") {
				t.Errorf("turn 1 leaked native web_search_options upstream: %s", body)
			}
			_, _ = io.WriteString(w, `{"id":"chatcmpl-1","object":"chat.completion","created":1700000000,"model":"gpt-4o-mini","choices":[{"index":0,"message":{"role":"assistant","content":"","tool_calls":[{"id":"call_ws_1","type":"function","function":{"name":"o2_web_search","arguments":"{\"query\":\"o2router docs\"}"}}]},"finish_reason":"tool_calls"}],"usage":{"prompt_tokens":10,"completion_tokens":5,"total_tokens":15}}`)
			return
		}
		if strings.Contains(string(body), "https://docs.example.com/guide") && !strings.Contains(string(body), "<b>") {
			sawSanitizedToolResult.Store(true)
		}
		_, _ = io.WriteString(w, `{"id":"chatcmpl-2","object":"chat.completion","created":1700000001,"model":"gpt-4o-mini","choices":[{"index":0,"message":{"role":"assistant","content":"See https://docs.example.com/guide"},"finish_reason":"stop"}],"usage":{"prompt_tokens":20,"completion_tokens":8,"total_tokens":28}}`)
	})

	deps := plugin.Deps{Egress: egress.Options{AllowPrivate: true, Timeout: 5 * time.Second}}
	wsPlugin, err := websearch.New(websearch.Config{
		Enabled:         true,
		SearchProviders: map[string]websearch.ProviderConfig{"stub": {Type: "sdk"}},
		Mode:            websearch.ModeGatewayOnly,
		DefaultChain:    []string{"stub"},
		AllowedDomains:  []string{"docs.example.com"},
	}, deps, websearch.WithBackend("stub", &funcSearchBackend{
		name: "stub",
		fn: func(_ context.Context, _ websearch.SearchRequest) (websearch.SearchResponse, error) {
			return websearch.SearchResponse{
				Provider: "stub",
				Results:  []websearch.SearchResult{{Title: "Guide", URL: "https://docs.example.com/guide", Snippet: "<b>clean</b>"}},
			}, nil
		},
	}))
	if err != nil {
		t.Fatal(err)
	}

	gw, sink, logBuf := startWebSearchGateway(t, upstream, wsPlugin)
	h := &testkit.Harness{Gateway: gw}
	jsonHdr := map[string]string{"Content-Type": "application/json"}

	// 1. Two-turn gateway search loop runs PreMCPHook via Bifrost's real injected-tool vouch.
	resp := h.Do(http.MethodPost, "/v1/chat/completions", jsonHdr,
		[]byte(`{"model":"openai/gpt-4o-mini","messages":[{"role":"user","content":"find docs"}],"web_search_options":{}}`))
	if resp.StatusCode() != http.StatusOK {
		t.Fatalf("gateway search status = %d, body=%s\nlogs:\n%s", resp.StatusCode(), resp.Body(), logBuf.String())
	}
	if !sawSanitizedToolResult.Load() || turns.Load() != 2 {
		t.Fatalf("expected 2-turn loop with sanitized tool result, turns=%d sanitized=%v", turns.Load(), sawSanitizedToolResult.Load())
	}
	if got := string(resp.Header.Peek(websearchctx.HeaderMode)); got != "gateway" {
		t.Fatalf("X-O2Router-WebSearch-Mode = %q, want gateway", got)
	}
	if got := string(resp.Header.Peek(websearchctx.HeaderTool)); got != websearch.CanonicalToolName {
		t.Fatalf("X-O2Router-WebSearch-Tool = %q, want %q", got, websearch.CanonicalToolName)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	events, ok := sink.waitEvent(ctx)
	if !ok || len(events) == 0 || events[0].WebSearchCalls != 1 {
		t.Fatalf("usage events = %+v (ok=%v), want WebSearchCalls == 1", events, ok)
	}

	// 2. Admin GET /api/providers/openai hides synthetic o2_web_search from injected_tools.
	adminHdr := map[string]string{
		"Content-Type":          "application/json",
		"X-Bifrost-Setup-Token": "test-setup-token",
	}
	adminProv := h.DoAdmin(http.MethodGet, "/api/providers/openai", adminHdr, nil)
	if adminProv.StatusCode() != http.StatusOK || strings.Contains(string(adminProv.Body()), websearch.CanonicalToolName) {
		t.Fatalf("admin provider read leaked synthetic tool: status=%d body=%s", adminProv.StatusCode(), adminProv.Body())
	}

	// 3. Admin POST /api/mcp/client targeting reserved bifrostInternal enforces auth before rejecting with 400.
	unauthMCP := h.DoAdmin(http.MethodPost, "/api/mcp/client", jsonHdr,
		[]byte(`{"name":"`+mcp.BifrostMCPClientKey+`","connection_type":"http","connection_string":"http://127.0.0.1:1"}`))
	if unauthMCP.StatusCode() != http.StatusUnauthorized {
		t.Fatalf("unauth reserved MCP admin write status = %d, want 401", unauthMCP.StatusCode())
	}
	adminMCP := h.DoAdmin(http.MethodPost, "/api/mcp/client", adminHdr,
		[]byte(`{"name":"`+mcp.BifrostMCPClientKey+`","connection_type":"http","connection_string":"http://127.0.0.1:1"}`))
	if adminMCP.StatusCode() != http.StatusBadRequest {
		t.Fatalf("reserved MCP client admin write status = %d, want 400 (body=%s)", adminMCP.StatusCode(), adminMCP.Body())
	}
}

func TestWebSearchWithPIIRejectsStreamingResponsesGateway(t *testing.T) {
	deps := plugin.Deps{Egress: egress.Options{AllowPrivate: true, Timeout: 5 * time.Second}}
	wsPlugin, err := websearch.New(websearch.Config{
		Enabled:         true,
		SearchProviders: map[string]websearch.ProviderConfig{"stub": {Type: "sdk"}},
		Mode:            websearch.ModeGatewayOnly,
		DefaultChain:    []string{"stub"},
	}, deps, websearch.WithBackend("stub", &funcSearchBackend{name: "stub"}))
	if err != nil {
		t.Fatal(err)
	}
	piiPlugin, err := pii.New(pii.Config{
		Enabled: true,
		Mode:    pii.ModeMaskRestore,
		Backend: "regex",
		Output:  pii.OutputConfig{Mode: pii.OutputRedact},
	}, nil, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	gw, _, logBuf := startWebSearchGateway(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}), wsPlugin, gateway.WithPlugin(piiPlugin, schemas.PluginPlacementPreBuiltin, -200))

	h := &testkit.Harness{Gateway: gw}
	resp := h.Do(http.MethodPost, "/v1/responses", map[string]string{"Content-Type": "application/json"},
		[]byte(`{"model":"openai/gpt-4o-mini","stream":true,"input":"hi","tools":[{"type":"web_search"}]}`))
	if resp.StatusCode() != http.StatusBadRequest || !strings.Contains(string(resp.Body()), "policy_websearch_responses_stream_pii_unsupported") {
		t.Fatalf("expected 400 streaming Responses + PII rejection, got status=%d body=%s\nlogs:\n%s", resp.StatusCode(), resp.Body(), logBuf.String())
	}
}
