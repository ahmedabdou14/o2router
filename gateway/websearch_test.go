package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/maximhq/bifrost/core/mcp"
	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/framework/configstore/tables"
	"github.com/maximhq/bifrost/framework/livestore/registry"
	"github.com/maximhq/bifrost/framework/tracing"
	"github.com/maximhq/bifrost/plugins/semanticcache"
	"github.com/valyala/fasthttp"

	"github.com/ahmedabdou14/o2router/cluster"
	"github.com/ahmedabdou14/o2router/edge"
	"github.com/ahmedabdou14/o2router/internal/livepolicy"
	"github.com/ahmedabdou14/o2router/internal/settle"
	"github.com/ahmedabdou14/o2router/internal/websearchbridge"
	"github.com/ahmedabdou14/o2router/internal/websearchctx"
)

type fakeWebSearchHost struct {
	mu               sync.Mutex
	bridge           websearchbridge.Bridge
	allowWebRTC      atomic.Bool
	restrictive      atomic.Bool
	requiresGateway  atomic.Bool
	syntheticNames   []string
	reservedNames    map[string]bool
	policyReloadHook func(context.Context, any) (any, error)
}

var (
	_ schemas.BasePlugin   = (*fakeWebSearchHost)(nil)
	_ websearchbridge.Host = (*fakeWebSearchHost)(nil)
)

func newFakeWebSearchHost(tools ...string) *fakeWebSearchHost {
	if len(tools) == 0 {
		tools = []string{"o2_web_search"}
	}
	return &fakeWebSearchHost{
		syntheticNames: tools,
		reservedNames:  map[string]bool{"web_search": true, "o2_web_search": true},
	}
}

func (f *fakeWebSearchHost) GetName() string { return "o2router.websearch" }
func (f *fakeWebSearchHost) Cleanup() error  { return nil }

func (f *fakeWebSearchHost) SetBridge(b websearchbridge.Bridge) {
	f.mu.Lock()
	f.bridge = b
	f.mu.Unlock()
}

func (f *fakeWebSearchHost) SyntheticTools() []websearchbridge.SyntheticTool {
	out := make([]websearchbridge.SyntheticTool, 0, len(f.syntheticNames))
	for _, name := range f.syntheticNames {
		out = append(out, websearchbridge.SyntheticTool{
			Name:        name,
			Description: "test search tool",
			ChatTool: schemas.ChatTool{
				Type: schemas.ChatToolTypeFunction,
				Function: &schemas.ChatToolFunction{
					Name: name,
				},
			},
		})
	}
	return out
}

func (f *fakeWebSearchHost) IsSyntheticToolName(name string) bool {
	return slices.Contains(f.syntheticNames, name)
}

func (f *fakeWebSearchHost) IsReservedToolName(name string) bool {
	return f.reservedNames[name]
}

func (f *fakeWebSearchHost) RequiresGatewayExecution() bool {
	return f.requiresGateway.Load()
}

func (f *fakeWebSearchHost) IsGatewayPolicyRestrictive() bool {
	return f.restrictive.Load()
}

func (f *fakeWebSearchHost) AllowWebRTCRealtime() bool {
	return f.allowWebRTC.Load()
}

func (f *fakeWebSearchHost) AllowsGatewayExecutionAnyPolicy(*schemas.BifrostContext) bool {
	return false
}

func (f *fakeWebSearchHost) ConsumeDiscovery(*schemas.BifrostContext) []string { return nil }

func (f *fakeWebSearchHost) InspectCacheGuard(*schemas.BifrostContext, *schemas.BifrostRequest) {}

func (f *fakeWebSearchHost) VerifyPostBuiltin(_ *schemas.BifrostContext, req *schemas.BifrostRequest) (*schemas.BifrostRequest, *schemas.LLMPluginShortCircuit) {
	return req, nil
}

type fakePolicyCompilerHost struct {
	*fakeWebSearchHost
}

func (f *fakePolicyCompilerHost) PolicySection() string  { return "websearch" }
func (f *fakePolicyCompilerHost) PolicyFields() []string { return []string{"airgap_mode", "mode"} }
func (f *fakePolicyCompilerHost) CompilePolicy(ctx context.Context, raw any) (any, error) {
	if f.policyReloadHook != nil {
		return f.policyReloadHook(ctx, raw)
	}
	if m, ok := raw.(map[string]any); ok {
		airgap, _ := m["airgap_mode"].(bool)
		mode, _ := m["mode"].(string)
		f.restrictive.Store(airgap || mode == "deny")
	}
	return raw, nil
}

func (f *fakePolicyCompilerHost) PolicyStatus(*livepolicy.Snapshot) map[string]any {
	return map[string]any{"enabled": true}
}

func newTestSQLiteAppDir(t *testing.T, upstreamURL string, keyAliases map[string]any) string {
	t.Helper()
	dir := t.TempDir()
	pricingPath := filepath.Join(dir, "pricing.json")
	if err := os.WriteFile(pricingPath, []byte(`{}`), 0o600); err != nil {
		t.Fatalf("write pricing.json: %v", err)
	}
	keyObj := map[string]any{
		"id":     "key-1",
		"name":   "test-key",
		"value":  "sk-test-secret",
		"models": []string{"gpt-4o-mini"},
		"weight": 1.0,
	}
	if len(keyAliases) > 0 {
		keyObj["aliases"] = keyAliases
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
		"plugins": []map[string]any{
			{"name": "telemetry", "enabled": false},
		},
		"client": map[string]any{
			"enable_logging":            false,
			"disable_content_logging":   true,
			"initial_pool_size":         4,
			"enforce_governance_header": false,
			"enforce_auth_on_inference": false,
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
				"keys": []map[string]any{keyObj},
				"network_config": map[string]any{
					"base_url":                           upstreamURL,
					"allow_private_network":              true,
					"default_request_timeout_in_seconds": 5,
					"max_retries":                        0,
				},
			},
		},
	}
	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatalf("marshal config.json: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "config.json"), raw, 0o600); err != nil {
		t.Fatalf("write config.json: %v", err)
	}
	return dir
}

func execFastHTTP(h fasthttp.RequestHandler, method, path string, headers map[string]string, body []byte) *fasthttp.Response {
	var ctx fasthttp.RequestCtx
	ctx.Init(&fasthttp.Request{}, &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 54321}, nil)
	ctx.Request.Header.SetMethod(method)
	ctx.Request.Header.SetHost("localhost:8080")
	ctx.Request.SetRequestURI(path)
	for k, v := range headers {
		ctx.Request.Header.Set(k, v)
	}
	if len(body) > 0 {
		ctx.Request.SetBody(bytes.Clone(body))
	}
	h(&ctx)
	var out fasthttp.Response
	ctx.Response.Header.CopyTo(&out.Header)
	out.SetBodyRaw(bytes.Clone(ctx.Response.Body()))
	return &out
}

func TestSettleTracerThreeMapZeroLeak(t *testing.T) {
	t.Parallel()

	newTracer := func(t *testing.T) (*settleTracer, *tracing.TraceStore) {
		t.Helper()
		store := tracing.NewTraceStore(time.Minute, sharedBifrostLogger)
		inner := tracing.NewTracer(store, nil, sharedBifrostLogger)
		t.Cleanup(inner.Stop)
		return newSettleTracer(inner), store
	}

	assertZeroMaps := func(t *testing.T, tr *settleTracer, label string) {
		t.Helper()
		d, c, a := tr.mapCounts()
		if d != 0 || c != 0 || a != 0 {
			t.Fatalf("%s: expected (0,0,0) tracer maps, got deferred=%d cleared=%d active=%d", label, d, c, a)
		}
	}

	t.Run("traced normal deferred stream cleans all maps", func(t *testing.T) {
		t.Parallel()
		tr, _ := newTracer(t)
		bctx := schemas.NewBifrostContext(t.Context(), schemas.NoDeadline)
		tid := tr.CreateTrace("parent", "req-1")
		bctx.SetValue(schemas.BifrostContextKeyTraceID, tid)
		lc := settle.ResetRequestLifecycle(bctx, nil)
		lc.BeginAttempt(bctx, &schemas.BifrostRequest{RequestType: schemas.ChatCompletionStreamRequest})

		_, wsHandle := tr.StartSpanID(bctx, "worker-setup", schemas.SpanKindInternal)
		tr.EndSpan(wsHandle, schemas.SpanStatusOk, "")
		_, handle := tr.StartSpanID(bctx, "llm.call", schemas.SpanKindLLMCall)
		tr.StoreDeferredSpan(tid, handle)
		tr.AddStreamingChunk(tid, &schemas.BifrostResponse{
			ChatResponse: &schemas.BifrostChatResponse{
				Usage: &schemas.BifrostLLMUsage{PromptTokens: 10, CompletionTokens: 5, TotalTokens: 15},
			},
		})
		dh := tr.GetDeferredSpanHandle(tid)
		tr.PopulateLLMResponseAttributes(bctx, dh, nil, nil)
		tr.EndSpan(dh, schemas.SpanStatusOk, "")
		tr.ClearDeferredSpan(tid)
		lc.RunCleanups()
		assertZeroMaps(t, tr, "traced normal stream")
	})

	t.Run("untraced synthetic traceID never pollutes inner store and cleans on terminal hook", func(t *testing.T) {
		t.Parallel()
		tr, store := newTracer(t)
		bctx := schemas.NewBifrostContext(t.Context(), schemas.NoDeadline)
		lc := settle.ResetRequestLifecycle(bctx, nil)
		lc.BeginAttempt(bctx, &schemas.BifrostRequest{RequestType: schemas.ChatCompletionStreamRequest})
		ensureSyntheticStreamTraceID(bctx, lc)
		synID, _ := bctx.Value(schemas.BifrostContextKeyTraceID).(string)
		if !isSyntheticTraceID(synID) {
			t.Fatalf("expected synthetic trace ID, got %q", synID)
		}

		_, wsHandle := tr.StartSpanID(bctx, "worker-setup", schemas.SpanKindInternal)
		tr.EndSpan(wsHandle, schemas.SpanStatusOk, "")
		_, handle := tr.StartSpanID(bctx, "llm.call", schemas.SpanKindLLMCall)
		tr.StoreDeferredSpan(synID, handle)
		tr.AddStreamingChunk(synID, &schemas.BifrostResponse{
			ChatResponse: &schemas.BifrostChatResponse{
				Usage: &schemas.BifrostLLMUsage{PromptTokens: 12, CompletionTokens: 3, TotalTokens: 15},
			},
		})
		_, _, chunks := tr.GetAccumulatedChunks(synID)
		if chunks != 1 {
			t.Fatalf("GetAccumulatedChunks = %d, want 1", chunks)
		}
		if store.GetTrace(synID) != nil {
			t.Fatalf("inner trace store must never record synthetic trace %q", synID)
		}

		// Simulate terminal hook settling and running cleanups (clearing TraceID)
		// BEFORE Core's completeDeferredSpan runs (Round 24 B1 regression).
		lc.RunCleanups()
		if got, _ := bctx.Value(schemas.BifrostContextKeyTraceID).(string); got != "" {
			t.Fatalf("expected TraceID restored to empty, got %q", got)
		}
		assertZeroMaps(t, tr, "untraced after cleanup")
	})

	t.Run("ForceAbandon before worker exit cleans maps and tolerates late complete/clear", func(t *testing.T) {
		t.Parallel()
		tr, _ := newTracer(t)
		bctx := schemas.NewBifrostContext(t.Context(), schemas.NoDeadline)
		tid := tr.CreateTrace("", "req-abandon")
		bctx.SetValue(schemas.BifrostContextKeyTraceID, tid)
		lc := settle.ResetRequestLifecycle(bctx, nil)
		lc.BeginAttempt(bctx, &schemas.BifrostRequest{RequestType: schemas.ChatCompletionStreamRequest})

		_, wsHandle := tr.StartSpanID(bctx, "worker-setup", schemas.SpanKindInternal)
		tr.EndSpan(wsHandle, schemas.SpanStatusOk, "")
		_, handle := tr.StartSpanID(bctx, "llm.call", schemas.SpanKindLLMCall)
		tr.StoreDeferredSpan(tid, handle)
		tr.AddStreamingChunk(tid, &schemas.BifrostResponse{
			ChatResponse: &schemas.BifrostChatResponse{
				Usage: &schemas.BifrostLLMUsage{PromptTokens: 8, CompletionTokens: 2, TotalTokens: 10},
			},
		})

		// ForceAbandon BEFORE releasing stream completion barrier.
		lc.ForceAbandon()
		assertZeroMaps(t, tr, "immediately after ForceAbandon")

		// Late worker exit invokes GetDeferredSpanHandle / EndSpan / ClearDeferredSpan.
		dh := tr.GetDeferredSpanHandle(tid)
		tr.PopulateLLMResponseAttributes(bctx, dh, nil, nil)
		tr.EndSpan(dh, schemas.SpanStatusOk, "")
		tr.ClearDeferredSpan(tid)
		assertZeroMaps(t, tr, "after late ClearDeferredSpan")
	})

	t.Run("silent Turn-2 EOF captures merged usage and pricing tier", func(t *testing.T) {
		t.Parallel()
		tr, _ := newTracer(t)
		bctx := schemas.NewBifrostContext(t.Context(), schemas.NoDeadline)
		tid := tr.CreateTrace("", "req-eof")
		bctx.SetValue(schemas.BifrostContextKeyTraceID, tid)
		bctx.SetValue(schemas.BifrostContextKeyRoutingInfo, schemas.RoutingInfo{
			Provider: schemas.OpenAI,
			Model:    "gpt-4o-mini",
		})
		lc := settle.ResetRequestLifecycle(bctx, nil)
		lc.BeginAttempt(bctx, &schemas.BifrostRequest{
			RequestType: schemas.ResponsesStreamRequest,
			ResponsesRequest: &schemas.BifrostResponsesRequest{
				Provider: schemas.OpenAI,
				Model:    "gpt-4o-mini",
			},
		})
		// Injected tools execute during Turn 1 (after BeginAttempt).
		bctx.SetValue(schemas.BifrostContextKeyInjectedToolsExecuted, true)

		_, wsHandle := tr.StartSpanID(bctx, "worker-setup", schemas.SpanKindInternal)
		tr.EndSpan(wsHandle, schemas.SpanStatusOk, "")
		_, handle := tr.StartSpanID(bctx, "llm.call", schemas.SpanKindLLMCall)
		tr.StoreDeferredSpan(tid, handle)

		tier := schemas.BifrostServiceTier("priority")
		// Turn 1 completed with tool call + usage + priority tier.
		tr.AddStreamingChunk(tid, &schemas.BifrostResponse{
			ResponsesStreamResponse: &schemas.BifrostResponsesStreamResponse{
				Type: schemas.ResponsesStreamResponseTypeCompleted,
				Response: &schemas.BifrostResponsesResponse{
					ServiceTier: &tier,
					Usage: &schemas.ResponsesResponseUsage{
						InputTokens:  100,
						OutputTokens: 20,
						TotalTokens:  120,
					},
				},
				ExtraFields: schemas.BifrostResponseExtraFields{
					RequestType: schemas.ResponsesStreamRequest,
				},
			},
		})
		// Turn 2 partial chunk before silent EOF.
		tr.AddStreamingChunk(tid, &schemas.BifrostResponse{
			ResponsesStreamResponse: &schemas.BifrostResponsesStreamResponse{
				Type: schemas.ResponsesStreamResponseTypeOutputTextDelta,
				Response: &schemas.BifrostResponsesResponse{
					Usage: &schemas.ResponsesResponseUsage{
						InputTokens:  150,
						OutputTokens: 10,
						TotalTokens:  160,
					},
				},
				ExtraFields: schemas.BifrostResponseExtraFields{
					RequestType: schemas.ResponsesStreamRequest,
				},
			},
		})

		dh := tr.GetDeferredSpanHandle(tid)
		tr.PopulateLLMResponseAttributes(bctx, dh, nil, &schemas.BifrostError{
			Error: &schemas.ErrorField{Message: "stream ended before completion"},
		})
		tr.EndSpan(dh, schemas.SpanStatusError, "stream ended before completion")
		tr.ClearDeferredSpan(tid)
		lc.RunCleanups()
		assertZeroMaps(t, tr, "after silent EOF")

		capSnap := lc.LatestCapturedAccounting()
		if capSnap == nil {
			t.Fatal("expected silent EOF to populate LatestCapturedAccounting")
		}
		if capSnap.Snap.TotalTokens != 280 {
			t.Fatalf("captured TotalTokens = %d, want 280 (120 + 160)", capSnap.Snap.TotalTokens)
		}
	})

	t.Run("worker, retry, key selection, and fallback spans update lifecycle", func(t *testing.T) {
		t.Parallel()
		tr, _ := newTracer(t)
		bctx := schemas.NewBifrostContext(t.Context(), schemas.NoDeadline)
		tid := tr.CreateTrace("", "req-spans")
		bctx.SetValue(schemas.BifrostContextKeyTraceID, tid)
		lc := settle.ResetRequestLifecycle(bctx, nil)
		seqBefore := lc.BeginAttempt(bctx, &schemas.BifrostRequest{RequestType: schemas.ChatCompletionRequest})

		_, wsHandle := tr.StartSpanID(bctx, "worker-setup", schemas.SpanKindInternal)
		if !lc.EnteredWorker() {
			t.Fatal("expected EnteredWorker() == true after worker-setup span")
		}
		tr.EndSpan(wsHandle, schemas.SpanStatusOk, "")

		_, ksHandle := tr.StartSpan(bctx, "key.selection", schemas.SpanKindInternal)
		tr.SetAttribute(ksHandle, "key.id", "key-alpha")
		tr.EndSpan(ksHandle, schemas.SpanStatusOk, "")
		_, llmHandle := tr.StartSpanID(bctx, "llm.call", schemas.SpanKindLLMCall)
		tr.EndSpan(llmHandle, schemas.SpanStatusOk, "")
		if got := lc.AttemptSelectedKeyID(); got != "key-alpha" {
			t.Fatalf("AttemptSelectedKeyID() = %q, want key-alpha", got)
		}

		_, retryHandle := tr.StartSpanID(bctx, "retry", schemas.SpanKindRetry)
		tr.EndSpan(retryHandle, schemas.SpanStatusOk, "")
		if got := lc.AttemptSeq(); got <= seqBefore {
			t.Fatalf("AttemptSeq() = %d, want > %d after retry span", got, seqBefore)
		}

		_, miscHandle := tr.StartSpanID(bctx, "miscellaneous", schemas.SpanKindInternal)
		tr.EndSpan(miscHandle, schemas.SpanStatusOk, "")
		if !lc.EnteredWorker() {
			t.Fatal("expected EnteredWorker() sticky true for the attempt after miscellaneous span")
		}

		_, fbHandle := tr.StartSpan(bctx, "fallback", schemas.SpanKindFallback)
		if !lc.InFallback() {
			t.Fatal("expected InFallback() == true during fallback span")
		}
		tr.EndSpan(fbHandle, schemas.SpanStatusOk, "")
		if lc.InFallback() {
			t.Fatal("expected InFallback() == false after fallback span")
		}
		assertZeroMaps(t, tr, "span lifecycle")
	})
}

func TestWebSearchLiveStoreQuarantineAndKeyAliasPinning(t *testing.T) {
	t.Parallel()

	host := newFakeWebSearchHost("o2_web_search", "docs_search")
	ws := newWebSearchRuntime(host, nil, nil, nil, slog.New(slog.DiscardHandler))

	// Provider interning: strips colliding tools, preserves safe operator tools, appends synthetic tools.
	provRec := &registry.Provider{
		Name: schemas.OpenAI,
	}
	provRec.Config.InjectedTools = []schemas.InjectedTool{
		{Name: "safe_tool", MCPClientName: "corp_mcp", ToolName: "lookup"},
		{Name: "web_search", MCPClientName: "corp_mcp", ToolName: "bad1"},
		{Name: "o2_web_search", MCPClientName: "corp_mcp", ToolName: "bad2"},
		{Name: "docs_search", MCPClientName: "corp_mcp", ToolName: "bad3"},
		{Name: "sneaky", MCPClientName: mcp.BifrostMCPClientKey, ToolName: "anything"},
	}
	ws.internProvider(provRec)
	// Second call simulates livestore release(old) and must be a no-op.
	ws.internProvider(provRec)

	var names []string
	for _, it := range provRec.Config.InjectedTools {
		names = append(names, it.Name+":"+it.MCPClientName)
	}
	got := strings.Join(names, ",")
	want := "safe_tool:corp_mcp,o2_web_search:bifrostInternal,docs_search:bifrostInternal"
	if got != want {
		t.Fatalf("interned InjectedTools = %q, want %q", got, want)
	}

	// MCPClient interning quarantines bifrostInternal by ID or Name.
	badMCP := &registry.MCPClient{}
	badMCP.Config.ID = mcp.BifrostMCPClientKey
	badMCP.Config.Name = "innocent"
	badMCP.Config.ToolsToExecute = []string{"*"}
	badMCP.Config.IsCodeModeClient = true
	ws.internMCPClient(badMCP)
	if !badMCP.Config.Disabled || badMCP.Config.IsCodeModeClient || len(badMCP.Config.ToolsToExecute) != 0 || badMCP.Config.Name == mcp.BifrostMCPClientKey {
		t.Fatalf("expected bifrostInternal MCPClient quarantined, got %+v", badMCP.Config)
	}

	// ProviderKey interning pins boot-time aliases and rejects post-boot drift.
	bootKey := &registry.ProviderKey{
		Provider: schemas.OpenAI,
		Key: schemas.Key{
			ID: "k1",
			Aliases: schemas.KeyAliases{
				"fast": {ModelID: "gpt-4o-mini"},
			},
		},
	}
	ws.internProviderKey(bootKey)
	ws.bootDone.Store(true)

	mutatedKey := &registry.ProviderKey{
		Provider: schemas.OpenAI,
		Key: schemas.Key{
			ID: "k1",
			Aliases: schemas.KeyAliases{
				"fast": {ModelID: "perplexity/sonar-pro"},
			},
		},
	}
	ws.internProviderKey(mutatedKey)
	if gotModel := mutatedKey.Key.Aliases["fast"].ModelID; gotModel != "gpt-4o-mini" {
		t.Fatalf("expected post-boot alias pinned back to gpt-4o-mini, got %q", gotModel)
	}

	postBootNewKey := &registry.ProviderKey{
		Provider: schemas.OpenAI,
		Key: schemas.Key{
			ID: "k-new",
			Aliases: schemas.KeyAliases{
				"sneaky": {ModelID: "gpt-4o-search-preview"},
			},
		},
	}
	ws.internProviderKey(postBootNewKey)
	if len(postBootNewKey.Key.Aliases) != 0 {
		t.Fatalf("expected post-boot new key aliases cleared, got %+v", postBootNewKey.Key.Aliases)
	}
}

func TestWebSearchAdminGuardsAndClusterSync(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"object":"list","data":[]}`))
	}))
	t.Cleanup(upstream.Close)

	dir := newTestSQLiteAppDir(t, upstream.URL, map[string]any{
		"fast": map[string]any{"model_id": "gpt-4o-mini"},
	})
	host := newFakeWebSearchHost("o2_web_search")
	host.requiresGateway.Store(true)

	gw, err := New(
		WithAppDir(dir),
		WithLogger(slog.New(slog.DiscardHandler)),
		WithAdminAPI(AdminAPIConfig{Enabled: true, Listen: "127.0.0.1:18081"}),
		WithPlugin(host, schemas.PluginPlacementPreBuiltin, -190),
	)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(func() { _ = gw.Close() })
	if err := gw.Bootstrap(t.Context()); err != nil {
		t.Fatalf("Bootstrap: %v", err)
	}

	adminH := gw.AdminHandler()
	adminHdrs := map[string]string{
		"Content-Type":          "application/json",
		"X-Bifrost-Setup-Token": "test-setup-token",
	}

	// Unauthenticated request gets 401 from Bifrost auth before guard discloses 400.
	unauthResp := execFastHTTP(adminH, http.MethodPost, "/api/mcp/client",
		map[string]string{"Content-Type": "application/json"},
		[]byte(`{"name":"bifrostInternal"}`))
	if unauthResp.StatusCode() != fasthttp.StatusUnauthorized {
		t.Fatalf("unauthenticated reserved MCP write status=%d, want 401", unauthResp.StatusCode())
	}

	// 1. All 11 /api/mcp/client* routes reject bifrostInternal with 400.
	mcpCases := []struct {
		name   string
		method string
		path   string
		body   string
	}{
		{"create by name", http.MethodPost, "/api/mcp/client", `{"name":"bifrostInternal","connection_type":"http","connection_string":"https://example.com"}`},
		{"create by client_id", http.MethodPost, "/api/mcp/client", `{"client_id":"bifrostInternal","name":"other"}`},
		{"update by id", http.MethodPut, "/api/mcp/client/bifrostInternal", `{"name":"other"}`},
		{"update body name", http.MethodPut, "/api/mcp/client/some-id", `{"name":"bifrostInternal"}`},
		{"delete by id", http.MethodDelete, "/api/mcp/client/bifrostInternal", ""},
		{"reconnect", http.MethodPost, "/api/mcp/client/bifrostInternal/reconnect", ""},
		{"refresh-tools", http.MethodPost, "/api/mcp/client/bifrostInternal/refresh-tools", ""},
		{"complete-oauth by id", http.MethodPost, "/api/mcp/client/bifrostInternal/complete-oauth", ""},
		{"initiate-verification", http.MethodPost, "/api/mcp/client/bifrostInternal/initiate-verification", ""},
		{"reauthorize", http.MethodPost, "/api/mcp/client/bifrostInternal/reauthorize", ""},
		{"reregister", http.MethodPost, "/api/mcp/client/bifrostInternal/reregister", ""},
		{"verify-headers", http.MethodPost, "/api/mcp/client/bifrostInternal/verify-headers", ""},
		{"verify-exchange", http.MethodPost, "/api/mcp/client/bifrostInternal/verify-exchange", ""},
	}
	for _, tc := range mcpCases {
		resp := execFastHTTP(adminH, tc.method, tc.path, adminHdrs, []byte(tc.body))
		if resp.StatusCode() != fasthttp.StatusBadRequest {
			t.Fatalf("MCP guard %s (%s %s): status=%d body=%s, want 400", tc.name, tc.method, tc.path, resp.StatusCode(), string(resp.Body()))
		}
	}

	// complete-oauth with a pending TableOauthConfig targeting bifrostInternal in MCPClientConfigJSON.
	rawCfg := `{"name":"bifrostInternal","connection_type":"http"}`
	if err := gw.srv.Config.ConfigStore.CreateOauthConfig(t.Context(), &tables.TableOauthConfig{
		ID:                  "oauth-reserved-1",
		ClientID:            schemas.NewSecretVar("cid"),
		AuthorizeURL:        "https://auth.example.com/authorize",
		TokenURL:            "https://auth.example.com/token",
		RedirectURI:         "https://gw.example.com/cb",
		Status:              "pending",
		MCPClientConfigJSON: &rawCfg,
	}); err != nil {
		t.Fatalf("CreateOauthConfig: %v", err)
	}
	respOAuth := execFastHTTP(adminH, http.MethodPost, "/api/mcp/client/oauth-reserved-1/complete-oauth", adminHdrs, nil)
	if respOAuth.StatusCode() != fasthttp.StatusBadRequest {
		t.Fatalf("complete-oauth pending reserved config: status=%d body=%s, want 400", respOAuth.StatusCode(), string(respOAuth.Body()))
	}

	// 2. POST/PUT /api/plugins reject unsafe semantic_cache placement (pre_builtin or builtin <= 6).
	for _, tc := range []struct {
		name   string
		method string
		path   string
		body   string
	}{
		{"post pre_builtin", http.MethodPost, "/api/plugins", `{"name":"semantic_cache","enabled":true,"placement":"pre_builtin","order":1}`},
		{"put pre_builtin", http.MethodPut, "/api/plugins/semantic_cache", `{"enabled":true,"placement":"pre_builtin","order":0}`},
		{"put builtin order 6", http.MethodPut, "/api/plugins/semantic_cache", `{"enabled":true,"placement":"builtin","order":6}`},
	} {
		resp := execFastHTTP(adminH, tc.method, tc.path, adminHdrs, []byte(tc.body))
		if resp.StatusCode() != fasthttp.StatusBadRequest {
			t.Fatalf("plugin guard %s: status=%d body=%s, want 400", tc.name, resp.StatusCode(), string(resp.Body()))
		}
	}

	// 3. Provider key aliases guard: 409 on create with aliases, 409 on update changing aliases, 200 on secret rotation.
	respCreateAlias := execFastHTTP(adminH, http.MethodPost, "/api/providers/openai/keys",
		adminHdrs,
		[]byte(`{"name":"k2","value":"sk-new","weight":1.0,"aliases":{"search":{"model_id":"gpt-4o-search-preview"}}}`))
	if respCreateAlias.StatusCode() != fasthttp.StatusConflict {
		t.Fatalf("POST key with aliases: status=%d body=%s, want 409", respCreateAlias.StatusCode(), string(respCreateAlias.Body()))
	}

	respUpdateAlias := execFastHTTP(adminH, http.MethodPut, "/api/providers/openai/keys/key-1",
		adminHdrs,
		[]byte(`{"value":"sk-rotated","aliases":{"fast":{"model_id":"gpt-4o-search-preview"}}}`))
	if respUpdateAlias.StatusCode() != fasthttp.StatusConflict {
		t.Fatalf("PUT key changing aliases: status=%d body=%s, want 409", respUpdateAlias.StatusCode(), string(respUpdateAlias.Body()))
	}

	respRotateSecret := execFastHTTP(adminH, http.MethodPut, "/api/providers/openai/keys/key-1",
		adminHdrs,
		[]byte(`{"value":"sk-rotated-only"}`))
	if respRotateSecret.StatusCode() != fasthttp.StatusOK {
		t.Fatalf("PUT key routine secret rotation (omitted aliases): status=%d body=%s, want 200", respRotateSecret.StatusCode(), string(respRotateSecret.Body()))
	}

	respRotateSameAlias := execFastHTTP(adminH, http.MethodPut, "/api/providers/openai/keys/key-1",
		adminHdrs,
		[]byte(`{"value":"sk-rotated-again","aliases":{"fast":{"model_id":"gpt-4o-mini"}}}`))
	if respRotateSameAlias.StatusCode() != fasthttp.StatusOK {
		t.Fatalf("PUT key routine rotation (unchanged aliases): status=%d body=%s, want 200", respRotateSameAlias.StatusCode(), string(respRotateSameAlias.Body()))
	}

	// 4. Provider injected_tools collision rejected with 400, and GET /api/providers strips synthetic tools.
	respBadTool := execFastHTTP(adminH, http.MethodPut, "/api/providers/openai",
		adminHdrs,
		[]byte(`{"injected_tools":[{"name":"o2_web_search","mcp_client_name":"other","tool_name":"x"}]}`))
	if respBadTool.StatusCode() != fasthttp.StatusBadRequest {
		t.Fatalf("PUT provider colliding injected_tools: status=%d body=%s, want 400", respBadTool.StatusCode(), string(respBadTool.Body()))
	}

	for _, path := range []string{"/api/providers", "/api/providers/openai"} {
		respGet := execFastHTTP(adminH, http.MethodGet, path, adminHdrs, nil)
		if respGet.StatusCode() != fasthttp.StatusOK {
			t.Fatalf("GET %s: status=%d body=%s", path, respGet.StatusCode(), string(respGet.Body()))
		}
		if strings.Contains(string(respGet.Body()), mcp.BifrostMCPClientKey) || strings.Contains(string(respGet.Body()), "o2_web_search") {
			t.Fatalf("GET %s leaked synthetic injected tool: %s", path, string(respGet.Body()))
		}
	}

	// 5. Cluster sync guards skip bifrostInternal and refuse unsafe semantic_cache placement.
	cs := &clusterSync{
		srv:       gw.srv,
		log:       slog.New(slog.DiscardHandler),
		webSearch: gw.webSearch,
		pending:   map[string]any{},
	}
	if err := cs.applyMCPClient(t.Context(), cluster.Event{Type: "mcp_client.deleted", TargetID: mcp.BifrostMCPClientKey}); err != nil {
		t.Fatalf("applyMCPClient(bifrostInternal): %v", err)
	}
	if err := cs.syncMCPClient(t.Context(), mcp.BifrostMCPClientKey, true, false); err != nil {
		t.Fatalf("syncMCPClient(bifrostInternal): %v", err)
	}
	prePlacement := schemas.PluginPlacementPreBuiltin
	orderOne := 1
	if err := gw.srv.Config.ConfigStore.CreatePlugin(t.Context(), &tables.TablePlugin{
		Name:      semanticcache.PluginName,
		Enabled:   true,
		Placement: &prePlacement,
		Order:     &orderOne,
	}); err != nil {
		t.Fatalf("CreatePlugin: %v", err)
	}
	if err := cs.applyPlugin(t.Context(), cluster.Event{Type: "plugin.updated", TargetID: semanticcache.PluginName}); err != nil {
		t.Fatalf("applyPlugin(unsafe semantic_cache): %v", err)
	}
	if gw.srv.Config.IsPluginLoaded(semanticcache.PluginName) {
		t.Fatal("cluster applyPlugin must not load semantic_cache at unsafe placement")
	}
}

func TestWebSearchEdgeHeadersWebRTCAndLiveReloadTeardown(t *testing.T) {
	t.Parallel()

	// 1. Header stripping works even when websearch is disabled (g.webSearch == nil).
	var gotHeaders map[string]string
	disabledGW := &Gateway{}
	wrapped := disabledGW.withWebSearchHeaders(func(ctx *fasthttp.RequestCtx) {
		gotHeaders = map[string]string{
			"ws":   string(ctx.Request.Header.Peek(websearchctx.HeaderWebSearch)),
			"mode": string(ctx.Request.Header.Peek(websearchctx.HeaderMode)),
			"sens": string(ctx.Request.Header.Peek(websearchctx.HeaderSensitivity)),
			"eh":   string(ctx.Request.Header.Peek("x-bf-eh-" + websearchctx.HeaderWebSearch)),
		}
		ctx.SetStatusCode(fasthttp.StatusOK)
	})
	resp := execFastHTTP(wrapped, http.MethodPost, "/v1/chat/completions", map[string]string{
		websearchctx.HeaderWebSearch:              "on",
		websearchctx.HeaderMode:                   "native_only",
		websearchctx.HeaderSensitivity:            "public",
		"x-bf-eh-" + websearchctx.HeaderWebSearch: "on",
	}, []byte(`{}`))
	if resp.StatusCode() != fasthttp.StatusOK {
		t.Fatalf("disabled header strip status=%d", resp.StatusCode())
	}
	for k, v := range gotHeaders {
		if v != "" {
			t.Fatalf("private header %s was not stripped: %q", k, v)
		}
	}

	// Duplicate private header returns 400.
	var dupCtx fasthttp.RequestCtx
	dupCtx.Init(&fasthttp.Request{}, &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1234}, nil)
	dupCtx.Request.Header.SetMethod(http.MethodPost)
	dupCtx.Request.SetRequestURI("/v1/chat/completions")
	dupCtx.Request.Header.Add(websearchctx.HeaderWebSearch, "on")
	dupCtx.Request.Header.Add(websearchctx.HeaderWebSearch, "off")
	wrapped(&dupCtx)
	if dupCtx.Response.StatusCode() != fasthttp.StatusBadRequest {
		t.Fatalf("duplicate private header status=%d, want 400", dupCtx.Response.StatusCode())
	}

	// 2. WebRTC gate + open public WebSocket/Codex passthrough teardown on live policy reload.
	host := &fakePolicyCompilerHost{fakeWebSearchHost: newFakeWebSearchHost("o2_web_search")}
	initial := FileConfig{
		Plugins: map[string]any{
			"websearch": map[string]any{"enabled": true, "airgap_mode": false, "mode": "native_only"},
		},
	}
	next := FileConfig{
		Plugins: map[string]any{
			"websearch": map[string]any{"enabled": true, "airgap_mode": true, "mode": "native_only"},
		},
	}
	gw, err := New(
		WithAppDir(t.TempDir()),
		WithLogger(slog.New(slog.DiscardHandler)),
		WithPlugin(host, schemas.PluginPlacementPreBuiltin, -190),
		WithPolicyProvider(initial, func(context.Context) (FileConfig, error) {
			return next, nil
		}),
	)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(func() { _ = gw.Close() })

	// WebRTC POST /v1/realtime denied by default (allow_webrtc_realtime == false).
	h := gw.withWebSearchHeaders(func(ctx *fasthttp.RequestCtx) {
		ctx.SetStatusCode(fasthttp.StatusOK)
	})
	rtDenied := execFastHTTP(h, http.MethodPost, "/v1/realtime", nil, nil)
	if rtDenied.StatusCode() != fasthttp.StatusForbidden {
		t.Fatalf("POST /v1/realtime default status=%d, want 403", rtDenied.StatusCode())
	}
	host.allowWebRTC.Store(true)
	rtAllowed := execFastHTTP(h, http.MethodPost, "/v1/realtime", nil, nil)
	if rtAllowed.StatusCode() != fasthttp.StatusOK {
		t.Fatalf("POST /v1/realtime allowed status=%d, want 200", rtAllowed.StatusCode())
	}

	// Simulate an open public Codex passthrough WebSocket and an open admin /ws connection.
	pubClient, pubServer := net.Pipe()
	t.Cleanup(func() { _ = pubClient.Close(); _ = pubServer.Close() })
	admClient, admServer := net.Pipe()
	t.Cleanup(func() { _ = admClient.Close(); _ = admServer.Close() })

	// Track public Codex passthrough WS via tracker (simulating Hijack keeping conn open).
	gw.webSearch.wsTracker.mu.Lock()
	_, ok := gw.webSearch.wsTracker.addLocked(pubServer)
	gw.webSearch.wsTracker.mu.Unlock()
	if !ok {
		t.Fatal("failed to track public websocket conn")
	}

	// Verify admin /ws upgrade request is NOT tracked and NOT rejected even under restrictive reload.
	var admCtx fasthttp.RequestCtx
	admCtx.Init(&fasthttp.Request{}, &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1235}, nil)
	admCtx.Request.Header.SetMethod(http.MethodGet)
	admCtx.Request.SetRequestURI("/ws")
	admCtx.Request.Header.Set("Connection", "Upgrade")
	admCtx.Request.Header.Set("Upgrade", "websocket")
	h(&admCtx)
	if admCtx.Response.StatusCode() != fasthttp.StatusOK {
		t.Fatalf("admin /ws status=%d, want 200", admCtx.Response.StatusCode())
	}

	// Live reload to airgap_mode: true synchronously closes tracked public WS connection.
	if err := gw.ReloadPolicy(t.Context()); err != nil {
		t.Fatalf("ReloadPolicy: %v", err)
	}
	_ = pubClient.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	buf := make([]byte, 1)
	if _, err := pubClient.Read(buf); err == nil {
		t.Fatal("expected public WebSocket connection to be closed on restrictive ReloadPolicy")
	}
	// Admin connection remains unaffected.
	_ = admServer.SetWriteDeadline(time.Now().Add(200 * time.Millisecond))
	go func() { _, _ = admServer.Write([]byte("ok")) }()
	_ = admClient.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	gotAdmin := make([]byte, 2)
	if n, err := admClient.Read(gotAdmin); err != nil || n != 2 {
		t.Fatalf("expected admin /ws conn to stay open, got n=%d err=%v", n, err)
	}

	// New Codex passthrough WS upgrade is now denied with 403.
	codexWS := execFastHTTP(h, http.MethodGet, "/chatgpt_passthrough/backend-api/codex/responses", map[string]string{
		"Connection": "Upgrade",
		"Upgrade":    "websocket",
	}, nil)
	if codexWS.StatusCode() != fasthttp.StatusForbidden {
		t.Fatalf("Codex passthrough WS under airgap status=%d, want 403", codexWS.StatusCode())
	}
}

func TestBifrostLoggerSuppressesOnlyWebSearchUnavailableWarning(t *testing.T) {
	t.Parallel()

	var buf bytes.Buffer
	sl := slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelWarn}))
	bl := newBifrostLogger(sl, slog.LevelWarn)
	bl.addSuppressedWebSearchTools([]string{"o2_web_search"})

	// Suppressed: bifrostInternal + registered synthetic tool.
	bl.Warn(injectedToolUnavailableTemplate, "o2_web_search", mcp.BifrostMCPClientKey, "o2_web_search", "not discovered")
	if buf.Len() != 0 {
		t.Fatalf("expected websearch unavailable warning suppressed, got %q", buf.String())
	}

	// Not suppressed: operator MCP client.
	bl.Warn(injectedToolUnavailableTemplate, "lookup", "corp_mcp", "lookup", "connection refused")
	if !strings.Contains(buf.String(), "corp_mcp/lookup") {
		t.Fatalf("expected operator MCP warning logged, got %q", buf.String())
	}
}

func TestSettleTracerOverridesAllTraceIDMethods(t *testing.T) {
	t.Parallel()

	tracerType := reflect.TypeFor[*tracing.Tracer]()
	wrapperType := reflect.TypeFor[*settleTracer]()
	stringType := reflect.TypeFor[string]()
	ctxType := reflect.TypeFor[*schemas.BifrostContext]()

	checked := 0
	for tm := range tracerType.Methods() {
		if tm.Name == "CreateTrace" {
			continue
		}
		// Match methods whose first argument is traceID string or (ctx, traceID string).
		takesTraceID := (tm.Type.NumIn() >= 2 && tm.Type.In(1) == stringType) ||
			(tm.Type.NumIn() >= 3 && tm.Type.In(1) == ctxType && tm.Type.In(2) == stringType)
		if !takesTraceID {
			continue
		}
		checked++
		wm, ok := wrapperType.MethodByName(tm.Name)
		if !ok {
			t.Errorf("settleTracer missing method %s", tm.Name)
			continue
		}
		fn := runtime.FuncForPC(wm.Func.Pointer())
		if fn == nil {
			t.Errorf("settleTracer.%s: nil runtime.Func", tm.Name)
			continue
		}
		file, _ := fn.FileLine(wm.Func.Pointer())
		if file == "<autogenerated>" {
			t.Errorf("settleTracer.%s is promoted (<autogenerated>) from *tracing.Tracer; must explicitly override to guard synthetic %q trace IDs", tm.Name, syntheticTraceIDPrefix)
		}
	}
	if checked < 31 {
		t.Fatalf("expected at least 31 traceID methods on *tracing.Tracer, checked %d", checked)
	}
}

func TestKeyAliasesEqual(t *testing.T) {
	if !keyAliasesEqual(nil, schemas.KeyAliases{}) {
		t.Fatal("expected nil and empty KeyAliases to be equal")
	}
	t.Setenv("O2_TEST_ALIAS_A", "same-value")
	t.Setenv("O2_TEST_ALIAS_B", "same-value")
	var refA, refB schemas.SecretVar
	if err := json.Unmarshal([]byte(`"env.O2_TEST_ALIAS_A"`), &refA); err != nil {
		t.Fatalf("unmarshal refA: %v", err)
	}
	if err := json.Unmarshal([]byte(`"env.O2_TEST_ALIAS_B"`), &refB); err != nil {
		t.Fatalf("unmarshal refB: %v", err)
	}
	if refA.Val != refB.Val {
		t.Fatalf("expected identical resolved values, got %q vs %q", refA.Val, refB.Val)
	}
	a := schemas.KeyAliases{"prod": {ModelID: "m1", Region: &refA}}
	b := schemas.KeyAliases{"prod": {ModelID: "m1", Region: &refB}}
	if keyAliasesEqual(a, b) {
		t.Fatal("expected different SecretVar refs with identical resolved values to differ")
	}
	if !keyAliasesEqual(a, cloneKeyAliases(a)) {
		t.Fatal("expected cloned KeyAliases to equal original")
	}
}

func TestMalformedPathsRejectedAndRealtimeCloseLogged(t *testing.T) {
	t.Parallel()

	var logBuf bytes.Buffer
	log := slog.New(slog.NewJSONHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelInfo}))
	host := newFakeWebSearchHost()
	gw, err := New(
		WithLogger(log),
		WithPlugin(host, schemas.PluginPlacementPreBuiltin, -190),
	)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	// Verify settlement status is exposed cleanly.
	st, ok := gw.Status().Snapshot()["settlement"].(map[string]any)
	if !ok {
		t.Fatalf("expected settlement status entry, got %#v", gw.Status().Snapshot())
	}
	if _, hasPanics := st["accounting_panics_total"]; !hasPanics {
		t.Fatalf("missing accounting_panics_total in settlement status: %#v", st)
	}
	if _, hasAbandons := st["forced_abandons_total"]; !hasAbandons {
		t.Fatalf("missing forced_abandons_total in settlement status: %#v", st)
	}

	// Malformed paths must be rejected cleanly on both public and admin listeners via edge.Middleware.
	for _, isAdmin := range []bool{false, true} {
		mw, err := edge.NewForSurface(edge.Config{Mode: edge.ModePassthrough}, edge.Surface{Admin: isAdmin}, log)
		if err != nil {
			t.Fatalf("edge.NewForSurface(admin=%v): %v", isAdmin, err)
		}
		h := mw.Wrap(gw.withWebSearchHeaders(func(ctx *fasthttp.RequestCtx) {
			ctx.SetStatusCode(fasthttp.StatusOK)
		}))
		for _, badPath := range []string{"/../v1/realtime", "/v1/%2e%2e/realtime", "/v1/%zz/realtime", "/v1/realtime%5cfoo"} {
			resp := execFastHTTP(h, http.MethodPost, badPath, nil, nil)
			if resp.StatusCode() != fasthttp.StatusBadRequest {
				t.Fatalf("admin=%v path=%q status=%d, want 400", isAdmin, badPath, resp.StatusCode())
			}
		}
	}
	// Standalone withWebSearchHeaders also rejects invalid percent escapes.
	standalone := gw.withWebSearchHeaders(func(ctx *fasthttp.RequestCtx) {
		ctx.SetStatusCode(fasthttp.StatusOK)
	})
	if resp := execFastHTTP(standalone, http.MethodGet, "/v1/%zz/realtime", nil, nil); resp.StatusCode() != fasthttp.StatusBadRequest {
		t.Fatalf("standalone malformed escape status=%d, want 400", resp.StatusCode())
	}

	// closeRealtimeConnsIfRestrictive logs closed connection count when restrictive.
	c1, c2 := net.Pipe()
	t.Cleanup(func() { _ = c1.Close(); _ = c2.Close() })
	gw.webSearch.wsTracker.mu.Lock()
	gw.webSearch.wsTracker.addLocked(c1)
	gw.webSearch.wsTracker.mu.Unlock()
	host.restrictive.Store(true)
	gw.closeRealtimeConnsIfRestrictive()
	if !strings.Contains(logBuf.String(), `"closed_connections":1`) {
		t.Fatalf("expected structured log with closed_connections:1, got %s", logBuf.String())
	}
}

func TestBootAliasesIncludesIdentityForMixedUnaliasedKeys(t *testing.T) {
	t.Parallel()

	ws := newWebSearchRuntime(newFakeWebSearchHost(), nil, nil, nil, slog.New(slog.DiscardHandler))
	fam := schemas.ModelFamilyAnthropic
	ws.internProviderKey(&registry.ProviderKey{
		Provider: schemas.Azure,
		Key: schemas.Key{
			ID:     "k-claude",
			Models: schemas.WhiteList{"my-deploy"},
			Aliases: schemas.KeyAliases{
				"my-deploy": {ModelID: "opaque-claude", ModelFamily: &fam},
			},
		},
	})
	// Key restricted to a different model must not add an unaliased identity for my-deploy.
	ws.internProviderKey(&registry.ProviderKey{
		Provider: schemas.Azure,
		Key: schemas.Key{
			ID:     "k-other",
			Models: schemas.WhiteList{"gpt-4o"},
		},
	})
	// Key with empty whitelist (deny-all in Bifrost) or disabled flag must not add an unaliased identity.
	ws.internProviderKey(&registry.ProviderKey{
		Provider: schemas.Azure,
		Key: schemas.Key{
			ID: "k-empty",
		},
	})
	ws.internProviderKey(&registry.ProviderKey{
		Provider: schemas.Azure,
		Key: schemas.Key{
			ID:      "k-disabled",
			Enabled: new(false),
			Models:  schemas.WhiteList{"my-deploy"},
		},
	})
	// Blacklisted aliased key must also be excluded from BootAliases.
	ws.internProviderKey(&registry.ProviderKey{
		Provider: schemas.Azure,
		Key: schemas.Key{
			ID:                "k-blacklisted",
			Models:            schemas.WhiteList{"*"},
			BlacklistedModels: schemas.BlackList{"my-deploy"},
			Aliases: schemas.KeyAliases{
				"my-deploy": {ModelID: "gpt-4o"},
			},
		},
	})
	got := ws.bridge.BootAliases(nil, schemas.Azure, "my-deploy")
	if len(got) != 1 || got[0].ModelID != "opaque-claude" || got[0].ModelFamily != schemas.ModelFamilyAnthropic {
		t.Fatalf("single aliased key BootAliases = %+v, want only opaque-claude", got)
	}

	// Adding an unaliased key that can serve my-deploy must add the unaliased identity target
	// so websearch intersects Anthropic and OpenAI capabilities across both keys.
	ws.bootDone.Store(true)
	ws.internProviderKey(&registry.ProviderKey{
		Provider: schemas.Azure,
		Key: schemas.Key{
			ID:     "k-openai",
			Models: schemas.WhiteList{"my-deploy"},
		},
	})
	gotMixed := ws.bridge.BootAliases(nil, schemas.Azure, "my-deploy")
	if len(gotMixed) != 2 {
		t.Fatalf("mixed aliased+unaliased BootAliases = %+v, want 2 targets", gotMixed)
	}
	hasClaude, hasIdentity := false, false
	for _, a := range gotMixed {
		if a.ModelID == "opaque-claude" && a.ModelFamily == schemas.ModelFamilyAnthropic {
			hasClaude = true
		}
		if a.ModelID == "my-deploy" && a.ModelFamily == "" {
			hasIdentity = true
		}
	}
	if !hasClaude || !hasIdentity {
		t.Fatalf("expected both opaque-claude and unaliased my-deploy, got %+v", gotMixed)
	}

	// ModelCaps must ignore stale BifrostContextKeyResolvedAlias left from a failed primary attempt.
	staleCtx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
	staleCtx.SetValue(schemas.BifrostContextKeyResolvedAlias, &schemas.ResolvedAlias{
		Key:    "old-primary",
		Config: &schemas.AliasConfig{ModelID: "meta.llama3-70b-instruct-v1:0"},
	})
	freshCtx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
	gotStale := ws.bridge.ModelCaps(staleCtx, schemas.Bedrock, "anthropic.claude-sonnet-4-5-20250929-v1:0")
	gotFresh := ws.bridge.ModelCaps(freshCtx, schemas.Bedrock, "anthropic.claude-sonnet-4-5-20250929-v1:0")
	for _, def := range []bool{false, true} {
		if gotStale.SupportsForcedToolChoice(def) != gotFresh.SupportsForcedToolChoice(def) ||
			gotStale.ToolChoiceStructSupported(def) != gotFresh.ToolChoiceStructSupported(def) {
			t.Fatalf("ModelCaps with stale alias differed from fresh for default=%v", def)
		}
	}
}

func TestBootAliasesHonorGovernanceAndExplicitKeyFilters(t *testing.T) {
	t.Parallel()

	ws := newWebSearchRuntime(newFakeWebSearchHost(), nil, nil, nil, slog.New(slog.DiscardHandler))
	ws.internProviderKey(&registry.ProviderKey{
		Provider: schemas.Azure,
		Key: schemas.Key{
			ID:     "k-claude",
			Name:   "claude-key",
			Models: schemas.WhiteList{"my-deploy"},
			Aliases: schemas.KeyAliases{
				"my-deploy": {ModelID: "opaque-claude", ModelFamily: new(schemas.ModelFamilyAnthropic)},
			},
		},
	})
	ws.internProviderKey(&registry.ProviderKey{
		Provider: schemas.Azure,
		Key: schemas.Key{
			ID:     "k-openai",
			Name:   "openai-key",
			Models: schemas.WhiteList{"my-deploy"},
		},
	})

	// Governance IncludeOnlyKeys restricts BootAliases to k-openai only (unaliased -> nil aliases).
	govOpenAI := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
	govOpenAI.SetValue(schemas.BifrostContextKeyGovernanceIncludeOnlyKeys, []string{"k-openai"})
	if got := ws.bridge.BootAliases(govOpenAI, schemas.Azure, "my-deploy"); len(got) != 0 {
		t.Fatalf("governance-restricted k-openai BootAliases = %+v, want empty", got)
	}

	// Governance IncludeOnlyKeys restricts to k-claude only -> returns only opaque-claude.
	govClaude := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
	govClaude.SetValue(schemas.BifrostContextKeyGovernanceIncludeOnlyKeys, []string{"k-claude"})
	gotClaude := ws.bridge.BootAliases(govClaude, schemas.Azure, "my-deploy")
	if len(gotClaude) != 1 || gotClaude[0].ModelID != "opaque-claude" {
		t.Fatalf("governance-restricted k-claude BootAliases = %+v, want only opaque-claude", gotClaude)
	}

	// Empty Governance IncludeOnlyKeys means no keys allowed.
	govEmpty := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
	govEmpty.SetValue(schemas.BifrostContextKeyGovernanceIncludeOnlyKeys, []string{})
	if got := ws.bridge.BootAliases(govEmpty, schemas.Azure, "my-deploy"); len(got) != 0 {
		t.Fatalf("empty governance IncludeOnlyKeys BootAliases = %+v, want empty", got)
	}

	// Explicit key ID and key name headers narrow BootAliases.
	explicitID := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
	explicitID.SetValue(schemas.BifrostContextKeyAPIKeyID, "k-openai")
	if got := ws.bridge.BootAliases(explicitID, schemas.Azure, "my-deploy"); len(got) != 0 {
		t.Fatalf("explicit key ID k-openai BootAliases = %+v, want empty", got)
	}
	explicitName := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
	explicitName.SetValue(schemas.BifrostContextKeyAPIKeyName, "claude-key")
	gotName := ws.bridge.BootAliases(explicitName, schemas.Azure, "my-deploy")
	if len(gotName) != 1 || gotName[0].ModelID != "opaque-claude" {
		t.Fatalf("explicit key name claude-key BootAliases = %+v, want only opaque-claude", gotName)
	}
}

func TestPinAndRestoreReviewedBootAliasesRound7(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"object":"list","data":[]}`))
	}))
	t.Cleanup(upstream.Close)

	dir := newTestSQLiteAppDir(t, upstream.URL, map[string]any{
		"gpt-4o-mini": map[string]any{"model_id": "gpt-4o-mini"},
	})
	host := newFakeWebSearchHost("o2_web_search")
	gw, err := New(
		WithAppDir(dir),
		WithLogger(slog.New(slog.DiscardHandler)),
		WithPlugin(host, schemas.PluginPlacementPreBuiltin, -190),
	)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(func() { _ = gw.Close() })
	if err := gw.Bootstrap(t.Context()); err != nil {
		t.Fatalf("Bootstrap: %v", err)
	}
	br := gw.webSearch.bridge

	t.Run("direct_key_skips_boot_aliases_and_key_pin", func(t *testing.T) {
		ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
		ctx.SetValue(schemas.BifrostContextKeyDirectKey, schemas.Key{Value: *schemas.NewSecretVar("sk-direct")})
		if got := br.BootAliases(ctx, schemas.OpenAI, "gpt-4o-mini"); got != nil {
			t.Fatalf("direct-key BootAliases = %+v, want nil", got)
		}
		if got := br.PinReviewedBootAliases(ctx, schemas.OpenAI, "gpt-4o-mini"); got != nil {
			t.Fatalf("direct-key PinReviewedBootAliases = %+v, want nil", got)
		}
		if v := ctx.Value(schemas.BifrostContextKeyGovernanceIncludeOnlyKeys); v != nil {
			t.Fatalf("direct-key request must not pin GovernanceIncludeOnlyKeys, got %#v", v)
		}
	})

	t.Run("restore_respects_fallback_clear_and_replacement_while_restoring_intact_pins", func(t *testing.T) {
		// 1. After clearCtxForFallback deletes GovernanceIncludeOnlyKeys, RestoreReviewedBootKeys
		// must NOT resurrect the stale primary governance key list.
		clearedCtx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
		clearedCtx.SetValue(schemas.BifrostContextKeyGovernanceIncludeOnlyKeys, []string{"key-1", "key-other"})
		_ = br.PinReviewedBootAliases(clearedCtx, schemas.OpenAI, "gpt-4o-mini")
		clearedCtx.ClearValue(schemas.BifrostContextKeyGovernanceIncludeOnlyKeys)
		br.RestoreReviewedBootKeys(clearedCtx)
		if v := clearedCtx.Value(schemas.BifrostContextKeyGovernanceIncludeOnlyKeys); v != nil {
			t.Fatalf("cleared fallback ctx resurrected stale keys: %#v", v)
		}

		// 2. After fallback replaces GovernanceIncludeOnlyKeys with fallback keys, restore must keep them.
		replacedCtx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
		replacedCtx.SetValue(schemas.BifrostContextKeyGovernanceIncludeOnlyKeys, []string{"key-1", "key-other"})
		_ = br.PinReviewedBootAliases(replacedCtx, schemas.OpenAI, "gpt-4o-mini")
		replacedCtx.SetValue(schemas.BifrostContextKeyGovernanceIncludeOnlyKeys, []string{"k-fallback"})
		br.RestoreReviewedBootKeys(replacedCtx)
		if got, _ := replacedCtx.Value(schemas.BifrostContextKeyGovernanceIncludeOnlyKeys).([]string); !slices.Equal(got, []string{"k-fallback"}) {
			t.Fatalf("replaced fallback keys overwritten: got %v, want [k-fallback]", got)
		}

		// 3. When pin is still intact (both non-empty and empty), restore recovers prior value cleanly.
		intactCtx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
		intactCtx.SetValue(schemas.BifrostContextKeyGovernanceIncludeOnlyKeys, []string{"key-1", "key-other"})
		_ = br.PinReviewedBootAliases(intactCtx, schemas.OpenAI, "gpt-4o-mini")
		if got, _ := intactCtx.Value(schemas.BifrostContextKeyGovernanceIncludeOnlyKeys).([]string); !slices.Equal(got, []string{"key-1"}) {
			t.Fatalf("pinned keys = %v, want [key-1]", got)
		}
		br.RestoreReviewedBootKeys(intactCtx)
		if got, _ := intactCtx.Value(schemas.BifrostContextKeyGovernanceIncludeOnlyKeys).([]string); !slices.Equal(got, []string{"key-1", "key-other"}) {
			t.Fatalf("intact pin did not restore previous keys: got %v", got)
		}

		emptyPinCtx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
		_ = br.PinReviewedBootAliases(emptyPinCtx, schemas.OpenAI, "unmatched-model")
		if got, ok := emptyPinCtx.Value(schemas.BifrostContextKeyGovernanceIncludeOnlyKeys).([]string); !ok || len(got) != 0 {
			t.Fatalf("empty pin = (%v, %v), want ([], true)", got, ok)
		}
		br.RestoreReviewedBootKeys(emptyPinCtx)
		if v := emptyPinCtx.Value(schemas.BifrostContextKeyGovernanceIncludeOnlyKeys); v != nil {
			t.Fatalf("empty intact pin did not clear on restore: got %#v", v)
		}
	})
}
