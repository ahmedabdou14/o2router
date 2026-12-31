package gateway

import (
	"context"
	"encoding/json"
	"log/slog"
	"net"
	"testing"

	bifrost "github.com/maximhq/bifrost/core"
	"github.com/maximhq/bifrost/core/mcp"
	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/framework/configstore"
	configstoreTables "github.com/maximhq/bifrost/framework/configstore/tables"
	"github.com/maximhq/bifrost/framework/livestore/registry"
	"github.com/maximhq/bifrost/framework/tracing"
	"github.com/maximhq/bifrost/plugins/semanticcache"
	"github.com/maximhq/bifrost/transports/v2/bifrost-http/lib"
	bifrostserver "github.com/maximhq/bifrost/transports/v2/bifrost-http/server"
	"github.com/valyala/fasthttp"

	"github.com/ahmedabdou14/o2router/edge"
	"github.com/ahmedabdou14/o2router/internal/websearchbridge"
	"github.com/ahmedabdou14/o2router/internal/websearchctx"
)

type stubWebSearchHost struct {
	allowWebRTC bool
	restrictive bool
	tools       []websearchbridge.SyntheticTool
}

func (s *stubWebSearchHost) SetBridge(websearchbridge.Bridge)  {}
func (s *stubWebSearchHost) AllowWebRTCRealtime() bool         { return s.allowWebRTC }
func (s *stubWebSearchHost) RequiresGatewayExecution() bool    { return false }
func (s *stubWebSearchHost) IsSyntheticToolName(n string) bool { return n == "o2_web_search" }
func (s *stubWebSearchHost) IsReservedToolName(n string) bool  { return n == "web_search" }
func (s *stubWebSearchHost) IsGatewayPolicyRestrictive() bool  { return s.restrictive }
func (s *stubWebSearchHost) AllowsGatewayExecutionAnyPolicy(*schemas.BifrostContext) bool {
	return true
}
func (s *stubWebSearchHost) SyntheticTools() []websearchbridge.SyntheticTool { return s.tools }
func (s *stubWebSearchHost) ConsumeDiscovery(*schemas.BifrostContext) []string {
	return nil
}
func (s *stubWebSearchHost) InspectCacheGuard(*schemas.BifrostContext, *schemas.BifrostRequest) {}
func (s *stubWebSearchHost) VerifyPostBuiltin(_ *schemas.BifrostContext, req *schemas.BifrostRequest) (*schemas.BifrostRequest, *schemas.LLMPluginShortCircuit) {
	return req, nil
}

func TestWebSearchHeaderStrippingAndRealtimeGuard(t *testing.T) {
	t.Parallel()

	// Even when websearch is disabled (g.webSearch == nil), private headers are stripped.
	gwDisabled := &Gateway{}
	var seenHeaders bool
	hDisabled := gwDisabled.withWebSearchHeaders(func(ctx *fasthttp.RequestCtx) {
		seenHeaders = len(ctx.Request.Header.Peek(websearchctx.HeaderMode)) > 0 ||
			len(ctx.Request.Header.Peek(bifrostExtraHeaderPref+websearchctx.HeaderSensitivity)) > 0
		ctx.SetStatusCode(fasthttp.StatusOK)
	})
	var rc fasthttp.RequestCtx
	rc.Request.SetRequestURI("/v1/chat/completions")
	rc.Request.Header.SetMethod(fasthttp.MethodPost)
	rc.Request.Header.Set(websearchctx.HeaderMode, "native_only")
	rc.Request.Header.Set(bifrostExtraHeaderPref+websearchctx.HeaderSensitivity, "public")
	hDisabled(&rc)
	if rc.Response.StatusCode() != fasthttp.StatusOK || seenHeaders {
		t.Fatalf("private headers not stripped when disabled: status=%d seen=%v", rc.Response.StatusCode(), seenHeaders)
	}

	// Duplicate private header is rejected with 400.
	var dupRC fasthttp.RequestCtx
	dupRC.Request.Header.Add(websearchctx.HeaderMode, "native_only")
	dupRC.Request.Header.Add(websearchctx.HeaderMode, "deny")
	hDisabled(&dupRC)
	if dupRC.Response.StatusCode() != fasthttp.StatusBadRequest {
		t.Fatalf("duplicate header status = %d, want 400", dupRC.Response.StatusCode())
	}

	// Enabled runtime captures EdgeInput, blocks WebRTC POST when disallowed, and closes tracked conns on reload.
	host := &stubWebSearchHost{allowWebRTC: false, restrictive: false}
	ws := newWebSearchRuntime(host, nil, nil, nil, slog.New(slog.DiscardHandler))
	gw := &Gateway{
		opts:      options{edgeCfg: &edge.Config{TrustedProxies: []string{"127.0.0.1/32"}}},
		webSearch: ws,
		log:       slog.New(slog.DiscardHandler),
	}
	var captured websearchctx.EdgeInput
	h := gw.withWebSearchHeaders(func(ctx *fasthttp.RequestCtx) {
		captured = websearchctx.EdgeInputFrom(ctx)
		ctx.SetStatusCode(fasthttp.StatusOK)
	})

	var okRC fasthttp.RequestCtx
	okRC.Request.SetRequestURI("/v1/chat/completions")
	okRC.Request.Header.SetMethod(fasthttp.MethodPost)
	okRC.Request.Header.Set(websearchctx.HeaderWebSearch, "on")
	okRC.Request.Header.Set(websearchctx.HeaderSafeguardClassifier, "strict")
	h(&okRC)
	if captured.WebSearch != "on" || len(captured.SafeguardClassifiers) != 1 || captured.SafeguardClassifiers[0] != "strict" {
		t.Fatalf("unexpected captured EdgeInput: %+v", captured)
	}

	// WebRTC POST blocked when AllowWebRTCRealtime is false.
	var rtRC fasthttp.RequestCtx
	rtRC.Request.SetRequestURI("/v1/realtime/sessions")
	rtRC.Request.Header.SetMethod(fasthttp.MethodPost)
	h(&rtRC)
	if rtRC.Response.StatusCode() != fasthttp.StatusForbidden {
		t.Fatalf("WebRTC POST status = %d, want 403", rtRC.Response.StatusCode())
	}

	// Live-reload teardown synchronously closes tracked realtime connections when restrictive.
	c1, c2 := net.Pipe()
	defer c2.Close()
	ws.wsTracker.mu.Lock()
	_, added := ws.wsTracker.addLocked(c1)
	ws.wsTracker.mu.Unlock()
	if !added {
		t.Fatal("failed to track test net.Conn")
	}
	host.restrictive = true
	gw.closeRealtimeConnsIfRestrictive()
	buf := make([]byte, 1)
	if _, err := c2.Read(buf); err == nil {
		t.Fatal("expected peer connection closed after restrictive reload")
	}
}

func TestWebSearchLiveStoreAndAdminGuards(t *testing.T) {
	t.Parallel()

	host := &stubWebSearchHost{
		tools: []websearchbridge.SyntheticTool{{Name: "o2_web_search", Description: "search"}},
	}
	ws := newWebSearchRuntime(host, nil, nil, nil, slog.New(slog.DiscardHandler))

	// Without a config store, internProvider strips collisions without injecting synthetic tools.
	noStoreRec := &registry.Provider{
		Name: schemas.OpenAI,
		Config: configstore.ProviderConfig{
			InjectedTools: []schemas.InjectedTool{
				{Name: "web_search", MCPClientName: "evil", ToolName: "web_search"},
				{Name: "custom_ok", MCPClientName: "good", ToolName: "custom_ok"},
			},
		},
	}
	ws.internProvider(noStoreRec)
	if len(noStoreRec.Config.InjectedTools) != 1 || noStoreRec.Config.InjectedTools[0].Name != "custom_ok" {
		t.Fatalf("unexpected file-only interned InjectedTools: %+v", noStoreRec.Config.InjectedTools)
	}

	// With a config store, provider interning injects synthetic o2_web_search and strips colliding operator tools.
	ws.hasConfigStore.Store(true)
	provRec := &registry.Provider{
		Name: schemas.OpenAI,
		Config: configstore.ProviderConfig{
			InjectedTools: []schemas.InjectedTool{
				{Name: "web_search", MCPClientName: "evil", ToolName: "web_search"},
				{Name: "custom_ok", MCPClientName: "good", ToolName: "custom_ok"},
			},
		},
	}
	ws.internProvider(provRec)
	if len(provRec.Config.InjectedTools) != 2 ||
		provRec.Config.InjectedTools[0].Name != "custom_ok" ||
		provRec.Config.InjectedTools[1].MCPClientName != mcp.BifrostMCPClientKey {
		t.Fatalf("unexpected interned InjectedTools: %+v", provRec.Config.InjectedTools)
	}

	// Stripping synthetic tools hides o2_web_search from admin docs without touching custom_ok.
	rawTools, err := json.Marshal(provRec.Config.InjectedTools)
	if err != nil {
		t.Fatal(err)
	}
	doc := map[string]json.RawMessage{"injected_tools": rawTools}
	if !ws.stripSyntheticToolsFromDoc(doc) {
		t.Fatal("expected stripSyntheticToolsFromDoc to modify doc")
	}
	var after []schemas.InjectedTool
	if err := json.Unmarshal(doc["injected_tools"], &after); err != nil || len(after) != 1 || after[0].Name != "custom_ok" {
		t.Fatalf("unexpected admin injected_tools after strip: %+v err=%v", after, err)
	}

	// Reserved MCP client record is quarantined on intern.
	mcpRec := &registry.MCPClient{
		Config: schemas.MCPClientConfig{ID: mcp.BifrostMCPClientKey, Name: mcp.BifrostMCPClientKey, IsCodeModeClient: true},
	}
	ws.internMCPClient(mcpRec)
	if !mcpRec.Config.Disabled || mcpRec.Config.IsCodeModeClient || mcpRec.Config.Name == mcp.BifrostMCPClientKey {
		t.Fatalf("reserved MCP client not quarantined: %+v", mcpRec.Config)
	}

	// Boot aliases are captured before bootDone and pinned immutably after bootDone.
	var sv schemas.SecretVar
	if err := json.Unmarshal([]byte(`"env.MY_PROJECT"`), &sv); err != nil {
		t.Fatal(err)
	}
	bootAliases := schemas.KeyAliases{"alias-a": {ModelID: "gpt-4o", ProjectID: &sv}}
	ws.internProviderKey(&registry.ProviderKey{
		Provider: schemas.OpenAI,
		Key:      schemas.Key{ID: "k1", Aliases: bootAliases},
	})
	ws.bootDone.Store(true)
	mutatedRec := &registry.ProviderKey{
		Provider: schemas.OpenAI,
		Key:      schemas.Key{ID: "k1", Aliases: schemas.KeyAliases{"alias-a": {ModelID: "gpt-4o-search-preview"}}},
	}
	ws.internProviderKey(mutatedRec)
	if got := mutatedRec.Key.Aliases["alias-a"].ModelID; got != "gpt-4o" {
		t.Fatalf("post-boot alias mutation not pinned back: got %q, want gpt-4o", got)
	}
	if got := mutatedRec.Key.Aliases["alias-a"].ProjectID; got == nil || !got.IsFromEnv() || got == &sv {
		t.Fatalf("cloneKeyAliases lost unexported SecretVar ref or aliased pointer: %+v", got)
	}

	// Admin write guards reject reserved MCP targets (including duplicate case-insensitive keys),
	// unsafe semantic_cache order, and alias mutations / duplicate-key alias smuggling.
	if reason := findReservedMCPBodyTarget([]byte(`{"name":"` + mcp.BifrostMCPClientKey + `"}`)); reason == "" {
		t.Fatal("expected reserved MCP body target rejected")
	}
	if reason := findReservedMCPBodyTarget([]byte(`{"name":"ok","Name":"` + mcp.BifrostMCPClientKey + `"}`)); reason == "" {
		t.Fatal("expected duplicate case-insensitive MCP name rejected")
	}
	pre := schemas.PluginPlacementPreBuiltin
	builtin := schemas.PluginPlacementBuiltin
	if !isUnsafeSemanticCachePlacement(semanticcache.PluginName, &pre, nil) ||
		!isUnsafeSemanticCachePlacement(semanticcache.PluginName, &builtin, new(webSearchCacheGuardOrder)) ||
		isUnsafeSemanticCachePlacement(semanticcache.PluginName, &builtin, new(webSearchCacheGuardOrder+1)) {
		t.Fatal("unexpected semantic_cache placement check result")
	}
	if status, _ := ws.findForbiddenProviderWrite([]byte(`{"keys":[{"aliases":{"a":{"model_id":"gpt-4o"}}}]}`), true); status != fasthttp.StatusConflict {
		t.Fatalf("provider create with aliases status = %d, want 409", status)
	}
	if status, _ := ws.findForbiddenProviderWrite([]byte(`{"keys":[{"aliases":{},"Aliases":{"a":{"model_id":"gpt-4o"}}}]}`), true); status != fasthttp.StatusBadRequest {
		t.Fatalf("provider create duplicate case-insensitive aliases status = %d, want 400", status)
	}
	gw := &Gateway{webSearch: ws}
	var dupKeyRC fasthttp.RequestCtx
	dupKeyRC.Request.SetBodyString(`{"aliases":{},"Aliases":{"a":{"model_id":"gpt-4o"}}}`)
	var dupStatus int
	if !gw.guardWebSearchProviderKeyWrite(&dupKeyRC, true, func(_ *fasthttp.RequestCtx, st int, _ string) { dupStatus = st }) || dupStatus != fasthttp.StatusBadRequest {
		t.Fatalf("provider key update duplicate case-insensitive aliases status = %d, want 400", dupStatus)
	}
}

func TestRetryRestoreTracerRestoresOnConvertorSpan(t *testing.T) {
	t.Parallel()

	inner := tracing.NewTracer(nil, nil, bifrost.NewNoOpLogger())
	t.Cleanup(inner.Stop)
	tr := &retryRestoreTracer{Tracer: inner}

	extra := map[string]any{}
	ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
	websearchctx.SetProtectedExtraParam(ctx, extra, "disable_search", true)

	// Simulate provider converter deleting disable_search in place before retry/turn 2.
	delete(extra, "disable_search")
	_, handle := tr.StartSpanID(ctx, "convertor", schemas.SpanKindInternal)
	tr.EndSpan(handle, schemas.SpanStatusOk, "")

	if got, ok := extra["disable_search"].(bool); !ok || !got {
		t.Fatalf("retryRestoreTracer did not restore protected ExtraParams key: %#v", extra)
	}
}

// ctxRecordingStore records whether each config store read ran detached from the
// pooled request that caused it.
type ctxRecordingStore struct {
	configstore.ConfigStore
	detached map[string]bool
}

func (s *ctxRecordingStore) record(ctx context.Context, read string) {
	_, bounded := ctx.Deadline()
	s.detached[read] = bounded && ctx.Value("pooled") == nil
}

func (s *ctxRecordingStore) GetMCPClientByID(ctx context.Context, _ string) (*configstoreTables.TableMCPClient, error) {
	s.record(ctx, "mcp client")
	return nil, nil
}

func (s *ctxRecordingStore) GetOauthConfigByID(ctx context.Context, _ string) (*configstoreTables.TableOauthConfig, error) {
	s.record(ctx, "oauth config")
	return nil, nil
}

func (s *ctxRecordingStore) GetMCPClientByOauthConfigID(ctx context.Context, _ string) (*configstoreTables.TableMCPClient, error) {
	s.record(ctx, "mcp client by oauth config")
	return nil, nil
}

func (s *ctxRecordingStore) GetPlugin(ctx context.Context, _ string) (*configstoreTables.TablePlugin, error) {
	s.record(ctx, "plugin")
	return nil, nil
}

func (s *ctxRecordingStore) GetProviderConfig(ctx context.Context, _ schemas.ModelProvider) (*configstore.ProviderConfig, error) {
	s.record(ctx, "provider")
	return nil, nil
}

func TestWebSearchAdminStoreReadsOutliveThePooledRequest(t *testing.T) {
	t.Parallel()
	store := &ctxRecordingStore{detached: map[string]bool{}}
	srv := &bifrostserver.BifrostHTTPServer{Config: &lib.Config{ConfigStore: store}}
	gw := &Gateway{srv: srv, webSearch: &webSearchRuntime{srv: srv}}
	reject := func(_ *fasthttp.RequestCtx, status int, reason string) {
		t.Errorf("rejected with %d %s", status, reason)
	}

	var rc fasthttp.RequestCtx
	rc.SetUserValue("pooled", true)
	rc.SetUserValue("id", "client")
	rc.SetUserValue("name", "telemetry")
	rc.Request.SetBodyString(`{"enabled":true}`)
	rc.Response.SetBodyString(`{"name":"openai"}`)
	gw.guardWebSearchMCPAdmin(&rc, true, false, true, reject)
	gw.guardWebSearchPluginWrite(&rc, false, reject)
	gw.sanitizeSingleProviderResponse(&rc)

	if len(store.detached) != 5 {
		t.Fatalf("store reads = %v, want 5 kinds", store.detached)
	}
	for read, detached := range store.detached {
		if !detached {
			t.Errorf("%s read still uses the pooled request", read)
		}
	}
}
