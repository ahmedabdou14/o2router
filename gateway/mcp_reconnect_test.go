package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	mcpgo "github.com/mark3labs/mcp-go/mcp"
	mcpserver "github.com/mark3labs/mcp-go/server"
	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/framework/configstore/tables"
	"github.com/maximhq/bifrost/framework/grant"
	"github.com/maximhq/bifrost/transports/v2/bifrost-http/handlers"
	"github.com/maximhq/bifrost/transports/v2/bifrost-http/lib"
	bifrostserver "github.com/maximhq/bifrost/transports/v2/bifrost-http/server"
	"github.com/valyala/fasthttp"
)

func TestForbiddenExchangerExtraHeader(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name      string
		wl        schemas.WhiteList
		wantBlock bool
	}{
		{name: "empty", wl: nil, wantBlock: false},
		{name: "ticket_and_custom", wl: schemas.WhiteList{"x-o2router-mcp-call-ticket", "x-tenant-id"}, wantBlock: false},
		{name: "safe_regex", wl: schemas.WhiteList{"regex:^x-tenant-[a-z0-9-]+$"}, wantBlock: false},
		{name: "wildcard_alone", wl: schemas.WhiteList{"*"}, wantBlock: true},
		{name: "wildcard_with_others", wl: schemas.WhiteList{"x-ok", "*"}, wantBlock: true},
		{name: "authorization_literal", wl: schemas.WhiteList{"Authorization"}, wantBlock: true},
		{name: "authorization_padded", wl: schemas.WhiteList{" authorization "}, wantBlock: true},
		{name: "proxy_authorization_literal", wl: schemas.WhiteList{"proxy-authorization"}, wantBlock: true},
		{name: "cookie_literal", wl: schemas.WhiteList{"Cookie"}, wantBlock: true},
		{name: "regex_catch_all", wl: schemas.WhiteList{"regex:.*"}, wantBlock: true},
		{name: "regex_authorization", wl: schemas.WhiteList{"regex:authorization"}, wantBlock: true},
		{name: "regex_proxy_auth", wl: schemas.WhiteList{"regex:^proxy-auth.*"}, wantBlock: true},
		{name: "regex_cookie", wl: schemas.WhiteList{"regex:^cookie$"}, wantBlock: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, got := forbiddenExchangerExtraHeader(tc.wl)
			if got != tc.wantBlock {
				t.Fatalf("forbiddenExchangerExtraHeader(%v) = %v, want %v", tc.wl, got, tc.wantBlock)
			}
		})
	}
}

type exactError string

func (e exactError) Error() string { return string(e) }

func TestBootReconnectErrorClassification(t *testing.T) {
	t.Parallel()

	busy := []error{
		exactError("reconnect already in progress for this client"),
		exactError("reconnect or connection credential update already in progress for MCP client crm-id"),
		exactError("client crm: conflicting operation already in progress"),
		exactError("client crm already exists"),
		exactError("mcp is not configured in this bifrost instance"),
	}
	for _, err := range busy {
		if !isBootReconnectBusy("crm-id", "crm", err) {
			t.Fatalf("expected %q to be classified busy", err)
		}
	}

	// Upstream 404s or other errors containing "not found" must NOT trigger busy retries.
	notBusy := []error{
		exactError("failed to initialize MCP client: request failed with status 404: not found"),
		exactError("reconnect or connection credential update already in progress for MCP client other-id"),
		exactError("client other: conflicting operation already in progress"),
		exactError("dial tcp 127.0.0.1:1: connect: connection refused"),
	}
	for _, err := range notBusy {
		if isBootReconnectBusy("crm-id", "crm", err) {
			t.Fatalf("did not expect %q to be classified busy", err)
		}
	}

	permanent := []*schemas.BifrostError{
		{StatusCode: new(http.StatusForbidden), Error: &schemas.ErrorField{Code: new("mcp_ssrf_blocked"), Message: "MCP connection target blocked by SSRF policy."}},
		{StatusCode: new(http.StatusForbidden), Error: &schemas.ErrorField{Code: new("mcp_stdio_blocked"), Message: "MCP stdio connections are blocked by policy."}},
		{StatusCode: new(http.StatusForbidden), Error: &schemas.ErrorField{Code: new("mcp_connection_blocked"), Message: "MCP openapi connections are blocked by policy."}},
		{StatusCode: new(http.StatusForbidden), Error: &schemas.ErrorField{Code: new(errCodeForbiddenExtraHeader), Message: "forbidden"}},
		// Third-party MCPConnectionPlugin 403 with custom error message and no policy substring.
		{StatusCode: new(http.StatusForbidden), Error: &schemas.ErrorField{Message: "tenant suspended"}},
	}
	for _, bErr := range permanent {
		if !isPermanentMCPConnectionBlock(bErr) {
			t.Fatalf("expected %#v to be classified permanent policy block", bErr)
		}
	}

	transient := []*schemas.BifrostError{
		nil,
		{StatusCode: new(http.StatusBadGateway), Error: &schemas.ErrorField{Code: new("mcp_dns_lookup_failed"), Message: "MCP connection target DNS lookup failed."}},
		{StatusCode: new(http.StatusServiceUnavailable), Error: &schemas.ErrorField{Code: new("mcp_relay_unavailable"), Message: "MCP relay unavailable."}},
		{StatusCode: new(http.StatusServiceUnavailable), Error: &schemas.ErrorField{Message: "try again later"}},
		// Untrusted upstream error text wrapped by Bifrost pluginpipeline with StatusCode==nil and Code==nil.
		{IsBifrostError: false, Error: &schemas.ErrorField{Message: "upstream says: blocked by ssrf policy and blocked by policy", Error: exactError("blocked by policy")}},
	}
	for _, bErr := range transient {
		if isPermanentMCPConnectionBlock(bErr) {
			t.Fatalf("did not expect transient error %#v to be classified permanent policy block", bErr)
		}
	}
}

func TestMCPBootPolicyPluginOutcomes(t *testing.T) {
	t.Parallel()

	p := newMCPBootPolicyPlugin(&Gateway{})
	p.markBootTarget("crm", "crm")
	ctx := schemas.NewBifrostContext(t.Context(), schemas.NoDeadline)
	req := &schemas.BifrostMCPConnectRequest{ClientName: "crm", ConnectionType: schemas.MCPConnectionTypeHTTP}

	// Before any plugin-gated connect succeeds, both pre-plugin ListTools and
	// tool calls on the boot target must fail closed with 503.
	listReq := &schemas.BifrostMCPRequest{
		RequestType:                schemas.MCPRequestTypeListTools,
		ClientName:                 "crm",
		BifrostMCPListToolsRequest: &schemas.BifrostMCPListToolsRequest{},
	}
	if _, sc, err := p.PreMCPHook(ctx, listReq); err != nil || sc == nil || sc.Error == nil || sc.Error.StatusCode == nil || *sc.Error.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("pre-plugin ListTools PreMCPHook = sc:%#v err:%v, want 503", sc, err)
	}
	snap, _ := p.snapshotAndNotify("crm")
	if !snap.prePluginAborted {
		t.Fatal("expected prePluginAborted to be set after short-circuiting pre-plugin ListTools")
	}
	callReq := &schemas.BifrostMCPRequest{
		RequestType: schemas.MCPRequestTypeChatToolCall,
		ChatAssistantMessageToolCall: &schemas.ChatAssistantMessageToolCall{
			Function: schemas.ChatAssistantMessageToolCallFunction{Name: new("crm-echo")},
		},
	}
	if _, sc, err := p.PreMCPHook(ctx, callReq); err != nil || sc == nil || sc.Error == nil || sc.Error.StatusCode == nil || *sc.Error.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("pre-plugin CallTool PreMCPHook = sc:%#v err:%v, want 503", sc, err)
	}

	seq0 := p.attemptSeq("crm")
	if _, sc, err := p.PreMCPConnectionHook(ctx, req); err != nil || sc != nil {
		t.Fatalf("PreMCPConnectionHook: sc=%v err=%v", sc, err)
	}
	// Untrusted upstream error containing policy text must remain retryable.
	_, _, _ = p.PostMCPConnectionHook(ctx, nil, &schemas.BifrostError{
		Error: &schemas.ErrorField{Message: "blocked by policy", Error: exactError("blocked by policy")},
	})
	if blocked, needsReauth := p.outcomeSince("crm", seq0); blocked || needsReauth {
		t.Fatalf("untrusted upstream error misclassified: blocked=%v needsReauth=%v", blocked, needsReauth)
	}
	if p.wasConnectedWithPlugins("crm") || p.isPolicyBlocked("crm") {
		t.Fatal("failed connect must not mark connectedWithPlugin or policyBlocked")
	}

	// Typed 403 policy short-circuit must be recorded as permanent.
	seq1 := p.attemptSeq("crm")
	_, _, _ = p.PreMCPConnectionHook(ctx, req)
	_, _, _ = p.PostMCPConnectionHook(ctx, nil, &schemas.BifrostError{
		StatusCode: new(http.StatusForbidden),
		Error:      &schemas.ErrorField{Code: new("mcp_ssrf_blocked"), Message: "blocked"},
	})
	if blocked, needsReauth := p.outcomeSince("crm", seq1); !blocked || needsReauth {
		t.Fatalf("typed policy block misclassified: blocked=%v needsReauth=%v", blocked, needsReauth)
	}
	if !p.isPolicyBlocked("crm") {
		t.Fatal("expected isPolicyBlocked to report true after typed policy block")
	}

	// A make-before-break connect while prePluginClosed is still false must NOT
	// open the boot gate or permit ListTools: a failed tools/list on HTTP/SSE
	// would restore the pre-plugin Conn in Unstable.
	seqMBB := p.attemptSeq("crm")
	_, _, _ = p.PreMCPConnectionHook(ctx, req)
	_, _, _ = p.PostMCPConnectionHook(ctx, &schemas.BifrostMCPConnectResponse{}, nil)
	if blocked, needsReauth := p.outcomeSince("crm", seqMBB); blocked || needsReauth {
		t.Fatalf("make-before-break connect misclassified: blocked=%v needsReauth=%v", blocked, needsReauth)
	}
	if p.wasConnectedWithPlugins("crm") {
		t.Fatal("PostMCPConnectionHook must not open gate before prePluginClosed and ListTools succeed")
	}
	if _, sc, err := p.PreMCPHook(ctx, listReq); err != nil || sc == nil || sc.Error == nil || *sc.Error.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("ListTools while !prePluginClosed = sc:%#v err:%v, want 503", sc, err)
	}
	if _, sc, err := p.PreMCPHook(ctx, callReq); err != nil || sc == nil || sc.Error == nil || *sc.Error.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("CallTool while !prePluginClosed = sc:%#v err:%v, want 503", sc, err)
	}

	// Expired OAuth2 token error must mark needsReauth rather than spinning
	// (and sets prePluginClosed because Bifrost's failConnectAttempt always
	// closes oldConn on NeedsReauth).
	seq2 := p.attemptSeq("crm")
	_, _, _ = p.PreMCPConnectionHook(ctx, req)
	_, _, _ = p.PostMCPConnectionHook(ctx, nil, &schemas.BifrostError{
		Error: &schemas.ErrorField{Message: "expired", Error: schemas.ErrOAuth2TokenExpired},
	})
	if blocked, needsReauth := p.outcomeSince("crm", seq2); blocked || !needsReauth {
		t.Fatalf("OAuth2 expired misclassified: blocked=%v needsReauth=%v", blocked, needsReauth)
	}
	if p.isPolicyBlocked("crm") {
		t.Fatal("OAuth2 expired must clear policyBlocked")
	}

	// After CloseAndMarkNeedsReauth closes any pre-plugin handle, a clean
	// connect mints a one-shot ListTools permit. A health-check ListTools must
	// not steal that permit, and a failed ListTools must keep the gate closed.
	p.markPrePluginClosed("crm", false)
	_, _, _ = p.PreMCPConnectionHook(ctx, req)
	_, _, _ = p.PostMCPConnectionHook(ctx, &schemas.BifrostMCPConnectResponse{}, nil)
	hcCtx := schemas.NewBifrostContext(t.Context(), schemas.NoDeadline)
	hcCtx.SetValue(schemas.BifrostContextKeyMCPHealthCheckRequest, true)
	if _, sc, err := p.PreMCPHook(hcCtx, listReq); err != nil || sc == nil || sc.Error == nil || *sc.Error.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("health-check ListTools while gated = sc:%#v err:%v, want 503", sc, err)
	}
	listCtxFail := schemas.NewBifrostContext(t.Context(), schemas.NoDeadline)
	if _, sc, err := p.PreMCPHook(listCtxFail, listReq); err != nil || sc != nil {
		t.Fatalf("close-first connect ListTools blocked: sc=%#v err=%v", sc, err)
	}
	_, _, _ = p.PostMCPHook(listCtxFail, nil, &schemas.BifrostError{
		Error: &schemas.ErrorField{Message: "tools/list failed"},
	})
	if p.wasConnectedWithPlugins("crm") {
		t.Fatal("failed PostMCPHook(ListTools) must not open boot gate")
	}
	if _, sc, err := p.PreMCPHook(ctx, callReq); err != nil || sc == nil || sc.Error == nil || *sc.Error.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("CallTool after failed ListTools = sc:%#v err:%v, want 503", sc, err)
	}

	// Clean connect + successful PostMCPHook(ListTools) after prePluginClosed
	// releases the boot gate.
	seq3 := p.attemptSeq("crm")
	_, _, _ = p.PreMCPConnectionHook(ctx, req)
	_, _, _ = p.PostMCPConnectionHook(ctx, &schemas.BifrostMCPConnectResponse{}, nil)
	if blocked, needsReauth := p.outcomeSince("crm", seq3); blocked || needsReauth {
		t.Fatalf("clean connect misclassified: blocked=%v needsReauth=%v", blocked, needsReauth)
	}
	listCtxOK := schemas.NewBifrostContext(t.Context(), schemas.NoDeadline)
	if _, sc, err := p.PreMCPHook(listCtxOK, listReq); err != nil || sc != nil {
		t.Fatalf("close-first ListTools PreMCPHook blocked: sc=%#v err=%v", sc, err)
	}
	_, _, _ = p.PostMCPHook(listCtxOK, &schemas.BifrostMCPResponse{}, nil)
	if !p.wasConnectedWithPlugins("crm") || p.isPolicyBlocked("crm") {
		t.Fatal("clean connect + ListTools did not mark connectedWithPlugin cleanly")
	}
	if _, sc, err := p.PreMCPHook(ctx, listReq); err != nil || sc != nil {
		t.Fatalf("post-plugin ListTools PreMCPHook blocked: sc=%#v err=%v", sc, err)
	}
	if _, sc, err := p.PreMCPHook(ctx, callReq); err != nil || sc != nil {
		t.Fatalf("post-plugin CallTool PreMCPHook blocked: sc=%#v err=%v", sc, err)
	}

	// Closing an already-connected client must clear connectedWithPlugin so the
	// follow-up reconnect redials instead of treating the closed client as live.
	p.markPrePluginClosed("crm", true)
	if p.wasConnectedWithPlugins("crm") {
		t.Fatal("markPrePluginClosed must reset connectedWithPlugin")
	}
	if _, sc, err := p.PreMCPHook(ctx, callReq); err != nil || sc == nil || sc.Error == nil || *sc.Error.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("CallTool after markPrePluginClosed = sc:%#v err:%v, want 503", sc, err)
	}

	// outcomeSince must ignore stale policyBlocked verdicts when seq has not advanced.
	_, _, _ = p.PreMCPConnectionHook(ctx, req)
	_, _, _ = p.PostMCPConnectionHook(ctx, nil, &schemas.BifrostError{
		StatusCode: new(http.StatusForbidden),
		Error:      &schemas.ErrorField{Code: new("mcp_ssrf_blocked"), Message: "blocked"},
	})
	staleSeq := p.attemptSeq("crm")
	if blocked, needsReauth := p.outcomeSince("crm", staleSeq); blocked || needsReauth {
		t.Fatalf("outcomeSince with unchanged seq returned stale verdict: blocked=%v needsReauth=%v", blocked, needsReauth)
	}

	// markBootIDClosed must be idempotent once prePluginClosed is already true,
	// and markConnectedIfAwaiting must only open the gate on a matching closedGen.
	p.markPrePluginClosed("crm", false)
	_, _, _ = p.PreMCPConnectionHook(ctx, req)
	_, _, _ = p.PostMCPConnectionHook(ctx, &schemas.BifrostMCPConnectResponse{}, nil)
	snapBefore, _ := p.snapshotAndNotify("crm")
	if !snapBefore.awaitingListTools {
		t.Fatal("expected awaitingListTools after close-first connect")
	}
	p.markBootIDClosed("crm")
	snapAfter, _ := p.snapshotAndNotify("crm")
	if snapAfter.closedGen != snapBefore.closedGen || !snapAfter.awaitingListTools {
		t.Fatalf("idempotent markBootIDClosed mutated closed state: before=%+v after=%+v", snapBefore, snapAfter)
	}
	p.markConnectedIfAwaiting("crm", snapBefore.closedGen+99)
	if p.wasConnectedWithPlugins("crm") {
		t.Fatal("markConnectedIfAwaiting opened gate with mismatched closedGen")
	}
	p.markConnectedIfAwaiting("crm", snapBefore.closedGen)
	if !p.wasConnectedWithPlugins("crm") {
		t.Fatal("markConnectedIfAwaiting did not open gate with matching closedGen")
	}
}

type fakeStatusPlugin struct {
	name   string
	status map[string]any
}

func (f fakeStatusPlugin) GetName() string        { return f.name }
func (f fakeStatusPlugin) Cleanup() error         { return nil }
func (f fakeStatusPlugin) Status() map[string]any { return f.status }

func TestClusterSyncMCPPolicyGuards(t *testing.T) {
	t.Parallel()

	g := &Gateway{
		opts: options{
			plugins: []pluginEntry{{
				plugin: fakeStatusPlugin{
					name: mcpguardPluginName,
					status: map[string]any{
						"token_exchange_enabled": true,
						"block_stdio":            true,
						"allow_openapi":          false,
					},
				},
			}},
		},
	}
	g.mcpPolicy = newMCPBootPolicyPlugin(g)

	cs := &clusterSync{
		log:                   slog.New(slog.DiscardHandler),
		mcpWithholdConfig:     g.isBootWithheldConfig,
		mcpPolicyAttemptSeq:   g.mcpPolicyAttemptSeq,
		mcpPolicyBlocked:      g.isMCPPolicyBlocked,
		mcpPolicyBlockedSince: g.isMCPPolicyBlockedSince,
	}

	cases := []struct {
		name         string
		row          *tables.TableMCPClient
		wantWithhold bool
	}{
		{
			name: "stdio_blocked",
			row: &tables.TableMCPClient{
				Name:           "s1",
				ConnectionType: string(schemas.MCPConnectionTypeSTDIO),
			},
			wantWithhold: true,
		},
		{
			name: "openapi_blocked",
			row: &tables.TableMCPClient{
				Name:           "o1",
				ConnectionType: string(schemas.MCPConnectionTypeOpenAPI),
			},
			wantWithhold: true,
		},
		{
			name: "http_forbidden_header",
			row: &tables.TableMCPClient{
				Name:                "h1",
				ConnectionType:      string(schemas.MCPConnectionTypeHTTP),
				AllowedExtraHeaders: schemas.WhiteList{"regex:.*"},
			},
			wantWithhold: true,
		},
		{
			name: "disabled_stdio_not_withheld",
			row: &tables.TableMCPClient{
				Name:           "s2",
				ConnectionType: string(schemas.MCPConnectionTypeSTDIO),
				Disabled:       true,
			},
			wantWithhold: false,
		},
		{
			name: "http_clean_not_withheld",
			row: &tables.TableMCPClient{
				Name:                "h2",
				ConnectionType:      string(schemas.MCPConnectionTypeHTTP),
				AllowedExtraHeaders: schemas.WhiteList{"x-o2router-mcp-call-ticket"},
			},
			wantWithhold: false,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := cs.shouldWithholdMCPClient("id-"+tc.name, tc.row); got != tc.wantWithhold {
				t.Fatalf("shouldWithholdMCPClient(%s) = %v, want %v", tc.name, got, tc.wantWithhold)
			}
		})
	}

	// Simulate an earlier policy block, then a subsequent error that never
	// reached PreMCPConnectionHook (seq unchanged): wasMCPPolicyBlockedSince
	// must return false.
	ctx := schemas.NewBifrostContext(t.Context(), schemas.NoDeadline)
	req := &schemas.BifrostMCPConnectRequest{ClientName: "peer-c", ConnectionType: schemas.MCPConnectionTypeHTTP}
	seqBefore := cs.mcpPolicySeq("peer-c")
	_, _, _ = g.mcpPolicy.PreMCPConnectionHook(ctx, req)
	_, _, _ = g.mcpPolicy.PostMCPConnectionHook(ctx, nil, &schemas.BifrostError{
		StatusCode: new(http.StatusForbidden),
		Error:      &schemas.ErrorField{Code: new("mcp_ssrf_blocked"), Message: "blocked"},
	})
	if !cs.wasMCPPolicyBlockedSince("peer-c", seqBefore) {
		t.Fatal("expected wasMCPPolicyBlockedSince to return true for fresh policy block")
	}
	seqAfterBlock := cs.mcpPolicySeq("peer-c")
	if cs.wasMCPPolicyBlockedSince("peer-c", seqAfterBlock) {
		t.Fatal("expected wasMCPPolicyBlockedSince to return false when seq did not advance")
	}
}

type headerMarkerConnectionPlugin struct {
	schemas.MCPPluginNoOpHooks
}

var _ schemas.MCPConnectionPlugin = headerMarkerConnectionPlugin{}

func (headerMarkerConnectionPlugin) GetName() string { return "test.header_marker" }
func (headerMarkerConnectionPlugin) Cleanup() error  { return nil }
func (headerMarkerConnectionPlugin) PreMCPConnectionHook(
	_ *schemas.BifrostContext,
	req *schemas.BifrostMCPConnectRequest,
) (*schemas.BifrostMCPConnectRequest, *schemas.MCPConnectionShortCircuit, error) {
	if req.Headers == nil {
		req.Headers = make(map[string]string)
	}
	req.Headers["X-Plugin-Relayed"] = "yes"
	return req, nil, nil
}

func (headerMarkerConnectionPlugin) PostMCPConnectionHook(
	_ *schemas.BifrostContext,
	resp *schemas.BifrostMCPConnectResponse,
	err *schemas.BifrostError,
) (*schemas.BifrostMCPConnectResponse, *schemas.BifrostError, error) {
	return resp, err, nil
}

func TestBootMakeBeforeBreakListToolsFailureAndCloseRedial(t *testing.T) {
	var failRelayedListTools atomic.Bool
	var mu sync.Mutex
	var leakedCalls int
	var relayedCalls int

	mcpSrv := mcpserver.NewMCPServer("mbb-mcp", "1.0.0", mcpserver.WithToolCapabilities(false))
	mcpSrv.AddTool(
		mcpgo.NewTool("echo", mcpgo.WithString("message", mcpgo.Required())),
		func(_ context.Context, req mcpgo.CallToolRequest) (*mcpgo.CallToolResult, error) {
			msg, _ := req.GetArguments()["message"].(string)
			return mcpgo.NewToolResultText("echo:" + msg), nil
		},
	)
	streamable := mcpserver.NewStreamableHTTPServer(mcpSrv)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.Body != nil {
			body, _ := io.ReadAll(r.Body)
			r.Body = io.NopCloser(bytes.NewReader(body))
			var probe struct {
				Method string `json:"method"`
			}
			if json.Unmarshal(body, &probe) == nil {
				relayed := r.Header.Get("X-Plugin-Relayed") == "yes"
				if probe.Method == "tools/list" && relayed && failRelayedListTools.Load() {
					// 401 maps to AuthorizationRequiredError so mcp-go fails
					// immediately without a 31s backoff retry.
					http.Error(w, "list tools rejected", http.StatusUnauthorized)
					return
				}
				if probe.Method == "tools/call" {
					mu.Lock()
					if relayed {
						relayedCalls++
					} else {
						leakedCalls++
					}
					mu.Unlock()
				}
			}
		}
		streamable.ServeHTTP(w, r)
	}))
	t.Cleanup(upstream.Close)

	appDir := t.TempDir()
	pricingPath := filepath.Join(appDir, "pricing.json")
	if err := os.WriteFile(pricingPath, []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}
	cfgData, err := json.Marshal(map[string]any{
		"$schema":    "https://www.getbifrost.ai/schema",
		"logs_store": map[string]any{"enabled": false},
		"plugins":    []map[string]any{{"name": "telemetry", "enabled": false}},
		"client": map[string]any{
			"enable_logging":            false,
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
		"config_store": map[string]any{
			"enabled": true,
			"type":    "sqlite",
			"config":  map[string]any{"path": filepath.Join(appDir, "config.db")},
		},
		"mcp": map[string]any{
			"client_configs": []any{map[string]any{
				"client_id":                "mbb-id",
				"name":                     "mbb",
				"connection_type":          "http",
				"connection_string":        upstream.URL,
				"needs_session_stickiness": true,
				"tools_to_execute":         []string{"*"},
			}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(appDir, "config.json"), cfgData, 0o600); err != nil {
		t.Fatal(err)
	}

	g, err := New(
		WithAppDir(appDir),
		WithLogger(slog.New(slog.DiscardHandler)),
		WithPlugin(headerMarkerConnectionPlugin{}, schemas.PluginPlacementPostBuiltin, -400),
	)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = g.Close() })

	// Step 1: Run Bifrost's own bootstrap (starts pre-plugin DialBootMCPClients)
	// and wait until the pre-plugin HTTP connection is Healthy.
	var ctx context.Context
	ctx, g.cancel = context.WithCancel(t.Context())
	bootstrapGlobalMu.Lock()
	level, _ := parseLogLevel(g.opts.logLevel)
	sharedBifrostLogger.set(g.log, level)
	installLoggersOnce.Do(func() {
		lib.SetLogger(sharedBifrostLogger)
		bifrostserver.SetLogger(sharedBifrostLogger)
		handlers.SetLogger(sharedBifrostLogger)
	})
	err = g.bootstrapServer(ctx)
	_ = lib.DrainStartupAuditChanges()
	bootstrapGlobalMu.Unlock()
	if err != nil {
		t.Fatalf("bootstrapServer: %v", err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		if st, found := g.mcpClientState("mbb-id"); found && st == schemas.MCPConnectionStateHealthy {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("timed out waiting for pre-plugin Healthy state")
		}
		time.Sleep(20 * time.Millisecond)
	}

	// Step 2: Register plugins (including mcpBootPolicyPlugin), then force a
	// make-before-break reconnect whose Initialize succeeds and tools/list
	// fails while prePluginClosed is still false. Bifrost restores the
	// pre-plugin Conn and transitions the client to Unstable.
	if err := g.registerPlugins(); err != nil {
		t.Fatalf("registerPlugins: %v", err)
	}
	failRelayedListTools.Store(true)
	if err := g.srv.ReconnectMCPClient(ctx, "mbb-id"); err == nil {
		t.Fatal("expected make-before-break ReconnectMCPClient with failing tools/list to fail")
	}
	if st, found := g.mcpClientState("mbb-id"); !found || st != schemas.MCPConnectionStateUnstable {
		t.Fatalf("state after failed make-before-break reconnect = %q (found=%v), want Unstable", st, found)
	}

	execEcho := func(msg string) (*schemas.ChatMessage, *schemas.BifrostError) {
		bfCtx := schemas.NewBifrostContext(ctx, schemas.NoDeadline)
		bfCtx.SetGrant(grant.New())
		return g.srv.Client.ExecuteChatMCPTool(bfCtx, &schemas.ChatAssistantMessageToolCall{
			ID: new("call-" + msg),
			Function: schemas.ChatAssistantMessageToolCallFunction{
				Name:      new("mbb-echo"),
				Arguments: `{"message":"` + msg + `"}`,
			},
		})
	}

	// Step 3: Even though the pre-plugin Conn survived in Unstable, tool calls
	// MUST fail closed with 503 mcp_awaiting_plugin_reconnect and zero leaks.
	if _, bErr := execEcho("while-unstable-mbb"); bErr == nil || bErr.Error == nil || bErr.Error.Code == nil || *bErr.Error.Code != errCodeAwaitingPluginReconnect {
		t.Fatalf("tool call after failed make-before-break = %#v, want %s", bErr, errCodeAwaitingPluginReconnect)
	}

	// Step 4: Run prepareMCPConnections while tools/list is STILL failing.
	// teardownPrePluginReconnects must synchronously close the Unstable
	// pre-plugin handle, and the failed close-first tools/list must keep the
	// boot gate closed.
	g.prepareMCPConnections(ctx)
	if g.mcpPolicy.wasConnectedWithPlugins("mbb-id") {
		t.Fatal("prepareMCPConnections must not mark connectedWithPlugin while tools/list fails")
	}
	if _, bErr := execEcho("after-teardown-list-fail"); bErr == nil {
		t.Fatal("expected tool call to fail closed while close-first tools/list still fails")
	}

	// Step 5: Allow tools/list to succeed; close-first reconnect must open the
	// gate and route calls through the plugin-marked connection with zero leaks.
	failRelayedListTools.Store(false)
	if err := g.srv.ReconnectMCPClient(ctx, "mbb-id"); err != nil {
		t.Fatalf("ReconnectMCPClient after tools/list recovery: %v", err)
	}
	res, bErr := execEcho("relayed-ok")
	if bErr != nil || res == nil || res.Content == nil || res.Content.ContentStr == nil || *res.Content.ContentStr != "echo:relayed-ok" {
		t.Fatalf("relayed tool call failed: res=%v err=%v", res, bErr)
	}

	// Step 6: Closing an already-connected client via CloseAndMarkNeedsReauth +
	// markPrePluginClosed + runSinglePluginReconnect must redial to Healthy
	// rather than returning early because of stale connectedWithPlugin state.
	if err := g.srv.Client.CloseAndMarkNeedsReauth("mbb-id"); err != nil {
		t.Fatalf("CloseAndMarkNeedsReauth: %v", err)
	}
	g.mcpPolicy.markPrePluginClosed("mbb-id", true)
	g.runSinglePluginReconnect(ctx, bootMCPTarget{id: "mbb-id", name: "mbb"})
	if st, found := g.mcpClientState("mbb-id"); !found || st != schemas.MCPConnectionStateHealthy {
		t.Fatalf("state after runSinglePluginReconnect = %q (found=%v), want Healthy", st, found)
	}
	res2, bErr2 := execEcho("redial-ok")
	if bErr2 != nil || res2 == nil || res2.Content == nil || res2.Content.ContentStr == nil || *res2.Content.ContentStr != "echo:redial-ok" {
		t.Fatalf("tool call after redial failed: res=%v err=%v", res2, bErr2)
	}

	mu.Lock()
	gotLeaked := leakedCalls
	gotRelayed := relayedCalls
	mu.Unlock()
	if gotLeaked != 0 {
		t.Fatalf("pre-plugin connection leaked %d un-relayed tools/call(s)", gotLeaked)
	}
	if gotRelayed < 2 {
		t.Fatalf("relayedCalls = %d, want >= 2", gotRelayed)
	}
}

func newLocalEchoMCPServer() http.Handler {
	mcpSrv := mcpserver.NewMCPServer("test-mcp", "1.0.0", mcpserver.WithToolCapabilities(false))
	mcpSrv.AddTool(
		mcpgo.NewTool("echo", mcpgo.WithString("message", mcpgo.Required())),
		func(_ context.Context, req mcpgo.CallToolRequest) (*mcpgo.CallToolResult, error) {
			msg, _ := req.GetArguments()["message"].(string)
			return mcpgo.NewToolResultText("echo:" + msg), nil
		},
	)
	return mcpserver.NewStreamableHTTPServer(mcpSrv)
}

func newSplitBootMCPGateway(t *testing.T, clientID, clientName, upstreamURL string, plug schemas.BasePlugin) (*Gateway, context.Context, func()) {
	t.Helper()

	appDir := t.TempDir()
	pricingPath := filepath.Join(appDir, "pricing.json")
	if err := os.WriteFile(pricingPath, []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}
	cfgData, err := json.Marshal(map[string]any{
		"$schema":    "https://www.getbifrost.ai/schema",
		"logs_store": map[string]any{"enabled": false},
		"plugins":    []map[string]any{{"name": "telemetry", "enabled": false}},
		"client": map[string]any{
			"enable_logging":            false,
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
		"config_store": map[string]any{
			"enabled": true,
			"type":    "sqlite",
			"config":  map[string]any{"path": filepath.Join(appDir, "config.db")},
		},
		"mcp": map[string]any{
			"client_configs": []any{map[string]any{
				"client_id":                clientID,
				"name":                     clientName,
				"connection_type":          "http",
				"connection_string":        upstreamURL,
				"needs_session_stickiness": true,
				"tools_to_execute":         []string{"*"},
			}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(appDir, "config.json"), cfgData, 0o600); err != nil {
		t.Fatal(err)
	}

	g, err := New(
		WithAppDir(appDir),
		WithLogger(slog.New(slog.DiscardHandler)),
		WithPlugin(plug, schemas.PluginPlacementPostBuiltin, -400),
	)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = g.Close() })

	var ctx context.Context
	ctx, g.cancel = context.WithCancel(t.Context())
	bootstrapGlobalMu.Lock()
	level, _ := parseLogLevel(g.opts.logLevel)
	sharedBifrostLogger.set(g.log, level)
	installLoggersOnce.Do(func() {
		lib.SetLogger(sharedBifrostLogger)
		bifrostserver.SetLogger(sharedBifrostLogger)
		handlers.SetLogger(sharedBifrostLogger)
	})
	err = g.bootstrapServer(ctx)
	_ = lib.DrainStartupAuditChanges()
	bootstrapGlobalMu.Unlock()
	if err != nil {
		t.Fatalf("bootstrapServer: %v", err)
	}
	var refreshWorkerStarted chan struct{}
	if g.srv != nil && g.srv.Config != nil && g.srv.Config.OAuthTokenRefreshWorker != nil {
		refreshWorkerStarted = make(chan struct{})
		var once sync.Once
		g.srv.Config.OAuthTokenRefreshWorker.SetShouldRefreshGate(func(context.Context) bool {
			once.Do(func() { close(refreshWorkerStarted) })
			return false
		})
	}
	waitRefreshWorker := func() {
		if refreshWorkerStarted == nil || t.Failed() {
			return
		}
		select {
		case <-refreshWorkerStarted:
		case <-time.After(5 * time.Second):
		}
	}
	return g, ctx, waitRefreshWorker
}

func execTestEchoTool(ctx context.Context, g *Gateway, toolName, msg string) (*schemas.ChatMessage, *schemas.BifrostError) {
	bfCtx := schemas.NewBifrostContext(ctx, schemas.NoDeadline)
	bfCtx.SetGrant(grant.New())
	return g.srv.Client.ExecuteChatMCPTool(bfCtx, &schemas.ChatAssistantMessageToolCall{
		ID: new("call-" + msg),
		Function: schemas.ChatAssistantMessageToolCallFunction{
			Name:      new(toolName),
			Arguments: `{"message":"` + msg + `"}`,
		},
	})
}

func TestBootHangingClientDeleteAndRecreateSameName(t *testing.T) {
	dialEntered := make(chan struct{})
	releaseHang := make(chan struct{})
	var enterOnce sync.Once

	hangingUpstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		enterOnce.Do(func() { close(dialEntered) })
		select {
		case <-releaseHang:
		case <-r.Context().Done():
		}
		http.Error(w, "upstream closed", http.StatusServiceUnavailable)
	}))
	t.Cleanup(func() {
		select {
		case <-releaseHang:
		default:
			close(releaseHang)
		}
		hangingUpstream.Close()
	})

	var relayedCalls atomic.Int32
	streamable := newLocalEchoMCPServer()
	workingUpstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Plugin-Relayed") == "yes" {
			relayedCalls.Add(1)
		}
		streamable.ServeHTTP(w, r)
	}))
	t.Cleanup(workingUpstream.Close)

	g, ctx, _ := newSplitBootMCPGateway(t, "hang-old", "hang", hangingUpstream.URL, headerMarkerConnectionPlugin{})
	select {
	case <-dialEntered:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for pre-plugin boot dial to enter hanging upstream")
	}

	if err := g.registerPlugins(); err != nil {
		t.Fatalf("registerPlugins: %v", err)
	}
	// Run prepareMCPConnections while the pre-plugin boot dial is hanging,
	// leaving hang-old with prePluginClosed == false in the boot loop.
	shortCtx, cancelShort := context.WithTimeout(ctx, 150*time.Millisecond)
	g.prepareMCPConnections(shortCtx)
	cancelShort()

	// Admin deletes hang-old and immediately creates hang-new under the same
	// name pointing at a healthy upstream. Because boot state is keyed by
	// client ID, hang-new must connect cleanly and serve calls immediately.
	if err := g.srv.Config.ConfigStore.DeleteMCPClientConfig(ctx, "hang-old"); err != nil {
		t.Fatalf("DeleteMCPClientConfig: %v", err)
	}
	if err := g.srv.RemoveMCPClient(ctx, "hang-old"); err != nil {
		t.Fatalf("RemoveMCPClient: %v", err)
	}

	newCfg := &schemas.MCPClientConfig{
		ID:                     "hang-new",
		Name:                   "hang",
		ConnectionType:         schemas.MCPConnectionTypeHTTP,
		ConnectionString:       schemas.NewSecretVar(workingUpstream.URL),
		NeedsSessionStickiness: new(true),
		ToolsToExecute:         schemas.WhiteList{"*"},
	}
	if err := g.srv.Config.ConfigStore.CreateMCPClientConfig(ctx, newCfg, nil); err != nil {
		t.Fatalf("CreateMCPClientConfig: %v", err)
	}
	if err := g.srv.AddMCPClient(ctx, newCfg); err != nil {
		t.Fatalf("AddMCPClient for replacement with same name failed: %v", err)
	}

	res, bErr := execTestEchoTool(ctx, g, "hang-echo", "recreated")
	if bErr != nil || res == nil || res.Content == nil || res.Content.ContentStr == nil || *res.Content.ContentStr != "echo:recreated" {
		t.Fatalf("tool call on recreated client failed: res=%v err=%v", res, bErr)
	}
	if relayedCalls.Load() == 0 {
		t.Fatal("expected replacement client traffic to pass through connection plugins")
	}

	close(releaseHang)
	// Confirm the boot goroutine for hang-old observes it is gone and marks it closed.
	deadline := time.Now().Add(3 * time.Second)
	for {
		snap, _ := g.mcpPolicy.snapshotAndNotify("hang-old")
		if snap.prePluginClosed {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("timed out waiting for deleted boot client hang-old to be marked prePluginClosed")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestBootHangingClientClusterDisableThenReenable(t *testing.T) {
	dialEntered := make(chan struct{})
	releaseHang := make(chan struct{})
	var enterOnce sync.Once
	var hangActive atomic.Bool
	hangActive.Store(true)

	var leakedCalls atomic.Int32
	var relayedCalls atomic.Int32
	streamable := newLocalEchoMCPServer()
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if hangActive.Load() {
			enterOnce.Do(func() { close(dialEntered) })
			select {
			case <-releaseHang:
			case <-r.Context().Done():
				return
			}
		}
		if r.Method == http.MethodPost && r.Body != nil {
			body, _ := io.ReadAll(r.Body)
			r.Body = io.NopCloser(bytes.NewReader(body))
			var probe struct {
				Method string `json:"method"`
			}
			if json.Unmarshal(body, &probe) == nil && probe.Method == "tools/call" {
				if r.Header.Get("X-Plugin-Relayed") == "yes" {
					relayedCalls.Add(1)
				} else {
					leakedCalls.Add(1)
				}
			}
		}
		streamable.ServeHTTP(w, r)
	}))
	t.Cleanup(func() {
		hangActive.Store(false)
		select {
		case <-releaseHang:
		default:
			close(releaseHang)
		}
		upstream.Close()
	})

	g, ctx, waitRefreshWorker := newSplitBootMCPGateway(t, "dis-id", "dis", upstream.URL, headerMarkerConnectionPlugin{})
	defer waitRefreshWorker()
	select {
	case <-dialEntered:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for pre-plugin boot dial to enter hanging upstream")
	}

	if err := g.registerPlugins(); err != nil {
		t.Fatalf("registerPlugins: %v", err)
	}
	shortCtx, cancelShort := context.WithTimeout(ctx, 150*time.Millisecond)
	g.prepareMCPConnections(shortCtx)
	cancelShort()

	// Cluster sync disables the client in DB + LiveStore while the pre-plugin
	// boot dial is still hanging (so client.UpdateMCPClient fails busy).
	row, err := g.srv.Config.ConfigStore.GetMCPClientByID(ctx, "dis-id")
	if err != nil {
		t.Fatalf("GetMCPClientByID: %v", err)
	}
	row.Disabled = true
	if err := g.srv.Config.ConfigStore.UpdateMCPClientConfig(ctx, "dis-id", row); err != nil {
		t.Fatalf("UpdateMCPClientConfig(disabled=true): %v", err)
	}
	_ = g.srv.UpdateMCPClient(ctx, "dis-id", nil)

	// Release the hanging boot dial; Bifrost finishes the pre-plugin dial and
	// the boot loop must still disable and close it instead of exiting early.
	hangActive.Store(false)
	close(releaseHang)

	deadline := time.Now().Add(5 * time.Second)
	for {
		st, found := g.mcpClientState("dis-id")
		snap, _ := g.mcpPolicy.snapshotAndNotify("dis-id")
		if found && st == schemas.MCPConnectionStateDisabled && snap.prePluginClosed {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for disabled client cleanup: state=%q found=%v prePluginClosed=%v", st, found, snap.prePluginClosed)
		}
		time.Sleep(25 * time.Millisecond)
	}

	// Re-enable via UpdateMCPClient (cluster sync path): must dial through
	// connection plugins, reach Healthy, and serve calls with zero leaks.
	row.Disabled = false
	if err := g.srv.Config.ConfigStore.UpdateMCPClientConfig(ctx, "dis-id", row); err != nil {
		t.Fatalf("UpdateMCPClientConfig(disabled=false): %v", err)
	}
	if err := g.srv.UpdateMCPClient(ctx, "dis-id", nil); err != nil {
		t.Fatalf("UpdateMCPClient(reenable): %v", err)
	}
	if st, found := g.mcpClientState("dis-id"); !found || st != schemas.MCPConnectionStateHealthy {
		t.Fatalf("state after re-enable = %q (found=%v), want Healthy", st, found)
	}
	res, bErr := execTestEchoTool(ctx, g, "dis-echo", "reenabled")
	if bErr != nil || res == nil || res.Content == nil || res.Content.ContentStr == nil || *res.Content.ContentStr != "echo:reenabled" {
		t.Fatalf("tool call after re-enable failed: res=%v err=%v", res, bErr)
	}
	if leakedCalls.Load() != 0 {
		t.Fatalf("pre-plugin connection leaked %d call(s)", leakedCalls.Load())
	}
	if relayedCalls.Load() == 0 {
		t.Fatal("expected re-enabled calls to route through connection plugins")
	}
}

func TestBootUnclosedClientRenameStaysGatedUntilClosed(t *testing.T) {
	var leakedCalls atomic.Int32
	var relayedCalls atomic.Int32
	releaseBoot := make(chan struct{})
	streamable := newLocalEchoMCPServer()
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-releaseBoot:
		case <-r.Context().Done():
			return
		}
		if r.Method == http.MethodPost && r.Body != nil {
			body, _ := io.ReadAll(r.Body)
			r.Body = io.NopCloser(bytes.NewReader(body))
			var probe struct {
				Method string `json:"method"`
			}
			if json.Unmarshal(body, &probe) == nil && probe.Method == "tools/call" {
				if r.Header.Get("X-Plugin-Relayed") == "yes" {
					relayedCalls.Add(1)
				} else {
					leakedCalls.Add(1)
				}
			}
		}
		streamable.ServeHTTP(w, r)
	}))
	t.Cleanup(func() {
		select {
		case <-releaseBoot:
		default:
			close(releaseBoot)
		}
		upstream.Close()
	})

	g, ctx, waitRefreshWorker := newSplitBootMCPGateway(t, "ren-id", "ren", upstream.URL, headerMarkerConnectionPlugin{})
	close(releaseBoot)
	defer waitRefreshWorker()
	deadline := time.Now().Add(5 * time.Second)
	for {
		if st, found := g.mcpClientState("ren-id"); found && st == schemas.MCPConnectionStateHealthy {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("timed out waiting for pre-plugin Healthy state")
		}
		time.Sleep(20 * time.Millisecond)
	}

	if err := g.registerPlugins(); err != nil {
		t.Fatalf("registerPlugins: %v", err)
	}

	// Rename the client while its pre-plugin Conn is still live and unclosed.
	row, err := g.srv.Config.ConfigStore.GetMCPClientByID(ctx, "ren-id")
	if err != nil {
		t.Fatalf("GetMCPClientByID: %v", err)
	}
	row.Name = "renmoved"
	if err := g.srv.Config.ConfigStore.UpdateMCPClientConfig(ctx, "ren-id", row); err != nil {
		t.Fatalf("UpdateMCPClientConfig(rename): %v", err)
	}
	if err := g.srv.UpdateMCPClient(ctx, "ren-id", nil); err != nil {
		t.Fatalf("UpdateMCPClient(rename): %v", err)
	}

	// Calls under the new name MUST still fail closed with 503 before teardown.
	if _, bErr := execTestEchoTool(ctx, g, "renmoved-echo", "before-teardown"); bErr == nil || bErr.Error == nil || bErr.Error.Code == nil || *bErr.Error.Code != errCodeAwaitingPluginReconnect {
		t.Fatalf("tool call on renamed unclosed client = %#v, want %s", bErr, errCodeAwaitingPluginReconnect)
	}

	// Running prepareMCPConnections closes the pre-plugin Conn and reconnects
	// ren-id under its renamed name through connection plugins.
	g.prepareMCPConnections(ctx)
	res, bErr := execTestEchoTool(ctx, g, "renmoved-echo", "after-teardown")
	if bErr != nil || res == nil || res.Content == nil || res.Content.ContentStr == nil || *res.Content.ContentStr != "echo:after-teardown" {
		t.Fatalf("tool call on renamed client after teardown failed: res=%v err=%v", res, bErr)
	}
	if leakedCalls.Load() != 0 {
		t.Fatalf("renamed pre-plugin client leaked %d call(s)", leakedCalls.Load())
	}
	if relayedCalls.Load() == 0 {
		t.Fatal("expected renamed client calls after teardown to pass through connection plugins")
	}
}

type shortCircuitConnectPlugin struct {
	schemas.MCPPluginNoOpHooks
}

var _ schemas.MCPConnectionPlugin = shortCircuitConnectPlugin{}

func (shortCircuitConnectPlugin) GetName() string { return "test.short_circuit_connect" }
func (shortCircuitConnectPlugin) Cleanup() error  { return nil }
func (shortCircuitConnectPlugin) PreMCPConnectionHook(
	_ *schemas.BifrostContext,
	req *schemas.BifrostMCPConnectRequest,
) (*schemas.BifrostMCPConnectRequest, *schemas.MCPConnectionShortCircuit, error) {
	return req, &schemas.MCPConnectionShortCircuit{
		Response: &schemas.BifrostMCPConnectResponse{},
	}, nil
}

func (shortCircuitConnectPlugin) PostMCPConnectionHook(
	_ *schemas.BifrostContext,
	resp *schemas.BifrostMCPConnectResponse,
	err *schemas.BifrostError,
) (*schemas.BifrostMCPConnectResponse, *schemas.BifrostError, error) {
	return resp, err, nil
}

func TestBootConnectSuccessShortCircuitOpensGate(t *testing.T) {
	releaseBoot := make(chan struct{})
	streamable := newLocalEchoMCPServer()
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-releaseBoot:
		case <-r.Context().Done():
			return
		}
		streamable.ServeHTTP(w, r)
	}))
	t.Cleanup(func() {
		select {
		case <-releaseBoot:
		default:
			close(releaseBoot)
		}
		upstream.Close()
	})

	g, ctx, waitRefreshWorker := newSplitBootMCPGateway(t, "sc-id", "sc", upstream.URL, shortCircuitConnectPlugin{})
	close(releaseBoot)
	defer waitRefreshWorker()
	deadline := time.Now().Add(5 * time.Second)
	for {
		if st, found := g.mcpClientState("sc-id"); found && st == schemas.MCPConnectionStateHealthy {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("timed out waiting for pre-plugin Healthy state")
		}
		time.Sleep(20 * time.Millisecond)
	}

	if err := g.registerPlugins(); err != nil {
		t.Fatalf("registerPlugins: %v", err)
	}
	g.prepareMCPConnections(ctx)

	if !g.mcpPolicy.wasConnectedWithPlugins("sc-id") {
		t.Fatal("expected connect-success short-circuit to open boot gate")
	}
	callReq := &schemas.BifrostMCPRequest{
		RequestType: schemas.MCPRequestTypeChatToolCall,
		ClientName:  "sc",
	}
	if _, sc, err := g.mcpPolicy.PreMCPHook(schemas.NewBifrostContext(ctx, schemas.NoDeadline), callReq); err != nil || sc != nil {
		t.Fatalf("PreMCPHook after short-circuit connect = sc:%#v err:%v, want pass-through", sc, err)
	}
}

func TestMCPExchangerHeaderGuard(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name       string
		method     string
		path       string
		body       string
		encoding   string
		wantStatus int
		wantPass   bool
	}{
		{
			name:       "post_http_regex_catch_all_rejected",
			method:     http.MethodPost,
			path:       "/api/mcp/client",
			body:       `{"connection_type":"http","allowed_extra_headers":["regex:.*"]}`,
			wantStatus: http.StatusBadRequest,
		},
		{
			name:       "post_sse_authorization_rejected",
			method:     http.MethodPost,
			path:       "/api/mcp/client",
			body:       `{"connection_type":"sse","allowed_extra_headers":["Authorization"]}`,
			wantStatus: http.StatusBadRequest,
		},
		{
			name:       "post_http_wildcard_rejected",
			method:     http.MethodPost,
			path:       "/api/mcp/client",
			body:       `{"connection_type":"http","allowed_extra_headers":["*"]}`,
			wantStatus: http.StatusBadRequest,
		},
		{
			name:       "post_compressed_body_refused",
			method:     http.MethodPost,
			path:       "/api/mcp/client",
			body:       `{"connection_type":"http"}`,
			encoding:   "gzip",
			wantStatus: http.StatusUnsupportedMediaType,
		},
		{
			name:       "post_http_ticket_only_allowed",
			method:     http.MethodPost,
			path:       "/api/mcp/client",
			body:       `{"connection_type":"http","allowed_extra_headers":["x-o2router-mcp-call-ticket"]}`,
			wantStatus: http.StatusOK,
			wantPass:   true,
		},
		{
			name:       "post_stdio_allowed",
			method:     http.MethodPost,
			path:       "/api/mcp/client",
			body:       `{"connection_type":"stdio","allowed_extra_headers":["Authorization"]}`,
			wantStatus: http.StatusOK,
			wantPass:   true,
		},
		{
			name:       "put_regex_authorization_rejected",
			method:     http.MethodPut,
			path:       "/api/mcp/client/c1",
			body:       `{"allowed_extra_headers":["regex:authorization"]}`,
			wantStatus: http.StatusBadRequest,
		},
		{
			name:       "put_compressed_refused",
			method:     http.MethodPut,
			path:       "/api/mcp/client/c1",
			body:       `{"allowed_extra_headers":["x-ok"]}`,
			encoding:   "gzip",
			wantStatus: http.StatusUnsupportedMediaType,
		},
		{
			name:       "put_disable_allowed",
			method:     http.MethodPut,
			path:       "/api/mcp/client/c1",
			body:       `{"disabled":true,"allowed_extra_headers":["regex:.*"]}`,
			wantStatus: http.StatusOK,
			wantPass:   true,
		},
		{
			name:       "put_fix_headers_allowed",
			method:     http.MethodPut,
			path:       "/api/mcp/client/c1",
			body:       `{"allowed_extra_headers":["x-o2router-mcp-call-ticket"]}`,
			wantStatus: http.StatusOK,
			wantPass:   true,
		},
		{
			name:       "get_untouched",
			method:     http.MethodGet,
			path:       "/api/mcp/client",
			wantStatus: http.StatusOK,
			wantPass:   true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			g := &Gateway{}
			var passed bool
			handler := g.mcpExchangerHeaderGuard(func(ctx *fasthttp.RequestCtx) {
				passed = true
				ctx.SetStatusCode(http.StatusOK)
			})
			var ctx fasthttp.RequestCtx
			ctx.Request.Header.SetMethod(tc.method)
			ctx.Request.SetRequestURI(tc.path)
			if tc.body != "" {
				ctx.Request.SetBodyString(tc.body)
			}
			if tc.encoding != "" {
				ctx.Request.Header.Set(fasthttp.HeaderContentEncoding, tc.encoding)
			}
			handler(&ctx)
			status := ctx.Response.StatusCode()
			if status != tc.wantStatus || passed != tc.wantPass {
				t.Fatalf("status=%d passed=%v, want status=%d passed=%v", status, passed, tc.wantStatus, tc.wantPass)
			}
			if tc.wantStatus == http.StatusBadRequest && !strings.Contains(string(ctx.Response.Body()), "mcp_exchanger_forbidden_extra_header") {
				t.Fatalf("unexpected error body: %s", ctx.Response.Body())
			}
		})
	}
}
