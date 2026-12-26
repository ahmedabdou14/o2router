package mcpguard_test

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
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

	"github.com/maximhq/bifrost/core/schemas"

	"github.com/ahmedabdou14/o2router/internal/clientcert"
	"github.com/ahmedabdou14/o2router/plugins/mcpguard"
)

func testAllowLoopbackConfig() mcpguard.Config {
	return mcpguard.Config{
		Enabled:      true,
		AllowHTTP:    true,
		AllowedCIDRs: []string{"127.0.0.0/8"},
	}
}

func testThumbprint(label string) string {
	sum := sha256.Sum256([]byte(label))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func makeToolCallCtx(t *testing.T, tenant, thumb string) (*schemas.BifrostContext, context.CancelFunc) {
	t.Helper()
	base, cancel := context.WithCancel(t.Context())
	ctx := schemas.NewBifrostContext(base, schemas.NoDeadline)
	ctx.SetValue(schemas.BifrostContextKeyGovernanceVirtualKeyID, "vk-"+tenant) //nolint:staticcheck // test identity propagation
	ctx.SetValue(schemas.BifrostContextKeyGovernanceTeamID, "team-"+tenant)     //nolint:staticcheck // test identity propagation
	ctx.SetValue(schemas.BifrostContextKeyUserID, "user-"+tenant)               //nolint:staticcheck // test identity propagation
	ctx.SetValue(clientcert.Key, thumb)
	ctx.SetValue(schemas.BifrostContextKeyMCPExtraHeaders, map[string][]string{
		"Authorization": {"Bearer caller-secret-" + tenant},
		"Cookie":        {"sid=" + tenant},
		"X-Trace-ID":    {"trace-" + tenant},
	})
	return ctx, cancel
}

func toolCallRequest(client, tool string) *schemas.BifrostMCPRequest {
	return &schemas.BifrostMCPRequest{
		RequestType: schemas.MCPRequestTypeChatToolCall,
		ClientName:  client,
		ChatAssistantMessageToolCall: &schemas.ChatAssistantMessageToolCall{
			Function: schemas.ChatAssistantMessageToolCallFunction{
				Name: new(client + "-" + tool),
			},
		},
	}
}

func TestPerCallTokenExchangeLifecycleAndIsolation(t *testing.T) {
	t.Parallel()

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{
			"auth":   r.Header.Get("Authorization"),
			"cookie": r.Header.Get("Cookie"),
			"custom": r.Header.Get("X-Tenant-Scope"),
			"query":  r.URL.RawQuery,
		})
	}))
	defer upstream.Close()

	var cleanups atomic.Int32
	var mu sync.Mutex
	seenReqs := make(map[string]mcpguard.CallAuthRequest)

	ex := mcpguard.TokenExchangerFunc(func(_ context.Context, req mcpguard.CallAuthRequest) (mcpguard.CallCredentials, error) {
		mu.Lock()
		seenReqs[req.Caller.TeamID] = req
		mu.Unlock()
		return mcpguard.CallCredentials{
			Headers: map[string]string{
				"Authorization":  "Bearer scoped-" + req.Caller.TeamID,
				"X-Tenant-Scope": req.Caller.TeamID,
			},
			Cleanup: func() { cleanups.Add(1) },
		}, nil
	})

	var logBuf bytes.Buffer
	log := slog.New(slog.NewJSONHandler(&logBuf, nil))
	p, err := mcpguard.New(testAllowLoopbackConfig(), log, mcpguard.WithTokenExchanger(ex))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = p.Cleanup() }()

	// Run two tenants concurrently to prove isolated /c/<token> routes and no credential bleed.
	var wg sync.WaitGroup
	var relayURLs [2]string
	for idx, tenant := range []string{"alpha", "beta"} {
		wg.Go(func() {
			ctx, cancel := makeToolCallCtx(t, tenant, testThumbprint("cert-"+tenant))
			defer cancel()

			req := toolCallRequest("crm", "read_account")
			if _, sc, err := p.PreMCPHook(ctx, req); err != nil || sc != nil {
				t.Errorf("%s PreMCPHook failed: sc=%v err=%v", tenant, sc, err)
				return
			}
			// Caller auth headers must be stripped from context extras; non-auth headers kept.
			extras, _ := ctx.Value(schemas.BifrostContextKeyMCPExtraHeaders).(map[string][]string)
			if len(extras["Authorization"]) != 0 || len(extras["Cookie"]) != 0 || len(extras["X-Trace-ID"]) != 1 {
				t.Errorf("%s unexpected extras after PreMCPHook: %v", tenant, extras)
				return
			}

			rawTarget := upstream.URL + "/mcp?api_key=leak-me#frag"
			connReq := &schemas.BifrostMCPConnectRequest{
				ClientName:       "crm",
				ConnectionType:   schemas.MCPConnectionTypeHTTP,
				ConnectionString: &rawTarget,
			}
			outConn, sc, err := p.PreMCPConnectionHook(ctx, connReq)
			if err != nil || sc != nil {
				t.Errorf("%s PreMCPConnectionHook failed: sc=%v err=%v", tenant, sc, err)
				return
			}
			if !strings.Contains(*outConn.ConnectionString, "/c/") {
				t.Errorf("%s expected /c/ call route, got %q", tenant, *outConn.ConnectionString)
				return
			}
			relayURLs[idx] = *outConn.ConnectionString

			httpReq, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, *outConn.ConnectionString, strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/call"}`))
			httpReq.Header.Set("Authorization", "Bearer spoofed-wire")
			httpReq.Header.Set("Cookie", "spoof=1")
			resp, err := http.DefaultClient.Do(httpReq)
			if err != nil {
				t.Errorf("%s relay POST: %v", tenant, err)
				return
			}
			defer func() { _ = resp.Body.Close() }()
			if resp.StatusCode != http.StatusOK {
				t.Errorf("%s status = %d, want 200", tenant, resp.StatusCode)
				return
			}
			var got map[string]string
			if err := json.NewDecoder(resp.Body).Decode(&got); err != nil {
				t.Errorf("%s decode: %v", tenant, err)
				return
			}
			wantAuth := "Bearer scoped-team-" + tenant
			if got["auth"] != wantAuth || got["cookie"] != "" || got["custom"] != "team-"+tenant {
				t.Errorf("%s got headers %v, want auth=%q", tenant, got, wantAuth)
			}

			if _, bErr, err := p.PostMCPHook(ctx, &schemas.BifrostMCPResponse{}, nil); err != nil || bErr != nil {
				t.Errorf("%s PostMCPHook: bErr=%v err=%v", tenant, bErr, err)
			}
		})
	}
	wg.Wait()

	// Both routes must be revoked and cleaned up exactly once after PostMCPHook.
	if got := cleanups.Load(); got != 2 {
		t.Fatalf("cleanups = %d, want 2", got)
	}
	for _, u := range relayURLs {
		resp, err := http.Post(u, "application/json", strings.NewReader(`{}`))
		if err != nil {
			t.Fatalf("post revoked route: %v", err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("revoked /c/ route status = %d, want 403", resp.StatusCode)
		}
	}

	// Verify sanitized TargetURL and caller identity passed to exchanger.
	for _, tenant := range []string{"alpha", "beta"} {
		gotReq := seenReqs["team-"+tenant]
		if gotReq.TargetURL != upstream.URL+"/mcp" {
			t.Fatalf("%s TargetURL = %q, want query/fragment stripped", tenant, gotReq.TargetURL)
		}
		if gotReq.ToolName != "read_account" || gotReq.Caller.ClientCertThumbprint != testThumbprint("cert-"+tenant) {
			t.Fatalf("%s unexpected CallAuthRequest: %+v", tenant, gotReq)
		}
	}

	// Logs and status must never contain secrets.
	for _, secret := range []string{"scoped-team-alpha", "scoped-team-beta", "caller-secret", "leak-me", testThumbprint("cert-alpha")} {
		if strings.Contains(logBuf.String(), secret) {
			t.Fatalf("log leaked secret %q: %s", secret, logBuf.String())
		}
	}
	st := p.Status()
	if st["token_exchange_enabled"] != true || st["token_exchanges_total"] != int64(2) || st["tools_allowed"] != int64(2) {
		t.Fatalf("unexpected status: %v", st)
	}
}

func TestPerCallExchangeFailClosedAndEdgeCases(t *testing.T) {
	t.Parallel()

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(upstream.Close)

	tests := []struct {
		name     string
		ex       mcpguard.TokenExchanger
		connType schemas.MCPConnectionType
		connName string
		wantCode string
	}{
		{
			name: "exchanger returns error",
			ex: mcpguard.TokenExchangerFunc(func(context.Context, mcpguard.CallAuthRequest) (mcpguard.CallCredentials, error) {
				return mcpguard.CallCredentials{}, errors.New("sts down secret-err")
			}),
			connType: schemas.MCPConnectionTypeHTTP,
			connName: "crm",
			wantCode: "mcp_token_exchange_failed",
		},
		{
			name: "empty headers fail closed",
			ex: mcpguard.TokenExchangerFunc(func(context.Context, mcpguard.CallAuthRequest) (mcpguard.CallCredentials, error) {
				return mcpguard.CallCredentials{Headers: map[string]string{}}, nil
			}),
			connType: schemas.MCPConnectionTypeHTTP,
			connName: "crm",
			wantCode: "mcp_token_exchange_failed",
		},
		{
			name: "forbidden hop-by-hop header rejected",
			ex: mcpguard.TokenExchangerFunc(func(context.Context, mcpguard.CallAuthRequest) (mcpguard.CallCredentials, error) {
				return mcpguard.CallCredentials{Headers: map[string]string{"Host": "evil.example"}}, nil
			}),
			connType: schemas.MCPConnectionTypeHTTP,
			connName: "crm",
			wantCode: "mcp_token_exchange_failed",
		},
		{
			name: "client mismatch rejected",
			ex: mcpguard.TokenExchangerFunc(func(context.Context, mcpguard.CallAuthRequest) (mcpguard.CallCredentials, error) {
				return mcpguard.CallCredentials{Headers: map[string]string{"Authorization": "Bearer ok"}}, nil
			}),
			connType: schemas.MCPConnectionTypeHTTP,
			connName: "other-client",
			wantCode: "mcp_token_exchange_failed",
		},
		{
			name: "sse transport blocked when exchanger enabled",
			ex: mcpguard.TokenExchangerFunc(func(context.Context, mcpguard.CallAuthRequest) (mcpguard.CallCredentials, error) {
				return mcpguard.CallCredentials{Headers: map[string]string{"Authorization": "Bearer ok"}}, nil
			}),
			connType: schemas.MCPConnectionTypeSSE,
			connName: "crm",
			wantCode: "mcp_connection_blocked",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			p, err := mcpguard.New(testAllowLoopbackConfig(), slog.New(slog.DiscardHandler), mcpguard.WithTokenExchanger(tc.ex))
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			defer func() { _ = p.Cleanup() }()

			ctx, cancel := makeToolCallCtx(t, "t1", "thumb")
			defer cancel()

			if _, sc, err := p.PreMCPHook(ctx, toolCallRequest("crm", "read")); err != nil || sc != nil {
				t.Fatalf("PreMCPHook: sc=%v err=%v", sc, err)
			}
			target := upstream.URL
			_, sc, err := p.PreMCPConnectionHook(ctx, &schemas.BifrostMCPConnectRequest{
				ClientName:       tc.connName,
				ConnectionType:   tc.connType,
				ConnectionString: &target,
			})
			if err != nil || sc == nil || sc.Error == nil || sc.Error.Error == nil || *sc.Error.Error.Code != tc.wantCode {
				t.Fatalf("PreMCPConnectionHook sc=%+v err=%v, want code %q", sc, err, tc.wantCode)
			}
			if tc.wantCode == "mcp_token_exchange_failed" {
				_, postErr, err := p.PostMCPHook(ctx, nil, sc.Error)
				if err != nil || postErr == nil || *postErr.StatusCode != http.StatusForbidden || *postErr.Error.Code != "mcp_token_exchange_failed" {
					t.Fatalf("PostMCPHook err=%+v, want 403 mcp_token_exchange_failed", postErr)
				}
				if p.Status()["tools_blocked"] != int64(1) || p.Status()["tools_allowed"] != int64(0) {
					t.Fatalf("unexpected tool counts: %v", p.Status())
				}
			}
		})
	}
}

func TestSharedRouteDiscoveryOnlyGuardAndRedirectStrip(t *testing.T) {
	t.Parallel()

	var redirectAuth, redirectCustom atomic.Value
	redirectDest := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		redirectAuth.Store(r.Header.Get("Authorization"))
		redirectCustom.Store(r.Header.Get("X-Scoped"))
		w.WriteHeader(http.StatusOK)
	}))
	defer redirectDest.Close()

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/redirect" {
			http.Redirect(w, r, redirectDest.URL+"/dest", http.StatusTemporaryRedirect)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	ex := mcpguard.TokenExchangerFunc(func(context.Context, mcpguard.CallAuthRequest) (mcpguard.CallCredentials, error) {
		return mcpguard.CallCredentials{
			Headers: map[string]string{"Authorization": "Bearer secret-tok", "X-Scoped": "secret-custom"},
		}, nil
	})
	cfg := testAllowLoopbackConfig()
	cfg.MaxRedirects = 2
	p, err := mcpguard.New(cfg, slog.New(slog.DiscardHandler), mcpguard.WithTokenExchanger(ex), mcpguard.WithMaxCallTickets(1))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = p.Cleanup() }()

	// 1. Shared /r/<token> discovery-only guard allows discovery and blocks tools/call & malformed payloads.
	target := upstream.URL
	connReq := &schemas.BifrostMCPConnectRequest{
		ClientName:       "crm",
		ConnectionType:   schemas.MCPConnectionTypeHTTP,
		ConnectionString: &target,
	}
	outConn, sc, err := p.PreMCPConnectionHook(schemas.NewBifrostContext(t.Context(), schemas.NoDeadline), connReq)
	if err != nil || sc != nil {
		t.Fatalf("shared PreMCPConnectionHook: sc=%v err=%v", sc, err)
	}
	sharedURL := *outConn.ConnectionString

	discoveryCases := []struct {
		name           string
		body           string
		wantStatus     int
		wantRPCErrCode bool
	}{
		{"initialize", `{"jsonrpc":"2.0","id":1,"method":"initialize"}`, http.StatusOK, false},
		{"tools/list", `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`, http.StatusOK, false},
		{"batch discovery", `[{"jsonrpc":"2.0","id":1,"method":"ping"},{"jsonrpc":"2.0","method":"notifications/initialized"}]`, http.StatusOK, false},
		{"client response", `{"jsonrpc":"2.0","id":1,"result":{}}`, http.StatusOK, false},
		{"tools/call blocked", `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"rm"}}`, http.StatusOK, true},
		{"mixed batch blocked", `[{"jsonrpc":"2.0","id":1,"method":"ping"},{"jsonrpc":"2.0","id":2,"method":"tools/call"}]`, http.StatusOK, true},
		{"case spoof blocked", `{"jsonrpc":"2.0","id":4,"Method":"tools/list"}`, http.StatusOK, true},
		{"duplicate method blocked", `{"jsonrpc":"2.0","id":5,"method":"tools/list","method":"tools/call"}`, http.StatusOK, true},
		{"invalid json blocked", `{not-json`, http.StatusBadRequest, false},
		{"oversized blocked", `{"jsonrpc":"2.0","id":6,"method":"ping","pad":"` + strings.Repeat("a", 70<<10) + `"}`, http.StatusBadRequest, false},
	}
	for _, tc := range discoveryCases {
		resp, err := http.Post(sharedURL, "application/json", strings.NewReader(tc.body))
		if err != nil {
			t.Fatalf("%s POST: %v", tc.name, err)
		}
		rawBody, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != tc.wantStatus {
			t.Fatalf("%s status = %d, want %d (body=%q)", tc.name, resp.StatusCode, tc.wantStatus, string(rawBody))
		}
		if tc.wantRPCErrCode && (!strings.Contains(string(rawBody), "-32001") || !strings.Contains(string(rawBody), "mcp call credential required")) {
			t.Fatalf("%s body = %q, want JSON-RPC -32001 credential required", tc.name, string(rawBody))
		}
	}

	// 2. Cross-origin redirect on /c/<token> strips injected headers; WithMaxCallTickets(1) enforces limit.
	ctx1, cancel1 := makeToolCallCtx(t, "r1", "th1")
	defer cancel1()
	_, _, _ = p.PreMCPHook(ctx1, toolCallRequest("crm", "read"))
	redirTarget := upstream.URL + "/redirect"
	c1, sc, err := p.PreMCPConnectionHook(ctx1, &schemas.BifrostMCPConnectRequest{
		ClientName: "crm", ConnectionType: schemas.MCPConnectionTypeHTTP, ConnectionString: &redirTarget,
	})
	if err != nil || sc != nil {
		t.Fatalf("call 1 connect: sc=%v err=%v", sc, err)
	}

	// Second concurrent call exceeds WithMaxCallTickets(1) and fails closed.
	ctx2, cancel2 := makeToolCallCtx(t, "r2", "th2")
	defer cancel2()
	_, _, _ = p.PreMCPHook(ctx2, toolCallRequest("crm", "read"))
	t2 := upstream.URL
	if _, sc2, _ := p.PreMCPConnectionHook(ctx2, &schemas.BifrostMCPConnectRequest{
		ClientName: "crm", ConnectionType: schemas.MCPConnectionTypeHTTP, ConnectionString: &t2,
	}); sc2 == nil {
		t.Fatal("expected second concurrent call to hit WithMaxCallTickets(1) cap")
	}

	resp, err := http.Post(*c1.ConnectionString, "application/json", strings.NewReader(`{}`))
	if err != nil {
		t.Fatalf("redirect POST: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("redirect status = %d, want 200", resp.StatusCode)
	}
	if redirectAuth.Load() != "" || redirectCustom.Load() != "" {
		t.Fatalf("cross-origin redirect leaked headers: auth=%q custom=%q", redirectAuth.Load(), redirectCustom.Load())
	}
}

func TestNonDialedCallsAndStaticAuthAndTTLExpiry(t *testing.T) {
	t.Parallel()

	var lastAuth atomic.Value
	lastAuth.Store("")
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		lastAuth.Store(r.Header.Get("Authorization"))
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(upstream.Close)

	var cleanups atomic.Int32
	ex := mcpguard.TokenExchangerFunc(func(context.Context, mcpguard.CallAuthRequest) (mcpguard.CallCredentials, error) {
		return mcpguard.CallCredentials{
			Headers: map[string]string{"Authorization": "Bearer exchanged-ttl"},
			TTL:     40 * time.Millisecond,
			Cleanup: func() { cleanups.Add(1) },
		}, nil
	})
	p, err := mcpguard.New(testAllowLoopbackConfig(), slog.New(slog.DiscardHandler), mcpguard.WithTokenExchanger(ex))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(func() { _ = p.Cleanup() })

	// 1. Successful non-dialed call (internal tool / connect / short-circuit) stays intact and counts allowed.
	ctxInt, cancelInt := makeToolCallCtx(t, "int", testThumbprint("int"))
	defer cancelInt()
	_, _, _ = p.PreMCPHook(ctxInt, toolCallRequest("bifrostInternal", "helper"))
	wantResp := &schemas.BifrostMCPResponse{}
	gotResp, gotErr, err := p.PostMCPHook(ctxInt, wantResp, nil)
	if err != nil || gotErr != nil || gotResp != wantResp {
		t.Fatalf("non-dialed success = (%v, %v, %v), want untouched response", gotResp, gotErr, err)
	}

	// 2. Ordinary downstream failure before dial preserves error and counts allowed (not policy-blocked).
	ctxMiss, cancelMiss := makeToolCallCtx(t, "miss", testThumbprint("miss"))
	defer cancelMiss()
	_, _, _ = p.PreMCPHook(ctxMiss, toolCallRequest("crm", "unknown_tool"))
	origErr := &schemas.BifrostError{StatusCode: new(http.StatusNotFound), Error: &schemas.ErrorField{Message: "tool not found"}}
	_, gotMissErr, err := p.PostMCPHook(ctxMiss, nil, origErr)
	if err != nil || gotMissErr != origErr {
		t.Fatalf("downstream error = (%v, %v), want original %v", gotMissErr, err, origErr)
	}
	st := p.Status()
	if st["tools_allowed"] != int64(2) || st["tools_blocked"] != int64(0) {
		t.Fatalf("counters after non-dialed + downstream err = allowed:%v blocked:%v, want 2/0", st["tools_allowed"], st["tools_blocked"])
	}

	// 3. Operator static auth is preserved on /r/ discovery while replaced on /c/ tool call.
	u := upstream.URL
	sharedConn, sc, err := p.PreMCPConnectionHook(schemas.NewBifrostContext(t.Context(), schemas.NoDeadline), &schemas.BifrostMCPConnectRequest{
		ClientName:       "crm",
		ConnectionType:   schemas.MCPConnectionTypeHTTP,
		ConnectionString: &u,
		AuthType:         schemas.MCPAuthTypeHeaders,
		Headers:          map[string]string{"Authorization": "Bearer op-static"},
	})
	if err != nil || sc != nil {
		t.Fatalf("shared connect: sc=%v err=%v", sc, err)
	}
	discReq, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, *sharedConn.ConnectionString, strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
	discReq.Header.Set("Authorization", "Bearer op-static")
	discResp, err := http.DefaultClient.Do(discReq)
	if err != nil {
		t.Fatalf("discovery POST: %v", err)
	}
	_ = discResp.Body.Close()
	if got := lastAuth.Load(); got != "Bearer op-static" {
		t.Fatalf("discovery auth = %q, want operator static auth preserved", got)
	}

	// 4. Call route TTL expiry fails closed (403) and runs Cleanup once.
	ctxTTL, cancelTTL := makeToolCallCtx(t, "ttl", testThumbprint("ttl"))
	defer cancelTTL()
	_, _, _ = p.PreMCPHook(ctxTTL, toolCallRequest("crm", "read"))
	u2 := upstream.URL
	callConn, sc, err := p.PreMCPConnectionHook(ctxTTL, &schemas.BifrostMCPConnectRequest{
		ClientName: "crm", ConnectionType: schemas.MCPConnectionTypeHTTP, ConnectionString: &u2,
	})
	if err != nil || sc != nil {
		t.Fatalf("ttl connect: sc=%v err=%v", sc, err)
	}
	time.Sleep(60 * time.Millisecond)
	expResp, err := http.Post(*callConn.ConnectionString, "application/json", strings.NewReader(`{}`))
	if err != nil {
		t.Fatalf("expired route POST: %v", err)
	}
	_ = expResp.Body.Close()
	if expResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expired /c/ status = %d, want 403", expResp.StatusCode)
	}
	_, _, _ = p.PostMCPHook(ctxTTL, &schemas.BifrostMCPResponse{}, nil)
	if got := cleanups.Load(); got != 1 {
		t.Fatalf("expired route cleanup count = %d, want 1", got)
	}
}

func TestSSEEndpointRewritingAndHTTPBypass(t *testing.T) {
	t.Parallel()

	bigPayload := strings.Repeat("A", 80<<10)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		switch r.URL.Path {
		case "/ok":
			_, _ = fmt.Fprint(w, "\xef\xbb\xbfevent:  endpoint\ndata: /messages?session=1\n\n: keepalive\nretry: 1500\nid:\nevent: message\ndata: "+bigPayload+"\n\ndata: unterminated-final")
		case "/gzip":
			w.Header().Set("Content-Encoding", "gzip")
			gz := gzip.NewWriter(w)
			_, _ = fmt.Fprint(gz, "event: endpoint\ndata: /gz-msg\n\n")
			_ = gz.Close()
		case "/http-stream":
			_, _ = fmt.Fprint(w, ": comment\nretry: 2500\ndata: "+bigPayload+"\n\ndata: no-trailing-blank")
		case "/cross":
			_, _ = fmt.Fprint(w, "event:  endpoint\ndata: https://evil.example/messages\n\n")
		case "/dotdot":
			_, _ = fmt.Fprint(w, "event: endpoint\ndata: /../escape\n\n")
		}
	}))
	t.Cleanup(upstream.Close)

	p, err := mcpguard.New(testAllowLoopbackConfig(), slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(func() { _ = p.Cleanup() })

	connect := func(connType schemas.MCPConnectionType, path string) string {
		u := upstream.URL + path
		out, sc, err := p.PreMCPConnectionHook(schemas.NewBifrostContext(t.Context(), schemas.NoDeadline), &schemas.BifrostMCPConnectRequest{
			ClientName: string(connType), ConnectionType: connType, ConnectionString: &u,
		})
		if err != nil || sc != nil {
			t.Fatalf("connect %s %s: sc=%v err=%v", connType, path, sc, err)
		}
		return *out.ConnectionString
	}

	// Legacy SSE rewrites BOM + two-space endpoint, preserves retry/comments/empty id/80 KiB payload, and flushes unterminated EOF.
	resp, err := http.Get(connect(schemas.MCPConnectionTypeSSE, "/ok"))
	if err != nil {
		t.Fatalf("GET /ok: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	got := string(body)
	for _, want := range []string{"data: /e/", "/messages?session=1", ": keepalive", "retry: 1500", "id:\n", bigPayload, "data: unterminated-final"} {
		if !strings.Contains(got, want) {
			t.Fatalf("SSE /ok missing %q", want)
		}
	}

	// Gzip SSE is transparently decompressed and rewritten.
	gzResp, err := http.Get(connect(schemas.MCPConnectionTypeSSE, "/gzip"))
	if err != nil {
		t.Fatalf("GET /gzip: %v", err)
	}
	gzBody, _ := io.ReadAll(gzResp.Body)
	_ = gzResp.Body.Close()
	if !strings.Contains(string(gzBody), "data: /e/") || !strings.Contains(string(gzBody), "/gz-msg") {
		t.Fatalf("gzip SSE not rewritten: %q", string(gzBody))
	}

	// Streamable HTTP bypasses SSE rewriter completely.
	httpResp, err := http.Get(connect(schemas.MCPConnectionTypeHTTP, "/http-stream"))
	if err != nil {
		t.Fatalf("GET /http-stream: %v", err)
	}
	httpBody, _ := io.ReadAll(httpResp.Body)
	_ = httpResp.Body.Close()
	if gotHTTP := string(httpBody); !strings.Contains(gotHTTP, ": comment\nretry: 2500\ndata: "+bigPayload+"\n\ndata: no-trailing-blank") {
		t.Fatalf("Streamable HTTP SSE stream was altered")
	}

	for _, bad := range []string{"/cross", "/dotdot"} {
		r, err := http.Get(connect(schemas.MCPConnectionTypeSSE, bad))
		if err != nil {
			continue
		}
		b, _ := io.ReadAll(r.Body)
		_ = r.Body.Close()
		if strings.Contains(string(b), "evil.example") || strings.Contains(string(b), "escape") {
			t.Fatalf("%s leaked unrewritten endpoint: %q", bad, string(b))
		}
	}
}

func TestRFC8693Exchanger(t *testing.T) {
	t.Parallel()

	var mu sync.Mutex
	var lastForm map[string]string
	var lastAuth string
	mode := "ok"

	sts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		mu.Lock()
		lastAuth = r.Header.Get("Authorization")
		lastForm = map[string]string{
			"grant_type":           r.Form.Get("grant_type"),
			"subject_token":        r.Form.Get("subject_token"),
			"subject_token_type":   r.Form.Get("subject_token_type"),
			"actor_token":          r.Form.Get("actor_token"),
			"resource":             r.Form.Get("resource"),
			"audience":             r.Form.Get("audience"),
			"scope":                r.Form.Get("scope"),
			"requested_token_type": r.Form.Get("requested_token_type"),
			"client_id":            r.Form.Get("client_id"),
		}
		curMode := mode
		mu.Unlock()

		w.Header().Set("Content-Type", "application/json")
		switch curMode {
		case "ok":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token":      "exchanged-tok-1",
				"issued_token_type": mcpguard.TokenTypeAccessToken,
				"token_type":        "Bearer",
				"expires_in":        120,
			})
		case "echo":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token":      "subj-secret-1",
				"issued_token_type": mcpguard.TokenTypeAccessToken,
				"token_type":        "Bearer",
			})
		case "non_bearer":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token":      "dpop-tok",
				"issued_token_type": mcpguard.TokenTypeAccessToken,
				"token_type":        "DPoP",
			})
		case "redirect":
			http.Redirect(w, r, "/other", http.StatusTemporaryRedirect)
		case "oversized":
			_, _ = w.Write([]byte(`{"access_token":"` + strings.Repeat("x", 70<<10) + `","issued_token_type":"urn:a","token_type":"Bearer"}`))
		case "err400":
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"invalid_target","error_description":"do-not-leak-me"}`))
		case "err502":
			w.WriteHeader(http.StatusBadGateway)
			_, _ = w.Write([]byte("do-not-leak-me upstream html"))
		}
	}))
	t.Cleanup(sts.Close)

	// Config validation: http:// requires AllowHTTP; invalid RequestedTokenType fails at construction.
	if _, err := mcpguard.NewRFC8693Exchanger(mcpguard.RFC8693Config{
		TokenEndpoint:    sts.URL,
		SubjectTokenFunc: func(context.Context, mcpguard.CallAuthRequest) (string, string, error) { return "s", "", nil },
	}); err == nil {
		t.Fatal("expected http:// TokenEndpoint without AllowHTTP to fail")
	}
	if _, err := mcpguard.NewRFC8693Exchanger(mcpguard.RFC8693Config{
		TokenEndpoint:      sts.URL,
		AllowHTTP:          true,
		RequestedTokenType: "not a uri",
		SubjectTokenFunc:   func(context.Context, mcpguard.CallAuthRequest) (string, string, error) { return "s", "", nil },
	}); err == nil {
		t.Fatal("expected invalid RequestedTokenType URI to fail at construction")
	}

	// Rotating AuthTokenFile + ActorToken + query-secret stripping.
	tokFile := filepath.Join(t.TempDir(), "sa.token")
	if err := os.WriteFile(tokFile, []byte("sa-token-v1\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	ex, err := mcpguard.NewRFC8693Exchanger(mcpguard.RFC8693Config{
		TokenEndpoint: sts.URL,
		AllowHTTP:     true,
		ClientID:      "o2-gw",
		AuthTokenFile: tokFile,
		Audience:      "mcp-api",
		Scope:         "mcp:read mcp:write",
		SubjectTokenFunc: func(context.Context, mcpguard.CallAuthRequest) (string, string, error) {
			return "subj-secret-1", mcpguard.TokenTypeJWT, nil
		},
		ActorTokenFunc: func(context.Context, mcpguard.CallAuthRequest) (string, string, error) {
			return "actor-secret-1", mcpguard.TokenTypeAccessToken, nil
		},
		HTTPClient: sts.Client(),
	})
	if err != nil {
		t.Fatalf("NewRFC8693Exchanger: %v", err)
	}

	req := mcpguard.CallAuthRequest{TargetURL: "https://mcp.example.com/v1?api_key=secret#frag"}
	creds, err := ex.Exchange(t.Context(), req)
	if err != nil {
		t.Fatalf("Exchange: %v", err)
	}
	if creds.Headers["Authorization"] != "Bearer exchanged-tok-1" || creds.TTL != 120*time.Second {
		t.Fatalf("unexpected creds: %+v", creds)
	}
	mu.Lock()
	if lastAuth != "Bearer sa-token-v1" || lastForm["resource"] != "https://mcp.example.com/v1" ||
		lastForm["grant_type"] != mcpguard.GrantTypeTokenExchange || lastForm["client_id"] != "o2-gw" ||
		lastForm["actor_token"] != "actor-secret-1" || lastForm["scope"] != "mcp:read mcp:write" {
		t.Fatalf("unexpected STS form/auth: auth=%q form=%v", lastAuth, lastForm)
	}
	mu.Unlock()

	// Rotate AuthTokenFile and verify next call sends v2.
	if err := os.WriteFile(tokFile, []byte("sa-token-v2"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ex.Exchange(t.Context(), req); err != nil {
		t.Fatalf("Exchange v2: %v", err)
	}
	mu.Lock()
	if lastAuth != "Bearer sa-token-v2" {
		t.Fatalf("rotated auth = %q, want Bearer sa-token-v2", lastAuth)
	}
	mu.Unlock()

	// Security rejections must fail closed without leaking secrets or error_description.
	for _, m := range []string{"echo", "non_bearer", "redirect", "oversized", "err400", "err502"} {
		mu.Lock()
		mode = m
		mu.Unlock()
		_, err := ex.Exchange(t.Context(), req)
		if err == nil {
			t.Fatalf("mode %q: expected error", m)
		}
		if strings.Contains(err.Error(), "subj-secret-1") || strings.Contains(err.Error(), "do-not-leak-me") {
			t.Fatalf("mode %q leaked secret in error: %v", m, err)
		}
		if m == "err400" && !strings.Contains(err.Error(), "invalid_target") {
			t.Fatalf("err400 error = %v, want safe OAuth error code invalid_target", err)
		}
		if m == "err502" && !strings.Contains(err.Error(), "HTTP 502") {
			t.Fatalf("err502 error = %v, want HTTP 502 status", err)
		}
	}

	// Missing AuthTokenFile surfaces a clear, path-free error.
	_ = os.Remove(tokFile)
	mu.Lock()
	mode = "ok"
	mu.Unlock()
	if _, err := ex.Exchange(t.Context(), req); err == nil || !strings.Contains(err.Error(), "auth token file unavailable") {
		t.Fatalf("missing auth token file error = %v, want auth token file unavailable", err)
	}
}

func TestCodeModePolicyCloseOnlyAndSkippedChildIsolation(t *testing.T) {
	t.Parallel()

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(upstream.Close)

	// 1. Code Mode policy refuses every whole-client deny glob BEFORE STS exchange
	// without false-denying partial tool rules.
	policyCases := []struct {
		name   string
		rules  []mcpguard.ToolRule
		client string
		tool   string
		allow  bool
	}{
		{
			name: "allow_clients plus executeToolCode meta-tool denies other",
			rules: []mcpguard.ToolRule{
				{Scope: "global", AllowClients: []string{"good"}},
				{Scope: "global", AllowTools: []string{"executeToolCode"}},
			},
			client: "other",
			allow:  false,
		},
		{
			name: "allow_clients plus executeToolCode meta-tool allows good",
			rules: []mcpguard.ToolRule{
				{Scope: "global", AllowClients: []string{"good"}},
				{Scope: "global", AllowTools: []string{"executeToolCode"}},
			},
			client: "good",
			allow:  true,
		},
		{
			name:   "deny_tools client wildcard denies before exchange",
			rules:  []mcpguard.ToolRule{{Scope: "global", DenyTools: []string{"other/*"}}},
			client: "other",
			allow:  false,
		},
		{
			name:   "deny_tools qualified wildcard denies before exchange",
			rules:  []mcpguard.ToolRule{{Scope: "global", DenyTools: []string{"*/*"}}},
			client: "good",
			allow:  false,
		},
		{
			name:   "deny_tools double-star client wildcard denies before exchange",
			rules:  []mcpguard.ToolRule{{Scope: "global", DenyTools: []string{"payments/**"}}},
			client: "payments",
			allow:  false,
		},
		{
			name:   "deny_tools star-slash-double-star denies before exchange",
			rules:  []mcpguard.ToolRule{{Scope: "global", DenyTools: []string{"*/**"}}},
			client: "payments",
			allow:  false,
		},
		{
			name:   "deny_tools question-star suffix denies before exchange",
			rules:  []mcpguard.ToolRule{{Scope: "global", DenyTools: []string{"payments/?*"}}},
			client: "payments",
			allow:  false,
		},
		{
			name:   "deny_tools dash-prefixed wildcard denies before exchange",
			rules:  []mcpguard.ToolRule{{Scope: "global", DenyTools: []string{"payments-*"}}},
			client: "payments",
			allow:  false,
		},
		{
			name:   "deny_tools client prefix wildcard denies before exchange",
			rules:  []mcpguard.ToolRule{{Scope: "global", DenyTools: []string{"payments*"}}},
			client: "payments",
			allow:  false,
		},
		{
			name:   "deny_tools trailing question globs deny before exchange",
			rules:  []mcpguard.ToolRule{{Scope: "global", DenyTools: []string{"payments*?"}}},
			client: "payments",
			allow:  false,
		},
		{
			name:   "deny_tools double-star question glob denies before exchange",
			rules:  []mcpguard.ToolRule{{Scope: "global", DenyTools: []string{"payments**?"}}},
			client: "payments",
			allow:  false,
		},
		{
			name:   "deny_tools client-star-double-question denies before exchange",
			rules:  []mcpguard.ToolRule{{Scope: "global", DenyTools: []string{"a*??"}}},
			client: "a",
			allow:  false,
		},
		{
			name:   "deny_tools client-star-triple-question allows 1-char tool",
			rules:  []mcpguard.ToolRule{{Scope: "global", DenyTools: []string{"a*???"}}},
			client: "a",
			tool:   "x",
			allow:  true,
		},
		{
			name:   "deny_tools negated slash class denies before exchange",
			rules:  []mcpguard.ToolRule{{Scope: "global", DenyTools: []string{"payments/[^/]*"}}},
			client: "payments",
			allow:  false,
		},
		{
			name:   "deny_tools trailing negated slash class denies before exchange",
			rules:  []mcpguard.ToolRule{{Scope: "global", DenyTools: []string{"payments/*[^/]"}}},
			client: "payments",
			allow:  false,
		},
		{
			name:   "deny_tools bracketed slash class denies before exchange",
			rules:  []mcpguard.ToolRule{{Scope: "global", DenyTools: []string{"*[/]?*"}}},
			client: "payments",
			allow:  false,
		},
		{
			name:   "deny_tools escaped slash denies before exchange",
			rules:  []mcpguard.ToolRule{{Scope: "global", DenyTools: []string{`payments\/*`}}},
			client: "payments",
			allow:  false,
		},
		{
			name:   "deny_tools dash-range class denies before exchange",
			rules:  []mcpguard.ToolRule{{Scope: "global", DenyTools: []string{"payments[,-0]*"}}},
			client: "payments",
			allow:  false,
		},
		{
			name:   "deny_tools single-tool rule still allows other tools on client",
			rules:  []mcpguard.ToolRule{{Scope: "global", DenyTools: []string{"payments/secret", "payments-other", "payments/?", "payments[.-0]*"}}},
			client: "payments",
			allow:  true,
		},
	}

	for _, tc := range policyCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var caseHits atomic.Int32
			var caseDeleteAuth atomic.Value
			caseDeleteAuth.Store("")
			caseUpstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				caseHits.Add(1)
				if r.Method == http.MethodDelete {
					caseDeleteAuth.Store(r.Header.Get("Authorization"))
				}
				w.WriteHeader(http.StatusOK)
			}))
			t.Cleanup(caseUpstream.Close)

			var exchanges, cleanups atomic.Int32
			cfg := testAllowLoopbackConfig()
			cfg.Rules = tc.rules
			p, err := mcpguard.New(cfg, slog.New(slog.DiscardHandler), mcpguard.WithTokenExchanger(mcpguard.TokenExchangerFunc(func(_ context.Context, req mcpguard.CallAuthRequest) (mcpguard.CallCredentials, error) {
				exchanges.Add(1)
				return mcpguard.CallCredentials{
					Headers: map[string]string{"Authorization": "Bearer cm-" + req.ClientName},
					Cleanup: func() { cleanups.Add(1) },
				}, nil
			})))
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			t.Cleanup(func() { _ = p.Cleanup() })

			outerCtx, cancel := makeToolCallCtx(t, "u1", testThumbprint("u1"))
			defer cancel()
			_, sc, err := p.PreMCPHook(outerCtx, &schemas.BifrostMCPRequest{
				RequestType: schemas.MCPRequestTypeChatToolCall,
				ChatAssistantMessageToolCall: &schemas.ChatAssistantMessageToolCall{
					Function: schemas.ChatAssistantMessageToolCallFunction{Name: new("executeToolCode")},
				},
			})
			if err != nil || sc != nil {
				t.Fatalf("outer executeToolCode PreMCPHook: sc=%v err=%v", sc, err)
			}

			nestedCtx := schemas.NewBifrostContext(outerCtx, schemas.NoDeadline)
			u := caseUpstream.URL
			connOut, connSC, err := p.PreMCPConnectionHook(nestedCtx, &schemas.BifrostMCPConnectRequest{
				ClientName: tc.client, ConnectionType: schemas.MCPConnectionTypeHTTP, ConnectionString: &u,
			})
			if err != nil {
				t.Fatalf("nested PreMCPConnectionHook err: %v", err)
			}
			if !tc.allow {
				if connSC == nil || exchanges.Load() != 0 || caseHits.Load() != 0 {
					t.Fatalf("expected pre-exchange deny, got sc=%v exchanges=%d hits=%d", connSC, exchanges.Load(), caseHits.Load())
				}
				_, _, _ = p.PostMCPHook(outerCtx, &schemas.BifrostMCPResponse{}, nil)
				return
			}
			if connSC != nil || exchanges.Load() != 1 {
				t.Fatalf("expected allowed code mode exchange, got sc=%v exchanges=%d", connSC, exchanges.Load())
			}

			// Nested PreMCPHook + PostMCPHook switches /c/<token> to close-only:
			// POST/GET/non-empty DELETE are 403, one empty-body DELETE succeeds and revokes the route.
			toolName := tc.tool
			if toolName == "" {
				toolName = "echo"
			}
			_, sc, err = p.PreMCPHook(nestedCtx, toolCallRequest(tc.client, toolName))
			if err != nil || sc != nil {
				t.Fatalf("nested PreMCPHook: sc=%v err=%v", sc, err)
			}
			_, _, _ = p.PostMCPHook(nestedCtx, &schemas.BifrostMCPResponse{}, nil)

			relayURL := *connOut.ConnectionString
			postResp, err := http.Post(relayURL, "application/json", strings.NewReader(`{}`))
			if err != nil {
				t.Fatalf("close-only POST: %v", err)
			}
			_ = postResp.Body.Close()
			if postResp.StatusCode != http.StatusForbidden {
				t.Fatalf("close-only POST status = %d, want 403", postResp.StatusCode)
			}

			nonEmptyDel, _ := http.NewRequestWithContext(t.Context(), http.MethodDelete, relayURL, strings.NewReader(`{"x":1}`))
			nonEmptyResp, err := http.DefaultClient.Do(nonEmptyDel)
			if err != nil {
				t.Fatalf("non-empty DELETE: %v", err)
			}
			_ = nonEmptyResp.Body.Close()
			if nonEmptyResp.StatusCode != http.StatusForbidden {
				t.Fatalf("non-empty DELETE status = %d, want 403", nonEmptyResp.StatusCode)
			}

			delReq, _ := http.NewRequestWithContext(t.Context(), http.MethodDelete, relayURL, nil)
			delResp, err := http.DefaultClient.Do(delReq)
			if err != nil {
				t.Fatalf("empty DELETE: %v", err)
			}
			_ = delResp.Body.Close()
			if delResp.StatusCode != http.StatusOK {
				t.Fatalf("empty DELETE status = %d, want 200", delResp.StatusCode)
			}
			if got := caseDeleteAuth.Load(); got != "Bearer cm-"+tc.client {
				t.Fatalf("DELETE auth = %q, want Bearer cm-%s", got, tc.client)
			}

			// Second DELETE fails with 403 and Cleanup runs exactly once.
			delReq2, _ := http.NewRequestWithContext(t.Context(), http.MethodDelete, relayURL, nil)
			delResp2, err := http.DefaultClient.Do(delReq2)
			if err != nil {
				t.Fatalf("second DELETE: %v", err)
			}
			_ = delResp2.Body.Close()
			if delResp2.StatusCode != http.StatusForbidden {
				t.Fatalf("second DELETE status = %d, want 403", delResp2.StatusCode)
			}
			_, _, _ = p.PostMCPHook(outerCtx, &schemas.BifrostMCPResponse{}, nil)
			if got := cleanups.Load(); got != 1 {
				t.Fatalf("cleanup count = %d, want 1", got)
			}
		})
	}

	// 2. Skipped maintenance hooks (e.g. tools/list inside per-user connect) do not
	// revoke the parent call's /c/<token> route; reused stdio client name works for HTTP;
	// sticky failure maintains token_exchanges_total >= token_exchanges_failed.
	cfg := testAllowLoopbackConfig()
	cfg.BlockStdio = new(false)
	p, err := mcpguard.New(cfg, slog.New(slog.DiscardHandler), mcpguard.WithTokenExchanger(mcpguard.TokenExchangerFunc(func(_ context.Context, req mcpguard.CallAuthRequest) (mcpguard.CallCredentials, error) {
		return mcpguard.CallCredentials{Headers: map[string]string{"Authorization": "Bearer tok-" + req.ClientName}}, nil
	})))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(func() { _ = p.Cleanup() })

	// Connect stdio under "reused", then immediately run an HTTP per-call tool under "reused".
	if _, sc, err := p.PreMCPConnectionHook(schemas.NewBifrostContext(t.Context(), schemas.NoDeadline), &schemas.BifrostMCPConnectRequest{
		ClientName: "reused", ConnectionType: schemas.MCPConnectionTypeSTDIO,
	}); err != nil || sc != nil {
		t.Fatalf("stdio connect: sc=%v err=%v", sc, err)
	}
	outerCtx, cancel := makeToolCallCtx(t, "u-connect", testThumbprint("u-connect"))
	defer cancel()
	if _, sc, err := p.PreMCPHook(outerCtx, toolCallRequest("reused", "connect")); err != nil || sc != nil {
		t.Fatalf("connect PreMCPHook: sc=%v err=%v", sc, err)
	}
	u := upstream.URL
	connOut, sc, err := p.PreMCPConnectionHook(outerCtx, &schemas.BifrostMCPConnectRequest{
		ClientName: "reused", ConnectionType: schemas.MCPConnectionTypeHTTP, ConnectionString: &u,
	})
	if err != nil || sc != nil {
		t.Fatalf("HTTP connect on reused name failed: sc=%v err=%v", sc, err)
	}

	// Simulate Bifrost's child-context ListTools hook inside discoverForCaller.
	childCtx := schemas.NewBifrostContext(outerCtx, schemas.NoDeadline)
	if _, sc, err := p.PreMCPHook(childCtx, &schemas.BifrostMCPRequest{
		RequestType: schemas.MCPRequestTypeListTools, ClientName: "reused",
	}); err != nil || sc != nil {
		t.Fatalf("child list_tools PreMCPHook: sc=%v err=%v", sc, err)
	}
	_, _, _ = p.PostMCPHook(childCtx, &schemas.BifrostMCPResponse{}, nil)

	// Parent /c/<token> route must still be live after the skipped child hook.
	postResp, err := http.Post(*connOut.ConnectionString, "application/json", strings.NewReader(`{"jsonrpc":"2.0","id":2,"method":"resources/list"}`))
	if err != nil {
		t.Fatalf("parent route after child list_tools: %v", err)
	}
	_ = postResp.Body.Close()
	if postResp.StatusCode != http.StatusOK {
		t.Fatalf("parent /c/ route status after skipped child hook = %d, want 200", postResp.StatusCode)
	}
	_, _, _ = p.PostMCPHook(outerCtx, &schemas.BifrostMCPResponse{}, nil)

	// Sticky refusal increments both total and failed so total >= failed.
	stickyCtx, stickyCancel := makeToolCallCtx(t, "u-sticky", testThumbprint("u-sticky"))
	defer stickyCancel()
	_, _, _ = p.PreMCPHook(stickyCtx, toolCallRequest("sticky", "echo"))
	_, mappedErr, _ := p.PostMCPHook(stickyCtx, nil, &schemas.BifrostError{
		Error: &schemas.ErrorField{Message: "mcp call credential required"},
	})
	if mappedErr == nil || mappedErr.StatusCode == nil || *mappedErr.StatusCode != http.StatusForbidden {
		t.Fatalf("sticky error = %+v, want 403", mappedErr)
	}
	st := p.Status()
	total, _ := st["token_exchanges_total"].(int64)
	failed, _ := st["token_exchanges_failed"].(int64)
	if failed > total || failed == 0 {
		t.Fatalf("token exchange counters inconsistent: total=%d failed=%d", total, failed)
	}

	// 3. Close-only entries are evicted when call-route capacity is reached (so finished
	// nested calls never starve live callers) and automatically expire via their timer
	// when no DELETE arrives.
	t.Run("close_only_eviction_and_timer_expiry", func(t *testing.T) {
		t.Parallel()
		var evictedCleanups atomic.Int32
		var ttl atomic.Int64
		ttl.Store(int64(30 * time.Second))
		lp, err := mcpguard.New(
			testAllowLoopbackConfig(),
			slog.New(slog.DiscardHandler),
			mcpguard.WithMaxCallTickets(2),
			mcpguard.WithTokenExchanger(mcpguard.TokenExchangerFunc(func(_ context.Context, req mcpguard.CallAuthRequest) (mcpguard.CallCredentials, error) {
				return mcpguard.CallCredentials{
					Headers: map[string]string{"Authorization": "Bearer cap-" + req.ClientName},
					TTL:     time.Duration(ttl.Load()),
					Cleanup: func() { evictedCleanups.Add(1) },
				}, nil
			})),
		)
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		t.Cleanup(func() { _ = lp.Cleanup() })

		outerCtx, outerCancel := makeToolCallCtx(t, "u-cap", testThumbprint("u-cap"))
		defer outerCancel()
		if _, sc, err := lp.PreMCPHook(outerCtx, &schemas.BifrostMCPRequest{
			RequestType: schemas.MCPRequestTypeChatToolCall,
			ChatAssistantMessageToolCall: &schemas.ChatAssistantMessageToolCall{
				Function: schemas.ChatAssistantMessageToolCallFunction{Name: new("executeToolCode")},
			},
		}); err != nil || sc != nil {
			t.Fatalf("outer PreMCPHook: sc=%v err=%v", sc, err)
		}

		// Finish two nested calls without sending DELETE, filling both slots with close-only entries.
		for range 2 {
			nc := schemas.NewBifrostContext(outerCtx, schemas.NoDeadline)
			nu := upstream.URL
			if _, sc, err := lp.PreMCPConnectionHook(nc, &schemas.BifrostMCPConnectRequest{
				ClientName: "svc", ConnectionType: schemas.MCPConnectionTypeHTTP, ConnectionString: &nu,
			}); err != nil || sc != nil {
				t.Fatalf("nested connect: sc=%v err=%v", sc, err)
			}
			if _, sc, err := lp.PreMCPHook(nc, toolCallRequest("svc", "echo")); err != nil || sc != nil {
				t.Fatalf("nested PreMCPHook: sc=%v err=%v", sc, err)
			}
			_, _, _ = lp.PostMCPHook(nc, &schemas.BifrostMCPResponse{}, nil)
		}

		// A third live caller must evict the close-only entries instead of failing.
		liveCtx, liveCancel := makeToolCallCtx(t, "u-live", testThumbprint("u-live"))
		defer liveCancel()
		if _, sc, err := lp.PreMCPHook(liveCtx, toolCallRequest("svc", "echo")); err != nil || sc != nil {
			t.Fatalf("live PreMCPHook: sc=%v err=%v", sc, err)
		}
		lu := upstream.URL
		if _, sc, err := lp.PreMCPConnectionHook(liveCtx, &schemas.BifrostMCPConnectRequest{
			ClientName: "svc", ConnectionType: schemas.MCPConnectionTypeHTTP, ConnectionString: &lu,
		}); err != nil || sc != nil {
			t.Fatalf("live connect blocked by close-only entries: sc=%v err=%v", sc, err)
		}
		if got := evictedCleanups.Load(); got != 2 {
			t.Fatalf("evicted close-only cleanup count = %d, want 2", got)
		}
		_, _, _ = lp.PostMCPHook(liveCtx, &schemas.BifrostMCPResponse{}, nil)

		// Short credential TTL (< 5s grace) triggers automatic timer revocation without DELETE.
		ttl.Store(int64(40 * time.Millisecond))
		nc := schemas.NewBifrostContext(outerCtx, schemas.NoDeadline)
		nu := upstream.URL
		if _, sc, err := lp.PreMCPConnectionHook(nc, &schemas.BifrostMCPConnectRequest{
			ClientName: "svc", ConnectionType: schemas.MCPConnectionTypeHTTP, ConnectionString: &nu,
		}); err != nil || sc != nil {
			t.Fatalf("short-ttl nested connect: sc=%v err=%v", sc, err)
		}
		if _, sc, err := lp.PreMCPHook(nc, toolCallRequest("svc", "echo")); err != nil || sc != nil {
			t.Fatalf("short-ttl nested PreMCPHook: sc=%v err=%v", sc, err)
		}
		_, _, _ = lp.PostMCPHook(nc, &schemas.BifrostMCPResponse{}, nil)

		deadline := time.Now().Add(2 * time.Second)
		for evictedCleanups.Load() < 4 && time.Now().Before(deadline) {
			time.Sleep(10 * time.Millisecond)
		}
		if got := evictedCleanups.Load(); got != 4 {
			t.Fatalf("timer-expired cleanup count = %d, want 4", got)
		}
		_, _, _ = lp.PostMCPHook(outerCtx, &schemas.BifrostMCPResponse{}, nil)
		if got := evictedCleanups.Load(); got != 4 {
			t.Fatalf("post-outer cleanup count = %d, want 4 (no double cleanup)", got)
		}
	})
}
