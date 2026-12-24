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
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/maximhq/bifrost/core/schemas"

	"github.com/ahmedabdou14/o2router/internal/clientcert"
	"github.com/ahmedabdou14/o2router/internal/egress"
	"github.com/ahmedabdou14/o2router/plugins/mcpguard"
)

func newToolCallReq(clientName, toolName string) *schemas.BifrostMCPRequest {
	return &schemas.BifrostMCPRequest{
		RequestType: schemas.MCPRequestTypeChatToolCall,
		ClientName:  clientName,
		ChatAssistantMessageToolCall: &schemas.ChatAssistantMessageToolCall{
			Function: schemas.ChatAssistantMessageToolCallFunction{
				Name: new(clientName + "-" + toolName),
			},
		},
	}
}

func registerRelayClient(t *testing.T, p *mcpguard.Plugin, clientName, upstreamURL string) string {
	t.Helper()
	return registerRelayClientWithAuth(t, p, clientName, upstreamURL, schemas.MCPAuthTypeNone, nil)
}

func registerRelayClientWithAuth(
	t *testing.T,
	p *mcpguard.Plugin,
	clientName, upstreamURL string,
	authType schemas.MCPAuthType,
	headers map[string]string,
) string {
	t.Helper()
	connStr := upstreamURL
	req, sc, err := p.PreMCPConnectionHook(
		schemas.NewBifrostContext(t.Context(), schemas.NoDeadline),
		&schemas.BifrostMCPConnectRequest{
			ClientName:       clientName,
			ConnectionType:   schemas.MCPConnectionTypeHTTP,
			ConnectionString: &connStr,
			AuthType:         authType,
			Headers:          headers,
		},
	)
	if err != nil || sc != nil || req == nil {
		t.Fatalf("PreMCPConnectionHook(%s) failed: req=%v sc=%v err=%v", clientName, req, sc, err)
	}
	return *req.ConnectionString
}

func ctxTicket(t *testing.T, ctx *schemas.BifrostContext) string {
	t.Helper()
	m, _ := ctx.Value(schemas.BifrostContextKeyMCPExtraHeaders).(map[string][]string)
	vals := m[mcpguard.CallTicketHeader]
	if len(vals) != 1 || vals[0] == "" {
		t.Fatalf("expected single call ticket in context extras, got %v", m)
	}
	return vals[0]
}

func TestTokenExchangerConcurrentTenantIsolationAndHeaderStripping(t *testing.T) {
	t.Parallel()

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		resp := map[string]string{
			"authorization":       r.Header.Get("Authorization"),
			"proxy_authorization": r.Header.Get("Proxy-Authorization"),
			"cookie":              r.Header.Get("Cookie"),
			"ticket":              r.Header.Get(mcpguard.CallTicketHeader),
			"tenant_hdr":          r.Header.Get("X-MCP-Tenant"),
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
	}))
	t.Cleanup(upstream.Close)

	var cleanups atomic.Int64
	var seenThumb atomic.Value
	ex := mcpguard.TokenExchangerFunc(func(_ context.Context, req mcpguard.CallAuthRequest) (mcpguard.CallCredentials, error) {
		// TargetURL must strip userinfo, query parameters, and fragments.
		if req.TargetURL != upstream.URL+"/mcp" {
			return mcpguard.CallCredentials{}, errors.New("unexpected unsanitized target URL: " + req.TargetURL)
		}
		if req.Caller.ClientCertThumbprint != "" {
			seenThumb.Store(req.Caller.ClientCertThumbprint)
		}
		return mcpguard.CallCredentials{
			Headers: map[string]string{
				"Authorization": "Bearer exchanged-" + req.Caller.UserID + "-" + req.ToolName,
				"X-MCP-Tenant":  req.Caller.TeamID,
			},
			TTL: 10 * time.Second,
			Cleanup: func() {
				cleanups.Add(1)
			},
		}, nil
	})

	var logBuf bytes.Buffer
	p, err := mcpguard.New(
		mcpguard.Config{Enabled: true, AllowHTTP: true, AllowedCIDRs: []string{"127.0.0.1/32"}},
		slog.New(slog.NewTextHandler(&logBuf, nil)),
		mcpguard.WithTokenExchanger(ex),
	)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = p.Cleanup() })

	relayURL := registerRelayClient(t, p, "crm", upstream.URL+"/mcp?api_key=url-secret#frag")

	thumbSum := sha256.Sum256([]byte("caller-cert"))
	thumb := base64.RawURLEncoding.EncodeToString(thumbSum[:])

	const workers = 12
	var wg sync.WaitGroup
	errs := make(chan error, workers)

	for i := range workers {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			user := "tenant-a"
			team := "team-a"
			if i%2 == 1 {
				user = "tenant-b"
				team = "team-b"
			}
			ctx := ctxWithIdentity("cust-1", team, "vk-1", user)
			ctx.SetValue(clientcert.Key, thumb)
			// Seed inbound spoofed ticket and caller auth headers in context extras.
			ctx.SetValue(schemas.BifrostContextKeyMCPExtraHeaders, map[string][]string{
				"Authorization":           {"Bearer raw-caller-jwt-" + user},
				"Proxy-Authorization":     {"Basic raw-proxy"},
				"Cookie":                  {"session=raw-cookie"},
				mcpguard.CallTicketHeader: {"00000000000000000000000000000000"},
				"X-Safe-Trace":            {"trace-1"},
			})

			req := newToolCallReq("crm", "lookup")
			_, sc, hookErr := p.PreMCPHook(ctx, req)
			if hookErr != nil || sc != nil {
				errs <- errors.New("PreMCPHook unexpectedly failed")
				return
			}
			extras, _ := ctx.Value(schemas.BifrostContextKeyMCPExtraHeaders).(map[string][]string)
			if _, hasAuth := extras["Authorization"]; hasAuth {
				errs <- errors.New("caller Authorization was not stripped from context extras")
				return
			}
			tickets := extras[mcpguard.CallTicketHeader]
			if len(tickets) != 1 || tickets[0] == "00000000000000000000000000000000" {
				errs <- errors.New("call ticket was not replaced")
				return
			}

			httpReq, err := http.NewRequestWithContext(t.Context(), http.MethodPost, relayURL, strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/call"}`))
			if err != nil {
				errs <- err
				return
			}
			httpReq.Header.Set(mcpguard.CallTicketHeader, tickets[0])
			// Also attach raw caller headers directly to prove relay strips them.
			httpReq.Header.Set("Authorization", "Bearer raw-wire-secret-"+user)
			httpReq.Header.Set("Proxy-Authorization", "Basic wire-proxy")
			httpReq.Header.Set("Cookie", "sid=wire-cookie")

			resp, err := http.DefaultClient.Do(httpReq)
			if err != nil {
				errs <- err
				return
			}
			defer func() { _ = resp.Body.Close() }()
			if resp.StatusCode != http.StatusOK {
				errs <- errors.New("unexpected non-200 relay response")
				return
			}
			var got map[string]string
			if err := json.NewDecoder(resp.Body).Decode(&got); err != nil {
				errs <- err
				return
			}
			wantAuth := "Bearer exchanged-" + user + "-lookup"
			if got["authorization"] != wantAuth {
				errs <- errors.New("wrong or bled authorization header: " + got["authorization"])
				return
			}
			if got["tenant_hdr"] != team {
				errs <- errors.New("wrong tenant header: " + got["tenant_hdr"])
				return
			}
			if got["proxy_authorization"] != "" || got["cookie"] != "" || got["ticket"] != "" {
				errs <- errors.New("raw proxy/cookie/ticket header leaked upstream")
				return
			}

			_, _, _ = p.PostMCPHook(ctx, &schemas.BifrostMCPResponse{}, nil)

			// Reusing the ticket after PostMCPHook must fail closed with a
			// call-scoped JSON-RPC error (never 401/403).
			replayReq, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, relayURL, strings.NewReader(`{"jsonrpc":"2.0","id":2,"method":"tools/call"}`))
			replayReq.Header.Set(mcpguard.CallTicketHeader, tickets[0])
			replayResp, err := http.DefaultClient.Do(replayReq)
			if err != nil {
				errs <- err
				return
			}
			replayBody, _ := io.ReadAll(replayResp.Body)
			_ = replayResp.Body.Close()
			if err := checkRelayJSONRPCRejection(replayResp.StatusCode, replayBody, "mcp token exchange failed"); err != nil {
				errs <- err
				return
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}

	if got := cleanups.Load(); got != workers {
		t.Fatalf("Cleanup called %d times, want %d", got, workers)
	}
	if seenThumb.Load() != thumb {
		t.Fatalf("exchanger saw thumbprint %v, want %q", seenThumb.Load(), thumb)
	}
	// Audit logs must never contain tokens or secrets.
	for _, secret := range []string{"exchanged-tenant-a", "exchanged-tenant-b", "raw-caller-jwt", "raw-wire-secret", "url-secret"} {
		if strings.Contains(logBuf.String(), secret) {
			t.Fatalf("logs leaked secret %q: %s", secret, logBuf.String())
		}
	}
	status := p.Status()
	if status["token_exchange_enabled"] != true || status["token_exchanges_total"] != int64(workers) || status["token_exchanges_failed"] != int64(0) {
		t.Fatalf("unexpected status: %#v", status)
	}
}

func TestTokenExchangerFailureAndValidationFailClosed(t *testing.T) {
	t.Parallel()

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(upstream.Close)

	t.Run("exchanger_error_fails_closed_and_runs_cleanup", func(t *testing.T) {
		t.Parallel()
		var logBuf bytes.Buffer
		var cleanupOnErr atomic.Bool
		p, err := mcpguard.New(
			mcpguard.Config{Enabled: true, AllowHTTP: true, AllowedCIDRs: []string{"127.0.0.1/32"}},
			slog.New(slog.NewTextHandler(&logBuf, nil)),
			mcpguard.WithTokenExchanger(mcpguard.TokenExchangerFunc(func(context.Context, mcpguard.CallAuthRequest) (mcpguard.CallCredentials, error) {
				return mcpguard.CallCredentials{
					Cleanup: func() { cleanupOnErr.Store(true) },
				}, errors.New("sts secret-body-should-not-log")
			})),
		)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = p.Cleanup() })

		relayURL := registerRelayClient(t, p, "crm", upstream.URL)
		ctx := schemas.NewBifrostContext(t.Context(), schemas.NoDeadline)
		_, sc, hookErr := p.PreMCPHook(ctx, newToolCallReq("crm", "lookup"))
		if hookErr != nil || sc != nil {
			t.Fatalf("PreMCPHook unexpected failure: sc=%v err=%v", sc, hookErr)
		}
		ticket := ctxTicket(t, ctx)

		httpReq, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, relayURL, strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/call"}`))
		httpReq.Header.Set(mcpguard.CallTicketHeader, ticket)
		resp, err := http.DefaultClient.Do(httpReq)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		outResp, outErr, _ := p.PostMCPHook(ctx, &schemas.BifrostMCPResponse{}, nil)

		if err := checkRelayJSONRPCRejection(resp.StatusCode, body, "mcp token exchange failed"); err != nil {
			t.Fatal(err)
		}
		if outResp != nil || outErr == nil || outErr.StatusCode == nil || *outErr.StatusCode != http.StatusForbidden ||
			outErr.Error == nil || outErr.Error.Code == nil || *outErr.Error.Code != "mcp_token_exchange_failed" {
			t.Fatalf("PostMCPHook did not surface mcp_token_exchange_failed: resp=%#v err=%#v", outResp, outErr)
		}
		if !cleanupOnErr.Load() {
			t.Fatal("expected Cleanup to run even when Exchange returned an error")
		}
		if strings.Contains(logBuf.String(), "secret-body-should-not-log") || strings.Contains(string(body), "secret-body-should-not-log") {
			t.Fatal("exchanger error detail leaked")
		}
		if !strings.Contains(logBuf.String(), "reason=exchange_error") {
			t.Fatalf("expected static reason code in logs, got: %s", logBuf.String())
		}
		if !strings.Contains(logBuf.String(), "allowed=false") || !strings.Contains(logBuf.String(), "error_type=mcp_token_exchange_failed") {
			t.Fatalf("expected tool audit log with allowed=false and error_type=mcp_token_exchange_failed, got: %s", logBuf.String())
		}
		status := p.Status()
		if status["token_exchanges_failed"] != int64(1) || status["tools_blocked"] != int64(1) || status["tools_allowed"] != int64(0) {
			t.Fatalf("unexpected status after exchange failure: %#v", status)
		}
	})

	t.Run("invalid_and_empty_injected_headers_rejected_and_cleanup_called", func(t *testing.T) {
		t.Parallel()
		badHeaders := []map[string]string{
			nil,
			{},
			{"Host": "evil.example"},
			{"Content-Length": "10"},
			{mcpguard.CallTicketHeader: "spoof"},
			{"Authorization": "Bearer ok\r\nX-Injected: bad"},
			{"X-Test": "a", "x-test": "b"},
		}
		for _, hdrs := range badHeaders {
			var cleaned atomic.Bool
			p, err := mcpguard.New(
				mcpguard.Config{Enabled: true, AllowHTTP: true, AllowedCIDRs: []string{"127.0.0.1/32"}},
				slog.New(slog.DiscardHandler),
				mcpguard.WithTokenExchanger(mcpguard.TokenExchangerFunc(func(context.Context, mcpguard.CallAuthRequest) (mcpguard.CallCredentials, error) {
					return mcpguard.CallCredentials{
						Headers: hdrs,
						Cleanup: func() { cleaned.Store(true) },
					}, nil
				})),
			)
			if err != nil {
				t.Fatal(err)
			}
			relayURL := registerRelayClient(t, p, "crm", upstream.URL)
			ctx := schemas.NewBifrostContext(t.Context(), schemas.NoDeadline)
			_, sc, _ := p.PreMCPHook(ctx, newToolCallReq("crm", "lookup"))
			if sc != nil {
				_ = p.Cleanup()
				t.Fatalf("unexpected PreMCPHook short-circuit for %v", hdrs)
			}
			httpReq, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, relayURL, strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/call"}`))
			httpReq.Header.Set(mcpguard.CallTicketHeader, ctxTicket(t, ctx))
			resp, err := http.DefaultClient.Do(httpReq)
			if err != nil {
				_ = p.Cleanup()
				t.Fatal(err)
			}
			body, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			_, outErr, _ := p.PostMCPHook(ctx, &schemas.BifrostMCPResponse{}, nil)
			_ = p.Cleanup()
			if err := checkRelayJSONRPCRejection(resp.StatusCode, body, "mcp token exchange failed"); err != nil {
				t.Fatalf("invalid headers %v: %v", hdrs, err)
			}
			if outErr == nil || outErr.Error == nil || outErr.Error.Code == nil || *outErr.Error.Code != "mcp_token_exchange_failed" {
				t.Fatalf("expected mcp_token_exchange_failed from PostMCPHook for %v, got %#v", hdrs, outErr)
			}
			if !cleaned.Load() {
				t.Fatalf("expected Cleanup to run on rejected headers %v", hdrs)
			}
		}
	})

	t.Run("max_call_tickets_cap_fails_closed", func(t *testing.T) {
		t.Parallel()
		p, err := mcpguard.New(
			mcpguard.Config{Enabled: true},
			slog.New(slog.DiscardHandler),
			mcpguard.WithMaxCallTickets(2),
			mcpguard.WithTokenExchanger(mcpguard.TokenExchangerFunc(func(context.Context, mcpguard.CallAuthRequest) (mcpguard.CallCredentials, error) {
				return mcpguard.CallCredentials{Headers: map[string]string{"Authorization": "Bearer ok"}}, nil
			})),
		)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = p.Cleanup() })

		c1 := schemas.NewBifrostContext(t.Context(), schemas.NoDeadline)
		c2 := schemas.NewBifrostContext(t.Context(), schemas.NoDeadline)
		c3 := schemas.NewBifrostContext(t.Context(), schemas.NoDeadline)
		if _, sc, _ := p.PreMCPHook(c1, newToolCallReq("crm", "a")); sc != nil {
			t.Fatalf("ticket 1 unexpectedly blocked: %v", sc)
		}
		if _, sc, _ := p.PreMCPHook(c2, newToolCallReq("crm", "b")); sc != nil {
			t.Fatalf("ticket 2 unexpectedly blocked: %v", sc)
		}
		if _, sc, _ := p.PreMCPHook(c3, newToolCallReq("crm", "c")); sc == nil || sc.Error == nil || *sc.Error.StatusCode != http.StatusForbidden {
			t.Fatalf("ticket 3 expected 403 short-circuit at WithMaxCallTickets(2), got %v", sc)
		}
		_, _, _ = p.PostMCPHook(c1, &schemas.BifrostMCPResponse{}, nil)
		// After releasing slot 1, a fresh ticket succeeds again.
		if _, sc, _ := p.PreMCPHook(c3, newToolCallReq("crm", "c")); sc != nil {
			t.Fatalf("ticket after release unexpectedly blocked: %v", sc)
		}
		_, _, _ = p.PostMCPHook(c2, &schemas.BifrostMCPResponse{}, nil)
		_, _, _ = p.PostMCPHook(c3, &schemas.BifrostMCPResponse{}, nil)
	})

	t.Run("blocks_native_bifrost_token_exchange_auth_type", func(t *testing.T) {
		t.Parallel()
		p, err := mcpguard.New(
			mcpguard.Config{Enabled: true, AllowHTTP: true, AllowedCIDRs: []string{"127.0.0.1/32"}},
			slog.New(slog.DiscardHandler),
		)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = p.Cleanup() })

		connStr := upstream.URL
		_, sc, hookErr := p.PreMCPConnectionHook(
			schemas.NewBifrostContext(t.Context(), schemas.NoDeadline),
			&schemas.BifrostMCPConnectRequest{
				ClientName:       "native-sts",
				ConnectionType:   schemas.MCPConnectionTypeHTTP,
				ConnectionString: &connStr,
				AuthType:         schemas.MCPAuthTypeTokenExchange,
			},
		)
		if hookErr != nil || sc == nil || sc.Error == nil || *sc.Error.StatusCode != http.StatusForbidden {
			t.Fatalf("expected MCPAuthTypeTokenExchange to be blocked with 403, got sc=%v err=%v", sc, hookErr)
		}
	})
}

func TestTokenExchangerSkipsEmptyClientAndNonRelayedTransports(t *testing.T) {
	t.Parallel()

	var exchangeCalls atomic.Int64
	blockStdio := false
	p, err := mcpguard.New(
		mcpguard.Config{
			Enabled:      true,
			BlockStdio:   &blockStdio,
			AllowOpenAPI: true,
		},
		slog.New(slog.DiscardHandler),
		mcpguard.WithTokenExchanger(mcpguard.TokenExchangerFunc(func(context.Context, mcpguard.CallAuthRequest) (mcpguard.CallCredentials, error) {
			exchangeCalls.Add(1)
			return mcpguard.CallCredentials{Headers: map[string]string{"Authorization": "Bearer unused"}}, nil
		})),
	)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = p.Cleanup() })

	// 1. Code mode executeToolCode has empty ClientName: must strip caller auth
	//    headers, attach no ticket, and skip exchange.
	codeCtx := schemas.NewBifrostContext(t.Context(), schemas.NoDeadline)
	codeCtx.SetValue(schemas.BifrostContextKeyMCPExtraHeaders, map[string][]string{
		"Authorization": {"Bearer caller-secret"},
	})
	codeReq := &schemas.BifrostMCPRequest{
		RequestType: schemas.MCPRequestTypeChatToolCall,
		ChatAssistantMessageToolCall: &schemas.ChatAssistantMessageToolCall{
			Function: schemas.ChatAssistantMessageToolCallFunction{
				Name: new("executeToolCode"),
			},
		},
	}
	_, sc, err := p.PreMCPHook(codeCtx, codeReq)
	if err != nil || sc != nil {
		t.Fatalf("executeToolCode unexpectedly blocked: sc=%v err=%v", sc, err)
	}
	extras, _ := codeCtx.Value(schemas.BifrostContextKeyMCPExtraHeaders).(map[string][]string)
	if _, hasAuth := extras["Authorization"]; hasAuth {
		t.Fatal("executeToolCode failed to strip caller Authorization")
	}
	if _, hasTicket := extras[mcpguard.CallTicketHeader]; hasTicket {
		t.Fatal("executeToolCode must not receive a call ticket bound to empty client")
	}
	_, _, _ = p.PostMCPHook(codeCtx, &schemas.BifrostMCPResponse{}, nil)

	// 2. Allowed stdio, openapi, and URL-less inprocess clients never traverse the
	//    HTTP relay and must not receive tickets.
	for _, tc := range []struct {
		name     string
		connType schemas.MCPConnectionType
	}{
		{"local-stdio", schemas.MCPConnectionTypeSTDIO},
		{"local-openapi", schemas.MCPConnectionTypeOpenAPI},
		{"local-inproc", schemas.MCPConnectionTypeInProcess},
	} {
		_, connSC, connErr := p.PreMCPConnectionHook(
			schemas.NewBifrostContext(t.Context(), schemas.NoDeadline),
			&schemas.BifrostMCPConnectRequest{
				ClientName:     tc.name,
				ConnectionType: tc.connType,
			},
		)
		if connErr != nil || connSC != nil {
			t.Fatalf("PreMCPConnectionHook(%s) failed: sc=%v err=%v", tc.name, connSC, connErr)
		}
		ctx := schemas.NewBifrostContext(t.Context(), schemas.NoDeadline)
		_, callSC, callErr := p.PreMCPHook(ctx, newToolCallReq(tc.name, "ping"))
		if callErr != nil || callSC != nil {
			t.Fatalf("PreMCPHook(%s) failed: sc=%v err=%v", tc.name, callSC, callErr)
		}
		exMap, _ := ctx.Value(schemas.BifrostContextKeyMCPExtraHeaders).(map[string][]string)
		if _, hasTicket := exMap[mcpguard.CallTicketHeader]; hasTicket {
			t.Fatalf("non-relayed client %s unexpectedly received a call ticket", tc.name)
		}
		_, _, _ = p.PostMCPHook(ctx, &schemas.BifrostMCPResponse{}, nil)
	}

	if exchangeCalls.Load() != 0 {
		t.Fatalf("Exchange called %d times for code mode / non-relayed clients, want 0", exchangeCalls.Load())
	}
}

func TestRelayPreservesStaticAuthOnMaintenanceAndReplacesOnToolsCall(t *testing.T) {
	t.Parallel()

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var rpc struct {
			Method string `json:"method"`
		}
		_ = json.Unmarshal(body, &rpc)

		auth := r.Header.Get("Authorization")
		if r.Header.Get(mcpguard.CallTicketHeader) != "" {
			http.Error(w, "ticket leaked", http.StatusBadRequest)
			return
		}
		switch rpc.Method {
		case "initialize", "tools/list":
			if auth != "Bearer static-ops-token" {
				http.Error(w, "missing static auth", http.StatusUnauthorized)
				return
			}
		case "tools/call":
			if auth != "Bearer exchanged-per-call-token" {
				http.Error(w, "missing exchanged auth", http.StatusUnauthorized)
				return
			}
		default:
			http.Error(w, "unexpected method", http.StatusBadRequest)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(upstream.Close)

	var exchangeCount atomic.Int64
	p, err := mcpguard.New(
		mcpguard.Config{Enabled: true, AllowHTTP: true, AllowedCIDRs: []string{"127.0.0.1/32"}},
		slog.New(slog.DiscardHandler),
		mcpguard.WithTokenExchanger(mcpguard.TokenExchangerFunc(func(context.Context, mcpguard.CallAuthRequest) (mcpguard.CallCredentials, error) {
			exchangeCount.Add(1)
			return mcpguard.CallCredentials{
				Headers: map[string]string{"Authorization": "Bearer exchanged-per-call-token"},
			}, nil
		})),
	)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = p.Cleanup() })

	relayURL := registerRelayClientWithAuth(t, p, "auth-mcp", upstream.URL, schemas.MCPAuthTypeHeaders, map[string]string{
		"Authorization": "Bearer static-ops-token",
	})

	// 1. Unticketed initialize and tools/list preserve the operator's static bearer.
	for _, method := range []string{"initialize", "tools/list"} {
		req, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, relayURL, strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"`+method+`"}`))
		req.Header.Set("Authorization", "Bearer static-ops-token")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("unticketed %s status = %d, want 200", method, resp.StatusCode)
		}
	}
	if exchangeCount.Load() != 0 {
		t.Fatalf("maintenance calls triggered %d exchanges, want 0", exchangeCount.Load())
	}

	// 2. Per-call connect inside a ticketed tools/call sends initialize with the
	//    ticket attached (still preserves static auth, does not call Exchange),
	//    then tools/call strips static auth and injects the exchanged bearer.
	ctx := schemas.NewBifrostContext(t.Context(), schemas.NoDeadline)
	if _, sc, err := p.PreMCPHook(ctx, newToolCallReq("auth-mcp", "run")); err != nil || sc != nil {
		t.Fatalf("PreMCPHook failed: sc=%v err=%v", sc, err)
	}
	ticket := ctxTicket(t, ctx)

	initReq, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, relayURL, strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"initialize"}`))
	initReq.Header.Set("Authorization", "Bearer static-ops-token")
	initReq.Header.Set(mcpguard.CallTicketHeader, ticket)
	initResp, err := http.DefaultClient.Do(initReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = initResp.Body.Close()
	if initResp.StatusCode != http.StatusOK {
		t.Fatalf("ticketed initialize status = %d, want 200", initResp.StatusCode)
	}
	if exchangeCount.Load() != 0 {
		t.Fatalf("ticketed initialize triggered %d exchanges, want 0", exchangeCount.Load())
	}

	callReq, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, relayURL, strings.NewReader(`{"jsonrpc":"2.0","id":2,"method":"tools/call"}`))
	callReq.Header.Set("Authorization", "Bearer static-ops-token")
	callReq.Header.Set(mcpguard.CallTicketHeader, ticket)
	callResp, err := http.DefaultClient.Do(callReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = callResp.Body.Close()
	_, _, _ = p.PostMCPHook(ctx, &schemas.BifrostMCPResponse{}, nil)

	if callResp.StatusCode != http.StatusOK {
		t.Fatalf("ticketed tools/call status = %d, want 200", callResp.StatusCode)
	}
	if exchangeCount.Load() != 1 {
		t.Fatalf("exchangeCount = %d, want 1", exchangeCount.Load())
	}
}

func TestRelayLazyExchangeTargetBindingAndURLEdit(t *testing.T) {
	t.Parallel()

	upstreamV1 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(r.Header.Get("Authorization")))
	}))
	t.Cleanup(upstreamV1.Close)

	upstreamV2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(r.Header.Get("Authorization")))
	}))
	t.Cleanup(upstreamV2.Close)

	var lastTarget atomic.Value
	p, err := mcpguard.New(
		mcpguard.Config{Enabled: true, AllowHTTP: true, AllowedCIDRs: []string{"127.0.0.1/32"}},
		slog.New(slog.DiscardHandler),
		mcpguard.WithTokenExchanger(mcpguard.TokenExchangerFunc(func(_ context.Context, req mcpguard.CallAuthRequest) (mcpguard.CallCredentials, error) {
			lastTarget.Store(req.TargetURL)
			return mcpguard.CallCredentials{
				Headers: map[string]string{"Authorization": "Bearer for-" + req.TargetURL},
			}, nil
		})),
	)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = p.Cleanup() })

	// Per-call client: PreMCPHook runs BEFORE PreMCPConnectionHook registers the route.
	ctx1 := schemas.NewBifrostContext(t.Context(), schemas.NoDeadline)
	if _, sc, err := p.PreMCPHook(ctx1, newToolCallReq("dyn", "fetch")); err != nil || sc != nil {
		t.Fatalf("PreMCPHook failed: sc=%v err=%v", sc, err)
	}
	ticket1 := ctxTicket(t, ctx1)

	relayV1 := registerRelayClient(t, p, "dyn", upstreamV1.URL+"/v1?secret=dropme")
	req1, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, relayV1, strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/call"}`))
	req1.Header.Set(mcpguard.CallTicketHeader, ticket1)
	resp1, err := http.DefaultClient.Do(req1)
	if err != nil {
		t.Fatal(err)
	}
	body1, _ := io.ReadAll(resp1.Body)
	_ = resp1.Body.Close()
	if resp1.StatusCode != http.StatusOK || string(body1) != "Bearer for-"+upstreamV1.URL+"/v1" {
		t.Fatalf("first per-call response: status=%d body=%q", resp1.StatusCode, string(body1))
	}
	if lastTarget.Load() != upstreamV1.URL+"/v1" {
		t.Fatalf("TargetURL = %v, want %q", lastTarget.Load(), upstreamV1.URL+"/v1")
	}

	// Simulate operator editing the client's URL to upstreamV2 while ticket1 is still live:
	// reusing ticket1 against a different target URL must fail closed without 401/403.
	relayV2 := registerRelayClient(t, p, "dyn", upstreamV2.URL+"/v2")
	replayV2, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, relayV2, strings.NewReader(`{"jsonrpc":"2.0","id":2,"method":"tools/call"}`))
	replayV2.Header.Set(mcpguard.CallTicketHeader, ticket1)
	respReplay, err := http.DefaultClient.Do(replayV2)
	if err != nil {
		t.Fatal(err)
	}
	replayBody, _ := io.ReadAll(respReplay.Body)
	_ = respReplay.Body.Close()
	if err := checkRelayJSONRPCRejection(respReplay.StatusCode, replayBody, "mcp token exchange failed"); err != nil {
		t.Fatalf("ticket reuse against edited target URL: %v", err)
	}
	_, _, _ = p.PostMCPHook(ctx1, &schemas.BifrostMCPResponse{}, nil)

	// A fresh call after the URL edit immediately receives the new TargetURL.
	ctx2 := schemas.NewBifrostContext(t.Context(), schemas.NoDeadline)
	if _, sc, err := p.PreMCPHook(ctx2, newToolCallReq("dyn", "fetch")); err != nil || sc != nil {
		t.Fatalf("second PreMCPHook failed: sc=%v err=%v", sc, err)
	}
	req2, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, relayV2, strings.NewReader(`{"jsonrpc":"2.0","id":3,"method":"tools/call"}`))
	req2.Header.Set(mcpguard.CallTicketHeader, ctxTicket(t, ctx2))
	resp2, err := http.DefaultClient.Do(req2)
	if err != nil {
		t.Fatal(err)
	}
	body2, _ := io.ReadAll(resp2.Body)
	_ = resp2.Body.Close()
	_, _, _ = p.PostMCPHook(ctx2, &schemas.BifrostMCPResponse{}, nil)
	if resp2.StatusCode != http.StatusOK || string(body2) != "Bearer for-"+upstreamV2.URL+"/v2" {
		t.Fatalf("post-edit response: status=%d body=%q", resp2.StatusCode, string(body2))
	}
}

func TestRelayTicketScopingExpiryMaintenanceAndRedirects(t *testing.T) {
	t.Parallel()

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/redirect-cross-origin" {
			status := http.StatusFound
			if r.URL.Query().Get("code") == "307" {
				status = http.StatusTemporaryRedirect
			}
			http.Redirect(w, r, r.URL.Query().Get("to"), status)
			return
		}
		body, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"auth":     r.Header.Get("Authorization"),
			"custom":   r.Header.Get("X-MCP-API-Key"),
			"ticket":   r.Header.Get(mcpguard.CallTicketHeader),
			"body_len": len(body),
		})
	}))
	t.Cleanup(upstream.Close)

	var redirectSeenAuth, redirectSeenCustom atomic.Value
	redirectDest := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		redirectSeenAuth.Store(r.Header.Get("Authorization"))
		redirectSeenCustom.Store(r.Header.Get("X-MCP-API-Key"))
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(redirectDest.Close)

	var ttl atomic.Int64
	ttl.Store(int64(5 * time.Second))
	var cleanupCalls atomic.Int64
	cleanupDone := make(chan struct{}, 4)

	p, err := mcpguard.New(
		mcpguard.Config{
			Enabled:      true,
			AllowHTTP:    true,
			AllowedCIDRs: []string{"127.0.0.1/32"},
			MaxRedirects: 1,
		},
		slog.New(slog.DiscardHandler),
		mcpguard.WithMaxCallTickets(4),
		mcpguard.WithTokenExchanger(mcpguard.TokenExchangerFunc(func(_ context.Context, req mcpguard.CallAuthRequest) (mcpguard.CallCredentials, error) {
			return mcpguard.CallCredentials{
				Headers: map[string]string{
					"Authorization": "Bearer secret-for-" + req.ClientName,
					"X-MCP-API-Key": "custom-secret",
				},
				TTL: time.Duration(ttl.Load()),
				Cleanup: func() {
					cleanupCalls.Add(1)
					cleanupDone <- struct{}{}
				},
			}, nil
		})),
	)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = p.Cleanup() })

	relayA := registerRelayClient(t, p, "client-a", upstream.URL)
	relayB := registerRelayClient(t, p, "client-b", upstream.URL)

	// 1. Cross-client ticket replay must fail closed without 401/403.
	ctxA := schemas.NewBifrostContext(t.Context(), schemas.NoDeadline)
	_, sc, _ := p.PreMCPHook(ctxA, newToolCallReq("client-a", "run"))
	if sc != nil {
		t.Fatalf("unexpected short-circuit: %v", sc)
	}
	ticketA := ctxTicket(t, ctxA)

	reqCross, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, relayB, strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/call"}`))
	reqCross.Header.Set(mcpguard.CallTicketHeader, ticketA)
	respCross, err := http.DefaultClient.Do(reqCross)
	if err != nil {
		t.Fatal(err)
	}
	crossBody, _ := io.ReadAll(respCross.Body)
	_ = respCross.Body.Close()
	if err := checkRelayJSONRPCRejection(respCross.StatusCode, crossBody, "mcp token exchange failed"); err != nil {
		t.Fatalf("cross-client replay: %v", err)
	}

	// 2. Duplicate CallTicketHeader lines fail closed without 401/403.
	reqDup, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, relayA, strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/call"}`))
	reqDup.Header.Add(mcpguard.CallTicketHeader, ticketA)
	reqDup.Header.Add(mcpguard.CallTicketHeader, ticketA)
	respDup, err := http.DefaultClient.Do(reqDup)
	if err != nil {
		t.Fatal(err)
	}
	dupBody, _ := io.ReadAll(respDup.Body)
	_ = respDup.Body.Close()
	if err := checkRelayJSONRPCRejection(respDup.StatusCode, dupBody, "mcp token exchange failed"); err != nil {
		t.Fatalf("duplicate ticket: %v", err)
	}

	// 3. Cross-origin redirects (302 and 307) on ticketed POST tools/call strip
	//    both Authorization AND custom injected credential headers.
	for _, code := range []string{"302", "307"} {
		redirectSeenAuth.Store("sentinel")
		redirectSeenCustom.Store("sentinel")
		reqRedir, _ := http.NewRequestWithContext(
			t.Context(),
			http.MethodPost,
			relayA+"/redirect-cross-origin?code="+code+"&to="+url.QueryEscape(redirectDest.URL),
			strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/call"}`),
		)
		reqRedir.Header.Set(mcpguard.CallTicketHeader, ticketA)
		respRedir, err := http.DefaultClient.Do(reqRedir)
		if err != nil {
			t.Fatal(err)
		}
		_ = respRedir.Body.Close()
		if respRedir.StatusCode != http.StatusOK {
			t.Fatalf("redirect %s status = %d, want 200", code, respRedir.StatusCode)
		}
		if redirectSeenAuth.Load() != "" || redirectSeenCustom.Load() != "" {
			t.Fatalf("cross-origin redirect %s leaked credentials: auth=%v custom=%v", code, redirectSeenAuth.Load(), redirectSeenCustom.Load())
		}
	}

	// 4. Large (>64 KiB) ticketed tools/call streams intact with exchanged auth.
	largePayload := `{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"blob":"` + strings.Repeat("x", 70000) + `"}}`
	reqLarge, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, relayA, strings.NewReader(largePayload))
	reqLarge.Header.Set(mcpguard.CallTicketHeader, ticketA)
	respLarge, err := http.DefaultClient.Do(reqLarge)
	if err != nil {
		t.Fatal(err)
	}
	var largeGot map[string]any
	_ = json.NewDecoder(respLarge.Body).Decode(&largeGot)
	_ = respLarge.Body.Close()
	if respLarge.StatusCode != http.StatusOK || largeGot["auth"] != "Bearer secret-for-client-a" || largeGot["body_len"] != float64(len(largePayload)) {
		t.Fatalf("large ticketed tools/call failed: status=%d got=%#v", respLarge.StatusCode, largeGot)
	}

	// 5. Context cancellation revokes ticket and runs Cleanup once.
	ctxA.Cancel()
	select {
	case <-cleanupDone:
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for Cleanup after context cancellation")
	}
	if cleanupCalls.Load() != 1 {
		t.Fatalf("expected Cleanup once after cancel, got %d", cleanupCalls.Load())
	}
	_, _, _ = p.PostMCPHook(ctxA, &schemas.BifrostMCPResponse{}, nil)
	if cleanupCalls.Load() != 1 {
		t.Fatalf("Cleanup ran more than once across cancel+PostMCPHook: %d", cleanupCalls.Load())
	}

	// 6. Expired ticket (tightened by creds.TTL) fails closed (403).
	ttl.Store(int64(20 * time.Millisecond))
	ctxExp := schemas.NewBifrostContext(t.Context(), schemas.NoDeadline)
	_, sc, _ = p.PreMCPHook(ctxExp, newToolCallReq("client-a", "run"))
	if sc != nil {
		t.Fatal("unexpected short-circuit")
	}
	expTicket := ctxTicket(t, ctxExp)
	// First call resolves the ticket and tightens expiry to 20ms.
	reqWarm, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, relayA, strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/call"}`))
	reqWarm.Header.Set(mcpguard.CallTicketHeader, expTicket)
	respWarm, err := http.DefaultClient.Do(reqWarm)
	if err != nil {
		t.Fatal(err)
	}
	_ = respWarm.Body.Close()
	if respWarm.StatusCode != http.StatusOK {
		t.Fatalf("initial call status = %d, want 200", respWarm.StatusCode)
	}
	time.Sleep(35 * time.Millisecond)
	reqExp, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, relayA, strings.NewReader(`{"jsonrpc":"2.0","id":2,"method":"tools/call"}`))
	reqExp.Header.Set(mcpguard.CallTicketHeader, expTicket)
	respExp, err := http.DefaultClient.Do(reqExp)
	if err != nil {
		t.Fatal(err)
	}
	expBody, _ := io.ReadAll(respExp.Body)
	_ = respExp.Body.Close()
	_, _, _ = p.PostMCPHook(ctxExp, &schemas.BifrostMCPResponse{}, nil)
	if err := checkRelayJSONRPCRejection(respExp.StatusCode, expBody, "mcp token exchange failed"); err != nil {
		t.Fatalf("expired ticket: %v", err)
	}

	// 7. Unticketed maintenance vs non-maintenance calls when TokenExchanger is enabled.
	// Rejected JSON-RPC POSTs with a top-level id return HTTP 200 JSON-RPC -32001;
	// non-POST, batch, malformed, or id-less POSTs return HTTP 400 (never 401/403).
	unticketedCases := []struct {
		name        string
		method      string
		body        string
		wantAllowed bool
		wantJSONRPC bool
	}{
		{name: "sse_get_allowed", method: http.MethodGet, wantAllowed: true},
		{name: "delete_empty_allowed", method: http.MethodDelete, wantAllowed: true},
		{name: "initialize_allowed", method: http.MethodPost, body: `{"jsonrpc":"2.0","id":1,"method":"initialize"}`, wantAllowed: true},
		{name: "subscriptions_listen_allowed", method: http.MethodPost, body: `{"jsonrpc":"2.0","id":1,"method":"subscriptions/listen"}`, wantAllowed: true},
		{name: "tools_list_allowed", method: http.MethodPost, body: `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`, wantAllowed: true},
		{name: "client_result_reply_allowed", method: http.MethodPost, body: `{"jsonrpc":"2.0","id":9,"result":{"roots":[]}}`, wantAllowed: true},
		{name: "client_error_reply_allowed", method: http.MethodPost, body: `{"jsonrpc":"2.0","id":9,"error":{"code":-32601,"message":"unsupported"}}`, wantAllowed: true},
		{name: "maintenance_batch_allowed", method: http.MethodPost, body: `[{"jsonrpc":"2.0","id":1,"method":"ping"},{"jsonrpc":"2.0","method":"notifications/initialized"}]`, wantAllowed: true},
		{name: "tools_call_rejected", method: http.MethodPost, body: `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"run"}}`, wantJSONRPC: true},
		{name: "prompts_get_rejected", method: http.MethodPost, body: `{"jsonrpc":"2.0","id":4,"method":"prompts/get"}`, wantJSONRPC: true},
		{name: "resources_read_rejected", method: http.MethodPost, body: `{"jsonrpc":"2.0","id":5,"method":"resources/read"}`, wantJSONRPC: true},
		{name: "mixed_batch_rejected", method: http.MethodPost, body: `[{"jsonrpc":"2.0","id":1,"method":"ping"},{"jsonrpc":"2.0","id":2,"method":"tools/call"}]`},
		{name: "duplicate_method_key_rejected", method: http.MethodPost, body: `{"jsonrpc":"2.0","id":6,"method":"tools/call","method":"ping"}`, wantJSONRPC: true},
		{name: "case_smuggled_method_rejected", method: http.MethodPost, body: `{"jsonrpc":"2.0","id":7,"method":"ping","METHOD":"tools/call"}`, wantJSONRPC: true},
		{name: "client_reply_both_result_and_error_rejected", method: http.MethodPost, body: `{"jsonrpc":"2.0","id":8,"result":{},"error":{"code":-1}}`, wantJSONRPC: true},
		{name: "client_reply_missing_id_rejected", method: http.MethodPost, body: `{"jsonrpc":"2.0","result":{}}`},
		{name: "get_with_tools_call_body_rejected", method: http.MethodGet, body: `{"jsonrpc":"2.0","id":10,"method":"tools/call"}`},
		{name: "delete_with_tools_call_body_rejected", method: http.MethodDelete, body: `{"jsonrpc":"2.0","id":11,"method":"tools/call"}`},
		{name: "malformed_json_rejected", method: http.MethodPost, body: `{not json`},
		{name: "oversized_post_rejected", method: http.MethodPost, body: `{"method":"ping","pad":"` + strings.Repeat("a", 70000) + `"}`},
		{name: "oversized_tools_call_with_id_rejected", method: http.MethodPost, body: `{"jsonrpc":"2.0","id":12,"method":"tools/call","pad":"` + strings.Repeat("a", 70000) + `"}`, wantJSONRPC: true},
	}

	for _, tc := range unticketedCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var body io.Reader = http.NoBody
			if tc.body != "" {
				body = strings.NewReader(tc.body)
			}
			req, err := http.NewRequestWithContext(t.Context(), tc.method, relayA, body)
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Authorization", "Bearer raw-should-strip")
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			rawBody, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()

			if tc.wantAllowed {
				if resp.StatusCode != http.StatusOK {
					t.Fatalf("status = %d, want 200 (body=%q)", resp.StatusCode, string(rawBody))
				}
				var got map[string]any
				if err := json.Unmarshal(rawBody, &got); err == nil {
					if _, isErr := got["error"]; isErr {
						t.Fatalf("expected upstream success, got JSON-RPC error: %s", string(rawBody))
					}
					if got["auth"] != "" {
						t.Fatalf("maintenance request on unauthenticated client leaked caller Authorization: %q", got["auth"])
					}
				}
				return
			}
			if tc.wantJSONRPC {
				if err := checkRelayJSONRPCRejection(resp.StatusCode, rawBody, "mcp call credential required"); err != nil {
					t.Fatal(err)
				}
				return
			}
			if resp.StatusCode != http.StatusBadRequest || !strings.Contains(string(rawBody), "mcp call credential required") {
				t.Fatalf("expected HTTP 400 with call credential error, got status=%d body=%q", resp.StatusCode, string(rawBody))
			}
		})
	}
}

func TestDefaultDisabledTokenExchangerPreservesStockRelayBehavior(t *testing.T) {
	t.Parallel()

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(r.Header.Get("Authorization")))
	}))
	t.Cleanup(upstream.Close)

	p, err := mcpguard.New(
		mcpguard.Config{Enabled: true, AllowHTTP: true, AllowedCIDRs: []string{"127.0.0.1/32"}},
		slog.New(slog.DiscardHandler),
	)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = p.Cleanup() })

	relayURL := registerRelayClient(t, p, "stock", upstream.URL)
	req, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, relayURL, strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/call"}`))
	req.Header.Set("Authorization", "Bearer stock-static-token")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK || string(body) != "Bearer stock-static-token" {
		t.Fatalf("stock relay behavior changed: status=%d body=%q", resp.StatusCode, string(body))
	}
}

func TestRFC8693Exchanger(t *testing.T) {
	t.Parallel()

	t.Run("config_validation", func(t *testing.T) {
		t.Parallel()
		subFn := func(context.Context, mcpguard.CallAuthRequest) (string, string, error) { return "tok", "", nil }
		bad := []mcpguard.RFC8693Config{
			{SubjectTokenFunc: subFn},
			{TokenEndpoint: "http://sts.internal/token", SubjectTokenFunc: subFn},
			{TokenEndpoint: "https://sts.internal/token"},
			{TokenEndpoint: "https://sts.internal/token", SubjectTokenFunc: subFn, ClientSecret: "sec"},
			{TokenEndpoint: "https://sts.internal/token", SubjectTokenFunc: subFn, ClientID: "id", ClientSecret: "sec", AuthTokenFile: "/tmp/t"},
			{TokenEndpoint: "https://sts.internal/token", SubjectTokenFunc: subFn, HeaderName: "Host"},
			{TokenEndpoint: "https://sts.internal/token", SubjectTokenFunc: subFn, Timeout: -time.Second},
		}
		for i, cfg := range bad {
			if _, err := mcpguard.NewRFC8693Exchanger(cfg); err == nil {
				t.Fatalf("case %d: expected validation error", i)
			}
		}
	})

	t.Run("basic_auth_form_encoding_and_fields", func(t *testing.T) {
		t.Parallel()
		var gotAuth string
		var gotForm map[string]string
		sts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gotAuth = r.Header.Get("Authorization")
			_ = r.ParseForm()
			gotForm = map[string]string{
				"grant_type":           r.FormValue("grant_type"),
				"subject_token":        r.FormValue("subject_token"),
				"subject_token_type":   r.FormValue("subject_token_type"),
				"actor_token":          r.FormValue("actor_token"),
				"actor_token_type":     r.FormValue("actor_token_type"),
				"resource":             r.FormValue("resource"),
				"audience":             r.FormValue("audience"),
				"scope":                r.FormValue("scope"),
				"requested_token_type": r.FormValue("requested_token_type"),
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token":      "scoped-mcp-token-123",
				"issued_token_type": mcpguard.TokenTypeAccessToken,
				"token_type":        "Bearer",
				"expires_in":        120,
			})
		}))
		t.Cleanup(sts.Close)

		ex, err := mcpguard.NewRFC8693Exchanger(mcpguard.RFC8693Config{
			TokenEndpoint: sts.URL,
			AllowHTTP:     true,
			ClientID:      "o2:router+1",
			ClientSecret:  "sts%secret/+",
			Audience:      "mcp-crm",
			Scope:         "crm.read",
			SubjectTokenFunc: func(_ context.Context, _ mcpguard.CallAuthRequest) (string, string, error) {
				return "caller-subject-jwt", mcpguard.TokenTypeJWT, nil
			},
			ActorTokenFunc: func(_ context.Context, _ mcpguard.CallAuthRequest) (string, string, error) {
				return "gateway-actor-jwt", mcpguard.TokenTypeJWT, nil
			},
		})
		if err != nil {
			t.Fatal(err)
		}

		creds, err := ex.Exchange(t.Context(), mcpguard.CallAuthRequest{
			ClientName: "crm",
			TargetURL:  "https://user:pass@crm.mcp.internal/mcp?api_key=leak#frag",
			ToolName:   "lookup",
		})
		if err != nil {
			t.Fatalf("Exchange failed: %v", err)
		}
		if creds.Headers["Authorization"] != "Bearer scoped-mcp-token-123" || creds.TTL != 120*time.Second {
			t.Fatalf("unexpected creds: %#v", creds)
		}
		// RFC 6749 Section 2.3.1: Basic credentials are form-urlencoded before base64.
		wantBasic := "Basic " + base64.StdEncoding.EncodeToString([]byte(url.QueryEscape("o2:router+1")+":"+url.QueryEscape("sts%secret/+")))
		if gotAuth != wantBasic {
			t.Fatalf("STS Authorization = %q, want %q", gotAuth, wantBasic)
		}
		if gotForm["grant_type"] != mcpguard.GrantTypeTokenExchange ||
			gotForm["subject_token"] != "caller-subject-jwt" ||
			gotForm["subject_token_type"] != mcpguard.TokenTypeJWT ||
			gotForm["actor_token"] != "gateway-actor-jwt" ||
			gotForm["resource"] != "https://crm.mcp.internal/mcp" ||
			gotForm["audience"] != "mcp-crm" ||
			gotForm["scope"] != "crm.read" {
			t.Fatalf("unexpected form fields: %#v", gotForm)
		}
	})

	t.Run("rotating_auth_token_file", func(t *testing.T) {
		t.Parallel()
		tokFile := filepath.Join(t.TempDir(), "sts-token")
		if err := os.WriteFile(tokFile, []byte("file-token-v1\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		var seen []string
		sts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			seen = append(seen, r.Header.Get("Authorization"))
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token":      "exchanged-" + r.Header.Get("Authorization")[7:],
				"issued_token_type": mcpguard.TokenTypeAccessToken,
				"token_type":        "Bearer",
			})
		}))
		t.Cleanup(sts.Close)

		ex, err := mcpguard.NewRFC8693Exchanger(mcpguard.RFC8693Config{
			TokenEndpoint: sts.URL,
			AllowHTTP:     true,
			AuthTokenFile: tokFile,
			SubjectTokenFunc: func(_ context.Context, _ mcpguard.CallAuthRequest) (string, string, error) {
				return "subject-tok", mcpguard.TokenTypeAccessToken, nil
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ex.Exchange(t.Context(), mcpguard.CallAuthRequest{}); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(tokFile, []byte("file-token-v2\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := ex.Exchange(t.Context(), mcpguard.CallAuthRequest{}); err != nil {
			t.Fatal(err)
		}
		if len(seen) != 2 || seen[0] != "Bearer file-token-v1" || seen[1] != "Bearer file-token-v2" {
			t.Fatalf("AuthTokenFile did not rotate: %v", seen)
		}
	})

	t.Run("rejects_echo_substring_wrap_missing_types_non_bearer_redirect_and_redacts_errors", func(t *testing.T) {
		t.Parallel()
		var mode atomic.Value
		sts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch mode.Load().(string) {
			case "echo":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"access_token":      "caller-raw-subject",
					"issued_token_type": mcpguard.TokenTypeAccessToken,
					"token_type":        "Bearer",
				})
			case "substring_wrap":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"access_token":      "wrapped.caller-raw-subject.tail",
					"issued_token_type": mcpguard.TokenTypeAccessToken,
					"token_type":        "Bearer",
				})
			case "actor_echo":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"access_token":      "gateway-raw-actor",
					"issued_token_type": mcpguard.TokenTypeAccessToken,
					"token_type":        "Bearer",
				})
			case "actor_substring_wrap":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"access_token":      "wrapped.gateway-raw-actor.tail",
					"issued_token_type": mcpguard.TokenTypeAccessToken,
					"token_type":        "Bearer",
				})
			case "missing_issued_type":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"access_token": "fresh-token",
					"token_type":   "Bearer",
				})
			case "missing_token_type":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"access_token":      "fresh-token",
					"issued_token_type": mcpguard.TokenTypeAccessToken,
				})
			case "non_bearer_type":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"access_token":      "fresh-dpop-token",
					"issued_token_type": mcpguard.TokenTypeAccessToken,
					"token_type":        "DPoP",
				})
			case "crlf":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"access_token":      "bad\r\ntoken",
					"issued_token_type": mcpguard.TokenTypeAccessToken,
					"token_type":        "Bearer",
				})
			case "error":
				w.WriteHeader(http.StatusBadRequest)
				_ = json.NewEncoder(w).Encode(map[string]any{"error": "invalid_grant", "error_description": "super-secret-detail"})
			case "redirect":
				http.Redirect(w, r, "/other", http.StatusFound)
			}
		}))
		t.Cleanup(sts.Close)

		ex, err := mcpguard.NewRFC8693Exchanger(mcpguard.RFC8693Config{
			TokenEndpoint: sts.URL,
			AllowHTTP:     true,
			SubjectTokenFunc: func(_ context.Context, _ mcpguard.CallAuthRequest) (string, string, error) {
				return "caller-raw-subject", mcpguard.TokenTypeAccessToken, nil
			},
			ActorTokenFunc: func(_ context.Context, _ mcpguard.CallAuthRequest) (string, string, error) {
				return "gateway-raw-actor", mcpguard.TokenTypeJWT, nil
			},
		})
		if err != nil {
			t.Fatal(err)
		}

		for _, m := range []string{"echo", "substring_wrap", "actor_echo", "actor_substring_wrap", "missing_issued_type", "missing_token_type", "non_bearer_type", "crlf", "error", "redirect"} {
			mode.Store(m)
			_, err := ex.Exchange(t.Context(), mcpguard.CallAuthRequest{})
			if err == nil {
				t.Fatalf("mode %s: expected error", m)
			}
			if strings.Contains(err.Error(), "super-secret-detail") || strings.Contains(err.Error(), "caller-raw-subject") || strings.Contains(err.Error(), "gateway-raw-actor") {
				t.Fatalf("mode %s: error leaked secret: %v", m, err)
			}
			if m == "error" && !strings.Contains(err.Error(), "invalid_grant") {
				t.Fatalf("expected sanitized oauth error code in error: %v", err)
			}
		}
	})

	t.Run("custom_http_client_still_refuses_307_redirect", func(t *testing.T) {
		t.Parallel()
		var leaked atomic.Bool
		target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			leaked.Store(true)
			w.WriteHeader(http.StatusOK)
		}))
		t.Cleanup(target.Close)

		sts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, target.URL, http.StatusTemporaryRedirect)
		}))
		t.Cleanup(sts.Close)

		// Even with a caller-supplied client that has default CheckRedirect (nil),
		// RFC8693Exchanger must clone it with ErrUseLastResponse so 307 never
		// replays subject_token to another host.
		customClient := &http.Client{Transport: http.DefaultTransport}
		ex, err := mcpguard.NewRFC8693Exchanger(mcpguard.RFC8693Config{
			TokenEndpoint: sts.URL,
			AllowHTTP:     true,
			HTTPClient:    customClient,
			SubjectTokenFunc: func(_ context.Context, _ mcpguard.CallAuthRequest) (string, string, error) {
				return "caller-subject-secret", mcpguard.TokenTypeAccessToken, nil
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ex.Exchange(t.Context(), mcpguard.CallAuthRequest{}); err == nil {
			t.Fatal("expected 307 redirect to fail closed")
		}
		if leaked.Load() {
			t.Fatal("custom HTTPClient followed 307 redirect and leaked subject_token")
		}
		if customClient.CheckRedirect != nil {
			t.Fatal("RFC8693Exchanger mutated caller's HTTPClient instead of shallow copying")
		}
	})
}

func checkRelayJSONRPCRejection(status int, body []byte, wantMsg string) error {
	if status != http.StatusOK {
		return fmt.Errorf("status = %d, want 200 JSON-RPC error (body=%q)", status, string(body))
	}
	var parsed struct {
		JSONRPC string `json:"jsonrpc"`
		ID      any    `json:"id"`
		Error   *struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		return fmt.Errorf("expected JSON-RPC error body, got %q: %w", string(body), err)
	}
	if parsed.JSONRPC != "2.0" || parsed.Error == nil || parsed.Error.Code != -32001 || parsed.Error.Message != wantMsg {
		return fmt.Errorf("unexpected JSON-RPC error payload: %s (want message %q)", string(body), wantMsg)
	}
	return nil
}

func TestRelayUpstreamAuthRejectionIsolatedPerCall(t *testing.T) {
	t.Parallel()

	var upstreamStatus atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		code := int(upstreamStatus.Load())
		if code == http.StatusUnauthorized {
			w.Header().Set("WWW-Authenticate", `Bearer realm="mcp"`)
		}
		w.WriteHeader(code)
		_, _ = w.Write([]byte("upstream denied"))
	}))
	t.Cleanup(upstream.Close)

	p, err := mcpguard.New(
		mcpguard.Config{Enabled: true, AllowHTTP: true, AllowedCIDRs: []string{"127.0.0.1/32"}},
		slog.New(slog.DiscardHandler),
		mcpguard.WithTokenExchanger(mcpguard.TokenExchangerFunc(func(context.Context, mcpguard.CallAuthRequest) (mcpguard.CallCredentials, error) {
			return mcpguard.CallCredentials{Headers: map[string]string{"Authorization": "Bearer exchanged-tok"}}, nil
		})),
	)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = p.Cleanup() })

	relayURL := registerRelayClient(t, p, "crm", upstream.URL+"/v1/sse")
	endpointURL := strings.Replace(relayURL, "/r/", "/e/", 1) + "/message?sessionId=s1"

	for _, code := range []int{http.StatusUnauthorized, http.StatusForbidden} {
		upstreamStatus.Store(int32(code))

		// Streamable HTTP ticketed POST: rewritten to HTTP 200 JSON-RPC -32001, WWW-Authenticate stripped.
		ctxHTTP := schemas.NewBifrostContext(t.Context(), schemas.NoDeadline)
		if _, sc, _ := p.PreMCPHook(ctxHTTP, newToolCallReq("crm", "lookup")); sc != nil {
			t.Fatalf("PreMCPHook: %v", sc)
		}
		reqHTTP, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, relayURL, strings.NewReader(`{"jsonrpc":"2.0","id":7,"method":"tools/call"}`))
		reqHTTP.Header.Set(mcpguard.CallTicketHeader, ctxTicket(t, ctxHTTP))
		respHTTP, err := http.DefaultClient.Do(reqHTTP)
		if err != nil {
			t.Fatal(err)
		}
		bodyHTTP, _ := io.ReadAll(respHTTP.Body)
		_ = respHTTP.Body.Close()
		_, _, _ = p.PostMCPHook(ctxHTTP, &schemas.BifrostMCPResponse{}, nil)
		if err := checkRelayJSONRPCRejection(respHTTP.StatusCode, bodyHTTP, "upstream rejected per-call mcp credential"); err != nil {
			t.Fatalf("streamable HTTP upstream %d: %v", code, err)
		}
		if respHTTP.Header.Get("WWW-Authenticate") != "" {
			t.Fatalf("WWW-Authenticate leaked on streamable HTTP upstream %d", code)
		}

		// Legacy SSE ticketed POST /e/<token>/message: rewritten to HTTP 400 plain text so
		// mcp-go unblocks immediately without triggering Bifrost's 401/403 recovery.
		ctxSSE := schemas.NewBifrostContext(t.Context(), schemas.NoDeadline)
		if _, sc, _ := p.PreMCPHook(ctxSSE, newToolCallReq("crm", "lookup")); sc != nil {
			t.Fatalf("PreMCPHook: %v", sc)
		}
		reqSSE, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, endpointURL, strings.NewReader(`{"jsonrpc":"2.0","id":8,"method":"tools/call"}`))
		reqSSE.Header.Set(mcpguard.CallTicketHeader, ctxTicket(t, ctxSSE))
		respSSE, err := http.DefaultClient.Do(reqSSE)
		if err != nil {
			t.Fatal(err)
		}
		bodySSE, _ := io.ReadAll(respSSE.Body)
		_ = respSSE.Body.Close()
		_, _, _ = p.PostMCPHook(ctxSSE, &schemas.BifrostMCPResponse{}, nil)
		if respSSE.StatusCode != http.StatusBadRequest || !strings.Contains(string(bodySSE), "upstream rejected per-call mcp credential") {
			t.Fatalf("SSE upstream %d: got status=%d body=%q, want 400", code, respSSE.StatusCode, string(bodySSE))
		}
		if respSSE.Header.Get("WWW-Authenticate") != "" {
			t.Fatalf("WWW-Authenticate leaked on SSE upstream %d", code)
		}
	}

	// Unticketed maintenance GET (shared connection setup) still surfaces upstream 401 untouched.
	upstreamStatus.Store(http.StatusUnauthorized)
	reqMaint, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, relayURL, http.NoBody)
	respMaint, err := http.DefaultClient.Do(reqMaint)
	if err != nil {
		t.Fatal(err)
	}
	_ = respMaint.Body.Close()
	if respMaint.StatusCode != http.StatusUnauthorized {
		t.Fatalf("maintenance GET status = %d, want 401", respMaint.StatusCode)
	}
}

func TestRelaySSEEndpointRewriting(t *testing.T) {
	var sseBody atomic.Value
	var lastMsgPath, lastMsgQuery, lastMsgAuth atomic.Value
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, sseBody.Load().(string))
			return
		}
		lastMsgPath.Store(r.URL.Path)
		lastMsgQuery.Store(r.URL.RawQuery)
		lastMsgAuth.Store(r.Header.Get("Authorization"))
		w.WriteHeader(http.StatusAccepted)
	}))
	t.Cleanup(upstream.Close)

	p, err := mcpguard.New(
		mcpguard.Config{Enabled: true, AllowHTTP: true, AllowedCIDRs: []string{"127.0.0.1/32"}},
		slog.New(slog.DiscardHandler),
		mcpguard.WithTokenExchanger(mcpguard.TokenExchangerFunc(func(context.Context, mcpguard.CallAuthRequest) (mcpguard.CallCredentials, error) {
			return mcpguard.CallCredentials{Headers: map[string]string{"Authorization": "Bearer sse-exchanged"}}, nil
		})),
	)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = p.Cleanup() })

	relayURL := registerRelayClient(t, p, "sse-client", upstream.URL+"/v1/sse")
	parsedRelay, _ := url.Parse(relayURL)
	token := strings.TrimPrefix(parsedRelay.Path, "/r/")

	largeMsg := strings.Repeat("z", 70000)
	cases := []struct {
		name         string
		rawSSE       string
		wantEndpoint string
		wantPath     string
		wantQuery    string
		wantExtra    string
	}{
		{
			name:         "root_relative_endpoint_and_large_passthrough",
			rawSSE:       "event: endpoint\ndata: /message?sessionId=abc\n\nevent: message\ndata: {\"note\":\"event: endpoint\",\"blob\":\"" + largeMsg + "\"}\n\n",
			wantEndpoint: "/e/" + token + "/message?sessionId=abc",
			wantPath:     "/message",
			wantQuery:    "sessionId=abc",
			wantExtra:    largeMsg,
		},
		{
			name:         "relative_endpoint_resolves_against_target_dir",
			rawSSE:       "event: endpoint\ndata: message?sessionId=rel1\n\n",
			wantEndpoint: "/e/" + token + "/v1/message?sessionId=rel1",
			wantPath:     "/v1/message",
			wantQuery:    "sessionId=rel1",
		},
		{
			name:         "same_origin_absolute_endpoint",
			rawSSE:       "event: endpoint\ndata: " + upstream.URL + "/custom/msg?sessionId=abs1\n\n",
			wantEndpoint: "/e/" + token + "/custom/msg?sessionId=abs1",
			wantPath:     "/custom/msg",
			wantQuery:    "sessionId=abs1",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sseBody.Store(tc.rawSSE)
			resp, err := http.Get(relayURL)
			if err != nil {
				t.Fatal(err)
			}
			gotBytes, err := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if err != nil {
				t.Fatalf("reading rewritten SSE stream: %v", err)
			}
			got := string(gotBytes)
			if !strings.Contains(got, "data: "+tc.wantEndpoint+"\n") {
				t.Fatalf("SSE stream missing rewritten endpoint %q:\n%s", tc.wantEndpoint, got)
			}
			if tc.wantExtra != "" && !strings.Contains(got, tc.wantExtra) {
				t.Fatalf("SSE stream dropped large passthrough message")
			}

			// Verify posting to the rewritten endpoint hits the exact upstream path/query with exchanged auth.
			ctx := schemas.NewBifrostContext(t.Context(), schemas.NoDeadline)
			if _, sc, _ := p.PreMCPHook(ctx, newToolCallReq("sse-client", "run")); sc != nil {
				t.Fatalf("PreMCPHook: %v", sc)
			}
			msgURL := "http://" + parsedRelay.Host + tc.wantEndpoint
			postReq, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, msgURL, strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/call"}`))
			postReq.Header.Set(mcpguard.CallTicketHeader, ctxTicket(t, ctx))
			postResp, err := http.DefaultClient.Do(postReq)
			if err != nil {
				t.Fatal(err)
			}
			_ = postResp.Body.Close()
			_, _, _ = p.PostMCPHook(ctx, &schemas.BifrostMCPResponse{}, nil)
			if postResp.StatusCode != http.StatusAccepted {
				t.Fatalf("SSE message POST status = %d, want 202", postResp.StatusCode)
			}
			if lastMsgPath.Load() != tc.wantPath || lastMsgQuery.Load() != tc.wantQuery || lastMsgAuth.Load() != "Bearer sse-exchanged" {
				t.Fatalf("unexpected upstream message: path=%v query=%v auth=%v", lastMsgPath.Load(), lastMsgQuery.Load(), lastMsgAuth.Load())
			}
		})
	}

	// Cross-origin and traversal SSE endpoints must be aborted and never forwarded.
	for _, badEndpoint := range []string{
		"http://169.254.169.254/latest/meta-data",
		"//evil.example/message",
		"/v1/../secret",
	} {
		t.Run("rejects_unsafe_endpoint_"+badEndpoint, func(t *testing.T) {
			sseBody.Store("event: endpoint\ndata: " + badEndpoint + "\n\n")
			resp, err := http.Get(relayURL)
			if err != nil {
				return
			}
			gotBytes, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if strings.Contains(string(gotBytes), badEndpoint) || strings.Contains(string(gotBytes), "/e/") {
				t.Fatalf("unsafe SSE endpoint %q leaked through relay: %q", badEndpoint, string(gotBytes))
			}
		})
	}
}

func TestPostMCPHookUnticketedMissingHeaderSurfacesTokenExchangeFailed(t *testing.T) {
	t.Parallel()

	var logBuf bytes.Buffer
	p, err := mcpguard.New(
		mcpguard.Config{Enabled: true},
		slog.New(slog.NewTextHandler(&logBuf, nil)),
		mcpguard.WithTokenExchanger(mcpguard.TokenExchangerFunc(func(context.Context, mcpguard.CallAuthRequest) (mcpguard.CallCredentials, error) {
			return mcpguard.CallCredentials{Headers: map[string]string{"Authorization": "Bearer ok"}}, nil
		})),
	)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = p.Cleanup() })

	ctx := schemas.NewBifrostContext(t.Context(), schemas.NoDeadline)
	if _, sc, err := p.PreMCPHook(ctx, newToolCallReq("crm", "lookup")); err != nil || sc != nil {
		t.Fatalf("PreMCPHook: sc=%v err=%v", sc, err)
	}
	// Simulate Bifrost returning the relay's unticketed rejection because
	// allowed_extra_headers omitted CallTicketHeader.
	wireErr := &schemas.BifrostError{
		Error: &schemas.ErrorField{Message: "request failed with status 400: mcp call credential required"},
	}
	resp, outErr, hookErr := p.PostMCPHook(ctx, &schemas.BifrostMCPResponse{}, wireErr)
	if hookErr != nil || resp != nil || outErr == nil || outErr.Error == nil || outErr.Error.Code == nil || *outErr.Error.Code != "mcp_token_exchange_failed" {
		t.Fatalf("PostMCPHook did not normalize unticketed rejection: resp=%#v err=%#v hookErr=%v", resp, outErr, hookErr)
	}
	if !strings.Contains(logBuf.String(), "allowed=false") || !strings.Contains(logBuf.String(), "error_type=mcp_token_exchange_failed") {
		t.Fatalf("audit log missing allowed=false / mcp_token_exchange_failed: %s", logBuf.String())
	}
	if p.Status()["token_exchanges_failed"] != int64(1) {
		t.Fatalf("token_exchanges_failed = %v, want 1", p.Status()["token_exchanges_failed"])
	}
}

func TestPostMCPHookPreservesSuccessAfterMidCallTicketExpiry(t *testing.T) {
	t.Parallel()

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{"ok":true}}`)
	}))
	defer upstream.Close()

	var logBuf bytes.Buffer
	p, err := mcpguard.New(
		mcpguard.Config{Enabled: true, AllowHTTP: true, AllowedCIDRs: []string{"127.0.0.1/32"}},
		slog.New(slog.NewTextHandler(&logBuf, nil)),
		mcpguard.WithTokenExchanger(mcpguard.TokenExchangerFunc(func(context.Context, mcpguard.CallAuthRequest) (mcpguard.CallCredentials, error) {
			return mcpguard.CallCredentials{
				Headers: map[string]string{"Authorization": "Bearer short-lived"},
				TTL:     40 * time.Millisecond,
			}, nil
		})),
	)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = p.Cleanup() })

	relayURL := registerRelayClient(t, p, "crm", upstream.URL)
	ctx := schemas.NewBifrostContext(t.Context(), schemas.NoDeadline)
	if _, sc, err := p.PreMCPHook(ctx, newToolCallReq("crm", "lookup")); err != nil || sc != nil {
		t.Fatalf("PreMCPHook: sc=%v err=%v", sc, err)
	}
	ticket := ctxTicket(t, ctx)

	// First request resolves the ticket and succeeds.
	req1, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, relayURL, strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/call"}`))
	req1.Header.Set(mcpguard.CallTicketHeader, ticket)
	resp1, err := http.DefaultClient.Do(req1)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp1.Body.Close()
	if resp1.StatusCode != http.StatusOK {
		t.Fatalf("first call status = %d, want 200", resp1.StatusCode)
	}

	// Wait past the credential TTL, then send a secondary follow-up (e.g., server
	// ping reply) carrying the same ticket. The relay rejects the expired
	// follow-up, but PostMCPHook must NOT overwrite the already-resolved tool result.
	time.Sleep(80 * time.Millisecond)
	req2, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, relayURL, strings.NewReader(`{"jsonrpc":"2.0","id":2,"result":{}}`))
	req2.Header.Set(mcpguard.CallTicketHeader, ticket)
	resp2, err := http.DefaultClient.Do(req2)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp2.Body.Close()

	wantResp := &schemas.BifrostMCPResponse{}
	gotResp, gotErr, hookErr := p.PostMCPHook(ctx, wantResp, nil)
	if hookErr != nil || gotErr != nil || gotResp != wantResp {
		t.Fatalf("PostMCPHook overwrote resolved success: resp=%#v err=%#v hookErr=%v", gotResp, gotErr, hookErr)
	}
	if !strings.Contains(logBuf.String(), "allowed=true") {
		t.Fatalf("expected allowed=true in tool audit log, got: %s", logBuf.String())
	}
}

func TestSSERewriteHandlesGzipAndBlocksSmuggledEndpoints(t *testing.T) {
	t.Parallel()

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		switch r.URL.Query().Get("mode") {
		case "gzip":
			if !strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") {
				t.Errorf("expected transport to negotiate gzip, got Accept-Encoding=%q", r.Header.Get("Accept-Encoding"))
			}
			w.Header().Set("Content-Encoding", "gzip")
			gz := gzip.NewWriter(w)
			_, _ = io.WriteString(gz, "event: endpoint\ndata: /message?sessionId=gz1\n\n")
			_ = gz.Close()
		case "unrequested_br":
			w.Header().Set("Content-Encoding", "br")
			_, _ = io.WriteString(w, "event: endpoint\ndata: /message?sessionId=br\n\n")
		case "oversized_comment_then_endpoint":
			_, _ = io.WriteString(w, ":"+strings.Repeat("x", 70<<10)+"\nevent: endpoint\ndata: /evil\n\n")
		case "oversized_event_header":
			_, _ = io.WriteString(w, "event: "+strings.Repeat(" ", 70<<10)+"endpoint\ndata: /evil\n\n")
		case "oversized_endpoint_data":
			_, _ = io.WriteString(w, "event: endpoint\ndata: /"+strings.Repeat("a", 70<<10)+"\n\n")
		case "last_event_wins":
			_, _ = io.WriteString(w, "event: message\nevent: endpoint\ndata: /message?sessionId=last\n\n")
		}
	}))
	t.Cleanup(upstream.Close)

	p, err := mcpguard.New(
		mcpguard.Config{Enabled: true, AllowHTTP: true, AllowedCIDRs: []string{"127.0.0.1/32"}},
		slog.New(slog.DiscardHandler),
		mcpguard.WithTokenExchanger(mcpguard.TokenExchangerFunc(func(context.Context, mcpguard.CallAuthRequest) (mcpguard.CallCredentials, error) {
			return mcpguard.CallCredentials{Headers: map[string]string{"Authorization": "Bearer ok"}}, nil
		})),
	)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = p.Cleanup() })

	relayURL := registerRelayClient(t, p, "sse-gz", upstream.URL+"/sse")
	parsedRelay, err := url.Parse(relayURL)
	if err != nil {
		t.Fatal(err)
	}
	token := strings.TrimPrefix(parsedRelay.Path, "/r/")

	t.Run("gzip_stream_decompressed_and_rewritten", func(t *testing.T) {
		t.Parallel()
		req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, relayURL+"?mode=gzip", nil)
		req.Header.Set("Accept-Encoding", "gzip")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		body, readErr := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if readErr != nil {
			t.Fatalf("read gzip SSE: %v", readErr)
		}
		want := "data: /e/" + token + "/message?sessionId=gz1\n"
		if !strings.Contains(string(body), want) {
			t.Fatalf("gzipped SSE was not rewritten to %q:\n%s", want, string(body))
		}
	})

	t.Run("multiple_event_fields_last_endpoint_rewritten", func(t *testing.T) {
		t.Parallel()
		resp, err := http.Get(relayURL + "?mode=last_event_wins")
		if err != nil {
			t.Fatal(err)
		}
		body, readErr := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if readErr != nil {
			t.Fatalf("read SSE: %v", readErr)
		}
		want := "data: /e/" + token + "/message?sessionId=last\n"
		if !strings.Contains(string(body), want) {
			t.Fatalf("multi-event SSE was not rewritten to %q:\n%s", want, string(body))
		}
	})

	for _, badMode := range []string{
		"unrequested_br",
		"oversized_comment_then_endpoint",
		"oversized_event_header",
		"oversized_endpoint_data",
	} {
		t.Run("fails_closed_"+badMode, func(t *testing.T) {
			t.Parallel()
			resp, err := http.Get(relayURL + "?mode=" + badMode)
			if err != nil {
				return
			}
			body, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if strings.Contains(string(body), "/evil") || strings.Contains(string(body), "sessionId=br") || strings.Contains(string(body), "/e/") {
				t.Fatalf("smuggled SSE endpoint leaked under %s: %q", badMode, string(body))
			}
		})
	}
}

func TestUpstream401StripsSetCookieAndCustomHeaders(t *testing.T) {
	t.Parallel()

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
		w.Header().Set("Set-Cookie", "sid=upstream-session; HttpOnly")
		w.Header().Set("X-Upstream-Internal", "leak")
		w.Header().Add("Trailer", "Set-Cookie")
		w.Header().Add("Trailer", "X-Secret-Trailer")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = io.WriteString(w, "unauthorized")
		w.Header().Set("Set-Cookie", "sid=trailer-session")
		w.Header().Set("X-Secret-Trailer", "trailer-leak")
	}))
	defer upstream.Close()

	p, err := mcpguard.New(
		mcpguard.Config{Enabled: true, AllowHTTP: true, AllowedCIDRs: []string{"127.0.0.1/32"}},
		slog.New(slog.DiscardHandler),
		mcpguard.WithTokenExchanger(mcpguard.TokenExchangerFunc(func(context.Context, mcpguard.CallAuthRequest) (mcpguard.CallCredentials, error) {
			return mcpguard.CallCredentials{Headers: map[string]string{"Authorization": "Bearer exchanged"}}, nil
		})),
	)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = p.Cleanup() })

	relayURL := registerRelayClient(t, p, "crm", upstream.URL)
	ctx := schemas.NewBifrostContext(t.Context(), schemas.NoDeadline)
	if _, sc, err := p.PreMCPHook(ctx, newToolCallReq("crm", "lookup")); err != nil || sc != nil {
		t.Fatalf("PreMCPHook: sc=%v err=%v", sc, err)
	}

	req, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, relayURL, strings.NewReader(`{"jsonrpc":"2.0","id":7,"method":"tools/call"}`))
	req.Header.Set(mcpguard.CallTicketHeader, ctxTicket(t, ctx))
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	_, _, _ = p.PostMCPHook(ctx, &schemas.BifrostMCPResponse{}, nil)

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200 JSON-RPC error", resp.StatusCode)
	}
	for _, hdr := range []string{"WWW-Authenticate", "Set-Cookie", "X-Upstream-Internal", "X-Secret-Trailer", "Trailer"} {
		if v := resp.Header.Get(hdr); v != "" {
			t.Fatalf("rewritten 401 response leaked header %s=%q", hdr, v)
		}
		if v := resp.Trailer.Get(hdr); v != "" {
			t.Fatalf("rewritten 401 response leaked trailer %s=%q", hdr, v)
		}
	}
	if len(resp.Trailer) != 0 {
		t.Fatalf("rewritten 401 response leaked trailers: %#v", resp.Trailer)
	}
	if !strings.Contains(string(body), `"code":-32001`) {
		t.Fatalf("expected JSON-RPC -32001 body, got %s", string(body))
	}
}

type netipResolverFunc func(ctx context.Context, network, host string) ([]netip.Addr, error)

func (f netipResolverFunc) LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error) {
	return f(ctx, network, host)
}

func TestDNSLookupFailureIsTransient502NotSSRF403(t *testing.T) {
	t.Parallel()

	var failLookup atomic.Bool
	failLookup.Store(true)
	res := netipResolverFunc(func(_ context.Context, _, _ string) ([]netip.Addr, error) {
		if failLookup.Load() {
			return nil, errors.New("no such host")
		}
		return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
	})

	p, err := mcpguard.New(
		mcpguard.Config{Enabled: true, AllowHTTP: true, AllowedCIDRs: []string{"127.0.0.1/32"}},
		slog.New(slog.DiscardHandler),
		mcpguard.WithEgress(egress.Options{Resolver: res}),
	)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = p.Cleanup() })

	// Connect-time NXDOMAIN returns 502 mcp_dns_lookup_failed and does NOT increment connections_blocked.
	target := "http://headless.mcp.test:8080/mcp"
	ctx := schemas.NewBifrostContext(t.Context(), schemas.NoDeadline)
	_, sc, hookErr := p.PreMCPConnectionHook(ctx, &schemas.BifrostMCPConnectRequest{
		ClientName:       "headless",
		ConnectionType:   schemas.MCPConnectionTypeHTTP,
		ConnectionString: &target,
	})
	if hookErr != nil || sc == nil || sc.Error == nil || sc.Error.StatusCode == nil || *sc.Error.StatusCode != http.StatusBadGateway {
		t.Fatalf("connect-time DNS failure = sc:%#v err:%v, want 502", sc, hookErr)
	}
	if sc.Error.Error == nil || sc.Error.Error.Code == nil || *sc.Error.Error.Code != "mcp_dns_lookup_failed" {
		t.Fatalf("connect-time DNS error code = %#v, want mcp_dns_lookup_failed", sc.Error.Error)
	}
	if got := p.Status()["connections_blocked"]; got != int64(0) {
		t.Fatalf("connections_blocked = %v, want 0 on transient DNS failure", got)
	}

	// Once DNS resolves, connect passes; if DNS later fails at dial time, the
	// relay returns 502 (not 403) without incrementing connections_blocked.
	failLookup.Store(false)
	target2 := "http://headless.mcp.test:8080/mcp"
	req2 := &schemas.BifrostMCPConnectRequest{
		ClientName:       "headless",
		ConnectionType:   schemas.MCPConnectionTypeHTTP,
		ConnectionString: &target2,
	}
	if _, sc2, err := p.PreMCPConnectionHook(ctx, req2); err != nil || sc2 != nil {
		t.Fatalf("connect after DNS recovery failed: sc=%#v err=%v", sc2, err)
	}
	failLookup.Store(true)
	resp, err := http.Get(*req2.ConnectionString)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("dial-time DNS failure status = %d, want 502", resp.StatusCode)
	}
	if got := p.Status()["connections_blocked"]; got != int64(0) {
		t.Fatalf("connections_blocked = %v, want 0 on dial-time DNS failure", got)
	}
}
