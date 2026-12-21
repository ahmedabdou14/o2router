package mcpguard_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/maximhq/bifrost/core/schemas"
	"go.opentelemetry.io/otel/attribute"

	"github.com/ahmedabdou14/o2router/internal/egress"
	"github.com/ahmedabdou14/o2router/internal/metrictest"
	"github.com/ahmedabdou14/o2router/plugin"
	"github.com/ahmedabdou14/o2router/plugins/mcpguard"
)

type funcResolver func(ctx context.Context, network, host string) ([]net.IP, error)

func (f funcResolver) LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error) {
	ips, err := f(ctx, network, host)
	out := make([]netip.Addr, 0, len(ips))
	for _, ip := range ips {
		addr, _ := netip.AddrFromSlice(ip)
		out = append(out, addr)
	}
	return out, err
}

type testIdentity struct {
	customerID string
	teamID     string
	vkID       string
	userID     string
}

func (i testIdentity) Credential() schemas.Credential { return schemas.Credential{} }
func (i testIdentity) Presented() bool {
	return i.customerID != "" || i.teamID != "" || i.vkID != "" || i.userID != ""
}

func (i testIdentity) User() *schemas.UserRef {
	if i.userID == "" {
		return nil
	}
	return &schemas.UserRef{ID: i.userID}
}

func (i testIdentity) VirtualKey() *schemas.EntityRef {
	if i.vkID == "" {
		return nil
	}
	return &schemas.EntityRef{ID: i.vkID}
}

func (i testIdentity) Teams() []schemas.EntityRef {
	if i.teamID == "" {
		return nil
	}
	return []schemas.EntityRef{{ID: i.teamID}}
}

func (i testIdentity) Customers() []schemas.EntityRef {
	if i.customerID == "" {
		return nil
	}
	return []schemas.EntityRef{{ID: i.customerID}}
}

func (i testIdentity) BusinessUnits() []schemas.EntityRef { return nil }
func (i testIdentity) Project() *schemas.EntityRef        { return nil }

type testGrant struct {
	id schemas.Identity
}

func (g *testGrant) Identity() schemas.Identity           { return g.id }
func (g *testGrant) Access() schemas.Access               { return nil }
func (g *testGrant) Limits() schemas.Limits               { return nil }
func (g *testGrant) SetIdentity(id schemas.Identity) bool { g.id = id; return true }
func (g *testGrant) SetAccess(schemas.Access) bool        { return false }
func (g *testGrant) SetLimits(schemas.Limits) bool        { return false }

func ctxWithIdentity(customer, team, vk, user string) *schemas.BifrostContext {
	bc := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
	if customer != "" || team != "" || vk != "" || user != "" {
		bc.SetGrant(&testGrant{id: testIdentity{
			customerID: customer,
			teamID:     team,
			vkID:       vk,
			userID:     user,
		}})
	}
	return bc
}

func discardLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func newTestPlugin(t *testing.T, cfg mcpguard.Config, opts ...mcpguard.Option) *mcpguard.Plugin {
	t.Helper()
	p, err := mcpguard.New(cfg, discardLogger(), opts...)
	if err != nil {
		t.Fatalf("mcpguard.New: %v", err)
	}
	t.Cleanup(func() {
		if err := p.Cleanup(); err != nil {
			t.Errorf("Cleanup: %v", err)
		}
	})
	return p
}

func TestNativeAuthModesRefusedBeforeRelay(t *testing.T) {
	t.Parallel()
	p := newTestPlugin(t, mcpguard.Config{AllowHTTP: true, AllowOpenAPI: true, AllowedCIDRs: []string{"127.0.0.1/32"}})
	for _, mode := range []schemas.MCPAuthType{schemas.MCPAuthTypeClientCredentials, schemas.MCPAuthTypeAWSSigV4} {
		for _, transport := range []schemas.MCPConnectionType{schemas.MCPConnectionTypeHTTP, schemas.MCPConnectionTypeSSE, schemas.MCPConnectionTypeOpenAPI} {
			const target = "http://127.0.0.1/mcp"
			req := &schemas.BifrostMCPConnectRequest{ConnectionType: transport, AuthType: mode, ConnectionString: new(target)}
			_, sc, err := p.PreMCPConnectionHook(nil, req)
			if err != nil || sc == nil || sc.Error == nil || sc.Error.Error == nil || sc.Error.Error.Code == nil || *sc.Error.Error.Code != "mcp_connection_blocked" || *req.ConnectionString != target {
				t.Fatalf("%s/%s: expected authentication refusal without URL rewrite", mode, transport)
			}
		}
	}
}

func TestSSRFBlockedTargetsAndStdio(t *testing.T) {
	t.Parallel()

	p := newTestPlugin(t, mcpguard.Config{
		Enabled:   true,
		AllowHTTP: true,
	})

	blockedURLs := []struct {
		name string
		url  string
	}{
		{"loopback_v4", "http://127.0.0.1:8080/mcp"},
		{"loopback_v6", "http://[::1]:8080/mcp"},
		{"rfc1918_10", "http://10.0.0.1/mcp"},
		{"rfc1918_172", "http://172.16.0.5/mcp"},
		{"ietf_protocol_assignments", "http://192.0.0.1/mcp"},
		{"rfc1918_192", "http://192.168.1.10/mcp"},
		{"rfc2544_benchmark", "http://198.18.0.1/mcp"},
		{"rfc2544_benchmark_upper", "http://198.19.255.254/mcp"},
		{"metadata_imds", "http://169.254.169.254/latest/meta-data/"},
		{"cgnat", "http://100.64.0.1/mcp"},
		{"alibaba_metadata", "http://100.100.100.200/latest/meta-data/"},
		{"ipv6_ula_imds", "http://[fd00:ec2::254]/latest/meta-data/"},
		{"unspecified_v4", "http://0.0.0.0:8080/mcp"},
		{"unspecified_v6", "http://[::]:8080/mcp"},
		{"multicast_v4", "http://224.0.0.1/mcp"},
		{"ipv4_mapped_v6", "http://[::ffff:127.0.0.1]:8080/mcp"},
		{"nat64_metadata", "http://[64:ff9b::169.254.169.254]/mcp"},
		{"6to4_loopback", "http://[2002:7f00:0001::1]/mcp"},
		{"ipv4_compatible_loopback", "http://[::7f00:1]/mcp"},
		{"documentation_v4", "http://192.0.2.10/mcp"},
		{"file_scheme", "file:///etc/passwd"},
		{"ftp_scheme", "ftp://example.com/mcp"},
	}

	for _, tc := range blockedURLs {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
			target := tc.url
			req := &schemas.BifrostMCPConnectRequest{
				ClientName:       "tenant-mcp",
				ConnectionType:   schemas.MCPConnectionTypeHTTP,
				ConnectionString: &target,
			}
			_, sc, err := p.PreMCPConnectionHook(ctx, req)
			if err != nil {
				t.Fatalf("unexpected hook error: %v", err)
			}
			if sc == nil || sc.Error == nil {
				t.Fatalf("expected %s (%s) to be blocked, but it was allowed (rewritten=%q)", tc.name, tc.url, *req.ConnectionString)
			}
			if sc.Error.StatusCode == nil || *sc.Error.StatusCode != http.StatusForbidden {
				t.Fatalf("expected 403 status, got %+v", sc.Error)
			}
			if *req.ConnectionString != tc.url {
				t.Fatalf("expected blocked URL not to be rewritten, got %q", *req.ConnectionString)
			}
		})
	}

	t.Run("stdio_blocked_by_default", func(t *testing.T) {
		t.Parallel()
		ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
		cmd := "/bin/sh"
		req := &schemas.BifrostMCPConnectRequest{
			ClientName:     "local-shell",
			ConnectionType: schemas.MCPConnectionTypeSTDIO,
			StdioCommand:   &cmd,
		}
		_, sc, err := p.PreMCPConnectionHook(ctx, req)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if sc == nil || sc.Error == nil || sc.Error.StatusCode == nil || *sc.Error.StatusCode != http.StatusForbidden {
			t.Fatalf("expected 403 stdio block, got %+v", sc)
		}
		if sc.Error.Error == nil || sc.Error.Error.Code == nil || *sc.Error.Error.Code != "mcp_stdio_blocked" {
			t.Fatalf("expected mcp_stdio_blocked code, got %+v", sc.Error)
		}
	})

	t.Run("stdio_allowed_when_explicitly_disabled", func(t *testing.T) {
		t.Parallel()
		pAllow := newTestPlugin(t, mcpguard.Config{
			Enabled:    true,
			BlockStdio: new(false),
		})
		ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
		cmd := "npx"
		req := &schemas.BifrostMCPConnectRequest{
			ClientName:     "local-tool",
			ConnectionType: schemas.MCPConnectionTypeSTDIO,
			StdioCommand:   &cmd,
		}
		_, sc, err := pAllow.PreMCPConnectionHook(ctx, req)
		if err != nil || sc != nil {
			t.Fatalf("expected stdio allowed, got sc=%+v err=%v", sc, err)
		}
	})

	t.Run("http_blocked_when_allow_http_false", func(t *testing.T) {
		t.Parallel()
		pHTTPS := newTestPlugin(t, mcpguard.Config{
			Enabled:      true,
			AllowHTTP:    false,
			AllowedCIDRs: []string{"127.0.0.1/32"},
		})
		ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
		target := "http://127.0.0.1:8080/mcp"
		req := &schemas.BifrostMCPConnectRequest{
			ClientName:       "plain-http",
			ConnectionType:   schemas.MCPConnectionTypeHTTP,
			ConnectionString: &target,
		}
		_, sc, err := pHTTPS.PreMCPConnectionHook(ctx, req)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if sc == nil || sc.Error == nil || *sc.Error.StatusCode != http.StatusForbidden {
			t.Fatalf("expected http scheme to be blocked when allow_http=false, got %+v", sc)
		}
	})

	// Mixed public + private DNS answer must be rejected because every IP must pass.
	t.Run("mixed_public_and_private_dns_blocked", func(t *testing.T) {
		t.Parallel()
		mixedResolver := funcResolver(func(_ context.Context, _, _ string) ([]net.IP, error) {
			return []net.IP{net.ParseIP("93.184.216.34"), net.ParseIP("10.0.0.5")}, nil
		})
		pMixed := newTestPlugin(t, mcpguard.Config{Enabled: true}, mcpguard.WithEgress(egress.Options{Resolver: mixedResolver}))
		ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
		target := "https://dual.example.test/mcp"
		req := &schemas.BifrostMCPConnectRequest{
			ClientName:       "dual-dns",
			ConnectionType:   schemas.MCPConnectionTypeHTTP,
			ConnectionString: &target,
		}
		_, sc, err := pMixed.PreMCPConnectionHook(ctx, req)
		if err != nil || sc == nil || *sc.Error.StatusCode != http.StatusForbidden {
			t.Fatalf("expected mixed public/private DNS answer to be blocked, got sc=%+v err=%v", sc, err)
		}
	})
}

func TestDNSRebindingBlockedAtDialTime(t *testing.T) {
	t.Parallel()

	var backendHit atomic.Bool
	secretBackend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		backendHit.Store(true)
		_, _ = io.WriteString(w, "internal-secret")
	}))
	defer secretBackend.Close()

	u, err := url.Parse(secretBackend.URL)
	if err != nil {
		t.Fatalf("parse backend URL: %v", err)
	}
	port := u.Port()

	// First lookup (during PreMCPConnectionHook) returns a public IP.
	// Second lookup (during actual relay dial) rebinds to 127.0.0.1.
	var lookups atomic.Int32
	rebindResolver := funcResolver(func(_ context.Context, _, host string) ([]net.IP, error) {
		if host != "rebind.evil.test" {
			return nil, fmt.Errorf("unexpected host %q", host)
		}
		if lookups.Add(1) == 1 {
			return []net.IP{net.ParseIP("93.184.216.34")}, nil
		}
		return []net.IP{net.ParseIP("127.0.0.1")}, nil
	})

	p := newTestPlugin(t, mcpguard.Config{
		Enabled:   true,
		AllowHTTP: true,
	}, mcpguard.WithEgress(egress.Options{Resolver: rebindResolver}))

	ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
	connStr := "http://rebind.evil.test:" + port + "/mcp"
	req := &schemas.BifrostMCPConnectRequest{
		ClientName:       "rebind-client",
		ConnectionType:   schemas.MCPConnectionTypeHTTP,
		ConnectionString: &connStr,
	}

	_, sc, err := p.PreMCPConnectionHook(ctx, req)
	if err != nil || sc != nil {
		t.Fatalf("expected initial connect hook to pass on public IP, got sc=%+v err=%v", sc, err)
	}
	if !strings.HasPrefix(*req.ConnectionString, "http://127.0.0.1:") || !strings.Contains(*req.ConnectionString, "/r/") {
		t.Fatalf("expected rewritten loopback relay URL, got %q", *req.ConnectionString)
	}

	resp, err := http.Get(*req.ConnectionString)
	if err != nil {
		t.Fatalf("GET relay URL failed: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusForbidden {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("expected 403 on DNS rebinding dial, got %d: %s", resp.StatusCode, string(body))
	}
	if backendHit.Load() {
		t.Fatal("secret internal backend was reached despite DNS rebinding protection")
	}
	if lookups.Load() < 2 {
		t.Fatalf("expected at least 2 DNS lookups (connect + dial), got %d", lookups.Load())
	}
	if blocked := p.Status()["connections_blocked"].(int64); blocked < 1 {
		t.Fatalf("expected connections_blocked >= 1 after DNS rebinding block, got %d", blocked)
	}
}

func TestRelayAllowlistedCIDRForwardsPathsHeadersAndSSE(t *testing.T) {
	t.Parallel()

	var upstreamHits atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamHits.Add(1)
		switch r.URL.Path {
		case "/base/echo":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"path":   r.URL.Path,
				"query":  r.URL.RawQuery,
				"header": r.Header.Get("X-Tenant-Trace"),
				"host":   r.Host,
			})
		case "/base/events":
			w.Header().Set("Content-Type", "text/event-stream")
			w.Header().Set("Cache-Control", "no-cache")
			flusher, ok := w.(http.Flusher)
			if !ok {
				http.Error(w, "no flusher", http.StatusInternalServerError)
				return
			}
			_, _ = io.WriteString(w, "event: message\ndata: chunk-1\n\n")
			flusher.Flush()
			_, _ = io.WriteString(w, "event: message\ndata: chunk-2\n\n")
			flusher.Flush()
		default:
			http.NotFound(w, r)
		}
	}))
	defer upstream.Close()

	p := newTestPlugin(t, mcpguard.Config{
		Enabled:      true,
		AllowHTTP:    true,
		AllowedCIDRs: []string{"127.0.0.1/32"},
	})

	ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
	connStr := upstream.URL + "/base?env=test"
	req := &schemas.BifrostMCPConnectRequest{
		ClientName:       "local-mcp",
		ConnectionType:   schemas.MCPConnectionTypeSSE,
		ConnectionString: &connStr,
	}
	_, sc, err := p.PreMCPConnectionHook(ctx, req)
	if err != nil || sc != nil {
		t.Fatalf("PreMCPConnectionHook failed: sc=%+v err=%v", sc, err)
	}
	if _, _, err := p.PostMCPConnectionHook(ctx, &schemas.BifrostMCPConnectResponse{}, nil); err != nil {
		t.Fatalf("PostMCPConnectionHook failed: %v", err)
	}
	relayBase := *req.ConnectionString
	if !strings.HasPrefix(relayBase, "http://127.0.0.1:") || !strings.Contains(relayBase, "/r/") {
		t.Fatalf("unexpected relay URL %q", relayBase)
	}

	// Verify path, query merging, and header forwarding.
	httpReq, err := http.NewRequest(http.MethodGet, relayBase+"/echo?extra=1", http.NoBody)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	httpReq.Header.Set("X-Tenant-Trace", "trace-42")
	resp, err := http.DefaultClient.Do(httpReq)
	if err != nil {
		t.Fatalf("relay echo GET: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("expected 200, got %d: %s", resp.StatusCode, string(body))
	}
	var got map[string]string
	if err := json.NewDecoder(resp.Body).Decode(&got); err != nil {
		t.Fatalf("decode echo response: %v", err)
	}
	if got["path"] != "/base/echo" {
		t.Fatalf("expected path /base/echo, got %q", got["path"])
	}
	if got["query"] != "env=test&extra=1" {
		t.Fatalf("expected merged query env=test&extra=1, got %q", got["query"])
	}
	if got["header"] != "trace-42" {
		t.Fatalf("expected forwarded header trace-42, got %q", got["header"])
	}

	// Verify SSE streaming passes through cleanly.
	sseResp, err := http.Get(relayBase + "/events")
	if err != nil {
		t.Fatalf("relay SSE GET: %v", err)
	}
	defer sseResp.Body.Close()
	if sseResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on SSE stream, got %d", sseResp.StatusCode)
	}
	if ct := sseResp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "text/event-stream") {
		t.Fatalf("expected text/event-stream, got %q", ct)
	}
	scanner := bufio.NewScanner(sseResp.Body)
	var chunks []string
	for scanner.Scan() {
		if line, ok := strings.CutPrefix(scanner.Text(), "data: "); ok {
			chunks = append(chunks, line)
		}
	}
	if err := scanner.Err(); err != nil {
		t.Fatalf("scan SSE: %v", err)
	}
	if len(chunks) != 2 || chunks[0] != "chunk-1" || chunks[1] != "chunk-2" {
		t.Fatalf("unexpected SSE chunks: %v", chunks)
	}

	// Verify unknown token is rejected (never acts as an open proxy).
	relayParsed, _ := url.Parse(relayBase)
	badResp, err := http.Get(fmt.Sprintf("http://%s/r/%s", relayParsed.Host, strings.Repeat("0", 32)))
	if err != nil {
		t.Fatalf("GET unknown token: %v", err)
	}
	defer badResp.Body.Close()
	if badResp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 for unknown route token, got %d", badResp.StatusCode)
	}

	// A browser page whose name rebinds to loopback sends its own Host header.
	hitsBefore := upstreamHits.Load()
	rebound, err := http.NewRequest(http.MethodGet, relayBase+"/echo", http.NoBody)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	rebound.Host = "rebind.attacker.test:" + relayParsed.Port()
	reboundResp, err := http.DefaultClient.Do(rebound)
	if err != nil {
		t.Fatalf("GET with foreign Host: %v", err)
	}
	defer reboundResp.Body.Close()
	if reboundResp.StatusCode != http.StatusMisdirectedRequest || upstreamHits.Load() != hitsBefore {
		t.Fatalf("foreign Host got %d and reached upstream=%v, want 421 and no upstream request",
			reboundResp.StatusCode, upstreamHits.Load() != hitsBefore)
	}
}

func TestRelayPreservesTLSServerNameAndHostHeader(t *testing.T) {
	t.Parallel()

	const targetHostname = "mcp.internal.test"
	serverCert, certPool := generateSelfSignedCert(t, targetHostname)

	var observedSNI, observedHost atomic.Value
	tlsServer := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS != nil {
			observedSNI.Store(r.TLS.ServerName)
		}
		observedHost.Store(r.Host)
		_, _ = io.WriteString(w, "ok")
	}))
	tlsServer.TLS = &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{serverCert},
	}
	tlsServer.StartTLS()
	defer tlsServer.Close()

	parsed, err := url.Parse(tlsServer.URL)
	if err != nil {
		t.Fatalf("parse TLS server URL: %v", err)
	}
	port := parsed.Port()

	resolver := funcResolver(func(_ context.Context, _, host string) ([]net.IP, error) {
		if host == targetHostname {
			return []net.IP{net.ParseIP("127.0.0.1")}, nil
		}
		return nil, fmt.Errorf("unexpected host %q", host)
	})

	// The CA and resolver reach the relay only through deps.Egress. The proxy
	// points at a closed port, so success also shows the relay dials directly.
	pl, err := mcpguard.Factory().New(context.Background(), map[string]any{
		"enabled":       true,
		"allowed_cidrs": []any{"127.0.0.1/32"},
		"allowed_hosts": []any{"*.internal.test"},
	}, plugin.Deps{
		Logger: discardLogger(),
		Status: plugin.NewStatusRegistry(),
		Egress: egress.Options{RootCAs: certPool, Resolver: resolver, ProxyURL: "http://127.0.0.1:1"},
	})
	if err != nil {
		t.Fatalf("Factory.New: %v", err)
	}
	t.Cleanup(func() { _ = pl.Cleanup() })
	p := pl.(*mcpguard.Plugin)

	ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
	connStr := "https://" + targetHostname + ":" + port + "/mcp"
	req := &schemas.BifrostMCPConnectRequest{
		ClientName:       "tls-mcp",
		ConnectionType:   schemas.MCPConnectionTypeHTTP,
		ConnectionString: &connStr,
	}
	_, sc, err := p.PreMCPConnectionHook(ctx, req)
	if err != nil || sc != nil {
		t.Fatalf("PreMCPConnectionHook failed: sc=%+v err=%v", sc, err)
	}
	if _, _, err := p.PostMCPConnectionHook(ctx, &schemas.BifrostMCPConnectResponse{}, nil); err != nil {
		t.Fatalf("PostMCPConnectionHook failed: %v", err)
	}

	resp, err := http.Get(*req.ConnectionString)
	if err != nil {
		t.Fatalf("relay HTTPS GET failed: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("expected 200, got %d: %s", resp.StatusCode, string(body))
	}
	if got, _ := observedSNI.Load().(string); got != targetHostname {
		t.Fatalf("expected TLS ServerName %q, got %q", targetHostname, got)
	}
	expectedHost := targetHostname + ":" + port
	if got, _ := observedHost.Load().(string); got != expectedHost {
		t.Fatalf("expected Host header %q, got %q", expectedHost, got)
	}
}

func TestRelayRedirectsAndAllowedHostsAndDeniedCIDRs(t *testing.T) {
	t.Parallel()

	finalSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "reached-final")
	}))
	t.Cleanup(finalSrv.Close)

	redirectToFinal := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, finalSrv.URL+"/done", http.StatusFound)
	}))
	t.Cleanup(redirectToFinal.Close)

	redirectToMetadata := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://169.254.169.254/latest/meta-data/", http.StatusFound)
	}))
	t.Cleanup(redirectToMetadata.Close)

	t.Run("redirects_rejected_by_default", func(t *testing.T) {
		t.Parallel()
		p := newTestPlugin(t, mcpguard.Config{
			Enabled:      true,
			AllowHTTP:    true,
			AllowedCIDRs: []string{"127.0.0.1/32"},
			MaxRedirects: 0,
		})
		ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
		connStr := redirectToFinal.URL
		req := &schemas.BifrostMCPConnectRequest{
			ClientName:       "redir-default",
			ConnectionType:   schemas.MCPConnectionTypeHTTP,
			ConnectionString: &connStr,
		}
		_, sc, err := p.PreMCPConnectionHook(ctx, req)
		if err != nil || sc != nil {
			t.Fatalf("connect hook failed: sc=%+v err=%v", sc, err)
		}
		client := &http.Client{
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
		resp, err := client.Get(*req.ConnectionString)
		if err != nil {
			t.Fatalf("GET relay: %v", err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("expected 403 when redirects disabled, got %d", resp.StatusCode)
		}
		if loc := resp.Header.Get("Location"); loc != "" {
			t.Fatalf("redirect Location header leaked to caller: %q", loc)
		}
	})

	t.Run("redirects_validated_when_enabled", func(t *testing.T) {
		t.Parallel()
		p := newTestPlugin(t, mcpguard.Config{
			Enabled:      true,
			AllowHTTP:    true,
			AllowedCIDRs: []string{"127.0.0.1/32"},
			MaxRedirects: 2,
		})
		ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)

		// Allowed redirect hop succeeds.
		okURL := redirectToFinal.URL
		okReq := &schemas.BifrostMCPConnectRequest{
			ClientName:       "redir-ok",
			ConnectionType:   schemas.MCPConnectionTypeHTTP,
			ConnectionString: &okURL,
		}
		if _, sc, err := p.PreMCPConnectionHook(ctx, okReq); err != nil || sc != nil {
			t.Fatalf("connect hook failed: sc=%+v err=%v", sc, err)
		}
		resp, err := http.Get(*okReq.ConnectionString)
		if err != nil {
			t.Fatalf("GET allowed redirect: %v", err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK || string(body) != "reached-final" {
			t.Fatalf("expected 200 reached-final, got %d %q", resp.StatusCode, string(body))
		}

		// Redirect hop to metadata endpoint is blocked.
		badURL := redirectToMetadata.URL
		badReq := &schemas.BifrostMCPConnectRequest{
			ClientName:       "redir-ssrf",
			ConnectionType:   schemas.MCPConnectionTypeHTTP,
			ConnectionString: &badURL,
		}
		if _, sc, err := p.PreMCPConnectionHook(ctx, badReq); err != nil || sc != nil {
			t.Fatalf("connect hook failed: sc=%+v err=%v", sc, err)
		}
		badResp, err := http.Get(*badReq.ConnectionString)
		if err != nil {
			t.Fatalf("GET metadata redirect: %v", err)
		}
		badResp.Body.Close()
		if badResp.StatusCode != http.StatusForbidden {
			t.Fatalf("expected 403 for redirect to metadata IP, got %d", badResp.StatusCode)
		}
	})

	t.Run("denied_cidrs_and_allowed_hosts", func(t *testing.T) {
		t.Parallel()
		resolver := funcResolver(func(_ context.Context, _, host string) ([]net.IP, error) {
			switch host {
			case "ok.partner.example":
				return []net.IP{net.ParseIP("93.184.216.34")}, nil
			case "blocked-ip.partner.example":
				return []net.IP{net.ParseIP("93.184.216.99")}, nil
			case "other.unlisted.example":
				return []net.IP{net.ParseIP("93.184.216.34")}, nil
			default:
				return nil, errors.New("not found")
			}
		})
		p := newTestPlugin(t, mcpguard.Config{
			Enabled:      true,
			AllowedHosts: []string{"*.partner.example"},
			DeniedCIDRs:  []string{"93.184.216.99/32"},
		}, mcpguard.WithEgress(egress.Options{Resolver: resolver}))
		ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)

		okStr := "https://ok.partner.example/mcp"
		if _, sc, err := p.PreMCPConnectionHook(ctx, &schemas.BifrostMCPConnectRequest{
			ClientName:       "c1",
			ConnectionType:   schemas.MCPConnectionTypeHTTP,
			ConnectionString: &okStr,
		}); err != nil || sc != nil {
			t.Fatalf("expected allowed host/IP to pass, got sc=%+v err=%v", sc, err)
		}

		deniedIPStr := "https://blocked-ip.partner.example/mcp"
		if _, sc, err := p.PreMCPConnectionHook(ctx, &schemas.BifrostMCPConnectRequest{
			ClientName:       "c2",
			ConnectionType:   schemas.MCPConnectionTypeHTTP,
			ConnectionString: &deniedIPStr,
		}); err != nil || sc == nil {
			t.Fatalf("expected denied_cidrs IP to be blocked, got sc=%+v err=%v", sc, err)
		}

		unlistedHostStr := "https://other.unlisted.example/mcp"
		if _, sc, err := p.PreMCPConnectionHook(ctx, &schemas.BifrostMCPConnectRequest{
			ClientName:       "c3",
			ConnectionType:   schemas.MCPConnectionTypeHTTP,
			ConnectionString: &unlistedHostStr,
		}); err != nil || sc == nil {
			t.Fatalf("expected unlisted host to be blocked, got sc=%+v err=%v", sc, err)
		}
	})
}

func TestRelayRouteDeduplicationAndBoundedCardinality(t *testing.T) {
	t.Parallel()

	resolver := funcResolver(func(_ context.Context, _, _ string) ([]net.IP, error) {
		return []net.IP{net.ParseIP("93.184.216.34")}, nil
	})
	p := newTestPlugin(t, mcpguard.Config{
		Enabled: true,
	}, mcpguard.WithEgress(egress.Options{Resolver: resolver}), mcpguard.WithMaxRoutes(2))

	ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)

	register := func(client, rawURL string) string {
		t.Helper()
		s := rawURL
		req := &schemas.BifrostMCPConnectRequest{
			ClientName:       client,
			ConnectionType:   schemas.MCPConnectionTypeHTTP,
			ConnectionString: &s,
		}
		_, sc, err := p.PreMCPConnectionHook(ctx, req)
		if err != nil || sc != nil {
			t.Fatalf("register %s: sc=%+v err=%v", rawURL, sc, err)
		}
		return *req.ConnectionString
	}

	r1 := register("c1", "https://one.example.com/mcp")
	r1Again := register("c1", "https://one.example.com/mcp")
	if r1 != r1Again {
		t.Fatalf("expected reconnect to reuse token: first=%q second=%q", r1, r1Again)
	}
	_ = register("c2", "https://two.example.com/mcp")
	_ = register("c3", "https://three.example.com/mcp")

	// Route r1 was least-recently-used and must have been evicted by maxRoutes=2.
	resp, err := http.Get(r1)
	if err != nil {
		t.Fatalf("GET evicted route: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected evicted route to return 404, got %d", resp.StatusCode)
	}
}

func TestToolPolicyPerScopeAndFailClosed(t *testing.T) {
	t.Parallel()

	var logBuf bytes.Buffer
	log := slog.New(slog.NewJSONHandler(&logBuf, nil))
	p, err := mcpguard.New(mcpguard.Config{
		Enabled:           true,
		DefaultToolPolicy: "allow",
		Rules: []mcpguard.ToolRule{
			{
				Scope:     "global",
				DenyTools: []string{"*/drop_*", "dangerous_tool"},
			},
			{
				Scope:       "customer",
				ID:          "cust-restricted",
				DenyClients: []string{"billing"},
			},
			{
				Scope:      "team",
				ID:         "team-ro",
				AllowTools: []string{"github/get_*", "github/list_*"},
			},
			{
				Scope:        "vk",
				ID:           "vk-ops",
				AllowClients: []string{"github", "ops"},
				AllowTools:   []string{"github/*", "ops/restart"},
			},
			{
				Scope:     "user",
				ID:        "user-readonly",
				DenyTools: []string{"ops/restart"},
			},
			{
				Scope:      "user",
				ID:         "*",
				AllowTools: []string{"docs/read"},
			},
		},
	}, log)
	if err != nil {
		t.Fatalf("mcpguard.New: %v", err)
	}
	defer p.Cleanup()

	callTool := func(ctx *schemas.BifrostContext, client, tool string, responsesFormat bool) *schemas.MCPPluginShortCircuit {
		t.Helper()
		req := &schemas.BifrostMCPRequest{
			ClientName: client,
		}
		if responsesFormat {
			req.RequestType = schemas.MCPRequestTypeResponsesToolCall
			req.ResponsesToolMessage = &schemas.ResponsesToolMessage{
				Name:      new(tool),
				Arguments: new(`{"secret":"super-secret-arg"}`),
			}
		} else {
			req.RequestType = schemas.MCPRequestTypeChatToolCall
			req.ChatAssistantMessageToolCall = &schemas.ChatAssistantMessageToolCall{
				Function: schemas.ChatAssistantMessageToolCallFunction{
					Name:      new(tool),
					Arguments: `{"secret":"super-secret-arg"}`,
				},
			}
		}
		_, sc, hookErr := p.PreMCPHook(ctx, req)
		if hookErr != nil {
			t.Fatalf("PreMCPHook error: %v", hookErr)
		}
		var bErr *schemas.BifrostError
		if sc != nil {
			bErr = sc.Error
		}
		_, _, postErr := p.PostMCPHook(ctx, nil, bErr)
		if postErr != nil {
			t.Fatalf("PostMCPHook error: %v", postErr)
		}
		return sc
	}

	// Global deny takes precedence even when vk allows github/*.
	if sc := callTool(ctxWithIdentity("", "", "vk-ops", ""), "github", "github-drop_table", false); sc == nil || *sc.Error.StatusCode != http.StatusForbidden || *sc.Error.Error.Code != "mcp_tool_denied" {
		t.Fatalf("expected global deny to override vk allow, got %+v", sc)
	}
	// Exact bare tool name deny in global scope.
	if sc := callTool(ctxWithIdentity("", "", "", ""), "misc", "dangerous_tool", true); sc == nil || *sc.Error.StatusCode != http.StatusForbidden {
		t.Fatalf("expected global bare tool deny, got %+v", sc)
	}
	// Customer scope client deny.
	if sc := callTool(ctxWithIdentity("cust-restricted", "", "", ""), "billing", "billing-refund", false); sc == nil || *sc.Error.StatusCode != http.StatusForbidden {
		t.Fatalf("expected customer client deny, got %+v", sc)
	}
	if sc := callTool(ctxWithIdentity("cust-other", "", "", ""), "billing", "billing-refund", false); sc != nil {
		t.Fatalf("expected other customer allowed by default, got %+v", sc)
	}
	// Team scope allowlist: matching tool allowed, non-matching denied.
	if sc := callTool(ctxWithIdentity("", "team-ro", "", ""), "github", "github-list_issues", false); sc != nil {
		t.Fatalf("expected team-ro github/list_issues allowed, got %+v", sc)
	}
	if sc := callTool(ctxWithIdentity("", "team-ro", "", ""), "github", "github-create_issue", false); sc == nil || *sc.Error.StatusCode != http.StatusForbidden {
		t.Fatalf("expected team-ro github/create_issue denied, got %+v", sc)
	}
	// VK scope allowlist (both Chat and Responses formats).
	if sc := callTool(ctxWithIdentity("", "", "vk-ops", ""), "ops", "restart", true); sc != nil {
		t.Fatalf("expected vk-ops ops/restart allowed, got %+v", sc)
	}
	if sc := callTool(ctxWithIdentity("", "", "vk-ops", ""), "slack", "post_message", false); sc == nil || *sc.Error.StatusCode != http.StatusForbidden {
		t.Fatalf("expected vk-ops slack/post_message denied, got %+v", sc)
	}
	// User scope deny overrides VK allow; wildcard user rule matches any authenticated user.
	if sc := callTool(ctxWithIdentity("", "", "vk-ops", "user-readonly"), "ops", "restart", false); sc == nil || *sc.Error.StatusCode != http.StatusForbidden {
		t.Fatalf("expected user-readonly deny to override vk-ops allow, got %+v", sc)
	}
	if sc := callTool(ctxWithIdentity("", "", "", "user-any"), "docs", "read", false); sc != nil {
		t.Fatalf("expected wildcard user rule to allow docs/read, got %+v", sc)
	}

	// Internal Bifrost maintenance traffic (ping, list_*) bypasses caller rules so
	// client connect and health checks succeed without caller identity.
	pingReq := &schemas.BifrostMCPRequest{
		RequestType:           schemas.MCPRequestTypePing,
		ClientName:            "billing",
		BifrostMCPPingRequest: &schemas.BifrostMCPPingRequest{},
	}
	if _, sc, err := p.PreMCPHook(ctxWithIdentity("cust-restricted", "", "", ""), pingReq); err != nil || sc != nil {
		t.Fatalf("expected ping maintenance call to pass through, got sc=%+v err=%v", sc, err)
	}

	// Verify audit logs contain structured fields and zero raw tool arguments.
	logs := logBuf.String()
	if strings.Contains(logs, "super-secret-arg") {
		t.Fatalf("audit log leaked raw tool arguments: %s", logs)
	}
	for _, field := range []string{`"client"`, `"tool"`, `"scope"`, `"allowed"`, `"duration_ms"`, `"error_type"`} {
		if !strings.Contains(logs, field) {
			t.Fatalf("expected audit log to contain %s, got: %s", field, logs)
		}
	}

	// Verify secret-free status snapshot.
	status := p.Status()
	if status["enabled"] != true || status["relay_active"] != true {
		t.Fatalf("unexpected status flags: %+v", status)
	}
	if status["tools_allowed"].(int64) != 4 || status["tools_blocked"].(int64) != 6 {
		t.Fatalf("unexpected tool counters: %+v", status)
	}
}

func TestOpenAPIConnectionPolicy(t *testing.T) {
	t.Parallel()

	t.Run("blocked_by_default", func(t *testing.T) {
		t.Parallel()
		rec := metrictest.New(t)
		p := newTestPlugin(t, mcpguard.Config{Enabled: true}, mcpguard.WithMeter(rec))

		// Both nil and non-nil ConnectionString OpenAPI clients must be blocked by default.
		specURL := "https://api.example.com/openapi.json"
		cases := []struct {
			name    string
			connStr *string
		}{
			{"nil_conn_string", nil},
			{"non_nil_conn_string", &specURL},
		}
		for i, tc := range cases {
			ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
			req := &schemas.BifrostMCPConnectRequest{
				ClientName:       "openapi-" + tc.name,
				ConnectionType:   schemas.MCPConnectionTypeOpenAPI,
				ConnectionString: tc.connStr,
			}
			_, sc, err := p.PreMCPConnectionHook(ctx, req)
			if err != nil {
				t.Fatalf("%s: unexpected error: %v", tc.name, err)
			}
			if sc == nil || sc.Error == nil || sc.Error.StatusCode == nil || *sc.Error.StatusCode != http.StatusForbidden {
				t.Fatalf("%s: expected 403 openapi block, got %+v", tc.name, sc)
			}
			if sc.Error.Error == nil || sc.Error.Error.Code == nil || *sc.Error.Error.Code != "mcp_connection_blocked" {
				t.Fatalf("%s: expected mcp_connection_blocked code, got %+v", tc.name, sc.Error)
			}
			if tc.connStr != nil && *req.ConnectionString != "https://api.example.com/openapi.json" {
				t.Fatalf("%s: expected blocked ConnectionString unchanged, got %q", tc.name, *req.ConnectionString)
			}
			if blocked := p.Status()["connections_blocked"].(int64); blocked != int64(i+1) {
				t.Fatalf("%s: expected connections_blocked=%d, got %d", tc.name, i+1, blocked)
			}
		}
		rec.Sum(t, "o2router.mcpguard.connections", "{connection}", 2, attribute.String("outcome", "blocked"))
	})

	t.Run("permitted_when_allow_openapi_true", func(t *testing.T) {
		t.Parallel()
		rec := metrictest.New(t)
		p := newTestPlugin(t, mcpguard.Config{
			Enabled:      true,
			AllowOpenAPI: true,
		}, mcpguard.WithMeter(rec))

		specURL := "https://api.example.com/openapi.json"
		cases := []struct {
			name    string
			connStr *string
		}{
			{"nil_conn_string", nil},
			{"non_nil_conn_string", &specURL},
		}
		for i, tc := range cases {
			ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
			req := &schemas.BifrostMCPConnectRequest{
				ClientName:       "openapi-" + tc.name,
				ConnectionType:   schemas.MCPConnectionTypeOpenAPI,
				ConnectionString: tc.connStr,
			}
			_, sc, err := p.PreMCPConnectionHook(ctx, req)
			if err != nil || sc != nil {
				t.Fatalf("%s: expected openapi allowed, got sc=%+v err=%v", tc.name, sc, err)
			}
			if tc.connStr != nil && *req.ConnectionString != "https://api.example.com/openapi.json" {
				t.Fatalf("%s: expected openapi ConnectionString untouched (not relay-rewritten), got %q", tc.name, *req.ConnectionString)
			}
			if allowed := p.Status()["connections_allowed"].(int64); allowed != int64(i+1) {
				t.Fatalf("%s: expected connections_allowed=%d, got %d", tc.name, i+1, allowed)
			}
		}
		rec.Sum(t, "o2router.mcpguard.connections", "{connection}", 2, attribute.String("outcome", "allowed"))
	})
}

func TestClientPolicyEnforcedOnNonToolRequests(t *testing.T) {
	t.Parallel()

	newNonToolRequests := func(client string) []struct {
		name string
		req  *schemas.BifrostMCPRequest
	} {
		return []struct {
			name string
			req  *schemas.BifrostMCPRequest
		}{
			{
				name: "prompts_get",
				req: &schemas.BifrostMCPRequest{
					RequestType: schemas.MCPRequestTypeGetPrompt,
					ClientName:  client,
					BifrostMCPGetPromptRequest: &schemas.BifrostMCPGetPromptRequest{
						Name:      client + "-secret-prompt",
						Arguments: map[string]string{"token": "prompt-secret-value"},
					},
				},
			},
			{
				name: "resources_read",
				req: &schemas.BifrostMCPRequest{
					RequestType: schemas.MCPRequestTypeReadResource,
					ClientName:  client,
					BifrostMCPReadResourceRequest: &schemas.BifrostMCPReadResourceRequest{
						URI: "secret://vault/private-resource-uri",
					},
				},
			},
			{
				name: "completion_complete",
				req: &schemas.BifrostMCPRequest{
					RequestType:               schemas.MCPRequestTypeComplete,
					ClientName:                client,
					BifrostMCPCompleteRequest: &schemas.BifrostMCPCompleteRequest{},
				},
			},
		}
	}

	newMaintenanceRequests := func(client string) []struct {
		name string
		req  *schemas.BifrostMCPRequest
	} {
		return []struct {
			name string
			req  *schemas.BifrostMCPRequest
		}{
			{
				name: "list_tools",
				req: &schemas.BifrostMCPRequest{
					RequestType:                schemas.MCPRequestTypeListTools,
					ClientName:                 client,
					BifrostMCPListToolsRequest: &schemas.BifrostMCPListToolsRequest{},
				},
			},
			{
				name: "list_resources",
				req: &schemas.BifrostMCPRequest{
					RequestType:                    schemas.MCPRequestTypeListResources,
					ClientName:                     client,
					BifrostMCPListResourcesRequest: &schemas.BifrostMCPListResourcesRequest{},
				},
			},
			{
				name: "list_resource_templates",
				req: &schemas.BifrostMCPRequest{
					RequestType:                            schemas.MCPRequestTypeListResourceTemplates,
					ClientName:                             client,
					BifrostMCPListResourceTemplatesRequest: &schemas.BifrostMCPListResourceTemplatesRequest{},
				},
			},
			{
				name: "list_prompts",
				req: &schemas.BifrostMCPRequest{
					RequestType:                  schemas.MCPRequestTypeListPrompts,
					ClientName:                   client,
					BifrostMCPListPromptsRequest: &schemas.BifrostMCPListPromptsRequest{},
				},
			},
			{
				name: "ping",
				req: &schemas.BifrostMCPRequest{
					RequestType:           schemas.MCPRequestTypePing,
					ClientName:            client,
					BifrostMCPPingRequest: &schemas.BifrostMCPPingRequest{},
				},
			},
		}
	}

	t.Run("maintenance_exempt_under_default_deny", func(t *testing.T) {
		t.Parallel()
		p := newTestPlugin(t, mcpguard.Config{
			Enabled:           true,
			DefaultToolPolicy: "deny",
			Rules: []mcpguard.ToolRule{
				{Scope: "vk", ID: "vk-allowed", AllowTools: []string{"docs/search"}},
			},
		})
		// Bifrost runs ping and list_* without caller identity during connect/health checks.
		for _, tc := range newMaintenanceRequests("docs") {
			ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
			if _, sc, err := p.PreMCPHook(ctx, tc.req); err != nil || sc != nil {
				t.Fatalf("maintenance %s must pass under default_tool_policy=deny, got sc=%+v err=%v", tc.name, sc, err)
			}
		}
		// Caller-driven get_prompt/read_resource/complete still fail closed without allow rule.
		for _, tc := range newNonToolRequests("docs") {
			ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
			if _, sc, err := p.PreMCPHook(ctx, tc.req); err != nil || sc == nil || sc.Error == nil || *sc.Error.StatusCode != http.StatusForbidden {
				t.Fatalf("anonymous caller %s must be denied under default_tool_policy=deny, got sc=%+v err=%v", tc.name, sc, err)
			}
		}
	})

	t.Run("deny_and_allow_client_rules", func(t *testing.T) {
		t.Parallel()
		var logBuf bytes.Buffer
		p, err := mcpguard.New(mcpguard.Config{
			Enabled:           true,
			DefaultToolPolicy: "allow",
			Rules: []mcpguard.ToolRule{
				{
					Scope:       "customer",
					ID:          "cust-restricted",
					DenyClients: []string{"billing"},
				},
				{
					Scope:        "vk",
					ID:           "vk-docs-only",
					AllowClients: []string{"docs"},
					AllowTools:   []string{"docs/search"},
				},
			},
		}, slog.New(slog.NewJSONHandler(&logBuf, nil)))
		if err != nil {
			t.Fatalf("mcpguard.New: %v", err)
		}
		t.Cleanup(func() { _ = p.Cleanup() })

		// Denied client is blocked for every non-tool request type.
		for _, tc := range newNonToolRequests("billing") {
			ctx := ctxWithIdentity("cust-restricted", "", "", "")
			_, sc, hookErr := p.PreMCPHook(ctx, tc.req)
			if hookErr != nil {
				t.Fatalf("deny %s: PreMCPHook error: %v", tc.name, hookErr)
			}
			if sc == nil || sc.Error == nil || *sc.Error.StatusCode != http.StatusForbidden || *sc.Error.Error.Code != "mcp_tool_denied" {
				t.Fatalf("deny %s: expected 403 mcp_tool_denied, got %+v", tc.name, sc)
			}
			_, _, _ = p.PostMCPHook(ctx, nil, sc.Error)
		}

		// Allowed client passes for customer who is only denied billing.
		for _, tc := range newNonToolRequests("docs") {
			ctx := ctxWithIdentity("cust-restricted", "", "", "")
			_, sc, hookErr := p.PreMCPHook(ctx, tc.req)
			if hookErr != nil || sc != nil {
				t.Fatalf("allow customer %s: expected allowed, got sc=%+v err=%v", tc.name, sc, hookErr)
			}
			_, _, _ = p.PostMCPHook(ctx, nil, nil)
		}

		// VK with AllowClients=["docs"] and AllowTools=["docs/search"] can read
		// docs prompts/resources/completions, but cannot access billing.
		for _, tc := range newNonToolRequests("docs") {
			ctx := ctxWithIdentity("", "", "vk-docs-only", "")
			_, sc, hookErr := p.PreMCPHook(ctx, tc.req)
			if hookErr != nil || sc != nil {
				t.Fatalf("allow vk %s: expected allowed, got sc=%+v err=%v", tc.name, sc, hookErr)
			}
			_, _, _ = p.PostMCPHook(ctx, nil, nil)
		}
		for _, tc := range newNonToolRequests("billing") {
			ctx := ctxWithIdentity("", "", "vk-docs-only", "")
			_, sc, hookErr := p.PreMCPHook(ctx, tc.req)
			if hookErr != nil {
				t.Fatalf("deny vk %s: PreMCPHook error: %v", tc.name, hookErr)
			}
			if sc == nil || sc.Error == nil || *sc.Error.StatusCode != http.StatusForbidden {
				t.Fatalf("deny vk %s: expected 403, got %+v", tc.name, sc)
			}
			_, _, _ = p.PostMCPHook(ctx, nil, sc.Error)
		}

		// Audit logs must not leak prompt arguments or resource URIs.
		logs := logBuf.String()
		if strings.Contains(logs, "prompt-secret-value") || strings.Contains(logs, "private-resource-uri") {
			t.Fatalf("audit log leaked prompt argument or resource URI: %s", logs)
		}
	})

	t.Run("default_deny_blocks_unmatched_caller", func(t *testing.T) {
		t.Parallel()
		p := newTestPlugin(t, mcpguard.Config{
			Enabled:           true,
			DefaultToolPolicy: "deny",
			Rules: []mcpguard.ToolRule{
				{
					Scope:        "vk",
					ID:           "vk-allowed",
					AllowClients: []string{"docs"},
				},
			},
		})

		for _, tc := range newNonToolRequests("docs")[:3] {
			_, sc, err := p.PreMCPHook(ctxWithIdentity("", "", "vk-allowed", ""), tc.req)
			if err != nil || sc != nil {
				t.Fatalf("allowed vk %s: expected allowed, got sc=%+v err=%v", tc.name, sc, err)
			}
		}
		for _, tc := range newNonToolRequests("docs")[:3] {
			_, sc, err := p.PreMCPHook(ctxWithIdentity("", "", "vk-unknown", ""), tc.req)
			if err != nil {
				t.Fatalf("unknown vk %s: unexpected error: %v", tc.name, err)
			}
			if sc == nil || sc.Error == nil || *sc.Error.StatusCode != http.StatusForbidden {
				t.Fatalf("unknown vk %s: expected 403 fail-closed, got %+v", tc.name, sc)
			}
		}
		for _, tc := range newNonToolRequests("billing")[:3] {
			_, sc, err := p.PreMCPHook(ctxWithIdentity("", "", "vk-allowed", ""), tc.req)
			if err != nil {
				t.Fatalf("unlisted client %s: unexpected error: %v", tc.name, err)
			}
			if sc == nil || sc.Error == nil || *sc.Error.StatusCode != http.StatusForbidden {
				t.Fatalf("unlisted client %s: expected 403, got %+v", tc.name, sc)
			}
		}
	})
}

func TestRegisterCloseConcurrentRace(t *testing.T) {
	t.Parallel()

	resolver := funcResolver(func(_ context.Context, _, _ string) ([]net.IP, error) {
		return []net.IP{net.ParseIP("93.184.216.34")}, nil
	})

	for iter := range 10 {
		p, err := mcpguard.New(mcpguard.Config{
			Enabled: true,
		}, discardLogger(), mcpguard.WithEgress(egress.Options{Resolver: resolver}))
		if err != nil {
			t.Fatalf("iter %d: mcpguard.New: %v", iter, err)
		}

		var closedDone atomic.Bool
		start := make(chan struct{})
		var wg sync.WaitGroup

		for w := range 12 {
			wg.Go(func() {
				<-start
				for j := range 20 {
					wasClosed := closedDone.Load()
					raw := fmt.Sprintf("https://tenant-%d-%d.example.com/mcp", w, j)
					connStr := raw
					req := &schemas.BifrostMCPConnectRequest{
						ClientName:       fmt.Sprintf("client-%d-%d", w, j),
						ConnectionType:   schemas.MCPConnectionTypeHTTP,
						ConnectionString: &connStr,
					}
					_, sc, hookErr := p.PreMCPConnectionHook(schemas.NewBifrostContext(context.Background(), schemas.NoDeadline), req)
					if hookErr != nil {
						t.Errorf("iter %d worker %d: unexpected hook error: %v", iter, w, hookErr)
						return
					}
					if wasClosed && sc == nil {
						t.Errorf("iter %d worker %d: connection succeeded after Cleanup returned (rewritten=%q)", iter, w, *req.ConnectionString)
					}
					if sc != nil && *req.ConnectionString != raw {
						t.Errorf("iter %d worker %d: blocked request mutated ConnectionString to %q", iter, w, *req.ConnectionString)
					}
				}
			})
		}

		wg.Go(func() {
			<-start
			if closeErr := p.Cleanup(); closeErr != nil {
				t.Errorf("iter %d: Cleanup: %v", iter, closeErr)
			}
			closedDone.Store(true)
		})

		close(start)
		wg.Wait()

		if st := p.Status(); st["relay_active"] != false {
			t.Fatalf("iter %d: expected relay_active=false after Cleanup, got %+v", iter, st)
		}
		raw := "https://post-close.example.com/mcp"
		connStr := raw
		req := &schemas.BifrostMCPConnectRequest{
			ClientName:       "post-close",
			ConnectionType:   schemas.MCPConnectionTypeHTTP,
			ConnectionString: &connStr,
		}
		if _, sc, hookErr := p.PreMCPConnectionHook(schemas.NewBifrostContext(context.Background(), schemas.NoDeadline), req); hookErr != nil || sc == nil || *req.ConnectionString != raw {
			t.Fatalf("iter %d: expected post-close connect blocked without rewrite, got sc=%+v err=%v connStr=%q", iter, sc, hookErr, *req.ConnectionString)
		}
	}
}

func TestToolPolicyDefaultDenyFailClosed(t *testing.T) {
	t.Parallel()

	p := newTestPlugin(t, mcpguard.Config{
		Enabled:           true,
		DefaultToolPolicy: "deny",
		Rules: []mcpguard.ToolRule{
			{
				Scope:      "vk",
				ID:         "vk-allowed",
				AllowTools: []string{"docs/search"},
			},
		},
	})

	call := func(vk, client, tool string) *schemas.MCPPluginShortCircuit {
		bc := ctxWithIdentity("", "", vk, "")
		req := &schemas.BifrostMCPRequest{
			RequestType: schemas.MCPRequestTypeChatToolCall,
			ClientName:  client,
			ChatAssistantMessageToolCall: &schemas.ChatAssistantMessageToolCall{
				Function: schemas.ChatAssistantMessageToolCallFunction{
					Name: new(tool),
				},
			},
		}
		_, sc, err := p.PreMCPHook(bc, req)
		if err != nil {
			t.Fatalf("PreMCPHook: %v", err)
		}
		return sc
	}

	// Unmatched caller is denied fail-closed.
	if sc := call("vk-unknown", "docs", "docs-search"); sc == nil || *sc.Error.StatusCode != http.StatusForbidden {
		t.Fatalf("expected unmatched caller denied in fail-closed mode, got %+v", sc)
	}
	// Anonymous caller is denied fail-closed.
	if sc := call("", "docs", "docs-search"); sc == nil || *sc.Error.StatusCode != http.StatusForbidden {
		t.Fatalf("expected anonymous caller denied in fail-closed mode, got %+v", sc)
	}
	// Allowed caller can run docs/search, not docs/delete.
	if sc := call("vk-allowed", "docs", "docs-search"); sc != nil {
		t.Fatalf("expected vk-allowed docs/search allowed, got %+v", sc)
	}
	if sc := call("vk-allowed", "docs", "docs-delete"); sc == nil || *sc.Error.StatusCode != http.StatusForbidden {
		t.Fatalf("expected vk-allowed docs/delete denied, got %+v", sc)
	}
}

func TestToolTimeoutCancelsCallContext(t *testing.T) {
	t.Parallel()

	p := newTestPlugin(t, mcpguard.Config{
		Enabled:     true,
		ToolTimeout: 40 * time.Millisecond,
	})

	bc := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
	req := &schemas.BifrostMCPRequest{
		RequestType: schemas.MCPRequestTypeChatToolCall,
		ClientName:  "slow",
		ChatAssistantMessageToolCall: &schemas.ChatAssistantMessageToolCall{
			Function: schemas.ChatAssistantMessageToolCallFunction{
				Name: new("slow-work"),
			},
		},
	}
	_, sc, err := p.PreMCPHook(bc, req)
	if err != nil || sc != nil {
		t.Fatalf("PreMCPHook: sc=%+v err=%v", sc, err)
	}

	select {
	case <-bc.Done():
	case <-time.After(time.Second):
		t.Fatal("expected PreMCPHook ToolTimeout to cancel BifrostContext")
	}

	_, _, _ = p.PostMCPHook(bc, nil, &schemas.BifrostError{
		Error: &schemas.ErrorField{Message: "canceled", Error: bc.Err()},
	})
}

func TestFactoryAndConfigValidation(t *testing.T) {
	t.Parallel()

	f := mcpguard.Factory()
	if f.Name != "mcpguard" || f.Placement != schemas.PluginPlacementPostBuiltin || f.Order != -400 {
		t.Fatalf("unexpected Factory metadata: %+v", f)
	}

	status := plugin.NewStatusRegistry()
	raw := map[string]any{
		"enabled":             true,
		"allow_http":          false,
		"dial_timeout":        "3s",
		"tool_timeout":        "15s",
		"default_tool_policy": "deny",
		"rules": []any{
			map[string]any{
				"scope":       "global",
				"allow_tools": []any{"docs/*"},
			},
		},
	}
	pl, err := f.New(context.Background(), raw, plugin.Deps{
		Logger: discardLogger(),
		Status: status,
	})
	if err != nil {
		t.Fatalf("Factory.New: %v", err)
	}
	defer pl.Cleanup()

	if pl.GetName() != mcpguard.PluginName {
		t.Fatalf("expected plugin name %q, got %q", mcpguard.PluginName, pl.GetName())
	}
	snap := status.Snapshot()
	if _, ok := snap["mcpguard"]; !ok {
		t.Fatalf("expected mcpguard registered in StatusRegistry, got %+v", snap)
	}

	// Invalid configs must fail fast.
	invalidConfigs := []mcpguard.Config{
		{AllowedCIDRs: []string{"not-a-cidr"}},
		{AllowedCIDRs: []string{"0.0.0.0/0"}},
		{AllowedCIDRs: []string{"10.0.0.0/8", "::/0"}},
		{AllowedCIDRs: []string{"169.254.169.254/32"}},
		{DeniedCIDRs: []string{"10.0.0.1"}},
		{AllowedHosts: []string{"https://example.com"}},
		{DefaultToolPolicy: "maybe"},
		{MaxRedirects: -1},
		{Rules: []mcpguard.ToolRule{{Scope: "vk"}}},
		{Rules: []mcpguard.ToolRule{{Scope: "bogus", ID: "1"}}},
		{Rules: []mcpguard.ToolRule{{Scope: "global", AllowTools: []string{"[unclosed"}}}},
	}
	for i, cfg := range invalidConfigs {
		p, err := mcpguard.New(cfg, discardLogger())
		if err == nil {
			_ = p.Cleanup()
			t.Fatalf("invalid config[%d] unexpectedly succeeded: %+v", i, cfg)
		}
	}
}

func TestCleanupClosesSocketAndGoroutines(t *testing.T) {
	// Not parallel so goroutine delta measurement is not noisy.
	baseGoroutines := runtime.NumGoroutine()

	p, err := mcpguard.New(mcpguard.Config{
		Enabled:      true,
		AllowHTTP:    true,
		AllowedCIDRs: []string{"127.0.0.1/32"},
	}, discardLogger())
	if err != nil {
		t.Fatalf("mcpguard.New: %v", err)
	}

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "hi")
	}))
	defer upstream.Close()

	ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
	connStr := upstream.URL
	req := &schemas.BifrostMCPConnectRequest{
		ClientName:       "cleanup-client",
		ConnectionType:   schemas.MCPConnectionTypeHTTP,
		ConnectionString: &connStr,
	}
	if _, sc, err := p.PreMCPConnectionHook(ctx, req); err != nil || sc != nil {
		t.Fatalf("connect hook: sc=%+v err=%v", sc, err)
	}
	relayURL := *req.ConnectionString
	parsed, err := url.Parse(relayURL)
	if err != nil {
		t.Fatalf("parse relay URL: %v", err)
	}

	if st := p.Status(); st["relay_active"] != true {
		t.Fatalf("expected relay_active=true before Cleanup, got %+v", st)
	}

	if err := p.Cleanup(); err != nil {
		t.Fatalf("Cleanup: %v", err)
	}
	// Second Cleanup must be idempotent.
	if err := p.Cleanup(); err != nil {
		t.Fatalf("second Cleanup: %v", err)
	}

	if st := p.Status(); st["relay_active"] != false {
		t.Fatalf("expected relay_active=false after Cleanup, got %+v", st)
	}

	// Verify loopback relay socket is closed.
	conn, dialErr := net.DialTimeout("tcp", parsed.Host, 200*time.Millisecond)
	if dialErr == nil {
		_ = conn.Close()
		t.Fatalf("expected relay socket %s to be closed after Cleanup", parsed.Host)
	}

	// Verify relay server goroutine exited cleanly (allow tiny settle window).
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		if runtime.NumGoroutine() <= baseGoroutines+4 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("goroutines did not settle after Cleanup: before=%d after=%d", baseGoroutines, runtime.NumGoroutine())
}

func generateSelfSignedCert(t *testing.T, dnsName string) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: dnsName},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{dnsName},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  key,
	}, pool
}
