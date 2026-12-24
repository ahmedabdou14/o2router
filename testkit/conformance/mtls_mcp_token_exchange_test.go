package conformance_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"math/big"
	"net"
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

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	mcpgo "github.com/mark3labs/mcp-go/mcp"
	mcpserver "github.com/mark3labs/mcp-go/server"
	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/framework/configstore/tables"
	"github.com/maximhq/bifrost/framework/grant"
	"github.com/valyala/fasthttp"

	"github.com/ahmedabdou14/o2router/cluster"
	"github.com/ahmedabdou14/o2router/edge"
	"github.com/ahmedabdou14/o2router/gateway"
	"github.com/ahmedabdou14/o2router/internal/clientcert"
	"github.com/ahmedabdou14/o2router/internal/egress"
	"github.com/ahmedabdou14/o2router/plugins/jwtauth"
	"github.com/ahmedabdou14/o2router/plugins/mcpguard"
	"github.com/ahmedabdou14/o2router/testkit"
)

type conformancePKI struct {
	caPool     *x509.CertPool
	serverCert tls.Certificate
	certA      tls.Certificate
	x509A      *x509.Certificate
	certB      tls.Certificate
	x509B      *x509.Certificate
}

func newConformancePKI(t *testing.T) *conformancePKI {
	t.Helper()
	now := time.Now()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "conformance-ca"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	caPool := x509.NewCertPool()
	caPool.AddCert(caCert)

	signLeaf := func(serial int64, cn string, ips []net.IP, usage x509.ExtKeyUsage) (tls.Certificate, *x509.Certificate) {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(serial),
			Subject:      pkix.Name{CommonName: cn},
			NotBefore:    now.Add(-time.Hour),
			NotAfter:     now.Add(time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{usage},
			IPAddresses:  ips,
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &key.PublicKey, caKey)
		if err != nil {
			t.Fatal(err)
		}
		parsed, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: parsed}, parsed
	}

	srvCert, _ := signLeaf(2, "127.0.0.1", []net.IP{net.ParseIP("127.0.0.1")}, x509.ExtKeyUsageServerAuth)
	certA, x509A := signLeaf(3, "client-a", nil, x509.ExtKeyUsageClientAuth)
	certB, x509B := signLeaf(4, "client-b", nil, x509.ExtKeyUsageClientAuth)

	return &conformancePKI{
		caPool:     caPool,
		serverCert: srvCert,
		certA:      certA,
		x509A:      x509A,
		certB:      certB,
		x509B:      x509B,
	}
}

func TestConformance_MTLSJWTBindingEndToEnd(t *testing.T) {
	t.Parallel()
	pki := newConformancePKI(t)
	thumbA := clientcert.Thumbprint(pki.x509A)
	sumA := sha256.Sum256(pki.x509A.Raw)
	hexA := hex.EncodeToString(sumA[:])

	const issuer = "https://idp.mtls-conformance.test"
	jwtKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	jwksPath := filepath.Join(t.TempDir(), "jwks.json")
	set := jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &jwtKey.PublicKey, KeyID: "k1", Algorithm: string(jose.ES256), Use: "sig"}}}
	if err := os.WriteFile(jwksPath, mustMarshalJSON(t, set), 0o600); err != nil {
		t.Fatal(err)
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: jose.JSONWebKey{Key: jwtKey, KeyID: "k1"}}, (&jose.SignerOptions{}).WithType("JWT"))
	if err != nil {
		t.Fatal(err)
	}
	mintJWT := func(cnf map[string]any) string {
		now := time.Now()
		claims := map[string]any{
			"iss": issuer, "aud": "o2router-api", "sub": "alice",
			"iat": now.Unix(), "exp": now.Add(time.Hour).Unix(),
		}
		if cnf != nil {
			claims["cnf"] = cnf
		}
		tok, err := jwt.Signed(signer).Claims(claims).Serialize()
		if err != nil {
			t.Fatal(err)
		}
		return tok
	}

	var upstreamSawInternalHeader atomic.Bool
	var upstreamSawXFCC atomic.Bool
	mockUpstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get(clientcert.Header) != "" {
			upstreamSawInternalHeader.Store(true)
		}
		if r.Header.Get("X-Forwarded-Client-Cert") != "" {
			upstreamSawXFCC.Store(true)
		}
		testkit.DefaultMockUpstream().ServeHTTP(w, r)
	})

	t.Run("direct_mtls_and_spoof_defense", func(t *testing.T) {
		t.Parallel()
		p, err := jwtauth.New(jwtauth.Config{
			Enabled:     true,
			RequireAuth: true,
			MTLSBinding: jwtauth.MTLSBindingRequired,
			Issuers: []jwtauth.IssuerMapping{{
				Issuer:         issuer,
				Audience:       "o2router-api",
				StaticJWKSPath: jwksPath,
				AllowedAlgs:    []string{"ES256"},
				StaticVK:       "sk-bf-vk-alpha",
			}},
		}, http.DefaultClient, slog.New(slog.DiscardHandler))
		if err != nil {
			t.Fatal(err)
		}
		f := jwtauth.Factory()
		h := testkit.Start(t, mockUpstream,
			gateway.WithEdge(edge.Config{
				StripUpstreamHeaders: true,
				ClientCert:           edge.ClientCertConfig{Enabled: true},
			}),
			gateway.WithPlugin(p, f.Placement, f.Order),
		)

		srv := &fasthttp.Server{Handler: h.Gateway.Handler()}
		ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
			MinVersion:   tls.VersionTLS13,
			Certificates: []tls.Certificate{pki.serverCert},
			ClientAuth:   tls.VerifyClientCertIfGiven,
			ClientCAs:    pki.caPool,
		})
		if err != nil {
			t.Fatal(err)
		}
		go func() { _ = srv.Serve(ln) }()
		t.Cleanup(func() { _ = srv.Shutdown() })

		call := func(cert *tls.Certificate, tok string, spoofHdr bool) int {
			tlsCfg := &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: pki.caPool}
			if cert != nil {
				tlsCfg.Certificates = []tls.Certificate{*cert}
			}
			tr := &http.Transport{TLSClientConfig: tlsCfg}
			defer tr.CloseIdleConnections()
			cli := &http.Client{Transport: tr, Timeout: 5 * time.Second}
			req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, "https://"+ln.Addr().String()+"/v1/chat/completions",
				strings.NewReader(`{"model":"openai/gpt-4o-mini","messages":[{"role":"user","content":"hi"}]}`))
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Authorization", "Bearer "+tok)
			if spoofHdr {
				req.Header.Set(clientcert.Header, thumbA)
			}
			resp, err := cli.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = resp.Body.Close() }()
			return resp.StatusCode
		}

		boundTokA := mintJWT(map[string]any{"x5t#S256": thumbA})
		unboundTok := mintJWT(nil)

		if got := call(&pki.certA, boundTokA, false); got != http.StatusOK {
			t.Fatalf("matching mTLS cert status = %d, want 200", got)
		}
		if got := call(&pki.certB, boundTokA, true); got != http.StatusUnauthorized {
			t.Fatalf("mismatched mTLS cert status = %d, want 401", got)
		}
		if got := call(nil, boundTokA, true); got != http.StatusUnauthorized {
			t.Fatalf("missing cert with spoofed header status = %d, want 401", got)
		}
		if got := call(&pki.certA, unboundTok, false); got != http.StatusUnauthorized {
			t.Fatalf("unbound JWT in required mode status = %d, want 401", got)
		}
		if upstreamSawInternalHeader.Load() {
			t.Fatal("upstream provider received internal clientcert header")
		}
	})

	t.Run("trusted_proxy_xfcc_and_untrusted_rejection", func(t *testing.T) {
		t.Parallel()
		p, err := jwtauth.New(jwtauth.Config{
			Enabled:     true,
			RequireAuth: true,
			MTLSBinding: jwtauth.MTLSBindingRequired,
			Issuers: []jwtauth.IssuerMapping{{
				Issuer:         issuer,
				Audience:       "o2router-api",
				StaticJWKSPath: jwksPath,
				AllowedAlgs:    []string{"ES256"},
				StaticVK:       "sk-bf-vk-alpha",
			}},
		}, http.DefaultClient, slog.New(slog.DiscardHandler))
		if err != nil {
			t.Fatal(err)
		}
		f := jwtauth.Factory()
		h := testkit.Start(t, mockUpstream,
			gateway.WithEdge(edge.Config{
				TrustedProxies: []string{"10.10.0.0/24"},
				ClientCert: edge.ClientCertConfig{
					Enabled:      true,
					Header:       "X-Forwarded-Client-Cert",
					HeaderFormat: edge.ClientCertHeaderXFCC,
				},
			}),
			gateway.WithPlugin(p, f.Placement, f.Order),
		)

		doFromIP := func(ip, xfcc, tok string) int {
			var ctx fasthttp.RequestCtx
			ctx.Init(&fasthttp.Request{}, &net.TCPAddr{IP: net.ParseIP(ip), Port: 54321}, nil)
			ctx.Request.Header.SetMethod(http.MethodPost)
			ctx.Request.Header.SetHost("localhost:8080")
			ctx.Request.SetRequestURI("/v1/chat/completions")
			ctx.Request.Header.Set("Content-Type", "application/json")
			ctx.Request.Header.Set("Authorization", "Bearer "+tok)
			if xfcc != "" {
				ctx.Request.Header.Set("X-Forwarded-Client-Cert", xfcc)
			}
			ctx.Request.SetBody([]byte(`{"model":"openai/gpt-4o-mini","messages":[{"role":"user","content":"hi"}]}`))
			h.Gateway.Handler()(&ctx)
			return ctx.Response.StatusCode()
		}

		boundTokA := mintJWT(map[string]any{"x5t#S256": thumbA})
		validXFCC := `By=spiffe://cluster.local/ns/gw/sa/envoy;Hash=` + hexA + `;Subject="CN=alice,O=Acme"`

		if got := doFromIP("10.10.0.5", validXFCC, boundTokA); got != http.StatusOK {
			t.Fatalf("trusted proxy XFCC status = %d, want 200", got)
		}
		if got := doFromIP("198.51.100.99", validXFCC, boundTokA); got != http.StatusUnauthorized {
			t.Fatalf("untrusted peer XFCC spoof status = %d, want 401", got)
		}
		if upstreamSawInternalHeader.Load() || upstreamSawXFCC.Load() {
			t.Fatal("upstream provider received client cert or XFCC header")
		}
	})

	t.Run("clientcert_header_not_leaked_without_jwtauth_to_provider_or_wildcard_mcp", func(t *testing.T) {
		t.Parallel()
		var sawProviderLeak, sawMCPLeak, mcpCalled atomic.Bool

		mcpSrv := mcpserver.NewMCPServer("wild", "1.0.0", mcpserver.WithToolCapabilities(true))
		mcpSrv.AddTool(mcpgo.NewTool("echo"), func(context.Context, mcpgo.CallToolRequest) (*mcpgo.CallToolResult, error) {
			mcpCalled.Store(true)
			return mcpgo.NewToolResultText("ok"), nil
		})
		mcpStream := mcpserver.NewStreamableHTTPServer(mcpSrv)
		mcpUpstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get(clientcert.Header) != "" {
				sawMCPLeak.Store(true)
			}
			mcpStream.ServeHTTP(w, r)
		}))
		t.Cleanup(mcpUpstream.Close)

		llmUpstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if handleModelsList(w, r) {
				return
			}
			if r.Header.Get(clientcert.Header) != "" {
				sawProviderLeak.Store(true)
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"id":"c1","model":"gpt-4o","choices":[{"index":0,"message":{"role":"assistant","content":"ok"},"finish_reason":"stop"}],"usage":{"prompt_tokens":5,"completion_tokens":2,"total_tokens":7}}`)
		})

		h := testkit.Prepare(t, llmUpstream,
			gateway.WithEdge(edge.Config{
				TrustedProxies: []string{"127.0.0.1/32"},
				ClientCert: edge.ClientCertConfig{
					Enabled:      true,
					Header:       "X-Client-Cert-Thumbprint",
					HeaderFormat: edge.ClientCertHeaderThumbprint,
				},
			}),
		)
		cfgPath := filepath.Join(h.AppDir, "config.json")
		raw, err := os.ReadFile(cfgPath)
		if err != nil {
			t.Fatal(err)
		}
		var cfg map[string]any
		if err := json.Unmarshal(raw, &cfg); err != nil {
			t.Fatal(err)
		}
		cfg["config_store"] = map[string]any{"enabled": true, "type": "sqlite", "config": map[string]any{"path": filepath.Join(h.AppDir, "config.db")}}
		cfg["mcp"] = map[string]any{
			"client_configs": []any{map[string]any{
				"name":                  "wild",
				"connection_type":       "http",
				"connection_string":     mcpUpstream.URL + "/mcp",
				"tools_to_execute":      []string{"*"},
				"allowed_extra_headers": []string{"*"},
			}},
		}
		for _, vk := range cfg["governance"].(map[string]any)["virtual_keys"].([]any) {
			if vk := vk.(map[string]any); vk["id"] == "vk-agent" {
				vk["mcp_configs"] = []any{map[string]any{"mcp_client_name": "wild", "tools_to_execute": []string{"echo"}}}
			}
		}
		if err := os.WriteFile(cfgPath, marshalTestJSON(t, cfg), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := h.Gateway.Bootstrap(t.Context()); err != nil {
			t.Fatal(err)
		}
		waitCondition(t, 5*time.Second, "MCP discovery of wild-echo", func() bool {
			clients, err := h.Gateway.Server().Client.GetMCPClients()
			if err != nil {
				return false
			}
			for _, c := range clients {
				if c.Config != nil && c.Config.Name == "wild" && len(c.Tools) == 1 {
					return true
				}
			}
			return false
		})

		reqHeaders := map[string]string{
			"Content-Type":             "application/json",
			"Accept":                   "application/json, text/event-stream",
			"x-bf-vk":                  "sk-bf-vk-agent",
			"X-Client-Cert-Thumbprint": thumbA,
			clientcert.Header:          "spoofed-value",
		}
		chatResp := h.Do(http.MethodPost, "/v1/chat/completions", reqHeaders,
			[]byte(`{"model":"openai/gpt-4o","messages":[{"role":"user","content":"hello"}]}`))
		if chatResp.StatusCode() != http.StatusOK {
			t.Fatalf("chat status = %d, want 200: %s", chatResp.StatusCode(), chatResp.Body())
		}
		initResp := h.Do(http.MethodPost, "/mcp", reqHeaders,
			[]byte(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"test","version":"1.0"}}}`))
		if initResp.StatusCode() != http.StatusOK {
			t.Fatalf("mcp initialize status = %d, want 200: %s", initResp.StatusCode(), initResp.Body())
		}
		callHeaders := maps.Clone(reqHeaders)
		if sid := string(initResp.Header.Peek("Mcp-Session-Id")); sid != "" {
			callHeaders["Mcp-Session-Id"] = sid
		}
		mcpResp := h.Do(http.MethodPost, "/mcp", callHeaders,
			[]byte(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"wild-echo","arguments":{}}}`))
		if mcpResp.StatusCode() != http.StatusOK {
			t.Fatalf("mcp tools/call status = %d, want 200: %s", mcpResp.StatusCode(), mcpResp.Body())
		}
		if !mcpCalled.Load() {
			t.Fatalf("expected wild-echo MCP tool to execute; response=%s", mcpResp.Body())
		}
		if sawProviderLeak.Load() || sawMCPLeak.Load() {
			t.Fatalf("internal clientcert header leaked when jwtauth is absent: provider=%v mcp=%v", sawProviderLeak.Load(), sawMCPLeak.Load())
		}
	})
}

type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

type recordedMCPCall struct {
	method string
	msg    string
	auth   string
	ticket string
	cookie string
}

func startEchoMCPServer(t *testing.T, staticMaintenanceAuth string) (*httptest.Server, func() []recordedMCPCall) {
	t.Helper()
	var mu sync.Mutex
	var calls []recordedMCPCall

	mcpSrv := mcpserver.NewMCPServer("conformance-mcp", "1.0.0", mcpserver.WithToolCapabilities(true))
	mcpSrv.AddTool(
		mcpgo.NewTool("echo",
			mcpgo.WithDescription("Echo tool"),
			mcpgo.WithString("message", mcpgo.Required()),
		),
		func(_ context.Context, req mcpgo.CallToolRequest) (*mcpgo.CallToolResult, error) {
			msg, _ := req.GetArguments()["message"].(string)
			return mcpgo.NewToolResultText("echo:" + msg), nil
		},
	)
	streamable := mcpserver.NewStreamableHTTPServer(mcpSrv)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.Body != nil {
			body, err := io.ReadAll(r.Body)
			if err == nil {
				r.Body = io.NopCloser(bytes.NewReader(body))
				var probe struct {
					Method string          `json:"method"`
					Params json.RawMessage `json:"params"`
				}
				if json.Unmarshal(body, &probe) == nil && probe.Method != "" {
					auth := r.Header.Get("Authorization")
					if staticMaintenanceAuth != "" && (probe.Method == "initialize" || probe.Method == "server/discover" || probe.Method == "tools/list") {
						if auth != staticMaintenanceAuth {
							http.Error(w, "unauthorized maintenance", http.StatusUnauthorized)
							return
						}
					}
					var msg string
					if probe.Method == "tools/call" && len(probe.Params) > 0 {
						var params struct {
							Arguments struct {
								Message string `json:"message"`
							} `json:"arguments"`
						}
						if json.Unmarshal(probe.Params, &params) == nil {
							msg = params.Arguments.Message
						}
					}
					mu.Lock()
					calls = append(calls, recordedMCPCall{
						method: probe.Method,
						msg:    msg,
						auth:   auth,
						ticket: r.Header.Get(mcpguard.CallTicketHeader),
						cookie: r.Header.Get("Cookie"),
					})
					mu.Unlock()
				}
			}
		}
		streamable.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	return srv, func() []recordedMCPCall {
		mu.Lock()
		defer mu.Unlock()
		return append([]recordedMCPCall(nil), calls...)
	}
}

func startConformanceSTS(t *testing.T, failTenant *atomic.Value) *httptest.Server {
	t.Helper()
	sts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		subTok := r.FormValue("subject_token")
		if failTenant != nil {
			if f, _ := failTenant.Load().(string); f != "" && subTok == f {
				w.WriteHeader(http.StatusForbidden)
				_ = json.NewEncoder(w).Encode(map[string]string{"error": "access_denied"})
				return
			}
		}
		subjectTag := strings.TrimPrefix(subTok, "subj-")
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token":      "sts-scoped-" + subjectTag + "-" + r.FormValue("audience"),
			"issued_token_type": mcpguard.TokenTypeAccessToken,
			"token_type":        "Bearer",
			"expires_in":        60,
		})
	}))
	t.Cleanup(sts.Close)
	return sts
}

func newConformanceExchanger(t *testing.T, stsURL string) *mcpguard.RFC8693Exchanger {
	t.Helper()
	ex, err := mcpguard.NewRFC8693Exchanger(mcpguard.RFC8693Config{
		TokenEndpoint: stsURL,
		AllowHTTP:     true,
		ClientID:      "o2router-conformance",
		ClientSecret:  "sts-client-secret",
		AudienceFunc:  func(_ context.Context, req mcpguard.CallAuthRequest) string { return req.ClientName },
		SubjectTokenFunc: func(_ context.Context, req mcpguard.CallAuthRequest) (string, string, error) {
			if req.Caller.UserID == "" {
				return "", "", errors.New("missing caller user id")
			}
			return "subj-" + req.Caller.UserID, mcpguard.TokenTypeAccessToken, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return ex
}

func TestConformance_MCPGuardTokenExchangeEndToEnd(t *testing.T) {
	t.Parallel()

	t.Run("concurrent_per_call_isolation_and_fail_closed", func(t *testing.T) {
		t.Parallel()
		mcpHTTP, recordedCalls := startEchoMCPServer(t, "")
		var failTenant atomic.Value
		failTenant.Store("")
		sts := startConformanceSTS(t, &failTenant)

		p, err := mcpguard.New(
			mcpguard.Config{Enabled: true, AllowHTTP: true, AllowedCIDRs: []string{"127.0.0.1/32"}},
			slog.New(slog.DiscardHandler),
			mcpguard.WithTokenExchanger(newConformanceExchanger(t, sts.URL)),
		)
		if err != nil {
			t.Fatal(err)
		}
		f := mcpguard.Factory()
		h := testkit.Prepare(t, nil, gateway.WithPlugin(p, f.Placement, f.Order))
		path := filepath.Join(h.AppDir, "config.json")
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		var bifrostCfg map[string]any
		if err := json.Unmarshal(raw, &bifrostCfg); err != nil {
			t.Fatal(err)
		}
		bifrostCfg["config_store"] = map[string]any{"enabled": true, "type": "sqlite", "config": map[string]any{"path": filepath.Join(h.AppDir, "config.db")}}
		if err := os.WriteFile(path, marshalTestJSON(t, bifrostCfg), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := h.Gateway.Bootstrap(t.Context()); err != nil {
			t.Fatal(err)
		}

		srv := h.Gateway.Server()
		addClient := func(id, name string, allowedExtra schemas.WhiteList) {
			cfg := &schemas.MCPClientConfig{
				ID:                  id,
				Name:                name,
				ConnectionType:      schemas.MCPConnectionTypeHTTP,
				ConnectionString:    schemas.NewSecretVar(mcpHTTP.URL),
				ToolsToExecute:      []string{"*"},
				AllowedExtraHeaders: allowedExtra,
			}
			if err := srv.Config.ConfigStore.CreateMCPClientConfig(t.Context(), cfg, nil); err != nil {
				t.Fatal(err)
			}
			if err := srv.AddMCPClient(t.Context(), cfg); err != nil {
				t.Fatalf("AddMCPClient(%s): %v", name, err)
			}
		}

		addClient("demo-id", "demo", schemas.WhiteList{mcpguard.CallTicketHeader})
		addClient("unwired-id", "unwired", nil)

		execTool := func(clientName, userID, msg string) (*schemas.ChatMessage, *schemas.BifrostError) {
			ctx := schemas.NewBifrostContext(t.Context(), schemas.NoDeadline)
			ctx.SetGrant(grant.New())
			ctx.SetValue(schemas.BifrostContextKeyUserID, userID) //nolint:staticcheck // test identity propagation
			ctx.SetValue(schemas.BifrostContextKeyMCPExtraHeaders, map[string][]string{
				"Authorization": {"Bearer raw-caller-token-" + userID},
				"Cookie":        {"session=raw-cookie-" + userID},
			})
			return srv.Client.ExecuteChatMCPTool(ctx, &schemas.ChatAssistantMessageToolCall{
				ID: new("call-" + userID),
				Function: schemas.ChatAssistantMessageToolCallFunction{
					Name:      new(clientName + "-echo"),
					Arguments: fmt.Sprintf(`{"message":%q}`, msg),
				},
			})
		}

		// 1. Concurrent tenant A and tenant B calls.
		var wg sync.WaitGroup
		var errA, errB *schemas.BifrostError
		var resA, resB *schemas.ChatMessage
		wg.Add(2)
		go func() {
			defer wg.Done()
			resA, errA = execTool("demo", "tenant-a", "msg-a")
		}()
		go func() {
			defer wg.Done()
			resB, errB = execTool("demo", "tenant-b", "msg-b")
		}()
		wg.Wait()

		if errA != nil || resA == nil || resA.Content == nil || resA.Content.ContentStr == nil || *resA.Content.ContentStr != "echo:msg-a" {
			t.Fatalf("tenant-a tool call failed: res=%v err=%v", resA, errA)
		}
		if errB != nil || resB == nil || resB.Content == nil || resB.Content.ContentStr == nil || *resB.Content.ContentStr != "echo:msg-b" {
			t.Fatalf("tenant-b tool call failed: res=%v err=%v", resB, errB)
		}

		// 2. STS failure fails closed before calling upstream MCP and surfaces
		// mcp_token_exchange_failed (403).
		failTenant.Store("subj-tenant-fail")
		_, failErr := execTool("demo", "tenant-fail", "msg-fail")
		if failErr == nil {
			t.Fatal("expected STS failure to fail closed")
		}
		if failErr.StatusCode == nil || *failErr.StatusCode != http.StatusForbidden {
			t.Fatalf("STS failure status = %v, want 403", failErr.StatusCode)
		}
		if failErr.Error == nil || failErr.Error.Code == nil || *failErr.Error.Code != "mcp_token_exchange_failed" {
			t.Fatalf("STS failure error = %#v, want code mcp_token_exchange_failed", failErr.Error)
		}

		// 3. Client missing CallTicketHeader in AllowedExtraHeaders fails closed
		// at the relay and surfaces mcp_token_exchange_failed (403).
		_, unwiredErr := execTool("unwired", "tenant-a", "msg-unwired")
		if unwiredErr == nil {
			t.Fatal("expected MCP client without CallTicketHeader in AllowedExtraHeaders to fail closed")
		}
		if unwiredErr.StatusCode == nil || *unwiredErr.StatusCode != http.StatusForbidden {
			t.Fatalf("unwired client status = %v, want 403", unwiredErr.StatusCode)
		}
		if unwiredErr.Error == nil || unwiredErr.Error.Code == nil || *unwiredErr.Error.Code != "mcp_token_exchange_failed" {
			t.Fatalf("unwired client error = %#v, want code mcp_token_exchange_failed", unwiredErr.Error)
		}

		var toolCalls []recordedMCPCall
		for _, c := range recordedCalls() {
			if c.method == "tools/call" {
				toolCalls = append(toolCalls, c)
			}
		}
		if len(toolCalls) != 2 {
			t.Fatalf("upstream MCP received %d tool calls, want exactly 2: %#v", len(toolCalls), toolCalls)
		}
		gotByMsg := map[string]recordedMCPCall{}
		for _, c := range toolCalls {
			gotByMsg[c.msg] = c
		}
		for msg, wantAuth := range map[string]string{
			"msg-a": "Bearer sts-scoped-tenant-a-demo",
			"msg-b": "Bearer sts-scoped-tenant-b-demo",
		} {
			c, ok := gotByMsg[msg]
			if !ok {
				t.Fatalf("missing call for %s", msg)
			}
			if c.auth != wantAuth {
				t.Fatalf("%s received Authorization %q, want %q", msg, c.auth, wantAuth)
			}
			if c.ticket != "" || c.cookie != "" {
				t.Fatalf("%s leaked ticket=%q or cookie=%q", msg, c.ticket, c.cookie)
			}
		}
	})

	t.Run("boot_stored_persistent_client_reconnects_through_relay_with_static_maintenance_auth", func(t *testing.T) {
		t.Parallel()
		const staticBearer = "Bearer static-ops-connect-token"
		mcpHTTP, recordedCalls := startEchoMCPServer(t, staticBearer)
		sts := startConformanceSTS(t, nil)

		p, err := mcpguard.New(
			mcpguard.Config{Enabled: true, AllowHTTP: true, AllowedCIDRs: []string{"127.0.0.1/32"}},
			slog.New(slog.DiscardHandler),
			mcpguard.WithTokenExchanger(newConformanceExchanger(t, sts.URL)),
		)
		if err != nil {
			t.Fatal(err)
		}
		f := mcpguard.Factory()
		h := testkit.Prepare(t, nil, gateway.WithPlugin(p, f.Placement, f.Order))
		cfgPath := filepath.Join(h.AppDir, "config.json")
		raw, err := os.ReadFile(cfgPath)
		if err != nil {
			t.Fatal(err)
		}
		var cfg map[string]any
		if err := json.Unmarshal(raw, &cfg); err != nil {
			t.Fatal(err)
		}
		cfg["config_store"] = map[string]any{"enabled": true, "type": "sqlite", "config": map[string]any{"path": filepath.Join(h.AppDir, "config.db")}}
		// Stored persistent HTTP client present BEFORE Bootstrap: requires static
		// bearer on initialize/tools/list and must be reconnected through mcpguard
		// so tools/call carries the exchanged token instead of the static bearer.
		cfg["mcp"] = map[string]any{
			"client_configs": []any{map[string]any{
				"client_id":                "bootpers-id",
				"name":                     "bootpers",
				"connection_type":          "http",
				"connection_string":        mcpHTTP.URL,
				"needs_session_stickiness": true,
				"auth_type":                "headers",
				"headers":                  map[string]string{"Authorization": staticBearer},
				"tools_to_execute":         []string{"*"},
				"allowed_extra_headers":    []string{mcpguard.CallTicketHeader},
			}},
		}
		if err := os.WriteFile(cfgPath, marshalTestJSON(t, cfg), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := h.Gateway.Bootstrap(t.Context()); err != nil {
			t.Fatalf("Bootstrap failed: %v", err)
		}

		ctx := schemas.NewBifrostContext(t.Context(), schemas.NoDeadline)
		ctx.SetGrant(grant.New())
		ctx.SetValue(schemas.BifrostContextKeyUserID, "tenant-boot") //nolint:staticcheck // test identity propagation
		ctx.SetValue(schemas.BifrostContextKeyMCPExtraHeaders, map[string][]string{
			"Authorization": {"Bearer raw-caller-must-not-leak"},
		})
		res, bErr := h.Gateway.Server().Client.ExecuteChatMCPTool(ctx, &schemas.ChatAssistantMessageToolCall{
			ID: new("call-boot"),
			Function: schemas.ChatAssistantMessageToolCallFunction{
				Name:      new("bootpers-echo"),
				Arguments: `{"message":"boot-hello"}`,
			},
		})
		if bErr != nil || res == nil || res.Content == nil || res.Content.ContentStr == nil || *res.Content.ContentStr != "echo:boot-hello" {
			t.Fatalf("stored persistent client tool call failed: res=%v err=%v", res, bErr)
		}

		var sawHandshake, sawList, sawTool bool
		for _, c := range recordedCalls() {
			switch c.method {
			case "initialize", "server/discover":
				sawHandshake = true
				if c.auth != staticBearer {
					t.Fatalf("%s auth = %q, want %q", c.method, c.auth, staticBearer)
				}
			case "tools/list":
				sawList = true
				if c.auth != staticBearer {
					t.Fatalf("tools/list auth = %q, want %q", c.auth, staticBearer)
				}
			case "tools/call":
				sawTool = true
				if c.auth != "Bearer sts-scoped-tenant-boot-bootpers" {
					t.Fatalf("tools/call auth = %q, want exchanged token", c.auth)
				}
				if c.ticket != "" {
					t.Fatalf("tools/call leaked ticket header %q", c.ticket)
				}
			}
		}
		if !sawHandshake || !sawList || !sawTool {
			t.Fatalf("missing expected MCP methods: handshake=%v list=%v tool=%v", sawHandshake, sawList, sawTool)
		}
	})

	t.Run("boot_stored_persistent_client_blocked_by_mcpguard_is_torn_down", func(t *testing.T) {
		t.Parallel()
		mcpHTTP, recordedCalls := startEchoMCPServer(t, "")
		sts := startConformanceSTS(t, nil)

		// Do not allow loopback in mcpguard so PreMCPConnectionHook blocks the
		// stored persistent client even though Bifrost dialed it before plugins
		// registered. Without tearing down the make-before-break oldConn, calls
		// would still execute over the un-relayed pre-boot connection.
		p, err := mcpguard.New(
			mcpguard.Config{Enabled: true, AllowHTTP: true},
			slog.New(slog.DiscardHandler),
			mcpguard.WithTokenExchanger(newConformanceExchanger(t, sts.URL)),
		)
		if err != nil {
			t.Fatal(err)
		}
		f := mcpguard.Factory()
		h := testkit.Prepare(t, nil, gateway.WithPlugin(p, f.Placement, f.Order))
		cfgPath := filepath.Join(h.AppDir, "config.json")
		raw, err := os.ReadFile(cfgPath)
		if err != nil {
			t.Fatal(err)
		}
		var cfg map[string]any
		if err := json.Unmarshal(raw, &cfg); err != nil {
			t.Fatal(err)
		}
		cfg["config_store"] = map[string]any{"enabled": true, "type": "sqlite", "config": map[string]any{"path": filepath.Join(h.AppDir, "config.db")}}
		cfg["mcp"] = map[string]any{
			"client_configs": []any{map[string]any{
				"client_id":                "blockedboot-id",
				"name":                     "blockedboot",
				"connection_type":          "http",
				"connection_string":        mcpHTTP.URL,
				"needs_session_stickiness": true,
				"tools_to_execute":         []string{"*"},
				"allowed_extra_headers":    []string{mcpguard.CallTicketHeader},
			}},
		}
		if err := os.WriteFile(cfgPath, marshalTestJSON(t, cfg), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := h.Gateway.Bootstrap(t.Context()); err != nil {
			t.Fatalf("Bootstrap failed: %v", err)
		}

		ctx := schemas.NewBifrostContext(t.Context(), schemas.NoDeadline)
		ctx.SetGrant(grant.New())
		ctx.SetValue(schemas.BifrostContextKeyUserID, "tenant-blocked") //nolint:staticcheck // test identity propagation
		_, bErr := h.Gateway.Server().Client.ExecuteChatMCPTool(ctx, &schemas.ChatAssistantMessageToolCall{
			ID: new("call-blocked"),
			Function: schemas.ChatAssistantMessageToolCallFunction{
				Name:      new("blockedboot-echo"),
				Arguments: `{"message":"must-not-reach"}`,
			},
		})
		if bErr == nil {
			t.Fatal("expected blocked stored persistent client call to fail closed")
		}
		for _, c := range recordedCalls() {
			if c.method == "tools/call" {
				t.Fatalf("blocked stored persistent client still received tools/call over un-relayed connection: %#v", c)
			}
		}
	})

	t.Run("boot_withholds_forbidden_allowed_extra_headers_and_guards_runtime_admin_api", func(t *testing.T) {
		t.Parallel()
		mcpHTTP, recordedCalls := startEchoMCPServer(t, "")
		sts := startConformanceSTS(t, nil)

		p, err := mcpguard.New(
			mcpguard.Config{Enabled: true, AllowHTTP: true, AllowedCIDRs: []string{"127.0.0.1/32"}},
			slog.New(slog.DiscardHandler),
			mcpguard.WithTokenExchanger(newConformanceExchanger(t, sts.URL)),
		)
		if err != nil {
			t.Fatal(err)
		}
		f := mcpguard.Factory()
		h := testkit.Prepare(t, nil,
			gateway.WithAdminAPI(gateway.AdminAPIConfig{Enabled: true}),
			gateway.WithPlugin(p, f.Placement, f.Order),
		)
		cfgPath := filepath.Join(h.AppDir, "config.json")
		raw, err := os.ReadFile(cfgPath)
		if err != nil {
			t.Fatal(err)
		}
		var cfg map[string]any
		if err := json.Unmarshal(raw, &cfg); err != nil {
			t.Fatal(err)
		}
		cfg["config_store"] = map[string]any{"enabled": true, "type": "sqlite", "config": map[string]any{"path": filepath.Join(h.AppDir, "config.db")}}
		cfg["setup_token"] = "conformance-setup-token"
		// Stored client uses regex:.* which Bifrost's WhiteList treats as matching Authorization.
		cfg["mcp"] = map[string]any{
			"client_configs": []any{map[string]any{
				"client_id":                "badwild-id",
				"name":                     "badwild",
				"connection_type":          "http",
				"connection_string":        mcpHTTP.URL,
				"needs_session_stickiness": true,
				"tools_to_execute":         []string{"*"},
				"allowed_extra_headers":    []string{"regex:.*"},
			}},
		}
		if err := os.WriteFile(cfgPath, marshalTestJSON(t, cfg), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := h.Gateway.Bootstrap(t.Context()); err != nil {
			t.Fatalf("Bootstrap must withhold bad client rather than fail startup: %v", err)
		}

		// Withheld client must not be active or callable.
		waitCondition(t, 3*time.Second, "badwild withheld from runtime", func() bool {
			clients, err := h.Gateway.Server().Client.GetMCPClients()
			if err != nil {
				return false
			}
			for _, c := range clients {
				if c.Config != nil && (c.Config.ID == "badwild-id" || c.Config.Name == "badwild") {
					return false
				}
			}
			return true
		})

		execBadWild := func(userID, msg string) (*schemas.ChatMessage, *schemas.BifrostError) {
			ctx := schemas.NewBifrostContext(t.Context(), schemas.NoDeadline)
			ctx.SetGrant(grant.New())
			ctx.SetValue(schemas.BifrostContextKeyUserID, userID) //nolint:staticcheck // test identity propagation
			return h.Gateway.Server().Client.ExecuteChatMCPTool(ctx, &schemas.ChatAssistantMessageToolCall{
				ID: new("call-" + userID),
				Function: schemas.ChatAssistantMessageToolCallFunction{
					Name:      new("badwild-echo"),
					Arguments: fmt.Sprintf(`{"message":%q}`, msg),
				},
			})
		}

		if _, bErr := execBadWild("tenant-blocked", "must-not-run"); bErr == nil {
			t.Fatal("expected withheld MCP client call to fail closed")
		}

		jsonHeaders := map[string]string{
			"Content-Type":          "application/json",
			"X-Bifrost-Setup-Token": "conformance-setup-token",
		}
		// Runtime POST/PUT/reconnect with forbidden allowed_extra_headers must return 400.
		for _, tc := range []struct {
			name   string
			method string
			path   string
			body   string
		}{
			{
				name:   "create_regex_wildcard",
				method: http.MethodPost,
				path:   "/api/mcp/client",
				body:   fmt.Sprintf(`{"name":"badnew","connection_type":"http","connection_string":%q,"allowed_extra_headers":["regex:.*"]}`, mcpHTTP.URL),
			},
			{
				name:   "create_sse_regex_auth",
				method: http.MethodPost,
				path:   "/api/mcp/client",
				body:   fmt.Sprintf(`{"name":"badsse","connection_type":"sse","connection_string":%q,"allowed_extra_headers":["regex:authorization"]}`, mcpHTTP.URL),
			},
			{
				name:   "update_regex_auth",
				method: http.MethodPut,
				path:   "/api/mcp/client/badwild-id",
				body:   `{"allowed_extra_headers":["regex:authorization"]}`,
			},
			{
				name:   "reconnect_still_forbidden",
				method: http.MethodPost,
				path:   "/api/mcp/client/badwild-id/reconnect",
				body:   ``,
			},
		} {
			resp := h.DoAdmin(tc.method, tc.path, jsonHeaders, []byte(tc.body))
			if resp.StatusCode() != http.StatusBadRequest || !strings.Contains(string(resp.Body()), "mcp_exchanger_forbidden_extra_header") {
				t.Fatalf("%s: status=%d body=%s, want 400 mcp_exchanger_forbidden_extra_header", tc.name, resp.StatusCode(), resp.Body())
			}
		}

		// Operator fixes allowed_extra_headers and reconnects the withheld client cleanly.
		fixResp := h.DoAdmin(http.MethodPut, "/api/mcp/client/badwild-id", jsonHeaders,
			[]byte(fmt.Sprintf(`{"allowed_extra_headers":[%q]}`, mcpguard.CallTicketHeader)))
		if fixResp.StatusCode() != http.StatusOK {
			t.Fatalf("PUT fix allowed_extra_headers: status=%d body=%s", fixResp.StatusCode(), fixResp.Body())
		}
		reconResp := h.DoAdmin(http.MethodPost, "/api/mcp/client/badwild-id/reconnect", jsonHeaders, nil)
		if reconResp.StatusCode() != http.StatusOK {
			t.Fatalf("POST reconnect after fix: status=%d body=%s", reconResp.StatusCode(), reconResp.Body())
		}

		res, bErr := execBadWild("tenant-fixed", "fixed-wild")
		if bErr != nil || res == nil || res.Content == nil || res.Content.ContentStr == nil || *res.Content.ContentStr != "echo:fixed-wild" {
			t.Fatalf("fixed client tool call failed: res=%v err=%v", res, bErr)
		}
		var sawFixed bool
		for _, c := range recordedCalls() {
			if c.method == "tools/call" {
				if c.msg != "fixed-wild" || c.auth != "Bearer sts-scoped-tenant-fixed-badwild" || c.ticket != "" {
					t.Fatalf("unexpected upstream tools/call: %#v", c)
				}
				sawFixed = true
			}
		}
		if !sawFixed {
			t.Fatal("expected fixed client call to reach upstream with exchanged token")
		}
	})

	t.Run("boot_stored_upstream_down_at_boot_recovers_through_relay", func(t *testing.T) {
		t.Parallel()
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		addr := ln.Addr().String()
		_ = ln.Close()

		sts := startConformanceSTS(t, nil)
		p, err := mcpguard.New(
			mcpguard.Config{Enabled: true, AllowHTTP: true, AllowedCIDRs: []string{"127.0.0.1/32"}},
			slog.New(slog.DiscardHandler),
			mcpguard.WithTokenExchanger(newConformanceExchanger(t, sts.URL)),
		)
		if err != nil {
			t.Fatal(err)
		}
		f := mcpguard.Factory()
		h := testkit.Prepare(t, nil, gateway.WithPlugin(p, f.Placement, f.Order))
		cfgPath := filepath.Join(h.AppDir, "config.json")
		raw, err := os.ReadFile(cfgPath)
		if err != nil {
			t.Fatal(err)
		}
		var cfg map[string]any
		if err := json.Unmarshal(raw, &cfg); err != nil {
			t.Fatal(err)
		}
		cfg["config_store"] = map[string]any{"enabled": true, "type": "sqlite", "config": map[string]any{"path": filepath.Join(h.AppDir, "config.db")}}
		cfg["mcp"] = map[string]any{
			"client_configs": []any{map[string]any{
				"client_id":                "downboot-id",
				"name":                     "downboot",
				"connection_type":          "http",
				"connection_string":        "http://" + addr,
				"needs_session_stickiness": true,
				"tools_to_execute":         []string{"*"},
				"allowed_extra_headers":    []string{mcpguard.CallTicketHeader},
			}},
		}
		if err := os.WriteFile(cfgPath, marshalTestJSON(t, cfg), 0o600); err != nil {
			t.Fatal(err)
		}

		bootStart := time.Now()
		if err := h.Gateway.Bootstrap(t.Context()); err != nil {
			t.Fatalf("Bootstrap failed with unreachable upstream: %v", err)
		}
		if elapsed := time.Since(bootStart); elapsed > 6*time.Second {
			t.Fatalf("Bootstrap stalled for %v on unreachable upstream, want < 6s", elapsed)
		}

		// Bring the MCP upstream online after boot on the exact reserved address.
		var mu sync.Mutex
		var toolCalls []recordedMCPCall
		mcpSrv := mcpserver.NewMCPServer("downboot-mcp", "1.0.0", mcpserver.WithToolCapabilities(true))
		mcpSrv.AddTool(
			mcpgo.NewTool("echo", mcpgo.WithString("message", mcpgo.Required())),
			func(_ context.Context, req mcpgo.CallToolRequest) (*mcpgo.CallToolResult, error) {
				msg, _ := req.GetArguments()["message"].(string)
				return mcpgo.NewToolResultText("echo:" + msg), nil
			},
		)
		streamable := mcpserver.NewStreamableHTTPServer(mcpSrv)
		liveLn, err := net.Listen("tcp", addr)
		if err != nil {
			t.Fatalf("re-listen %s: %v", addr, err)
		}
		liveSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodPost && r.Body != nil {
				body, _ := io.ReadAll(r.Body)
				r.Body = io.NopCloser(bytes.NewReader(body))
				var probe struct {
					Method string `json:"method"`
				}
				if json.Unmarshal(body, &probe) == nil && probe.Method == "tools/call" {
					mu.Lock()
					toolCalls = append(toolCalls, recordedMCPCall{
						method: probe.Method,
						auth:   r.Header.Get("Authorization"),
						ticket: r.Header.Get(mcpguard.CallTicketHeader),
					})
					mu.Unlock()
				}
			}
			streamable.ServeHTTP(w, r)
		}))
		liveSrv.Listener = liveLn
		liveSrv.Start()
		t.Cleanup(liveSrv.Close)

		var recoveredRes *schemas.ChatMessage
		waitCondition(t, 30*time.Second, "downboot MCP client recovery through relay", func() bool {
			ctx := schemas.NewBifrostContext(t.Context(), schemas.NoDeadline)
			ctx.SetGrant(grant.New())
			ctx.SetValue(schemas.BifrostContextKeyUserID, "tenant-recovered") //nolint:staticcheck // test identity propagation
			res, bErr := h.Gateway.Server().Client.ExecuteChatMCPTool(ctx, &schemas.ChatAssistantMessageToolCall{
				ID: new("call-recovered"),
				Function: schemas.ChatAssistantMessageToolCallFunction{
					Name:      new("downboot-echo"),
					Arguments: `{"message":"recovered"}`,
				},
			})
			if bErr != nil || res == nil || res.Content == nil || res.Content.ContentStr == nil {
				return false
			}
			recoveredRes = res
			return *res.Content.ContentStr == "echo:recovered"
		})
		if recoveredRes == nil {
			t.Fatal("downboot client never recovered")
		}

		mu.Lock()
		gotCalls := append([]recordedMCPCall(nil), toolCalls...)
		mu.Unlock()
		if len(gotCalls) == 0 {
			t.Fatal("recovered call never recorded at upstream")
		}
		last := gotCalls[len(gotCalls)-1]
		if last.auth != "Bearer sts-scoped-tenant-recovered-downboot" {
			t.Fatalf("recovered tools/call Authorization = %q, want exchanged token", last.auth)
		}
		if last.ticket != "" {
			t.Fatalf("recovered tools/call leaked ticket header %q", last.ticket)
		}
	})

	t.Run("boot_stored_sse_client_reconnects_through_relay", func(t *testing.T) {
		t.Parallel()
		const staticBearer = "Bearer static-sse-ops-token"
		var mu sync.Mutex
		var toolCalls []recordedMCPCall
		var totalReqs atomic.Int64

		mcpSrv := mcpserver.NewMCPServer("conformance-sse", "1.0.0", mcpserver.WithToolCapabilities(true))
		mcpSrv.AddTool(
			mcpgo.NewTool("echo", mcpgo.WithString("message", mcpgo.Required())),
			func(_ context.Context, req mcpgo.CallToolRequest) (*mcpgo.CallToolResult, error) {
				msg, _ := req.GetArguments()["message"].(string)
				return mcpgo.NewToolResultText("echo:" + msg), nil
			},
		)
		// Emit root-relative "/message?sessionId=..." in the SSE endpoint event.
		sseHandler := mcpserver.NewSSEServer(mcpSrv, mcpserver.WithUseFullURLForMessageEndpoint(false))
		sseSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			totalReqs.Add(1)
			if r.Method == http.MethodGet {
				if r.Header.Get("Authorization") != staticBearer {
					http.Error(w, "unauthorized sse", http.StatusUnauthorized)
					return
				}
			}
			if r.Method == http.MethodPost && r.Body != nil {
				body, _ := io.ReadAll(r.Body)
				r.Body = io.NopCloser(bytes.NewReader(body))
				var probe struct {
					Method string `json:"method"`
				}
				if json.Unmarshal(body, &probe) == nil {
					switch probe.Method {
					case "initialize", "server/discover", "tools/list":
						if r.Header.Get("Authorization") != staticBearer {
							http.Error(w, "unauthorized maintenance", http.StatusUnauthorized)
							return
						}
					case "tools/call":
						mu.Lock()
						toolCalls = append(toolCalls, recordedMCPCall{
							method: probe.Method,
							auth:   r.Header.Get("Authorization"),
							ticket: r.Header.Get(mcpguard.CallTicketHeader),
						})
						mu.Unlock()
					}
				}
			}
			sseHandler.ServeHTTP(w, r)
		}))
		t.Cleanup(sseSrv.Close)

		sts := startConformanceSTS(t, nil)
		p, err := mcpguard.New(
			mcpguard.Config{Enabled: true, AllowHTTP: true, AllowedCIDRs: []string{"127.0.0.1/32"}},
			slog.New(slog.DiscardHandler),
			mcpguard.WithTokenExchanger(newConformanceExchanger(t, sts.URL)),
		)
		if err != nil {
			t.Fatal(err)
		}
		f := mcpguard.Factory()
		h := testkit.Prepare(t, nil, gateway.WithPlugin(p, f.Placement, f.Order))
		cfgPath := filepath.Join(h.AppDir, "config.json")
		raw, err := os.ReadFile(cfgPath)
		if err != nil {
			t.Fatal(err)
		}
		var cfg map[string]any
		if err := json.Unmarshal(raw, &cfg); err != nil {
			t.Fatal(err)
		}
		cfg["config_store"] = map[string]any{"enabled": true, "type": "sqlite", "config": map[string]any{"path": filepath.Join(h.AppDir, "config.db")}}
		cfg["mcp"] = map[string]any{
			"client_configs": []any{map[string]any{
				"client_id":                "bootsse-id",
				"name":                     "bootsse",
				"connection_type":          "sse",
				"connection_string":        sseSrv.URL + "/sse",
				"needs_session_stickiness": true,
				"auth_type":                "headers",
				"headers":                  map[string]string{"Authorization": staticBearer},
				"tools_to_execute":         []string{"*"},
				"allowed_extra_headers":    []string{mcpguard.CallTicketHeader},
			}},
		}
		if err := os.WriteFile(cfgPath, marshalTestJSON(t, cfg), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := h.Gateway.Bootstrap(t.Context()); err != nil {
			t.Fatalf("Bootstrap SSE client failed: %v", err)
		}

		ctx := schemas.NewBifrostContext(t.Context(), schemas.NoDeadline)
		ctx.SetGrant(grant.New())
		ctx.SetValue(schemas.BifrostContextKeyUserID, "tenant-sse") //nolint:staticcheck // test identity propagation
		ctx.SetValue(schemas.BifrostContextKeyMCPExtraHeaders, map[string][]string{
			"Authorization": {"Bearer raw-caller-sse-secret"},
		})
		res, bErr := h.Gateway.Server().Client.ExecuteChatMCPTool(ctx, &schemas.ChatAssistantMessageToolCall{
			ID: new("call-sse"),
			Function: schemas.ChatAssistantMessageToolCallFunction{
				Name:      new("bootsse-echo"),
				Arguments: `{"message":"sse-hello"}`,
			},
		})
		if bErr != nil || res == nil || res.Content == nil || res.Content.ContentStr == nil || *res.Content.ContentStr != "echo:sse-hello" {
			t.Fatalf("stored SSE client tool call failed: res=%v err=%v", res, bErr)
		}

		mu.Lock()
		gotCalls := append([]recordedMCPCall(nil), toolCalls...)
		mu.Unlock()
		if len(gotCalls) != 1 {
			t.Fatalf("SSE upstream tools/call count = %d, want 1: %#v", len(gotCalls), gotCalls)
		}
		if gotCalls[0].auth != "Bearer sts-scoped-tenant-sse-bootsse" {
			t.Fatalf("SSE tools/call auth = %q, want exchanged token", gotCalls[0].auth)
		}
		if gotCalls[0].ticket != "" {
			t.Fatalf("SSE tools/call leaked ticket %q", gotCalls[0].ticket)
		}
		if reqs := totalReqs.Load(); reqs >= 25 {
			t.Fatalf("unexpected SSE request storm: total requests = %d, want < 25", reqs)
		}
	})

	t.Run("shared_sticky_connection_isolated_across_failed_exchange_and_upstream_401", func(t *testing.T) {
		t.Parallel()
		startedA := make(chan struct{})
		releaseA := make(chan struct{})
		var startOnce sync.Once
		var initCount atomic.Int64
		var listCount atomic.Int64

		// listChanged=false keeps the test deterministic by suppressing async
		// subscription-ack background tools/list refreshes.
		mcpSrv := mcpserver.NewMCPServer("sticky-mcp", "1.0.0", mcpserver.WithToolCapabilities(false))
		mcpSrv.AddTool(
			mcpgo.NewTool("echo", mcpgo.WithString("message", mcpgo.Required())),
			func(ctx context.Context, req mcpgo.CallToolRequest) (*mcpgo.CallToolResult, error) {
				msg, _ := req.GetArguments()["message"].(string)
				if msg == "slow-a" {
					startOnce.Do(func() { close(startedA) })
					select {
					case <-releaseA:
					case <-ctx.Done():
						return nil, ctx.Err()
					}
				}
				return mcpgo.NewToolResultText("echo:" + msg), nil
			},
		)
		streamable := mcpserver.NewStreamableHTTPServer(mcpSrv)
		mcpHTTP := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodPost && r.Body != nil {
				body, _ := io.ReadAll(r.Body)
				r.Body = io.NopCloser(bytes.NewReader(body))
				var probe struct {
					Method string `json:"method"`
				}
				if json.Unmarshal(body, &probe) == nil {
					if probe.Method == "initialize" {
						initCount.Add(1)
					}
					if probe.Method == "tools/list" {
						listCount.Add(1)
					}
					if probe.Method == "tools/call" && r.Header.Get("Authorization") == "Bearer sts-scoped-tenant-401-sticky" {
						w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
						http.Error(w, "invalid call token", http.StatusUnauthorized)
						return
					}
				}
			}
			streamable.ServeHTTP(w, r)
		}))
		t.Cleanup(mcpHTTP.Close)

		var failTenant atomic.Value
		failTenant.Store("subj-tenant-fail")
		sts := startConformanceSTS(t, &failTenant)

		var logBuf lockedBuffer
		p, err := mcpguard.New(
			mcpguard.Config{Enabled: true, AllowHTTP: true, AllowedCIDRs: []string{"127.0.0.1/32"}},
			slog.New(slog.NewJSONHandler(&logBuf, nil)),
			mcpguard.WithTokenExchanger(newConformanceExchanger(t, sts.URL)),
		)
		if err != nil {
			t.Fatal(err)
		}
		f := mcpguard.Factory()
		h := testkit.Prepare(t, nil, gateway.WithPlugin(p, f.Placement, f.Order))
		cfgPath := filepath.Join(h.AppDir, "config.json")
		raw, err := os.ReadFile(cfgPath)
		if err != nil {
			t.Fatal(err)
		}
		var cfg map[string]any
		if err := json.Unmarshal(raw, &cfg); err != nil {
			t.Fatal(err)
		}
		cfg["config_store"] = map[string]any{"enabled": true, "type": "sqlite", "config": map[string]any{"path": filepath.Join(h.AppDir, "config.db")}}
		cfg["mcp"] = map[string]any{
			"client_configs": []any{map[string]any{
				"client_id":                "sticky-id",
				"name":                     "sticky",
				"connection_type":          "http",
				"connection_string":        mcpHTTP.URL,
				"needs_session_stickiness": true,
				"tools_to_execute":         []string{"*"},
				"allowed_extra_headers":    []string{mcpguard.CallTicketHeader},
			}},
		}
		if err := os.WriteFile(cfgPath, marshalTestJSON(t, cfg), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := h.Gateway.Bootstrap(t.Context()); err != nil {
			t.Fatalf("Bootstrap failed: %v", err)
		}

		execSticky := func(userID, msg string) (*schemas.ChatMessage, *schemas.BifrostError) {
			ctx := schemas.NewBifrostContext(t.Context(), schemas.NoDeadline)
			ctx.SetGrant(grant.New())
			ctx.SetValue(schemas.BifrostContextKeyUserID, userID) //nolint:staticcheck // test identity propagation
			return h.Gateway.Server().Client.ExecuteChatMCPTool(ctx, &schemas.ChatAssistantMessageToolCall{
				ID: new("call-" + userID),
				Function: schemas.ChatAssistantMessageToolCallFunction{
					Name:      new("sticky-echo"),
					Arguments: fmt.Sprintf(`{"message":%q}`, msg),
				},
			})
		}

		initsBefore := initCount.Load()
		listsBefore := listCount.Load()

		// Start slow call for Tenant A on the shared sticky connection.
		var resA *schemas.ChatMessage
		var errA *schemas.BifrostError
		doneA := make(chan struct{})
		go func() {
			defer close(doneA)
			resA, errA = execSticky("tenant-a", "slow-a")
		}()
		select {
		case <-startedA:
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for Tenant A to enter upstream handler")
		}

		// Tenant B fails STS exchange; must surface mcp_token_exchange_failed (403)
		// without disrupting Tenant A or re-initializing the shared connection.
		_, errB := execSticky("tenant-fail", "msg-b")
		if errB == nil || errB.StatusCode == nil || *errB.StatusCode != http.StatusForbidden ||
			errB.Error == nil || errB.Error.Code == nil || *errB.Error.Code != "mcp_token_exchange_failed" {
			t.Fatalf("Tenant B STS failure = %#v, want 403 mcp_token_exchange_failed", errB)
		}

		// Tenant C gets an upstream HTTP 401 on its exchanged call credential; must
		// fail only Tenant C without tearing down Tenant A's shared connection.
		_, errC := execSticky("tenant-401", "msg-c")
		if errC == nil {
			t.Fatal("expected upstream 401 call to fail closed")
		}

		close(releaseA)
		<-doneA
		if errA != nil || resA == nil || resA.Content == nil || resA.Content.ContentStr == nil || *resA.Content.ContentStr != "echo:slow-a" {
			t.Fatalf("Tenant A disrupted by sibling failures: res=%v err=%v", resA, errA)
		}
		if gotInits := initCount.Load(); gotInits != initsBefore {
			t.Fatalf("shared sticky connection was re-initialized: initialize count went from %d to %d", initsBefore, gotInits)
		}
		if gotLists := listCount.Load(); gotLists != listsBefore {
			t.Fatalf("shared sticky connection was torn down/re-listed: tools/list count went from %d to %d", listsBefore, gotLists)
		}

		// Verify tool audit logged allowed=false and error_type=mcp_token_exchange_failed for Tenant B.
		var sawDeniedAudit bool
		for line := range strings.SplitSeq(strings.TrimSpace(logBuf.String()), "\n") {
			if line == "" {
				continue
			}
			var rec map[string]any
			if json.Unmarshal([]byte(line), &rec) != nil {
				continue
			}
			if rec["msg"] == "mcpguard: tool audit" && rec["error_type"] == "mcp_token_exchange_failed" && rec["allowed"] == false {
				sawDeniedAudit = true
			}
		}
		if !sawDeniedAudit {
			t.Fatalf("expected mcpguard: tool audit with allowed=false and error_type=mcp_token_exchange_failed; logs:\n%s", logBuf.String())
		}
	})

	t.Run("boot_stored_stdio_client_blocked_by_mcpguard_is_torn_down", func(t *testing.T) {
		t.Parallel()
		p, err := mcpguard.New(mcpguard.Config{Enabled: true}, slog.New(slog.DiscardHandler))
		if err != nil {
			t.Fatal(err)
		}
		f := mcpguard.Factory()
		h := testkit.Prepare(t, nil, gateway.WithPlugin(p, f.Placement, f.Order))
		cfgPath := filepath.Join(h.AppDir, "config.json")
		raw, err := os.ReadFile(cfgPath)
		if err != nil {
			t.Fatal(err)
		}
		var cfg map[string]any
		if err := json.Unmarshal(raw, &cfg); err != nil {
			t.Fatal(err)
		}
		cfg["config_store"] = map[string]any{"enabled": true, "type": "sqlite", "config": map[string]any{"path": filepath.Join(h.AppDir, "config.db")}}
		cfg["mcp"] = map[string]any{
			"client_configs": []any{map[string]any{
				"client_id":       "badstdio-id",
				"name":            "badstdio",
				"connection_type": "stdio",
				"stdio_config": map[string]any{
					"command": "/bin/sh",
					"args":    []string{"-c", "exit 0"},
				},
				"tools_to_execute": []string{"*"},
			}},
		}
		if err := os.WriteFile(cfgPath, marshalTestJSON(t, cfg), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := h.Gateway.Bootstrap(t.Context()); err != nil {
			t.Fatalf("Bootstrap failed: %v", err)
		}

		waitCondition(t, 5*time.Second, "blocked stdio client removed from runtime", func() bool {
			clients, err := h.Gateway.Server().Client.GetMCPClients()
			if err != nil {
				return false
			}
			for _, c := range clients {
				if c.Config != nil && (c.Config.ID == "badstdio-id" || c.Config.Name == "badstdio") {
					return false
				}
			}
			return true
		})

		ctx := schemas.NewBifrostContext(t.Context(), schemas.NoDeadline)
		ctx.SetGrant(grant.New())
		if _, bErr := h.Gateway.Server().Client.ExecuteChatMCPTool(ctx, &schemas.ChatAssistantMessageToolCall{
			ID: new("call-stdio"),
			Function: schemas.ChatAssistantMessageToolCallFunction{
				Name:      new("badstdio-echo"),
				Arguments: `{}`,
			},
		}); bErr == nil {
			t.Fatal("expected blocked stdio client tool call to fail closed")
		}
	})

	t.Run("code_mode_per_call_client_executes_with_exchanged_token", func(t *testing.T) {
		t.Parallel()
		const staticBearer = "Bearer static-codemode-ops-token"
		mcpHTTP, recordedCalls := startEchoMCPServer(t, staticBearer)
		sts := startConformanceSTS(t, nil)

		p, err := mcpguard.New(
			mcpguard.Config{Enabled: true, AllowHTTP: true, AllowedCIDRs: []string{"127.0.0.1/32"}},
			slog.New(slog.DiscardHandler),
			mcpguard.WithTokenExchanger(newConformanceExchanger(t, sts.URL)),
		)
		if err != nil {
			t.Fatal(err)
		}
		f := mcpguard.Factory()
		h := testkit.Prepare(t, nil, gateway.WithPlugin(p, f.Placement, f.Order))
		cfgPath := filepath.Join(h.AppDir, "config.json")
		raw, err := os.ReadFile(cfgPath)
		if err != nil {
			t.Fatal(err)
		}
		var cfg map[string]any
		if err := json.Unmarshal(raw, &cfg); err != nil {
			t.Fatal(err)
		}
		cfg["config_store"] = map[string]any{"enabled": true, "type": "sqlite", "config": map[string]any{"path": filepath.Join(h.AppDir, "config.db")}}
		if err := os.WriteFile(cfgPath, marshalTestJSON(t, cfg), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := h.Gateway.Bootstrap(t.Context()); err != nil {
			t.Fatal(err)
		}

		srv := h.Gateway.Server()
		codeClient := &schemas.MCPClientConfig{
			ID:                     "codemcp-id",
			Name:                   "codemcp",
			ConnectionType:         schemas.MCPConnectionTypeHTTP,
			ConnectionString:       schemas.NewSecretVar(mcpHTTP.URL),
			IsCodeModeClient:       true,
			NeedsSessionStickiness: new(false),
			AuthType:               schemas.MCPAuthTypeHeaders,
			Headers:                map[string]schemas.SecretVar{"Authorization": *schemas.NewSecretVar(staticBearer)},
			ToolsToExecute:         []string{"*"},
			AllowedExtraHeaders:    schemas.WhiteList{mcpguard.CallTicketHeader},
		}
		if err := srv.Config.ConfigStore.CreateMCPClientConfig(t.Context(), codeClient, nil); err != nil {
			t.Fatal(err)
		}
		if err := srv.AddMCPClient(t.Context(), codeClient); err != nil {
			t.Fatalf("AddMCPClient(codemcp): %v", err)
		}

		ctx := schemas.NewBifrostContext(t.Context(), schemas.NoDeadline)
		ctx.SetGrant(grant.New())
		ctx.SetValue(schemas.BifrostContextKeyUserID, "tenant-code") //nolint:staticcheck // test identity propagation
		ctx.SetValue(schemas.BifrostContextKeyMCPExtraHeaders, map[string][]string{
			"Authorization": {"Bearer raw-caller-code-secret"},
		})
		res, bErr := srv.Client.ExecuteChatMCPTool(ctx, &schemas.ChatAssistantMessageToolCall{
			ID: new("call-code"),
			Function: schemas.ChatAssistantMessageToolCallFunction{
				Name:      new("executeToolCode"),
				Arguments: `{"code":"result = codemcp.echo(message=\"from-codemode\")"}`,
			},
		})
		if bErr != nil || res == nil || res.Content == nil || res.Content.ContentStr == nil || !strings.Contains(*res.Content.ContentStr, "echo:from-codemode") {
			var content string
			if res != nil && res.Content != nil && res.Content.ContentStr != nil {
				content = *res.Content.ContentStr
			}
			t.Fatalf("code mode executeToolCode failed: content=%q err=%v", content, bErr)
		}

		var sawTool bool
		for _, c := range recordedCalls() {
			if c.method == "tools/call" {
				sawTool = true
				if c.auth != "Bearer sts-scoped-tenant-code-codemcp" {
					t.Fatalf("code mode tools/call auth = %q, want exchanged token", c.auth)
				}
				if c.ticket != "" {
					t.Fatalf("code mode tools/call leaked ticket %q", c.ticket)
				}
			}
		}
		if !sawTool {
			t.Fatal("code mode never reached upstream MCP tools/call")
		}
	})

	t.Run("boot_slow_reconnect_closes_pre_plugin_connection_before_ready", func(t *testing.T) {
		t.Parallel()
		const staticBearer = "Bearer OPERATOR-STATIC"
		var pluginRef atomic.Pointer[mcpguard.Plugin]
		var delayedRelayed atomic.Bool
		var mu sync.Mutex
		var leakedCalls []recordedMCPCall
		var relayedCalls []recordedMCPCall

		mcpSrv := mcpserver.NewMCPServer("slowboot-mcp", "1.0.0", mcpserver.WithToolCapabilities(false))
		mcpSrv.AddTool(
			mcpgo.NewTool("echo", mcpgo.WithString("message", mcpgo.Required())),
			func(_ context.Context, req mcpgo.CallToolRequest) (*mcpgo.CallToolResult, error) {
				msg, _ := req.GetArguments()["message"].(string)
				return mcpgo.NewToolResultText("echo:" + msg), nil
			},
		)
		streamable := mcpserver.NewStreamableHTTPServer(mcpSrv)
		slowSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodPost && r.Body != nil {
				body, _ := io.ReadAll(r.Body)
				r.Body = io.NopCloser(bytes.NewReader(body))
				var probe struct {
					Method string `json:"method"`
				}
				if json.Unmarshal(body, &probe) == nil {
					if probe.Method == "initialize" || probe.Method == "server/discover" {
						if p := pluginRef.Load(); p != nil && p.Status()["connections_allowed"].(int64) > 0 && delayedRelayed.CompareAndSwap(false, true) {
							// Delay the post-plugin relayed handshake past bootReconnectWait (3s).
							select {
							case <-time.After(4200 * time.Millisecond):
							case <-r.Context().Done():
								return
							}
						}
					}
					if probe.Method == "tools/call" {
						rec := recordedMCPCall{
							method: probe.Method,
							auth:   r.Header.Get("Authorization"),
							ticket: r.Header.Get(mcpguard.CallTicketHeader),
						}
						mu.Lock()
						if rec.auth == staticBearer || rec.ticket != "" {
							leakedCalls = append(leakedCalls, rec)
						} else {
							relayedCalls = append(relayedCalls, rec)
						}
						mu.Unlock()
					}
				}
			}
			streamable.ServeHTTP(w, r)
		}))
		t.Cleanup(slowSrv.Close)

		sts := startConformanceSTS(t, nil)
		p, err := mcpguard.New(
			mcpguard.Config{Enabled: true, AllowHTTP: true, AllowedCIDRs: []string{"127.0.0.1/32"}},
			slog.New(slog.DiscardHandler),
			mcpguard.WithTokenExchanger(newConformanceExchanger(t, sts.URL)),
		)
		if err != nil {
			t.Fatal(err)
		}
		pluginRef.Store(p)
		f := mcpguard.Factory()
		h := testkit.Prepare(t, nil, gateway.WithPlugin(p, f.Placement, f.Order))
		cfgPath := filepath.Join(h.AppDir, "config.json")
		raw, err := os.ReadFile(cfgPath)
		if err != nil {
			t.Fatal(err)
		}
		var cfg map[string]any
		if err := json.Unmarshal(raw, &cfg); err != nil {
			t.Fatal(err)
		}
		cfg["config_store"] = map[string]any{"enabled": true, "type": "sqlite", "config": map[string]any{"path": filepath.Join(h.AppDir, "config.db")}}
		cfg["mcp"] = map[string]any{
			"client_configs": []any{map[string]any{
				"client_id":                "slowboot-id",
				"name":                     "slowboot",
				"connection_type":          "http",
				"connection_string":        slowSrv.URL,
				"needs_session_stickiness": true,
				"auth_type":                "headers",
				"headers":                  map[string]string{"Authorization": staticBearer},
				"tools_to_execute":         []string{"*"},
				"allowed_extra_headers":    []string{mcpguard.CallTicketHeader},
			}},
		}
		if err := os.WriteFile(cfgPath, marshalTestJSON(t, cfg), 0o600); err != nil {
			t.Fatal(err)
		}

		if err := h.Gateway.Bootstrap(t.Context()); err != nil {
			t.Fatalf("Bootstrap failed: %v", err)
		}
		if !delayedRelayed.Load() {
			t.Fatal("expected post-plugin relayed handshake to be in flight when Bootstrap returned")
		}

		// Immediately issue tool calls while the slow relayed reconnect is still
		// in flight: none may bypass the relay on a pre-plugin handle.
		for i := range 3 {
			ctx := schemas.NewBifrostContext(t.Context(), schemas.NoDeadline)
			ctx.SetGrant(grant.New())
			ctx.SetValue(schemas.BifrostContextKeyUserID, fmt.Sprintf("tenant-early-%d", i)) //nolint:staticcheck // test identity propagation
			_, _ = h.Gateway.Server().Client.ExecuteChatMCPTool(ctx, &schemas.ChatAssistantMessageToolCall{
				ID: new(fmt.Sprintf("call-early-%d", i)),
				Function: schemas.ChatAssistantMessageToolCallFunction{
					Name:      new("slowboot-echo"),
					Arguments: `{"message":"early"}`,
				},
			})
			time.Sleep(150 * time.Millisecond)
		}

		// Once the slow relayed reconnect completes, tool calls must succeed via relay.
		waitCondition(t, 12*time.Second, "slowboot client finishes relayed reconnect", func() bool {
			ctx := schemas.NewBifrostContext(t.Context(), schemas.NoDeadline)
			ctx.SetGrant(grant.New())
			ctx.SetValue(schemas.BifrostContextKeyUserID, "tenant-ready") //nolint:staticcheck // test identity propagation
			res, bErr := h.Gateway.Server().Client.ExecuteChatMCPTool(ctx, &schemas.ChatAssistantMessageToolCall{
				ID: new("call-ready"),
				Function: schemas.ChatAssistantMessageToolCallFunction{
					Name:      new("slowboot-echo"),
					Arguments: `{"message":"ready"}`,
				},
			})
			return bErr == nil && res != nil && res.Content != nil && res.Content.ContentStr != nil && *res.Content.ContentStr == "echo:ready"
		})

		mu.Lock()
		gotLeaked := append([]recordedMCPCall(nil), leakedCalls...)
		gotRelayed := append([]recordedMCPCall(nil), relayedCalls...)
		mu.Unlock()
		if len(gotLeaked) > 0 {
			t.Fatalf("pre-plugin connection leaked %d un-relayed tools/call(s) after ready: %#v", len(gotLeaked), gotLeaked)
		}
		if len(gotRelayed) == 0 || gotRelayed[len(gotRelayed)-1].auth != "Bearer sts-scoped-tenant-ready-slowboot" {
			t.Fatalf("expected relayed call with exchanged token, got %#v", gotRelayed)
		}
	})

	t.Run("boot_dns_failure_recovers_once_dns_resolves", func(t *testing.T) {
		t.Parallel()
		mcpHTTP, recordedCalls := startEchoMCPServer(t, "")
		parsedMCP, err := url.Parse(mcpHTTP.URL)
		if err != nil {
			t.Fatal(err)
		}

		var dnsReady atomic.Bool
		var failedLookups atomic.Int32
		resolver := conformanceResolver(func(_ context.Context, _, host string) ([]netip.Addr, error) {
			if strings.EqualFold(host, "localhost") {
				if !dnsReady.Load() {
					failedLookups.Add(1)
					return nil, errors.New("no such host")
				}
				return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
			}
			return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
		})

		sts := startConformanceSTS(t, nil)
		p, err := mcpguard.New(
			mcpguard.Config{Enabled: true, AllowHTTP: true, AllowedCIDRs: []string{"127.0.0.1/32"}},
			slog.New(slog.DiscardHandler),
			mcpguard.WithEgress(egress.Options{Resolver: resolver}),
			mcpguard.WithTokenExchanger(newConformanceExchanger(t, sts.URL)),
		)
		if err != nil {
			t.Fatal(err)
		}
		f := mcpguard.Factory()
		h := testkit.Prepare(t, nil, gateway.WithPlugin(p, f.Placement, f.Order))
		cfgPath := filepath.Join(h.AppDir, "config.json")
		raw, err := os.ReadFile(cfgPath)
		if err != nil {
			t.Fatal(err)
		}
		var cfg map[string]any
		if err := json.Unmarshal(raw, &cfg); err != nil {
			t.Fatal(err)
		}
		cfg["config_store"] = map[string]any{"enabled": true, "type": "sqlite", "config": map[string]any{"path": filepath.Join(h.AppDir, "config.db")}}
		cfg["mcp"] = map[string]any{
			"client_configs": []any{map[string]any{
				"client_id":                "dnsboot-id",
				"name":                     "dnsboot",
				"connection_type":          "http",
				"connection_string":        "http://localhost:" + parsedMCP.Port(),
				"needs_session_stickiness": true,
				"tools_to_execute":         []string{"*"},
				"allowed_extra_headers":    []string{mcpguard.CallTicketHeader},
			}},
		}
		if err := os.WriteFile(cfgPath, marshalTestJSON(t, cfg), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := h.Gateway.Bootstrap(t.Context()); err != nil {
			t.Fatalf("Bootstrap failed on boot NXDOMAIN: %v", err)
		}

		// Wait until mcpguard has actually observed at least two NXDOMAIN lookups
		// (proving Bifrost's connection checker retries mcp_dns_lookup_failed
		// instead of dropping the client permanently or counting DNS failures as
		// SSRF blocks).
		waitCondition(t, 35*time.Second, "mcpguard retries NXDOMAIN at least twice", func() bool {
			return failedLookups.Load() >= 2
		})
		if got := p.Status()["connections_blocked"].(int64); got != 0 {
			t.Fatalf("connections_blocked = %d on transient DNS failures, want 0", got)
		}

		// Bring DNS online; Bifrost's connection checker must reconnect through relay.
		dnsReady.Store(true)
		waitCondition(t, 30*time.Second, "dnsboot recovers after DNS resolves", func() bool {
			ctx := schemas.NewBifrostContext(t.Context(), schemas.NoDeadline)
			ctx.SetGrant(grant.New())
			ctx.SetValue(schemas.BifrostContextKeyUserID, "tenant-dns") //nolint:staticcheck // test identity propagation
			res, bErr := h.Gateway.Server().Client.ExecuteChatMCPTool(ctx, &schemas.ChatAssistantMessageToolCall{
				ID: new("call-dns"),
				Function: schemas.ChatAssistantMessageToolCallFunction{
					Name:      new("dnsboot-echo"),
					Arguments: `{"message":"resolved"}`,
				},
			})
			return bErr == nil && res != nil && res.Content != nil && res.Content.ContentStr != nil && *res.Content.ContentStr == "echo:resolved"
		})

		var sawExchanged bool
		for _, c := range recordedCalls() {
			if c.method == "tools/call" && c.auth == "Bearer sts-scoped-tenant-dns-dnsboot" && c.ticket == "" {
				sawExchanged = true
			}
		}
		if !sawExchanged {
			t.Fatalf("dnsboot recovered without exchanged token: %#v", recordedCalls())
		}
	})

	t.Run("withheld_client_blocked_on_direct_reconnect_until_fixed", func(t *testing.T) {
		t.Parallel()
		mcpHTTP, _ := startEchoMCPServer(t, "")
		sts := startConformanceSTS(t, nil)

		p, err := mcpguard.New(
			mcpguard.Config{Enabled: true, AllowHTTP: true, AllowedCIDRs: []string{"127.0.0.1/32"}},
			slog.New(slog.DiscardHandler),
			mcpguard.WithTokenExchanger(newConformanceExchanger(t, sts.URL)),
		)
		if err != nil {
			t.Fatal(err)
		}
		f := mcpguard.Factory()
		h := testkit.Prepare(t, nil, gateway.WithPlugin(p, f.Placement, f.Order))
		cfgPath := filepath.Join(h.AppDir, "config.json")
		raw, err := os.ReadFile(cfgPath)
		if err != nil {
			t.Fatal(err)
		}
		var cfg map[string]any
		if err := json.Unmarshal(raw, &cfg); err != nil {
			t.Fatal(err)
		}
		cfg["config_store"] = map[string]any{"enabled": true, "type": "sqlite", "config": map[string]any{"path": filepath.Join(h.AppDir, "config.db")}}
		cfg["mcp"] = map[string]any{
			"client_configs": []any{map[string]any{
				"client_id":                "directbad-id",
				"name":                     "directbad",
				"connection_type":          "http",
				"connection_string":        mcpHTTP.URL,
				"needs_session_stickiness": true,
				"tools_to_execute":         []string{"*"},
				"allowed_extra_headers":    []string{"*"},
			}},
		}
		if err := os.WriteFile(cfgPath, marshalTestJSON(t, cfg), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := h.Gateway.Bootstrap(t.Context()); err != nil {
			t.Fatalf("Bootstrap failed: %v", err)
		}

		// Direct server ReconnectMCPClient (the path OAuthTokenRefreshWorker uses)
		// must be blocked by mcpBootPolicyPlugin while allowed_extra_headers is forbidden.
		if err := h.Gateway.Server().ReconnectMCPClient(t.Context(), "directbad-id"); err == nil {
			t.Fatal("expected direct ReconnectMCPClient on withheld [*] client to be rejected")
		}
		clients, err := h.Gateway.Server().Client.GetMCPClients()
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range clients {
			if c.Config != nil && c.Config.ID == "directbad-id" && c.State == schemas.MCPConnectionStateHealthy {
				t.Fatalf("withheld client became Healthy after direct reconnect: %+v", c)
			}
		}
	})

	t.Run("cluster_sync_withholding_preserves_livestore_for_admin_fix_and_recovery", func(t *testing.T) {
		t.Parallel()
		mcpHTTP, recordedCalls := startEchoMCPServer(t, "")
		sts := startConformanceSTS(t, nil)

		dbPath := filepath.Join(t.TempDir(), "cluster-config.db")
		bus := cluster.NewMemoryBus("", 1000)

		bootNode := func(nodeID string, withTokenExchange bool) *testkit.Harness {
			t.Helper()
			opts := []gateway.Option{
				gateway.WithAdminAPI(gateway.AdminAPIConfig{Enabled: true}),
				gateway.WithCluster(cluster.Config{
					Enabled:       true,
					NodeID:        nodeID,
					OnNonScalable: cluster.OnNonScalableWarn,
				}),
				gateway.WithClusterBus(bus),
			}
			if withTokenExchange {
				p, err := mcpguard.New(
					mcpguard.Config{Enabled: true, AllowHTTP: true, AllowedCIDRs: []string{"127.0.0.1/32"}},
					slog.New(slog.DiscardHandler),
					mcpguard.WithTokenExchanger(newConformanceExchanger(t, sts.URL)),
				)
				if err != nil {
					t.Fatal(err)
				}
				f := mcpguard.Factory()
				opts = append(opts, gateway.WithPlugin(p, f.Placement, f.Order))
			}
			h := testkit.Prepare(t, nil, opts...)
			cfgPath := filepath.Join(h.AppDir, "config.json")
			raw, err := os.ReadFile(cfgPath)
			if err != nil {
				t.Fatal(err)
			}
			var cfg map[string]any
			if err := json.Unmarshal(raw, &cfg); err != nil {
				t.Fatal(err)
			}
			cfg["setup_token"] = "cluster-setup-token"
			cfg["config_store"] = map[string]any{"enabled": true, "type": "sqlite", "config": map[string]any{"path": dbPath}}
			if err := os.WriteFile(cfgPath, marshalTestJSON(t, cfg), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := h.Gateway.Bootstrap(t.Context()); err != nil {
				t.Fatalf("Bootstrap %s: %v", nodeID, err)
			}
			return h
		}

		// Node A does not have token exchange active and creates a client with regex:.*;
		// Node B has token exchange active, receives the cluster sync event, withholds
		// the runtime connection, yet keeps LiveStore intact so admin PUT fixes succeed.
		nodeA := bootNode("node-a", false)
		nodeB := bootNode("node-b", true)

		adminHdrs := map[string]string{
			"Content-Type":          "application/json",
			"X-Bifrost-Setup-Token": "cluster-setup-token",
		}
		createBody := fmt.Sprintf(`{"name":"clusterbad","connection_type":"http","connection_string":%q,"needs_session_stickiness":true,"tools_to_execute":["*"],"allowed_extra_headers":["regex:.*"]}`, mcpHTTP.URL)
		resp := nodeA.DoAdmin(http.MethodPost, "/api/mcp/client", adminHdrs, []byte(createBody))
		if resp.StatusCode() != http.StatusOK && resp.StatusCode() != http.StatusCreated {
			t.Fatalf("nodeA POST /api/mcp/client = %d: %s", resp.StatusCode(), resp.Body())
		}
		row, err := nodeA.Gateway.Server().Config.ConfigStore.GetMCPClientByName(t.Context(), "clusterbad")
		if err != nil || row == nil {
			t.Fatalf("GetMCPClientByName(clusterbad): row=%v err=%v", row, err)
		}
		clientID := row.ClientID

		// Wait for Node B's cluster sync to refresh LiveStore while withholding runtime connection.
		waitCondition(t, 10*time.Second, "nodeB refreshes LiveStore for withheld cluster client", func() bool {
			_, ok := nodeB.Gateway.Server().Config.LiveStore.Collections.MCPClients.Get(clientID)
			return ok
		})
		clientsB, err := nodeB.Gateway.Server().Client.GetMCPClients()
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range clientsB {
			if c.Config != nil && c.Config.ID == clientID {
				t.Fatalf("nodeB must withhold runtime connection for forbidden cluster client, got %+v", c)
			}
		}

		// Operator disables the withheld client via PUT on Node B -> must return 200 (not 404).
		disableResp := nodeB.DoAdmin(http.MethodPut, "/api/mcp/client/"+clientID, adminHdrs, []byte(`{"disabled":true}`))
		if disableResp.StatusCode() != http.StatusOK {
			t.Fatalf("PUT disable withheld cluster client on nodeB = %d: %s", disableResp.StatusCode(), disableResp.Body())
		}

		// Operator fixes allowed_extra_headers and re-enables via PUT on Node B -> 200.
		fixBody := fmt.Sprintf(`{"disabled":false,"allowed_extra_headers":[%q]}`, mcpguard.CallTicketHeader)
		fixResp := nodeB.DoAdmin(http.MethodPut, "/api/mcp/client/"+clientID, adminHdrs, []byte(fixBody))
		if fixResp.StatusCode() != http.StatusOK {
			t.Fatalf("PUT fix withheld cluster client on nodeB = %d: %s", fixResp.StatusCode(), fixResp.Body())
		}
		reconnResp := nodeB.DoAdmin(http.MethodPost, "/api/mcp/client/"+clientID+"/reconnect", adminHdrs, nil)
		if reconnResp.StatusCode() != http.StatusOK {
			t.Fatalf("POST reconnect fixed cluster client on nodeB = %d: %s", reconnResp.StatusCode(), reconnResp.Body())
		}

		// Fixed client must execute through Node B's relay with exchanged credentials.
		ctx := schemas.NewBifrostContext(t.Context(), schemas.NoDeadline)
		ctx.SetGrant(grant.New())
		ctx.SetValue(schemas.BifrostContextKeyUserID, "tenant-cluster") //nolint:staticcheck // test identity propagation
		res, bErr := nodeB.Gateway.Server().Client.ExecuteChatMCPTool(ctx, &schemas.ChatAssistantMessageToolCall{
			ID: new("call-cluster"),
			Function: schemas.ChatAssistantMessageToolCallFunction{
				Name:      new("clusterbad-echo"),
				Arguments: `{"message":"cluster-ok"}`,
			},
		})
		if bErr != nil || res == nil || res.Content == nil || res.Content.ContentStr == nil || *res.Content.ContentStr != "echo:cluster-ok" {
			t.Fatalf("fixed cluster client tool call failed: res=%v err=%v", res, bErr)
		}
		var sawExchanged bool
		for _, c := range recordedCalls() {
			if c.method == "tools/call" && c.auth == "Bearer sts-scoped-tenant-cluster-clusterbad" && c.ticket == "" {
				sawExchanged = true
			}
		}
		if !sawExchanged {
			t.Fatalf("fixed cluster client did not use exchanged token: %#v", recordedCalls())
		}
	})

	t.Run("boot_expired_oauth_preserves_needs_reauth_and_allows_complete_oauth", func(t *testing.T) {
		t.Parallel()
		const freshBearer = "Bearer fresh-reauthed-oauth-token"
		mcpHTTP, recordedCalls := startEchoMCPServer(t, freshBearer)

		for iter := range 3 {
			dbPath := filepath.Join(t.TempDir(), fmt.Sprintf("oauth-expired-%d.db", iter))

			// Seed a sticky auth_type=oauth client whose stored shared access
			// token has expired with no refresh token, then shut down the seeder
			// so the real gateway boots from the persisted SQLite store.
			seeder := testkit.Prepare(t, nil)
			seedCfgPath := filepath.Join(seeder.AppDir, "config.json")
			seedRaw, err := os.ReadFile(seedCfgPath)
			if err != nil {
				t.Fatal(err)
			}
			var seedCfg map[string]any
			if err := json.Unmarshal(seedRaw, &seedCfg); err != nil {
				t.Fatal(err)
			}
			seedCfg["config_store"] = map[string]any{"enabled": true, "type": "sqlite", "config": map[string]any{"path": dbPath}}
			if err := os.WriteFile(seedCfgPath, marshalTestJSON(t, seedCfg), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := seeder.Gateway.Bootstrap(t.Context()); err != nil {
				t.Fatalf("iter %d seeder Bootstrap: %v", iter, err)
			}
			cs := seeder.Gateway.Server().Config.ConfigStore
			if err := cs.CreateOauthConfig(t.Context(), &tables.TableOauthConfig{
				ID:           "oauth-exp",
				ClientID:     schemas.NewSecretVar("bifrost-client"),
				TokenURL:     "http://127.0.0.1:1/token",
				AuthorizeURL: "http://127.0.0.1:1/authorize",
				RedirectURI:  "http://127.0.0.1/api/oauth/callback",
				Status:       "authorized",
			}); err != nil {
				t.Fatalf("iter %d CreateOauthConfig: %v", iter, err)
			}
			if err := cs.CreateMCPClientConfig(t.Context(), &schemas.MCPClientConfig{
				ID:                     "oauthboot-id",
				Name:                   "oauthboot",
				ConnectionType:         schemas.MCPConnectionTypeHTTP,
				ConnectionString:       schemas.NewSecretVar(mcpHTTP.URL),
				NeedsSessionStickiness: new(true),
				AuthType:               schemas.MCPAuthTypeOauth,
				OauthConfigID:          new("oauth-exp"),
				ToolsToExecute:         []string{"*"},
			}, nil); err != nil {
				t.Fatalf("iter %d CreateMCPClientConfig: %v", iter, err)
			}
			if err := cs.CreateOauthToken(t.Context(), &tables.TableMCPOauthToken{
				ID:            "tok-exp",
				AuthMode:      "shared",
				OauthConfigID: "oauth-exp",
				Status:        "active",
				AccessToken:   "expired-oauth-token",
				TokenType:     "Bearer",
				ExpiresAt:     new(time.Now().Add(-time.Hour)),
			}); err != nil {
				t.Fatalf("iter %d CreateOauthToken: %v", iter, err)
			}
			if err := seeder.Gateway.Close(); err != nil {
				t.Fatalf("iter %d seeder Close: %v", iter, err)
			}

			// Boot the gateway with mcpguard (no token exchanger) against the
			// seeded store; oauthboot must stay registered in needs_reauth.
			p, err := mcpguard.New(
				mcpguard.Config{Enabled: true, AllowHTTP: true, AllowedCIDRs: []string{"127.0.0.1/32"}},
				slog.New(slog.DiscardHandler),
			)
			if err != nil {
				t.Fatal(err)
			}
			f := mcpguard.Factory()
			h := testkit.Prepare(t, nil,
				gateway.WithAdminAPI(gateway.AdminAPIConfig{Enabled: true}),
				gateway.WithPlugin(p, f.Placement, f.Order),
			)
			cfgPath := filepath.Join(h.AppDir, "config.json")
			raw, err := os.ReadFile(cfgPath)
			if err != nil {
				t.Fatal(err)
			}
			var cfg map[string]any
			if err := json.Unmarshal(raw, &cfg); err != nil {
				t.Fatal(err)
			}
			cfg["setup_token"] = "oauth-setup-token"
			cfg["config_store"] = map[string]any{"enabled": true, "type": "sqlite", "config": map[string]any{"path": dbPath}}
			if err := os.WriteFile(cfgPath, marshalTestJSON(t, cfg), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := h.Gateway.Bootstrap(t.Context()); err != nil {
				t.Fatalf("iter %d Bootstrap: %v", iter, err)
			}

			waitCondition(t, 5*time.Second, fmt.Sprintf("iter %d oauthboot stays registered in needs_reauth", iter), func() bool {
				clients, err := h.Gateway.Server().Client.GetMCPClients()
				if err != nil {
					return false
				}
				for _, c := range clients {
					if c.Config != nil && c.Config.ID == "oauthboot-id" && c.State == schemas.MCPConnectionStateNeedsReauth {
						return true
					}
				}
				return false
			})

			// Before re-authorization, callers must receive Bifrost's native
			// re-authorization / unavailable error rather than the boot gate's
			// generic 503 mcp_awaiting_plugin_reconnect.
			preCtx := schemas.NewBifrostContext(t.Context(), schemas.NoDeadline)
			preCtx.SetGrant(grant.New())
			_, preErr := h.Gateway.Server().Client.ExecuteChatMCPTool(preCtx, &schemas.ChatAssistantMessageToolCall{
				ID: new(fmt.Sprintf("call-before-reauth-%d", iter)),
				Function: schemas.ChatAssistantMessageToolCallFunction{
					Name:      new("oauthboot-echo"),
					Arguments: `{"message":"before-reauth"}`,
				},
			})
			if preErr == nil {
				t.Fatalf("iter %d expected pre-reauth tool call to fail", iter)
			}
			if preErr.Error != nil && preErr.Error.Code != nil && *preErr.Error.Code == "mcp_awaiting_plugin_reconnect" {
				t.Fatalf("iter %d pre-reauth tool call returned boot gate 503 instead of native Bifrost error: %#v", iter, preErr)
			}

			// Simulate admin completing OAuth sign-in by storing a fresh token
			// and calling POST /api/mcp/client/{oauth_config_id}/complete-oauth.
			if err := h.Gateway.Server().Config.ConfigStore.CreateOauthToken(t.Context(), &tables.TableMCPOauthToken{
				ID:            "tok-fresh",
				AuthMode:      "shared",
				OauthConfigID: "oauth-exp",
				Status:        "active",
				AccessToken:   "fresh-reauthed-oauth-token",
				TokenType:     "Bearer",
				ExpiresAt:     new(time.Now().Add(time.Hour)),
			}); err != nil {
				t.Fatalf("iter %d CreateOauthToken fresh: %v", iter, err)
			}
			adminHdrs := map[string]string{
				"Content-Type":          "application/json",
				"X-Bifrost-Setup-Token": "oauth-setup-token",
			}
			resp := h.DoAdmin(http.MethodPost, "/api/mcp/client/oauth-exp/complete-oauth", adminHdrs, nil)
			if resp.StatusCode() != http.StatusOK {
				t.Fatalf("iter %d POST complete-oauth = %d: %s", iter, resp.StatusCode(), resp.Body())
			}

			ctx := schemas.NewBifrostContext(t.Context(), schemas.NoDeadline)
			ctx.SetGrant(grant.New())
			res, bErr := h.Gateway.Server().Client.ExecuteChatMCPTool(ctx, &schemas.ChatAssistantMessageToolCall{
				ID: new(fmt.Sprintf("call-reauth-%d", iter)),
				Function: schemas.ChatAssistantMessageToolCallFunction{
					Name:      new("oauthboot-echo"),
					Arguments: `{"message":"reauthed"}`,
				},
			})
			if bErr != nil || res == nil || res.Content == nil || res.Content.ContentStr == nil || *res.Content.ContentStr != "echo:reauthed" {
				t.Fatalf("iter %d tool call after complete-oauth failed: res=%v err=%v", iter, res, bErr)
			}
			if got := p.Status()["connections_allowed"].(int64); got < 1 {
				t.Fatalf("iter %d expected oauthboot reconnect through relay, connections_allowed=%d", iter, got)
			}
			if err := h.Gateway.Close(); err != nil {
				t.Fatalf("iter %d Close: %v", iter, err)
			}
		}

		var sawFresh bool
		for _, c := range recordedCalls() {
			if c.method == "tools/call" && c.auth == freshBearer {
				sawFresh = true
			}
		}
		if !sawFresh {
			t.Fatalf("reauthorized oauth client did not reach upstream with fresh bearer: %#v", recordedCalls())
		}
	})

	t.Run("boot_down_upstream_allows_admin_edit_and_disable_during_outage", func(t *testing.T) {
		t.Parallel()
		var bootFinished atomic.Bool
		checkerInFlight := make(chan struct{})
		checkerCanceled := make(chan struct{})
		testDone := make(chan struct{})
		var inFlightOnce, canceledOnce sync.Once

		flakySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !bootFinished.Load() {
				// Return 401 during boot so mcp-go surfaces AuthorizationRequiredError
				// (non-retryable in Bifrost's isTransientError, unlike 400/404 which
				// mcp-go maps to ErrLegacySSEServer), parking the client in Unstable
				// immediately with ClientConnectionChecker active.
				http.Error(w, "unauthorized during outage", http.StatusUnauthorized)
				return
			}
			_, _ = io.Copy(io.Discard, r.Body)
			inFlightOnce.Do(func() { close(checkerInFlight) })
			select {
			case <-r.Context().Done():
				canceledOnce.Do(func() { close(checkerCanceled) })
			case <-testDone:
			case <-time.After(20 * time.Second):
				http.Error(w, "upstream timeout", http.StatusGatewayTimeout)
			}
		}))
		t.Cleanup(flakySrv.Close)
		t.Cleanup(func() { close(testDone) })

		p, err := mcpguard.New(
			mcpguard.Config{Enabled: true, AllowHTTP: true, AllowedCIDRs: []string{"127.0.0.1/32"}},
			slog.New(slog.DiscardHandler),
		)
		if err != nil {
			t.Fatal(err)
		}
		f := mcpguard.Factory()
		h := testkit.Prepare(t, nil,
			gateway.WithAdminAPI(gateway.AdminAPIConfig{Enabled: true}),
			gateway.WithPlugin(p, f.Placement, f.Order),
		)
		cfgPath := filepath.Join(h.AppDir, "config.json")
		raw, err := os.ReadFile(cfgPath)
		if err != nil {
			t.Fatal(err)
		}
		var cfg map[string]any
		if err := json.Unmarshal(raw, &cfg); err != nil {
			t.Fatal(err)
		}
		cfg["setup_token"] = "outage-setup-token"
		cfg["config_store"] = map[string]any{"enabled": true, "type": "sqlite", "config": map[string]any{"path": filepath.Join(h.AppDir, "config.db")}}
		cfg["mcp"] = map[string]any{
			"client_configs": []any{map[string]any{
				"client_id":                "downedit-id",
				"name":                     "downedit",
				"connection_type":          "http",
				"connection_string":        flakySrv.URL,
				"needs_session_stickiness": true,
				"tools_to_execute":         []string{"*"},
			}},
		}
		if err := os.WriteFile(cfgPath, marshalTestJSON(t, cfg), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := h.Gateway.Bootstrap(t.Context()); err != nil {
			t.Fatalf("Bootstrap failed: %v", err)
		}

		waitCondition(t, 5*time.Second, "downedit settled in Unstable", func() bool {
			clients, err := h.Gateway.Server().Client.GetMCPClients()
			if err != nil {
				return false
			}
			for _, c := range clients {
				if c.Config != nil && c.Config.ID == "downedit-id" && c.State == schemas.MCPConnectionStateUnstable && c.LastFailure != nil {
					return true
				}
			}
			return false
		})
		// Switch the upstream to hang so Bifrost's connection checker holds an
		// active dial when admin edits arrive.
		bootFinished.Store(true)

		select {
		case <-checkerInFlight:
		case <-time.After(15 * time.Second):
			t.Fatal("timed out waiting for ClientConnectionChecker reconnect to start")
		}

		adminHdrs := map[string]string{
			"Content-Type":          "application/json",
			"X-Bifrost-Setup-Token": "outage-setup-token",
		}
		for i := range 5 {
			editBody := fmt.Sprintf(`{"description":"edited-%d"}`, i)
			resp := h.DoAdmin(http.MethodPut, "/api/mcp/client/downedit-id", adminHdrs, []byte(editBody))
			if resp.StatusCode() != http.StatusOK {
				t.Fatalf("PUT edit #%d during outage = %d: %s", i, resp.StatusCode(), resp.Body())
			}
		}
		select {
		case <-checkerCanceled:
		case <-time.After(2 * time.Second):
			t.Fatal("expected admin PUT to preempt the in-flight checker dial")
		}

		disableResp := h.DoAdmin(http.MethodPut, "/api/mcp/client/downedit-id", adminHdrs, []byte(`{"disabled":true}`))
		if disableResp.StatusCode() != http.StatusOK {
			t.Fatalf("PUT disable during outage = %d: %s", disableResp.StatusCode(), disableResp.Body())
		}
		waitCondition(t, 5*time.Second, "downedit transitions to Disabled", func() bool {
			clients, err := h.Gateway.Server().Client.GetMCPClients()
			if err != nil {
				return false
			}
			for _, c := range clients {
				if c.Config != nil && c.Config.ID == "downedit-id" && c.State == schemas.MCPConnectionStateDisabled {
					return true
				}
			}
			return false
		})
	})

	t.Run("cluster_sync_skips_unchanged_policy_blocked_client_until_fixed", func(t *testing.T) {
		t.Parallel()
		mcpHTTP, recordedCalls := startEchoMCPServer(t, "")
		dbPath := filepath.Join(t.TempDir(), "cluster-ssrf.db")
		bus := cluster.NewMemoryBus("", 1000)

		var pluginB *mcpguard.Plugin
		bootNode := func(nodeID string, withGuard bool) *testkit.Harness {
			t.Helper()
			opts := []gateway.Option{
				gateway.WithAdminAPI(gateway.AdminAPIConfig{Enabled: true}),
				gateway.WithCluster(cluster.Config{
					Enabled:           true,
					NodeID:            nodeID,
					ReconcileInterval: time.Second,
					OnNonScalable:     cluster.OnNonScalableWarn,
				}),
				gateway.WithClusterBus(bus),
			}
			if withGuard {
				p, err := mcpguard.New(
					mcpguard.Config{Enabled: true, AllowHTTP: true, AllowedCIDRs: []string{"127.0.0.1/32"}},
					slog.New(slog.DiscardHandler),
				)
				if err != nil {
					t.Fatal(err)
				}
				pluginB = p
				f := mcpguard.Factory()
				opts = append(opts, gateway.WithPlugin(p, f.Placement, f.Order))
			}
			h := testkit.Prepare(t, nil, opts...)
			cfgPath := filepath.Join(h.AppDir, "config.json")
			raw, err := os.ReadFile(cfgPath)
			if err != nil {
				t.Fatal(err)
			}
			var cfg map[string]any
			if err := json.Unmarshal(raw, &cfg); err != nil {
				t.Fatal(err)
			}
			cfg["setup_token"] = "cluster-ssrf-token"
			cfg["config_store"] = map[string]any{"enabled": true, "type": "sqlite", "config": map[string]any{"path": dbPath}}
			if err := os.WriteFile(cfgPath, marshalTestJSON(t, cfg), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := h.Gateway.Bootstrap(t.Context()); err != nil {
				t.Fatalf("Bootstrap %s: %v", nodeID, err)
			}
			return h
		}

		nodeA := bootNode("node-ssrf-a", false)
		nodeB := bootNode("node-ssrf-b", true)

		adminHdrs := map[string]string{
			"Content-Type":          "application/json",
			"X-Bifrost-Setup-Token": "cluster-ssrf-token",
		}
		// Seed an SSRF-blocked client directly in the shared config store and
		// let nodeB's periodic reconcile discover it.
		if err := nodeA.Gateway.Server().Config.ConfigStore.CreateMCPClientConfig(t.Context(), &schemas.MCPClientConfig{
			ID:                     "clusterblocked-id",
			Name:                   "clusterblocked",
			ConnectionType:         schemas.MCPConnectionTypeHTTP,
			ConnectionString:       schemas.NewSecretVar("http://169.254.169.254/mcp"),
			NeedsSessionStickiness: new(true),
			ToolsToExecute:         []string{"*"},
		}, nil); err != nil {
			t.Fatalf("seed clusterblocked: %v", err)
		}

		readNodeBCounters := func() (reconciles, configErrors int64) {
			resp := nodeB.DoAdmin(http.MethodGet, "/api/o2router/status", adminHdrs, nil)
			if resp.StatusCode() != http.StatusOK {
				t.Fatalf("GET /api/o2router/status = %d: %s", resp.StatusCode(), resp.Body())
			}
			var st struct {
				Modules struct {
					Cluster struct {
						Sync struct {
							Counters struct {
								ConfigReconciles int64 `json:"config_reconciles"`
								ConfigErrors     int64 `json:"config_errors"`
							} `json:"counters"`
						} `json:"sync"`
					} `json:"cluster"`
				} `json:"modules"`
			}
			if err := json.Unmarshal(resp.Body(), &st); err != nil {
				t.Fatalf("decode status: %v", err)
			}
			return st.Modules.Cluster.Sync.Counters.ConfigReconciles, st.Modules.Cluster.Sync.Counters.ConfigErrors
		}

		waitCondition(t, 5*time.Second, "nodeB blocks clusterblocked and keeps LiveStore entry", func() bool {
			_, inLive := nodeB.Gateway.Server().Config.LiveStore.Collections.MCPClients.Get("clusterblocked-id")
			return inLive && pluginB.Status()["connections_blocked"].(int64) >= 1
		})
		for _, c := range mustGetMCPClients(t, nodeB) {
			if c.Config != nil && c.Config.ID == "clusterblocked-id" {
				t.Fatalf("nodeB must not register SSRF-blocked client at runtime: %+v", c)
			}
		}

		blocksAfterInitial := pluginB.Status()["connections_blocked"].(int64)
		reconcilesBefore, errsBefore := readNodeBCounters()
		if errsBefore != 0 {
			t.Fatalf("nodeB config_errors = %d after blocking clusterblocked, want 0", errsBefore)
		}
		waitCondition(t, 10*time.Second, "nodeB completes 3 periodic reconciles without retrying blocked client", func() bool {
			r, _ := readNodeBCounters()
			return r >= reconcilesBefore+3
		})
		_, errsAfter := readNodeBCounters()
		if errsAfter != 0 {
			t.Fatalf("nodeB config_errors = %d across reconciles of unchanged policy-blocked client, want 0", errsAfter)
		}
		if gotBlocks := pluginB.Status()["connections_blocked"].(int64); gotBlocks != blocksAfterInitial {
			t.Fatalf("nodeB redialed unchanged policy-blocked client during reconcile: connections_blocked went from %d to %d", blocksAfterInitial, gotBlocks)
		}

		// Replace the stored client with an allowed URL (ConnectionString is
		// immutable under UpdateMCPClientConfig in Bifrost); nodeB's next
		// reconcile must detect the changed policy input and connect cleanly.
		if err := nodeA.Gateway.Server().Config.ConfigStore.DeleteMCPClientConfig(t.Context(), "clusterblocked-id"); err != nil {
			t.Fatalf("DeleteMCPClientConfig: %v", err)
		}
		if err := nodeA.Gateway.Server().Config.ConfigStore.CreateMCPClientConfig(t.Context(), &schemas.MCPClientConfig{
			ID:                     "clusterblocked-id",
			Name:                   "clusterblocked",
			ConnectionType:         schemas.MCPConnectionTypeHTTP,
			ConnectionString:       schemas.NewSecretVar(mcpHTTP.URL),
			NeedsSessionStickiness: new(true),
			ToolsToExecute:         []string{"*"},
		}, nil); err != nil {
			t.Fatalf("CreateMCPClientConfig (fixed): %v", err)
		}

		waitCondition(t, 5*time.Second, "nodeB reconnects fixed clusterblocked client", func() bool {
			ctx := schemas.NewBifrostContext(t.Context(), schemas.NoDeadline)
			ctx.SetGrant(grant.New())
			res, bErr := nodeB.Gateway.Server().Client.ExecuteChatMCPTool(ctx, &schemas.ChatAssistantMessageToolCall{
				ID: new("call-fixed-ssrf"),
				Function: schemas.ChatAssistantMessageToolCallFunction{
					Name:      new("clusterblocked-echo"),
					Arguments: `{"message":"fixed-via-cluster"}`,
				},
			})
			return bErr == nil && res != nil && res.Content != nil && res.Content.ContentStr != nil && *res.Content.ContentStr == "echo:fixed-via-cluster"
		})
		if len(recordedCalls()) == 0 {
			t.Fatal("fixed clusterblocked client never reached allowed upstream")
		}
	})

	t.Run("boot_list_tools_failure_never_opens_gate_and_recovers", func(t *testing.T) {
		t.Parallel()
		const staticBearer = "Bearer OPERATOR-STATIC-LT"
		var pluginRef atomic.Pointer[mcpguard.Plugin]
		var failRelayedListTools atomic.Bool
		failRelayedListTools.Store(true)
		var rejectedRelayedListTools atomic.Int32
		var mu sync.Mutex
		var leakedCalls []recordedMCPCall
		var relayedCalls []recordedMCPCall

		mcpSrv := mcpserver.NewMCPServer("ltboot-mcp", "1.0.0", mcpserver.WithToolCapabilities(false))
		mcpSrv.AddTool(
			mcpgo.NewTool("echo", mcpgo.WithString("message", mcpgo.Required())),
			func(_ context.Context, req mcpgo.CallToolRequest) (*mcpgo.CallToolResult, error) {
				msg, _ := req.GetArguments()["message"].(string)
				return mcpgo.NewToolResultText("echo:" + msg), nil
			},
		)
		streamable := mcpserver.NewStreamableHTTPServer(mcpSrv)
		ltSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodPost && r.Body != nil {
				body, _ := io.ReadAll(r.Body)
				r.Body = io.NopCloser(bytes.NewReader(body))
				var probe struct {
					Method string `json:"method"`
				}
				if json.Unmarshal(body, &probe) == nil {
					if probe.Method == "tools/list" && failRelayedListTools.Load() {
						if p := pluginRef.Load(); p != nil && p.Status()["connections_allowed"].(int64) > 0 {
							rejectedRelayedListTools.Add(1)
							http.Error(w, "list tools unavailable", http.StatusUnauthorized)
							return
						}
					}
					if probe.Method == "tools/call" {
						rec := recordedMCPCall{
							method: probe.Method,
							auth:   r.Header.Get("Authorization"),
							ticket: r.Header.Get(mcpguard.CallTicketHeader),
						}
						mu.Lock()
						if rec.auth == staticBearer || rec.ticket != "" {
							leakedCalls = append(leakedCalls, rec)
						} else {
							relayedCalls = append(relayedCalls, rec)
						}
						mu.Unlock()
					}
				}
			}
			streamable.ServeHTTP(w, r)
		}))
		t.Cleanup(ltSrv.Close)

		sts := startConformanceSTS(t, nil)
		p, err := mcpguard.New(
			mcpguard.Config{Enabled: true, AllowHTTP: true, AllowedCIDRs: []string{"127.0.0.1/32"}},
			slog.New(slog.DiscardHandler),
			mcpguard.WithTokenExchanger(newConformanceExchanger(t, sts.URL)),
		)
		if err != nil {
			t.Fatal(err)
		}
		pluginRef.Store(p)
		f := mcpguard.Factory()
		h := testkit.Prepare(t, nil, gateway.WithPlugin(p, f.Placement, f.Order))
		cfgPath := filepath.Join(h.AppDir, "config.json")
		raw, err := os.ReadFile(cfgPath)
		if err != nil {
			t.Fatal(err)
		}
		var cfg map[string]any
		if err := json.Unmarshal(raw, &cfg); err != nil {
			t.Fatal(err)
		}
		cfg["config_store"] = map[string]any{"enabled": true, "type": "sqlite", "config": map[string]any{"path": filepath.Join(h.AppDir, "config.db")}}
		cfg["mcp"] = map[string]any{
			"client_configs": []any{map[string]any{
				"client_id":                "ltboot-id",
				"name":                     "ltboot",
				"connection_type":          "http",
				"connection_string":        ltSrv.URL,
				"needs_session_stickiness": true,
				"auth_type":                "headers",
				"headers":                  map[string]string{"Authorization": staticBearer},
				"tools_to_execute":         []string{"*"},
				"allowed_extra_headers":    []string{mcpguard.CallTicketHeader},
			}},
		}
		if err := os.WriteFile(cfgPath, marshalTestJSON(t, cfg), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := h.Gateway.Bootstrap(t.Context()); err != nil {
			t.Fatalf("Bootstrap failed: %v", err)
		}

		waitCondition(t, 5*time.Second, "relayed tools/list rejected during boot", func() bool {
			return rejectedRelayedListTools.Load() >= 1
		})

		// While relayed tools/list fails, tool calls must fail closed and never
		// leak onto any pre-plugin handle.
		for i := range 3 {
			ctx := schemas.NewBifrostContext(t.Context(), schemas.NoDeadline)
			ctx.SetGrant(grant.New())
			ctx.SetValue(schemas.BifrostContextKeyUserID, fmt.Sprintf("tenant-lt-fail-%d", i)) //nolint:staticcheck // test identity propagation
			if _, bErr := h.Gateway.Server().Client.ExecuteChatMCPTool(ctx, &schemas.ChatAssistantMessageToolCall{
				ID: new(fmt.Sprintf("call-lt-fail-%d", i)),
				Function: schemas.ChatAssistantMessageToolCallFunction{
					Name:      new("ltboot-echo"),
					Arguments: `{"message":"blocked"}`,
				},
			}); bErr == nil {
				t.Fatalf("call %d succeeded while relayed tools/list was failing", i)
			}
		}

		// Allow relayed tools/list to succeed; Bifrost's connection checker
		// must reconnect through the relay, open the gate, and serve with an
		// exchanged credential.
		failRelayedListTools.Store(false)
		waitCondition(t, 30*time.Second, "ltboot recovers after tools/list succeeds", func() bool {
			ctx := schemas.NewBifrostContext(t.Context(), schemas.NoDeadline)
			ctx.SetGrant(grant.New())
			ctx.SetValue(schemas.BifrostContextKeyUserID, "tenant-lt") //nolint:staticcheck // test identity propagation
			res, bErr := h.Gateway.Server().Client.ExecuteChatMCPTool(ctx, &schemas.ChatAssistantMessageToolCall{
				ID: new("call-lt-ok"),
				Function: schemas.ChatAssistantMessageToolCallFunction{
					Name:      new("ltboot-echo"),
					Arguments: `{"message":"recovered"}`,
				},
			})
			return bErr == nil && res != nil && res.Content != nil && res.Content.ContentStr != nil && *res.Content.ContentStr == "echo:recovered"
		})

		mu.Lock()
		gotLeaked := append([]recordedMCPCall(nil), leakedCalls...)
		gotRelayed := append([]recordedMCPCall(nil), relayedCalls...)
		mu.Unlock()
		if len(gotLeaked) > 0 {
			t.Fatalf("pre-plugin handle leaked %d un-relayed tools/call(s): %#v", len(gotLeaked), gotLeaked)
		}
		if len(gotRelayed) == 0 || gotRelayed[len(gotRelayed)-1].auth != "Bearer sts-scoped-tenant-lt-ltboot" {
			t.Fatalf("expected relayed call with exchanged token, got %#v", gotRelayed)
		}
	})
}

func mustGetMCPClients(t *testing.T, h *testkit.Harness) []schemas.MCPClient {
	t.Helper()
	clients, err := h.Gateway.Server().Client.GetMCPClients()
	if err != nil {
		t.Fatalf("GetMCPClients: %v", err)
	}
	return clients
}

type conformanceResolver func(ctx context.Context, network, host string) ([]netip.Addr, error)

func (f conformanceResolver) LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error) {
	return f(ctx, network, host)
}
