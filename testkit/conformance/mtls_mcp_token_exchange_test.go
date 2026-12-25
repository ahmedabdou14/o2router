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
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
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
	"github.com/maximhq/bifrost/framework/grant"
	"github.com/valyala/fasthttp"

	"github.com/ahmedabdou14/o2router/edge"
	"github.com/ahmedabdou14/o2router/gateway"
	"github.com/ahmedabdou14/o2router/internal/clientcert"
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
		caPool: caPool, serverCert: srvCert,
		certA: certA, x509A: x509A, certB: certB, x509B: x509B,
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
		claims := map[string]any{"iss": issuer, "aud": "o2router-api", "sub": "alice", "iat": now.Unix(), "exp": now.Add(time.Hour).Unix()}
		if cnf != nil {
			claims["cnf"] = cnf
		}
		tok, err := jwt.Signed(signer).Claims(claims).Serialize()
		if err != nil {
			t.Fatal(err)
		}
		return tok
	}

	var upstreamSawInternal, upstreamSawXFCC atomic.Bool
	mockUpstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get(clientcert.Header) != "" {
			upstreamSawInternal.Store(true)
		}
		if r.Header.Get("X-Forwarded-Client-Cert") != "" {
			upstreamSawXFCC.Store(true)
		}
		testkit.DefaultMockUpstream().ServeHTTP(w, r)
	})

	newJWTPlugin := func(t *testing.T) *jwtauth.Plugin {
		t.Helper()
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
		return p
	}

	t.Run("direct_mtls_and_spoof_defense", func(t *testing.T) {
		t.Parallel()
		f := jwtauth.Factory()
		h := testkit.Start(t, mockUpstream,
			gateway.WithEdge(edge.Config{
				StripUpstreamHeaders: true,
				ClientCert:           edge.ClientCertConfig{Enabled: true, RequireVerifiedChain: true},
			}),
			gateway.WithPlugin(newJWTPlugin(t), f.Placement, f.Order),
		)

		ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
			MinVersion:   tls.VersionTLS13,
			Certificates: []tls.Certificate{pki.serverCert},
			ClientAuth:   tls.VerifyClientCertIfGiven,
			ClientCAs:    pki.caPool,
		})
		if err != nil {
			t.Fatal(err)
		}
		srv := &fasthttp.Server{Handler: h.Gateway.Handler()}
		go func() { _ = srv.Serve(ln) }()
		t.Cleanup(func() { _ = srv.Shutdown() })
		baseURL := "https://" + ln.Addr().String()

		send := func(cert *tls.Certificate, tok string, spoof bool) int {
			tlsCfg := &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: pki.caPool}
			if cert != nil {
				tlsCfg.Certificates = []tls.Certificate{*cert}
			}
			tr := &http.Transport{TLSClientConfig: tlsCfg}
			defer tr.CloseIdleConnections()
			req, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, baseURL+"/v1/chat/completions",
				strings.NewReader(`{"model":"openai/gpt-4o","messages":[{"role":"user","content":"hi"}]}`))
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Authorization", "Bearer "+tok)
			if spoof {
				req.Header.Set(clientcert.Header, thumbA)
			}
			resp, err := (&http.Client{Transport: tr, Timeout: 5 * time.Second}).Do(req)
			if err != nil {
				t.Fatal(err)
			}
			_ = resp.Body.Close()
			return resp.StatusCode
		}

		boundA := mintJWT(map[string]any{"x5t#S256": thumbA})
		if got := send(&pki.certA, boundA, false); got != http.StatusOK {
			t.Fatalf("matching direct mTLS = %d, want 200", got)
		}
		if got := send(&pki.certB, boundA, true); got != http.StatusUnauthorized {
			t.Fatalf("mismatched cert + spoofed header = %d, want 401", got)
		}
		if got := send(nil, boundA, true); got != http.StatusUnauthorized {
			t.Fatalf("missing cert + spoofed header = %d, want 401", got)
		}
		if got := send(&pki.certA, mintJWT(nil), false); got != http.StatusUnauthorized {
			t.Fatalf("unbound JWT in required mode = %d, want 401", got)
		}
		if upstreamSawInternal.Load() {
			t.Fatal("upstream provider saw internal clientcert header")
		}
	})

	t.Run("trusted_proxy_xfcc", func(t *testing.T) {
		t.Parallel()
		f := jwtauth.Factory()
		h := testkit.Start(t, mockUpstream,
			gateway.WithEdge(edge.Config{
				TrustedProxies:       []string{"127.0.0.1/32"},
				StripUpstreamHeaders: true,
				ClientCert: edge.ClientCertConfig{
					Enabled:      true,
					Header:       "X-Forwarded-Client-Cert",
					HeaderFormat: edge.ClientCertHeaderXFCC,
				},
			}),
			gateway.WithPlugin(newJWTPlugin(t), f.Placement, f.Order),
		)

		boundA := mintJWT(map[string]any{"x5t#S256": thumbA})
		body := []byte(`{"model":"openai/gpt-4o","messages":[{"role":"user","content":"hi"}]}`)
		doXFCC := func(remoteIP, xfcc string) int {
			var ctx fasthttp.RequestCtx
			ctx.Init(&fasthttp.Request{}, &net.TCPAddr{IP: net.ParseIP(remoteIP), Port: 54321}, nil)
			ctx.Request.Header.SetMethod(fasthttp.MethodPost)
			ctx.Request.Header.SetHost("localhost:8080")
			ctx.Request.SetRequestURI("/v1/chat/completions")
			ctx.Request.Header.Set("Content-Type", "application/json")
			ctx.Request.Header.Set("Authorization", "Bearer "+boundA)
			if xfcc != "" {
				ctx.Request.Header.Set("X-Forwarded-Client-Cert", xfcc)
			}
			ctx.Request.SetBody(body)
			h.Gateway.Handler()(&ctx)
			return ctx.Response.StatusCode()
		}

		validXFCC := `By=spiffe://gw;Hash=` + hexA + `;Subject="CN=client-a"`
		if got := doXFCC("127.0.0.1", validXFCC); got != http.StatusOK {
			t.Fatalf("trusted proxy XFCC = %d, want 200", got)
		}
		if got := doXFCC("198.51.100.9", validXFCC); got != http.StatusUnauthorized {
			t.Fatalf("untrusted peer XFCC = %d, want 401", got)
		}
		if upstreamSawXFCC.Load() || upstreamSawInternal.Load() {
			t.Fatal("upstream provider saw forwarded cert headers")
		}
	})
}

type recordedMCPCall struct {
	httpMethod string
	method     string
	msg        string
	auth       string
	cookie     string
	sessionID  string
}

func startConformanceMCPServer(t *testing.T, rejectAuth, rejectOnceAuth string) (*httptest.Server, func() []recordedMCPCall) {
	t.Helper()
	srv := mcpserver.NewMCPServer("conformance-mcp", "1.0.0",
		mcpserver.WithResourceCapabilities(false, false),
		mcpserver.WithPromptCapabilities(false),
	)
	srv.AddTool(
		mcpgo.NewTool("echo",
			mcpgo.WithDescription("echoes message"),
			mcpgo.WithString("message", mcpgo.Required()),
			mcpgo.WithReadOnlyHintAnnotation(true),
		),
		func(_ context.Context, req mcpgo.CallToolRequest) (*mcpgo.CallToolResult, error) {
			msg, _ := req.GetArguments()["message"].(string)
			return mcpgo.NewToolResultText("echo:" + msg), nil
		},
	)
	srv.AddTool(
		mcpgo.NewTool("secret_op",
			mcpgo.WithDescription("denied by policy"),
			mcpgo.WithString("message", mcpgo.Required()),
		),
		func(_ context.Context, _ mcpgo.CallToolRequest) (*mcpgo.CallToolResult, error) {
			return mcpgo.NewToolResultText("secret"), nil
		},
	)
	srv.AddResource(
		mcpgo.NewResource("mem://doc", "doc", mcpgo.WithResourceDescription("sample resource")),
		func(_ context.Context, req mcpgo.ReadResourceRequest) ([]mcpgo.ResourceContents, error) {
			return []mcpgo.ResourceContents{mcpgo.TextResourceContents{URI: req.Params.URI, Text: "doc-body"}}, nil
		},
	)
	srv.AddPrompt(
		mcpgo.NewPrompt("greet", mcpgo.WithPromptDescription("sample prompt")),
		func(_ context.Context, _ mcpgo.GetPromptRequest) (*mcpgo.GetPromptResult, error) {
			return mcpgo.NewGetPromptResult("greet", nil), nil
		},
	)
	// Pin the mock upstream to the session-oriented 2025-03-26 revision so
	// every connection mints Mcp-Session-Id and closes it with HTTP DELETE.
	streamable := mcpserver.NewStreamableHTTPServer(srv, mcpserver.WithStreamableHTTPProtocolVersions("2025-03-26"))

	var mu sync.Mutex
	var calls []recordedMCPCall
	var rejectedOnce atomic.Bool
	httpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		if rejectAuth != "" && auth == rejectAuth {
			w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if r.Method == http.MethodDelete {
			mu.Lock()
			calls = append(calls, recordedMCPCall{
				httpMethod: r.Method,
				auth:       auth,
				cookie:     r.Header.Get("Cookie"),
				sessionID:  r.Header.Get("Mcp-Session-Id"),
			})
			mu.Unlock()
		}
		if r.Method == http.MethodPost {
			raw, _ := io.ReadAll(r.Body)
			r.Body = io.NopCloser(bytes.NewReader(raw))
			var rpc struct {
				Method string          `json:"method"`
				Params json.RawMessage `json:"params"`
			}
			if json.Unmarshal(raw, &rpc) == nil {
				if rejectOnceAuth != "" && rpc.Method == "tools/call" && auth == rejectOnceAuth && rejectedOnce.CompareAndSwap(false, true) {
					w.Header().Set("WWW-Authenticate", `Bearer error="expired_token"`)
					http.Error(w, "unauthorized", http.StatusUnauthorized)
					return
				}
				msg := ""
				if rpc.Method == "tools/call" {
					var p struct {
						Arguments struct {
							Message string `json:"message"`
						} `json:"arguments"`
					}
					_ = json.Unmarshal(rpc.Params, &p)
					msg = p.Arguments.Message
				}
				mu.Lock()
				calls = append(calls, recordedMCPCall{
					httpMethod: r.Method,
					method:     rpc.Method,
					msg:        msg,
					auth:       auth,
					cookie:     r.Header.Get("Cookie"),
					sessionID:  r.Header.Get("Mcp-Session-Id"),
				})
				mu.Unlock()
			}
		}
		streamable.ServeHTTP(w, r)
	}))
	t.Cleanup(httpSrv.Close)
	return httpSrv, func() []recordedMCPCall {
		mu.Lock()
		defer mu.Unlock()
		return append([]recordedMCPCall(nil), calls...)
	}
}

func TestConformance_MCPGuardTokenExchangeEndToEnd(t *testing.T) {
	t.Parallel()

	pki := newConformancePKI(t)
	thumbA := clientcert.Thumbprint(pki.x509A)
	thumbB := clientcert.Thumbprint(pki.x509B)

	mcpHTTP, recordedCalls := startConformanceMCPServer(t, "Bearer sts-tenant-unauth-boot_demo", "Bearer sts-tenant-retry-boot_demo-1")

	var failSubj atomic.Value
	failSubj.Store("")
	var retrySeq, deniedCMExchanges atomic.Int32
	sts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		if r.FormValue("audience") == "denied_codemcp" {
			deniedCMExchanges.Add(1)
		}
		sub := r.FormValue("subject_token")
		if f, _ := failSubj.Load().(string); f != "" && sub == f {
			w.WriteHeader(http.StatusForbidden)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "access_denied"})
			return
		}
		tok := "sts-" + strings.TrimPrefix(sub, "subj-") + "-" + r.FormValue("audience")
		if sub == "subj-tenant-retry" {
			tok = fmt.Sprintf("%s-%d", tok, retrySeq.Add(1))
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token":      tok,
			"issued_token_type": mcpguard.TokenTypeAccessToken,
			"token_type":        "Bearer",
			"expires_in":        60,
		})
	}))
	t.Cleanup(sts.Close)

	var mu sync.Mutex
	seenThumbs := map[string]string{}
	ex, err := mcpguard.NewRFC8693Exchanger(mcpguard.RFC8693Config{
		TokenEndpoint: sts.URL,
		AllowHTTP:     true,
		ClientID:      "o2router-conformance",
		ClientSecret:  "sts-client-secret",
		AudienceFunc:  func(_ context.Context, req mcpguard.CallAuthRequest) string { return req.ClientName },
		SubjectTokenFunc: func(_ context.Context, req mcpguard.CallAuthRequest) (string, string, error) {
			if req.Caller.UserID == "" {
				return "", "", errors.New("missing caller")
			}
			mu.Lock()
			seenThumbs[req.Caller.UserID] = req.Caller.ClientCertThumbprint
			mu.Unlock()
			return "subj-" + req.Caller.UserID, mcpguard.TokenTypeAccessToken, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	p, err := mcpguard.New(
		mcpguard.Config{
			Enabled:      true,
			AllowHTTP:    true,
			AllowedCIDRs: []string{"127.0.0.1/32"},
			Rules:        []mcpguard.ToolRule{{Scope: "global", DenyTools: []string{"codemcp/secret_op", "denied_codemcp/*"}}},
		},
		slog.New(slog.DiscardHandler),
		mcpguard.WithTokenExchanger(ex),
	)
	if err != nil {
		t.Fatal(err)
	}
	f := mcpguard.Factory()
	h := testkit.Prepare(t, nil, gateway.WithPlugin(p, f.Placement, f.Order))

	stdioMarker := filepath.Join(h.AppDir, "stdio-ran")
	cfgPath := filepath.Join(h.AppDir, "config.json")
	raw, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	var bifrostCfg map[string]any
	if err := json.Unmarshal(raw, &bifrostCfg); err != nil {
		t.Fatal(err)
	}
	bifrostCfg["config_store"] = map[string]any{
		"enabled": true, "type": "sqlite",
		"config": map[string]any{"path": filepath.Join(h.AppDir, "config.db")},
	}
	// Boot-configured per-call HTTP client (no AllowedExtraHeaders required!) and blocked stdio client.
	bifrostCfg["mcp"] = map[string]any{
		"client_configs": []map[string]any{
			{
				"id":                "boot-demo",
				"name":              "boot_demo",
				"connection_type":   "http",
				"connection_string": mcpHTTP.URL,
				"tools_to_execute":  []string{"*"},
			},
			{
				"id":              "boot-stdio",
				"name":            "boot_stdio",
				"connection_type": "stdio",
				"stdio_config":    map[string]any{"command": "/bin/sh", "args": []string{"-c", "touch " + stdioMarker}},
			},
		},
	}
	if err := os.WriteFile(cfgPath, mustMarshalJSON(t, bifrostCfg), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := h.Gateway.Bootstrap(t.Context()); err != nil {
		t.Fatalf("Bootstrap: %v", err)
	}

	srv := h.Gateway.Server()
	// Wait for boot_demo discovery to complete via pre-bootstrap mcpguard hook.
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		clients, _ := srv.Client.GetMCPClients()
		var ready bool
		for _, c := range clients {
			if c.Config != nil && c.Config.Name == "boot_demo" && len(c.Tools) > 0 {
				ready = true
				break
			}
		}
		if ready {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if _, err := os.Stat(stdioMarker); !os.IsNotExist(err) {
		t.Fatal("boot stdio client spawned despite pre-bootstrap mcpguard")
	}

	// Register a misconfigured sticky HTTP client and verify SSE is rejected.
	stickyCfg := &schemas.MCPClientConfig{
		ID:                     "sticky-demo",
		Name:                   "sticky_demo",
		ConnectionType:         schemas.MCPConnectionTypeHTTP,
		ConnectionString:       schemas.NewSecretVar(mcpHTTP.URL),
		ToolsToExecute:         []string{"*"},
		NeedsSessionStickiness: new(true),
	}
	if err := srv.Config.ConfigStore.CreateMCPClientConfig(t.Context(), stickyCfg, nil); err != nil {
		t.Fatal(err)
	}
	if err := srv.AddMCPClient(t.Context(), stickyCfg); err != nil {
		t.Fatalf("AddMCPClient(sticky): %v", err)
	}

	sseCfg := &schemas.MCPClientConfig{
		ID:               "sse-demo",
		Name:             "sse_demo",
		ConnectionType:   schemas.MCPConnectionTypeSSE,
		ConnectionString: schemas.NewSecretVar(mcpHTTP.URL),
		ToolsToExecute:   []string{"*"},
	}
	if err := srv.Config.ConfigStore.CreateMCPClientConfig(t.Context(), sseCfg, nil); err != nil {
		t.Fatal(err)
	}
	if err := srv.AddMCPClient(t.Context(), sseCfg); err == nil {
		t.Fatal("expected SSE client to be blocked when WithTokenExchanger is enabled")
	}

	codeCfg := &schemas.MCPClientConfig{
		ID:                     "codemcp-id",
		Name:                   "codemcp",
		ConnectionType:         schemas.MCPConnectionTypeHTTP,
		ConnectionString:       schemas.NewSecretVar(mcpHTTP.URL),
		IsCodeModeClient:       true,
		NeedsSessionStickiness: new(false),
		ToolsToExecute:         []string{"*"},
	}
	if err := srv.Config.ConfigStore.CreateMCPClientConfig(t.Context(), codeCfg, nil); err != nil {
		t.Fatal(err)
	}
	if err := srv.AddMCPClient(t.Context(), codeCfg); err != nil {
		t.Fatalf("AddMCPClient(codemcp): %v", err)
	}

	deniedCodeCfg := &schemas.MCPClientConfig{
		ID:                     "denied-codemcp-id",
		Name:                   "denied_codemcp",
		ConnectionType:         schemas.MCPConnectionTypeHTTP,
		ConnectionString:       schemas.NewSecretVar(mcpHTTP.URL),
		IsCodeModeClient:       true,
		NeedsSessionStickiness: new(false),
		ToolsToExecute:         []string{"*"},
	}
	if err := srv.Config.ConfigStore.CreateMCPClientConfig(t.Context(), deniedCodeCfg, nil); err != nil {
		t.Fatal(err)
	}
	if err := srv.AddMCPClient(t.Context(), deniedCodeCfg); err != nil {
		t.Fatalf("AddMCPClient(denied_codemcp): %v", err)
	}

	perUserCfg := &schemas.MCPClientConfig{
		ID:                     "peruser-demo-id",
		Name:                   "peruser_demo",
		ConnectionType:         schemas.MCPConnectionTypeHTTP,
		ConnectionString:       schemas.NewSecretVar(mcpHTTP.URL),
		AuthType:               schemas.MCPAuthTypePerUserHeaders,
		PerUserHeaderKeys:      []string{"x-user-hint"},
		PerUserDiscovery:       new(true),
		NeedsSessionStickiness: new(false),
		ToolsToExecute:         []string{"*"},
	}
	if err := srv.Config.ConfigStore.CreateMCPClientConfig(t.Context(), perUserCfg, nil); err != nil {
		t.Fatal(err)
	}
	if err := srv.AddMCPClient(t.Context(), perUserCfg); err != nil {
		t.Fatalf("AddMCPClient(peruser_demo): %v", err)
	}
	if err := srv.Config.MCPHeadersProvider.UpsertCredential(t.Context(), &schemas.MCPHeadersUserCredential{
		ID:          "cred-tenant-connect",
		MCPClientID: perUserCfg.ID,
		AuthMode:    schemas.MCPAuthModeUser,
		UserID:      new("tenant-connect"),
		Headers:     map[string]string{"x-user-hint": "connect-hint"},
		Status:      schemas.MCPHeadersUserCredentialStatusActive,
	}); err != nil {
		t.Fatalf("UpsertCredential: %v", err)
	}

	// Register an internal Bifrost tool to prove non-dialed calls succeed untouched.
	var internalRan atomic.Int32
	if err := srv.Client.RegisterMCPTool("local_ping", "local internal tool", func(any) (string, error) {
		internalRan.Add(1)
		return "pong-local", nil
	}, schemas.ChatTool{
		Type: schemas.ChatToolTypeFunction,
		Function: &schemas.ChatToolFunction{
			Name:        "local_ping",
			Description: new("local internal tool"),
		},
	}); err != nil {
		t.Fatalf("RegisterMCPTool: %v", err)
	}

	newCallCtx := func(userID, thumb string) *schemas.BifrostContext {
		ctx := schemas.NewBifrostContext(t.Context(), schemas.NoDeadline)
		ctx.SetGrant(grant.New())
		ctx.SetValue(schemas.BifrostContextKeyUserID, userID) //nolint:staticcheck // test identity propagation
		if thumb != "" {
			ctx.SetValue(clientcert.Key, thumb)
		}
		ctx.SetValue(schemas.BifrostContextKeyMCPExtraHeaders, map[string][]string{
			"Authorization": {"Bearer raw-caller-" + userID},
			"Cookie":        {"sid=" + userID},
		})
		return ctx
	}
	execTool := func(clientName, userID, thumb, msg string) (*schemas.ChatMessage, *schemas.BifrostError) {
		return srv.Client.ExecuteChatMCPTool(newCallCtx(userID, thumb), &schemas.ChatAssistantMessageToolCall{
			ID: new("call-" + userID),
			Function: schemas.ChatAssistantMessageToolCallFunction{
				Name:      new(clientName + "-echo"),
				Arguments: fmt.Sprintf(`{"message":%q}`, msg),
			},
		})
	}

	// 1. Concurrent tenant-a and tenant-b calls stay isolated and receive mTLS thumbprints.
	var wg sync.WaitGroup
	var resA, resB *schemas.ChatMessage
	var errA, errB *schemas.BifrostError
	wg.Go(func() { resA, errA = execTool("boot_demo", "tenant-a", thumbA, "msg-a") })
	wg.Go(func() { resB, errB = execTool("boot_demo", "tenant-b", thumbB, "msg-b") })
	wg.Wait()

	if errA != nil || resA == nil || resA.Content == nil || *resA.Content.ContentStr != "echo:msg-a" {
		t.Fatalf("tenant-a failed: res=%v err=%v", resA, errA)
	}
	if errB != nil || resB == nil || resB.Content == nil || *resB.Content.ContentStr != "echo:msg-b" {
		t.Fatalf("tenant-b failed: res=%v err=%v", resB, errB)
	}
	mu.Lock()
	if seenThumbs["tenant-a"] != thumbA || seenThumbs["tenant-b"] != thumbB {
		t.Fatalf("mTLS thumbprints did not flow into CallAuthRequest: %v", seenThumbs)
	}
	mu.Unlock()

	// 2. STS failure fails closed with 403 mcp_token_exchange_failed before reaching upstream.
	failSubj.Store("subj-tenant-fail")
	_, failErr := execTool("boot_demo", "tenant-fail", thumbA, "msg-fail")
	if failErr == nil || failErr.StatusCode == nil || *failErr.StatusCode != http.StatusForbidden ||
		failErr.Error == nil || failErr.Error.Code == nil || *failErr.Error.Code != "mcp_token_exchange_failed" {
		t.Fatalf("STS failure = %+v, want 403 mcp_token_exchange_failed", failErr)
	}

	// 3. Misconfigured sticky HTTP client fails closed via /r/ discovery-only guard with zero upstream reconnects.
	countDiscovery := func() int {
		n := 0
		for _, c := range recordedCalls() {
			if c.method == "initialize" || c.method == "tools/list" || c.method == "server/discover" {
				n++
			}
		}
		return n
	}
	discBeforeSticky := countDiscovery()
	_, stickyErr := execTool("sticky_demo", "tenant-a", thumbA, "msg-sticky")
	if stickyErr == nil || stickyErr.StatusCode == nil || *stickyErr.StatusCode != http.StatusForbidden ||
		stickyErr.Error == nil || stickyErr.Error.Code == nil || *stickyErr.Error.Code != "mcp_token_exchange_failed" {
		t.Fatalf("sticky client = %+v, want 403 mcp_token_exchange_failed", stickyErr)
	}
	if discAfterSticky := countDiscovery(); discAfterSticky != discBeforeSticky {
		t.Fatalf("denied sticky call triggered upstream reconnect: discovery calls %d -> %d", discBeforeSticky, discAfterSticky)
	}

	// 4. Upstream 401 on one caller's ephemeral connection does not disrupt another caller;
	// retryable 401 triggers a fresh per-call exchange and succeeds.
	if _, unauthErr := execTool("boot_demo", "tenant-unauth", thumbA, "msg-unauth"); unauthErr == nil {
		t.Fatal("expected upstream 401 to fail tenant-unauth")
	}
	if resAfter, errAfter := execTool("boot_demo", "tenant-a", thumbA, "msg-after"); errAfter != nil || resAfter == nil || *resAfter.Content.ContentStr != "echo:msg-after" {
		t.Fatalf("sibling caller after upstream 401 failed: res=%v err=%v", resAfter, errAfter)
	}
	if resRetry, errRetry := execTool("boot_demo", "tenant-retry", thumbA, "msg-retry"); errRetry != nil || resRetry == nil || *resRetry.Content.ContentStr != "echo:msg-retry" {
		t.Fatalf("401 retry recovery failed: res=%v err=%v", resRetry, errRetry)
	}

	// 5. Internal non-dialed tool succeeds untouched with WithTokenExchanger active.
	resInt, errInt := srv.Client.ExecuteChatMCPTool(newCallCtx("tenant-a", thumbA), &schemas.ChatAssistantMessageToolCall{
		ID:       new("call-internal"),
		Function: schemas.ChatAssistantMessageToolCallFunction{Name: new("bifrostInternal-local_ping"), Arguments: `{}`},
	})
	if errInt != nil || resInt == nil || resInt.Content == nil || *resInt.Content.ContentStr != "pong-local" || internalRan.Load() != 1 {
		t.Fatalf("internal tool failed: res=%v err=%v ran=%d", resInt, errInt, internalRan.Load())
	}

	// 6. Code mode executes allowed nested tool (closing its session via DELETE),
	// blocks denied tool before CallTool, and blocks whole-denied client before STS exchange.
	codeRes, codeErr := srv.Client.ExecuteChatMCPTool(newCallCtx("tenant-code", thumbA), &schemas.ChatAssistantMessageToolCall{
		ID: new("call-codemode-ok"),
		Function: schemas.ChatAssistantMessageToolCallFunction{
			Name:      new("executeToolCode"),
			Arguments: `{"code":"result = codemcp.echo(message=\"from-codemode\")"}`,
		},
	})
	if codeErr != nil || codeRes == nil || codeRes.Content == nil || !strings.Contains(*codeRes.Content.ContentStr, "echo:from-codemode") {
		t.Fatalf("code mode allowed call failed: res=%v err=%v", codeRes, codeErr)
	}
	denyRes, denyErr := srv.Client.ExecuteChatMCPTool(newCallCtx("tenant-code", thumbA), &schemas.ChatAssistantMessageToolCall{
		ID: new("call-codemode-deny"),
		Function: schemas.ChatAssistantMessageToolCallFunction{
			Name:      new("executeToolCode"),
			Arguments: `{"code":"result = codemcp.secret_op(message=\"must-not-run\")"}`,
		},
	})
	if denyErr == nil && (denyRes == nil || denyRes.Content == nil || !strings.Contains(strings.ToLower(*denyRes.Content.ContentStr), "denied")) {
		t.Fatalf("code mode denied tool = (res=%v, err=%v), want policy denial", denyRes, denyErr)
	}
	_, _ = srv.Client.ExecuteChatMCPTool(newCallCtx("tenant-denied-cm", thumbA), &schemas.ChatAssistantMessageToolCall{
		ID: new("call-codemode-denied-client"),
		Function: schemas.ChatAssistantMessageToolCallFunction{
			Name:      new("executeToolCode"),
			Arguments: `{"code":"result = denied_codemcp.echo(message=\"never-dial\")"}`,
		},
	})

	// 7. Per-user connect discovers tools, resources, and prompts on a single /c/<token> route
	// without nested tools/list revoking the parent connect route early.
	connectCtx := newCallCtx("tenant-connect", thumbA)
	connectRes, connectErr := srv.Client.ExecuteChatMCPTool(connectCtx, &schemas.ChatAssistantMessageToolCall{
		ID:       new("call-peruser-connect"),
		Function: schemas.ChatAssistantMessageToolCallFunction{Name: new("peruser_demo-connect"), Arguments: `{}`},
	})
	if connectErr != nil || connectRes == nil || connectRes.Content == nil || !strings.Contains(*connectRes.Content.ContentStr, "Connected to peruser_demo") {
		t.Fatalf("peruser_demo-connect failed: res=%v err=%v", connectRes, connectErr)
	}
	if disc := srv.Config.MCPPerUserDiscoveryStore.GetDiscovery(connectCtx, perUserCfg); disc == nil ||
		len(disc.Tools) == 0 || len(disc.Resources) == 0 || len(disc.Prompts) == 0 {
		t.Fatalf("peruser_demo stored discovery incomplete: %+v", disc)
	}

	// 8. Verify upstream received scoped per-call tokens, Code Mode DELETE session closes,
	// full per-user connect discovery (tools, resources, prompts, DELETE), and zero blocked traffic.
	var sawA, sawB, sawCode, sawCodeDelete, sawRetry bool
	var sawConnectTools, sawConnectResources, sawConnectPrompts, sawConnectDelete bool
	for _, c := range recordedCalls() {
		if c.cookie != "" || strings.Contains(c.auth, "raw-caller-") {
			t.Fatalf("upstream received raw caller credential: %+v", c)
		}
		if strings.Contains(c.auth, "tenant-denied-cm") || strings.Contains(c.auth, "denied_codemcp") {
			t.Fatalf("policy-denied code mode client received upstream traffic: %+v", c)
		}
		if c.httpMethod == http.MethodDelete {
			if c.auth == "Bearer sts-tenant-code-codemcp" && c.sessionID != "" {
				sawCodeDelete = true
			}
			if c.auth == "Bearer sts-tenant-connect-peruser_demo" && c.sessionID != "" {
				sawConnectDelete = true
			}
		}
		if c.auth == "Bearer sts-tenant-connect-peruser_demo" {
			switch c.method {
			case "tools/list":
				sawConnectTools = true
			case "resources/list":
				sawConnectResources = true
			case "prompts/list":
				sawConnectPrompts = true
			}
		}
		if c.method == "tools/call" {
			switch c.msg {
			case "msg-a":
				if c.auth != "Bearer sts-tenant-a-boot_demo" {
					t.Fatalf("msg-a auth = %q", c.auth)
				}
				sawA = true
			case "msg-b":
				if c.auth != "Bearer sts-tenant-b-boot_demo" {
					t.Fatalf("msg-b auth = %q", c.auth)
				}
				sawB = true
			case "from-codemode":
				if c.auth != "Bearer sts-tenant-code-codemcp" {
					t.Fatalf("code mode auth = %q", c.auth)
				}
				sawCode = true
			case "msg-retry":
				if c.auth != "Bearer sts-tenant-retry-boot_demo-2" {
					t.Fatalf("retry auth = %q, want second exchanged token", c.auth)
				}
				sawRetry = true
			case "msg-fail", "msg-sticky", "must-not-run", "never-dial":
				t.Fatalf("blocked call %q reached upstream MCP", c.msg)
			}
		}
	}
	if !sawA || !sawB || !sawCode || !sawCodeDelete || !sawRetry {
		t.Fatalf("missing recorded calls: sawA=%v sawB=%v sawCode=%v sawCodeDelete=%v sawRetry=%v", sawA, sawB, sawCode, sawCodeDelete, sawRetry)
	}
	if !sawConnectTools || !sawConnectResources || !sawConnectPrompts || !sawConnectDelete {
		t.Fatalf("peruser_demo-connect lost discovery steps: tools=%v resources=%v prompts=%v delete=%v",
			sawConnectTools, sawConnectResources, sawConnectPrompts, sawConnectDelete)
	}
	if got := deniedCMExchanges.Load(); got != 0 {
		t.Fatalf("denied_codemcp triggered %d STS exchanges, want 0", got)
	}
}
