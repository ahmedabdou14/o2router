package dashboard_test

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	"github.com/ahmedabdou14/o2router/dashboard"
	"github.com/ahmedabdou14/o2router/dashboard/auth"
	"github.com/ahmedabdou14/o2router/internal/egress"
)

// bigAsset is large and repetitive enough for the asset server to compress.
var bigAsset = strings.Repeat("console.log('o2router dashboard');\n", 2000)

func testBundle(t *testing.T) fstest.MapFS {
	t.Helper()
	shell, err := os.ReadFile("testdata/index.html")
	if err != nil {
		t.Fatal(err)
	}
	return fstest.MapFS{
		"index.html":             {Data: shell},
		"assets/app.js":          {Data: []byte("console.log(1)")},
		"assets/big.js":          {Data: []byte(bigAsset)},
		"logs/index.html":        {Data: []byte("<html><head><title>Bifrost</title></head><body>logs</body></html>")},
		".well-known/x.json":     {Data: []byte("{}")},
		"o2router-fonts/a.woff2": {Data: []byte("font")},
	}
}

// start serves cfg with the test bundle on a loopback port and returns its base URL.
func start(t *testing.T, cfg dashboard.FileConfig, eg egress.Options) string {
	t.Helper()
	return serveCfg(t, cfg, dashboard.Options{UI: testBundle(t), Egress: eg})
}

// serveCfg serves cfg on cfg.Listen, or a free loopback port, until the test ends.
func serveCfg(t *testing.T, cfg dashboard.FileConfig, opts dashboard.Options) string {
	t.Helper()
	addr := cfg.Listen
	if addr == "" {
		addr = "127.0.0.1:0"
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Listen = ln.Addr().String()
	opts.Logger = slog.New(slog.DiscardHandler)
	opts.Version = "v-test"
	srv, err := dashboard.New(cfg, opts)
	if err != nil {
		_ = ln.Close()
		t.Fatalf("dashboard.New: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ctx, ln) }()
	t.Cleanup(func() {
		cancel()
		<-done
	})
	return "http://" + ln.Addr().String()
}

// freeAddr returns a loopback address nothing listens on.
func freeAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

// upstreamRecorder is a stand-in gateway admin listener.
type upstreamRecorder struct {
	mu   sync.Mutex
	reqs []*http.Request
	fn   http.HandlerFunc
}

func (u *upstreamRecorder) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	u.mu.Lock()
	u.reqs = append(u.reqs, r.Clone(r.Context()))
	fn := u.fn
	u.mu.Unlock()
	if fn != nil {
		fn(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = io.WriteString(w, `{"ok":true}`)
}

func (u *upstreamRecorder) last(t *testing.T) *http.Request {
	t.Helper()
	u.mu.Lock()
	defer u.mu.Unlock()
	if len(u.reqs) == 0 {
		t.Fatal("upstream saw no request")
	}
	return u.reqs[len(u.reqs)-1]
}

func (u *upstreamRecorder) count() int {
	u.mu.Lock()
	defer u.mu.Unlock()
	return len(u.reqs)
}

// reply is a response whose body was already read and closed.
type reply struct {
	StatusCode int
	Header     http.Header
}

func get(t *testing.T, c *http.Client, rawURL string, headers map[string]string) (reply, string) {
	t.Helper()
	return send(t, c, http.MethodGet, rawURL, headers)
}

func send(t *testing.T, c *http.Client, method, rawURL string, headers map[string]string) (reply, string) {
	t.Helper()
	req, err := http.NewRequest(method, rawURL, nil)
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range headers {
		if k == "Host" {
			req.Host = v
			continue
		}
		req.Header.Set(k, v)
	}
	if c == nil {
		c = noRedirect()
	}
	resp, err := c.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, rawURL, err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(resp.Body)
	return reply{StatusCode: resp.StatusCode, Header: resp.Header}, string(b)
}

func noRedirect() *http.Client {
	return &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

// mockIDP is a minimal OIDC provider that signs ID tokens for one admin.
type mockIDP struct {
	srv    *httptest.Server
	key    *rsa.PrivateKey
	mu     sync.Mutex
	nonces map[string]string
}

func newMockIDP(t *testing.T) *mockIDP {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	m := &mockIDP{key: key, nonces: map[string]string{}}
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer":                                m.srv.URL,
			"authorization_endpoint":                m.srv.URL + "/authorize",
			"token_endpoint":                        m.srv.URL + "/token",
			"jwks_uri":                              m.srv.URL + "/jwks",
			"id_token_signing_alg_values_supported": []string{"RS256"},
		})
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &m.key.PublicKey, KeyID: "k1", Algorithm: string(jose.RS256), Use: "sig"}}})
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		m.mu.Lock()
		nonce := m.nonces[r.FormValue("code")]
		m.mu.Unlock()
		signer, _ := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: m.key}, (&jose.SignerOptions{}).WithHeader("kid", "k1"))
		now := time.Now()
		tok, _ := jwt.Signed(signer).Claims(map[string]any{
			"iss": m.srv.URL, "sub": "admin-sub", "aud": "o2router-ui", "email": "admin@example.com",
			"email_verified": true, "nonce": nonce, "iat": now.Unix(), "exp": now.Add(time.Hour).Unix(),
		}).Serialize()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "a", "token_type": "Bearer", "id_token": tok})
	})
	m.srv = httptest.NewServer(mux)
	t.Cleanup(m.srv.Close)
	return m
}

func (m *mockIDP) dashboard(base string) *auth.Config {
	return &auth.Config{
		Enabled:       true,
		Issuer:        m.srv.URL,
		ClientID:      "o2router-ui",
		ClientSecret:  "secret",
		RedirectURL:   base + "/auth/callback",
		CookieSecret:  "super-secret-cookie-encryption-key",
		AllowedEmails: []string{"admin@example.com"},
		SetupToken:    "bff-held-setup-token",
	}
}

// signIn completes the OIDC flow against base and returns a client holding the session.
func (m *mockIDP) signIn(t *testing.T, base string) *http.Client {
	t.Helper()
	jar, _ := cookiejar.New(nil)
	c := noRedirect()
	c.Jar = jar
	resp, _ := get(t, c, base+"/login", nil)
	loc, err := url.Parse(resp.Header.Get("Location"))
	if err != nil || !strings.HasPrefix(loc.String(), m.srv.URL) {
		t.Fatalf("login redirect: %d %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	m.mu.Lock()
	m.nonces["c1"] = loc.Query().Get("nonce")
	m.mu.Unlock()
	resp, body := get(t, c, base+"/auth/callback?code=c1&state="+url.QueryEscape(loc.Query().Get("state")), nil)
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("callback: %d %s", resp.StatusCode, body)
	}
	return c
}
