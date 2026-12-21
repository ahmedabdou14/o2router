package dashboard_test

import (
	"bufio"
	"compress/gzip"
	"context"
	"crypto/sha1"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/ahmedabdou14/o2router/dashboard"
	"github.com/ahmedabdou14/o2router/dashboard/branding"
	"github.com/ahmedabdou14/o2router/edge"
	"github.com/ahmedabdou14/o2router/internal/egress"
)

func TestConfig_DefaultsAndStrictDecoding(t *testing.T) {
	cfg, err := dashboard.ParseConfigBytes([]byte("listen: 127.0.0.1:9000\n"))
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.AirGap() {
		t.Fatal("air_gap_ui must default to true")
	}
	cfg, err = dashboard.ParseConfigBytes([]byte("air_gap_ui: false\ndrain_timeout: 5s\n"))
	if err != nil || cfg.AirGap() || cfg.DrainTimeout != 5*time.Second {
		t.Fatalf("explicit air_gap_ui: false: %+v %v", cfg, err)
	}
	for raw, want := range map[string]string{
		"plugins: {}\n":                                `unknown object member name "plugins"`,
		"edge:\n  strip_bifrost_headers: true\n":       "renamed to strip_upstream_headers",
		"auth:\n  bifrost_setup_token: x\n":            "renamed to setup_token",
		"auth:\n  bifrost_admin_username: x\n":         "renamed to admin_username",
		"auth:\n  bifrost_admin_password: x\n":         "renamed to admin_password",
		"dashboard:\n  enabled: true\n":                "renamed to auth",
		"front:\n  harden_headers: true\n":             "renamed to edge",
		"front: ~\n":                                   "renamed to edge",
		"dashboard: {}\n":                              "renamed to auth",
		"branding:\n  use_stock_bifrost_brand: true\n": "use_stock_brand",
		"api_url: vault.secret/x\n":                    "use an env.* reference",
	} {
		if _, err := dashboard.ParseConfigBytes([]byte(raw)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: got %v, want error containing %q", raw, err, want)
		}
	}
}

// Legacy keys are rejected while parsing YAML, so no exported field may keep
// them: a Go caller setting one must fail to compile, not start with auth off.
func TestConfig_NoLegacyFields(t *testing.T) {
	for f := range reflect.TypeFor[dashboard.FileConfig]().Fields() {
		tag, _, _ := strings.Cut(f.Tag.Get("json"), ",")
		if f.Name == "Front" || f.Name == "Dashboard" || tag == "front" || tag == "dashboard" {
			t.Errorf("FileConfig.%s is a legacy field", f.Name)
		}
	}
}

func TestConfig_TrustedHeadersNeedProxies(t *testing.T) {
	const base = `auth:
  enabled: true
  auth_mode: trusted_headers
  setup_token: tok
  trusted_headers:
    preset: tailscale
%s
  role_bindings:
    - roles: [auditor]
      emails: [ops@example.com]
  custom_roles:
    readers: [logs:read]
`
	for proxies, want := range map[string]string{
		"": "trusted_proxies is required",
		"    trusted_proxies: [\"::ffff:127.0.0.1/128\"]": "IPv4-mapped",
		"    trusted_proxies: [127.0.0.1/32]":             "",
	} {
		cfg, err := dashboard.ParseConfigBytes([]byte(fmt.Sprintf(base, proxies)))
		if err != nil {
			t.Fatalf("%q: decode: %v", proxies, err)
		}
		_, err = dashboard.New(cfg, dashboard.Options{UI: testBundle(t)})
		if (want == "") != (err == nil) || (err != nil && !strings.Contains(err.Error(), want)) {
			t.Errorf("%q: got %v, want %q", proxies, err, want)
		}
	}
	if _, err := dashboard.ParseConfigBytes([]byte("auth:\n  role_bindings:\n    - roles: [admin]\n      group: [x]\n")); err == nil {
		t.Error("misspelled role binding key decoded")
	}
}

func TestNew_UpstreamURLRules(t *testing.T) {
	cases := []struct {
		url      string
		insecure bool
		ok       bool
	}{
		{"http://127.0.0.1:8081", false, true},
		{"http://localhost:8081", false, true},
		{"http://[::1]:8081", false, true},
		{"https://gateway.internal:8443", false, true},
		{"http://gateway.internal:8081", false, false},
		{"http://10.0.0.5:8081", false, false},
		{"http://gateway.internal:8081", true, true},
		{"https://user:pw@gateway.internal", false, false},
		{"https://gateway.internal/api", false, false},
		{"ftp://gateway.internal", false, false},
	}
	for _, c := range cases {
		_, err := dashboard.New(dashboard.FileConfig{APIURL: c.url, AllowInsecureUpstream: c.insecure}, dashboard.Options{UI: testBundle(t)})
		if (err == nil) != c.ok {
			t.Errorf("%s insecure=%v: err=%v, want ok=%v", c.url, c.insecure, err, c.ok)
		}
	}
}

// TestUpstreamTLS_FailsBeforeCredentials checks the BFF's setup token never
// leaves the UI server when the upstream certificate is untrusted or names
// another host.
func TestUpstreamTLS_FailsBeforeCredentials(t *testing.T) {
	up := &upstreamRecorder{}
	tlsSrv := httptest.NewTLSServer(up)
	t.Cleanup(tlsSrv.Close)
	_, port, _ := net.SplitHostPort(tlsSrv.Listener.Addr().String())

	trusted := x509.NewCertPool()
	trusted.AddCert(tlsSrv.Certificate())
	idp := newMockIDP(t)

	cases := []struct {
		name   string
		apiURL string
		roots  *x509.CertPool
		ok     bool
	}{
		{"untrusted CA", "https://127.0.0.1:" + port, nil, false},
		// The test certificate names 127.0.0.1 and example.com, not localhost.
		{"wrong SAN", "https://localhost:" + port, trusted, false},
		{"trusted", "https://127.0.0.1:" + port, trusted, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			listen := freeAddr(t)
			before := up.count()
			base := start(t, dashboard.FileConfig{
				Listen: listen,
				APIURL: c.apiURL,
				Auth:   idp.dashboard("http://" + listen),
			}, egress.Options{RootCAs: c.roots})
			client := idp.signIn(t, base)
			resp, body := get(t, client, base+"/api/providers", nil)
			if !c.ok {
				if resp.StatusCode != http.StatusBadGateway || up.count() != before {
					t.Fatalf("got %d %s, upstream requests %d -> %d", resp.StatusCode, body, before, up.count())
				}
				return
			}
			if resp.StatusCode != http.StatusOK || up.last(t).Header.Get("X-Bifrost-Setup-Token") != "bff-held-setup-token" {
				t.Fatalf("trusted upstream: %d %s", resp.StatusCode, body)
			}
		})
	}
}

func TestProxy_ForwardsAPIAndStripsSpoofedActor(t *testing.T) {
	up := &upstreamRecorder{}
	gw := httptest.NewServer(up)
	t.Cleanup(gw.Close)
	base := start(t, dashboard.FileConfig{APIURL: gw.URL}, egress.Options{})

	resp, body := send(t, nil, http.MethodPost, base+"/api/providers?x=1", map[string]string{
		"Origin":                 base,
		"X-O2Router-Actor-Sub":   "spoofed",
		"X-O2Router-Actor-Email": "spoofed@example.com",
		"Cookie":                 "bifrost_setup_session=abc",
	})
	if resp.StatusCode != http.StatusOK || body != `{"ok":true}` {
		t.Fatalf("proxied POST: %d %s", resp.StatusCode, body)
	}
	r := up.last(t)
	if r.URL.RequestURI() != "/api/providers?x=1" || r.Header.Get("Origin") != "" {
		t.Fatalf("upstream saw %s origin=%q", r.URL.RequestURI(), r.Header.Get("Origin"))
	}
	if r.Header.Get("X-O2Router-Actor-Sub") != "" || r.Header.Get("X-O2Router-Actor-Email") != "" {
		t.Fatal("spoofed actor headers reached the upstream")
	}
	if c, err := r.Cookie("bifrost_setup_session"); err != nil || c.Value != "abc" {
		t.Fatal("without the BFF the browser's own upstream session must pass through")
	}
	if resp.Header.Get("X-Frame-Options") != "DENY" || !strings.Contains(resp.Header.Get("Content-Security-Policy"), "frame-ancestors 'none'") {
		t.Fatalf("security headers missing: %v", resp.Header)
	}

	n := up.count()
	resp, _ = send(t, nil, http.MethodPost, base+"/api/providers", map[string]string{"Origin": "https://evil.example"})
	if resp.StatusCode != http.StatusForbidden || up.count() != n {
		t.Fatalf("cross-origin POST: got %d, upstream calls %d -> %d", resp.StatusCode, n, up.count())
	}
}

// fasthttp's defaults would refuse a 4 KiB header block with 431 and a 4 MiB
// body with 413 before any dashboard code runs. Cloudflare Access sends its
// token as a header and a cookie, and Bifrost takes 50 MiB skill uploads.
func TestServe_HeaderAndBodyLimits(t *testing.T) {
	up := &upstreamRecorder{fn: func(w http.ResponseWriter, r *http.Request) {
		n, _ := io.Copy(io.Discard, r.Body)
		_, _ = fmt.Fprint(w, n)
	}}
	gw := httptest.NewServer(up)
	t.Cleanup(gw.Close)
	base := start(t, dashboard.FileConfig{APIURL: gw.URL}, egress.Options{})

	big := map[string]string{"Cookie": "CF_Authorization=" + strings.Repeat("a", 4500)}
	if resp, _ := get(t, nil, base+"/", big); resp.StatusCode != http.StatusOK {
		t.Fatalf("4.5 KB cookie: %d", resp.StatusCode)
	}
	const size = 5 << 20
	resp, err := http.Post(base+"/api/skills/files/upload", "application/octet-stream", strings.NewReader(strings.Repeat("x", size)))
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != strconv.Itoa(size) {
		t.Fatalf("5 MiB upload: %d %s", resp.StatusCode, body)
	}

	capped := start(t, dashboard.FileConfig{APIURL: gw.URL, Edge: &edge.Config{MaxHeaderBytes: 4 << 10}}, egress.Options{})
	if resp, _ := get(t, nil, capped+"/", big); resp.StatusCode != http.StatusRequestHeaderFieldsTooLarge {
		t.Fatalf("edge.max_header_bytes 4096 with a 4.5 KB cookie: %d", resp.StatusCode)
	}
}

func TestStatus_MergeAndNoLeak(t *testing.T) {
	up := &upstreamRecorder{}
	gw := httptest.NewServer(up)
	t.Cleanup(gw.Close)
	base := start(t, dashboard.FileConfig{APIURL: gw.URL}, egress.Options{})

	up.fn = func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `{"version":"gw-1","modules":{"edge":{"mode":"passthrough"}}}`)
	}
	resp, body := get(t, nil, base+"/api/o2router/status", nil)
	var got map[string]any
	if err := json.Unmarshal([]byte(body), &got); err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("merged status: %d %s", resp.StatusCode, body)
	}
	ui, _ := got["ui_modules"].(map[string]any)
	if got["version"] != "gw-1" || got["modules"] == nil || got["api_reachable"] != true || ui["branding"] == nil || ui["auth"] == nil || ui["ui_server"] == nil {
		t.Fatalf("merged status: %s", body)
	}
	if b, _ := ui["branding"].(map[string]any); b["air_gap_ui"] != true {
		t.Fatalf("branding status: %v", ui["branding"])
	}

	up.fn = func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = io.WriteString(w, `{"error":"Unauthorized"}`)
	}
	resp, body = get(t, nil, base+"/api/o2router/status", nil)
	if resp.StatusCode != http.StatusUnauthorized || strings.Contains(body, "ui_modules") {
		t.Fatalf("unauthenticated status leaked: %d %s", resp.StatusCode, body)
	}

	gw.Close()
	resp, body = get(t, nil, base+"/api/o2router/status", nil)
	if resp.StatusCode != http.StatusBadGateway || strings.Contains(body, "ui_modules") {
		t.Fatalf("unreachable upstream without BFF: %d %s", resp.StatusCode, body)
	}
}

func TestStatus_UnreachableWithSession(t *testing.T) {
	idp := newMockIDP(t)
	// Keep the port reserved and drop the connection without an HTTP response.
	gw := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		panic(http.ErrAbortHandler)
	}))
	t.Cleanup(gw.Close)
	listen := freeAddr(t)
	base := start(t, dashboard.FileConfig{Listen: listen, APIURL: gw.URL, Auth: idp.dashboard("http://" + listen)}, egress.Options{})

	resp, body := get(t, nil, base+"/api/o2router/status", nil)
	if resp.StatusCode != http.StatusUnauthorized || strings.Contains(body, "ui_modules") {
		t.Fatalf("no session: %d %s", resp.StatusCode, body)
	}
	client := idp.signIn(t, base)
	resp, body = get(t, client, base+"/api/o2router/status", nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, `"api_reachable":false`) || !strings.Contains(body, `"auth":{"auth_mode":"oidc","enabled":true`) {
		t.Fatalf("with session: %d %s", resp.StatusCode, body)
	}
}

func TestBFF_ForwardsVerifiedActorAndHidesUpstreamCookies(t *testing.T) {
	up := &upstreamRecorder{fn: func(w http.ResponseWriter, _ *http.Request) {
		http.SetCookie(w, &http.Cookie{Name: "token", Value: "upstream-session"})
		_, _ = io.WriteString(w, `{"ok":true}`)
	}}
	gw := httptest.NewServer(up)
	t.Cleanup(gw.Close)
	idp := newMockIDP(t)
	listen := freeAddr(t)
	base := start(t, dashboard.FileConfig{Listen: listen, APIURL: gw.URL, Auth: idp.dashboard("http://" + listen)}, egress.Options{})
	client := idp.signIn(t, base)

	resp, _ := send(t, client, http.MethodPut, base+"/api/config", map[string]string{
		"Origin": base, "Sec-Fetch-Site": "same-origin", "X-O2Router-Actor-Sub": "spoofed",
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("PUT: %d", resp.StatusCode)
	}
	r := up.last(t)
	if r.Header.Get("X-O2Router-Actor-Sub") != "admin-sub" || r.Header.Get("X-O2Router-Actor-Email") != "admin@example.com" {
		t.Fatalf("actor headers: %v", r.Header)
	}
	if r.Header.Get("Cookie") != "" || r.Header.Get("X-Bifrost-Setup-Token") != "bff-held-setup-token" {
		t.Fatalf("upstream credential: cookie=%q token=%q", r.Header.Get("Cookie"), r.Header.Get("X-Bifrost-Setup-Token"))
	}
	if resp.Header.Get("Set-Cookie") != "" {
		t.Fatalf("upstream cookie reached the browser: %q", resp.Header.Get("Set-Cookie"))
	}
}

// wsUpstream accepts one WebSocket handshake and echoes raw bytes.
func wsUpstream(t *testing.T, seen chan<- http.Header) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen <- r.Header.Clone()
		if r.URL.RawQuery != "" {
			seen <- http.Header{"Query": {r.URL.RawQuery}}
		}
		if r.Header.Get("X-Bifrost-Setup-Token") == "reject" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		conn, brw, err := http.NewResponseController(w).Hijack()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		sum := sha1.Sum([]byte(r.Header.Get("Sec-WebSocket-Key") + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
		_, _ = brw.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: " + base64.StdEncoding.EncodeToString(sum[:]) + "\r\n\r\n")
		_ = brw.Flush()
		_, _ = io.Copy(conn, brw)
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

// dialWS performs a raw handshake through the UI server and returns the
// connection, the status line and any reader for further bytes.
func dialWS(t *testing.T, base, path string, headers map[string]string) (net.Conn, *bufio.Reader, string) {
	t.Helper()
	host := strings.TrimPrefix(base, "http://")
	conn, err := net.Dial("tcp", host)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	var req strings.Builder
	req.WriteString("GET " + path + " HTTP/1.1\r\nHost: " + host + "\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n")
	for k, v := range headers {
		req.WriteString(k + ": " + v + "\r\n")
	}
	_, _ = io.WriteString(conn, req.String()+"\r\n")
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	br := bufio.NewReader(conn)
	status, err := br.ReadString('\n')
	if err != nil {
		t.Fatalf("read status: %v", err)
	}
	for {
		line, err := br.ReadString('\n')
		if err != nil || line == "\r\n" {
			break
		}
	}
	return conn, br, strings.TrimSpace(status)
}

func TestWebSocket_ProxyOriginAndTicket(t *testing.T) {
	seen := make(chan http.Header, 8)
	gw := wsUpstream(t, seen)
	idp := newMockIDP(t)
	listen := freeAddr(t)
	base := start(t, dashboard.FileConfig{Listen: listen, APIURL: gw, Auth: idp.dashboard("http://" + listen)}, egress.Options{})

	// Cross-site WebSocket hijacking is refused at the edge.
	if _, _, status := dialWS(t, base, "/ws", map[string]string{"Origin": "https://evil.example"}); !strings.Contains(status, "403") {
		t.Fatalf("cross-origin /ws: %s", status)
	}
	// No session, no upstream dial.
	if _, _, status := dialWS(t, base, "/ws", map[string]string{"Origin": base}); !strings.Contains(status, "401") {
		t.Fatalf("anonymous /ws: %s", status)
	}

	client := idp.signIn(t, base)
	resp, body := send(t, client, http.MethodPost, base+"/api/session/ws-ticket", map[string]string{"Origin": base, "Sec-Fetch-Site": "same-origin"})
	var tk struct{ Ticket string }
	if err := json.Unmarshal([]byte(body), &tk); err != nil || resp.StatusCode != http.StatusOK || tk.Ticket == "" {
		t.Fatalf("ws-ticket: %d %s", resp.StatusCode, body)
	}
	var cookies []string
	for _, c := range client.Jar.Cookies(mustURL(t, base)) {
		cookies = append(cookies, c.Name+"="+c.Value)
	}
	cookie := strings.Join(cookies, "; ")

	conn, br, status := dialWS(t, base, "/ws?ticket="+tk.Ticket, map[string]string{"Origin": base, "Cookie": cookie})
	if !strings.Contains(status, "101") {
		t.Fatalf("ticketed /ws: %s", status)
	}
	h := <-seen
	if h.Get("Origin") != "http://127.0.0.1" || h.Get("X-Bifrost-Setup-Token") != "bff-held-setup-token" || h.Get("Cookie") != "" || h.Get("X-O2Router-Actor-Sub") != "admin-sub" {
		t.Fatalf("upstream handshake headers: %v", h)
	}
	select {
	case q := <-seen:
		t.Fatalf("ticket leaked upstream: %v", q)
	default:
	}
	_, _ = io.WriteString(conn, "ping-frame")
	buf := make([]byte, len("ping-frame"))
	if _, err := io.ReadFull(br, buf); err != nil || string(buf) != "ping-frame" {
		t.Fatalf("echo through proxy: %q %v", buf, err)
	}
}

func TestWebSocket_RefusalPassesThrough(t *testing.T) {
	seen := make(chan http.Header, 8)
	gw := wsUpstream(t, seen)
	base := start(t, dashboard.FileConfig{APIURL: gw}, egress.Options{})
	_, _, status := dialWS(t, base, "/ws?ticket=abc", map[string]string{"Origin": base, "X-Bifrost-Setup-Token": "reject"})
	if !strings.Contains(status, "401") {
		t.Fatalf("refused handshake: %s", status)
	}
	if h := <-seen; h.Get("X-Bifrost-Setup-Token") != "reject" {
		t.Fatalf("without the BFF the browser's handshake passes through: %v", h)
	}
	if q := <-seen; q.Get("Query") != "ticket=abc" {
		t.Fatalf("ticket not forwarded without the BFF: %v", q)
	}
}

func TestStatic_SPAFallbackAndShellRewrite(t *testing.T) {
	base := start(t, dashboard.FileConfig{Branding: &branding.Config{Title: "Acme"}}, egress.Options{})
	for path, want := range map[string]string{
		"/":                       "<title>Acme</title>",
		"/workspace/dashboard":    "<title>Acme</title>",
		"/logs":                   "logs",
		"/assets/app.js":          "console.log(1)",
		"/o2router-fonts/a.woff2": "font",
	} {
		resp, body := get(t, nil, base+path, nil)
		if resp.StatusCode != http.StatusOK || !strings.Contains(body, want) {
			t.Errorf("GET %s: %d, want %q", path, resp.StatusCode, want)
		}
	}
	if resp, body := get(t, nil, base+"/assets/gone.js", nil); resp.StatusCode != http.StatusNotFound || !strings.HasPrefix(body, "404 - Static asset not found") {
		t.Errorf("missing asset: %d %q", resp.StatusCode, body)
	}
	if resp, _ := get(t, nil, base+"/.well-known/x.json", nil); resp.StatusCode != http.StatusNotFound {
		t.Errorf("hidden path: %d", resp.StatusCode)
	}
	if resp, body := get(t, nil, base+"/livez", nil); resp.StatusCode != http.StatusOK || body != "ok" {
		t.Errorf("livez: %d %q", resp.StatusCode, body)
	}
	if resp, body := get(t, nil, base+"/readyz", nil); resp.StatusCode != http.StatusOK || body != `{"ready":true}` || resp.Header.Get("Cache-Control") != "no-store" {
		t.Errorf("readyz: %d %q %q", resp.StatusCode, body, resp.Header.Get("Cache-Control"))
	}
}

func TestStatic_AssetsCompressedAndCached(t *testing.T) {
	base := start(t, dashboard.FileConfig{}, egress.Options{})

	resp, body := get(t, nil, base+"/assets/big.js", map[string]string{"Accept-Encoding": "gzip"})
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Encoding") != "gzip" || resp.Header.Get("Vary") != "Accept-Encoding" {
		t.Fatalf("gzip asset: %d %v", resp.StatusCode, resp.Header)
	}
	zr, err := gzip.NewReader(strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if plain, err := io.ReadAll(zr); err != nil || string(plain) != bigAsset {
		t.Fatalf("gzip asset does not decode to the file: %v", err)
	}
	if resp, _ := get(t, nil, base+"/assets/big.js", map[string]string{"Accept-Encoding": "br, gzip"}); resp.Header.Get("Content-Encoding") != "br" {
		t.Fatalf("brotli asset: %v", resp.Header)
	}

	for path, want := range map[string]string{
		"/assets/big.js":          "public, max-age=31536000, immutable",
		"/o2router-fonts/a.woff2": "public, max-age=3600",
		"/":                       "no-cache",
	} {
		resp, body := send(t, nil, http.MethodHead, base+path, map[string]string{"Accept-Encoding": "identity"})
		if resp.StatusCode != http.StatusOK || body != "" || resp.Header.Get("Cache-Control") != want {
			t.Errorf("HEAD %s: %d %q Cache-Control %q, want %q", path, resp.StatusCode, body, resp.Header.Get("Cache-Control"), want)
		}
		if resp.Header.Get("X-Content-Type-Options") != "nosniff" || resp.Header.Get("Content-Security-Policy") == "" ||
			resp.Header.Get("Cross-Origin-Resource-Policy") != "same-origin" || !strings.Contains(resp.Header.Get("Permissions-Policy"), "camera=()") {
			t.Errorf("HEAD %s: security headers missing: %v", path, resp.Header)
		}
	}
	if resp, _ := send(t, nil, http.MethodHead, base+"/assets/big.js", map[string]string{"Accept-Encoding": "identity"}); resp.Header.Get("Content-Length") != strconv.Itoa(len(bigAsset)) {
		t.Errorf("HEAD asset Content-Length %q, want %d", resp.Header.Get("Content-Length"), len(bigAsset))
	}
	if resp, body := get(t, nil, base+"/assets/gone.js", map[string]string{"Accept-Encoding": "gzip"}); resp.StatusCode != http.StatusNotFound || body != "404 - Static asset not found: /assets/gone.js" || resp.Header.Get("Cache-Control") != "" {
		t.Errorf("missing asset: %d %q %v", resp.StatusCode, body, resp.Header)
	}
}

func mustURL(t *testing.T, raw string) *url.URL {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

// TestBFF_AdminSessionMode covers admin_username/admin_password: the BFF logs in
// upstream through the proxy, keeps the session cookie to itself, and sends it as
// a Bearer token on /api and /ws.
func TestBFF_AdminSessionMode(t *testing.T) {
	seen := make(chan http.Header, 8)
	up := &upstreamRecorder{}
	up.fn = func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/session/login":
			http.SetCookie(w, &http.Cookie{Name: "token", Value: "upstream-session"})
			_, _ = io.WriteString(w, `{"message":"ok"}`)
		case "/ws":
			seen <- r.Header.Clone()
			w.WriteHeader(http.StatusForbidden)
		default:
			if r.Header.Get("Authorization") != "Bearer upstream-session" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			http.SetCookie(w, &http.Cookie{Name: "token", Value: "upstream-session"})
			_, _ = io.WriteString(w, `{"ok":true}`)
		}
	}
	gw := httptest.NewServer(up)
	t.Cleanup(gw.Close)
	idp := newMockIDP(t)
	listen := freeAddr(t)
	dash := idp.dashboard("http://" + listen)
	dash.SetupToken = ""
	dash.AdminUsername = "admin"
	dash.AdminPassword = "pw"
	base := start(t, dashboard.FileConfig{Listen: listen, APIURL: gw.URL, Auth: dash}, egress.Options{})
	client := idp.signIn(t, base)

	resp, body := get(t, client, base+"/api/providers", nil)
	if resp.StatusCode != http.StatusOK || body != `{"ok":true}` {
		t.Fatalf("admin session mode: %d %s", resp.StatusCode, body)
	}
	if resp.Header.Get("Set-Cookie") != "" {
		t.Fatalf("upstream session cookie reached the browser: %q", resp.Header.Get("Set-Cookie"))
	}

	var cookies []string
	for _, c := range client.Jar.Cookies(mustURL(t, base)) {
		cookies = append(cookies, c.Name+"="+c.Value)
	}
	_, _, _ = dialWS(t, base, "/ws", map[string]string{"Origin": base, "Cookie": strings.Join(cookies, "; ")})
	if h := <-seen; h.Get("Authorization") != "Bearer upstream-session" || h.Get("Origin") != "http://127.0.0.1" {
		t.Fatalf("upstream /ws handshake: %v", h)
	}
}

// TestWebSocket_UpstreamCloseReachesClient checks a gateway-side close ends the
// browser's connection instead of leaving it half open.
func TestWebSocket_UpstreamCloseReachesClient(t *testing.T) {
	gw := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, brw, err := http.NewResponseController(w).Hijack()
		if err != nil {
			return
		}
		sum := sha1.Sum([]byte(r.Header.Get("Sec-WebSocket-Key") + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
		_, _ = brw.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: " + base64.StdEncoding.EncodeToString(sum[:]) + "\r\n\r\nbye")
		_ = brw.Flush()
		_ = conn.Close()
	}))
	t.Cleanup(gw.Close)
	base := start(t, dashboard.FileConfig{APIURL: gw.URL}, egress.Options{})
	_, br, status := dialWS(t, base, "/ws", map[string]string{"Origin": base})
	if !strings.Contains(status, "101") {
		t.Fatalf("handshake: %s", status)
	}
	rest, err := io.ReadAll(br)
	if err != nil || string(rest) != "bye" {
		t.Fatalf("after upstream close: %q %v, want the last bytes then EOF", rest, err)
	}
}

func TestEdge_HTTPSOnlyWithSecureCookies(t *testing.T) {
	idp := newMockIDP(t)
	dash := idp.dashboard("https://dash.example")
	base := start(t, dashboard.FileConfig{Auth: dash}, egress.Options{})
	host := strings.TrimPrefix(base, "http://")

	resp, _ := send(t, nil, http.MethodPost, base+"/api/providers", map[string]string{"Origin": "http://" + host})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("http Origin on an https-only dashboard: %d", resp.StatusCode)
	}
	resp, _ = send(t, nil, http.MethodPost, base+"/api/providers", map[string]string{"Origin": "https://" + host})
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("https Origin should pass the edge and meet the BFF: %d", resp.StatusCode)
	}
	if resp.Header.Get("Strict-Transport-Security") == "" {
		t.Fatal("missing HSTS on an https-only dashboard")
	}
}

// refreshLoops counts running OIDC JWKS refresh goroutines.
func refreshLoops() int {
	buf := make([]byte, 1<<20)
	return strings.Count(string(buf[:runtime.Stack(buf, true)]), "oidcutil.(*Verifier).refreshLoop")
}

func waitForRefreshLoops(t *testing.T, want int) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for {
		got := refreshLoops()
		if got == want {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("refresh goroutines = %d, want %d", got, want)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestServe_StopsBFFKeyRefreshOnShutdown(t *testing.T) {
	before := refreshLoops()
	idp := newMockIDP(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	base := "http://" + ln.Addr().String()
	srv, err := dashboard.New(dashboard.FileConfig{Listen: ln.Addr().String(), Auth: idp.dashboard(base)}, dashboard.Options{UI: testBundle(t), Logger: slog.New(slog.DiscardHandler)})
	if err != nil {
		_ = ln.Close()
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ctx, ln) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("Serve: %v", err)
		}
		waitForRefreshLoops(t, before)
	})

	idp.signIn(t, base)
	// Sign-in starts the loop but can return before the goroutine runs.
	waitForRefreshLoops(t, before+1)
}
