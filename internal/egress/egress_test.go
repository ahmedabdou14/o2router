package egress

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type fakeResolver struct {
	addrs []netip.Addr
	err   error
}

func (f fakeResolver) LookupNetIP(context.Context, string, string) ([]netip.Addr, error) {
	if f.err != nil {
		return nil, f.err
	}
	return append([]netip.Addr(nil), f.addrs...), nil
}

func TestClientRefusesRedirectWithoutLocationSecrets(t *testing.T) {
	t.Parallel()
	const secret = "SECRET123"
	cases := []struct {
		name   string
		status int
		loc    string
		want   string
	}{
		{
			name:   "query token",
			status: http.StatusFound,
			loc:    "https://evil.example/cb?token=" + secret,
			want:   "https://evil.example",
		},
		{
			name:   "moved permanently",
			status: http.StatusMovedPermanently,
			loc:    "https://evil.example/cb?token=" + secret,
			want:   "https://evil.example",
		},
		{
			name:   "see other",
			status: http.StatusSeeOther,
			loc:    "https://evil.example/SECRET123",
			want:   "https://evil.example",
		},
		{
			name:   "temporary",
			status: http.StatusTemporaryRedirect,
			loc:    "https://user:" + secret + "@evil.example/path",
			want:   "https://evil.example",
		},
		{
			name:   "permanent",
			status: http.StatusPermanentRedirect,
			loc:    "https://evil.example/cb?token=" + secret,
			want:   "https://evil.example",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var hits atomic.Int32
			target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				hits.Add(1)
				w.WriteHeader(http.StatusNoContent)
			}))
			t.Cleanup(target.Close)
			src := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Location", tc.loc)
				w.WriteHeader(tc.status)
			}))
			t.Cleanup(src.Close)

			client := testClient(t, Options{Timeout: 2 * time.Second, AllowPrivate: true})
			req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, src.URL, nil)
			if err != nil {
				t.Fatal(err)
			}
			resp, err := client.Do(req)
			if resp != nil {
				_ = resp.Body.Close()
			}
			if err == nil {
				t.Fatal("expected redirect refusal")
			}
			if strings.Contains(err.Error(), secret) || strings.Contains(err.Error(), "token=") || strings.Contains(err.Error(), "/cb") {
				t.Fatalf("location leaked in error: %v", err)
			}
			var ue *url.Error
			if errors.As(err, &ue) && (strings.Contains(ue.URL, secret) || strings.Contains(ue.URL, "evil.example/cb")) {
				t.Fatalf("location leaked in url.Error: %q", ue.URL)
			}
			if !errors.Is(err, ErrRedirectRefused) {
				t.Fatalf("expected ErrRedirectRefused, got %v", err)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error %v does not contain %s", err, tc.want)
			}
			if hits.Load() != 0 {
				t.Fatal("redirect target was contacted")
			}
			if cerr := client.CheckRedirect(req, nil); !errors.Is(cerr, http.ErrUseLastResponse) {
				t.Fatalf("CheckRedirect = %v, want ErrUseLastResponse", cerr)
			}
		})
	}
}

func TestRedactRedirectTruncatesHost(t *testing.T) {
	t.Parallel()
	host := strings.Repeat("a", 300)
	got := redactRedirect(nil, "https://"+host+"/?token=SECRET123")
	if strings.Contains(got, "SECRET123") || strings.Contains(got, "?") {
		t.Fatalf("secret leaked: %s", got)
	}
	if len(got) > len("https://")+maxRedirectHostLen {
		t.Fatalf("host was not truncated: %d", len(got))
	}
}

func TestDialDoesNotConnectWhenBlocked(t *testing.T) {
	t.Parallel()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	addr, err := netip.ParseAddr(ln.Addr().(*net.TCPAddr).IP.String())
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	client := testClient(t, Options{
		Timeout:      time.Second,
		AllowPrivate: false,
		Resolver:     fakeResolver{addrs: []netip.Addr{netip.MustParseAddr("1.1.1.1"), addr}},
	})
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://mixed.test:"+strconv.Itoa(port)+"/", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := client.Do(req)
	if resp != nil {
		_ = resp.Body.Close()
	}
	if !errors.Is(err, ErrBlocked) {
		t.Fatalf("expected blocked dial, got %v", err)
	}
	_ = ln.(*net.TCPListener).SetDeadline(time.Now().Add(30 * time.Millisecond))
	if conn, accErr := ln.Accept(); accErr == nil {
		_ = conn.Close()
		t.Fatal("blocked dial still connected")
	}
}

func TestDialAllowPrivateReachesLoopback(t *testing.T) {
	t.Parallel()
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(srv.Close)
	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	ip, err := netip.ParseAddr("127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	mapped := netip.MustParseAddr("::ffff:127.0.0.1")
	client := testClient(t, Options{
		Timeout:      time.Second,
		AllowPrivate: true,
		Resolver:     fakeResolver{addrs: []netip.Addr{mapped, ip}},
	})
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://loop.test:"+u.Port()+"/ok", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent || hits.Load() != 1 {
		t.Fatalf("status %d hits %d", resp.StatusCode, hits.Load())
	}
}

func TestClientIgnoresAmbientProxy(t *testing.T) {
	proxyHits := atomic.Int32{}
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		proxyHits.Add(1)
		w.WriteHeader(http.StatusBadGateway)
	}))
	t.Cleanup(proxy.Close)
	targetHits := atomic.Int32{}
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		targetHits.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(target.Close)
	u, err := url.Parse(target.URL)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("HTTP_PROXY", proxy.URL)
	t.Setenv("HTTPS_PROXY", proxy.URL)
	t.Setenv("NO_PROXY", "")

	client := testClient(t, Options{
		Timeout:      2 * time.Second,
		AllowPrivate: true,
		Resolver:     fakeResolver{addrs: []netip.Addr{netip.MustParseAddr("127.0.0.1")}},
	})
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://public.test:"+u.Port()+"/direct", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if proxyHits.Load() != 0 || targetHits.Load() != 1 {
		t.Fatalf("proxy hits %d target hits %d", proxyHits.Load(), targetHits.Load())
	}
}

func TestExplicitProxyAndBypass(t *testing.T) {
	t.Parallel()
	proxyHits := atomic.Int32{}
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		proxyHits.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(proxy.Close)
	targetHits := atomic.Int32{}
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		targetHits.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(target.Close)
	u, err := url.Parse(target.URL)
	if err != nil {
		t.Fatal(err)
	}
	opts := Options{
		Timeout:      2 * time.Second,
		AllowPrivate: true,
		ProxyURL:     proxy.URL,
		Resolver:     fakeResolver{addrs: []netip.Addr{netip.MustParseAddr("127.0.0.1")}},
	}
	client := testClient(t, opts)
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://public.test:"+u.Port()+"/via", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if proxyHits.Load() != 1 {
		t.Fatalf("proxy hits %d", proxyHits.Load())
	}

	opts.ProxyBypass = []string{"public.test"}
	direct := testClient(t, opts)
	opts.ProxyBypass[0] = "reused.test" // The client keeps its own list.
	req, err = http.NewRequestWithContext(t.Context(), http.MethodGet, "http://public.test:"+u.Port()+"/direct", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err = direct.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if targetHits.Load() != 1 || proxyHits.Load() != 1 {
		t.Fatalf("after bypass proxy %d target %d", proxyHits.Load(), targetHits.Load())
	}
}

func TestClientTimeout(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		time.Sleep(3 * time.Second)
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(srv.Close)
	client := testClient(t, Options{Timeout: 200 * time.Millisecond, AllowPrivate: true})
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	resp, err := client.Do(req)
	if resp != nil {
		_ = resp.Body.Close()
	}
	if err == nil {
		t.Fatal("expected timeout")
	}
	if time.Since(start) > 2*time.Second {
		t.Fatalf("timeout took %s", time.Since(start))
	}
}

func TestReadAllLimit(t *testing.T) {
	t.Parallel()
	got, err := ReadAllLimit(strings.NewReader("hello"), 5)
	if err != nil || string(got) != "hello" {
		t.Fatalf("got %q %v", got, err)
	}
	if _, err := ReadAllLimit(strings.NewReader("hello!"), 5); !errors.Is(err, ErrResponseTooLarge) {
		t.Fatalf("got %v", err)
	}
	got, err = ReadAllLimit(strings.NewReader(""), 0)
	if err != nil || len(got) != 0 {
		t.Fatalf("empty: %q %v", got, err)
	}
	if _, err := ReadAllLimit(strings.NewReader("x"), 0); !errors.Is(err, ErrResponseTooLarge) {
		t.Fatalf("got %v", err)
	}
	if _, err := ReadAllLimit(nil, 1); err == nil {
		t.Fatal("expected nil reader error")
	}
}

func TestNewClientRejectsRedirectsAndBadConfig(t *testing.T) {
	t.Parallel()
	if _, err := NewClient(Options{MaxRedirects: 1, Timeout: time.Second}); err == nil {
		t.Fatal("expected redirect opt-in to fail")
	}
	if _, err := NewClient(Options{Timeout: -time.Second}); err == nil {
		t.Fatal("expected negative timeout to fail")
	}
	if _, err := NewClient(Options{AllowCIDRs: []string{"not-a-cidr"}}); err == nil {
		t.Fatal("expected bad CIDR to fail")
	}
	if _, err := NewTransport(Options{ProxyURL: "ftp://proxy.example"}); err == nil {
		t.Fatal("expected bad proxy scheme to fail")
	}
	if _, err := NewClient(Options{MinTLSVersion: tls.VersionTLS10}); err == nil {
		t.Fatal("expected TLS 1.0 to fail")
	}
}

func TestLoadCAFileRejectsInvalidPEM(t *testing.T) {
	t.Parallel()
	secret := "SECRET123"
	cases := []struct {
		name string
		body string
	}{
		{name: "garbage", body: "hello " + secret},
		{name: "private key", body: "-----BEGIN PRIVATE KEY-----\n" + secret + "\n-----END PRIVATE KEY-----\n"},
		{name: "empty", body: ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			path := writeTemp(t, []byte(tc.body))
			_, err := LoadCAFile(path)
			if err == nil {
				t.Fatal("expected error")
			}
			if strings.Contains(err.Error(), secret) || strings.Contains(err.Error(), "BEGIN") {
				t.Fatalf("error leaked bundle bytes: %v", err)
			}
			if _, err := NewClient(Options{CAFile: path, Timeout: time.Second}); err == nil {
				t.Fatal("NewClient accepted invalid CA file")
			}
		})
	}

	big := writeTemp(t, make([]byte, maxCABundleBytes+1))
	if _, err := LoadCAFile(big); err == nil {
		t.Fatal("expected oversized bundle to fail")
	}
	if _, err := LoadCAFile(t.TempDir()); err == nil {
		t.Fatal("expected directory to fail")
	}
}

func TestClientTrustsCustomCA(t *testing.T) {
	t.Parallel()
	caPEM, caKey := newTestCA(t, nil)
	leaf := newServerCert(t, caPEM, caKey)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{leaf}, MinVersion: tls.VersionTLS12}
	srv.StartTLS()
	t.Cleanup(srv.Close)

	path := writeTemp(t, caPEM)
	client := testClient(t, Options{Timeout: 2 * time.Second, AllowPrivate: true, CAFile: path})
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("status %d", resp.StatusCode)
	}

	otherPEM, _ := newTestCA(t, nil)
	wrong := testClient(t, Options{Timeout: 2 * time.Second, AllowPrivate: true, CAFile: writeTemp(t, otherPEM)})
	resp, err = wrong.Do(req.Clone(t.Context()))
	if resp != nil {
		_ = resp.Body.Close()
	}
	if err == nil {
		t.Fatal("expected unknown CA to fail")
	}
}

func TestValidateCACertRules(t *testing.T) {
	t.Parallel()
	if _, err := LoadCAFile(writeTemp(t, newTestCAOnly(t, func(c *x509.Certificate) {
		c.IsCA = false
		c.BasicConstraintsValid = true
	}))); err == nil {
		t.Fatal("expected non-CA to fail")
	}
	if _, err := LoadCAFile(writeTemp(t, newTestCAOnly(t, func(c *x509.Certificate) {
		c.DNSNames = []string{"example.com"}
	}))); err == nil {
		t.Fatal("expected host-named CA to fail")
	}
	if _, err := LoadCAFile(writeTemp(t, newTestCAOnly(t, func(c *x509.Certificate) {
		c.NotBefore = time.Now().Add(-2 * time.Hour)
		c.NotAfter = time.Now().Add(-time.Hour)
	}))); err == nil {
		t.Fatal("expected expired CA to fail")
	}
}

func TestProcessFallbackSkipsPlatformVerifiers(t *testing.T) {
	t.Parallel()
	if processFallback("darwin") || processFallback("windows") || processFallback("ios") {
		t.Fatal("platform verifiers must not be replaced")
	}
	if !processFallback("linux") {
		t.Fatal("linux should install fallback roots")
	}
}

func testClient(t *testing.T, opts Options) *http.Client {
	t.Helper()
	client, err := NewClient(opts)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	return client
}

func writeTemp(t *testing.T, body []byte) string {
	t.Helper()
	path := t.TempDir() + "/ca.pem"
	if err := os.WriteFile(path, body, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func newTestCA(t *testing.T, mutate func(*x509.Certificate)) (pemBytes []byte, key *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "o2router-test-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	if mutate != nil {
		mutate(tpl)
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), key
}

func newTestCAOnly(t *testing.T, mutate func(*x509.Certificate)) []byte {
	t.Helper()
	pemBytes, _ := newTestCA(t, mutate)
	return pemBytes
}

func newServerCert(t *testing.T, caPEM []byte, caKey *ecdsa.PrivateKey) tls.Certificate {
	t.Helper()
	block, _ := pem.Decode(caPEM)
	ca, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, ca, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	return pair
}
