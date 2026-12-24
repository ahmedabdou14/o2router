package edge_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/valyala/fasthttp"

	"github.com/ahmedabdou14/o2router/edge"
	"github.com/ahmedabdou14/o2router/internal/clientcert"
)

type testPKI struct {
	caCert     *x509.Certificate
	caPool     *x509.CertPool
	serverCert tls.Certificate
	clientCert tls.Certificate
	clientX509 *x509.Certificate
	clientPEM  []byte
	selfSigned tls.Certificate
	selfX509   *x509.Certificate
}

func newTestPKI(t *testing.T) *testPKI {
	t.Helper()
	now := time.Now()

	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test-ca"},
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

	signLeaf := func(serial int64, cn string, ips []net.IP, usage x509.ExtKeyUsage, signer *x509.Certificate, signerKey *ecdsa.PrivateKey) (tls.Certificate, *x509.Certificate, []byte) {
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
		parent, pKey := signer, signerKey
		if parent == nil {
			parent, pKey = tmpl, key
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, &key.PublicKey, pKey)
		if err != nil {
			t.Fatal(err)
		}
		parsed, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		pemCert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
		return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: parsed}, parsed, pemCert
	}

	srvCert, _, _ := signLeaf(2, "127.0.0.1", []net.IP{net.ParseIP("127.0.0.1")}, x509.ExtKeyUsageServerAuth, caCert, caKey)
	cliCert, cliX509, cliPEM := signLeaf(3, "client-ca", nil, x509.ExtKeyUsageClientAuth, caCert, caKey)
	selfCert, selfX509, _ := signLeaf(4, "client-self", nil, x509.ExtKeyUsageClientAuth, nil, nil)

	return &testPKI{
		caCert:     caCert,
		caPool:     caPool,
		serverCert: srvCert,
		clientCert: cliCert,
		clientX509: cliX509,
		clientPEM:  cliPEM,
		selfSigned: selfCert,
		selfX509:   selfX509,
	}
}

func TestClientCertConfigValidation(t *testing.T) {
	t.Parallel()
	bad := []struct {
		name string
		cfg  edge.Config
	}{
		{
			name: "header_without_enabled",
			cfg: edge.Config{
				TrustedProxies: []string{"127.0.0.1/32"},
				ClientCert:     edge.ClientCertConfig{Header: "X-Client-Cert"},
			},
		},
		{
			name: "require_verified_chain_without_enabled",
			cfg: edge.Config{
				ClientCert: edge.ClientCertConfig{RequireVerifiedChain: true},
			},
		},
		{
			name: "format_without_header",
			cfg: edge.Config{
				ClientCert: edge.ClientCertConfig{Enabled: true, HeaderFormat: edge.ClientCertHeaderXFCC},
			},
		},
		{
			name: "header_without_trusted_proxies",
			cfg: edge.Config{
				ClientCert: edge.ClientCertConfig{Enabled: true, Header: "X-Client-Cert"},
			},
		},
		{
			name: "invalid_header_name",
			cfg: edge.Config{
				TrustedProxies: []string{"127.0.0.1/32"},
				ClientCert:     edge.ClientCertConfig{Enabled: true, Header: "Bad Header"},
			},
		},
		{
			name: "reserved_authorization_header",
			cfg: edge.Config{
				TrustedProxies: []string{"127.0.0.1/32"},
				ClientCert:     edge.ClientCertConfig{Enabled: true, Header: "Authorization"},
			},
		},
		{
			name: "reserved_internal_clientcert_header",
			cfg: edge.Config{
				TrustedProxies: []string{"127.0.0.1/32"},
				ClientCert:     edge.ClientCertConfig{Enabled: true, Header: clientcert.Header},
			},
		},
		{
			name: "unknown_header_format",
			cfg: edge.Config{
				TrustedProxies: []string{"127.0.0.1/32"},
				ClientCert:     edge.ClientCertConfig{Enabled: true, Header: "X-Client-Cert", HeaderFormat: "der"},
			},
		},
	}

	for _, tc := range bad {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if _, err := edge.New(tc.cfg, slog.New(slog.DiscardHandler)); err == nil {
				t.Fatalf("expected error for invalid config %s", tc.name)
			}
		})
	}
}

func TestClientCertDisabledStripsSpoofedInternalHeader(t *testing.T) {
	t.Parallel()
	m, err := edge.New(edge.Config{}, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	var gotHeader string
	var gotVal any
	handler := m.Wrap(func(ctx *fasthttp.RequestCtx) {
		gotHeader = string(ctx.Request.Header.Peek(clientcert.Header))
		gotVal = ctx.UserValue(clientcert.Key)
		ctx.SetStatusCode(fasthttp.StatusOK)
	})

	var ctx fasthttp.RequestCtx
	ctx.Request.SetRequestURI("/v1/models")
	ctx.Request.Header.SetMethod(fasthttp.MethodGet)
	ctx.Request.Header.Set(clientcert.Header, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
	handler(&ctx)

	if ctx.Response.StatusCode() != fasthttp.StatusOK {
		t.Fatalf("status = %d, want 200", ctx.Response.StatusCode())
	}
	if gotHeader != "" || gotVal != nil {
		t.Fatalf("spoofed header leaked: header=%q val=%v", gotHeader, gotVal)
	}
}

func TestClientCertDirectMTLS(t *testing.T) {
	t.Parallel()
	pki := newTestPKI(t)
	wantCA := clientcert.Thumbprint(pki.clientX509)
	wantSelf := clientcert.Thumbprint(pki.selfX509)

	startTLS := func(t *testing.T, clientAuth tls.ClientAuthType, cfg edge.Config) (string, *struct {
		header string
		val    string
	},
	) {
		t.Helper()
		m, err := edge.New(cfg, slog.New(slog.DiscardHandler))
		if err != nil {
			t.Fatal(err)
		}
		seen := &struct {
			header string
			val    string
		}{}
		srv := &fasthttp.Server{
			Handler: m.Wrap(func(ctx *fasthttp.RequestCtx) {
				seen.header = string(ctx.Request.Header.Peek(clientcert.Header))
				seen.val, _ = clientcert.From(ctx.UserValue(clientcert.Key))
				ctx.SetStatusCode(fasthttp.StatusOK)
			}),
		}
		tlsCfg := &tls.Config{
			MinVersion:   tls.VersionTLS13,
			Certificates: []tls.Certificate{pki.serverCert},
			ClientAuth:   clientAuth,
		}
		if clientAuth != tls.RequireAnyClientCert && clientAuth != tls.RequestClientCert {
			tlsCfg.ClientCAs = pki.caPool
		}
		ln, err := tls.Listen("tcp", "127.0.0.1:0", tlsCfg)
		if err != nil {
			t.Fatal(err)
		}
		go func() { _ = srv.Serve(ln) }()
		t.Cleanup(func() { _ = srv.Shutdown() })
		return "https://" + ln.Addr().String(), seen
	}

	doReq := func(t *testing.T, urlStr string, cert *tls.Certificate, extraHeader map[string]string) int {
		t.Helper()
		tlsCfg := &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: pki.caPool}
		if cert != nil {
			tlsCfg.Certificates = []tls.Certificate{*cert}
		}
		tr := &http.Transport{TLSClientConfig: tlsCfg}
		t.Cleanup(tr.CloseIdleConnections)
		client := &http.Client{Transport: tr, Timeout: 5 * time.Second}
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, urlStr+"/v1/models", http.NoBody)
		if err != nil {
			t.Fatal(err)
		}
		for k, v := range extraHeader {
			req.Header.Set(k, v)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		return resp.StatusCode
	}

	t.Run("verified_and_self_signed_allowed_by_default", func(t *testing.T) {
		t.Parallel()
		addr, seen := startTLS(t, tls.VerifyClientCertIfGiven, edge.Config{
			StripUpstreamHeaders: true,
			EmitClientCertHeader: true,
			ClientCert:           edge.ClientCertConfig{Enabled: true},
		})
		// CA-signed client cert, plus attempt to spoof internal header.
		if code := doReq(t, addr, &pki.clientCert, map[string]string{clientcert.Header: "spoofed"}); code != http.StatusOK {
			t.Fatalf("status = %d, want 200", code)
		}
		if seen.header != wantCA || seen.val != wantCA {
			t.Fatalf("got header=%q val=%q, want %q", seen.header, seen.val, wantCA)
		}
		// No client cert -> spoofed header stripped, nothing populated.
		if code := doReq(t, addr, nil, map[string]string{clientcert.Header: wantCA}); code != http.StatusOK {
			t.Fatalf("status = %d, want 200", code)
		}
		if seen.header != "" || seen.val != "" {
			t.Fatalf("expected empty thumbprint without cert, got header=%q val=%q", seen.header, seen.val)
		}
	})

	t.Run("emit_header_off_sets_user_value_without_stamping_header", func(t *testing.T) {
		t.Parallel()
		addr, seen := startTLS(t, tls.VerifyClientCertIfGiven, edge.Config{
			ClientCert: edge.ClientCertConfig{Enabled: true},
		})
		if code := doReq(t, addr, &pki.clientCert, map[string]string{clientcert.Header: "spoofed"}); code != http.StatusOK {
			t.Fatalf("status = %d, want 200", code)
		}
		if seen.header != "" {
			t.Fatalf("expected no internal header when EmitClientCertHeader is false, got %q", seen.header)
		}
		if seen.val != wantCA {
			t.Fatalf("expected fasthttp user value %q, got %q", wantCA, seen.val)
		}
	})

	t.Run("self_signed_policy_toggle", func(t *testing.T) {
		t.Parallel()
		// RequireAnyClientCert accepts self-signed certs after verifying CertificateVerify.
		addrAllow, seenAllow := startTLS(t, tls.RequireAnyClientCert, edge.Config{
			EmitClientCertHeader: true,
			ClientCert:           edge.ClientCertConfig{Enabled: true, RequireVerifiedChain: false},
		})
		if code := doReq(t, addrAllow, &pki.selfSigned, nil); code != http.StatusOK {
			t.Fatalf("status = %d, want 200", code)
		}
		if seenAllow.header != wantSelf || seenAllow.val != wantSelf {
			t.Fatalf("self-signed got header=%q val=%q, want %q", seenAllow.header, seenAllow.val, wantSelf)
		}

		addrStrict, seenStrict := startTLS(t, tls.RequireAnyClientCert, edge.Config{
			EmitClientCertHeader: true,
			ClientCert:           edge.ClientCertConfig{Enabled: true, RequireVerifiedChain: true},
		})
		if code := doReq(t, addrStrict, &pki.selfSigned, nil); code != http.StatusOK {
			t.Fatalf("status = %d, want 200", code)
		}
		if seenStrict.header != "" || seenStrict.val != "" {
			t.Fatalf("RequireVerifiedChain must reject unverified self-signed cert, got header=%q val=%q", seenStrict.header, seenStrict.val)
		}
	})

	t.Run("trusted_proxy_missing_header_does_not_fallback_to_proxy_tls_cert", func(t *testing.T) {
		t.Parallel()
		// Proxy connects from 127.0.0.1 over mTLS with its own clientCert, but omits X-Client-Cert.
		addr, seen := startTLS(t, tls.VerifyClientCertIfGiven, edge.Config{
			TrustedProxies:       []string{"127.0.0.1/32"},
			EmitClientCertHeader: true,
			ClientCert: edge.ClientCertConfig{
				Enabled:      true,
				Header:       "X-Client-Cert-Thumbprint",
				HeaderFormat: edge.ClientCertHeaderThumbprint,
			},
		})
		if code := doReq(t, addr, &pki.clientCert, nil); code != http.StatusOK {
			t.Fatalf("status = %d, want 200", code)
		}
		if seen.header != "" || seen.val != "" {
			t.Fatalf("must not fall back to proxy's TLS cert: header=%q val=%q", seen.header, seen.val)
		}
	})

	t.Run("trusted_proxy_without_header_config_never_uses_proxy_tls_cert", func(t *testing.T) {
		t.Parallel()
		addr, seen := startTLS(t, tls.VerifyClientCertIfGiven, edge.Config{
			TrustedProxies:       []string{"127.0.0.1/32"},
			EmitClientCertHeader: true,
			ClientCert:           edge.ClientCertConfig{Enabled: true},
		})
		if code := doReq(t, addr, &pki.clientCert, nil); code != http.StatusOK {
			t.Fatalf("status = %d, want 200", code)
		}
		if seen.header != "" || seen.val != "" {
			t.Fatalf("trusted proxy without header config must not treat proxy cert as caller cert: header=%q val=%q", seen.header, seen.val)
		}
	})
}

func TestClientCertTrustedProxyHeaders(t *testing.T) {
	t.Parallel()
	pki := newTestPKI(t)
	sum := sha256.Sum256(pki.clientX509.Raw)
	want := base64.RawURLEncoding.EncodeToString(sum[:])
	hexHash := hex.EncodeToString(sum[:])
	escapedPEM := url.PathEscape(string(pki.clientPEM))

	otherSum := sha256.Sum256(pki.selfX509.Raw)
	otherHex := hex.EncodeToString(otherSum[:])

	cases := []struct {
		name       string
		format     edge.ClientCertHeaderFormat
		headerName string
		remoteIP   string
		values     []string
		wantThumb  string
	}{
		{
			name:       "trusted_thumbprint_base64url",
			format:     edge.ClientCertHeaderThumbprint,
			headerName: "X-Client-Cert-S256",
			remoteIP:   "10.0.0.5",
			values:     []string{want},
			wantThumb:  want,
		},
		{
			name:       "trusted_thumbprint_hex",
			format:     edge.ClientCertHeaderThumbprint,
			headerName: "X-Client-Cert-S256",
			remoteIP:   "10.0.0.5",
			values:     []string{hexHash},
			wantThumb:  want,
		},
		{
			name:       "trusted_thumbprint_duplicate_lines_rejected",
			format:     edge.ClientCertHeaderThumbprint,
			headerName: "X-Client-Cert-S256",
			remoteIP:   "10.0.0.5",
			values:     []string{want, want},
			wantThumb:  "",
		},
		{
			name:       "untrusted_peer_spoof_ignored_and_stripped",
			format:     edge.ClientCertHeaderThumbprint,
			headerName: "X-Client-Cert-S256",
			remoteIP:   "198.51.100.20",
			values:     []string{want},
			wantThumb:  "",
		},
		{
			name:       "trusted_pem_escaped",
			format:     edge.ClientCertHeaderPEM,
			headerName: "X-SSL-Client-Cert",
			remoteIP:   "10.0.0.5",
			values:     []string{escapedPEM},
			wantThumb:  want,
		},
		{
			name:       "trusted_xfcc_rightmost_hop",
			format:     edge.ClientCertHeaderXFCC,
			headerName: "X-Forwarded-Client-Cert",
			remoteIP:   "10.0.0.5",
			values:     []string{`Hash=` + otherHex + `, By=spiffe://gw;Hash=` + hexHash + `;Subject="CN=a,O=b"`},
			wantThumb:  want,
		},
		{
			name:       "untrusted_xfcc_ignored_and_stripped",
			format:     edge.ClientCertHeaderXFCC,
			headerName: "X-Forwarded-Client-Cert",
			remoteIP:   "198.51.100.20",
			values:     []string{`By=spiffe://gw;Hash=` + hexHash},
			wantThumb:  "",
		},
	}

	t.Run("xfcc_header_hops_overrides_trusted_proxy_hops", func(t *testing.T) {
		t.Parallel()
		m, err := edge.New(edge.Config{
			TrustedProxies:       []string{"10.0.0.0/24"},
			TrustedProxyHops:     2,
			EmitClientCertHeader: true,
			ClientCert: edge.ClientCertConfig{
				Enabled:      true,
				Header:       "X-Forwarded-Client-Cert",
				HeaderFormat: edge.ClientCertHeaderXFCC,
				HeaderHops:   1,
			},
		}, slog.New(slog.DiscardHandler))
		if err != nil {
			t.Fatal(err)
		}
		var got string
		handler := m.Wrap(func(ctx *fasthttp.RequestCtx) {
			got = string(ctx.Request.Header.Peek(clientcert.Header))
			ctx.SetStatusCode(fasthttp.StatusOK)
		})
		var ctx fasthttp.RequestCtx
		ctx.SetRemoteAddr(&net.TCPAddr{IP: net.ParseIP("10.0.0.5"), Port: 44321})
		ctx.Request.SetRequestURI("/v1/chat/completions")
		ctx.Request.Header.SetMethod(fasthttp.MethodPost)
		// Spoofed left-side element + legitimate single-proxy rightmost element.
		ctx.Request.Header.Set("X-Forwarded-Client-Cert", `Hash=`+otherHex+`, Hash=`+hexHash)
		handler(&ctx)
		if got != want {
			t.Fatalf("got %q, want %q", got, want)
		}
	})

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			m, err := edge.New(edge.Config{
				TrustedProxies:       []string{"10.0.0.0/24"},
				StripUpstreamHeaders: true,
				EmitClientCertHeader: true,
				ClientCert: edge.ClientCertConfig{
					Enabled:      true,
					Header:       tc.headerName,
					HeaderFormat: tc.format,
				},
			}, slog.New(slog.DiscardHandler))
			if err != nil {
				t.Fatal(err)
			}

			var gotInternal, gotProxyHeader, gotVal string
			handler := m.Wrap(func(ctx *fasthttp.RequestCtx) {
				gotInternal = string(ctx.Request.Header.Peek(clientcert.Header))
				gotProxyHeader = string(ctx.Request.Header.Peek(tc.headerName))
				gotVal, _ = clientcert.From(ctx.UserValue(clientcert.Key))
				ctx.SetStatusCode(fasthttp.StatusOK)
			})

			var ctx fasthttp.RequestCtx
			ctx.SetRemoteAddr(&net.TCPAddr{IP: net.ParseIP(tc.remoteIP), Port: 44321})
			ctx.Request.SetRequestURI("/v1/chat/completions")
			ctx.Request.Header.SetMethod(fasthttp.MethodPost)
			for _, v := range tc.values {
				ctx.Request.Header.Add(tc.headerName, v)
			}
			handler(&ctx)

			if gotProxyHeader != "" {
				t.Fatalf("proxy cert header %s was not stripped before forwarding: %q", tc.headerName, gotProxyHeader)
			}
			if gotInternal != tc.wantThumb || gotVal != tc.wantThumb {
				t.Fatalf("got internal=%q val=%q, want %q", gotInternal, gotVal, tc.wantThumb)
			}
		})
	}
}
