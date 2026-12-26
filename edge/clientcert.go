package edge

import (
	"errors"
	"fmt"
	"strings"

	"github.com/valyala/fasthttp"
	"golang.org/x/net/http/httpguts"

	"github.com/ahmedabdou14/o2router/internal/clientcert"
	"github.com/ahmedabdou14/o2router/internal/clientip"
)

// ClientCertHeaderFormat selects how edge parses a trusted-proxy forwarded
// client certificate header.
type ClientCertHeaderFormat string

const (
	// ClientCertHeaderThumbprint parses a SHA-256 certificate thumbprint in
	// canonical RFC 8705 base64url-no-pad or 64-character/colon-separated hex form.
	ClientCertHeaderThumbprint ClientCertHeaderFormat = "thumbprint"
	// ClientCertHeaderPEM parses a single raw or percent-escaped X.509 leaf PEM certificate.
	ClientCertHeaderPEM ClientCertHeaderFormat = "pem"
	// ClientCertHeaderXFCC parses an Envoy X-Forwarded-Client-Cert header using
	// TrustedProxyHops from the right.
	ClientCertHeaderXFCC ClientCertHeaderFormat = "xfcc"
)

// ClientCertConfig configures opt-in peer TLS client certificate thumbprint
// extraction (RFC 8705 Section 3) at the edge. Disabled by default so stock
// drop-in mode is untouched.
type ClientCertConfig struct {
	// Enabled turns on peer certificate thumbprint extraction and propagation
	// to in-process pre-auth consumers via clientcert.Key and clientcert.Header.
	Enabled bool `json:"enabled,omitempty" yaml:"enabled,omitempty"`
	// RequireVerifiedChain requires direct TLS connections to carry at least one
	// verified certificate chain (tls.ConnectionState.VerifiedChains) in addition
	// to PeerCertificates[0]. Leave false to allow RFC 8705 Section 2.2
	// self-signed client certificates verified via TLS CertificateVerify.
	RequireVerifiedChain bool `json:"require_verified_chain,omitempty" yaml:"require_verified_chain,omitempty"`
	// Header names an optional forwarded client-certificate header accepted ONLY
	// when the TCP peer matches TrustedProxies. Untrusted peers never populate
	// the thumbprint from this header, and edge strips it from all inbound
	// requests before forwarding.
	Header string `json:"header,omitempty" yaml:"header,omitempty"`
	// HeaderFormat selects how Header is decoded: "thumbprint" (default), "pem",
	// or "xfcc". Requires Header.
	HeaderFormat ClientCertHeaderFormat `json:"header_format,omitempty" yaml:"header_format,omitempty"`
	// HeaderHops selects which XFCC element from the right to inspect when
	// HeaderFormat is "xfcc". When zero, TrustedProxyHops (default 1) is used.
	// Set explicitly when an outer proxy appends X-Forwarded-For without
	// appending X-Forwarded-Client-Cert.
	HeaderHops int `json:"header_hops,omitempty" yaml:"header_hops,omitempty"`
}

func validateClientCertConfig(cfg *Config) error {
	cc := &cfg.ClientCert
	cc.Header = strings.TrimSpace(cc.Header)
	cc.HeaderFormat = ClientCertHeaderFormat(strings.TrimSpace(string(cc.HeaderFormat)))

	if !cc.Enabled {
		if cc.RequireVerifiedChain || cc.Header != "" || cc.HeaderFormat != "" || cc.HeaderHops != 0 {
			return errors.New("edge: client_cert fields require client_cert.enabled: true")
		}
		return nil
	}
	if cc.HeaderHops < 0 {
		return errors.New("edge: client_cert.header_hops must be non-negative")
	}
	if cc.Header == "" {
		if cc.HeaderFormat != "" || cc.HeaderHops != 0 {
			return errors.New("edge: client_cert.header_format and header_hops require client_cert.header")
		}
		return nil
	}
	return validateClientCertHeader(cfg)
}

func validateClientCertHeader(cfg *Config) error {
	cc := &cfg.ClientCert
	if len(cfg.TrustedProxies) == 0 {
		return errors.New("edge: client_cert.header requires trusted_proxies")
	}
	if !httpguts.ValidHeaderFieldName(cc.Header) {
		return fmt.Errorf("edge: invalid client_cert.header %q", cc.Header)
	}
	if isReservedClientCertHeader(cc.Header) {
		return fmt.Errorf("edge: client_cert.header %q is reserved", cc.Header)
	}
	if cc.HeaderFormat == "" {
		cc.HeaderFormat = ClientCertHeaderThumbprint
	}
	switch cc.HeaderFormat {
	case ClientCertHeaderThumbprint, ClientCertHeaderPEM:
		if cc.HeaderHops != 0 {
			return errors.New("edge: client_cert.header_hops requires client_cert.header_format: xfcc")
		}
		return nil
	case ClientCertHeaderXFCC:
		return nil
	default:
		return fmt.Errorf("edge: unknown client_cert.header_format %q (want %q, %q, or %q)",
			cc.HeaderFormat, ClientCertHeaderThumbprint, ClientCertHeaderPEM, ClientCertHeaderXFCC)
	}
}

func isReservedClientCertHeader(name string) bool {
	switch strings.ToLower(name) {
	case "authorization",
		"proxy-authorization",
		"cookie",
		"host",
		"content-length",
		"transfer-encoding",
		"x-forwarded-for",
		"x-real-ip",
		"x-request-id",
		"x-bf-vk",
		strings.ToLower(clientip.Header),
		strings.ToLower(clientcert.Header):
		return true
	default:
		return false
	}
}

// ClientCertThumbprint resolves the verified RFC 8705 x5t#S256 peer client
// certificate thumbprint for ctx. Returns false when ClientCert is disabled or
// no valid peer certificate is available.
//
// When the TCP peer is in TrustedProxies, only ClientCert.Header is consulted
// (returning false when no header is configured or the header is missing or
// malformed). The proxy's own TLS connection certificate is never treated as
// the caller's certificate. Untrusted peers never supply a thumbprint via
// headers.
func (m *Middleware) ClientCertThumbprint(ctx *fasthttp.RequestCtx) (string, bool) {
	if !m.cfg.ClientCert.Enabled || ctx == nil {
		return "", false
	}
	peer := peerAddr(ctx.RemoteAddr())
	if peer.IsValid() && m.trustsPeer(peer) {
		if m.clientCertHeader == "" {
			return "", false
		}
		return m.proxyClientCertThumbprint(ctx)
	}
	return m.tlsClientCertThumbprint(ctx)
}

func (m *Middleware) proxyClientCertThumbprint(ctx *fasthttp.RequestCtx) (string, bool) {
	lines := ctx.Request.Header.PeekAll(m.clientCertHeader)
	if len(lines) == 0 {
		return "", false
	}
	switch m.clientCertFormat {
	case ClientCertHeaderThumbprint:
		if len(lines) != 1 {
			return "", false
		}
		return clientcert.ParseThumbprintHeader(string(lines[0]))
	case ClientCertHeaderPEM:
		if len(lines) != 1 {
			return "", false
		}
		return clientcert.ParsePEMLeafThumbprint(string(lines[0]))
	case ClientCertHeaderXFCC:
		hops := m.hops
		if m.clientCertHops > 0 {
			hops = m.clientCertHops
		}
		return clientcert.ParseXFCC(lines, hops)
	default:
		return "", false
	}
}

func (m *Middleware) tlsClientCertThumbprint(ctx *fasthttp.RequestCtx) (string, bool) {
	state := ctx.TLSConnectionState()
	if state == nil || !state.HandshakeComplete || len(state.PeerCertificates) == 0 {
		return "", false
	}
	if m.cfg.ClientCert.RequireVerifiedChain && len(state.VerifiedChains) == 0 {
		return "", false
	}
	thumb := clientcert.Thumbprint(state.PeerCertificates[0])
	return thumb, thumb != ""
}

func (m *Middleware) forwardClientCert(ctx *fasthttp.RequestCtx, thumbprint string, ok bool) {
	if m.cfg.ClientCert.Enabled && m.cfg.EmitClientCertHeader && ok {
		ctx.Request.Header.Set(clientcert.Header, thumbprint)
	}
}
