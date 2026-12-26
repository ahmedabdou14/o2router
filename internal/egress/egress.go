// Package egress is the outbound HTTP client for O2 Router.
//
// Clients ignore ambient proxy variables, require TLS 1.2 or newer, and dial
// only after resolved addresses pass an SSRF check. Redirects are refused
// inside a RoundTripper so a Location header cannot leak through *url.Error.
// Operator-configured internal endpoints (an IdP, Presidio, a collector) set
// AllowPrivate. Link-local and cloud-metadata addresses stay blocked unless
// AllowCIDRs names them.
package egress

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"math"
	"net/http"
	"slices"
	"strings"
	"time"
)

const (
	defaultTimeout               = 30 * time.Second
	defaultDialTimeout           = 30 * time.Second
	defaultKeepAlive             = 30 * time.Second
	defaultTLSHandshakeTimeout   = 10 * time.Second
	defaultResponseHeaderTimeout = 10 * time.Second
	defaultExpectContinueTimeout = time.Second
	defaultIdleConnTimeout       = 90 * time.Second
	defaultReadIdleTimeout       = 30 * time.Second
	defaultPingTimeout           = 15 * time.Second
	defaultMaxIdleConns          = 100

	maxResponseHeaderBytes = 64 << 10
)

// Sentinel errors returned by clients and helpers.
var (
	// ErrRedirectRefused is returned when a response asks the client to follow
	// a Location it will not follow. The error text contains only a redacted
	// scheme and host.
	ErrRedirectRefused = errors.New("egress: refused a redirect")

	// ErrBlocked is returned when a host or resolved address fails the SSRF policy.
	ErrBlocked = errors.New("egress: address blocked")

	// ErrLookupFailed is returned when DNS resolution fails or returns no
	// addresses. Callers can retry it as a transient lookup error instead of
	// treating it as a permanent SSRF policy block.
	ErrLookupFailed = errors.New("egress: dns lookup failed")

	// ErrResponseTooLarge is returned when a body is larger than the read limit.
	ErrResponseTooLarge = errors.New("egress: response exceeds size limit")
)

// Options configures an outbound client. The zero value is a direct client
// with strict SSRF checks, no ambient proxy, and no redirects.
type Options struct {
	Timeout                time.Duration
	DialTimeout            time.Duration
	KeepAlive              time.Duration
	TLSHandshakeTimeout    time.Duration
	ResponseHeaderTimeout  time.Duration
	ExpectContinueTimeout  time.Duration
	IdleConnTimeout        time.Duration
	ReadIdleTimeout        time.Duration
	MaxResponseHeaderBytes int64

	// AllowPrivate permits loopback, RFC1918, ULA, and CGNAT addresses.
	// Link-local, metadata, multicast, and unspecified addresses stay blocked.
	AllowPrivate bool
	// RequirePrivate restricts dials strictly to RFC1918 IPv4 and RFC4193 IPv6 ULA
	// addresses (plus loopback when AllowLoopback is true). Public, CGNAT,
	// link-local, metadata, multicast, and unspecified addresses are blocked, and
	// ProxyURL is refused.
	RequirePrivate bool
	// AllowLoopback permits 127.0.0.0/8 and ::1 (including under RequirePrivate).
	AllowLoopback bool
	AllowedHosts  []string
	// AllowCIDRs unlocks addresses that would otherwise be blocked.
	AllowCIDRs []string
	// DenyCIDRs blocks addresses even when AllowCIDRs or AllowPrivate allow them.
	DenyCIDRs []string

	// MaxRedirects must be 0. Redirects are never followed. A positive value
	// is rejected so callers cannot think a Location was requested.
	MaxRedirects int

	// MinTLSVersion defaults to TLS 1.2 and cannot be lower.
	MinTLSVersion uint16
	// RootCAs, when set, is the trust pool for this client.
	// CAFile is loaded when RootCAs is nil.
	RootCAs *x509.CertPool
	CAFile  string

	// ProxyURL is an explicit proxy. Empty ignores HTTP_PROXY and HTTPS_PROXY.
	ProxyURL    string
	ProxyBypass []string

	// Resolver overrides DNS. Nil uses net.DefaultResolver.
	Resolver Resolver
}

// Clone returns a copy whose lists can be changed independently. RootCAs is
// still shared.
func (o Options) Clone() Options {
	o.AllowedHosts = slices.Clone(o.AllowedHosts)
	o.AllowCIDRs = slices.Clone(o.AllowCIDRs)
	o.DenyCIDRs = slices.Clone(o.DenyCIDRs)
	o.ProxyBypass = slices.Clone(o.ProxyBypass)
	return o
}

// Config is the o2router.yaml egress section.
type Config struct {
	CAFile      string   `json:"ca_file,omitempty" yaml:"ca_file,omitempty"`
	ProxyURL    string   `json:"proxy_url,omitempty" yaml:"proxy_url,omitempty"`
	ProxyBypass []string `json:"proxy_bypass,omitempty" yaml:"proxy_bypass,omitempty"`
}

// ApplyOperator returns a copy that allows private and loopback destinations
// and uses timeout as the whole-request limit. Link-local and metadata
// addresses stay blocked, and redirects stay refused.
func ApplyOperator(base Options, timeout time.Duration) Options {
	base.Timeout = timeout
	base.AllowPrivate = true
	base.MaxRedirects = 0
	return base
}

// Resolve loads cfg and tlsCAFile into Options. tlsCAFile is used when
// cfg.CAFile is empty. An empty file path trusts the system roots only.
func Resolve(cfg Config, tlsCAFile string) (Options, error) {
	opts := Options{
		CAFile:      strings.TrimSpace(cfg.CAFile),
		ProxyURL:    strings.TrimSpace(cfg.ProxyURL),
		ProxyBypass: append([]string(nil), cfg.ProxyBypass...),
	}
	if opts.CAFile == "" {
		opts.CAFile = strings.TrimSpace(tlsCAFile)
	}
	if opts.CAFile == "" {
		return opts, nil
	}
	pool, err := LoadCAFile(opts.CAFile)
	if err != nil {
		return Options{}, err
	}
	opts.RootCAs = pool
	return opts, nil
}

// NewClient builds a client that refuses redirects and dials through the SSRF policy.
// Transport is a guarding RoundTripper, not a bare *http.Transport.
func NewClient(opts Options) (*http.Client, error) {
	if opts.MaxRedirects != 0 {
		return nil, errors.New("egress: redirects are not followed")
	}
	if opts.RequirePrivate && strings.TrimSpace(opts.ProxyURL) != "" {
		return nil, errors.New("egress: proxy_url is not allowed when require_private is enabled")
	}
	tr, err := NewTransport(opts)
	if err != nil {
		return nil, err
	}
	timeout, err := positiveDuration(opts.Timeout, defaultTimeout)
	if err != nil {
		return nil, err
	}
	return &http.Client{
		Transport: &redirectTripper{base: tr},
		// If a 3xx ever reaches the client, do not follow it and do not copy
		// the raw Location into a *url.Error.
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
		Timeout: timeout,
	}, nil
}

// NewTransport builds the dialing transport. It does not follow redirects.
// Redirect refusal lives on the client from NewClient.
func NewTransport(opts Options) (*http.Transport, error) {
	if opts.MaxRedirects != 0 {
		return nil, errors.New("egress: redirects are not followed")
	}
	if opts.RequirePrivate && strings.TrimSpace(opts.ProxyURL) != "" {
		return nil, errors.New("egress: proxy_url is not allowed when require_private is enabled")
	}
	roots, err := rootsFrom(opts)
	if err != nil {
		return nil, err
	}
	pol, err := NewPolicy(opts)
	if err != nil {
		return nil, err
	}
	proxyURL, err := parseProxy(opts.ProxyURL)
	if err != nil {
		return nil, err
	}
	limits, err := resolveTimeouts(opts)
	if err != nil {
		return nil, err
	}
	minVersion, err := tlsMinimum(opts.MinTLSVersion)
	if err != nil {
		return nil, err
	}
	return &http.Transport{
		Proxy:                  proxyFunc(proxyURL, slices.Clone(opts.ProxyBypass), pol),
		DialContext:            pol.DialContext,
		ForceAttemptHTTP2:      true,
		MaxIdleConns:           defaultMaxIdleConns,
		IdleConnTimeout:        limits.idle,
		TLSHandshakeTimeout:    limits.tls,
		ResponseHeaderTimeout:  limits.header,
		ExpectContinueTimeout:  limits.expect,
		MaxResponseHeaderBytes: headerCap(opts.MaxResponseHeaderBytes),
		TLSClientConfig: &tls.Config{
			MinVersion: minVersion,
			RootCAs:    roots,
		},
		HTTP2: &http.HTTP2Config{
			SendPingTimeout: limits.readIdle,
			PingTimeout:     defaultPingTimeout,
		},
	}, nil
}

func rootsFrom(opts Options) (*x509.CertPool, error) {
	if opts.RootCAs != nil {
		return opts.RootCAs, nil
	}
	if opts.CAFile == "" {
		return nil, nil
	}
	return LoadCAFile(opts.CAFile)
}

func tlsMinimum(version uint16) (uint16, error) {
	if version == 0 {
		return tls.VersionTLS12, nil
	}
	if version < tls.VersionTLS12 {
		return 0, errors.New("egress: TLS minimum is 1.2")
	}
	return version, nil
}

func headerCap(n int64) int64 {
	if n <= 0 || n > maxResponseHeaderBytes {
		return maxResponseHeaderBytes
	}
	return n
}

type timeoutSet struct {
	tls      time.Duration
	header   time.Duration
	expect   time.Duration
	idle     time.Duration
	readIdle time.Duration
}

func resolveTimeouts(opts Options) (timeoutSet, error) {
	var out timeoutSet
	var err error
	pairs := []struct {
		dst *time.Duration
		val time.Duration
		def time.Duration
	}{
		{&out.tls, opts.TLSHandshakeTimeout, defaultTLSHandshakeTimeout},
		{&out.header, opts.ResponseHeaderTimeout, defaultResponseHeaderTimeout},
		{&out.expect, opts.ExpectContinueTimeout, defaultExpectContinueTimeout},
		{&out.idle, opts.IdleConnTimeout, defaultIdleConnTimeout},
		{&out.readIdle, opts.ReadIdleTimeout, defaultReadIdleTimeout},
	}
	for _, p := range pairs {
		*p.dst, err = positiveDuration(p.val, p.def)
		if err != nil {
			return timeoutSet{}, err
		}
	}
	return out, nil
}

// ReadAllLimit reads r until EOF or until it exceeds limit.
// A body longer than limit returns ErrResponseTooLarge and no bytes.
func ReadAllLimit(r io.Reader, limit int64) ([]byte, error) {
	if r == nil {
		return nil, errors.New("egress: nil reader")
	}
	if limit < 0 {
		return nil, errors.New("egress: negative size limit")
	}
	n := limit
	if n < math.MaxInt64 {
		n++
	}
	buf, err := io.ReadAll(io.LimitReader(r, n))
	if err != nil {
		return nil, err
	}
	if int64(len(buf)) > limit {
		return nil, ErrResponseTooLarge
	}
	return buf, nil
}

func positiveDuration(d, fallback time.Duration) (time.Duration, error) {
	if d == 0 {
		return fallback, nil
	}
	if d < 0 {
		return 0, errors.New("egress: timeout must not be negative")
	}
	return d, nil
}
