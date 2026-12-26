package plugin

import (
	"net/http"

	"github.com/ahmedabdou14/o2router/internal/egress"
)

// EgressOptions is the outbound HTTP policy. The zero value dials directly,
// ignores ambient proxies and refuses private, loopback, link-local and metadata
// addresses. These fields change it:
//
//   - Timeout bounds a whole request.
//   - AllowPrivate permits loopback and private addresses, but not link-local or
//     metadata addresses.
//   - RequirePrivate restricts dials strictly to RFC 1918 IPv4 and RFC 4193 ULA
//     (plus loopback when AllowLoopback is true), refusing public, CGNAT,
//     link-local, metadata, and proxy destinations.
//   - AllowLoopback permits 127.0.0.0/8 and ::1.
//   - AllowedHosts, when set, is the only list of hosts a client may call. An
//     entry is a host name or "*.example.com".
//   - AllowCIDRs permits addresses that are otherwise refused, and DenyCIDRs
//     refuses addresses whatever else allows them.
//   - RootCAs is the trust pool. CAFile is read only when RootCAs is nil.
//   - ProxyURL sends requests through a proxy, except to hosts in ProxyBypass.
//   - Resolver replaces DNS. *net.Resolver implements it.
//
// MaxRedirects must stay 0. The remaining fields tune connection timeouts,
// header size and the minimum TLS version.
type EgressOptions = egress.Options

var (
	// ErrEgressBlocked matches a request refused because its host or a resolved
	// address fails the policy.
	ErrEgressBlocked = egress.ErrBlocked
	// ErrRedirectRefused matches a request answered with a redirect.
	ErrRedirectRefused = egress.ErrRedirectRefused
)

// NewHTTPClient builds a client that follows d.Egress and refuses redirects. A
// factory receives its own Deps, so it can first set Egress.Timeout, or
// Egress.AllowPrivate for an endpoint the operator configured. Do not modify the
// shared Egress.RootCAs pool.
//
// The process policy can permit private ranges, or a proxy that resolves names
// itself. For a URL that a caller supplies, first clear Egress.AllowPrivate,
// Egress.AllowCIDRs and Egress.ProxyURL.
func (d Deps) NewHTTPClient() (*http.Client, error) {
	return egress.NewClient(d.Egress)
}
