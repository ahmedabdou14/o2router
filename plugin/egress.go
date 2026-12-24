package plugin

import (
	"net/http"

	"github.com/ahmedabdou14/o2router/internal/egress"
)

// EgressOptions is the outbound HTTP policy: address and host lists, proxy,
// trusted roots and timeouts. The zero value dials directly, ignores ambient
// proxies and refuses private, loopback, link-local and metadata addresses.
type EgressOptions = egress.Options

var (
	// ErrEgressBlocked matches a request refused because its host or a resolved
	// address fails the policy.
	ErrEgressBlocked = egress.ErrBlocked
	// ErrRedirectRefused matches a request answered with a redirect.
	ErrRedirectRefused = egress.ErrRedirectRefused
)

// NewHTTPClient builds a client that follows d.Egress and refuses redirects.
// Deps is passed by value, so a factory can first set Egress.Timeout, or
// Egress.AllowPrivate for an endpoint the operator configured, on its own copy.
// Never allow private addresses for a URL a caller supplies.
func (d Deps) NewHTTPClient() (*http.Client, error) {
	return egress.NewClient(d.Egress)
}
