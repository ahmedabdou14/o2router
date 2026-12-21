// Package clientip names where edge hands the resolved client address to later
// code. It imports only the standard library so edge links no Bifrost packages.
package clientip

import "net/netip"

// Header carries the resolved client address to an in-process consumer. edge always
// strips it from inbound requests and stamps it only when a consumer that blanks it in
// its pre-auth hook is enabled, because Bifrost passthrough routes forward unknown
// headers to providers.
const Header = "X-O2Router-Client-IP"

type key struct{}

// Key is the fasthttp user value key under which edge stores the resolved client
// netip.Addr. Bifrost copies user values into the BifrostContext.
var Key any = key{}

// From returns the address in a value stored under Key.
func From(v any) (netip.Addr, bool) {
	addr, ok := v.(netip.Addr)
	return addr, ok && addr.IsValid()
}
