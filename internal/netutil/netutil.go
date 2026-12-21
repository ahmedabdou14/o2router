// Package netutil holds small host and CIDR helpers shared by the edge, the
// dashboard, egress and plugins. It depends on the standard library only.
package netutil

import (
	"fmt"
	"net/netip"
	"strings"
)

// IsLoopbackHost reports whether host is "localhost" or a loopback IP literal,
// IPv4-mapped forms included.
func IsLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip, err := netip.ParseAddr(host)
	return err == nil && ip.Unmap().IsLoopback()
}

// ParseClientCIDRs parses ranges that are matched against client addresses.
// Those addresses arrive unmapped (ADR-0007), so an IPv4-mapped range could
// never match and is refused, as are host bits and, with forbidCatchAll, a
// zero-length prefix.
func ParseClientCIDRs(raw []string, forbidCatchAll bool) ([]netip.Prefix, error) {
	out := make([]netip.Prefix, 0, len(raw))
	for _, s := range raw {
		p, err := netip.ParsePrefix(strings.TrimSpace(s))
		switch {
		case err != nil:
			return nil, fmt.Errorf("invalid CIDR %q: %w", s, err)
		case p != p.Masked():
			return nil, fmt.Errorf("CIDR %q has host bits set (want %q)", s, p.Masked())
		case p.Addr().Is4In6():
			return nil, fmt.Errorf("CIDR %q is IPv4-mapped IPv6; write the IPv4 range", s)
		case forbidCatchAll && p.Bits() == 0:
			return nil, fmt.Errorf("catch-all prefix %q is not allowed", s)
		}
		out = append(out, p)
	}
	return out, nil
}
