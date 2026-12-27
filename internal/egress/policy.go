package egress

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"syscall"
	"time"
)

var (
	errInvalidHost = errors.New("egress: invalid allowed host")
	errInvalidCIDR = errors.New("egress: invalid CIDR")
)

// metadataPrefixes are cloud metadata endpoints outside link-local, so the
// link-local rule alone does not cover them.
var metadataPrefixes = []netip.Prefix{
	netip.MustParsePrefix("100.100.100.200/32"), // Alibaba Cloud, inside CGNAT
	netip.MustParsePrefix("168.63.129.16/32"),   // Azure WireServer, a public address
	netip.MustParsePrefix("fd00:ec2::254/128"),  // AWS IMDS over IPv6
	netip.MustParsePrefix("fd00:ec2::23/128"),   // AWS EKS Pod Identity over IPv6
	netip.MustParsePrefix("fd20:ce::254/128"),   // GCP metadata over IPv6
}

// hardBlockedPrefixes are special-purpose ranges that AllowPrivate does not
// unlock. AllowCIDRs can still name one when an operator accepts that
// destination. IPv6 outside 2000::/3 is refused by rule in hardBlocked.
var hardBlockedPrefixes = append([]netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("192.88.99.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("2001::/23"),
	netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("3fff::/20"),
}, metadataPrefixes...)

// neverTenantPrefixes are ranges an allowlist for caller-supplied
// destinations must not overlap. The unspecified addresses are single-address
// prefixes so an all-addresses entry such as 0.0.0.0/0 overlaps them.
var neverTenantPrefixes = append([]netip.Prefix{
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("fe80::/10"),
	netip.MustParsePrefix("0.0.0.0/32"),
	netip.MustParsePrefix("::/128"),
}, metadataPrefixes...)

var (
	cgnatPrefix          = netip.MustParsePrefix("100.64.0.0/10")
	ipv6GlobalUnicast    = netip.MustParsePrefix("2000::/3")
	ipv4TranslatedPrefix = netip.MustParsePrefix("::ffff:0:0:0/96")
)

// Policy is a compiled SSRF policy plus the resolver and dial limits used to
// enforce it. Every host is checked against AllowedHosts, and every resolved
// address, including an IPv4 address embedded in 6to4 or NAT64, must pass the
// address checks before a dial.
type Policy struct {
	allowPrivate   bool
	requirePrivate bool
	allowLoopback  bool
	hosts          []hostMatcher
	allow          []netip.Prefix
	deny           []netip.Prefix
	resolver       Resolver
	dialer         *net.Dialer
	lookupLimit    time.Duration
}

type hostMatcher struct {
	wildcard bool
	value    string
}

// NewPolicy compiles the SSRF, resolver and dial fields of opts. DialTimeout
// also bounds each DNS lookup.
func NewPolicy(opts Options) (*Policy, error) {
	dial, err := positiveDuration(opts.DialTimeout, defaultDialTimeout)
	if err != nil {
		return nil, err
	}
	keepAlive, err := positiveDuration(opts.KeepAlive, defaultKeepAlive)
	if err != nil {
		return nil, err
	}
	p := &Policy{
		allowPrivate:   opts.AllowPrivate,
		requirePrivate: opts.RequirePrivate,
		allowLoopback:  opts.AllowLoopback,
		resolver:       opts.Resolver,
		lookupLimit:    dial,
	}
	for _, raw := range opts.AllowedHosts {
		m, err := parseHostMatcher(raw)
		if err != nil {
			return nil, err
		}
		p.hosts = append(p.hosts, m)
	}
	if p.allow, err = parseCIDRs(opts.AllowCIDRs); err != nil {
		return nil, err
	}
	if p.deny, err = parseCIDRs(opts.DenyCIDRs); err != nil {
		return nil, err
	}
	if p.resolver == nil {
		p.resolver = net.DefaultResolver
	}
	p.dialer = &net.Dialer{
		Timeout:   dial,
		KeepAlive: keepAlive,
		Control: func(_, address string, _ syscall.RawConn) error {
			return p.checkDialAddress(address)
		},
	}
	return p, nil
}

func parseHostMatcher(raw string) (hostMatcher, error) {
	s := normalizeHost(raw)
	if s == "" || strings.ContainsAny(s, ":/\\ \t\r\n") || strings.Count(s, "*") > 1 {
		return hostMatcher{}, fmt.Errorf("%w %q (host only, no scheme, port, or path)", errInvalidHost, raw)
	}
	if strings.HasPrefix(s, "*.") {
		rest := s[2:]
		if rest == "" || strings.Contains(rest, "*") || strings.HasPrefix(rest, ".") {
			return hostMatcher{}, fmt.Errorf("%w %q", errInvalidHost, raw)
		}
		return hostMatcher{wildcard: true, value: "." + rest}, nil
	}
	if strings.Contains(s, "*") {
		return hostMatcher{}, fmt.Errorf("%w %q (only *.domain is supported)", errInvalidHost, raw)
	}
	return hostMatcher{value: s}, nil
}

func (m hostMatcher) matches(host string) bool {
	if m.wildcard {
		return len(host) > len(m.value) && strings.HasSuffix(host, m.value)
	}
	return host == m.value
}

func parseCIDRs(raw []string) ([]netip.Prefix, error) {
	out := make([]netip.Prefix, 0, len(raw))
	for _, entry := range raw {
		p, err := netip.ParsePrefix(strings.TrimSpace(entry))
		if err != nil {
			return nil, fmt.Errorf("%w %q", errInvalidCIDR, entry)
		}
		if p.Addr().Is4In6() && p.Bits() >= 96 {
			p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
		}
		out = append(out, p.Masked())
	}
	return out, nil
}

// CheckTenantCIDRs refuses an allowlist for caller-supplied destinations
// when an entry overlaps link-local or unspecified addresses or contains a
// cloud metadata address, because AllowCIDRs wins over every hard block.
func CheckTenantCIDRs(cidrs []string) error {
	prefixes, err := parseCIDRs(cidrs)
	if err != nil {
		return err
	}
	for _, p := range prefixes {
		for _, never := range neverTenantPrefixes {
			if p.Overlaps(never) {
				return fmt.Errorf("%w %s: overlaps %s, which tenant targets can never reach", errInvalidCIDR, p, never)
			}
		}
	}
	return nil
}

func normalizeHost(host string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
}

// authorizeHost returns the normalized host, so a trailing-dot IP literal
// such as "127.0.0.1." is parsed as an address rather than looked up in DNS.
func (p *Policy) authorizeHost(host string) (string, error) {
	norm := normalizeHost(host)
	if norm == "" || strings.ContainsAny(host, " \t\r\n") {
		return "", fmt.Errorf("%w: invalid host", ErrBlocked)
	}
	if len(p.hosts) == 0 {
		return norm, nil
	}
	for _, m := range p.hosts {
		if m.matches(norm) {
			return norm, nil
		}
	}
	return "", fmt.Errorf("%w: host %q is not allowed", ErrBlocked, norm)
}

// CheckAddr reports whether addr may be dialed. An address is refused when it
// or the IPv4 address it embeds is in DenyCIDRs, or is special-use and not in
// AllowCIDRs. AllowPrivate unlocks loopback, RFC 1918, ULA and CGNAT only.
func (p *Policy) CheckAddr(addr netip.Addr) error {
	if p == nil {
		return errNoPolicy
	}
	if !addr.IsValid() {
		return fmt.Errorf("%w: invalid address", ErrBlocked)
	}
	if addr.Zone() != "" {
		return fmt.Errorf("%w: scoped address", ErrBlocked)
	}
	addr = addr.Unmap()
	if embedded, ok := embeddedIPv4(addr); ok {
		if err := p.checkOne(embedded); err != nil {
			return err
		}
	}
	return p.checkOne(addr)
}

func (p *Policy) checkOne(addr netip.Addr) error {
	for _, c := range p.deny {
		if c.Contains(addr) {
			return fmt.Errorf("%w: %s", ErrBlocked, addr)
		}
	}
	if p.requirePrivate {
		if hardBlocked(addr) {
			return fmt.Errorf("%w: %s", ErrBlocked, addr)
		}
		if addr.IsPrivate() || (p.allowLoopback && addr.IsLoopback()) {
			return nil
		}
		return fmt.Errorf("%w: %s", ErrBlocked, addr)
	}
	for _, c := range p.allow {
		if c.Contains(addr) {
			return nil
		}
	}
	if hardBlocked(addr) {
		return fmt.Errorf("%w: %s", ErrBlocked, addr)
	}
	if p.allowLoopback && addr.IsLoopback() {
		return nil
	}
	if !p.allowPrivate && softBlocked(addr) {
		return fmt.Errorf("%w: %s", ErrBlocked, addr)
	}
	return nil
}

func hardBlocked(addr netip.Addr) bool {
	if addr.IsUnspecified() || addr.IsMulticast() || addr.IsLinkLocalUnicast() {
		return true
	}
	for _, p := range hardBlockedPrefixes {
		if p.Contains(addr) {
			return true
		}
	}
	// Outside global unicast, only loopback and ULA (the soft tier) and forms
	// whose embedded IPv4 was already checked may pass.
	if addr.Is6() && !ipv6GlobalUnicast.Contains(addr) && !softBlocked(addr) {
		_, embeds := embeddedIPv4(addr)
		return !embeds
	}
	return false
}

func softBlocked(addr netip.Addr) bool {
	return addr.IsLoopback() || addr.IsPrivate() || cgnatPrefix.Contains(addr)
}

// embeddedIPv4 unwraps 6to4, NAT64 and IPv4-translated (::ffff:0:a.b.c.d,
// RFC 2765) so an internal IPv4 target cannot hide inside an IPv6 address.
// IPv4-mapped IPv6 is handled by Addr.Unmap.
func embeddedIPv4(addr netip.Addr) (netip.Addr, bool) {
	if !addr.Is6() {
		return netip.Addr{}, false
	}
	b := addr.As16()
	switch {
	case ipv4TranslatedPrefix.Contains(addr):
		return netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]}), true
	case b[0] == 0x20 && b[1] == 0x02:
		return netip.AddrFrom4([4]byte{b[2], b[3], b[4], b[5]}), true
	case b[0] == 0x00 && b[1] == 0x64 && b[2] == 0xff && b[3] == 0x9b:
		if b[4] == 0x00 && b[5] == 0x00 {
			return netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]}), true
		}
		if b[4] == 0x00 && b[5] == 0x01 {
			return netip.AddrFrom4([4]byte{b[6], b[7], b[9], b[10]}), true
		}
	}
	return netip.Addr{}, false
}
