package egress

import (
	"context"
	"fmt"
	"net"
	"net/netip"
)

// Resolver looks up hostnames. *net.Resolver implements it.
// A nil Resolver uses net.DefaultResolver.
type Resolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

// errNoPolicy refuses dials through a Policy that NewPolicy did not build.
var errNoPolicy = fmt.Errorf("%w: policy not initialized", ErrBlocked)

// Resolve checks host against AllowedHosts, resolves it (an IP literal
// resolves to itself), and returns its unmapped addresses only when every one
// passes CheckAddr, so a mixed public and private answer is refused whole.
func (p *Policy) Resolve(ctx context.Context, host string) ([]netip.Addr, error) {
	if p == nil || p.resolver == nil || p.dialer == nil {
		return nil, errNoPolicy
	}
	if ctx == nil {
		ctx = context.Background()
	}
	norm, err := p.authorizeHost(host)
	if err != nil {
		return nil, err
	}
	ips, err := p.lookup(ctx, norm)
	if err != nil {
		return nil, err
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("%w: no addresses", ErrBlocked)
	}
	out := make([]netip.Addr, 0, len(ips))
	for _, ip := range ips {
		if err := p.CheckAddr(ip); err != nil {
			return nil, err
		}
		out = append(out, ip.Unmap())
	}
	return out, nil
}

// DialContext resolves and checks address, then dials the checked IPs
// directly so DNS cannot rebind between the check and the connection. A
// socket-level check repeats CheckAddr on the address actually dialed.
func (p *Policy) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	if p == nil || p.resolver == nil || p.dialer == nil {
		return nil, errNoPolicy
	}
	if ctx == nil {
		ctx = context.Background()
	}
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, fmt.Errorf("%w: dial address: %w", ErrBlocked, err)
	}
	ips, err := p.Resolve(ctx, host)
	if err != nil {
		return nil, err
	}
	var last error
	for _, ip := range ips {
		if !familyOK(network, ip) {
			continue
		}
		conn, dialErr := p.dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
		if dialErr == nil {
			return conn, nil
		}
		last = dialErr
	}
	if last == nil {
		last = fmt.Errorf("%w: no usable address", ErrBlocked)
	}
	return nil, last
}

func (p *Policy) checkDialAddress(address string) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return err
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return fmt.Errorf("%w: dial address", ErrBlocked)
	}
	return p.CheckAddr(ip)
}

func (p *Policy) lookup(ctx context.Context, host string) ([]netip.Addr, error) {
	if ip, err := netip.ParseAddr(host); err == nil {
		return []netip.Addr{ip}, nil
	}
	ctx, cancel := context.WithTimeout(ctx, p.lookupLimit)
	defer cancel()
	ips, err := p.resolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return nil, fmt.Errorf("%w: dns lookup failed", ErrBlocked)
	}
	return ips, nil
}

func familyOK(network string, ip netip.Addr) bool {
	switch network {
	case "tcp4", "udp4", "ip4":
		return ip.Is4()
	case "tcp6", "udp6", "ip6":
		return ip.Is6()
	default:
		return true
	}
}
