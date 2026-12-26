package egress

import (
	"context"
	"errors"
	"net/netip"
	"testing"
)

type tier int

const (
	open tier = iota // allowed by default
	soft             // blocked unless AllowPrivate
	hard             // blocked even under AllowPrivate
)

// Rows follow the IANA IPv4 and IPv6 Special-Purpose Address Registries, plus
// cloud metadata endpoints outside link-local. Forms that embed an IPv4
// address are covered by TestPolicyEmbeddedAndOverrides and FuzzEmbeddedIPv4.
func TestPolicyTiersFollowIANARegistries(t *testing.T) {
	t.Parallel()
	cases := []struct {
		addr string
		want tier
	}{
		{"0.0.0.0", hard},         // this host on this network
		{"0.1.2.3", hard},         // this network
		{"10.1.2.3", soft},        // private-use
		{"100.64.0.1", soft},      // shared address space
		{"127.0.0.1", soft},       // loopback
		{"169.254.1.1", hard},     // link local
		{"172.16.5.5", soft},      // private-use
		{"192.0.0.1", hard},       // IETF protocol assignments
		{"192.0.0.9", hard},       // PCP anycast, inside 192.0.0.0/24
		{"192.0.0.170", hard},     // NAT64/DNS64 discovery
		{"192.0.2.1", hard},       // TEST-NET-1
		{"192.31.196.1", open},    // AS112-v4, globally reachable
		{"192.52.193.1", open},    // AMT, globally reachable
		{"192.88.99.1", hard},     // deprecated 6to4 relay anycast
		{"192.168.1.1", soft},     // private-use
		{"192.175.48.1", open},    // AS112 direct delegation, globally reachable
		{"198.18.0.1", hard},      // benchmarking
		{"198.51.100.1", hard},    // TEST-NET-2
		{"203.0.113.1", hard},     // TEST-NET-3
		{"240.0.0.1", hard},       // reserved
		{"255.255.255.255", hard}, // limited broadcast
		{"224.0.0.1", hard},       // multicast
		{"1.1.1.1", open},         // global unicast
		{"::1", soft},             // loopback
		{"::", hard},              // unspecified
		{"::808:808", hard},       // deprecated IPv4-compatible
		{"100::1", hard},          // discard-only
		{"100:0:0:1::1", hard},    // dummy prefix
		{"2001::1", hard},         // Teredo
		{"2001:1::1", hard},       // PCP anycast, inside 2001::/23
		{"2001:2::1", hard},       // benchmarking
		{"2001:3::1", hard},       // AMT, inside 2001::/23
		{"2001:4:112::1", hard},   // AS112-v6, inside 2001::/23
		{"2001:10::1", hard},      // deprecated ORCHID
		{"2001:20::1", hard},      // ORCHIDv2
		{"2001:30::1", hard},      // drone remote ID tags
		{"2001:db8::1", hard},     // documentation
		{"2620:4f:8000::1", open}, // AS112 direct delegation, globally reachable
		{"3fff::1", hard},         // documentation
		{"4000::1", hard},         // unallocated, outside 2000::/3
		{"5f00::1", hard},         // SRv6 SIDs
		{"fc00::1", soft},         // unique local
		{"fd00::1", soft},         // unique local
		{"fe80::1", hard},         // link local
		{"fec0::1", hard},         // deprecated site local
		{"ff02::1", hard},         // multicast
		{"2606:4700:4700::1111", open},
		{"169.254.169.254", hard}, // AWS, GCP, Azure, OCI metadata
		{"100.100.100.200", hard}, // Alibaba Cloud metadata, inside CGNAT
		{"168.63.129.16", hard},   // Azure WireServer, a public address
		{"fd00:ec2::254", hard},   // AWS IMDS over IPv6
		{"fd00:ec2::23", hard},    // AWS EKS Pod Identity over IPv6
		{"fd20:ce::254", hard},    // GCP metadata over IPv6
	}
	strict, err := NewPolicy(Options{})
	if err != nil {
		t.Fatal(err)
	}
	private, err := NewPolicy(Options{AllowPrivate: true})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range cases {
		addr := netip.MustParseAddr(tc.addr)
		if got := strict.CheckAddr(addr) != nil; got != (tc.want != open) {
			t.Errorf("CheckAddr(%s) blocked=%v, want %v", tc.addr, got, tc.want != open)
		}
		if got := private.CheckAddr(addr) != nil; got != (tc.want == hard) {
			t.Errorf("AllowPrivate CheckAddr(%s) blocked=%v, want %v", tc.addr, got, tc.want == hard)
		}
	}
}

func TestPolicyEmbeddedAndOverrides(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name         string
		addr         string
		allowPrivate bool
		allowCIDR    string
		blocked      bool
	}{
		{name: "aws ipv6 imds cidr override", addr: "fd00:ec2::254", allowCIDR: "fd00:ec2::254/128", blocked: false},
		{name: "metadata cidr override", addr: "169.254.169.254", allowCIDR: "169.254.169.254/32", blocked: false},
		{name: "ipv6 outside global unicast cidr override", addr: "5f00::1", allowCIDR: "5f00::/16", blocked: false},
		{name: "mapped private", addr: "::ffff:10.0.0.1", blocked: true},
		{name: "mapped private allowed", addr: "::ffff:10.0.0.1", allowPrivate: true, blocked: false},
		{name: "mapped metadata", addr: "::ffff:169.254.169.254", allowPrivate: true, blocked: true},
		{name: "nat64 metadata", addr: "64:ff9b::a9fe:a9fe", allowPrivate: true, blocked: true},
		{name: "nat64 public", addr: "64:ff9b::101:101", blocked: false},
		{name: "local nat64 public", addr: "64:ff9b:1:101:1:100::", blocked: false},
		{name: "local nat64 alibaba metadata", addr: "64:ff9b:1:6464:64:c800::", allowPrivate: true, blocked: true},
		{name: "6to4 metadata", addr: "2002:a9fe:a9fe::", allowPrivate: true, blocked: true},
		{name: "6to4 loopback", addr: "2002:7f00:1::1", blocked: true},
		{name: "translated metadata", addr: "::ffff:0:169.254.169.254", allowPrivate: true, blocked: true},
		{name: "translated private", addr: "::ffff:0:10.0.0.1", blocked: true},
		{name: "translated private allowed", addr: "::ffff:0:10.0.0.1", allowPrivate: true, blocked: false},
		{name: "translated public", addr: "::ffff:0:1.1.1.1", blocked: false},
		{name: "ipv4 compatible loopback", addr: "::7f00:1", allowPrivate: true, blocked: true},
		{name: "scoped", addr: "fe80::1%eth0", allowPrivate: true, blocked: true},
		{name: "scoped ula", addr: "fd00::1%eth0", allowPrivate: true, blocked: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var cidrs []string
			if tc.allowCIDR != "" {
				cidrs = []string{tc.allowCIDR}
			}
			pol, err := NewPolicy(Options{AllowPrivate: tc.allowPrivate, AllowCIDRs: cidrs})
			if err != nil {
				t.Fatalf("compile policy: %v", err)
			}
			err = pol.CheckAddr(netip.MustParseAddr(tc.addr))
			blocked := err != nil
			if blocked != tc.blocked {
				t.Fatalf("check(%s) blocked=%v, want %v (%v)", tc.addr, blocked, tc.blocked, err)
			}
		})
	}
}

func TestAllowedHostsRestrictsDialNames(t *testing.T) {
	t.Parallel()
	pol, err := NewPolicy(Options{AllowPrivate: true, AllowedHosts: []string{"ok.example", "*.internal"}})
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	if norm, err := pol.authorizeHost("OK.example."); err != nil || norm != "ok.example" {
		t.Fatalf("OK.example.: %q %v", norm, err)
	}
	if _, err := pol.authorizeHost("api.internal"); err != nil {
		t.Fatalf("api.internal: %v", err)
	}
	if _, err := pol.authorizeHost("evil.example"); err == nil {
		t.Fatal("expected evil.example to be refused")
	}
	for _, bad := range []Options{
		{AllowedHosts: []string{"*"}},
		{AllowedHosts: []string{"https://example.com"}},
		{AllowCIDRs: []string{"not-a-cidr"}},
		{DenyCIDRs: []string{"10.0.0.1"}},
	} {
		if _, err := NewPolicy(bad); err == nil {
			t.Errorf("%+v: expected error", bad)
		}
	}
}

func TestDenyCIDRsWinOverAllowances(t *testing.T) {
	t.Parallel()
	pol, err := NewPolicy(Options{
		AllowPrivate: true,
		AllowCIDRs:   []string{"10.0.0.0/8"},
		DenyCIDRs:    []string{"10.1.0.0/16", "93.184.216.0/24"},
	})
	if err != nil {
		t.Fatal(err)
	}
	for addr, blocked := range map[string]bool{
		"10.2.0.1":         false,
		"10.1.0.1":         true,
		"93.184.216.34":    true,
		"2002:a01:1::":     true, // 6to4 wrapping 10.1.0.1
		"::ffff:10.1.0.1":  true,
		"192.168.1.1":      false,
		"64:ff9b::a01:101": true, // NAT64 wrapping 10.1.1.1
	} {
		if got := pol.CheckAddr(netip.MustParseAddr(addr)) != nil; got != blocked {
			t.Errorf("CheckAddr(%s) blocked=%v, want %v", addr, got, blocked)
		}
	}
}

// countingResolver fails the test if a lookup reaches it.
type countingResolver struct{ t *testing.T }

func (r countingResolver) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	r.t.Errorf("DNS lookup for %q", host)
	return nil, errors.New("unexpected lookup")
}

func TestResolveParsesTrailingDotLiteralsWithoutDNS(t *testing.T) {
	t.Parallel()
	pol, err := NewPolicy(Options{Resolver: countingResolver{t}})
	if err != nil {
		t.Fatal(err)
	}
	for _, host := range []string{"127.0.0.1.", "169.254.169.254.", "10.0.0.1."} {
		if _, err := pol.Resolve(t.Context(), host); !errors.Is(err, ErrBlocked) {
			t.Errorf("Resolve(%q) = %v, want ErrBlocked", host, err)
		}
	}
	ips, err := pol.Resolve(t.Context(), "1.1.1.1.")
	if err != nil || len(ips) != 1 || ips[0] != netip.MustParseAddr("1.1.1.1") {
		t.Fatalf("Resolve(1.1.1.1.) = %v %v", ips, err)
	}
}

type stubResolver func(ctx context.Context, network, host string) ([]netip.Addr, error)

func (f stubResolver) LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error) {
	return f(ctx, network, host)
}

func TestResolveReturnsErrLookupFailedNotErrBlocked(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name     string
		resolver Resolver
	}{
		{
			name: "resolver_error",
			resolver: stubResolver(func(context.Context, string, string) ([]netip.Addr, error) {
				return nil, errors.New("no such host")
			}),
		},
		{
			name: "empty_answer",
			resolver: stubResolver(func(context.Context, string, string) ([]netip.Addr, error) {
				return nil, nil
			}),
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			pol, err := NewPolicy(Options{Resolver: tc.resolver})
			if err != nil {
				t.Fatal(err)
			}
			_, err = pol.Resolve(t.Context(), "headless.svc.cluster.local")
			if !errors.Is(err, ErrLookupFailed) {
				t.Fatalf("Resolve error = %v, want ErrLookupFailed", err)
			}
			if errors.Is(err, ErrBlocked) {
				t.Fatalf("Resolve error = %v must not match ErrBlocked", err)
			}
		})
	}
}

func TestUninitializedPolicyFailsClosed(t *testing.T) {
	t.Parallel()
	addr := netip.MustParseAddr("1.1.1.1")
	for name, pol := range map[string]*Policy{"nil": nil, "zero": {}} {
		if _, err := pol.Resolve(t.Context(), "1.1.1.1"); !errors.Is(err, ErrBlocked) {
			t.Errorf("%s Resolve: %v", name, err)
		}
		if _, err := pol.DialContext(t.Context(), "tcp", "1.1.1.1:443"); !errors.Is(err, ErrBlocked) {
			t.Errorf("%s DialContext: %v", name, err)
		}
		if name == "nil" {
			if err := pol.CheckAddr(addr); !errors.Is(err, ErrBlocked) {
				t.Errorf("nil CheckAddr: %v", err)
			}
		}
	}
	if err := (&Policy{}).CheckAddr(netip.MustParseAddr("10.0.0.1")); !errors.Is(err, ErrBlocked) {
		t.Errorf("zero CheckAddr allowed a private address: %v", err)
	}
	pol, err := NewPolicy(Options{})
	if err != nil {
		t.Fatal(err)
	}
	//nolint:staticcheck // a nil context must not panic.
	if _, err := pol.Resolve(nil, "1.1.1.1"); err != nil {
		t.Errorf("nil context: %v", err)
	}
}

func TestCheckEndpointURL(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		url       string
		allowHTTP bool
		ok        bool
	}{
		{"https://api.example.com/v1", false, true},
		{"http://127.0.0.1:8080/x", false, true},
		{"http://localhost:8080", false, true},
		{"http://[::1]:8080", false, true},
		{"http://[::ffff:127.0.0.1]:8080", false, true},
		{"http://api.example.com", false, false},
		{"http://api.example.com", true, true},
		{"http://10.0.0.1", false, false},
		{"https://user:pass@api.example.com", false, false},
		{"https://user@api.example.com", false, false},
		{"ftp://api.example.com", false, false},
		{"ftp://api.example.com", true, false},
		{"mailto:ops@example.com", false, false},
		{"//api.example.com/v1", false, false},
		{"/relative/path", false, false},
		{"https://", false, false},
		{"https://[::1", false, false},
		{"http://::1/", false, false},
		{"http://localhost:80:80/", false, false},
		{"", false, false},
	} {
		if err := CheckEndpointURL(tc.url, tc.allowHTTP); (err == nil) != tc.ok {
			t.Errorf("CheckEndpointURL(%q, %v) = %v, want ok=%v", tc.url, tc.allowHTTP, err, tc.ok)
		}
	}
}

func TestCheckTenantCIDRs(t *testing.T) {
	t.Parallel()
	for _, ok := range [][]string{
		nil,
		{"10.0.0.0/8", "192.168.0.0/16", "127.0.0.1/32"},
		{"fd12:3456:789a::/48", "2606:4700::/32"},
		{"100.64.0.0/11"},
	} {
		if err := CheckTenantCIDRs(ok); err != nil {
			t.Errorf("CheckTenantCIDRs(%v) = %v, want nil", ok, err)
		}
	}
	for _, bad := range []string{
		"0.0.0.0/0",
		"::/0",
		"::ffff:0:0/96",
		"169.254.0.0/16",
		"169.254.169.254/32",
		"::ffff:169.254.169.254/128",
		"fe80::/64",
		"100.64.0.0/10",
		"168.63.0.0/16",
		"fd00::/8",
		"fd20:ce::/32",
		"not-a-cidr",
	} {
		if err := CheckTenantCIDRs([]string{"10.0.0.0/8", bad}); err == nil {
			t.Errorf("CheckTenantCIDRs(%q) = nil, want an error", bad)
		}
	}
}

func TestRequirePrivatePolicy(t *testing.T) {
	t.Parallel()

	p, err := NewPolicy(Options{
		RequirePrivate: true,
		AllowCIDRs:     []string{"8.8.8.8/32", "169.254.169.254/32"},
		DenyCIDRs:      []string{"10.99.0.0/16"},
	})
	if err != nil {
		t.Fatalf("NewPolicy: %v", err)
	}
	for _, tc := range []struct {
		ip string
		ok bool
	}{
		{"10.0.0.1", true},
		{"172.16.5.4", true},
		{"192.168.1.10", true},
		{"fd12:3456:789a::1", true},
		{"10.99.1.1", false},
		{"127.0.0.1", false},
		{"::1", false},
		{"8.8.8.8", false},
		{"1.1.1.1", false},
		{"100.64.0.1", false},
		{"169.254.169.254", false},
		{"fe80::1", false},
		{"fd00:ec2::254", false},
		{"fd00:ec2::23", false},
		{"fd20:ce::254", false},
		{"100.100.100.200", false},
		{"168.63.129.16", false},
		{"224.0.0.1", false},
		{"0.0.0.0", false},
		{"2002:0a00:0001::1", false},
	} {
		got := p.CheckAddr(netip.MustParseAddr(tc.ip))
		if (got == nil) != tc.ok {
			t.Errorf("RequirePrivate CheckAddr(%s) = %v, want ok=%v", tc.ip, got, tc.ok)
		}
	}

	pLoop, err := NewPolicy(Options{RequirePrivate: true, AllowLoopback: true})
	if err != nil {
		t.Fatalf("NewPolicy(loopback): %v", err)
	}
	for _, ip := range []string{"127.0.0.1", "::1", "10.0.0.2"} {
		if err := pLoop.CheckAddr(netip.MustParseAddr(ip)); err != nil {
			t.Errorf("RequirePrivate+AllowLoopback CheckAddr(%s) = %v, want nil", ip, err)
		}
	}
	for _, ip := range []string{"8.8.8.8", "fd00:ec2::254", "169.254.169.254"} {
		if err := pLoop.CheckAddr(netip.MustParseAddr(ip)); !errors.Is(err, ErrBlocked) {
			t.Errorf("RequirePrivate+AllowLoopback CheckAddr(%s) = %v, want ErrBlocked", ip, err)
		}
	}

	if _, err := NewClient(Options{RequirePrivate: true, ProxyURL: "http://10.0.0.5:8080"}); err == nil {
		t.Fatal("RequirePrivate with ProxyURL must fail")
	}
	if _, err := NewClient(Options{RequirePrivate: true, MaxRedirects: 1}); err == nil {
		t.Fatal("RequirePrivate with MaxRedirects must fail")
	}
}
