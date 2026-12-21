package egress

import (
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"

	"github.com/ahmedabdou14/o2router/internal/netutil"
)

func FuzzRedactRedirect(f *testing.F) {
	for _, seed := range []string{
		"https://user:pass@evil.example:8443/p?token=SECRET#frag",
		"/relative?token=SECRET",
		"//other.example/x",
		"http://[::1]:80/x",
		"https://" + strings.Repeat("é", 200) + "/",
		"javascript:alert(1)",
		"http://a b/",
		"%zz",
	} {
		f.Add(seed)
	}
	base, err := http.NewRequest(http.MethodGet, "https://origin.example/start?q=1", nil)
	if err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, loc string) {
		for _, req := range []*http.Request{nil, base} {
			got := redactRedirect(req, loc)
			switch got {
			case "unreadable-location", "non-http-location":
				continue
			}
			scheme, host, ok := strings.Cut(got, "://")
			if !ok || (scheme != "http" && scheme != "https") {
				t.Fatalf("redactRedirect(%q) = %q, want scheme://host", loc, got)
			}
			if host == "" || strings.ContainsAny(host, "/?#@ ") || !utf8.ValidString(host) {
				t.Fatalf("redactRedirect(%q) = %q leaks more than a host", loc, got)
			}
			if strings.IndexFunc(host, unicode.IsControl) >= 0 {
				t.Fatalf("redactRedirect(%q) = %q has a control character", loc, got)
			}
		}
	})
}

func FuzzCheckEndpointURL(f *testing.F) {
	for _, seed := range []string{
		"https://api.example.com/v1",
		"http://127.0.0.1:8080/x",
		"http://[::ffff:127.0.0.1]:8080",
		"http://localhost.:80",
		"https://user@api.example.com",
		"HTTP://10.0.0.1",
		"http://::1/",
		"//api.example.com",
	} {
		f.Add(seed, false)
	}
	f.Fuzz(func(t *testing.T, raw string, allowHTTP bool) {
		if CheckEndpointURL(raw, allowHTTP) != nil {
			return
		}
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatalf("accepted %q that url.Parse rejects: %v", raw, err)
		}
		if u.User != nil {
			t.Fatalf("accepted %q with credentials", raw)
		}
		if u.Scheme != "https" && u.Scheme != "http" {
			t.Fatalf("accepted %q with scheme %q", raw, u.Scheme)
		}
		if u.Scheme == "http" && !allowHTTP && !netutil.IsLoopbackHost(u.Hostname()) {
			t.Fatalf("accepted plain http to non-loopback %q", raw)
		}
		req, err := http.NewRequest(http.MethodGet, raw, nil)
		if err != nil {
			t.Fatalf("accepted %q that http.NewRequest rejects: %v", raw, err)
		}
		if req.URL.Hostname() != u.Hostname() || req.URL.Scheme != u.Scheme {
			t.Fatalf("checked %s://%s but a request targets %s://%s", u.Scheme, u.Hostname(), req.URL.Scheme, req.URL.Hostname())
		}
	})
}

// FuzzEmbeddedIPv4 checks that wrapping an IPv4 address in IPv6 never
// changes the verdict, so an internal target cannot hide in a transition form.
func FuzzEmbeddedIPv4(f *testing.F) {
	f.Add([]byte{169, 254, 169, 254}, false, uint8(0))
	f.Add([]byte{100, 100, 100, 200}, true, uint8(0))
	f.Add([]byte{10, 0, 0, 1}, true, uint8(8))
	f.Add([]byte{1, 1, 1, 1}, false, uint8(32))
	f.Fuzz(func(t *testing.T, raw []byte, allowPrivate bool, bits uint8) {
		if len(raw) != 4 {
			return
		}
		v4 := netip.AddrFrom4([4]byte(raw))
		opts := Options{AllowPrivate: allowPrivate}
		if bits <= 32 {
			// A /bits around the address on one side and a narrower deny on
			// the other exercise both CIDR lists.
			opts.AllowCIDRs = []string{netip.PrefixFrom(v4, int(bits)).Masked().String()}
			if bits < 32 {
				opts.DenyCIDRs = []string{netip.PrefixFrom(v4, int(bits)+1).Masked().String()}
			}
		}
		pol, err := NewPolicy(opts)
		if err != nil {
			t.Fatal(err)
		}
		want := pol.CheckAddr(v4) == nil
		b := v4.As4()
		forms := map[string][16]byte{
			"mapped":     {10: 0xff, 11: 0xff, 12: b[0], 13: b[1], 14: b[2], 15: b[3]},
			"translated": {8: 0xff, 9: 0xff, 12: b[0], 13: b[1], 14: b[2], 15: b[3]},
			"6to4":       {0: 0x20, 1: 0x02, 2: b[0], 3: b[1], 4: b[2], 5: b[3], 15: 1},
			"nat64":      {1: 0x64, 2: 0xff, 3: 0x9b, 12: b[0], 13: b[1], 14: b[2], 15: b[3]},
			"nat64-48":   {1: 0x64, 2: 0xff, 3: 0x9b, 5: 0x01, 6: b[0], 7: b[1], 9: b[2], 10: b[3]},
		}
		for name, form := range forms {
			addr := netip.AddrFrom16(form)
			if got := pol.CheckAddr(addr) == nil; got != want {
				t.Fatalf("%s %s allowed=%v, plain %s allowed=%v (%+v)", name, addr, got, v4, want, opts)
			}
		}
	})
}
