package apikeys

import (
	"net/netip"
	"strings"
)

// presented is what a request carried in the headers Bifrost reads credentials from.
type presented struct {
	secret     string
	headers    []string // header keys carrying the secret, blanked once accepted
	ambiguous  bool     // an sk-inl- key alongside another key or credential
	otherCreds bool     // a Bifrost virtual key, direct key, or other bearer
}

// scan reads every credential header once. Header names arrive in whatever case
// the client sent, so they are matched case-insensitively.
func scan(headers map[string]string) presented {
	var p presented
	for name, raw := range headers {
		v := strings.TrimSpace(raw)
		if v == "" {
			continue
		}
		switch strings.ToLower(name) {
		case "authorization":
			if len(v) > 7 && strings.EqualFold(v[:7], "bearer ") {
				v = strings.TrimSpace(v[7:])
			}
		case "x-api-key", "x-goog-api-key", "api-key", "x-bf-vk":
		case "x-bf-direct-key":
			p.otherCreds = true
			continue
		default:
			continue
		}
		if !strings.HasPrefix(v, Prefix) {
			p.otherCreds = true
			continue
		}
		if p.secret != "" && p.secret != v {
			p.ambiguous = true
		}
		p.secret = v
		p.headers = append(p.headers, name)
	}
	if p.secret != "" && p.otherCreds {
		p.ambiguous = true
	}
	return p
}

// clientAddr reads the client address edge stamped in clientip.Header.
func clientAddr(headers map[string]string, header string) (netip.Addr, bool) {
	for name, v := range headers {
		if strings.EqualFold(name, header) {
			addr, err := netip.ParseAddr(strings.TrimSpace(v))
			if err != nil {
				return netip.Addr{}, false
			}
			return addr.Unmap(), true
		}
	}
	return netip.Addr{}, false
}

// blankHeader empties every casing of header. Bifrost copies set values back to
// the request and ignores deleted map entries, so emptying is how a header is dropped.
func blankHeader(headers map[string]string, header string) {
	for name := range headers {
		if strings.EqualFold(name, header) {
			headers[name] = ""
		}
	}
}

// networkAllowed applies the four scopes as an intersection: every scope that
// lists networks must contain addr. A key with no networks anywhere is open.
func networkAllowed(k *Key, addr netip.Addr, ok bool) bool {
	for _, scope := range [][]netip.Prefix{k.CustomerCIDRs, k.TeamCIDRs, k.UserCIDRs, k.KeyCIDRs} {
		if len(scope) == 0 {
			continue
		}
		if !ok || !containsAddr(scope, addr) {
			return false
		}
	}
	return true
}

func containsAddr(prefixes []netip.Prefix, addr netip.Addr) bool {
	for _, p := range prefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}
