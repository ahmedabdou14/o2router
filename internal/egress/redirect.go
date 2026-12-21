package egress

import (
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"unicode"
	"unicode/utf8"
)

const maxRedirectHostLen = 253

// redirectTripper turns 301, 302, 303, 307, and 308 responses into a clean
// error before net/http can copy the raw Location into *url.Error.
type redirectTripper struct {
	base http.RoundTripper
}

func (t *redirectTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := t.base.RoundTrip(req)
	if err != nil || resp == nil {
		return nil, err
	}
	if !followableRedirect(resp.StatusCode) {
		return resp, nil
	}
	loc := resp.Header.Get("Location")
	// Close drains a small HTTP/1 body so the connection can be reused.
	_ = resp.Body.Close()
	return nil, redirectError(req, loc)
}

func (t *redirectTripper) CloseIdleConnections() {
	type closeIdler interface {
		CloseIdleConnections()
	}
	if c, ok := t.base.(closeIdler); ok {
		c.CloseIdleConnections()
	}
}

func followableRedirect(code int) bool {
	switch code {
	case http.StatusMovedPermanently,
		http.StatusFound,
		http.StatusSeeOther,
		http.StatusTemporaryRedirect,
		http.StatusPermanentRedirect:
		return true
	default:
		return false
	}
}

func redirectError(req *http.Request, loc string) error {
	return fmt.Errorf("%w to %s", ErrRedirectRefused, redactRedirect(req, loc))
}

// redactRedirect keeps scheme and host only. Query, userinfo, and path are
// dropped so a token in Location cannot appear in an error string.
func redactRedirect(req *http.Request, loc string) string {
	parsed, err := url.Parse(loc)
	if err != nil {
		return "unreadable-location"
	}
	if req != nil && req.URL != nil {
		parsed = req.URL.ResolveReference(parsed)
	}
	scheme := strings.ToLower(parsed.Scheme)
	if scheme != "http" && scheme != "https" {
		return "non-http-location"
	}
	host := parsed.Hostname()
	if !cleanHost(host) {
		return "unreadable-location"
	}
	if len(host) > maxRedirectHostLen {
		host = strings.ToValidUTF8(host[:maxRedirectHostLen], "")
	}
	if port := parsed.Port(); port != "" {
		if !numericPort(port) {
			return "unreadable-location"
		}
		host = net.JoinHostPort(host, port)
	}
	return scheme + "://" + host
}

func cleanHost(host string) bool {
	if host == "" || !utf8.ValidString(host) {
		return false
	}
	for _, r := range host {
		if r < 0x20 || r == 0x7f || r == ' ' || r == '@' || r == '/' || r == '?' || r == '#' {
			return false
		}
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}

func numericPort(port string) bool {
	if port == "" || len(port) > 5 {
		return false
	}
	for _, r := range port {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}
