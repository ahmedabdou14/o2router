package egress

import (
	"errors"
	"net/http"
	"net/url"
	"strings"
)

func parseProxy(raw string) (*url.URL, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" {
		return nil, errors.New("egress: invalid proxy_url")
	}
	switch strings.ToLower(u.Scheme) {
	case "http", "https":
		return u, nil
	default:
		return nil, errors.New("egress: proxy_url scheme must be http or https")
	}
}

// proxyFunc never reads HTTP_PROXY or HTTPS_PROXY. A nil proxyURL forces a
// direct connection. An explicit proxy still validates the target host before
// the proxy is used, so a metadata address is not forwarded.
func proxyFunc(proxyURL *url.URL, bypass []string, pol *Policy) func(*http.Request) (*url.URL, error) {
	if proxyURL == nil {
		return func(*http.Request) (*url.URL, error) { return nil, nil }
	}
	return func(req *http.Request) (*url.URL, error) {
		host := requestHost(req)
		if host == "" {
			return nil, errors.New("egress: request has no host")
		}
		if bypassed(host, bypass) {
			return nil, nil
		}
		if _, err := pol.Resolve(req.Context(), host); err != nil {
			return nil, err
		}
		return proxyURL, nil
	}
}

func requestHost(req *http.Request) string {
	if req == nil || req.URL == nil {
		return ""
	}
	return req.URL.Hostname()
}

func bypassed(host string, patterns []string) bool {
	host = normalizeHost(host)
	for _, raw := range patterns {
		p := normalizeHost(raw)
		if p == "" {
			continue
		}
		if p == host {
			return true
		}
		if strings.HasPrefix(p, ".") && strings.HasSuffix(host, p) {
			return true
		}
		if strings.HasPrefix(p, "*.") {
			suffix := p[1:]
			if len(host) > len(suffix) && strings.HasSuffix(host, suffix) {
				return true
			}
		}
	}
	return false
}
