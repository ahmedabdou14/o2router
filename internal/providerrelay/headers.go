package providerrelay

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/textproto"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

	"golang.org/x/net/idna"

	"github.com/ahmedabdou14/o2router/internal/egress"
)

type dialGuardKey struct{}

func withDialGuard(ctx context.Context) context.Context {
	return context.WithValue(ctx, dialGuardKey{}, &atomic.Bool{})
}

func dialGuardFromContext(ctx context.Context) *atomic.Bool {
	if ctx == nil {
		return nil
	}
	guard, _ := ctx.Value(dialGuardKey{}).(*atomic.Bool)
	return guard
}

type pinnedDNSKey struct{}

type pinnedDNSCache struct {
	mu            sync.Mutex
	entries       map[string][]netip.Addr
	lastLookupErr error
}

func withPinnedDNS(ctx context.Context) context.Context {
	return context.WithValue(ctx, pinnedDNSKey{}, &pinnedDNSCache{
		entries: make(map[string][]netip.Addr),
	})
}

func pinnedDNSFromContext(ctx context.Context) *pinnedDNSCache {
	if ctx == nil {
		return nil
	}
	cache, _ := ctx.Value(pinnedDNSKey{}).(*pinnedDNSCache)
	return cache
}

func (c *pinnedDNSCache) lookupErr() error {
	if c == nil {
		return nil
	}
	c.mu.Lock()
	err := c.lastLookupErr
	c.mu.Unlock()
	return err
}

func (c *pinnedDNSCache) recordLookupErr(err error) {
	if c == nil {
		return
	}
	c.mu.Lock()
	c.lastLookupErr = err
	c.mu.Unlock()
}

type pinnedResolver struct {
	base egress.Resolver
}

func newPinnedResolver(base egress.Resolver) egress.Resolver {
	if base == nil {
		base = net.DefaultResolver
	}
	return &pinnedResolver{base: base}
}

func canonicalLookupHost(host string) string {
	trimmed := strings.TrimSuffix(strings.TrimSpace(host), ".")
	if trimmed == "" {
		return ""
	}
	if ascii, err := idna.Lookup.ToASCII(trimmed); err == nil && ascii != "" {
		trimmed = ascii
	}
	return strings.ToLower(trimmed)
}

func (p *pinnedResolver) LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error) {
	cache := pinnedDNSFromContext(ctx)
	normHost := canonicalLookupHost(host)
	key := network + "\x00" + normHost
	if cache != nil {
		cache.mu.Lock()
		cached, ok := cache.entries[key]
		cache.mu.Unlock()
		if ok {
			return append([]netip.Addr(nil), cached...), nil
		}
	}
	addrs, err := p.base.LookupNetIP(ctx, network, normHost)
	if err != nil {
		cache.recordLookupErr(err)
		return nil, err
	}
	if cache != nil {
		cache.mu.Lock()
		cache.lastLookupErr = nil
		cache.entries[key] = append([]netip.Addr(nil), addrs...)
		cache.mu.Unlock()
	}
	return addrs, nil
}

type parsedRoute struct {
	provider       string
	isOverride     bool
	overrideKey    string
	rawSubpath     string
	decodedSubpath string
}

const (
	errCodeInvalidPath = "invalid_path"
	errCodeNotFound    = "not_found"
)

func parseRelayRoute(u *url.URL) (parsedRoute, int, string, string) {
	if u == nil {
		return parsedRoute{}, http.StatusBadRequest, errCodeInvalidPath, "invalid relay path"
	}
	rawEscaped := u.EscapedPath()
	if hasTraversalSegment(rawEscaped, u.Path) {
		return parsedRoute{}, http.StatusBadRequest, errCodeInvalidPath, "path traversal is not allowed"
	}

	var (
		route parsedRoute
		code  int
		errID string
		msg   string
	)
	switch {
	case strings.HasPrefix(rawEscaped, overrideRoutePrefix):
		route, code, errID, msg = parseOverrideRoute(rawEscaped)
	case strings.HasPrefix(rawEscaped, routePrefix):
		route, code, errID, msg = parseBaseRoute(rawEscaped)
	default:
		return parsedRoute{}, http.StatusNotFound, errCodeNotFound, "relay route not found"
	}
	if code != 0 {
		return parsedRoute{}, code, errID, msg
	}

	decodedSubpath, err := url.PathUnescape(route.rawSubpath)
	if err != nil || hasTraversalSegment(route.rawSubpath, decodedSubpath) {
		return parsedRoute{}, http.StatusBadRequest, errCodeInvalidPath, "invalid relay subpath"
	}
	route.decodedSubpath = decodedSubpath
	return route, 0, "", ""
}

func parseBaseRoute(rawEscaped string) (parsedRoute, int, string, string) {
	rest := strings.TrimPrefix(rawEscaped, routePrefix)
	if rest == "" {
		return parsedRoute{}, http.StatusNotFound, errCodeNotFound, "relay route not found"
	}
	escapedProvider, tail := splitFirstPathSegment(rest)
	provider, err := url.PathUnescape(escapedProvider)
	if err != nil || !validRouteSegment(provider) {
		return parsedRoute{}, http.StatusBadRequest, errCodeInvalidPath, "invalid provider route segment"
	}
	return parsedRoute{
		provider:   provider,
		rawSubpath: tail,
	}, 0, "", ""
}

func parseOverrideRoute(rawEscaped string) (parsedRoute, int, string, string) {
	rest := strings.TrimPrefix(rawEscaped, overrideRoutePrefix)
	if rest == "" {
		return parsedRoute{}, http.StatusNotFound, errCodeNotFound, "override route not found"
	}
	escapedProvider, afterProvider := splitFirstPathSegment(rest)
	provider, err := url.PathUnescape(escapedProvider)
	if err != nil || !validRouteSegment(provider) {
		return parsedRoute{}, http.StatusBadRequest, errCodeInvalidPath, "invalid provider route segment"
	}
	afterProvider = strings.TrimPrefix(afterProvider, "/")
	if afterProvider == "" {
		return parsedRoute{}, http.StatusNotFound, errCodeNotFound, "override route not found"
	}
	escapedKey, tail := splitFirstPathSegment(afterProvider)
	key, err := url.PathUnescape(escapedKey)
	if err != nil || !validRouteSegment(key) {
		return parsedRoute{}, http.StatusBadRequest, errCodeInvalidPath, "invalid override route segment"
	}
	return parsedRoute{
		provider:    provider,
		isOverride:  true,
		overrideKey: key,
		rawSubpath:  tail,
	}, 0, "", ""
}

func splitFirstPathSegment(s string) (seg, tail string) {
	if idx := strings.IndexByte(s, '/'); idx >= 0 {
		return s[:idx], s[idx:]
	}
	return s, ""
}

func validRouteSegment(seg string) bool {
	return seg != "" && seg != "." && seg != ".." && !strings.ContainsAny(seg, "/\\\x00")
}

func hasTraversalSegment(rawPath, decodedPath string) bool {
	if containsBadPathCharsOrDot(decodedPath) || containsBadPathCharsOrDot(rawPath) {
		return true
	}
	cur := rawPath
	for range 4 {
		next, err := url.PathUnescape(cur)
		if err != nil || containsBadPathCharsOrDot(next) {
			return true
		}
		if next == cur {
			break
		}
		cur = next
	}
	return false
}

func containsBadPathCharsOrDot(p string) bool {
	if strings.ContainsAny(p, "\\\x00") {
		return true
	}
	for seg := range strings.SplitSeq(p, "/") {
		if seg == "." || seg == ".." {
			return true
		}
	}
	return false
}

func parseTargetSpec(rawURL string) targetSpec {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" {
		return targetSpec{parseErr: fmt.Errorf("%w: empty provider target URL", egress.ErrBlocked)}
	}
	u, err := url.Parse(trimmed)
	if err != nil || u.Scheme == "" || u.Hostname() == "" {
		return targetSpec{parseErr: fmt.Errorf("%w: invalid provider target URL", egress.ErrBlocked)}
	}
	return targetSpec{parsed: u}
}

func parseBaseTargetSpec(rawURL string) (targetSpec, string) {
	spec := parseTargetSpec(rawURL)
	if spec.parseErr != nil || spec.parsed == nil {
		return spec, ""
	}
	basePath := strings.TrimRight(spec.parsed.EscapedPath(), "/")
	origin := *spec.parsed
	origin.Path = ""
	origin.RawPath = ""
	origin.Fragment = ""
	return targetSpec{parsed: &origin}, basePath
}

func buildUpstreamURL(spec targetSpec, rawSubpath, decodedSubpath, reqRawQuery string) (*url.URL, error) {
	if spec.parseErr != nil {
		return nil, spec.parseErr
	}
	if spec.parsed == nil {
		return nil, fmt.Errorf("%w: missing provider target URL", egress.ErrBlocked)
	}
	out := *spec.parsed
	out.Path = joinTargetPath(spec.parsed.Path, decodedSubpath)
	if rawSubpath != "" && rawSubpath != decodedSubpath {
		out.RawPath = joinTargetPath(spec.parsed.EscapedPath(), rawSubpath)
	} else {
		out.RawPath = ""
	}
	out.RawQuery = mergeQuery(spec.parsed.RawQuery, reqRawQuery)
	out.Fragment = ""
	return &out, nil
}

func joinTargetPath(basePath, subpath string) string {
	if subpath == "" {
		if basePath == "" {
			return "/"
		}
		return basePath
	}
	if basePath == "" || basePath == "/" {
		return subpath
	}
	return strings.TrimRight(basePath, "/") + "/" + strings.TrimLeft(subpath, "/")
}

func mergeQuery(baseQuery, reqQuery string) string {
	switch {
	case baseQuery == "":
		return reqQuery
	case reqQuery == "":
		return baseQuery
	default:
		return baseQuery + "&" + reqQuery
	}
}

func buildOutboundRequest(
	ctx context.Context,
	in *http.Request,
	upstreamURL *url.URL,
	body io.ReadCloser,
	contentLength int64,
	cred *CredentialConfig,
) (*http.Request, error) {
	out, err := http.NewRequestWithContext(ctx, in.Method, upstreamURL.String(), body) //nolint:gosec // upstreamURL is validated against egress.Policy and dialed through egress.NewTransport.
	if err != nil {
		return nil, err
	}
	out.Host = upstreamURL.Host
	out.ContentLength = contentLength
	out.GetBody = nil

	copyFilteredRequestHeaders(out.Header, in.Header)
	if cred != nil {
		stripAuthHeaders(out.Header, cred)
		out.Header.Set(cred.Header, cred.Prefix+cred.Value)
	}
	return out, nil
}

func buildRedirectRequest(
	ctx context.Context,
	prev *http.Request,
	nextURL *url.URL,
	status int,
	cred *CredentialConfig,
) (*http.Request, error) {
	next := prev.Clone(ctx)
	next.URL = nextURL
	next.Host = nextURL.Host
	next.RequestURI = ""
	next.GetBody = nil

	if !sameOrigin(prev.URL, nextURL) {
		stripCrossOriginHeaders(next.Header, cred)
	}

	switch status {
	case http.StatusMovedPermanently, http.StatusFound, http.StatusSeeOther:
		if next.Method != http.MethodGet && next.Method != http.MethodHead {
			next.Method = http.MethodGet
			next.Header.Del("Content-Length")
			next.Header.Del("Content-Type")
		}
		next.Body = http.NoBody
		next.ContentLength = 0
	case http.StatusTemporaryRedirect, http.StatusPermanentRedirect:
		if next.Method != http.MethodGet && next.Method != http.MethodHead {
			return nil, fmt.Errorf("%w: refusing to replay %s across %d redirect", ErrRedirectBlocked, next.Method, status)
		}
		next.Body = http.NoBody
		next.ContentLength = 0
	}
	return next, nil
}

func copyFilteredRequestHeaders(dst, src http.Header) {
	nominated := connectionNominated(src)
	for name, vals := range src {
		canon := textproto.CanonicalMIMEHeaderKey(name)
		if isHopByHopHeader(canon) || nominated[canon] || hasRelayHeaderPrefix(canon) ||
			canon == "Host" || canon == "Content-Length" {
			continue
		}
		dst[canon] = append([]string(nil), vals...)
	}
}

func copyResponseHeaders(dst, src http.Header) {
	nominated := connectionNominated(src)
	for name, vals := range src {
		canon := textproto.CanonicalMIMEHeaderKey(name)
		if isHopByHopHeader(canon) || nominated[canon] {
			continue
		}
		dst[canon] = append([]string(nil), vals...)
	}
}

var defaultAuthHeaders = []string{
	"Authorization",
	"X-Api-Key",
	"Api-Key",
	"X-Goog-Api-Key",
	"Xi-Api-Key",
	"Ocp-Apim-Subscription-Key",
}

func stripAuthHeaders(h http.Header, cred *CredentialConfig) {
	for _, name := range defaultAuthHeaders {
		h.Del(name)
	}
	if cred == nil {
		return
	}
	h.Del(cred.Header)
	for _, name := range cred.StripHeaders {
		h.Del(name)
	}
}

func stripCrossOriginHeaders(h http.Header, cred *CredentialConfig) {
	for name := range h {
		canon := textproto.CanonicalMIMEHeaderKey(name)
		if hasRelayHeaderPrefix(canon) || isSensitiveHeader(canon, cred) {
			h.Del(name)
		}
	}
}

func isSensitiveHeader(canon string, cred *CredentialConfig) bool {
	if hasRelayHeaderPrefix(canon) {
		return false
	}
	switch canon {
	case "Authorization",
		"Proxy-Authorization",
		"Cookie",
		"Set-Cookie",
		"X-Bf-Vk",
		"X-Api-Key",
		"Api-Key",
		"X-Goog-Api-Key",
		"Xi-Api-Key",
		"Ocp-Apim-Subscription-Key":
		return true
	}
	if cred != nil {
		if canon == cred.Header || slices.Contains(cred.StripHeaders, canon) {
			return true
		}
	}
	lower := strings.ToLower(canon)
	for _, sub := range []string{"api-key", "authorization", "secret", "assertion", "jwt"} {
		if strings.Contains(lower, sub) {
			return true
		}
	}
	if strings.HasPrefix(lower, "cf-access-") || strings.HasPrefix(lower, "x-amzn-oidc-") {
		return true
	}
	return strings.HasSuffix(lower, "-token") || strings.HasSuffix(lower, "_token")
}

func authHeaderFingerprint(h http.Header, cred *CredentialConfig) [sha256.Size]byte {
	var keys []string
	for name := range h {
		canon := textproto.CanonicalMIMEHeaderKey(name)
		if isSensitiveHeader(canon, cred) {
			keys = append(keys, canon)
		}
	}
	slices.Sort(keys)
	keys = slices.Compact(keys)
	hasher := sha256.New()
	for _, k := range keys {
		_, _ = io.WriteString(hasher, k)
		_, _ = hasher.Write([]byte{0})
		for _, v := range h.Values(k) {
			_, _ = io.WriteString(hasher, v)
			_, _ = hasher.Write([]byte{0})
		}
		_, _ = hasher.Write([]byte{'\n'})
	}
	var sum [sha256.Size]byte
	hasher.Sum(sum[:0])
	return sum
}

func computeSendFingerprint(method, upstreamURL string, authDigest, bodyDigest [sha256.Size]byte) [sha256.Size]byte {
	hasher := sha256.New()
	_, _ = io.WriteString(hasher, method)
	_, _ = hasher.Write([]byte{0})
	_, _ = io.WriteString(hasher, upstreamURL)
	_, _ = hasher.Write([]byte{0})
	_, _ = hasher.Write(authDigest[:])
	_, _ = hasher.Write(bodyDigest[:])
	var sum [sha256.Size]byte
	hasher.Sum(sum[:0])
	return sum
}

func hashPrefixAndLength(prefix []byte, contentLength int64) [sha256.Size]byte {
	hasher := sha256.New()
	_, _ = io.WriteString(hasher, "stream-prefix:")
	var lenBuf [8]byte
	if contentLength < 0 {
		binary.BigEndian.PutUint64(lenBuf[:], ^uint64(0))
	} else {
		binary.BigEndian.PutUint64(lenBuf[:], uint64(contentLength))
	}
	_, _ = hasher.Write(lenBuf[:])
	_, _ = hasher.Write(prefix)
	var sum [sha256.Size]byte
	hasher.Sum(sum[:0])
	return sum
}

func connectionNominated(h http.Header) map[string]bool {
	vals := h.Values("Connection")
	if len(vals) == 0 {
		return nil
	}
	out := make(map[string]bool)
	for _, val := range vals {
		for token := range strings.SplitSeq(val, ",") {
			if t := strings.TrimSpace(token); t != "" {
				out[textproto.CanonicalMIMEHeaderKey(t)] = true
			}
		}
	}
	return out
}

func isHopByHopHeader(canon string) bool {
	switch canon {
	case "Connection",
		"Keep-Alive",
		"Proxy-Authenticate",
		"Proxy-Authorization",
		"Proxy-Connection",
		"Te",
		"Trailer",
		"Transfer-Encoding",
		"Upgrade":
		return true
	default:
		return false
	}
}

func sameOrigin(a, b *url.URL) bool {
	if a == nil || b == nil {
		return false
	}
	schemeA := strings.ToLower(a.Scheme)
	schemeB := strings.ToLower(b.Scheme)
	if schemeA == "" || schemeA != schemeB {
		return false
	}
	hostA := canonicalLookupHost(a.Hostname())
	hostB := canonicalLookupHost(b.Hostname())
	if hostA == "" || hostA != hostB {
		return false
	}
	return normalizedPort(schemeA, a.Port()) == normalizedPort(schemeB, b.Port())
}

func normalizedPort(scheme, port string) string {
	if p, ok := effectivePort(scheme, port); ok {
		return strconv.FormatUint(uint64(p), 10)
	}
	return port
}

func effectivePort(scheme, rawPort string) (uint16, bool) {
	if rawPort == "" {
		switch strings.ToLower(scheme) {
		case "http":
			return 80, true
		case "https":
			return 443, true
		default:
			return 0, false
		}
	}
	p, err := strconv.ParseUint(rawPort, 10, 16)
	if err != nil || p == 0 {
		return 0, false
	}
	return uint16(p), true
}

func isSubsetOfAddrs(next, allowed []netip.Addr) bool {
	if len(next) == 0 || len(allowed) == 0 {
		return false
	}
	for _, a := range next {
		ua := a.Unmap()
		matched := false
		for _, okAddr := range allowed {
			if ua == okAddr.Unmap() {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}
	return true
}
