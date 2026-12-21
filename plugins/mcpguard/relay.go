package mcpguard

import (
	"bytes"
	"container/list"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	defaultMaxRoutes     = 1024
	maxIdleConnsPerHost  = 16
	relayRoutePrefix     = "/r/"
	relayTokenHexLen     = 32
	relayShutdownTimeout = 2 * time.Second
	maxRedirectBodyBytes = 1 << 20
)

type relayTargetKey struct{}

type relayRequestTarget struct {
	target  *url.URL
	subpath string
}

type routeKey struct {
	client string
	target string
}

type routeEntry struct {
	token  string
	key    routeKey
	target *url.URL
	elem   *list.Element
}

type relay struct {
	validator    *ssrfValidator
	maxRedirects int
	maxRoutes    int
	log          *slog.Logger
	onBlocked    func()

	ln        net.Listener
	addr      string
	srv       *http.Server
	transport *http.Transport
	proxy     *httputil.ReverseProxy
	done      chan struct{}
	active    atomic.Bool
	closeOnce sync.Once

	mu      sync.Mutex
	closed  bool
	byToken map[string]*routeEntry
	byKey   map[routeKey]string
	lru     *list.List
}

func newRelay(
	validator *ssrfValidator,
	transport *http.Transport,
	maxRedirects, maxRoutes int,
	log *slog.Logger,
	onBlocked func(),
) (*relay, error) {
	if maxRoutes <= 0 {
		maxRoutes = defaultMaxRoutes
	}
	lc := net.ListenConfig{}
	ln, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("mcpguard: listen loopback relay: %w", err)
	}
	transport.MaxIdleConnsPerHost = maxIdleConnsPerHost

	r := &relay{
		validator:    validator,
		maxRedirects: maxRedirects,
		maxRoutes:    maxRoutes,
		log:          log,
		onBlocked:    onBlocked,
		ln:           ln,
		addr:         ln.Addr().String(),
		transport:    transport,
		done:         make(chan struct{}),
		byToken:      make(map[string]*routeEntry),
		byKey:        make(map[routeKey]string),
		lru:          list.New(),
	}

	r.proxy = &httputil.ReverseProxy{
		Rewrite: r.rewriteRequest,
		Transport: &relayRoundTripper{
			base:         r.transport,
			validator:    validator,
			maxRedirects: maxRedirects,
		},
		// Flush SSE chunks immediately rather than buffering.
		FlushInterval: -1,
		ErrorHandler:  r.handleProxyError,
	}

	r.srv = &http.Server{
		Handler:           r,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	r.active.Store(true)
	go func() {
		defer close(r.done)
		defer r.active.Store(false)
		if serveErr := r.srv.Serve(ln); serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			r.log.Warn("mcpguard: loopback relay exited unexpectedly", "error", serveErr)
		}
	}()

	return r, nil
}

func (r *relay) Active() bool { return r != nil && r.active.Load() }

func (r *relay) Register(clientName string, target *url.URL) (string, error) {
	if r == nil {
		return "", errors.New("mcpguard: relay is not active")
	}
	if target == nil {
		return "", errors.New("mcpguard: target URL is required")
	}
	cloned := target.Clone()
	key := routeKey{
		client: clientName,
		target: cloned.String(),
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	if r.closed || !r.active.Load() {
		return "", errors.New("mcpguard: relay is not active")
	}

	if existingToken, ok := r.byKey[key]; ok {
		if entry, found := r.byToken[existingToken]; found {
			r.lru.MoveToFront(entry.elem)
			return r.routeURL(existingToken), nil
		}
		delete(r.byKey, key)
	}

	for len(r.byToken) >= r.maxRoutes {
		oldest := r.lru.Back()
		if oldest == nil {
			break
		}
		r.lru.Remove(oldest)
		if oldEntry, ok := oldest.Value.(*routeEntry); ok {
			delete(r.byToken, oldEntry.token)
			delete(r.byKey, oldEntry.key)
		}
	}

	token, err := r.generateUniqueTokenLocked()
	if err != nil {
		return "", err
	}
	entry := &routeEntry{
		token:  token,
		key:    key,
		target: cloned,
	}
	entry.elem = r.lru.PushFront(entry)
	r.byToken[token] = entry
	r.byKey[key] = token
	return r.routeURL(token), nil
}

func (r *relay) generateUniqueTokenLocked() (string, error) {
	var buf [16]byte
	for range 8 {
		if _, err := rand.Read(buf[:]); err != nil {
			return "", fmt.Errorf("mcpguard: generate route token: %w", err)
		}
		token := hex.EncodeToString(buf[:])
		if _, exists := r.byToken[token]; !exists {
			return token, nil
		}
	}
	return "", errors.New("mcpguard: failed to generate unique route token")
}

func (r *relay) routeURL(token string) string {
	return "http://" + r.addr + relayRoutePrefix + token
}

func (r *relay) lookup(token string) (*url.URL, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	entry, ok := r.byToken[token]
	if !ok {
		return nil, false
	}
	r.lru.MoveToFront(entry.elem)
	return entry.target.Clone(), true
}

func (r *relay) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	// A page whose name rebinds to loopback reaches the relay with its own
	// Host header; Bifrost always sends the relay address.
	if req.Host != r.addr {
		http.Error(w, "misdirected request", http.StatusMisdirectedRequest)
		return
	}
	token, subpath, ok := parseRelayPath(req.URL.Path)
	if !ok {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	if hasDotDotSegment(subpath) {
		http.Error(w, "invalid path", http.StatusBadRequest)
		return
	}
	target, found := r.lookup(token)
	if !found {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	ctx := context.WithValue(req.Context(), relayTargetKey{}, relayRequestTarget{
		target:  target,
		subpath: subpath,
	})
	r.proxy.ServeHTTP(w, req.WithContext(ctx))
}

func (r *relay) rewriteRequest(pr *httputil.ProxyRequest) {
	rt, ok := pr.In.Context().Value(relayTargetKey{}).(relayRequestTarget)
	if !ok || rt.target == nil {
		return
	}
	pr.Out.URL.Scheme = rt.target.Scheme
	pr.Out.URL.Host = rt.target.Host
	pr.Out.URL.Path = joinTargetPath(rt.target.Path, rt.subpath)
	pr.Out.URL.RawPath = ""
	pr.Out.URL.RawQuery = mergeQuery(rt.target.RawQuery, pr.In.URL.RawQuery)
	// Preserve the original upstream Host header and TLS ServerName.
	pr.Out.Host = rt.target.Host
}

func (r *relay) handleProxyError(w http.ResponseWriter, req *http.Request, err error) {
	if errors.Is(err, context.Canceled) {
		return
	}
	targetHost := ""
	if rt, ok := req.Context().Value(relayTargetKey{}).(relayRequestTarget); ok && rt.target != nil {
		targetHost = rt.target.Hostname()
	}
	if isBlocked(err) || errors.Is(err, errRedirectBlocked) {
		if r.onBlocked != nil {
			r.onBlocked()
		}
		errType := "ssrf_blocked"
		if errors.Is(err, errRedirectBlocked) {
			errType = "redirect_blocked"
		}
		r.log.Warn("mcpguard: relay blocked upstream request",
			"target_host", targetHost,
			"error_type", errType,
		)
		http.Error(w, "mcp target blocked by policy", http.StatusForbidden)
		return
	}
	r.log.Warn("mcpguard: relay upstream error",
		"target_host", targetHost,
		"error_type", "upstream_dial_failed",
	)
	http.Error(w, "upstream mcp connection failed", http.StatusBadGateway)
}

func (r *relay) Close() error {
	if r == nil {
		return nil
	}
	var closeErr error
	r.closeOnce.Do(func() {
		r.mu.Lock()
		r.closed = true
		r.active.Store(false)
		clear(r.byToken)
		clear(r.byKey)
		r.lru.Init()
		r.mu.Unlock()

		ctx, cancel := context.WithTimeout(context.Background(), relayShutdownTimeout)
		defer cancel()
		if err := r.srv.Shutdown(ctx); err != nil {
			closeErr = r.srv.Close()
		}
		<-r.done
		r.transport.CloseIdleConnections()
	})
	return closeErr
}

type relayRoundTripper struct {
	base         http.RoundTripper
	validator    *ssrfValidator
	maxRedirects int
}

func (rt *relayRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	bodyBytes, bodyBuffered, err := rt.prepareBodyForRedirects(req)
	if err != nil {
		return nil, err
	}

	curr := req
	for hops := 0; ; hops++ {
		resp, err := rt.base.RoundTrip(curr)
		if err != nil {
			return nil, err
		}
		if !isRedirectStatus(resp.StatusCode) {
			return resp, nil
		}
		loc := resp.Header.Get("Location")
		status := resp.StatusCode
		_ = resp.Body.Close()

		nextReq, err := rt.nextRedirectRequest(curr, loc, status, hops, bodyBytes, bodyBuffered)
		if err != nil {
			return nil, err
		}
		curr = nextReq
	}
}

func (rt *relayRoundTripper) prepareBodyForRedirects(req *http.Request) ([]byte, bool, error) {
	if rt.maxRedirects <= 0 || req.Body == nil || req.Body == http.NoBody {
		return nil, false, nil
	}
	if req.Method == http.MethodGet || req.Method == http.MethodHead {
		return nil, false, nil
	}
	return bufferRedirectBody(req)
}

func (rt *relayRoundTripper) nextRedirectRequest(
	curr *http.Request,
	loc string,
	status, hops int,
	bodyBytes []byte,
	bodyBuffered bool,
) (*http.Request, error) {
	if rt.maxRedirects <= 0 {
		return nil, fmt.Errorf("%w: redirects are disabled", errRedirectBlocked)
	}
	if hops >= rt.maxRedirects {
		return nil, fmt.Errorf("%w: exceeded max_redirects (%d)", errRedirectBlocked, rt.maxRedirects)
	}
	if strings.TrimSpace(loc) == "" {
		return nil, fmt.Errorf("%w: redirect missing Location header", errRedirectBlocked)
	}
	nextURL, err := curr.URL.Parse(loc)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid redirect location", errRedirectBlocked)
	}
	if err := rt.validator.validateURL(curr.Context(), nextURL); err != nil {
		return nil, err
	}
	return buildRedirectRequest(curr, nextURL, status, bodyBytes, bodyBuffered)
}

func bufferRedirectBody(req *http.Request) ([]byte, bool, error) {
	limited := io.LimitReader(req.Body, maxRedirectBodyBytes+1)
	data, err := io.ReadAll(limited)
	if err != nil {
		return nil, false, err
	}
	if len(data) > maxRedirectBodyBytes {
		// Body exceeds replay buffer: restore stream without buffering.
		req.Body = struct {
			io.Reader
			io.Closer
		}{
			Reader: io.MultiReader(bytes.NewReader(data), req.Body),
			Closer: req.Body,
		}
		return nil, false, nil
	}
	_ = req.Body.Close()
	req.Body = io.NopCloser(bytes.NewReader(data))
	req.ContentLength = int64(len(data))
	return data, true, nil
}

func buildRedirectRequest(prev *http.Request, nextURL *url.URL, status int, bodyBytes []byte, bodyBuffered bool) (*http.Request, error) {
	next := prev.Clone(prev.Context())
	next.URL = nextURL
	next.Host = nextURL.Host
	next.RequestURI = ""

	if !sameOrigin(prev.URL, nextURL) {
		next.Header.Del("Authorization")
		next.Header.Del("Proxy-Authorization")
		next.Header.Del("Cookie")
	}

	switch status {
	case http.StatusMovedPermanently, http.StatusFound, http.StatusSeeOther:
		if next.Method != http.MethodGet && next.Method != http.MethodHead {
			next.Method = http.MethodGet
			next.Body = http.NoBody
			next.ContentLength = 0
			next.Header.Del("Content-Length")
			next.Header.Del("Content-Type")
		}
	case http.StatusTemporaryRedirect, http.StatusPermanentRedirect:
		if next.Method != http.MethodGet && next.Method != http.MethodHead {
			if bodyBuffered {
				next.Body = io.NopCloser(bytes.NewReader(bodyBytes))
				next.ContentLength = int64(len(bodyBytes))
			} else if prev.Body != nil && prev.Body != http.NoBody {
				return nil, fmt.Errorf("%w: cannot replay non-buffered body across %d redirect", errRedirectBlocked, status)
			}
		}
	}
	return next, nil
}

func isRedirectStatus(code int) bool {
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

func sameOrigin(a, b *url.URL) bool {
	if a == nil || b == nil {
		return false
	}
	return strings.EqualFold(a.Scheme, b.Scheme) && strings.EqualFold(a.Host, b.Host)
}

func parseRelayPath(rawPath string) (token, subpath string, ok bool) {
	rest, hasPrefix := strings.CutPrefix(rawPath, relayRoutePrefix)
	if !hasPrefix {
		return "", "", false
	}
	var tail string
	if idx := strings.IndexByte(rest, '/'); idx >= 0 {
		token = rest[:idx]
		tail = rest[idx:]
	} else {
		token = rest
	}
	if len(token) != relayTokenHexLen || !isLowerHex(token) {
		return "", "", false
	}
	return token, tail, true
}

func isLowerHex(s string) bool {
	for i := range len(s) {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func hasDotDotSegment(subpath string) bool {
	if subpath == "" {
		return false
	}
	for seg := range strings.SplitSeq(subpath, "/") {
		if seg == ".." {
			return true
		}
	}
	return false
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
