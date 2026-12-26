package mcpguard

import (
	"bytes"
	"container/list"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"mime"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/tidwall/gjson"

	"github.com/ahmedabdou14/o2router/internal/egress"
)

const (
	defaultMaxRoutes           = 1024
	defaultMaxTickets          = 4096
	maxIdleConnsPerHost        = 16
	relayRoutePrefix           = "/r/"
	relayEndpointPrefix        = "/e/"
	relayCallPrefix            = "/c/"
	relayTokenHexLen           = 32
	relayShutdownTimeout       = 2 * time.Second
	callRouteCloseGrace        = 5 * time.Second
	maxRedirectBodyBytes       = 1 << 20
	maxMaintenanceInspectBytes = 64 << 10
)

type routeKind uint8

const (
	routeKindStandard routeKind = iota + 1
	routeKindEndpoint
	routeKindCall
)

type relayTargetKey struct{}

type relayRequestTarget struct {
	token            string
	target           *url.URL
	subpath          string
	kind             routeKind
	isSSE            bool
	injectedHeaders  map[string]string
	stripAuthHeaders bool
}

type routeKey struct {
	client       string
	target       string
	preserveAuth bool
	isSSE        bool
}

type routeEntry struct {
	token                   string
	key                     routeKey
	target                  *url.URL
	preserveMaintenanceAuth bool
	isSSE                   bool
	elem                    *list.Element
}

type callRouteEntry struct {
	target      *url.URL
	mu          sync.Mutex
	expiresAt   time.Time
	revoked     bool
	closeOnly   bool
	closeUsed   bool
	closeTimer  *time.Timer
	headers     map[string]string
	cleanup     func()
	cleanupOnce sync.Once
}

func (c *callRouteEntry) revoke() {
	c.mu.Lock()
	c.revoked = true
	timer := c.closeTimer
	c.closeTimer = nil
	clear(c.headers)
	c.headers = nil
	fn := c.cleanup
	c.cleanup = nil
	c.mu.Unlock()
	if timer != nil {
		timer.Stop()
	}
	if fn != nil {
		c.cleanupOnce.Do(fn)
	}
}

// enterCloseOnly stops serving normal requests while permitting at most one
// empty-body DELETE within callRouteCloseGrace so a finished Code Mode nested
// call can close its upstream MCP session before the route is wiped.
func (c *callRouteEntry) enterCloseOnly(now time.Time, onExpire func()) {
	c.mu.Lock()
	if c.revoked || c.closeOnly {
		c.mu.Unlock()
		return
	}
	c.closeOnly = true
	if grace := now.Add(callRouteCloseGrace); grace.Before(c.expiresAt) {
		c.expiresAt = grace
	}
	remaining := c.expiresAt.Sub(now)
	if remaining <= 0 {
		c.mu.Unlock()
		if onExpire != nil {
			onExpire()
		}
		return
	}
	if onExpire != nil {
		c.closeTimer = time.AfterFunc(remaining, onExpire)
	}
	c.mu.Unlock()
}

func (c *callRouteEntry) isExpired(now time.Time) bool {
	c.mu.Lock()
	expired := !now.Before(c.expiresAt)
	c.mu.Unlock()
	return expired
}

func (c *callRouteEntry) isCloseOnly() bool {
	c.mu.Lock()
	co := c.closeOnly
	c.mu.Unlock()
	return co
}

func (c *callRouteEntry) snapshot(now time.Time, isCloseDelete bool) (target *url.URL, headers map[string]string, ok, expired, revokeAfter bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !now.Before(c.expiresAt) {
		return nil, nil, false, true, false
	}
	if c.revoked {
		return nil, nil, false, false, false
	}
	if c.closeOnly {
		if !isCloseDelete || c.closeUsed {
			return nil, nil, false, false, false
		}
		c.closeUsed = true
		revokeAfter = true
	}
	hdrs := make(map[string]string, len(c.headers))
	maps.Copy(hdrs, c.headers)
	return c.target.Clone(), hdrs, true, false, revokeAfter
}

type relay struct {
	validator                *ssrfValidator
	maxRedirects             int
	maxRoutes                int
	maxCallRoutes            int
	stripMaintenanceAlways   bool
	stripMaintenanceIfNoAuth bool
	requireCallRoutes        bool
	log                      *slog.Logger
	onBlocked                func()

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

	callMu     sync.Mutex
	callClosed bool
	callRoutes map[string]*callRouteEntry
}

type relayConfig struct {
	validator                *ssrfValidator
	transport                *http.Transport
	maxRedirects             int
	maxRoutes                int
	maxCallRoutes            int
	stripMaintenanceAlways   bool
	stripMaintenanceIfNoAuth bool
	requireCallRoutes        bool
	log                      *slog.Logger
	onBlocked                func()
}

func newRelay(cfg relayConfig) (*relay, error) {
	maxRoutes := cfg.maxRoutes
	if maxRoutes <= 0 {
		maxRoutes = defaultMaxRoutes
	}
	maxCallRoutes := cfg.maxCallRoutes
	if maxCallRoutes <= 0 {
		maxCallRoutes = defaultMaxTickets
	}
	lc := net.ListenConfig{}
	ln, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("mcpguard: listen loopback relay: %w", err)
	}
	cfg.transport.MaxIdleConnsPerHost = maxIdleConnsPerHost

	r := &relay{
		validator:                cfg.validator,
		maxRedirects:             cfg.maxRedirects,
		maxRoutes:                maxRoutes,
		maxCallRoutes:            maxCallRoutes,
		stripMaintenanceAlways:   cfg.stripMaintenanceAlways,
		stripMaintenanceIfNoAuth: cfg.stripMaintenanceIfNoAuth,
		requireCallRoutes:        cfg.requireCallRoutes,
		log:                      cfg.log,
		onBlocked:                cfg.onBlocked,
		ln:                       ln,
		addr:                     ln.Addr().String(),
		transport:                cfg.transport,
		done:                     make(chan struct{}),
		byToken:                  make(map[string]*routeEntry),
		byKey:                    make(map[routeKey]string),
		lru:                      list.New(),
		callRoutes:               make(map[string]*callRouteEntry),
	}

	r.proxy = &httputil.ReverseProxy{
		Rewrite:        r.rewriteRequest,
		ModifyResponse: r.modifyResponse,
		Transport: &relayRoundTripper{
			base:         r.transport,
			validator:    cfg.validator,
			maxRedirects: cfg.maxRedirects,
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

func (r *relay) Register(clientName string, target *url.URL, preserveAuth, isSSE bool) (string, error) {
	if r == nil {
		return "", errors.New("mcpguard: relay is not active")
	}
	if target == nil {
		return "", errors.New("mcpguard: target URL is required")
	}
	cloned := target.Clone()
	key := routeKey{client: clientName, target: cloned.String(), preserveAuth: preserveAuth, isSSE: isSSE}

	r.mu.Lock()
	defer r.mu.Unlock()

	if r.closed || !r.active.Load() {
		return "", errors.New("mcpguard: relay is not active")
	}
	if existingToken, ok := r.byKey[key]; ok {
		if entry, found := r.byToken[existingToken]; found {
			r.lru.MoveToFront(entry.elem)
			return r.routeURL(relayRoutePrefix, existingToken), nil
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

	token, err := generateUniqueToken(func(tok string) bool {
		_, exists := r.byToken[tok]
		return exists
	})
	if err != nil {
		return "", err
	}
	entry := &routeEntry{
		token:                   token,
		key:                     key,
		target:                  cloned,
		preserveMaintenanceAuth: preserveAuth,
		isSSE:                   isSSE,
	}
	entry.elem = r.lru.PushFront(entry)
	r.byToken[token] = entry
	r.byKey[key] = token
	return r.routeURL(relayRoutePrefix, token), nil
}

type callRouteHandle struct {
	url       string
	closeOnly func()
	revoke    func()
}

// RegisterCallRoute registers a single-call ephemeral route (/c/<token>) whose
// injected credentials are sent only on requests to this route and wiped when
// revoke runs, ttl elapses, or the relay closes.
func (r *relay) RegisterCallRoute(target *url.URL, headers map[string]string, ttl time.Duration, cleanup func()) (callRouteHandle, error) {
	if r == nil || !r.active.Load() {
		return callRouteHandle{}, errors.New("mcpguard: relay is not active")
	}
	if target == nil {
		return callRouteHandle{}, errors.New("mcpguard: target URL is required")
	}
	if ttl <= 0 {
		ttl = defaultMaxCallRouteTTL
	}
	hdrs := make(map[string]string, len(headers))
	maps.Copy(hdrs, headers)

	token, entry, expired, err := r.insertCallRoute(target.Clone(), hdrs, ttl, cleanup)
	for _, e := range expired {
		e.revoke()
	}
	if err != nil {
		clear(hdrs)
		return callRouteHandle{}, err
	}

	revoke := func() {
		r.deleteCallRoute(token, entry)
		entry.revoke()
	}
	closeOnly := func() {
		entry.enterCloseOnly(time.Now(), revoke)
	}
	return callRouteHandle{
		url:       r.routeURL(relayCallPrefix, token),
		closeOnly: closeOnly,
		revoke:    revoke,
	}, nil
}

func (r *relay) insertCallRoute(target *url.URL, headers map[string]string, ttl time.Duration, cleanup func()) (string, *callRouteEntry, []*callRouteEntry, error) {
	now := time.Now()
	var expired []*callRouteEntry

	r.callMu.Lock()
	defer r.callMu.Unlock()

	if r.callClosed || !r.active.Load() {
		return "", nil, nil, errors.New("mcpguard: relay is not active")
	}
	if len(r.callRoutes) >= r.maxCallRoutes {
		expired = r.evictCallRoutesLocked(func(e *callRouteEntry) bool { return e.isExpired(now) }, expired)
	}
	if len(r.callRoutes) >= r.maxCallRoutes {
		expired = r.evictCallRoutesLocked(func(e *callRouteEntry) bool { return e.isCloseOnly() }, expired)
	}
	if len(r.callRoutes) >= r.maxCallRoutes {
		return "", nil, expired, errors.New("mcpguard: active call route limit reached")
	}
	token, err := generateUniqueToken(func(tok string) bool {
		_, exists := r.callRoutes[tok]
		return exists
	})
	if err != nil {
		return "", nil, expired, err
	}
	entry := &callRouteEntry{
		target:    target,
		expiresAt: now.Add(ttl),
		headers:   headers,
		cleanup:   cleanup,
	}
	r.callRoutes[token] = entry
	return token, entry, expired, nil
}

func (r *relay) evictCallRoutesLocked(match func(*callRouteEntry) bool, dst []*callRouteEntry) []*callRouteEntry {
	for tok, e := range r.callRoutes {
		if match(e) {
			delete(r.callRoutes, tok)
			dst = append(dst, e)
		}
	}
	return dst
}

func (r *relay) deleteCallRoute(token string, entry *callRouteEntry) {
	r.callMu.Lock()
	if cur, ok := r.callRoutes[token]; ok && cur == entry {
		delete(r.callRoutes, token)
	}
	r.callMu.Unlock()
}

func (r *relay) lookupCallRoute(token string, isCloseDelete bool) (*url.URL, map[string]string, func(), bool) {
	r.callMu.Lock()
	entry, ok := r.callRoutes[token]
	r.callMu.Unlock()
	if !ok {
		return nil, nil, nil, false
	}
	target, headers, valid, expired, revokeAfter := entry.snapshot(time.Now(), isCloseDelete)
	if !valid {
		if expired {
			r.deleteCallRoute(token, entry)
			entry.revoke()
		}
		return nil, nil, nil, false
	}
	var after func()
	if revokeAfter {
		after = func() {
			r.deleteCallRoute(token, entry)
			entry.revoke()
		}
	}
	return target, headers, after, true
}

func generateUniqueToken(exists func(string) bool) (string, error) {
	var buf [16]byte
	for range 8 {
		if _, err := rand.Read(buf[:]); err != nil {
			return "", fmt.Errorf("mcpguard: generate route token: %w", err)
		}
		token := hex.EncodeToString(buf[:])
		if !exists(token) {
			return token, nil
		}
	}
	return "", errors.New("mcpguard: failed to generate unique route token")
}

func (r *relay) routeURL(prefix, token string) string {
	return "http://" + r.addr + prefix + token
}

func (r *relay) lookup(token string) (clientName string, target *url.URL, preserveAuth, isSSE, ok bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	entry, found := r.byToken[token]
	if !found {
		return "", nil, false, false, false
	}
	r.lru.MoveToFront(entry.elem)
	return entry.key.client, entry.target.Clone(), entry.preserveMaintenanceAuth, entry.isSSE, true
}

func (r *relay) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	// A page whose name rebinds to loopback reaches the relay with its own
	// Host header; Bifrost always sends the relay address.
	if req.Host != r.addr {
		http.Error(w, "misdirected request", http.StatusMisdirectedRequest)
		return
	}
	token, subpath, kind, ok := parseRelayPath(req.URL.Path)
	if !ok {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	if hasDotDotSegment(subpath) {
		http.Error(w, "invalid path", http.StatusBadRequest)
		return
	}

	if kind == routeKindCall {
		r.serveCallRoute(w, req, token, subpath)
		return
	}

	clientName, target, preserveAuth, isSSE, found := r.lookup(token)
	if !found {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	if r.requireCallRoutes {
		if allowed, body := isDiscoveryRequest(req); !allowed {
			r.log.Warn("mcpguard: relay rejected non-discovery request on shared route", "client", clientName)
			writeCredentialRequiredError(w, req.Method, body)
			return
		}
	}

	stripAuth := r.stripMaintenanceAlways || (r.requireCallRoutes && r.stripMaintenanceIfNoAuth && !preserveAuth)
	ctx := context.WithValue(req.Context(), relayTargetKey{}, relayRequestTarget{
		token:            token,
		target:           target,
		subpath:          subpath,
		kind:             kind,
		isSSE:            isSSE,
		stripAuthHeaders: stripAuth,
	})
	r.proxy.ServeHTTP(w, req.WithContext(ctx))
}

func (r *relay) serveCallRoute(w http.ResponseWriter, req *http.Request, token, subpath string) {
	isCloseDelete := subpath == "" &&
		req.URL.RawQuery == "" &&
		req.Method == http.MethodDelete &&
		req.ContentLength == 0 &&
		len(req.TransferEncoding) == 0 &&
		(req.Body == nil || req.Body == http.NoBody)
	target, injected, revokeAfter, found := r.lookupCallRoute(token, isCloseDelete)
	if !found {
		http.Error(w, "mcp token exchange failed", http.StatusForbidden)
		return
	}
	if revokeAfter != nil {
		defer revokeAfter()
	}
	ctx := context.WithValue(req.Context(), relayTargetKey{}, relayRequestTarget{
		target:           target,
		subpath:          subpath,
		kind:             routeKindCall,
		injectedHeaders:  injected,
		stripAuthHeaders: true,
	})
	r.proxy.ServeHTTP(w, req.WithContext(ctx))
}

// isDiscoveryRequest enforces fail-closed discovery-only traffic on shared
// /r/<token> routes when per-call token exchange is enabled, so misconfigured
// sticky clients cannot invoke tools without exchanged credentials.
func isDiscoveryRequest(req *http.Request) (bool, []byte) {
	switch req.Method {
	case http.MethodGet, http.MethodHead, http.MethodDelete:
		if req.Body == nil || req.Body == http.NoBody {
			return true, nil
		}
		return inspectDiscoveryBody(req, true)
	case http.MethodPost:
		if req.Body == nil || req.Body == http.NoBody {
			return false, nil
		}
		return inspectDiscoveryBody(req, false)
	default:
		return false, nil
	}
}

func inspectDiscoveryBody(req *http.Request, allowEmpty bool) (bool, []byte) {
	orig := req.Body
	data, err := io.ReadAll(io.LimitReader(orig, maxMaintenanceInspectBytes+1))
	_ = orig.Close()
	if err != nil || len(data) > maxMaintenanceInspectBytes {
		return false, nil
	}
	req.Body = io.NopCloser(bytes.NewReader(data))
	req.ContentLength = int64(len(data))
	req.TransferEncoding = nil
	if len(data) == 0 {
		return allowEmpty, nil
	}
	return isDiscoveryJSONRPC(data), data
}

// writeCredentialRequiredError answers a rejected non-discovery call on a
// shared route with a JSON-RPC error (HTTP 200) when a JSON-RPC id is present,
// or HTTP 400 otherwise, so Bifrost does not treat the refusal as an expired
// shared session and trigger an upstream reconnect storm.
func writeCredentialRequiredError(w http.ResponseWriter, method string, body []byte) {
	if method == http.MethodPost && len(body) > 0 && gjson.ValidBytes(body) {
		if payload, ok := buildCredentialRequiredJSONRPC(body); ok {
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("X-Content-Type-Options", "nosniff")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(payload) //nolint:gosec // Loopback JSON-RPC error response with application/json + nosniff; json.Marshal HTML-escapes string ids.
			return
		}
	}
	http.Error(w, "mcp call credential required", http.StatusBadRequest)
}

func buildCredentialRequiredJSONRPC(body []byte) ([]byte, bool) {
	type rpcErr struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	}
	type rpcResp struct {
		JSONRPC string `json:"jsonrpc"`
		ID      any    `json:"id"`
		Error   rpcErr `json:"error"`
	}
	mkResp := func(obj gjson.Result) (rpcResp, bool) {
		id := obj.Get("id")
		if !id.Exists() {
			return rpcResp{}, false
		}
		var safeID any
		switch id.Type {
		case gjson.String:
			safeID = id.Str
		case gjson.Number:
			safeID = json.Number(id.Raw)
		case gjson.Null:
			safeID = nil
		default:
			return rpcResp{}, false
		}
		return rpcResp{
			JSONRPC: "2.0",
			ID:      safeID,
			Error:   rpcErr{Code: -32001, Message: "mcp call credential required"},
		}, true
	}
	root := gjson.ParseBytes(body)
	if root.IsObject() {
		r, ok := mkResp(root)
		if !ok {
			return nil, false
		}
		b, err := json.Marshal(r)
		return b, err == nil
	}
	if root.IsArray() {
		var out []rpcResp
		root.ForEach(func(_, elem gjson.Result) bool {
			if elem.IsObject() {
				if r, ok := mkResp(elem); ok {
					out = append(out, r)
				}
			}
			return true
		})
		if len(out) == 0 {
			return nil, false
		}
		b, err := json.Marshal(out)
		return b, err == nil
	}
	return nil, false
}

func isDiscoveryJSONRPC(body []byte) bool {
	if !gjson.ValidBytes(body) {
		return false
	}
	root := gjson.ParseBytes(body)
	if root.IsObject() {
		return isDiscoveryJSONRPCObject(root)
	}
	if root.IsArray() {
		count := 0
		allOK := true
		root.ForEach(func(_, elem gjson.Result) bool {
			count++
			if !elem.IsObject() || !isDiscoveryJSONRPCObject(elem) {
				allOK = false
				return false
			}
			return true
		})
		return count > 0 && allOK
	}
	return false
}

var discoveryRPCMethods = map[string]struct{}{
	"initialize":                       {},
	"server/discover":                  {},
	"subscriptions/listen":             {},
	"notifications/initialized":        {},
	"notifications/cancelled":          {},
	"notifications/roots/list_changed": {},
	"ping":                             {},
	"tools/list":                       {},
	"resources/list":                   {},
	"resources/templates/list":         {},
	"prompts/list":                     {},
}

func isDiscoveryJSONRPCObject(obj gjson.Result) bool {
	var hasMethod, hasID, hasResult, hasError bool
	var method string
	valid := true
	obj.ForEach(func(k, v gjson.Result) bool {
		valid = inspectRPCField(k.Str, v, &hasMethod, &method, &hasID, &hasResult, &hasError)
		return valid
	})
	if !valid {
		return false
	}
	if !hasMethod {
		return hasID && (hasResult != hasError)
	}
	_, allowed := discoveryRPCMethods[method]
	return allowed
}

func inspectRPCField(key string, v gjson.Result, hasMethod *bool, method *string, hasID, hasResult, hasError *bool) bool {
	switch {
	case strings.EqualFold(key, "method"):
		if key != "method" || *hasMethod || v.Type != gjson.String {
			return false
		}
		*hasMethod, *method = true, v.Str
	case strings.EqualFold(key, "id"):
		if key != "id" || *hasID {
			return false
		}
		*hasID = strings.TrimSpace(v.Raw) != ""
	case strings.EqualFold(key, "result"):
		if key != "result" || *hasResult {
			return false
		}
		*hasResult = true
	case strings.EqualFold(key, "error"):
		if key != "error" || *hasError {
			return false
		}
		*hasError = true
	}
	return true
}

func (r *relay) rewriteRequest(pr *httputil.ProxyRequest) {
	rt, ok := pr.In.Context().Value(relayTargetKey{}).(relayRequestTarget)
	if !ok || rt.target == nil {
		return
	}
	pr.Out.URL.Scheme = rt.target.Scheme
	pr.Out.URL.Host = rt.target.Host
	if rt.kind == routeKindEndpoint {
		path := rt.subpath
		if path == "" {
			path = "/"
		}
		pr.Out.URL.Path = path
		pr.Out.URL.RawPath = ""
		pr.Out.URL.RawQuery = pr.In.URL.RawQuery
	} else {
		pr.Out.URL.Path = joinTargetPath(rt.target.Path, rt.subpath)
		pr.Out.URL.RawPath = ""
		pr.Out.URL.RawQuery = mergeQuery(rt.target.RawQuery, pr.In.URL.RawQuery)
	}
	// Preserve the original upstream Host header and TLS ServerName.
	pr.Out.Host = rt.target.Host

	// Strip Accept-Encoding so Go's http.Transport negotiates and decompresses
	// gzip transparently before ModifyResponse inspects SSE streams.
	pr.Out.Header.Del("Accept-Encoding")
	if rt.stripAuthHeaders || len(rt.injectedHeaders) > 0 {
		pr.Out.Header.Del("Authorization")
		pr.Out.Header.Del("Proxy-Authorization")
		pr.Out.Header.Del("Cookie")
	}
	for k, v := range rt.injectedHeaders {
		pr.Out.Header.Set(k, v)
	}
}

func (r *relay) modifyResponse(resp *http.Response) error {
	rt, ok := resp.Request.Context().Value(relayTargetKey{}).(relayRequestTarget)
	if !ok || !rt.isSSE || rt.kind == routeKindCall || rt.token == "" || rt.target == nil {
		return nil
	}
	if mt, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type")); err == nil && strings.EqualFold(mt, "text/event-stream") {
		if strings.TrimSpace(resp.Header.Get("Content-Encoding")) != "" {
			_ = resp.Body.Close()
			return errInvalidSSEEndpoint
		}
		resp.Header.Del("Content-Length")
		resp.ContentLength = -1
		resp.Body = newSSEEndpointRewriter(resp.Body, rt.target, rt.token)
	}
	return nil
}

func (r *relay) handleProxyError(w http.ResponseWriter, req *http.Request, err error) {
	if errors.Is(err, context.Canceled) {
		return
	}
	targetHost := ""
	if rt, ok := req.Context().Value(relayTargetKey{}).(relayRequestTarget); ok && rt.target != nil {
		targetHost = rt.target.Hostname()
	}
	if errors.Is(err, egress.ErrLookupFailed) {
		r.log.Warn("mcpguard: relay upstream dns lookup failed",
			"target_host", targetHost,
			"error_type", "dns_lookup_failed",
		)
		http.Error(w, "mcp target dns lookup failed", http.StatusBadGateway)
		return
	}
	if errors.Is(err, errInvalidSSEEndpoint) {
		if r.onBlocked != nil {
			r.onBlocked()
		}
		r.log.Warn("mcpguard: relay rejected upstream sse stream",
			"target_host", targetHost,
			"error_type", "sse_endpoint_rejected",
		)
		http.Error(w, "mcp sse endpoint rejected", http.StatusBadGateway)
		return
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

		var pending []*callRouteEntry
		r.callMu.Lock()
		r.callClosed = true
		for _, e := range r.callRoutes {
			pending = append(pending, e)
		}
		clear(r.callRoutes)
		r.callMu.Unlock()
		for _, e := range pending {
			e.revoke()
		}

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
		if rt, ok := prev.Context().Value(relayTargetKey{}).(relayRequestTarget); ok {
			for k := range rt.injectedHeaders {
				next.Header.Del(k)
			}
		}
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
	return a != nil && b != nil && strings.EqualFold(a.Scheme, b.Scheme) && strings.EqualFold(a.Host, b.Host)
}

func parseRelayPath(rawPath string) (token, subpath string, kind routeKind, ok bool) {
	var rest string
	switch {
	case strings.HasPrefix(rawPath, relayRoutePrefix):
		rest = rawPath[len(relayRoutePrefix):]
		kind = routeKindStandard
	case strings.HasPrefix(rawPath, relayEndpointPrefix):
		rest = rawPath[len(relayEndpointPrefix):]
		kind = routeKindEndpoint
	case strings.HasPrefix(rawPath, relayCallPrefix):
		rest = rawPath[len(relayCallPrefix):]
		kind = routeKindCall
	default:
		return "", "", 0, false
	}
	var tail string
	if idx := strings.IndexByte(rest, '/'); idx >= 0 {
		token = rest[:idx]
		tail = rest[idx:]
	} else {
		token = rest
	}
	if len(token) != relayTokenHexLen || !isLowerHex(token) {
		return "", "", 0, false
	}
	return token, tail, kind, true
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
