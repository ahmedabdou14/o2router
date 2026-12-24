package mcpguard

import (
	"bytes"
	"container/list"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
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

	"github.com/ahmedabdou14/o2router/internal/egress"
)

const (
	defaultMaxRoutes              = 1024
	defaultMaxTickets             = 4096
	maxIdleConnsPerHost           = 16
	relayRoutePrefix              = "/r/"
	relayEndpointPrefix           = "/e/"
	relayTokenHexLen              = 32
	relayShutdownTimeout          = 2 * time.Second
	maxRedirectBodyBytes          = 1 << 20
	maxMaintenanceInspectBytes    = 64 << 10
	maxUpstreamDrainBytes         = 4 << 10
	jsonRPCTokenExchangeErrorCode = -32001
)

type relayTargetKey struct{}

type relayRequestTarget struct {
	token            string
	target           *url.URL
	subpath          string
	isEndpoint       bool
	isTicketed       bool
	jsonRPCID        jsontext.Value
	injectedHeaders  map[string]string
	stripAuthHeaders bool
}

type callTicket struct {
	client        string
	tool          string
	scope         string
	authReq       CallAuthRequest
	expiresAtNano atomic.Int64

	// exchangeMu serializes lazy TokenExchanger.Exchange for this ticket.
	// Never acquired by revoke or Close so teardown never blocks on STS I/O.
	exchangeMu sync.Mutex

	// mu protects the mutable credential state below.
	// Lock order: exchangeMu -> mu; r.ticketMu is never held alongside either.
	mu             sync.Mutex
	revoked        bool
	resolved       bool
	failed         bool
	failReason     string
	resolvedTarget string
	headers        map[string]string
	cleanup        func()
	cleanupOnce    sync.Once
}

func (t *callTicket) isExpired(now time.Time) bool {
	return !now.Before(time.Unix(0, t.expiresAtNano.Load()))
}

func (t *callTicket) markFailure(reason string) {
	t.mu.Lock()
	if !t.resolved && !t.failed {
		t.failed = true
		t.failReason = reason
	}
	t.mu.Unlock()
}

func (t *callTicket) outcome() (resolved, failed bool, reason string) {
	t.mu.Lock()
	resolved, failed, reason = t.resolved, t.failed, t.failReason
	t.mu.Unlock()
	return resolved, failed, reason
}

func (t *callTicket) revoke() {
	t.mu.Lock()
	t.revoked = true
	clear(t.headers)
	t.headers = nil
	fn := t.cleanup
	t.cleanup = nil
	t.mu.Unlock()
	if fn != nil {
		t.cleanupOnce.Do(fn)
	}
}

type routeKey struct {
	client       string
	target       string
	preserveAuth bool
}

type routeEntry struct {
	token                   string
	key                     routeKey
	target                  *url.URL
	sanitizedTarget         string
	preserveMaintenanceAuth bool
	elem                    *list.Element
}

type relay struct {
	validator                *ssrfValidator
	maxRedirects             int
	maxRoutes                int
	maxTickets               int
	stripMaintenanceAlways   bool
	stripMaintenanceIfNoAuth bool
	requireCallTickets       bool
	exchanger                TokenExchanger
	exchangeTimeout          time.Duration
	log                      *slog.Logger
	onBlocked                func()
	onExchangeStart          func()
	onExchangeFail           func(client, tool, scope, reason string)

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

	ticketMu      sync.Mutex
	ticketsClosed bool
	tickets       map[string]*callTicket
}

type relayConfig struct {
	validator                *ssrfValidator
	transport                *http.Transport
	maxRedirects             int
	maxRoutes                int
	maxTickets               int
	stripMaintenanceAlways   bool
	stripMaintenanceIfNoAuth bool
	exchanger                TokenExchanger
	exchangeTimeout          time.Duration
	log                      *slog.Logger
	onBlocked                func()
	onExchangeStart          func()
	onExchangeFail           func(client, tool, scope, reason string)
}

func newRelay(cfg relayConfig) (*relay, error) {
	maxRoutes := cfg.maxRoutes
	if maxRoutes <= 0 {
		maxRoutes = defaultMaxRoutes
	}
	maxTickets := cfg.maxTickets
	if maxTickets <= 0 {
		maxTickets = defaultMaxTickets
	}
	exchangeTimeout := cfg.exchangeTimeout
	if exchangeTimeout <= 0 {
		exchangeTimeout = defaultExchangeTimeout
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
		maxTickets:               maxTickets,
		stripMaintenanceAlways:   cfg.stripMaintenanceAlways,
		stripMaintenanceIfNoAuth: cfg.stripMaintenanceIfNoAuth,
		requireCallTickets:       cfg.exchanger != nil,
		exchanger:                cfg.exchanger,
		exchangeTimeout:          exchangeTimeout,
		log:                      cfg.log,
		onBlocked:                cfg.onBlocked,
		onExchangeStart:          cfg.onExchangeStart,
		onExchangeFail:           cfg.onExchangeFail,
		ln:                       ln,
		addr:                     ln.Addr().String(),
		transport:                cfg.transport,
		done:                     make(chan struct{}),
		byToken:                  make(map[string]*routeEntry),
		byKey:                    make(map[routeKey]string),
		lru:                      list.New(),
		tickets:                  make(map[string]*callTicket),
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

func (r *relay) Register(clientName string, target *url.URL, preserveAuth bool) (string, error) {
	if r == nil {
		return "", errors.New("mcpguard: relay is not active")
	}
	if target == nil {
		return "", errors.New("mcpguard: target URL is required")
	}
	cloned := target.Clone()
	key := routeKey{
		client:       clientName,
		target:       cloned.String(),
		preserveAuth: preserveAuth,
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
		token:                   token,
		key:                     key,
		target:                  cloned,
		sanitizedTarget:         sanitizeTargetURL(cloned),
		preserveMaintenanceAuth: preserveAuth,
	}
	entry.elem = r.lru.PushFront(entry)
	r.byToken[token] = entry
	r.byKey[key] = token
	return r.routeURL(token), nil
}

func (r *relay) RegisterCall(clientName, tool, scope string, authReq CallAuthRequest, maxTTL time.Duration) (string, *callTicket, func(), error) {
	if r == nil || !r.active.Load() {
		return "", nil, nil, errors.New("mcpguard: relay is not active")
	}
	if maxTTL <= 0 {
		maxTTL = defaultMaxTicketTTL
	}
	ticketID, entry, expired, err := r.insertCallTicket(clientName, tool, scope, authReq, maxTTL)
	for _, t := range expired {
		t.revoke()
	}
	if err != nil {
		return "", nil, nil, err
	}

	revoke := func() {
		r.deleteTicket(ticketID, entry)
		entry.revoke()
	}
	return ticketID, entry, revoke, nil
}

func (r *relay) deleteTicket(ticketID string, entry *callTicket) {
	r.ticketMu.Lock()
	if cur, ok := r.tickets[ticketID]; ok && cur == entry {
		delete(r.tickets, ticketID)
	}
	r.ticketMu.Unlock()
}

func (r *relay) insertCallTicket(clientName, tool, scope string, authReq CallAuthRequest, ttl time.Duration) (string, *callTicket, []*callTicket, error) {
	now := time.Now()
	var expired []*callTicket

	r.ticketMu.Lock()
	defer r.ticketMu.Unlock()

	if r.ticketsClosed || !r.active.Load() {
		return "", nil, nil, errors.New("mcpguard: relay is not active")
	}
	if len(r.tickets) >= r.maxTickets {
		expired = r.sweepExpiredTicketsLocked(now)
	}
	if len(r.tickets) >= r.maxTickets {
		return "", nil, expired, errors.New("mcpguard: active call ticket limit reached")
	}
	ticketID, err := r.generateUniqueTicketLocked()
	if err != nil {
		return "", nil, expired, err
	}
	entry := &callTicket{
		client:  clientName,
		tool:    tool,
		scope:   scope,
		authReq: authReq,
	}
	entry.expiresAtNano.Store(now.Add(ttl).UnixNano())
	r.tickets[ticketID] = entry
	return ticketID, entry, expired, nil
}

func (r *relay) sweepExpiredTicketsLocked(now time.Time) []*callTicket {
	var expired []*callTicket
	for id, t := range r.tickets {
		if t.isExpired(now) {
			delete(r.tickets, id)
			expired = append(expired, t)
		}
	}
	return expired
}

func (r *relay) generateUniqueTicketLocked() (string, error) {
	var buf [16]byte
	for range 8 {
		if _, err := rand.Read(buf[:]); err != nil {
			return "", fmt.Errorf("mcpguard: generate call ticket: %w", err)
		}
		token := hex.EncodeToString(buf[:])
		if _, exists := r.tickets[token]; !exists {
			return token, nil
		}
	}
	return "", errors.New("mcpguard: failed to generate unique call ticket")
}

func (r *relay) lookupTicketEntry(ticketID string) (*callTicket, bool) {
	if len(ticketID) != relayTokenHexLen || !isLowerHex(ticketID) {
		return nil, false
	}
	r.ticketMu.Lock()
	entry, ok := r.tickets[ticketID]
	r.ticketMu.Unlock()
	return entry, ok
}

func (r *relay) validateTicketForMaintenance(ticketID, clientName, sanitizedTarget string) bool {
	entry, ok := r.lookupTicketEntry(ticketID)
	if !ok {
		return false
	}
	if entry.isExpired(time.Now()) {
		entry.markFailure("ticket_expired")
		r.deleteTicket(ticketID, entry)
		entry.revoke()
		return false
	}
	entry.mu.Lock()
	valid := !entry.revoked &&
		entry.client == clientName &&
		(!entry.resolved || entry.resolvedTarget == sanitizedTarget)
	if !valid && !entry.resolved && !entry.failed {
		entry.failed = true
		entry.failReason = "ticket_invalid"
	}
	entry.mu.Unlock()
	return valid
}

func (r *relay) resolveTicket(reqCtx context.Context, ticketID, clientName, sanitizedTarget string) (map[string]string, bool) {
	entry, ok := r.lookupTicketEntry(ticketID)
	if !ok {
		r.log.Warn("mcpguard: relay rejected invalid or expired call ticket", "client", clientName)
		return nil, false
	}
	if entry.isExpired(time.Now()) {
		entry.markFailure("ticket_expired")
		r.deleteTicket(ticketID, entry)
		entry.revoke()
		r.log.Warn("mcpguard: relay rejected invalid or expired call ticket", "client", clientName)
		return nil, false
	}
	if entry.client != clientName {
		entry.markFailure("client_mismatch")
		r.log.Warn("mcpguard: relay rejected call ticket client mismatch", "client", clientName)
		return nil, false
	}

	if hdrs, done, valid := r.tryFastResolve(entry, sanitizedTarget); done {
		if !valid {
			entry.markFailure("ticket_invalid")
			r.log.Warn("mcpguard: relay rejected call ticket", "client", clientName)
			return nil, false
		}
		return hdrs, true
	}

	entry.exchangeMu.Lock()
	defer entry.exchangeMu.Unlock()

	if entry.isExpired(time.Now()) {
		entry.markFailure("ticket_expired")
		r.deleteTicket(ticketID, entry)
		entry.revoke()
		r.log.Warn("mcpguard: relay rejected invalid or expired call ticket", "client", clientName)
		return nil, false
	}
	if hdrs, done, valid := r.tryFastResolve(entry, sanitizedTarget); done {
		if !valid {
			entry.markFailure("ticket_invalid")
			r.log.Warn("mcpguard: relay rejected call ticket", "client", clientName)
			return nil, false
		}
		return hdrs, true
	}

	return r.exchangeForTicketLocked(reqCtx, ticketID, entry, sanitizedTarget)
}

func (r *relay) tryFastResolve(entry *callTicket, sanitizedTarget string) (headers map[string]string, done, valid bool) {
	entry.mu.Lock()
	defer entry.mu.Unlock()

	if entry.revoked {
		return nil, true, false
	}
	if !entry.resolved {
		return nil, false, false
	}
	if entry.resolvedTarget != sanitizedTarget {
		return nil, true, false
	}
	cloned := make(map[string]string, len(entry.headers))
	maps.Copy(cloned, entry.headers)
	return cloned, true, true
}

func (r *relay) exchangeForTicketLocked(reqCtx context.Context, ticketID string, entry *callTicket, sanitizedTarget string) (map[string]string, bool) {
	if r.onExchangeStart != nil {
		r.onExchangeStart()
	}
	authReq := entry.authReq
	authReq.TargetURL = sanitizedTarget

	exchangeCtx, cancel := context.WithTimeout(reqCtx, r.exchangeTimeout)
	defer cancel()

	creds, err := r.exchanger.Exchange(exchangeCtx, authReq)
	if err != nil {
		if creds.Cleanup != nil {
			entry.cleanupOnce.Do(creds.Cleanup)
		}
		reason := classifyExchangeError(err)
		entry.markFailure(reason)
		r.deleteTicket(ticketID, entry)
		entry.revoke()
		r.recordExchangeFailure(entry, reason)
		return nil, false
	}
	validated, err := validateInjectedHeaders(creds.Headers)
	if err != nil {
		if creds.Cleanup != nil {
			entry.cleanupOnce.Do(creds.Cleanup)
		}
		entry.markFailure("invalid_credentials")
		r.deleteTicket(ticketID, entry)
		entry.revoke()
		r.recordExchangeFailure(entry, "invalid_credentials")
		return nil, false
	}

	now := time.Now()
	entry.mu.Lock()
	if entry.revoked || entry.isExpired(now) {
		if !entry.failed {
			entry.failed = true
			entry.failReason = "ticket_revoked"
		}
		entry.mu.Unlock()
		if creds.Cleanup != nil {
			entry.cleanupOnce.Do(creds.Cleanup)
		}
		r.deleteTicket(ticketID, entry)
		r.recordExchangeFailure(entry, "ticket_revoked")
		return nil, false
	}
	if creds.TTL > 0 {
		credExp := now.Add(creds.TTL).UnixNano()
		if credExp < entry.expiresAtNano.Load() {
			entry.expiresAtNano.Store(credExp)
		}
	}
	entry.resolved = true
	entry.resolvedTarget = sanitizedTarget
	entry.headers = validated
	entry.cleanup = creds.Cleanup
	out := make(map[string]string, len(validated))
	maps.Copy(out, validated)
	entry.mu.Unlock()
	return out, true
}

func (r *relay) recordExchangeFailure(entry *callTicket, reason string) {
	if r.onExchangeFail != nil {
		r.onExchangeFail(entry.client, entry.tool, entry.scope, reason)
	}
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

func (r *relay) lookup(token string) (clientName string, target *url.URL, sanitizedTarget string, preserveAuth, ok bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	entry, found := r.byToken[token]
	if !found {
		return "", nil, "", false, false
	}
	r.lru.MoveToFront(entry.elem)
	return entry.key.client, entry.target.Clone(), entry.sanitizedTarget, entry.preserveMaintenanceAuth, true
}

func (r *relay) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	// A page whose name rebinds to loopback reaches the relay with its own
	// Host header; Bifrost always sends the relay address.
	if req.Host != r.addr {
		http.Error(w, "misdirected request", http.StatusMisdirectedRequest)
		return
	}
	token, subpath, isEndpoint, ok := parseRelayPath(req.URL.Path)
	if !ok {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	if hasDotDotSegment(subpath) {
		http.Error(w, "invalid path", http.StatusBadRequest)
		return
	}
	clientName, target, sanitizedTarget, preserveAuth, found := r.lookup(token)
	if !found {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}

	res := r.resolveCallHeaders(req, clientName, sanitizedTarget, preserveAuth)
	if !res.allowed {
		writeCallCredentialError(w, req.Method == http.MethodPost && !isEndpoint, res.jsonRPCID, res.denyMsg)
		return
	}

	ctx := context.WithValue(req.Context(), relayTargetKey{}, relayRequestTarget{
		token:            token,
		target:           target,
		subpath:          subpath,
		isEndpoint:       isEndpoint,
		isTicketed:       res.isTicketed,
		jsonRPCID:        res.jsonRPCID,
		injectedHeaders:  res.injected,
		stripAuthHeaders: res.stripAuth,
	})
	r.proxy.ServeHTTP(w, req.WithContext(ctx))
}

type callHeaderResolution struct {
	injected   map[string]string
	stripAuth  bool
	isTicketed bool
	jsonRPCID  jsontext.Value
	allowed    bool
	denyMsg    string
}

func (r *relay) resolveCallHeaders(
	req *http.Request,
	clientName, sanitizedTarget string,
	preserveMaintenanceAuth bool,
) callHeaderResolution {
	ticketVals := req.Header.Values(CallTicketHeader)
	req.Header.Del(CallTicketHeader)

	if !r.requireCallTickets {
		return callHeaderResolution{
			stripAuth: r.stripMaintenanceAlways,
			allowed:   true,
		}
	}

	isMaint, jsonRPCID := r.inspectRequest(req)

	if len(ticketVals) > 1 {
		r.log.Warn("mcpguard: relay rejected duplicate call ticket", "client", clientName)
		return callHeaderResolution{
			jsonRPCID: jsonRPCID,
			denyMsg:   "mcp token exchange failed",
		}
	}

	if isMaint {
		if len(ticketVals) == 1 {
			ticket := strings.TrimSpace(ticketVals[0])
			if !r.validateTicketForMaintenance(ticket, clientName, sanitizedTarget) {
				r.log.Warn("mcpguard: relay rejected invalid or expired call ticket", "client", clientName)
				return callHeaderResolution{
					jsonRPCID: jsonRPCID,
					denyMsg:   "mcp token exchange failed",
				}
			}
		}
		strip := r.stripMaintenanceAlways || (r.stripMaintenanceIfNoAuth && !preserveMaintenanceAuth)
		return callHeaderResolution{
			stripAuth: strip,
			jsonRPCID: jsonRPCID,
			allowed:   true,
		}
	}

	if len(ticketVals) == 0 {
		r.log.Warn("mcpguard: relay rejected unticketed call", "client", clientName)
		return callHeaderResolution{
			jsonRPCID: jsonRPCID,
			denyMsg:   "mcp call credential required",
		}
	}
	ticket := strings.TrimSpace(ticketVals[0])
	headers, ok := r.resolveTicket(req.Context(), ticket, clientName, sanitizedTarget)
	if !ok {
		return callHeaderResolution{
			jsonRPCID: jsonRPCID,
			denyMsg:   "mcp token exchange failed",
		}
	}
	return callHeaderResolution{
		injected:   headers,
		stripAuth:  true,
		isTicketed: true,
		jsonRPCID:  jsonRPCID,
		allowed:    true,
	}
}

func (r *relay) inspectRequest(req *http.Request) (isMaint bool, jsonRPCID jsontext.Value) {
	switch req.Method {
	case http.MethodGet, http.MethodHead, http.MethodDelete:
		if req.Body == nil || req.Body == http.NoBody {
			return true, nil
		}
		return inspectMaintenanceBody(req, true)
	case http.MethodPost:
		if req.Body == nil || req.Body == http.NoBody {
			return false, nil
		}
		return inspectMaintenanceBody(req, false)
	default:
		return false, nil
	}
}

func inspectMaintenanceBody(req *http.Request, allowEmpty bool) (bool, jsontext.Value) {
	origBody := req.Body
	limited := io.LimitReader(origBody, maxMaintenanceInspectBytes+1)
	data, err := io.ReadAll(limited)
	if err != nil {
		_ = origBody.Close()
		return false, nil
	}
	if len(data) == 0 {
		_ = origBody.Close()
		req.Body = http.NoBody
		req.ContentLength = 0
		return allowEmpty, nil
	}
	if len(data) > maxMaintenanceInspectBytes {
		// Restore the full stream without closing origBody so large ticketed
		// tool payloads proxy intact while unticketed oversized bodies fail closed.
		req.Body = struct {
			io.Reader
			io.Closer
		}{
			Reader: io.MultiReader(bytes.NewReader(data), origBody),
			Closer: origBody,
		}
		return false, extractJSONRPCID(data)
	}
	_ = origBody.Close()
	req.Body = io.NopCloser(bytes.NewReader(data))
	req.ContentLength = int64(len(data))
	req.TransferEncoding = nil
	if isMaintenanceJSONRPC(data) {
		return true, nil
	}
	return false, extractJSONRPCID(data)
}

func extractJSONRPCID(data []byte) jsontext.Value {
	dec := jsontext.NewDecoder(bytes.NewReader(data))
	tok, err := dec.ReadToken()
	if err != nil || tok.Kind() != '{' {
		return nil
	}
	for {
		keyTok, err := dec.ReadToken()
		if err != nil || keyTok.Kind() == '}' || keyTok.Kind() != '"' {
			return nil
		}
		key := keyTok.String()
		val, err := dec.ReadValue()
		if err != nil {
			return nil
		}
		if key != "id" {
			continue
		}
		trimmed := bytes.TrimSpace(val)
		if len(trimmed) == 0 {
			return nil
		}
		switch trimmed[0] {
		case '"', 'n', '-', '0', '1', '2', '3', '4', '5', '6', '7', '8', '9':
			return bytes.Clone(trimmed)
		default:
			return nil
		}
	}
}

func marshalJSONRPCError(id jsontext.Value, msg string) ([]byte, error) {
	payload := struct {
		JSONRPC string         `json:"jsonrpc"`
		ID      jsontext.Value `json:"id"`
		Error   struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}{
		JSONRPC: "2.0",
		ID:      id,
	}
	payload.Error.Code = jsonRPCTokenExchangeErrorCode
	payload.Error.Message = msg
	return jsonv2.Marshal(payload)
}

// writeCallCredentialError returns a call-scoped failure that never uses HTTP
// 401/403 so Bifrost does not tear down a shared sticky MCP connection when
// one tenant's per-call token exchange fails.
func writeCallCredentialError(w http.ResponseWriter, jsonRPCResponse bool, jsonRPCID jsontext.Value, msg string) {
	if jsonRPCResponse && len(jsonRPCID) > 0 {
		if body, err := marshalJSONRPCError(jsonRPCID, msg); err == nil {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(body)
			return
		}
	}
	http.Error(w, msg, http.StatusBadRequest)
}

func isMaintenanceJSONRPC(body []byte) bool {
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 {
		return false
	}
	if trimmed[0] == '[' {
		var batch []jsontext.Value
		if err := jsonv2.Unmarshal(trimmed, &batch); err != nil || len(batch) == 0 {
			return false
		}
		for _, item := range batch {
			if !isMaintenanceJSONRPCObject(item) {
				return false
			}
		}
		return true
	}
	return isMaintenanceJSONRPCObject(trimmed)
}

func isMaintenanceJSONRPCObject(raw []byte) bool {
	var fields map[string]jsontext.Value
	if err := jsonv2.Unmarshal(raw, &fields); err != nil {
		return false
	}
	var methodRaw jsontext.Value
	var hasMethod bool
	for k, v := range fields {
		if !strings.EqualFold(k, "method") {
			continue
		}
		if k != "method" || hasMethod {
			return false
		}
		methodRaw = v
		hasMethod = true
	}
	if !hasMethod {
		return isJSONRPCClientResponse(fields)
	}
	var method string
	if err := jsonv2.Unmarshal(methodRaw, &method); err != nil {
		return false
	}
	return isMaintenanceJSONRPCMethod(method)
}

func isJSONRPCClientResponse(fields map[string]jsontext.Value) bool {
	var hasID, hasResult, hasError bool
	for k, v := range fields {
		switch {
		case strings.EqualFold(k, "id"):
			if k != "id" {
				return false
			}
			hasID = len(bytes.TrimSpace(v)) > 0
		case strings.EqualFold(k, "result"):
			if k != "result" {
				return false
			}
			hasResult = true
		case strings.EqualFold(k, "error"):
			if k != "error" {
				return false
			}
			hasError = true
		}
	}
	// Allow JSON-RPC 2.0 client responses to server-initiated requests
	// (id plus strictly one of result or error, with no method field).
	return hasID && (hasResult != hasError)
}

func isMaintenanceJSONRPCMethod(method string) bool {
	switch method {
	case "initialize",
		"server/discover",
		"subscriptions/listen",
		"notifications/initialized",
		"notifications/cancelled",
		"notifications/roots/list_changed",
		"ping",
		"tools/list",
		"resources/list",
		"resources/templates/list",
		"prompts/list":
		return true
	default:
		return false
	}
}

func (r *relay) rewriteRequest(pr *httputil.ProxyRequest) {
	rt, ok := pr.In.Context().Value(relayTargetKey{}).(relayRequestTarget)
	if !ok || rt.target == nil {
		return
	}
	pr.Out.URL.Scheme = rt.target.Scheme
	pr.Out.URL.Host = rt.target.Host
	if rt.isEndpoint {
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
	pr.Out.Header.Del(CallTicketHeader)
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
	if !ok {
		return nil
	}
	if rt.isTicketed && (resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden) {
		rewriteUpstreamAuthRejection(resp, rt)
		return nil
	}
	if rt.token != "" && rt.target != nil {
		if mt, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type")); err == nil && strings.EqualFold(mt, "text/event-stream") {
			if strings.TrimSpace(resp.Header.Get("Content-Encoding")) != "" {
				_ = resp.Body.Close()
				return errInvalidSSEEndpoint
			}
			resp.Header.Del("Content-Length")
			resp.ContentLength = -1
			resp.Body = newSSEEndpointRewriter(resp.Body, rt.target, rt.token)
		}
	}
	return nil
}

// rewriteUpstreamAuthRejection turns an upstream 401/403 on a ticketed per-call
// request into a call-scoped error so Bifrost does not tear down the shared
// sticky connection and cancel other tenants' in-flight calls.
func rewriteUpstreamAuthRejection(resp *http.Response, rt relayRequestTarget) {
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxUpstreamDrainBytes))
	_ = resp.Body.Close()
	clear(resp.Header)
	clear(resp.Trailer)
	resp.Trailer = nil

	const msg = "upstream rejected per-call mcp credential"
	if resp.Request.Method == http.MethodPost && !rt.isEndpoint && len(rt.jsonRPCID) > 0 {
		if body, err := marshalJSONRPCError(rt.jsonRPCID, msg); err == nil {
			resp.StatusCode = http.StatusOK
			resp.Status = http.StatusText(http.StatusOK)
			resp.Header.Set("Content-Type", "application/json")
			resp.ContentLength = int64(len(body))
			resp.Body = io.NopCloser(bytes.NewReader(body))
			return
		}
	}
	body := []byte(msg + "\n")
	resp.StatusCode = http.StatusBadRequest
	resp.Status = http.StatusText(http.StatusBadRequest)
	resp.Header.Set("Content-Type", "text/plain; charset=utf-8")
	resp.Header.Set("X-Content-Type-Options", "nosniff")
	resp.ContentLength = int64(len(body))
	resp.Body = io.NopCloser(bytes.NewReader(body))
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

		var pending []*callTicket
		r.ticketMu.Lock()
		r.ticketsClosed = true
		for _, t := range r.tickets {
			pending = append(pending, t)
		}
		clear(r.tickets)
		r.ticketMu.Unlock()
		for _, t := range pending {
			t.revoke()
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
	if a == nil || b == nil {
		return false
	}
	return strings.EqualFold(a.Scheme, b.Scheme) && strings.EqualFold(a.Host, b.Host)
}

func parseRelayPath(rawPath string) (token, subpath string, isEndpoint, ok bool) {
	rest, hasPrefix := strings.CutPrefix(rawPath, relayRoutePrefix)
	if !hasPrefix {
		rest, hasPrefix = strings.CutPrefix(rawPath, relayEndpointPrefix)
		if !hasPrefix {
			return "", "", false, false
		}
		isEndpoint = true
	}
	var tail string
	if idx := strings.IndexByte(rest, '/'); idx >= 0 {
		token = rest[:idx]
		tail = rest[idx:]
	} else {
		token = rest
	}
	if len(token) != relayTokenHexLen || !isLowerHex(token) {
		return "", "", false, false
	}
	return token, tail, isEndpoint, true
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
