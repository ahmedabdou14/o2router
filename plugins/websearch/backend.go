package websearch

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ahmedabdou14/o2router/internal/egress"
	"github.com/ahmedabdou14/o2router/plugin"
)

const (
	defaultCooldown429   = 5 * time.Second
	maxCooldownDuration  = 60 * time.Second
	maxSiteFilterDomains = 5

	timeRangeDay   = "day"
	timeRangeWeek  = "week"
	timeRangeMonth = "month"
	timeRangeYear  = "year"
)

// ErrFallback marks a backend error as eligible for failover to the next backend
// in the configured chain. Built-in HTTP backends wrap transport errors, timeouts,
// 429, and 5xx responses with ErrFallback; other 4xx errors and context.Canceled
// stop failover.
var ErrFallback = errors.New("websearch: fallback")

type retryAfterError struct {
	status     int
	retryAfter time.Duration
}

func (e *retryAfterError) Error() string {
	if e.retryAfter > 0 {
		return fmt.Sprintf("search backend HTTP %d (retry after %s): %v", e.status, e.retryAfter, ErrFallback)
	}
	return fmt.Sprintf("search backend HTTP %d: %v", e.status, ErrFallback)
}

func (e *retryAfterError) Unwrap() error { return ErrFallback }

type backendCooldowns struct {
	mu    sync.Mutex
	until map[string]time.Time
	now   func() time.Time
}

func newBackendCooldowns(now func() time.Time) *backendCooldowns {
	if now == nil {
		now = time.Now
	}
	return &backendCooldowns{
		until: map[string]time.Time{},
		now:   now,
	}
}

func (c *backendCooldowns) record(name string, dur time.Duration) {
	if c == nil || name == "" || dur <= 0 {
		return
	}
	if dur > maxCooldownDuration {
		dur = maxCooldownDuration
	}
	deadline := c.now().Add(dur)
	c.mu.Lock()
	if existing, ok := c.until[name]; !ok || deadline.After(existing) {
		c.until[name] = deadline
	}
	c.mu.Unlock()
}

func (c *backendCooldowns) clear(name string) {
	if c == nil || name == "" {
		return
	}
	c.mu.Lock()
	delete(c.until, name)
	c.mu.Unlock()
}

// orderEligible skips cooled backends while at least one healthy backend remains
// in the chain; if every backend is cooled down, it preserves the original order.
func (c *backendCooldowns) orderEligible(backends []registeredBackend) []registeredBackend {
	if c == nil || len(backends) <= 1 {
		return backends
	}
	now := c.now()
	c.mu.Lock()
	ready := make([]registeredBackend, 0, len(backends))
	for _, b := range backends {
		if deadline, ok := c.until[b.name]; ok {
			if now.Before(deadline) {
				continue
			}
			delete(c.until, b.name)
		}
		ready = append(ready, b)
	}
	c.mu.Unlock()
	if len(ready) == 0 {
		return backends
	}
	return ready
}

func (c *backendCooldowns) activeCooldowns() map[string]time.Time {
	if c == nil {
		return nil
	}
	now := c.now()
	c.mu.Lock()
	defer c.mu.Unlock()
	var out map[string]time.Time
	for name, deadline := range c.until {
		if !now.Before(deadline) {
			delete(c.until, name)
			continue
		}
		if out == nil {
			out = make(map[string]time.Time, len(c.until))
		}
		out[name] = deadline
	}
	return out
}

func parseRetryAfter(header string, status int, now time.Time) time.Duration {
	if raw := strings.TrimSpace(header); raw != "" {
		if d, ok := parseRetryAfterHeader(raw, now); ok {
			return d
		}
	}
	if status == http.StatusTooManyRequests {
		return defaultCooldown429
	}
	return 0
}

func parseRetryAfterHeader(raw string, now time.Time) (time.Duration, bool) {
	secs, err := strconv.Atoi(raw)
	if err == nil {
		if secs <= 0 {
			return 0, true
		}
		maxSecs := int(maxCooldownDuration / time.Second)
		if secs > maxSecs {
			return maxCooldownDuration, true
		}
		return time.Duration(secs) * time.Second, true
	}
	if errors.Is(err, strconv.ErrRange) {
		if strings.HasPrefix(raw, "-") {
			return 0, true
		}
		return maxCooldownDuration, true
	}
	if ts, err := http.ParseTime(raw); err == nil {
		return clampRetryAfterDuration(ts.Sub(now)), true
	}
	return 0, false
}

func clampRetryAfterDuration(d time.Duration) time.Duration {
	if d <= 0 {
		return 0
	}
	return min(d, maxCooldownDuration)
}

func appendSiteFilterQuery(query string, allowed []string) string {
	if len(allowed) == 0 || len(allowed) > maxSiteFilterDomains {
		return query
	}
	if strings.Contains(strings.ToLower(query), "site:") {
		return query
	}
	parts := make([]string, 0, len(allowed))
	for _, raw := range allowed {
		d := normalizeDomain(raw)
		if d == "" {
			continue
		}
		parts = append(parts, "site:"+d)
	}
	switch len(parts) {
	case 0:
		return query
	case 1:
		return query + " " + parts[0]
	default:
		return query + " (" + strings.Join(parts, " OR ") + ")"
	}
}

// SearchRequest describes one gateway-managed web search invocation.
type SearchRequest struct {
	Query          string
	MaxResults     int
	AllowedDomains []string
	BlockedDomains []string
	Country        string // optional ISO-3166-1 alpha-2, best-effort
	TimeRange      string // "", "day", "week", "month", "year"
}

// SearchResult is one normalized search hit returned by a Backend.
type SearchResult struct {
	Title         string `json:"title"`
	URL           string `json:"url"`
	Snippet       string `json:"snippet"`
	PublishedDate string `json:"published_date,omitempty"`
}

// SearchResponse holds the results returned by one Backend.
type SearchResponse struct {
	Provider string
	Results  []SearchResult
}

// Backend executes a gateway-managed web search. Implementations must honor
// ctx.Done() promptly and return ctx.Err() on cancellation or timeout.
type Backend interface {
	Name() string
	Search(ctx context.Context, req SearchRequest) (SearchResponse, error)
}

// Middleware wraps a Backend (for logging, caching, custom auth, or result filtering).
type Middleware func(next Backend) Backend

// Option customizes websearch.Factory.
type Option func(*factoryOptions)

type factoryOptions struct {
	backends   map[string]Backend
	backendMWs map[string][]Middleware
	chainMWs   []Middleware
	now        func() time.Time
}

// WithClock overrides the clock used for cooldowns, Retry-After parsing, and
// date-range computation. Defaults to time.Now.
func WithClock(now func() time.Time) Option {
	return func(o *factoryOptions) {
		o.now = now
	}
}

// WithBackend registers a Go SDK Backend for a configured type: sdk provider.
func WithBackend(name string, b Backend) Option {
	return func(o *factoryOptions) {
		if o.backends == nil {
			o.backends = map[string]Backend{}
		}
		o.backends[name] = b
	}
}

// WrapBackend wraps one named backend (built-in or SDK) with middleware.
func WrapBackend(name string, mw Middleware) Option {
	return func(o *factoryOptions) {
		if mw == nil {
			return
		}
		if o.backendMWs == nil {
			o.backendMWs = map[string][]Middleware{}
		}
		o.backendMWs[name] = append(o.backendMWs[name], mw)
	}
}

// WrapChain wraps the resolved failover chain as a single Backend.
func WrapChain(mw Middleware) Option {
	return func(o *factoryOptions) {
		if mw == nil {
			return
		}
		o.chainMWs = append(o.chainMWs, mw)
	}
}

type registeredBackend struct {
	name    string
	typ     string
	vpcSafe bool
	backend Backend
}

type chainDispatchKey struct{}

type chainDispatch struct {
	backends  []registeredBackend
	checkLive func(backendName string, req SearchRequest) (SearchRequest, bool, error)
	onAttempt func(provider string, latency time.Duration, err error)
}

type chainDispatcher struct {
	cooldowns *backendCooldowns
	now       func() time.Time
}

func (c *chainDispatcher) Name() string { return "chain" }

func (c *chainDispatcher) Search(ctx context.Context, req SearchRequest) (SearchResponse, error) {
	d, _ := ctx.Value(chainDispatchKey{}).(*chainDispatch)
	if d == nil || len(d.backends) == 0 {
		return SearchResponse{}, errors.New("websearch: no search backend available")
	}
	nowFn := c.now
	if nowFn == nil {
		nowFn = time.Now
	}
	candidates := d.backends
	if c.cooldowns != nil {
		candidates = c.cooldowns.orderEligible(d.backends)
	}
	var lastErr error
	for _, entry := range candidates {
		resp, skipped, stop, err := c.runCandidate(ctx, d, entry, req, nowFn)
		if skipped {
			continue
		}
		if err == nil {
			return resp, nil
		}
		lastErr = err
		if stop {
			return SearchResponse{}, err
		}
	}
	if lastErr == nil {
		return SearchResponse{}, errors.New("websearch: no search backend available")
	}
	return SearchResponse{}, lastErr
}

func (c *chainDispatcher) runCandidate(
	ctx context.Context,
	d *chainDispatch,
	entry registeredBackend,
	req SearchRequest,
	nowFn func() time.Time,
) (resp SearchResponse, skipped, stop bool, err error) {
	if err := ctx.Err(); err != nil {
		return SearchResponse{}, false, true, err
	}
	attemptReq := req
	if d.checkLive != nil {
		narrowed, eligible, err := d.checkLive(entry.name, req)
		if err != nil {
			return SearchResponse{}, false, true, err
		}
		if !eligible {
			return SearchResponse{}, true, false, nil
		}
		attemptReq = narrowed
	}
	start := nowFn()
	resp, err = entry.backend.Search(ctx, attemptReq)
	if d.onAttempt != nil {
		d.onAttempt(entry.name, nowFn().Sub(start), err)
	}
	if err == nil {
		if c.cooldowns != nil {
			c.cooldowns.clear(entry.name)
		}
		resp.Provider = entry.name
		return resp, false, false, nil
	}
	var ra *retryAfterError
	if c.cooldowns != nil && errors.As(err, &ra) && ra.retryAfter > 0 {
		c.cooldowns.record(entry.name, ra.retryAfter)
	}
	return SearchResponse{}, false, !errors.Is(err, ErrFallback) || errors.Is(err, context.Canceled), err
}

func applyMiddlewares(b Backend, mws []Middleware) Backend {
	for _, mw := range slices.Backward(mws) {
		if mw != nil {
			b = mw(b)
		}
	}
	return b
}

func buildRegisteredBackends(cfg map[string]ProviderConfig, deps plugin.Deps, opts factoryOptions, nowFn func() time.Time) (map[string]registeredBackend, error) {
	for _, name := range sortedMapKeys(opts.backends) {
		if _, ok := cfg[name]; !ok {
			return nil, fmt.Errorf("websearch.WithBackend(%q) references unknown search provider", name)
		}
	}
	for _, name := range sortedMapKeys(opts.backendMWs) {
		if _, ok := cfg[name]; !ok {
			return nil, fmt.Errorf("websearch.WrapBackend(%q) references unknown search provider", name)
		}
	}
	out := make(map[string]registeredBackend, len(cfg))
	for name, pc := range cfg {
		entry, err := buildOneBackend(name, pc, deps, opts, nowFn)
		if err != nil {
			return nil, fmt.Errorf("search_providers[%q]: %w", name, err)
		}
		out[name] = entry
	}
	return out, nil
}

func sortedMapKeys[V any](m map[string]V) []string {
	if len(m) == 0 {
		return nil
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

func buildOneBackend(name string, pc ProviderConfig, deps plugin.Deps, opts factoryOptions, nowFn func() time.Time) (registeredBackend, error) {
	typ := strings.ToLower(strings.TrimSpace(pc.Type))
	if typ == "sdk" {
		b := opts.backends[name]
		if b == nil {
			return registeredBackend{}, fmt.Errorf("type sdk requires websearch.WithBackend(%q, ...)", name)
		}
		b = applyMiddlewares(b, opts.backendMWs[name])
		return registeredBackend{
			name:    name,
			typ:     typ,
			vpcSafe: pc.VPCSafe,
			backend: b,
		}, nil
	}

	client, err := newBackendHTTPClient(pc, deps)
	if err != nil {
		return registeredBackend{}, err
	}
	b, err := newBuiltinHTTPBackend(name, typ, pc, client, nowFn)
	if err != nil {
		return registeredBackend{}, err
	}
	b = applyMiddlewares(b, opts.backendMWs[name])
	return registeredBackend{
		name:    name,
		typ:     typ,
		vpcSafe: pc.VPCSafe,
		backend: b,
	}, nil
}

func resolveAndCheckBackendURL(raw, defaultURL string, pc ProviderConfig) (string, error) {
	target := strings.TrimSpace(raw)
	if target == "" {
		target = defaultURL
	}
	allowHTTP := pc.AllowHTTP || pc.RequirePrivate || pc.VPCSafe
	if err := egress.CheckEndpointURL(target, allowHTTP); err != nil {
		return "", err
	}
	return target, nil
}

func newBackendHTTPClient(pc ProviderConfig, deps plugin.Deps) (*http.Client, error) {
	d := deps
	timeout := pc.Timeout
	if timeout <= 0 {
		timeout = defaultProviderTimeout
	}
	d.Egress.Timeout = timeout
	d.Egress.MaxRedirects = 0
	if pc.RequirePrivate || pc.VPCSafe {
		d.Egress.RequirePrivate = true
		d.Egress.ProxyURL = ""
	} else if pc.AllowPrivate {
		d.Egress.AllowPrivate = true
	}
	return d.NewHTTPClient()
}

func newBuiltinHTTPBackend(name, typ string, pc ProviderConfig, client *http.Client, nowFn func() time.Time) (Backend, error) {
	switch typ {
	case "searxng":
		return newSearXNGBackend(name, pc, client, nowFn)
	case "brave":
		return newBraveBackend(name, pc, client, nowFn)
	case "tavily":
		return newTavilyBackend(name, pc, client, nowFn)
	case "exa":
		return newExaBackend(name, pc, client, nowFn)
	case "custom":
		return newCustomBackend(name, pc, client, nowFn)
	default:
		return nil, fmt.Errorf("unsupported search provider type %q", pc.Type)
	}
}

const (
	maxSearchResponseBytes = 4 << 20
	maxErrorBodyDrainBytes = 4 << 10
)

func doSearchHTTP(ctx context.Context, client *http.Client, req *http.Request, nowFn func() time.Time) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if nowFn == nil {
		nowFn = time.Now
	}
	resp, err := client.Do(req)
	if err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(ctx.Err(), context.Canceled) {
			return nil, context.Canceled
		}
		return nil, fmt.Errorf("search http request failed: %w", errors.Join(ErrFallback, err))
	}
	defer func() {
		_, _ = io.CopyN(io.Discard, resp.Body, maxErrorBodyDrainBytes)
		_ = resp.Body.Close()
	}()

	if resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= http.StatusInternalServerError {
		if retryAfter := parseRetryAfter(resp.Header.Get("Retry-After"), resp.StatusCode, nowFn()); retryAfter > 0 {
			return nil, &retryAfterError{status: resp.StatusCode, retryAfter: retryAfter}
		}
		return nil, fmt.Errorf("search backend HTTP %d: %w", resp.StatusCode, ErrFallback)
	}
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return nil, fmt.Errorf("search backend HTTP %d", resp.StatusCode)
	}

	body, readErr := egress.ReadAllLimit(resp.Body, maxSearchResponseBytes)
	if readErr != nil {
		if errors.Is(readErr, context.Canceled) || errors.Is(ctx.Err(), context.Canceled) {
			return nil, context.Canceled
		}
		return nil, fmt.Errorf("read search response: %w", errors.Join(ErrFallback, readErr))
	}
	return body, nil
}

func decodeSearchJSON(body []byte, dst any) error {
	if err := json.Unmarshal(body, dst); err != nil {
		return fmt.Errorf("decode search response: %w", errors.Join(ErrFallback, err))
	}
	return nil
}

func newJSONPostRequest(ctx context.Context, targetURL string, payload any, headers map[string]string) (*http.Request, error) {
	raw, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, targetURL, bytes.NewReader(raw))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	return req, nil
}

func applyExtraHeaders(req *http.Request, headers map[string]string) {
	for k, v := range headers {
		req.Header.Set(k, v)
	}
}
