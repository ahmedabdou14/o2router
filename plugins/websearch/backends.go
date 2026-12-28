package websearch

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/tidwall/gjson"
	"golang.org/x/text/language"
	"golang.org/x/text/language/display"

	"github.com/ahmedabdou14/o2router/internal/egress"
	"github.com/ahmedabdou14/o2router/plugin"
)

const (
	defaultCooldown429     = 5 * time.Second
	maxCooldownDuration    = 60 * time.Second
	maxSiteFilterDomains   = 5
	maxSearchResponseBytes = 4 << 20
	maxErrorBodyDrainBytes = 4 << 10

	defaultTavilyURL = "https://api.tavily.com/search"
	defaultBraveURL  = "https://api.search.brave.com/res/v1/web/search"
	defaultExaURL    = "https://api.exa.ai/search"

	timeRangeDay   = "day"
	timeRangeWeek  = "week"
	timeRangeMonth = "month"
	timeRangeYear  = "year"
)

// ErrFallback marks a backend error as eligible for failover to the next backend
// in the configured chain. Built-in HTTP backends wrap transport errors, timeouts,
// rejected credentials (401, 403), 429, and 5xx responses with ErrFallback; other
// 4xx errors and context.Canceled stop failover.
var ErrFallback = errors.New("websearch: fallback")

type retryAfterError struct {
	status     int
	retryAfter time.Duration
}

func (e *retryAfterError) Error() string {
	return fmt.Sprintf("search backend HTTP %d: %v", e.status, ErrFallback)
}

func (e *retryAfterError) Unwrap() error { return ErrFallback }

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

// Option customizes websearch.Factory, New, and NewBackendRegistry.
type Option func(*factoryOptions)

type factoryOptions struct {
	backends   map[string]Backend
	backendMWs map[string][]Middleware
	chainMWs   []Middleware
	now        func() time.Time
}

// WithClock overrides the clock used for cooldowns, Retry-After, and date ranges.
func WithClock(now func() time.Time) Option { return func(o *factoryOptions) { o.now = now } }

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
		if mw != nil {
			o.chainMWs = append(o.chainMWs, mw)
		}
	}
}

type registeredBackend struct {
	name, typ string
	vpcSafe   bool
	backend   Backend
}

type backendCooldowns struct {
	mu    sync.Mutex
	until map[string]time.Time
	now   func() time.Time
}

func newBackendCooldowns(now func() time.Time) *backendCooldowns {
	return &backendCooldowns{until: map[string]time.Time{}, now: now}
}

func (c *backendCooldowns) record(name string, dur time.Duration) {
	if name == "" || dur <= 0 {
		return
	}
	deadline := c.now().Add(min(dur, maxCooldownDuration))
	c.mu.Lock()
	if existing, ok := c.until[name]; !ok || deadline.After(existing) {
		c.until[name] = deadline
	}
	c.mu.Unlock()
}

func (c *backendCooldowns) clear(name string) {
	if name != "" {
		c.mu.Lock()
		delete(c.until, name)
		c.mu.Unlock()
	}
}

func (c *backendCooldowns) orderEligible(backends []registeredBackend) []registeredBackend {
	if len(backends) <= 1 {
		return backends
	}
	now := c.now()
	c.mu.Lock()
	ready := make([]registeredBackend, 0, len(backends))
	for _, b := range backends {
		if dl, ok := c.until[b.name]; ok {
			if now.Before(dl) {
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
	now := c.now()
	c.mu.Lock()
	defer c.mu.Unlock()
	var out map[string]time.Time
	for name, dl := range c.until {
		if !now.Before(dl) {
			delete(c.until, name)
			continue
		}
		if out == nil {
			out = make(map[string]time.Time, len(c.until))
		}
		out[name] = dl
	}
	return out
}

// BackendRegistry holds configured search backends, Retry-After cooldowns, and
// the middleware-wrapped failover chain executor.
type BackendRegistry struct {
	backends  map[string]registeredBackend
	cooldowns *backendCooldowns
	chainExec Backend
	now       func() time.Time
}

// NewBackendRegistry validates provider configs, constructs HTTP or SDK backends,
// and applies per-backend and chain middlewares.
func NewBackendRegistry(cfg map[string]ProviderConfig, deps plugin.Deps, opts ...Option) (*BackendRegistry, error) {
	var fopts factoryOptions
	for _, opt := range opts {
		if opt != nil {
			opt(&fopts)
		}
	}
	nowFn := fopts.now
	if nowFn == nil {
		nowFn = time.Now
	}
	for _, name := range slices.Sorted(maps.Keys(fopts.backends)) {
		if _, ok := cfg[name]; !ok {
			return nil, fmt.Errorf("websearch.WithBackend(%q) references unknown search provider", name)
		}
	}
	for _, name := range slices.Sorted(maps.Keys(fopts.backendMWs)) {
		if _, ok := cfg[name]; !ok {
			return nil, fmt.Errorf("websearch.WrapBackend(%q) references unknown search provider", name)
		}
	}
	backends := make(map[string]registeredBackend, len(cfg))
	for name, pc := range cfg {
		typ := strings.ToLower(strings.TrimSpace(pc.Type))
		var b Backend
		var err error
		if typ == "sdk" {
			if b = fopts.backends[name]; b == nil {
				return nil, fmt.Errorf("search_providers[%q]: type sdk requires websearch.WithBackend(%q, ...)", name, name)
			}
		} else {
			client, cerr := newBackendHTTPClient(pc, deps)
			if cerr != nil {
				return nil, fmt.Errorf("search_providers[%q]: %w", name, cerr)
			}
			if b, err = newBuiltinHTTPBackend(name, typ, pc, client, nowFn); err != nil {
				return nil, fmt.Errorf("search_providers[%q]: %w", name, err)
			}
		}
		backends[name] = registeredBackend{name: name, typ: typ, vpcSafe: pc.VPCSafe, backend: applyMiddlewares(b, fopts.backendMWs[name])}
	}
	cooldowns := newBackendCooldowns(nowFn)
	return &BackendRegistry{
		backends:  backends,
		cooldowns: cooldowns,
		chainExec: applyMiddlewares(&chainDispatcher{cooldowns: cooldowns, now: nowFn}, fopts.chainMWs),
		now:       nowFn,
	}, nil
}

// Now returns the current time from the registry clock.
func (r *BackendRegistry) Now() time.Time { return r.now() }

// ProviderNames returns the set of registered search provider names.
func (r *BackendRegistry) ProviderNames() map[string]bool {
	out := make(map[string]bool, len(r.backends))
	for name := range r.backends {
		out[name] = true
	}
	return out
}

// HasProvider reports whether name is a registered search provider.
func (r *BackendRegistry) HasProvider(name string) bool {
	_, ok := r.backends[name]
	return ok
}

// IsVPCSafe reports whether name is registered and marked vpc_safe.
func (r *BackendRegistry) IsVPCSafe(name string) bool {
	b, ok := r.backends[name]
	return ok && b.vpcSafe
}

// HasEligible reports whether at least one backend in chain satisfies vpcOnly.
func (r *BackendRegistry) HasEligible(chain []string, vpcOnly bool) bool {
	return len(r.filterEligible(chain, vpcOnly)) > 0
}

func (r *BackendRegistry) filterEligible(chain []string, vpcOnly bool) []registeredBackend {
	out := make([]registeredBackend, 0, len(chain))
	for _, name := range chain {
		if b, ok := r.backends[name]; ok && (!vpcOnly || b.vpcSafe) {
			out = append(out, b)
		}
	}
	return out
}

// Execute runs req through the eligible backends in chain with failover, cooldown
// ordering, per-attempt live checks, and attempt telemetry callbacks.
func (r *BackendRegistry) Execute(
	ctx context.Context,
	chain []string,
	vpcOnly bool,
	req SearchRequest,
	checkLive func(backendName string, req SearchRequest) (SearchRequest, bool, error),
	onAttempt func(provider string, latency time.Duration, err error),
) (SearchResponse, error) {
	dispatch := &chainDispatch{
		backends:  r.filterEligible(chain, vpcOnly),
		checkLive: checkLive,
		onAttempt: onAttempt,
	}
	return r.chainExec.Search(context.WithValue(ctx, chainDispatchKey{}, dispatch), req)
}

// StatusEntries returns secret-free provider status maps for /api/o2router/status.
func (r *BackendRegistry) StatusEntries() []map[string]any {
	cooldowns := r.cooldowns.activeCooldowns()
	names := slices.Sorted(maps.Keys(r.backends))
	out := make([]map[string]any, 0, len(names))
	for _, name := range names {
		b := r.backends[name]
		entry := map[string]any{"name": b.name, "type": b.typ, "vpc_safe": b.vpcSafe}
		if until, ok := cooldowns[name]; ok {
			entry["cooldown_until"] = until.UTC().Format(time.RFC3339)
		}
		out = append(out, entry)
	}
	return out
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
	var lastErr error
	for _, entry := range c.cooldowns.orderEligible(d.backends) {
		if err := ctx.Err(); err != nil {
			return SearchResponse{}, err
		}
		attemptReq := req
		if d.checkLive != nil {
			var eligible bool
			var err error
			if attemptReq, eligible, err = d.checkLive(entry.name, req); err != nil {
				return SearchResponse{}, err
			}
			if !eligible {
				continue
			}
		}
		start := c.now()
		resp, err := entry.backend.Search(ctx, attemptReq)
		if d.onAttempt != nil {
			d.onAttempt(entry.name, c.now().Sub(start), err)
		}
		if err == nil {
			c.cooldowns.clear(entry.name)
			resp.Provider = entry.name
			return resp, nil
		}
		var ra *retryAfterError
		if errors.As(err, &ra) && ra.retryAfter > 0 {
			c.cooldowns.record(entry.name, ra.retryAfter)
		}
		lastErr = err
		if !errors.Is(err, ErrFallback) || errors.Is(err, context.Canceled) {
			return SearchResponse{}, err
		}
	}
	if lastErr == nil {
		return SearchResponse{}, errors.New("websearch: no search backend available")
	}
	return SearchResponse{}, lastErr
}

func applyMiddlewares(b Backend, mws []Middleware) Backend {
	for _, mw := range slices.Backward(mws) {
		if mw != nil {
			b = mw(b)
		}
	}
	return b
}

func newBackendHTTPClient(pc ProviderConfig, deps plugin.Deps) (*http.Client, error) {
	d := deps
	d.Egress.Timeout = pc.Timeout
	if d.Egress.Timeout <= 0 {
		d.Egress.Timeout = defaultProviderTimeout
	}
	d.Egress.MaxRedirects = 0
	if pc.RequirePrivate || pc.VPCSafe {
		d.Egress.RequirePrivate = true
		d.Egress.ProxyURL = ""
	} else if pc.AllowPrivate {
		d.Egress.AllowPrivate = true
	}
	return d.NewHTTPClient()
}

func parseRetryAfter(header string, status int, now time.Time) time.Duration {
	if raw := strings.TrimSpace(header); raw != "" {
		if dur, ok := parseRetryAfterValue(raw, now); ok {
			return dur
		}
	}
	if status == http.StatusTooManyRequests {
		return defaultCooldown429
	}
	return 0
}

func parseRetryAfterValue(raw string, now time.Time) (time.Duration, bool) {
	if secs, err := strconv.Atoi(raw); err == nil {
		if secs <= 0 {
			return 0, true
		}
		return min(time.Duration(secs)*time.Second, maxCooldownDuration), true
	} else if errors.Is(err, strconv.ErrRange) {
		if strings.HasPrefix(raw, "-") {
			return 0, true
		}
		return maxCooldownDuration, true
	}
	if ts, err := http.ParseTime(raw); err == nil {
		if d := ts.Sub(now); d > 0 {
			return min(d, maxCooldownDuration), true
		}
		return 0, true
	}
	return 0, false
}

func isFailoverStatus(status int) bool {
	switch status {
	case http.StatusUnauthorized, http.StatusForbidden, http.StatusTooManyRequests:
		return true
	default:
		return status >= http.StatusInternalServerError
	}
}

func doSearchHTTP(ctx context.Context, client *http.Client, req *http.Request, nowFn func() time.Time) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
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
	if isFailoverStatus(resp.StatusCode) {
		if ra := parseRetryAfter(resp.Header.Get("Retry-After"), resp.StatusCode, nowFn()); ra > 0 {
			return nil, &retryAfterError{status: resp.StatusCode, retryAfter: ra}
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

func appendSiteFilterQuery(query string, allowed []string) string {
	if len(allowed) == 0 || len(allowed) > maxSiteFilterDomains || strings.Contains(strings.ToLower(query), "site:") {
		return query
	}
	parts := make([]string, 0, len(allowed))
	for _, raw := range allowed {
		if d := normalizeDomain(raw); d != "" {
			parts = append(parts, "site:"+d)
		}
	}
	if len(parts) == 0 {
		return query
	}
	if len(parts) == 1 {
		return query + " " + parts[0]
	}
	return query + " (" + strings.Join(parts, " OR ") + ")"
}

// httpBackend implements all built-in JSON REST search backends (tavily, brave,
// exa, searxng, custom) using one shared HTTP executor and tidwall/gjson extraction.
type httpBackend struct {
	name, baseURL, apiKey string
	headers               map[string]string
	client                *http.Client
	now                   func() time.Time
	buildReq              func(ctx context.Context, b *httpBackend, req SearchRequest) (*http.Request, error)
	resultsPath           string
	titlePath, urlPath    string
	snippetPath, altSnip  string
	datePath, altDate     string
}

func (b *httpBackend) Name() string { return b.name }

func (b *httpBackend) Search(ctx context.Context, req SearchRequest) (SearchResponse, error) {
	httpReq, err := b.buildReq(ctx, b, req)
	if err != nil {
		return SearchResponse{}, err
	}
	body, err := doSearchHTTP(ctx, b.client, httpReq, b.now)
	if err != nil {
		return SearchResponse{}, err
	}
	if !gjson.ValidBytes(body) {
		return SearchResponse{}, fmt.Errorf("decode search response: %w", errors.Join(ErrFallback, errors.New("invalid JSON")))
	}
	arr := gjson.GetBytes(body, b.resultsPath)
	if !arr.IsArray() {
		return SearchResponse{Provider: b.name}, nil
	}
	var out []SearchResult
	arr.ForEach(func(_, item gjson.Result) bool {
		out = append(out, b.extractItem(item))
		return true
	})
	return SearchResponse{Provider: b.name, Results: out}, nil
}

func (b *httpBackend) extractItem(item gjson.Result) SearchResult {
	snip := item.Get(b.snippetPath).String()
	if snip == "" && b.altSnip != "" {
		alt := item.Get(b.altSnip)
		if alt.IsArray() {
			var parts []string
			alt.ForEach(func(_, v gjson.Result) bool { parts = append(parts, v.String()); return true })
			snip = strings.Join(parts, " ")
		} else {
			snip = alt.String()
		}
	}
	pub := ""
	if b.datePath != "" {
		pub = item.Get(b.datePath).String()
	}
	if pub == "" && b.altDate != "" {
		pub = item.Get(b.altDate).String()
	}
	return SearchResult{
		Title:         item.Get(b.titlePath).String(),
		URL:           item.Get(b.urlPath).String(),
		Snippet:       snip,
		PublishedDate: pub,
	}
}

func (b *httpBackend) newRequest(ctx context.Context, method, targetURL string, payload any, authKey, authVal string) (*http.Request, error) {
	var body io.Reader
	if payload != nil {
		raw, err := json.Marshal(payload)
		if err != nil {
			return nil, err
		}
		body = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, targetURL, body)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range b.headers {
		req.Header.Set(k, v)
	}
	if authKey != "" && authVal != "" {
		req.Header.Set(authKey, authVal)
	}
	return req, nil
}

func newBuiltinHTTPBackend(name, typ string, pc ProviderConfig, client *http.Client, nowFn func() time.Time) (Backend, error) {
	b := &httpBackend{
		name: name, apiKey: pc.APIKey, headers: maps.Clone(pc.Headers), client: client, now: nowFn,
		resultsPath: "results", titlePath: "title", urlPath: "url",
	}
	var defaultURL string
	var requireKey, requireURL bool
	switch typ {
	case "tavily":
		defaultURL, requireKey = defaultTavilyURL, true
		b.snippetPath, b.datePath, b.buildReq = "content", "published_date", buildTavilyRequest
	case "brave":
		defaultURL, requireKey = defaultBraveURL, true
		b.resultsPath, b.snippetPath, b.datePath, b.altDate, b.buildReq = "web.results", "description", "page_age", "age", buildBraveRequest
	case "exa":
		defaultURL, requireKey = defaultExaURL, true
		b.snippetPath, b.altSnip, b.datePath, b.buildReq = "text", "highlights", "publishedDate", buildExaRequest
	case "searxng":
		requireURL = true
		b.snippetPath, b.datePath, b.buildReq = "content", "publishedDate", buildSearxngRequest
	case "custom":
		requireURL = true
		if err := configureCustomBackend(b, pc); err != nil {
			return nil, err
		}
	default:
		return nil, fmt.Errorf("unsupported search provider type %q", pc.Type)
	}
	if requireKey && strings.TrimSpace(pc.APIKey) == "" {
		return nil, fmt.Errorf("%s requires api_key", pc.Type)
	}
	if requireURL && strings.TrimSpace(pc.URL) == "" {
		return nil, fmt.Errorf("%s requires url", pc.Type)
	}
	target := strings.TrimSpace(pc.URL)
	if target == "" {
		target = defaultURL
	}
	if err := egress.CheckEndpointURL(target, pc.AllowHTTP); err != nil {
		return nil, err
	}
	if typ == "searxng" {
		target = strings.TrimRight(target, "/")
	}
	b.baseURL = target
	return b, nil
}

func tavilyCountryName(iso2 string) string {
	code := strings.ToUpper(strings.TrimSpace(iso2))
	if code == "UK" {
		code = "GB"
	}
	if len(code) != 2 {
		return ""
	}
	reg, err := language.ParseRegion(code)
	if err != nil {
		return ""
	}
	return strings.ToLower(display.English.Regions().Name(reg))
}

func buildTavilyRequest(ctx context.Context, b *httpBackend, req SearchRequest) (*http.Request, error) {
	payload := map[string]any{jsonKeyQuery: req.Query}
	if req.MaxResults > 0 {
		payload["max_results"] = min(req.MaxResults, hardMaxResults)
	}
	if len(req.AllowedDomains) > 0 {
		payload["include_domains"] = req.AllowedDomains
	}
	if len(req.BlockedDomains) > 0 {
		payload["exclude_domains"] = req.BlockedDomains
	}
	if req.TimeRange != "" {
		payload["time_range"] = req.TimeRange
	}
	if c := tavilyCountryName(req.Country); c != "" {
		payload["country"] = c
	}
	return b.newRequest(ctx, http.MethodPost, b.baseURL, payload, "Authorization", "Bearer "+b.apiKey)
}

func buildBraveRequest(ctx context.Context, b *httpBackend, req SearchRequest) (*http.Request, error) {
	u, err := url.Parse(b.baseURL)
	if err != nil {
		return nil, err
	}
	q := u.Query()
	q.Set("q", appendSiteFilterQuery(req.Query, req.AllowedDomains))
	if req.MaxResults > 0 {
		q.Set("count", strconv.Itoa(min(req.MaxResults, hardMaxResults)))
	}
	if req.Country != "" {
		q.Set("country", strings.ToUpper(req.Country))
	}
	if fresh := map[string]string{timeRangeDay: "pd", timeRangeWeek: "pw", timeRangeMonth: "pm", timeRangeYear: "py"}[strings.ToLower(strings.TrimSpace(req.TimeRange))]; fresh != "" {
		q.Set("freshness", fresh)
	}
	u.RawQuery = q.Encode()
	return b.newRequest(ctx, http.MethodGet, u.String(), nil, "X-Subscription-Token", b.apiKey)
}

func buildExaRequest(ctx context.Context, b *httpBackend, req SearchRequest) (*http.Request, error) {
	payload := map[string]any{jsonKeyQuery: req.Query, "contents": map[string]any{"text": map[string]any{"maxCharacters": maxSnippetBytes}}}
	if req.MaxResults > 0 {
		payload["numResults"] = min(req.MaxResults, hardMaxResults)
	}
	if len(req.AllowedDomains) > 0 {
		payload["includeDomains"] = req.AllowedDomains
	}
	if len(req.BlockedDomains) > 0 {
		payload["excludeDomains"] = req.BlockedDomains
	}
	utc := b.now().UTC()
	var start time.Time
	switch strings.ToLower(strings.TrimSpace(req.TimeRange)) {
	case timeRangeDay:
		start = utc.AddDate(0, 0, -1)
	case timeRangeWeek:
		start = utc.AddDate(0, 0, -7)
	case timeRangeMonth:
		start = utc.AddDate(0, -1, 0)
	case timeRangeYear:
		start = utc.AddDate(-1, 0, 0)
	}
	if !start.IsZero() {
		payload["startPublishedDate"] = start.Format(time.RFC3339)
	}
	return b.newRequest(ctx, http.MethodPost, b.baseURL, payload, "x-api-key", b.apiKey)
}

func buildSearxngRequest(ctx context.Context, b *httpBackend, req SearchRequest) (*http.Request, error) {
	endpoint := b.baseURL
	if !strings.HasSuffix(endpoint, "/search") {
		endpoint += "/search"
	}
	u, err := url.Parse(endpoint)
	if err != nil {
		return nil, err
	}
	q := u.Query()
	q.Set("q", appendSiteFilterQuery(req.Query, req.AllowedDomains))
	q.Set("format", "json")
	if req.TimeRange != "" {
		q.Set("time_range", req.TimeRange)
	}
	u.RawQuery = q.Encode()
	var ak, av string
	if b.apiKey != "" {
		ak, av = "Authorization", "Bearer "+b.apiKey
	}
	return b.newRequest(ctx, http.MethodGet, u.String(), nil, ak, av)
}

func configureCustomBackend(b *httpBackend, pc ProviderConfig) error {
	method := strings.ToUpper(strings.TrimSpace(pc.Method))
	if method == "" {
		method = http.MethodGet
	}
	if method != http.MethodGet && method != http.MethodPost {
		return fmt.Errorf("custom provider unsupported method %q", pc.Method)
	}
	auth := strings.ToLower(strings.TrimSpace(pc.Auth))
	if auth == "" {
		auth = "none"
	}
	if auth != "none" && auth != "bearer" && auth != "header" && auth != jsonKeyQuery {
		return fmt.Errorf("custom provider unsupported auth %q", pc.Auth)
	}
	queryParam := firstNonEmpty(pc.QueryParam, "q")
	b.resultsPath = firstNonEmpty(pc.ResultsPath, "results")
	b.titlePath = firstNonEmpty(pc.TitlePath, "title")
	b.urlPath = firstNonEmpty(pc.URLPath, "url")
	b.snippetPath = firstNonEmpty(pc.SnippetPath, "snippet")
	b.datePath = pc.DatePath
	b.buildReq = func(ctx context.Context, hb *httpBackend, req SearchRequest) (*http.Request, error) {
		return buildCustomRequest(ctx, hb, method, auth, queryParam, req)
	}
	return nil
}

func firstNonEmpty(v, fallback string) string {
	if strings.TrimSpace(v) != "" {
		return v
	}
	return fallback
}

func buildCustomRequest(ctx context.Context, hb *httpBackend, method, auth, queryParam string, req SearchRequest) (*http.Request, error) {
	u, err := url.Parse(hb.baseURL)
	if err != nil {
		return nil, err
	}
	q := u.Query()
	if auth == jsonKeyQuery && hb.apiKey != "" {
		q.Set("api_key", hb.apiKey)
	}
	var payload any
	if method == http.MethodPost {
		payload = buildCustomPOSTPayload(queryParam, req)
	} else {
		setCustomGETParams(q, queryParam, req)
	}
	u.RawQuery = q.Encode()
	ak, av := customAuthHeader(auth, hb.apiKey, hb.headers)
	return hb.newRequest(ctx, method, u.String(), payload, ak, av)
}

func buildCustomPOSTPayload(queryParam string, req SearchRequest) map[string]any {
	p := map[string]any{queryParam: req.Query}
	if req.MaxResults > 0 {
		p["max_results"] = min(req.MaxResults, hardMaxResults)
	}
	if len(req.AllowedDomains) > 0 {
		p["allowed_domains"] = req.AllowedDomains
	}
	if len(req.BlockedDomains) > 0 {
		p["blocked_domains"] = req.BlockedDomains
	}
	if req.TimeRange != "" {
		p["time_range"] = req.TimeRange
	}
	if req.Country != "" {
		p["country"] = req.Country
	}
	return p
}

func setCustomGETParams(q url.Values, queryParam string, req SearchRequest) {
	q.Set(queryParam, req.Query)
	if req.MaxResults > 0 {
		q.Set("max_results", strconv.Itoa(min(req.MaxResults, hardMaxResults)))
	}
	if req.TimeRange != "" {
		q.Set("time_range", req.TimeRange)
	}
	if req.Country != "" {
		q.Set("country", req.Country)
	}
	if len(req.AllowedDomains) > 0 {
		q.Set("allowed_domains", strings.Join(req.AllowedDomains, ","))
	}
	if len(req.BlockedDomains) > 0 {
		q.Set("blocked_domains", strings.Join(req.BlockedDomains, ","))
	}
}

func customAuthHeader(auth, apiKey string, headers map[string]string) (string, string) {
	if apiKey == "" {
		return "", ""
	}
	switch auth {
	case "bearer":
		return "Authorization", "Bearer " + apiKey
	case "header":
		if headers["X-API-Key"] == "" {
			return "X-API-Key", apiKey
		}
	}
	return "", ""
}
