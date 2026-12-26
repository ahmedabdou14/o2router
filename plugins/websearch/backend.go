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
	"strings"

	"github.com/ahmedabdou14/o2router/plugin"
)

// ErrFallback marks a backend error as eligible for failover to the next backend
// in the configured chain. Built-in HTTP backends wrap transport errors, timeouts,
// 429, and 5xx responses with ErrFallback; other 4xx errors and context.Canceled
// stop failover.
var ErrFallback = errors.New("websearch: fallback")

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

type chainBackend struct {
	backends []registeredBackend
}

func (c *chainBackend) Name() string {
	if len(c.backends) == 0 {
		return ""
	}
	return c.backends[0].name
}

func (c *chainBackend) Search(ctx context.Context, req SearchRequest) (SearchResponse, error) {
	var lastErr error
	for _, entry := range c.backends {
		if err := ctx.Err(); err != nil {
			return SearchResponse{}, err
		}
		resp, err := entry.backend.Search(ctx, req)
		if err == nil {
			if resp.Provider == "" {
				resp.Provider = entry.name
			}
			return resp, nil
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

func buildRegisteredBackends(cfg map[string]ProviderConfig, deps plugin.Deps, opts factoryOptions) (map[string]registeredBackend, error) {
	out := make(map[string]registeredBackend, len(cfg))
	for name, pc := range cfg {
		entry, err := buildOneBackend(name, pc, deps, opts)
		if err != nil {
			return nil, fmt.Errorf("search_providers[%q]: %w", name, err)
		}
		out[name] = entry
	}
	return out, nil
}

func buildOneBackend(name string, pc ProviderConfig, deps plugin.Deps, opts factoryOptions) (registeredBackend, error) {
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
	b, err := newBuiltinHTTPBackend(name, typ, pc, client)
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

func newBuiltinHTTPBackend(name, typ string, pc ProviderConfig, client *http.Client) (Backend, error) {
	switch typ {
	case "searxng":
		return newSearXNGBackend(name, pc, client)
	case "brave":
		return newBraveBackend(name, pc, client)
	case "tavily":
		return newTavilyBackend(name, pc, client)
	case "exa":
		return newExaBackend(name, pc, client)
	case "custom":
		return newCustomBackend(name, pc, client)
	default:
		return nil, fmt.Errorf("unsupported search provider type %q", pc.Type)
	}
}

const maxSearchResponseBytes = 4 << 20

func doSearchHTTP(ctx context.Context, client *http.Client, req *http.Request) ([]byte, error) {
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
	defer func() { _ = resp.Body.Close() }()

	body, readErr := io.ReadAll(io.LimitReader(resp.Body, maxSearchResponseBytes))
	if readErr != nil {
		if errors.Is(readErr, context.Canceled) || errors.Is(ctx.Err(), context.Canceled) {
			return nil, context.Canceled
		}
		return nil, fmt.Errorf("read search response: %w", errors.Join(ErrFallback, readErr))
	}

	if resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= http.StatusInternalServerError {
		return nil, fmt.Errorf("search backend HTTP %d: %w", resp.StatusCode, ErrFallback)
	}
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return nil, fmt.Errorf("search backend HTTP %d", resp.StatusCode)
	}
	return body, nil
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
