package websearch

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/tidwall/gjson"
)

type customBackend struct {
	name        string
	baseURL     string
	method      string
	auth        string
	apiKey      string
	queryParam  string
	resultsPath string
	titlePath   string
	urlPath     string
	snippetPath string
	datePath    string
	headers     map[string]string
	client      *http.Client
	now         func() time.Time
}

func newCustomBackend(name string, pc ProviderConfig, client *http.Client, nowFn func() time.Time) (Backend, error) {
	if strings.TrimSpace(pc.URL) == "" {
		return nil, errors.New("custom provider requires url")
	}
	base, err := resolveAndCheckBackendURL(pc.URL, "", pc)
	if err != nil {
		return nil, err
	}
	method := strings.ToUpper(strings.TrimSpace(pc.Method))
	if method == "" {
		method = http.MethodGet
	}
	if method != http.MethodGet && method != http.MethodPost {
		return nil, fmt.Errorf("custom provider unsupported method %q", pc.Method)
	}
	auth := strings.ToLower(strings.TrimSpace(pc.Auth))
	if auth == "" {
		auth = "none"
	}
	switch auth {
	case "none", "bearer", "header", jsonKeyQuery:
	default:
		return nil, fmt.Errorf("custom provider unsupported auth %q", pc.Auth)
	}
	return &customBackend{
		name:        name,
		baseURL:     base,
		method:      method,
		auth:        auth,
		apiKey:      pc.APIKey,
		queryParam:  defaultStr(pc.QueryParam, "q"),
		resultsPath: defaultStr(pc.ResultsPath, "results"),
		titlePath:   defaultStr(pc.TitlePath, "title"),
		urlPath:     defaultStr(pc.URLPath, "url"),
		snippetPath: defaultStr(pc.SnippetPath, "snippet"),
		datePath:    pc.DatePath,
		headers:     maps.Clone(pc.Headers),
		client:      client,
		now:         nowFn,
	}, nil
}

func (b *customBackend) Name() string { return b.name }

func (b *customBackend) Search(ctx context.Context, req SearchRequest) (SearchResponse, error) {
	httpReq, err := b.buildRequest(ctx, req)
	if err != nil {
		return SearchResponse{}, err
	}
	body, err := doSearchHTTP(ctx, b.client, httpReq, b.now)
	if err != nil {
		return SearchResponse{}, err
	}
	if !gjson.ValidBytes(body) {
		return SearchResponse{}, fmt.Errorf("decode custom search response: %w", errors.Join(ErrFallback, errors.New("invalid JSON")))
	}
	arr := gjson.GetBytes(body, b.resultsPath)
	if !arr.IsArray() {
		return SearchResponse{Provider: b.name}, nil
	}
	var out []SearchResult
	arr.ForEach(func(_, item gjson.Result) bool {
		res := SearchResult{
			Title:   item.Get(b.titlePath).String(),
			URL:     item.Get(b.urlPath).String(),
			Snippet: item.Get(b.snippetPath).String(),
		}
		if b.datePath != "" {
			res.PublishedDate = item.Get(b.datePath).String()
		}
		out = append(out, res)
		return true
	})
	return SearchResponse{Provider: b.name, Results: out}, nil
}

func (b *customBackend) buildRequest(ctx context.Context, req SearchRequest) (*http.Request, error) {
	u, err := url.Parse(b.baseURL)
	if err != nil {
		return nil, err
	}
	if b.auth == jsonKeyQuery && b.apiKey != "" {
		q := u.Query()
		q.Set("api_key", b.apiKey)
		u.RawQuery = q.Encode()
	}

	httpReq, err := b.buildMethodRequest(ctx, u, req)
	if err != nil {
		return nil, err
	}
	b.applyAuthHeader(httpReq)
	return httpReq, nil
}

func (b *customBackend) buildMethodRequest(ctx context.Context, u *url.URL, req SearchRequest) (*http.Request, error) {
	if b.method == http.MethodPost {
		return newJSONPostRequest(ctx, u.String(), b.buildPostPayload(req), b.headers)
	}
	q := u.Query()
	q.Set(b.queryParam, req.Query)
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
	u.RawQuery = q.Encode()
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, err
	}
	httpReq.Header.Set("Accept", "application/json")
	applyExtraHeaders(httpReq, b.headers)
	return httpReq, nil
}

func (b *customBackend) buildPostPayload(req SearchRequest) map[string]any {
	payload := map[string]any{b.queryParam: req.Query}
	if req.MaxResults > 0 {
		payload["max_results"] = min(req.MaxResults, hardMaxResults)
	}
	if len(req.AllowedDomains) > 0 {
		payload["allowed_domains"] = req.AllowedDomains
	}
	if len(req.BlockedDomains) > 0 {
		payload["blocked_domains"] = req.BlockedDomains
	}
	if req.TimeRange != "" {
		payload["time_range"] = req.TimeRange
	}
	if req.Country != "" {
		payload["country"] = req.Country
	}
	return payload
}

func (b *customBackend) applyAuthHeader(req *http.Request) {
	if b.apiKey == "" {
		return
	}
	switch b.auth {
	case "bearer":
		req.Header.Set("Authorization", "Bearer "+b.apiKey)
	case "header":
		if req.Header.Get("X-API-Key") == "" {
			req.Header.Set("X-API-Key", b.apiKey)
		}
	}
}

func defaultStr(v, fallback string) string {
	if strings.TrimSpace(v) != "" {
		return v
	}
	return fallback
}
