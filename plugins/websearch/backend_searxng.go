package websearch

import (
	"context"
	"errors"
	"maps"
	"net/http"
	"net/url"
	"strings"
	"time"
)

type searxngBackend struct {
	name    string
	baseURL string
	apiKey  string
	headers map[string]string
	client  *http.Client
	now     func() time.Time
}

func newSearXNGBackend(name string, pc ProviderConfig, client *http.Client, nowFn func() time.Time) (Backend, error) {
	if strings.TrimSpace(pc.URL) == "" {
		return nil, errors.New("searxng requires url")
	}
	base, err := resolveAndCheckBackendURL(pc.URL, "", pc)
	if err != nil {
		return nil, err
	}
	return &searxngBackend{
		name:    name,
		baseURL: strings.TrimRight(base, "/"),
		apiKey:  pc.APIKey,
		headers: maps.Clone(pc.Headers),
		client:  client,
		now:     nowFn,
	}, nil
}

func (b *searxngBackend) Name() string { return b.name }

func (b *searxngBackend) Search(ctx context.Context, req SearchRequest) (SearchResponse, error) {
	endpoint := b.baseURL
	if !strings.HasSuffix(endpoint, "/search") {
		endpoint += "/search"
	}
	u, err := url.Parse(endpoint)
	if err != nil {
		return SearchResponse{}, err
	}
	q := u.Query()
	q.Set("q", appendSiteFilterQuery(req.Query, req.AllowedDomains))
	q.Set("format", "json")
	if req.TimeRange != "" {
		q.Set("time_range", req.TimeRange)
	}
	u.RawQuery = q.Encode()

	httpReq, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return SearchResponse{}, err
	}
	httpReq.Header.Set("Accept", "application/json")
	if b.apiKey != "" {
		httpReq.Header.Set("Authorization", "Bearer "+b.apiKey)
	}
	applyExtraHeaders(httpReq, b.headers)

	body, err := doSearchHTTP(ctx, b.client, httpReq, b.now)
	if err != nil {
		return SearchResponse{}, err
	}
	var decoded struct {
		Results []struct {
			Title         string `json:"title"`
			URL           string `json:"url"`
			Content       string `json:"content"`
			PublishedDate string `json:"publishedDate"`
		} `json:"results"`
	}
	if err := decodeSearchJSON(body, &decoded); err != nil {
		return SearchResponse{}, err
	}
	out := make([]SearchResult, 0, len(decoded.Results))
	for _, r := range decoded.Results {
		out = append(out, SearchResult{
			Title:         r.Title,
			URL:           r.URL,
			Snippet:       r.Content,
			PublishedDate: r.PublishedDate,
		})
	}
	return SearchResponse{Provider: b.name, Results: out}, nil
}
