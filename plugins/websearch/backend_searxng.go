package websearch

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"net/url"
	"strings"
)

type searxngBackend struct {
	name    string
	baseURL string
	apiKey  string
	headers map[string]string
	client  *http.Client
}

func newSearXNGBackend(name string, pc ProviderConfig, client *http.Client) (Backend, error) {
	base := strings.TrimRight(strings.TrimSpace(pc.URL), "/")
	if base == "" {
		return nil, errors.New("searxng requires url")
	}
	return &searxngBackend{
		name:    name,
		baseURL: base,
		apiKey:  pc.APIKey,
		headers: maps.Clone(pc.Headers),
		client:  client,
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

	body, err := doSearchHTTP(ctx, b.client, httpReq)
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
	if err := json.Unmarshal(body, &decoded); err != nil {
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
