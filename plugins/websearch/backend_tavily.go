package websearch

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"strings"
)

const defaultTavilyURL = "https://api.tavily.com/search"

type tavilyBackend struct {
	name    string
	baseURL string
	apiKey  string
	headers map[string]string
	client  *http.Client
}

func newTavilyBackend(name string, pc ProviderConfig, client *http.Client) (Backend, error) {
	if strings.TrimSpace(pc.APIKey) == "" {
		return nil, errors.New("tavily requires api_key")
	}
	base := strings.TrimSpace(pc.URL)
	if base == "" {
		base = defaultTavilyURL
	}
	return &tavilyBackend{
		name:    name,
		baseURL: base,
		apiKey:  pc.APIKey,
		headers: maps.Clone(pc.Headers),
		client:  client,
	}, nil
}

func (b *tavilyBackend) Name() string { return b.name }

func (b *tavilyBackend) Search(ctx context.Context, req SearchRequest) (SearchResponse, error) {
	payload := map[string]any{
		"api_key":    b.apiKey,
		jsonKeyQuery: req.Query,
	}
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
	headers := maps.Clone(b.headers)
	if headers == nil {
		headers = map[string]string{}
	}
	headers["Authorization"] = "Bearer " + b.apiKey

	httpReq, err := newJSONPostRequest(ctx, b.baseURL, payload, headers)
	if err != nil {
		return SearchResponse{}, err
	}
	body, err := doSearchHTTP(ctx, b.client, httpReq)
	if err != nil {
		return SearchResponse{}, err
	}
	var decoded struct {
		Results []struct {
			Title         string `json:"title"`
			URL           string `json:"url"`
			Content       string `json:"content"`
			PublishedDate string `json:"published_date"`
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
