package websearch

import (
	"context"
	"errors"
	"maps"
	"net/http"
	"strings"
	"time"
)

const defaultExaURL = "https://api.exa.ai/search"

type exaBackend struct {
	name    string
	baseURL string
	apiKey  string
	headers map[string]string
	client  *http.Client
	now     func() time.Time
}

func newExaBackend(name string, pc ProviderConfig, client *http.Client, nowFn func() time.Time) (Backend, error) {
	if strings.TrimSpace(pc.APIKey) == "" {
		return nil, errors.New("exa requires api_key")
	}
	base, err := resolveAndCheckBackendURL(pc.URL, defaultExaURL, pc)
	if err != nil {
		return nil, err
	}
	if nowFn == nil {
		nowFn = time.Now
	}
	return &exaBackend{
		name:    name,
		baseURL: base,
		apiKey:  pc.APIKey,
		headers: maps.Clone(pc.Headers),
		client:  client,
		now:     nowFn,
	}, nil
}

func (b *exaBackend) Name() string { return b.name }

func (b *exaBackend) Search(ctx context.Context, req SearchRequest) (SearchResponse, error) {
	payload := map[string]any{
		jsonKeyQuery: req.Query,
		"contents": map[string]any{
			"text": map[string]any{"maxCharacters": maxSnippetBytes},
		},
	}
	if req.MaxResults > 0 {
		payload["numResults"] = min(req.MaxResults, hardMaxResults)
	}
	if len(req.AllowedDomains) > 0 {
		payload["includeDomains"] = req.AllowedDomains
	}
	if len(req.BlockedDomains) > 0 {
		payload["excludeDomains"] = req.BlockedDomains
	}
	if req.TimeRange != "" {
		nowFn := b.now
		if nowFn == nil {
			nowFn = time.Now
		}
		if start := exaStartPublishedDate(req.TimeRange, nowFn()); start != "" {
			payload["startPublishedDate"] = start
		}
	}

	headers := maps.Clone(b.headers)
	if headers == nil {
		headers = map[string]string{}
	}
	headers["x-api-key"] = b.apiKey

	httpReq, err := newJSONPostRequest(ctx, b.baseURL, payload, headers)
	if err != nil {
		return SearchResponse{}, err
	}
	body, err := doSearchHTTP(ctx, b.client, httpReq, b.now)
	if err != nil {
		return SearchResponse{}, err
	}
	var decoded struct {
		Results []struct {
			Title         string   `json:"title"`
			URL           string   `json:"url"`
			Text          string   `json:"text"`
			Highlights    []string `json:"highlights"`
			PublishedDate string   `json:"publishedDate"`
		} `json:"results"`
	}
	if err := decodeSearchJSON(body, &decoded); err != nil {
		return SearchResponse{}, err
	}
	out := make([]SearchResult, 0, len(decoded.Results))
	for _, r := range decoded.Results {
		snippet := r.Text
		if snippet == "" && len(r.Highlights) > 0 {
			snippet = strings.Join(r.Highlights, " ")
		}
		out = append(out, SearchResult{
			Title:         r.Title,
			URL:           r.URL,
			Snippet:       snippet,
			PublishedDate: r.PublishedDate,
		})
	}
	return SearchResponse{Provider: b.name, Results: out}, nil
}

func exaStartPublishedDate(timeRange string, now time.Time) string {
	utc := now.UTC()
	switch strings.ToLower(strings.TrimSpace(timeRange)) {
	case timeRangeDay:
		return utc.AddDate(0, 0, -1).Format(time.RFC3339)
	case timeRangeWeek:
		return utc.AddDate(0, 0, -7).Format(time.RFC3339)
	case timeRangeMonth:
		return utc.AddDate(0, -1, 0).Format(time.RFC3339)
	case timeRangeYear:
		return utc.AddDate(-1, 0, 0).Format(time.RFC3339)
	default:
		return ""
	}
}
