package websearch

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"strings"
)

const defaultExaURL = "https://api.exa.ai/search"

type exaBackend struct {
	name    string
	baseURL string
	apiKey  string
	headers map[string]string
	client  *http.Client
}

func newExaBackend(name string, pc ProviderConfig, client *http.Client) (Backend, error) {
	if strings.TrimSpace(pc.APIKey) == "" {
		return nil, errors.New("exa requires api_key")
	}
	base := strings.TrimSpace(pc.URL)
	if base == "" {
		base = defaultExaURL
	}
	return &exaBackend{
		name:    name,
		baseURL: base,
		apiKey:  pc.APIKey,
		headers: maps.Clone(pc.Headers),
		client:  client,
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

	headers := maps.Clone(b.headers)
	if headers == nil {
		headers = map[string]string{}
	}
	headers["x-api-key"] = b.apiKey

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
			Title         string   `json:"title"`
			URL           string   `json:"url"`
			Text          string   `json:"text"`
			Highlights    []string `json:"highlights"`
			PublishedDate string   `json:"publishedDate"`
		} `json:"results"`
	}
	if err := json.Unmarshal(body, &decoded); err != nil {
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
