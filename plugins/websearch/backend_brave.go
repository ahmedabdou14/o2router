package websearch

import (
	"context"
	"errors"
	"maps"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const defaultBraveURL = "https://api.search.brave.com/res/v1/web/search"

type braveBackend struct {
	name    string
	baseURL string
	apiKey  string
	headers map[string]string
	client  *http.Client
	now     func() time.Time
}

func newBraveBackend(name string, pc ProviderConfig, client *http.Client, nowFn func() time.Time) (Backend, error) {
	if strings.TrimSpace(pc.APIKey) == "" {
		return nil, errors.New("brave requires api_key")
	}
	base, err := resolveAndCheckBackendURL(pc.URL, defaultBraveURL, pc)
	if err != nil {
		return nil, err
	}
	return &braveBackend{
		name:    name,
		baseURL: base,
		apiKey:  pc.APIKey,
		headers: maps.Clone(pc.Headers),
		client:  client,
		now:     nowFn,
	}, nil
}

func (b *braveBackend) Name() string { return b.name }

func (b *braveBackend) Search(ctx context.Context, req SearchRequest) (SearchResponse, error) {
	u, err := url.Parse(b.baseURL)
	if err != nil {
		return SearchResponse{}, err
	}
	q := u.Query()
	q.Set("q", appendSiteFilterQuery(req.Query, req.AllowedDomains))
	if req.MaxResults > 0 {
		q.Set("count", strconv.Itoa(min(req.MaxResults, hardMaxResults)))
	}
	if req.Country != "" {
		q.Set("country", strings.ToUpper(req.Country))
	}
	if fresh := braveFreshness(req.TimeRange); fresh != "" {
		q.Set("freshness", fresh)
	}
	u.RawQuery = q.Encode()

	httpReq, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return SearchResponse{}, err
	}
	httpReq.Header.Set("Accept", "application/json")
	httpReq.Header.Set("X-Subscription-Token", b.apiKey)
	applyExtraHeaders(httpReq, b.headers)

	body, err := doSearchHTTP(ctx, b.client, httpReq, b.now)
	if err != nil {
		return SearchResponse{}, err
	}
	var decoded struct {
		Web struct {
			Results []struct {
				Title       string `json:"title"`
				URL         string `json:"url"`
				Description string `json:"description"`
				PageAge     string `json:"page_age"`
				Age         string `json:"age"`
			} `json:"results"`
		} `json:"web"`
	}
	if err := decodeSearchJSON(body, &decoded); err != nil {
		return SearchResponse{}, err
	}
	out := make([]SearchResult, 0, len(decoded.Web.Results))
	for _, r := range decoded.Web.Results {
		pub := r.PageAge
		if pub == "" {
			pub = r.Age
		}
		out = append(out, SearchResult{
			Title:         r.Title,
			URL:           r.URL,
			Snippet:       r.Description,
			PublishedDate: pub,
		})
	}
	return SearchResponse{Provider: b.name, Results: out}, nil
}

func braveFreshness(tr string) string {
	switch strings.ToLower(strings.TrimSpace(tr)) {
	case timeRangeDay:
		return "pd"
	case timeRangeWeek:
		return "pw"
	case timeRangeMonth:
		return "pm"
	case timeRangeYear:
		return "py"
	default:
		return ""
	}
}
