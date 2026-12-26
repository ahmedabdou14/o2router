package websearch

import (
	"context"
	"errors"
	"maps"
	"net/http"
	"strings"
	"time"
)

const defaultTavilyURL = "https://api.tavily.com/search"

type tavilyBackend struct {
	name    string
	baseURL string
	apiKey  string
	headers map[string]string
	client  *http.Client
	now     func() time.Time
}

func newTavilyBackend(name string, pc ProviderConfig, client *http.Client, nowFn func() time.Time) (Backend, error) {
	if strings.TrimSpace(pc.APIKey) == "" {
		return nil, errors.New("tavily requires api_key")
	}
	base, err := resolveAndCheckBackendURL(pc.URL, defaultTavilyURL, pc)
	if err != nil {
		return nil, err
	}
	return &tavilyBackend{
		name:    name,
		baseURL: base,
		apiKey:  pc.APIKey,
		headers: maps.Clone(pc.Headers),
		client:  client,
		now:     nowFn,
	}, nil
}

func (b *tavilyBackend) Name() string { return b.name }

func (b *tavilyBackend) Search(ctx context.Context, req SearchRequest) (SearchResponse, error) {
	payload := map[string]any{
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
	if country := tavilyCountryName(req.Country); country != "" {
		payload["country"] = country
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
	body, err := doSearchHTTP(ctx, b.client, httpReq, b.now)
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

var tavilyCountryByISO2 = map[string]string{
	"AE": "united arab emirates",
	"AR": "argentina",
	"AT": "austria",
	"AU": "australia",
	"BE": "belgium",
	"BG": "bulgaria",
	"BR": "brazil",
	"CA": "canada",
	"CH": "switzerland",
	"CL": "chile",
	"CN": "china",
	"CO": "colombia",
	"CZ": "czech republic",
	"DE": "germany",
	"DK": "denmark",
	"EG": "egypt",
	"ES": "spain",
	"FI": "finland",
	"FR": "france",
	"GB": "united kingdom",
	"GR": "greece",
	"HK": "hong kong",
	"HR": "croatia",
	"HU": "hungary",
	"ID": "indonesia",
	"IE": "ireland",
	"IL": "israel",
	"IN": "india",
	"IT": "italy",
	"JP": "japan",
	"KE": "kenya",
	"KR": "south korea",
	"MA": "morocco",
	"MX": "mexico",
	"MY": "malaysia",
	"NG": "nigeria",
	"NL": "netherlands",
	"NO": "norway",
	"NZ": "new zealand",
	"PH": "philippines",
	"PK": "pakistan",
	"PL": "poland",
	"PT": "portugal",
	"RO": "romania",
	"SA": "saudi arabia",
	"SE": "sweden",
	"SG": "singapore",
	"SK": "slovakia",
	"TH": "thailand",
	"TR": "turkey",
	"TW": "taiwan",
	"UA": "ukraine",
	"UK": "united kingdom",
	"US": "united states",
	"VN": "vietnam",
	"ZA": "south africa",
}

func tavilyCountryName(iso2 string) string {
	return tavilyCountryByISO2[strings.ToUpper(strings.TrimSpace(iso2))]
}
