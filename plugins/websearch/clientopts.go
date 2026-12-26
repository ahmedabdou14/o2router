package websearch

import (
	"encoding/json"
	"slices"
	"strings"
	"time"

	"github.com/maximhq/bifrost/core/schemas"
)

type wireProtocol uint8

const (
	wireOpenAI wireProtocol = iota
	wireAnthropic
	wireGemini
)

func detectWireProtocol(path string) wireProtocol {
	lp := strings.ToLower(strings.TrimSpace(path))
	switch {
	case strings.Contains(lp, ":generatecontent"),
		strings.Contains(lp, ":streamgeneratecontent"),
		strings.Contains(lp, "/genai/"):
		return wireGemini
	case strings.HasSuffix(lp, "/messages"),
		strings.Contains(lp, "/anthropic/"):
		return wireAnthropic
	default:
		return wireOpenAI
	}
}

// clientSearchOptions captures caller-provided web search preferences before
// stripSearchSurfaces removes native search fields for gateway execution.
type clientSearchOptions struct {
	allowedDomains []string
	allowedDenyAll bool
	blockedDomains []string
	maxUses        *int
	contextSize    string // "low" | "medium" | "high"
	country        string // ISO-3166-1 alpha-2
	timeRange      string // "day" | "week" | "month" | "year"
	includeSources bool
	wire           wireProtocol
}

const includeWebSearchSourcesKey = "web_search_call.action.sources"

func extractClientSearchOptions(req *schemas.BifrostRequest, wire wireProtocol) clientSearchOptions {
	opts := clientSearchOptions{wire: wire}
	if wire == wireAnthropic || wire == wireGemini {
		opts.includeSources = true
	}
	if req == nil {
		return opts
	}
	switch {
	case req.ChatRequest != nil && req.ChatRequest.Params != nil:
		opts.extractChat(req.ChatRequest.Params)
	case req.ResponsesRequest != nil && req.ResponsesRequest.Params != nil:
		opts.extractResponses(req.ResponsesRequest.Params)
	}
	return opts
}

func (o *clientSearchOptions) extractChat(params *schemas.ChatParameters) {
	ws := params.WebSearchOptions
	if ws == nil {
		ws = parseExtraChatWebSearchOptions(params.ExtraParams)
	}
	if ws != nil {
		o.applyContextSize(ws.SearchContextSize)
		if ws.UserLocation != nil && ws.UserLocation.Approximate != nil {
			o.applyCountry(ws.UserLocation.Approximate.Country)
		}
		if ws.Filters != nil {
			o.applyDomainFilters(ws.Filters.AllowedDomains, ws.Filters.BlockedDomains)
			o.applyInterval(ws.Filters.TimeRangeFilter)
		}
	}
	for i := range params.Tools {
		t := &params.Tools[i]
		if !isWebSearchToolType(strings.ToLower(strings.TrimSpace(string(t.Type)))) {
			continue
		}
		o.applyDomainFilters(t.AllowedDomains, t.BlockedDomains)
		o.applyMaxUses(t.MaxUses)
	}
	o.extractExtraParams(params.ExtraParams)
}

func (o *clientSearchOptions) extractResponses(params *schemas.ResponsesParameters) {
	if slices.Contains(params.Include, includeWebSearchSourcesKey) {
		o.includeSources = true
	}
	o.extractResponsesTools(params.Tools)
	o.extractExtraParams(params.ExtraParams)
}

func (o *clientSearchOptions) extractResponsesTools(tools []schemas.ResponsesTool) {
	for i := range tools {
		t := &tools[i]
		if t.Type == schemas.ResponsesToolTypeNamespace && t.ResponsesToolNamespace != nil {
			o.extractResponsesTools(t.Tools)
			continue
		}
		if t.ResponsesToolWebSearch != nil {
			ws := t.ResponsesToolWebSearch
			o.applyContextSize(ws.SearchContextSize)
			if ws.UserLocation != nil {
				o.applyCountry(ws.UserLocation.Country)
			}
			if ws.Filters != nil {
				o.applyDomainFilters(ws.Filters.AllowedDomains, ws.Filters.BlockedDomains)
				o.applyInterval(ws.Filters.TimeRangeFilter)
			}
			o.applyMaxUses(ws.MaxUses)
		}
		if t.ResponsesToolWebSearchPreview != nil {
			ws := t.ResponsesToolWebSearchPreview
			o.applyContextSize(ws.SearchContextSize)
			if ws.UserLocation != nil {
				o.applyCountry(ws.UserLocation.Country)
			}
		}
	}
}

func (o *clientSearchOptions) extractExtraParams(extra map[string]any) {
	if len(extra) == 0 {
		return
	}
	for k, v := range extra {
		switch strings.ToLower(strings.TrimSpace(k)) {
		case "search_recency_filter":
			if s, ok := v.(string); ok {
				o.applyTimeRange(s)
			}
		case "search_domain_filter":
			o.applyPerplexityDomainFilter(v)
		}
	}
}

func (o *clientSearchOptions) applyPerplexityDomainFilter(raw any) {
	var entries []string
	switch v := raw.(type) {
	case []string:
		entries = v
	case []any:
		for _, item := range v {
			if s, ok := item.(string); ok {
				entries = append(entries, s)
			}
		}
	default:
		return
	}
	var allowed, blocked []string
	for _, entry := range entries {
		trimmed := strings.TrimSpace(entry)
		if trimmed == "" {
			continue
		}
		if dom, neg := strings.CutPrefix(trimmed, "-"); neg {
			blocked = append(blocked, dom)
		} else {
			allowed = append(allowed, trimmed)
		}
	}
	o.applyDomainFilters(allowed, blocked)
}

func parseExtraChatWebSearchOptions(extra map[string]any) *schemas.ChatWebSearchOptions {
	for k, val := range extra {
		if strings.ToLower(strings.TrimSpace(k)) != extraParamWebSearchOptions || val == nil {
			continue
		}
		raw, err := json.Marshal(val)
		if err != nil {
			return nil
		}
		var ws schemas.ChatWebSearchOptions
		if err := json.Unmarshal(raw, &ws); err != nil {
			return nil
		}
		return &ws
	}
	return nil
}

func (o *clientSearchOptions) applyDomainFilters(allowed, blocked []string) {
	if norm := normalizeDomainList(allowed); len(norm) > 0 {
		o.allowedDomains, o.allowedDenyAll = intersectDomainLists(o.allowedDomains, o.allowedDenyAll, norm)
	}
	if norm := normalizeDomainList(blocked); len(norm) > 0 {
		o.blockedDomains = unionDomainLists(o.blockedDomains, norm)
	}
}

func (o *clientSearchOptions) applyMaxUses(v *int) {
	if v == nil {
		return
	}
	val := max(*v, 0)
	if o.maxUses == nil || val < *o.maxUses {
		o.maxUses = new(val)
	}
}

func (o *clientSearchOptions) applyContextSize(v *string) {
	if v == nil {
		return
	}
	switch strings.ToLower(strings.TrimSpace(*v)) {
	case "low", "medium", "high":
		o.contextSize = strings.ToLower(strings.TrimSpace(*v))
	}
}

func (o *clientSearchOptions) applyCountry(v *string) {
	if v == nil {
		return
	}
	c := strings.ToUpper(strings.TrimSpace(*v))
	if len(c) == 2 && c[0] >= 'A' && c[0] <= 'Z' && c[1] >= 'A' && c[1] <= 'Z' {
		o.country = c
	}
}

func (o *clientSearchOptions) applyTimeRange(raw string) {
	if tr := normalizeTimeRange(raw); tr != "" {
		o.timeRange = tr
	}
}

func (o *clientSearchOptions) applyInterval(iv *schemas.Interval) {
	if iv == nil || iv.StartTime.IsZero() {
		return
	}
	end := iv.EndTime
	if end.IsZero() {
		end = time.Now().UTC()
	}
	d := end.Sub(iv.StartTime)
	if d <= 0 {
		return
	}
	switch {
	case d <= 36*time.Hour:
		o.timeRange = timeRangeDay
	case d <= 10*24*time.Hour:
		o.timeRange = timeRangeWeek
	case d <= 45*24*time.Hour:
		o.timeRange = timeRangeMonth
	default:
		o.timeRange = timeRangeYear
	}
}

func contextSizeMaxResults(size string, policyMax int) int {
	if policyMax <= 0 {
		policyMax = defaultMaxResults
	}
	switch size {
	case "low":
		return min(3, policyMax)
	case "medium":
		return min(5, policyMax)
	case "high":
		return min(10, policyMax)
	default:
		return policyMax
	}
}

// mergeClientFiltersIntoPolicy intersects caller allowed_domains and unions
// caller blocked_domains with eff, reporting denyAll if the intersection is empty.
func mergeClientFiltersIntoPolicy(eff EffectivePolicy, opts clientSearchOptions) (EffectivePolicy, bool) {
	if opts.allowedDenyAll {
		eff.AllowedDomains = nil
		eff.AllowedDomainsDenyAll = true
		return eff, true
	}
	if len(opts.allowedDomains) > 0 {
		var empty bool
		eff.AllowedDomains, empty = intersectDomainLists(eff.AllowedDomains, eff.AllowedDomainsDenyAll, opts.allowedDomains)
		if empty {
			eff.AllowedDomainsDenyAll = true
			return eff, true
		}
	}
	if len(opts.blockedDomains) > 0 {
		eff.BlockedDomains = unionDomainLists(eff.BlockedDomains, opts.blockedDomains)
	}
	return eff, false
}
