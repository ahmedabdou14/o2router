package websearch

import (
	"encoding/json"
	"errors"
	"fmt"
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
	allowedDomains         []string
	allowedDenyAll         bool
	blockedDomains         []string
	maxUses                *int
	contextSize            string // "low" | "medium" | "high"
	country                string // ISO-3166-1 alpha-2
	timeRange              string // "day" | "week" | "month" | "year"
	includeSources         bool
	externalWebAccessFalse bool
	wire                   wireProtocol
}

const includeWebSearchSourcesKey = "web_search_call.action.sources"

func extractClientSearchOptions(req *schemas.BifrostRequest, wire wireProtocol, nowFn func() time.Time) (clientSearchOptions, error) {
	opts := clientSearchOptions{wire: wire}
	if wire == wireAnthropic || wire == wireGemini {
		opts.includeSources = true
	}
	if req == nil {
		return opts, nil
	}
	if nowFn == nil {
		nowFn = time.Now
	}
	var err error
	switch {
	case req.ChatRequest != nil && req.ChatRequest.Params != nil:
		err = opts.extractChat(req.ChatRequest.Params, nowFn)
	case req.ResponsesRequest != nil:
		err = opts.extractResponses(req.ResponsesRequest, nowFn)
	}
	return opts, err
}

func (o *clientSearchOptions) extractChat(params *schemas.ChatParameters, nowFn func() time.Time) error {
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
			if err := o.applyDomainFilters(ws.Filters.AllowedDomains, ws.Filters.BlockedDomains); err != nil {
				return err
			}
			o.applyInterval(ws.Filters.TimeRangeFilter, nowFn)
		}
	}
	for i := range params.Tools {
		t := &params.Tools[i]
		if !isWebSearchToolType(strings.ToLower(strings.TrimSpace(string(t.Type)))) {
			continue
		}
		if err := o.applyDomainFilters(t.AllowedDomains, t.BlockedDomains); err != nil {
			return err
		}
		o.applyMaxUses(t.MaxUses)
	}
	return o.extractExtraParams(params.ExtraParams)
}

func (o *clientSearchOptions) extractResponses(rr *schemas.BifrostResponsesRequest, nowFn func() time.Time) error {
	if rr.Params != nil {
		if slices.Contains(rr.Params.Include, includeWebSearchSourcesKey) {
			o.includeSources = true
		}
		if err := o.extractResponsesTools(rr.Params.Tools, nowFn); err != nil {
			return err
		}
		if err := o.extractExtraParams(rr.Params.ExtraParams); err != nil {
			return err
		}
	}
	return o.extractResponsesEmbeddedTools(rr.Input, nowFn)
}

func (o *clientSearchOptions) extractResponsesEmbeddedTools(input []schemas.ResponsesMessage, nowFn func() time.Time) error {
	for i := range input {
		msg := &input[i]
		for _, raw := range []json.RawMessage{msg.AdditionalTools, msg.ToolSearchOutputTools} {
			if len(raw) == 0 {
				continue
			}
			var tools []schemas.ResponsesTool
			if err := json.Unmarshal(raw, &tools); err != nil {
				continue
			}
			if err := o.extractResponsesTools(tools, nowFn); err != nil {
				return err
			}
		}
		if msg.Content != nil {
			if err := o.extractContentBlockTools(msg.Content.ContentBlocks, nowFn); err != nil {
				return err
			}
		}
	}
	return nil
}

func (o *clientSearchOptions) extractContentBlockTools(blocks []schemas.ResponsesMessageContentBlock, nowFn func() time.Time) error {
	for i := range blocks {
		b := &blocks[i]
		if b.ToolChange != nil && b.ToolChange.Definition != nil {
			if err := o.extractResponsesTools([]schemas.ResponsesTool{*b.ToolChange.Definition}, nowFn); err != nil {
				return err
			}
		}
		if b.ResponsesOutputMessageContentCompaction != nil && len(b.ToolChanges) > 0 {
			if err := o.extractContentBlockTools(b.ToolChanges, nowFn); err != nil {
				return err
			}
		}
	}
	return nil
}

func (o *clientSearchOptions) extractResponsesTools(tools []schemas.ResponsesTool, nowFn func() time.Time) error {
	for i := range tools {
		t := &tools[i]
		if t.Type == schemas.ResponsesToolTypeNamespace && t.ResponsesToolNamespace != nil {
			if err := o.extractResponsesTools(t.Tools, nowFn); err != nil {
				return err
			}
			continue
		}
		if err := o.extractResponsesWebSearchTool(t.ResponsesToolWebSearch, nowFn); err != nil {
			return err
		}
		if ws := t.ResponsesToolWebSearchPreview; ws != nil {
			o.applyContextSize(ws.SearchContextSize)
			if ws.UserLocation != nil {
				o.applyCountry(ws.UserLocation.Country)
			}
		}
	}
	return nil
}

func (o *clientSearchOptions) extractResponsesWebSearchTool(ws *schemas.ResponsesToolWebSearch, nowFn func() time.Time) error {
	if ws == nil {
		return nil
	}
	if ws.ExternalWebAccess != nil && !*ws.ExternalWebAccess {
		o.externalWebAccessFalse = true
	}
	o.applyContextSize(ws.SearchContextSize)
	if ws.UserLocation != nil {
		o.applyCountry(ws.UserLocation.Country)
	}
	if ws.Filters != nil {
		if err := o.applyDomainFilters(ws.Filters.AllowedDomains, ws.Filters.BlockedDomains); err != nil {
			return err
		}
		o.applyInterval(ws.Filters.TimeRangeFilter, nowFn)
	}
	o.applyMaxUses(ws.MaxUses)
	return nil
}

func (o *clientSearchOptions) extractExtraParams(extra map[string]any) error {
	if len(extra) == 0 {
		return nil
	}
	for k, v := range extra {
		switch strings.ToLower(strings.TrimSpace(k)) {
		case "search_recency_filter":
			if s, ok := v.(string); ok {
				o.applyTimeRange(s)
			}
		case "search_domain_filter":
			if err := o.applyPerplexityDomainFilter(v); err != nil {
				return err
			}
		}
	}
	return nil
}

func (o *clientSearchOptions) applyPerplexityDomainFilter(raw any) error {
	if raw == nil {
		return nil
	}
	var entries []string
	switch v := raw.(type) {
	case []string:
		entries = v
	case []any:
		entries = make([]string, 0, len(v))
		for _, item := range v {
			s, ok := item.(string)
			if !ok {
				return errors.New("search_domain_filter entries must be strings")
			}
			entries = append(entries, s)
		}
	default:
		return errors.New("search_domain_filter must be a list of domain strings")
	}
	var allowed, blocked []string
	for _, entry := range entries {
		trimmed := strings.TrimSpace(entry)
		if trimmed == "" {
			return errors.New("search_domain_filter cannot contain empty entries")
		}
		if dom, neg := strings.CutPrefix(trimmed, "-"); neg {
			blocked = append(blocked, dom)
		} else {
			allowed = append(allowed, trimmed)
		}
	}
	return o.applyDomainFilters(allowed, blocked)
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

func (o *clientSearchOptions) applyDomainFilters(allowed, blocked []string) error {
	if len(allowed) > 0 {
		norm, err := validateAndNormalizeDomainList(allowed)
		if err != nil {
			return fmt.Errorf("allowed_domains: %w", err)
		}
		o.allowedDomains, o.allowedDenyAll = intersectDomainLists(o.allowedDomains, o.allowedDenyAll, norm)
	}
	if len(blocked) > 0 {
		norm, err := validateAndNormalizeDomainList(blocked)
		if err != nil {
			return fmt.Errorf("blocked_domains: %w", err)
		}
		o.blockedDomains = unionDomainLists(o.blockedDomains, norm)
	}
	return nil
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

func normalizeCountryCode(raw string) (string, error) {
	c := strings.ToUpper(strings.TrimSpace(raw))
	if c == "" {
		return "", nil
	}
	if len(c) == 2 && c[0] >= 'A' && c[0] <= 'Z' && c[1] >= 'A' && c[1] <= 'Z' {
		return c, nil
	}
	return "", fmt.Errorf("invalid country code %q: must be a 2-letter ISO-3166-1 alpha-2 code", raw)
}

func (o *clientSearchOptions) applyCountry(v *string) {
	if v == nil {
		return
	}
	if c, err := normalizeCountryCode(*v); err == nil && c != "" {
		o.country = c
	}
}

func (o *clientSearchOptions) applyTimeRange(raw string) {
	if tr := normalizeTimeRange(raw); tr != "" {
		o.timeRange = tr
	}
}

func (o *clientSearchOptions) applyInterval(iv *schemas.Interval, nowFn func() time.Time) {
	if iv == nil || iv.StartTime.IsZero() {
		return
	}
	end := iv.EndTime
	if end.IsZero() {
		end = nowFn().UTC()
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

// mergeClientFiltersIntoPolicy intersects caller allowed_domains, unions caller
// blocked_domains with eff, and prunes shadowed or redundant entries. It reports
// denyAll=true if no domain can survive the combined policy.
func mergeClientFiltersIntoPolicy(eff EffectivePolicy, opts clientSearchOptions) (EffectivePolicy, bool) {
	if opts.allowedDenyAll {
		eff.AllowedDomains = nil
		eff.AllowedDomainsDenyAll = true
		eff.BlockedDomains = nil
		return eff, true
	}
	if len(opts.allowedDomains) > 0 {
		var empty bool
		eff.AllowedDomains, empty = intersectDomainLists(eff.AllowedDomains, eff.AllowedDomainsDenyAll, opts.allowedDomains)
		if empty {
			eff.AllowedDomainsDenyAll = true
			eff.BlockedDomains = nil
			return eff, true
		}
	}
	if len(opts.blockedDomains) > 0 {
		eff.BlockedDomains = unionDomainLists(eff.BlockedDomains, opts.blockedDomains)
	}
	eff.AllowedDomains, eff.AllowedDomainsDenyAll, eff.BlockedDomains = pruneDomainFilters(
		eff.AllowedDomains, eff.AllowedDomainsDenyAll, eff.BlockedDomains,
	)
	return eff, eff.AllowedDomainsDenyAll
}
