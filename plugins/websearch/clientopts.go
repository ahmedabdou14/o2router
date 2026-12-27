package websearch

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/maximhq/bifrost/core/schemas"
	"golang.org/x/text/language"
)

type wireProtocol uint8

const (
	wireOpenAI wireProtocol = iota
	wireAnthropic
	wireGemini
)

const includeWebSearchSourcesKey = "web_search_call.action.sources"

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

type clientSearchOptions struct {
	allowedDomains         []string
	allowedDenyAll         bool
	blockedDomains         []string
	maxUses                *int
	contextSize            string
	country                string
	timeRange              string
	includeSources         bool
	externalWebAccessFalse bool
	wire                   wireProtocol
}

func extractClientSearchOptions(req *schemas.BifrostRequest, wire wireProtocol, nowFn func() time.Time) (clientSearchOptions, error) {
	opts := clientSearchOptions{wire: wire, includeSources: wire == wireAnthropic || wire == wireGemini}
	if req == nil {
		return opts, nil
	}
	if nowFn == nil {
		nowFn = time.Now
	}
	switch {
	case req.ChatRequest != nil && req.ChatRequest.Params != nil:
		return opts, opts.extractChat(req.ChatRequest.Params, nowFn)
	case req.ResponsesRequest != nil:
		return opts, opts.extractResponses(req.ResponsesRequest)
	default:
		return opts, nil
	}
}

func (o *clientSearchOptions) extractChat(params *schemas.ChatParameters, nowFn func() time.Time) error {
	ws := params.WebSearchOptions
	if ws == nil {
		ws = parseExtraChatWebSearchOptions(params.ExtraParams)
	}
	if ws != nil {
		o.setContextSize(ws.SearchContextSize)
		if ws.UserLocation != nil && ws.UserLocation.Approximate != nil {
			o.setCountry(ws.UserLocation.Approximate.Country)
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
		o.setMaxUses(t.MaxUses)
	}
	return o.extractExtraParams(params.ExtraParams)
}

func (o *clientSearchOptions) extractResponses(rr *schemas.BifrostResponsesRequest) error {
	if rr.Params != nil {
		if slices.Contains(rr.Params.Include, includeWebSearchSourcesKey) {
			o.includeSources = true
		}
		if err := o.extractResponsesTools(rr.Params.Tools); err != nil {
			return err
		}
		if err := o.extractExtraParams(rr.Params.ExtraParams); err != nil {
			return err
		}
	}
	for i := range rr.Input {
		msg := &rr.Input[i]
		for _, raw := range []json.RawMessage{msg.AdditionalTools, msg.ToolSearchOutputTools} {
			var tools []schemas.ResponsesTool
			if len(raw) > 0 && json.Unmarshal(raw, &tools) == nil {
				if err := o.extractResponsesTools(tools); err != nil {
					return err
				}
			}
		}
		if msg.Content != nil {
			if err := o.extractContentBlockTools(msg.Content.ContentBlocks); err != nil {
				return err
			}
		}
	}
	return nil
}

func (o *clientSearchOptions) extractContentBlockTools(blocks []schemas.ResponsesMessageContentBlock) error {
	for i := range blocks {
		b := &blocks[i]
		if b.ToolChange != nil && b.ToolChange.Definition != nil {
			if err := o.extractResponsesTools([]schemas.ResponsesTool{*b.ToolChange.Definition}); err != nil {
				return err
			}
		}
		if b.ResponsesOutputMessageContentCompaction != nil && len(b.ToolChanges) > 0 {
			if err := o.extractContentBlockTools(b.ToolChanges); err != nil {
				return err
			}
		}
	}
	return nil
}

func (o *clientSearchOptions) extractResponsesTools(tools []schemas.ResponsesTool) error {
	for i := range tools {
		t := &tools[i]
		if t.ResponsesToolNamespace != nil && len(t.Tools) > 0 {
			if err := o.extractResponsesTools(t.Tools); err != nil {
				return err
			}
		}
		ws := t.ResponsesToolWebSearch
		if ws == nil {
			continue
		}
		o.setContextSize(ws.SearchContextSize)
		if ws.UserLocation != nil {
			o.setCountry(ws.UserLocation.Country)
		}
		if ws.ExternalWebAccess != nil && !*ws.ExternalWebAccess {
			o.externalWebAccessFalse = true
		}
		if ws.Filters != nil {
			if err := o.applyDomainFilters(ws.Filters.AllowedDomains, ws.Filters.BlockedDomains); err != nil {
				return err
			}
		}
		o.setMaxUses(ws.MaxUses)
	}
	return nil
}

func (o *clientSearchOptions) extractExtraParams(extra map[string]any) error {
	for k, v := range extra {
		switch strings.ToLower(strings.TrimSpace(k)) {
		case extraParamSearchDomainFilter:
			if err := o.applyPerplexityDomainFilter(v); err != nil {
				return err
			}
		case extraParamSearchRecencyFilter:
			if s, ok := v.(string); ok {
				if tr := normalizeTimeRange(s); tr != "" {
					o.timeRange = tr
				}
			}
		case extraParamSearchParameters:
			if m, ok := v.(map[string]any); ok {
				if raw, ok := m["return_citations"].(bool); ok && raw {
					o.includeSources = true
				}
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
		var ws schemas.ChatWebSearchOptions
		if err == nil && json.Unmarshal(raw, &ws) == nil {
			return &ws
		}
	}
	return nil
}

func (o *clientSearchOptions) applyDomainFilters(allowed, blocked []string) error {
	normA, normB, err := validateDomainPair(allowed, blocked)
	if err != nil {
		return err
	}
	if len(normA) > 0 {
		o.allowedDomains, o.allowedDenyAll = intersectDomainLists(o.allowedDomains, o.allowedDenyAll, normA)
	}
	if len(normB) > 0 {
		o.blockedDomains = unionDomainLists(o.blockedDomains, normB)
	}
	return nil
}

func (o *clientSearchOptions) setMaxUses(v *int) {
	if v != nil {
		val := max(*v, 0)
		if o.maxUses == nil || val < *o.maxUses {
			o.maxUses = new(val)
		}
	}
}

func (o *clientSearchOptions) setContextSize(v *string) {
	if v != nil {
		switch s := strings.ToLower(strings.TrimSpace(*v)); s {
		case "low", "medium", "high":
			o.contextSize = s
		}
	}
}

func (o *clientSearchOptions) setCountry(v *string) {
	if v != nil {
		if c, err := normalizeCountryCode(*v); err == nil && c != "" {
			o.country = c
		}
	}
}

func normalizeCountryCode(raw string) (string, error) {
	c := strings.ToUpper(strings.TrimSpace(raw))
	if c == "" {
		return "", nil
	}
	if len(c) == 2 {
		if r, err := language.ParseRegion(c); err == nil && r.IsCountry() {
			return r.Canonicalize().String(), nil
		}
	}
	return "", fmt.Errorf("invalid country code %q: must be a 2-letter ISO-3166-1 alpha-2 code", raw)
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

func mergeClientFiltersIntoPolicy(eff EffectivePolicy, opts clientSearchOptions) (EffectivePolicy, bool) {
	if opts.allowedDenyAll {
		eff.AllowedDomains, eff.AllowedDomainsDenyAll, eff.BlockedDomains = nil, true, nil
		return eff, true
	}
	if len(opts.allowedDomains) > 0 {
		var empty bool
		if eff.AllowedDomains, empty = intersectDomainLists(eff.AllowedDomains, eff.AllowedDomainsDenyAll, opts.allowedDomains); empty {
			eff.AllowedDomainsDenyAll, eff.BlockedDomains = true, nil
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
