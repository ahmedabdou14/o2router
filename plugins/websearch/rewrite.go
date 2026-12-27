package websearch

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/tiendc/go-deepcopy"

	"github.com/ahmedabdou14/o2router/internal/websearchbridge"
	"github.com/ahmedabdou14/o2router/internal/websearchctx"
)

const (
	genAIPassthroughSuspendedKey  = schemas.BifrostContextKey("bifrost-genai-passthrough-suspended")
	injectedToolsSnapshotKeyName  = "injected-tools-passthrough-snapshot"
	anthropicSafeWebSearchType    = "web_search_20250305"
	anthropicSafeWebFetchType     = "web_fetch_20250910"
	extraParamWebSearchOptions    = "web_search_options"
	extraParamSearchParameters    = "search_parameters"
	extraParamSearchDomainFilter  = "search_domain_filter"
	extraParamSearchRecencyFilter = "search_recency_filter"
	extraParamDisableSearch       = "disable_search"
)

func deepCopyInto[T any](src T) T {
	var dst T
	_ = deepcopy.Copy(&dst, src)
	return dst
}

// cloneBifrostRequest performs a copy-on-write deep clone of mutable request fields
// using tiendc/go-deepcopy plus Bifrost's DeepCopyChatTool / DeepCopyResponsesMessage
// to preserve unexported fields (OrderedMap, serialized tool cache, rawPreserved items).
func cloneBifrostRequest(req *schemas.BifrostRequest) *schemas.BifrostRequest {
	if req == nil {
		return nil
	}
	cp := *req
	switch {
	case req.ChatRequest != nil:
		cp.ChatRequest = cloneChatRequest(req.ChatRequest)
	case req.ResponsesRequest != nil:
		cp.ResponsesRequest = cloneResponsesRequest(req.ResponsesRequest)
	case req.TextCompletionRequest != nil:
		tc := *req.TextCompletionRequest
		if tc.Params != nil {
			p := *tc.Params
			p.ExtraParams = deepCopyInto(p.ExtraParams)
			tc.Params = &p
		}
		cp.TextCompletionRequest = &tc
	case req.CompactionRequest != nil:
		cr := *req.CompactionRequest
		cr.ExtraParams = deepCopyInto(cr.ExtraParams)
		if len(cr.Input) > 0 {
			cr.Input = cloneResponsesMessages(cr.Input)
		}
		cp.CompactionRequest = &cr
	case req.ResponsesRetrieveRequest != nil:
		rr := *req.ResponsesRetrieveRequest
		rr.Include = slices.Clone(rr.Include)
		cp.ResponsesRetrieveRequest = &rr
	case req.ResponsesCancelRequest != nil:
		rc := *req.ResponsesCancelRequest
		cp.ResponsesCancelRequest = &rc
	case req.ResponsesInputItemsRequest != nil:
		ri := *req.ResponsesInputItemsRequest
		cp.ResponsesInputItemsRequest = &ri
	}
	return &cp
}

func cloneChatRequest(in *schemas.BifrostChatRequest) *schemas.BifrostChatRequest {
	cr := *in
	cr.Input = slices.Clone(cr.Input)
	if cr.Params != nil {
		p := *cr.Params
		if len(p.Tools) > 0 {
			p.Tools = make([]schemas.ChatTool, len(cr.Params.Tools))
			for i, t := range cr.Params.Tools {
				p.Tools[i] = schemas.DeepCopyChatTool(t)
			}
		}
		p.WebSearchOptions = deepCopyInto(cr.Params.WebSearchOptions)
		p.ToolChoice = deepCopyInto(cr.Params.ToolChoice)
		p.ExtraParams = deepCopyInto(cr.Params.ExtraParams)
		cr.Params = &p
	}
	return &cr
}

func cloneResponsesRequest(in *schemas.BifrostResponsesRequest) *schemas.BifrostResponsesRequest {
	rr := *in
	if len(rr.Input) > 0 {
		rr.Input = cloneResponsesMessages(rr.Input)
	}
	if rr.Params != nil {
		p := *rr.Params
		if len(p.Tools) > 0 {
			p.Tools = cloneResponsesTools(rr.Params.Tools)
		}
		p.ToolChoice = deepCopyInto(rr.Params.ToolChoice)
		p.ExtraParams = deepCopyInto(rr.Params.ExtraParams)
		rr.Params = &p
	}
	return &rr
}

func cloneResponsesMessages(in []schemas.ResponsesMessage) []schemas.ResponsesMessage {
	out := make([]schemas.ResponsesMessage, len(in))
	for i := range in {
		out[i] = schemas.DeepCopyResponsesMessage(in[i])
	}
	return out
}

func cloneResponsesTools(in []schemas.ResponsesTool) []schemas.ResponsesTool {
	out := make([]schemas.ResponsesTool, len(in))
	for i, t := range in {
		cp := t
		cp.Name = clonePtr(t.Name)
		cp.ResponsesToolWebSearch = deepCopyInto(t.ResponsesToolWebSearch)
		cp.ResponsesToolWebFetch = deepCopyInto(t.ResponsesToolWebFetch)
		if t.ResponsesToolNamespace != nil {
			ns := *t.ResponsesToolNamespace
			if len(ns.Tools) > 0 {
				ns.Tools = cloneResponsesTools(ns.Tools)
			}
			cp.ResponsesToolNamespace = &ns
		}
		out[i] = cp
	}
	return out
}

func clearRawPassthrough(ctx *schemas.BifrostContext, req *schemas.BifrostRequest, clearSnapshot bool) {
	if req != nil {
		req.SetRawRequestBody(nil)
	}
	if ctx == nil {
		return
	}
	ctx.SetValue(schemas.BifrostContextKeyUseRawRequestBody, false)
	ctx.ClearValue(schemas.BifrostContextKeyRawRequestBodyTextRewriter)
	ctx.SetValue(schemas.BifrostContextKeySendBackRawResponse, false)
	ctx.SetValue(schemas.BifrostContextKeyPassthroughOverridesPresent, false)
	ctx.ClearValue(genAIPassthroughSuspendedKey)
	if clearSnapshot {
		root := ctx.Root()
		for k := range root.GetUserValues() {
			if fmt.Sprint(k) == injectedToolsSnapshotKeyName {
				root.ClearValue(k)
			}
		}
	}
}

func ensureRequestExtraParams(req *schemas.BifrostRequest) map[string]any {
	switch {
	case req == nil:
		return nil
	case req.ChatRequest != nil:
		if req.ChatRequest.Params == nil {
			req.ChatRequest.Params = &schemas.ChatParameters{}
		}
		if req.ChatRequest.Params.ExtraParams == nil {
			req.ChatRequest.Params.ExtraParams = map[string]any{}
		}
		return req.ChatRequest.Params.ExtraParams
	case req.ResponsesRequest != nil:
		if req.ResponsesRequest.Params == nil {
			req.ResponsesRequest.Params = &schemas.ResponsesParameters{}
		}
		if req.ResponsesRequest.Params.ExtraParams == nil {
			req.ResponsesRequest.Params.ExtraParams = map[string]any{}
		}
		return req.ResponsesRequest.Params.ExtraParams
	default:
		return nil
	}
}

func setPerplexityExtraParam(ctx *schemas.BifrostContext, req *schemas.BifrostRequest, key string, val any) {
	if extra := ensureRequestExtraParams(req); extra != nil {
		extra[key] = val
		// Protect against Bifrost's Perplexity converter deleting this key in place across retries/turns.
		websearchctx.SetProtectedExtraParam(ctx, extra, key, val)
	}
}

func stampPerplexityDisableSearch(ctx *schemas.BifrostContext, req *schemas.BifrostRequest, baseProvider schemas.ModelProvider, model string) {
	if !isPerplexityProvider(baseProvider) || req == nil || (req.ResponsesRequest != nil && !isPerplexitySonarModel(model)) {
		return
	}
	if extra := ensureRequestExtraParams(req); extra != nil {
		delete(extra, extraParamSearchDomainFilter)
	}
	websearchctx.DeleteProtectedExtraParam(ctx, extraParamSearchDomainFilter)
	setPerplexityExtraParam(ctx, req, extraParamDisableSearch, true)
}

func hasPerplexityDisableSearch(req *schemas.BifrostRequest) bool {
	v, ok := requestExtraParams(req)[extraParamDisableSearch].(bool)
	return ok && v
}

func stripSearchSurfaces(ctx *schemas.BifrostContext, req *schemas.BifrostRequest, baseProvider schemas.ModelProvider, model string, dropNova2History, stripChoice bool) bool {
	if req == nil {
		return false
	}
	_, curModel, _ := req.GetRequestFields()
	if model == "" {
		model = curModel
	}
	if cleanModel, stripped := stripColonOnlineToken(curModel); stripped {
		req.SetModel(cleanModel)
	}
	switch {
	case req.ChatRequest != nil:
		stripChatSearch(req.ChatRequest, stripChoice)
	case req.ResponsesRequest != nil:
		if stripResponsesSearch(req.ResponsesRequest, dropNova2History, stripChoice) {
			return true
		}
	}
	stampPerplexityDisableSearch(ctx, req, baseProvider, model)
	return false
}

func stripChatSearch(cr *schemas.BifrostChatRequest, stripChoice bool) {
	if cr.Params == nil {
		return
	}
	cr.Params.WebSearchOptions = nil
	deleteSearchExtraParams(cr.Params.ExtraParams)
	cr.Params.Tools = slices.DeleteFunc(cr.Params.Tools, func(t schemas.ChatTool) bool {
		return isWebSearchToolType(strings.ToLower(strings.TrimSpace(string(t.Type))))
	})
	if stripChoice && cr.Params.ToolChoice != nil && cr.Params.ToolChoice.ChatToolChoiceStruct != nil {
		s := cr.Params.ToolChoice.ChatToolChoiceStruct
		if isWebSearchToolType(strings.ToLower(string(s.Type))) {
			cr.Params.ToolChoice.ChatToolChoiceStruct = nil
			cr.Params.ToolChoice.ChatToolChoiceStr = new("auto")
		} else if s.Type == schemas.ChatToolChoiceTypeAllowedTools && s.AllowedTools != nil {
			s.AllowedTools.Tools = slices.DeleteFunc(s.AllowedTools.Tools, func(e schemas.ChatToolChoiceAllowedToolsTool) bool {
				return isWebSearchToolType(strings.ToLower(e.Type))
			})
		}
	}
}

func stripResponsesSearch(rr *schemas.BifrostResponsesRequest, dropNova2History, stripChoice bool) bool {
	if rr.Params != nil {
		deleteSearchExtraParams(rr.Params.ExtraParams)
		if len(rr.Params.Tools) > 0 {
			rr.Params.Tools, _ = filterResponsesSearchTools(rr.Params.Tools)
		}
		if stripChoice {
			stripResponsesToolChoice(rr.Params.ToolChoice)
		}
	}
	if len(rr.Input) == 0 {
		return false
	}
	kept := make([]schemas.ResponsesMessage, 0, len(rr.Input))
	for i := range rr.Input {
		msg := rr.Input[i]
		if dropNova2History && msg.Type != nil && *msg.Type == schemas.ResponsesMessageTypeWebSearchCall {
			continue
		}
		_, denyAll, dropItem := rewriteEmbeddedResponsesItemTools(&msg, true, func(tools []schemas.ResponsesTool) ([]schemas.ResponsesTool, bool, bool) {
			filtered, mod := filterResponsesSearchTools(tools)
			return filtered, mod, false
		})
		if denyAll {
			return true
		}
		if !dropItem {
			kept = append(kept, msg)
		}
	}
	rr.Input = kept
	return false
}

func stripResponsesToolChoice(tc *schemas.ResponsesToolChoice) {
	if tc == nil || tc.ResponsesToolChoiceStruct == nil {
		return
	}
	s := tc.ResponsesToolChoiceStruct
	if s.Type == schemas.ResponsesToolChoiceTypeWebSearchPreview || isWebSearchToolType(strings.ToLower(string(s.Type))) {
		tc.ResponsesToolChoiceStruct = nil
		tc.ResponsesToolChoiceStr = new("auto")
		return
	}
	if s.Type == schemas.ResponsesToolChoiceTypeAllowedTools {
		s.Tools = slices.DeleteFunc(s.Tools, func(d schemas.ResponsesToolChoiceAllowedToolDef) bool {
			return isWebSearchToolType(strings.ToLower(d.Type))
		})
	}
}

func rewriteEmbeddedResponsesItemTools(
	msg *schemas.ResponsesMessage,
	dropIfEmpty bool,
	fn func([]schemas.ResponsesTool) (updated []schemas.ResponsesTool, modified, denyAll bool),
) (modified, denyAll, dropItem bool) {
	if msg == nil || msg.Type == nil {
		return false, false, false
	}
	var rawTools json.RawMessage
	var isAdditional bool
	switch *msg.Type {
	case schemas.ResponsesMessageTypeAdditionalTools:
		rawTools, isAdditional = msg.AdditionalTools, true
	case schemas.ResponsesMessageTypeToolSearchOutput:
		rawTools = msg.ToolSearchOutputTools
	default:
		return false, false, false
	}
	if len(rawTools) == 0 {
		return false, false, false
	}
	var tools []schemas.ResponsesTool
	if json.Unmarshal(rawTools, &tools) != nil {
		return false, true, false
	}
	updated, mod, deny := fn(tools)
	if deny {
		return false, true, false
	}
	if !mod {
		return false, false, false
	}
	if len(updated) == 0 {
		if dropIfEmpty && isAdditional {
			return true, false, true
		}
		updated = []schemas.ResponsesTool{}
	}
	updatedRaw, err := json.Marshal(updated)
	if err != nil || !writeEmbeddedItemTools(msg, isAdditional, updatedRaw) {
		return false, true, false
	}
	return true, false, false
}

func writeEmbeddedItemTools(msg *schemas.ResponsesMessage, isAdditional bool, updatedToolsRaw []byte) bool {
	if !msg.IsVerbatimItem() {
		if isAdditional {
			msg.AdditionalTools = json.RawMessage(updatedToolsRaw)
		} else {
			msg.ToolSearchOutputTools = json.RawMessage(updatedToolsRaw)
		}
		return true
	}
	itemRaw, err := json.Marshal(*msg)
	var obj map[string]any
	if err != nil || json.Unmarshal(itemRaw, &obj) != nil {
		return false
	}
	obj["tools"] = json.RawMessage(updatedToolsRaw)
	rebuiltRaw, err := json.Marshal(obj)
	if err != nil {
		return false
	}
	nativeParts := slices.Clone(msg.ProviderNativeParts)
	var rebuilt schemas.ResponsesMessage
	if json.Unmarshal(rebuiltRaw, &rebuilt) != nil {
		return false
	}
	rebuilt.ProviderNativeParts = nativeParts
	*msg = rebuilt
	return true
}

func filterResponsesSearchTools(tools []schemas.ResponsesTool) ([]schemas.ResponsesTool, bool) {
	kept := make([]schemas.ResponsesTool, 0, len(tools))
	modified := false
	for _, t := range tools {
		if isWebSearchToolType(strings.ToLower(strings.TrimSpace(string(t.Type)))) {
			modified = true
			continue
		}
		if t.Type == schemas.ResponsesToolTypeNamespace {
			if t.Name != nil && strings.EqualFold(strings.TrimSpace(*t.Name), "web") {
				modified = true
				continue
			}
			if t.ResponsesToolNamespace != nil {
				if filtered, subMod := filterResponsesSearchTools(t.Tools); subMod {
					ns := *t.ResponsesToolNamespace
					ns.Tools = filtered
					t.ResponsesToolNamespace = &ns
					modified = true
				}
			}
		}
		kept = append(kept, t)
	}
	return kept, modified
}

func remapSearchToolChoice(req *schemas.BifrostRequest, hasClientWebSearchFunc bool) {
	if req == nil {
		return
	}
	if req.ChatRequest != nil && req.ChatRequest.Params != nil {
		remapChatToolChoice(req.ChatRequest.Params.ToolChoice, hasClientWebSearchFunc)
	}
	if req.ResponsesRequest != nil && req.ResponsesRequest.Params != nil {
		remapResponsesToolChoice(req.ResponsesRequest.Params.ToolChoice, hasClientWebSearchFunc)
	}
}

func remapChatToolChoice(tc *schemas.ChatToolChoice, hasClientWebSearchFunc bool) {
	if tc == nil || tc.ChatToolChoiceStruct == nil {
		return
	}
	s := tc.ChatToolChoiceStruct
	switch {
	case isWebSearchToolType(strings.ToLower(string(s.Type))):
		s.Type = schemas.ChatToolChoiceTypeFunction
		s.Function = &schemas.ChatToolChoiceFunction{Name: CanonicalToolName}
	case s.Type == schemas.ChatToolChoiceTypeFunction && !hasClientWebSearchFunc && s.Function != nil && s.Function.Name == clientWebSearchName:
		s.Function.Name = CanonicalToolName
	case s.Type == schemas.ChatToolChoiceTypeAllowedTools && s.AllowedTools != nil:
		for i := range s.AllowedTools.Tools {
			e := &s.AllowedTools.Tools[i]
			if isWebSearchToolType(strings.ToLower(e.Type)) || (!hasClientWebSearchFunc && e.Type == toolTypeFunction && e.Function.Name == clientWebSearchName) {
				e.Type, e.Function.Name = toolTypeFunction, CanonicalToolName
			}
		}
	}
}

func remapResponsesToolChoice(tc *schemas.ResponsesToolChoice, hasClientWebSearchFunc bool) {
	if tc == nil || tc.ResponsesToolChoiceStruct == nil {
		return
	}
	s := tc.ResponsesToolChoiceStruct
	switch {
	case s.Type == schemas.ResponsesToolChoiceTypeWebSearchPreview || isWebSearchToolType(strings.ToLower(string(s.Type))):
		s.Type, s.Name = schemas.ResponsesToolChoiceTypeFunction, new(CanonicalToolName)
	case s.Type == schemas.ResponsesToolChoiceTypeFunction && !hasClientWebSearchFunc && s.Name != nil && *s.Name == clientWebSearchName:
		s.Name = new(CanonicalToolName)
	case s.Type == schemas.ResponsesToolChoiceTypeAllowedTools:
		for i := range s.Tools {
			remapAllowedResponsesToolDef(&s.Tools[i], hasClientWebSearchFunc)
		}
	}
}

func remapAllowedResponsesToolDef(d *schemas.ResponsesToolChoiceAllowedToolDef, hasClientWebSearchFunc bool) {
	isClientWebSearch := !hasClientWebSearchFunc && strings.EqualFold(d.Type, toolTypeFunction) && d.Name != nil && *d.Name == clientWebSearchName
	if isWebSearchToolType(strings.ToLower(d.Type)) || isClientWebSearch {
		d.Type, d.Name = toolTypeFunction, new(CanonicalToolName)
	}
}

type nativeFilterSpec struct {
	baseProvider schemas.ModelProvider
	model        string
	aliases      []websearchbridge.BootAlias
	eff          EffectivePolicy
	fetchEff     EffectivePolicy
}

type nativeFilterResult struct {
	modified      bool
	denyAll       bool
	malformed     bool
	invalidDomain string
	unsupported   bool
}

func (r nativeFilterResult) hasError() bool {
	return r.malformed || r.invalidDomain != "" || r.unsupported || r.denyAll
}

func applyNativeFilters(ctx *schemas.BifrostContext, req *schemas.BifrostRequest, spec nativeFilterSpec) nativeFilterResult {
	if req == nil {
		return nativeFilterResult{}
	}
	if spec.eff.AllowedDomainsDenyAll {
		return nativeFilterResult{denyAll: true}
	}
	var res nativeFilterResult
	switch {
	case req.ChatRequest != nil && req.ChatRequest.Params != nil:
		res = applyChatNativeFilters(req.ChatRequest.Params, spec)
	case req.ResponsesRequest != nil:
		res = applyResponsesNativeFilters(req.ResponsesRequest, spec)
	}
	if res.hasError() {
		return res
	}
	if applyPerplexityDomainFilter(ctx, req, spec.baseProvider, spec.model, spec.eff) {
		res.modified = true
	}
	return res
}

func applyPerplexityDomainFilter(ctx *schemas.BifrostContext, req *schemas.BifrostRequest, baseProvider schemas.ModelProvider, model string, eff EffectivePolicy) bool {
	if !isPerplexityProvider(baseProvider) || (req.ResponsesRequest != nil && !isPerplexitySonarModel(model)) || (len(eff.AllowedDomains) == 0 && len(eff.BlockedDomains) == 0) {
		return false
	}
	var entries []string
	if len(eff.AllowedDomains) > 0 {
		entries = slices.Clone(eff.AllowedDomains)
	} else {
		entries = make([]string, len(eff.BlockedDomains))
		for i, d := range eff.BlockedDomains {
			entries[i] = "-" + d
		}
	}
	setPerplexityExtraParam(ctx, req, extraParamSearchDomainFilter, entries)
	return true
}

func applyChatNativeFilters(params *schemas.ChatParameters, spec nativeFilterSpec) nativeFilterResult {
	extraMod, malformed := consumeChatExtraWebSearchOptions(params, spec.baseProvider)
	if malformed {
		return nativeFilterResult{malformed: true}
	}
	res := nativeFilterResult{modified: extraMod}
	if wsRes := applyChatWebSearchOptionsFilters(params.WebSearchOptions, spec.eff); wsRes.hasError() {
		return wsRes
	} else if wsRes.modified {
		res.modified = true
	}
	for i := range params.Tools {
		t := &params.Tools[i]
		typ := strings.ToLower(strings.TrimSpace(string(t.Type)))
		if !isWebSearchToolType(typ) && !isWebFetchToolType(typ) {
			continue
		}
		tr := applyChatSearchToolFilters(t, isWebFetchToolType(typ), spec)
		if tr.hasError() {
			return tr
		}
		res.modified = res.modified || tr.modified
	}
	return res
}

func applyChatWebSearchOptionsFilters(ws *schemas.ChatWebSearchOptions, eff EffectivePolicy) nativeFilterResult {
	if ws == nil || (len(eff.AllowedDomains) == 0 && len(eff.BlockedDomains) == 0) {
		return nativeFilterResult{}
	}
	if ws.Filters == nil {
		ws.Filters = &schemas.ChatWebSearchOptionsFilters{}
	}
	var res nativeFilterResult
	if len(eff.AllowedDomains) > 0 {
		var empty bool
		ws.Filters.AllowedDomains, empty = intersectDomainLists(normalizeDomainList(ws.Filters.AllowedDomains), false, eff.AllowedDomains)
		if empty {
			return nativeFilterResult{denyAll: true}
		}
		res.modified = true
	}
	if len(eff.BlockedDomains) > 0 {
		ws.Filters.BlockedDomains = unionDomainLists(ws.Filters.BlockedDomains, eff.BlockedDomains)
		res.modified = true
	}
	return res
}

func clampMaxUses(cur **int, limit *int) bool {
	if limit == nil {
		return false
	}
	clamped := minIntPtr(*cur, limit)
	if *cur != nil && **cur == *clamped {
		return false
	}
	*cur = clamped
	return true
}

func applyChatSearchToolFilters(t *schemas.ChatTool, isFetch bool, spec nativeFilterSpec) nativeFilterResult {
	eff := spec.eff
	if isFetch {
		eff = spec.fetchEff
	}
	isAnthropicWire := effectiveSearchWireProvider(spec.baseProvider, spec.model, spec.aliases) == schemas.Anthropic
	modified := pinAnthropicChatTool(t, isFetch, isAnthropicWire, eff.AllowCodeExecSearch)
	if isFetch {
		nextA, nextB, dr := mergeToolDomainFilters(t.AllowedDomains, t.BlockedDomains, eff, isAnthropicWire)
		if dr.hasError() {
			return dr
		}
		if dr.modified {
			t.AllowedDomains, t.BlockedDomains, modified = nextA, nextB, true
		}
	} else {
		m, empty := applySearchDomainsInPlace(&t.AllowedDomains, &t.BlockedDomains, eff)
		if empty {
			return nativeFilterResult{denyAll: true}
		}
		modified = modified || m
	}
	modified = clampMaxUses(&t.MaxUses, eff.ExplicitMaxUses) || modified
	if modified {
		t.InvalidateSerialized()
	}
	return nativeFilterResult{modified: modified}
}

func pinAnthropicChatTool(t *schemas.ChatTool, isFetch, isAnthropicWire, allowCodeExec bool) bool {
	if !isAnthropicWire || allowCodeExec {
		return false
	}
	target := anthropicSafeWebSearchType
	if isFetch {
		target = anthropicSafeWebFetchType
	}
	var modified bool
	if string(t.Type) != target {
		t.Type, modified = schemas.ChatToolType(target), true
	}
	if isFetch && t.UseCache != nil {
		t.UseCache, modified = nil, true
	}
	return modified
}

func applySearchDomainsInPlace(allowed, blocked *[]string, eff EffectivePolicy) (modified, denyAll bool) {
	if len(eff.AllowedDomains) > 0 {
		next, empty := intersectDomainLists(normalizeDomainList(*allowed), false, eff.AllowedDomains)
		if empty {
			return false, true
		}
		*allowed, *blocked = next, slices.Clone(eff.BlockedDomains)
		return true, false
	}
	if len(eff.BlockedDomains) > 0 {
		*blocked = unionDomainLists(*blocked, eff.BlockedDomains)
		return true, false
	}
	return false, false
}

func applyResponsesNativeFilters(rr *schemas.BifrostResponsesRequest, spec nativeFilterSpec) nativeFilterResult {
	var res nativeFilterResult
	if rr.Params != nil {
		tr := applyResponsesToolSliceFilters(rr.Params.Tools, spec)
		if tr.hasError() {
			return tr
		}
		res.modified = tr.modified
	}
	for i := range rr.Input {
		var embeddedErr nativeFilterResult
		m, empty, _ := rewriteEmbeddedResponsesItemTools(&rr.Input[i], false, func(tools []schemas.ResponsesTool) ([]schemas.ResponsesTool, bool, bool) {
			sub := applyResponsesToolSliceFilters(tools, spec)
			if sub.hasError() {
				embeddedErr = sub
				return tools, false, true
			}
			return tools, sub.modified, false
		})
		if embeddedErr.hasError() {
			return embeddedErr
		}
		if empty {
			return nativeFilterResult{denyAll: true}
		}
		res.modified = res.modified || m
	}
	return res
}

func applyResponsesToolSliceFilters(tools []schemas.ResponsesTool, spec nativeFilterSpec) nativeFilterResult {
	var res nativeFilterResult
	for i := range tools {
		tr := applyOneResponsesToolFilters(&tools[i], spec)
		if tr.hasError() {
			return tr
		}
		res.modified = res.modified || tr.modified
	}
	return res
}

func applyOneResponsesToolFilters(t *schemas.ResponsesTool, spec nativeFilterSpec) nativeFilterResult {
	switch t.Type {
	case schemas.ResponsesToolTypeNamespace:
		if t.ResponsesToolNamespace != nil {
			return applyResponsesToolSliceFilters(t.Tools, spec)
		}
	case schemas.ResponsesToolTypeWebFetch:
		if t.ResponsesToolWebFetch == nil {
			t.ResponsesToolWebFetch = &schemas.ResponsesToolWebFetch{}
		}
		return applyResponsesWebFetchFilters(t.ResponsesToolWebFetch, spec)
	case schemas.ResponsesToolTypeWebSearch:
		if t.ResponsesToolWebSearch == nil {
			t.ResponsesToolWebSearch = &schemas.ResponsesToolWebSearch{}
		}
		return applyResponsesWebSearchFilters(t.ResponsesToolWebSearch, spec)
	default:
		return nativeFilterResult{}
	}
	return nativeFilterResult{}
}

func applyResponsesWebFetchFilters(wf *schemas.ResponsesToolWebFetch, spec nativeFilterSpec) nativeFilterResult {
	var res nativeFilterResult
	eff := spec.fetchEff
	isAnthropicWire := effectiveSearchWireProvider(spec.baseProvider, spec.model, spec.aliases) == schemas.Anthropic
	if isAnthropicWire && !eff.AllowCodeExecSearch {
		if wf.Version == nil || *wf.Version != anthropicSafeWebFetchType {
			wf.Version, res.modified = new(anthropicSafeWebFetchType), true
		}
		// web_fetch_20250910 rejects web_fetch_20260309+ use_cache and web_fetch_20260318+ response_inclusion.
		if wf.UseCache != nil {
			wf.UseCache, res.modified = nil, true
		}
		if wf.ResponseInclusion != nil {
			wf.ResponseInclusion, res.modified = nil, true
		}
	}
	var curA, curB []string
	if wf.Filters != nil {
		curA, curB = wf.Filters.AllowedDomains, wf.Filters.BlockedDomains
	}
	nextA, nextB, dr := mergeToolDomainFilters(curA, curB, eff, isAnthropicWire)
	if dr.hasError() {
		return dr
	}
	if dr.modified {
		if wf.Filters == nil {
			wf.Filters = &schemas.ResponsesToolWebSearchFilters{}
		}
		wf.Filters.AllowedDomains, wf.Filters.BlockedDomains, res.modified = nextA, nextB, true
	}
	res.modified = clampMaxUses(&wf.MaxUses, eff.ExplicitMaxUses) || res.modified
	return res
}

func applyResponsesWebSearchFilters(ws *schemas.ResponsesToolWebSearch, spec nativeFilterSpec) nativeFilterResult {
	var res nativeFilterResult
	eff := spec.eff
	if effectiveSearchWireProvider(spec.baseProvider, spec.model, spec.aliases) == schemas.Anthropic && !eff.AllowCodeExecSearch {
		if ws.Version == nil || *ws.Version != anthropicSafeWebSearchType {
			ws.Version, res.modified = new(anthropicSafeWebSearchType), true
		}
	}
	if len(eff.AllowedDomains) > 0 || len(eff.BlockedDomains) > 0 {
		if ws.Filters == nil {
			ws.Filters = &schemas.ResponsesToolWebSearchFilters{}
		}
		m, empty := applySearchDomainsInPlace(&ws.Filters.AllowedDomains, &ws.Filters.BlockedDomains, eff)
		if empty {
			return nativeFilterResult{denyAll: true}
		}
		res.modified = res.modified || m
	}
	res.modified = clampMaxUses(&ws.MaxUses, eff.ExplicitMaxUses) || res.modified
	return res
}

func mergeToolDomainFilters(curAllowed, curBlocked []string, eff EffectivePolicy, disallowBoth bool) (allowed, blocked []string, res nativeFilterResult) {
	if len(eff.AllowedDomains) == 0 && len(eff.BlockedDomains) == 0 {
		return curAllowed, curBlocked, nativeFilterResult{}
	}
	var err error
	if allowed, blocked, err = validateDomainPair(curAllowed, curBlocked); err != nil {
		return nil, nil, nativeFilterResult{invalidDomain: err.Error()}
	}
	if len(eff.AllowedDomains) > 0 {
		var empty bool
		if allowed, empty = intersectDomainLists(allowed, false, eff.AllowedDomains); empty {
			return nil, nil, nativeFilterResult{denyAll: true}
		}
	}
	if len(eff.BlockedDomains) > 0 {
		blocked = unionDomainLists(blocked, eff.BlockedDomains)
	}
	var denyAll bool
	if allowed, denyAll, blocked = pruneDomainFilters(allowed, false, blocked); denyAll {
		return nil, nil, nativeFilterResult{denyAll: true}
	}
	if disallowBoth && len(allowed) > 0 && len(blocked) > 0 {
		return nil, nil, nativeFilterResult{unsupported: true}
	}
	return allowed, blocked, nativeFilterResult{modified: true}
}

func deleteSearchExtraParams(extra map[string]any) {
	for k, val := range extra {
		switch strings.ToLower(strings.TrimSpace(k)) {
		case extraParamWebSearchOptions, extraParamSearchParameters, extraParamSearchDomainFilter, extraParamSearchRecencyFilter:
			delete(extra, k)
		case "plugins":
			stripLegacyWebPlugins(extra, k, val)
		}
	}
}

func stripLegacyWebPlugins(extra map[string]any, key string, val any) {
	if val == nil {
		return
	}
	raw, err := json.Marshal(val)
	var entries []map[string]any
	if err != nil || json.Unmarshal(raw, &entries) != nil {
		return
	}
	kept, changed := make([]map[string]any, 0, len(entries)), false
	for _, e := range entries {
		if isLegacyWebPluginEntry(e) {
			changed = true
			continue
		}
		kept = append(kept, e)
	}
	if !changed {
		return
	}
	if len(kept) == 0 {
		delete(extra, key)
	} else {
		extra[key] = kept
	}
}

func isLegacyWebPluginEntry(entry map[string]any) bool {
	for k, v := range entry {
		if strings.EqualFold(strings.TrimSpace(k), "id") {
			if id, ok := v.(string); ok && strings.EqualFold(strings.TrimSpace(id), "web") {
				return true
			}
		}
	}
	return false
}

func consumeChatExtraWebSearchOptions(params *schemas.ChatParameters, baseProvider schemas.ModelProvider) (modified, malformed bool) {
	if params == nil || len(params.ExtraParams) == 0 {
		return false, false
	}
	for k, val := range params.ExtraParams {
		if strings.ToLower(strings.TrimSpace(k)) != extraParamWebSearchOptions {
			continue
		}
		if isPerplexityProvider(baseProvider) && val != nil {
			if raw, err := json.Marshal(val); err == nil && len(raw) > 0 && raw[0] == '[' {
				continue
			}
		}
		if params.WebSearchOptions == nil && val != nil {
			raw, err := json.Marshal(val)
			var ws schemas.ChatWebSearchOptions
			if err != nil || json.Unmarshal(raw, &ws) != nil {
				return false, true
			}
			params.WebSearchOptions = &ws
		}
		delete(params.ExtraParams, k)
		modified = true
	}
	return modified, false
}
