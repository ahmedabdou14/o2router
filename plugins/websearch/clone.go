package websearch

import (
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/maximhq/bifrost/core/schemas"

	"github.com/ahmedabdou14/o2router/internal/websearchbridge"
	"github.com/ahmedabdou14/o2router/internal/websearchctx"
)

const (
	genAIPassthroughSuspendedKey  = schemas.BifrostContextKey("bifrost-genai-passthrough-suspended")
	injectedToolsSnapshotKeyName  = "injected-tools-passthrough-snapshot"
	anthropicSafeWebSearchType    = "web_search_20250305"
	extraParamWebSearchOptions    = "web_search_options"
	extraParamSearchParameters    = "search_parameters"
	extraParamSearchDomainFilter  = "search_domain_filter"
	extraParamSearchRecencyFilter = "search_recency_filter"
	extraParamDisableSearch       = "disable_search"
)

// cloneBifrostRequest performs a copy-on-write deep clone of req and its
// mutable sub-request fields so fallbacks and continuations never see mutations.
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
			p.ExtraParams = maps.Clone(p.ExtraParams)
			tc.Params = &p
		}
		cp.TextCompletionRequest = &tc
	case req.CompactionRequest != nil:
		cr := *req.CompactionRequest
		cr.ExtraParams = maps.Clone(cr.ExtraParams)
		if len(cr.Input) > 0 {
			cr.Input = cloneResponsesMessages(cr.Input)
		}
		cp.CompactionRequest = &cr
	}
	return &cp
}

func cloneChatRequest(cr *schemas.BifrostChatRequest) *schemas.BifrostChatRequest {
	cp := *cr
	if len(cr.Input) > 0 {
		cp.Input = slices.Clone(cr.Input)
	}
	if cr.Params != nil {
		cp.Params = cloneChatParams(cr.Params)
	}
	return &cp
}

func cloneChatParams(src *schemas.ChatParameters) *schemas.ChatParameters {
	p := *src
	if len(src.Tools) > 0 {
		p.Tools = make([]schemas.ChatTool, len(src.Tools))
		for i := range src.Tools {
			p.Tools[i] = schemas.DeepCopyChatTool(src.Tools[i])
		}
	}
	if src.WebSearchOptions != nil {
		p.WebSearchOptions = cloneChatWebSearchOptions(src.WebSearchOptions)
	}
	if src.ToolChoice != nil {
		p.ToolChoice = cloneChatToolChoice(src.ToolChoice)
	}
	if src.ExtraParams != nil {
		p.ExtraParams = maps.Clone(src.ExtraParams)
	}
	return &p
}

func cloneChatWebSearchOptions(src *schemas.ChatWebSearchOptions) *schemas.ChatWebSearchOptions {
	ws := *src
	if ws.Filters != nil {
		f := *ws.Filters
		f.AllowedDomains = slices.Clone(f.AllowedDomains)
		f.BlockedDomains = slices.Clone(f.BlockedDomains)
		ws.Filters = &f
	}
	return &ws
}

func cloneChatToolChoice(tc *schemas.ChatToolChoice) *schemas.ChatToolChoice {
	cp := *tc
	if tc.ChatToolChoiceStr != nil {
		cp.ChatToolChoiceStr = new(*tc.ChatToolChoiceStr)
	}
	if tc.ChatToolChoiceStruct != nil {
		s := *tc.ChatToolChoiceStruct
		if s.Function != nil {
			fn := *s.Function
			s.Function = &fn
		}
		if s.Custom != nil {
			cu := *s.Custom
			s.Custom = &cu
		}
		if s.AllowedTools != nil {
			at := *s.AllowedTools
			at.Tools = slices.Clone(at.Tools)
			s.AllowedTools = &at
		}
		cp.ChatToolChoiceStruct = &s
	}
	return &cp
}

func cloneResponsesRequest(rr *schemas.BifrostResponsesRequest) *schemas.BifrostResponsesRequest {
	cp := *rr
	if len(rr.Input) > 0 {
		cp.Input = cloneResponsesMessages(rr.Input)
	}
	if rr.Params != nil {
		p := *rr.Params
		if len(rr.Params.Tools) > 0 {
			p.Tools = cloneResponsesTools(rr.Params.Tools)
		}
		if rr.Params.ToolChoice != nil {
			p.ToolChoice = cloneResponsesToolChoice(rr.Params.ToolChoice)
		}
		if rr.Params.ExtraParams != nil {
			p.ExtraParams = maps.Clone(rr.Params.ExtraParams)
		}
		cp.Params = &p
	}
	return &cp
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
	for i := range in {
		out[i] = cloneOneResponsesTool(in[i])
	}
	return out
}

func cloneOneResponsesTool(t schemas.ResponsesTool) schemas.ResponsesTool {
	cp := t
	if t.Name != nil {
		cp.Name = new(*t.Name)
	}
	if t.ResponsesToolWebSearch != nil {
		ws := *t.ResponsesToolWebSearch
		ws.ExternalWebAccess = clonePtr(ws.ExternalWebAccess)
		ws.MaxUses = clonePtr(ws.MaxUses)
		ws.Version = clonePtr(ws.Version)
		if ws.Filters != nil {
			f := *ws.Filters
			f.AllowedDomains = slices.Clone(f.AllowedDomains)
			f.BlockedDomains = slices.Clone(f.BlockedDomains)
			ws.Filters = &f
		}
		cp.ResponsesToolWebSearch = &ws
	}
	if t.ResponsesToolNamespace != nil {
		ns := *t.ResponsesToolNamespace
		if len(ns.Tools) > 0 {
			ns.Tools = cloneResponsesTools(ns.Tools)
		}
		cp.ResponsesToolNamespace = &ns
	}
	return cp
}

func cloneResponsesToolChoice(tc *schemas.ResponsesToolChoice) *schemas.ResponsesToolChoice {
	cp := *tc
	if tc.ResponsesToolChoiceStr != nil {
		cp.ResponsesToolChoiceStr = new(*tc.ResponsesToolChoiceStr)
	}
	if tc.ResponsesToolChoiceStruct != nil {
		s := *tc.ResponsesToolChoiceStruct
		if s.Mode != nil {
			s.Mode = new(*s.Mode)
		}
		if s.Name != nil {
			s.Name = new(*s.Name)
		}
		if s.ServerLabel != nil {
			s.ServerLabel = new(*s.ServerLabel)
		}
		if len(s.Tools) > 0 {
			s.Tools = slices.Clone(s.Tools)
		}
		cp.ResponsesToolChoiceStruct = &s
	}
	return &cp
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
	if !clearSnapshot {
		return
	}
	root := ctx.Root()
	for k := range root.GetUserValues() {
		if fmt.Sprint(k) == injectedToolsSnapshotKeyName {
			root.ClearValue(k)
		}
	}
}

func ensureRequestExtraParams(req *schemas.BifrostRequest) map[string]any {
	if req == nil {
		return nil
	}
	switch {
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
	extra := ensureRequestExtraParams(req)
	if extra == nil {
		return
	}
	extra[key] = val
	// Bifrost's ToPerplexityChatCompletionRequest deletes disable_search and
	// search_domain_filter from ExtraParams in place; protect and re-stamp
	// before every conversion (Turn 1, Turn 2+ continuations, and retries).
	websearchctx.SetProtectedExtraParam(ctx, extra, key, val)
}

func stampPerplexityDisableSearch(ctx *schemas.BifrostContext, req *schemas.BifrostRequest, baseProvider schemas.ModelProvider, model string) {
	if !isPerplexityProvider(baseProvider) || req == nil {
		return
	}
	if req.ResponsesRequest != nil && !isPerplexitySonarModel(model) {
		return
	}
	if extra := ensureRequestExtraParams(req); extra != nil {
		delete(extra, extraParamSearchDomainFilter)
	}
	websearchctx.DeleteProtectedExtraParam(ctx, extraParamSearchDomainFilter)
	setPerplexityExtraParam(ctx, req, extraParamDisableSearch, true)
}

func hasPerplexityDisableSearch(req *schemas.BifrostRequest) bool {
	extra := requestExtraParams(req)
	v, ok := extra[extraParamDisableSearch].(bool)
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
	if stripChoice && cr.Params.ToolChoice != nil {
		stripChatToolChoice(cr.Params.ToolChoice)
	}
}

func stripChatToolChoice(tc *schemas.ChatToolChoice) {
	if tc.ChatToolChoiceStruct == nil {
		return
	}
	s := tc.ChatToolChoiceStruct
	if isWebSearchToolType(strings.ToLower(string(s.Type))) {
		tc.ChatToolChoiceStruct = nil
		tc.ChatToolChoiceStr = new("auto")
		return
	}
	if s.Type == schemas.ChatToolChoiceTypeAllowedTools && s.AllowedTools != nil {
		s.AllowedTools.Tools = slices.DeleteFunc(s.AllowedTools.Tools, func(entry schemas.ChatToolChoiceAllowedToolsTool) bool {
			return isWebSearchToolType(strings.ToLower(entry.Type))
		})
	}
}

func stripResponsesSearch(rr *schemas.BifrostResponsesRequest, dropNova2History, stripChoice bool) bool {
	if rr.Params != nil {
		deleteSearchExtraParams(rr.Params.ExtraParams)
		if len(rr.Params.Tools) > 0 {
			rr.Params.Tools, _ = filterResponsesSearchTools(rr.Params.Tools)
		}
		if stripChoice && rr.Params.ToolChoice != nil {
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
			if !mod {
				return tools, false, false
			}
			return filtered, true, false
		})
		if denyAll {
			return true
		}
		if dropItem {
			continue
		}
		kept = append(kept, msg)
	}
	rr.Input = kept
	return false
}

func embeddedItemToolsRaw(msg *schemas.ResponsesMessage) (raw json.RawMessage, isAdditional bool) {
	if msg == nil || msg.Type == nil {
		return nil, false
	}
	switch *msg.Type {
	case schemas.ResponsesMessageTypeAdditionalTools:
		return msg.AdditionalTools, true
	case schemas.ResponsesMessageTypeToolSearchOutput:
		return msg.ToolSearchOutputTools, false
	default:
		return nil, false
	}
}

func writeEmbeddedItemTools(msg *schemas.ResponsesMessage, isAdditional bool, updatedToolsRaw []byte) bool {
	if msg.IsVerbatimItem() {
		return rewriteVerbatimItemTools(msg, updatedToolsRaw)
	}
	if isAdditional {
		msg.AdditionalTools = json.RawMessage(updatedToolsRaw)
	} else {
		msg.ToolSearchOutputTools = json.RawMessage(updatedToolsRaw)
	}
	return true
}

func rewriteVerbatimItemTools(msg *schemas.ResponsesMessage, updatedToolsRaw []byte) bool {
	itemRaw, err := json.Marshal(*msg)
	if err != nil {
		return false
	}
	var obj map[string]any
	if err := json.Unmarshal(itemRaw, &obj); err != nil {
		return false
	}
	obj["tools"] = json.RawMessage(updatedToolsRaw)
	rebuiltRaw, err := json.Marshal(obj)
	if err != nil {
		return false
	}
	nativeParts := slices.Clone(msg.ProviderNativeParts)
	var rebuilt schemas.ResponsesMessage
	if err := json.Unmarshal(rebuiltRaw, &rebuilt); err != nil {
		return false
	}
	rebuilt.ProviderNativeParts = nativeParts
	*msg = rebuilt
	return true
}

// rewriteEmbeddedResponsesItemTools transforms embedded ResponsesTool arrays
// carried by additional_tools and tool_search_output items, updating both the
// verbatim rawPreserved bytes (for OpenAI pass-through) and the hoisted raw
// JSON fields (AdditionalTools / ToolSearchOutputTools) for non-OpenAI targets.
func rewriteEmbeddedResponsesItemTools(
	msg *schemas.ResponsesMessage,
	dropIfEmpty bool,
	fn func([]schemas.ResponsesTool) (updated []schemas.ResponsesTool, modified, denyAll bool),
) (modified, denyAll, dropItem bool) {
	rawTools, isAdditional := embeddedItemToolsRaw(msg)
	if len(rawTools) == 0 {
		return false, false, false
	}
	var tools []schemas.ResponsesTool
	if err := json.Unmarshal(rawTools, &tools); err != nil {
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
	updatedToolsRaw, err := json.Marshal(updated)
	if err != nil || !writeEmbeddedItemTools(msg, isAdditional, updatedToolsRaw) {
		return false, true, false
	}
	return true, false, false
}

func filterResponsesSearchTools(tools []schemas.ResponsesTool) ([]schemas.ResponsesTool, bool) {
	kept := make([]schemas.ResponsesTool, 0, len(tools))
	modified := false
	for i := range tools {
		t := tools[i]
		typ := strings.ToLower(strings.TrimSpace(string(t.Type)))
		if isWebSearchToolType(typ) {
			modified = true
			continue
		}
		if t.Type == schemas.ResponsesToolTypeNamespace {
			if t.Name != nil && strings.EqualFold(strings.TrimSpace(*t.Name), "web") {
				modified = true
				continue
			}
			if t.ResponsesToolNamespace != nil {
				filtered, subMod := filterResponsesSearchTools(t.Tools)
				if subMod {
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

func stripResponsesToolChoice(tc *schemas.ResponsesToolChoice) {
	if tc.ResponsesToolChoiceStruct == nil {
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

func remapSearchToolChoice(req *schemas.BifrostRequest, hasClientWebSearchFunc bool) {
	if req == nil {
		return
	}
	if req.ChatRequest != nil && req.ChatRequest.Params != nil && req.ChatRequest.Params.ToolChoice != nil {
		remapChatToolChoice(req.ChatRequest.Params.ToolChoice, hasClientWebSearchFunc)
	}
	if req.ResponsesRequest != nil && req.ResponsesRequest.Params != nil && req.ResponsesRequest.Params.ToolChoice != nil {
		remapResponsesToolChoice(req.ResponsesRequest.Params.ToolChoice, hasClientWebSearchFunc)
	}
}

func remapChatToolChoice(tc *schemas.ChatToolChoice, hasClientWebSearchFunc bool) {
	if tc.ChatToolChoiceStruct == nil {
		return
	}
	s := tc.ChatToolChoiceStruct
	switch {
	case isWebSearchToolType(strings.ToLower(string(s.Type))):
		s.Type = schemas.ChatToolChoiceTypeFunction
		s.Function = &schemas.ChatToolChoiceFunction{Name: CanonicalToolName}
	case s.Type == schemas.ChatToolChoiceTypeFunction && !hasClientWebSearchFunc &&
		s.Function != nil && s.Function.Name == clientWebSearchName:
		s.Function.Name = CanonicalToolName
	case s.Type == schemas.ChatToolChoiceTypeAllowedTools && s.AllowedTools != nil:
		for i := range s.AllowedTools.Tools {
			e := &s.AllowedTools.Tools[i]
			if isWebSearchToolType(strings.ToLower(e.Type)) ||
				(!hasClientWebSearchFunc && e.Type == toolTypeFunction && e.Function.Name == clientWebSearchName) {
				e.Type = toolTypeFunction
				e.Function.Name = CanonicalToolName
			}
		}
	}
}

func remapResponsesToolChoice(tc *schemas.ResponsesToolChoice, hasClientWebSearchFunc bool) {
	if tc.ResponsesToolChoiceStruct == nil {
		return
	}
	s := tc.ResponsesToolChoiceStruct
	switch {
	case s.Type == schemas.ResponsesToolChoiceTypeWebSearchPreview || isWebSearchToolType(strings.ToLower(string(s.Type))):
		s.Type = schemas.ResponsesToolChoiceTypeFunction
		s.Name = new(CanonicalToolName)
	case s.Type == schemas.ResponsesToolChoiceTypeFunction && !hasClientWebSearchFunc &&
		s.Name != nil && *s.Name == clientWebSearchName:
		s.Name = new(CanonicalToolName)
	case s.Type == schemas.ResponsesToolChoiceTypeAllowedTools:
		for i := range s.Tools {
			d := &s.Tools[i]
			if isWebSearchToolType(strings.ToLower(d.Type)) ||
				(!hasClientWebSearchFunc && strings.EqualFold(d.Type, toolTypeFunction) && d.Name != nil && *d.Name == clientWebSearchName) {
				d.Type = toolTypeFunction
				d.Name = new(CanonicalToolName)
			}
		}
	}
}

// applyNativeFilters injects explicit domain filters, clamps explicit max_uses,
// pins Anthropic web_search_20250305 unless allow_code_execution_search is true,
// and writes Perplexity ExtraParams["search_domain_filter"] with retry restore.
// It expects eff.AllowedDomains/eff.BlockedDomains to already incorporate any
// client filters and pruning.
func applyNativeFilters(ctx *schemas.BifrostContext, req *schemas.BifrostRequest, baseProvider schemas.ModelProvider, model string, aliases []websearchbridge.BootAlias, eff EffectivePolicy) (modified, denyAll, malformed bool) {
	if req == nil {
		return false, false, false
	}
	if eff.AllowedDomainsDenyAll {
		return false, true, false
	}
	switch {
	case req.ChatRequest != nil && req.ChatRequest.Params != nil:
		m, empty, bad := applyChatNativeFilters(req.ChatRequest.Params, baseProvider, model, aliases, eff)
		if bad {
			return false, false, true
		}
		if empty {
			return false, true, false
		}
		modified = m
	case req.ResponsesRequest != nil:
		m, empty := applyResponsesNativeFilters(req.ResponsesRequest, baseProvider, model, aliases, eff)
		if empty {
			return false, true, false
		}
		modified = m
	}
	if applyPerplexityDomainFilter(ctx, req, baseProvider, model, eff) {
		modified = true
	}
	return modified, false, false
}

func applyPerplexityDomainFilter(ctx *schemas.BifrostContext, req *schemas.BifrostRequest, baseProvider schemas.ModelProvider, model string, eff EffectivePolicy) bool {
	if !isPerplexityProvider(baseProvider) {
		return false
	}
	if req.ResponsesRequest != nil && !isPerplexitySonarModel(model) {
		return false
	}
	if len(eff.AllowedDomains) == 0 && len(eff.BlockedDomains) == 0 {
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

func applyChatNativeFilters(params *schemas.ChatParameters, baseProvider schemas.ModelProvider, model string, aliases []websearchbridge.BootAlias, eff EffectivePolicy) (modified, denyAll, malformed bool) {
	extraModified, extraMalformed := consumeChatExtraWebSearchOptions(params, baseProvider)
	if extraMalformed {
		return false, false, true
	}
	mod, empty := applyChatWebSearchOptionFilters(params.WebSearchOptions, eff)
	if empty {
		return false, true, false
	}
	modified = mod || extraModified
	for i := range params.Tools {
		t := &params.Tools[i]
		if !isWebSearchToolType(strings.ToLower(strings.TrimSpace(string(t.Type)))) {
			continue
		}
		m, empty := applyChatSearchToolFilters(t, baseProvider, model, aliases, eff)
		if empty {
			return false, true, false
		}
		if m {
			modified = true
		}
	}
	return modified, false, false
}

func applyChatWebSearchOptionFilters(ws *schemas.ChatWebSearchOptions, eff EffectivePolicy) (bool, bool) {
	if ws == nil || (len(eff.AllowedDomains) == 0 && len(eff.BlockedDomains) == 0) {
		return false, false
	}
	if ws.Filters == nil {
		ws.Filters = &schemas.ChatWebSearchOptionsFilters{}
	}
	modified := false
	if len(eff.AllowedDomains) > 0 {
		var empty bool
		ws.Filters.AllowedDomains, empty = intersectDomainLists(
			normalizeDomainList(ws.Filters.AllowedDomains), false, eff.AllowedDomains,
		)
		if empty {
			return false, true
		}
		modified = true
	}
	if len(eff.BlockedDomains) > 0 {
		ws.Filters.BlockedDomains = unionDomainLists(ws.Filters.BlockedDomains, eff.BlockedDomains)
		modified = true
	}
	return modified, false
}

func applyChatSearchToolFilters(t *schemas.ChatTool, baseProvider schemas.ModelProvider, model string, aliases []websearchbridge.BootAlias, eff EffectivePolicy) (bool, bool) {
	modified := false
	if effectiveSearchWireProvider(baseProvider, model, aliases) == schemas.Anthropic && !eff.AllowCodeExecSearch && string(t.Type) != anthropicSafeWebSearchType {
		t.Type = schemas.ChatToolType(anthropicSafeWebSearchType)
		modified = true
	}
	if len(eff.AllowedDomains) > 0 {
		var empty bool
		t.AllowedDomains, empty = intersectDomainLists(normalizeDomainList(t.AllowedDomains), false, eff.AllowedDomains)
		if empty {
			return false, true
		}
		modified = true
	}
	if len(eff.BlockedDomains) > 0 {
		t.BlockedDomains = unionDomainLists(t.BlockedDomains, eff.BlockedDomains)
		modified = true
	}
	if eff.ExplicitMaxUses != nil {
		clamped := minIntPtr(t.MaxUses, eff.ExplicitMaxUses)
		if t.MaxUses == nil || *t.MaxUses != *clamped {
			t.MaxUses = clamped
			modified = true
		}
	}
	if modified {
		t.InvalidateSerialized()
	}
	return modified, false
}

func applyResponsesNativeFilters(rr *schemas.BifrostResponsesRequest, baseProvider schemas.ModelProvider, model string, aliases []websearchbridge.BootAlias, eff EffectivePolicy) (bool, bool) {
	modified := false
	if rr.Params != nil {
		for i := range rr.Params.Tools {
			m, empty := applyOneResponsesToolFilters(&rr.Params.Tools[i], baseProvider, model, aliases, eff)
			if empty {
				return false, true
			}
			if m {
				modified = true
			}
		}
	}
	for i := range rr.Input {
		m, empty, _ := rewriteEmbeddedResponsesItemTools(&rr.Input[i], false, func(tools []schemas.ResponsesTool) ([]schemas.ResponsesTool, bool, bool) {
			mod, deny := applyNamespaceToolFilters(tools, baseProvider, model, aliases, eff)
			return tools, mod, deny
		})
		if empty {
			return false, true
		}
		if m {
			modified = true
		}
	}
	return modified, false
}

func applyOneResponsesToolFilters(t *schemas.ResponsesTool, baseProvider schemas.ModelProvider, model string, aliases []websearchbridge.BootAlias, eff EffectivePolicy) (bool, bool) {
	if t.Type == schemas.ResponsesToolTypeNamespace && t.ResponsesToolNamespace != nil {
		return applyNamespaceToolFilters(t.Tools, baseProvider, model, aliases, eff)
	}
	if t.Type != schemas.ResponsesToolTypeWebSearch {
		return false, false
	}
	if t.ResponsesToolWebSearch == nil {
		t.ResponsesToolWebSearch = &schemas.ResponsesToolWebSearch{}
	}
	return applyResponsesWebSearchFilters(t.ResponsesToolWebSearch, baseProvider, model, aliases, eff)
}

func applyNamespaceToolFilters(tools []schemas.ResponsesTool, baseProvider schemas.ModelProvider, model string, aliases []websearchbridge.BootAlias, eff EffectivePolicy) (bool, bool) {
	modified := false
	for i := range tools {
		m, empty := applyOneResponsesToolFilters(&tools[i], baseProvider, model, aliases, eff)
		if empty {
			return false, true
		}
		if m {
			modified = true
		}
	}
	return modified, false
}

func applyResponsesWebSearchFilters(ws *schemas.ResponsesToolWebSearch, baseProvider schemas.ModelProvider, model string, aliases []websearchbridge.BootAlias, eff EffectivePolicy) (bool, bool) {
	modified := false
	if effectiveSearchWireProvider(baseProvider, model, aliases) == schemas.Anthropic && !eff.AllowCodeExecSearch {
		if ws.Version == nil || *ws.Version != anthropicSafeWebSearchType {
			ws.Version = new(anthropicSafeWebSearchType)
			modified = true
		}
	}
	fm, empty := applyResponsesDomainFilters(ws, eff)
	if empty {
		return false, true
	}
	modified = modified || fm
	if eff.ExplicitMaxUses != nil {
		clamped := minIntPtr(ws.MaxUses, eff.ExplicitMaxUses)
		if ws.MaxUses == nil || *ws.MaxUses != *clamped {
			ws.MaxUses = clamped
			modified = true
		}
	}
	return modified, false
}

func applyResponsesDomainFilters(ws *schemas.ResponsesToolWebSearch, eff EffectivePolicy) (bool, bool) {
	if len(eff.AllowedDomains) == 0 && len(eff.BlockedDomains) == 0 {
		return false, false
	}
	if ws.Filters == nil {
		ws.Filters = &schemas.ResponsesToolWebSearchFilters{}
	}
	modified := false
	if len(eff.AllowedDomains) > 0 {
		var empty bool
		ws.Filters.AllowedDomains, empty = intersectDomainLists(
			normalizeDomainList(ws.Filters.AllowedDomains), false, eff.AllowedDomains,
		)
		if empty {
			return false, true
		}
		modified = true
	}
	if len(eff.BlockedDomains) > 0 {
		ws.Filters.BlockedDomains = unionDomainLists(ws.Filters.BlockedDomains, eff.BlockedDomains)
		modified = true
	}
	return modified, false
}

func deleteSearchExtraParams(extra map[string]any) {
	for k, val := range extra {
		lk := strings.ToLower(strings.TrimSpace(k))
		if lk == extraParamWebSearchOptions || lk == extraParamSearchParameters ||
			lk == extraParamSearchDomainFilter || lk == extraParamSearchRecencyFilter {
			delete(extra, k)
			continue
		}
		if lk == "plugins" && val != nil {
			kept, changed := stripLegacyWebPlugins(val)
			if !changed {
				continue
			}
			if len(kept) == 0 {
				delete(extra, k)
			} else {
				extra[k] = kept
			}
		}
	}
}

func stripLegacyWebPlugins(val any) ([]map[string]any, bool) {
	raw, err := json.Marshal(val)
	if err != nil {
		return nil, false
	}
	var entries []map[string]any
	if err := json.Unmarshal(raw, &entries); err != nil {
		return nil, false
	}
	kept := make([]map[string]any, 0, len(entries))
	changed := false
	for _, entry := range entries {
		if isLegacyWebPluginEntry(entry) {
			changed = true
			continue
		}
		kept = append(kept, entry)
	}
	return kept, changed
}

func isLegacyWebPluginEntry(entry map[string]any) bool {
	for k, v := range entry {
		if !strings.EqualFold(strings.TrimSpace(k), "id") {
			continue
		}
		if id, ok := v.(string); ok && strings.EqualFold(strings.TrimSpace(id), "web") {
			return true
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
				// Perplexity's Chat converter expects ExtraParams["web_search_options"]
				// as an array of WebSearchOption objects (carrying no domain filters).
				continue
			}
		}
		if params.WebSearchOptions == nil && val != nil {
			raw, err := json.Marshal(val)
			if err != nil {
				return false, true
			}
			var ws schemas.ChatWebSearchOptions
			if err := json.Unmarshal(raw, &ws); err != nil {
				return false, true
			}
			params.WebSearchOptions = &ws
		}
		delete(params.ExtraParams, k)
		modified = true
	}
	return modified, false
}
