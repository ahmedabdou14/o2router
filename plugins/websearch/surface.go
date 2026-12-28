package websearch

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"net/http"
	"path"
	"reflect"
	"slices"
	"strings"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/tidwall/gjson"

	"github.com/ahmedabdou14/o2router/internal/websearchbridge"
	"github.com/ahmedabdou14/o2router/internal/websearchctx"
)

// ModelCapabilities holds ModelCatalog forced-choice predicates exposed via Bridge.
type ModelCapabilities = websearchbridge.ModelCapabilities

const (
	openRouterWebFetchToolType = "openrouter:web_fetch"
	toolTypeCodeExecution      = "code_execution"
	errCodeEgressToolDenied    = "policy_websearch_egress_tool_denied"
	errCodeOpaqueRequest       = "policy_websearch_opaque_request"
	errCodeInvalidRawItem      = "policy_websearch_invalid_raw_item"
	errCodeUnknownToolType     = "policy_websearch_unknown_tool_type"
	errCodeReservedToolName    = "policy_websearch_reserved_tool_name"
	errCodePolicyDenied        = "policy_websearch_denied"
)

type surfaceFlags uint32

const (
	flagSearchSurface surfaceFlags = 1 << iota
	flagNativeToolSearch
	flagImplicitModelSearch
	flagColonOnline
	flagNova2History
	flagClientWebSearchFunc
	flagHostedWebSearchTool
	flagHostedWebFetch
	flagUnrewritableWebFetch
	flagHostedXSearch
	flagPreviewWebSearchTool
	flagCodeInterpreterOrShell
	flagContainerIDReplay
	flagAnthropicCodeExecSearch
	flagUnrewritableRawSearch
	flagLegacyWebPlugins
	flagLegacySearchParams
	flagForcedSearch
	flagForcedChoice
	flagForcedSpecificFunc
	flagForcedAllowedTools
	flagAmbiguousWebSearchChoice

	// Choice flags stay scoped to top-level tool_choice and are not merged from sub-reports.
	mergeableSurfaceFlags = flagSearchSurface | flagNativeToolSearch | flagImplicitModelSearch |
		flagColonOnline | flagNova2History | flagClientWebSearchFunc | flagHostedWebSearchTool |
		flagHostedWebFetch | flagUnrewritableWebFetch | flagHostedXSearch | flagPreviewWebSearchTool |
		flagCodeInterpreterOrShell | flagContainerIDReplay | flagAnthropicCodeExecSearch |
		flagUnrewritableRawSearch | flagLegacyWebPlugins | flagLegacySearchParams
)

var (
	rawForbiddenTopKeys = []string{
		"mcp_servers", extraParamSearchParameters, "plugins", "compound_custom",
		"agent", "cachedContent", "cached_content", "prompt", "models",
	}
	geminiSafeToolKeys = map[string]bool{
		"functionDeclarations": true, "function_declarations": true,
		"codeExecution": true, toolTypeCodeExecution: true,
	}
	geminiSearchToolKeys = map[string]bool{
		"googleSearch": true, "google_search": true,
		"googleSearchRetrieval": true, "google_search_retrieval": true,
		"enterpriseWebSearch": true, "enterprise_web_search": true,
		"googleMaps": true, "google_maps": true, "retrieval": true,
	}
	geminiFetchToolKeys      = map[string]bool{"urlContext": true, "url_context": true}
	safeNonEgressExtraParams = map[string]bool{
		"seed": true, "logprobs": true, "top_logprobs": true, "top_p": true, "n": true,
		"audio": true, "prediction": true, "repetition_penalty": true, "min_p": true, "top_k": true,
		"thinking": true, "reasoning_effort": true, "reasoning_display": true, "metadata": true,
		"user": true, "store": true, "service_tier": true, "prompt_cache_key": true,
		"safety_identifier": true, "disable_search": true, "cache_salt": true, "cache_control": true,
		"speed": true, "inference_geo": true, "task_budget": true, "presence_penalty": true,
		"frequency_penalty": true, "stop": true, "response_format": true, "parallel_tool_calls": true,
		"truncation": true, "include": true, "context_management": true, "max_completion_tokens": true,
	}
	safeCodeInterpreterKeys = map[string]bool{jsonFieldType: true, "file_ids": true, "memory_limit": true}
	rawBodySliceType        = reflect.TypeFor[[]byte]()
	extraParamsMapType      = reflect.TypeFor[map[string]any]()
)

type surfaceReport struct {
	flags      surfaceFlags
	denyStatus int
	denyCode   string
	denyMsg    string
}

func (r surfaceReport) has(f surfaceFlags) bool { return r.flags&f != 0 }
func (r *surfaceReport) set(f surfaceFlags)     { r.flags |= f }
func (r surfaceReport) hasHostedFetchOrX() bool { return r.has(flagHostedWebFetch | flagHostedXSearch) }
func (r *surfaceReport) denied() bool           { return r.denyStatus != 0 }
func (r *surfaceReport) setDeny(status int, code, msg string) {
	if r.denyStatus == 0 {
		r.denyStatus, r.denyCode, r.denyMsg = status, code, msg
	}
}

type scanOptions struct {
	eff           EffectivePolicy
	baseProvider  schemas.ModelProvider
	restrictive   bool
	isNova2Target bool
	reservedNames map[string]bool
	aliases       []websearchbridge.BootAlias
	model         string
}

func aliasMatchesModel(a websearchbridge.BootAlias, pred func(string) bool) bool {
	return (a.ModelID != "" && pred(a.ModelID)) || (a.ModelName != "" && pred(a.ModelName))
}

func isRealtimeRequestType(rt schemas.RequestType) bool {
	switch rt {
	case schemas.WebSocketResponsesRequest, schemas.RealtimeRequest,
		schemas.LiveRequest, schemas.LiveContentRequest, schemas.LiveSidebandRequest:
		return true
	default:
		return false
	}
}

func modelBaseName(model string) string {
	s := strings.ToLower(strings.TrimSpace(model))
	if i := strings.LastIndex(s, "/"); i >= 0 {
		s = s[i+1:]
	}
	if i := strings.Index(s, ":"); i >= 0 {
		s = s[:i]
	}
	return s
}

func hasColonOnlineToken(lowerModel string) bool {
	parts := strings.Split(lowerModel, ":")
	return len(parts) > 1 && slices.Contains(parts[1:], "online")
}

func stripColonOnlineToken(model string) (string, bool) {
	parts := strings.Split(model, ":")
	if len(parts) <= 1 {
		return model, false
	}
	kept := make([]string, 0, len(parts))
	kept = append(kept, parts[0])
	stripped := false
	for _, seg := range parts[1:] {
		if strings.EqualFold(seg, "online") {
			stripped = true
			continue
		}
		kept = append(kept, seg)
	}
	return strings.Join(kept, ":"), stripped
}

func isGeminiInteractionsAgentModel(model string) bool {
	base := modelBaseName(model)
	return strings.HasPrefix(base, "deep-research-") || strings.HasPrefix(base, "antigravity-")
}

func isImplicitSearchModel(model string, extra []string) bool {
	lower := strings.ToLower(strings.TrimSpace(model))
	if lower == "" {
		return false
	}
	if strings.HasPrefix(lower, "@preset/") || hasColonOnlineToken(lower) {
		return true
	}
	base := modelBaseName(lower)
	if strings.HasPrefix(base, "sonar") || strings.HasPrefix(base, "compound") ||
		strings.Contains(base, "-search-api") || strings.Contains(base, "-search-preview") ||
		strings.Contains(base, "deep-research") || strings.HasPrefix(base, "antigravity-") {
		return true
	}
	return matchesExtraImplicitPattern(lower, base, extra)
}

func matchesExtraImplicitPattern(lower, base string, extra []string) bool {
	if len(extra) == 0 {
		return false
	}
	lastSeg := lower
	if i := strings.LastIndex(lastSeg, "/"); i >= 0 {
		lastSeg = lastSeg[i+1:]
	}
	for _, pat := range extra {
		p := strings.ReplaceAll(strings.ToLower(strings.TrimSpace(pat)), "/", "\x00")
		if p == "" {
			continue
		}
		for _, cand := range []string{lower, lastSeg, base} {
			if ok, err := path.Match(p, strings.ReplaceAll(cand, "/", "\x00")); err == nil && ok {
				return true
			}
		}
	}
	return false
}

func scanRequestSurface(ctx *schemas.BifrostContext, req *schemas.BifrostRequest, opts scanOptions) surfaceReport {
	var rep surfaceReport
	if req == nil {
		return rep
	}
	checkImplicitModels(opts, &rep)
	if opts.restrictive {
		checkOpaqueRequests(ctx, req, &rep)
		checkExtraHeaders(ctx, &rep)
		if rep.denied() {
			return rep
		}
	}
	if req.CountTokensRequest == nil && req.RequestType != schemas.CountTokensRequest {
		if raw := requestRawBody(req); len(raw) > 0 {
			scanRawRequestJSON(raw, opts, &rep)
			if rep.denied() {
				return rep
			}
		}
	}
	scanTypedRequest(req, opts, &rep)
	if !rep.denied() && opts.restrictive && rep.has(flagCodeInterpreterOrShell) && rep.has(flagContainerIDReplay) {
		rep.setDeny(http.StatusForbidden, errCodeEgressToolDenied,
			"Reusing container IDs with code_interpreter or shell is denied under restrictive websearch policy.")
	}
	return rep
}

func scanTypedRequest(req *schemas.BifrostRequest, opts scanOptions, rep *surfaceReport) {
	switch {
	case req.ChatRequest != nil:
		scanChatRequest(req.ChatRequest, opts, rep)
	case req.ResponsesRequest != nil:
		scanResponsesRequest(req.ResponsesRequest, opts, rep)
	case req.CompactionRequest != nil:
		scanCompactionRequest(req.CompactionRequest, opts, rep)
	}
	if !rep.denied() {
		scanExtraParams(req, opts, rep)
	}
}

func checkImplicitModels(opts scanOptions, rep *surfaceReport) {
	if hasColonOnlineToken(strings.ToLower(strings.TrimSpace(opts.model))) {
		rep.set(flagColonOnline | flagSearchSurface | flagImplicitModelSearch)
	}
	isImplicit := func(m string) bool { return isImplicitSearchModel(m, opts.eff.AdditionalImplicit) }
	if isImplicit(opts.model) || slices.ContainsFunc(opts.aliases, func(a websearchbridge.BootAlias) bool { return aliasMatchesModel(a, isImplicit) }) {
		rep.set(flagSearchSurface | flagImplicitModelSearch)
	}
	hasFetchAgent := isGeminiInteractionsAgentModel(opts.model) ||
		slices.ContainsFunc(opts.aliases, func(a websearchbridge.BootAlias) bool { return aliasMatchesModel(a, isGeminiInteractionsAgentModel) })
	if hasFetchAgent && !opts.eff.SearchDenied() && !opts.eff.VPCOnly && !opts.eff.AllowWebFetchEffective() {
		rep.setDeny(http.StatusForbidden, errCodeEgressToolDenied, "Hosted URL fetch agent model is denied by websearch policy.")
	}
}

func checkOpaqueRequests(ctx *schemas.BifrostContext, req *schemas.BifrostRequest, rep *surfaceReport) {
	switch {
	case req.RequestType == schemas.BatchCreateRequest || req.BatchCreateRequest != nil:
		rep.setDeny(http.StatusForbidden, errCodeOpaqueRequest, "Batch creation requests are denied under restrictive websearch policy.")
	case req.RequestType == schemas.PassthroughRequest || req.RequestType == schemas.PassthroughStreamRequest || req.PassthroughRequest != nil:
		rep.setDeny(http.StatusForbidden, errCodeOpaqueRequest, "Passthrough requests are denied under restrictive websearch policy.")
	case req.CachedContentCreateRequest != nil || req.CachedContentUpdateRequest != nil ||
		req.RequestType == schemas.CachedContentCreateRequest || req.RequestType == schemas.CachedContentUpdateRequest:
		rep.setDeny(http.StatusForbidden, errCodeOpaqueRequest, "Cached content creation or mutation is denied under restrictive websearch policy.")
	default:
		checkOpaqueContextFlags(ctx, req, rep)
	}
}

func checkOpaqueContextFlags(ctx *schemas.BifrostContext, req *schemas.BifrostRequest, rep *surfaceReport) {
	if ctx == nil {
		return
	}
	if large, _ := ctx.Value(schemas.BifrostContextKeyLargePayloadMode).(bool); large {
		rep.setDeny(http.StatusForbidden, errCodeOpaqueRequest, "Large payload mode is denied under restrictive websearch policy.")
		return
	}
	if useRaw, _ := ctx.Value(schemas.BifrostContextKeyUseRawRequestBody).(bool); useRaw &&
		req.CountTokensRequest == nil && req.RequestType != schemas.CountTokensRequest && !hasTypedInput(req) {
		rep.setDeny(http.StatusForbidden, errCodeOpaqueRequest, "Opaque raw request bodies without typed inputs are denied under restrictive websearch policy.")
	}
}

func checkExtraHeaders(ctx *schemas.BifrostContext, rep *surfaceReport) {
	if ctx == nil || rep.denied() {
		return
	}
	extraHeaders, _ := ctx.Value(schemas.BifrostContextKeyExtraHeaders).(map[string][]string)
	for k, vals := range extraHeaders {
		if !strings.EqualFold(k, "anthropic-beta") {
			continue
		}
		for _, v := range vals {
			for tok := range strings.SplitSeq(v, ",") {
				if strings.HasPrefix(strings.ToLower(strings.TrimSpace(tok)), "mcp-client") {
					rep.setDeny(http.StatusForbidden, errCodeEgressToolDenied, "Anthropic MCP connector beta header is denied under restrictive websearch policy.")
					return
				}
			}
		}
	}
}

func scanRawRequestJSON(raw []byte, opts scanOptions, rep *surfaceReport) {
	if !gjson.ValidBytes(raw) {
		if opts.restrictive {
			rep.setDeny(http.StatusBadRequest, errCodeInvalidRawItem, "Malformed raw JSON request body.")
		}
		return
	}
	if opts.restrictive {
		scanRawRestrictiveTopKeys(raw, rep)
	} else {
		scanRawPermissiveTopKeys(raw, opts, rep)
	}
	if rep.denied() {
		return
	}
	if gjson.GetBytes(raw, extraParamWebSearchOptions).Exists() {
		rep.set(flagSearchSurface | flagNativeToolSearch)
	}
	if tools := gjson.GetBytes(raw, "tools"); tools.Exists() && tools.IsArray() {
		tools.ForEach(func(_, item gjson.Result) bool {
			scanRawToolObject(item, opts, rep)
			return !rep.denied()
		})
	}
}

func scanRawRestrictiveTopKeys(raw []byte, rep *surfaceReport) {
	for _, key := range rawForbiddenTopKeys {
		if gjson.GetBytes(raw, key).Exists() {
			rep.setDeny(http.StatusForbidden, errCodeEgressToolDenied, fmt.Sprintf("Raw JSON key %q is denied under restrictive websearch policy.", key))
			return
		}
	}
	if c := gjson.GetBytes(raw, "container"); c.Exists() && c.Type != gjson.Null {
		validateRawContainer([]byte(c.Raw), rep)
	}
}

func scanRawPermissiveTopKeys(raw []byte, opts scanOptions, rep *surfaceReport) {
	if gjson.GetBytes(raw, extraParamSearchParameters).Exists() {
		rep.set(flagSearchSurface | flagNativeToolSearch | flagLegacySearchParams)
	}
	if p := gjson.GetBytes(raw, "plugins"); p.Exists() && p.Type != gjson.Null {
		applyLegacyPluginsCheck([]byte(p.Raw), rep)
	}
	if isGeminiOrVertexProvider(opts.baseProvider) {
		if a := gjson.GetBytes(raw, "agent"); a.Exists() && a.Type != gjson.Null && (a.Type != gjson.String || strings.TrimSpace(a.String()) != "") {
			markGeminiInteractionsAgentSurface(opts, rep)
			if rep.denied() {
				return
			}
		}
	}
	if cc := gjson.GetBytes(raw, "compound_custom"); cc.Exists() && cc.Type != gjson.Null {
		rep.set(flagSearchSurface | flagNativeToolSearch | flagUnrewritableRawSearch)
	}
}

func validateRawContainer(raw []byte, rep *surfaceReport) {
	var asStr string
	if jsonv2.Unmarshal(raw, &asStr) == nil {
		if strings.TrimSpace(asStr) != "" {
			rep.setDeny(http.StatusForbidden, errCodeEgressToolDenied, "Container ID references are denied under restrictive websearch policy.")
		}
		return
	}
	var strictObj struct {
		ID     *string           `json:"id"`
		Skills []json.RawMessage `json:"skills"`
	}
	if jsonv2.Unmarshal(raw, &strictObj, jsonv2.RejectUnknownMembers(true)) != nil {
		rep.setDeny(http.StatusForbidden, errCodeEgressToolDenied, "Unsupported container configuration is denied under restrictive websearch policy.")
		return
	}
	if strictObj.ID != nil && strings.TrimSpace(*strictObj.ID) != "" {
		rep.setDeny(http.StatusForbidden, errCodeEgressToolDenied, "Container ID references are denied under restrictive websearch policy.")
	}
}

func scanRawToolObject(item gjson.Result, opts scanOptions, rep *surfaceReport) {
	if !item.IsObject() {
		return
	}
	if typRes := item.Get(jsonFieldType); typRes.Exists() && typRes.Type == gjson.String {
		scanRawTypedTool(strings.ToLower(strings.TrimSpace(typRes.String())), opts, rep)
		return
	}
	item.ForEach(func(k, _ gjson.Result) bool {
		return classifyGeminiToolKey(k.String(), false, opts, rep)
	})
}

func classifyGeminiToolKey(key string, unrewritableSearch bool, opts scanOptions, rep *surfaceReport) bool {
	switch {
	case geminiSafeToolKeys[key]:
		if key == "codeExecution" || key == toolTypeCodeExecution {
			rep.set(flagCodeInterpreterOrShell)
		}
	case geminiSearchToolKeys[key]:
		rep.set(flagSearchSurface | flagNativeToolSearch)
		if unrewritableSearch {
			rep.set(flagUnrewritableRawSearch)
		}
	case geminiFetchToolKeys[key]:
		markHostedWebFetchTool(true, opts, rep)
		return !rep.denied()
	case opts.restrictive:
		code := errCodeUnknownToolType
		if unrewritableSearch {
			code = errCodeEgressToolDenied
		}
		rep.setDeny(http.StatusForbidden, code, fmt.Sprintf("Tool key %q is denied under restrictive websearch policy.", key))
		return false
	}
	return true
}

func markHostedWebFetchTool(unrewritable bool, opts scanOptions, rep *surfaceReport) {
	if !opts.eff.AllowWebFetchEffective() {
		rep.setDeny(http.StatusForbidden, errCodeEgressToolDenied, "Hosted web_fetch tool is denied by websearch policy.")
		return
	}
	rep.set(flagHostedWebFetch)
	if unrewritable {
		rep.set(flagUnrewritableWebFetch)
	}
}

func markHostedXSearchTool(opts scanOptions, rep *surfaceReport) {
	if !opts.eff.AllowXSearchEffective() {
		rep.setDeny(http.StatusForbidden, errCodeEgressToolDenied, "Hosted x_search tool is denied by websearch policy.")
		return
	}
	rep.set(flagHostedXSearch)
}

func isCodeExecutionOrShellType(typ string) bool {
	return typ == "code_interpreter" || typ == "shell" || typ == toolTypeCodeExecution || strings.HasPrefix(typ, "code_execution_")
}

func scanRawTypedTool(typ string, opts scanOptions, rep *surfaceReport) {
	switch {
	case isWebSearchToolType(typ) || typ == "google_search":
		rep.set(flagSearchSurface | flagNativeToolSearch | flagHostedWebSearchTool)
		if isWebSearchPreviewToolType(typ) {
			rep.set(flagPreviewWebSearchTool)
		}
		if isAnthropicCodeExecSearchType(typ) {
			rep.set(flagAnthropicCodeExecSearch)
		}
	case isWebFetchToolType(typ) || typ == "url_context":
		markHostedWebFetchTool(typ == "url_context" || typ == openRouterWebFetchToolType, opts, rep)
	case isXSearchToolType(typ):
		markHostedXSearchTool(opts, rep)
	case isAllowedRawToolType(typ):
		if isCodeExecutionOrShellType(typ) {
			rep.set(flagCodeInterpreterOrShell)
		}
	case opts.restrictive:
		rep.setDeny(http.StatusForbidden, errCodeUnknownToolType, fmt.Sprintf("Tool type %q is denied under restrictive websearch policy.", typ))
	}
}

func isAllowedRawToolType(typ string) bool {
	switch typ {
	case toolTypeFunction, "custom", "file_search", "image_generation", "computer_use_preview",
		"computer", "local_shell", "shell", "apply_patch", "tool_search", "memory",
		"namespace", "code_interpreter", toolTypeCodeExecution:
		return true
	}
	return strings.HasPrefix(typ, "computer_") || strings.HasPrefix(typ, "bash_") ||
		strings.HasPrefix(typ, "text_editor_") || strings.HasPrefix(typ, "tool_search_") ||
		strings.HasPrefix(typ, "code_execution_")
}

func isWebSearchToolType(typ string) bool {
	return typ == clientWebSearchName || typ == "openrouter:web_search" || strings.HasPrefix(typ, "web_search_")
}

func isWebSearchPreviewToolType(typ string) bool {
	return typ == "web_search_preview" || strings.HasPrefix(typ, "web_search_preview_")
}

func isWebFetchToolType(typ string) bool {
	return typ == "web_fetch" || typ == openRouterWebFetchToolType || strings.HasPrefix(typ, "web_fetch_")
}

func isXSearchToolType(typ string) bool {
	return typ == "x_search" || strings.HasPrefix(typ, "x_search_")
}

func isAnthropicCodeExecSearchType(typ string) bool {
	return strings.HasPrefix(typ, "web_search_202") && typ != "web_search_20250305" && typ != "web_search_2025_08_26"
}

func scanChatRequest(cr *schemas.BifrostChatRequest, opts scanOptions, rep *surfaceReport) {
	p := cr.Params
	if p == nil {
		return
	}
	if p.WebSearchOptions != nil {
		rep.set(flagSearchSurface | flagNativeToolSearch)
	}
	for i := range p.Tools {
		scanChatTool(&p.Tools[i], opts, rep)
		if rep.denied() {
			return
		}
	}
	if opts.restrictive {
		scanChatRestrictiveFields(p, rep)
		if rep.denied() {
			return
		}
	}
	scanChatToolChoice(p.ToolChoice, rep)
}

func scanChatRestrictiveFields(p *schemas.ChatParameters, rep *surfaceReport) {
	if len(p.MCPServers) > 0 {
		rep.setDeny(http.StatusForbidden, errCodeEgressToolDenied, "Anthropic mcp_servers are denied under restrictive websearch policy.")
		return
	}
	if p.Container != nil && ((p.Container.ContainerStr != nil && strings.TrimSpace(*p.Container.ContainerStr) != "") ||
		(p.Container.ContainerObject != nil && p.Container.ContainerObject.ID != nil && strings.TrimSpace(*p.Container.ContainerObject.ID) != "")) {
		rep.setDeny(http.StatusForbidden, errCodeEgressToolDenied, "Container ID references are denied under restrictive websearch policy.")
		return
	}
	if len(p.ContextManagement) > 0 {
		validateContextManagementRaw(p.ContextManagement, rep)
	}
}

func scanChatTool(t *schemas.ChatTool, opts scanOptions, rep *surfaceReport) {
	typ := strings.ToLower(strings.TrimSpace(string(t.Type)))
	name := t.Name
	if t.Function != nil && t.Function.Name != "" {
		name = t.Function.Name
	} else if t.Custom != nil && t.Custom.Name != "" {
		name = t.Custom.Name
	}
	if name != "" && opts.reservedNames[name] {
		rep.setDeny(http.StatusBadRequest, errCodeReservedToolName, fmt.Sprintf("Tool name %q is reserved by o2router websearch.", name))
		return
	}
	if typ == toolTypeFunction && name == clientWebSearchName {
		rep.set(flagClientWebSearchFunc)
	}
	if opts.restrictive && strings.TrimSpace(t.MCPServerName) != "" {
		rep.setDeny(http.StatusForbidden, errCodeEgressToolDenied, "Anthropic mcp_toolset is denied under restrictive websearch policy.")
		return
	}
	if typ == "" || typ == toolTypeFunction || typ == "custom" {
		return
	}
	scanRawTypedTool(typ, opts, rep)
}

func applyForcedChoiceStr(s *string, rep *surfaceReport) {
	if s != nil {
		if m := strings.ToLower(strings.TrimSpace(*s)); m == "required" || m == "any" {
			rep.set(flagForcedChoice)
		}
	}
}

func scanAllowedToolEntry(typ, name string, rep *surfaceReport) {
	lt := strings.ToLower(typ)
	if lt == toolTypeFunction && name == clientWebSearchName {
		classifyWebSearchPin(rep)
	} else if isWebSearchToolType(lt) {
		rep.set(flagForcedSearch)
	}
}

func scanChatToolChoice(tc *schemas.ChatToolChoice, rep *surfaceReport) {
	if tc == nil {
		return
	}
	if tc.ChatToolChoiceStr != nil {
		applyForcedChoiceStr(tc.ChatToolChoiceStr, rep)
		return
	}
	s := tc.ChatToolChoiceStruct
	if s == nil {
		return
	}
	switch s.Type {
	case schemas.ChatToolChoiceTypeRequired, schemas.ChatToolChoiceTypeAny:
		rep.set(flagForcedChoice)
	case schemas.ChatToolChoiceTypeFunction:
		rep.set(flagForcedChoice | flagForcedSpecificFunc)
		if s.Function != nil && s.Function.Name == clientWebSearchName {
			classifyWebSearchPin(rep)
		}
	case schemas.ChatToolChoiceTypeAllowedTools:
		rep.set(flagForcedAllowedTools)
		if s.AllowedTools != nil {
			if strings.EqualFold(s.AllowedTools.Mode, "required") {
				rep.set(flagForcedChoice)
			}
			for _, e := range s.AllowedTools.Tools {
				scanAllowedToolEntry(e.Type, e.Function.Name, rep)
			}
		}
	default:
		if isWebSearchToolType(strings.ToLower(string(s.Type))) {
			rep.set(flagForcedChoice | flagForcedSearch)
		}
	}
}

func classifyWebSearchPin(rep *surfaceReport) {
	if rep.has(flagHostedWebSearchTool) && rep.has(flagClientWebSearchFunc) {
		rep.set(flagAmbiguousWebSearchChoice)
	} else if rep.has(flagHostedWebSearchTool) {
		rep.set(flagForcedSearch)
	}
}

func scanResponsesRequest(rr *schemas.BifrostResponsesRequest, opts scanOptions, rep *surfaceReport) {
	if rr.Params != nil {
		scanResponsesParams(rr.Params, opts, rep)
		if rep.denied() {
			return
		}
	}
	scanResponsesInputItems(rr.Input, opts, rep)
}

func scanResponsesParams(p *schemas.ResponsesParameters, opts scanOptions, rep *surfaceReport) {
	if opts.restrictive && (!opts.eff.AllowUpstreamState || opts.eff.SearchDenied()) {
		if p.PreviousResponseID != nil && strings.TrimSpace(*p.PreviousResponseID) != "" {
			rep.setDeny(http.StatusForbidden, errCodeOpaqueRequest, "previous_response_id is denied under restrictive websearch policy.")
			return
		}
		if p.Conversation != nil {
			rep.setDeny(http.StatusForbidden, errCodeOpaqueRequest, "conversation stored state is denied under restrictive websearch policy.")
			return
		}
	}
	for i := range p.Tools {
		scanResponsesTool(&p.Tools[i], opts, rep)
		if rep.denied() {
			return
		}
	}
	if opts.restrictive && len(p.ContextManagement) > 0 {
		validateContextManagementRaw(p.ContextManagement, rep)
		if rep.denied() {
			return
		}
	}
	scanResponsesToolChoice(p.ToolChoice, rep)
}

func scanCompactionRequest(cr *schemas.BifrostCompactionRequest, opts scanOptions, rep *surfaceReport) {
	if opts.restrictive && (!opts.eff.AllowUpstreamState || opts.eff.SearchDenied()) &&
		cr.PreviousResponseID != nil && strings.TrimSpace(*cr.PreviousResponseID) != "" {
		rep.setDeny(http.StatusForbidden, errCodeOpaqueRequest, "previous_response_id is denied under restrictive websearch policy.")
		return
	}
	scanResponsesInputItems(cr.Input, opts, rep)
}

var (
	safeResponsesToolTypes = map[schemas.ResponsesToolType]bool{
		schemas.ResponsesToolTypeFunction: true, schemas.ResponsesToolTypeCustom: true,
		schemas.ResponsesToolTypeFileSearch: true, schemas.ResponsesToolTypeImageGeneration: true,
		schemas.ResponsesToolTypeComputerUsePreview: true, schemas.ResponsesToolTypeComputer: true,
		schemas.ResponsesToolTypeLocalShell: true, schemas.ResponsesToolTypeApplyPatch: true,
		schemas.ResponsesToolTypeToolSearch: true, schemas.ResponsesToolTypeMemory: true,
	}
	deniedRestrictiveResponsesToolTypes = map[schemas.ResponsesToolType]bool{
		schemas.ResponsesToolTypeMCP: true, schemas.ResponsesToolTypeAdvisor: true,
		schemas.ResponsesToolTypeProgrammaticToolCalling: true,
	}
)

func scanResponsesTool(t *schemas.ResponsesTool, opts scanOptions, rep *surfaceReport) {
	if t == nil {
		return
	}
	if t.Name != nil && opts.reservedNames[*t.Name] {
		rep.setDeny(http.StatusBadRequest, errCodeReservedToolName, fmt.Sprintf("Tool name %q is reserved by o2router websearch.", *t.Name))
		return
	}
	typ := strings.ToLower(strings.TrimSpace(string(t.Type)))
	if typ == toolTypeFunction && t.Name != nil && *t.Name == clientWebSearchName {
		rep.set(flagClientWebSearchFunc)
	}
	if safeResponsesToolTypes[t.Type] {
		return
	}
	if deniedRestrictiveResponsesToolTypes[t.Type] {
		if opts.restrictive {
			rep.setDeny(http.StatusForbidden, errCodeEgressToolDenied, fmt.Sprintf("Tool type %q is denied under restrictive websearch policy.", t.Type))
		}
		return
	}
	scanResponsesToolByType(t, typ, opts, rep)
}

func scanResponsesToolByType(t *schemas.ResponsesTool, typ string, opts scanOptions, rep *surfaceReport) {
	switch t.Type {
	case schemas.ResponsesToolTypeNamespace:
		scanResponsesNamespaceTool(t, opts, rep)
	case schemas.ResponsesToolTypeWebSearch, schemas.ResponsesToolTypeWebSearchPreview:
		scanResponsesWebSearchTool(t, rep)
	case schemas.ResponsesToolTypeWebFetch:
		markHostedWebFetchTool(false, opts, rep)
	case schemas.ResponsesToolTypeXSearch:
		markHostedXSearchTool(opts, rep)
	case schemas.ResponsesToolTypeCodeInterpreter:
		rep.set(flagCodeInterpreterOrShell)
		if opts.restrictive {
			validateCodeInterpreterTool(t.ResponsesToolCodeInterpreter, rep)
		}
	case schemas.ResponsesToolTypeShell:
		rep.set(flagCodeInterpreterOrShell)
		if opts.restrictive {
			validateShellTool(t.ResponsesToolShell, rep)
		}
	default:
		scanUnknownResponsesToolType(typ, opts, rep)
	}
}

func scanResponsesNamespaceTool(t *schemas.ResponsesTool, opts scanOptions, rep *surfaceReport) {
	if t.Name != nil && strings.EqualFold(strings.TrimSpace(*t.Name), "web") {
		rep.set(flagSearchSurface | flagNativeToolSearch | flagHostedWebSearchTool)
	}
	if t.ResponsesToolNamespace != nil {
		for i := range t.Tools {
			scanResponsesTool(&t.Tools[i], opts, rep)
			if rep.denied() {
				return
			}
		}
	}
}

func scanResponsesWebSearchTool(t *schemas.ResponsesTool, rep *surfaceReport) {
	if t.Type == schemas.ResponsesToolTypeWebSearchPreview {
		rep.set(flagPreviewWebSearchTool)
	}
	rep.set(flagSearchSurface | flagNativeToolSearch | flagHostedWebSearchTool)
	if t.ResponsesToolWebSearch != nil && t.ResponsesToolWebSearch.Version != nil &&
		isAnthropicCodeExecSearchType(strings.ToLower(*t.ResponsesToolWebSearch.Version)) {
		rep.set(flagAnthropicCodeExecSearch)
	}
}

func scanUnknownResponsesToolType(typ string, opts scanOptions, rep *surfaceReport) {
	switch {
	case isWebSearchToolType(typ):
		rep.set(flagSearchSurface | flagNativeToolSearch | flagHostedWebSearchTool)
		if isAnthropicCodeExecSearchType(typ) {
			rep.set(flagAnthropicCodeExecSearch)
		}
	case isWebFetchToolType(typ):
		markHostedWebFetchTool(true, opts, rep)
	case isXSearchToolType(typ):
		markHostedXSearchTool(opts, rep)
	case opts.restrictive:
		rep.setDeny(http.StatusForbidden, errCodeUnknownToolType, fmt.Sprintf("Unknown tool type %q is denied under restrictive websearch policy.", typ))
	}
}

func validateCodeInterpreterTool(ci *schemas.ResponsesToolCodeInterpreter, rep *surfaceReport) {
	if ci == nil || ci.Container == nil {
		return
	}
	if s, ok := ci.Container.(string); ok {
		if strings.TrimSpace(s) != "" {
			rep.setDeny(http.StatusForbidden, errCodeEgressToolDenied, "Bare container IDs on code_interpreter are denied under restrictive websearch policy.")
		}
		return
	}
	raw, err := json.Marshal(ci.Container)
	if err != nil {
		rep.setDeny(http.StatusForbidden, errCodeEgressToolDenied, "Unsupported code_interpreter container payload.")
		return
	}
	obj, err := validateRawPreservedJSON(raw)
	if err != nil {
		rep.setDeny(http.StatusForbidden, errCodeEgressToolDenied, "Invalid code_interpreter container object.")
		return
	}
	if typVal, _ := obj[jsonFieldType].(string); typVal != "auto" {
		rep.setDeny(http.StatusForbidden, errCodeEgressToolDenied, "code_interpreter container must have type \"auto\" under restrictive websearch policy.")
		return
	}
	for k := range obj {
		if !safeCodeInterpreterKeys[k] {
			rep.setDeny(http.StatusForbidden, errCodeEgressToolDenied, fmt.Sprintf("code_interpreter container key %q is denied under restrictive websearch policy.", k))
			return
		}
	}
}

func validateShellTool(sh *schemas.ResponsesToolShell, rep *surfaceReport) {
	if sh == nil || sh.Environment == nil {
		return
	}
	env := sh.Environment
	if strings.EqualFold(env.Type, "container_reference") || (env.ContainerID != nil && strings.TrimSpace(*env.ContainerID) != "") {
		rep.setDeny(http.StatusForbidden, errCodeEgressToolDenied, "shell container_reference is denied under restrictive websearch policy.")
		return
	}
	if np := env.NetworkPolicy; np != nil && ((np.Type != "" && !strings.EqualFold(np.Type, "disabled")) || len(np.AllowedDomains) > 0 || len(np.DomainSecrets) > 0) {
		rep.setDeny(http.StatusForbidden, errCodeEgressToolDenied, "shell outbound network_policy is denied under restrictive websearch policy.")
	}
}

func scanResponsesToolChoice(tc *schemas.ResponsesToolChoice, rep *surfaceReport) {
	if tc == nil {
		return
	}
	if tc.ResponsesToolChoiceStr != nil {
		applyForcedChoiceStr(tc.ResponsesToolChoiceStr, rep)
		return
	}
	s := tc.ResponsesToolChoiceStruct
	if s == nil {
		return
	}
	switch s.Type {
	case schemas.ResponsesToolChoiceTypeRequired, schemas.ResponsesToolChoiceTypeAny:
		rep.set(flagForcedChoice)
	case schemas.ResponsesToolChoiceTypeFunction:
		rep.set(flagForcedChoice | flagForcedSpecificFunc)
		if s.Name != nil && *s.Name == clientWebSearchName {
			classifyWebSearchPin(rep)
		}
	case schemas.ResponsesToolChoiceTypeWebSearchPreview:
		rep.set(flagForcedChoice | flagForcedSearch)
	case schemas.ResponsesToolChoiceTypeAllowedTools:
		rep.set(flagForcedAllowedTools)
		if s.Mode != nil && strings.EqualFold(*s.Mode, "required") {
			rep.set(flagForcedChoice)
		}
		for _, d := range s.Tools {
			name := ""
			if d.Name != nil {
				name = *d.Name
			}
			scanAllowedToolEntry(d.Type, name, rep)
		}
	default:
		if isWebSearchToolType(strings.ToLower(string(s.Type))) {
			rep.set(flagForcedChoice | flagForcedSearch)
		}
	}
}

func scanResponsesInputItems(items []schemas.ResponsesMessage, opts scanOptions, rep *surfaceReport) {
	for i := range items {
		msg := &items[i]
		if opts.restrictive && (!opts.eff.AllowUpstreamState || opts.eff.SearchDenied()) && isStoredContextItem(msg) {
			rep.setDeny(http.StatusForbidden, errCodeOpaqueRequest, "Stored-context item references are denied under restrictive websearch policy.")
			return
		}
		if opts.isNova2Target && msg.Type != nil && *msg.Type == schemas.ResponsesMessageTypeWebSearchCall {
			rep.set(flagNova2History | flagSearchSurface | flagNativeToolSearch)
		}
		checkItemContainerReplay(msg, rep)
		if msg.Content != nil {
			scanContentBlocks(msg.Content.ContentBlocks, opts, rep)
			if rep.denied() {
				return
			}
		}
		scanItemEmbeddedRawTools(msg, opts, rep)
		if rep.denied() {
			return
		}
	}
}

func isStoredContextItem(msg *schemas.ResponsesMessage) bool {
	if msg.Type != nil && *msg.Type == schemas.ResponsesMessageTypeItemReference {
		return true
	}
	hasID := msg.ID != nil && strings.TrimSpace(*msg.ID) != ""
	emptyType := msg.Type == nil || strings.TrimSpace(string(*msg.Type)) == ""
	return hasID && emptyType && (msg.Role == nil || msg.Content == nil)
}

func checkItemContainerReplay(msg *schemas.ResponsesMessage, rep *surfaceReport) {
	if msg.ResponsesToolMessage != nil {
		if msg.ResponsesCodeInterpreterToolCall != nil && strings.TrimSpace(msg.ContainerID) != "" {
			rep.set(flagContainerIDReplay)
		}
		if msg.ResponsesShellCall != nil && msg.Environment != nil &&
			msg.Environment.ContainerID != nil && strings.TrimSpace(*msg.Environment.ContainerID) != "" {
			rep.set(flagContainerIDReplay)
		}
	}
	if msg.Content == nil {
		return
	}
	for i := range msg.Content.ContentBlocks {
		b := &msg.Content.ContentBlocks[i]
		if b.ResponsesOutputMessageContentText == nil {
			continue
		}
		for j := range b.Annotations {
			if b.Annotations[j].ContainerID != nil && strings.TrimSpace(*b.Annotations[j].ContainerID) != "" {
				rep.set(flagContainerIDReplay)
				return
			}
		}
	}
}

func scanContentBlocks(blocks []schemas.ResponsesMessageContentBlock, opts scanOptions, rep *surfaceReport) {
	for i := range blocks {
		b := &blocks[i]
		if b.ToolChange != nil {
			scanToolChangeTarget(b.ToolChange, opts, rep)
			if rep.denied() {
				return
			}
		}
		if b.ResponsesOutputMessageContentCompaction != nil && len(b.ToolChanges) > 0 {
			scanContentBlocks(b.ToolChanges, opts, rep)
			if rep.denied() {
				return
			}
		}
	}
}

func scanToolChangeTarget(tc *schemas.ResponsesToolChangeTarget, opts scanOptions, rep *surfaceReport) {
	if tc.Name != nil && opts.reservedNames[*tc.Name] {
		rep.setDeny(http.StatusBadRequest, errCodeReservedToolName, fmt.Sprintf("Tool name %q is reserved by o2router websearch.", *tc.Name))
		return
	}
	if opts.restrictive && (tc.Type == "mcp_tool_reference" || tc.Type == "mcp_toolset_reference") {
		rep.setDeny(http.StatusForbidden, errCodeEgressToolDenied, "MCP tool references in history are denied under restrictive websearch policy.")
		return
	}
	if tc.Definition != nil {
		var sub surfaceReport
		scanResponsesTool(tc.Definition, opts, &sub)
		mergeSubSurfaceReport(rep, sub, true)
	}
}

func scanItemEmbeddedRawTools(msg *schemas.ResponsesMessage, opts scanOptions, rep *surfaceReport) {
	for _, raw := range []json.RawMessage{msg.AdditionalTools, msg.ToolSearchOutputTools} {
		if len(raw) > 0 {
			scanRawToolsArrayJSON(raw, opts, rep)
			if rep.denied() {
				return
			}
		}
	}
	if !isRawPreservedItem(msg) {
		return
	}
	raw, err := json.Marshal(msg)
	if err != nil {
		if opts.restrictive {
			rep.setDeny(http.StatusBadRequest, errCodeInvalidRawItem, "Failed to inspect verbatim input item.")
		}
		return
	}
	obj, err := validateRawPreservedJSON(raw)
	if err != nil {
		rep.setDeny(http.StatusBadRequest, errCodeInvalidRawItem, "Invalid or duplicate-key raw verbatim input item.")
		return
	}
	toolsVal, ok := obj["tools"]
	if !ok || toolsVal == nil {
		return
	}
	toolsRaw, err := json.Marshal(toolsVal)
	if err != nil {
		rep.setDeny(http.StatusBadRequest, errCodeInvalidRawItem, "Invalid tools array inside verbatim input item.")
		return
	}
	var sub surfaceReport
	scanRawToolsArrayJSON(toolsRaw, opts, &sub)
	rewritable := msg.Type != nil && ((*msg.Type == schemas.ResponsesMessageTypeAdditionalTools && len(msg.AdditionalTools) > 0) ||
		(*msg.Type == schemas.ResponsesMessageTypeToolSearchOutput && len(msg.ToolSearchOutputTools) > 0))
	mergeSubSurfaceReport(rep, sub, !rewritable)
}

func isRawPreservedItem(msg *schemas.ResponsesMessage) bool {
	if msg.IsVerbatimItem() {
		return true
	}
	if msg.Type == nil {
		return false
	}
	switch *msg.Type {
	case schemas.ResponsesMessageTypeAdditionalTools, schemas.ResponsesMessageTypeToolSearchOutput,
		schemas.ResponsesMessageTypeToolSearchCall, schemas.ResponsesMessageTypeConfigurationUpdate:
		return true
	default:
		return false
	}
}

func mergeSubSurfaceReport(dst *surfaceReport, sub surfaceReport, markUnrewritable bool) {
	dst.flags |= sub.flags & mergeableSurfaceFlags
	if markUnrewritable {
		if sub.has(flagNativeToolSearch | flagSearchSurface) {
			dst.set(flagUnrewritableRawSearch)
		}
		if sub.has(flagHostedWebFetch) {
			dst.set(flagUnrewritableWebFetch)
		}
	}
	if sub.denied() {
		dst.setDeny(sub.denyStatus, sub.denyCode, sub.denyMsg)
	}
}

func scanRawToolsArrayJSON(raw []byte, opts scanOptions, rep *surfaceReport) {
	if checkJSONDuplicateKeys(raw) != nil {
		rep.setDeny(http.StatusBadRequest, errCodeInvalidRawItem, "Duplicate or case-colliding keys in raw tool definition.")
		return
	}
	var tools []schemas.ResponsesTool
	if json.Unmarshal(raw, &tools) != nil {
		if opts.restrictive {
			rep.setDeny(http.StatusBadRequest, errCodeInvalidRawItem, "Malformed tool definition in input item.")
			return
		}
		rep.set(flagSearchSurface | flagNativeToolSearch | flagUnrewritableRawSearch)
		return
	}
	for i := range tools {
		scanResponsesTool(&tools[i], opts, rep)
		if rep.denied() {
			return
		}
	}
}

func validateRawPreservedJSON(raw []byte) (map[string]any, error) {
	if err := checkJSONDuplicateKeys(raw); err != nil {
		return nil, err
	}
	var out map[string]any
	return out, jsonv2.Unmarshal(raw, &out)
}

func checkJSONDuplicateKeys(raw []byte) error {
	dec := jsontext.NewDecoder(bytes.NewReader(raw))
	if err := walkJSONValue(dec); err != nil {
		return err
	}
	if _, err := dec.ReadToken(); !errors.Is(err, io.EOF) {
		return errors.New("trailing data after JSON value")
	}
	return nil
}

func walkJSONValue(dec *jsontext.Decoder) error {
	tok, err := dec.ReadToken()
	if err != nil {
		return err
	}
	switch tok.Kind() {
	case '{':
		seen := make(map[string]struct{})
		for dec.PeekKind() != '}' {
			kt, err := dec.ReadToken()
			if err != nil {
				return err
			}
			norm := strings.ToLower(kt.String())
			if _, dup := seen[norm]; dup {
				return fmt.Errorf("duplicate or case-colliding JSON key %q", kt.String())
			}
			seen[norm] = struct{}{}
			if err := walkJSONValue(dec); err != nil {
				return err
			}
		}
		_, err = dec.ReadToken()
		return err
	case '[':
		for dec.PeekKind() != ']' {
			if err := walkJSONValue(dec); err != nil {
				return err
			}
		}
		_, err = dec.ReadToken()
		return err
	default:
		return nil
	}
}

func validateContextManagementRaw(raw json.RawMessage, rep *surfaceReport) {
	obj, err := validateRawPreservedJSON(raw)
	if err != nil {
		rep.setDeny(http.StatusForbidden, errCodeEgressToolDenied, "Malformed context_management payload.")
		return
	}
	for k := range obj {
		if k != "edits" {
			rep.setDeny(http.StatusForbidden, errCodeEgressToolDenied, fmt.Sprintf("Unsupported context_management field %q.", k))
			return
		}
	}
	edits, _ := obj["edits"].([]any)
	for _, item := range edits {
		em, ok := item.(map[string]any)
		if !ok {
			rep.setDeny(http.StatusForbidden, errCodeEgressToolDenied, "Malformed context_management edit entry.")
			return
		}
		typ, _ := em[jsonFieldType].(string)
		lt := strings.ToLower(strings.TrimSpace(typ))
		if !strings.HasPrefix(lt, "compact_") && !strings.HasPrefix(lt, "clear_tool_uses_") && !strings.HasPrefix(lt, "clear_thinking_") {
			rep.setDeny(http.StatusForbidden, errCodeEgressToolDenied, fmt.Sprintf("context_management edit type %q is denied under restrictive websearch policy.", typ))
			return
		}
		if _, hasTools := em["tools"]; hasTools {
			rep.setDeny(http.StatusForbidden, errCodeEgressToolDenied, "Tool-bearing context_management edits are denied under restrictive websearch policy.")
			return
		}
	}
}

func scanExtraParams(req *schemas.BifrostRequest, opts scanOptions, rep *surfaceReport) {
	extra := requestExtraParams(req)
	if len(extra) == 0 {
		return
	}
	if tv := extra["tools"]; tv != nil {
		if raw, err := json.Marshal(tv); err == nil {
			var sub surfaceReport
			scanRawToolsArrayJSON(raw, opts, &sub)
			mergeSubSurfaceReport(rep, sub, true)
			if rep.denied() {
				return
			}
		}
	}
	isResp := req.ResponsesRequest != nil
	for k, val := range extra {
		if val == nil {
			continue
		}
		scanExtraParamEntry(strings.ToLower(strings.TrimSpace(k)), val, isResp, opts, rep)
		if rep.denied() {
			return
		}
	}
	if opts.restrictive {
		scanRestrictiveExtraParams(extra, req.ChatRequest != nil, opts, rep)
	}
}

func scanExtraParamEntry(lk string, val any, isResp bool, opts scanOptions, rep *surfaceReport) {
	switch lk {
	case "plugins":
		if raw, err := json.Marshal(val); err != nil {
			rep.set(flagSearchSurface | flagNativeToolSearch | flagUnrewritableRawSearch)
		} else {
			applyLegacyPluginsCheck(raw, rep)
		}
	case "agent":
		if isGeminiOrVertexProvider(opts.baseProvider) {
			if s, ok := val.(string); !ok || strings.TrimSpace(s) != "" {
				markGeminiInteractionsAgentSurface(opts, rep)
			}
		}
	case "compound_custom":
		rep.set(flagSearchSurface | flagNativeToolSearch | flagUnrewritableRawSearch)
	case extraParamSearchParameters:
		rep.set(flagSearchSurface | flagNativeToolSearch | flagLegacySearchParams)
	case extraParamWebSearchOptions:
		rep.set(flagSearchSurface | flagNativeToolSearch)
		if isResp {
			rep.set(flagUnrewritableRawSearch)
		}
	case "gemini_native_tools":
		scanGeminiNativeExtraTools(val, opts, rep)
	}
}

func applyLegacyPluginsCheck(raw []byte, rep *surfaceReport) {
	var entries []map[string]any
	if jsonv2.Unmarshal(raw, &entries) != nil {
		rep.set(flagSearchSurface | flagNativeToolSearch | flagUnrewritableRawSearch)
		return
	}
	hasWeb := false
	for _, entry := range entries {
		if entry == nil {
			rep.set(flagSearchSurface | flagNativeToolSearch | flagUnrewritableRawSearch)
			return
		}
		idCount := 0
		for k, v := range entry {
			if !strings.EqualFold(strings.TrimSpace(k), "id") {
				continue
			}
			idCount++
			id, ok := v.(string)
			if !ok || strings.TrimSpace(id) == "" {
				rep.set(flagSearchSurface | flagNativeToolSearch | flagUnrewritableRawSearch)
				return
			}
			if strings.EqualFold(strings.TrimSpace(id), "web") {
				hasWeb = true
			}
		}
		if idCount != 1 {
			rep.set(flagSearchSurface | flagNativeToolSearch | flagUnrewritableRawSearch)
			return
		}
	}
	if hasWeb {
		rep.set(flagSearchSurface | flagNativeToolSearch | flagLegacyWebPlugins)
	}
}

func markGeminiInteractionsAgentSurface(opts scanOptions, rep *surfaceReport) {
	if !opts.eff.AllowWebFetchEffective() {
		rep.setDeny(http.StatusForbidden, errCodeEgressToolDenied, "Gemini Interactions agent is denied when web_fetch is disallowed by policy.")
		return
	}
	rep.set(flagSearchSurface | flagImplicitModelSearch | flagUnrewritableRawSearch | flagHostedWebFetch | flagUnrewritableWebFetch)
}

func scanGeminiNativeExtraTools(val any, opts scanOptions, rep *surfaceReport) {
	raw, err := json.Marshal(val)
	var entries []map[string]any
	if err != nil || json.Unmarshal(raw, &entries) != nil {
		rep.set(flagSearchSurface | flagNativeToolSearch | flagUnrewritableRawSearch)
		return
	}
	for _, entry := range entries {
		if entry == nil {
			rep.set(flagSearchSurface | flagNativeToolSearch | flagUnrewritableRawSearch)
			return
		}
		for k, v := range entry {
			if v != nil && !classifyGeminiToolKey(k, true, opts, rep) {
				return
			}
		}
	}
}

func scanRestrictiveExtraParams(extra map[string]any, isChat bool, opts scanOptions, rep *surfaceReport) {
	for k, val := range extra {
		lk := strings.ToLower(strings.TrimSpace(k))
		if isChat && lk == extraParamWebSearchOptions {
			rep.set(flagSearchSurface | flagNativeToolSearch)
			continue
		}
		if isPerplexityProvider(opts.baseProvider) && (lk == extraParamSearchDomainFilter || lk == extraParamSearchRecencyFilter) {
			rep.set(flagSearchSurface)
			continue
		}
		if lk == "context_management" && val != nil {
			raw, err := json.Marshal(val)
			if err != nil {
				rep.setDeny(http.StatusForbidden, errCodeEgressToolDenied, "Invalid extra_params.context_management.")
				return
			}
			validateContextManagementRaw(raw, rep)
			if rep.denied() {
				return
			}
			continue
		}
		if safeNonEgressExtraParams[lk] || opts.eff.AllowedExtraParams[lk] {
			continue
		}
		rep.setDeny(http.StatusForbidden, errCodeEgressToolDenied, fmt.Sprintf("Extra parameter %q is denied under restrictive websearch policy.", k))
		return
	}
}

func hasTypedInput(req *schemas.BifrostRequest) bool {
	switch {
	case req.ChatRequest != nil:
		return len(req.ChatRequest.Input) > 0
	case req.ResponsesRequest != nil:
		return len(req.ResponsesRequest.Input) > 0
	case req.TextCompletionRequest != nil:
		return req.TextCompletionRequest.Input != nil
	case req.CompactionRequest != nil:
		return len(req.CompactionRequest.Input) > 0
	case req.EmbeddingRequest != nil:
		return req.EmbeddingRequest.Input != nil
	case req.RerankRequest != nil:
		return req.RerankRequest.Query != ""
	case req.SpeechRequest != nil:
		return req.SpeechRequest.Input != nil
	case req.TranscriptionRequest != nil:
		return req.TranscriptionRequest.Input != nil
	case req.ImageGenerationRequest != nil:
		return req.ImageGenerationRequest.Input != nil
	default:
		return false
	}
}

func requestRawBody(req *schemas.BifrostRequest) []byte {
	if req == nil {
		return nil
	}
	if req.ChatRequest != nil {
		return req.ChatRequest.RawRequestBody
	}
	if req.ResponsesRequest != nil {
		return req.ResponsesRequest.RawRequestBody
	}
	for _, f := range reflect.ValueOf(*req).Fields() {
		if f.Kind() == reflect.Pointer && !f.IsNil() && f.Elem().Kind() == reflect.Struct {
			if rb := f.Elem().FieldByName("RawRequestBody"); rb.IsValid() && rb.Type() == rawBodySliceType && rb.Len() > 0 {
				return rb.Bytes()
			}
		}
	}
	return nil
}

func requestExtraParams(req *schemas.BifrostRequest) map[string]any {
	if req == nil {
		return nil
	}
	if req.ChatRequest != nil && req.ChatRequest.Params != nil {
		return req.ChatRequest.Params.ExtraParams
	}
	if req.ResponsesRequest != nil && req.ResponsesRequest.Params != nil {
		return req.ResponsesRequest.Params.ExtraParams
	}
	return reflectExtraParams(req)
}

func reflectExtraParams(req *schemas.BifrostRequest) map[string]any {
	for _, f := range reflect.ValueOf(*req).Fields() {
		if f.Kind() != reflect.Pointer || f.IsNil() || f.Elem().Kind() != reflect.Struct {
			continue
		}
		if ep := extractExtraParamsField(f.Elem()); ep != nil {
			return ep
		}
		if p := f.Elem().FieldByName("Params"); p.IsValid() && p.Kind() == reflect.Pointer && !p.IsNil() && p.Elem().Kind() == reflect.Struct {
			if ep := extractExtraParamsField(p.Elem()); ep != nil {
				return ep
			}
		}
	}
	return nil
}

func extractExtraParamsField(st reflect.Value) map[string]any {
	ep := st.FieldByName("ExtraParams")
	if !ep.IsValid() || ep.Type() != extraParamsMapType || ep.IsNil() {
		return nil
	}
	m, _ := reflect.TypeAssert[map[string]any](ep)
	return m
}

type nativeSearchCaps struct {
	supported              bool
	supportsAllowedDomains bool
	supportsBlockedDomains bool
	supportsBothDomains    bool
	maxDomains             int
	supportsMaxUses        bool
	supportsOffline        bool
	supportsForcedChoice   bool
}

func isGeminiOrVertexProvider(p schemas.ModelProvider) bool {
	return p == schemas.Gemini || p == schemas.Vertex
}

func isPerplexityProvider(p schemas.ModelProvider) bool { return p == schemas.Perplexity }

func isPerplexitySonarModel(model string) bool {
	bare := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(model)), "perplexity/")
	return bare == "sonar" || strings.HasPrefix(bare, "sonar-")
}

func canSuppressImplicitSearch(baseProvider schemas.ModelProvider, isResponses bool, model string, aliases []websearchbridge.BootAlias) bool {
	if baseProvider != schemas.Perplexity {
		return false
	}
	if !isResponses {
		return true
	}
	if !isPerplexitySonarModel(model) {
		return false
	}
	notSonar := func(m string) bool { return !isPerplexitySonarModel(m) }
	return !slices.ContainsFunc(aliases, func(a websearchbridge.BootAlias) bool { return aliasMatchesModel(a, notSonar) })
}

func bootAliasFamily(requestModel string, a websearchbridge.BootAlias) schemas.ModelFamily {
	if a.ModelFamily != "" {
		return a.ModelFamily
	}
	aliasCtx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
	cfg := &schemas.AliasConfig{ModelID: a.ModelID}
	if a.ModelName != "" {
		cfg.ModelName = new(a.ModelName)
	}
	aliasCtx.SetValue(schemas.BifrostContextKeyResolvedAlias, &schemas.ResolvedAlias{Key: requestModel, Config: cfg})
	return schemas.ResolveFamily(aliasCtx, requestModel)
}

func aliasEffectiveModel(requestModel string, a websearchbridge.BootAlias) string {
	if a.ModelName != "" {
		return a.ModelName
	}
	if a.ModelID != "" {
		return a.ModelID
	}
	return requestModel
}

func aliasEffectiveWireProvider(baseProvider schemas.ModelProvider, requestModel string, a websearchbridge.BootAlias) schemas.ModelProvider {
	if baseProvider != schemas.Azure && baseProvider != schemas.Vertex {
		return baseProvider
	}
	// Vertex routes Interactions agents (antigravity-*, deep-research-*) by ModelID before Anthropic family checks.
	if baseProvider == schemas.Vertex {
		wireModel := a.ModelID
		if wireModel == "" {
			wireModel = requestModel
		}
		if isGeminiInteractionsAgentModel(wireModel) {
			return schemas.Vertex
		}
	}
	if strings.EqualFold(string(bootAliasFamily(requestModel, a)), string(schemas.ModelFamilyAnthropic)) {
		return schemas.Anthropic
	}
	return baseProvider
}

func effectiveSearchWireProvider(baseProvider schemas.ModelProvider, model string, aliases []websearchbridge.BootAlias) schemas.ModelProvider {
	if baseProvider != schemas.Azure && baseProvider != schemas.Vertex {
		return baseProvider
	}
	if baseProvider == schemas.Vertex && isGeminiInteractionsAgentModel(model) {
		return schemas.Vertex
	}
	if schemas.IsAnthropicModelFamily(nil, model) {
		return schemas.Anthropic
	}
	for _, a := range aliases {
		if aliasEffectiveWireProvider(baseProvider, model, a) == schemas.Anthropic {
			return schemas.Anthropic
		}
	}
	return baseProvider
}

func resolveNativeCapabilities(baseProvider schemas.ModelProvider, isResponses bool, model string, aliases []websearchbridge.BootAlias, hasPreviewTool bool) nativeSearchCaps {
	return resolveNativeCapabilitiesForWire(effectiveSearchWireProvider(baseProvider, model, aliases), isResponses, model, hasPreviewTool)
}

func resolveNativeCapabilitiesForWire(wire schemas.ModelProvider, isResponses bool, model string, hasPreviewTool bool) nativeSearchCaps {
	switch wire {
	case schemas.OpenAI, schemas.Azure:
		return openAINativeCaps(isResponses, hasPreviewTool)
	case schemas.Anthropic:
		if isResponses && hasPreviewTool {
			return nativeSearchCaps{}
		}
		return nativeSearchCaps{supported: true, supportsAllowedDomains: true, supportsBlockedDomains: true, supportsMaxUses: true, supportsForcedChoice: true}
	case schemas.Bedrock:
		return nativeSearchCaps{supported: schemas.IsNova2Model(model)}
	case schemas.BedrockMantle:
		return nativeSearchCaps{supported: isResponses}
	case schemas.Gemini, schemas.Vertex:
		return nativeSearchCaps{supported: true, supportsBlockedDomains: (!isResponses || !hasPreviewTool) && !isGeminiInteractionsAgentModel(model)}
	case schemas.Perplexity:
		if isResponses && !isPerplexitySonarModel(model) {
			return nativeSearchCaps{supported: true}
		}
		return nativeSearchCaps{supported: true, supportsAllowedDomains: true, supportsBlockedDomains: true, maxDomains: 20}
	case schemas.XAI:
		return xaiNativeCaps(isResponses, hasPreviewTool)
	case schemas.OpenRouter:
		return nativeSearchCaps{supported: true}
	default:
		return nativeSearchCaps{}
	}
}

func openAINativeCaps(isResponses, hasPreviewTool bool) nativeSearchCaps {
	if !isResponses {
		return nativeSearchCaps{supported: true}
	}
	if hasPreviewTool {
		return nativeSearchCaps{supported: true, supportsForcedChoice: true}
	}
	return nativeSearchCaps{supported: true, supportsAllowedDomains: true, supportsOffline: true, supportsForcedChoice: true}
}

func xaiNativeCaps(isResponses, hasPreviewTool bool) nativeSearchCaps {
	if !isResponses {
		return nativeSearchCaps{}
	}
	if hasPreviewTool {
		return nativeSearchCaps{supported: true}
	}
	return nativeSearchCaps{supported: true, supportsAllowedDomains: true, maxDomains: 5}
}

func nativeSupportsEffectiveFilters(caps nativeSearchCaps, eff EffectivePolicy, externalWebAccessFalse bool) bool {
	if !caps.supported || (externalWebAccessFalse && !caps.supportsOffline) {
		return false
	}
	hasAllowed, hasBlocked := len(eff.AllowedDomains) > 0, len(eff.BlockedDomains) > 0
	if (hasAllowed && !caps.supportsAllowedDomains) || (hasBlocked && !caps.supportsBlockedDomains) || (hasAllowed && hasBlocked && !caps.supportsBothDomains) {
		return false
	}
	if caps.maxDomains > 0 && len(eff.AllowedDomains)+len(eff.BlockedDomains) > caps.maxDomains {
		return false
	}
	return eff.ExplicitMaxUses == nil || caps.supportsMaxUses
}

func isNova2BedrockTarget(baseProvider schemas.ModelProvider, model string, aliases []websearchbridge.BootAlias) bool {
	if baseProvider != schemas.Bedrock {
		return false
	}
	return schemas.IsNova2Model(model) || slices.ContainsFunc(aliases, func(a websearchbridge.BootAlias) bool {
		return aliasMatchesModel(a, schemas.IsNova2Model)
	})
}

func forcedToolChoice(c ModelCapabilities, defaultVal bool) bool {
	if c.SupportsForcedToolChoice != nil {
		return c.SupportsForcedToolChoice(defaultVal)
	}
	return defaultVal
}

func toolChoiceStruct(c ModelCapabilities, defaultVal bool) bool {
	if c.ToolChoiceStructSupported != nil {
		return c.ToolChoiceStructSupported(defaultVal)
	}
	return defaultVal
}

func validateForcedChoice(baseProvider schemas.ModelProvider, req *schemas.BifrostRequest, model string, aliases []websearchbridge.BootAlias, rep surfaceReport, caps ModelCapabilities, isGateway bool) (bool, string) {
	if !rep.has(flagForcedSearch | flagForcedChoice) {
		return true, ""
	}
	switch effectiveSearchWireProvider(baseProvider, model, aliases) {
	case schemas.OpenAI, schemas.Azure:
		if !forcedToolChoice(caps, schemas.DefaultSupportsForcedToolChoice(model)) {
			return false, "Forced tool choice is not supported for this OpenAI/Azure model."
		}
	case schemas.Anthropic:
		if isAnthropicThinkingEnabled(req) || !forcedToolChoice(caps, true) {
			return false, "Forced tool choice is not supported with Anthropic thinking enabled on this model."
		}
	case schemas.Bedrock:
		return validateBedrockForcedChoice(model, aliases, rep, caps)
	case schemas.Gemini, schemas.Vertex:
		return validateGeminiForcedChoice(req.ResponsesRequest != nil, model, rep, caps, isGateway)
	default:
		return true, ""
	}
	return true, ""
}

func validateBedrockForcedChoice(model string, aliases []websearchbridge.BootAlias, rep surfaceReport, caps ModelCapabilities) (bool, string) {
	isLlama := schemas.IsLlamaModelFamily(nil, model) || slices.ContainsFunc(aliases, func(a websearchbridge.BootAlias) bool {
		return strings.EqualFold(string(bootAliasFamily(model, a)), string(schemas.ModelFamilyLlama))
	})
	if rep.has(flagForcedSpecificFunc) && !toolChoiceStruct(caps, !isLlama) {
		return false, "Specific-tool forced choice is not supported for this Bedrock model."
	}
	if !forcedToolChoice(caps, true) {
		return false, "Forced tool choice is not supported for this Bedrock model."
	}
	return true, ""
}

func validateGeminiForcedChoice(isResponses bool, model string, rep surfaceReport, caps ModelCapabilities, isGateway bool) (bool, string) {
	if !isGateway && rep.has(flagForcedSearch) {
		return false, "Forced pure-native Gemini search is not supported."
	}
	if isGateway && !isResponses && rep.has(flagForcedAllowedTools) {
		return false, "Gemini Chat allowed_tools cannot enforce a forced search choice."
	}
	if isGateway && isResponses && rep.has(flagForcedSpecificFunc) && !forcedToolChoice(caps, schemas.DefaultSupportsForcedToolChoice(model)) {
		return false, "Specific-function forced choice is not supported for this Gemini model."
	}
	return true, ""
}

func hasActiveReasoning(maxTokens *int, effort *string) bool {
	return (maxTokens != nil && *maxTokens > 0) || (effort != nil && *effort != "" && !strings.EqualFold(*effort, "none"))
}

func isAnthropicThinkingEnabled(req *schemas.BifrostRequest) bool {
	if req.ChatRequest != nil && req.ChatRequest.Params != nil {
		p := req.ChatRequest.Params
		if r := p.Reasoning; r != nil && ((r.Enabled != nil && *r.Enabled) || hasActiveReasoning(r.MaxTokens, r.Effort)) {
			return true
		}
		if t, ok := p.ExtraParams["thinking"].(map[string]any); ok {
			typ, _ := t[jsonFieldType].(string)
			return typ == "enabled" || typ == "adaptive"
		}
	}
	if req.ResponsesRequest != nil && req.ResponsesRequest.Params != nil && req.ResponsesRequest.Params.Reasoning != nil {
		r := req.ResponsesRequest.Params.Reasoning
		return hasActiveReasoning(r.MaxTokens, r.Effort)
	}
	return false
}

func buildReservedToolNames(specs []SyntheticToolSpec, hasCodeModeClients bool) map[string]bool {
	out := make(map[string]bool, 2*len(specs)+5)
	out["bifrost_tool_search"] = true
	for _, s := range specs {
		out[s.Name] = true
		out[websearchctx.ReservedMCPClientKey+"-"+s.Name] = true
	}
	if !hasCodeModeClients {
		for k := range codeModeToolNames {
			out[k] = true
		}
	}
	return out
}
