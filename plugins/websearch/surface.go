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

var (
	rawForbiddenTopKeys = []string{
		"mcp_servers",
		extraParamSearchParameters,
		"plugins",
		"compound_custom",
		"agent",
		"cachedContent",
		"cached_content",
		"prompt",
		"models",
	}

	geminiSafeToolKeys = map[string]bool{
		"functionDeclarations":  true,
		"function_declarations": true,
		"codeExecution":         true,
		"code_execution":        true,
	}

	geminiSearchToolKeys = map[string]bool{
		"googleSearch":            true,
		"google_search":           true,
		"googleSearchRetrieval":   true,
		"google_search_retrieval": true,
		"enterpriseWebSearch":     true,
		"enterprise_web_search":   true,
		"googleMaps":              true,
		"google_maps":             true,
		"retrieval":               true,
	}

	geminiFetchToolKeys = map[string]bool{
		"urlContext":  true,
		"url_context": true,
	}

	safeNonEgressExtraParams = map[string]bool{
		"seed":                  true,
		"logprobs":              true,
		"top_logprobs":          true,
		"top_p":                 true,
		"n":                     true,
		"audio":                 true,
		"prediction":            true,
		"repetition_penalty":    true,
		"min_p":                 true,
		"top_k":                 true,
		"thinking":              true,
		"reasoning_effort":      true,
		"reasoning_display":     true,
		"metadata":              true,
		"user":                  true,
		"store":                 true,
		"service_tier":          true,
		"prompt_cache_key":      true,
		"safety_identifier":     true,
		"disable_search":        true,
		"cache_salt":            true,
		"cache_control":         true,
		"speed":                 true,
		"inference_geo":         true,
		"task_budget":           true,
		"presence_penalty":      true,
		"frequency_penalty":     true,
		"stop":                  true,
		"response_format":       true,
		"parallel_tool_calls":   true,
		"truncation":            true,
		"include":               true,
		"context_management":    true,
		"max_completion_tokens": true,
	}

	safeCodeInterpreterKeys = map[string]bool{
		jsonFieldType:  true,
		"file_ids":     true,
		"memory_limit": true,
	}
)

type surfaceReport struct {
	hasSearchSurface           bool
	hasNativeToolSearch        bool
	hasImplicitModelSearch     bool
	hasColonOnline             bool
	hasNova2History            bool
	hasClientWebSearchFunc     bool
	hasHostedWebSearchTool     bool
	hasHostedWebFetch          bool
	hasUnrewritableWebFetch    bool
	hasHostedXSearch           bool
	hasPreviewWebSearchTool    bool
	hasCodeInterpreterOrShell  bool
	hasContainerIDReplay       bool
	hasAnthropicCodeExecSearch bool
	hasUnrewritableRawSearch   bool
	hasLegacyWebPlugins        bool
	hasLegacySearchParams      bool
	forcedSearch               bool
	forcedChoice               bool
	forcedSpecificFunc         bool
	forcedAllowedTools         bool
	ambiguousWebSearchChoice   bool

	denyStatus int
	denyCode   string
	denyMsg    string
}

func (r surfaceReport) hasHostedFetchOrX() bool {
	return r.hasHostedWebFetch || r.hasHostedXSearch
}

func (r *surfaceReport) setDeny(status int, code, msg string) {
	if r.denyStatus == 0 {
		r.denyStatus = status
		r.denyCode = code
		r.denyMsg = msg
	}
}

func (r *surfaceReport) denied() bool {
	return r.denyStatus != 0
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

func isRealtimeRequestType(rt schemas.RequestType) bool {
	switch rt {
	case schemas.WebSocketResponsesRequest,
		schemas.RealtimeRequest,
		schemas.LiveRequest,
		schemas.LiveContentRequest,
		schemas.LiveSidebandRequest:
		return true
	default:
		return false
	}
}

func isImplicitSearchModel(model string, extra []string) bool {
	lower := strings.ToLower(strings.TrimSpace(model))
	if lower == "" {
		return false
	}
	if strings.HasPrefix(lower, "@preset/") {
		return true
	}
	if hasColonOnlineToken(lower) {
		return true
	}
	lastSeg := lower
	if idx := strings.LastIndex(lastSeg, "/"); idx >= 0 {
		lastSeg = lastSeg[idx+1:]
	}
	baseName := lastSeg
	if idx := strings.Index(baseName, ":"); idx >= 0 {
		baseName = baseName[:idx]
	}
	if matchesBuiltinImplicitModel(baseName) {
		return true
	}
	for _, pat := range extra {
		if matchModelPattern(pat, lower, lastSeg, baseName) {
			return true
		}
	}
	return false
}

func hasColonOnlineToken(lowerModel string) bool {
	parts := strings.Split(lowerModel, ":")
	if len(parts) <= 1 {
		return false
	}
	return slices.Contains(parts[1:], "online")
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

func modelBaseName(model string) string {
	lower := strings.ToLower(strings.TrimSpace(model))
	if lower == "" {
		return ""
	}
	if idx := strings.LastIndex(lower, "/"); idx >= 0 {
		lower = lower[idx+1:]
	}
	if idx := strings.Index(lower, ":"); idx >= 0 {
		lower = lower[:idx]
	}
	return lower
}

func isGeminiInteractionsAgentModel(model string) bool {
	base := modelBaseName(model)
	return strings.HasPrefix(base, "deep-research-") || strings.HasPrefix(base, "antigravity-")
}

func matchesBuiltinImplicitModel(baseName string) bool {
	switch {
	case strings.HasPrefix(baseName, "sonar"):
		return true
	case strings.HasPrefix(baseName, "compound"):
		return true
	case strings.Contains(baseName, "-search-api"):
		return true
	case strings.Contains(baseName, "-search-preview"):
		return true
	case strings.Contains(baseName, "deep-research"):
		return true
	case strings.HasPrefix(baseName, "antigravity-"):
		return true
	default:
		return false
	}
}

func matchModelPattern(pattern, full, lastSeg, baseName string) bool {
	p := strings.ToLower(strings.TrimSpace(pattern))
	if p == "" {
		return false
	}
	for _, candidate := range []string{full, lastSeg, baseName} {
		if matchWildcard(p, candidate) {
			return true
		}
	}
	return false
}

func matchWildcard(pattern, s string) bool {
	if !strings.Contains(pattern, "*") {
		return pattern == s
	}
	parts := strings.Split(pattern, "*")
	if parts[0] != "" && !strings.HasPrefix(s, parts[0]) {
		return false
	}
	rest := s[len(parts[0]):]
	last := parts[len(parts)-1]
	if last != "" && !strings.HasSuffix(rest, last) {
		return false
	}
	if last != "" {
		rest = rest[:len(rest)-len(last)]
	}
	for _, mid := range parts[1 : len(parts)-1] {
		if mid == "" {
			continue
		}
		idx := strings.Index(rest, mid)
		if idx < 0 {
			return false
		}
		rest = rest[idx+len(mid):]
	}
	return true
}

func scanRequestSurface(ctx *schemas.BifrostContext, req *schemas.BifrostRequest, opts scanOptions) surfaceReport {
	var rep surfaceReport
	if req == nil {
		return rep
	}

	checkImplicitModels(opts, &rep)
	if opts.restrictive {
		checkOpaqueRequests(ctx, req, &rep)
		if rep.denied() {
			return rep
		}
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

	scanTypedBody(req, opts, &rep)
	if rep.denied() {
		return rep
	}

	scanExtraParams(req, opts, &rep)
	if rep.denied() {
		return rep
	}

	if opts.restrictive && rep.hasCodeInterpreterOrShell && rep.hasContainerIDReplay {
		rep.setDeny(http.StatusForbidden, "policy_websearch_egress_tool_denied",
			"Reusing container IDs with code_interpreter or shell is denied under restrictive websearch policy.")
	}
	return rep
}

func aliasTargetsImplicitModel(alias websearchbridge.BootAlias, extra []string) bool {
	return (alias.ModelID != "" && isImplicitSearchModel(alias.ModelID, extra)) ||
		(alias.ModelName != "" && isImplicitSearchModel(alias.ModelName, extra))
}

func aliasTargetsGeminiInteractionsAgent(alias websearchbridge.BootAlias) bool {
	return (alias.ModelID != "" && isGeminiInteractionsAgentModel(alias.ModelID)) ||
		(alias.ModelName != "" && isGeminiInteractionsAgentModel(alias.ModelName))
}

func checkImplicitModels(opts scanOptions, rep *surfaceReport) {
	if hasColonOnlineToken(strings.ToLower(strings.TrimSpace(opts.model))) {
		rep.hasColonOnline = true
		rep.hasSearchSurface = true
		rep.hasImplicitModelSearch = true
	}
	if isImplicitSearchModel(opts.model, opts.eff.AdditionalImplicit) {
		rep.hasSearchSurface = true
		rep.hasImplicitModelSearch = true
	}
	hasFetchAgent := isGeminiInteractionsAgentModel(opts.model)
	for _, alias := range opts.aliases {
		if aliasTargetsImplicitModel(alias, opts.eff.AdditionalImplicit) {
			rep.hasSearchSurface = true
			rep.hasImplicitModelSearch = true
		}
		if aliasTargetsGeminiInteractionsAgent(alias) {
			hasFetchAgent = true
		}
	}
	if hasFetchAgent && !opts.eff.SearchDenied() && !opts.eff.VPCOnly && !opts.eff.AllowWebFetchEffective() {
		rep.setDeny(http.StatusForbidden, "policy_websearch_egress_tool_denied",
			"Hosted URL fetch agent model is denied by websearch policy.")
	}
}

func checkOpaqueRequests(ctx *schemas.BifrostContext, req *schemas.BifrostRequest, rep *surfaceReport) {
	if req.RequestType == schemas.BatchCreateRequest || req.BatchCreateRequest != nil {
		rep.setDeny(http.StatusForbidden, "policy_websearch_opaque_request",
			"Batch creation requests are denied under restrictive websearch policy.")
		return
	}
	if req.RequestType == schemas.PassthroughRequest || req.RequestType == schemas.PassthroughStreamRequest || req.PassthroughRequest != nil {
		rep.setDeny(http.StatusForbidden, "policy_websearch_opaque_request",
			"Passthrough requests are denied under restrictive websearch policy.")
		return
	}
	if isCachedContentWrite(req) {
		rep.setDeny(http.StatusForbidden, "policy_websearch_opaque_request",
			"Cached content creation or mutation is denied under restrictive websearch policy.")
		return
	}
	if ctx != nil {
		if large, _ := ctx.Value(schemas.BifrostContextKeyLargePayloadMode).(bool); large {
			rep.setDeny(http.StatusForbidden, "policy_websearch_opaque_request",
				"Large payload mode is denied under restrictive websearch policy.")
			return
		}
		useRaw, _ := ctx.Value(schemas.BifrostContextKeyUseRawRequestBody).(bool)
		if useRaw && req.CountTokensRequest == nil && req.RequestType != schemas.CountTokensRequest && !hasTypedInput(req) {
			rep.setDeny(http.StatusForbidden, "policy_websearch_opaque_request",
				"Opaque raw request bodies without typed inputs are denied under restrictive websearch policy.")
		}
	}
}

func isCachedContentWrite(req *schemas.BifrostRequest) bool {
	if req.CachedContentCreateRequest != nil || req.CachedContentUpdateRequest != nil {
		return true
	}
	switch req.RequestType {
	case schemas.CachedContentCreateRequest, schemas.CachedContentUpdateRequest:
		return true
	default:
		return false
	}
}

func checkExtraHeaders(ctx *schemas.BifrostContext, rep *surfaceReport) {
	if ctx == nil {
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
					rep.setDeny(http.StatusForbidden, "policy_websearch_egress_tool_denied",
						"Anthropic MCP connector beta header is denied under restrictive websearch policy.")
					return
				}
			}
		}
	}
}

func scanRawRequestJSON(raw []byte, opts scanOptions, rep *surfaceReport) {
	if !gjson.ValidBytes(raw) {
		if opts.restrictive {
			rep.setDeny(http.StatusBadRequest, "policy_websearch_invalid_raw_item",
				"Malformed raw JSON request body.")
		}
		return
	}

	if opts.restrictive {
		scanRawRestrictiveTopKeys(raw, rep)
		if rep.denied() {
			return
		}
	} else {
		scanRawPermissiveTopKeys(raw, opts, rep)
	}
	if gjson.GetBytes(raw, extraParamWebSearchOptions).Exists() {
		rep.hasSearchSurface = true
		rep.hasNativeToolSearch = true
	}

	tools := gjson.GetBytes(raw, "tools")
	if !tools.Exists() || !tools.IsArray() {
		return
	}
	tools.ForEach(func(_, item gjson.Result) bool {
		scanRawToolObject(item, opts, rep)
		return !rep.denied()
	})
}

func scanRawPermissiveTopKeys(raw []byte, opts scanOptions, rep *surfaceReport) {
	if gjson.GetBytes(raw, extraParamSearchParameters).Exists() {
		rep.hasSearchSurface = true
		rep.hasNativeToolSearch = true
		rep.hasLegacySearchParams = true
	}
	scanRawLegacySearchTopKeys(raw, opts, rep)
}

func scanRawRestrictiveTopKeys(raw []byte, rep *surfaceReport) {
	for _, key := range rawForbiddenTopKeys {
		if gjson.GetBytes(raw, key).Exists() {
			rep.setDeny(http.StatusForbidden, "policy_websearch_egress_tool_denied",
				fmt.Sprintf("Raw JSON key %q is denied under restrictive websearch policy.", key))
			return
		}
	}
	if c := gjson.GetBytes(raw, "container"); c.Exists() && c.Type != gjson.Null {
		validateRawContainer([]byte(c.Raw), rep)
	}
}

func validateRawContainer(raw []byte, rep *surfaceReport) {
	var asStr string
	if err := jsonv2.Unmarshal(raw, &asStr); err == nil {
		if strings.TrimSpace(asStr) != "" {
			rep.setDeny(http.StatusForbidden, "policy_websearch_egress_tool_denied",
				"Container ID references are denied under restrictive websearch policy.")
		}
		return
	}
	var strictObj struct {
		ID     *string           `json:"id"`
		Skills []json.RawMessage `json:"skills"`
	}
	if err := jsonv2.Unmarshal(raw, &strictObj, jsonv2.RejectUnknownMembers(true)); err != nil {
		rep.setDeny(http.StatusForbidden, "policy_websearch_egress_tool_denied",
			"Unsupported container configuration is denied under restrictive websearch policy.")
		return
	}
	if strictObj.ID != nil && strings.TrimSpace(*strictObj.ID) != "" {
		rep.setDeny(http.StatusForbidden, "policy_websearch_egress_tool_denied",
			"Container ID references are denied under restrictive websearch policy.")
	}
}

func scanRawToolObject(item gjson.Result, opts scanOptions, rep *surfaceReport) {
	if !item.IsObject() {
		return
	}
	typRes := item.Get(jsonFieldType)
	if typRes.Exists() && typRes.Type == gjson.String {
		scanRawTypedTool(strings.ToLower(strings.TrimSpace(typRes.String())), opts, rep)
		return
	}
	// Gemini/Vertex style tools[] object with no "type" field.
	item.ForEach(func(k, _ gjson.Result) bool {
		key := k.String()
		switch {
		case geminiSafeToolKeys[key]:
			if key == "codeExecution" || key == "code_execution" {
				rep.hasCodeInterpreterOrShell = true
			}
		case geminiSearchToolKeys[key]:
			rep.hasSearchSurface = true
			rep.hasNativeToolSearch = true
		case geminiFetchToolKeys[key]:
			if !opts.eff.AllowWebFetchEffective() {
				rep.setDeny(http.StatusForbidden, "policy_websearch_egress_tool_denied",
					"Hosted URL fetch tool is denied by websearch policy.")
				return false
			}
			rep.hasHostedWebFetch = true
			rep.hasUnrewritableWebFetch = true
		default:
			if opts.restrictive {
				rep.setDeny(http.StatusForbidden, "policy_websearch_unknown_tool_type",
					fmt.Sprintf("Unknown raw tool key %q is denied under restrictive websearch policy.", key))
				return false
			}
		}
		return true
	})
}

func scanRawTypedTool(typ string, opts scanOptions, rep *surfaceReport) {
	switch {
	case isWebSearchToolType(typ):
		rep.hasSearchSurface = true
		rep.hasNativeToolSearch = true
		rep.hasHostedWebSearchTool = true
		if isWebSearchPreviewToolType(typ) {
			rep.hasPreviewWebSearchTool = true
		}
		if isAnthropicCodeExecSearchType(typ) {
			rep.hasAnthropicCodeExecSearch = true
		}
	case isWebFetchToolType(typ):
		if !opts.eff.AllowWebFetchEffective() {
			rep.setDeny(http.StatusForbidden, "policy_websearch_egress_tool_denied",
				"Hosted web_fetch tool is denied by websearch policy.")
			return
		}
		rep.hasHostedWebFetch = true
	case isXSearchToolType(typ):
		if !opts.eff.AllowXSearchEffective() {
			rep.setDeny(http.StatusForbidden, "policy_websearch_egress_tool_denied",
				"Hosted x_search tool is denied by websearch policy.")
			return
		}
		rep.hasHostedXSearch = true
	case isAllowedRawToolType(typ):
		if typ == "code_interpreter" || typ == "shell" || strings.HasPrefix(typ, "code_execution") {
			rep.hasCodeInterpreterOrShell = true
		}
	default:
		if opts.restrictive {
			rep.setDeny(http.StatusForbidden, "policy_websearch_unknown_tool_type",
				fmt.Sprintf("Tool type %q is denied under restrictive websearch policy.", typ))
		}
	}
}

func isAllowedRawToolType(typ string) bool {
	switch typ {
	case toolTypeFunction, "custom", "file_search", "image_generation",
		"computer_use_preview", "computer", "local_shell", "shell",
		"apply_patch", "tool_search", "memory", "namespace", "code_interpreter":
		return true
	}
	return strings.HasPrefix(typ, "computer_") ||
		strings.HasPrefix(typ, "bash_") ||
		strings.HasPrefix(typ, "text_editor_") ||
		strings.HasPrefix(typ, "tool_search_") ||
		strings.HasPrefix(typ, "code_execution_")
}

func isWebSearchToolType(typ string) bool {
	return typ == clientWebSearchName || typ == "openrouter:web_search" || strings.HasPrefix(typ, "web_search_")
}

func isWebSearchPreviewToolType(typ string) bool {
	return typ == "web_search_preview" || strings.HasPrefix(typ, "web_search_preview_")
}

func isWebFetchToolType(typ string) bool {
	return typ == "web_fetch" || strings.HasPrefix(typ, "web_fetch_")
}

func isXSearchToolType(typ string) bool {
	return typ == "x_search" || strings.HasPrefix(typ, "x_search_")
}

func isAnthropicCodeExecSearchType(typ string) bool {
	// web_search_20260209 (and later Anthropic dynamic-filtering search versions)
	// bundle Anthropic code execution; web_search_20250305 does not.
	if !strings.HasPrefix(typ, "web_search_202") {
		return false
	}
	return typ != "web_search_20250305" && typ != "web_search_2025_08_26"
}

func scanTypedBody(req *schemas.BifrostRequest, opts scanOptions, rep *surfaceReport) {
	switch {
	case req.ChatRequest != nil:
		scanChatRequest(req.ChatRequest, opts, rep)
	case req.ResponsesRequest != nil:
		scanResponsesRequest(req.ResponsesRequest, opts, rep)
	case req.CompactionRequest != nil:
		scanCompactionRequest(req.CompactionRequest, opts, rep)
	}
}

func scanChatRequest(cr *schemas.BifrostChatRequest, opts scanOptions, rep *surfaceReport) {
	if cr.Params == nil {
		return
	}
	params := cr.Params
	if params.WebSearchOptions != nil {
		rep.hasSearchSurface = true
		rep.hasNativeToolSearch = true
	}
	for i := range params.Tools {
		scanChatTool(&params.Tools[i], opts, rep)
		if rep.denied() {
			return
		}
	}
	if opts.restrictive {
		scanChatRestrictiveParams(params, rep)
		if rep.denied() {
			return
		}
	}
	scanChatToolChoice(params.ToolChoice, rep)
}

func scanChatRestrictiveParams(params *schemas.ChatParameters, rep *surfaceReport) {
	if len(params.MCPServers) > 0 {
		rep.setDeny(http.StatusForbidden, "policy_websearch_egress_tool_denied",
			"Anthropic mcp_servers are denied under restrictive websearch policy.")
		return
	}
	validateChatContainer(params.Container, rep)
	if rep.denied() {
		return
	}
	if len(params.ContextManagement) > 0 {
		validateContextManagementRaw(params.ContextManagement, rep)
	}
}

func scanChatTool(t *schemas.ChatTool, opts scanOptions, rep *surfaceReport) {
	typ := strings.ToLower(strings.TrimSpace(string(t.Type)))
	name := chatToolName(t)
	if name != "" && opts.reservedNames[name] {
		rep.setDeny(http.StatusBadRequest, "policy_websearch_reserved_tool_name",
			fmt.Sprintf("Tool name %q is reserved by o2router websearch.", name))
		return
	}
	if typ == toolTypeFunction && name == clientWebSearchName {
		rep.hasClientWebSearchFunc = true
	}
	if opts.restrictive && strings.TrimSpace(t.MCPServerName) != "" {
		rep.setDeny(http.StatusForbidden, "policy_websearch_egress_tool_denied",
			"Anthropic mcp_toolset is denied under restrictive websearch policy.")
		return
	}
	classifyChatToolType(typ, t.Type, opts, rep)
}

func classifyChatToolType(typ string, rawType schemas.ChatToolType, opts scanOptions, rep *surfaceReport) {
	switch {
	case isWebSearchToolType(typ):
		rep.hasSearchSurface = true
		rep.hasNativeToolSearch = true
		rep.hasHostedWebSearchTool = true
		if isAnthropicCodeExecSearchType(typ) {
			rep.hasAnthropicCodeExecSearch = true
		}
	case isWebFetchToolType(typ):
		if !opts.eff.AllowWebFetchEffective() {
			rep.setDeny(http.StatusForbidden, "policy_websearch_egress_tool_denied",
				"Hosted web_fetch tool is denied by websearch policy.")
			return
		}
		rep.hasHostedWebFetch = true
	case isXSearchToolType(typ):
		if !opts.eff.AllowXSearchEffective() {
			rep.setDeny(http.StatusForbidden, "policy_websearch_egress_tool_denied",
				"Hosted x_search tool is denied by websearch policy.")
			return
		}
		rep.hasHostedXSearch = true
	case typ == "" || typ == toolTypeFunction || typ == "custom":
		return
	case isAllowedRawToolType(typ):
		if strings.HasPrefix(typ, "code_execution") || typ == "code_interpreter" || typ == "shell" {
			rep.hasCodeInterpreterOrShell = true
		}
	default:
		if opts.restrictive {
			rep.setDeny(http.StatusForbidden, "policy_websearch_egress_tool_denied",
				fmt.Sprintf("Chat tool type %q is denied under restrictive websearch policy.", rawType))
		}
	}
}

func chatToolName(t *schemas.ChatTool) string {
	if t.Function != nil && t.Function.Name != "" {
		return t.Function.Name
	}
	if t.Custom != nil && t.Custom.Name != "" {
		return t.Custom.Name
	}
	return t.Name
}

func validateChatContainer(c *schemas.ChatContainer, rep *surfaceReport) {
	if c == nil {
		return
	}
	if c.ContainerStr != nil && strings.TrimSpace(*c.ContainerStr) != "" {
		rep.setDeny(http.StatusForbidden, "policy_websearch_egress_tool_denied",
			"Container ID references are denied under restrictive websearch policy.")
		return
	}
	if c.ContainerObject != nil && c.ContainerObject.ID != nil && strings.TrimSpace(*c.ContainerObject.ID) != "" {
		rep.setDeny(http.StatusForbidden, "policy_websearch_egress_tool_denied",
			"Container ID references are denied under restrictive websearch policy.")
	}
}

func scanChatToolChoice(tc *schemas.ChatToolChoice, rep *surfaceReport) {
	if tc == nil {
		return
	}
	if tc.ChatToolChoiceStr != nil {
		mode := strings.ToLower(strings.TrimSpace(*tc.ChatToolChoiceStr))
		if mode == "required" || mode == "any" {
			rep.forcedChoice = true
		}
		return
	}
	if tc.ChatToolChoiceStruct == nil {
		return
	}
	s := tc.ChatToolChoiceStruct
	switch s.Type {
	case schemas.ChatToolChoiceTypeRequired, schemas.ChatToolChoiceTypeAny:
		rep.forcedChoice = true
	case schemas.ChatToolChoiceTypeFunction:
		rep.forcedChoice = true
		rep.forcedSpecificFunc = true
		if s.Function != nil && s.Function.Name == clientWebSearchName {
			classifyWebSearchPin(rep)
		}
	case schemas.ChatToolChoiceTypeAllowedTools:
		rep.forcedAllowedTools = true
		if s.AllowedTools != nil && strings.EqualFold(s.AllowedTools.Mode, "required") {
			rep.forcedChoice = true
		}
		scanChatAllowedTools(s.AllowedTools, rep)
	default:
		if isWebSearchToolType(strings.ToLower(string(s.Type))) {
			rep.forcedChoice = true
			rep.forcedSearch = true
		}
	}
}

func scanChatAllowedTools(at *schemas.ChatToolChoiceAllowedTools, rep *surfaceReport) {
	if at == nil {
		return
	}
	for _, entry := range at.Tools {
		if entry.Type == toolTypeFunction && entry.Function.Name == clientWebSearchName {
			classifyWebSearchPin(rep)
		} else if isWebSearchToolType(strings.ToLower(entry.Type)) {
			rep.forcedSearch = true
		}
	}
}

func classifyWebSearchPin(rep *surfaceReport) {
	if rep.hasHostedWebSearchTool && rep.hasClientWebSearchFunc {
		rep.ambiguousWebSearchChoice = true
		return
	}
	if rep.hasHostedWebSearchTool && !rep.hasClientWebSearchFunc {
		rep.forcedSearch = true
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
	checkResponsesStoredContextParams(p, opts, rep)
	if rep.denied() {
		return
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
	if opts.restrictive && (!opts.eff.AllowUpstreamState || opts.eff.SearchDenied()) {
		if cr.PreviousResponseID != nil && strings.TrimSpace(*cr.PreviousResponseID) != "" {
			rep.setDeny(http.StatusForbidden, "policy_websearch_opaque_request",
				"previous_response_id is denied under restrictive websearch policy.")
			return
		}
	}
	scanResponsesInputItems(cr.Input, opts, rep)
}

func checkResponsesStoredContextParams(p *schemas.ResponsesParameters, opts scanOptions, rep *surfaceReport) {
	if !opts.restrictive || (opts.eff.AllowUpstreamState && !opts.eff.SearchDenied()) {
		return
	}
	if p.PreviousResponseID != nil && strings.TrimSpace(*p.PreviousResponseID) != "" {
		rep.setDeny(http.StatusForbidden, "policy_websearch_opaque_request",
			"previous_response_id is denied under restrictive websearch policy.")
		return
	}
	if p.Conversation != nil {
		rep.setDeny(http.StatusForbidden, "policy_websearch_opaque_request",
			"conversation stored state is denied under restrictive websearch policy.")
	}
}

func scanResponsesTool(t *schemas.ResponsesTool, opts scanOptions, rep *surfaceReport) {
	if t == nil {
		return
	}
	if t.Name != nil && opts.reservedNames[*t.Name] {
		rep.setDeny(http.StatusBadRequest, "policy_websearch_reserved_tool_name",
			fmt.Sprintf("Tool name %q is reserved by o2router websearch.", *t.Name))
		return
	}
	typ := strings.ToLower(strings.TrimSpace(string(t.Type)))
	if typ == toolTypeFunction && t.Name != nil && *t.Name == clientWebSearchName {
		rep.hasClientWebSearchFunc = true
	}
	classifyResponsesTool(t, typ, opts, rep)
}

func classifyResponsesTool(t *schemas.ResponsesTool, typ string, opts scanOptions, rep *surfaceReport) {
	switch t.Type {
	case schemas.ResponsesToolTypeNamespace:
		scanResponsesNamespace(t, opts, rep)
	case schemas.ResponsesToolTypeWebSearch, schemas.ResponsesToolTypeWebSearchPreview:
		if t.Type == schemas.ResponsesToolTypeWebSearchPreview {
			rep.hasPreviewWebSearchTool = true
		}
		markResponsesWebSearch(t.ResponsesToolWebSearch, rep)
	case schemas.ResponsesToolTypeWebFetch, schemas.ResponsesToolTypeXSearch:
		checkResponsesFetchOrXTool(t.Type, opts, rep)
	case schemas.ResponsesToolTypeCodeInterpreter:
		rep.hasCodeInterpreterOrShell = true
		if opts.restrictive {
			validateCodeInterpreterTool(t.ResponsesToolCodeInterpreter, rep)
		}
	case schemas.ResponsesToolTypeShell:
		rep.hasCodeInterpreterOrShell = true
		if opts.restrictive {
			validateShellTool(t.ResponsesToolShell, rep)
		}
	case schemas.ResponsesToolTypeFunction,
		schemas.ResponsesToolTypeCustom,
		schemas.ResponsesToolTypeFileSearch,
		schemas.ResponsesToolTypeImageGeneration,
		schemas.ResponsesToolTypeComputerUsePreview,
		schemas.ResponsesToolTypeComputer,
		schemas.ResponsesToolTypeLocalShell,
		schemas.ResponsesToolTypeApplyPatch,
		schemas.ResponsesToolTypeToolSearch,
		schemas.ResponsesToolTypeMemory:
		return
	case schemas.ResponsesToolTypeMCP,
		schemas.ResponsesToolTypeAdvisor,
		schemas.ResponsesToolTypeProgrammaticToolCalling:
		if opts.restrictive {
			rep.setDeny(http.StatusForbidden, "policy_websearch_egress_tool_denied",
				fmt.Sprintf("Tool type %q is denied under restrictive websearch policy.", t.Type))
		}
	default:
		scanUnknownResponsesToolType(typ, opts, rep)
	}
}

func markResponsesWebSearch(ws *schemas.ResponsesToolWebSearch, rep *surfaceReport) {
	rep.hasSearchSurface = true
	rep.hasNativeToolSearch = true
	rep.hasHostedWebSearchTool = true
	if ws != nil && ws.Version != nil && isAnthropicCodeExecSearchType(strings.ToLower(*ws.Version)) {
		rep.hasAnthropicCodeExecSearch = true
	}
}

func checkResponsesFetchOrXTool(tt schemas.ResponsesToolType, opts scanOptions, rep *surfaceReport) {
	if tt == schemas.ResponsesToolTypeWebFetch {
		if !opts.eff.AllowWebFetchEffective() {
			rep.setDeny(http.StatusForbidden, "policy_websearch_egress_tool_denied",
				"Hosted web_fetch tool is denied by websearch policy.")
			return
		}
		rep.hasHostedWebFetch = true
	}
	if tt == schemas.ResponsesToolTypeXSearch {
		if !opts.eff.AllowXSearchEffective() {
			rep.setDeny(http.StatusForbidden, "policy_websearch_egress_tool_denied",
				"Hosted x_search tool is denied by websearch policy.")
			return
		}
		rep.hasHostedXSearch = true
	}
}

func scanResponsesNamespace(t *schemas.ResponsesTool, opts scanOptions, rep *surfaceReport) {
	if t.Name != nil && strings.EqualFold(strings.TrimSpace(*t.Name), "web") {
		// Bedrock Mantle substitutes a namespace named "web" with hosted web search.
		rep.hasSearchSurface = true
		rep.hasNativeToolSearch = true
		rep.hasHostedWebSearchTool = true
	}
	if t.ResponsesToolNamespace == nil {
		return
	}
	for i := range t.Tools {
		scanResponsesTool(&t.Tools[i], opts, rep)
		if rep.denied() {
			return
		}
	}
}

func scanUnknownResponsesToolType(typ string, opts scanOptions, rep *surfaceReport) {
	if isWebSearchToolType(typ) {
		rep.hasSearchSurface = true
		rep.hasNativeToolSearch = true
		rep.hasHostedWebSearchTool = true
		if isAnthropicCodeExecSearchType(typ) {
			rep.hasAnthropicCodeExecSearch = true
		}
		return
	}
	if opts.restrictive {
		rep.setDeny(http.StatusForbidden, "policy_websearch_unknown_tool_type",
			fmt.Sprintf("Unknown tool type %q is denied under restrictive websearch policy.", typ))
	}
}

func validateCodeInterpreterTool(ci *schemas.ResponsesToolCodeInterpreter, rep *surfaceReport) {
	if ci == nil || ci.Container == nil {
		return
	}
	if s, ok := ci.Container.(string); ok {
		if strings.TrimSpace(s) != "" {
			rep.setDeny(http.StatusForbidden, "policy_websearch_egress_tool_denied",
				"Bare container IDs on code_interpreter are denied under restrictive websearch policy.")
		}
		return
	}
	raw, err := json.Marshal(ci.Container)
	if err != nil {
		rep.setDeny(http.StatusForbidden, "policy_websearch_egress_tool_denied",
			"Unsupported code_interpreter container payload.")
		return
	}
	obj, err := validateRawPreservedJSON(raw)
	if err != nil {
		rep.setDeny(http.StatusForbidden, "policy_websearch_egress_tool_denied",
			"Invalid code_interpreter container object.")
		return
	}
	typVal, _ := obj[jsonFieldType].(string)
	if typVal != "auto" {
		rep.setDeny(http.StatusForbidden, "policy_websearch_egress_tool_denied",
			"code_interpreter container must have type \"auto\" under restrictive websearch policy.")
		return
	}
	for k := range obj {
		if !safeCodeInterpreterKeys[k] {
			rep.setDeny(http.StatusForbidden, "policy_websearch_egress_tool_denied",
				fmt.Sprintf("code_interpreter container key %q is denied under restrictive websearch policy.", k))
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
		rep.setDeny(http.StatusForbidden, "policy_websearch_egress_tool_denied",
			"shell container_reference is denied under restrictive websearch policy.")
		return
	}
	if env.NetworkPolicy == nil {
		return
	}
	np := env.NetworkPolicy
	if (np.Type != "" && !strings.EqualFold(np.Type, "disabled")) || len(np.AllowedDomains) > 0 || len(np.DomainSecrets) > 0 {
		rep.setDeny(http.StatusForbidden, "policy_websearch_egress_tool_denied",
			"shell outbound network_policy is denied under restrictive websearch policy.")
	}
}

func scanResponsesToolChoice(tc *schemas.ResponsesToolChoice, rep *surfaceReport) {
	if tc == nil {
		return
	}
	if tc.ResponsesToolChoiceStr != nil {
		mode := strings.ToLower(strings.TrimSpace(*tc.ResponsesToolChoiceStr))
		if mode == "required" || mode == "any" {
			rep.forcedChoice = true
		}
		return
	}
	if tc.ResponsesToolChoiceStruct == nil {
		return
	}
	s := tc.ResponsesToolChoiceStruct
	switch s.Type {
	case schemas.ResponsesToolChoiceTypeRequired, schemas.ResponsesToolChoiceTypeAny:
		rep.forcedChoice = true
	case schemas.ResponsesToolChoiceTypeFunction:
		rep.forcedChoice = true
		rep.forcedSpecificFunc = true
		if s.Name != nil && *s.Name == clientWebSearchName {
			classifyWebSearchPin(rep)
		}
	case schemas.ResponsesToolChoiceTypeWebSearchPreview:
		rep.forcedChoice = true
		rep.forcedSearch = true
	case schemas.ResponsesToolChoiceTypeAllowedTools:
		rep.forcedAllowedTools = true
		if s.Mode != nil && strings.EqualFold(*s.Mode, "required") {
			rep.forcedChoice = true
		}
		scanResponsesAllowedTools(s.Tools, rep)
	default:
		if isWebSearchToolType(strings.ToLower(string(s.Type))) {
			rep.forcedChoice = true
			rep.forcedSearch = true
		}
	}
}

func scanResponsesAllowedTools(defs []schemas.ResponsesToolChoiceAllowedToolDef, rep *surfaceReport) {
	for _, d := range defs {
		typ := strings.ToLower(d.Type)
		if typ == toolTypeFunction && d.Name != nil && *d.Name == clientWebSearchName {
			classifyWebSearchPin(rep)
		} else if isWebSearchToolType(typ) {
			rep.forcedSearch = true
		}
	}
}

func scanResponsesInputItems(items []schemas.ResponsesMessage, opts scanOptions, rep *surfaceReport) {
	for i := range items {
		scanOneResponsesItem(&items[i], opts, rep)
		if rep.denied() {
			return
		}
	}
}

func scanOneResponsesItem(msg *schemas.ResponsesMessage, opts scanOptions, rep *surfaceReport) {
	if opts.restrictive && (!opts.eff.AllowUpstreamState || opts.eff.SearchDenied()) && isStoredContextItem(msg) {
		rep.setDeny(http.StatusForbidden, "policy_websearch_opaque_request",
			"Stored-context item references are denied under restrictive websearch policy.")
		return
	}
	if opts.isNova2Target && msg.Type != nil && *msg.Type == schemas.ResponsesMessageTypeWebSearchCall {
		rep.hasNova2History = true
		rep.hasSearchSurface = true
		rep.hasNativeToolSearch = true
	}
	checkItemContainerReplay(msg, rep)
	if msg.Content != nil {
		scanContentBlocks(msg.Content.ContentBlocks, opts, rep)
		if rep.denied() {
			return
		}
	}
	scanItemEmbeddedRawTools(msg, opts, rep)
}

func isStoredContextItem(msg *schemas.ResponsesMessage) bool {
	if msg.Type != nil && *msg.Type == schemas.ResponsesMessageTypeItemReference {
		return true
	}
	hasID := msg.ID != nil && strings.TrimSpace(*msg.ID) != ""
	emptyType := msg.Type == nil || strings.TrimSpace(string(*msg.Type)) == ""
	hasRoleAndContent := msg.Role != nil && msg.Content != nil
	return hasID && emptyType && !hasRoleAndContent
}

func checkItemContainerReplay(msg *schemas.ResponsesMessage, rep *surfaceReport) {
	if msg.ResponsesToolMessage != nil {
		if msg.ResponsesCodeInterpreterToolCall != nil && strings.TrimSpace(msg.ContainerID) != "" {
			rep.hasContainerIDReplay = true
		}
		if msg.ResponsesShellCall != nil && msg.Environment != nil &&
			msg.Environment.ContainerID != nil &&
			strings.TrimSpace(*msg.Environment.ContainerID) != "" {
			rep.hasContainerIDReplay = true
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
				rep.hasContainerIDReplay = true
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
		rep.setDeny(http.StatusBadRequest, "policy_websearch_reserved_tool_name",
			fmt.Sprintf("Tool name %q is reserved by o2router websearch.", *tc.Name))
		return
	}
	if opts.restrictive && (tc.Type == "mcp_tool_reference" || tc.Type == "mcp_toolset_reference") {
		rep.setDeny(http.StatusForbidden, "policy_websearch_egress_tool_denied",
			"MCP tool references in history are denied under restrictive websearch policy.")
		return
	}
	if tc.Definition != nil {
		var sub surfaceReport
		scanResponsesTool(tc.Definition, opts, &sub)
		mergeSubSurfaceReport(rep, sub)
		if sub.hasNativeToolSearch || sub.hasSearchSurface {
			rep.hasUnrewritableRawSearch = true
		}
		if sub.hasHostedWebFetch {
			rep.hasUnrewritableWebFetch = true
		}
	}
}

func scanItemEmbeddedRawTools(msg *schemas.ResponsesMessage, opts scanOptions, rep *surfaceReport) {
	if len(msg.AdditionalTools) > 0 {
		scanRawToolsArrayJSON(msg.AdditionalTools, opts, rep)
		if rep.denied() {
			return
		}
	}
	if len(msg.ToolSearchOutputTools) > 0 {
		scanRawToolsArrayJSON(msg.ToolSearchOutputTools, opts, rep)
		if rep.denied() {
			return
		}
	}
	if !isRawPreservedItem(msg) {
		return
	}
	scanVerbatimEmbeddedTools(msg, opts, rep)
}

func scanVerbatimEmbeddedTools(msg *schemas.ResponsesMessage, opts scanOptions, rep *surfaceReport) {
	raw, err := json.Marshal(msg)
	if err != nil {
		if opts.restrictive {
			rep.setDeny(http.StatusBadRequest, "policy_websearch_invalid_raw_item",
				"Failed to inspect verbatim input item.")
		}
		return
	}
	obj, err := validateRawPreservedJSON(raw)
	if err != nil {
		rep.setDeny(http.StatusBadRequest, "policy_websearch_invalid_raw_item",
			"Invalid or duplicate-key raw verbatim input item.")
		return
	}
	toolsVal, ok := obj["tools"]
	if !ok || toolsVal == nil {
		return
	}
	toolsRaw, mErr := json.Marshal(toolsVal)
	if mErr != nil {
		rep.setDeny(http.StatusBadRequest, "policy_websearch_invalid_raw_item",
			"Invalid tools array inside verbatim input item.")
		return
	}
	var sub surfaceReport
	scanRawToolsArrayJSON(toolsRaw, opts, &sub)
	mergeSubSurfaceReport(rep, sub)
	if !isRewritableEmbeddedToolsItem(msg) {
		if sub.hasNativeToolSearch {
			rep.hasUnrewritableRawSearch = true
		}
		if sub.hasHostedWebFetch {
			rep.hasUnrewritableWebFetch = true
		}
	}
}

func isRewritableEmbeddedToolsItem(msg *schemas.ResponsesMessage) bool {
	if msg == nil || msg.Type == nil {
		return false
	}
	switch *msg.Type {
	case schemas.ResponsesMessageTypeAdditionalTools:
		return len(msg.AdditionalTools) > 0
	case schemas.ResponsesMessageTypeToolSearchOutput:
		return len(msg.ToolSearchOutputTools) > 0
	default:
		return false
	}
}

func mergeSubSurfaceReport(dst *surfaceReport, sub surfaceReport) {
	for _, flag := range []struct {
		dst *bool
		src bool
	}{
		{&dst.hasSearchSurface, sub.hasSearchSurface},
		{&dst.hasNativeToolSearch, sub.hasNativeToolSearch},
		{&dst.hasImplicitModelSearch, sub.hasImplicitModelSearch},
		{&dst.hasColonOnline, sub.hasColonOnline},
		{&dst.hasNova2History, sub.hasNova2History},
		{&dst.hasClientWebSearchFunc, sub.hasClientWebSearchFunc},
		{&dst.hasHostedWebSearchTool, sub.hasHostedWebSearchTool},
		{&dst.hasHostedWebFetch, sub.hasHostedWebFetch},
		{&dst.hasUnrewritableWebFetch, sub.hasUnrewritableWebFetch},
		{&dst.hasHostedXSearch, sub.hasHostedXSearch},
		{&dst.hasPreviewWebSearchTool, sub.hasPreviewWebSearchTool},
		{&dst.hasCodeInterpreterOrShell, sub.hasCodeInterpreterOrShell},
		{&dst.hasContainerIDReplay, sub.hasContainerIDReplay},
		{&dst.hasAnthropicCodeExecSearch, sub.hasAnthropicCodeExecSearch},
		{&dst.hasUnrewritableRawSearch, sub.hasUnrewritableRawSearch},
		{&dst.hasLegacyWebPlugins, sub.hasLegacyWebPlugins},
		{&dst.hasLegacySearchParams, sub.hasLegacySearchParams},
	} {
		if flag.src {
			*flag.dst = true
		}
	}
	if sub.denied() {
		dst.setDeny(sub.denyStatus, sub.denyCode, sub.denyMsg)
	}
}

func isRawPreservedItem(msg *schemas.ResponsesMessage) bool {
	if msg.IsVerbatimItem() {
		return true
	}
	if msg.Type == nil {
		return false
	}
	switch *msg.Type {
	case schemas.ResponsesMessageTypeAdditionalTools,
		schemas.ResponsesMessageTypeToolSearchOutput,
		schemas.ResponsesMessageTypeToolSearchCall,
		schemas.ResponsesMessageTypeConfigurationUpdate:
		return true
	default:
		return false
	}
}

func scanRawToolsArrayJSON(raw []byte, opts scanOptions, rep *surfaceReport) {
	if err := checkJSONDuplicateKeys(raw); err != nil {
		rep.setDeny(http.StatusBadRequest, "policy_websearch_invalid_raw_item",
			"Duplicate or case-colliding keys in raw tool definition.")
		return
	}
	var tools []schemas.ResponsesTool
	if err := json.Unmarshal(raw, &tools); err != nil {
		if opts.restrictive {
			rep.setDeny(http.StatusBadRequest, "policy_websearch_invalid_raw_item",
				"Malformed tool definition in input item.")
			return
		}
		rep.hasSearchSurface = true
		rep.hasNativeToolSearch = true
		rep.hasUnrewritableRawSearch = true
		return
	}
	for i := range tools {
		scanResponsesTool(&tools[i], opts, rep)
		if rep.denied() {
			return
		}
	}
}

// validateRawPreservedJSON checks every JSON object at every depth for exact and
// case-folded duplicate keys and decodes strictly with encoding/json/v2.
func validateRawPreservedJSON(raw []byte) (map[string]any, error) {
	if err := checkJSONDuplicateKeys(raw); err != nil {
		return nil, err
	}
	var out map[string]any
	if err := jsonv2.Unmarshal(raw, &out); err != nil {
		return nil, err
	}
	return out, nil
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
		return walkJSONObject(dec)
	case '[':
		return walkJSONArray(dec)
	default:
		return nil
	}
}

func walkJSONObject(dec *jsontext.Decoder) error {
	seen := make(map[string]struct{})
	for dec.PeekKind() != '}' {
		keyTok, err := dec.ReadToken()
		if err != nil {
			return err
		}
		norm := strings.ToLower(keyTok.String())
		if _, dup := seen[norm]; dup {
			return fmt.Errorf("duplicate or case-colliding JSON key %q", keyTok.String())
		}
		seen[norm] = struct{}{}
		if err := walkJSONValue(dec); err != nil {
			return err
		}
	}
	_, err := dec.ReadToken()
	return err
}

func walkJSONArray(dec *jsontext.Decoder) error {
	for dec.PeekKind() != ']' {
		if err := walkJSONValue(dec); err != nil {
			return err
		}
	}
	_, err := dec.ReadToken()
	return err
}

func validateContextManagementRaw(raw json.RawMessage, rep *surfaceReport) {
	obj, err := validateRawPreservedJSON(raw)
	if err != nil {
		rep.setDeny(http.StatusForbidden, "policy_websearch_egress_tool_denied",
			"Malformed context_management payload.")
		return
	}
	for k := range obj {
		if k != "edits" {
			rep.setDeny(http.StatusForbidden, "policy_websearch_egress_tool_denied",
				fmt.Sprintf("Unsupported context_management field %q.", k))
			return
		}
	}
	edits, ok := obj["edits"].([]any)
	if !ok {
		return
	}
	for _, item := range edits {
		em, ok := item.(map[string]any)
		if !ok {
			rep.setDeny(http.StatusForbidden, "policy_websearch_egress_tool_denied",
				"Malformed context_management edit entry.")
			return
		}
		typ, _ := em[jsonFieldType].(string)
		if !isSafeContextManagementEdit(typ) {
			rep.setDeny(http.StatusForbidden, "policy_websearch_egress_tool_denied",
				fmt.Sprintf("context_management edit type %q is denied under restrictive websearch policy.", typ))
			return
		}
		if _, hasTools := em["tools"]; hasTools {
			rep.setDeny(http.StatusForbidden, "policy_websearch_egress_tool_denied",
				"Tool-bearing context_management edits are denied under restrictive websearch policy.")
			return
		}
	}
}

func isSafeContextManagementEdit(typ string) bool {
	t := strings.ToLower(strings.TrimSpace(typ))
	return strings.HasPrefix(t, "compact_") ||
		strings.HasPrefix(t, "clear_tool_uses_") ||
		strings.HasPrefix(t, "clear_thinking_")
}

func scanExtraParamsTools(extra map[string]any, opts scanOptions, rep *surfaceReport) {
	toolsVal, ok := extra["tools"]
	if !ok || toolsVal == nil {
		return
	}
	raw, err := json.Marshal(toolsVal)
	if err != nil {
		return
	}
	var sub surfaceReport
	scanRawToolsArrayJSON(raw, opts, &sub)
	mergeSubSurfaceReport(rep, sub)
	if sub.hasNativeToolSearch {
		rep.hasUnrewritableRawSearch = true
	}
	if sub.hasHostedWebFetch {
		rep.hasUnrewritableWebFetch = true
	}
}

func scanExtraParams(req *schemas.BifrostRequest, opts scanOptions, rep *surfaceReport) {
	extra := requestExtraParams(req)
	if len(extra) == 0 {
		return
	}
	scanExtraParamsTools(extra, opts, rep)
	if rep.denied() {
		return
	}
	scanExtraLegacySearchParams(extra, opts, rep)
	scanExtraKnownSearchParams(extra, req.ResponsesRequest != nil, opts, rep)
	if rep.denied() {
		return
	}
	if !opts.restrictive {
		return
	}
	scanRestrictiveExtraParams(extra, req.ChatRequest != nil, opts, rep)
}

func isGeminiOrVertexProvider(p schemas.ModelProvider) bool {
	return p == schemas.Gemini || p == schemas.Vertex
}

func scanRawLegacySearchTopKeys(raw []byte, opts scanOptions, rep *surfaceReport) {
	if p := gjson.GetBytes(raw, "plugins"); p.Exists() && p.Type != gjson.Null {
		hasWeb, malformed := inspectLegacyPluginsJSON([]byte(p.Raw))
		if malformed {
			rep.hasSearchSurface = true
			rep.hasNativeToolSearch = true
			rep.hasUnrewritableRawSearch = true
		} else if hasWeb {
			rep.hasSearchSurface = true
			rep.hasNativeToolSearch = true
			rep.hasLegacyWebPlugins = true
		}
	}
	if isGeminiOrVertexProvider(opts.baseProvider) {
		if a := gjson.GetBytes(raw, "agent"); a.Exists() && a.Type != gjson.Null {
			if a.Type != gjson.String || strings.TrimSpace(a.String()) != "" {
				rep.hasSearchSurface = true
				rep.hasImplicitModelSearch = true
				rep.hasUnrewritableRawSearch = true
			}
		}
	}
	if cc := gjson.GetBytes(raw, "compound_custom"); cc.Exists() && cc.Type != gjson.Null {
		rep.hasSearchSurface = true
		rep.hasNativeToolSearch = true
		rep.hasUnrewritableRawSearch = true
	}
}

func scanExtraLegacySearchParams(extra map[string]any, opts scanOptions, rep *surfaceReport) {
	for k, val := range extra {
		if val == nil {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(k)) {
		case "plugins":
			hasWeb, malformed := inspectLegacyPluginsValue(val)
			if malformed {
				rep.hasSearchSurface = true
				rep.hasNativeToolSearch = true
				rep.hasUnrewritableRawSearch = true
			} else if hasWeb {
				rep.hasSearchSurface = true
				rep.hasNativeToolSearch = true
				rep.hasLegacyWebPlugins = true
			}
		case "agent":
			if !isGeminiOrVertexProvider(opts.baseProvider) {
				continue
			}
			if s, ok := val.(string); !ok || strings.TrimSpace(s) != "" {
				rep.hasSearchSurface = true
				rep.hasImplicitModelSearch = true
				rep.hasUnrewritableRawSearch = true
			}
		case "compound_custom":
			rep.hasSearchSurface = true
			rep.hasNativeToolSearch = true
			rep.hasUnrewritableRawSearch = true
		}
	}
}

func inspectLegacyPluginsValue(val any) (hasWeb, malformed bool) {
	raw, err := json.Marshal(val)
	if err != nil {
		return true, true
	}
	return inspectLegacyPluginsJSON(raw)
}

func inspectLegacyPluginsJSON(raw []byte) (hasWeb, malformed bool) {
	var entries []map[string]any
	if err := jsonv2.Unmarshal(raw, &entries); err != nil {
		return true, true
	}
	for _, entry := range entries {
		if entry == nil {
			return true, true
		}
		idCount := 0
		for k, v := range entry {
			if !strings.EqualFold(strings.TrimSpace(k), "id") {
				continue
			}
			idCount++
			id, ok := v.(string)
			if !ok || strings.TrimSpace(id) == "" {
				return true, true
			}
			if strings.EqualFold(strings.TrimSpace(id), "web") {
				hasWeb = true
			}
		}
		if idCount != 1 {
			return true, true
		}
	}
	return hasWeb, false
}

func scanExtraKnownSearchParams(extra map[string]any, isResponses bool, opts scanOptions, rep *surfaceReport) {
	for k, val := range extra {
		if val == nil {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(k)) {
		case extraParamSearchParameters:
			rep.hasSearchSurface = true
			rep.hasNativeToolSearch = true
			rep.hasLegacySearchParams = true
		case extraParamWebSearchOptions:
			rep.hasSearchSurface = true
			rep.hasNativeToolSearch = true
			if isResponses {
				rep.hasUnrewritableRawSearch = true
			}
		case "gemini_native_tools":
			scanGeminiNativeExtraTools(val, opts, rep)
			if rep.denied() {
				return
			}
		}
	}
}

func scanGeminiNativeExtraTools(val any, opts scanOptions, rep *surfaceReport) {
	raw, err := json.Marshal(val)
	if err != nil {
		rep.hasSearchSurface = true
		rep.hasNativeToolSearch = true
		rep.hasUnrewritableRawSearch = true
		return
	}
	var entries []map[string]any
	if err := json.Unmarshal(raw, &entries); err != nil {
		rep.hasSearchSurface = true
		rep.hasNativeToolSearch = true
		rep.hasUnrewritableRawSearch = true
		return
	}
	for _, entry := range entries {
		if entry == nil {
			rep.hasSearchSurface = true
			rep.hasNativeToolSearch = true
			rep.hasUnrewritableRawSearch = true
			return
		}
		for k, v := range entry {
			if v == nil {
				continue
			}
			switch {
			case geminiSearchToolKeys[k]:
				rep.hasSearchSurface = true
				rep.hasNativeToolSearch = true
				rep.hasUnrewritableRawSearch = true
			case geminiFetchToolKeys[k]:
				if !opts.eff.AllowWebFetchEffective() {
					rep.setDeny(http.StatusForbidden, "policy_websearch_egress_tool_denied",
						"Hosted URL fetch tool is denied by websearch policy.")
					return
				}
				rep.hasHostedWebFetch = true
				rep.hasUnrewritableWebFetch = true
			case geminiSafeToolKeys[k]:
				if k == "codeExecution" || k == "code_execution" {
					rep.hasCodeInterpreterOrShell = true
				}
			default:
				if opts.restrictive {
					rep.setDeny(http.StatusForbidden, "policy_websearch_egress_tool_denied",
						fmt.Sprintf("Gemini native tool %q is denied under restrictive websearch policy.", k))
					return
				}
			}
		}
	}
}

func scanRestrictiveExtraParams(extra map[string]any, isChat bool, opts scanOptions, rep *surfaceReport) {
	for k, val := range extra {
		lk := strings.ToLower(strings.TrimSpace(k))
		if isChat && lk == extraParamWebSearchOptions {
			// Bifrost's /v1/chat/completions handler copies web_search_options into
			// both ChatParameters.WebSearchOptions and ExtraParams; classify it as
			// a chat search surface so PreLLMHook denies, strips, remaps, or filters it.
			rep.hasSearchSurface = true
			rep.hasNativeToolSearch = true
			continue
		}
		if isPerplexityProvider(opts.baseProvider) && (lk == extraParamSearchDomainFilter || lk == extraParamSearchRecencyFilter) {
			rep.hasSearchSurface = true
			continue
		}
		if lk == "context_management" && val != nil {
			raw, err := json.Marshal(val)
			if err != nil {
				rep.setDeny(http.StatusForbidden, "policy_websearch_egress_tool_denied",
					"Invalid extra_params.context_management.")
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
		rep.setDeny(http.StatusForbidden, "policy_websearch_egress_tool_denied",
			fmt.Sprintf("Extra parameter %q is denied under restrictive websearch policy.", k))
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

var (
	rawBodySliceType   = reflect.TypeFor[[]byte]()
	extraParamsMapType = reflect.TypeFor[map[string]any]()
)

// requestRawBody returns RawRequestBody from whichever BifrostRequest variant is populated.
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
	v := reflect.ValueOf(*req)
	for _, f := range v.Fields() {
		if f.Kind() != reflect.Pointer || f.IsNil() || f.Elem().Kind() != reflect.Struct {
			continue
		}
		rb := f.Elem().FieldByName("RawRequestBody")
		if rb.IsValid() && rb.Type() == rawBodySliceType {
			if raw := rb.Bytes(); len(raw) > 0 {
				return raw
			}
		}
	}
	return nil
}

// requestExtraParams returns ExtraParams (directly or via Params) from whichever
// BifrostRequest variant is populated.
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
	v := reflect.ValueOf(*req)
	for _, f := range v.Fields() {
		if ep := extractVariantExtraParams(f); ep != nil {
			return ep
		}
	}
	return nil
}

func extractVariantExtraParams(f reflect.Value) map[string]any {
	if f.Kind() != reflect.Pointer || f.IsNil() || f.Elem().Kind() != reflect.Struct {
		return nil
	}
	sub := f.Elem()
	if ep := extractExtraParamsField(sub); ep != nil {
		return ep
	}
	params := sub.FieldByName("Params")
	if params.IsValid() && params.Kind() == reflect.Pointer && !params.IsNil() && params.Elem().Kind() == reflect.Struct {
		return extractExtraParamsField(params.Elem())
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

func isPerplexitySonarModel(model string) bool {
	bare := strings.ToLower(strings.TrimSpace(model))
	bare = strings.TrimPrefix(bare, "perplexity/")
	return bare == "sonar" || strings.HasPrefix(bare, "sonar-")
}

// canSuppressImplicitSearch reports whether Bifrost's outbound serializer for
// this route honors ExtraParams["disable_search"]=true so implicit search can be
// guaranteed off without rejecting the request.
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
	for _, a := range aliases {
		if a.ModelID != "" && !isPerplexitySonarModel(a.ModelID) {
			return false
		}
		if a.ModelName != "" && !isPerplexitySonarModel(a.ModelName) {
			return false
		}
	}
	return true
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
	aliasCtx.SetValue(schemas.BifrostContextKeyResolvedAlias, &schemas.ResolvedAlias{
		Key:    requestModel,
		Config: cfg,
	})
	return schemas.ResolveFamily(aliasCtx, requestModel)
}

func isAnthropicBootAlias(requestModel string, a websearchbridge.BootAlias) bool {
	return strings.EqualFold(string(bootAliasFamily(requestModel, a)), string(schemas.ModelFamilyAnthropic))
}

func isLlamaModelOrAlias(model string, aliases []websearchbridge.BootAlias) bool {
	if schemas.IsLlamaModelFamily(nil, model) {
		return true
	}
	for _, a := range aliases {
		if strings.EqualFold(string(bootAliasFamily(model, a)), string(schemas.ModelFamilyLlama)) {
			return true
		}
	}
	return false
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
	// Bifrost routes Vertex Interactions agents (antigravity-*, deep-research-*)
	// from the resolved wire model ID before checking Anthropic/Claude family.
	if baseProvider == schemas.Vertex {
		wireModel := a.ModelID
		if wireModel == "" {
			wireModel = requestModel
		}
		if isGeminiInteractionsAgentModel(wireModel) {
			return schemas.Vertex
		}
	}
	if isAnthropicBootAlias(requestModel, a) {
		return schemas.Anthropic
	}
	return baseProvider
}

// effectiveSearchWireProvider maps providers whose outbound wire format
// switches to Anthropic Messages when targeting Claude models (Azure Foundry
// Claude and Vertex AI Claude), including boot-pinned provider key aliases.
// Pre-worker hooks must ignore BifrostContextKeyResolvedAlias because Bifrost
// preserves the previous attempt's alias across fallbacks until the worker runs.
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

func resolveNativeCapabilities(
	baseProvider schemas.ModelProvider,
	isResponses bool,
	model string,
	aliases []websearchbridge.BootAlias,
	hasPreviewTool bool,
) nativeSearchCaps {
	wire := effectiveSearchWireProvider(baseProvider, model, aliases)
	return resolveNativeCapabilitiesForWire(wire, isResponses, model, hasPreviewTool)
}

func resolveNativeCapabilitiesForWire(
	wire schemas.ModelProvider,
	isResponses bool,
	model string,
	hasPreviewTool bool,
) nativeSearchCaps {
	switch wire {
	case schemas.OpenAI, schemas.Azure:
		return resolveOpenAINativeCaps(isResponses, hasPreviewTool)
	case schemas.Anthropic:
		return resolveAnthropicNativeCaps(isResponses, hasPreviewTool)
	case schemas.Bedrock:
		return nativeSearchCaps{supported: schemas.IsNova2Model(model)}
	case schemas.BedrockMantle:
		return nativeSearchCaps{supported: isResponses}
	case schemas.Gemini, schemas.Vertex:
		return nativeSearchCaps{
			supported:              true,
			supportsBlockedDomains: (!isResponses || !hasPreviewTool) && !isGeminiInteractionsAgentModel(model),
		}
	case schemas.Perplexity:
		return resolvePerplexityNativeCaps(isResponses, model)
	case schemas.XAI:
		return resolveXAINativeCaps(isResponses, hasPreviewTool)
	case schemas.OpenRouter:
		return nativeSearchCaps{supported: true}
	default:
		return nativeSearchCaps{}
	}
}

func resolveOpenAINativeCaps(isResponses, hasPreviewTool bool) nativeSearchCaps {
	if !isResponses {
		return nativeSearchCaps{supported: true}
	}
	if hasPreviewTool {
		return nativeSearchCaps{supported: true, supportsForcedChoice: true}
	}
	return nativeSearchCaps{
		supported:              true,
		supportsAllowedDomains: true,
		supportsOffline:        true,
		supportsForcedChoice:   true,
	}
}

func resolveAnthropicNativeCaps(isResponses, hasPreviewTool bool) nativeSearchCaps {
	if isResponses && hasPreviewTool {
		return nativeSearchCaps{}
	}
	return nativeSearchCaps{
		supported:              true,
		supportsAllowedDomains: true,
		supportsBlockedDomains: true,
		supportsBothDomains:    false,
		supportsMaxUses:        true,
		supportsForcedChoice:   true,
	}
}

func resolvePerplexityNativeCaps(isResponses bool, model string) nativeSearchCaps {
	if isResponses && !isPerplexitySonarModel(model) {
		return nativeSearchCaps{supported: true}
	}
	return nativeSearchCaps{
		supported:              true,
		supportsAllowedDomains: true,
		supportsBlockedDomains: true,
		supportsBothDomains:    false,
		maxDomains:             20,
	}
}

func resolveXAINativeCaps(isResponses, hasPreviewTool bool) nativeSearchCaps {
	if !isResponses {
		return nativeSearchCaps{}
	}
	if hasPreviewTool {
		return nativeSearchCaps{supported: true}
	}
	return nativeSearchCaps{
		supported:              true,
		supportsAllowedDomains: true,
		maxDomains:             5,
	}
}

func nativeSupportsEffectiveFilters(caps nativeSearchCaps, eff EffectivePolicy, externalWebAccessFalse bool) bool {
	if !caps.supported {
		return false
	}
	if externalWebAccessFalse && !caps.supportsOffline {
		return false
	}
	hasAllowed := len(eff.AllowedDomains) > 0
	hasBlocked := len(eff.BlockedDomains) > 0
	if hasAllowed && !caps.supportsAllowedDomains {
		return false
	}
	if hasBlocked && !caps.supportsBlockedDomains {
		return false
	}
	if hasAllowed && hasBlocked && !caps.supportsBothDomains {
		return false
	}
	if caps.maxDomains > 0 && len(eff.AllowedDomains)+len(eff.BlockedDomains) > caps.maxDomains {
		return false
	}
	if eff.ExplicitMaxUses != nil && !caps.supportsMaxUses {
		return false
	}
	return true
}

func isNova2BedrockTarget(baseProvider schemas.ModelProvider, model string, aliases []websearchbridge.BootAlias) bool {
	if baseProvider != schemas.Bedrock {
		return false
	}
	if schemas.IsNova2Model(model) {
		return true
	}
	for _, a := range aliases {
		if (a.ModelID != "" && schemas.IsNova2Model(a.ModelID)) ||
			(a.ModelName != "" && schemas.IsNova2Model(a.ModelName)) {
			return true
		}
	}
	return false
}

func validateForcedChoice(
	baseProvider schemas.ModelProvider,
	req *schemas.BifrostRequest,
	model string,
	aliases []websearchbridge.BootAlias,
	rep surfaceReport,
	caps ModelCapabilities,
	isGateway bool,
) (bool, string) {
	if !rep.forcedSearch && !rep.forcedChoice {
		return true, ""
	}
	isResponses := req.ResponsesRequest != nil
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
		if rep.forcedSpecificFunc && !toolChoiceStruct(caps, !isLlamaModelOrAlias(model, aliases)) {
			return false, "Specific-tool forced choice is not supported for this Bedrock model."
		}
		if !forcedToolChoice(caps, true) {
			return false, "Forced tool choice is not supported for this Bedrock model."
		}
	case schemas.Gemini, schemas.Vertex:
		return validateGeminiForcedChoice(isResponses, isGateway, model, rep, caps)
	default:
		return true, ""
	}
	return true, ""
}

func validateGeminiForcedChoice(isResponses, isGateway bool, model string, rep surfaceReport, caps ModelCapabilities) (bool, string) {
	if !isGateway && rep.forcedSearch {
		return false, "Forced pure-native Gemini search is not supported."
	}
	if isGateway && !isResponses && rep.forcedAllowedTools {
		return false, "Gemini Chat allowed_tools cannot enforce a forced search choice."
	}
	if isGateway && isResponses && rep.forcedSpecificFunc && !forcedToolChoice(caps, schemas.DefaultSupportsForcedToolChoice(model)) {
		return false, "Specific-function forced choice is not supported for this Gemini model."
	}
	return true, ""
}

func isAnthropicThinkingEnabled(req *schemas.BifrostRequest) bool {
	if req.ChatRequest != nil && req.ChatRequest.Params != nil {
		return isChatThinkingEnabled(req.ChatRequest.Params)
	}
	if req.ResponsesRequest != nil && req.ResponsesRequest.Params != nil {
		return isResponsesReasoningEnabled(req.ResponsesRequest.Params.Reasoning)
	}
	return false
}

func isChatThinkingEnabled(p *schemas.ChatParameters) bool {
	if isChatReasoningEnabled(p.Reasoning) {
		return true
	}
	t, ok := p.ExtraParams["thinking"].(map[string]any)
	if !ok {
		return false
	}
	typ, _ := t[jsonFieldType].(string)
	return typ == "enabled" || typ == "adaptive"
}

func isChatReasoningEnabled(r *schemas.ChatReasoning) bool {
	if r == nil {
		return false
	}
	if r.Enabled != nil && *r.Enabled {
		return true
	}
	if r.MaxTokens != nil && *r.MaxTokens > 0 {
		return true
	}
	return r.Effort != nil && !strings.EqualFold(*r.Effort, "none") && *r.Effort != ""
}

func isResponsesReasoningEnabled(r *schemas.ResponsesParametersReasoning) bool {
	if r == nil {
		return false
	}
	if r.MaxTokens != nil && *r.MaxTokens > 0 {
		return true
	}
	return r.Effort != nil && !strings.EqualFold(*r.Effort, "none") && *r.Effort != ""
}

func isPerplexityProvider(baseProvider schemas.ModelProvider) bool {
	return baseProvider == schemas.Perplexity
}

// buildReservedToolNames returns the exact reserved tool name set for this plugin.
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
