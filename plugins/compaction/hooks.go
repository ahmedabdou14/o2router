package compaction

import (
	"encoding/json/jsontext"
	json "encoding/json/v2"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/tidwall/gjson"

	"github.com/ahmedabdou14/o2router/internal/compactapi"
)

var (
	_ schemas.HTTPTransportPlugin = (*Plugin)(nil)
	_ schemas.LLMPlugin           = (*Plugin)(nil)
)

type fallbackKey struct{}

type fallbackState struct {
	primary        string
	body           []byte
	code           string
	refusal        *schemas.HTTPResponse
	appliedRefusal bool
}

func (*Plugin) HTTPTransportPreAuthHook(ctx *schemas.BifrostContext, req *schemas.HTTPRequest) (*schemas.HTTPResponse, error) {
	if req.Method == http.MethodPost && req.Path != compactapi.Path {
		// Capture the model before routing's transport hook expands a preset or
		// promotes a member of models[] into model on the wire.
		ctx.SetValue(fallbackKey{}, &fallbackState{primary: gjson.GetBytes(req.Body, "model").Str})
	}
	return nil, nil
}

func (p *Plugin) HTTPTransportPreHook(ctx *schemas.BifrostContext, req *schemas.HTTPRequest) (*schemas.HTTPResponse, error) {
	if req.Method != http.MethodPost {
		return nil, nil
	}
	if req.Path == compactapi.Path {
		resp := p.prepare(ctx, req)
		if resp != nil {
			p.recordResult(ctx, resp.StatusCode)
		}
		return resp, nil
	}
	// The pre-auth hook writes to the pooled HTTP parent. A fresh transport
	// context skips that parent in Value, so copy the state while it is live.
	st, _ := ctx.Root().GetParentCtxWithUserValues().Value(fallbackKey{}).(*fallbackState)
	if st == nil {
		st = &fallbackState{primary: gjson.GetBytes(req.Body, "model").Str}
	}
	st.body = req.Body
	ctx.SetValue(fallbackKey{}, st)
	return nil, nil
}

// Inspect the incoming wire before typed translation can erase a provider item.
func hasNativeState(body []byte) bool {
	if len(body) == 0 || len(body) > maxRequestBytes {
		return true
	}
	var decoded map[string]any
	if err := json.Unmarshal(body, &decoded); err != nil {
		return true
	}
	for field, value := range decoded {
		switch strings.ToLower(field) {
		case "previous_response_id", "conversation", "context_management", "compaction":
			if value != nil {
				return true
			}
		case "store":
			if value == true {
				return true
			}
		case "input", "messages":
			if hasNativeItem(field, value) {
				return true
			}
		}
	}
	return false
}

func hasNativeItem(parent string, value any) bool {
	switch data := value.(type) {
	case []any:
		return slices.ContainsFunc(data, func(item any) bool { return hasNativeItem(parent, item) })
	case map[string]any:
		switch data["type"] {
		case "compaction", "compaction_trigger", "item_reference", "redacted_thinking", "thinking", "reasoning.encrypted":
			return true
		}
		for key, child := range data {
			field := strings.ToLower(key)
			switch field {
			case "id", "call_id", "tool_call_id":
				id, _ := child.(string)
				if (field != "id" || parent == "tool_calls") && signedToolID(id) {
					return true
				}
			case "encrypted_content", "signature", "reasoning_signature", "thought_signature":
				if child != nil && child != "" {
					return true
				}
			}
			if hasNativeItem(field, child) {
				return true
			}
		}
	}
	return false
}

// Size the chat fallback with the same projection as the compact operation.
// Routing metadata and sampling controls do not take up model context.
func portableInputBytes(body []byte, target string) (int, bool) {
	var wire struct {
		compactRequest
		Input        jsontext.Value `json:"input"`
		Instructions jsontext.Value `json:"instructions"`
		Text         jsontext.Value `json:"text"`
	}
	if json.Unmarshal(body, &wire) != nil {
		return 0, false
	}
	wire.Model = target
	if wire.Messages != nil {
		return requestBytes(wire.compactRequest, wire.Messages), true
	}
	if wire.Input.Kind() != '[' && wire.Input.Kind() != '"' {
		return 0, false
	}
	raw, err := json.Marshal(wire)
	return len(raw), err == nil
}

func (*Plugin) PreRequestHook(ctx *schemas.BifrostContext, req *schemas.BifrostRequest) error {
	if compactapi.IsSummaryCall(ctx) {
		req.SetFallbacks(nil)
		ctx.SetValue(schemas.BifrostContextKeyAllowPerRequestStorageOverride, true)
		ctx.SetValue(schemas.BifrostContextKeyDisableContentLogging, true)
		ctx.SetValue(schemas.BifrostContextKeyStoreRawRequestResponse, false)
		ctx.SetValue(schemas.BifrostContextKeySendBackRawRequest, false)
		ctx.SetValue(schemas.BifrostContextKeySendBackRawResponse, false)
	}
	return nil
}

func (p *Plugin) PreLLMHook(ctx *schemas.BifrostContext, req *schemas.BifrostRequest) (*schemas.BifrostRequest, *schemas.LLMPluginShortCircuit, error) {
	if req == nil {
		return req, nil, nil
	}
	provider, model, _ := req.GetRequestFields()
	target := string(provider) + "/" + model
	if call, ok := ctx.Value(compactapi.SummaryCall{}).(*summaryCall); ok {
		return req, checkSummaryCall(ctx, req, target, call), nil
	}
	st, _ := ctx.Value(fallbackKey{}).(*fallbackState)
	index, _ := ctx.Value(schemas.BifrostContextKeyFallbackIndex).(int)
	budget, managed := p.cfg.InputBudgets[target]
	if st == nil || !managed || (req.ChatRequest == nil && req.ResponsesRequest == nil) ||
		(index == 0 && target == st.primary) {
		return req, nil, nil
	}
	return req, st.check(target, budget), nil
}

func (st *fallbackState) check(target string, budget int) *schemas.LLMPluginShortCircuit {
	if len(st.body) > maxRequestBytes {
		return st.overBudget(target, budget)
	}
	size, supported := portableInputBytes(st.body, target)
	if !supported || hasNativeState(st.body) {
		const code = "fallback_requires_readable_history"
		msg := "The fallback requires readable history. Reuse a portable replacement or continue on the issuing backend."
		st.code = code
		st.refusal = refused(http.StatusUnprocessableEntity, code, msg)
		return shortCircuit(http.StatusUnprocessableEntity, code, msg, true)
	}
	if size > budget {
		return st.overBudget(target, budget)
	}
	return nil
}

func (st *fallbackState) overBudget(target string, budget int) *schemas.LLMPluginShortCircuit {
	const code = "fallback_input_too_large"
	msg := fmt.Sprintf("The fallback %s allows %d input bytes. Compact the readable history for that model and retry.", target, budget)
	st.code = code
	st.refusal = jsonResponse(http.StatusRequestEntityTooLarge, map[string]any{"error": map[string]any{
		"type": code, "code": code, "message": msg, "model": target, "input_budget_bytes": budget,
	}})
	return shortCircuit(http.StatusRequestEntityTooLarge, code, msg, true)
}

func checkSummaryCall(ctx *schemas.BifrostContext, req *schemas.BifrostRequest, target string, call *summaryCall) *schemas.LLMPluginShortCircuit {
	fallback, _ := ctx.Value(schemas.BifrostContextKeyFallbackIndex).(int)
	if req.ChatRequest == nil || fallback > 0 || target != call.model {
		return shortCircuit(http.StatusBadRequest, "compact_summarizer_changed", "The configured summarizer was not selected.", false)
	}
	if call.cut == 0 {
		return &schemas.LLMPluginShortCircuit{Response: &schemas.BifrostResponse{
			ChatResponse: &schemas.BifrostChatResponse{Object: "chat.completion", Model: req.ChatRequest.Model},
		}}
	}
	injectsTools, _ := ctx.Value(compactapi.ProviderInjectsTools{}).(func(string) bool)
	if injectsTools == nil || injectsTools(string(req.ChatRequest.Provider)) ||
		(req.ChatRequest.Params != nil && len(req.ChatRequest.Params.Tools) > 0) {
		return shortCircuit(http.StatusBadRequest, "compact_tools_not_supported", "The summarizer must run without tools.", false)
	}
	return nil
}

func shortCircuit(status int, code, message string, allowFallback bool) *schemas.LLMPluginShortCircuit {
	// Routing must release a probe without recording a provider observation.
	kind := "policy_" + code
	return &schemas.LLMPluginShortCircuit{Error: &schemas.BifrostError{
		StatusCode: &status, AllowFallbacks: &allowFallback,
		Error: &schemas.ErrorField{Message: message, Code: &code, Type: &kind},
	}}
}

func (*Plugin) PostLLMHook(_ *schemas.BifrostContext, resp *schemas.BifrostResponse, err *schemas.BifrostError) (*schemas.BifrostResponse, *schemas.BifrostError, error) {
	return resp, err, nil
}

func (p *Plugin) HTTPTransportPostHook(ctx *schemas.BifrostContext, _ *schemas.HTTPRequest, resp *schemas.HTTPResponse) error {
	if resp == nil {
		return nil
	}
	var replacement *schemas.HTTPResponse
	if call, ok := ctx.Value(compactapi.SummaryCall{}).(*summaryCall); ok {
		replacement = p.finish(call, resp)
		p.recordResult(ctx, replacement.StatusCode)
	} else if st, ok := ctx.Value(fallbackKey{}).(*fallbackState); ok && resp.StatusCode >= 400 && st.isFinalRefusal(resp.Body) {
		replacement = st.refusal
		st.appliedRefusal = true
	}
	if replacement != nil {
		resp.StatusCode, resp.Body = replacement.StatusCode, replacement.Body
		maps.Copy(resp.Headers, replacement.Headers)
	}
	return nil
}

func (st *fallbackState) isFinalRefusal(body []byte) bool {
	if st.refusal == nil {
		return false
	}
	attempts := gjson.GetBytes(body, "extra_fields.fallback_attempts").Array()
	if len(attempts) == 0 {
		return gjson.GetBytes(body, "error.type").Str == "policy_"+st.code
	}
	// When core exhausts the chain, it normally returns the original error.
	// Only replace it when every reported fallback was refused by this policy.
	return !slices.ContainsFunc(attempts, func(a gjson.Result) bool {
		return a.Get("type").Str != "policy_"+st.code
	})
}

func (*Plugin) HTTPTransportResponseHeadersHook(ctx *schemas.BifrostContext, _ *schemas.HTTPRequest, resp *schemas.HTTPResponseMetadata) error {
	if st, ok := ctx.Value(fallbackKey{}).(*fallbackState); ok && st.appliedRefusal {
		resp.DeleteHeader("Retry-After")
	}
	return nil
}

func (*Plugin) HTTPTransportStreamChunkHook(_ *schemas.BifrostContext, _ *schemas.HTTPRequest, chunk *schemas.BifrostStreamChunk) (*schemas.BifrostStreamChunk, error) {
	return chunk, nil
}
