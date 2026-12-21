package compaction

import (
	"net/http"
	"strings"
	"testing"

	"github.com/maximhq/bifrost/core/schemas"

	"github.com/ahmedabdou14/o2router/internal/compactapi"
)

func TestSummaryFailsClosedWithoutProviderLookup(t *testing.T) {
	req := &schemas.BifrostRequest{RequestType: schemas.ChatCompletionRequest, ChatRequest: &schemas.BifrostChatRequest{Provider: "openai", Model: "small"}}
	ctx := schemas.NewBifrostContext(t.Context(), schemas.NoDeadline)
	ctx.SetValue(compactapi.SummaryCall{}, &summaryCall{model: "openai/small", cut: 1})
	var p Plugin
	_, blocked, _ := p.PreLLMHook(ctx, req)
	if blocked == nil || blocked.Error == nil || *blocked.Error.Error.Code != "compact_tools_not_supported" {
		t.Fatal("summary allowed without provider lookup")
	}
}

func TestSignedToolIDsAreNotPortable(t *testing.T) {
	body := `{"model":"openai/small","messages":[
		{"role":"user","content":"` + strings.Repeat("lookup ", 90) + `"},
		{"role":"assistant","tool_calls":[{"id":"call_1_ts_QUJD","type":"function","function":{"name":"lookup","arguments":"{}"}}]},
		{"role":"tool","tool_call_id":"call_1_ts_QUJD","content":"done"},
		{"role":"user","content":"continue"}]}`
	p, err := New(Config{
		InputBudgets:    map[string]int{"openai/small": 256},
		SummarizerModel: "openai/summary", SummarizerInputBytes: 4096, KeepRecentTurns: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx := schemas.NewBifrostContext(t.Context(), schemas.NoDeadline)
	req := &schemas.HTTPRequest{Method: http.MethodPost, Path: compactapi.Path, Body: []byte(body)}
	resp, err := p.HTTPTransportPreHook(ctx, req)
	if err != nil || resp == nil || resp.StatusCode != http.StatusBadRequest || !strings.Contains(string(resp.Body), "nonportable_history") {
		t.Errorf("compact refused=%v, signature in summary=%t, err=%v", resp, compactapi.IsSummaryCall(ctx) && strings.Contains(string(req.Body), "call_1_ts_QUJD"), err)
	}
	for _, wire := range []string{
		`{"messages":[{"role":"assistant","tool_calls":[{"id":"call_1_ts_QUJD","type":"function","function":{"name":"lookup","arguments":"{}"}}]}]}`,
		`{"messages":[{"role":"tool","tool_call_id":"call_1_ts_QUJD","content":"done"}]}`,
		`{"input":[{"type":"function_call","call_id":"call_1_ts_QUJD","name":"lookup","arguments":"{}"}]}`,
	} {
		if !hasNativeState([]byte(wire)) {
			t.Errorf("signed tool ID accepted for fallback: %s", wire)
		}
	}
	if hasNativeState([]byte(`{"input":[{"id":"msg_ts_QUJD","role":"user","content":"call_1_ts_QUJD"}]}`)) {
		t.Error("a message ID or literal text was treated as a signed tool ID")
	}
}

func TestPortableFallbackUsesCompactBudget(t *testing.T) {
	const target = "vllm/tiny"
	original := `{
		"model": "openai/large",
		"messages": [ { "role": "user", "content": "continue" } ],
		"tools": [ { "type": "function", "function": { "name": "lookup" } } ],
		"stream_options": { "include_usage": true },
		"fallbacks": [ "vllm/tiny", "openai/a-very-long-provider-model-name" ]
	}`
	input, problem := readCompactRequest(&schemas.HTTPRequest{Body: []byte(`{
		"model":"vllm/tiny","messages":[{"role":"user","content":"continue"}],
		"tools":[{"type":"function","function":{"name":"lookup"}}]
	}`)})
	if problem != nil {
		t.Fatal(string(problem.Body))
	}
	st := &fallbackState{body: []byte(original)}
	size := requestBytes(input, input.Messages)
	if blocked := st.check(target, size); blocked != nil {
		t.Fatalf("the compact route promised %d bytes but replay was refused: %v", size, blocked.Error)
	}
	if blocked := st.check(target, size-1); blocked == nil || *blocked.Error.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatal("one byte over the declared budget should be refused")
	}
}

func TestFallbackDiagnosticNeedsTerminalEvidence(t *testing.T) {
	st := &fallbackState{body: []byte(`{"model":"openai/large","messages":[{"role":"user","content":"history"}]}`)}
	st.check("vllm/tiny", 10)
	for _, tt := range []struct {
		body string
		want bool
	}{
		{`{"error":{"type":"policy_fallback_input_too_large"}}`, true},
		{`{"error":{"type":"policy_fallback_input_too_large"},"extra_fields":{"fallback_attempts":[{"status_code":429}]}}`, false},
		{`{"extra_fields":{"fallback_attempts":[{"type":"policy_fallback_input_too_large"}]}}`, true},
		{`{"extra_fields":{"fallback_attempts":[{"type":"policy_fallback_input_too_large"},{"status_code":429}]}}`, false},
		{`{"error":{"code":"rate_limit_exceeded"}}`, false},
		{`{"error":{"message":"unavailable"}}`, false},
	} {
		if got := st.isFinalRefusal([]byte(tt.body)); got != tt.want {
			t.Errorf("error %s: replace=%t, want %t", tt.body, got, tt.want)
		}
	}
}

func TestFallbackOverTransportLimitIsNotOpaque(t *testing.T) {
	st := &fallbackState{body: []byte(`{"messages":[{"role":"user","content":"` +
		strings.Repeat("x", maxRequestBytes) + `"}]}`)}
	blocked := st.check("vllm/tiny", maxRequestBytes)
	if blocked == nil || *blocked.Error.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("large readable input: %+v", blocked)
	}
}
