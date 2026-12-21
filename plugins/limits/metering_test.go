package limits

import (
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/maximhq/bifrost/core/schemas"
)

func TestEstimateToolHistoryAndPairs(t *testing.T) {
	rerank := &schemas.BifrostRerankRequest{Query: "12345678", Documents: []schemas.RerankDocument{{Text: "abcd"}, {Text: "efgh"}}}
	if got := estimateInputTokens(&schemas.BifrostRequest{RerankRequest: rerank}); got != 6 {
		t.Fatalf("rerank estimate %d, want 6", got)
	}
	var chat schemas.BifrostChatRequest
	if err := json.Unmarshal([]byte(`{"input":[{"role":"assistant","tool_calls":[{"id":"a","type":"function","function":{"name":"peel","arguments":"1234"}}]}],"params":{"tools":[{"type":"function","function":{"name":"peel"}}],"response_format":{"type":"json_object"}}}`), &chat); err != nil {
		t.Fatal(err)
	}
	chat.Params.ExtraParams = map[string]any{"functions": []string{"abcd"}}
	tools, err := json.Marshal(chat.Params.Tools)
	if err != nil {
		t.Fatal(err)
	}
	size := 8 + len(tools) + len(`{"type":"json_object"}`) + len(`["abcd"]`)
	if got := estimateInputTokens(&schemas.BifrostRequest{ChatRequest: &chat}); got != (size+3)/4 {
		t.Fatalf("chat estimate %d, want %d", got, (size+3)/4)
	}
	var r schemas.BifrostResponsesRequest
	if err := json.Unmarshal([]byte(`{"params":{"instructions":"1234"},"input":[{"type":"function_call_output","call_id":"c","output":"abcdefgh"},{"role":"user","content":[{"type":"input_text","text":"abcd"}]}]}`), &r); err != nil {
		t.Fatal(err)
	}
	if got := estimateInputTokens(&schemas.BifrostRequest{ResponsesRequest: &r}); got != 4 {
		t.Fatalf("Responses: %d", got)
	}
}

func TestToolAndCountOnlyAdmissions(t *testing.T) {
	p, err := New(Config{TokenCountsPerMinute: new(1), Rules: []ScopeRule{{Scope: "global", MaxInFlight: 1, RequestsPerMinute: 3, TokensPerMinute: 1}}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = p.Cleanup() })
	fresh := func() *schemas.BifrostContext {
		bc := schemas.NewBifrostContext(t.Context(), schemas.NoDeadline)
		_, _ = p.HTTPTransportPreHook(bc, &schemas.HTTPRequest{Headers: map[string]string{"x-bf-vk": "unit-key"}})
		return bc
	}
	tool := &schemas.BifrostMCPRequest{RequestType: schemas.MCPRequestTypeExecuteTool}
	bc := fresh()
	if _, sc, _ := p.PreMCPHook(bc, tool); sc != nil {
		t.Fatalf("first tool denied: %+v", sc)
	}
	if _, sc, _ := p.PreMCPHook(fresh(), tool); sc == nil || *sc.Error.StatusCode != http.StatusTooManyRequests {
		t.Fatal("concurrent tool was not limited")
	}
	countReq := &schemas.BifrostRequest{RequestType: schemas.CountTokensRequest}
	countCtx := fresh()
	if _, sc, _ := p.PreLLMHook(countCtx, countReq); sc != nil {
		t.Fatalf("count used tool slot: %+v", sc)
	}
	_, _, _ = p.PostLLMHook(countCtx, &schemas.BifrostResponse{CountTokensResponse: &schemas.BifrostCountTokensResponse{InputTokens: 250}}, nil)
	if _, sc, _ := p.PreLLMHook(fresh(), countReq); sc == nil || *sc.Error.StatusCode != http.StatusTooManyRequests {
		t.Fatal("second token count was not limited")
	}
	_, _, _ = p.PostMCPHook(bc, nil, nil)
	_, _, _ = p.PostMCPHook(bc, nil, nil)
	if got := p.Status()["in_flight"]; got != int64(0) {
		t.Fatalf("tool held slot after post: %v", got)
	}
	bc = fresh()
	if _, sc, _ := p.PreMCPHook(bc, tool); sc != nil {
		t.Fatalf("count consumed tool token allowance: %+v", sc)
	}
	_, _, _ = p.PostMCPHook(bc, nil, nil)
}

func TestRetryMillisecondsPreserveSubsecondPrecision(t *testing.T) {
	p, err := New(Config{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = p.Cleanup() }()
	ctx := schemas.NewBifrostContext(t.Context(), schemas.NoDeadline)
	_, _ = p.HTTPTransportPreHook(ctx, nil)
	p.rejectAdmission(ctx, p.getOrCreateRecord(ctx), &Refusal{Kind: KindRequests, RetryAfter: 123*time.Millisecond + time.Microsecond})
	meta := &schemas.HTTPResponseMetadata{}
	_ = p.HTTPTransportResponseHeadersHook(ctx, nil, meta)
	if meta.Header("retry-after-ms") != "124" || meta.Header("Retry-After") != "1" {
		t.Fatal(meta.Headers)
	}
}
