package conformance_test

import (
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/maximhq/bifrost/core/mcp"
	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/framework/grant"

	"github.com/ahmedabdou14/o2router/plugins/limits"
)

func TestCountOnlyAndNativeToolMetering(t *testing.T) {
	var counts, tools atomic.Int32
	s := startFullStack(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if handleModelsList(w, r) {
			return
		}
		if !strings.HasSuffix(r.URL.Path, "/responses/input_tokens") {
			t.Error("unexpected provider path:", r.URL.Path)
		}
		counts.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"object":"response.input_tokens","input_tokens":37}`)
	}), stackConfig{limitsCfg: limits.Config{TokenCountsPerMinute: new(1), Rules: []limits.ScopeRule{{Scope: "global", RequestsPerMinute: 1, MaxInFlight: 1}}}})
	for _, status := range []int{200, 429} {
		r := s.Do("POST", "/anthropic/v1/messages/count_tokens", map[string]string{"Content-Type": "application/json", "x-bf-vk": "sk-bf-vk-aux"}, []byte(`{"model":"openai/gpt-4o","messages":[{"role":"user","content":"fruit"}]}`))
		if r.StatusCode() != status {
			t.Fatalf("expected %d, got %d: %s", status, r.StatusCode(), r.Body())
		}
	}
	if ev := waitUsageEvents(t, s, 1)[0]; ev.CountedTokens != 37 || ev.HasTokens() || ev.CostMicroUSD != 0 || counts.Load() != 1 {
		t.Fatalf("count-only event: %+v", ev)
	}

	client := s.Gateway.Server().Client
	manager := mcp.NewMCPManager(t.Context(), schemas.MCPConfig{}, nil, nil, nil, nil)
	client.SetMCPManager(manager)
	t.Cleanup(func() { _ = manager.Cleanup() })
	tool := schemas.ChatTool{Type: schemas.ChatToolTypeFunction, Function: &schemas.ChatToolFunction{Name: "echo", Parameters: &schemas.ToolFunctionParameters{Type: "object"}}}
	if err := client.RegisterMCPTool("echo", "echo", func(any) (string, error) { tools.Add(1); return "done", nil }, tool); err != nil {
		t.Fatal(err)
	}
	for _, status := range []int{200, 429} {
		ctx := schemas.NewBifrostContext(t.Context(), schemas.NoDeadline)
		// A direct Go caller settles who it is, as a transport does for HTTP.
		ctx.SetGrant(grant.New())
		req := &schemas.ChatAssistantMessageToolCall{ID: new("call-echo"), Function: schemas.ChatAssistantMessageToolCallFunction{Name: new("bifrostInternal-echo"), Arguments: "{}"}}
		_, err := client.ExecuteChatMCPTool(ctx, req)
		if (status == 200 && err != nil) || (status == 429 && (err == nil || err.StatusCode == nil || *err.StatusCode != status)) {
			t.Fatalf("tool status %d: %+v", status, err)
		}
	}
	if ev := waitUsageEvents(t, s, 2)[1]; ev.MCPToolCall != "bifrostInternal-echo" || ev.HasTokens() || tools.Load() != 1 {
		t.Fatalf("tool event: %+v (calls %d)", ev, tools.Load())
	}
	assertZeroInFlight(t, s.Limits)
}
