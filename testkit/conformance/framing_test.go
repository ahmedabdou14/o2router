package conformance_test

import (
	"compress/gzip"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/openai/openai-go/v3"

	"github.com/ahmedabdou14/o2router/plugins/usage"
)

func TestConformance_ChatStreamFraming(t *testing.T) {
	const first = `data: {"id":"c","object":"chat.completion.chunk","created":1,"model":"gpt-4o-mini","choices":[{"index":0,"delta":{"role":"assistant","content":"café"}}]}`
	const final = `data: {"id":"c","object":"chat.completion.chunk","created":1,"model":"gpt-4o-mini","choices":[{"index":0,"delta":{},"finish_reason":"stop"}],"usage":{"prompt_tokens":7,"completion_tokens":2,"total_tokens":9}}`
	for _, mode := range []string{"split", "gzip", "finished_eof", "error"} {
		t.Run(mode, func(t *testing.T) {
			h := startFullStack(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if handleModelsList(w, r) {
					return
				}
				w.Header().Set("Content-Type", "text/event-stream")
				var out io.Writer = w
				flush := func() { _ = http.NewResponseController(w).Flush() }
				if mode == "gzip" {
					w.Header().Set("Content-Encoding", "gzip")
					gz := gzip.NewWriter(w)
					defer gz.Close()
					out = gz
					flush = func() { _ = gz.Flush(); _ = http.NewResponseController(w).Flush() }
				}
				// Split the JSON line inside a code point before flushing the rest.
				cut := strings.Index(first, "é") + 1
				for _, piece := range []string{": keepalive\r\n\r\n", first[:cut], first[cut:] + "\r\n\r\n"} {
					_, _ = io.WriteString(out, piece)
					flush()
				}
				if mode == "error" {
					_, _ = io.WriteString(out, "data: {\"error\":{\"message\":\"synthetic failure\",\"type\":\"server_error\"}}\r\n\r\n")
					return
				}
				_, _ = io.WriteString(out, final+"\r\n\r\n")
				if mode != "finished_eof" {
					_, _ = io.WriteString(out, "data: [DONE]\r\n\r\n")
				}
			}), stackConfig{})
			c := newSDKClients(t, h, "sk-bf-vk-framing")
			params := openai.ChatCompletionNewParams{Model: "openai/gpt-4o-mini", Messages: []openai.ChatCompletionMessageParamUnion{openai.UserMessage("hello")}}
			if mode == "error" {
				s := c.OpenAI.Chat.Completions.NewStreaming(t.Context(), params)
				defer s.Close()
				var text strings.Builder
				for s.Next() {
					for _, ch := range s.Current().Choices {
						text.WriteString(ch.Delta.Content)
					}
				}
				if s.Err() == nil || text.String() != "café" {
					t.Fatalf("expected partial text followed by a stream error (got text=%q error=%v)", text.String(), s.Err())
				}
				// ADR-0003: a provider error after committed output bills nothing.
				if e := waitUsageEvents(t, h, 1)[0]; e.Outcome != usage.OutcomeFailed || e.HasTokens() {
					t.Fatalf("stream error after output settled as %+v, want failed with no tokens", e)
				}
			} else {
				answer, _ := c.streamChat(t, params)
				if len(answer.Choices) != 1 || answer.Choices[0].Message.Content != "café" || answer.Choices[0].FinishReason != "stop" {
					t.Fatal("gateway lost content or finish reason")
				}
				if e := waitUsageEvents(t, h, 1)[0]; e.Outcome != usage.OutcomeSuccess || e.InputTokens != 7 || e.OutputTokens != 2 {
					t.Fatalf("wrong stream settlement: outcome=%v tokens=%d/%d", e.Outcome, e.InputTokens, e.OutputTokens)
				}
			}
			assertZeroInFlight(t, h.Limits)
		})
	}
}
