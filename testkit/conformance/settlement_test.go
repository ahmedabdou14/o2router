package conformance_test

import (
	"io"
	"log/slog"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/ahmedabdou14/o2router/plugins/limits"
	"github.com/ahmedabdou14/o2router/plugins/usage"
)

func TestSettlement_ResponsesDoneWithoutTerminalEvent(t *testing.T) {
	tests := []struct {
		name        string
		frames      string
		wantOutcome string
	}{
		{name: "zero chunks", wantOutcome: usage.OutcomeFailed},
		{name: "startup frame only", wantOutcome: usage.OutcomeFailed, frames: `event: response.created
data: {"type":"response.created","response":{"id":"resp_stub","object":"response","status":"in_progress","model":"gpt-4o-mini","output":[]}}

`},
		{name: "output without terminal frame", wantOutcome: usage.OutcomeFailed, frames: `event: response.output_text.delta
data: {"type":"response.output_text.delta","item_id":"msg_1","output_index":0,"content_index":0,"delta":"unfinished output"}

`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			logs := &syncLogBuffer{}
			s := startFullStack(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if handleModelsList(w, r) {
					return
				}
				if r.URL.Path == "/v1/chat/completions" {
					w.Header().Set("Content-Type", "application/json")
					_, _ = io.WriteString(w, `{"id":"chatcmpl-followup","object":"chat.completion","model":"gpt-4o-mini","choices":[{"index":0,"message":{"role":"assistant","content":"slot released"},"finish_reason":"stop"}],"usage":{"prompt_tokens":3,"completion_tokens":2,"total_tokens":5}}`)
					return
				}
				w.Header().Set("Content-Type", "text/event-stream")
				_, _ = io.WriteString(w, tt.frames+"data: [DONE]\n\n")
			}), stackConfig{
				limitsCfg: limits.Config{Rules: []limits.ScopeRule{{Scope: "vk", MaxInFlight: 1}}},
				logger:    slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelWarn})),
			})
			baseURL := startTCPGateway(t, s.Gateway)
			body := `{"model":"openai/gpt-4o-mini","input":"test prompt","stream":true}`
			req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, baseURL+"/v1/responses", strings.NewReader(body))
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("x-bf-vk", "sk-bf-vk-incomplete")
			client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{DisableKeepAlives: true}}
			resp, err := client.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			raw, readErr := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if readErr != nil || resp.StatusCode != http.StatusOK || strings.Contains(string(raw), "response.completed") {
				t.Fatalf("unexpected stream: status=%d err=%v body=%s", resp.StatusCode, readErr, raw)
			}
			if strings.Contains(tt.frames, "unfinished output") && !strings.Contains(string(raw), "unfinished output") {
				t.Fatalf("client did not receive the output delta: %s", raw)
			}
			if status := s.Limits.Status(); status["admitted_total"] != int64(1) || status["in_flight"] != int64(0) {
				t.Errorf("stream returned without releasing the admitted slot: %+v", status)
			}
			if ev := waitUsageEvents(t, s, 1)[0]; ev.Outcome != tt.wantOutcome || ev.HasTokens() || ev.CostMicroUSD != 0 {
				t.Errorf("expected one %s event with no reported usage, got %+v", tt.wantOutcome, ev)
			}

			// The same caller must be able to acquire the store's only lease again.
			followup := s.Do(http.MethodPost, "/v1/chat/completions", map[string]string{
				"Content-Type": "application/json", "x-bf-vk": "sk-bf-vk-incomplete",
			}, []byte(`{"model":"openai/gpt-4o-mini","messages":[{"role":"user","content":"test follow-up"}]}`))
			if followup.StatusCode() != http.StatusOK || !strings.Contains(string(followup.Body()), "slot released") {
				t.Fatalf("follow-up request: status=%d body=%s", followup.StatusCode(), followup.Body())
			}
			events := waitUsageEvents(t, s, 2)
			if ev := events[1]; ev.Outcome != usage.OutcomeSuccess || ev.InputTokens != 3 || ev.OutputTokens != 2 || ev.ID == events[0].ID {
				t.Errorf("expected one distinct successful event for the follow-up, got %+v", ev)
			}
			for _, warning := range []string{"usage: stream ended without a terminal LLM hook", "limits: stream ended without a terminal LLM hook"} {
				if n := strings.Count(logs.String(), warning); n != 1 {
					t.Errorf("warning %q occurred %d times, want 1", warning, n)
				}
			}
		})
	}
}
