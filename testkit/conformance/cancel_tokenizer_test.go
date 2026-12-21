package conformance_test

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/ahmedabdou14/o2router/plugins/usage"
	"github.com/ahmedabdou14/o2router/testkit"
)

func TestCancelledStreamCountsPromptToolsAndOutput(t *testing.T) {
	for _, tt := range []struct{ path, fields string }{
		{"/v1/chat/completions", `"messages":[{"role":"user","content":"fruit"}],"tools":[{"type":"function","function":{"name":"peel","parameters":{"type":"object"}}}]`},
		{"/v1/responses", `"input":"fruit","tools":[{"type":"function","name":"peel","parameters":{"type":"object"}}]`},
		{"/anthropic/v1/messages", `"max_tokens":40,"messages":[{"role":"user","content":"fruit"}],"tools":[{"name":"peel","input_schema":{"type":"object"}}]`},
	} {
		t.Run(tt.path, func(t *testing.T) {
			tokenizer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var b struct {
					Model           string
					Messages, Tools json.RawMessage
					Prompt          *string
					Special         *bool `json:"add_special_tokens"`
				}
				if err := json.NewDecoder(r.Body).Decode(&b); err != nil || b.Model != "gpt-4o-mini" {
					t.Errorf("unexpected tokenizer model/body: %s, %v", b.Model, err)
				}
				if b.Prompt == nil {
					if !strings.Contains(string(b.Messages), "fruit") || !strings.Contains(string(b.Tools), `"peel"`) {
						t.Errorf("missing prompt or tool: %+v", b)
					}
					_, _ = io.WriteString(w, `{"count":31}`)
				} else {
					if !strings.Contains(*b.Prompt, "banana") || b.Special == nil || *b.Special {
						t.Errorf("incorrect output tokenization: %+v", b)
					}
					_, _ = io.WriteString(w, `{"count":4}`)
				}
			}))
			defer tokenizer.Close()
			stop := make(chan struct{})
			defer close(stop)
			s := startFullStack(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if handleModelsList(w, r) {
					return
				}
				w.Header().Set("Content-Type", "text/event-stream")
				chunk := `data: {"id":"c","model":"gpt-4o-mini","choices":[{"index":0,"delta":{"content":"banana"}}]}`
				if !strings.HasSuffix(r.URL.Path, "/chat/completions") {
					chunk = `event: response.output_text.delta
data: {"type":"response.output_text.delta","item_id":"i","output_index":0,"content_index":0,"delta":"banana"}`
				}
				for {
					if _, err := io.WriteString(w, chunk+"\n\n"); err != nil {
						return
					}
					w.(http.Flusher).Flush()
					select {
					case <-time.After(15 * time.Millisecond):
					case <-r.Context().Done():
						return
					case <-stop:
						return
					}
				}
			}), stackConfig{usageCfg: usage.Config{CancelTokenizer: usage.CancelTokenizerConfig{Enabled: true, Endpoint: tokenizer.URL + "/tokenize"}}})
			url := startTCPGateway(t, s.Gateway)
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			req, err := http.NewRequestWithContext(ctx, http.MethodPost, url+tt.path,
				strings.NewReader(`{"model":"openai/gpt-4o-mini","stream":true,`+tt.fields+`}`))
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Content-Type", "application/json")
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = resp.Body.Close() }()
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("status %d", resp.StatusCode)
			}
			sc := bufio.NewScanner(resp.Body)
			for sc.Scan() {
				if strings.Contains(sc.Text(), "banana") {
					cancel()
					break
				}
			}
			_ = resp.Body.Close()
			ev := waitUsageEvents(t, s, 1)[0]
			if ev.Outcome != usage.OutcomePartial || ev.InputTokens != 31 || ev.OutputTokens != 4 ||
				ev.TokenSource != usage.TokenSourceEngineTokenize || !ev.CachedInputUnknown || !usage.NewCloudEvent(ev).Data.CachedInputUnknown {
				t.Fatalf("cancelled stream: %+v", ev)
			}
		})
	}
}

func TestVLLMStreamRequestsRunningUsageOnWire(t *testing.T) {
	s := startFullStack(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if handleModelsList(w, r) {
			return
		}
		var b struct {
			Options map[string]bool `json:"stream_options"`
		}
		if err := json.NewDecoder(r.Body).Decode(&b); err != nil || !b.Options["include_usage"] || !b.Options["continuous_usage_stats"] {
			t.Errorf("stream options: %v, %v", b, err)
		}
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, `data: {"id":"c","model":"small","choices":[{"index":0,"delta":{"content":"fruit"}}],"usage":{"prompt_tokens":12,"completion_tokens":3,"total_tokens":15}}`+"\n\ndata: [DONE]\n\n")
	}), stackConfig{configure: func(h *testkit.Harness) { addMockVLLM(t, h) }, usageCfg: usage.Config{CancelTokenizer: usage.CancelTokenizerConfig{Enabled: true, Endpoint: "http://127.0.0.1:1/tokenize"}}})
	resp := s.Do("POST", "/v1/chat/completions", map[string]string{"Content-Type": "application/json"}, []byte(`{"model":"vllm/small","stream":true,"messages":[{"role":"user","content":"fruit"}]}`))
	if resp.StatusCode() != 200 || !strings.Contains(string(resp.Body()), "fruit") {
		t.Fatalf("vLLM status %d: %s", resp.StatusCode(), resp.Body())
	}
	if s.Usage.Status()["tokenize_calls"] != int64(0) {
		t.Fatal("tokenized a completed stream")
	}
}
