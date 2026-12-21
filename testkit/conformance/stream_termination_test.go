package conformance_test

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ahmedabdou14/o2router/plugins/usage"
	"github.com/ahmedabdou14/o2router/testkit"
)

const streamChat = `{"model":"openai/gpt-4o","stream":true,"messages":[{"role":"user","content":"hello"}]}`

func TestStreamIdleTimeoutAfterOutput(t *testing.T) {
	s := startFullStack(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if handleModelsList(w, r) {
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, `data: {"id":"c","model":"gpt-4o","choices":[{"index":0,"delta":{"content":"visible"}}],"usage":{"prompt_tokens":12,"completion_tokens":3,"total_tokens":15}}`+"\n\n")
		w.(http.Flusher).Flush()
		select {
		case <-r.Context().Done():
		case <-time.After(5 * time.Second):
			t.Error("idle stream was not terminated")
		}
	}), stackConfig{configure: func(h *testkit.Harness) {
		path := filepath.Join(h.AppDir, "config.json")
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		var cfg map[string]any
		if err := json.Unmarshal(raw, &cfg); err != nil {
			t.Fatal(err)
		}
		cfg["providers"].(map[string]any)["openai"].(map[string]any)["network_config"].(map[string]any)["stream_idle_timeout_in_seconds"] = 1
		if err := os.WriteFile(path, mustMarshalJSON(t, cfg), 0o600); err != nil {
			t.Fatal(err)
		}
	}})
	resp := s.Do("POST", "/v1/chat/completions", map[string]string{"Content-Type": "application/json", "x-bf-vk": "sk-bf-vk-idle"}, []byte(streamChat))
	if resp.StatusCode() != 200 || !strings.Contains(string(resp.Body()), "visible") || !strings.Contains(string(resp.Body()), `"error"`) {
		t.Fatalf("idle timeout status %d: %s", resp.StatusCode(), resp.Body())
	}
	ev := waitUsageEvents(t, s, 1)[0]
	if ev.Outcome != usage.OutcomePartial || ev.InputTokens != 12 || ev.OutputTokens != 3 {
		t.Fatalf("idle timeout after output: %+v", ev)
	}
	assertZeroInFlight(t, s.Limits)
}

func TestResponsesDisconnectExactlyOnce(t *testing.T) {
	for _, before := range []bool{true, false} {
		name := "after output"
		if before {
			name = "before upstream headers"
		}
		t.Run(name, func(t *testing.T) {
			started, ended := make(chan struct{}), make(chan struct{})
			release := make(chan struct{})
			s := startFullStack(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if handleModelsList(w, r) {
					return
				}
				_ = mustReadBody(t, r)
				close(started)
				defer close(ended)
				if !before {
					w.Header().Set("Content-Type", "text/event-stream")
					_, _ = io.WriteString(w, `data: {"type":"response.output_text.delta","item_id":"i","output_index":0,"content_index":0,"delta":"visible"}`+"\n\n"+
						`data: {"type":"response.in_progress","response":{"id":"r","status":"in_progress","output":[{"type":"message","role":"assistant","content":[{"type":"output_text","text":"visible"}]}],"usage":{"input_tokens":11,"output_tokens":2,"total_tokens":13}}}`+"\n\n")
					w.(http.Flusher).Flush()
				}
				select {
				case <-r.Context().Done():
				case <-release:
				case <-time.After(6 * time.Second):
					t.Error("upstream did not see disconnect")
				}
			}), stackConfig{})
			url := startTCPGateway(t, s.Gateway)
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			req, err := http.NewRequestWithContext(ctx, http.MethodPost, url+"/v1/responses", strings.NewReader(`{"model":"openai/gpt-4o","stream":true,"input":"hello"}`))
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("x-bf-vk", "sk-bf-vk-responses")
			if before {
				go func() {
					select {
					case <-started:
						cancel()
					case <-ctx.Done():
					}
				}()
			}
			resp, err := http.DefaultClient.Do(req)
			if before {
				if err == nil {
					_ = resp.Body.Close()
					t.Fatalf("cancel unexpectedly got status %d", resp.StatusCode)
				}
			} else {
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = resp.Body.Close() }()
				if resp.StatusCode != http.StatusOK {
					t.Fatalf("status %d", resp.StatusCode)
				}
				reader := bufio.NewReader(resp.Body)
				for {
					line, err := reader.ReadString('\n')
					if err != nil {
						t.Fatal(err)
					}
					if strings.Contains(line, "response.completed") {
						t.Fatal("cancel fixture completed")
					}
					if strings.Contains(line, `"total_tokens":13`) {
						break
					}
				}
				cancel()
				_ = resp.Body.Close()
			}
			ev := waitUsageEvents(t, s, 1)[0]
			close(release)
			select {
			case <-ended:
			case <-time.After(4 * time.Second):
				t.Fatal("upstream remained open")
			}
			outcome, in, out := usage.OutcomePartial, 11, 2
			if before {
				outcome, in, out = usage.OutcomeCancelled, 0, 0
			}
			if ev.Outcome != outcome || ev.InputTokens != in || ev.OutputTokens != out {
				t.Fatalf("disconnect: %+v", ev)
			}
			assertZeroInFlight(t, s.Limits)
		})
	}
}
