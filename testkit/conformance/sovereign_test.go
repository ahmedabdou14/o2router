package conformance_test

import (
	"bytes"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/valyala/fasthttp"

	"github.com/ahmedabdou14/o2router/edge"
	"github.com/ahmedabdou14/o2router/gateway"
	"github.com/ahmedabdou14/o2router/plugins/usage"
	"github.com/ahmedabdou14/o2router/testkit"
)

func TestSovereign_CanaryZeroRetentionSweep(t *testing.T) {
	const (
		canaryEmail = "canary-secret-9981@sovereign.example"
		canarySSN   = "123-45-6789"
	)

	var mu sync.Mutex
	var upstreamPayloads []string

	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if handleModelsList(w, r) {
			return
		}
		raw := mustReadBody(t, r)
		mu.Lock()
		upstreamPayloads = append(upstreamPayloads, string(raw))
		mu.Unlock()

		var req struct {
			Model    string `json:"model"`
			Stream   bool   `json:"stream"`
			Messages []struct {
				Content string `json:"content"`
			} `json:"messages"`
		}
		_ = json.Unmarshal(raw, &req)
		prompt := ""
		if len(req.Messages) > 0 {
			prompt = req.Messages[0].Content
		}

		// Error path: abruptly drop the TCP connection so Bifrost produces a Go net/EOF error
		// that plugins/scrub must scrub and log via slog without leaking canary or dial info.
		if strings.Contains(prompt, "TRIGGER_ERROR_PATH") {
			if hj, ok := w.(http.Hijacker); ok {
				if conn, _, err := hj.Hijack(); err == nil {
					if tc, ok := conn.(*net.TCPConn); ok {
						_ = tc.SetLinger(0)
					}
					_ = conn.Close()
					return
				}
			}
			w.WriteHeader(http.StatusBadGateway)
			return
		}

		if req.Stream {
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			fl, _ := w.(http.Flusher)
			chunks := []string{
				`data: {"id":"c-canary-s","object":"chat.completion.chunk","created":1700000000,"model":"gpt-4o-mini","choices":[{"index":0,"delta":{"role":"assistant","content":"Streamed <EMA"},"finish_reason":null}]}` + "\n\n",
				`data: {"id":"c-canary-s","object":"chat.completion.chunk","created":1700000000,"model":"gpt-4o-mini","choices":[{"index":0,"delta":{"content":"IL_ADDRESS_1> and <SS"},"finish_reason":null}]}` + "\n\n",
				`data: {"id":"c-canary-s","object":"chat.completion.chunk","created":1700000000,"model":"gpt-4o-mini","choices":[{"index":0,"delta":{"content":"N_1>"},"finish_reason":"stop"}],"usage":{"prompt_tokens":14,"completion_tokens":7,"total_tokens":21}}` + "\n\n",
				"data: [DONE]\n\n",
			}
			for _, ch := range chunks {
				_, _ = io.WriteString(w, ch)
				if fl != nil {
					fl.Flush()
				}
			}
			return
		}

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id":      "c-canary-ns",
			"object":  "chat.completion",
			"created": 1700000000,
			"model":   "gpt-4o-mini",
			"choices": []map[string]any{{
				"index": 0,
				"message": map[string]any{
					"role":    "assistant",
					"content": "Restored <EMAIL_ADDRESS_1> with SSN <SSN_1>.",
				},
				"finish_reason": "stop",
			}},
			"usage": map[string]any{"prompt_tokens": 12, "completion_tokens": 6, "total_tokens": 18},
		})
	})

	dir := t.TempDir()
	jsonlPath := filepath.Join(dir, "usage.jsonl")
	spoolPath := filepath.Join(dir, "usage.spool.db")

	jsonlSink, err := usage.NewJSONLFileSink(jsonlPath)
	if err != nil {
		t.Fatalf("NewJSONLFileSink: %v", err)
	}

	logBuf := &syncLogBuffer{}
	captureLogger := slog.New(slog.NewJSONHandler(logBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))

	s := startFullStack(t, upstream, stackConfig{
		logger: captureLogger,
		usageCfg: usage.Config{
			FlushEvery:   15 * time.Millisecond,
			DrainTimeout: 2 * time.Second,
		},
		extraSinks: []usage.NamedSink{
			{Name: "jsonl-file", Sink: jsonlSink},
			// Failing sink forces real rows into the SQLite spool DB on disk so we inspect real DB bytes.
			{Name: "spooled-outage", Sink: &failingSink{err: errSimulatedSinkOutage}, SpoolPath: spoolPath},
		},
		extraOpts: []gateway.Option{
			gateway.WithLogLevel("debug"),
		},
	})

	headers := map[string]string{
		"Content-Type": "application/json",
		"x-bf-vk":      "sk-bf-vk-sovereign-canary",
	}

	// 1. Normal non-streaming path.
	respNS := s.Do(http.MethodPost, "/v1/chat/completions", headers, mustMarshalJSON(t, map[string]any{
		"model":    "openai/gpt-4o-mini",
		"messages": []map[string]any{{"role": "user", "content": "Normal: " + canaryEmail + " / " + canarySSN}},
	}))
	if respNS.StatusCode() != http.StatusOK {
		t.Fatalf("canary normal status=%d body=%s", respNS.StatusCode(), string(respNS.Body()))
	}
	if !strings.Contains(string(respNS.Body()), "Restored "+canaryEmail+" with SSN "+canarySSN+".") {
		t.Fatalf("normal response did not restore canary values: %s", string(respNS.Body()))
	}

	// 2. Streaming path.
	respStream := s.Do(http.MethodPost, "/v1/chat/completions", headers, mustMarshalJSON(t, map[string]any{
		"model":    "openai/gpt-4o-mini",
		"stream":   true,
		"messages": []map[string]any{{"role": "user", "content": "Stream: " + canaryEmail + " / " + canarySSN}},
	}))
	if respStream.StatusCode() != http.StatusOK {
		t.Fatalf("canary stream status=%d body=%s", respStream.StatusCode(), string(respStream.Body()))
	}
	var streamed strings.Builder
	for _, ev := range parseSSEEvents(respStream.Body()) {
		if ev.Data == "[DONE]" {
			continue
		}
		var chunk struct {
			Choices []struct {
				Delta struct {
					Content string `json:"content"`
				} `json:"delta"`
			} `json:"choices"`
		}
		if err := json.Unmarshal([]byte(ev.Data), &chunk); err == nil {
			for _, c := range chunk.Choices {
				streamed.WriteString(c.Delta.Content)
			}
		}
	}
	if got := streamed.String(); got != "Streamed "+canaryEmail+" and "+canarySSN {
		t.Fatalf("stream response did not restore canary values: got %q", got)
	}

	// 3. Error path (abrupt upstream disconnect carrying canary PII in prompt).
	respErr := s.Do(http.MethodPost, "/v1/chat/completions", headers, mustMarshalJSON(t, map[string]any{
		"model":    "openai/gpt-4o-mini",
		"messages": []map[string]any{{"role": "user", "content": "TRIGGER_ERROR_PATH " + canaryEmail + " " + canarySSN}},
	}))
	if respErr.StatusCode() < http.StatusInternalServerError {
		t.Fatalf("expected 5xx on error path, got %d: %s", respErr.StatusCode(), string(respErr.Body()))
	}
	errBody := string(respErr.Body())
	assertNoSubstrings(t, "scrubbed error response", errBody,
		canaryEmail, canarySSN, "127.0.0.1", "dial tcp", "connection reset", "connection refused", "EOF",
	)
	if !strings.Contains(errBody, "The gateway could not complete this request.") {
		t.Fatalf("expected scrubbed failure message on error path, got %s", errBody)
	}
	if scrubbed, _ := s.Scrub.Status()["scrubbed_errors_total"].(int64); scrubbed < 1 {
		t.Fatalf("expected scrub.Status().scrubbed_errors_total >= 1, got %+v", s.Scrub.Status())
	}

	// Wait for all 3 usage events to settle, then close Gateway so JSONL flushes and SQLite spool commits cleanly.
	waitUsageEvents(t, s, 3)
	if err := s.Gateway.Close(); err != nil {
		t.Fatalf("Gateway.Close: %v", err)
	}

	// Assert upstream mock NEVER saw raw canary email or SSN on any path (including any fasthttp retry attempts).
	mu.Lock()
	capturedUpstream := append([]string(nil), upstreamPayloads...)
	mu.Unlock()
	if len(capturedUpstream) < 3 {
		t.Fatalf("expected at least 3 upstream payloads, got %d", len(capturedUpstream))
	}
	for _, payload := range capturedUpstream {
		assertNoSubstrings(t, "upstream mock payload", payload, canaryEmail, canarySSN)
	}

	// Assert captured slog logs (debug level) are non-empty and NEVER contain raw canary values.
	logs := logBuf.String()
	if len(logs) == 0 {
		t.Fatal("expected non-empty captured slog output")
	}
	assertNoSubstrings(t, "captured slog logs", logs, canaryEmail, canarySSN)

	// Assert usage JSONL file exists, contains 3 valid JSONL events, and NEVER contains raw canary values.
	jsonlBytes, err := os.ReadFile(jsonlPath)
	if err != nil {
		t.Fatalf("read usage JSONL file: %v", err)
	}
	jsonlLines := bytes.Split(bytes.TrimSpace(jsonlBytes), []byte("\n"))
	if len(jsonlLines) != 3 {
		t.Fatalf("expected 3 usage JSONL lines, got %d (%s)", len(jsonlLines), string(jsonlBytes))
	}
	assertNoSubstrings(t, "usage JSONL file", string(jsonlBytes), canaryEmail, canarySSN)

	// Assert SQLite spool DB exists on disk with real spooled data and NEVER contains raw canary values.
	spoolBytes, err := os.ReadFile(spoolPath)
	if err != nil {
		t.Fatalf("read SQLite spool DB (%s): %v", spoolPath, err)
	}
	if len(spoolBytes) == 0 {
		t.Fatal("expected non-empty SQLite spool DB bytes")
	}
	assertNoSubstrings(t, "SQLite spool DB", string(spoolBytes), canaryEmail, canarySSN)
	for _, suffix := range []string{"-wal", "-shm"} {
		sidecar, readErr := os.ReadFile(spoolPath + suffix)
		if readErr == nil && len(sidecar) > 0 {
			assertNoSubstrings(t, "SQLite spool"+suffix, string(sidecar), canaryEmail, canarySSN)
		}
	}
}

// TestSovereign_UIShellIsNeverServed checks that the gateway serves no dashboard
// routes on either listener, even with edge in passthrough mode.
func TestSovereign_UIShellIsNeverServed(t *testing.T) {
	h := testkit.Start(t, nil,
		gateway.WithEdge(edge.Config{Mode: edge.ModePassthrough, HardenHeaders: true}),
		gateway.WithAdminAPI(gateway.AdminAPIConfig{Enabled: true}),
	)
	for _, p := range []string{"/", "/index.html", "/workspace/dashboard", "/robots.txt"} {
		for name, do := range map[string]func(string, string, map[string]string, []byte) *fasthttp.Response{
			"public": h.Do,
			"admin":  h.DoAdmin,
		} {
			resp := do(http.MethodGet, p, nil, nil)
			if resp.StatusCode() != http.StatusNotFound || strings.Contains(string(resp.Body()), "<html") {
				t.Errorf("%s GET %s: got %d, want 404 without the UI shell", name, p, resp.StatusCode())
			}
		}
	}
}
