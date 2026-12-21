package usage_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/maximhq/bifrost/core/schemas"

	"github.com/ahmedabdou14/o2router/gateway"
	"github.com/ahmedabdou14/o2router/plugin"
	"github.com/ahmedabdou14/o2router/plugins/usage"
	"github.com/ahmedabdou14/o2router/testkit"
)

type stubTokenCounter struct {
	mu    sync.Mutex
	calls []usage.TokenCountRequest
	fn    func(ctx context.Context, req usage.TokenCountRequest) (int, error)
}

func (s *stubTokenCounter) CountTokens(ctx context.Context, req usage.TokenCountRequest) (int, error) {
	s.mu.Lock()
	s.calls = append(s.calls, req)
	fn := s.fn
	s.mu.Unlock()
	if fn != nil {
		return fn(ctx, req)
	}
	return len(strings.Fields(req.Text)), nil
}

func (s *stubTokenCounter) snapshot() []usage.TokenCountRequest {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]usage.TokenCountRequest(nil), s.calls...)
}

func chatDeltaChunk(content, reasoning string, toolArgs ...string) *schemas.BifrostResponse {
	delta := &schemas.ChatStreamResponseChoiceDelta{}
	if content != "" {
		delta.Content = new(content)
	}
	if reasoning != "" {
		delta.Reasoning = new(reasoning)
	}
	for i, arg := range toolArgs {
		delta.ToolCalls = append(delta.ToolCalls, schemas.ChatAssistantMessageToolCall{
			Index: uint16(i),
			Function: schemas.ChatAssistantMessageToolCallFunction{
				Arguments: arg,
			},
		})
	}
	return &schemas.BifrostResponse{
		ChatResponse: &schemas.BifrostChatResponse{
			Choices: []schemas.BifrostResponseChoice{
				{
					Index: 0,
					ChatStreamResponseChoice: &schemas.ChatStreamResponseChoice{
						Delta: delta,
					},
				},
			},
		},
	}
}

func TestCancelTokenizer_MockVLLMHTTPServerMidStreamCancelAndZeroTextPersistence(t *testing.T) {
	t.Parallel()

	const (
		secretPart1 = "TOPSECRET_STREAM_"
		secretPart2 = "PAYLOAD_9f2a1c"
		fullSecret  = secretPart1 + secretPart2
	)

	var tokCalls atomic.Int32
	var tokMu sync.Mutex
	var gotTokModel, gotTokPrompt, gotTokAuth string

	vllmSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/tokenize" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		var req struct {
			Model  string `json:"model"`
			Prompt string `json:"prompt"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		tokCalls.Add(1)
		tokMu.Lock()
		gotTokModel = req.Model
		gotTokPrompt = req.Prompt
		gotTokAuth = r.Header.Get("Authorization")
		tokMu.Unlock()

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"count":  42,
			"tokens": []int{101, 202, 303},
		})
	}))
	defer vllmSrv.Close()

	var failWebhook atomic.Bool
	failWebhook.Store(true)
	var whMu sync.Mutex
	var whBodies [][]byte

	whSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if failWebhook.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		raw, _ := io.ReadAll(r.Body)
		whMu.Lock()
		whBodies = append(whBodies, raw)
		whMu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer whSrv.Close()

	var logBuf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))

	spoolDir := t.TempDir()
	jsonlPath := filepath.Join(t.TempDir(), "usage.jsonl")
	spoolDBPath := filepath.Join(spoolDir, "billing-wh.spool.db")

	p, err := usage.New(t.Context(), usage.Config{
		Enabled:      true,
		SpoolDir:     spoolDir,
		FlushEvery:   25 * time.Millisecond,
		DrainTimeout: 2 * time.Second,
		CancelTokenizer: usage.CancelTokenizerConfig{
			Enabled:  true,
			Endpoint: vllmSrv.URL + "/tokenize",
			Timeout:  2 * time.Second,
			Headers: map[string]string{
				"Authorization": "Bearer tok-secret",
			},
		},
		Sinks: []usage.SinkConfig{
			{
				Name: "jsonl-file",
				Type: "jsonl",
				Path: jsonlPath,
			},
			{
				Name:      "billing-wh",
				Type:      "webhook",
				URL:       whSrv.URL,
				AllowHTTP: true,
			},
		},
	}, vllmSrv.Client(), logger)
	if err != nil {
		t.Fatalf("usage.New: %v", err)
	}

	bc := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
	hreq := &schemas.HTTPRequest{Headers: map[string]string{"x-bf-vk": "vk-tok-1"}}
	_, _ = p.HTTPTransportPreHook(bc, hreq)
	if _, sc, err := p.PreLLMHook(bc, newUsageStreamReq("llama-3.3-70b")); err != nil || sc != nil {
		t.Fatalf("PreLLMHook: sc=%+v err=%v", sc, err)
	}

	if _, _, err := p.PostLLMHook(bc, chatDeltaChunk(secretPart1, ""), nil); err != nil {
		t.Fatalf("chunk 1 PostLLMHook: %v", err)
	}
	if _, _, err := p.PostLLMHook(bc, chatDeltaChunk(secretPart2, ""), nil); err != nil {
		t.Fatalf("chunk 2 PostLLMHook: %v", err)
	}

	// Cancel mid-stream without a final usage chunk.
	cancelStream(t, p, bc)

	// Late transport and stream-end hooks must not re-tokenize or double-settle.
	_ = p.HTTPTransportPostHook(bc, hreq, nil)
	bc.SetValue(schemas.BifrostContextKeyStreamEndIndicator, true)
	_, _, _ = p.PostLLMHook(bc, chatDeltaChunk("LATE_IGNORED", ""), nil)

	// Wait for webhook failure to persist the settled event into the SQLite WAL spool.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if _, statErr := os.Stat(spoolDBPath); statErr == nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	for _, candidate := range []string{spoolDBPath, spoolDBPath + "-wal", spoolDBPath + "-shm"} {
		data, readErr := os.ReadFile(candidate)
		if readErr != nil {
			continue
		}
		if bytes.Contains(data, []byte(secretPart1)) || bytes.Contains(data, []byte(secretPart2)) {
			t.Fatalf("streamed completion text leaked into SQLite spool file %s", candidate)
		}
	}

	// Recover webhook receiver and drain cleanly.
	failWebhook.Store(false)
	if err := p.Cleanup(); err != nil {
		t.Fatalf("Cleanup: %v", err)
	}

	if tokCalls.Load() != 1 {
		t.Fatalf("expected /tokenize to be called once, got %d", tokCalls.Load())
	}
	tokMu.Lock()
	if gotTokModel != "llama-3.3-70b" || gotTokPrompt != fullSecret || gotTokAuth != "Bearer tok-secret" {
		t.Fatalf("unexpected /tokenize payload: model=%q prompt=%q auth=%q", gotTokModel, gotTokPrompt, gotTokAuth)
	}
	tokMu.Unlock()

	st := p.Status()
	if st["cancel_tokenizer_enabled"] != true || st["tokenize_calls"] != int64(1) || st["tokenize_errors"] != int64(0) {
		t.Fatalf("unexpected status counters: %+v", st)
	}

	jsonlRaw, err := os.ReadFile(jsonlPath)
	if err != nil {
		t.Fatalf("read jsonl: %v", err)
	}
	if bytes.Contains(jsonlRaw, []byte(secretPart1)) || bytes.Contains(jsonlRaw, []byte(secretPart2)) {
		t.Fatalf("streamed completion text leaked into JSONL output: %s", string(jsonlRaw))
	}
	lines := strings.Split(strings.TrimSpace(string(jsonlRaw)), "\n")
	if len(lines) != 1 {
		t.Fatalf("expected 1 JSONL event, got %d: %s", len(lines), string(jsonlRaw))
	}
	var ev usage.Event
	if err := json.Unmarshal([]byte(lines[0]), &ev); err != nil {
		t.Fatalf("unmarshal JSONL event: %v", err)
	}
	if ev.Outcome != usage.OutcomePartial || ev.OutputTokens != 42 || ev.TokenSource != usage.TokenSourceEngineTokenize {
		t.Fatalf("unexpected settled event: %+v", ev)
	}

	whMu.Lock()
	if len(whBodies) != 1 {
		t.Fatalf("expected 1 webhook delivery after spool replay, got %d", len(whBodies))
	}
	whPayload := whBodies[0]
	whMu.Unlock()
	if bytes.Contains(whPayload, []byte(secretPart1)) || bytes.Contains(whPayload, []byte(secretPart2)) {
		t.Fatalf("streamed completion text leaked into webhook payload: %s", string(whPayload))
	}

	if bytes.Contains(logBuf.Bytes(), []byte(secretPart1)) || bytes.Contains(logBuf.Bytes(), []byte(secretPart2)) {
		t.Fatalf("streamed completion text leaked into logs: %s", logBuf.String())
	}

	ce := usage.NewCloudEvent(ev)
	ceRaw, err := json.Marshal(ce)
	if err != nil {
		t.Fatalf("marshal CloudEvent: %v", err)
	}
	if !bytes.Contains(ceRaw, []byte(`"token_source":"engine_tokenize"`)) {
		t.Fatalf("expected CloudEvent data to include token_source, got %s", string(ceRaw))
	}
}

func TestCancelTokenizer_NormalCompletedStreamDoesNotInvokeTokenizer(t *testing.T) {
	t.Parallel()

	var jsonlBuf bytes.Buffer
	tc := &stubTokenCounter{
		fn: func(_ context.Context, _ usage.TokenCountRequest) (int, error) {
			return 999, nil
		},
	}

	p, err := usage.NewWithSinks(t.Context(), usage.Config{
		FlushEvery:   20 * time.Millisecond,
		DrainTimeout: 2 * time.Second,
	}, []usage.NamedSink{
		{Name: "jsonl", Sink: usage.NewJSONLSink(&jsonlBuf)},
	}, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatalf("NewWithSinks: %v", err)
	}
	p.SetTokenCounter(tc)

	h := testkit.Start(t, nil, gateway.WithPlugin(p, schemas.PluginPlacementPostBuiltin, math.MaxInt))
	resp := h.Do("POST", "/v1/chat/completions", map[string]string{
		"Content-Type": "application/json",
		"x-bf-vk":      "sk-bf-vk-normal-stream",
	}, []byte(`{"model":"openai/gpt-4o-mini","stream":true,"messages":[{"role":"user","content":"hi"}]}`))
	if resp.StatusCode() != http.StatusOK {
		t.Fatalf("expected 200 streaming response, got %d: %s", resp.StatusCode(), string(resp.Body()))
	}
	if err := h.Gateway.Close(); err != nil {
		t.Fatalf("Gateway.Close: %v", err)
	}

	if got := len(tc.snapshot()); got != 0 {
		t.Fatalf("expected TokenCounter not to be called on normal stream, got %d calls", got)
	}
	st := p.Status()
	if st["cancel_tokenizer_enabled"] != true || st["tokenize_calls"] != int64(0) || st["tokenize_errors"] != int64(0) {
		t.Fatalf("unexpected status after normal stream: %+v", st)
	}

	var ev usage.Event
	if err := json.Unmarshal(bytes.TrimSpace(jsonlBuf.Bytes()), &ev); err != nil {
		t.Fatalf("unmarshal JSONL event: %v", err)
	}
	if ev.Outcome != usage.OutcomeSuccess || ev.OutputTokens != 4 || ev.TokenSource != "" {
		t.Fatalf("unexpected normal stream event: %+v", ev)
	}
	if bytes.Contains(jsonlBuf.Bytes(), []byte(`"token_source"`)) {
		t.Fatalf("expected token_source to be omitted on normal completion: %s", jsonlBuf.String())
	}
}

func TestCancelTokenizer_FailureAndTimeoutDegradeGracefully(t *testing.T) {
	t.Parallel()

	t.Run("http_500_settles_partial_zero_and_increments_errors", func(t *testing.T) {
		t.Parallel()
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(`{"error":"tokenizer crash"}`))
		}))
		defer srv.Close()

		var logBuf bytes.Buffer
		logger := slog.New(slog.NewJSONHandler(&logBuf, nil))
		sink := &captureSink{}
		p, err := usage.NewWithSinks(t.Context(), usage.Config{
			FlushEvery:   10 * time.Millisecond,
			DrainTimeout: time.Second,
			CancelTokenizer: usage.CancelTokenizerConfig{
				Enabled:  true,
				Endpoint: srv.URL + "/tokenize",
				Timeout:  time.Second,
			},
		}, []usage.NamedSink{{Name: "capture", Sink: sink}}, logger)
		if err != nil {
			t.Fatalf("NewWithSinks: %v", err)
		}

		bc := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
		_, _ = p.HTTPTransportPreHook(bc, &schemas.HTTPRequest{Headers: map[string]string{"x-bf-vk": "vk-err-500"}})
		_, _, _ = p.PreLLMHook(bc, newUsageStreamReq("gpt-4o-mini"))
		_, _, _ = p.PostLLMHook(bc, chatDeltaChunk("SENSITIVE_ERR_TEXT", ""), nil)
		cancelStream(t, p, bc)

		if err := p.Cleanup(); err != nil {
			t.Fatalf("Cleanup: %v", err)
		}
		events := sink.snapshot()
		if len(events) != 1 {
			t.Fatalf("expected 1 settled event on tokenizer 500, got %d", len(events))
		}
		if events[0].Outcome != usage.OutcomePartial || events[0].OutputTokens != 0 || events[0].TokenSource != "" {
			t.Fatalf("unexpected degraded event: %+v", events[0])
		}
		st := p.Status()
		if st["tokenize_calls"] != int64(1) || st["tokenize_errors"] != int64(1) {
			t.Fatalf("expected tokenize_calls=1 tokenize_errors=1, got %+v", st)
		}
		if bytes.Contains(logBuf.Bytes(), []byte("SENSITIVE_ERR_TEXT")) {
			t.Fatalf("streamed text leaked into warning log: %s", logBuf.String())
		}
	})

	t.Run("timeout_settles_partial_zero_and_increments_errors", func(t *testing.T) {
		t.Parallel()
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			select {
			case <-r.Context().Done():
			case <-time.After(2 * time.Second):
				w.WriteHeader(http.StatusOK)
			}
		}))
		defer srv.Close()

		sink := &captureSink{}
		p, err := usage.NewWithSinks(t.Context(), usage.Config{
			FlushEvery:   10 * time.Millisecond,
			DrainTimeout: time.Second,
			CancelTokenizer: usage.CancelTokenizerConfig{
				Enabled:  true,
				Endpoint: srv.URL + "/tokenize",
				Timeout:  50 * time.Millisecond,
			},
		}, []usage.NamedSink{{Name: "capture", Sink: sink}}, slog.New(slog.DiscardHandler))
		if err != nil {
			t.Fatalf("NewWithSinks: %v", err)
		}

		bc := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
		_, _ = p.HTTPTransportPreHook(bc, &schemas.HTTPRequest{Headers: map[string]string{"x-bf-vk": "vk-timeout"}})
		_, _, _ = p.PreLLMHook(bc, newUsageStreamReq("gpt-4o-mini"))
		_, _, _ = p.PostLLMHook(bc, chatDeltaChunk("timeout chunk", ""), nil)
		cancelStream(t, p, bc)

		if err := p.Cleanup(); err != nil {
			t.Fatalf("Cleanup: %v", err)
		}
		events := sink.snapshot()
		if len(events) != 1 || events[0].Outcome != usage.OutcomePartial || events[0].OutputTokens != 0 || events[0].TokenSource != "" {
			t.Fatalf("unexpected timeout event: %+v", events)
		}
		st := p.Status()
		if st["tokenize_calls"] != int64(1) || st["tokenize_errors"] != int64(1) {
			t.Fatalf("expected tokenize_calls=1 tokenize_errors=1, got %+v", st)
		}
	})
}

func TestCancelTokenizer_MaxTextBytesCapAndUTF8Safety(t *testing.T) {
	t.Parallel()

	tc := &stubTokenCounter{
		fn: func(_ context.Context, req usage.TokenCountRequest) (int, error) {
			return len(req.Text), nil
		},
	}
	sink := &captureSink{}
	const capBytes = 20

	p, err := usage.NewWithSinks(t.Context(), usage.Config{
		FlushEvery:   10 * time.Millisecond,
		DrainTimeout: time.Second,
		CancelTokenizer: usage.CancelTokenizerConfig{
			MaxTextBytes: capBytes,
		},
	}, []usage.NamedSink{{Name: "capture", Sink: sink}}, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatalf("NewWithSinks: %v", err)
	}
	p.SetTokenCounter(tc)

	bc := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
	_, _ = p.HTTPTransportPreHook(bc, &schemas.HTTPRequest{Headers: map[string]string{"x-bf-vk": "vk-cap"}})
	_, _, _ = p.PreLLMHook(bc, newUsageStreamReq("gpt-4o-mini"))

	// Emit many chunks including multi-byte UTF-8 runes exceeding capBytes.
	for range 200 {
		_, _, _ = p.PostLLMHook(bc, chatDeltaChunk("abc€def", ""), nil)
	}
	cancelStream(t, p, bc)

	if err := p.Cleanup(); err != nil {
		t.Fatalf("Cleanup: %v", err)
	}

	calls := tc.snapshot()
	if len(calls) != 1 {
		t.Fatalf("expected 1 tokenize call, got %d", len(calls))
	}
	got := calls[0].Text
	if len(got) > capBytes {
		t.Fatalf("expected tokenized text capped at <= %d bytes, got %d (%q)", capBytes, len(got), got)
	}
	if !utf8.ValidString(got) {
		t.Fatalf("expected capped text to stay valid UTF-8, got %q", got)
	}
	// Each chunk is "abc€def" (9 bytes): 2 full chunks = 18 bytes, next "abc€" would split at 20 -> "ab" fits -> 20 bytes.
	wantPrefix := "abc€defabc€defab"
	if got != wantPrefix {
		t.Fatalf("expected exact capped prefix %q, got %q", wantPrefix, got)
	}
	events := sink.snapshot()
	if len(events) != 1 || events[0].OutputTokens != 200*len("abc€def") || events[0].TokenSource != usage.TokenSourceEstimate {
		t.Fatalf("capped sample was not extrapolated as an estimate: %+v", events)
	}
}

func TestCancelTokenizerSingleChoiceAndRunningUsage(t *testing.T) {
	p, _ := newCapturePlugin(t)
	p.SetTokenCounter(&stubTokenCounter{})
	for _, tt := range []struct {
		provider         schemas.ModelProvider
		stream           bool
		n                int
		want400, running bool
	}{
		{schemas.VLLM, true, 1, false, true},
		{schemas.SGL, true, 1, false, true},
		{schemas.OpenAI, true, 1, false, false},
		{schemas.VLLM, false, 2, false, false},
		{schemas.VLLM, true, 2, true, false},
	} {
		ctx := requestCtx(t.Context())
		req := newUsageStreamReq("test")
		if !tt.stream {
			req.RequestType = schemas.ChatCompletionRequest
		}
		req.ChatRequest.Provider = tt.provider
		opts := map[string]any{"include_obfuscation": true}
		req.ChatRequest.Params = &schemas.ChatParameters{N: &tt.n, ExtraParams: map[string]any{"stream_options": opts}}
		got, sc, err := p.PreLLMHook(ctx, req)
		if err != nil {
			t.Fatal(err)
		}
		if tt.want400 {
			if sc == nil || sc.Error == nil || *sc.Error.StatusCode != 400 || *sc.Error.AllowFallbacks {
				t.Fatalf("multi-choice stream admitted: %+v", sc)
			}
			continue
		}
		if sc != nil {
			t.Fatal(sc)
		}
		seen := got.ChatRequest.Params.ExtraParams["stream_options"].(map[string]any)
		if (seen["continuous_usage_stats"] == true) != tt.running || seen["include_obfuscation"] != true || opts["continuous_usage_stats"] != nil {
			t.Fatalf("unexpected stream options for %+v: %v", tt, seen)
		}
		ctx.SetValue(schemas.BifrostContextKeyStreamEndIndicator, true)
		_, _, _ = p.PostLLMHook(ctx, chatResp(2, 1), nil)
	}
}

func TestCountUsesServedAliasAndKeepsCacheEvidence(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var b struct {
			Model    string
			Messages json.RawMessage
		}
		if err := json.NewDecoder(r.Body).Decode(&b); err != nil || b.Model != "wire-model" {
			t.Errorf("counted model %q: %v", b.Model, err)
		}
		if len(b.Messages) > 0 {
			_, _ = io.WriteString(w, `{"count":31}`)
		} else {
			_, _ = io.WriteString(w, `{"count":4}`)
		}
	}))
	defer srv.Close()
	p, sink := newCapturePlugin(t)
	counter, err := usage.NewHTTPTokenCounter(usage.CancelTokenizerConfig{Endpoint: srv.URL}, srv.Client())
	if err != nil {
		t.Fatal(err)
	}
	p.SetTokenCounter(counter)
	ctx := requestCtx(t.Context())
	req := newUsageStreamReq("stable-alias")
	req.ChatRequest.Input = []schemas.ChatMessage{{Role: schemas.ChatMessageRoleUser, Content: &schemas.ChatMessageContent{ContentStr: new("fruit")}}}
	_, _, _ = p.PreLLMHook(ctx, req)
	ctx.SetValue(schemas.BifrostContextKeyResolvedAlias, &schemas.ResolvedAlias{Key: "stable-alias", Config: &schemas.AliasConfig{ModelName: new("catalog-model"), ModelID: "wire-model"}})
	_, _, _ = p.PostLLMHook(ctx, chatDeltaChunk("banana", ""), nil)
	cancelled := billedErr(schemas.RequestCancelled, 28, 2)
	cancelled.ExtraFields.BilledUsage.Estimation = &schemas.TokenUsageEstimation{Prompt: true, Completion: true}
	cancelled.ExtraFields.BilledUsage.PromptTokensDetails = &schemas.ChatPromptTokensDetails{CachedReadTokens: 11}
	cancelled.ExtraFields.RoutingInfo = schemas.RoutingInfo{Provider: schemas.OpenAI, Model: "stable-alias", Key: "key-name", ResolvedKeyAlias: &schemas.ResolvedKeyAlias{ModelID: "wire-model"}}
	_, _, _ = p.PostLLMHook(ctx, nil, cancelled)
	ev := onlyEvent(t, p, sink)
	if ev.Model != "catalog-model" || ev.ServedModel != "wire-model" || ev.ServedKey != "key-name" || ev.ExecutionID == "" || ev.InputTokens != 20 || ev.CachedInputTokens != 11 || ev.CachedInputUnknown || ev.OutputTokens != 4 || ev.TokenSource != usage.TokenSourceEngineTokenize {
		t.Fatalf("alias and cache evidence: %+v", ev)
	}
}

func TestCancelTokenizer_DeltaExtractionProviderRoutingAndConfig(t *testing.T) {
	t.Parallel()

	t.Run("chat_reasoning_tool_args_and_post_llm_cancel_error", func(t *testing.T) {
		t.Parallel()
		tc := &stubTokenCounter{
			fn: func(_ context.Context, _ usage.TokenCountRequest) (int, error) {
				return 17, nil
			},
		}
		sink := &captureSink{}
		p, err := usage.NewWithSinks(t.Context(), usage.Config{
			FlushEvery:   10 * time.Millisecond,
			DrainTimeout: time.Second,
		}, []usage.NamedSink{{Name: "capture", Sink: sink}}, slog.New(slog.DiscardHandler))
		if err != nil {
			t.Fatalf("NewWithSinks: %v", err)
		}
		p.SetTokenCounter(tc)

		bc := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
		_, _ = p.HTTPTransportPreHook(bc, &schemas.HTTPRequest{Headers: map[string]string{"x-bf-vk": "vk-chat"}})
		_, _, _ = p.PreLLMHook(bc, newUsageStreamReq("qwen-3"))
		_, _, _ = p.PostLLMHook(bc, chatDeltaChunk("hi ", "think ", `{"a":1}`), nil)

		// Cancel delivered via PostLLMHook RequestCancelled error before abandon runs.
		cancelErr := &schemas.BifrostError{
			Error: &schemas.ErrorField{
				Type:    new(schemas.RequestCancelled),
				Message: "client disconnected",
			},
		}
		_, _, _ = p.PostLLMHook(bc, nil, cancelErr)
		cancelStream(t, p, bc)

		if err := p.Cleanup(); err != nil {
			t.Fatalf("Cleanup: %v", err)
		}
		calls := tc.snapshot()
		if len(calls) != 1 || calls[0].Text != `hi think {"a":1}` {
			t.Fatalf("unexpected chat delta accumulation: %+v", calls)
		}
		events := sink.snapshot()
		if len(events) != 1 || events[0].Outcome != usage.OutcomePartial || events[0].OutputTokens != 17 || events[0].TokenSource != usage.TokenSourceEngineTokenize {
			t.Fatalf("unexpected settled event: %+v", events)
		}
	})

	t.Run("responses_stream_deltas_only_not_done_duplicates", func(t *testing.T) {
		t.Parallel()
		tc := &stubTokenCounter{
			fn: func(_ context.Context, _ usage.TokenCountRequest) (int, error) {
				return 11, nil
			},
		}
		sink := &captureSink{}
		p, err := usage.NewWithSinks(t.Context(), usage.Config{
			FlushEvery:   10 * time.Millisecond,
			DrainTimeout: time.Second,
		}, []usage.NamedSink{{Name: "capture", Sink: sink}}, slog.New(slog.DiscardHandler))
		if err != nil {
			t.Fatalf("NewWithSinks: %v", err)
		}
		p.SetTokenCounter(tc)

		bc := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
		_, _ = p.HTTPTransportPreHook(bc, &schemas.HTTPRequest{Headers: map[string]string{"x-bf-vk": "vk-resp"}})
		_, _, _ = p.PreLLMHook(bc, &schemas.BifrostRequest{
			RequestType: schemas.ResponsesStreamRequest,
			ResponsesRequest: &schemas.BifrostResponsesRequest{
				Provider: schemas.OpenAI,
				Model:    "gpt-5",
			},
		})

		chunks := []*schemas.BifrostResponse{
			{ResponsesStreamResponse: &schemas.BifrostResponsesStreamResponse{
				Type:  schemas.ResponsesStreamResponseTypeOutputTextDelta,
				Delta: new("part1 "),
			}},
			{ResponsesStreamResponse: &schemas.BifrostResponsesStreamResponse{
				Type: schemas.ResponsesStreamResponseTypeOutputTextDone,
				Text: new("part1 "),
			}},
			{ResponsesStreamResponse: &schemas.BifrostResponsesStreamResponse{
				Type:  schemas.ResponsesStreamResponseTypeFunctionCallArgumentsDelta,
				Delta: new(`{"k":"v"}`),
			}},
		}
		for _, ch := range chunks {
			_, _, _ = p.PostLLMHook(bc, ch, nil)
		}
		cancelStream(t, p, bc)

		if err := p.Cleanup(); err != nil {
			t.Fatalf("Cleanup: %v", err)
		}
		calls := tc.snapshot()
		if len(calls) != 1 || calls[0].Text != `part1 {"k":"v"}` {
			t.Fatalf("unexpected responses delta accumulation: %+v", calls)
		}
		events := sink.snapshot()
		if len(events) != 1 || events[0].OutputTokens != 11 || events[0].TokenSource != usage.TokenSourceEngineTokenize {
			t.Fatalf("unexpected responses settled event: %+v", events)
		}
	})

	t.Run("provider_override_endpoints_and_tokens_array_parsing", func(t *testing.T) {
		t.Parallel()
		sglangSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"tokens":[11,22,33,44,55]}`))
		}))
		defer sglangSrv.Close()

		defaultSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"count":9}`))
		}))
		defer defaultSrv.Close()

		tc, err := usage.NewHTTPTokenCounter(usage.CancelTokenizerConfig{
			Enabled:  true,
			Endpoint: defaultSrv.URL + "/tokenize",
			Endpoints: map[string]string{
				"sglang": sglangSrv.URL + "/tokenize",
			},
		}, sglangSrv.Client())
		if err != nil {
			t.Fatalf("NewHTTPTokenCounter: %v", err)
		}

		n1, err := tc.CountTokens(t.Context(), usage.TokenCountRequest{
			Provider: "sglang",
			Model:    "qwen",
			Text:     "hello sglang",
		})
		if err != nil || n1 != 5 {
			t.Fatalf("sglang CountTokens: got (%d, %v), want (5, nil)", n1, err)
		}
		n2, err := tc.CountTokens(t.Context(), usage.TokenCountRequest{
			Provider: "openai",
			Model:    "gpt-4o-mini",
			Text:     "hello default",
		})
		if err != nil || n2 != 9 {
			t.Fatalf("default CountTokens: got (%d, %v), want (9, nil)", n2, err)
		}
	})

	t.Run("allow_http_policy_and_yaml_decode", func(t *testing.T) {
		t.Parallel()

		if _, err := usage.NewHTTPTokenCounter(usage.CancelTokenizerConfig{
			Enabled:  true,
			Endpoint: "http://vllm.internal:8000/tokenize",
		}, nil); err == nil {
			t.Fatal("expected non-loopback http without allow_http to fail")
		}

		if _, err := usage.NewHTTPTokenCounter(usage.CancelTokenizerConfig{
			Enabled:   true,
			Endpoint:  "http://vllm.internal:8000/tokenize",
			AllowHTTP: true,
		}, nil); err != nil {
			t.Fatalf("expected allow_http: true to succeed, got %v", err)
		}

		if _, err := usage.NewHTTPTokenCounter(usage.CancelTokenizerConfig{
			Enabled:  true,
			Endpoint: "http://127.0.0.1:8000/tokenize",
		}, nil); err != nil {
			t.Fatalf("expected loopback http without allow_http to succeed, got %v", err)
		}

		rawYAML := []byte(`
plugins:
  usage:
    enabled: true
    cancel_tokenizer:
      enabled: true
      endpoint: "http://127.0.0.1:8000/tokenize"
      endpoints:
        vllm: "http://vllm:8000/tokenize"
      timeout: "1500ms"
      max_text_bytes: 32768
      allow_http: true
      headers:
        X-Tokenize-Key: "test-key"
    sinks:
      - name: stdout
        type: jsonl
`)
		fc, err := gateway.ParseConfigBytes(rawYAML)
		if err != nil {
			t.Fatalf("ParseConfigBytes: %v", err)
		}
		var ucfg usage.Config
		if err := (plugin.Deps{}).DecodeSection(fc.Plugins["usage"], &ucfg); err != nil {
			t.Fatalf("DecodeSection(usage): %v", err)
		}
		if !ucfg.CancelTokenizer.Enabled ||
			ucfg.CancelTokenizer.Endpoint != "http://127.0.0.1:8000/tokenize" ||
			ucfg.CancelTokenizer.Endpoints["vllm"] != "http://vllm:8000/tokenize" ||
			ucfg.CancelTokenizer.Timeout != 1500*time.Millisecond ||
			ucfg.CancelTokenizer.MaxTextBytes != 32768 ||
			!ucfg.CancelTokenizer.AllowHTTP ||
			ucfg.CancelTokenizer.Headers["X-Tokenize-Key"] != "test-key" {
			t.Fatalf("unexpected decoded cancel_tokenizer config: %+v", ucfg.CancelTokenizer)
		}
	})

	t.Run("custom_error_on_token_counter_never_panics_or_double_settles", func(t *testing.T) {
		t.Parallel()
		tc := &stubTokenCounter{
			fn: func(_ context.Context, _ usage.TokenCountRequest) (int, error) {
				return 0, errors.New("backend unavailable")
			},
		}
		sink := &captureSink{}
		p, err := usage.NewWithSinks(t.Context(), usage.Config{
			FlushEvery:   10 * time.Millisecond,
			DrainTimeout: time.Second,
		}, []usage.NamedSink{{Name: "capture", Sink: sink}}, slog.New(slog.DiscardHandler))
		if err != nil {
			t.Fatalf("NewWithSinks: %v", err)
		}
		p.SetTokenCounter(tc)

		bc := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
		_, _ = p.HTTPTransportPreHook(bc, &schemas.HTTPRequest{Headers: map[string]string{"x-bf-vk": "vk-cust-err"}})
		_, _, _ = p.PreLLMHook(bc, newUsageStreamReq("gpt-4o-mini"))
		_, _, _ = p.PostLLMHook(bc, chatDeltaChunk("hello", ""), nil)
		cancelStream(t, p, bc)

		if err := p.Cleanup(); err != nil {
			t.Fatalf("Cleanup: %v", err)
		}
		events := sink.snapshot()
		if len(events) != 1 || events[0].Outcome != usage.OutcomePartial || events[0].OutputTokens != 0 {
			t.Fatalf("unexpected events: %+v", events)
		}
		st := p.Status()
		if st["tokenize_calls"] != int64(1) || st["tokenize_errors"] != int64(1) {
			t.Fatalf("unexpected counters: %+v", st)
		}
	})
}
