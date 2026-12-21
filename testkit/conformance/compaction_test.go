package conformance_test

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/openai/openai-go/v3"
	"github.com/openai/openai-go/v3/option"
	"github.com/tidwall/gjson"

	"github.com/ahmedabdou14/o2router/gateway"
	"github.com/ahmedabdou14/o2router/internal/compactapi"
	"github.com/ahmedabdou14/o2router/plugins/apikeys"
	"github.com/ahmedabdou14/o2router/plugins/compaction"
	"github.com/ahmedabdou14/o2router/plugins/limits"
	"github.com/ahmedabdou14/o2router/plugins/routing"
	"github.com/ahmedabdou14/o2router/testkit"
)

func TestPortableCompactionFallbackReplay(t *testing.T) {
	const destination = "vllm/small"
	const budget = 12000
	cfg := compaction.Config{
		InputBudgets: map[string]int{destination: budget}, SummarizerModel: "openai/gpt-4o-mini",
		SummarizerInputBytes: 64000, KeepRecentTurns: 1, MaxSummaryTokens: 64, Prompt: "Preserve the project identifier.",
	}
	var summaries, fallbacks, laterFailures atomic.Int64
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var request struct {
			Model string `json:"model"`
		}
		_ = json.Unmarshal(raw, &request)
		switch request.Model {
		case "gpt-4o":
			http.Error(w, "primary unavailable", http.StatusServiceUnavailable)
		case "fallback-model":
			laterFailures.Add(1)
			http.Error(w, "later provider unavailable", http.StatusTooManyRequests)
		case "gpt-4o-mini":
			summaries.Add(1)
			if bytes.Contains(raw, []byte("owner@example.com")) || !bytes.Contains(raw, []byte("Preserve the project identifier.")) ||
				bytes.Contains(raw, []byte("newest turn")) || bytes.Contains(raw, []byte("authoritative instructions")) ||
				!bytes.Contains(raw, []byte(`"store":false`)) {
				t.Error("summary did not use the masked old turns and configured prompt")
			}
			replyMockChat(w, request.Model, "The project identifier is Birch.")
		case "small":
			fallbacks.Add(1)
			if len(raw) > budget || !bytes.Contains(raw, []byte("The project identifier is Birch.")) ||
				!bytes.Contains(raw, []byte("authoritative instructions")) || !bytes.Contains(raw, []byte("newest turn")) ||
				!bytes.Contains(raw, []byte("call_live")) || bytes.Contains(raw, []byte("raw historical passage")) {
				t.Error("fallback received a bad replacement history")
			}
			replyMockChat(w, request.Model, "Continuing Birch.")
		default:
			http.Error(w, "unrecognized mock model", http.StatusBadRequest)
		}
	})
	factory := compaction.Factory()
	start := func() *stackHarness {
		t.Helper()
		p, err := compaction.New(cfg)
		if err != nil {
			t.Fatal(err)
		}
		return startFullStack(t, upstream, stackConfig{
			limitsCfg: limits.Config{Rules: []limits.ScopeRule{{Scope: "global", MaxInFlight: 1}}},
			extraOpts: []gateway.Option{gateway.WithPlugin(p, factory.Placement, factory.Order)},
			configure: func(h *testkit.Harness) {
				addMockVLLM(t, h)
			},
		})
	}
	h := start()
	base := startTCPGateway(t, h.Gateway)
	client := &http.Client{Timeout: 5 * time.Second}
	contract, err := publicContract()
	if err != nil {
		t.Fatal(err)
	}
	post := func(path string, value any) (int, []byte) {
		t.Helper()
		status, body := postCompactionJSON(t, client, base+path, value)
		if path == compactapi.Path {
			request, err := http.NewRequestWithContext(t.Context(), http.MethodPost, path, nil)
			if err != nil {
				t.Fatal(err)
			}
			checkContract(t, contract, request, &http.Response{
				StatusCode: status,
				Header:     http.Header{"Content-Type": []string{"application/json"}},
			}, body)
		}
		return status, body
	}
	history := []json.RawMessage{
		json.RawMessage(`{"role":"system","content":"authoritative instructions"}`),
		marshalTestJSON(t, map[string]string{"role": "user", "content": "Project Birch. owner@example.com " + strings.Repeat("raw historical passage ", 900)}),
		json.RawMessage(`{"role":"assistant","content":"old answer"}`),
		json.RawMessage(`{"role":"user","content":"newest turn"}`),
		json.RawMessage(`{"role":"assistant","tool_calls":[{"id":"call_live","type":"function","function":{"name":"lookup","arguments":"{}"}}]}`),
		json.RawMessage(`{"role":"tool","tool_call_id":"call_live","content":"still relevant"}`),
	}
	chat := map[string]any{"model": "openai/gpt-4o", "fallbacks": []string{destination}, "messages": history}
	status, body := post("/v1/chat/completions", chat)
	if status != http.StatusRequestEntityTooLarge || !bytes.Contains(body, []byte(`"input_budget_bytes":12000`)) || fallbacks.Load() != 0 {
		t.Fatalf("oversized fallback: status=%d body=%s attempts=%d", status, body, fallbacks.Load())
	}
	chat["fallbacks"] = []string{destination, "openai/fallback-model"}
	status, body = post("/v1/chat/completions", chat)
	if status < 400 || status == http.StatusRequestEntityTooLarge || laterFailures.Load() != 1 {
		t.Fatalf("a skipped candidate masked a later provider failure: status=%d body=%s attempts=%d", status, body, laterFailures.Load())
	}
	chat["fallbacks"] = []string{destination}
	opaque := map[string]any{"model": destination, "messages": []any{map[string]any{"type": "compaction", "encrypted_content": "mock-native-state"}}}
	status, body = post(compactapi.Path, opaque)
	if status != http.StatusBadRequest || !bytes.Contains(body, []byte("nonportable_history")) || summaries.Load() != 0 {
		t.Fatalf("opaque input: status=%d body=%s summaries=%d", status, body, summaries.Load())
	}
	status, body = post(compactapi.Path, map[string]any{"model": destination, "messages": history})
	var result struct {
		Messages   []json.RawMessage `json:"messages"`
		Compacted  bool              `json:"compacted"`
		InputBytes int               `json:"input_bytes"`
	}
	if status != http.StatusOK || json.Unmarshal(body, &result) != nil || !result.Compacted ||
		result.InputBytes > budget || summaries.Load() != 1 || len(result.Messages) != 5 {
		t.Fatalf("compact: status=%d body=%s summaries=%d", status, body, summaries.Load())
	}
	for i, item := range []json.RawMessage{history[0], history[3], history[4], history[5]} {
		j := i
		if j > 0 {
			j++
		}
		if !bytes.Equal(item, result.Messages[j]) {
			t.Fatalf("preserved item %d changed", i)
		}
	}
	chat["messages"] = result.Messages
	replica := startTCPGateway(t, start().Gateway)
	sdk := openai.NewClient(option.WithBaseURL(replica+"/v1/"), option.WithHTTPClient(client), option.WithMaxRetries(0), option.WithAPIKey("mock"))
	for range 100 {
		var completion openai.ChatCompletion
		if err := sdk.Post(t.Context(), "chat/completions", chat, &completion); err != nil {
			t.Fatalf("resume: %v", err)
		}
		if len(completion.Choices) != 1 || completion.Choices[0].Message.Content != "Continuing Birch." {
			t.Fatalf("unexpected continuation: %+v", completion)
		}
		chat["messages"] = append(chat["messages"].([]json.RawMessage),
			json.RawMessage(`{"role":"assistant","content":"Continuing Birch."}`),
			json.RawMessage(`{"role":"user","content":"Next."}`))
	}
	if summaries.Load() != 1 || fallbacks.Load() != 100 {
		t.Fatalf("got %d summary and %d fallback requests", summaries.Load(), fallbacks.Load())
	}
	status, body = post(compactapi.Path, map[string]any{"model": destination, "messages": result.Messages})
	if status != http.StatusOK || !bytes.Contains(body, []byte(`"compacted":false`)) || summaries.Load() != 1 {
		t.Fatalf("already fitting history: status=%d body=%s summaries=%d", status, body, summaries.Load())
	}
	if err := h.Usage.Cleanup(); err != nil {
		t.Fatal(err)
	}
	billed := 0
	for _, ev := range h.Sink.snapshot() {
		if ev.Provider == "openai" && ev.Model == "gpt-4o-mini" {
			billed++
			if ev.InputTokens != 18 || ev.OutputTokens != 6 {
				t.Fatalf("summary usage = %+v", ev)
			}
		}
	}
	if billed != 1 {
		t.Fatalf("summary usage emitted %d times", billed)
	}
}

func TestPortableCompactionPromotedPrimary(t *testing.T) {
	const small = "openai/gpt-4o-mini"
	p, err := compaction.New(compaction.Config{InputBudgets: map[string]int{small: 64}})
	if err != nil {
		t.Fatal(err)
	}
	route, err := routing.New(routing.Config{Presets: map[string]routing.Preset{
		"small": {Models: []string{small}},
	}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	var smallCalls, laterCalls atomic.Int64
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		switch gjson.GetBytes(raw, "model").Str {
		case "gpt-4o-mini":
			smallCalls.Add(1)
			replyMockChat(w, "gpt-4o-mini", "ok")
		case "fallback-model":
			laterCalls.Add(1)
			http.Error(w, "unavailable", http.StatusTooManyRequests)
		default:
			_, _ = io.WriteString(w, `{"object":"list","data":[]}`)
		}
	})
	cf, rf := compaction.Factory(), routing.Factory()
	h := testkit.Start(t, upstream, gateway.WithPlugin(p, cf.Placement, cf.Order), gateway.WithPlugin(route, rf.Placement, rf.Order))
	chat := func(request map[string]any) (int, []byte) {
		t.Helper()
		request["messages"] = []map[string]string{{"role": "user", "content": "This message alone exceeds the destination budget."}}
		resp := h.Do(http.MethodPost, "/v1/chat/completions", map[string]string{"Content-Type": "application/json"}, marshalTestJSON(t, request))
		return resp.StatusCode(), resp.Body()
	}
	for _, request := range []map[string]any{{"models": []string{small}}, {"model": "@preset/small"}} {
		status, body := chat(request)
		if calls := smallCalls.Swap(0); status != http.StatusRequestEntityTooLarge || gjson.GetBytes(body, "error.input_budget_bytes").Int() != 64 || calls != 0 {
			t.Errorf("promoted primary: status=%d body=%s calls=%d", status, body, calls)
		}
	}
	status, body := chat(map[string]any{"models": []string{small, "openai/fallback-model"}})
	if calls := smallCalls.Swap(0); status != http.StatusRequestEntityTooLarge || calls != 0 || laterCalls.Load() != 1 ||
		gjson.GetBytes(body, "extra_fields.fallback_attempts.0.status_code").Int() != http.StatusTooManyRequests {
		t.Errorf("later failure: status=%d body=%s calls=%d/%d", status, body, calls, laterCalls.Load())
	}
	status, body = chat(map[string]any{"model": small})
	if status != http.StatusOK || smallCalls.Load() != 1 {
		t.Errorf("explicit primary: status=%d body=%s calls=%d", status, body, smallCalls.Load())
	}
}

func TestPortableCompactionDoesNotForwardOpaqueFallback(t *testing.T) {
	const destination = "vllm/small"
	factory := compaction.Factory()
	p, err := compaction.New(compaction.Config{InputBudgets: map[string]int{destination: 12000}})
	if err != nil {
		t.Fatal(err)
	}
	var primaryCalls, fallbackCalls atomic.Int64
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			_, _ = io.WriteString(w, `{"object":"list","data":[]}`)
			return
		}
		var request struct {
			Model string `json:"model"`
		}
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			t.Error(err)
		}
		switch request.Model {
		case "gpt-4o":
			primaryCalls.Add(1)
		case "small":
			fallbackCalls.Add(1)
		}
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
	})
	route, err := routing.New(routing.Config{CircuitBreaker: routing.BreakerConfig{
		Enabled: new(true), FailureThreshold: 1, Cooldown: time.Minute,
	}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	rf := routing.Factory()
	h := testkit.Prepare(t, upstream,
		gateway.WithPlugin(p, factory.Placement, factory.Order),
		gateway.WithPlugin(route, rf.Placement, rf.Order))
	addMockVLLM(t, h)
	if err := h.Gateway.Bootstrap(t.Context()); err != nil {
		t.Fatal(err)
	}
	base := startTCPGateway(t, h.Gateway)
	client := &http.Client{Timeout: 5 * time.Second}
	request := map[string]any{
		"model": "openai/gpt-4o", "fallbacks": []string{destination}, "store": false,
		"input": []any{
			map[string]string{"type": "compaction", "id": "cmp_mock", "encrypted_content": "mock-native-state"},
			map[string]string{"role": "user", "content": "continue"},
		},
	}
	status, body := postCompactionJSON(t, client, base+"/v1/responses", request)
	if status != http.StatusUnprocessableEntity || !bytes.Contains(body, []byte("fallback_requires_readable_history")) || fallbackCalls.Load() != 0 {
		t.Fatalf("opaque fallback: status=%d body=%s attempts=%d", status, body, fallbackCalls.Load())
	}
	// Routing can now remove the original primary before dispatch and try the
	// fallback as index zero. The alternate OpenAI surface must still protect it.
	status, body = postCompactionJSON(t, client, base+"/openai/v1/responses", request)
	if status != http.StatusUnprocessableEntity || primaryCalls.Load() != 1 || fallbackCalls.Load() != 0 {
		t.Fatalf("promoted opaque fallback: status=%d body=%s primary=%d fallback=%d", status, body, primaryCalls.Load(), fallbackCalls.Load())
	}
	status, _ = postCompactionJSON(t, client, base+"/v1/o2router/%63ompact", map[string]any{
		"model": "openai/gpt-4o", "messages": []any{map[string]string{"role": "user", "content": "native chat body"}},
	})
	if status != http.StatusNotFound {
		t.Fatalf("noncanonical compact path returned %d", status)
	}
}

func TestPortableCompactionUsesInferenceGrant(t *testing.T) {
	const destination = "openai/gpt-4o"
	p, err := compaction.New(compaction.Config{
		InputBudgets:    map[string]int{destination: 400},
		SummarizerModel: "openai/gpt-4o-mini", SummarizerInputBytes: 4000,
		KeepRecentTurns: 1, MaxSummaryTokens: 32,
	})
	if err != nil {
		t.Fatal(err)
	}
	factory := compaction.Factory()
	h := startKeysGateway(t, []apikeys.StaticKey{
		{ID: "inlk_compact_blocked", AllowedModels: []string{"gpt-4o"}},
		{ID: "inlk_compact_allowed", AllowedModels: []string{"gpt-4o-mini"}},
	}, gateway.WithPlugin(p, factory.Placement, factory.Order))
	body := marshalTestJSON(t, map[string]any{
		"model": destination, "messages": []map[string]string{
			{"role": "user", "content": strings.Repeat("history ", 90)},
			{"role": "assistant", "content": "old answer"},
			{"role": "user", "content": "keep"},
		},
	})
	call := func(caller string) int {
		headers := map[string]string{"Content-Type": "application/json"}
		if caller != "" {
			headers["Authorization"] = "Bearer " + h.secrets[caller]
		}
		return h.h.Do(http.MethodPost, compactapi.Path, headers, body).StatusCode()
	}
	if status := call(""); status != http.StatusUnauthorized {
		t.Fatalf("anonymous compact returned %d", status)
	}
	if status := call("inlk_compact_blocked"); status < 400 || len(h.upstream.snapshot()) != 0 {
		t.Fatalf("unauthorized model reached the summarizer: status=%d", status)
	}
	if status := call("inlk_compact_allowed"); status != http.StatusOK || len(h.upstream.snapshot()) != 1 {
		t.Fatalf("authorized compaction did not run once: status=%d", status)
	}
	body = []byte(`{"model":"openai/gpt-4o","messages":[{"role":"user","content":"already fits"}]}`)
	if status := call("inlk_compact_allowed"); status < 400 {
		t.Fatalf("no-op bypassed destination grant: status=%d", status)
	}
	if status := call("inlk_compact_blocked"); status != http.StatusOK || len(h.upstream.snapshot()) != 1 {
		t.Fatalf("authorized no-op sent a provider request: status=%d", status)
	}
}

func postCompactionJSON(t *testing.T, client *http.Client, url string, value any) (int, []byte) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, url, bytes.NewReader(marshalTestJSON(t, value)))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, raw
}

func marshalTestJSON(t *testing.T, value any) json.RawMessage {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func addMockVLLM(t *testing.T, h *testkit.Harness) {
	t.Helper()
	path := filepath.Join(h.AppDir, "config.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var cfg map[string]any
	if err := json.Unmarshal(raw, &cfg); err != nil {
		t.Fatal(err)
	}
	cfg["providers"].(map[string]any)["vllm"] = map[string]any{
		"keys": []map[string]any{{
			"id": "small-key", "name": "small-key", "value": "sk-mock-vllm",
			"models": []string{"small"}, "weight": 1.0,
			"vllm_key_config": map[string]string{"url": h.Upstream.URL, "model_name": "small"},
		}},
		"network_config": map[string]any{"allow_private_network": true, "max_retries": 0},
	}
	if err := os.WriteFile(path, marshalTestJSON(t, cfg), 0o600); err != nil {
		t.Fatal(err)
	}
}

func replyMockChat(w http.ResponseWriter, model, text string) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"id": "chatcmpl-mock", "object": "chat.completion", "created": 1700000000, "model": model,
		"choices": []any{map[string]any{"index": 0, "message": map[string]any{"role": "assistant", "content": text}, "finish_reason": "stop"}},
		"usage":   map[string]int{"prompt_tokens": 18, "completion_tokens": 6, "total_tokens": 24},
	})
}
