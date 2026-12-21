package conformance_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/maximhq/bifrost/core/schemas"

	"github.com/ahmedabdou14/o2router/gateway"
	"github.com/ahmedabdou14/o2router/plugins/pii"
	"github.com/ahmedabdou14/o2router/plugins/routing"
	"github.com/ahmedabdou14/o2router/plugins/usage"
	"github.com/ahmedabdou14/o2router/testkit"
)

// Tests here combine more than one plugin. They live outside plugins/ so no
// plugin package, tests included, imports a sibling plugin.

func TestPlugins_RoutingShadowMirrorsOnlyPIIMaskedPrompts(t *testing.T) {
	t.Parallel()
	var (
		shadowBodiesMu sync.Mutex
		shadowBodies   []string
		shadowDone     = make(chan struct{}, 4)
		failUpstream   atomic.Bool
	)

	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if failUpstream.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"error":{"message":"down","type":"server_error"}}`))
			return
		}
		var req map[string]any
		_ = json.NewDecoder(r.Body).Decode(&req)
		model, _ := req["model"].(string)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id":      "chatcmpl-pii-shadow",
			"object":  "chat.completion",
			"created": 1700000000,
			"model":   model,
			"choices": []map[string]any{{
				"index":         0,
				"message":       map[string]any{"role": "assistant", "content": "Noted <EMAIL_ADDRESS_1>"},
				"finish_reason": "stop",
			}},
		})
	})

	rp, err := routing.New(routing.Config{
		Enabled:                    true,
		ZeroDataRetentionProviders: []string{"openai"},
		Presets: map[string]routing.Preset{
			"masked": {
				Models: []string{"openai/gpt-4o-mini"},
				Shadow: &routing.ShadowConfig{
					Enabled:               true,
					AllowPrivacyMirroring: true,
					TargetURL:             "https://shadow.internal.test/v1/chat/completions",
					Model:                 "shadow-v2",
					SampleRate:            1.0,
				},
			},
		},
	}, slog.New(slog.DiscardHandler), routing.WithShadowSender(routing.ShadowSenderFunc(func(_ context.Context, req routing.ShadowRequest) error {
		shadowBodiesMu.Lock()
		shadowBodies = append(shadowBodies, string(req.Body))
		shadowBodiesMu.Unlock()
		shadowDone <- struct{}{}
		return nil
	})))
	if err != nil {
		t.Fatalf("routing.New: %v", err)
	}

	piiPlugin, err := pii.New(pii.Config{
		Enabled: true,
		Mode:    pii.ModeMaskRestore,
	}, nil, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatalf("pii.New: %v", err)
	}

	h := testkit.Start(t, upstream,
		gateway.WithPlugin(rp, schemas.PluginPlacementPreBuiltin, -300),
		gateway.WithPlugin(piiPlugin, schemas.PluginPlacementPreBuiltin, -200),
	)

	// 1. Failing upstream must NOT fire shadow.
	failUpstream.Store(true)
	failResp := h.Do(http.MethodPost, "/v1/chat/completions",
		map[string]string{"Content-Type": "application/json"},
		[]byte(`{"model":"@preset/masked","messages":[{"role":"user","content":"fail alice@example.com"}]}`),
	)
	if failResp.StatusCode() == http.StatusOK {
		t.Fatalf("expected failure status from upstream, got 200")
	}

	// 2. Successful request with data_collection: "deny" must NOT fire shadow.
	failUpstream.Store(false)
	zdrResp := h.Do(http.MethodPost, "/v1/chat/completions",
		map[string]string{"Content-Type": "application/json"},
		[]byte(`{"model":"@preset/masked","provider":{"data_collection":"deny"},"messages":[{"role":"user","content":"zdr alice@example.com"}]}`),
	)
	if zdrResp.StatusCode() != http.StatusOK {
		t.Fatalf("expected 200 for ZDR request, got %d: %s", zdrResp.StatusCode(), string(zdrResp.Body()))
	}

	// 3. Successful non-ZDR request with PII must restore primary response AND mirror ONLY masked prompt to shadow.
	okResp := h.Do(http.MethodPost, "/v1/chat/completions",
		map[string]string{"Content-Type": "application/json"},
		[]byte(`{"model":"@preset/masked","messages":[{"role":"user","content":"Email alice@example.com about order"}]}`),
	)
	if okResp.StatusCode() != http.StatusOK {
		t.Fatalf("expected 200 primary response, got %d: %s", okResp.StatusCode(), string(okResp.Body()))
	}
	if !strings.Contains(string(okResp.Body()), "alice@example.com") {
		t.Fatalf("expected primary response restored with original email, got %s", string(okResp.Body()))
	}

	select {
	case <-shadowDone:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for masked shadow delivery")
	}

	if err := rp.Cleanup(); err != nil {
		t.Fatalf("Cleanup: %v", err)
	}

	shadowBodiesMu.Lock()
	bodies := append([]string(nil), shadowBodies...)
	shadowBodiesMu.Unlock()
	if len(bodies) != 1 {
		t.Fatalf("expected exactly 1 shadow delivery (failed + ZDR skipped), got %d: %v", len(bodies), bodies)
	}
	if strings.Contains(bodies[0], "alice@example.com") {
		t.Fatalf("raw PII leaked into end-to-end shadow payload: %s", bodies[0])
	}
	var shadowDecoded struct {
		Model    string `json:"model"`
		Stream   *bool  `json:"stream"`
		Messages []struct {
			Role    string `json:"role"`
			Content string `json:"content"`
		} `json:"messages"`
	}
	if err := json.Unmarshal([]byte(bodies[0]), &shadowDecoded); err != nil {
		t.Fatalf("unmarshal end-to-end shadow payload: %v (%s)", err, bodies[0])
	}
	if shadowDecoded.Model != "shadow-v2" {
		t.Fatalf("expected shadow model shadow-v2, got %q", shadowDecoded.Model)
	}
	if shadowDecoded.Stream == nil || *shadowDecoded.Stream {
		t.Fatalf("expected explicit stream=false, got %v", shadowDecoded.Stream)
	}
	if len(shadowDecoded.Messages) != 1 || shadowDecoded.Messages[0].Content != "Email <EMAIL_ADDRESS_1> about order" {
		t.Fatalf("expected masked placeholder in end-to-end shadow payload, got %+v (%s)", shadowDecoded.Messages, bodies[0])
	}
}

func TestPlugins_RoutingFallbackSettlesUsageOnceWithSpoolReplay(t *testing.T) {
	t.Parallel()
	var failReceiver atomic.Bool
	failReceiver.Store(true)

	var mu sync.Mutex
	var received []usage.CloudEvent
	ceServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if failReceiver.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		if r.Header.Get("Authorization") != "Bearer secret-ce-tok" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		var batch []usage.CloudEvent
		if err := json.NewDecoder(r.Body).Decode(&batch); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		mu.Lock()
		received = append(received, batch...)
		mu.Unlock()
		w.WriteHeader(http.StatusAccepted)
	}))
	defer ceServer.Close()

	spoolDir := t.TempDir()
	discard := slog.New(slog.NewTextHandler(io.Discard, nil))

	up, err := usage.New(context.Background(), usage.Config{
		Enabled:      true,
		SpoolDir:     spoolDir,
		FlushEvery:   50 * time.Millisecond,
		DrainTimeout: 2 * time.Second,
		Sinks: []usage.SinkConfig{
			{
				Name:      "openmeter",
				Type:      "cloudevents",
				URL:       ceServer.URL,
				Token:     "secret-ce-tok",
				AllowHTTP: true,
			},
		},
	}, ceServer.Client(), discard)
	if err != nil {
		t.Fatalf("usage.New: %v", err)
	}

	// Upstream fails gpt-4o (503) and succeeds on fallback-model so we also test single settlement across fallback!
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rawBody, _ := io.ReadAll(r.Body)
		r.Body = io.NopCloser(bytes.NewReader(rawBody))
		var req map[string]any
		_ = json.Unmarshal(rawBody, &req)
		model, _ := req["model"].(string)
		if model == "gpt-4o" {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"error":{"message":"down"}}`))
			return
		}
		testkit.DefaultMockUpstream().ServeHTTP(w, r)
	})

	rp, err := routing.New(routing.Config{Enabled: true}, discard)
	if err != nil {
		t.Fatalf("routing.New: %v", err)
	}

	h := testkit.Start(t, upstream,
		gateway.WithPlugin(rp, schemas.PluginPlacementPreBuiltin, -300),
		gateway.WithPlugin(up, schemas.PluginPlacementPostBuiltin, math.MaxInt),
	)

	// 1. Non-streaming request with fallback -> settles ONCE under fallback-model, spills to SQLite spool while receiver is 503.
	body1 := []byte(`{"models":["openai/gpt-4o","openai/fallback-model"],"messages":[{"role":"user","content":"hi"}]}`)
	resp1 := h.Do("POST", "/v1/chat/completions", map[string]string{
		"Content-Type": "application/json",
		"x-bf-vk":      "sk-bf-vk-billing-1",
	}, body1)
	if resp1.StatusCode() != 200 {
		t.Fatalf("expected 200 fallback chat, got %d: %s", resp1.StatusCode(), string(resp1.Body()))
	}

	// 2. Streaming request -> settles ONCE with streaming token counts.
	body2 := []byte(`{"model":"openai/gpt-4o-mini","stream":true,"messages":[{"role":"user","content":"stream"}]}`)
	resp2 := h.Do("POST", "/v1/chat/completions", map[string]string{
		"Content-Type": "application/json",
		"x-bf-vk":      "sk-bf-vk-billing-2",
	}, body2)
	if resp2.StatusCode() != 200 {
		t.Fatalf("expected 200 stream chat, got %d: %s", resp2.StatusCode(), string(resp2.Body()))
	}

	// Wait briefly for initial failed send to spill to SQLite spool, then restore receiver.
	time.Sleep(150 * time.Millisecond)
	failReceiver.Store(false)

	// Close drains the spool into the recovered CloudEvents receiver.
	if err := h.Gateway.Close(); err != nil {
		t.Fatalf("Gateway.Close: %v", err)
	}

	mu.Lock()
	got := append([]usage.CloudEvent(nil), received...)
	mu.Unlock()

	if len(got) != 2 {
		t.Fatalf("expected exactly 2 settled CloudEvents after spool replay, got %d: %+v", len(got), got)
	}
	for _, ce := range got {
		if ce.SpecVersion != "1.0" || ce.Source != "o2router/gateway" || ce.Type != "o2router.usage.v1" {
			t.Fatalf("invalid CloudEvent envelope: %+v", ce)
		}
		if ce.ID == "" {
			t.Fatalf("expected non-empty request_id idempotency key: %+v", ce)
		}
		if ce.Data.InputTokens <= 0 || ce.Data.OutputTokens <= 0 {
			t.Fatalf("expected non-zero tokens: %+v", ce.Data)
		}
	}
	// Verify fallback request settled under fallback-model, not failed gpt-4o.
	models := map[string]bool{got[0].Data.Model: true, got[1].Data.Model: true}
	if !models["fallback-model"] || !models["gpt-4o-mini"] {
		t.Fatalf("expected fallback-model and gpt-4o-mini settled, got %+v", models)
	}
}
