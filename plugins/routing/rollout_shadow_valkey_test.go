package routing_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/maximhq/bifrost/core/schemas"

	"github.com/ahmedabdou14/o2router/gateway"
	"github.com/ahmedabdou14/o2router/plugin"
	"github.com/ahmedabdou14/o2router/plugins/routing"
)

func discardLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func routePresetRequest(t *testing.T, p *routing.Plugin, headers map[string]string, body []byte) (provider schemas.ModelProvider, model string, fallbacks []schemas.Fallback) {
	t.Helper()
	ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
	hreq := &schemas.HTTPRequest{
		Method:  http.MethodPost,
		Headers: headers,
		Body:    append([]byte(nil), body...),
	}
	resp, err := p.HTTPTransportPreHook(ctx, hreq)
	if err != nil || resp != nil {
		t.Fatalf("HTTPTransportPreHook unexpected error/response: resp=%v err=%v", resp, err)
	}
	var parsed struct {
		Model string `json:"model"`
	}
	if err := json.Unmarshal(hreq.Body, &parsed); err != nil {
		t.Fatalf("unmarshal rewritten body: %v", err)
	}
	provStr, modelName, found := strings.Cut(parsed.Model, "/")
	if !found {
		t.Fatalf("expected provider/model in rewritten body, got %q", parsed.Model)
	}
	req := &schemas.BifrostRequest{
		RequestType: schemas.ChatCompletionRequest,
		ChatRequest: &schemas.BifrostChatRequest{
			Provider: schemas.ModelProvider(provStr),
			Model:    modelName,
		},
	}
	if err := p.PreRequestHook(ctx, req); err != nil {
		t.Fatalf("PreRequestHook: %v", err)
	}
	return req.GetRequestFields()
}

func TestRollout_Validation(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		cfg  routing.Config
	}{
		{
			name: "weights_length_mismatch",
			cfg: routing.Config{
				Presets: map[string]routing.Preset{
					"p": {Models: []string{"openai/a", "openai/b"}, Weights: []float64{1.0}},
				},
			},
		},
		{
			name: "negative_weight",
			cfg: routing.Config{
				Presets: map[string]routing.Preset{
					"p": {Models: []string{"openai/a", "openai/b"}, Weights: []float64{1.0, -0.5}},
				},
			},
		},
		{
			name: "nan_weight",
			cfg: routing.Config{
				Presets: map[string]routing.Preset{
					"p": {Models: []string{"openai/a", "openai/b"}, Weights: []float64{math.NaN(), 1.0}},
				},
			},
		},
		{
			name: "inf_weight",
			cfg: routing.Config{
				Presets: map[string]routing.Preset{
					"p": {Models: []string{"openai/a", "openai/b"}, Weights: []float64{math.Inf(1), 1.0}},
				},
			},
		},
		{
			name: "zero_sum_weights",
			cfg: routing.Config{
				Presets: map[string]routing.Preset{
					"p": {Models: []string{"openai/a", "openai/b"}, Weights: []float64{0, 0}},
				},
			},
		},
		{
			name: "invalid_sticky_by",
			cfg: routing.Config{
				Presets: map[string]routing.Preset{
					"p": {Models: []string{"openai/a"}, StickyBy: "cookie:sid"},
				},
			},
		},
		{
			name: "empty_sticky_header",
			cfg: routing.Config{
				Presets: map[string]routing.Preset{
					"p": {Models: []string{"openai/a"}, StickyBy: "header:   "},
				},
			},
		},
		{
			name: "canary_guard_without_thresholds",
			cfg: routing.Config{
				Presets: map[string]routing.Preset{
					"p": {
						Models:      []string{"openai/a", "openai/b"},
						CanaryGuard: &routing.CanaryGuardConfig{Enabled: true},
					},
				},
			},
		},
		{
			name: "canary_guard_invalid_error_rate",
			cfg: routing.Config{
				Presets: map[string]routing.Preset{
					"p": {
						Models:      []string{"openai/a", "openai/b"},
						CanaryGuard: &routing.CanaryGuardConfig{Enabled: true, MaxErrorRate: 1.5},
					},
				},
			},
		},
		{
			name: "shadow_refuses_without_privacy_opt_in_global",
			cfg: routing.Config{
				Shadow: &routing.ShadowConfig{
					Enabled:    true,
					TargetURL:  "http://127.0.0.1:9999/v1/chat/completions",
					SampleRate: 1.0,
				},
			},
		},
		{
			name: "shadow_refuses_without_privacy_opt_in_preset",
			cfg: routing.Config{
				Presets: map[string]routing.Preset{
					"p": {
						Models: []string{"openai/a"},
						Shadow: &routing.ShadowConfig{
							Enabled:    true,
							TargetURL:  "http://127.0.0.1:9999/v1/chat/completions",
							SampleRate: 1.0,
						},
					},
				},
			},
		},
		{
			name: "shadow_refuses_plain_http_non_loopback",
			cfg: routing.Config{
				Shadow: &routing.ShadowConfig{
					Enabled:               true,
					AllowPrivacyMirroring: true,
					TargetURL:             "http://shadow.example.com/v1/chat/completions",
					SampleRate:            1.0,
				},
			},
		},
		{
			name: "shadow_refuses_invalid_sample_rate",
			cfg: routing.Config{
				Shadow: &routing.ShadowConfig{
					Enabled:               true,
					AllowPrivacyMirroring: true,
					TargetURL:             "https://shadow.example.com/v1/chat/completions",
					SampleRate:            1.2,
				},
			},
		},
		{
			name: "shadow_refuses_crlf_header",
			cfg: routing.Config{
				Shadow: &routing.ShadowConfig{
					Enabled:               true,
					AllowPrivacyMirroring: true,
					TargetURL:             "https://shadow.example.com/v1/chat/completions",
					SampleRate:            1.0,
					Headers:               map[string]string{"X-Test": "bad\r\nvalue"},
				},
			},
		},
		{
			name: "valkey_invalid_url",
			cfg: routing.Config{
				CircuitBreaker: routing.BreakerConfig{
					ValkeyURL: "://not-a-valid-url",
				},
			},
		},
		{
			name: "valkey_rediss_skip_verify_rejected",
			cfg: routing.Config{
				CircuitBreaker: routing.BreakerConfig{
					ValkeyURL: "rediss://127.0.0.1:6379/0?skip_verify=true",
				},
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			p, err := routing.New(tc.cfg, discardLogger())
			if err == nil {
				_ = p.Cleanup()
				t.Fatalf("expected routing.New error for case %s, got nil", tc.name)
			}
		})
	}
}

func TestRollout_WeightedStickyAndNonStickyDistribution(t *testing.T) {
	t.Parallel()

	t.Run("sticky_header_deterministic_and_weighted", func(t *testing.T) {
		t.Parallel()
		p, err := routing.New(routing.Config{
			Enabled: true,
			Presets: map[string]routing.Preset{
				"canary": {
					Models:   []string{"openai/stable", "openai/canary", "openai/tertiary"},
					Weights:  []float64{0.7, 0.2, 0.1},
					StickyBy: "header:X-Session-ID",
				},
			},
		}, discardLogger())
		if err != nil {
			t.Fatalf("routing.New: %v", err)
		}
		t.Cleanup(func() { _ = p.Cleanup() })

		body := []byte(`{"model":"@preset/canary","messages":[{"role":"user","content":"hi"}]}`)

		// Same header value must pick the exact same primary every single time.
		_, firstModel, firstFBs := routePresetRequest(t, p, map[string]string{"X-Session-ID": "sess-alpha"}, body)
		if len(firstFBs) != 2 {
			t.Fatalf("expected 2 fallbacks preserving remaining models, got %+v", firstFBs)
		}
		for range 25 {
			_, gotModel, gotFBs := routePresetRequest(t, p, map[string]string{"x-session-id": "sess-alpha"}, body)
			if gotModel != firstModel {
				t.Fatalf("sticky header routing drifted: got %q, want %q", gotModel, firstModel)
			}
			if len(gotFBs) != 2 || gotFBs[0].Model != firstFBs[0].Model || gotFBs[1].Model != firstFBs[1].Model {
				t.Fatalf("fallback order drifted: got %+v, want %+v", gotFBs, firstFBs)
			}
		}

		// Distribution across 1000 distinct sessions matches 70/20/10 weights within tolerance.
		counts := map[string]int{}
		const total = 1000
		for i := range total {
			_, m, fbs := routePresetRequest(t, p, map[string]string{"X-Session-ID": "session-" + strconv.Itoa(i)}, body)
			counts[m]++
			if len(fbs) != 2 {
				t.Fatalf("expected 2 fallbacks, got %d", len(fbs))
			}
		}
		stableShare := float64(counts["stable"]) / total
		canaryShare := float64(counts["canary"]) / total
		tertiaryShare := float64(counts["tertiary"]) / total
		if stableShare < 0.62 || stableShare > 0.78 {
			t.Fatalf("stable share %.3f outside [0.62, 0.78] (counts=%v)", stableShare, counts)
		}
		if canaryShare < 0.14 || canaryShare > 0.26 {
			t.Fatalf("canary share %.3f outside [0.14, 0.26] (counts=%v)", canaryShare, counts)
		}
		if tertiaryShare < 0.05 || tertiaryShare > 0.16 {
			t.Fatalf("tertiary share %.3f outside [0.05, 0.16] (counts=%v)", tertiaryShare, counts)
		}
	})

	t.Run("sticky_body_fields_session_prompt_cache_and_user", func(t *testing.T) {
		t.Parallel()
		for _, field := range []string{"session_id", "prompt_cache_key", "user"} {
			p, err := routing.New(routing.Config{
				Enabled: true,
				Presets: map[string]routing.Preset{
					"split": {
						Models:   []string{"openai/a", "openai/b"},
						Weights:  []float64{0.5, 0.5},
						StickyBy: field,
					},
				},
			}, discardLogger())
			if err != nil {
				t.Fatalf("routing.New(%s): %v", field, err)
			}
			body := fmt.Appendf(nil, `{"model":"@preset/split",%q:"fixed-key-42","messages":[{"role":"user","content":"hi"}]}`, field)
			_, first, _ := routePresetRequest(t, p, nil, body)
			for range 15 {
				_, got, _ := routePresetRequest(t, p, nil, body)
				if got != first {
					t.Fatalf("sticky_by=%s drifted: got %q, want %q", field, got, first)
				}
			}
			_ = p.Cleanup()
		}
	})

	t.Run("non_sticky_weighted_distribution_sanity", func(t *testing.T) {
		t.Parallel()
		p, err := routing.New(routing.Config{
			Enabled: true,
			Presets: map[string]routing.Preset{
				"rollout": {
					Models:  []string{"openai/stable", "openai/canary"},
					Weights: []float64{0.8, 0.2},
				},
			},
		}, discardLogger())
		if err != nil {
			t.Fatalf("routing.New: %v", err)
		}
		t.Cleanup(func() { _ = p.Cleanup() })

		body := []byte(`{"model":"@preset/rollout","messages":[{"role":"user","content":"hi"}]}`)
		counts := map[string]int{}
		const total = 2000
		for range total {
			_, m, fbs := routePresetRequest(t, p, nil, body)
			counts[m]++
			if len(fbs) != 1 || fbs[0].Model == m {
				t.Fatalf("expected single complementary fallback for primary %q, got %+v", m, fbs)
			}
		}
		stableShare := float64(counts["stable"]) / total
		if stableShare < 0.72 || stableShare > 0.88 {
			t.Fatalf("non-sticky stable share %.3f outside [0.72, 0.88] (counts=%v)", stableShare, counts)
		}
	})
}

func TestRollout_CanaryGuardMetricGatedAutoDemotion(t *testing.T) {
	t.Parallel()

	t.Run("demotes_canary_on_error_rate_breach_and_recovers", func(t *testing.T) {
		t.Parallel()
		p, err := routing.New(routing.Config{
			Enabled: true,
			CircuitBreaker: routing.BreakerConfig{
				// High threshold so circuit breaker stays closed while EWMA error rate breaches 10%.
				FailureThreshold: 100,
				EWMAAlpha:        0.5,
			},
			Presets: map[string]routing.Preset{
				"guarded": {
					Models:  []string{"openai/primary", "openai/canary"},
					Weights: []float64{0.0, 1.0}, // Always prefers canary while healthy.
					CanaryGuard: &routing.CanaryGuardConfig{
						Enabled:      true,
						MinSamples:   20,
						MaxErrorRate: 0.10,
					},
				},
			},
		}, discardLogger())
		if err != nil {
			t.Fatalf("routing.New: %v", err)
		}
		t.Cleanup(func() { _ = p.Cleanup() })

		body := []byte(`{"model":"@preset/guarded","messages":[{"role":"user","content":"hi"}]}`)

		// 19 failing samples (< MinSamples=20): canary is not demoted yet.
		for range 19 {
			p.Tracker().RecordOutcome(schemas.OpenAI, "canary", 50*time.Millisecond, "upstream_5xx", false)
		}
		_, gotModel, _ := routePresetRequest(t, p, nil, body)
		if gotModel != "canary" {
			t.Fatalf("expected canary selected before MinSamples reached, got %q", gotModel)
		}

		// 20th sample reaches MinSamples with EWMA error rate > 0.10 -> canary auto-demoted behind primary.
		p.Tracker().RecordOutcome(schemas.OpenAI, "canary", 50*time.Millisecond, "upstream_5xx", false)
		for range 5 {
			_, m, fbs := routePresetRequest(t, p, nil, body)
			if m != "primary" {
				t.Fatalf("expected primary selected after canary demotion, got %q", m)
			}
			if len(fbs) != 1 || fbs[0].Model != "canary" {
				t.Fatalf("expected demoted canary kept at end of fallbacks, got %+v", fbs)
			}
		}
		demotions, _ := p.Status()["canary_demotions"].(int64)
		if demotions != 5 {
			t.Fatalf("expected canary_demotions=5, got %d", demotions)
		}

		// Feed successful outcomes until EWMA error rate drops below 0.10 -> canary recovers.
		for range 10 {
			p.Tracker().RecordOutcome(schemas.OpenAI, "canary", 20*time.Millisecond, "", false)
		}
		_, recoveredModel, _ := routePresetRequest(t, p, nil, body)
		if recoveredModel != "canary" {
			t.Fatalf("expected canary restored once EWMA error rate recovered, got %q", recoveredModel)
		}
	})

	t.Run("demotes_canary_on_latency_breach_respects_auto_demote_only_and_cooldown", func(t *testing.T) {
		t.Parallel()
		var nowMu sync.Mutex
		now := time.Unix(1700000000, 0)

		p, err := routing.New(routing.Config{
			Enabled: true,
			CircuitBreaker: routing.BreakerConfig{
				EWMAAlpha: 0.5,
			},
			Presets: map[string]routing.Preset{
				"latguard": {
					Models:  []string{"openai/primary", "openai/canary"},
					Weights: []float64{0.0, 1.0},
					CanaryGuard: &routing.CanaryGuardConfig{
						Enabled:        true,
						MinSamples:     5,
						MaxLatency:     200 * time.Millisecond,
						Cooldown:       30 * time.Second,
						AutoDemoteOnly: true,
					},
				},
			},
		}, discardLogger())
		if err != nil {
			t.Fatalf("routing.New: %v", err)
		}
		t.Cleanup(func() { _ = p.Cleanup() })
		p.Tracker().SetClock(func() time.Time {
			nowMu.Lock()
			defer nowMu.Unlock()
			return now
		})

		body := []byte(`{"model":"@preset/latguard","messages":[{"role":"user","content":"hi"}]}`)
		for range 5 {
			p.Tracker().RecordOutcome(schemas.OpenAI, "canary", 600*time.Millisecond, "", false)
		}

		_, m, fbs := routePresetRequest(t, p, nil, body)
		if m != "primary" {
			t.Fatalf("expected primary after latency breach, got %q", m)
		}
		if len(fbs) != 0 {
			t.Fatalf("expected demoted canary skipped when AutoDemoteOnly=true, got fallbacks=%+v", fbs)
		}

		// Still inside 30s cooldown -> stays demoted.
		nowMu.Lock()
		now = now.Add(15 * time.Second)
		nowMu.Unlock()
		_, m, _ = routePresetRequest(t, p, nil, body)
		if m != "primary" {
			t.Fatalf("expected primary while inside canary cooldown, got %q", m)
		}

		// Past 30s cooldown -> canary re-enters with fresh sample window.
		nowMu.Lock()
		now = now.Add(20 * time.Second)
		nowMu.Unlock()
		_, m, _ = routePresetRequest(t, p, nil, body)
		if m != "canary" {
			t.Fatalf("expected canary allowed after cooldown elapsed, got %q", m)
		}
	})
}

func TestShadow_NonBlockingSlowShadowAndPrivacyAndStreamingSkip(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		var (
			shadowHits   atomic.Int64
			gotMu        sync.Mutex
			gotModel     string
			gotHeaderVal string
		)
		shadowSrv := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var parsed struct {
				Model string `json:"model"`
			}
			_ = json.NewDecoder(r.Body).Decode(&parsed)
			time.Sleep(500 * time.Millisecond)
			gotMu.Lock()
			gotModel, gotHeaderVal = parsed.Model, r.Header.Get("X-Shadow-Env")
			gotMu.Unlock()
			shadowHits.Add(1)
			w.WriteHeader(http.StatusOK)
		}))

		p, err := routing.New(routing.Config{
			Enabled: true,
			Presets: map[string]routing.Preset{
				"shadowed": {
					Models: []string{"openai/gpt-4o-mini"},
					Shadow: &routing.ShadowConfig{
						Enabled:               true,
						AllowPrivacyMirroring: true,
						TargetURL:             "https://shadow.example/v1/chat/completions",
						Model:                 "vllm-canary-v2",
						SampleRate:            1.0,
						Timeout:               2 * time.Second,
						MaxConcurrent:         4,
						Headers:               map[string]string{"X-Shadow-Env": "staging"},
					},
				},
			},
		}, discardLogger(), routing.WithShadowHTTPClient(shadowSrv.Client()))
		if err != nil {
			t.Fatalf("routing.New: %v", err)
		}
		t.Cleanup(func() { _ = p.Cleanup() })

		serve := func(body string, requestType schemas.RequestType) {
			t.Helper()
			ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
			hreq := &schemas.HTTPRequest{Method: http.MethodPost, Body: []byte(body)}
			if resp, err := p.HTTPTransportPreHook(ctx, hreq); err != nil || resp != nil {
				t.Fatalf("HTTPTransportPreHook: resp=%v err=%v", resp, err)
			}
			req := &schemas.BifrostRequest{
				RequestType: requestType,
				ChatRequest: &schemas.BifrostChatRequest{
					Provider: schemas.OpenAI,
					Model:    "gpt-4o-mini",
					Input: []schemas.ChatMessage{{
						Role:    schemas.ChatMessageRoleUser,
						Content: &schemas.ChatMessageContent{ContentStr: new("hello shadow")},
					}},
				},
			}
			if err := p.PreRequestHook(ctx, req); err != nil {
				t.Fatalf("PreRequestHook: %v", err)
			}
			if _, sc, err := p.PreLLMHook(ctx, req); err != nil || sc != nil {
				t.Fatalf("PreLLMHook: sc=%v err=%v", sc, err)
			}
			resp := &schemas.BifrostResponse{ChatResponse: &schemas.BifrostChatResponse{ID: "ok"}}
			if _, _, err := p.PostLLMHook(ctx, resp, nil); err != nil {
				t.Fatalf("PostLLMHook: %v", err)
			}
		}

		// The bubble clock only moves while every goroutine waits, so any wait
		// on the 500ms shadow would show up here.
		start := time.Now()
		serve(`{"model":"@preset/shadowed","messages":[]}`, schemas.ChatCompletionRequest)
		if elapsed := time.Since(start); elapsed != 0 {
			t.Fatalf("slow shadow delayed the primary request by %v", elapsed)
		}
		serve(`{"model":"@preset/shadowed","stream":true,"messages":[]}`, schemas.ChatCompletionStreamRequest)

		synctest.Sleep(time.Second)
		if sent, _ := p.Status()["shadow_sent"].(int64); sent != 1 {
			t.Fatalf("expected shadow_sent=1, got %v", p.Status())
		}
		if shadowHits.Load() != 1 {
			t.Fatalf("expected exactly 1 shadow hit (stream skipped), got %d", shadowHits.Load())
		}
		gotMu.Lock()
		model, hdr := gotModel, gotHeaderVal
		gotMu.Unlock()
		if model != "vllm-canary-v2" {
			t.Fatalf("expected shadow model rewritten to vllm-canary-v2, got %q", model)
		}
		if hdr != "staging" {
			t.Fatalf("expected X-Shadow-Env header staging, got %q", hdr)
		}
	})
}

func TestShadow_SemaphoreSaturationDropsAndCleanupCancelsInFlight(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		started := make(chan struct{}, 2)
		release := make(chan struct{})
		cancelled := make(chan struct{}, 2)

		p, err := routing.New(routing.Config{
			Enabled: true,
			Shadow: &routing.ShadowConfig{
				Enabled:               true,
				AllowPrivacyMirroring: true,
				TargetURL:             "https://shadow.internal.test/v1/chat/completions",
				SampleRate:            1.0,
				Timeout:               10 * time.Second,
				MaxConcurrent:         2,
			},
		}, discardLogger())
		if err != nil {
			t.Fatalf("routing.New: %v", err)
		}

		p.SetShadowSender(routing.ShadowSenderFunc(func(ctx context.Context, _ routing.ShadowRequest) error {
			started <- struct{}{}
			select {
			case <-release:
				return nil
			case <-ctx.Done():
				cancelled <- struct{}{}
				return ctx.Err()
			}
		}))

		// Saturate MaxConcurrent=2 with 10 successful chat completions: must never block and must drop 8 immediately.
		// Also verify HTTPTransportPreHook alone does not dispatch shadow traffic.
		rawBody := []byte(`{"model":"openai/gpt-4o","messages":[{"role":"user","content":"burst"}]}`)
		httpOnlyCtx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
		if resp, err := p.HTTPTransportPreHook(httpOnlyCtx, &schemas.HTTPRequest{Method: http.MethodPost, Body: rawBody}); err != nil || resp != nil {
			t.Fatalf("HTTPTransportPreHook: resp=%v err=%v", resp, err)
		}
		if len(started) != 0 {
			t.Fatal("HTTPTransportPreHook must not dispatch shadow traffic")
		}

		start := time.Now()
		for range 10 {
			ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
			req := &schemas.BifrostRequest{
				RequestType: schemas.ChatCompletionRequest,
				ChatRequest: &schemas.BifrostChatRequest{
					Provider: schemas.OpenAI,
					Model:    "gpt-4o",
					Input: []schemas.ChatMessage{{
						Role:    schemas.ChatMessageRoleUser,
						Content: &schemas.ChatMessageContent{ContentStr: new("burst")},
					}},
				},
			}
			if _, sc, err := p.PreLLMHook(ctx, req); err != nil || sc != nil {
				t.Fatalf("PreLLMHook: sc=%v err=%v", sc, err)
			}
			resp := &schemas.BifrostResponse{ChatResponse: &schemas.BifrostChatResponse{ID: "ok"}}
			if _, _, err := p.PostLLMHook(ctx, resp, nil); err != nil {
				t.Fatalf("PostLLMHook: %v", err)
			}
		}
		if elapsed := time.Since(start); elapsed >= 100*time.Millisecond {
			t.Fatalf("saturated shadow semaphore blocked caller: elapsed=%v", elapsed)
		}

		// Ensure both workers entered Send.
		for range 2 {
			select {
			case <-started:
			case <-time.After(time.Second):
				t.Fatal("timed out waiting for shadow workers to start")
			}
		}

		st := p.Status()
		if dropped, _ := st["shadow_dropped"].(int64); dropped != 8 {
			t.Fatalf("expected shadow_dropped=8, got %d", dropped)
		}

		// Cleanup must cancel both in-flight shadow requests promptly without waiting 10s.
		cleanStart := time.Now()
		if err := p.Cleanup(); err != nil {
			t.Fatalf("Cleanup: %v", err)
		}
		if elapsed := time.Since(cleanStart); elapsed >= 500*time.Millisecond {
			t.Fatalf("Cleanup blocked instead of cancelling in-flight shadows: elapsed=%v", elapsed)
		}
		if got := len(cancelled); got != 2 {
			t.Fatalf("expected 2 cancelled shadow workers on Cleanup, got %d", got)
		}
		close(release)
	})
}

func TestShadow_ErrorsTrackedAndZeroSampleRateSkips(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		p, err := routing.New(routing.Config{
			Enabled: true,
			Shadow: &routing.ShadowConfig{
				Enabled:               true,
				AllowPrivacyMirroring: true,
				TargetURL:             "https://shadow.internal.test/v1/chat/completions",
				SampleRate:            1.0,
			},
		}, discardLogger(), routing.WithShadowSender(routing.ShadowSenderFunc(func(_ context.Context, _ routing.ShadowRequest) error {
			return errors.New("boom")
		})))
		if err != nil {
			t.Fatalf("routing.New: %v", err)
		}
		t.Cleanup(func() { _ = p.Cleanup() })

		ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
		chatReq := &schemas.BifrostRequest{
			RequestType: schemas.ChatCompletionRequest,
			ChatRequest: &schemas.BifrostChatRequest{
				Provider: schemas.OpenAI,
				Model:    "gpt-4o",
				Input: []schemas.ChatMessage{{
					Role:    schemas.ChatMessageRoleUser,
					Content: &schemas.ChatMessageContent{ContentStr: new("err")},
				}},
			},
		}
		if _, sc, err := p.PreLLMHook(ctx, chatReq); err != nil || sc != nil {
			t.Fatalf("PreLLMHook: sc=%v err=%v", sc, err)
		}
		if _, _, err := p.PostLLMHook(ctx, &schemas.BifrostResponse{ChatResponse: &schemas.BifrostChatResponse{ID: "ok"}}, nil); err != nil {
			t.Fatalf("PostLLMHook: %v", err)
		}

		synctest.Wait()
		if errs, _ := p.Status()["shadow_errors"].(int64); errs != 1 {
			t.Fatalf("expected shadow_errors=1, got %v", p.Status())
		}

		// SampleRate 0.0 must never dispatch.
		var called atomic.Int64
		pZero, err := routing.New(routing.Config{
			Enabled: true,
			Shadow: &routing.ShadowConfig{
				Enabled:               true,
				AllowPrivacyMirroring: true,
				TargetURL:             "https://shadow.internal.test/v1/chat/completions",
				SampleRate:            0.0,
			},
		}, discardLogger(), routing.WithShadowSender(routing.ShadowSenderFunc(func(_ context.Context, _ routing.ShadowRequest) error {
			called.Add(1)
			return nil
		})))
		if err != nil {
			t.Fatalf("routing.New zero sample: %v", err)
		}
		for range 10 {
			c := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
			r := &schemas.BifrostRequest{
				RequestType: schemas.ChatCompletionRequest,
				ChatRequest: &schemas.BifrostChatRequest{
					Provider: schemas.OpenAI,
					Model:    "gpt-4o",
					Input: []schemas.ChatMessage{{
						Role:    schemas.ChatMessageRoleUser,
						Content: &schemas.ChatMessageContent{ContentStr: new("hi")},
					}},
				},
			}
			_, _, _ = pZero.PreLLMHook(c, r)
			_, _, _ = pZero.PostLLMHook(c, &schemas.BifrostResponse{ChatResponse: &schemas.BifrostChatResponse{ID: "ok"}}, nil)
		}
		_ = pZero.Cleanup()
		if called.Load() != 0 {
			t.Fatalf("expected 0 shadow dispatches for sample_rate=0, got %d", called.Load())
		}
	})
}

func TestShadow_PostLLMGatingPIIMaskingAndZDR(t *testing.T) {
	t.Parallel()

	t.Run("skips_failed_short_circuited_unauthorized_zdr_streaming_and_non_inference", func(t *testing.T) {
		t.Parallel()
		var (
			mu       sync.Mutex
			received []routing.ShadowRequest
			doneCh   = make(chan struct{}, 8)
		)

		p, err := routing.New(routing.Config{
			Enabled:                    true,
			ZeroDataRetentionProviders: []string{"openai"},
			Shadow: &routing.ShadowConfig{
				Enabled:               true,
				AllowPrivacyMirroring: true,
				TargetURL:             "https://shadow.internal.test/v1/chat/completions",
				Model:                 "shadow-model",
				SampleRate:            1.0,
			},
			Presets: map[string]routing.Preset{
				"zdr_only": {
					Models:   []string{"openai/gpt-4o"},
					Provider: &routing.ProviderPrefs{DataCollection: "deny"},
					Shadow: &routing.ShadowConfig{
						Enabled:               true,
						AllowPrivacyMirroring: true,
						TargetURL:             "https://shadow.internal.test/v1/chat/completions",
						SampleRate:            1.0,
					},
				},
			},
		}, discardLogger(), routing.WithShadowSender(routing.ShadowSenderFunc(func(_ context.Context, req routing.ShadowRequest) error {
			mu.Lock()
			received = append(received, req)
			mu.Unlock()
			doneCh <- struct{}{}
			return nil
		})))
		if err != nil {
			t.Fatalf("routing.New: %v", err)
		}
		t.Cleanup(func() { _ = p.Cleanup() })

		// 1. HTTPTransportPreHook alone (rejected before LLM hooks / unauthenticated) must not fire shadow.
		{
			ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
			hreq := &schemas.HTTPRequest{
				Method: http.MethodPost,
				Body:   []byte(`{"model":"openai/gpt-4o","messages":[{"role":"user","content":"raw unauth"}]}`),
			}
			if resp, err := p.HTTPTransportPreHook(ctx, hreq); err != nil || resp != nil {
				t.Fatalf("HTTPTransportPreHook: resp=%v err=%v", resp, err)
			}
		}

		// 2. Unauthorized / downstream short-circuit error (bifrostErr != nil) must not fire shadow.
		{
			ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
			req := &schemas.BifrostRequest{
				RequestType: schemas.ChatCompletionRequest,
				ChatRequest: &schemas.BifrostChatRequest{
					Provider: schemas.OpenAI,
					Model:    "gpt-4o",
					Input: []schemas.ChatMessage{{
						Role:    schemas.ChatMessageRoleUser,
						Content: &schemas.ChatMessageContent{ContentStr: new("unauth")},
					}},
				},
			}
			if _, sc, err := p.PreLLMHook(ctx, req); err != nil || sc != nil {
				t.Fatalf("PreLLMHook unauth: sc=%v err=%v", sc, err)
			}
			authErr := &schemas.BifrostError{StatusCode: new(http.StatusUnauthorized), Error: &schemas.ErrorField{Message: "unauthorized"}}
			if _, _, err := p.PostLLMHook(ctx, nil, authErr); err != nil {
				t.Fatalf("PostLLMHook unauth: %v", err)
			}
		}

		// 3. Request-level data_collection: "deny" must not fire shadow.
		{
			ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
			hreq := &schemas.HTTPRequest{
				Method: http.MethodPost,
				Body:   []byte(`{"model":"openai/gpt-4o","provider":{"data_collection":"deny"},"messages":[{"role":"user","content":"zdr secret"}]}`),
			}
			if resp, err := p.HTTPTransportPreHook(ctx, hreq); err != nil || resp != nil {
				t.Fatalf("HTTPTransportPreHook zdr req: resp=%v err=%v", resp, err)
			}
			req := &schemas.BifrostRequest{
				RequestType: schemas.ChatCompletionRequest,
				ChatRequest: &schemas.BifrostChatRequest{
					Provider: schemas.OpenAI,
					Model:    "gpt-4o",
					Input: []schemas.ChatMessage{{
						Role:    schemas.ChatMessageRoleUser,
						Content: &schemas.ChatMessageContent{ContentStr: new("zdr secret")},
					}},
				},
			}
			if err := p.PreRequestHook(ctx, req); err != nil {
				t.Fatalf("PreRequestHook zdr req: %v", err)
			}
			if _, sc, err := p.PreLLMHook(ctx, req); err != nil || sc != nil {
				t.Fatalf("PreLLMHook zdr req: sc=%v err=%v", sc, err)
			}
			if _, _, err := p.PostLLMHook(ctx, &schemas.BifrostResponse{ChatResponse: &schemas.BifrostChatResponse{ID: "ok"}}, nil); err != nil {
				t.Fatalf("PostLLMHook zdr req: %v", err)
			}
		}

		// 4. Preset-level data_collection: "deny" (even if request passes separate provider prefs) must not fire shadow.
		{
			ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
			hreq := &schemas.HTTPRequest{
				Method: http.MethodPost,
				Body:   []byte(`{"model":"@preset/zdr_only","provider":{"order":["openai"]},"messages":[{"role":"user","content":"preset zdr"}]}`),
			}
			if resp, err := p.HTTPTransportPreHook(ctx, hreq); err != nil || resp != nil {
				t.Fatalf("HTTPTransportPreHook zdr preset: resp=%v err=%v", resp, err)
			}
			req := &schemas.BifrostRequest{
				RequestType: schemas.ChatCompletionRequest,
				ChatRequest: &schemas.BifrostChatRequest{
					Provider: schemas.OpenAI,
					Model:    "gpt-4o",
					Input: []schemas.ChatMessage{{
						Role:    schemas.ChatMessageRoleUser,
						Content: &schemas.ChatMessageContent{ContentStr: new("preset zdr")},
					}},
				},
			}
			if err := p.PreRequestHook(ctx, req); err != nil {
				t.Fatalf("PreRequestHook zdr preset: %v", err)
			}
			if _, sc, err := p.PreLLMHook(ctx, req); err != nil || sc != nil {
				t.Fatalf("PreLLMHook zdr preset: sc=%v err=%v", sc, err)
			}
			if _, _, err := p.PostLLMHook(ctx, &schemas.BifrostResponse{ChatResponse: &schemas.BifrostChatResponse{ID: "ok"}}, nil); err != nil {
				t.Fatalf("PostLLMHook zdr preset: %v", err)
			}
		}

		// 5. Streaming (chat + responses) and non-chat/non-responses (embedding, text completion, list models) must not fire shadow.
		nonShadowReqs := []*schemas.BifrostRequest{
			{
				RequestType: schemas.ChatCompletionStreamRequest,
				ChatRequest: &schemas.BifrostChatRequest{Provider: schemas.OpenAI, Model: "gpt-4o"},
			},
			{
				RequestType:      schemas.ResponsesStreamRequest,
				ResponsesRequest: &schemas.BifrostResponsesRequest{Provider: schemas.OpenAI, Model: "gpt-4o"},
			},
			{
				RequestType:      schemas.EmbeddingRequest,
				EmbeddingRequest: &schemas.BifrostEmbeddingRequest{Provider: schemas.OpenAI, Model: "text-embedding-3-small"},
			},
			{
				RequestType:           schemas.TextCompletionRequest,
				TextCompletionRequest: &schemas.BifrostTextCompletionRequest{Provider: schemas.OpenAI, Model: "davinci-002"},
			},
			{
				RequestType:       schemas.ListModelsRequest,
				ListModelsRequest: &schemas.BifrostListModelsRequest{Provider: schemas.OpenAI},
			},
		}
		for i, req := range nonShadowReqs {
			ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
			if _, sc, err := p.PreLLMHook(ctx, req); err != nil || sc != nil {
				t.Fatalf("PreLLMHook non-shadow %d: sc=%v err=%v", i, sc, err)
			}
			ctx.SetValue(schemas.BifrostContextKeyStreamEndIndicator, true)
			if _, _, err := p.PostLLMHook(ctx, &schemas.BifrostResponse{ChatResponse: &schemas.BifrostChatResponse{ID: "ok"}}, nil); err != nil {
				t.Fatalf("PostLLMHook non-shadow %d: %v", i, err)
			}
		}

		// 6. Fallback chain: first attempt fails, second succeeds -> fires exactly once with PII-masked typed request.
		{
			ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
			prompt1 := "Email alice@example.com"
			req1 := &schemas.BifrostRequest{
				RequestType: schemas.ChatCompletionRequest,
				ChatRequest: &schemas.BifrostChatRequest{
					Provider: schemas.OpenAI,
					Model:    "gpt-4o",
					Input: []schemas.ChatMessage{{
						Role:    schemas.ChatMessageRoleUser,
						Content: &schemas.ChatMessageContent{ContentStr: &prompt1},
					}},
				},
			}
			if _, sc, err := p.PreLLMHook(ctx, req1); err != nil || sc != nil {
				t.Fatalf("PreLLMHook attempt 1: sc=%v err=%v", sc, err)
			}
			if _, _, err := p.PostLLMHook(ctx, nil, &schemas.BifrostError{StatusCode: new(http.StatusServiceUnavailable)}); err != nil {
				t.Fatalf("PostLLMHook attempt 1: %v", err)
			}

			prompt2 := "Email alice@example.com"
			req2 := &schemas.BifrostRequest{
				RequestType: schemas.ChatCompletionRequest,
				ChatRequest: &schemas.BifrostChatRequest{
					Provider: schemas.OpenAI,
					Model:    "fallback-model",
					Input: []schemas.ChatMessage{{
						Role:    schemas.ChatMessageRoleUser,
						Content: &schemas.ChatMessageContent{ContentStr: &prompt2},
					}},
					Params: &schemas.ChatParameters{
						Temperature:   new(0.2),
						StreamOptions: &schemas.ChatStreamOptions{IncludeUsage: new(true)},
					},
				},
			}
			if _, sc, err := p.PreLLMHook(ctx, req2); err != nil || sc != nil {
				t.Fatalf("PreLLMHook attempt 2: sc=%v err=%v", sc, err)
			}
			// Simulate plugins/pii mutating req2 in-place after routing.PreLLMHook.
			prompt2 = "Email <EMAIL_ADDRESS_1>"
			if _, _, err := p.PostLLMHook(ctx, &schemas.BifrostResponse{ChatResponse: &schemas.BifrostChatResponse{ID: "ok"}}, nil); err != nil {
				t.Fatalf("PostLLMHook attempt 2: %v", err)
			}
		}

		// 7. Non-streaming ResponsesRequest with PII mutation fires clean Responses shadow JSON with stream:false.
		{
			ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
			inputText := "Contact bob@example.com"
			instructions := "Help bob@example.com"
			req := &schemas.BifrostRequest{
				RequestType: schemas.ResponsesRequest,
				ResponsesRequest: &schemas.BifrostResponsesRequest{
					Provider: schemas.OpenAI,
					Model:    "gpt-4o",
					Input: []schemas.ResponsesMessage{{
						Role:    new(schemas.ResponsesInputMessageRoleUser),
						Content: &schemas.ResponsesMessageContent{ContentStr: &inputText},
					}},
					Params: &schemas.ResponsesParameters{
						Instructions: &instructions,
						Temperature:  new(0.5),
					},
				},
			}
			if _, sc, err := p.PreLLMHook(ctx, req); err != nil || sc != nil {
				t.Fatalf("PreLLMHook responses: sc=%v err=%v", sc, err)
			}
			// Simulate plugins/pii masking input and instructions in place.
			inputText = "Contact <EMAIL_ADDRESS_1>"
			instructions = "Help <EMAIL_ADDRESS_1>"
			if _, _, err := p.PostLLMHook(ctx, &schemas.BifrostResponse{ResponsesResponse: &schemas.BifrostResponsesResponse{Object: "response"}}, nil); err != nil {
				t.Fatalf("PostLLMHook responses: %v", err)
			}
		}

		// Expect exactly 2 shadow deliveries (case 6 chat + case 7 responses).
		for range 2 {
			select {
			case <-doneCh:
			case <-time.After(2 * time.Second):
				t.Fatal("timed out waiting for eligible shadow deliveries")
			}
		}
		// Cleanup waits for all goroutines so any spurious extra dispatch would have completed.
		if err := p.Cleanup(); err != nil {
			t.Fatalf("Cleanup: %v", err)
		}

		mu.Lock()
		got := append([]routing.ShadowRequest(nil), received...)
		mu.Unlock()
		if len(got) != 2 {
			t.Fatalf("expected exactly 2 shadow payloads, got %d", len(got))
		}

		var sawChat, sawResponses bool
		for _, sr := range got {
			bodyStr := string(sr.Body)
			if strings.Contains(bodyStr, "alice@example.com") || strings.Contains(bodyStr, "bob@example.com") {
				t.Fatalf("raw unmasked PII leaked into shadow payload: %s", bodyStr)
			}
			var decoded map[string]any
			if err := json.Unmarshal(sr.Body, &decoded); err != nil {
				t.Fatalf("shadow payload is not valid JSON: %v (%s)", err, bodyStr)
			}
			if decoded["model"] != "shadow-model" {
				t.Fatalf("expected shadow model override, got %v", decoded["model"])
			}
			if stream, ok := decoded["stream"].(bool); !ok || stream {
				t.Fatalf("expected explicit stream:false in shadow payload, got %v (%s)", decoded["stream"], bodyStr)
			}
			if _, hasProvider := decoded["provider"]; hasProvider {
				t.Fatalf("internal provider field must not leak into shadow JSON: %s", bodyStr)
			}
			if _, hasStreamOpts := decoded["stream_options"]; hasStreamOpts {
				t.Fatalf("stream_options must be stripped on stream:false shadow JSON: %s", bodyStr)
			}
			if msgs, hasMessages := decoded["messages"].([]any); hasMessages {
				sawChat = true
				if len(msgs) != 1 {
					t.Fatalf("expected 1 chat message in shadow payload, got %v", msgs)
				}
				msg, _ := msgs[0].(map[string]any)
				if msg["content"] != "Email <EMAIL_ADDRESS_1>" {
					t.Fatalf("chat shadow payload missing masked content, got %v (%s)", msg["content"], bodyStr)
				}
			}
			if inputs, hasInput := decoded["input"].([]any); hasInput {
				sawResponses = true
				if len(inputs) != 1 {
					t.Fatalf("expected 1 responses input item in shadow payload, got %v", inputs)
				}
				item, _ := inputs[0].(map[string]any)
				if item["content"] != "Contact <EMAIL_ADDRESS_1>" || decoded["instructions"] != "Help <EMAIL_ADDRESS_1>" {
					t.Fatalf("responses shadow payload missing masked prompt/instructions: item=%v instructions=%v (%s)", item, decoded["instructions"], bodyStr)
				}
			}
		}
		if !sawChat || !sawResponses {
			t.Fatalf("expected both chat and responses shadow payloads, sawChat=%v sawResponses=%v", sawChat, sawResponses)
		}
	})
}

type fakeBreakerKey struct {
	provider schemas.ModelProvider
	model    string
}

type fakeBreakerStore struct {
	mu        sync.Mutex
	entries   map[fakeBreakerKey]time.Time
	truncated bool
	failErr   error
	closed    atomic.Int32
}

func newFakeBreakerStore() *fakeBreakerStore {
	return &fakeBreakerStore{entries: map[fakeBreakerKey]time.Time{}}
}

func (f *fakeBreakerStore) SetError(err error) {
	f.mu.Lock()
	f.failErr = err
	f.mu.Unlock()
}

func (f *fakeBreakerStore) SetTruncated(truncated bool) {
	f.mu.Lock()
	f.truncated = truncated
	f.mu.Unlock()
}

func (f *fakeBreakerStore) SetOpen(_ context.Context, provider schemas.ModelProvider, model string, ttl time.Duration) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failErr != nil {
		return f.failErr
	}
	f.entries[fakeBreakerKey{provider: provider, model: model}] = time.Now().Add(ttl)
	return nil
}

func (f *fakeBreakerStore) SetClosed(_ context.Context, provider schemas.ModelProvider, model string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failErr != nil {
		return f.failErr
	}
	delete(f.entries, fakeBreakerKey{provider: provider, model: model})
	return nil
}

func (f *fakeBreakerStore) ListOpen(_ context.Context) ([]routing.OpenBreakerEntry, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failErr != nil {
		return nil, false, f.failErr
	}
	now := time.Now()
	out := make([]routing.OpenBreakerEntry, 0, len(f.entries))
	for k, exp := range f.entries {
		rem := exp.Sub(now)
		if rem <= 0 {
			delete(f.entries, k)
			continue
		}
		out = append(out, routing.OpenBreakerEntry{
			Provider:  k.provider,
			Model:     k.model,
			Remaining: rem,
		})
	}
	return out, f.truncated, nil
}

func (f *fakeBreakerStore) Close() error {
	f.closed.Add(1)
	return nil
}

func TestSharedBreaker_CrossReplicaPropagationAndRecovery(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		store := newFakeBreakerStore()
		cfg := routing.Config{
			Enabled: true,
			CircuitBreaker: routing.BreakerConfig{
				FailureThreshold: 2,
				Cooldown:         10 * time.Second,
				SyncInterval:     20 * time.Millisecond,
				ValkeyTimeout:    100 * time.Millisecond,
			},
		}

		replicaA, err := routing.New(cfg, discardLogger(), routing.WithBreakerStore(store))
		if err != nil {
			t.Fatalf("replicaA routing.New: %v", err)
		}
		t.Cleanup(func() { _ = replicaA.Cleanup() })

		replicaB, err := routing.New(cfg, discardLogger(), routing.WithBreakerStore(store))
		if err != nil {
			t.Fatalf("replicaB routing.New: %v", err)
		}
		t.Cleanup(func() { _ = replicaB.Cleanup() })

		if shared, _ := replicaA.Status()["valkey_shared"].(bool); !shared {
			t.Fatal("expected valkey_shared=true when BreakerStore is configured")
		}

		// Trip breaker Open on replicaA.
		replicaA.Tracker().RecordOutcome(schemas.OpenAI, "gpt-4o", 100*time.Millisecond, "upstream_5xx", false)
		replicaA.Tracker().RecordOutcome(schemas.OpenAI, "gpt-4o", 100*time.Millisecond, "upstream_5xx", false)
		if replicaA.Tracker().PeekState(schemas.OpenAI, "gpt-4o") != routing.StateOpen {
			t.Fatal("expected replicaA breaker to be open")
		}

		// replicaB observes the open circuit on its next 20ms sync tick.
		synctest.Sleep(20 * time.Millisecond)
		if got := replicaB.Tracker().PeekState(schemas.OpenAI, "gpt-4o"); got != routing.StateOpen {
			t.Fatalf("expected replicaB to observe open breaker, got state=%s", got)
		}
		if replicaB.Tracker().IsAvailable(schemas.OpenAI, "gpt-4o") {
			t.Fatal("replicaB must treat remotely opened circuit as unavailable")
		}

		// Close breaker on replicaA (simulated recovery) -> replicaB observes closure within sync ticks.
		var clockMu sync.Mutex
		nowA := time.Now().Add(15 * time.Second)
		replicaA.Tracker().SetClock(func() time.Time {
			clockMu.Lock()
			defer clockMu.Unlock()
			return nowA
		})
		ok, isProbe := replicaA.Tracker().Allow(schemas.OpenAI, "gpt-4o")
		if !ok || !isProbe {
			t.Fatalf("expected replicaA half-open probe allowed, got ok=%v probe=%v", ok, isProbe)
		}
		replicaA.Tracker().RecordOutcome(schemas.OpenAI, "gpt-4o", 30*time.Millisecond, "", true)

		synctest.Sleep(20 * time.Millisecond)
		if got := replicaB.Tracker().PeekState(schemas.OpenAI, "gpt-4o"); got != routing.StateClosed {
			t.Fatalf("expected replicaB to clear closed breaker, got state=%s", got)
		}
	})
}

func TestSharedBreaker_TruncatedSyncPreservesExistingRemoteOpenEntries(t *testing.T) {
	t.Parallel()

	t.Run("tracker_apply_remote_open_respects_truncated_flag", func(t *testing.T) {
		t.Parallel()
		var mu sync.Mutex
		now := time.Unix(1700000000, 0)
		tr := routing.NewTracker(routing.BreakerConfig{
			FailureThreshold: 2,
			Cooldown:         30 * time.Second,
		})
		tr.SetClock(func() time.Time {
			mu.Lock()
			defer mu.Unlock()
			return now
		})

		// Complete sync opens model-a and model-b remotely.
		tr.ApplyRemoteOpen([]routing.OpenBreakerEntry{
			{Provider: schemas.OpenAI, Model: "model-a", Remaining: 20 * time.Second},
			{Provider: schemas.OpenAI, Model: "model-b", Remaining: 10 * time.Second},
		}, false)
		if tr.PeekState(schemas.OpenAI, "model-a") != routing.StateOpen || tr.PeekState(schemas.OpenAI, "model-b") != routing.StateOpen {
			t.Fatal("expected model-a and model-b open after initial sync")
		}

		// Truncated sync returns only model-b (extended) and model-c, omitting model-a.
		// model-a MUST remain open; model-c MUST open; model-b MUST extend.
		mu.Lock()
		now = now.Add(5 * time.Second)
		mu.Unlock()
		tr.ApplyRemoteOpen([]routing.OpenBreakerEntry{
			{Provider: schemas.OpenAI, Model: "model-b", Remaining: 25 * time.Second},
			{Provider: schemas.OpenAI, Model: "model-c", Remaining: 15 * time.Second},
		}, true)

		if got := tr.PeekState(schemas.OpenAI, "model-a"); got != routing.StateOpen {
			t.Fatalf("truncated sync prematurely closed omitted remote breaker model-a: got %s", got)
		}
		if got := tr.PeekState(schemas.OpenAI, "model-b"); got != routing.StateOpen {
			t.Fatalf("expected model-b to remain open, got %s", got)
		}
		if got := tr.PeekState(schemas.OpenAI, "model-c"); got != routing.StateOpen {
			t.Fatalf("expected model-c opened from truncated batch, got %s", got)
		}

		// Advance 12s (t=+17s): model-b's extended 25s TTL is still open, whereas original 10s would have expired.
		mu.Lock()
		now = now.Add(12 * time.Second)
		mu.Unlock()
		if got := tr.PeekState(schemas.OpenAI, "model-b"); got != routing.StateOpen {
			t.Fatalf("expected extended model-b still open at t=+17s, got %s", got)
		}

		// A later complete (non-truncated) sync omitting model-a and model-c clears them cleanly.
		tr.ApplyRemoteOpen([]routing.OpenBreakerEntry{
			{Provider: schemas.OpenAI, Model: "model-b", Remaining: 10 * time.Second},
		}, false)
		if got := tr.PeekState(schemas.OpenAI, "model-a"); got != routing.StateClosed {
			t.Fatalf("expected model-a closed after complete sync omitted it, got %s", got)
		}
		if got := tr.PeekState(schemas.OpenAI, "model-c"); got != routing.StateClosed {
			t.Fatalf("expected model-c closed after complete sync omitted it, got %s", got)
		}
		if got := tr.PeekState(schemas.OpenAI, "model-b"); got != routing.StateOpen {
			t.Fatalf("expected model-b still open, got %s", got)
		}
	})

	t.Run("syncer_preserves_omitted_remote_open_breakers_when_store_reports_truncated", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			store := newFakeBreakerStore()
			_ = store.SetOpen(context.Background(), schemas.OpenAI, "model-a", 30*time.Second)
			_ = store.SetOpen(context.Background(), schemas.OpenAI, "model-b", 30*time.Second)

			p, err := routing.New(routing.Config{
				Enabled: true,
				CircuitBreaker: routing.BreakerConfig{
					FailureThreshold: 2,
					Cooldown:         30 * time.Second,
					SyncInterval:     15 * time.Millisecond,
					ValkeyTimeout:    100 * time.Millisecond,
				},
			}, discardLogger(), routing.WithBreakerStore(store))
			if err != nil {
				t.Fatalf("routing.New: %v", err)
			}
			t.Cleanup(func() { _ = p.Cleanup() })

			synctest.Wait()
			if p.Tracker().PeekState(schemas.OpenAI, "model-a") != routing.StateOpen ||
				p.Tracker().PeekState(schemas.OpenAI, "model-b") != routing.StateOpen {
				t.Fatal("expected the initial sync to open model-a and model-b")
			}

			// Simulate a truncated listing that omits model-a and includes a newly opened model-c.
			store.SetTruncated(true)
			_ = store.SetClosed(context.Background(), schemas.OpenAI, "model-a")
			_ = store.SetOpen(context.Background(), schemas.OpenAI, "model-c", 30*time.Second)

			synctest.Sleep(15 * time.Millisecond)
			if got := p.Tracker().PeekState(schemas.OpenAI, "model-c"); got != routing.StateOpen {
				t.Fatalf("expected truncated sync to open model-c, got %s", got)
			}
			if got := p.Tracker().PeekState(schemas.OpenAI, "model-a"); got != routing.StateOpen {
				t.Fatalf("truncated background sync must not wipe out omitted model-a, got %s", got)
			}
		})
	})
}

func TestSharedBreaker_GracefulLocalFallbackOnStoreErrors(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		store := newFakeBreakerStore()
		store.SetError(errors.New("valkey connection refused"))

		p, err := routing.New(routing.Config{
			Enabled: true,
			CircuitBreaker: routing.BreakerConfig{
				FailureThreshold: 2,
				Cooldown:         30 * time.Second,
				SyncInterval:     20 * time.Millisecond,
				ValkeyTimeout:    50 * time.Millisecond,
			},
		}, discardLogger(), routing.WithBreakerStore(store))
		if err != nil {
			t.Fatalf("routing.New: %v", err)
		}

		// Local circuit breaker must still trip and block traffic cleanly even when store fails.
		p.Tracker().RecordOutcome(schemas.OpenAI, "gpt-4o", 100*time.Millisecond, "upstream_5xx", false)
		p.Tracker().RecordOutcome(schemas.OpenAI, "gpt-4o", 100*time.Millisecond, "upstream_5xx", false)
		if p.Tracker().PeekState(schemas.OpenAI, "gpt-4o") != routing.StateOpen {
			t.Fatal("local breaker must still open when shared store errors")
		}
		if p.Tracker().IsAvailable(schemas.OpenAI, "gpt-4o") {
			t.Fatal("local open breaker must still reject traffic")
		}

		// The first poll and the open publish both fail.
		synctest.Wait()
		if errs, _ := p.Status()["valkey_errors"].(int64); errs != 2 {
			t.Fatalf("expected valkey_errors=2 on store failures, got %v", p.Status()["valkey_errors"])
		}

		if err := p.Cleanup(); err != nil {
			t.Fatalf("Cleanup: %v", err)
		}
		if store.closed.Load() != 1 {
			t.Fatalf("expected Cleanup to close store once, got %d", store.closed.Load())
		}
	})
}

func TestSharedBreaker_UnreachableValkeyURLDegradesCleanly(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		// Allocate and immediately close a local TCP port so dialing fails fast with ECONNREFUSED.
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen: %v", err)
		}
		addr := ln.Addr().String()
		_ = ln.Close()

		p, err := routing.New(routing.Config{
			Enabled: true,
			CircuitBreaker: routing.BreakerConfig{
				FailureThreshold: 1,
				Cooldown:         10 * time.Second,
				ValkeyURL:        "redis://" + addr + "/0",
				ValkeyPrefix:     "test:cb:",
				SyncInterval:     30 * time.Millisecond,
				ValkeyTimeout:    50 * time.Millisecond,
			},
		}, discardLogger())
		if err != nil {
			t.Fatalf("routing.New should succeed lazily even when Valkey is down: %v", err)
		}

		p.Tracker().RecordOutcome(schemas.OpenAI, "gpt-4o", 80*time.Millisecond, "upstream_5xx", false)
		if p.Tracker().PeekState(schemas.OpenAI, "gpt-4o") != routing.StateOpen {
			t.Fatal("local circuit breaker must open even when Valkey is unreachable")
		}

		synctest.Wait()
		if errs, _ := p.Status()["valkey_errors"].(int64); errs == 0 {
			t.Fatal("expected valkey_errors > 0 when Valkey is unreachable")
		}

		if err := p.Cleanup(); err != nil {
			t.Fatalf("Cleanup: %v", err)
		}
	})
}

func TestConfig_StrictYAMLDecodeSupportsAllRolloutShadowAndValkeyFields(t *testing.T) {
	t.Parallel()

	yamlDoc := []byte(`
plugins:
  routing:
    enabled: true
    max_chain: 4
    shadow:
      enabled: true
      allow_privacy_mirroring: true
      target_url: https://shadow.internal.test/v1/chat/completions
      model: shadow-global
      sample_rate: 0.25
      timeout: 3s
      max_concurrent: 16
      allow_http: false
      headers:
        X-Mirror: global
    presets:
      canary:
        models:
          - openai/gpt-4o
          - openai/gpt-4o-mini
        weights:
          - 0.9
          - 0.1
        sticky_by: header:X-Session-ID
        canary_guard:
          enabled: true
          min_samples: 25
          max_error_rate: 0.05
          max_latency: 4s
          cooldown: 2m
          auto_demote_only: true
        shadow:
          enabled: true
          allow_privacy_mirroring: true
          target_url: http://127.0.0.1:9000/v1/chat/completions
          model: canary-shadow
          sample_rate: 0.5
          timeout: 2s
          max_concurrent: 8
    circuit_breaker:
      failure_threshold: 3
      cooldown: 15s
      valkey_prefix: "custom:cb:"
      sync_interval: 1s
      valkey_timeout: 200ms
`)

	fileCfg, err := gateway.ParseConfigBytes(yamlDoc)
	if err != nil {
		t.Fatalf("ParseConfigBytes: %v", err)
	}
	var cfg routing.Config
	if err := (plugin.Deps{}).DecodeSection(fileCfg.Plugins["routing"], &cfg); err != nil {
		t.Fatalf("DecodeSection: %v", err)
	}
	p, err := routing.New(cfg, discardLogger())
	if err != nil {
		t.Fatalf("routing.New: %v", err)
	}
	if err := p.Cleanup(); err != nil {
		t.Fatalf("Cleanup: %v", err)
	}
}
