package routing_test

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"strconv"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/maximhq/bifrost/core/schemas"
	"go.opentelemetry.io/otel/attribute"

	"github.com/ahmedabdou14/o2router/gateway"
	"github.com/ahmedabdou14/o2router/internal/metrictest"
	"github.com/ahmedabdou14/o2router/plugins/routing"
	"github.com/ahmedabdou14/o2router/testkit"
)

func TestCircuitBreaker_ClosedOpenHalfOpenClosed(t *testing.T) {
	t.Parallel()
	now := time.Unix(1700000000, 0)
	tr := routing.NewTracker(routing.BreakerConfig{
		FailureThreshold:  2,
		Cooldown:          10 * time.Second,
		HalfOpenMaxProbes: 1,
		EWMAAlpha:         0.5,
	})
	tr.SetClock(func() time.Time { return now })

	if ok, _ := tr.Allow(schemas.OpenAI, "gpt-4o"); !ok {
		t.Fatal("new circuit should allow traffic")
	}

	// Two consecutive failures trip the circuit Open.
	tr.RecordOutcome(schemas.OpenAI, "gpt-4o", 120*time.Millisecond, "upstream_5xx", false)
	if tr.PeekState(schemas.OpenAI, "gpt-4o") != routing.StateClosed {
		t.Fatal("should still be closed after 1 failure")
	}
	tr.RecordOutcome(schemas.OpenAI, "gpt-4o", 150*time.Millisecond, "upstream_5xx", false)
	if tr.PeekState(schemas.OpenAI, "gpt-4o") != routing.StateOpen {
		t.Fatal("should be open after 2 consecutive failures")
	}
	if ok, _ := tr.Allow(schemas.OpenAI, "gpt-4o"); ok {
		t.Fatal("open circuit should reject before cooldown")
	}

	// Advance past cooldown -> Half-Open allows exactly 1 probe.
	now = now.Add(11 * time.Second)
	ok1, probe1 := tr.Allow(schemas.OpenAI, "gpt-4o")
	if !ok1 || !probe1 {
		t.Fatalf("expected probe allowed after cooldown, got ok=%v probe=%v", ok1, probe1)
	}
	if ok2, _ := tr.Allow(schemas.OpenAI, "gpt-4o"); ok2 {
		t.Fatal("half-open circuit should reject concurrent second probe")
	}

	// Probe succeeds -> circuit closes.
	tr.RecordOutcome(schemas.OpenAI, "gpt-4o", 40*time.Millisecond, "", true)
	if tr.PeekState(schemas.OpenAI, "gpt-4o") != routing.StateClosed {
		t.Fatal("successful probe should close circuit")
	}
}

func TestRoutingPlugin_ModelsFallbackPresetZDRAndCircuitTrip(t *testing.T) {
	t.Parallel()
	rec := metrictest.New(t)
	var mu sync.Mutex
	var attempted []string

	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req map[string]any
		_ = json.NewDecoder(r.Body).Decode(&req)
		model, _ := req["model"].(string)
		mu.Lock()
		attempted = append(attempted, model)
		mu.Unlock()
		if model == "gpt-4o" {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"error":{"message":"overloaded","type":"server_error"}}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id":      "chatcmpl-fallback",
			"object":  "chat.completion",
			"created": 1700000000,
			"model":   model,
			"choices": []map[string]any{{
				"index":         0,
				"message":       map[string]any{"role": "assistant", "content": "served by " + model},
				"finish_reason": "stop",
			}},
			"usage": map[string]any{"prompt_tokens": 5, "completion_tokens": 3, "total_tokens": 8},
		})
	})

	p, err := routing.New(routing.Config{
		Enabled:                    true,
		ZeroDataRetentionProviders: []string{"openai"},
		Presets: map[string]routing.Preset{
			"fast": {
				Models: []string{"openai/gpt-4o", "openai/fallback-model"},
			},
		},
		CircuitBreaker: routing.BreakerConfig{
			FailureThreshold: 1,
			Cooldown:         time.Minute,
		},
	}, slog.New(slog.NewTextHandler(io.Discard, nil)), routing.WithMeter(rec))
	if err != nil {
		t.Fatalf("routing.New: %v", err)
	}

	h := testkit.Start(t, upstream,
		gateway.WithPlugin(p, schemas.PluginPlacementPreBuiltin, -300),
	)

	// 1. @preset/fast tries gpt-4o (503 -> trips breaker), falls back to fallback-model (200).
	body1 := []byte(`{"model":"@preset/fast","messages":[{"role":"user","content":"hi"}]}`)
	resp1 := h.Do("POST", "/v1/chat/completions", map[string]string{"Content-Type": "application/json"}, body1)
	if resp1.StatusCode() != 200 {
		t.Fatalf("expected 200 after fallback, got %d: %s", resp1.StatusCode(), string(resp1.Body()))
	}
	if !jsonContains(resp1.Body(), "served by fallback-model") {
		t.Fatalf("expected fallback-model answer, got %s", string(resp1.Body()))
	}

	// 2. Second request via models: [...] skips circuit-broken gpt-4o and goes straight to fallback-model!
	mu.Lock()
	attempted = nil
	mu.Unlock()

	body2 := []byte(`{"models":["openai/gpt-4o","openai/fallback-model"],"provider":{"data_collection":"deny"},"messages":[{"role":"user","content":"second"}]}`)
	resp2 := h.Do("POST", "/v1/chat/completions", map[string]string{"Content-Type": "application/json"}, body2)
	if resp2.StatusCode() != 200 {
		t.Fatalf("expected 200 skipping open circuit, got %d: %s", resp2.StatusCode(), string(resp2.Body()))
	}
	mu.Lock()
	gotAttempted := append([]string(nil), attempted...)
	mu.Unlock()
	if len(gotAttempted) != 1 || gotAttempted[0] != "fallback-model" {
		t.Fatalf("expected open circuit gpt-4o to be skipped, got attempts=%v", gotAttempted)
	}

	// 3. Request naming only a non-ZDR provider with data_collection: deny fails cleanly with 400.
	body3 := []byte(`{"model":"openai/fallback-model","provider":{"ignore":["openai"]},"messages":[{"role":"user","content":"blocked"}]}`)
	resp3 := h.Do("POST", "/v1/chat/completions", map[string]string{"Content-Type": "application/json"}, body3)
	if resp3.StatusCode() != 400 {
		t.Fatalf("expected 400 when all providers ignored, got %d: %s", resp3.StatusCode(), string(resp3.Body()))
	}
	rec.Sum(t, "o2router.routing.rewrites", "{request}", 1, attribute.String("kind", "fallback"))
	rec.Sum(t, "o2router.routing.breaker.trips", "{transition}", 1)
}

func TestCircuitBreaker_IsAvailableAndReleaseProbe(t *testing.T) {
	t.Parallel()
	var mu sync.Mutex
	now := time.Unix(1700000000, 0)
	tr := routing.NewTracker(routing.BreakerConfig{
		FailureThreshold:  2,
		Cooldown:          10 * time.Second,
		HalfOpenMaxProbes: 1,
	})
	tr.SetClock(func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	})

	if !tr.IsAvailable(schemas.OpenAI, "gpt-4o") {
		t.Fatal("new endpoint should be available")
	}

	// Trip circuit open.
	tr.RecordOutcome(schemas.OpenAI, "gpt-4o", 50*time.Millisecond, "upstream_5xx", false)
	tr.RecordOutcome(schemas.OpenAI, "gpt-4o", 50*time.Millisecond, "upstream_5xx", false)
	if tr.IsAvailable(schemas.OpenAI, "gpt-4o") {
		t.Fatal("open circuit before cooldown should not be available")
	}

	// Advance past cooldown: IsAvailable must stay read-only and never reserve probe slots.
	mu.Lock()
	now = now.Add(11 * time.Second)
	mu.Unlock()
	for range 5 {
		if !tr.IsAvailable(schemas.OpenAI, "gpt-4o") {
			t.Fatal("open circuit after cooldown should be available without leaking probe slots")
		}
	}

	ok, isProbe := tr.Allow(schemas.OpenAI, "gpt-4o")
	if !ok || !isProbe {
		t.Fatalf("expected Allow to reserve first half-open probe, got ok=%v isProbe=%v", ok, isProbe)
	}
	if tr.IsAvailable(schemas.OpenAI, "gpt-4o") {
		t.Fatal("half-open circuit with in-flight probe at cap should not be available")
	}

	// Releasing probe frees the slot without closing circuit, resetting failures, or adding samples.
	tr.ReleaseProbe(schemas.OpenAI, "gpt-4o")
	tr.ReleaseProbe(schemas.OpenAI, "gpt-4o") // extra release must clamp at 0
	if got := tr.PeekState(schemas.OpenAI, "gpt-4o"); got != routing.StateHalfOpen {
		t.Fatalf("expected state half_open after ReleaseProbe, got %s", got)
	}
	if _, _, samples := tr.Stats(schemas.OpenAI, "gpt-4o"); samples != 2 {
		t.Fatalf("expected samples to remain 2 after ReleaseProbe, got %d", samples)
	}
	snaps := tr.Snapshot()
	if len(snaps) != 1 || snaps[0].ConsecutiveFailures != 2 {
		t.Fatalf("expected consecutive failures preserved at 2, got %+v", snaps)
	}
	if !tr.IsAvailable(schemas.OpenAI, "gpt-4o") {
		t.Fatal("endpoint should be available again after ReleaseProbe")
	}

	// Next probe succeeds in acquiring the single slot and still blocks concurrent second probe.
	ok, isProbe = tr.Allow(schemas.OpenAI, "gpt-4o")
	if !ok || !isProbe {
		t.Fatalf("expected second Allow after ReleaseProbe to reserve probe, got ok=%v isProbe=%v", ok, isProbe)
	}
	if ok2, _ := tr.Allow(schemas.OpenAI, "gpt-4o"); ok2 {
		t.Fatal("clamped ReleaseProbe must not allow concurrent second probe")
	}
}

func TestCircuitBreaker_MaxEndpointsEviction(t *testing.T) {
	t.Parallel()

	t.Run("caps_cardinality_and_prefers_oldest_closed_inactive", func(t *testing.T) {
		t.Parallel()
		var mu sync.Mutex
		now := time.Unix(1700000000, 0)
		tr := routing.NewTracker(routing.BreakerConfig{
			FailureThreshold: 1,
			Cooldown:         time.Minute,
			MaxEndpoints:     3,
		})
		tr.SetClock(func() time.Time {
			mu.Lock()
			defer mu.Unlock()
			return now
		})
		advance := func() {
			mu.Lock()
			now = now.Add(time.Second)
			mu.Unlock()
		}

		// Open endpoint is oldest overall (t=0); two closed endpoints at t=1 and t=2.
		tr.RecordOutcome(schemas.OpenAI, "open-oldest", 10*time.Millisecond, "upstream_5xx", false)
		advance()
		tr.RecordOutcome(schemas.OpenAI, "closed-older", 10*time.Millisecond, "", false)
		advance()
		tr.RecordOutcome(schemas.OpenAI, "closed-newer", 10*time.Millisecond, "", false)
		advance()

		// Inserting a 4th endpoint must evict closed-older (preferring closed over open-oldest).
		tr.RecordOutcome(schemas.OpenAI, "closed-newest", 10*time.Millisecond, "", false)
		snaps := tr.Snapshot()
		if len(snaps) != 3 {
			t.Fatalf("expected 3 tracked endpoints, got %d", len(snaps))
		}
		models := map[string]routing.BreakerState{}
		for _, s := range snaps {
			models[s.Model] = s.State
		}
		if _, exists := models["closed-older"]; exists {
			t.Fatalf("expected closed-older to be evicted, got %+v", models)
		}
		if models["open-oldest"] != routing.StateOpen {
			t.Fatalf("expected open-oldest preserved as open, got %+v", models)
		}

		// Recording many distinct user-supplied model names never exceeds MaxEndpoints.
		for i := range 25 {
			advance()
			tr.RecordOutcome(schemas.OpenAI, "user-model-"+strconv.Itoa(i), 10*time.Millisecond, "", false)
			if got := len(tr.Snapshot()); got > 3 {
				t.Fatalf("endpoints map grew to %d > max 3", got)
			}
		}
	})

	t.Run("falls_back_to_oldest_inactive_and_protects_in_flight_probes", func(t *testing.T) {
		t.Parallel()
		var mu sync.Mutex
		now := time.Unix(1700000000, 0)
		tr := routing.NewTracker(routing.BreakerConfig{
			FailureThreshold:  1,
			Cooldown:          10 * time.Second,
			HalfOpenMaxProbes: 1,
			MaxEndpoints:      3,
		})
		tr.SetClock(func() time.Time {
			mu.Lock()
			defer mu.Unlock()
			return now
		})
		advance := func(d time.Duration) {
			mu.Lock()
			now = now.Add(d)
			mu.Unlock()
		}

		// Create 3 open endpoints; turn probe-active into an active half-open probe.
		tr.RecordOutcome(schemas.OpenAI, "probe-active", 10*time.Millisecond, "upstream_5xx", false)
		advance(15 * time.Second)
		if ok, probe := tr.Allow(schemas.OpenAI, "probe-active"); !ok || !probe {
			t.Fatalf("expected probe-active to acquire probe, got ok=%v probe=%v", ok, probe)
		}
		advance(time.Second)
		tr.RecordOutcome(schemas.OpenAI, "open-older", 10*time.Millisecond, "upstream_5xx", false)
		advance(time.Second)
		tr.RecordOutcome(schemas.OpenAI, "open-newer", 10*time.Millisecond, "upstream_5xx", false)
		advance(time.Second)

		// No closed endpoints exist; must skip active probe and evict open-older.
		tr.RecordOutcome(schemas.OpenAI, "new-model", 10*time.Millisecond, "", false)
		models := map[string]bool{}
		for _, s := range tr.Snapshot() {
			models[s.Model] = true
		}
		if len(models) != 3 || !models["probe-active"] || models["open-older"] || !models["open-newer"] || !models["new-model"] {
			t.Fatalf("unexpected endpoints after fallback eviction: %+v", models)
		}
	})

	t.Run("does_not_overflow_when_all_endpoints_probing", func(t *testing.T) {
		t.Parallel()
		var mu sync.Mutex
		now := time.Unix(1700000000, 0)
		tr := routing.NewTracker(routing.BreakerConfig{
			FailureThreshold:  1,
			Cooldown:          5 * time.Second,
			HalfOpenMaxProbes: 1,
			MaxEndpoints:      1,
		})
		tr.SetClock(func() time.Time {
			mu.Lock()
			defer mu.Unlock()
			return now
		})

		tr.RecordOutcome(schemas.OpenAI, "only-probe", 10*time.Millisecond, "upstream_5xx", false)
		mu.Lock()
		now = now.Add(10 * time.Second)
		mu.Unlock()
		if ok, probe := tr.Allow(schemas.OpenAI, "only-probe"); !ok || !probe {
			t.Fatalf("expected probe slot acquired, got ok=%v probe=%v", ok, probe)
		}

		tr.RecordOutcome(schemas.OpenAI, "untracked-model", 10*time.Millisecond, "", false)
		snaps := tr.Snapshot()
		if len(snaps) != 1 || snaps[0].Model != "only-probe" {
			t.Fatalf("expected active probe preserved and cap respected, got %+v", snaps)
		}
	})
}

func TestRoutingPlugin_NoProbeLeakForTruncatedOrUnusedFallbacks(t *testing.T) {
	t.Parallel()

	t.Run("allow_fallbacks_false_and_unused_fallback_do_not_leak_probes", func(t *testing.T) {
		t.Parallel()
		var nowMu sync.Mutex
		now := time.Unix(1700000000, 0)

		upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var req map[string]any
			_ = json.NewDecoder(r.Body).Decode(&req)
			model, _ := req["model"].(string)
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":      "chatcmpl-ok",
				"object":  "chat.completion",
				"created": 1700000000,
				"model":   model,
				"choices": []map[string]any{{
					"index":         0,
					"message":       map[string]any{"role": "assistant", "content": "served by " + model},
					"finish_reason": "stop",
				}},
			})
		})

		p, err := routing.New(routing.Config{
			Enabled: true,
			CircuitBreaker: routing.BreakerConfig{
				FailureThreshold:  1,
				Cooldown:          10 * time.Second,
				HalfOpenMaxProbes: 1,
			},
		}, slog.New(slog.NewTextHandler(io.Discard, nil)))
		if err != nil {
			t.Fatalf("routing.New: %v", err)
		}
		p.Tracker().SetClock(func() time.Time {
			nowMu.Lock()
			defer nowMu.Unlock()
			return now
		})

		// Trip fallback-model open, then advance past cooldown so it is half-open eligible.
		p.Tracker().RecordOutcome(schemas.OpenAI, "fallback-model", 50*time.Millisecond, "upstream_5xx", false)
		nowMu.Lock()
		now = now.Add(15 * time.Second)
		nowMu.Unlock()

		h := testkit.Start(t, upstream,
			gateway.WithPlugin(p, schemas.PluginPlacementPreBuiltin, -300),
		)

		// 1. allow_fallbacks=false truncates fallback-model in PreRequestHook -> must not leak probe.
		body1 := []byte(`{"models":["openai/gpt-4o","openai/fallback-model"],"provider":{"allow_fallbacks":false},"messages":[{"role":"user","content":"hi"}]}`)
		resp1 := h.Do("POST", "/v1/chat/completions", map[string]string{"Content-Type": "application/json"}, body1)
		if resp1.StatusCode() != http.StatusOK {
			t.Fatalf("expected 200, got %d: %s", resp1.StatusCode(), string(resp1.Body()))
		}
		if !p.Tracker().IsAvailable(schemas.OpenAI, "fallback-model") {
			t.Fatal("allow_fallbacks=false leaked half-open probe on truncated fallback-model")
		}

		// 2. allow_fallbacks=true with healthy primary leaves fallback-model unused -> must not leak probe.
		body2 := []byte(`{"models":["openai/gpt-4o","openai/fallback-model"],"messages":[{"role":"user","content":"hi again"}]}`)
		resp2 := h.Do("POST", "/v1/chat/completions", map[string]string{"Content-Type": "application/json"}, body2)
		if resp2.StatusCode() != http.StatusOK {
			t.Fatalf("expected 200, got %d: %s", resp2.StatusCode(), string(resp2.Body()))
		}
		if !p.Tracker().IsAvailable(schemas.OpenAI, "fallback-model") {
			t.Fatal("unused fallback candidate leaked half-open probe on fallback-model")
		}

		// Verify the single probe slot can still be acquired on demand.
		ok, isProbe := p.Tracker().Allow(schemas.OpenAI, "fallback-model")
		if !ok || !isProbe {
			t.Fatalf("expected fallback-model probe slot to remain free, got ok=%v isProbe=%v", ok, isProbe)
		}
		p.Tracker().ReleaseProbe(schemas.OpenAI, "fallback-model")
	})

	t.Run("pre_llm_short_circuit_respects_allow_fallbacks_and_releases_unrecorded_prev_probe", func(t *testing.T) {
		t.Parallel()
		var nowMu sync.Mutex
		now := time.Unix(1700000000, 0)

		p, err := routing.New(routing.Config{
			Enabled: true,
			CircuitBreaker: routing.BreakerConfig{
				FailureThreshold:  1,
				Cooldown:          10 * time.Second,
				HalfOpenMaxProbes: 1,
			},
		}, slog.New(slog.NewTextHandler(io.Discard, nil)))
		if err != nil {
			t.Fatalf("routing.New: %v", err)
		}
		p.Tracker().SetClock(func() time.Time {
			nowMu.Lock()
			defer nowMu.Unlock()
			return now
		})

		// Make primary half-open eligible.
		p.Tracker().RecordOutcome(schemas.OpenAI, "primary", 50*time.Millisecond, "upstream_5xx", false)
		nowMu.Lock()
		now = now.Add(15 * time.Second)
		nowMu.Unlock()

		// Request A allows fallbacks; PreRequestHook sees primary available via read-only IsAvailable.
		ctxA := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
		reqA := &schemas.BifrostRequest{
			RequestType: schemas.ChatCompletionRequest,
			ChatRequest: &schemas.BifrostChatRequest{
				Provider:  schemas.OpenAI,
				Model:     "primary",
				Fallbacks: []schemas.Fallback{{Provider: schemas.OpenAI, Model: "secondary"}},
			},
		}
		if err := p.PreRequestHook(ctxA, reqA); err != nil {
			t.Fatalf("PreRequestHook A: %v", err)
		}

		// Request B enters PreLLMHook first and claims primary's single probe slot.
		ctxB := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
		reqB := &schemas.BifrostRequest{
			RequestType: schemas.ChatCompletionRequest,
			ChatRequest: &schemas.BifrostChatRequest{
				Provider: schemas.OpenAI,
				Model:    "primary",
			},
		}
		if _, sc, err := p.PreLLMHook(ctxB, reqB); err != nil || sc != nil {
			t.Fatalf("PreLLMHook B expected probe admission, got sc=%v err=%v", sc, err)
		}

		// Request A now enters PreLLMHook for primary -> must 503 circuit_open with AllowFallbacks=true.
		_, scA, err := p.PreLLMHook(ctxA, reqA)
		if err != nil || scA == nil || scA.Error == nil {
			t.Fatalf("expected PreLLMHook A short-circuit, got sc=%v err=%v", scA, err)
		}
		if scA.Error.StatusCode == nil || *scA.Error.StatusCode != http.StatusServiceUnavailable {
			t.Fatalf("expected 503 status, got %v", scA.Error.StatusCode)
		}
		if scA.Error.AllowFallbacks == nil || !*scA.Error.AllowFallbacks {
			t.Fatalf("expected AllowFallbacks=true so Bifrost advances to fallback, got %v", scA.Error.AllowFallbacks)
		}

		// Request C explicitly sets allow_fallbacks=false -> PreLLMHook 503 must set AllowFallbacks=false.
		ctxC := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
		httpReqC := &schemas.HTTPRequest{
			Body: []byte(`{"model":"openai/primary","provider":{"allow_fallbacks":false},"messages":[{"role":"user","content":"hi"}]}`),
		}
		if resp, err := p.HTTPTransportPreHook(ctxC, httpReqC); err != nil || resp != nil {
			t.Fatalf("HTTPTransportPreHook C: resp=%v err=%v", resp, err)
		}
		reqC := &schemas.BifrostRequest{
			RequestType: schemas.ChatCompletionRequest,
			ChatRequest: &schemas.BifrostChatRequest{
				Provider: schemas.OpenAI,
				Model:    "primary",
			},
		}
		_, scC, err := p.PreLLMHook(ctxC, reqC)
		if err != nil || scC == nil || scC.Error == nil {
			t.Fatalf("expected PreLLMHook C short-circuit, got sc=%v err=%v", scC, err)
		}
		if scC.Error.AllowFallbacks == nil || *scC.Error.AllowFallbacks {
			t.Fatalf("expected AllowFallbacks=false when caller forbade fallbacks, got %v", scC.Error.AllowFallbacks)
		}

		// If Request B enters PreLLMHook for a fallback without PostLLMHook running on primary,
		// primary's previous unrecorded probe slot must be released safely.
		reqBFallback := &schemas.BifrostRequest{
			RequestType: schemas.ChatCompletionRequest,
			ChatRequest: &schemas.BifrostChatRequest{
				Provider: schemas.OpenAI,
				Model:    "secondary",
			},
		}
		if _, sc, err := p.PreLLMHook(ctxB, reqBFallback); err != nil || sc != nil {
			t.Fatalf("PreLLMHook B fallback: sc=%v err=%v", sc, err)
		}
		if !p.Tracker().IsAvailable(schemas.OpenAI, "primary") {
			t.Fatal("expected previous unrecorded probe on primary to be released on fallback PreLLMHook")
		}
		if got := p.Tracker().PeekState(schemas.OpenAI, "primary"); got != routing.StateHalfOpen {
			t.Fatalf("expected primary to remain half_open, got %s", got)
		}
	})
}

func TestRoutingPlugin_CancelledHalfOpenProbeRemainsHalfOpen(t *testing.T) {
	t.Parallel()

	newHalfOpenPlugin := func(t *testing.T) *routing.Plugin {
		t.Helper()
		var mu sync.Mutex
		now := time.Unix(1700000000, 0)
		p, err := routing.New(routing.Config{
			Enabled: true,
			CircuitBreaker: routing.BreakerConfig{
				FailureThreshold:  1,
				Cooldown:          10 * time.Second,
				HalfOpenMaxProbes: 1,
			},
		}, slog.New(slog.NewTextHandler(io.Discard, nil)))
		if err != nil {
			t.Fatalf("routing.New: %v", err)
		}
		p.Tracker().SetClock(func() time.Time {
			mu.Lock()
			defer mu.Unlock()
			return now
		})
		p.Tracker().RecordOutcome(schemas.OpenAI, "gpt-4o", 40*time.Millisecond, "upstream_5xx", false)
		mu.Lock()
		now = now.Add(15 * time.Second)
		mu.Unlock()
		return p
	}

	t.Run("request_cancelled_error_releases_probe_and_stays_half_open", func(t *testing.T) {
		t.Parallel()
		p := newHalfOpenPlugin(t)
		ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
		req := &schemas.BifrostRequest{
			RequestType: schemas.ChatCompletionRequest,
			ChatRequest: &schemas.BifrostChatRequest{Provider: schemas.OpenAI, Model: "gpt-4o"},
		}
		if _, sc, err := p.PreLLMHook(ctx, req); err != nil || sc != nil {
			t.Fatalf("PreLLMHook: sc=%v err=%v", sc, err)
		}
		if p.Tracker().IsAvailable(schemas.OpenAI, "gpt-4o") {
			t.Fatal("expected probe slot occupied while in-flight")
		}

		cancelErr := &schemas.BifrostError{
			StatusCode: new(499),
			Error: &schemas.ErrorField{
				Type:    new(schemas.RequestCancelled),
				Message: "client cancelled",
			},
		}
		if _, _, err := p.PostLLMHook(ctx, nil, cancelErr); err != nil {
			t.Fatalf("PostLLMHook: %v", err)
		}

		if got := p.Tracker().PeekState(schemas.OpenAI, "gpt-4o"); got != routing.StateHalfOpen {
			t.Fatalf("cancelled probe must leave circuit half_open, got %s", got)
		}
		if _, _, samples := p.Tracker().Stats(schemas.OpenAI, "gpt-4o"); samples != 1 {
			t.Fatalf("cancelled probe must not record a sample, got samples=%d", samples)
		}
		if !p.Tracker().IsAvailable(schemas.OpenAI, "gpt-4o") {
			t.Fatal("cancelled probe must release its probe slot")
		}
	})

	t.Run("cancelled_context_releases_probe_and_stays_half_open", func(t *testing.T) {
		t.Parallel()
		p := newHalfOpenPlugin(t)
		parent, cancel := context.WithCancel(context.Background())
		ctx := schemas.NewBifrostContext(parent, schemas.NoDeadline)
		req := &schemas.BifrostRequest{
			RequestType: schemas.ChatCompletionRequest,
			ChatRequest: &schemas.BifrostChatRequest{Provider: schemas.OpenAI, Model: "gpt-4o"},
		}
		if _, sc, err := p.PreLLMHook(ctx, req); err != nil || sc != nil {
			t.Fatalf("PreLLMHook: sc=%v err=%v", sc, err)
		}
		cancel()

		if _, _, err := p.PostLLMHook(ctx, nil, &schemas.BifrostError{StatusCode: new(499)}); err != nil {
			t.Fatalf("PostLLMHook: %v", err)
		}
		if got := p.Tracker().PeekState(schemas.OpenAI, "gpt-4o"); got != routing.StateHalfOpen {
			t.Fatalf("ctx-cancelled probe must leave circuit half_open, got %s", got)
		}
		if _, _, samples := p.Tracker().Stats(schemas.OpenAI, "gpt-4o"); samples != 1 {
			t.Fatalf("ctx-cancelled probe must not record a sample, got samples=%d", samples)
		}
		if !p.Tracker().IsAvailable(schemas.OpenAI, "gpt-4o") {
			t.Fatal("ctx-cancelled probe must release its probe slot")
		}
	})

	t.Run("non_probe_cancelled_attempt_ignored", func(t *testing.T) {
		t.Parallel()
		p := newHalfOpenPlugin(t)
		ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
		req := &schemas.BifrostRequest{
			RequestType: schemas.ChatCompletionRequest,
			ChatRequest: &schemas.BifrostChatRequest{Provider: schemas.OpenAI, Model: "healthy-model"},
		}
		if _, sc, err := p.PreLLMHook(ctx, req); err != nil || sc != nil {
			t.Fatalf("PreLLMHook: sc=%v err=%v", sc, err)
		}
		cancelErr := &schemas.BifrostError{
			Type: new(schemas.RequestCancelled),
		}
		if _, _, err := p.PostLLMHook(ctx, nil, cancelErr); err != nil {
			t.Fatalf("PostLLMHook: %v", err)
		}
		if _, _, samples := p.Tracker().Stats(schemas.OpenAI, "healthy-model"); samples != 0 {
			t.Fatalf("cancelled non-probe must not update health stats, got samples=%d", samples)
		}
	})

	t.Run("abandoned_stream_probe_releases_slot_on_root_cancel", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			p := newHalfOpenPlugin(t)
			parent, cancel := context.WithCancel(t.Context())
			ctx := schemas.NewBifrostContext(parent, schemas.NoDeadline)
			req := &schemas.BifrostRequest{
				RequestType: schemas.ChatCompletionStreamRequest,
				ChatRequest: &schemas.BifrostChatRequest{Provider: schemas.OpenAI, Model: "gpt-4o"},
			}
			if _, sc, err := p.PreLLMHook(ctx, req); err != nil || sc != nil {
				t.Fatalf("PreLLMHook: sc=%v err=%v", sc, err)
			}
			if p.Tracker().IsAvailable(schemas.OpenAI, "gpt-4o") {
				t.Fatal("expected stream probe slot occupied")
			}
			cancel()
			synctest.Wait()

			if !p.Tracker().IsAvailable(schemas.OpenAI, "gpt-4o") {
				t.Fatal("abandoned stream probe must release its slot")
			}
			if got := p.Tracker().PeekState(schemas.OpenAI, "gpt-4o"); got != routing.StateHalfOpen {
				t.Fatalf("abandoned stream probe must keep circuit half_open, got %s", got)
			}
		})
	})
}

func TestRoutingPlugin_RejectsAmbiguousRoutingMembers(t *testing.T) {
	t.Parallel()

	p, err := routing.New(routing.Config{Enabled: true}, discardLogger())
	if err != nil {
		t.Fatalf("routing.New: %v", err)
	}
	cases := []struct {
		name   string
		body   string
		reject bool
	}{
		{name: "duplicate_models", body: `{"models":["openai/a"],"models":["openai/b"]}`, reject: true},
		{name: "case_variant_provider", body: `{"models":["openai/a"],"Provider":{"only":["x"]}}`, reject: true},
		{name: "nested_duplicate", body: `{"models":["openai/a"],"metadata":{"k":1,"k":2}}`, reject: true},
		{name: "trailing_data", body: `{"models":["openai/a"]} {}`, reject: true},
		{name: "lone_surrogate_and_invalid_utf8", body: "{\"models\":[\"openai/a\"],\"user\":\"\x5cud83d \xff\"}"},
		{name: "not_an_object", body: `--boundary "provider" @preset/x`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
			req := &schemas.HTTPRequest{Method: http.MethodPost, Body: []byte(tc.body)}
			resp, err := p.HTTPTransportPreHook(ctx, req)
			if err != nil {
				t.Fatalf("HTTPTransportPreHook: %v", err)
			}
			if !tc.reject {
				if resp != nil {
					t.Fatalf("expected the body to pass, got %d: %s", resp.StatusCode, resp.Body)
				}
				return
			}
			var body struct {
				Error struct {
					Code string `json:"code"`
				} `json:"error"`
			}
			if resp == nil || resp.StatusCode != http.StatusBadRequest || json.Unmarshal(resp.Body, &body) != nil || body.Error.Code != "invalid_request" {
				t.Fatalf("expected 400 invalid_request, got %+v", resp)
			}
		})
	}
}

func TestRoutingPlugin_RateLimitRetryHintSizesCooldown(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name       string
		status     int
		retryAfter int64
		want       time.Duration
	}{
		{name: "429_with_hint", status: http.StatusTooManyRequests, retryAfter: 2000, want: 2 * time.Second},
		{name: "429_without_hint", status: http.StatusTooManyRequests, want: 30 * time.Second},
		{name: "503_hint_ignored", status: http.StatusServiceUnavailable, retryAfter: 2000, want: 30 * time.Second},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			p, err := routing.New(routing.Config{
				Enabled: true,
				CircuitBreaker: routing.BreakerConfig{
					FailureThreshold: 1,
					Cooldown:         30 * time.Second,
				},
			}, discardLogger())
			if err != nil {
				t.Fatalf("routing.New: %v", err)
			}
			now := time.Unix(1700000000, 0)
			p.Tracker().SetClock(func() time.Time { return now })

			ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
			req := &schemas.BifrostRequest{
				RequestType: schemas.ChatCompletionRequest,
				ChatRequest: &schemas.BifrostChatRequest{Provider: schemas.OpenAI, Model: "gpt-4o"},
			}
			if _, sc, err := p.PreLLMHook(ctx, req); err != nil || sc != nil {
				t.Fatalf("PreLLMHook: sc=%v err=%v", sc, err)
			}
			upstreamErr := &schemas.BifrostError{
				StatusCode: new(tc.status),
				Error:      &schemas.ErrorField{Message: "upstream refused"},
			}
			upstreamErr.ExtraFields.RetryAfter = tc.retryAfter
			if _, _, err := p.PostLLMHook(ctx, nil, upstreamErr); err != nil {
				t.Fatalf("PostLLMHook: %v", err)
			}

			snap := p.Tracker().Snapshot()
			if len(snap) != 1 || snap[0].OpenedUntil == nil {
				t.Fatalf("expected one open endpoint, got %+v", snap)
			}
			if got := snap[0].OpenedUntil.Sub(now); got != tc.want {
				t.Fatalf("breaker open for %v, want %v", got, tc.want)
			}
		})
	}
}

func TestRoutingPlugin_RecordsDecisionInRoutingEngineLogs(t *testing.T) {
	t.Parallel()

	p, err := routing.New(routing.Config{
		Enabled:        true,
		Presets:        map[string]routing.Preset{"fast": {Models: []string{"openai/a", "openai/b"}}},
		CircuitBreaker: routing.BreakerConfig{FailureThreshold: 1},
	}, discardLogger())
	if err != nil {
		t.Fatalf("routing.New: %v", err)
	}
	p.Tracker().RecordOutcome(schemas.OpenAI, "a", time.Millisecond, "upstream_5xx", false)

	ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
	hreq := &schemas.HTTPRequest{Method: http.MethodPost, Body: []byte(`{"model":"@preset/fast","messages":[]}`)}
	if resp, err := p.HTTPTransportPreHook(ctx, hreq); err != nil || resp != nil {
		t.Fatalf("HTTPTransportPreHook: resp=%v err=%v", resp, err)
	}
	req := &schemas.BifrostRequest{
		RequestType: schemas.ChatCompletionRequest,
		ChatRequest: &schemas.BifrostChatRequest{Provider: schemas.OpenAI, Model: "a"},
	}
	if err := p.PreRequestHook(ctx, req); err != nil {
		t.Fatalf("PreRequestHook: %v", err)
	}

	logs := ctx.GetRoutingEngineLogs()
	if len(logs) != 1 || logs[0].Engine != "o2router-routing" ||
		logs[0].Message != "Preset fast: Routed to openai/b; skipped circuit-open openai/a" {
		t.Fatalf("unexpected routing engine logs: %+v", logs)
	}
	if engines, _ := ctx.Value(schemas.BifrostContextKeyRoutingEnginesUsed).([]string); !slices.Contains(engines, "o2router-routing") {
		t.Fatalf("expected o2router-routing in routing engines used, got %v", engines)
	}
}

func TestRoutingPlugin_StreamPreambleDoesNotRecordBreakerSuccess(t *testing.T) {
	t.Parallel()

	ttftTimeoutErr := func() *schemas.BifrostError {
		return &schemas.BifrostError{
			IsBifrostError: true,
			StatusCode:     new(http.StatusGatewayTimeout),
			Error: &schemas.ErrorField{
				Type:    new(schemas.RequestTimedOut),
				Code:    new(schemas.FirstTokenTimeoutErrorCode),
				Message: schemas.ErrStreamFirstTokenTimeout,
			},
		}
	}

	newStreamBreakerPlugin := func(t *testing.T, threshold int) *routing.Plugin {
		t.Helper()
		p, err := routing.New(routing.Config{
			Enabled: true,
			CircuitBreaker: routing.BreakerConfig{
				FailureThreshold:  threshold,
				Cooldown:          30 * time.Second,
				HalfOpenMaxProbes: 1,
			},
		}, slog.New(slog.NewTextHandler(io.Discard, nil)))
		if err != nil {
			t.Fatalf("routing.New: %v", err)
		}
		t.Cleanup(func() { _ = p.Cleanup() })
		return p
	}

	t.Run("chat_role_only_and_empty_preambles_followed_by_ttft_timeout_trip_breaker", func(t *testing.T) {
		t.Parallel()
		p := newStreamBreakerPlugin(t, 1)
		ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
		req := &schemas.BifrostRequest{
			RequestType: schemas.ChatCompletionStreamRequest,
			ChatRequest: &schemas.BifrostChatRequest{Provider: schemas.OpenAI, Model: "gpt-4o"},
		}
		if _, sc, err := p.PreLLMHook(ctx, req); err != nil || sc != nil {
			t.Fatalf("PreLLMHook: sc=%v err=%v", sc, err)
		}

		preambles := []*schemas.BifrostResponse{
			{ChatResponse: &schemas.BifrostChatResponse{Choices: nil}},
			{ChatResponse: &schemas.BifrostChatResponse{
				Choices: []schemas.BifrostResponseChoice{{
					ChatStreamResponseChoice: &schemas.ChatStreamResponseChoice{
						Delta: &schemas.ChatStreamResponseChoiceDelta{Role: new("assistant")},
					},
				}},
			}},
			{ChatResponse: &schemas.BifrostChatResponse{
				Choices: []schemas.BifrostResponseChoice{{
					ChatStreamResponseChoice: &schemas.ChatStreamResponseChoice{
						Delta: &schemas.ChatStreamResponseChoiceDelta{
							Role:      new("assistant"),
							Content:   new(""),
							Refusal:   new(""),
							Reasoning: new(""),
						},
					},
				}},
			}},
		}
		for i, chunk := range preambles {
			if _, _, err := p.PostLLMHook(ctx, chunk, nil); err != nil {
				t.Fatalf("PostLLMHook preamble %d: %v", i, err)
			}
			if _, _, samples := p.Tracker().Stats(schemas.OpenAI, "gpt-4o"); samples != 0 {
				t.Fatalf("preamble chunk %d falsely recorded breaker success (samples=%d)", i, samples)
			}
		}

		// TTFT timeout after preambles must record a failure and trip the breaker open.
		if _, _, err := p.PostLLMHook(ctx, nil, ttftTimeoutErr()); err != nil {
			t.Fatalf("PostLLMHook ttft error: %v", err)
		}
		if got := p.Tracker().PeekState(schemas.OpenAI, "gpt-4o"); got != routing.StateOpen {
			t.Fatalf("expected breaker open after TTFT timeout following chat preambles, got %s", got)
		}
	})

	t.Run("chat_preamble_does_not_close_half_open_probe_and_ttft_reopens", func(t *testing.T) {
		t.Parallel()
		var mu sync.Mutex
		now := time.Unix(1700000000, 0)
		p := newStreamBreakerPlugin(t, 1)
		p.Tracker().SetClock(func() time.Time {
			mu.Lock()
			defer mu.Unlock()
			return now
		})
		p.Tracker().RecordOutcome(schemas.OpenAI, "gpt-4o", 50*time.Millisecond, "upstream_5xx", false)
		mu.Lock()
		now = now.Add(35 * time.Second)
		mu.Unlock()

		ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
		req := &schemas.BifrostRequest{
			RequestType: schemas.ChatCompletionStreamRequest,
			ChatRequest: &schemas.BifrostChatRequest{Provider: schemas.OpenAI, Model: "gpt-4o"},
		}
		if _, sc, err := p.PreLLMHook(ctx, req); err != nil || sc != nil {
			t.Fatalf("PreLLMHook probe: sc=%v err=%v", sc, err)
		}

		roleOnly := &schemas.BifrostResponse{
			ChatResponse: &schemas.BifrostChatResponse{
				Choices: []schemas.BifrostResponseChoice{{
					ChatStreamResponseChoice: &schemas.ChatStreamResponseChoice{
						Delta: &schemas.ChatStreamResponseChoiceDelta{Role: new("assistant")},
					},
				}},
			},
		}
		if _, _, err := p.PostLLMHook(ctx, roleOnly, nil); err != nil {
			t.Fatalf("PostLLMHook roleOnly: %v", err)
		}
		if got := p.Tracker().PeekState(schemas.OpenAI, "gpt-4o"); got != routing.StateHalfOpen {
			t.Fatalf("role-only preamble must keep half-open probe in half_open, got %s", got)
		}
		if p.Tracker().IsAvailable(schemas.OpenAI, "gpt-4o") {
			t.Fatal("role-only preamble must not release in-flight half-open probe")
		}

		if _, _, err := p.PostLLMHook(ctx, nil, ttftTimeoutErr()); err != nil {
			t.Fatalf("PostLLMHook ttft error: %v", err)
		}
		if got := p.Tracker().PeekState(schemas.OpenAI, "gpt-4o"); got != routing.StateOpen {
			t.Fatalf("TTFT timeout on half-open probe must re-open circuit, got %s", got)
		}
	})

	t.Run("chat_real_output_variants_record_breaker_success", func(t *testing.T) {
		t.Parallel()
		variants := []struct {
			name   string
			choice schemas.BifrostResponseChoice
		}{
			{
				name: "delta_content",
				choice: schemas.BifrostResponseChoice{
					ChatStreamResponseChoice: &schemas.ChatStreamResponseChoice{
						Delta: &schemas.ChatStreamResponseChoiceDelta{Content: new("hello")},
					},
				},
			},
			{
				name: "delta_refusal",
				choice: schemas.BifrostResponseChoice{
					ChatStreamResponseChoice: &schemas.ChatStreamResponseChoice{
						Delta: &schemas.ChatStreamResponseChoiceDelta{Refusal: new("cannot comply")},
					},
				},
			},
			{
				name: "delta_reasoning",
				choice: schemas.BifrostResponseChoice{
					ChatStreamResponseChoice: &schemas.ChatStreamResponseChoice{
						Delta: &schemas.ChatStreamResponseChoiceDelta{Reasoning: new("thinking")},
					},
				},
			},
			{
				name: "delta_reasoning_details",
				choice: schemas.BifrostResponseChoice{
					ChatStreamResponseChoice: &schemas.ChatStreamResponseChoice{
						Delta: &schemas.ChatStreamResponseChoiceDelta{
							ReasoningDetails: []schemas.ChatReasoningDetails{{Type: schemas.BifrostReasoningDetailsTypeText, Text: new("step")}},
						},
					},
				},
			},
			{
				name: "delta_tool_calls",
				choice: schemas.BifrostResponseChoice{
					ChatStreamResponseChoice: &schemas.ChatStreamResponseChoice{
						Delta: &schemas.ChatStreamResponseChoiceDelta{
							ToolCalls: []schemas.ChatAssistantMessageToolCall{{ID: new("call_1")}},
						},
					},
				},
			},
			{
				name: "delta_audio",
				choice: schemas.BifrostResponseChoice{
					ChatStreamResponseChoice: &schemas.ChatStreamResponseChoice{
						Delta: &schemas.ChatStreamResponseChoiceDelta{Audio: &schemas.ChatAudioMessageAudio{Data: "abc"}},
					},
				},
			},
			{
				name:   "finish_reason",
				choice: schemas.BifrostResponseChoice{FinishReason: new("stop")},
			},
			{
				name: "non_stream_choice",
				choice: schemas.BifrostResponseChoice{
					ChatNonStreamResponseChoice: &schemas.ChatNonStreamResponseChoice{
						Message: &schemas.ChatMessage{Role: schemas.ChatMessageRoleAssistant},
					},
				},
			},
		}

		for _, tc := range variants {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				p := newStreamBreakerPlugin(t, 1)
				ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
				req := &schemas.BifrostRequest{
					RequestType: schemas.ChatCompletionStreamRequest,
					ChatRequest: &schemas.BifrostChatRequest{Provider: schemas.OpenAI, Model: "gpt-4o"},
				}
				if _, sc, err := p.PreLLMHook(ctx, req); err != nil || sc != nil {
					t.Fatalf("PreLLMHook: sc=%v err=%v", sc, err)
				}
				chunk := &schemas.BifrostResponse{
					ChatResponse: &schemas.BifrostChatResponse{Choices: []schemas.BifrostResponseChoice{tc.choice}},
				}
				if _, _, err := p.PostLLMHook(ctx, chunk, nil); err != nil {
					t.Fatalf("PostLLMHook: %v", err)
				}
				_, errRate, samples := p.Tracker().Stats(schemas.OpenAI, "gpt-4o")
				if samples != 1 || errRate != 0 {
					t.Fatalf("expected 1 successful sample for %s, got samples=%d errRate=%v", tc.name, samples, errRate)
				}
			})
		}
	})

	t.Run("responses_startup_preambles_followed_by_ttft_timeout_trip_breaker", func(t *testing.T) {
		t.Parallel()
		p := newStreamBreakerPlugin(t, 1)
		ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
		req := &schemas.BifrostRequest{
			RequestType:      schemas.ResponsesStreamRequest,
			ResponsesRequest: &schemas.BifrostResponsesRequest{Provider: schemas.OpenAI, Model: "gpt-4o"},
		}
		if _, sc, err := p.PreLLMHook(ctx, req); err != nil || sc != nil {
			t.Fatalf("PreLLMHook: sc=%v err=%v", sc, err)
		}

		startupEvents := []schemas.ResponsesStreamResponseType{
			schemas.ResponsesStreamResponseTypeCreated,
			schemas.ResponsesStreamResponseTypeQueued,
			schemas.ResponsesStreamResponseTypeInProgress,
			schemas.ResponsesStreamResponseTypeOutputItemAdded,
			schemas.ResponsesStreamResponseTypeContentPartAdded,
			schemas.ResponsesStreamResponseTypeReasoningSummaryPartAdded,
			schemas.ResponsesStreamResponseTypePing,
			schemas.ResponsesStreamResponseTypeSafeguardsUpdate,
		}
		for _, evType := range startupEvents {
			chunk := &schemas.BifrostResponse{
				ResponsesStreamResponse: &schemas.BifrostResponsesStreamResponse{Type: evType},
			}
			if _, _, err := p.PostLLMHook(ctx, chunk, nil); err != nil {
				t.Fatalf("PostLLMHook %s: %v", evType, err)
			}
			if _, _, samples := p.Tracker().Stats(schemas.OpenAI, "gpt-4o"); samples != 0 {
				t.Fatalf("startup event %s falsely recorded breaker success (samples=%d)", evType, samples)
			}
		}

		// Subsequent TTFT timeout must record failure and open the circuit.
		if _, _, err := p.PostLLMHook(ctx, nil, ttftTimeoutErr()); err != nil {
			t.Fatalf("PostLLMHook ttft error: %v", err)
		}
		if got := p.Tracker().PeekState(schemas.OpenAI, "gpt-4o"); got != routing.StateOpen {
			t.Fatalf("expected breaker open after TTFT timeout following Responses startup events, got %s", got)
		}
	})

	t.Run("responses_real_output_events_record_breaker_success", func(t *testing.T) {
		t.Parallel()
		outputEvents := []schemas.ResponsesStreamResponseType{
			schemas.ResponsesStreamResponseTypeOutputTextDelta,
			schemas.ResponsesStreamResponseTypeOutputTextDone,
			schemas.ResponsesStreamResponseTypeRefusalDelta,
			schemas.ResponsesStreamResponseTypeReasoningTextDelta,
			schemas.ResponsesStreamResponseTypeReasoningSummaryTextDelta,
			schemas.ResponsesStreamResponseTypeFunctionCallArgumentsDelta,
			schemas.ResponsesStreamResponseTypeCustomToolCallInputDelta,
			schemas.ResponsesStreamResponseTypeCompleted,
		}
		for _, evType := range outputEvents {
			t.Run(string(evType), func(t *testing.T) {
				t.Parallel()
				p := newStreamBreakerPlugin(t, 1)
				ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
				req := &schemas.BifrostRequest{
					RequestType:      schemas.ResponsesStreamRequest,
					ResponsesRequest: &schemas.BifrostResponsesRequest{Provider: schemas.OpenAI, Model: "gpt-4o"},
				}
				if _, sc, err := p.PreLLMHook(ctx, req); err != nil || sc != nil {
					t.Fatalf("PreLLMHook: sc=%v err=%v", sc, err)
				}
				// Send startup preamble first: must remain unrecorded.
				created := &schemas.BifrostResponse{
					ResponsesStreamResponse: &schemas.BifrostResponsesStreamResponse{Type: schemas.ResponsesStreamResponseTypeCreated},
				}
				if _, _, err := p.PostLLMHook(ctx, created, nil); err != nil {
					t.Fatalf("PostLLMHook created: %v", err)
				}
				if _, _, samples := p.Tracker().Stats(schemas.OpenAI, "gpt-4o"); samples != 0 {
					t.Fatalf("created event should not record sample, got %d", samples)
				}
				// Send real output event: must record success.
				out := &schemas.BifrostResponse{
					ResponsesStreamResponse: &schemas.BifrostResponsesStreamResponse{
						Type:  evType,
						Delta: new("token"),
					},
				}
				if _, _, err := p.PostLLMHook(ctx, out, nil); err != nil {
					t.Fatalf("PostLLMHook %s: %v", evType, err)
				}
				_, errRate, samples := p.Tracker().Stats(schemas.OpenAI, "gpt-4o")
				if samples != 1 || errRate != 0 {
					t.Fatalf("expected 1 successful sample for %s, got samples=%d errRate=%v", evType, samples, errRate)
				}
			})
		}
	})
}

func TestCircuitBreaker_IgnoresLocalGatewayPolicyRejections(t *testing.T) {
	t.Parallel()
	p, err := routing.New(routing.Config{
		Enabled: true,
		CircuitBreaker: routing.BreakerConfig{
			Enabled:          new(true),
			FailureThreshold: 2,
			Cooldown:         30 * time.Second,
		},
	}, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatalf("routing.New: %v", err)
	}
	t.Cleanup(func() { _ = p.Cleanup() })

	policyErrors := []*schemas.BifrostError{
		{
			StatusCode: new(http.StatusTooManyRequests),
			Type:       new("policy_rate_limited"),
			Error:      &schemas.ErrorField{Type: new("policy_rate_limited"), Message: "governance rate limit"},
		},
		{
			StatusCode:     new(http.StatusTooManyRequests),
			Type:           new("requests"),
			AllowFallbacks: new(false),
			Error:          &schemas.ErrorField{Code: new("requests"), Type: new("requests"), Message: "o2router limits rpm"},
		},
		{
			StatusCode:     new(http.StatusServiceUnavailable),
			Type:           new("limiter_unavailable"),
			AllowFallbacks: new(false),
			Error:          &schemas.ErrorField{Code: new("limiter_unavailable"), Type: new("limiter_unavailable"), Message: "valkey down"},
		},
	}

	for _, bErr := range policyErrors {
		for range 5 {
			ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
			req := &schemas.BifrostRequest{
				RequestType: schemas.ChatCompletionRequest,
				ChatRequest: &schemas.BifrostChatRequest{Provider: schemas.OpenAI, Model: "gpt-4o"},
			}
			if _, sc, err := p.PreLLMHook(ctx, req); err != nil || sc != nil {
				t.Fatalf("PreLLMHook: sc=%v err=%v", sc, err)
			}
			if _, _, err := p.PostLLMHook(ctx, nil, bErr); err != nil {
				t.Fatalf("PostLLMHook: %v", err)
			}
		}
	}

	if !p.Tracker().IsAvailable(schemas.OpenAI, "gpt-4o") {
		t.Fatal("expected local gateway/plugin policy rejections not to trip the shared circuit breaker")
	}
	if _, _, samples := p.Tracker().Stats(schemas.OpenAI, "gpt-4o"); samples != 0 {
		t.Fatalf("expected 0 breaker failure samples from policy rejections, got %d", samples)
	}

	// Real upstream 429s must still trip the breaker after failure_threshold (2).
	upstream429 := &schemas.BifrostError{
		StatusCode: new(http.StatusTooManyRequests),
		Error:      &schemas.ErrorField{Type: new("rate_limit_error"), Message: "upstream overloaded"},
	}
	for range 2 {
		ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
		req := &schemas.BifrostRequest{
			RequestType: schemas.ChatCompletionRequest,
			ChatRequest: &schemas.BifrostChatRequest{Provider: schemas.OpenAI, Model: "gpt-4o"},
		}
		_, _, _ = p.PreLLMHook(ctx, req)
		_, _, _ = p.PostLLMHook(ctx, nil, upstream429)
	}
	if p.Tracker().IsAvailable(schemas.OpenAI, "gpt-4o") {
		t.Fatal("expected real upstream 429s to trip the circuit breaker")
	}
}

func jsonContains(b []byte, sub string) bool {
	return len(b) > 0 && string(b) != "" && containsString(string(b), sub)
}

func containsString(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}
