package conformance_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/maximhq/bifrost/core/schemas"

	"github.com/ahmedabdou14/o2router/plugins/limits"
	"github.com/ahmedabdou14/o2router/plugins/routing"
	"github.com/ahmedabdou14/o2router/plugins/usage"
)

func TestChaos_SlowTTFTCutoffFailover(t *testing.T) {
	var primaryHits atomic.Int32
	var secondaryHits atomic.Int32
	primaryHungUp := make(chan struct{}, 2)

	// Gate controls follow-up saturation probe to prove 0 leaked in-flight leases.
	gateEnabled := atomic.Bool{}
	gateStarted := make(chan struct{}, 2)
	gateRelease := make(chan struct{})
	var closeGate sync.Once
	defer closeGate.Do(func() { close(gateRelease) })

	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if handleModelsList(w, r) {
			return
		}
		raw := mustReadBody(t, r)
		var req struct {
			Model  string `json:"model"`
			Stream bool   `json:"stream"`
		}
		_ = json.Unmarshal(raw, &req)

		if gateEnabled.Load() {
			select {
			case gateStarted <- struct{}{}:
			default:
			}
			<-gateRelease
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":      "chatcmpl-gate",
				"object":  "chat.completion",
				"created": 1700000000,
				"model":   req.Model,
				"choices": []map[string]any{{
					"index":         0,
					"message":       map[string]any{"role": "assistant", "content": "gate ok"},
					"finish_reason": "stop",
				}},
				"usage": map[string]any{"prompt_tokens": 4, "completion_tokens": 2, "total_tokens": 6},
			})
			return
		}

		if req.Model == "gpt-4o" {
			primaryHits.Add(1)
			// Emit a role-only SSE preamble chunk and then stall past first_token_timeout
			// so Bifrost's preamble buffer triggers fallback and plugins/limits + plugins/usage
			// must not mark the request committed before real output arrives.
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			fl, _ := w.(http.Flusher)
			_, _ = io.WriteString(w, `data: {"id":"c-slow","object":"chat.completion.chunk","created":1700000000,"model":"gpt-4o","choices":[{"index":0,"delta":{"role":"assistant"},"finish_reason":null}]}`+"\n\n")
			if fl != nil {
				fl.Flush()
			}
			select {
			case <-r.Context().Done():
				select {
				case primaryHungUp <- struct{}{}:
				default:
				}
			case <-time.After(5 * time.Second):
			}
			return
		}

		secondaryHits.Add(1)
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		fl, _ := w.(http.Flusher)
		chunks := []string{
			`data: {"id":"c-fast","object":"chat.completion.chunk","created":1700000000,"model":"fallback-model","choices":[{"index":0,"delta":{"role":"assistant","content":"fast secondary ok"},"finish_reason":null}]}` + "\n\n",
			`data: {"id":"c-fast","object":"chat.completion.chunk","created":1700000000,"model":"fallback-model","choices":[{"index":0,"delta":{},"finish_reason":"stop"}],"usage":{"prompt_tokens":11,"completion_tokens":6,"total_tokens":17}}` + "\n\n",
			"data: [DONE]\n\n",
		}
		for _, ch := range chunks {
			_, _ = io.WriteString(w, ch)
			if fl != nil {
				fl.Flush()
			}
		}
	})

	s := startFullStack(t, upstream, stackConfig{
		routingCfg: routing.Config{
			FirstTokenTimeout: 150 * time.Millisecond,
		},
		limitsCfg: limits.Config{
			Rules: []limits.ScopeRule{
				{Scope: "vk", RequestsPerMinute: 100, MaxInFlight: 1},
			},
		},
	})

	headers := map[string]string{
		"Content-Type": "application/json",
		"x-bf-vk":      "sk-bf-vk-chaos-ttft",
	}
	body := mustMarshalJSON(t, map[string]any{
		"models":   []string{"openai/gpt-4o", "openai/fallback-model"},
		"stream":   true,
		"messages": []map[string]any{{"role": "user", "content": "fail over quickly"}},
	})

	start := time.Now()
	resp := s.Do(http.MethodPost, "/v1/chat/completions", headers, body)
	elapsed := time.Since(start)
	if resp.StatusCode() != http.StatusOK {
		t.Fatalf("expected 200 failover response, got %d: %s", resp.StatusCode(), string(resp.Body()))
	}
	if elapsed > 3*time.Second {
		t.Fatalf("TTFT cutoff took %v; primary was not cut off near 150ms", elapsed)
	}
	if !strings.Contains(string(resp.Body()), "fast secondary ok") {
		t.Fatalf("expected secondary content in SSE body, got %s", string(resp.Body()))
	}
	if primaryHits.Load() != 1 || secondaryHits.Load() != 1 {
		t.Fatalf("expected primaryHits=1 secondaryHits=1, got primary=%d secondary=%d", primaryHits.Load(), secondaryHits.Load())
	}
	select {
	case <-primaryHungUp:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for stalled primary socket to close after TTFT cutoff")
	}

	// Assert exactly 1 settled usage event (no double billing across failover).
	events := waitUsageEvents(t, s, 1)
	if events[0].Model != "fallback-model" || events[0].Outcome != usage.OutcomeSuccess {
		t.Fatalf("expected single settled usage on fallback-model, got %+v", events[0])
	}
	if events[0].InputTokens != 11 || events[0].OutputTokens != 6 {
		t.Fatalf("unexpected failover token counts: %+v", events[0])
	}

	// Assert 0 leaked in-flight leases by saturating max_in_flight=1 immediately after.
	assertZeroInFlight(t, s.Limits)
	gateEnabled.Store(true)
	probeBody := mustMarshalJSON(t, map[string]any{
		"model":    "openai/gpt-4o-mini",
		"messages": []map[string]any{{"role": "user", "content": "hold slot"}},
	})
	var wg sync.WaitGroup
	var heldStatus atomic.Int32
	wg.Go(func() {
		r := s.Do(http.MethodPost, "/v1/chat/completions", headers, probeBody)
		heldStatus.Store(int32(r.StatusCode()))
	})

	select {
	case <-gateStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("follow-up request did not acquire max_in_flight=1 slot; lease leaked during TTFT failover")
	}
	// Concurrent second request must now be rejected with 429 in_flight.
	satResp := s.Do(http.MethodPost, "/v1/chat/completions", headers, probeBody)
	if satResp.StatusCode() != http.StatusTooManyRequests {
		t.Fatalf("expected 429 while max_in_flight=1 slot is held, got %d: %s", satResp.StatusCode(), string(satResp.Body()))
	}

	closeGate.Do(func() { close(gateRelease) })
	wg.Wait()
	if heldStatus.Load() != http.StatusOK {
		t.Fatalf("expected gated follow-up request 200, got %d", heldStatus.Load())
	}
	assertZeroInFlight(t, s.Limits)
}

func TestChaos_UpstreamStormAndCircuitBreakerRecovery(t *testing.T) {
	var stormActive atomic.Bool
	stormActive.Store(true)
	var primaryCalls atomic.Int32
	var secondaryCalls atomic.Int32

	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if handleModelsList(w, r) {
			return
		}
		raw := mustReadBody(t, r)
		var req struct {
			Model string `json:"model"`
		}
		_ = json.Unmarshal(raw, &req)

		if req.Model == "gpt-4o" {
			n := primaryCalls.Add(1)
			if stormActive.Load() {
				// Alternate 503 and 429 to exercise both storm failure classes.
				if n%2 == 0 {
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(http.StatusTooManyRequests)
					_, _ = io.WriteString(w, `{"error":{"message":"rate limit storm","type":"rate_limit_error"}}`)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusServiceUnavailable)
				_, _ = io.WriteString(w, `{"error":{"message":"service unavailable storm","type":"server_error"}}`)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":      "chatcmpl-recovered",
				"object":  "chat.completion",
				"created": 1700000000,
				"model":   "gpt-4o",
				"choices": []map[string]any{{
					"index":         0,
					"message":       map[string]any{"role": "assistant", "content": "primary recovered"},
					"finish_reason": "stop",
				}},
				"usage": map[string]any{"prompt_tokens": 8, "completion_tokens": 4, "total_tokens": 12},
			})
			return
		}

		secondaryCalls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id":      "chatcmpl-secondary",
			"object":  "chat.completion",
			"created": 1700000000,
			"model":   req.Model,
			"choices": []map[string]any{{
				"index":         0,
				"message":       map[string]any{"role": "assistant", "content": "secondary healthy"},
				"finish_reason": "stop",
			}},
			"usage": map[string]any{"prompt_tokens": 6, "completion_tokens": 3, "total_tokens": 9},
		})
	})

	const cooldown = 120 * time.Millisecond
	s := startFullStack(t, upstream, stackConfig{
		routingCfg: routing.Config{
			CircuitBreaker: routing.BreakerConfig{
				FailureThreshold:  3,
				Cooldown:          cooldown,
				HalfOpenMaxProbes: 1,
			},
		},
	})

	headers := map[string]string{
		"Content-Type": "application/json",
		"x-bf-vk":      "sk-bf-vk-chaos-storm",
	}
	primaryOnly := mustMarshalJSON(t, map[string]any{
		"model":    "openai/gpt-4o",
		"messages": []map[string]any{{"role": "user", "content": "ping primary"}},
	})

	// Phase 1: 3 consecutive 503/429 responses trip the circuit breaker Open.
	for i := range 3 {
		resp := s.Do(http.MethodPost, "/v1/chat/completions", headers, primaryOnly)
		if resp.StatusCode() != http.StatusServiceUnavailable && resp.StatusCode() != http.StatusTooManyRequests {
			t.Fatalf("storm call %d expected 503/429, got %d: %s", i+1, resp.StatusCode(), string(resp.Body()))
		}
	}
	if primaryCalls.Load() != 3 {
		t.Fatalf("expected 3 primary calls during storm, got %d", primaryCalls.Load())
	}
	if st := s.Routing.Tracker().PeekState(schemas.OpenAI, "gpt-4o"); st != routing.StateOpen {
		t.Fatalf("expected breaker state Open after 3 failures, got %s", st)
	}

	// Phase 2a: fallback chain bypasses Open primary and goes straight to fallback-model.
	fallbackBody := mustMarshalJSON(t, map[string]any{
		"models":   []string{"openai/gpt-4o", "openai/fallback-model"},
		"messages": []map[string]any{{"role": "user", "content": "bypass open primary"}},
	})
	bypassResp := s.Do(http.MethodPost, "/v1/chat/completions", headers, fallbackBody)
	if bypassResp.StatusCode() != http.StatusOK || !strings.Contains(string(bypassResp.Body()), "secondary healthy") {
		t.Fatalf("expected bypass to healthy secondary, got %d: %s", bypassResp.StatusCode(), string(bypassResp.Body()))
	}
	if primaryCalls.Load() != 3 || secondaryCalls.Load() != 1 {
		t.Fatalf("open primary was not bypassed: primary=%d secondary=%d", primaryCalls.Load(), secondaryCalls.Load())
	}

	// Phase 2b: primary-only request fails fast with 503 circuit_open without hitting upstream.
	fastFail := s.Do(http.MethodPost, "/v1/chat/completions", headers, primaryOnly)
	if fastFail.StatusCode() != http.StatusServiceUnavailable || !strings.Contains(string(fastFail.Body()), "circuit_open") {
		t.Fatalf("expected 503 circuit_open fast-fail, got %d: %s", fastFail.StatusCode(), string(fastFail.Body()))
	}
	if primaryCalls.Load() != 3 {
		t.Fatalf("fast-fail should not hit upstream primary, got %d calls", primaryCalls.Load())
	}

	// Phase 3: recover upstream, wait for short cooldown -> half-open probe succeeds -> breaker returns to Closed.
	stormActive.Store(false)
	waitCondition(t, 2*time.Second, "breaker transitions to half_open after cooldown", func() bool {
		return s.Routing.Tracker().PeekState(schemas.OpenAI, "gpt-4o") == routing.StateHalfOpen
	})

	probeResp := s.Do(http.MethodPost, "/v1/chat/completions", headers, primaryOnly)
	if probeResp.StatusCode() != http.StatusOK || !strings.Contains(string(probeResp.Body()), "primary recovered") {
		t.Fatalf("half-open probe failed: %d %s", probeResp.StatusCode(), string(probeResp.Body()))
	}
	if st := s.Routing.Tracker().PeekState(schemas.OpenAI, "gpt-4o"); st != routing.StateClosed {
		t.Fatalf("expected breaker Closed after successful half-open probe, got %s", st)
	}
	if primaryCalls.Load() != 4 {
		t.Fatalf("expected 4th primary call for half-open probe, got %d", primaryCalls.Load())
	}

	// Subsequent steady-state request also hits primary directly.
	steadyResp := s.Do(http.MethodPost, "/v1/chat/completions", headers, primaryOnly)
	if steadyResp.StatusCode() != http.StatusOK || primaryCalls.Load() != 5 {
		t.Fatalf("steady request after recovery failed: status=%d calls=%d", steadyResp.StatusCode(), primaryCalls.Load())
	}

	assertZeroInFlight(t, s.Limits)
	waitCondition(t, 2*time.Second, "usage open_requests == 0", func() bool {
		return s.Usage.Status()["open_requests"] == 0
	})
}

func TestChaos_MidStreamUpstreamResetScrubAndSingleSettlement(t *testing.T) {
	var abortNext atomic.Bool
	abortNext.Store(true)

	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if handleModelsList(w, r) {
			return
		}
		_ = mustReadBody(t, r)
		if !abortNext.Load() {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":      "chatcmpl-after-reset",
				"object":  "chat.completion",
				"created": 1700000000,
				"model":   "gpt-4o-mini",
				"choices": []map[string]any{{
					"index":         0,
					"message":       map[string]any{"role": "assistant", "content": "slot free after reset"},
					"finish_reason": "stop",
				}},
				"usage": map[string]any{"prompt_tokens": 5, "completion_tokens": 3, "total_tokens": 8},
			})
			return
		}

		// Write HTTP 200 SSE headers and one partial chunk, then abruptly close the raw TCP connection.
		hj, ok := w.(http.Hijacker)
		if !ok {
			t.Error("upstream ResponseWriter does not support Hijacker")
			return
		}
		conn, rw, err := hj.Hijack()
		if err != nil {
			t.Errorf("hijack failed: %v", err)
			return
		}
		partial := "HTTP/1.1 200 OK\r\n" +
			"Content-Type: text/event-stream\r\n" +
			"Connection: close\r\n\r\n" +
			`data: {"id":"c-reset","object":"chat.completion.chunk","created":1700000000,"model":"gpt-4o-mini","choices":[{"index":0,"delta":{"role":"assistant","content":"partial before crash"},"finish_reason":null}],"usage":{"prompt_tokens":12,"prompt_tokens_details":{"cached_tokens":3},"completion_tokens":4,"total_tokens":16}}` + "\n\n"
		_, _ = rw.WriteString(partial)
		_ = rw.Flush()
		if tc, ok := conn.(*net.TCPConn); ok {
			_ = tc.SetLinger(0)
		}
		_ = conn.Close()
	})

	s := startFullStack(t, upstream, stackConfig{
		limitsCfg: limits.Config{
			Rules: []limits.ScopeRule{
				{Scope: "vk", RequestsPerMinute: 100, MaxInFlight: 1},
			},
		},
	})

	headers := map[string]string{
		"Content-Type": "application/json",
		"x-bf-vk":      "sk-bf-vk-chaos-reset",
	}
	streamBody := mustMarshalJSON(t, map[string]any{
		"model":    "openai/gpt-4o-mini",
		"stream":   true,
		"messages": []map[string]any{{"role": "user", "content": "trigger mid-stream reset"}},
	})

	resp := s.Do(http.MethodPost, "/v1/chat/completions", headers, streamBody)
	respStr := string(resp.Body())
	if !strings.Contains(respStr, "partial before crash") {
		t.Fatalf("expected partial chunk delivered before reset, got %s", respStr)
	}
	// plugins/scrub must strip internal Go network/EOF error strings.
	assertNoSubstrings(t, "mid-stream reset response", respStr,
		"127.0.0.1", "dial tcp", "connection reset", "unexpected EOF", "EOF",
	)
	if !strings.Contains(respStr, "The gateway could not complete this request.") {
		t.Fatalf("expected scrubbed failure message in stream error frame, got %s", respStr)
	}
	if scrubbed, _ := s.Scrub.Status()["scrubbed_errors_total"].(int64); scrubbed < 1 {
		t.Fatalf("expected scrub.Status().scrubbed_errors_total >= 1, got %+v", s.Scrub.Status())
	}

	// plugins/usage must emit exactly 1 settled event.
	events := waitUsageEvents(t, s, 1)
	if ev := events[0]; ev.Outcome != usage.OutcomeFailed || ev.HasTokens() {
		t.Fatalf("reset after output: want failed with no tokens despite the reported usage, got %+v", ev)
	}

	// plugins/limits must release the single max_in_flight=1 slot immediately.
	assertZeroInFlight(t, s.Limits)
	abortNext.Store(false)
	nextResp := s.Do(http.MethodPost, "/v1/chat/completions", headers, mustMarshalJSON(t, map[string]any{
		"model":    "openai/gpt-4o-mini",
		"messages": []map[string]any{{"role": "user", "content": "verify slot free"}},
	}))
	if nextResp.StatusCode() != http.StatusOK || !strings.Contains(string(nextResp.Body()), "slot free after reset") {
		t.Fatalf("follow-up request after mid-stream reset failed: %d %s", nextResp.StatusCode(), string(nextResp.Body()))
	}
	assertZeroInFlight(t, s.Limits)
}

func TestChaos_MidStreamClientDisconnectPartialSettlement(t *testing.T) {
	upstreamCancelled := make(chan struct{}, 2)

	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if handleModelsList(w, r) {
			return
		}
		raw := mustReadBody(t, r)
		var req struct {
			Stream bool `json:"stream"`
		}
		_ = json.Unmarshal(raw, &req)

		if !req.Stream {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":      "chatcmpl-after-disc",
				"object":  "chat.completion",
				"created": 1700000000,
				"model":   "gpt-4o-mini",
				"choices": []map[string]any{{
					"index":         0,
					"message":       map[string]any{"role": "assistant", "content": "next request succeeded"},
					"finish_reason": "stop",
				}},
				"usage": map[string]any{"prompt_tokens": 5, "completion_tokens": 4, "total_tokens": 9},
			})
			return
		}

		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		fl, _ := w.(http.Flusher)

		// Include partial accumulated usage on chunk 1 so both context.AfterFunc and
		// HandleStreamCancellation deterministically settle OutcomePartial.
		firstChunk := `data: {"id":"c-disc","object":"chat.completion.chunk","created":1700000000,"model":"gpt-4o-mini","choices":[{"index":0,"delta":{"role":"assistant","content":"chunk-1"},"finish_reason":null}],"usage":{"prompt_tokens":10,"completion_tokens":2,"total_tokens":12}}` + "\n\n"
		_, _ = io.WriteString(w, firstChunk)
		if fl != nil {
			fl.Flush()
		}

		ticker := time.NewTicker(20 * time.Millisecond)
		defer ticker.Stop()
		for range 150 {
			select {
			case <-r.Context().Done():
				select {
				case upstreamCancelled <- struct{}{}:
				default:
				}
				return
			case <-ticker.C:
				chunk := `data: {"id":"c-disc","object":"chat.completion.chunk","created":1700000000,"model":"gpt-4o-mini","choices":[{"index":0,"delta":{"content":" more"},"finish_reason":null}]}` + "\n\n"
				if _, err := io.WriteString(w, chunk); err != nil {
					return
				}
				if fl != nil {
					fl.Flush()
				}
			}
		}
	})

	s := startFullStack(t, upstream, stackConfig{
		limitsCfg: limits.Config{
			Rules: []limits.ScopeRule{
				{Scope: "vk", RequestsPerMinute: 100, MaxInFlight: 1},
			},
		},
	})
	baseURL := startTCPGateway(t, s.Gateway)

	// Use DisableKeepAlives so cancelling the request and closing Body tears down the real TCP socket immediately.
	client := &http.Client{
		Transport: &http.Transport{
			DisableKeepAlives: true,
		},
		Timeout: 5 * time.Second,
	}

	reqCtx, cancelReq := context.WithCancel(t.Context())
	defer cancelReq()

	streamReqBody := mustMarshalJSON(t, map[string]any{
		"model":    "openai/gpt-4o-mini",
		"stream":   true,
		"messages": []map[string]any{{"role": "user", "content": "disconnect mid-stream"}},
	})
	httpReq, err := http.NewRequestWithContext(reqCtx, http.MethodPost, baseURL+"/v1/chat/completions", bytes.NewReader(streamReqBody))
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("x-bf-vk", "sk-bf-vk-chaos-disconnect")

	httpResp, err := client.Do(httpReq)
	if err != nil {
		t.Fatalf("TCP client.Do stream: %v", err)
	}
	if httpResp.StatusCode != http.StatusOK {
		_ = httpResp.Body.Close()
		t.Fatalf("expected 200 stream start, got %d", httpResp.StatusCode)
	}

	// Read until the first SSE chunk containing "chunk-1" arrives, then immediately cancel and close socket.
	br := bufio.NewReader(httpResp.Body)
	gotFirstChunk := false
	for range 20 {
		line, readErr := br.ReadString('\n')
		if strings.Contains(line, "chunk-1") {
			gotFirstChunk = true
			break
		}
		if readErr != nil {
			break
		}
	}
	cancelReq()
	_ = httpResp.Body.Close()
	if !gotFirstChunk {
		t.Fatal("did not receive first SSE chunk before disconnect")
	}

	// Verify upstream cancellation propagates cleanly.
	select {
	case <-upstreamCancelled:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for upstream stream to observe client disconnect")
	}

	// plugins/usage must settle exactly 1 partial event.
	events := waitUsageEvents(t, s, 1)
	if ev := events[0]; ev.Outcome != usage.OutcomePartial || ev.InputTokens != 10 || ev.CachedInputTokens != 0 || ev.OutputTokens != 2 {
		t.Fatalf("disconnect after output: want partial with 10 input and 2 output, got %+v", ev)
	}

	// plugins/limits must release the single max_in_flight=1 slot so the next request succeeds immediately!
	assertZeroInFlight(t, s.Limits)
	followBody := mustMarshalJSON(t, map[string]any{
		"model":    "openai/gpt-4o-mini",
		"messages": []map[string]any{{"role": "user", "content": "immediate follow-up"}},
	})
	followReq, err := http.NewRequestWithContext(t.Context(), http.MethodPost, baseURL+"/v1/chat/completions", bytes.NewReader(followBody))
	if err != nil {
		t.Fatalf("NewRequest follow-up: %v", err)
	}
	followReq.Header.Set("Content-Type", "application/json")
	followReq.Header.Set("x-bf-vk", "sk-bf-vk-chaos-disconnect")

	followResp, err := client.Do(followReq)
	if err != nil {
		t.Fatalf("follow-up TCP request failed: %v", err)
	}
	defer func() { _ = followResp.Body.Close() }()
	followBytes, _ := io.ReadAll(followResp.Body)
	if followResp.StatusCode != http.StatusOK || !strings.Contains(string(followBytes), "next request succeeded") {
		t.Fatalf("expected immediate 200 follow-up with max_in_flight=1, got %d: %s", followResp.StatusCode, string(followBytes))
	}
	assertZeroInFlight(t, s.Limits)
}
