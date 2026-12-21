package limits_test

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/redis/go-redis/v9"
	"github.com/tidwall/gjson"
	"go.opentelemetry.io/otel/attribute"

	"github.com/ahmedabdou14/o2router/gateway"
	"github.com/ahmedabdou14/o2router/internal/metrictest"
	"github.com/ahmedabdou14/o2router/plugin"
	"github.com/ahmedabdou14/o2router/plugins/limits"
	"github.com/ahmedabdou14/o2router/testkit"
)

func TestMemoryStore_ConcurrencyRPMAndTokenReconciliation(t *testing.T) {
	t.Parallel()
	st := limits.NewMemoryStore(time.Minute, 5*time.Second)
	defer st.Close()

	scopes := []limits.ScopeLimit{{
		Scope:             "vk",
		ID:                "vk-1",
		RequestsPerMinute: 3,
		TokensPerMinute:   100,
		MaxInFlight:       1,
	}}

	// First request admitted, holds 1 in-flight slot and 60 estimated tokens.
	held1, ref := st.Admit(context.Background(), "t1", "req-1", scopes, 60)
	if ref != nil {
		t.Fatalf("unexpected refusal on req-1: %+v", ref)
	}

	// Second concurrent request hits MaxInFlight=1.
	_, ref = st.Admit(context.Background(), "t1", "req-2", scopes, 10)
	if ref == nil || ref.Kind != limits.KindInFlight {
		t.Fatalf("expected in_flight refusal, got %+v", ref)
	}

	// Finish req-1 with actual 20 tokens (reconciling 60 -> 20).
	st.Finish(context.Background(), "t1", "req-1", scopes, 20, 0, held1)

	// Now 80 tokens remain in window: req-2 with 70 estimate succeeds.
	held2, ref := st.Admit(context.Background(), "t1", "req-2", scopes, 70)
	if ref != nil {
		t.Fatalf("expected req-2 admitted after reconciliation, got %+v", ref)
	}
	st.Finish(context.Background(), "t1", "req-2", scopes, 70, 0, held2)

	// 90 tokens used; req-3 with 20 estimate exceeds 100 TPM.
	_, ref = st.Admit(context.Background(), "t1", "req-3", scopes, 20)
	if ref == nil || ref.Kind != limits.KindTokens {
		t.Fatalf("expected tokens refusal, got %+v", ref)
	}
}

func TestLimitsPlugin_EndToEndInFlightAndRPM(t *testing.T) {
	t.Parallel()
	rec := metrictest.New(t)
	gate := make(chan struct{})
	var closeGate sync.Once
	defer closeGate.Do(func() { close(gate) })
	started := make(chan struct{}, 2)
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/chat/completions" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"object":"list","data":[]}`)
			return
		}
		select {
		case started <- struct{}{}:
		default:
		}
		<-gate
		testkit.DefaultMockUpstream().ServeHTTP(w, r)
	})

	p, err := limits.New(limits.Config{
		Enabled: true,
		Backend: "memory",
		Rules: []limits.ScopeRule{
			{Scope: "vk", RequestsPerMinute: 2, MaxInFlight: 1},
		},
	}, slog.New(slog.NewTextHandler(io.Discard, nil)), limits.WithMeter(rec))
	if err != nil {
		t.Fatalf("limits.New: %v", err)
	}

	h := testkit.Start(t, upstream,
		gateway.WithPlugin(p, schemas.PluginPlacementPostBuiltin, -500),
	)

	body := []byte(`{"model":"openai/gpt-4o-mini","messages":[{"role":"user","content":"hello"}]}`)
	headers := map[string]string{"Content-Type": "application/json", "x-bf-vk": "sk-bf-vk-alpha"}

	var wg sync.WaitGroup
	var firstCode atomic.Int32
	wg.Go(func() {
		resp := h.Do("POST", "/v1/chat/completions", headers, body)
		firstCode.Store(int32(resp.StatusCode()))
	})

	<-started
	// While first request is blocked upstream, second concurrent request must get 429 in_flight.
	resp2 := h.Do("POST", "/v1/chat/completions", headers, body)
	if resp2.StatusCode() != 429 {
		t.Fatalf("expected 429 for concurrent in-flight limit, got %d: %s", resp2.StatusCode(), string(resp2.Body()))
	}
	if code := gjson.GetBytes(resp2.Body(), "error.code").String(); code != "in_flight" {
		t.Errorf("concurrency refusal error.code = %q, want in_flight", code)
	}
	if string(resp2.Header.Peek("Retry-After")) == "" {
		t.Fatal("expected Retry-After header on 429 response")
	}

	closeGate.Do(func() { close(gate) })
	wg.Wait()
	if firstCode.Load() != 200 {
		t.Fatalf("expected first request 200, got %d", firstCode.Load())
	}

	// Second sequential request succeeds (2/2 RPM), third fails with 429.
	if resp3 := h.Do("POST", "/v1/chat/completions", headers, body); resp3.StatusCode() != 200 {
		t.Fatalf("expected 200 on 2nd RPM request, got %d: %s", resp3.StatusCode(), string(resp3.Body()))
	}
	resp4 := h.Do("POST", "/v1/chat/completions", headers, body)
	if code := gjson.GetBytes(resp4.Body(), "error.code").String(); resp4.StatusCode() != 429 || code != "requests" {
		t.Fatalf("RPM refusal = %d, error.code = %q; want 429, requests", resp4.StatusCode(), code)
	}
	rec.Sum(t, "o2router.limits.admitted", "{request}", 2)
	rec.Sum(t, "o2router.limits.refused", "{request}", 1, attribute.String("scope", "vk"), attribute.String("kind", "requests"))
	rec.Sum(t, "o2router.limits.refused", "{request}", 1, attribute.String("scope", "vk"), attribute.String("kind", "in_flight"))
}

type failingScripter struct {
	err error
}

func (f failingScripter) Eval(ctx context.Context, _ string, _ []string, _ ...any) *redis.Cmd {
	cmd := redis.NewCmd(ctx)
	cmd.SetErr(f.err)
	return cmd
}

func (f failingScripter) EvalSha(ctx context.Context, _ string, _ []string, _ ...any) *redis.Cmd {
	return f.Eval(ctx, "", nil)
}

func (f failingScripter) EvalRO(ctx context.Context, _ string, _ []string, _ ...any) *redis.Cmd {
	return f.Eval(ctx, "", nil)
}

func (f failingScripter) EvalShaRO(ctx context.Context, _ string, _ []string, _ ...any) *redis.Cmd {
	return f.Eval(ctx, "", nil)
}

func (f failingScripter) ScriptExists(ctx context.Context, _ ...string) *redis.BoolSliceCmd {
	cmd := redis.NewBoolSliceCmd(ctx)
	cmd.SetErr(f.err)
	return cmd
}

func (f failingScripter) ScriptLoad(ctx context.Context, _ string) *redis.StringCmd {
	cmd := redis.NewStringCmd(ctx)
	cmd.SetErr(f.err)
	return cmd
}

func TestValkeyStore_FailModes(t *testing.T) {
	t.Parallel()
	scopes := []limits.ScopeLimit{{Scope: "vk", ID: "vk-1", RequestsPerMinute: 1, MaxInFlight: 1}}
	down := failingScripter{err: errors.New("connection refused")}
	discard := slog.New(slog.NewTextHandler(io.Discard, nil))

	// fail_open admits despite Valkey outage.
	openStore := limits.NewValkeyStore(down, nil, limits.ValkeyOptions{FailMode: limits.FailOpen, Lease: time.Second}, discard)
	defer openStore.Close()
	if _, ref := openStore.Admit(context.Background(), "t1", "r1", scopes, 0); ref != nil {
		t.Fatalf("fail_open should admit, got %+v", ref)
	}
	if !openStore.IsDegraded() {
		t.Fatal("expected ValkeyStore to report degraded after outage")
	}

	// fail_closed returns 503.
	closedStore := limits.NewValkeyStore(down, nil, limits.ValkeyOptions{FailMode: limits.FailClosed, Lease: time.Second}, discard)
	defer closedStore.Close()
	if _, ref := closedStore.Admit(context.Background(), "t1", "r1", scopes, 0); ref == nil || ref.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("fail_closed should return 503 refusal, got %+v", ref)
	}

	// local_fallback enforces limits locally during outage.
	fbStore := limits.NewValkeyStore(down, nil, limits.ValkeyOptions{FailMode: limits.LocalFallback, Lease: time.Second}, discard)
	defer fbStore.Close()
	if _, ref := fbStore.Admit(context.Background(), "t1", "r1", scopes, 0); ref != nil {
		t.Fatalf("local_fallback first request should admit, got %+v", ref)
	}
	if _, ref := fbStore.Admit(context.Background(), "t1", "r2", scopes, 0); ref == nil || ref.Kind != limits.KindRequests {
		t.Fatalf("local_fallback second request should hit local RPM limit, got %+v", ref)
	}
}

type spyStore struct {
	inner       limits.Store
	finishCount atomic.Int64
	finishCh    chan string
}

func newSpyStore(inner limits.Store) *spyStore {
	return &spyStore{
		inner:    inner,
		finishCh: make(chan string, 128),
	}
}

func (s *spyStore) Admit(ctx context.Context, tenant, requestID string, scopes []limits.ScopeLimit, estimate int) (limits.Held, *limits.Refusal) {
	return s.inner.Admit(ctx, tenant, requestID, scopes, estimate)
}

func (s *spyStore) Finish(ctx context.Context, tenant, requestID string, scopes []limits.ScopeLimit, tokens int, cost int64, held limits.Held) ([]limits.BudgetAlert, bool) {
	s.finishCount.Add(1)
	alerts, charged := s.inner.Finish(ctx, tenant, requestID, scopes, tokens, cost, held)
	select {
	case s.finishCh <- requestID:
	default:
	}
	return alerts, charged
}

func (s *spyStore) Close() error { return s.inner.Close() }

type failingCloseStore struct {
	limits.Store
	closes atomic.Int32
}

func (s *failingCloseStore) Close() error {
	s.closes.Add(1)
	return io.ErrClosedPipe
}

func TestCleanupClosesStoreOnce(t *testing.T) {
	t.Parallel()
	store := &failingCloseStore{Store: limits.NewMemoryStore(time.Minute, time.Second)}
	p := limits.NewWithStore(limits.Config{}, "custom", store, nil, nil)
	var wg sync.WaitGroup
	for range 2 {
		wg.Go(func() {
			if err := p.Cleanup(); !errors.Is(err, io.ErrClosedPipe) {
				t.Errorf("Cleanup() = %v, want store close error", err)
			}
		})
	}
	wg.Wait()
	if got := store.closes.Load(); got != 1 {
		t.Fatalf("store closed %d times, want 1", got)
	}
}

func newLimitTestCtx(vk string) (*schemas.BifrostContext, *schemas.HTTPRequest) {
	bc := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
	req := &schemas.HTTPRequest{
		Headers: map[string]string{"x-bf-vk": vk},
	}
	return bc, req
}

func TestLimitsPlugin_EndRequestsDrainsOpenLeases(t *testing.T) {
	t.Parallel()
	var _ plugin.Drainer = (*limits.Plugin)(nil)

	spy := newSpyStore(limits.NewMemoryStore(time.Minute, 30*time.Second))
	p := limits.NewWithStore(limits.Config{
		Enabled: true,
		Rules:   []limits.ScopeRule{{Scope: "vk", MaxInFlight: 2}},
	}, "memory", spy, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	defer p.Cleanup()

	chatReq := &schemas.BifrostRequest{RequestType: schemas.ChatCompletionRequest}

	bc1, hreq1 := newLimitTestCtx("vk-drain")
	if _, err := p.HTTPTransportPreHook(bc1, hreq1); err != nil {
		t.Fatalf("pre transport 1: %v", err)
	}
	if _, sc, err := p.PreLLMHook(bc1, chatReq); err != nil || sc != nil {
		t.Fatalf("pre llm 1: sc=%+v err=%v", sc, err)
	}

	bc2, hreq2 := newLimitTestCtx("vk-drain")
	if _, err := p.HTTPTransportPreHook(bc2, hreq2); err != nil {
		t.Fatalf("pre transport 2: %v", err)
	}
	if _, sc, err := p.PreLLMHook(bc2, chatReq); err != nil || sc != nil {
		t.Fatalf("pre llm 2: sc=%+v err=%v", sc, err)
	}

	// Third concurrent request must be refused while 2 slots are held.
	bc3, hreq3 := newLimitTestCtx("vk-drain")
	_, _ = p.HTTPTransportPreHook(bc3, hreq3)
	if _, sc, _ := p.PreLLMHook(bc3, chatReq); sc == nil {
		t.Fatal("expected 3rd concurrent request refused at MaxInFlight=2")
	}

	// Graceful shutdown drain releases both open leases cleanly.
	n, err := p.EndRequests(context.Background())
	if err != nil || n != 2 {
		t.Fatalf("EndRequests: got n=%d err=%v, want n=2 err=nil", n, err)
	}
	if spy.finishCount.Load() != 2 {
		t.Fatalf("expected 2 store Finish calls from EndRequests, got %d", spy.finishCount.Load())
	}
	if got := p.Status()["in_flight"]; got != int64(0) {
		t.Fatalf("expected in_flight=0 after drain, got %v", got)
	}

	// Slots are now free for new admissions.
	bc4, hreq4 := newLimitTestCtx("vk-drain")
	_, _ = p.HTTPTransportPreHook(bc4, hreq4)
	if _, sc, err := p.PreLLMHook(bc4, chatReq); err != nil || sc != nil {
		t.Fatalf("expected admission after drain, got sc=%+v err=%v", sc, err)
	}

	// Late hooks for drained requests must not double-finish or decrement in_flight below 1.
	_, _, _ = p.PostLLMHook(bc1, &schemas.BifrostResponse{}, nil)
	_ = p.HTTPTransportPostHook(bc1, hreq1, nil)
	_, _, _ = p.PostLLMHook(bc2, &schemas.BifrostResponse{}, nil)
	_ = p.HTTPTransportPostHook(bc2, hreq2, nil)

	if spy.finishCount.Load() != 2 {
		t.Fatalf("expected late hooks after drain not to double-finish, got %d", spy.finishCount.Load())
	}
	if got := p.Status()["in_flight"]; got != int64(1) {
		t.Fatalf("expected in_flight=1 (only bc4), got %v", got)
	}

	if n, err := p.EndRequests(context.Background()); err != nil || n != 1 {
		t.Fatalf("second EndRequests: got n=%d err=%v, want n=1 err=nil", n, err)
	}
	if n, err := p.EndRequests(context.Background()); err != nil || n != 0 {
		t.Fatalf("idle EndRequests: got n=%d err=%v, want n=0 err=nil", n, err)
	}
}

func TestLimitsPlugin_MidStreamAbandonmentSettlesOnce(t *testing.T) {
	t.Parallel()
	streamReq := &schemas.BifrostRequest{RequestType: schemas.ChatCompletionStreamRequest}

	t.Run("root_cancel_after_first_chunk", func(t *testing.T) {
		t.Parallel()
		spy := newSpyStore(limits.NewMemoryStore(time.Minute, 30*time.Second))
		p := limits.NewWithStore(limits.Config{
			Enabled: true,
			Rules:   []limits.ScopeRule{{Scope: "vk", MaxInFlight: 1}},
		}, "memory", spy, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
		defer p.Cleanup()

		bc, hreq := newLimitTestCtx("vk-stream-cancel")
		_, _ = p.HTTPTransportPreHook(bc, hreq)
		if _, sc, err := p.PreLLMHook(bc, streamReq); err != nil || sc != nil {
			t.Fatalf("PreLLMHook: sc=%+v err=%v", sc, err)
		}

		// Deliver first non-final chunk (commits stream and clears attemptActive).
		if _, _, err := p.PostLLMHook(bc, &schemas.BifrostResponse{}, nil); err != nil {
			t.Fatalf("chunk 1 PostLLMHook: %v", err)
		}
		if got := p.Status()["in_flight"]; got != int64(1) {
			t.Fatalf("expected in_flight=1 after chunk 1, got %v", got)
		}

		// Abandon stream mid-flight via root cancellation.
		bc.Cancel()
		select {
		case <-spy.finishCh:
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for mid-stream root cancellation to settle limits lease")
		}

		// Follow-up hooks must not double-settle.
		_ = p.HTTPTransportPostHook(bc, hreq, nil)
		bc.SetValue(schemas.BifrostContextKeyStreamEndIndicator, true)
		_, _, _ = p.PostLLMHook(bc, &schemas.BifrostResponse{}, nil)

		if spy.finishCount.Load() != 1 {
			t.Fatalf("expected exactly 1 Finish call, got %d", spy.finishCount.Load())
		}
		if got := p.Status()["in_flight"]; got != int64(0) {
			t.Fatalf("expected in_flight=0 after abandonment, got %v", got)
		}

		// Slot must now be available for the next request.
		bcNext, hreqNext := newLimitTestCtx("vk-stream-cancel")
		_, _ = p.HTTPTransportPreHook(bcNext, hreqNext)
		if _, sc, err := p.PreLLMHook(bcNext, streamReq); err != nil || sc != nil {
			t.Fatalf("expected next request admitted after mid-stream cancel, got sc=%+v err=%v", sc, err)
		}
	})

	t.Run("transport_post_hook_backstop_after_first_chunk", func(t *testing.T) {
		t.Parallel()
		spy := newSpyStore(limits.NewMemoryStore(time.Minute, 30*time.Second))
		p := limits.NewWithStore(limits.Config{
			Enabled: true,
			Rules:   []limits.ScopeRule{{Scope: "vk", MaxInFlight: 1}},
		}, "memory", spy, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
		defer p.Cleanup()

		bc, hreq := newLimitTestCtx("vk-stream-backstop")
		_, _ = p.HTTPTransportPreHook(bc, hreq)
		if _, sc, err := p.PreLLMHook(bc, streamReq); err != nil || sc != nil {
			t.Fatalf("PreLLMHook: sc=%+v err=%v", sc, err)
		}
		// Chunk 1 arrives without streamEnd.
		_, _, _ = p.PostLLMHook(bc, &schemas.BifrostResponse{}, nil)

		// Stream terminates without ever delivering streamEnd; HTTPTransportPostHook settles it.
		if err := p.HTTPTransportPostHook(bc, hreq, nil); err != nil {
			t.Fatalf("HTTPTransportPostHook: %v", err)
		}
		bc.Cancel()

		if spy.finishCount.Load() != 1 {
			t.Fatalf("expected exactly 1 Finish call via backstop, got %d", spy.finishCount.Load())
		}
		if got := p.Status()["in_flight"]; got != int64(0) {
			t.Fatalf("expected in_flight=0 after backstop, got %v", got)
		}
	})

	t.Run("attempt_active_guards_pre_chunk_transport_post_hook", func(t *testing.T) {
		t.Parallel()
		spy := newSpyStore(limits.NewMemoryStore(time.Minute, 30*time.Second))
		p := limits.NewWithStore(limits.Config{
			Enabled: true,
			Rules:   []limits.ScopeRule{{Scope: "vk", MaxInFlight: 1}},
		}, "memory", spy, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
		defer p.Cleanup()

		bc, hreq := newLimitTestCtx("vk-active-guard")
		_, _ = p.HTTPTransportPreHook(bc, hreq)
		if _, sc, err := p.PreLLMHook(bc, streamReq); err != nil || sc != nil {
			t.Fatalf("PreLLMHook: sc=%+v err=%v", sc, err)
		}
		// Before any chunk returns, attemptActive is true so HTTPTransportPostHook must not settle prematurely.
		_ = p.HTTPTransportPostHook(bc, hreq, nil)
		if spy.finishCount.Load() != 0 || p.Status()["in_flight"] != int64(1) {
			t.Fatalf("expected active pre-chunk attempt kept open, finish=%d in_flight=%v",
				spy.finishCount.Load(), p.Status()["in_flight"])
		}
		bc.SetValue(schemas.BifrostContextKeyStreamEndIndicator, true)
		_, _, _ = p.PostLLMHook(bc, &schemas.BifrostResponse{}, nil)
		if spy.finishCount.Load() != 1 || p.Status()["in_flight"] != int64(0) {
			t.Fatalf("expected final PostLLMHook to settle once, finish=%d in_flight=%v",
				spy.finishCount.Load(), p.Status()["in_flight"])
		}
	})

	t.Run("concurrent_settlement_race", func(t *testing.T) {
		t.Parallel()
		spy := newSpyStore(limits.NewMemoryStore(time.Minute, 30*time.Second))
		p := limits.NewWithStore(limits.Config{
			Enabled: true,
			Rules:   []limits.ScopeRule{{Scope: "vk", MaxInFlight: 100}},
		}, "memory", spy, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
		defer p.Cleanup()

		const iterations = 50
		for range iterations {
			bc, hreq := newLimitTestCtx("vk-race")
			_, _ = p.HTTPTransportPreHook(bc, hreq)
			if _, sc, err := p.PreLLMHook(bc, streamReq); err != nil || sc != nil {
				t.Fatalf("PreLLMHook: sc=%+v err=%v", sc, err)
			}
			_, _, _ = p.PostLLMHook(bc, &schemas.BifrostResponse{}, nil)

			var wg sync.WaitGroup
			wg.Go(func() { bc.Cancel() })
			wg.Go(func() { _ = p.HTTPTransportPostHook(bc, hreq, nil) })
			wg.Go(func() {
				endCtx := schemas.NewBifrostContext(bc, schemas.NoDeadline)
				endCtx.SetValue(schemas.BifrostContextKeyStreamEndIndicator, true)
				_, _, _ = p.PostLLMHook(endCtx, &schemas.BifrostResponse{}, nil)
			})
			wg.Go(func() { _, _ = p.EndRequests(context.Background()) })
			wg.Wait()
		}

		if spy.finishCount.Load() != iterations {
			t.Fatalf("expected exactly %d Finish calls across concurrent racers, got %d",
				iterations, spy.finishCount.Load())
		}
		if got := p.Status()["in_flight"]; got != int64(0) {
			t.Fatalf("expected in_flight=0 after concurrent race, got %v", got)
		}
	})
}

// withFallback returns a request of type rt that names one fallback, so a
// failed attempt leaves Bifrost a fallback to try.
func withFallback(rt schemas.RequestType) *schemas.BifrostRequest {
	return &schemas.BifrostRequest{RequestType: rt, ChatRequest: &schemas.BifrostChatRequest{
		Fallbacks: []schemas.Fallback{{Provider: schemas.OpenAI, Model: "fallback"}},
	}}
}

func TestLimitsPlugin_StreamPreambleVsCommittedFallback(t *testing.T) {
	t.Parallel()
	discard := slog.New(slog.NewTextHandler(io.Discard, nil))

	retryableErr := func() *schemas.BifrostError {
		return &schemas.BifrostError{
			StatusCode:     new(http.StatusServiceUnavailable),
			AllowFallbacks: new(true),
			Error:          &schemas.ErrorField{Message: "upstream overloaded"},
		}
	}

	t.Run("responses_startup_frames_allow_fallback_without_409", func(t *testing.T) {
		t.Parallel()
		spy := newSpyStore(limits.NewMemoryStore(time.Minute, 30*time.Second))
		p := limits.NewWithStore(limits.Config{
			Enabled: true,
			Rules:   []limits.ScopeRule{{Scope: "vk", MaxInFlight: 1}},
		}, "memory", spy, nil, discard)
		defer p.Cleanup()

		bc, hreq := newLimitTestCtx("vk-resp-preamble")
		bc.SetValue(schemas.BifrostContextKeyFallbackIndex, 0)
		_, _ = p.HTTPTransportPreHook(bc, hreq)

		req := withFallback(schemas.ResponsesStreamRequest)
		if _, sc, err := p.PreLLMHook(bc, req); err != nil || sc != nil {
			t.Fatalf("attempt 1 PreLLMHook: sc=%+v err=%v", sc, err)
		}

		preambles := []*schemas.BifrostResponse{
			{ResponsesStreamResponse: &schemas.BifrostResponsesStreamResponse{
				Type:     schemas.ResponsesStreamResponseTypeCreated,
				Response: &schemas.BifrostResponsesResponse{Status: new("in_progress")},
			}},
			{ResponsesStreamResponse: &schemas.BifrostResponsesStreamResponse{
				Type:     schemas.ResponsesStreamResponseTypeInProgress,
				Response: &schemas.BifrostResponsesResponse{Status: new("in_progress")},
			}},
			{ResponsesStreamResponse: &schemas.BifrostResponsesStreamResponse{
				Type:     schemas.ResponsesStreamResponseTypeQueued,
				Response: &schemas.BifrostResponsesResponse{Status: new("queued")},
			}},
			{ResponsesStreamResponse: &schemas.BifrostResponsesStreamResponse{
				Type: schemas.ResponsesStreamResponseTypePing,
			}},
			{ResponsesStreamResponse: &schemas.BifrostResponsesStreamResponse{
				Type: schemas.ResponsesStreamResponseTypeSafeguardsUpdate,
			}},
			{ResponsesStreamResponse: &schemas.BifrostResponsesStreamResponse{
				Type: schemas.ResponsesStreamResponseTypeOutputItemAdded,
				Item: &schemas.ResponsesMessage{
					Type:    new(schemas.ResponsesMessageTypeMessage),
					Role:    new(schemas.ResponsesInputMessageRoleAssistant),
					Status:  new("in_progress"),
					Content: &schemas.ResponsesMessageContent{ContentBlocks: []schemas.ResponsesMessageContentBlock{}},
				},
			}},
			{ResponsesStreamResponse: &schemas.BifrostResponsesStreamResponse{
				Type: schemas.ResponsesStreamResponseTypeOutputItemAdded,
			}},
			{ResponsesStreamResponse: &schemas.BifrostResponsesStreamResponse{
				Type: schemas.ResponsesStreamResponseTypeContentPartAdded,
				Part: &schemas.ResponsesMessageContentBlock{
					Type: schemas.ResponsesOutputMessageContentTypeText,
					Text: new(""),
				},
			}},
			{ResponsesStreamResponse: &schemas.BifrostResponsesStreamResponse{
				Type: schemas.ResponsesStreamResponseTypeContentPartAdded,
			}},
		}
		for i, frame := range preambles {
			if _, _, err := p.PostLLMHook(bc, frame, nil); err != nil {
				t.Fatalf("preamble %d PostLLMHook: %v", i, err)
			}
		}

		// Primary fails before any real output: lease must remain open for fallback.
		_, _, _ = p.PostLLMHook(bc, nil, retryableErr())
		if spy.finishCount.Load() != 0 || p.Status()["in_flight"] != int64(1) {
			t.Fatalf("expected lease kept open after preamble failure, finish=%d in_flight=%v",
				spy.finishCount.Load(), p.Status()["in_flight"])
		}

		// Fallback attempt must proceed without HTTP 409 request_ended.
		bc.SetValue(schemas.BifrostContextKeyFallbackIndex, 1)
		if _, sc, err := p.PreLLMHook(bc, req); err != nil || sc != nil {
			t.Fatalf("fallback PreLLMHook rejected with sc=%+v err=%v", sc, err)
		}

		// Deliver real output delta and final streamEnd chunk.
		deltaResp := &schemas.BifrostResponse{
			ResponsesStreamResponse: &schemas.BifrostResponsesStreamResponse{
				Type:  schemas.ResponsesStreamResponseTypeOutputTextDelta,
				Delta: new("hello"),
			},
		}
		_, _, _ = p.PostLLMHook(bc, deltaResp, nil)

		endCtx := schemas.NewBifrostContext(bc, schemas.NoDeadline)
		endCtx.SetValue(schemas.BifrostContextKeyStreamEndIndicator, true)
		finalResp := &schemas.BifrostResponse{
			ResponsesStreamResponse: &schemas.BifrostResponsesStreamResponse{
				Type: schemas.ResponsesStreamResponseTypeCompleted,
				Response: &schemas.BifrostResponsesResponse{
					Usage: &schemas.ResponsesResponseUsage{InputTokens: 5, OutputTokens: 3, TotalTokens: 8},
				},
			},
		}
		_, _, _ = p.PostLLMHook(endCtx, finalResp, nil)

		if spy.finishCount.Load() != 1 || p.Status()["in_flight"] != int64(0) {
			t.Fatalf("expected exactly 1 settlement after fallback completion, finish=%d in_flight=%v",
				spy.finishCount.Load(), p.Status()["in_flight"])
		}
	})

	t.Run("chat_empty_choices_and_role_only_frames_allow_fallback_without_409", func(t *testing.T) {
		t.Parallel()
		spy := newSpyStore(limits.NewMemoryStore(time.Minute, 30*time.Second))
		p := limits.NewWithStore(limits.Config{
			Enabled: true,
			Rules:   []limits.ScopeRule{{Scope: "vk", MaxInFlight: 1}},
		}, "memory", spy, nil, discard)
		defer p.Cleanup()

		bc, hreq := newLimitTestCtx("vk-chat-preamble")
		bc.SetValue(schemas.BifrostContextKeyFallbackIndex, 0)
		_, _ = p.HTTPTransportPreHook(bc, hreq)

		req := withFallback(schemas.ChatCompletionStreamRequest)
		if _, sc, err := p.PreLLMHook(bc, req); err != nil || sc != nil {
			t.Fatalf("attempt 1 PreLLMHook: sc=%+v err=%v", sc, err)
		}

		chatPreambles := []*schemas.BifrostResponse{
			{ChatResponse: &schemas.BifrostChatResponse{}},
			{ChatResponse: &schemas.BifrostChatResponse{Choices: []schemas.BifrostResponseChoice{}}},
			{ChatResponse: &schemas.BifrostChatResponse{
				Choices: []schemas.BifrostResponseChoice{{
					ChatStreamResponseChoice: &schemas.ChatStreamResponseChoice{
						Delta: &schemas.ChatStreamResponseChoiceDelta{
							Role:    new(string(schemas.ChatMessageRoleAssistant)),
							Content: new(""),
						},
					},
				}},
			}},
		}
		for i, frame := range chatPreambles {
			if _, _, err := p.PostLLMHook(bc, frame, nil); err != nil {
				t.Fatalf("chat preamble %d PostLLMHook: %v", i, err)
			}
		}

		_, _, _ = p.PostLLMHook(bc, nil, retryableErr())
		if spy.finishCount.Load() != 0 || p.Status()["in_flight"] != int64(1) {
			t.Fatalf("expected lease kept open after empty-choices chat preamble failure, finish=%d in_flight=%v",
				spy.finishCount.Load(), p.Status()["in_flight"])
		}

		bc.SetValue(schemas.BifrostContextKeyFallbackIndex, 1)
		if _, sc, err := p.PreLLMHook(bc, req); err != nil || sc != nil {
			t.Fatalf("fallback PreLLMHook rejected with sc=%+v err=%v", sc, err)
		}

		endCtx := schemas.NewBifrostContext(bc, schemas.NoDeadline)
		endCtx.SetValue(schemas.BifrostContextKeyStreamEndIndicator, true)
		_, _, _ = p.PostLLMHook(endCtx, &schemas.BifrostResponse{
			ChatResponse: &schemas.BifrostChatResponse{
				Usage: &schemas.BifrostLLMUsage{PromptTokens: 4, CompletionTokens: 2},
			},
		}, nil)
		if spy.finishCount.Load() != 1 || p.Status()["in_flight"] != int64(0) {
			t.Fatalf("expected 1 settlement after fallback, finish=%d in_flight=%v",
				spy.finishCount.Load(), p.Status()["in_flight"])
		}
	})

	t.Run("committed_output_frames_settle_and_block_fallback_with_409", func(t *testing.T) {
		t.Parallel()
		cases := []struct {
			name    string
			reqType schemas.RequestType
			chunk   *schemas.BifrostResponse
		}{
			{
				name:    "responses_output_text_delta",
				reqType: schemas.ResponsesStreamRequest,
				chunk: &schemas.BifrostResponse{
					ResponsesStreamResponse: &schemas.BifrostResponsesStreamResponse{
						Type:  schemas.ResponsesStreamResponseTypeOutputTextDelta,
						Delta: new("hello"),
					},
				},
			},
			{
				name:    "responses_function_call_item_added",
				reqType: schemas.ResponsesStreamRequest,
				chunk: &schemas.BifrostResponse{
					ResponsesStreamResponse: &schemas.BifrostResponsesStreamResponse{
						Type: schemas.ResponsesStreamResponseTypeOutputItemAdded,
						Item: &schemas.ResponsesMessage{
							Type: new(schemas.ResponsesMessageTypeFunctionCall),
							ResponsesToolMessage: &schemas.ResponsesToolMessage{
								CallID: new("call_1"),
								Name:   new("lookup"),
							},
						},
					},
				},
			},
			{
				name:    "responses_content_part_non_empty_text",
				reqType: schemas.ResponsesStreamRequest,
				chunk: &schemas.BifrostResponse{
					ResponsesStreamResponse: &schemas.BifrostResponsesStreamResponse{
						Type: schemas.ResponsesStreamResponseTypeContentPartAdded,
						Part: &schemas.ResponsesMessageContentBlock{
							Type: schemas.ResponsesOutputMessageContentTypeText,
							Text: new(" "),
						},
					},
				},
			},
			{
				name:    "responses_content_part_refusal",
				reqType: schemas.ResponsesStreamRequest,
				chunk: &schemas.BifrostResponse{
					ResponsesStreamResponse: &schemas.BifrostResponsesStreamResponse{
						Type: schemas.ResponsesStreamResponseTypeContentPartAdded,
						Part: &schemas.ResponsesMessageContentBlock{
							Type: schemas.ResponsesOutputMessageContentTypeRefusal,
							ResponsesOutputMessageContentRefusal: &schemas.ResponsesOutputMessageContentRefusal{
								Refusal: "Cannot comply",
							},
						},
					},
				},
			},
			{
				name:    "chat_content_delta",
				reqType: schemas.ChatCompletionStreamRequest,
				chunk: &schemas.BifrostResponse{
					ChatResponse: &schemas.BifrostChatResponse{
						Choices: []schemas.BifrostResponseChoice{{
							ChatStreamResponseChoice: &schemas.ChatStreamResponseChoice{
								Delta: &schemas.ChatStreamResponseChoiceDelta{Content: new("hello")},
							},
						}},
					},
				},
			},
			{
				name:    "chat_usage_chunk",
				reqType: schemas.ChatCompletionStreamRequest,
				chunk: &schemas.BifrostResponse{
					ChatResponse: &schemas.BifrostChatResponse{
						Usage: &schemas.BifrostLLMUsage{PromptTokens: 5, CompletionTokens: 2, TotalTokens: 7},
					},
				},
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				spy := newSpyStore(limits.NewMemoryStore(time.Minute, 30*time.Second))
				p := limits.NewWithStore(limits.Config{
					Enabled: true,
					Rules:   []limits.ScopeRule{{Scope: "vk", MaxInFlight: 1}},
				}, "memory", spy, nil, discard)
				defer p.Cleanup()

				bc, hreq := newLimitTestCtx("vk-commit-" + tc.name)
				bc.SetValue(schemas.BifrostContextKeyFallbackIndex, 0)
				_, _ = p.HTTPTransportPreHook(bc, hreq)

				req := &schemas.BifrostRequest{RequestType: tc.reqType}
				if _, sc, err := p.PreLLMHook(bc, req); err != nil || sc != nil {
					t.Fatalf("PreLLMHook: sc=%+v err=%v", sc, err)
				}
				if _, _, err := p.PostLLMHook(bc, tc.chunk, nil); err != nil {
					t.Fatalf("output PostLLMHook: %v", err)
				}

				// Error after committed output settles immediately instead of keeping lease open.
				_, _, _ = p.PostLLMHook(bc, nil, retryableErr())
				if spy.finishCount.Load() != 1 || p.Status()["in_flight"] != int64(0) {
					t.Fatalf("expected committed stream error to settle immediately, finish=%d in_flight=%v",
						spy.finishCount.Load(), p.Status()["in_flight"])
				}

				// A subsequent fallback attempt on an already-ended request returns HTTP 409 request_ended.
				bc.SetValue(schemas.BifrostContextKeyFallbackIndex, 1)
				_, sc, err := p.PreLLMHook(bc, req)
				if err != nil || sc == nil || sc.Error == nil || sc.Error.StatusCode == nil || *sc.Error.StatusCode != http.StatusConflict {
					t.Fatalf("expected HTTP 409 request_ended on retry after committed output, got sc=%+v err=%v", sc, err)
				}
			})
		}
	})
}

func TestLimitsPlugin_EndRequestsNilContext(t *testing.T) {
	t.Parallel()
	spy := newSpyStore(limits.NewMemoryStore(time.Minute, 30*time.Second))
	p := limits.NewWithStore(limits.Config{
		Enabled: true,
		Rules:   []limits.ScopeRule{{Scope: "vk", MaxInFlight: 1}},
	}, "memory", spy, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	defer p.Cleanup()

	bc, hreq := newLimitTestCtx("vk-nil-ctx")
	_, _ = p.HTTPTransportPreHook(bc, hreq)
	if _, sc, err := p.PreLLMHook(bc, &schemas.BifrostRequest{RequestType: schemas.ChatCompletionRequest}); err != nil || sc != nil {
		t.Fatalf("PreLLMHook: sc=%+v err=%v", sc, err)
	}

	var nilCtx context.Context
	n, err := p.EndRequests(nilCtx)
	if err != nil || n != 1 {
		t.Fatalf("EndRequests(nil): got n=%d err=%v, want n=1 err=nil", n, err)
	}
	if spy.finishCount.Load() != 1 || p.Status()["in_flight"] != int64(0) {
		t.Fatalf("expected lease released on EndRequests(nil), finish=%d in_flight=%v",
			spy.finishCount.Load(), p.Status()["in_flight"])
	}
}
