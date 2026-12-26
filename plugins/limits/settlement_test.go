package limits_test

import (
	"context"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/maximhq/bifrost/core/schemas"

	"github.com/ahmedabdou14/o2router/internal/settle"
	"github.com/ahmedabdou14/o2router/plugins/limits"
)

func billedErr(prompt, completion int) *schemas.BifrostError {
	e := &schemas.BifrostError{Error: &schemas.ErrorField{Message: "upstream failed"}}
	e.ExtraFields.BilledUsage = &schemas.BifrostLLMUsage{PromptTokens: prompt, CompletionTokens: completion}
	return e
}

func cancelledErr(prompt int) *schemas.BifrostError {
	e := billedErr(prompt, 0)
	e.Error.Type = new(schemas.RequestCancelled)
	return e
}

// budgetCtx is a request context as real Bifrost builds it: the fallback
// index is set, to 0, on the primary attempt of every request.
func budgetCtx(vk string, usd float64) (*schemas.BifrostContext, *schemas.HTTPRequest) {
	bc, hreq := newLimitTestCtx(vk)
	bc.SetValue(schemas.BifrostContextKeyModelCatalog, fakeCatalog{usd: usd})
	bc.SetValue(schemas.BifrostContextKeyFallbackIndex, 0)
	return bc, hreq
}

func TestPlugin_FailedRequestWithoutFallbacksSettlesBilledUsage(t *testing.T) {
	t.Parallel()
	p, spy := budgetPlugin(t)
	bc, hreq := budgetCtx("vk-no-fallbacks", 0.1)
	_, _ = p.HTTPTransportPreHook(bc, hreq)
	_, _, _ = p.PreLLMHook(bc, chatReq)
	_, _, _ = p.PostLLMHook(bc, nil, billedErr(5, 0))
	if spy.finishes.Load() != 1 || spy.cost.Load() != 100_000 {
		t.Fatalf("finishes = %d cost = %d, want the billed usage settled in PostLLMHook", spy.finishes.Load(), spy.cost.Load())
	}
	_ = p.HTTPTransportPostHook(bc, hreq, nil)
	if spy.finishes.Load() != 1 {
		t.Fatal("backstop settled twice")
	}
}

func TestPlugin_SSEBackstopKeepsActiveNonStream(t *testing.T) {
	t.Parallel()
	p, spy := budgetPlugin(t)
	bc, hreq := budgetCtx("vk-unary-sse", 0.1)
	_, _ = p.HTTPTransportPreHook(bc, hreq)
	if _, sc, err := p.PreLLMHook(bc, chatReq); err != nil || sc != nil {
		t.Fatalf("admission: short circuit=%+v err=%v", sc, err)
	}
	hresp := &schemas.HTTPResponse{StatusCode: http.StatusOK, Headers: map[string]string{"Content-Type": "text/event-stream"}}
	_ = p.HTTPTransportPostHook(bc, hreq, hresp)
	if spy.finishes.Load() != 0 {
		t.Fatal("SSE metadata ended an active non-stream request")
	}
	_, _, _ = p.PostLLMHook(bc, chatResp(7, 3), nil)
	if spy.finishes.Load() != 1 || spy.tokens.Load() != 10 {
		t.Fatalf("finishes = %d tokens = %d, want the LLM hook to settle once", spy.finishes.Load(), spy.tokens.Load())
	}
}

func TestPlugin_BilledUsageAccumulatesAcrossAttempts(t *testing.T) {
	t.Parallel()
	req := withFallback(schemas.ChatCompletionRequest)

	t.Run("a later attempt succeeds", func(t *testing.T) {
		t.Parallel()
		p, spy := budgetPlugin(t)
		bc, hreq := budgetCtx("vk-accumulate", 0.1)
		_, _ = p.HTTPTransportPreHook(bc, hreq)
		_, _, _ = p.PreLLMHook(bc, req)
		_, _, _ = p.PostLLMHook(bc, nil, billedErr(5, 2))
		if spy.finishes.Load() != 0 {
			t.Fatal("settled while a fallback remained")
		}
		bc.SetValue(schemas.BifrostContextKeyFallbackIndex, 1)
		_, _, _ = p.PreLLMHook(bc, req)
		_, _, _ = p.PostLLMHook(bc, chatResp(10, 5), nil)
		if spy.finishes.Load() != 1 || spy.cost.Load() != 200_000 || spy.tokens.Load() != 22 {
			t.Fatalf("finishes = %d cost = %d tokens = %d, want both attempts settled once", spy.finishes.Load(), spy.cost.Load(), spy.tokens.Load())
		}
	})

	t.Run("no later attempt runs", func(t *testing.T) {
		t.Parallel()
		p, spy := budgetPlugin(t)
		bc, hreq := budgetCtx("vk-skipped-fallback", 0.1)
		_, _ = p.HTTPTransportPreHook(bc, hreq)
		_, _, _ = p.PreLLMHook(bc, req)
		_, _, _ = p.PostLLMHook(bc, nil, billedErr(5, 2))
		_ = p.HTTPTransportPostHook(bc, hreq, nil)
		if spy.finishes.Load() != 1 || spy.cost.Load() != 100_000 || spy.tokens.Load() != 7 {
			t.Fatalf("finishes = %d cost = %d tokens = %d, want the backstop to settle the billed usage", spy.finishes.Load(), spy.cost.Load(), spy.tokens.Load())
		}
	})

	t.Run("shutdown drain", func(t *testing.T) {
		t.Parallel()
		p, spy := budgetPlugin(t)
		bc, hreq := budgetCtx("vk-drained", 0.1)
		_, _ = p.HTTPTransportPreHook(bc, hreq)
		_, _, _ = p.PreLLMHook(bc, req)
		_, _, _ = p.PostLLMHook(bc, nil, billedErr(5, 2))
		if n, _ := p.EndRequests(t.Context()); n != 1 || spy.cost.Load() != 100_000 {
			t.Fatalf("drained %d cost = %d, want the billed usage settled", n, spy.cost.Load())
		}
	})
}

// TestPlugin_CancelledStreamSettlesBilledUsage cancels the client's context
// first, as a disconnect does, and runs Bifrost's cancellation PostLLMHook
// after: the stream is charged what it billed, once.
func TestPlugin_CancelledStreamSettlesBilledUsage(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		p, spy := budgetPlugin(t)
		root, cancel := context.WithCancel(context.Background())
		bc := schemas.NewBifrostContext(root, schemas.NoDeadline)
		bc.SetValue(schemas.BifrostContextKeyModelCatalog, fakeCatalog{usd: 0.3})
		bc.SetValue(schemas.BifrostContextKeyFallbackIndex, 0)
		_, _ = p.HTTPTransportPreHook(bc, &schemas.HTTPRequest{Headers: map[string]string{"x-bf-vk": "vk-disconnect"}})
		streamReq := &schemas.BifrostRequest{RequestType: schemas.ChatCompletionStreamRequest}
		if _, sc, _ := p.PreLLMHook(bc, streamReq); sc != nil {
			t.Fatal(sc)
		}
		_, _, _ = p.PostLLMHook(bc, chatResp(0, 1), nil)

		cancel()
		synctest.Wait()
		bc.SetValue(schemas.BifrostContextKeyStreamEndIndicator, true)
		_, _, _ = p.PostLLMHook(bc, nil, cancelledErr(9))
		if spy.finishes.Load() != 1 || spy.cost.Load() != 300_000 || spy.tokens.Load() != 9 {
			t.Fatalf("finishes = %d cost = %d tokens = %d, want the cancelled stream's billed usage", spy.finishes.Load(), spy.cost.Load(), spy.tokens.Load())
		}
		time.Sleep(time.Minute)
		if spy.finishes.Load() != 1 {
			t.Fatal("the abandon path settled again")
		}
	})
}

// TestPlugin_NonChatRequestTypesAreBudgeted charges image, audio and other
// billable requests and refuses them with 402 once the budget is spent.
func TestPlugin_NonChatRequestTypesAreBudgeted(t *testing.T) {
	t.Parallel()
	types := map[schemas.RequestType]*schemas.BifrostResponse{
		schemas.ImageGenerationRequest: {ImageGenerationResponse: &schemas.BifrostImageGenerationResponse{Usage: &schemas.ImageUsage{InputTokens: 3, OutputTokens: 4}}},
		schemas.SpeechRequest:          {SpeechResponse: &schemas.BifrostSpeechResponse{Usage: &schemas.SpeechUsage{InputTokens: 7}}},
		schemas.TranscriptionRequest:   {TranscriptionResponse: &schemas.BifrostTranscriptionResponse{Usage: &schemas.TranscriptionUsage{TotalTokens: new(7)}}},
		schemas.OCRRequest:             {OCRResponse: &schemas.BifrostOCRResponse{}},
		schemas.VideoGenerationRequest: {VideoGenerationResponse: &schemas.BifrostVideoGenerationResponse{}},
		schemas.PassthroughRequest:     {PassthroughResponse: &schemas.BifrostPassthroughResponse{}},
	}
	for rt, resp := range types {
		t.Run(string(rt), func(t *testing.T) {
			t.Parallel()
			spy := &costSpy{Store: limits.NewMemoryStore(time.Minute, 30*time.Second)}
			p := limits.NewWithStore(limits.Config{Enabled: true, Rules: []limits.ScopeRule{
				{Scope: "vk", Budgets: []limits.BudgetRule{{Window: "24h", LimitUSD: 1}}},
			}}, "memory", spy, nil, discard)
			t.Cleanup(func() { _ = p.Cleanup() })
			req := &schemas.BifrostRequest{RequestType: rt}

			bc, hreq := budgetCtx("vk-"+string(rt), 1)
			_, _ = p.HTTPTransportPreHook(bc, hreq)
			if _, sc, _ := p.PreLLMHook(bc, req); sc != nil {
				t.Fatalf("first request refused: %+v", sc)
			}
			_, _, _ = p.PostLLMHook(bc, resp, nil)
			if spy.cost.Load() != 1_000_000 {
				t.Fatalf("cost = %d, want the response priced", spy.cost.Load())
			}

			bc, hreq = budgetCtx("vk-"+string(rt), 1)
			_, _ = p.HTTPTransportPreHook(bc, hreq)
			_, sc, _ := p.PreLLMHook(bc, req)
			if sc == nil || *sc.Error.StatusCode != http.StatusPaymentRequired || *sc.Error.Error.Code != string(limits.KindBudget) {
				t.Fatalf("after the budget: %+v, want 402 budget_exceeded", sc)
			}
		})
	}
}

// unrecorded is a store that drops every charge, as Valkey does in an outage.
type unrecorded struct{ limits.Store }

func (s unrecorded) Finish(ctx context.Context, tenant, id string, scopes []limits.ScopeLimit, tokens int, _ int64, held limits.Held) ([]limits.BudgetAlert, bool) {
	s.Store.Finish(ctx, tenant, id, scopes, tokens, 0, held)
	return nil, false
}

func TestPlugin_SettledCostCountsOnlyRecordedCharges(t *testing.T) {
	t.Parallel()
	p := limits.NewWithStore(limits.Config{Enabled: true, Rules: []limits.ScopeRule{
		{Scope: "vk", Budgets: []limits.BudgetRule{{Window: "24h", LimitUSD: 10}}},
	}}, "valkey", unrecorded{limits.NewMemoryStore(time.Minute, 30*time.Second)}, nil, discard)
	t.Cleanup(func() { _ = p.Cleanup() })
	if sc := call(t, p, "vk-outage", 0.5); sc != nil {
		t.Fatal(sc)
	}
	if got := p.Status()["cost_micro_usd_settled_total"]; got != int64(0) {
		t.Fatalf("cost_micro_usd_settled_total = %v, want 0 for a dropped charge", got)
	}
}

type countingStore struct {
	limits.Store
	finishes atomic.Int32
	tokens   atomic.Int64
	cost     atomic.Int64
}

func (s *countingStore) Finish(ctx context.Context, tenant, id string, scopes []limits.ScopeLimit, tokens int, cost int64, held limits.Held) ([]limits.BudgetAlert, bool) {
	s.finishes.Add(1)
	s.tokens.Add(int64(tokens))
	s.cost.Add(cost)
	return s.Store.Finish(ctx, tenant, id, scopes, tokens, cost, held)
}

func TestPlugin_ConcurrentPostHookAndEndRequestsDoubleSettle(t *testing.T) {
	t.Parallel()
	for _, withLifecycle := range []bool{false, true} {
		name := "without_lifecycle"
		if withLifecycle {
			name = "with_lifecycle"
		}
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			for range 12 {
				cs := &countingStore{Store: limits.NewMemoryStore(time.Minute, 30*time.Second)}
				p := limits.NewWithStore(limits.Config{
					Enabled: true,
					Rules: []limits.ScopeRule{{
						Scope:       "vk",
						MaxInFlight: 1,
						Budgets:     []limits.BudgetRule{{Window: "24h", LimitUSD: 10}},
					}},
				}, "memory", cs, nil, discard)

				bc, hreq := budgetCtx("vk-race", 0.25)
				var lc *settle.Lifecycle
				if withLifecycle {
					lc = settle.ResetRequestLifecycle(bc, nil)
				}
				_, _ = p.HTTPTransportPreHook(bc, hreq)
				req := chatReq
				if lc != nil {
					lc.BeginAttempt(bc, req)
					lc.EnterWorker()
					lc.BeginLLMCallSpan()
				}
				_, sc, err := p.PreLLMHook(bc, req)
				if err != nil || sc != nil {
					t.Fatalf("PreLLMHook failed: sc=%+v err=%v", sc, err)
				}

				resp := chatResp(11, 7)

				start := make(chan struct{})
				var wg sync.WaitGroup
				wg.Go(func() {
					<-start
					_, _, _ = p.PostLLMHook(bc, resp, nil)
					if lc != nil {
						lc.LeaveWorker(bc, nil)
					}
				})
				wg.Go(func() {
					<-start
					_, _ = p.EndRequests(context.Background())
				})
				close(start)
				wg.Wait()

				if got := cs.finishes.Load(); got != 1 {
					t.Fatalf("Finish count = %d, want 1", got)
				}
				if got := p.Status()["in_flight"]; got != int64(0) {
					t.Fatalf("in_flight = %v, want 0", got)
				}
				_ = p.Cleanup()
			}

			// Verify subsequent admission succeeds cleanly after concurrent PostLLMHook + HTTPTransportPostHook.
			cs := &countingStore{Store: limits.NewMemoryStore(time.Minute, 30*time.Second)}
			p := limits.NewWithStore(limits.Config{
				Enabled: true,
				Rules: []limits.ScopeRule{{
					Scope:       "vk",
					MaxInFlight: 1,
					Budgets:     []limits.BudgetRule{{Window: "24h", LimitUSD: 10}},
				}},
			}, "memory", cs, nil, discard)
			t.Cleanup(func() { _ = p.Cleanup() })

			bc, hreq := budgetCtx("vk-reuse", 0.25)
			var lc *settle.Lifecycle
			if withLifecycle {
				lc = settle.ResetRequestLifecycle(bc, nil)
			}
			_, _ = p.HTTPTransportPreHook(bc, hreq)
			req := chatReq
			if lc != nil {
				lc.BeginAttempt(bc, req)
				lc.EnterWorker()
			}
			_, sc, _ := p.PreLLMHook(bc, req)
			if sc != nil {
				t.Fatalf("first PreLLMHook short-circuited: %+v", sc)
			}
			resp := chatResp(6, 4)
			start := make(chan struct{})
			var wg sync.WaitGroup
			wg.Go(func() {
				<-start
				_, _, _ = p.PostLLMHook(bc, resp, nil)
				if lc != nil {
					lc.LeaveWorker(bc, nil)
				}
			})
			wg.Go(func() {
				<-start
				_ = p.HTTPTransportPostHook(bc, hreq, &schemas.HTTPResponse{StatusCode: 200})
			})
			close(start)
			wg.Wait()

			if got := cs.finishes.Load(); got != 1 {
				t.Fatalf("Finish count = %d, want 1", got)
			}
			bc2, hreq2 := budgetCtx("vk-reuse", 0.25)
			_, _ = p.HTTPTransportPreHook(bc2, hreq2)
			if _, sc2, _ := p.PreLLMHook(bc2, chatReq); sc2 != nil {
				t.Fatalf("subsequent admission blocked after settlement: %+v", sc2)
			}
		})
	}
}
