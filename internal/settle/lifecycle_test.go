package settle_test

import (
	"context"
	"encoding/json"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/maximhq/bifrost/core/schemas"

	"github.com/ahmedabdou14/o2router/internal/settle"
	"github.com/ahmedabdou14/o2router/internal/websearchctx"
)

type stubCatalog struct {
	fn func(ctx *schemas.BifrostContext, resp *schemas.BifrostResponse) float64
}

func (s *stubCatalog) GetModelInfo(schemas.ModelProvider, string) *schemas.Model { return nil }
func (s *stubCatalog) CalculateRequestCost(ctx *schemas.BifrostContext, resp *schemas.BifrostResponse) float64 {
	return s.fn(ctx, resp)
}

func (s *stubCatalog) CalculateRequestCostBreakdown(*schemas.BifrostContext, *schemas.BifrostResponse) *schemas.BifrostCost {
	return nil
}

func TestLifecycleIsolationAndLIFOCleanups(t *testing.T) {
	t.Parallel()

	root := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
	lc1 := settle.ResetRequestLifecycle(root, nil)

	var order []string
	lc1.RegisterCleanup(func() { order = append(order, "first-registered") })
	lc1.RegisterCleanup(func() { order = append(order, "second-registered") })

	if got := settle.LifecycleFromContext(root); got != lc1 {
		t.Fatalf("root lifecycle = %v, want %v", got, lc1)
	}

	// Derived child BifrostContext (e.g. MCP agent child) must not see parent's Lifecycle.
	child := schemas.NewBifrostContext(root, schemas.NoDeadline)
	if got := settle.LifecycleFromContext(child); got != nil {
		t.Fatalf("derived child lifecycle = %v, want nil", got)
	}

	// Internal sub-request (SkipPluginPipeline) must not see Lifecycle even via context.WithValue.
	internalCtx := context.WithValue(root, schemas.BifrostContextKeySkipPluginPipeline, true)
	if got := settle.LifecycleFromContext(internalCtx); got != nil {
		t.Fatalf("internal sub-request lifecycle = %v, want nil", got)
	}

	// Resetting lifecycle on a reused root runs prior cleanups in LIFO order.
	lc2 := settle.ResetRequestLifecycle(root, nil)
	if lc2 == lc1 {
		t.Fatal("ResetRequestLifecycle must allocate a fresh Lifecycle")
	}
	wantOrder := []string{"second-registered", "first-registered"}
	if !slices.Equal(order, wantOrder) {
		t.Fatalf("cleanup order = %v, want %v", order, wantOrder)
	}
	if got := settle.LifecycleFromContext(root); got != lc2 {
		t.Fatalf("reused root lifecycle = %v, want %v", got, lc2)
	}
}

func TestCalculateCostKeyScopedAndKeylessGuard(t *testing.T) {
	t.Parallel()

	var requiresKey atomic.Bool
	requiresKey.Store(false)

	var seenKeyID string
	var seenTier *schemas.BifrostServiceTier
	cat := &stubCatalog{fn: func(ctx *schemas.BifrostContext, resp *schemas.BifrostResponse) float64 {
		seenKeyID, _ = ctx.Value(schemas.BifrostContextKeySelectedKeyID).(string)
		if resp.ChatResponse != nil {
			seenTier = resp.ChatResponse.ServiceTier
		}
		if seenKeyID == "key-A" {
			return 0.50
		}
		return 0.10
	}}

	root := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
	root.SetValue(schemas.BifrostContextKeyModelCatalog, cat)
	// Simulate stale SelectedKeyID left over on a reused Go context from an earlier keyed request.
	root.SetValue(schemas.BifrostContextKeySelectedKeyID, "key-A")

	lc := settle.ResetRequestLifecycle(root, func(schemas.ModelProvider) bool {
		return requiresKey.Load()
	})

	// 1. Keyless VideoRemixRequest (lookup op) on reused ctx must NOT inherit stale key-A,
	// even if live config flips requiresKey to true mid-flight after EnterWorker!
	videoReq := &schemas.BifrostRequest{
		RequestType: schemas.VideoRemixRequest,
		VideoRemixRequest: &schemas.BifrostVideoRemixRequest{
			Provider: schemas.OpenAI,
		},
	}
	lc.BeginAttempt(root, videoReq)
	lc.EnterWorker()
	requiresKey.Store(true) // mid-flight reload after worker-setup

	videoResp := &schemas.BifrostResponse{
		VideoGenerationResponse: &schemas.BifrostVideoGenerationResponse{
			Status:  schemas.VideoStatusCompleted,
			Seconds: new("4"),
			ExtraFields: schemas.BifrostResponseExtraFields{
				RequestType: schemas.VideoRemixRequest,
				RoutingInfo: schemas.RoutingInfo{Provider: schemas.OpenAI},
			},
		},
	}
	cost, ok := settle.CalculateCostWithFlag(root, videoResp, nil)
	if !ok || cost != 100_000 {
		t.Fatalf("keyless lookup cost = (%d, %v), want (100000, true); seenKeyID=%q", cost, ok, seenKeyID)
	}
	if seenKeyID != "" {
		t.Fatalf("keyless lookup leaked stale SelectedKeyID %q", seenKeyID)
	}
	// Root context must never be mutated.
	if got, _ := root.Value(schemas.BifrostContextKeySelectedKeyID).(string); got != "key-A" {
		t.Fatalf("root SelectedKeyID mutated to %q", got)
	}

	// 2. Pre-worker short-circuit on a keyed lookup op must not inherit stale key-A either.
	lc2 := settle.ResetRequestLifecycle(root, func(schemas.ModelProvider) bool { return true })
	lc2.BeginAttempt(root, videoReq) // EnterWorker NOT called
	cost, ok = settle.CalculateCostWithFlag(root, videoResp, nil)
	if !ok || seenKeyID != "" || cost != 100_000 {
		t.Fatalf("pre-worker lookup cost = (%d, %v), seenKeyID=%q, want (100000, true, \"\")", cost, ok, seenKeyID)
	}

	// 3. Keyed lookup op after EnterWorker uses ctx's stamped key-A.
	lc2.EnterWorker()
	cost, ok = settle.CalculateCostWithFlag(root, videoResp, nil)
	if !ok || seenKeyID != "key-A" || cost != 500_000 {
		t.Fatalf("keyed lookup cost = (%d, %v), seenKeyID=%q, want (500000, true, \"key-A\")", cost, ok, seenKeyID)
	}

	// 4. Pricing tier overlay preserves Turn-1 priority tier on Turn-2 response without mutating live resp.
	lc3 := settle.ResetRequestLifecycle(root, func(schemas.ModelProvider) bool { return true })
	chatReq := &schemas.BifrostRequest{
		RequestType: schemas.ChatCompletionStreamRequest,
		ChatRequest: &schemas.BifrostChatRequest{Provider: schemas.OpenAI, Model: "gpt-5"},
	}
	seq := lc3.BeginAttempt(root, chatReq)
	lc3.EnterWorker()
	lc3.RecordKeySelection("key-A", "kA", schemas.OpenAI, "gpt-5", true)
	lc3.BeginLLMCallSpan()
	priority := schemas.BifrostServiceTier("priority")
	lc3.ObservePricingTier(seq, &priority, nil, nil)

	turn2Resp := &schemas.BifrostResponse{
		ChatResponse: &schemas.BifrostChatResponse{
			Usage: &schemas.BifrostLLMUsage{PromptTokens: 10, CompletionTokens: 5},
			ExtraFields: schemas.BifrostResponseExtraFields{
				RequestType: schemas.ChatCompletionStreamRequest,
				RoutingInfo: schemas.RoutingInfo{Provider: schemas.OpenAI},
			},
		},
	}
	_, ok = settle.CalculateCostWithFlag(root, turn2Resp, nil)
	if !ok || seenTier == nil || *seenTier != priority {
		t.Fatalf("tier overlay seenTier = %v, want %q", seenTier, priority)
	}
	if turn2Resp.ChatResponse.ServiceTier != nil {
		t.Fatal("CalculateCost mutated live resp.ChatResponse.ServiceTier")
	}
}

func TestCaptureAccountingRecoversCatalogPanic(t *testing.T) {
	t.Parallel()

	cat := &stubCatalog{fn: func(*schemas.BifrostContext, *schemas.BifrostResponse) float64 {
		panic("catalog boom")
	}}
	root := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
	root.SetValue(schemas.BifrostContextKeyModelCatalog, cat)

	before := settle.AccountingPanics()
	origErr := &schemas.BifrostError{
		StatusCode:     new(400),
		AllowFallbacks: new(false),
		Error:          &schemas.ErrorField{Type: new(schemas.RequestCancelled), Message: "cancelled"},
		ExtraFields: schemas.BifrostErrorExtraFields{
			RequestType: schemas.ChatCompletionRequest,
			RoutingInfo: schemas.RoutingInfo{Provider: schemas.OpenAI},
			BilledUsage: &schemas.BifrostLLMUsage{PromptTokens: 12, CompletionTokens: 8},
		},
	}
	snap := settle.CaptureAccounting(root, nil, origErr)
	if settle.AccountingPanics() <= before {
		t.Fatal("expected AccountingPanics counter to increment")
	}
	if snap.CostComputed || snap.CostMicroUSD != 0 {
		t.Fatalf("expected CostComputed=false CostMicroUSD=0 after panic, got (%v, %d)", snap.CostComputed, snap.CostMicroUSD)
	}
	if snap.TotalTokens != 20 || !snap.HasBilledUsage() || !snap.ErrCancelled {
		t.Fatalf("lost error accounting metadata on panic: %+v", snap)
	}
	if snap.Err == nil || snap.Err == origErr {
		t.Fatal("expected deep-cloned error pointer")
	}
}

func TestWaitWorkerAndForceAbandonCoordination(t *testing.T) {
	t.Parallel()

	baseCtx := settle.WithDeferredAbandonCap(context.Background(), 40*time.Millisecond)
	root := schemas.NewBifrostContext(baseCtx, schemas.NoDeadline)
	lc := settle.ResetRequestLifecycle(root, nil)
	req := &schemas.BifrostRequest{
		RequestType: schemas.ChatCompletionStreamRequest,
		ChatRequest: &schemas.BifrostChatRequest{Provider: schemas.OpenAI, Model: "gpt-5"},
	}
	seq := lc.BeginAttempt(root, req)
	lc.EnterWorker()
	lc.BeginDeferredStream()
	websearchctx.ResetTracker(root)
	websearchctx.Tracker(root).MarkExecuted()

	// CaptureActiveStreamUsage must run when DeferredAbandonCap fires.
	var captured atomic.Bool
	lc.StoreDeferredSpanLocked(seq, "trace-1", func(string) {
		captured.Store(true)
	}, nil)

	recDone := make(chan struct{})
	timedOut := lc.WaitWorkerExitAndGrace(recDone, 50*time.Millisecond)
	if !timedOut {
		t.Fatal("expected DeferredAbandonCap timeout on hung multi-turn stream")
	}
	if !captured.Load() {
		t.Fatal("expected CaptureActiveStreamUsage to run on MarkDeferredTimedOut")
	}

	// RunIfIdle with ignoreDeferred=true after timeout must commit immediately (busy == false).
	var committed bool
	if busy := lc.RunIfIdle(50*time.Millisecond, true, func() { committed = true }); busy || !committed {
		t.Fatalf("RunIfIdle after DeferredAbandonCap = (busy=%v, committed=%v), want (false, true)", busy, committed)
	}

	// BeginAccountingPublish blocks RunIfIdle even after ForceAbandon.
	donePub := lc.BeginAccountingPublish()
	lc.ForceAbandon()
	if busy := lc.RunIfIdle(0, true, func() {}); !busy {
		t.Fatal("expected RunIfIdle to stay busy while pubActive > 0 even after ForceAbandon")
	}
	var waitDone sync.WaitGroup
	waitDone.Go(lc.WaitAccountingPublish)
	donePub()
	waitDone.Wait()

	// Nil receiver RunIfIdle always commits.
	var nilLC *settle.Lifecycle
	committed = false
	if busy := nilLC.RunIfIdle(time.Second, false, func() { committed = true }); busy || !committed {
		t.Fatalf("nil Lifecycle RunIfIdle = (busy=%v, committed=%v), want (false, true)", busy, committed)
	}
}

func TestLeaveWorkerSkipsPendingOnForcedShutdownAndVetoFallbackOnCancel(t *testing.T) {
	t.Parallel()

	// 1. Forced shutdown (cleanupsRan == true) causes LeaveWorker to skip pending fallback branches.
	root := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
	lc := settle.ResetRequestLifecycle(root, nil)
	req := &schemas.BifrostRequest{
		RequestType: schemas.ChatCompletionStreamRequest,
		ChatRequest: &schemas.BifrostChatRequest{Provider: schemas.OpenAI, Model: "gpt-5"},
	}
	lc.BeginAttempt(root, req)
	lc.EnterWorker()
	lc.BeginLLMCallSpan()
	root.SetValue(schemas.BifrostContextKeyStreamEndIndicator, true)
	root.SetValue(schemas.BifrostContextKeyStreamAttemptAbort, struct{}{})

	var terminalCalls atomic.Int32
	lc.RegisterBackstop(settle.Backstop{
		OnTerminal: func(*schemas.BifrostContext, uint64, settle.AccountingSnapshot) {
			terminalCalls.Add(1)
		},
	})

	resp := &schemas.BifrostResponse{
		ChatResponse: &schemas.BifrostChatResponse{
			Usage: &schemas.BifrostLLMUsage{PromptTokens: 5, CompletionTokens: 3},
			ExtraFields: schemas.BifrostResponseExtraFields{
				RequestType: schemas.ChatCompletionStreamRequest,
				RoutingInfo: schemas.RoutingInfo{Provider: schemas.OpenAI},
			},
		},
	}
	settle.ResolvePostHookTerminal(root, resp, nil)
	if terminalCalls.Load() != 0 {
		t.Fatal("expected TTFT-armed 1-chunk final response to defer")
	}

	// Simulate EndRequests forced shutdown running cleanups before LeaveWorker.
	lc.ForceAbandon()
	lc.LeaveWorker(root, nil)
	if terminalCalls.Load() != 0 {
		t.Fatalf("LeaveWorker fired %d terminal backstops after ForceAbandon, want 0", terminalCalls.Load())
	}

	// 2. Cancelled terminal error vetoes Core fallback via shallow copy without mutating input error.
	cctx, cancel := context.WithCancel(context.Background())
	croot := schemas.NewBifrostContext(cctx, schemas.NoDeadline)
	lc2 := settle.ResetRequestLifecycle(croot, nil)
	chatWithFallback := &schemas.BifrostRequest{
		RequestType: schemas.ChatCompletionRequest,
		ChatRequest: &schemas.BifrostChatRequest{
			Provider:  schemas.OpenAI,
			Model:     "gpt-5",
			Fallbacks: []schemas.Fallback{{Provider: schemas.Anthropic, Model: "claude-sonnet-4-6"}},
		},
	}
	lc2.BeginAttempt(croot, chatWithFallback)
	cancel()

	ttftErr := settle.NewFirstTokenTimeoutError()
	_, outErr := settle.ResolvePostHookTerminal(croot, nil, ttftErr)
	if outErr == nil || outErr.AllowFallbacks == nil || *outErr.AllowFallbacks {
		t.Fatalf("expected AllowFallbacks=false veto on cancelled terminal error, got %+v", outErr)
	}
	if ttftErr.AllowFallbacks != nil {
		t.Fatal("ResolvePostHookTerminal mutated caller's BifrostError in place")
	}
}

func TestLifecycleCharacterizationTable(t *testing.T) {
	t.Parallel()

	newStreamReq := func() *schemas.BifrostRequest {
		return &schemas.BifrostRequest{
			RequestType: schemas.ChatCompletionStreamRequest,
			ChatRequest: &schemas.BifrostChatRequest{
				Provider:  schemas.OpenAI,
				Model:     "gpt-5",
				Fallbacks: []schemas.Fallback{{Provider: schemas.Anthropic, Model: "claude-sonnet-4-6"}},
			},
		}
	}

	t.Run("BeginRetry_flushes_pending_advances_seq_and_cleans_maps", func(t *testing.T) {
		t.Parallel()
		root := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
		root.SetValue(schemas.BifrostContextKeyTraceID, "trace-retry")
		lc := settle.ResetRequestLifecycle(root, nil)
		seq1 := lc.BeginAttempt(root, newStreamReq())
		lc.EnterWorker()
		lc.RecordKeySelection("k1", "key-one", schemas.OpenAI, "gpt-5", true)
		lc.BeginLLMCallSpan()
		tier := schemas.BifrostServiceTier("priority")
		lc.ObservePricingTier(seq1, &tier, nil, nil)
		lc.StoreDeferredSpanLocked(seq1, "trace-retry", nil, nil)

		var flushedSeq uint64
		var flushedSameRetry bool
		var flushedRoute settle.RetryRoute
		lc.RegisterBackstop(settle.Backstop{
			OnFlushPendingAsIntermediate: func(_ *schemas.BifrostContext, prevSeq uint64, sameRetry bool, route settle.RetryRoute) {
				flushedSeq = prevSeq
				flushedSameRetry = sameRetry
				flushedRoute = route
			},
		})

		var cleanedTrace string
		restored := 0
		websearchctx.SetRetryRestore(root, func() { restored++ })
		seq2 := lc.BeginRetry(root, func(traceID string) { cleanedTrace = traceID })
		if seq2 != seq1+1 {
			t.Fatalf("BeginRetry seq = %d, want %d", seq2, seq1+1)
		}
		if restored != 1 {
			t.Fatalf("BeginRetry restore callback calls = %d, want 1", restored)
		}
		if flushedSeq != seq1 || !flushedSameRetry || flushedRoute.Provider != schemas.OpenAI || flushedRoute.Model != "gpt-5" || flushedRoute.KeyName != "key-one" {
			t.Fatalf("unexpected retry flush: seq=%d same=%v route=%+v", flushedSeq, flushedSameRetry, flushedRoute)
		}
		if cleanedTrace != "trace-retry" {
			t.Fatalf("cleanupMaps trace = %q, want trace-retry", cleanedTrace)
		}
		if lc.LatestCapturedAccounting() != nil {
			t.Fatal("expected latestCaptured cleared on BeginRetry")
		}
	})

	t.Run("ClearActiveStreamAndCheckSilentEOF_and_RecordSilentEOFInWorker", func(t *testing.T) {
		t.Parallel()
		root := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
		lc := settle.ResetRequestLifecycle(root, nil)
		seq := lc.BeginAttempt(root, newStreamReq())
		lc.EnterWorker()
		lc.RecordKeySelection("k1", "key-one", schemas.OpenAI, "gpt-5", true)
		lc.BeginLLMCallSpan()
		lc.StoreDeferredSpanLocked(seq, "trace-eof", nil, nil)

		need, inWorker, route := lc.ClearActiveStreamAndCheckSilentEOF("trace-eof", seq, true)
		if !need || !inWorker || route.Provider != schemas.OpenAI || route.Model != "gpt-5" {
			t.Fatalf("silent EOF check = (need=%v, inWorker=%v, route=%+v), want (true, true, openai/gpt-5)", need, inWorker, route)
		}

		snap := settle.AccountingSnapshot{TotalTokens: 42, CostMicroUSD: 123, CostComputed: true}
		if handedOff := lc.RecordSilentEOFInWorker(seq, snap); !handedOff {
			t.Fatal("expected RecordSilentEOFInWorker to hand off while inWorker")
		}
		var termSnap settle.AccountingSnapshot
		lc.RegisterBackstop(settle.Backstop{
			OnTerminal: func(_ *schemas.BifrostContext, _ uint64, s settle.AccountingSnapshot) {
				termSnap = s
			},
		})
		lc.LeaveWorker(root, nil)
		if termSnap.TotalTokens != 42 || termSnap.CostMicroUSD != 123 {
			t.Fatalf("LeaveWorker silent EOF terminal = %+v, want tokens=42 cost=123", termSnap)
		}
		if handedOff := lc.RecordSilentEOFInWorker(seq, snap); handedOff {
			t.Fatal("expected RecordSilentEOFInWorker=false after LeaveWorker")
		}
	})

	t.Run("UnaryTerminalReset_preserves_inWorker_and_fallbackDepth", func(t *testing.T) {
		t.Parallel()
		root := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
		lc := settle.ResetRequestLifecycle(root, nil)
		unaryReq := &schemas.BifrostRequest{
			RequestType: schemas.ChatCompletionRequest,
			ChatRequest: &schemas.BifrostChatRequest{Provider: schemas.OpenAI, Model: "gpt-5"},
		}
		lc.BeginAttempt(root, unaryReq)
		lc.EnterWorker()
		lc.EnterFallbackSpan()
		okResp := &schemas.BifrostResponse{
			ChatResponse: &schemas.BifrostChatResponse{
				Usage: &schemas.BifrostLLMUsage{PromptTokens: 4, CompletionTokens: 2},
			},
		}
		settle.ResolvePostHookTerminal(root, okResp, nil)
		if lc.IsSettled() {
			t.Fatal("expected unary terminal reset to clear settled for next turn")
		}
		if !lc.EnteredWorker() {
			t.Fatal("expected unary terminal reset to preserve worker tracking flag")
		}
		if !lc.InFallback() {
			t.Fatal("expected unary terminal reset to preserve fallbackDepth")
		}
	})

	t.Run("ResolvePostHookStepB_intermediate_fallback_and_unary_terminal_reset", func(t *testing.T) {
		t.Parallel()
		root := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
		lc := settle.ResetRequestLifecycle(root, nil)
		unaryReq := &schemas.BifrostRequest{
			RequestType: schemas.ChatCompletionRequest,
			ChatRequest: &schemas.BifrostChatRequest{
				Provider:  schemas.OpenAI,
				Model:     "gpt-5",
				Fallbacks: []schemas.Fallback{{Provider: schemas.Anthropic, Model: "claude-sonnet-4-6"}},
			},
		}
		lc.BeginAttempt(root, unaryReq)
		lc.EnterWorker()
		lc.BeginLLMCallSpan()

		var intermediateCalls, terminalCalls int
		lc.RegisterBackstop(settle.Backstop{
			OnIntermediateFailure: func(*schemas.BifrostContext, uint64, settle.AccountingSnapshot) {
				intermediateCalls++
			},
			OnTerminal: func(*schemas.BifrostContext, uint64, settle.AccountingSnapshot) {
				terminalCalls++
			},
		})

		// Retryable primary failure fires OnIntermediateFailure, not OnTerminal.
		failErr := &schemas.BifrostError{
			StatusCode: new(503),
			Error:      &schemas.ErrorField{Message: "overloaded"},
			ExtraFields: schemas.BifrostErrorExtraFields{
				RequestType: schemas.ChatCompletionRequest,
				RoutingInfo: schemas.RoutingInfo{Provider: schemas.OpenAI},
				BilledUsage: &schemas.BifrostLLMUsage{PromptTokens: 7, CompletionTokens: 0},
			},
		}
		settle.ResolvePostHookTerminal(root, nil, failErr)
		if intermediateCalls != 1 || terminalCalls != 0 {
			t.Fatalf("after intermediate failure: intermediate=%d terminal=%d, want 1, 0", intermediateCalls, terminalCalls)
		}

		// Fallback unary success fires OnTerminal and resets tracker/lifecycle for next turn.
		root.SetValue(schemas.BifrostContextKeyFallbackIndex, 1)
		lc.BeginAttempt(root, unaryReq)
		lc.EnterWorker()
		lc.BeginLLMCallSpan()
		websearchctx.ResetTracker(root).MarkExecuted()
		okResp := &schemas.BifrostResponse{
			ChatResponse: &schemas.BifrostChatResponse{
				Usage: &schemas.BifrostLLMUsage{PromptTokens: 10, CompletionTokens: 5},
				ExtraFields: schemas.BifrostResponseExtraFields{
					RequestType: schemas.ChatCompletionRequest,
					RoutingInfo: schemas.RoutingInfo{Provider: schemas.Anthropic},
				},
			},
		}
		settle.ResolvePostHookTerminal(root, okResp, nil)
		if terminalCalls != 1 {
			t.Fatalf("after unary success: terminal=%d, want 1", terminalCalls)
		}
		if websearchctx.Executed(root) {
			t.Fatal("expected unary terminal success to reset websearch execution tracker for next turn")
		}
	})

	t.Run("CaptureAccounting_preserves_Responses_ToolUsage_and_BilledUsage_WebSearchCalls", func(t *testing.T) {
		t.Parallel()
		root := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)

		// Top-level ToolUsage only (Usage.ToolUsage nil): previously dropped by cloneAccountingResponsesResponse.
		rrResp := &schemas.BifrostResponse{
			ResponsesResponse: &schemas.BifrostResponsesResponse{
				Model:     "gpt-5",
				ToolUsage: &schemas.ToolUsage{WebSearch: &schemas.WebSearchToolUsage{NumRequests: 2}},
				Usage:     &schemas.ResponsesResponseUsage{InputTokens: 10, OutputTokens: 5},
			},
		}
		snap := settle.CaptureAccounting(root, rrResp, nil)
		if snap.WebSearchCalls != 2 {
			t.Fatalf("CaptureAccounting WebSearchCalls = %d, want 2", snap.WebSearchCalls)
		}
		if snap.Resp == nil || snap.Resp.ResponsesResponse == nil || snap.Resp.ResponsesResponse.ToolUsage == nil ||
			snap.Resp.ResponsesResponse.ToolUsage.WebSearch == nil || snap.Resp.ResponsesResponse.ToolUsage.WebSearch.NumRequests != 2 {
			t.Fatalf("cloned ResponsesResponse dropped ToolUsage: %+v", snap.Resp)
		}

		// Mirrored fields must deduplicate with max rather than summing.
		mirrored := &schemas.BifrostResponse{
			ResponsesResponse: &schemas.BifrostResponsesResponse{
				ToolUsage: &schemas.ToolUsage{WebSearch: &schemas.WebSearchToolUsage{NumRequests: 3}},
				Usage: &schemas.ResponsesResponseUsage{
					ToolUsage:                  &schemas.ToolUsage{WebSearch: &schemas.WebSearchToolUsage{NumRequests: 3}},
					ServerSideToolUsageDetails: &schemas.ResponsesServerSideToolUsageDetails{WebSearchCalls: 4},
				},
			},
		}
		if got := settle.CaptureAccounting(root, mirrored, nil).WebSearchCalls; got != 4 {
			t.Fatalf("mirrored WebSearchCalls = %d, want 4", got)
		}

		// Failed request with BilledUsage carries WebSearchCalls cleanly.
		billedErr := &schemas.BifrostError{
			StatusCode: new(502),
			ExtraFields: schemas.BifrostErrorExtraFields{
				BilledUsage: &schemas.BifrostLLMUsage{
					PromptTokens: 20,
					ToolUsage:    &schemas.ToolUsage{WebSearch: &schemas.WebSearchToolUsage{NumRequests: 2}},
				},
			},
		}
		errSnap := settle.CaptureAccounting(root, nil, billedErr)
		if errSnap.WebSearchCalls != 2 {
			t.Fatalf("BilledUsage WebSearchCalls = %d, want 2", errSnap.WebSearchCalls)
		}

		// Native unary Responses output items with status="completed" must count even when
		// ToolUsage / ServerSideToolUsageDetails are absent, while non-completed items do not.
		outputOnly := &schemas.BifrostResponse{
			ResponsesResponse: &schemas.BifrostResponsesResponse{
				Model: "gpt-5",
				Output: []schemas.ResponsesMessage{
					{Type: new(schemas.ResponsesMessageTypeWebSearchCall), Status: new(schemas.ResponsesResponseStatusCompleted)},
					{Type: new(schemas.ResponsesMessageTypeWebSearchCall), Status: new("in_progress")},
					{Type: new(schemas.ResponsesMessageTypeMessage), Status: new(schemas.ResponsesResponseStatusCompleted)},
				},
				Usage: &schemas.ResponsesResponseUsage{InputTokens: 12, OutputTokens: 6},
			},
		}
		if got := settle.CaptureAccounting(root, outputOnly, nil).WebSearchCalls; got != 1 {
			t.Fatalf("completed native web_search_call output WebSearchCalls = %d, want 1", got)
		}

		// Deduplicate completed output items against ToolUsage using max rather than summing.
		outputWithUsage := &schemas.BifrostResponse{
			ResponsesResponse: &schemas.BifrostResponsesResponse{
				Model:     "gpt-5",
				ToolUsage: &schemas.ToolUsage{WebSearch: &schemas.WebSearchToolUsage{NumRequests: 2}},
				Output: []schemas.ResponsesMessage{
					{Type: new(schemas.ResponsesMessageTypeWebSearchCall), Status: new(schemas.ResponsesResponseStatusCompleted)},
				},
				Usage: &schemas.ResponsesResponseUsage{InputTokens: 12, OutputTokens: 6},
			},
		}
		if got := settle.WebSearchCalls(outputWithUsage, nil); got != 2 {
			t.Fatalf("deduplicated ToolUsage+Output WebSearchCalls = %d, want 2", got)
		}

		// Non-search actions (open_page, find) must not inflate billable WebSearchCalls,
		// and explicit provider counters take precedence over output items.
		makeActionItem := func(actionType string) schemas.ResponsesMessage {
			return schemas.ResponsesMessage{
				Type:   new(schemas.ResponsesMessageTypeWebSearchCall),
				Status: new(schemas.ResponsesResponseStatusCompleted),
				ResponsesToolMessage: &schemas.ResponsesToolMessage{
					Action: &schemas.ResponsesToolMessageActionStruct{
						ResponsesWebSearchToolCallAction: &schemas.ResponsesWebSearchToolCallAction{Type: actionType},
					},
				},
			}
		}
		mixedOutput := &schemas.BifrostResponse{
			ResponsesResponse: &schemas.BifrostResponsesResponse{
				Model: "gpt-5",
				Output: []schemas.ResponsesMessage{
					makeActionItem("search"),
					makeActionItem("open_page"),
					makeActionItem("find"),
				},
				Usage: &schemas.ResponsesResponseUsage{InputTokens: 12, OutputTokens: 6},
			},
		}
		if got := settle.WebSearchCalls(mixedOutput, nil); got != 1 {
			t.Fatalf("mixed search+open_page+find output WebSearchCalls = %d, want 1", got)
		}

		mixedWithExplicit := &schemas.BifrostResponse{
			ResponsesResponse: &schemas.BifrostResponsesResponse{
				Model:     "gpt-5",
				ToolUsage: &schemas.ToolUsage{WebSearch: &schemas.WebSearchToolUsage{NumRequests: 1}},
				Output: []schemas.ResponsesMessage{
					makeActionItem("search"),
					makeActionItem("search"),
					makeActionItem("open_page"),
				},
				Usage: &schemas.ResponsesResponseUsage{InputTokens: 12, OutputTokens: 6},
			},
		}
		if got := settle.WebSearchCalls(mixedWithExplicit, nil); got != 1 {
			t.Fatalf("explicit provider counter precedence WebSearchCalls = %d, want 1", got)
		}

		// Streaming Reported reconciles web_search_call.completed against non-search
		// output_item.done actions while preserving interrupted-stream billing.
		var rep settle.Reported
		for range 3 {
			rep.Observe(root, &schemas.BifrostResponse{
				ResponsesStreamResponse: &schemas.BifrostResponsesStreamResponse{
					Type: schemas.ResponsesStreamResponseTypeWebSearchCallCompleted,
				},
			}, false)
		}
		for _, act := range []string{"search", "open_page", "find"} {
			item := makeActionItem(act)
			rep.Observe(root, &schemas.BifrostResponse{
				ResponsesStreamResponse: &schemas.BifrostResponsesStreamResponse{
					Type: schemas.ResponsesStreamResponseTypeOutputItemDone,
					Item: &item,
				},
			}, false)
		}
		if got := rep.LastWebSearchCalls(); got != 1 {
			t.Fatalf("stream Reported mixed search+open_page+find = %d, want 1", got)
		}

		var interruptedRep settle.Reported
		interruptedRep.Observe(root, &schemas.BifrostResponse{
			ResponsesStreamResponse: &schemas.BifrostResponsesStreamResponse{
				Type: schemas.ResponsesStreamResponseTypeWebSearchCallCompleted,
			},
		}, false)
		if got := interruptedRep.LastWebSearchCalls(); got != 1 {
			t.Fatalf("interrupted stream Reported web_search_call.completed = %d, want 1", got)
		}
	})
}

func TestShouldDeferStreamStartupErrorIgnoresPriorInjectedToolsFlag(t *testing.T) {
	t.Parallel()

	ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
	// Simulate a reused Go context carrying the reserved Bifrost flag from a prior request.
	ctx.SetValue(schemas.BifrostContextKeyInjectedToolsExecuted, true)
	lc := settle.ResetRequestLifecycle(ctx, nil)
	lc.BeginAttempt(ctx, &schemas.BifrostRequest{RequestType: schemas.ResponsesStreamRequest})
	lc.EnterWorker()
	defer lc.LeaveWorker(ctx, nil)

	billedErr := &schemas.BifrostError{
		StatusCode: new(502),
		ExtraFields: schemas.BifrostErrorExtraFields{
			RequestType: schemas.ResponsesStreamRequest,
			BilledUsage: &schemas.BifrostLLMUsage{PromptTokens: 10},
		},
	}
	if !settle.ShouldDeferStreamStartupError(ctx, false, billedErr) {
		t.Fatal("expected ShouldDeferStreamStartupError to ignore stale prior BifrostContextKeyInjectedToolsExecuted on reused context")
	}
}

func TestRound6NativeWebSearchMeteringAndReusedContextInjectedTools(t *testing.T) {
	t.Parallel()

	unmarshalItem := func(t *testing.T, raw string) schemas.ResponsesMessage {
		t.Helper()
		var item schemas.ResponsesMessage
		if err := json.Unmarshal([]byte(raw), &item); err != nil {
			t.Fatalf("unmarshal ResponsesMessage: %v", err)
		}
		return item
	}

	t.Run("unary_find_in_page_and_explicit_zero", func(t *testing.T) {
		t.Parallel()
		searchItem := unmarshalItem(t, `{"type":"web_search_call","id":"ws_1","status":"completed","action":{"type":"search","query":"go"}}`)
		openPageItem := unmarshalItem(t, `{"type":"web_search_call","id":"ws_2","status":"completed","action":{"type":"open_page","url":"https://go.dev"}}`)
		findInPageItem := unmarshalItem(t, `{"type":"web_search_call","id":"ws_3","status":"completed","action":{"type":"find_in_page","url":"https://go.dev","pattern":"1.26"}}`)

		mixed := &schemas.BifrostResponse{
			ResponsesResponse: &schemas.BifrostResponsesResponse{
				Output: []schemas.ResponsesMessage{searchItem, openPageItem, findInPageItem},
			},
		}
		if got, explicit := settle.WebSearchCallsWithExplicit(mixed, nil); got != 1 || explicit {
			t.Fatalf("unary search+open_page+find_in_page = (%d, %v), want (1, false)", got, explicit)
		}

		explicitZero := &schemas.BifrostResponse{
			ResponsesResponse: &schemas.BifrostResponsesResponse{
				ToolUsage: &schemas.ToolUsage{WebSearch: &schemas.WebSearchToolUsage{NumRequests: 0}},
				Output:    []schemas.ResponsesMessage{searchItem},
			},
		}
		if got, explicit := settle.WebSearchCallsWithExplicit(explicitZero, nil); got != 0 || !explicit {
			t.Fatalf("explicit zero ToolUsage = (%d, %v), want (0, true)", got, explicit)
		}

		xaiZero := &schemas.BifrostResponse{
			ResponsesResponse: &schemas.BifrostResponsesResponse{
				Usage: &schemas.ResponsesResponseUsage{
					ServerSideToolUsageDetails: &schemas.ResponsesServerSideToolUsageDetails{WebSearchCalls: 0, XSearchCalls: 2},
				},
				Output: []schemas.ResponsesMessage{searchItem},
			},
		}
		if got, explicit := settle.WebSearchCallsWithExplicit(xaiZero, nil); got != 0 || !explicit {
			t.Fatalf("explicit zero ServerSideToolUsageDetails = (%d, %v), want (0, true)", got, explicit)
		}
	})

	t.Run("stream_reported_per_item_reconciliation_and_explicit_precedence", func(t *testing.T) {
		t.Parallel()
		root := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
		searchItem := unmarshalItem(t, `{"type":"web_search_call","id":"ws_1","status":"completed","action":{"type":"search","query":"go"}}`)
		openPageItem := unmarshalItem(t, `{"type":"web_search_call","id":"ws_2","status":"completed","action":{"type":"open_page","url":"https://go.dev"}}`)
		findInPageItem := unmarshalItem(t, `{"type":"web_search_call","id":"ws_3","status":"completed","action":{"type":"find_in_page","url":"https://go.dev","pattern":"1.26"}}`)

		// 1. Keyed search + open_page + find_in_page -> (1, false).
		var rep settle.Reported
		for i, id := range []string{"ws_1", "ws_2", "ws_3"} {
			rep.Observe(root, &schemas.BifrostResponse{
				ResponsesStreamResponse: &schemas.BifrostResponsesStreamResponse{
					Type:        schemas.ResponsesStreamResponseTypeWebSearchCallCompleted,
					ItemID:      new(id),
					OutputIndex: new(i),
				},
			}, false)
		}
		for i, item := range []schemas.ResponsesMessage{searchItem, openPageItem, findInPageItem} {
			cp := item
			rep.Observe(root, &schemas.BifrostResponse{
				ResponsesStreamResponse: &schemas.BifrostResponsesStreamResponse{
					Type:        schemas.ResponsesStreamResponseTypeOutputItemDone,
					OutputIndex: new(i),
					Item:        &cp,
				},
			}, false)
		}
		if got, explicit := rep.LastWebSearchCallsWithExplicit(); got != 1 || explicit {
			t.Fatalf("stream search+open_page+find_in_page = (%d, %v), want (1, false)", got, explicit)
		}

		// 2. Interrupted stream: ws_1 got completed (never done) + ws_2 got open_page done -> 1 (no cross-item subtraction).
		var interrupted settle.Reported
		interrupted.Observe(root, &schemas.BifrostResponse{
			ResponsesStreamResponse: &schemas.BifrostResponsesStreamResponse{
				Type:        schemas.ResponsesStreamResponseTypeWebSearchCallCompleted,
				ItemID:      new("ws_1"),
				OutputIndex: new(0),
			},
		}, false)
		interrupted.Observe(root, &schemas.BifrostResponse{
			ResponsesStreamResponse: &schemas.BifrostResponsesStreamResponse{
				Type:        schemas.ResponsesStreamResponseTypeOutputItemDone,
				OutputIndex: new(1),
				Item:        &openPageItem,
			},
		}, false)
		if got, explicit := interrupted.LastWebSearchCallsWithExplicit(); got != 1 || explicit {
			t.Fatalf("interrupted stream with unrelated non-search done = (%d, %v), want (1, false)", got, explicit)
		}

		// 3. Explicit terminal counter (1 or 0) overrides higher inferred stream completions.
		for _, wantExplicit := range []int{1, 0} {
			var expRep settle.Reported
			for i, id := range []string{"ws_1", "ws_2"} {
				expRep.Observe(root, &schemas.BifrostResponse{
					ResponsesStreamResponse: &schemas.BifrostResponsesStreamResponse{
						Type:        schemas.ResponsesStreamResponseTypeWebSearchCallCompleted,
						ItemID:      new(id),
						OutputIndex: new(i),
					},
				}, false)
			}
			expRep.Observe(root, &schemas.BifrostResponse{
				ResponsesStreamResponse: &schemas.BifrostResponsesStreamResponse{
					Type: schemas.ResponsesStreamResponseTypeCompleted,
					Response: &schemas.BifrostResponsesResponse{
						ToolUsage: &schemas.ToolUsage{WebSearch: &schemas.WebSearchToolUsage{NumRequests: wantExplicit}},
						Output:    []schemas.ResponsesMessage{searchItem},
					},
				},
			}, false)
			if got, explicit := expRep.LastWebSearchCallsWithExplicit(); got != wantExplicit || !explicit {
				t.Fatalf("explicit terminal %d = (%d, %v), want (%d, true)", wantExplicit, got, explicit, wantExplicit)
			}
		}

		// 4. Omitted output_item.done reconciled against response.completed Output items.
		var noDoneRep settle.Reported
		for i, id := range []string{"ws_1", "ws_3"} {
			noDoneRep.Observe(root, &schemas.BifrostResponse{
				ResponsesStreamResponse: &schemas.BifrostResponsesStreamResponse{
					Type:        schemas.ResponsesStreamResponseTypeWebSearchCallCompleted,
					ItemID:      new(id),
					OutputIndex: new(i),
				},
			}, false)
		}
		noDoneRep.Observe(root, &schemas.BifrostResponse{
			ResponsesStreamResponse: &schemas.BifrostResponsesStreamResponse{
				Type: schemas.ResponsesStreamResponseTypeCompleted,
				Response: &schemas.BifrostResponsesResponse{
					Output: []schemas.ResponsesMessage{searchItem, findInPageItem},
				},
			},
		}, false)
		if got, explicit := noDoneRep.LastWebSearchCallsWithExplicit(); got != 1 || explicit {
			t.Fatalf("omitted output_item.done reconciled with response.completed = (%d, %v), want (1, false)", got, explicit)
		}
	})

	t.Run("reused_context_observes_unary_injected_tools_reset_and_new_execution", func(t *testing.T) {
		t.Parallel()
		ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
		// Stale flag left from previous request on reused Go context.
		ctx.SetValue(schemas.BifrostContextKeyInjectedToolsExecuted, true)
		lc := settle.ResetRequestLifecycle(ctx, nil)
		lc.BeginAttempt(ctx, &schemas.BifrostRequest{RequestType: schemas.ChatCompletionRequest})

		// Before Bifrost clears the flag, stale prior flag must NOT report execution in this attempt.
		if lc.ExecutedInjectedToolsThisAttempt(ctx) {
			t.Fatal("stale prior InjectedToolsExecuted must not report execution before reset")
		}
		// Bifrost clears the flag to false at start of unary retry/attempt before opening Turn 1 spans.
		ctx.SetValue(schemas.BifrostContextKeyInjectedToolsExecuted, false)
		lc.ObserveInjectedToolsFlag(ctx)
		if lc.ExecutedInjectedToolsThisAttempt(ctx) {
			t.Fatal("reset InjectedToolsExecuted=false must report false")
		}
		// Turn 1 triggers an injected tool and Bifrost sets the flag back to true.
		ctx.SetValue(schemas.BifrostContextKeyInjectedToolsExecuted, true)
		if !lc.ExecutedInjectedToolsThisAttempt(ctx) {
			t.Fatal("same-attempt InjectedToolsExecuted transition false->true must be detected")
		}
	})
}

func TestRound7StreamWebSearchMetering(t *testing.T) {
	t.Parallel()

	unmarshalItem := func(t *testing.T, raw string) schemas.ResponsesMessage {
		t.Helper()
		var item schemas.ResponsesMessage
		if err := json.Unmarshal([]byte(raw), &item); err != nil {
			t.Fatalf("unmarshal ResponsesMessage: %v", err)
		}
		return item
	}

	t.Run("provisional_zero_on_opening_events_preserves_interrupted_searches", func(t *testing.T) {
		t.Parallel()
		root := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
		var rep settle.Reported

		// OpenAI response.created / response.in_progress carry provisional 0 before searches run.
		for _, typ := range []schemas.ResponsesStreamResponseType{
			schemas.ResponsesStreamResponseTypeCreated,
			schemas.ResponsesStreamResponseTypeInProgress,
		} {
			rep.Observe(root, &schemas.BifrostResponse{
				ResponsesStreamResponse: &schemas.BifrostResponsesStreamResponse{
					Type: typ,
					Response: &schemas.BifrostResponsesResponse{
						ToolUsage: &schemas.ToolUsage{WebSearch: &schemas.WebSearchToolUsage{NumRequests: 0}},
					},
				},
			}, false)
		}
		for i, id := range []string{"ws_1", "ws_2"} {
			rep.Observe(root, &schemas.BifrostResponse{
				ResponsesStreamResponse: &schemas.BifrostResponsesStreamResponse{
					Type:        schemas.ResponsesStreamResponseTypeWebSearchCallCompleted,
					ItemID:      new(id),
					OutputIndex: new(i),
				},
			}, false)
		}
		if got, explicit := rep.LastWebSearchCallsWithExplicit(); got != 2 || explicit {
			t.Fatalf("interrupted stream after provisional 0 = (%d, %v), want (2, false)", got, explicit)
		}

		// Terminal response.completed carrying explicit 0 still takes precedence.
		rep.ObserveWebSearch(&schemas.BifrostResponse{
			ResponsesStreamResponse: &schemas.BifrostResponsesStreamResponse{
				Type: schemas.ResponsesStreamResponseTypeCompleted,
				Response: &schemas.BifrostResponsesResponse{
					ToolUsage: &schemas.ToolUsage{WebSearch: &schemas.WebSearchToolUsage{NumRequests: 0}},
				},
			},
		})
		if got, explicit := rep.LastWebSearchCallsWithExplicit(); got != 0 || !explicit {
			t.Fatalf("terminal explicit 0 = (%d, %v), want (0, true)", got, explicit)
		}
	})

	t.Run("observe_web_search_reconciles_terminal_open_page_without_output_item_done", func(t *testing.T) {
		t.Parallel()
		root := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
		openPageItem := unmarshalItem(t, `{"type":"web_search_call","id":"ws_1","status":"completed","action":{"type":"open_page","url":"https://go.dev"}}`)

		var rep settle.Reported
		rep.Observe(root, &schemas.BifrostResponse{
			ResponsesStreamResponse: &schemas.BifrostResponsesStreamResponse{
				Type:        schemas.ResponsesStreamResponseTypeWebSearchCallCompleted,
				ItemID:      new("ws_1"),
				OutputIndex: new(0),
			},
		}, false)
		rep.ObserveWebSearch(&schemas.BifrostResponse{
			ResponsesStreamResponse: &schemas.BifrostResponsesStreamResponse{
				Type: schemas.ResponsesStreamResponseTypeCompleted,
				Response: &schemas.BifrostResponsesResponse{
					Output: []schemas.ResponsesMessage{openPageItem},
				},
			},
		})
		if got, explicit := rep.LastWebSearchCallsWithExplicit(); got != 0 || explicit {
			t.Fatalf("reconciled terminal open_page = (%d, %v), want (0, false)", got, explicit)
		}
	})
}
