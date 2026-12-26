package settle_test

import (
	"context"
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
