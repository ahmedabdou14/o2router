package gateway

import (
	"context"
	"errors"
	"math"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	bifrost "github.com/maximhq/bifrost/core"
	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/framework/tracing"

	"github.com/ahmedabdou14/o2router/internal/settle"
)

const syntheticTraceIDPrefix = "o2ws-notrace-"

func isSyntheticTraceID(id string) bool {
	return strings.HasPrefix(id, syntheticTraceIDPrefix)
}

func traceIDFromCtx(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	id, _ := ctx.Value(schemas.BifrostContextKeyTraceID).(string)
	return id
}

// settleTracer wraps Bifrost's concrete *tracing.Tracer to observe Core's
// exact synchronous worker, retry, fallback, and deferred-stream lifecycle
// transitions without forking Bifrost.
//
// Lock ordering is strictly acyclic: lc.mu -> t.mu everywhere.
type settleTracer struct {
	*tracing.Tracer

	mu               sync.Mutex
	deferred         map[string]*attemptSpanHandle
	clearedInAttempt map[string]*attemptSpanHandle
	activeStreams    map[string]*streamTurnState
}

var (
	_ schemas.Tracer = (*settleTracer)(nil)
	_ interface {
		ClearPausedStreamBuffer(string) error
		TransformPausedStreamBuffer(string, schemas.PausedStreamBufferTransform) error
	} = (*settleTracer)(nil)
	_ interface{ A2AContentDemand() (bool, bool) } = (*settleTracer)(nil)
)

func newSettleTracer(inner *tracing.Tracer) *settleTracer {
	return &settleTracer{
		Tracer:           inner,
		deferred:         make(map[string]*attemptSpanHandle),
		clearedInAttempt: make(map[string]*attemptSpanHandle),
		activeStreams:    make(map[string]*streamTurnState),
	}
}

func (t *settleTracer) mapCounts() (deferred, cleared, active int) {
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.deferred), len(t.clearedInAttempt), len(t.activeStreams)
}

type deferredNoOpSentinel struct{}

type keySelectionSpanHandle struct {
	inner    schemas.SpanHandle
	lc       *settle.Lifecycle
	mu       sync.Mutex
	keyID    string
	keyName  string
	provider schemas.ModelProvider
	model    string
}

type attemptSpanState struct {
	sawDeferredSpanErr             atomic.Bool
	deferredErrSyntheticUnfinished atomic.Bool
}

type attemptSpanHandle struct {
	inner      schemas.SpanHandle
	hadInner   bool
	lc         *settle.Lifecycle
	attemptSeq uint64
	isStream   bool
	state      *attemptSpanState
}

type fallbackSpanHandle struct {
	inner           schemas.SpanHandle
	lc              *settle.Lifecycle
	fallbackIdx     int
	startAttemptSeq uint64
	endOnce         sync.Once
}

type streamPostHookSpanHandle struct {
	inner      schemas.SpanHandle
	lc         *settle.Lifecycle
	attemptSeq uint64
}

type streamTurnState struct {
	lc                      *settle.Lifecycle
	ctx                     *schemas.BifrostContext
	attemptSeq              uint64
	requestType             schemas.RequestType
	chunkCount              uint64
	currentTurnUsage        *schemas.BifrostLLMUsage
	accumulatedTurnUsage    *schemas.BifrostLLMUsage
	currentServiceTier      *schemas.BifrostServiceTier
	currentSpeed            *string
	currentInferenceGeo     *string
	accumulatedServiceTier  *schemas.BifrostServiceTier
	accumulatedSpeed        *string
	accumulatedInferenceGeo *string
}

func unwrapSpanHandle(h schemas.SpanHandle) (inner schemas.SpanHandle, isSentinel bool) {
	switch v := h.(type) {
	case nil:
		return nil, false
	case deferredNoOpSentinel:
		return nil, true
	case *keySelectionSpanHandle:
		return v.inner, false
	case *attemptSpanHandle:
		return v.inner, false
	case *fallbackSpanHandle:
		return v.inner, false
	case *streamPostHookSpanHandle:
		return v.inner, false
	default:
		return h, false
	}
}

func observePendingTurn(ctx context.Context, lc *settle.Lifecycle) {
	if lc == nil || ctx == nil {
		return
	}
	if pending, _ := ctx.Value(schemas.BifrostContextKeyStreamTurnPending).(bool); pending {
		lc.MarkSawInjectedInAttempt()
	}
}

func (t *settleTracer) StartSpan(ctx context.Context, name string, kind schemas.SpanKind) (context.Context, schemas.SpanHandle) {
	lc := settle.LifecycleFromContext(ctx)
	observePendingTurn(ctx, lc)

	spanCtx := ctx
	var innerH schemas.SpanHandle
	if !isSyntheticTraceID(traceIDFromCtx(ctx)) {
		spanCtx, innerH = t.Tracer.StartSpan(ctx, name, kind)
	}
	if lc == nil {
		return spanCtx, innerH
	}
	if name == "key.selection" && kind == schemas.SpanKindInternal {
		return spanCtx, &keySelectionSpanHandle{inner: innerH, lc: lc}
	}
	if kind == schemas.SpanKindFallback {
		startSeq := lc.EnterFallbackSpan()
		fbIdx, _ := ctx.Value(schemas.BifrostContextKeyFallbackIndex).(int)
		return spanCtx, &fallbackSpanHandle{
			inner:           innerH,
			lc:              lc,
			fallbackIdx:     fbIdx,
			startAttemptSeq: startSeq,
		}
	}
	return spanCtx, innerH
}

func (t *settleTracer) StartSpanID(ctx context.Context, name string, kind schemas.SpanKind) (string, schemas.SpanHandle) {
	lc := settle.LifecycleFromContext(ctx)
	observePendingTurn(ctx, lc)

	var innerID string
	var innerH schemas.SpanHandle
	if !isSyntheticTraceID(traceIDFromCtx(ctx)) {
		innerID, innerH = t.Tracer.StartSpanID(ctx, name, kind)
	}
	if lc == nil {
		return innerID, innerH
	}
	return innerID, t.wrapStartSpanID(ctx, lc, name, kind, innerH)
}

func (t *settleTracer) wrapStartSpanID(
	ctx context.Context,
	lc *settle.Lifecycle,
	name string,
	kind schemas.SpanKind,
	innerH schemas.SpanHandle,
) schemas.SpanHandle {
	switch {
	case kind == schemas.SpanKindInternal && name == "worker-setup":
		lc.EnterWorker()
		return innerH
	case kind == schemas.SpanKindInternal && name == "miscellaneous":
		bctx, _ := ctx.(*schemas.BifrostContext)
		lc.LeaveWorker(bctx, func(delTraceID string, liveHandoff bool) {
			t.deleteWorkerMaps(delTraceID, lc, liveHandoff)
		})
		return innerH
	case kind == schemas.SpanKindRetry:
		bctx, _ := ctx.(*schemas.BifrostContext)
		seq := lc.BeginRetry(bctx, func(delTraceID string) {
			t.deleteAllMapsForLC(delTraceID, lc)
		})
		return wrapAttemptHandle(innerH, lc, seq)
	case kind == schemas.SpanKindLLMCall:
		seq := lc.BeginLLMCallSpan()
		return wrapAttemptHandle(innerH, lc, seq)
	case kind == schemas.SpanKindPlugin && name == "plugin."+webSearchSettleGuardPluginName+".posthook":
		if lc.IsStream() && lc.EnteredWorker() && ctx.Value(schemas.BifrostContextKeyStreamStartTime) != nil {
			return &streamPostHookSpanHandle{inner: innerH, lc: lc, attemptSeq: lc.AttemptSeq()}
		}
		return innerH
	default:
		return innerH
	}
}

func wrapAttemptHandle(innerH schemas.SpanHandle, lc *settle.Lifecycle, seq uint64) schemas.SpanHandle {
	if !lc.IsStream() {
		return innerH
	}
	return &attemptSpanHandle{
		inner:      innerH,
		hadInner:   innerH != nil,
		lc:         lc,
		attemptSeq: seq,
		isStream:   true,
		state:      &attemptSpanState{},
	}
}

func (t *settleTracer) SetAttribute(handle schemas.SpanHandle, key string, value any) {
	switch h := handle.(type) {
	case nil, deferredNoOpSentinel:
		return
	case *keySelectionSpanHandle:
		recordKeySelectionAttr(h, key, value)
		if h.inner != nil {
			t.Tracer.SetAttribute(h.inner, key, value)
		}
	case *fallbackSpanHandle:
		recordFallbackAttr(h, key, value)
		if h.inner != nil {
			t.Tracer.SetAttribute(h.inner, key, value)
		}
	default:
		if inner, sentinel := unwrapSpanHandle(handle); !sentinel && inner != nil {
			t.Tracer.SetAttribute(inner, key, value)
		}
	}
}

func recordKeySelectionAttr(h *keySelectionSpanHandle, key string, value any) {
	s, ok := value.(string)
	if !ok {
		return
	}
	h.mu.Lock()
	switch key {
	case "key.id":
		h.keyID = s
	case "key.name":
		h.keyName = s
	case schemas.AttrBifrostProviderName:
		h.provider = schemas.ModelProvider(s)
	case schemas.AttrRequestModel:
		h.model = s
	}
	h.mu.Unlock()
}

func recordFallbackAttr(h *fallbackSpanHandle, key string, value any) {
	s, ok := value.(string)
	if !ok || s == "" {
		return
	}
	switch key {
	case schemas.AttrBifrostProviderName:
		h.lc.SetFallbackRoute(schemas.ModelProvider(s), "")
	case schemas.AttrRequestModel:
		h.lc.SetFallbackRoute("", s)
	}
}

func (t *settleTracer) SetSpanStartTime(handle schemas.SpanHandle, start time.Time) {
	if inner, sentinel := unwrapSpanHandle(handle); !sentinel && inner != nil {
		t.Tracer.SetSpanStartTime(inner, start)
	}
}

func (t *settleTracer) SpanFromHandle(handle schemas.SpanHandle) *schemas.Span {
	if inner, sentinel := unwrapSpanHandle(handle); !sentinel && inner != nil {
		return t.Tracer.SpanFromHandle(inner)
	}
	return nil
}

func (t *settleTracer) AddEvent(handle schemas.SpanHandle, name string, attrs map[string]any) {
	if inner, sentinel := unwrapSpanHandle(handle); !sentinel && inner != nil {
		t.Tracer.AddEvent(inner, name, attrs)
	}
}

func (t *settleTracer) PopulateLLMRequestAttributes(handle schemas.SpanHandle, req *schemas.BifrostRequest) {
	if inner, sentinel := unwrapSpanHandle(handle); !sentinel && inner != nil {
		t.Tracer.PopulateLLMRequestAttributes(inner, req)
	}
}

func (t *settleTracer) PopulateLLMResponseAttributes(
	ctx *schemas.BifrostContext,
	handle schemas.SpanHandle,
	resp *schemas.BifrostResponse,
	err *schemas.BifrostError,
) {
	switch h := handle.(type) {
	case nil, deferredNoOpSentinel:
		return
	case *attemptSpanHandle:
		if h.attemptSeq == h.lc.AttemptSeq() {
			h.state.sawDeferredSpanErr.Store(err != nil)
			h.state.deferredErrSyntheticUnfinished.Store(isSyntheticUnfinishedStreamErr(err))
		}
		if h.inner != nil {
			t.Tracer.PopulateLLMResponseAttributes(ctx, h.inner, resp, err)
		}
	default:
		if inner, sentinel := unwrapSpanHandle(handle); !sentinel && inner != nil {
			t.Tracer.PopulateLLMResponseAttributes(ctx, inner, resp, err)
		}
	}
}

func (t *settleTracer) EndSpan(handle schemas.SpanHandle, status schemas.SpanStatus, statusMsg string) {
	switch h := handle.(type) {
	case nil, deferredNoOpSentinel:
		return
	case *keySelectionSpanHandle:
		if h.inner != nil {
			t.Tracer.EndSpan(h.inner, status, statusMsg)
		}
		h.mu.Lock()
		keyID, keyName, prov, model := h.keyID, h.keyName, h.provider, h.model
		h.mu.Unlock()
		h.lc.RecordKeySelection(keyID, keyName, prov, model, status == schemas.SpanStatusOk)
	case *attemptSpanHandle:
		if h.inner != nil {
			t.Tracer.EndSpan(h.inner, status, statusMsg)
		}
		h.lc.EndAttemptSpan(h.attemptSeq, h.isStream, status, statusMsg)
	case *fallbackSpanHandle:
		if h.inner != nil {
			t.Tracer.EndSpan(h.inner, status, statusMsg)
		}
		h.endOnce.Do(func() {
			h.lc.EndFallbackSpan(h.fallbackIdx, h.startAttemptSeq, status)
		})
	case *streamPostHookSpanHandle:
		if h.inner != nil {
			t.Tracer.EndSpan(h.inner, status, statusMsg)
		}
		h.lc.EndStreamPostHookSpan(h.attemptSeq)
	default:
		if inner, sentinel := unwrapSpanHandle(handle); !sentinel && inner != nil {
			t.Tracer.EndSpan(inner, status, statusMsg)
		}
	}
}

func (t *settleTracer) StoreDeferredSpan(traceID string, handle schemas.SpanHandle) {
	inner, sentinel := unwrapSpanHandle(handle)
	if !sentinel && !isSyntheticTraceID(traceID) {
		t.Tracer.StoreDeferredSpan(traceID, inner)
	}
	h, ok := handle.(*attemptSpanHandle)
	if !ok || traceID == "" {
		return
	}

	h.lc.BeginDeferredStream()
	capturedLC := h.lc
	capturedSeq := h.attemptSeq
	capturedTraceID := traceID
	capturedLC.RegisterCleanup(func() {
		capturedLC.CaptureActiveStreamUsage()
		t.deleteAllMapsForAttempt(capturedTraceID, capturedLC, capturedSeq)
		capturedLC.EndDeferredStream(false)
	})

	captureFn := func(tid string) {
		t.captureActiveStreamUsage(capturedLC, tid)
	}
	inserted := h.lc.StoreDeferredSpanLocked(h.attemptSeq, traceID, captureFn, func(actx *schemas.BifrostContext, reqType schemas.RequestType) {
		t.mu.Lock()
		t.deferred[traceID] = h
		t.activeStreams[traceID] = &streamTurnState{
			lc:          h.lc,
			ctx:         actx,
			attemptSeq:  h.attemptSeq,
			requestType: reqType,
		}
		t.mu.Unlock()
	})
	if !inserted {
		h.lc.EndDeferredStream(false)
	}
}

func (t *settleTracer) AddStreamingChunk(traceID string, response *schemas.BifrostResponse) {
	if !isSyntheticTraceID(traceID) {
		t.Tracer.AddStreamingChunk(traceID, response)
	}
	if traceID == "" || response == nil {
		return
	}

	t.mu.Lock()
	da := t.activeStreams[traceID]
	var obsLC *settle.Lifecycle
	var obsSeq uint64
	var obsTier *schemas.BifrostServiceTier
	var obsSpeed, obsGeo *string
	if da != nil {
		obsLC, obsSeq, obsTier, obsSpeed, obsGeo = recordActiveStreamChunkLocked(da, response)
	}
	t.mu.Unlock()

	if obsLC != nil {
		obsLC.ObservePricingTier(obsSeq, obsTier, obsSpeed, obsGeo)
	}
}

func recordActiveStreamChunkLocked(
	da *streamTurnState,
	response *schemas.BifrostResponse,
) (*settle.Lifecycle, uint64, *schemas.BifrostServiceTier, *string, *string) {
	da.chunkCount++
	if da.requestType == "" {
		da.requestType = response.GetExtraFields().RequestType
	}
	obsTier, obsSpeed, obsGeo := settle.ExtractPricingTier(response)
	applyTierToStreamState(&da.currentServiceTier, &da.currentSpeed, &da.currentInferenceGeo, obsTier, obsSpeed, obsGeo)
	if u := settle.LLMUsage(response); u != nil {
		da.currentTurnUsage = settle.CloneLLMUsage(u)
	}
	if isStreamTurnEnd(response, da.ctx) {
		applyTierToStreamState(&da.accumulatedServiceTier, &da.accumulatedSpeed, &da.accumulatedInferenceGeo,
			da.currentServiceTier, da.currentSpeed, da.currentInferenceGeo)
		if da.currentTurnUsage != nil {
			da.accumulatedTurnUsage = schemas.MergeBifrostLLMUsage(da.accumulatedTurnUsage, da.currentTurnUsage)
			da.currentTurnUsage = nil
		}
	}
	if obsTier == nil && obsSpeed == nil && obsGeo == nil {
		return nil, 0, nil, nil, nil
	}
	return da.lc, da.attemptSeq, obsTier, obsSpeed, obsGeo
}

func applyTierToStreamState(
	dstTier **schemas.BifrostServiceTier,
	dstSpeed, dstGeo **string,
	tier *schemas.BifrostServiceTier,
	speed, geo *string,
) {
	if tier != nil {
		*dstTier = clonePtr(tier)
	}
	if speed != nil {
		*dstSpeed = clonePtr(speed)
	}
	if geo != nil {
		*dstGeo = clonePtr(geo)
	}
}

func isStreamTurnEnd(resp *schemas.BifrostResponse, ctx *schemas.BifrostContext) bool {
	if resp == nil {
		return false
	}
	if resp.ResponsesStreamResponse != nil {
		rt := resp.ResponsesStreamResponse.Type
		return rt == schemas.ResponsesStreamResponseTypeCompleted ||
			rt == schemas.ResponsesStreamResponseTypeIncomplete
	}
	return ctx != nil && bifrost.IsFinalChunk(ctx)
}

func (t *settleTracer) GetAccumulatedChunks(traceID string) (*schemas.BifrostResponse, int64, int) {
	var resp *schemas.BifrostResponse
	var ttftNs int64
	var chunks int
	if !isSyntheticTraceID(traceID) {
		resp, ttftNs, chunks = t.Tracer.GetAccumulatedChunks(traceID)
	}
	if chunks == 0 && traceID != "" {
		t.mu.Lock()
		if da := t.activeStreams[traceID]; da != nil && da.chunkCount > 0 {
			chunks = int(min(da.chunkCount, uint64(math.MaxInt)))
		}
		t.mu.Unlock()
	}
	return resp, ttftNs, chunks
}

func (t *settleTracer) GetDeferredSpanHandle(traceID string) schemas.SpanHandle {
	t.mu.Lock()
	h, ok := t.deferred[traceID]
	t.mu.Unlock()
	if ok {
		var inner schemas.SpanHandle
		if h.hadInner && !isSyntheticTraceID(traceID) {
			inner = t.Tracer.GetDeferredSpanHandle(traceID)
		}
		return &attemptSpanHandle{
			inner:      inner,
			hadInner:   h.hadInner,
			lc:         h.lc,
			attemptSeq: h.attemptSeq,
			isStream:   h.isStream,
			state:      h.state,
		}
	}
	var inner schemas.SpanHandle
	if !isSyntheticTraceID(traceID) {
		inner = t.Tracer.GetDeferredSpanHandle(traceID)
	}
	if inner != nil {
		return inner
	}
	if traceID != "" {
		t.mu.Lock()
		_, active := t.activeStreams[traceID]
		t.mu.Unlock()
		if active {
			return deferredNoOpSentinel{}
		}
	}
	return nil
}

func (t *settleTracer) ClearDeferredSpan(traceID string) {
	var pubDone func()
	if traceID != "" {
		t.mu.Lock()
		var pubLC *settle.Lifecycle
		if da := t.activeStreams[traceID]; da != nil {
			pubLC = da.lc
		}
		t.mu.Unlock()
		if pubLC != nil {
			pubDone = pubLC.BeginAccountingPublish()
			defer func() {
				if pubDone != nil {
					pubDone()
				}
			}()
		}
	}

	h, fromDeferred, da := t.popDeferredAndActive(traceID)
	if !isSyntheticTraceID(traceID) {
		t.Tracer.ClearDeferredSpan(traceID)
	}

	if h != nil {
		h.lc.ClearDeferredSpanState(
			h.attemptSeq,
			fromDeferred,
			h.state.sawDeferredSpanErr.Load(),
			h.state.deferredErrSyntheticUnfinished.Load(),
			func() {
				t.mu.Lock()
				t.clearedInAttempt[traceID] = h
				t.mu.Unlock()
			},
		)
	}

	if da == nil {
		return
	}
	t.finishClearedActiveStream(traceID, da, &pubDone)
}

func (t *settleTracer) popDeferredAndActive(traceID string) (h *attemptSpanHandle, fromDeferred bool, da *streamTurnState) {
	if traceID == "" {
		return nil, false, nil
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if dh, ok := t.deferred[traceID]; ok {
		delete(t.deferred, traceID)
		h = dh
		fromDeferred = true
	} else if ch, ok := t.clearedInAttempt[traceID]; ok {
		delete(t.clearedInAttempt, traceID)
		h = ch
	}
	if active, ok := t.activeStreams[traceID]; ok {
		delete(t.activeStreams, traceID)
		da = active
	}
	return h, fromDeferred, da
}

func (t *settleTracer) finishClearedActiveStream(traceID string, da *streamTurnState, pubDone *func()) {
	releasePub := func() {
		if pubDone != nil && *pubDone != nil {
			(*pubDone)()
			*pubDone = nil
		}
	}

	wasInjected := da.lc.ExecutedInjectedToolsThisAttempt(da.ctx)
	needCapture, inWorker, route := da.lc.ClearActiveStreamAndCheckSilentEOF(traceID, da.attemptSeq, wasInjected)
	if !needCapture {
		releasePub()
		da.lc.EndDeferredStream(wasInjected && !inWorker)
		return
	}

	snap := buildSilentEOFSnapshot(da, route)
	if inWorker && da.lc.RecordSilentEOFInWorker(da.attemptSeq, snap) {
		releasePub()
		return
	}

	releasePub()
	da.lc.MarkSilentEOFSettling(da.attemptSeq)
	da.lc.EndDeferredStream(true)
	settle.RunTerminalBackstops(da.ctx, da.attemptSeq, snap)
	da.lc.RunCleanups()
}

func (t *settleTracer) captureActiveStreamUsage(lc *settle.Lifecycle, traceID string) {
	if lc == nil || traceID == "" {
		return
	}
	pubDone := lc.BeginAccountingPublish()
	defer pubDone()

	t.mu.Lock()
	da := t.activeStreams[traceID]
	if da == nil || da.lc != lc {
		t.mu.Unlock()
		return
	}
	snapState := *da
	snapState.accumulatedTurnUsage = settle.CloneLLMUsage(da.accumulatedTurnUsage)
	snapState.currentTurnUsage = settle.CloneLLMUsage(da.currentTurnUsage)
	snapState.currentServiceTier = clonePtr(da.currentServiceTier)
	snapState.currentSpeed = clonePtr(da.currentSpeed)
	snapState.currentInferenceGeo = clonePtr(da.currentInferenceGeo)
	snapState.accumulatedServiceTier = clonePtr(da.accumulatedServiceTier)
	snapState.accumulatedSpeed = clonePtr(da.accumulatedSpeed)
	snapState.accumulatedInferenceGeo = clonePtr(da.accumulatedInferenceGeo)
	t.mu.Unlock()

	if !lc.ExecutedInjectedToolsThisAttempt(snapState.ctx) {
		return
	}
	buildSilentEOFSnapshot(&snapState, settle.RetryRoute{
		Provider: lc.AttemptProvider(),
	})
}

func buildSilentEOFSnapshot(da *streamTurnState, route settle.RetryRoute) settle.AccountingSnapshot {
	totalUsage := schemas.MergeBifrostLLMUsage(da.accumulatedTurnUsage, da.currentTurnUsage)
	if !hasPositiveUsage(totalUsage) {
		return settle.AccountingSnapshot{}
	}

	bctx := da.ctx
	ri := resolveStreamRoutingInfo(bctx, route)
	synthErr := &schemas.BifrostError{
		Error: &schemas.ErrorField{Message: "stream ended before completion"},
		//nolint:staticcheck // preserve deprecated fallback fields for pricing/routing compatibility
		ExtraFields: schemas.BifrostErrorExtraFields{
			BilledUsage:            totalUsage,
			RequestType:            da.requestType,
			RoutingInfo:            ri,
			Provider:               ri.Provider,
			OriginalModelRequested: ri.Model,
			ResolvedModelUsed:      resolvedModelFromRI(ri),
		},
	}
	if bctx != nil && bctx.Err() != nil {
		synthErr.Type = new(schemas.RequestCancelled)
	}

	tier := firstNonNilPtr(da.currentServiceTier, da.accumulatedServiceTier)
	speed := firstNonNilPtr(da.currentSpeed, da.accumulatedSpeed)
	geo := firstNonNilPtr(da.currentInferenceGeo, da.accumulatedInferenceGeo)

	costed := settle.CostedResponse(nil, synthErr)
	overlayPricingTierOnResponse(costed, tier, speed, geo)
	cost, costOK := settle.CalculateCostWithFlag(bctx, costed, nil)

	snap := settle.CaptureAccounting(bctx, nil, synthErr)
	snap.CostMicroUSD = cost
	snap.CostComputed = costOK
	da.lc.StoreLatestCapturedIfNil(&settle.CapturedAccounting{
		AttemptSeq: da.attemptSeq,
		Snap:       snap,
	})
	return snap
}

func resolveStreamRoutingInfo(ctx *schemas.BifrostContext, route settle.RetryRoute) schemas.RoutingInfo {
	if ctx != nil {
		if ri, ok := ctx.Value(schemas.BifrostContextKeyRoutingInfo).(schemas.RoutingInfo); ok && (ri.Provider != "" || ri.Model != "") {
			return ri
		}
	}
	return schemas.BuildRoutingInfo(ctx, route.Provider, route.Model, schemas.Key{Name: route.KeyName})
}

func resolvedModelFromRI(ri schemas.RoutingInfo) string {
	if ri.ResolvedKeyAlias != nil {
		if ri.ResolvedKeyAlias.ModelName != nil && *ri.ResolvedKeyAlias.ModelName != "" {
			return *ri.ResolvedKeyAlias.ModelName
		}
		if ri.ResolvedKeyAlias.ModelID != "" {
			return ri.ResolvedKeyAlias.ModelID
		}
	}
	return ri.Model
}

func overlayPricingTierOnResponse(
	resp *schemas.BifrostResponse,
	tier *schemas.BifrostServiceTier,
	speed, geo *string,
) {
	if resp == nil || (tier == nil && speed == nil && geo == nil) {
		return
	}
	if resp.ChatResponse != nil {
		fillMissingTierFields(&resp.ChatResponse.ServiceTier, &resp.ChatResponse.Speed, &resp.ChatResponse.InferenceGeo, tier, speed, geo)
	}
	if resp.ResponsesResponse != nil {
		fillMissingTierFields(&resp.ResponsesResponse.ServiceTier, &resp.ResponsesResponse.Speed, &resp.ResponsesResponse.InferenceGeo, tier, speed, geo)
	}
}

func fillMissingTierFields(
	dstTier **schemas.BifrostServiceTier,
	dstSpeed, dstGeo **string,
	tier *schemas.BifrostServiceTier,
	speed, geo *string,
) {
	if *dstTier == nil && tier != nil {
		*dstTier = clonePtr(tier)
	}
	if *dstSpeed == nil && speed != nil {
		*dstSpeed = clonePtr(speed)
	}
	if *dstGeo == nil && geo != nil {
		*dstGeo = clonePtr(geo)
	}
}

func hasPositiveUsage(u *schemas.BifrostLLMUsage) bool {
	if u == nil {
		return false
	}
	return u.PromptTokens > 0 || u.CompletionTokens > 0 || u.TotalTokens > 0 ||
		(u.Cost != nil && u.Cost.TotalCost > 0)
}

func firstNonNilPtr[T any](a, b *T) *T {
	if a != nil {
		return a
	}
	return b
}

func isSyntheticUnfinishedStreamErr(err *schemas.BifrostError) bool {
	return err != nil &&
		err.StatusCode == nil &&
		err.Type == nil &&
		err.ExtraFields.RequestType == "" &&
		err.Error != nil &&
		err.Error.Code == nil &&
		err.Error.Type == nil &&
		err.Error.Message == "stream ended before completion"
}

func (t *settleTracer) deleteAllMapsForLC(traceID string, lc *settle.Lifecycle) {
	if traceID == "" || lc == nil {
		return
	}
	t.mu.Lock()
	if h := t.deferred[traceID]; h != nil && h.lc == lc {
		delete(t.deferred, traceID)
	}
	if h := t.clearedInAttempt[traceID]; h != nil && h.lc == lc {
		delete(t.clearedInAttempt, traceID)
	}
	if da := t.activeStreams[traceID]; da != nil && da.lc == lc {
		delete(t.activeStreams, traceID)
	}
	t.mu.Unlock()
}

func (t *settleTracer) deleteAllMapsForAttempt(traceID string, lc *settle.Lifecycle, attemptSeq uint64) {
	if traceID == "" || lc == nil {
		return
	}
	t.mu.Lock()
	if h := t.deferred[traceID]; h != nil && h.lc == lc && h.attemptSeq == attemptSeq {
		delete(t.deferred, traceID)
	}
	if h := t.clearedInAttempt[traceID]; h != nil && h.lc == lc && h.attemptSeq == attemptSeq {
		delete(t.clearedInAttempt, traceID)
	}
	if da := t.activeStreams[traceID]; da != nil && da.lc == lc && da.attemptSeq == attemptSeq {
		delete(t.activeStreams, traceID)
	}
	t.mu.Unlock()
}

func (t *settleTracer) deleteWorkerMaps(traceID string, lc *settle.Lifecycle, liveHandoff bool) {
	if traceID == "" || lc == nil {
		return
	}
	t.mu.Lock()
	if h := t.deferred[traceID]; h != nil && h.lc == lc {
		delete(t.deferred, traceID)
	}
	if h := t.clearedInAttempt[traceID]; h != nil && h.lc == lc {
		delete(t.clearedInAttempt, traceID)
	}
	if !liveHandoff {
		if da := t.activeStreams[traceID]; da != nil && da.lc == lc {
			delete(t.activeStreams, traceID)
		}
	}
	t.mu.Unlock()
}

// Synthetic "o2ws-notrace-" bypasses for the remaining 31 traceID-taking
// methods on *tracing.Tracer so explicit untraced Go SDK streams keep exact
// traceID == "" parity with zero trace/accumulator allocations.

func (t *settleTracer) GateSend(
	traceID string,
	chunk *schemas.BifrostStreamChunk,
	isFinal, isHardErr bool,
	ch chan *schemas.BifrostStreamChunk,
	ctx *schemas.BifrostContext,
) bool {
	if isSyntheticTraceID(traceID) {
		return t.Tracer.GateSend("", chunk, isFinal, isHardErr, ch, ctx)
	}
	return t.Tracer.GateSend(traceID, chunk, isFinal, isHardErr, ch, ctx)
}

func (t *settleTracer) ClearPausedStreamBuffer(traceID string) error {
	if isSyntheticTraceID(traceID) {
		return errors.New("stream tracer or trace ID is missing")
	}
	return t.Tracer.ClearPausedStreamBuffer(traceID)
}

func (t *settleTracer) TransformPausedStreamBuffer(traceID string, transform schemas.PausedStreamBufferTransform) error {
	if isSyntheticTraceID(traceID) {
		return errors.New("stream tracer or trace ID is missing")
	}
	return t.Tracer.TransformPausedStreamBuffer(traceID, transform)
}

func (t *settleTracer) IsStreamPaused(traceID string) bool {
	if isSyntheticTraceID(traceID) {
		return false
	}
	return t.Tracer.IsStreamPaused(traceID)
}

func (t *settleTracer) IsStreamEnded(traceID string) bool {
	if isSyntheticTraceID(traceID) {
		return false
	}
	return t.Tracer.IsStreamEnded(traceID)
}

func (t *settleTracer) ResumeStreamWithReplayInterval(traceID string, eventInterval time.Duration) bool {
	if isSyntheticTraceID(traceID) {
		return false
	}
	return t.Tracer.ResumeStreamWithReplayInterval(traceID, eventInterval)
}

func (t *settleTracer) IsTraceCompletionDeferred(traceID string) bool {
	if isSyntheticTraceID(traceID) {
		return false
	}
	return t.Tracer.IsTraceCompletionDeferred(traceID)
}

func (t *settleTracer) CleanupStreamAccumulator(traceID string) {
	if isSyntheticTraceID(traceID) {
		return
	}
	t.Tracer.CleanupStreamAccumulator(traceID)
}

func (t *settleTracer) HoldTraceFlush(traceID string) func() {
	if isSyntheticTraceID(traceID) {
		return func() {}
	}
	return t.Tracer.HoldTraceFlush(traceID)
}

func (t *settleTracer) AttachPluginLogs(traceID string, logs []schemas.PluginLogEntry) {
	if isSyntheticTraceID(traceID) {
		return
	}
	t.Tracer.AttachPluginLogs(traceID, logs)
}

func (t *settleTracer) AwaitTransportHandoff(traceID string) {
	if isSyntheticTraceID(traceID) {
		return
	}
	t.Tracer.AwaitTransportHandoff(traceID)
}

func (t *settleTracer) ClearTraceCompletionDeferral(traceID string) {
	if isSyntheticTraceID(traceID) {
		return
	}
	t.Tracer.ClearTraceCompletionDeferral(traceID)
}

func (t *settleTracer) CompleteAndFlushTrace(traceID string) {
	if isSyntheticTraceID(traceID) {
		return
	}
	t.Tracer.CompleteAndFlushTrace(traceID)
}

func (t *settleTracer) CreateStreamAccumulator(traceID string, startTime time.Time) {
	if isSyntheticTraceID(traceID) {
		return
	}
	t.Tracer.CreateStreamAccumulator(traceID, startTime)
}

func (t *settleTracer) DeferTraceCompletion(traceID string) {
	if isSyntheticTraceID(traceID) {
		return
	}
	t.Tracer.DeferTraceCompletion(traceID)
}

func (t *settleTracer) EndStream(traceID string, err *schemas.BifrostError) {
	if isSyntheticTraceID(traceID) {
		return
	}
	t.Tracer.EndStream(traceID, err)
}

func (t *settleTracer) EndTrace(traceID string) *schemas.Trace {
	if isSyntheticTraceID(traceID) {
		return nil
	}
	return t.Tracer.EndTrace(traceID)
}

func (t *settleTracer) ForceCleanupStreamAccumulator(traceID string) {
	if isSyntheticTraceID(traceID) {
		return
	}
	t.Tracer.ForceCleanupStreamAccumulator(traceID)
}

func (t *settleTracer) GetAccumulatedResponse(traceID string) *schemas.BifrostResponse {
	if isSyntheticTraceID(traceID) {
		return nil
	}
	return t.Tracer.GetAccumulatedResponse(traceID)
}

func (t *settleTracer) GetDeferredSpanID(traceID string) string {
	if isSyntheticTraceID(traceID) {
		return ""
	}
	return t.Tracer.GetDeferredSpanID(traceID)
}

func (t *settleTracer) GetSpanHandleByID(traceID string, spanID *string) schemas.SpanHandle {
	if isSyntheticTraceID(traceID) {
		return nil
	}
	return t.Tracer.GetSpanHandleByID(traceID, spanID)
}

func (t *settleTracer) MergeTraceDimensions(traceID string, dims map[string]string) {
	if isSyntheticTraceID(traceID) {
		return
	}
	t.Tracer.MergeTraceDimensions(traceID, dims)
}

func (t *settleTracer) PauseStream(traceID string) {
	if isSyntheticTraceID(traceID) {
		return
	}
	t.Tracer.PauseStream(traceID)
}

func (t *settleTracer) ProcessStreamingChunk(
	ctx *schemas.BifrostContext,
	traceID string,
	isFinalChunk bool,
	result *schemas.BifrostResponse,
	err *schemas.BifrostError,
) *schemas.StreamAccumulatorResult {
	if isSyntheticTraceID(traceID) {
		return nil
	}
	return t.Tracer.ProcessStreamingChunk(ctx, traceID, isFinalChunk, result, err)
}

func (t *settleTracer) ResetStreamAccumulator(traceID string) {
	if isSyntheticTraceID(traceID) {
		return
	}
	t.Tracer.ResetStreamAccumulator(traceID)
}

func (t *settleTracer) ResumeStream(traceID string) {
	if isSyntheticTraceID(traceID) {
		return
	}
	t.Tracer.ResumeStream(traceID)
}

func (t *settleTracer) SetTraceAttribute(traceID, key string, value any) {
	if isSyntheticTraceID(traceID) {
		return
	}
	t.Tracer.SetTraceAttribute(traceID, key, value)
}

func (t *settleTracer) SetTraceRedactionReplacements(traceID string, phase schemas.RedactionPhase, replacements map[string]string) {
	if isSyntheticTraceID(traceID) {
		return
	}
	t.Tracer.SetTraceRedactionReplacements(traceID, phase, replacements)
}

func (t *settleTracer) SetTraceRequestHeaders(traceID string, headers map[string]string) {
	if isSyntheticTraceID(traceID) {
		return
	}
	t.Tracer.SetTraceRequestHeaders(traceID, headers)
}

func (t *settleTracer) SignalTransportHandoff(traceID string) {
	if isSyntheticTraceID(traceID) {
		return
	}
	t.Tracer.SignalTransportHandoff(traceID)
}

func (t *settleTracer) WaitForFlusher(traceID string) {
	if isSyntheticTraceID(traceID) {
		return
	}
	t.Tracer.WaitForFlusher(traceID)
}
