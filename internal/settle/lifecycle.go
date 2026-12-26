package settle

import (
	"context"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	bifrost "github.com/maximhq/bifrost/core"
	providerUtils "github.com/maximhq/bifrost/core/providers/utils"
	"github.com/maximhq/bifrost/core/schemas"

	"github.com/ahmedabdou14/o2router/internal/websearchctx"
)

const (
	defaultDeferredAbandonCap = 15 * time.Second
	streamRecheckInterval     = 250 * time.Millisecond
	deferredPollInterval      = 25 * time.Millisecond
)

type (
	lifecycleKey          struct{}
	deferredAbandonCapKey struct{}
)

// CapturedAccounting binds an immutable AccountingSnapshot to the attempt
// sequence that produced it.
type CapturedAccounting struct {
	AttemptSeq uint64
	Snap       AccountingSnapshot
}

// RetryRoute carries the provider, model, and key name of the attempt being
// flushed on a same-attempt retry boundary.
type RetryRoute struct {
	Provider schemas.ModelProvider
	Model    string
	KeyName  string
}

// Backstop receives authoritative lifecycle transitions from Bifrost Core's
// request/worker/fallback/stream execution for one request.
type Backstop struct {
	OnStreamChunk                func(ctx *schemas.BifrostContext, attemptSeq, chunkSeq uint64, resp *schemas.BifrostResponse)
	OnStreamHandoff              func(ctx *schemas.BifrostContext)
	OnDeferStreamStartupError    func(ctx *schemas.BifrostContext, attemptSeq uint64, snap AccountingSnapshot)
	OnDeferStreamStartupSuccess  func(ctx *schemas.BifrostContext, attemptSeq uint64, snap AccountingSnapshot)
	OnFlushPendingAsIntermediate func(ctx *schemas.BifrostContext, prevAttemptSeq uint64, sameAttemptRetry bool, prevRoute RetryRoute)
	OnIntermediateFailure        func(ctx *schemas.BifrostContext, attemptSeq uint64, snap AccountingSnapshot)
	OnTerminal                   func(ctx *schemas.BifrostContext, attemptSeq uint64, snap AccountingSnapshot)
}

// WithDeferredAbandonCap overrides the maximum wait before an abandoned
// multi-turn stream is forced to settle. Primarily for deterministic tests.
func WithDeferredAbandonCap(ctx context.Context, d time.Duration) context.Context {
	if ctx == nil || d <= 0 {
		return ctx
	}
	return context.WithValue(ctx, deferredAbandonCapKey{}, d)
}

// NewFirstTokenTimeoutError constructs Bifrost's canonical TTFT 504 error.
func NewFirstTokenTimeoutError() *schemas.BifrostError {
	return providerUtils.NewFirstTokenTimeoutError(0)
}

// CountCoreTTFTLogs counts Bifrost Core TTFT timeout routing log entries on ctx.
func CountCoreTTFTLogs(ctx *schemas.BifrostContext) int {
	if ctx == nil {
		return 0
	}
	logs := ctx.GetRoutingEngineLogs()
	n := 0
	for i := range logs {
		if logs[i].Engine == schemas.RoutingEngineCore && strings.HasPrefix(logs[i].Message, "TTFT timeout:") {
			n++
		}
	}
	return n
}

// Lifecycle tracks one top-level Bifrost request across retries, fallbacks,
// workers, streaming handoffs, multi-turn injected tools, and shutdown.
//
// Lock ordering is strictly acyclic:
//   - lc.mu -> tracer.mu (via callbacks); lc.mu NEVER acquires lc.pubMu.
//   - lc.pubMu is a pure leaf lock (only reads BifrostContext.Value leaf lock).
//   - Plugin locks (rec.billedMu, rec.mu) may acquire lc.pubMu (after releasing
//     openTracker.mu) and NEVER acquire lc.mu while holding rec locks.
type Lifecycle struct {
	root                *schemas.BifrostContext
	providerRequiresKey func(schemas.ModelProvider) bool
	deferredAbandonCap  atomic.Int64 // nanoseconds

	// Immutable after initialization in ResetRequestLifecycle; closed at most
	// once under pubMu in ForceAbandon and never set to nil.
	forceDone chan struct{}

	attemptCtxPtr              atomic.Pointer[schemas.BifrostContext]
	priorInjectedToolsExecuted atomic.Bool
	sawInjectedInAttempt       atomic.Bool
	usesKeyScopedLookup        atomic.Bool
	attemptProviderRequiresKey atomic.Bool
	attemptProviderAtomic      atomic.Pointer[schemas.ModelProvider]
	attemptSelectedKeyIDAtomic atomic.Pointer[string]
	attemptTier                atomic.Pointer[PricingTierSnapshot]

	fallbacks               Fallbacks
	isStream                atomic.Bool
	enteredWorker           atomic.Bool
	streamCommitted         atomic.Bool
	streamHandedOff         atomic.Bool
	attemptSawPostHookChunk atomic.Bool
	settled                 atomic.Bool
	forced                  atomic.Bool
	fallbackDepth           atomic.Int32
	attemptSeqAtomic        atomic.Uint64
	latestCaptured          atomic.Pointer[CapturedAccounting]

	// Pure-leaf coordinator serializing accounting publication, in-flight worker
	// ownership, deferred multi-turn streams, and external backstop commits.
	pubMu            sync.Mutex
	pubActive        int
	pubDone          chan struct{}
	workerActive     bool
	workerDone       chan struct{}
	deferredActive   bool
	deferredDone     chan struct{}
	deferredTimedOut bool
	inFlightExitedAt time.Time

	mu                              sync.Mutex
	backstops                       []Backstop
	cleanups                        []func()
	cleanupsRan                     bool
	attemptCtx                      *schemas.BifrostContext
	attemptSeq                      uint64
	requestType                     schemas.RequestType
	attemptProvider                 schemas.ModelProvider
	attemptModel                    string
	pendingSelectedKeyID            string
	pendingSelectedKeyName          string
	attemptSelectedKeyID            string
	attemptSelectedKeyName          string
	deferredTraceID                 string
	activeStreamTraceID             string
	activeStreamCaptureFn           func(string)
	silentEOFMultiTurn              bool
	silentEOFMultiTurnSnap          *AccountingSnapshot
	chunkCount                      uint64
	attemptTTFTLogCount             int
	inWorker                        bool
	attemptSpanStarted              bool
	emptyStream                     bool
	streamFinalizedWithoutFinalHook bool
	attemptSawFinalPostHook         bool
	coreAttemptFailed               bool
	sawIntermediatePostHookErr      bool
	pendingAttemptSeq               uint64
	pendingStreamErr                *AccountingSnapshot
	pendingRespAttemptSeq           uint64
	pendingStreamResp               *AccountingSnapshot
	pendingStreamRespErr            *schemas.BifrostError
	lastFallbackErr                 *AccountingSnapshot
	prePIIObserved                  bool
	prePIIAttemptSeq                uint64
	prePIISawNonFinalChunk          bool
	prePIIFinalSnap                 *AccountingSnapshot
	prePIIErrSnap                   *AccountingSnapshot
}

// ResetRequestLifecycle runs cleanups on any prior Lifecycle attached to
// ctx.Root() (reused Go contexts) and installs a fresh Lifecycle on ctx.Root().
func ResetRequestLifecycle(ctx *schemas.BifrostContext, providerRequiresKey func(schemas.ModelProvider) bool, abandonCap ...time.Duration) *Lifecycle {
	if ctx == nil {
		return nil
	}
	root := ctx.Root()
	if prev, _ := root.Value(lifecycleKey{}).(*Lifecycle); prev != nil && prev.root == root {
		prev.RunCleanups()
	}

	capDur := defaultDeferredAbandonCap
	if len(abandonCap) > 0 && abandonCap[0] > 0 {
		capDur = abandonCap[0]
	}
	if override, ok := root.Value(deferredAbandonCapKey{}).(time.Duration); ok && override > 0 {
		capDur = override
	}

	lc := &Lifecycle{
		root:                root,
		providerRequiresKey: providerRequiresKey,
		forceDone:           make(chan struct{}),
	}
	lc.deferredAbandonCap.Store(int64(capDur))
	lc.attemptProviderRequiresKey.Store(true)
	root.SetValue(lifecycleKey{}, lc)
	return lc
}

// LifecycleFromContext returns the active Lifecycle for ctx, or nil for stock
// gateways, internal sub-requests (SkipPluginPipeline), and derived child
// BifrostContexts (e.g. ordinary MCP agent children) whose root differs.
func LifecycleFromContext(ctx context.Context) *Lifecycle {
	if ctx == nil {
		return nil
	}
	if skip, _ := ctx.Value(schemas.BifrostContextKeySkipPluginPipeline).(bool); skip {
		return nil
	}
	lc, _ := ctx.Value(lifecycleKey{}).(*Lifecycle)
	if lc == nil {
		return nil
	}
	if bc, ok := ctx.(*schemas.BifrostContext); ok && bc.Root() != lc.root {
		return nil
	}
	return lc
}

// CurrentAttemptSeq returns the current attempt sequence for ctx, or 0 when no
// Lifecycle is active.
func CurrentAttemptSeq(ctx *schemas.BifrostContext) uint64 {
	lc := LifecycleFromContext(ctx)
	if lc == nil {
		return 0
	}
	return lc.AttemptSeq()
}

// StreamFirstTokenPending reports whether ctx is on a streaming attempt whose
// first-token timeout gate is still armed and has not handed off to the client.
func StreamFirstTokenPending(ctx *schemas.BifrostContext) bool {
	if ctx == nil {
		return false
	}
	if ctx.Value(schemas.BifrostContextKeyStreamAttemptAbort) == nil {
		return false
	}
	lc := LifecycleFromContext(ctx)
	if lc == nil {
		return false
	}
	return lc.inWorkerUncommitted()
}

func (lc *Lifecycle) inWorkerUncommitted() bool {
	if lc == nil {
		return false
	}
	if lc.streamHandedOff.Load() {
		return false
	}
	lc.mu.Lock()
	defer lc.mu.Unlock()
	return lc.inWorker && !lc.streamHandedOff.Load()
}

func (lc *Lifecycle) streamFirstTokenPendingLocked(ctx *schemas.BifrostContext) bool {
	if ctx == nil || ctx.Value(schemas.BifrostContextKeyStreamAttemptAbort) == nil {
		return false
	}
	return lc.inWorker && !lc.streamHandedOff.Load()
}

// IsStreamHandedOff reports whether the current streaming attempt has already
// handed off a live stream channel to the client.
func IsStreamHandedOff(ctx *schemas.BifrostContext) bool {
	return LifecycleFromContext(ctx).StreamHandedOff()
}

// StreamHandedOff reports whether this lifecycle has handed off a live stream.
func (lc *Lifecycle) StreamHandedOff() bool {
	return lc != nil && lc.streamHandedOff.Load()
}

// IsStreamCommitted reports whether output has been committed on this attempt.
func (lc *Lifecycle) IsStreamCommitted() bool {
	return lc != nil && lc.streamCommitted.Load()
}

// IsStream reports whether the current attempt is a streaming request.
func (lc *Lifecycle) IsStream() bool {
	return lc != nil && lc.isStream.Load()
}

// EnteredWorker reports whether the current attempt entered Core's worker-setup.
func (lc *Lifecycle) EnteredWorker() bool {
	return lc != nil && lc.enteredWorker.Load()
}

// InFallback reports whether Core is currently inside a SpanKindFallback span.
func (lc *Lifecycle) InFallback() bool {
	return lc != nil && lc.fallbackDepth.Load() > 0
}

// AttemptSeq returns the current attempt sequence number.
func (lc *Lifecycle) AttemptSeq() uint64 {
	if lc == nil {
		return 0
	}
	return lc.attemptSeqAtomic.Load()
}

// AttemptCtx returns the context of the latest attempt, falling back to root.
func (lc *Lifecycle) AttemptCtx() *schemas.BifrostContext {
	if lc == nil {
		return nil
	}
	if actx := lc.attemptCtxPtr.Load(); actx != nil {
		return actx
	}
	return lc.root
}

// TotalFallbacks returns the number of fallbacks recorded on the latest attempt.
func (lc *Lifecycle) TotalFallbacks() int {
	if lc == nil {
		return 0
	}
	return lc.fallbacks.Total()
}

// UsesKeyScopedLookup reports whether the active request matches Core's
// callAcrossKeys / key-list lookup path.
func (lc *Lifecycle) UsesKeyScopedLookup() bool {
	return lc != nil && lc.usesKeyScopedLookup.Load()
}

// ProviderRequiresKey queries the configured providerRequiresKey predicate,
// defaulting to true when nil.
func (lc *Lifecycle) ProviderRequiresKey(p schemas.ModelProvider) bool {
	if lc == nil || lc.providerRequiresKey == nil || p == "" {
		return true
	}
	return lc.providerRequiresKey(p)
}

// AttemptProviderRequiresKey returns the key requirement snapshotted at
// EnterWorker (right before core/bifrost.go:8491) for the attempt's provider,
// closing mid-flight live provider keyless/keyed reload races.
func (lc *Lifecycle) AttemptProviderRequiresKey(servedProv schemas.ModelProvider) bool {
	if lc == nil {
		return true
	}
	attemptProv := lc.AttemptProvider()
	if lc.EnteredWorker() && (servedProv == "" || servedProv == attemptProv) {
		return lc.attemptProviderRequiresKey.Load()
	}
	return lc.ProviderRequiresKey(servedProv)
}

// AttemptProvider returns the lock-free provider of the active attempt.
func (lc *Lifecycle) AttemptProvider() schemas.ModelProvider {
	if lc == nil {
		return ""
	}
	if p := lc.attemptProviderAtomic.Load(); p != nil {
		return *p
	}
	return ""
}

// AttemptSelectedKeyID returns the lock-free key ID selected for the active attempt.
func (lc *Lifecycle) AttemptSelectedKeyID() string {
	if lc == nil {
		return ""
	}
	if p := lc.attemptSelectedKeyIDAtomic.Load(); p != nil {
		return *p
	}
	return ""
}

// AttemptPricingTier returns the lock-free pricing tier snapshot observed so far
// on the active attempt.
func (lc *Lifecycle) AttemptPricingTier() *PricingTierSnapshot {
	if lc == nil {
		return nil
	}
	return lc.attemptTier.Load()
}

// ObservePricingTier merges any non-nil tier fields into the active attempt's
// immutable PricingTierSnapshot if attemptSeq matches.
func (lc *Lifecycle) ObservePricingTier(attemptSeq uint64, tier *schemas.BifrostServiceTier, speed, geo *string) {
	if lc == nil || attemptSeq == 0 || (tier == nil && speed == nil && geo == nil) {
		return
	}
	lc.mu.Lock()
	defer lc.mu.Unlock()
	if attemptSeq != lc.attemptSeq {
		return
	}
	var merged PricingTierSnapshot
	if cur := lc.attemptTier.Load(); cur != nil {
		merged = PricingTierSnapshot{
			ServiceTier:  cloneServiceTierPtr(cur.ServiceTier),
			Speed:        cloneStringPtr(cur.Speed),
			InferenceGeo: cloneStringPtr(cur.InferenceGeo),
		}
	}
	if tier != nil {
		merged.ServiceTier = cloneServiceTierPtr(tier)
	}
	if speed != nil {
		merged.Speed = cloneStringPtr(speed)
	}
	if geo != nil {
		merged.InferenceGeo = cloneStringPtr(geo)
	}
	lc.attemptTier.Store(&merged)
}

// LatestCapturedAccounting returns the latest lock-free captured accounting snapshot.
func (lc *Lifecycle) LatestCapturedAccounting() *CapturedAccounting {
	if lc == nil {
		return nil
	}
	return lc.latestCaptured.Load()
}

// StoreLatestCapturedIfNil atomically installs captured into latestCaptured if nil.
func (lc *Lifecycle) StoreLatestCapturedIfNil(captured *CapturedAccounting) bool {
	if lc == nil || captured == nil {
		return false
	}
	return lc.latestCaptured.CompareAndSwap(nil, captured)
}

// IsSettled reports whether the lifecycle has reached terminal settlement.
func (lc *Lifecycle) IsSettled() bool {
	return lc != nil && lc.settled.Load()
}

// MarkSettled marks the lifecycle as terminally settled.
func (lc *Lifecycle) MarkSettled() {
	if lc != nil {
		lc.settled.Store(true)
	}
}

// MarkSawInjectedInAttempt flags that the current attempt has entered a
// multi-turn injected tool flow.
func (lc *Lifecycle) MarkSawInjectedInAttempt() {
	if lc != nil {
		lc.sawInjectedInAttempt.Store(true)
	}
}

// DeferredAbandonCap returns the cap duration for waiting on abandoned
// multi-turn streams.
func (lc *Lifecycle) DeferredAbandonCap() time.Duration {
	if lc == nil {
		return defaultDeferredAbandonCap
	}
	if d := time.Duration(lc.deferredAbandonCap.Load()); d > 0 {
		return d
	}
	return defaultDeferredAbandonCap
}

// SetDeferredAbandonCap updates the cap duration for abandoned multi-turn streams.
func (lc *Lifecycle) SetDeferredAbandonCap(d time.Duration) {
	if lc != nil && d > 0 {
		lc.deferredAbandonCap.Store(int64(d))
	}
}

// RegisterBackstop appends a settlement backstop for this request.
func (lc *Lifecycle) RegisterBackstop(b Backstop) {
	if lc == nil {
		return
	}
	lc.mu.Lock()
	lc.backstops = append(lc.backstops, b)
	lc.mu.Unlock()
}

// RegisterCleanup registers a cleanup callback to run in LIFO order on
// RunCleanups. If cleanups already ran, fn executes immediately outside lc.mu.
func (lc *Lifecycle) RegisterCleanup(fn func()) {
	if lc == nil || fn == nil {
		return
	}
	lc.mu.Lock()
	if lc.cleanupsRan {
		lc.mu.Unlock()
		fn()
		return
	}
	lc.cleanups = append(lc.cleanups, fn)
	lc.mu.Unlock()
}

// RunCleanups pops and executes all registered cleanup callbacks in LIFO order
// outside lc.mu. Safe to call repeatedly.
func (lc *Lifecycle) RunCleanups() {
	if lc == nil {
		return
	}
	lc.mu.Lock()
	lc.cleanupsRan = true
	fns := lc.cleanups
	lc.cleanups = nil
	lc.mu.Unlock()
	for _, fn := range slices.Backward(fns) {
		fn()
	}
}

func (lc *Lifecycle) snapshotBackstopsLocked() []Backstop {
	if len(lc.backstops) == 0 {
		return nil
	}
	out := make([]Backstop, len(lc.backstops))
	copy(out, lc.backstops)
	return out
}

func (lc *Lifecycle) snapshotBackstops() []Backstop {
	if lc == nil {
		return nil
	}
	lc.mu.Lock()
	out := lc.snapshotBackstopsLocked()
	lc.mu.Unlock()
	return out
}

// BeginAccountingPublish increments the active accounting publisher count under
// pure-leaf pubMu and returns a sync.Once-guarded release closure.
func (lc *Lifecycle) BeginAccountingPublish() func() {
	if lc == nil {
		return func() {}
	}
	lc.pubMu.Lock()
	lc.pubActive++
	if lc.pubActive == 1 {
		lc.pubDone = make(chan struct{})
	}
	lc.pubMu.Unlock()

	var once sync.Once
	return func() {
		once.Do(func() {
			lc.pubMu.Lock()
			lc.pubActive--
			if lc.pubActive == 0 && lc.pubDone != nil {
				close(lc.pubDone)
				lc.pubDone = nil
			}
			lc.pubMu.Unlock()
		})
	}
}

// WaitAccountingPublish waits with zero locks held until all active
// CaptureAccounting publishers complete. Never short-circuits on ctx.Done() or
// forceDone because publishers perform pure bounded CPU work with zero I/O.
func (lc *Lifecycle) WaitAccountingPublish() {
	if lc == nil {
		return
	}
	for {
		lc.pubMu.Lock()
		ch := lc.pubDone
		lc.pubMu.Unlock()
		if ch == nil {
			return
		}
		<-ch
	}
}

// ExecutedInjectedToolsThisAttempt reports whether the active attempt executed
// an injected tool (isolated from stale prior-request context values on reused
// Go contexts).
func (lc *Lifecycle) ExecutedInjectedToolsThisAttempt(ctx context.Context) bool {
	if lc == nil {
		return false
	}
	if lc.sawInjectedInAttempt.Load() {
		return true
	}
	if ctx == nil {
		ctx = lc.AttemptCtx()
	}
	if ctx == nil {
		return false
	}
	pending, _ := ctx.Value(schemas.BifrostContextKeyStreamTurnPending).(bool)
	exec, _ := ctx.Value(schemas.BifrostContextKeyInjectedToolsExecuted).(bool)
	hit := pending || websearchctx.Executed(ctx) || (!lc.priorInjectedToolsExecuted.Load() && exec)
	if hit {
		lc.sawInjectedInAttempt.Store(true)
	}
	return hit
}

func (lc *Lifecycle) isStreamTurnPendingLocked() bool {
	actx := lc.AttemptCtx()
	if actx == nil {
		return false
	}
	pending, _ := actx.Value(schemas.BifrostContextKeyStreamTurnPending).(bool)
	if pending {
		lc.sawInjectedInAttempt.Store(true)
	}
	return pending
}

func (lc *Lifecycle) isMultiTurnStreamInFlightLocked() bool {
	return lc.ExecutedInjectedToolsThisAttempt(lc.AttemptCtx())
}

// RunIfIdle atomically runs commitLocked under pure-leaf pubMu iff no
// accounting publisher is active and (when !forced && workerGrace > 0) no
// in-flight worker, active multi-turn stream, or post-exit grace window is busy.
// On a nil receiver it always runs commitLocked and returns busy == false.
func (lc *Lifecycle) RunIfIdle(workerGrace time.Duration, ignoreDeferred bool, commitLocked func()) (busy bool) {
	if lc == nil {
		if commitLocked != nil {
			commitLocked()
		}
		return false
	}
	lc.pubMu.Lock()
	if lc.isBusyLocked(workerGrace, ignoreDeferred) {
		lc.pubMu.Unlock()
		return true
	}
	if commitLocked != nil {
		commitLocked()
	}
	lc.pubMu.Unlock()
	return false
}

func (lc *Lifecycle) isBusyLocked(workerGrace time.Duration, ignoreDeferred bool) bool {
	if lc.pubActive > 0 {
		return true
	}
	if lc.forced.Load() || workerGrace <= 0 {
		return false
	}
	if lc.workerActive && (!ignoreDeferred || !lc.deferredTimedOut) {
		return true
	}
	if !ignoreDeferred && !lc.deferredTimedOut && lc.isDeferredMultiTurnLocked() {
		return true
	}
	return !lc.deferredTimedOut && !lc.inFlightExitedAt.IsZero() && time.Since(lc.inFlightExitedAt) < workerGrace
}

func (lc *Lifecycle) isDeferredMultiTurnLocked() bool {
	if lc.deferredActive {
		return lc.isMultiTurnStreamInFlightLocked()
	}
	return lc.isStreamTurnPendingLocked()
}

// BeginInFlightWorker marks a Core worker active for this lifecycle.
func (lc *Lifecycle) BeginInFlightWorker() {
	if lc == nil {
		return
	}
	lc.pubMu.Lock()
	if !lc.workerActive {
		lc.workerActive = true
		lc.deferredTimedOut = false
		lc.inFlightExitedAt = time.Time{}
		lc.workerDone = make(chan struct{})
	}
	lc.pubMu.Unlock()
}

// EndInFlightWorker marks a Core worker exited and optionally starts the
// post-exit grace window.
func (lc *Lifecycle) EndInFlightWorker() {
	if lc == nil {
		return
	}
	lc.pubMu.Lock()
	if lc.workerActive {
		lc.workerActive = false
		if !lc.forced.Load() && !lc.deferredTimedOut {
			lc.inFlightExitedAt = time.Now()
		}
		if lc.workerDone != nil {
			close(lc.workerDone)
			lc.workerDone = nil
		}
	}
	lc.pubMu.Unlock()
}

// BeginDeferredStream marks a deferred streaming span active.
func (lc *Lifecycle) BeginDeferredStream() {
	if lc == nil {
		return
	}
	lc.pubMu.Lock()
	if !lc.deferredActive {
		lc.deferredActive = true
		lc.deferredTimedOut = false
		lc.deferredDone = make(chan struct{})
	}
	lc.pubMu.Unlock()
}

// EndDeferredStream marks a deferred streaming span finished.
func (lc *Lifecycle) EndDeferredStream(stampGrace bool) {
	if lc == nil {
		return
	}
	lc.pubMu.Lock()
	if lc.deferredActive {
		lc.deferredActive = false
		if stampGrace && !lc.forced.Load() && !lc.deferredTimedOut {
			lc.inFlightExitedAt = time.Now()
		}
		if lc.deferredDone != nil {
			close(lc.deferredDone)
			lc.deferredDone = nil
		}
	}
	lc.pubMu.Unlock()
}

// MarkDeferredTimedOut captures any active Turn-1 usage into latestCaptured and
// wakes every waiter blocked on deferredDone or workerDone.
func (lc *Lifecycle) MarkDeferredTimedOut() {
	if lc == nil {
		return
	}
	lc.CaptureActiveStreamUsage()
	lc.pubMu.Lock()
	lc.deferredTimedOut = true
	if lc.deferredDone != nil {
		close(lc.deferredDone)
		lc.deferredDone = nil
	}
	if lc.workerDone != nil {
		close(lc.workerDone)
		lc.workerDone = nil
	}
	lc.pubMu.Unlock()
}

// ForceAbandon captures any active Turn-1 usage, wakes every WaitWorkerExitAndGrace
// waiter immediately via immutable forceDone, and runs all registered cleanups
// without clearing latestCaptured or disrupting WaitAccountingPublish.
func (lc *Lifecycle) ForceAbandon() {
	if lc == nil {
		return
	}
	lc.CaptureActiveStreamUsage()
	lc.pubMu.Lock()
	if !lc.forced.Load() {
		lc.forced.Store(true)
		close(lc.forceDone)
	}
	lc.pubMu.Unlock()
	lc.RunCleanups()
}

// ResetWorkerTracking clears per-attempt worker and deferred tracking state
// without touching forced/forceDone.
func (lc *Lifecycle) ResetWorkerTracking() {
	if lc == nil {
		return
	}
	lc.pubMu.Lock()
	lc.workerActive = false
	lc.deferredActive = false
	lc.deferredTimedOut = false
	lc.inFlightExitedAt = time.Time{}
	if lc.workerDone != nil {
		close(lc.workerDone)
		lc.workerDone = nil
	}
	if lc.deferredDone != nil {
		close(lc.deferredDone)
		lc.deferredDone = nil
	}
	lc.pubMu.Unlock()
}

type waitAction int

const (
	waitActionDone waitAction = iota
	waitActionWorker
	waitActionMultiTurn
	waitActionGrace
)

type waitSnapshot struct {
	action       waitAction
	timedOut     bool
	ch           chan struct{}
	streamWorker bool
	multiTurn    bool
	graceRem     time.Duration
}

func (lc *Lifecycle) nextWaitStep(grace time.Duration) waitSnapshot {
	lc.pubMu.Lock()
	defer lc.pubMu.Unlock()

	if lc.forced.Load() {
		return waitSnapshot{action: waitActionDone, timedOut: false}
	}
	if lc.deferredTimedOut {
		return waitSnapshot{action: waitActionDone, timedOut: true}
	}
	multiTurn := lc.isDeferredMultiTurnLocked()
	if lc.workerActive {
		return waitSnapshot{
			action:       waitActionWorker,
			ch:           lc.workerDone,
			streamWorker: lc.deferredActive,
			multiTurn:    multiTurn,
		}
	}
	if multiTurn {
		return waitSnapshot{action: waitActionMultiTurn, ch: lc.deferredDone}
	}
	if !lc.inFlightExitedAt.IsZero() {
		if rem := grace - time.Since(lc.inFlightExitedAt); rem > 0 {
			return waitSnapshot{action: waitActionGrace, graceRem: rem}
		}
	}
	return waitSnapshot{action: waitActionDone, timedOut: lc.deferredTimedOut}
}

func (lc *Lifecycle) waitWorkerStep(step waitSnapshot, recDone <-chan struct{}, ensureCap func() <-chan time.Time) (done, timedOut bool) {
	if step.multiTurn {
		select {
		case <-step.ch:
			return false, false
		case <-recDone:
			return true, false
		case <-lc.forceDone:
			return true, false
		case <-ensureCap():
			lc.MarkDeferredTimedOut()
			return true, true
		}
	}
	if step.streamWorker {
		recheck := time.NewTimer(streamRecheckInterval)
		defer recheck.Stop()
		select {
		case <-step.ch:
			return false, false
		case <-recDone:
			return true, false
		case <-lc.forceDone:
			return true, false
		case <-recheck.C:
			return false, false
		}
	}
	select {
	case <-step.ch:
		return false, false
	case <-recDone:
		return true, false
	case <-lc.forceDone:
		return true, false
	}
}

func (lc *Lifecycle) waitMultiTurnStep(dch chan struct{}, recDone <-chan struct{}, capC <-chan time.Time) (done, timedOut bool) {
	if dch != nil {
		select {
		case <-dch:
			return false, false
		case <-recDone:
			return true, false
		case <-lc.forceDone:
			return true, false
		case <-capC:
			lc.MarkDeferredTimedOut()
			return true, true
		}
	}
	poll := time.NewTimer(deferredPollInterval)
	defer poll.Stop()
	select {
	case <-poll.C:
		return false, false
	case <-recDone:
		return true, false
	case <-lc.forceDone:
		return true, false
	case <-capC:
		lc.MarkDeferredTimedOut()
		return true, true
	}
}

func (lc *Lifecycle) waitGraceStep(rem time.Duration, recDone <-chan struct{}) bool {
	t := time.NewTimer(rem)
	defer t.Stop()
	select {
	case <-t.C:
		return false
	case <-recDone:
		return true
	case <-lc.forceDone:
		return true
	}
}

// WaitWorkerExitAndGrace waits with zero locks held for an in-flight worker,
// active multi-turn stream (bounded by DeferredAbandonCap both pre- and
// post-handoff), and post-exit grace period, waking early on recDone or
// ForceAbandon.
func (lc *Lifecycle) WaitWorkerExitAndGrace(recDone <-chan struct{}, grace time.Duration) (deferredTimedOut bool) {
	if lc == nil {
		return false
	}
	var capTimer *time.Timer
	defer func() {
		if capTimer != nil {
			capTimer.Stop()
		}
	}()
	ensureCapTimer := func() <-chan time.Time {
		if capTimer == nil {
			capTimer = time.NewTimer(lc.DeferredAbandonCap())
		}
		return capTimer.C
	}

	for {
		step := lc.nextWaitStep(grace)
		switch step.action {
		case waitActionDone:
			return step.timedOut
		case waitActionWorker:
			if done, to := lc.waitWorkerStep(step, recDone, ensureCapTimer); done {
				return to
			}
		case waitActionMultiTurn:
			if done, to := lc.waitMultiTurnStep(step.ch, recDone, ensureCapTimer()); done {
				return to
			}
		case waitActionGrace:
			if lc.waitGraceStep(step.graceRem, recDone) {
				return false
			}
		}
	}
}

// CaptureActiveStreamUsage invokes the active stream capture callback (when
// registered) outside lc.mu so Turn-1 usage is preserved in latestCaptured
// before timeout or forced cleanup.
func (lc *Lifecycle) CaptureActiveStreamUsage() {
	if lc == nil {
		return
	}
	lc.mu.Lock()
	traceID := lc.activeStreamTraceID
	fn := lc.activeStreamCaptureFn
	lc.mu.Unlock()
	if traceID != "" && fn != nil {
		fn(traceID)
	}
}

// BeginAttempt records the start of a new top-level attempt or fallback in
// PreLLMHook, flushing any prior held pending error/response before resetting
// per-attempt state.
func (lc *Lifecycle) BeginAttempt(ctx *schemas.BifrostContext, req *schemas.BifrostRequest) uint64 {
	if lc == nil || ctx == nil {
		return 0
	}

	// Snapshot and clear any prior attempt's pending state first, then flush
	// outside lc.mu strictly before clearing latestCaptured.
	lc.mu.Lock()
	var flushSeq uint64
	if lc.pendingStreamErr != nil {
		flushSeq = lc.pendingAttemptSeq
		lc.pendingAttemptSeq = 0
		lc.pendingStreamErr = nil
	}
	if lc.pendingStreamResp != nil {
		if flushSeq == 0 {
			flushSeq = lc.pendingRespAttemptSeq
		}
		lc.pendingRespAttemptSeq = 0
		lc.pendingStreamResp = nil
		lc.pendingStreamRespErr = nil
	}
	backstops := lc.snapshotBackstopsLocked()
	lc.mu.Unlock()

	if flushSeq != 0 {
		for _, b := range backstops {
			if b.OnFlushPendingAsIntermediate != nil {
				b.OnFlushPendingAsIntermediate(ctx, flushSeq, false, RetryRoute{})
			}
		}
	}

	lc.latestCaptured.Store(nil)
	lc.attemptTier.Store(nil)
	lc.attemptSelectedKeyIDAtomic.Store(nil)
	lc.sawInjectedInAttempt.Store(false)
	lc.ResetWorkerTracking()

	priorExec, _ := ctx.Value(schemas.BifrostContextKeyInjectedToolsExecuted).(bool)
	lc.priorInjectedToolsExecuted.Store(priorExec)
	lc.usesKeyScopedLookup.Store(requestUsesKeyScopedLookup(req))
	lc.attemptCtxPtr.Store(ctx)

	var reqType schemas.RequestType
	var prov schemas.ModelProvider
	var model string
	if req != nil {
		reqType = req.RequestType
		var fallbacks []schemas.Fallback
		prov, model, fallbacks = req.GetRequestFields()
		lc.fallbacks.ObserveList(fallbacks)
	} else {
		lc.fallbacks.ObserveList(nil)
	}
	isStream := bifrost.IsStreamRequestType(reqType)
	lc.isStream.Store(isStream)
	lc.enteredWorker.Store(false)
	lc.streamCommitted.Store(false)
	lc.streamHandedOff.Store(false)
	lc.attemptSawPostHookChunk.Store(false)
	lc.settled.Store(false)
	if prov != "" {
		p := prov
		lc.attemptProviderAtomic.Store(&p)
	} else {
		lc.attemptProviderAtomic.Store(nil)
	}

	lc.mu.Lock()
	lc.attemptSeq++
	seq := lc.attemptSeq
	lc.attemptSeqAtomic.Store(seq)
	lc.attemptCtx = ctx
	lc.requestType = reqType
	lc.attemptProvider = prov
	lc.attemptModel = model
	lc.pendingSelectedKeyID = ""
	lc.pendingSelectedKeyName = ""
	lc.attemptSelectedKeyID = ""
	lc.attemptSelectedKeyName = ""
	lc.deferredTraceID = ""
	lc.activeStreamTraceID = ""
	lc.silentEOFMultiTurn = false
	lc.silentEOFMultiTurnSnap = nil
	lc.chunkCount = 0
	lc.attemptTTFTLogCount = CountCoreTTFTLogs(ctx)
	lc.inWorker = false
	lc.attemptSpanStarted = false
	lc.emptyStream = false
	lc.streamFinalizedWithoutFinalHook = false
	lc.attemptSawFinalPostHook = false
	lc.coreAttemptFailed = false
	lc.sawIntermediatePostHookErr = false
	lc.prePIIObserved = false
	lc.prePIIAttemptSeq = 0
	lc.prePIISawNonFinalChunk = false
	lc.prePIIFinalSnap = nil
	lc.prePIIErrSnap = nil
	lc.mu.Unlock()
	return seq
}

// SetAttemptRoute updates the resolved provider, model, and fallbacks after
// routing/governance hooks ran (PostBuiltin -520).
func (lc *Lifecycle) SetAttemptRoute(req *schemas.BifrostRequest) {
	if lc == nil || req == nil {
		return
	}
	prov, model, fallbacks := req.GetRequestFields()
	lc.fallbacks.ObserveList(fallbacks)
	if prov != "" {
		p := prov
		lc.attemptProviderAtomic.Store(&p)
	}
	lc.mu.Lock()
	if prov != "" {
		lc.attemptProvider = prov
	}
	if model != "" {
		lc.attemptModel = model
	}
	lc.mu.Unlock()
}

// SetFallbackRoute updates the attempt provider/model from SpanKindFallback attributes.
func (lc *Lifecycle) SetFallbackRoute(prov schemas.ModelProvider, model string) {
	if lc == nil {
		return
	}
	if prov != "" {
		p := prov
		lc.attemptProviderAtomic.Store(&p)
	}
	lc.mu.Lock()
	if prov != "" {
		lc.attemptProvider = prov
	}
	if model != "" {
		lc.attemptModel = model
	}
	lc.mu.Unlock()
}

// EnterWorker marks Core's worker-setup entry (bifrost.go:8443), snapshotting
// providerRequiresKey immediately before core/bifrost.go:8491.
func (lc *Lifecycle) EnterWorker() {
	if lc == nil {
		return
	}
	lc.BeginInFlightWorker()
	lc.attemptProviderRequiresKey.Store(lc.ProviderRequiresKey(lc.AttemptProvider()))
	lc.latestCaptured.Store(nil)
	lc.attemptTier.Store(nil)
	lc.attemptSelectedKeyIDAtomic.Store(nil)
	lc.enteredWorker.Store(true)
	lc.attemptSawPostHookChunk.Store(false)

	lc.mu.Lock()
	lc.inWorker = true
	lc.attemptSpanStarted = false
	lc.pendingSelectedKeyID = ""
	lc.pendingSelectedKeyName = ""
	lc.attemptSelectedKeyID = ""
	lc.attemptSelectedKeyName = ""
	lc.deferredTraceID = ""
	lc.activeStreamTraceID = ""
	lc.silentEOFMultiTurn = false
	lc.silentEOFMultiTurnSnap = nil
	lc.emptyStream = false
	lc.streamFinalizedWithoutFinalHook = false
	lc.attemptSawFinalPostHook = false
	lc.coreAttemptFailed = false
	lc.sawIntermediatePostHookErr = false
	lc.prePIIObserved = false
	lc.prePIIAttemptSeq = 0
	lc.prePIISawNonFinalChunk = false
	lc.prePIIFinalSnap = nil
	lc.prePIIErrSnap = nil
	lc.mu.Unlock()
}

// RecordKeySelection records the key.selection span result (core/bifrost.go:7484-7502).
func (lc *Lifecycle) RecordKeySelection(keyID, keyName string, prov schemas.ModelProvider, model string, ok bool) {
	if lc == nil {
		return
	}
	lc.mu.Lock()
	if ok {
		lc.pendingSelectedKeyID = keyID
		lc.pendingSelectedKeyName = keyName
		if lc.attemptProvider == "" && prov != "" {
			lc.attemptProvider = prov
			p := prov
			lc.attemptProviderAtomic.Store(&p)
		}
		if lc.attemptModel == "" && model != "" {
			lc.attemptModel = model
		}
	} else {
		lc.pendingSelectedKeyID = ""
		lc.pendingSelectedKeyName = ""
	}
	lc.mu.Unlock()
}

// BeginLLMCallSpan records Attempt 0 dispatch (SpanKindLLMCall at bifrost.go:7723).
func (lc *Lifecycle) BeginLLMCallSpan() uint64 {
	if lc == nil {
		return 0
	}
	lc.mu.Lock()
	lc.attemptSpanStarted = true
	lc.attemptSelectedKeyID = lc.pendingSelectedKeyID
	lc.attemptSelectedKeyName = lc.pendingSelectedKeyName
	setAtomicString(&lc.attemptSelectedKeyIDAtomic, lc.attemptSelectedKeyID)
	lc.attemptTTFTLogCount = CountCoreTTFTLogs(lc.attemptCtx)
	lc.chunkCount = 0
	lc.emptyStream = false
	lc.streamFinalizedWithoutFinalHook = false
	lc.silentEOFMultiTurn = false
	lc.silentEOFMultiTurnSnap = nil
	lc.attemptSawFinalPostHook = false
	lc.coreAttemptFailed = false
	lc.sawIntermediatePostHookErr = false
	lc.attemptSawPostHookChunk.Store(false)
	lc.prePIIObserved = false
	lc.prePIIAttemptSeq = 0
	lc.prePIISawNonFinalChunk = false
	lc.prePIIFinalSnap = nil
	lc.prePIIErrSnap = nil
	seq := lc.attemptSeq
	lc.mu.Unlock()
	return seq
}

// BeginRetry records Retry N >= 1 dispatch (SpanKindRetry at bifrost.go:7723),
// flushing Retry N-1 as intermediate before advancing attemptSeq and running
// cleanupMaps inside lc.mu (preserving lc.mu -> tracer.mu).
func (lc *Lifecycle) BeginRetry(ctx *schemas.BifrostContext, cleanupMaps func(traceID string)) uint64 {
	if lc == nil {
		return 0
	}
	lc.mu.Lock()
	prevAttemptSeq := lc.attemptSeq
	prevRoute := RetryRoute{
		Provider: lc.attemptProvider,
		Model:    lc.attemptModel,
		KeyName:  lc.attemptSelectedKeyName,
	}
	lc.pendingAttemptSeq = 0
	lc.pendingStreamErr = nil
	lc.pendingRespAttemptSeq = 0
	lc.pendingStreamResp = nil
	lc.pendingStreamRespErr = nil
	backstops := lc.snapshotBackstopsLocked()
	actx := ctx
	if actx == nil {
		actx = lc.attemptCtx
	}
	lc.mu.Unlock()

	for _, b := range backstops {
		if b.OnFlushPendingAsIntermediate != nil {
			b.OnFlushPendingAsIntermediate(actx, prevAttemptSeq, true, prevRoute)
		}
	}

	lc.latestCaptured.Store(nil)
	lc.attemptTier.Store(nil)
	lc.EndDeferredStream(false)

	lc.mu.Lock()
	lc.attemptSeq++
	seq := lc.attemptSeq
	lc.attemptSeqAtomic.Store(seq)
	lc.attemptSpanStarted = true
	lc.attemptSelectedKeyID = lc.pendingSelectedKeyID
	lc.attemptSelectedKeyName = lc.pendingSelectedKeyName
	setAtomicString(&lc.attemptSelectedKeyIDAtomic, lc.attemptSelectedKeyID)
	lc.attemptTTFTLogCount = CountCoreTTFTLogs(lc.attemptCtx)
	delTraceID := lc.deferredTraceID
	if delTraceID == "" && actx != nil {
		delTraceID, _ = actx.Value(schemas.BifrostContextKeyTraceID).(string)
	}
	lc.chunkCount = 0
	lc.emptyStream = false
	lc.streamFinalizedWithoutFinalHook = false
	lc.silentEOFMultiTurn = false
	lc.silentEOFMultiTurnSnap = nil
	lc.attemptSawFinalPostHook = false
	lc.coreAttemptFailed = false
	lc.sawIntermediatePostHookErr = false
	lc.attemptSawPostHookChunk.Store(false)
	lc.sawInjectedInAttempt.Store(false)
	lc.prePIIObserved = false
	lc.prePIIAttemptSeq = 0
	lc.prePIISawNonFinalChunk = false
	lc.prePIIFinalSnap = nil
	lc.prePIIErrSnap = nil
	lc.deferredTraceID = ""
	lc.activeStreamTraceID = ""
	if cleanupMaps != nil && delTraceID != "" {
		cleanupMaps(delTraceID)
	}
	lc.mu.Unlock()
	return seq
}

// StoreDeferredSpanLocked verifies the attempt is still active in-worker and
// registers deferred/active stream state while holding lc.mu (preserving lc.mu -> t.mu).
func (lc *Lifecycle) StoreDeferredSpanLocked(attemptSeq uint64, traceID string, captureFn func(string), onInsert func(ctx *schemas.BifrostContext, reqType schemas.RequestType)) bool {
	if lc == nil {
		return false
	}
	lc.mu.Lock()
	defer lc.mu.Unlock()
	if !lc.inWorker || attemptSeq != lc.attemptSeq || lc.settled.Load() || lc.forced.Load() || lc.cleanupsRan {
		return false
	}
	lc.deferredTraceID = traceID
	lc.activeStreamTraceID = traceID
	lc.activeStreamCaptureFn = captureFn
	if onInsert != nil {
		onInsert(lc.attemptCtx, lc.requestType)
	}
	return true
}

// ClearDeferredSpanState runs Step 2 of ClearDeferredSpan under lc.mu, invoking
// onFirstClear inside lc.mu (preserving lc.mu -> t.mu) when inserting into
// clearedInAttempt.
func (lc *Lifecycle) ClearDeferredSpanState(attemptSeq uint64, fromDeferred, sawDeferredSpanErr, deferredErrSyntheticUnfinished bool, onFirstClear func()) {
	if lc == nil {
		return
	}
	lc.mu.Lock()
	defer lc.mu.Unlock()
	if !lc.inWorker || attemptSeq != lc.attemptSeq {
		return
	}
	if fromDeferred {
		if lc.canRecordClearedInAttemptLocked() && onFirstClear != nil {
			onFirstClear()
		}
		return
	}
	if lc.isCoreFailureOnSecondClearLocked(sawDeferredSpanErr, deferredErrSyntheticUnfinished) {
		lc.coreAttemptFailed = true
	} else {
		lc.emptyStream = true
	}
}

func (lc *Lifecycle) canRecordClearedInAttemptLocked() bool {
	return !lc.settled.Load() && !lc.forced.Load() && !lc.cleanupsRan
}

func (lc *Lifecycle) isCoreFailureOnSecondClearLocked(sawDeferredSpanErr, deferredErrSyntheticUnfinished bool) bool {
	if lc.attemptCtx != nil && CountCoreTTFTLogs(lc.attemptCtx) > lc.attemptTTFTLogCount {
		return true
	}
	if lc.pendingStreamErr != nil || lc.pendingStreamResp != nil {
		return true
	}
	if lc.attemptSawFinalPostHook || lc.attemptSawPostHookChunk.Load() {
		return true
	}
	return sawDeferredSpanErr && !deferredErrSyntheticUnfinished
}

// ClearActiveStreamAndCheckSilentEOF clears activeStreamTraceID if it matches
// traceID and returns whether silent Turn-2 EOF billing capture is needed plus
// the snapshotted inWorker state and route.
func (lc *Lifecycle) ClearActiveStreamAndCheckSilentEOF(traceID string, attemptSeq uint64, wasInjected bool) (needCapture, inWorker bool, route RetryRoute) {
	if lc == nil {
		return false, false, RetryRoute{}
	}
	lc.mu.Lock()
	defer lc.mu.Unlock()
	if lc.activeStreamTraceID == traceID {
		lc.activeStreamTraceID = ""
	}
	needCapture = wasInjected &&
		attemptSeq == lc.attemptSeq &&
		!lc.attemptSawFinalPostHook &&
		!lc.settled.Load() &&
		!lc.coreAttemptFailed &&
		lc.pendingStreamErr == nil &&
		lc.pendingStreamResp == nil
	inWorker = lc.inWorker
	route = RetryRoute{
		Provider: lc.attemptProvider,
		Model:    lc.attemptModel,
		KeyName:  lc.attemptSelectedKeyName,
	}
	return needCapture, inWorker, route
}

// RecordSilentEOFInWorker hands off a silent multi-turn EOF snapshot to
// LeaveWorker if still in-worker; returns true if handed off, false if the
// caller must settle immediately (LeaveWorker already ran).
func (lc *Lifecycle) RecordSilentEOFInWorker(attemptSeq uint64, snap AccountingSnapshot) bool {
	if lc == nil {
		return false
	}
	lc.mu.Lock()
	defer lc.mu.Unlock()
	if lc.inWorker && attemptSeq == lc.attemptSeq && !lc.attemptSawFinalPostHook && !lc.settled.Load() {
		cp := snap
		lc.silentEOFMultiTurn = true
		lc.silentEOFMultiTurnSnap = &cp
		return true
	}
	return false
}

// MarkSilentEOFSettling marks silentEOFMultiTurn sticky for the active attempt
// before post-worker ClearDeferredSpan settles directly.
func (lc *Lifecycle) MarkSilentEOFSettling(attemptSeq uint64) {
	if lc == nil {
		return
	}
	lc.mu.Lock()
	if attemptSeq == lc.attemptSeq {
		lc.silentEOFMultiTurn = true
	}
	lc.mu.Unlock()
}

// EndAttemptSpan records Core's SpanKindLLMCall/SpanKindRetry EndSpan signals
// (bifrost.go:7912, 7914).
func (lc *Lifecycle) EndAttemptSpan(attemptSeq uint64, isStream bool, status schemas.SpanStatus, msg string) {
	if lc == nil {
		return
	}
	lc.mu.Lock()
	defer lc.mu.Unlock()
	if attemptSeq != lc.attemptSeq {
		return
	}
	if status == schemas.SpanStatusError && msg == "request failed" {
		lc.coreAttemptFailed = true
		return
	}
	if status == schemas.SpanStatusOk && lc.inWorker && isStream &&
		!lc.attemptSawPostHookChunk.Load() &&
		!lc.attemptSawFinalPostHook &&
		lc.pendingStreamResp == nil &&
		lc.pendingStreamErr == nil {
		lc.emptyStream = true
	}
}

// LeaveWorker handles Core's "miscellaneous" worker exit transition at
// bifrost.go:8923 (error) and 8955 (success / empty stream / live handoff).
func (lc *Lifecycle) LeaveWorker(ctx *schemas.BifrostContext, cleanupMaps func(traceID string, liveHandoff bool)) {
	if lc == nil {
		return
	}

	lc.mu.Lock()
	if !lc.inWorker {
		lc.mu.Unlock()
		return
	}
	// Release worker tracking strictly AFTER lc.mu unlocks and AFTER any
	// OnStreamHandoff or RunTerminalBackstops triggered below.
	defer lc.EndInFlightWorker()

	lc.inWorker = false
	alreadyCleaned := lc.cleanupsRan || lc.settled.Load()
	isLiveStreamHandoff := lc.isStream.Load() &&
		lc.attemptSpanStarted &&
		!lc.coreAttemptFailed &&
		!lc.emptyStream &&
		!alreadyCleaned

	lc.cleanupWorkerMapsLocked(ctx, isLiveStreamHandoff, cleanupMaps)

	bctx := lc.attemptCtx
	if bctx == nil {
		bctx = ctx
	}
	seq := lc.attemptSeq

	if isLiveStreamHandoff {
		lc.finishLiveStreamHandoff(bctx, seq)
		return
	}
	lc.finishNonLiveWorkerExit(bctx, seq, alreadyCleaned)
}

func (lc *Lifecycle) cleanupWorkerMapsLocked(ctx *schemas.BifrostContext, liveHandoff bool, cleanupMaps func(string, bool)) {
	delTraceID := lc.deferredTraceID
	if delTraceID == "" && ctx != nil {
		delTraceID, _ = ctx.Value(schemas.BifrostContextKeyTraceID).(string)
	}
	lc.deferredTraceID = ""
	if !liveHandoff {
		lc.activeStreamTraceID = ""
	}
	if cleanupMaps != nil && delTraceID != "" {
		cleanupMaps(delTraceID, liveHandoff)
	}
}

// finishLiveStreamHandoff expects lc.mu held on entry and unlocks it before returning.
func (lc *Lifecycle) finishLiveStreamHandoff(bctx *schemas.BifrostContext, seq uint64) {
	lc.streamHandedOff.Store(true)
	termSnap, hasTerm := lc.takeLiveHandoffTerminalLocked()
	backstops := lc.snapshotBackstopsLocked()
	lc.mu.Unlock()

	for _, b := range backstops {
		if b.OnStreamHandoff != nil {
			b.OnStreamHandoff(bctx)
		}
	}
	if hasTerm {
		RunTerminalBackstops(bctx, seq, termSnap)
	}
}

func (lc *Lifecycle) takeLiveHandoffTerminalLocked() (AccountingSnapshot, bool) {
	switch {
	case lc.silentEOFMultiTurn && lc.silentEOFMultiTurnSnap != nil:
		snap := *lc.silentEOFMultiTurnSnap
		lc.silentEOFMultiTurnSnap = nil
		return snap, true
	case lc.pendingStreamResp != nil:
		snap := *lc.pendingStreamResp
		lc.pendingStreamResp = nil
		lc.pendingRespAttemptSeq = 0
		lc.pendingStreamRespErr = nil
		return snap, true
	case lc.pendingStreamErr != nil:
		snap := *lc.pendingStreamErr
		lc.pendingStreamErr = nil
		lc.pendingAttemptSeq = 0
		return snap, true
	case lc.sawIntermediatePostHookErr && lc.lastFallbackErr != nil:
		return *lc.lastFallbackErr, true
	case !lc.attemptSawFinalPostHook && lc.streamFinalizedWithoutFinalHook:
		return AccountingSnapshot{}, true
	default:
		return AccountingSnapshot{}, false
	}
}

// finishNonLiveWorkerExit expects lc.mu held on entry and unlocks it before returning.
func (lc *Lifecycle) finishNonLiveWorkerExit(bctx *schemas.BifrostContext, seq uint64, alreadyCleaned bool) {
	// If forced shutdown or earlier terminal settlement already ran cleanups,
	// skip pending/empty-stream fallback branches so EndRequests owns shutdown.
	if alreadyCleaned {
		lc.mu.Unlock()
		lc.EndDeferredStream(false)
		return
	}

	var termSnap AccountingSnapshot
	var settleNow bool
	switch {
	case lc.pendingStreamResp != nil:
		termSnap, settleNow = lc.resolveNonLivePendingRespLocked(bctx)
	case lc.pendingStreamErr != nil:
		termSnap, settleNow = lc.resolveNonLivePendingErrLocked(bctx)
	case lc.isNonLiveEmptyExitLocked():
		termSnap = lc.takeNonLiveEmptySnapLocked()
		settleNow = true
	}

	lc.mu.Unlock()
	lc.EndDeferredStream(false)
	if settleNow {
		RunTerminalBackstops(bctx, seq, termSnap)
	}
}

func (lc *Lifecycle) resolveNonLivePendingRespLocked(bctx *schemas.BifrostContext) (AccountingSnapshot, bool) {
	effErr, effFC := lc.nonLivePendingRespErrLocked(bctx)
	evalSnap := AccountingSnapshot{
		Err:             effErr,
		ErrCancelled:    Cancelled(effErr),
		ErrFailureClass: effFC,
	}
	if lc.shouldTryNextFallbackSnapLocked(bctx, evalSnap) {
		lc.lastFallbackErr = &evalSnap
		return AccountingSnapshot{}, false
	}
	termSnap := *lc.pendingStreamResp
	termSnap.Err = effErr
	termSnap.ErrCancelled = evalSnap.ErrCancelled
	termSnap.ErrFailureClass = evalSnap.ErrFailureClass
	lc.pendingStreamResp = nil
	lc.pendingRespAttemptSeq = 0
	lc.pendingStreamRespErr = nil
	return termSnap, true
}

func (lc *Lifecycle) nonLivePendingRespErrLocked(bctx *schemas.BifrostContext) (*schemas.BifrostError, schemas.FailureClass) {
	switch {
	case bctx != nil && CountCoreTTFTLogs(bctx) > lc.attemptTTFTLogCount:
		return NewFirstTokenTimeoutError(), schemas.FailureClassTimeout
	case lc.pendingStreamRespErr != nil:
		effErr := CloneAccountingError(lc.pendingStreamRespErr)
		return effErr, bifrost.ClassifyFailure(effErr)
	default:
		return genericFailedErr(bctx), schemas.FailureClassUnknown
	}
}

func (lc *Lifecycle) resolveNonLivePendingErrLocked(bctx *schemas.BifrostContext) (AccountingSnapshot, bool) {
	evalSnap := *lc.pendingStreamErr
	if bctx != nil && CountCoreTTFTLogs(bctx) > lc.attemptTTFTLogCount {
		ttftErr := NewFirstTokenTimeoutError()
		if lc.pendingStreamErr.Err != nil && lc.pendingStreamErr.Err.ExtraFields.BilledUsage != nil {
			ttftErr.ExtraFields.BilledUsage = CloneLLMUsage(lc.pendingStreamErr.Err.ExtraFields.BilledUsage)
		}
		evalSnap.Err = ttftErr
		evalSnap.ErrCancelled = false
		evalSnap.ErrFailureClass = schemas.FailureClassTimeout
	}
	if lc.shouldTryNextFallbackSnapLocked(bctx, evalSnap) {
		cp := evalSnap
		lc.pendingStreamErr = &cp
		lc.lastFallbackErr = &cp
		return AccountingSnapshot{}, false
	}
	lc.pendingStreamErr = nil
	lc.pendingAttemptSeq = 0
	return evalSnap, true
}

func (lc *Lifecycle) isNonLiveEmptyExitLocked() bool {
	return !lc.coreAttemptFailed &&
		!lc.attemptSawFinalPostHook &&
		(lc.emptyStream || lc.streamFinalizedWithoutFinalHook || lc.silentEOFMultiTurn)
}

func (lc *Lifecycle) takeNonLiveEmptySnapLocked() AccountingSnapshot {
	if lc.silentEOFMultiTurn && lc.silentEOFMultiTurnSnap != nil {
		snap := *lc.silentEOFMultiTurnSnap
		lc.silentEOFMultiTurnSnap = nil
		return snap
	}
	return AccountingSnapshot{}
}

// EnterFallbackSpan increments fallbackDepth and returns the attemptSeq at
// fallback entry.
func (lc *Lifecycle) EnterFallbackSpan() uint64 {
	if lc == nil {
		return 0
	}
	lc.fallbackDepth.Add(1)
	return lc.AttemptSeq()
}

// EndFallbackSpan decrements fallbackDepth and settles terminally iff the last
// fallback failed before BeginAttempt ever ran (e.g. skipped fallback).
func (lc *Lifecycle) EndFallbackSpan(fallbackIdx int, startAttemptSeq uint64, status schemas.SpanStatus) {
	if lc == nil {
		return
	}
	lc.fallbackDepth.Add(-1)
	if status != schemas.SpanStatusError || fallbackIdx < lc.TotalFallbacks() || lc.AttemptSeq() != startAttemptSeq {
		return
	}
	lc.mu.Lock()
	bctx := lc.attemptCtx
	seq := lc.attemptSeq
	termSnap := AccountingSnapshot{}
	switch {
	case lc.pendingStreamResp != nil:
		termSnap = *lc.pendingStreamResp
		if lc.lastFallbackErr != nil && lc.lastFallbackErr.Err != nil {
			termSnap.Err = CloneAccountingError(lc.lastFallbackErr.Err)
			termSnap.ErrCancelled = lc.lastFallbackErr.ErrCancelled
			termSnap.ErrFailureClass = lc.lastFallbackErr.ErrFailureClass
		} else if lc.pendingStreamRespErr != nil {
			termSnap.Err = CloneAccountingError(lc.pendingStreamRespErr)
			termSnap.ErrCancelled = Cancelled(termSnap.Err)
			termSnap.ErrFailureClass = bifrost.ClassifyFailure(termSnap.Err)
		}
		lc.pendingStreamResp = nil
		lc.pendingRespAttemptSeq = 0
		lc.pendingStreamRespErr = nil
	case lc.pendingStreamErr != nil:
		termSnap = *lc.pendingStreamErr
		lc.pendingStreamErr = nil
		lc.pendingAttemptSeq = 0
	}
	lc.mu.Unlock()
	RunTerminalBackstops(bctx, seq, termSnap)
}

// EndStreamPostHookSpan handles EndSpan on openStreamPostHook /
// FinalizeStreamingPostHookSpans for silent EOFs without a final chunk.
func (lc *Lifecycle) EndStreamPostHookSpan(attemptSeq uint64) {
	if lc == nil {
		return
	}
	lc.mu.Lock()
	if attemptSeq != lc.attemptSeq || lc.attemptSawFinalPostHook || lc.silentEOFMultiTurn {
		lc.mu.Unlock()
		return
	}
	lc.streamFinalizedWithoutFinalHook = true
	shouldSettle := !lc.inWorker && !lc.coreAttemptFailed &&
		lc.pendingStreamErr == nil && lc.pendingStreamResp == nil
	bctx := lc.attemptCtx
	lc.mu.Unlock()
	if shouldSettle {
		RunTerminalBackstops(bctx, attemptSeq, AccountingSnapshot{})
	}
}

// ResetForNextTurn prepares the lifecycle for an ordinary unary MCP agent
// continuation without clearing fallbackDepth, inWorker, or attemptSawFinalPostHook.
func (lc *Lifecycle) ResetForNextTurn() {
	if lc == nil {
		return
	}
	lc.latestCaptured.Store(nil)
	lc.attemptTier.Store(nil)
	lc.attemptProviderAtomic.Store(nil)
	lc.attemptSelectedKeyIDAtomic.Store(nil)
	lc.sawInjectedInAttempt.Store(false)
	lc.usesKeyScopedLookup.Store(false)
	lc.ResetWorkerTracking()

	lc.streamCommitted.Store(false)
	lc.streamHandedOff.Store(false)
	lc.settled.Store(false)
	lc.attemptSawPostHookChunk.Store(false)

	lc.mu.Lock()
	lc.cleanupsRan = false
	lc.emptyStream = false
	lc.streamFinalizedWithoutFinalHook = false
	lc.silentEOFMultiTurn = false
	lc.silentEOFMultiTurnSnap = nil
	lc.coreAttemptFailed = false
	lc.sawIntermediatePostHookErr = false
	lc.attemptSpanStarted = false
	lc.chunkCount = 0
	lc.pendingSelectedKeyID = ""
	lc.pendingSelectedKeyName = ""
	lc.attemptSelectedKeyID = ""
	lc.attemptSelectedKeyName = ""
	lc.deferredTraceID = ""
	lc.activeStreamTraceID = ""
	lc.pendingStreamErr = nil
	lc.pendingStreamResp = nil
	lc.pendingStreamRespErr = nil
	lc.pendingAttemptSeq = 0
	lc.pendingRespAttemptSeq = 0
	lc.lastFallbackErr = nil
	lc.prePIIObserved = false
	lc.prePIIAttemptSeq = 0
	lc.prePIISawNonFinalChunk = false
	lc.prePIIFinalSnap = nil
	lc.prePIIErrSnap = nil
	lc.mu.Unlock()
}

// ShouldDeferStreamStartupError is a pure read-only predicate reporting whether
// a billed non-Bifrost streaming startup error should be held pending Core's
// retry decision.
func ShouldDeferStreamStartupError(ctx *schemas.BifrostContext, committed bool, err *schemas.BifrostError) bool {
	if ctx == nil || err == nil || committed {
		return false
	}
	if !bifrost.IsStreamRequestType(err.ExtraFields.RequestType) ||
		err.ExtraFields.BilledUsage == nil ||
		err.IsBifrostError ||
		Cancelled(err) ||
		ctx.Err() != nil ||
		websearchctx.Executed(ctx) {
		return false
	}
	if executed, _ := ctx.Value(schemas.BifrostContextKeyInjectedToolsExecuted).(bool); executed {
		return false
	}
	lc := LifecycleFromContext(ctx)
	if lc == nil {
		return false
	}
	lc.mu.Lock()
	defer lc.mu.Unlock()
	return lc.inWorker && !lc.streamHandedOff.Load()
}

// ShouldDeferStreamStartupSuccess is a pure read-only predicate reporting
// whether a TTFT-armed 1-chunk final stream response should be held pending
// abort.Disarm() and worker handoff.
func ShouldDeferStreamStartupSuccess(ctx *schemas.BifrostContext, resp *schemas.BifrostResponse, err *schemas.BifrostError) bool {
	if ctx == nil || resp == nil || err != nil {
		return false
	}
	if !bifrost.IsFinalChunk(ctx) || ctx.Value(schemas.BifrostContextKeyStreamAttemptAbort) == nil {
		return false
	}
	lc := LifecycleFromContext(ctx)
	if lc == nil {
		return false
	}
	lc.mu.Lock()
	defer lc.mu.Unlock()
	return lc.inWorker && !lc.streamHandedOff.Load()
}

func (lc *Lifecycle) shouldDeferStartupErrorLocked(ctx *schemas.BifrostContext, snap AccountingSnapshot) bool {
	if !lc.inWorker || lc.streamHandedOff.Load() || lc.streamCommitted.Load() {
		return false
	}
	if ctx == nil || snap.Err == nil || !snap.HasBilledUsage() || snap.Err.IsBifrostError ||
		snap.ErrCancelled || Cancelled(snap.Err) || ctx.Err() != nil || websearchctx.Executed(ctx) {
		return false
	}
	if !bifrost.IsStreamRequestType(snap.Err.ExtraFields.RequestType) {
		return false
	}
	if executed, _ := ctx.Value(schemas.BifrostContextKeyInjectedToolsExecuted).(bool); executed {
		return false
	}
	return true
}

func (lc *Lifecycle) shouldDeferStartupSuccessLocked(ctx *schemas.BifrostContext, resp *schemas.BifrostResponse, err *schemas.BifrostError) bool {
	if !lc.inWorker || lc.streamHandedOff.Load() {
		return false
	}
	return ctx != nil && resp != nil && err == nil && bifrost.IsFinalChunk(ctx) &&
		ctx.Value(schemas.BifrostContextKeyStreamAttemptAbort) != nil
}

func (lc *Lifecycle) shouldTryNextFallbackSnapLocked(ctx *schemas.BifrostContext, snap AccountingSnapshot) bool {
	return lc.fallbacks.ContinueSnap(ctx, lc.streamCommitted.Load(), snap)
}

// ObservePrePII idempotently captures pre-PII accounting snapshots and chunk
// state before plugins/pii can redact, drop, or replace a response or error.
// Completely panic-safe so it never alters PII enforcement or escapes a hook.
func ObservePrePII(ctx *schemas.BifrostContext, resp *schemas.BifrostResponse, bifrostErr *schemas.BifrostError) {
	defer func() {
		if r := recover(); r != nil {
			recordAccountingPanic("ObservePrePII", r)
		}
	}()
	lc := LifecycleFromContext(ctx)
	if lc == nil || !lc.EnteredWorker() {
		return
	}
	already, attemptSeq := lc.checkPrePIIObserved()
	if already {
		return
	}
	switch {
	case lc.isStream.Load() && resp != nil && bifrostErr == nil && !bifrost.IsFinalChunk(ctx):
		lc.observePrePIINonFinalChunk(ctx, attemptSeq, resp)
	case resp != nil && bifrostErr == nil && (!lc.isStream.Load() || bifrost.IsFinalChunk(ctx)):
		lc.observePrePIIFinalResp(ctx, attemptSeq, resp)
	case resp == nil && bifrostErr != nil:
		lc.observePrePIIErr(ctx, bifrostErr)
	}
}

func (lc *Lifecycle) observePrePIINonFinalChunk(ctx *schemas.BifrostContext, attemptSeq uint64, resp *schemas.BifrostResponse) {
	tier, speed, geo := ExtractPricingTier(resp)
	lc.ObservePricingTier(attemptSeq, tier, speed, geo)

	seq, chunkSeq, flushSeq, backstops, recorded := lc.recordPrePIINonFinalChunk(ctx, resp)
	if !recorded {
		return
	}
	dispatchStreamChunkBackstops(ctx, seq, chunkSeq, flushSeq, resp, backstops)
}

func (lc *Lifecycle) observePrePIIFinalResp(ctx *schemas.BifrostContext, attemptSeq uint64, resp *schemas.BifrostResponse) {
	tier, speed, geo := ExtractPricingTier(resp)
	lc.ObservePricingTier(attemptSeq, tier, speed, geo)

	done := lc.BeginAccountingPublish()
	defer done()
	snap := CaptureAccounting(ctx, resp, nil)
	lc.storePrePIIFinal(snap)
}

func (lc *Lifecycle) observePrePIIErr(ctx *schemas.BifrostContext, bifrostErr *schemas.BifrostError) {
	done := lc.BeginAccountingPublish()
	defer done()
	snap := CaptureAccounting(ctx, nil, bifrostErr)
	lc.storePrePIIErr(snap)
}

func dispatchStreamChunkBackstops(ctx *schemas.BifrostContext, seq, chunkSeq, flushSeq uint64, resp *schemas.BifrostResponse, backstops []Backstop) {
	if flushSeq != 0 {
		for _, b := range backstops {
			if b.OnFlushPendingAsIntermediate != nil {
				b.OnFlushPendingAsIntermediate(ctx, flushSeq, false, RetryRoute{})
			}
		}
	}
	if resp == nil {
		return
	}
	for _, b := range backstops {
		if b.OnStreamChunk != nil {
			b.OnStreamChunk(ctx, seq, chunkSeq, resp)
		}
	}
}

func (lc *Lifecycle) checkPrePIIObserved() (bool, uint64) {
	lc.mu.Lock()
	defer lc.mu.Unlock()
	return lc.prePIIObserved && lc.prePIIAttemptSeq == lc.attemptSeq, lc.attemptSeq
}

func (lc *Lifecycle) recordPrePIINonFinalChunk(ctx *schemas.BifrostContext, resp *schemas.BifrostResponse) (seq, chunkSeq, flushSeq uint64, backstops []Backstop, recorded bool) {
	lc.mu.Lock()
	defer lc.mu.Unlock()
	if lc.prePIIObserved && lc.prePIIAttemptSeq == lc.attemptSeq {
		return 0, 0, 0, nil, false
	}
	lc.prePIIObserved = true
	lc.prePIIAttemptSeq = lc.attemptSeq
	lc.prePIISawNonFinalChunk = true
	lc.attemptSawPostHookChunk.Store(true)
	lc.chunkCount++
	seq = lc.attemptSeq
	chunkSeq = lc.chunkCount
	if HasOutput(resp) && !lc.streamFirstTokenPendingLocked(ctx) {
		lc.streamCommitted.Store(true)
	}
	if lc.pendingStreamErr != nil {
		flushSeq = lc.pendingAttemptSeq
		lc.pendingAttemptSeq = 0
		lc.pendingStreamErr = nil
	}
	backstops = lc.snapshotBackstopsLocked()
	return seq, chunkSeq, flushSeq, backstops, true
}

func (lc *Lifecycle) storePrePIIFinal(snap AccountingSnapshot) {
	lc.mu.Lock()
	defer lc.mu.Unlock()
	if lc.prePIIObserved && lc.prePIIAttemptSeq == lc.attemptSeq {
		return
	}
	lc.prePIIObserved = true
	lc.prePIIAttemptSeq = lc.attemptSeq
	lc.prePIISawNonFinalChunk = false
	cp := snap
	lc.prePIIFinalSnap = &cp
	lc.latestCaptured.Store(&CapturedAccounting{AttemptSeq: lc.attemptSeq, Snap: snap})
}

func (lc *Lifecycle) storePrePIIErr(snap AccountingSnapshot) {
	lc.mu.Lock()
	defer lc.mu.Unlock()
	if lc.prePIIObserved && lc.prePIIAttemptSeq == lc.attemptSeq {
		return
	}
	lc.prePIIObserved = true
	lc.prePIIAttemptSeq = lc.attemptSeq
	lc.prePIISawNonFinalChunk = false
	cp := snap
	lc.prePIIErrSnap = &cp
	if snap.HasBilledUsage() {
		lc.latestCaptured.Store(&CapturedAccounting{AttemptSeq: lc.attemptSeq, Snap: snap})
	}
}

func (lc *Lifecycle) takePrePIIState() (enteredAsNonFinal bool, finalSnap, errSnap *AccountingSnapshot, attemptSeq uint64) {
	lc.mu.Lock()
	defer lc.mu.Unlock()
	attemptSeq = lc.attemptSeq
	if lc.prePIIObserved && lc.prePIIAttemptSeq == lc.attemptSeq {
		enteredAsNonFinal = lc.prePIISawNonFinalChunk
		finalSnap = lc.prePIIFinalSnap
		errSnap = lc.prePIIErrSnap
	}
	lc.prePIIObserved = false
	lc.prePIIAttemptSeq = 0
	lc.prePIISawNonFinalChunk = false
	lc.prePIIFinalSnap = nil
	lc.prePIIErrSnap = nil
	return enteredAsNonFinal, finalSnap, errSnap, attemptSeq
}

func (lc *Lifecycle) noteStreamChunk(ctx *schemas.BifrostContext, resp *schemas.BifrostResponse) (attemptSeq, chunkSeq, flushSeq uint64, backstops []Backstop) {
	lc.mu.Lock()
	defer lc.mu.Unlock()
	lc.attemptSawPostHookChunk.Store(true)
	lc.chunkCount++
	attemptSeq = lc.attemptSeq
	chunkSeq = lc.chunkCount
	if resp != nil && HasOutput(resp) && !lc.streamFirstTokenPendingLocked(ctx) {
		lc.streamCommitted.Store(true)
	}
	if lc.pendingStreamErr != nil {
		flushSeq = lc.pendingAttemptSeq
		lc.pendingAttemptSeq = 0
		lc.pendingStreamErr = nil
	}
	backstops = lc.snapshotBackstopsLocked()
	return attemptSeq, chunkSeq, flushSeq, backstops
}

// ResolvePostHookTerminal executes the outermost o2router.websearch_settle_guard
// PostLLMHook settlement logic (Step 2 of §5.7), coordinating pre-PII snapshots,
// Step A skipped-plugin deferral publication, Step B single-lock serialization
// against LeaveWorker, terminal cancellation fallback veto, and clean unary
// turn resets.
func ResolvePostHookTerminal(ctx *schemas.BifrostContext, resp *schemas.BifrostResponse, bifrostErr *schemas.BifrostError) (*schemas.BifrostResponse, *schemas.BifrostError) {
	lc := LifecycleFromContext(ctx)
	if lc == nil {
		return resp, bifrostErr
	}

	enteredAsNonFinal, prePIIFinalSnap, prePIIErrSnap, attemptSeq := lc.takePrePIIState()
	if enteredAsNonFinal {
		return resp, bifrostErr
	}
	if lc.isUnobservedNonFinalStreamChunk(ctx, prePIIErrSnap, bifrostErr) {
		seq, chunkSeq, flushSeq, backstops := lc.noteStreamChunk(ctx, resp)
		dispatchStreamChunkBackstops(ctx, seq, chunkSeq, flushSeq, resp, backstops)
		return resp, bifrostErr
	}

	effSnap, postPIIErr := lc.resolveEffectivePostHookSnap(ctx, attemptSeq, resp, bifrostErr, prePIIFinalSnap, prePIIErrSnap)
	deferErrCandidate := lc.isDeferErrCandidate(ctx, effSnap, prePIIFinalSnap)
	deferRespCandidate := lc.isDeferRespCandidate(ctx, effSnap)
	lc.publishSkippedDeferralStepA(ctx, attemptSeq, effSnap, deferErrCandidate, deferRespCandidate)

	return lc.resolvePostHookStepB(ctx, attemptSeq, resp, bifrostErr, effSnap, postPIIErr, prePIIFinalSnap, deferErrCandidate, deferRespCandidate)
}

func (lc *Lifecycle) isUnobservedNonFinalStreamChunk(ctx *schemas.BifrostContext, prePIIErrSnap *AccountingSnapshot, bifrostErr *schemas.BifrostError) bool {
	if !lc.isStream.Load() || !lc.EnteredWorker() || bifrost.IsFinalChunk(ctx) || prePIIErrSnap != nil {
		return false
	}
	return bifrostErr == nil || (ctx.Err() == nil && isPIIOutputNonFinalChunk(bifrostErr))
}

func (lc *Lifecycle) resolveEffectivePostHookSnap(
	ctx *schemas.BifrostContext,
	attemptSeq uint64,
	resp *schemas.BifrostResponse,
	bifrostErr *schemas.BifrostError,
	prePIIFinalSnap, prePIIErrSnap *AccountingSnapshot,
) (AccountingSnapshot, *schemas.BifrostError) {
	switch {
	case prePIIFinalSnap != nil:
		var postPIIErr *schemas.BifrostError
		if bifrostErr != nil && !isDroppedChunk(bifrostErr) {
			postPIIErr = CloneAccountingError(bifrostErr)
		}
		return *prePIIFinalSnap, postPIIErr
	case prePIIErrSnap != nil && isDroppedChunk(bifrostErr):
		return *prePIIErrSnap, nil
	default:
		done := lc.BeginAccountingPublish()
		effSnap := CaptureAccounting(ctx, resp, bifrostErr)
		if attemptSeq != 0 && (effSnap.Resp != nil || effSnap.HasBilledUsage()) {
			lc.latestCaptured.Store(&CapturedAccounting{AttemptSeq: attemptSeq, Snap: effSnap})
		}
		done()
		return effSnap, nil
	}
}

func (lc *Lifecycle) isDeferErrCandidate(ctx *schemas.BifrostContext, effSnap AccountingSnapshot, prePIIFinalSnap *AccountingSnapshot) bool {
	if effSnap.Err == nil || prePIIFinalSnap != nil || !lc.isStream.Load() {
		return false
	}
	if !bifrost.IsStreamRequestType(effSnap.Err.ExtraFields.RequestType) || !effSnap.HasBilledUsage() {
		return false
	}
	if effSnap.Err.IsBifrostError || effSnap.ErrCancelled || Cancelled(effSnap.Err) || ctx.Err() != nil {
		return false
	}
	executed, _ := ctx.Value(schemas.BifrostContextKeyInjectedToolsExecuted).(bool)
	return !executed && !websearchctx.Executed(ctx)
}

func (lc *Lifecycle) isDeferRespCandidate(ctx *schemas.BifrostContext, effSnap AccountingSnapshot) bool {
	return effSnap.Resp != nil &&
		lc.isStream.Load() &&
		bifrost.IsFinalChunk(ctx) &&
		ctx.Value(schemas.BifrostContextKeyStreamAttemptAbort) != nil
}

func (lc *Lifecycle) publishSkippedDeferralStepA(ctx *schemas.BifrostContext, attemptSeq uint64, effSnap AccountingSnapshot, deferErr, deferResp bool) {
	if !deferErr && !deferResp {
		return
	}
	backstops := lc.snapshotBackstops()
	for _, b := range backstops {
		if deferErr && b.OnDeferStreamStartupError != nil {
			b.OnDeferStreamStartupError(ctx, attemptSeq, effSnap)
		} else if deferResp && b.OnDeferStreamStartupSuccess != nil {
			b.OnDeferStreamStartupSuccess(ctx, attemptSeq, effSnap)
		}
	}
}

func (lc *Lifecycle) resolvePostHookStepB(
	ctx *schemas.BifrostContext,
	attemptSeq uint64,
	resp *schemas.BifrostResponse,
	bifrostErr *schemas.BifrostError,
	effSnap AccountingSnapshot,
	postPIIErr *schemas.BifrostError,
	prePIIFinalSnap *AccountingSnapshot,
	deferErrCandidate, deferRespCandidate bool,
) (*schemas.BifrostResponse, *schemas.BifrostError) {
	lc.mu.Lock()
	if lc.deferPostHookLocked(ctx, attemptSeq, effSnap, postPIIErr, deferErrCandidate, deferRespCandidate) {
		lc.mu.Unlock()
		return resp, bifrostErr
	}

	lc.attemptSawFinalPostHook = true
	lc.carryForwardPendingBillingLocked(attemptSeq, &effSnap)
	lc.clearPendingForAttemptLocked(attemptSeq)

	preLLMCallExit := !lc.attemptSpanStarted
	if effSnap.Err != nil && prePIIFinalSnap == nil && lc.shouldTryNextFallbackSnapLocked(ctx, effSnap) {
		cp := effSnap
		lc.lastFallbackErr = &cp
		lc.sawIntermediatePostHookErr = true
		backstops := lc.snapshotBackstopsLocked()
		lc.mu.Unlock()
		if preLLMCallExit {
			lc.EndInFlightWorker()
		}
		for _, b := range backstops {
			if b.OnIntermediateFailure != nil {
				b.OnIntermediateFailure(ctx, attemptSeq, effSnap)
			}
		}
		return resp, bifrostErr
	}

	isStream := lc.isStream.Load()
	lc.mu.Unlock()

	RunTerminalBackstops(ctx, attemptSeq, effSnap)
	outErr := vetoCancelledFallback(ctx, bifrostErr)
	if outErr == nil && !isStream {
		websearchctx.ResetTracker(ctx)
		lc.ResetForNextTurn()
	}
	return resp, outErr
}

func (lc *Lifecycle) deferPostHookLocked(
	ctx *schemas.BifrostContext,
	attemptSeq uint64,
	effSnap AccountingSnapshot,
	postPIIErr *schemas.BifrostError,
	deferErr, deferResp bool,
) bool {
	if deferErr && lc.shouldDeferStartupErrorLocked(ctx, effSnap) {
		if lc.pendingAttemptSeq != attemptSeq {
			cp := effSnap
			lc.pendingAttemptSeq = attemptSeq
			lc.pendingStreamErr = &cp
		}
		return true
	}
	if deferResp && lc.shouldDeferStartupSuccessLocked(ctx, effSnap.Resp, nil) {
		lc.attemptSawFinalPostHook = true
		if lc.pendingRespAttemptSeq != attemptSeq {
			cp := effSnap
			lc.pendingRespAttemptSeq = attemptSeq
			lc.pendingStreamResp = &cp
			lc.pendingStreamRespErr = postPIIErr
		}
		return true
	}
	return false
}

func (lc *Lifecycle) carryForwardPendingBillingLocked(attemptSeq uint64, effSnap *AccountingSnapshot) {
	if effSnap.Resp != nil || effSnap.Err == nil || effSnap.HasBilledUsage() {
		return
	}
	switch {
	case lc.pendingAttemptSeq == attemptSeq && lc.pendingStreamErr != nil:
		copyBilledFields(effSnap, lc.pendingStreamErr)
	case lc.pendingRespAttemptSeq == attemptSeq && lc.pendingStreamResp != nil:
		effSnap.Resp = lc.pendingStreamResp.Resp
		effSnap.CostMicroUSD = lc.pendingStreamResp.CostMicroUSD
		effSnap.CostComputed = lc.pendingStreamResp.CostComputed
		effSnap.TotalTokens = lc.pendingStreamResp.TotalTokens
	case lc.silentEOFMultiTurn && lc.silentEOFMultiTurnSnap != nil && lc.silentEOFMultiTurnSnap.HasBilledUsage():
		copyBilledFields(effSnap, lc.silentEOFMultiTurnSnap)
		lc.silentEOFMultiTurnSnap = nil
	}
}

func copyBilledFields(dst, src *AccountingSnapshot) {
	dst.CostMicroUSD = src.CostMicroUSD
	dst.CostComputed = src.CostComputed
	dst.TotalTokens = src.TotalTokens
	dst.HadBilledUsage = src.HadBilledUsage
	if src.Err != nil && src.Err.ExtraFields.BilledUsage != nil {
		dst.Err.ExtraFields.BilledUsage = CloneLLMUsage(src.Err.ExtraFields.BilledUsage)
	}
}

func (lc *Lifecycle) clearPendingForAttemptLocked(attemptSeq uint64) {
	if lc.pendingAttemptSeq == attemptSeq {
		lc.pendingAttemptSeq = 0
		lc.pendingStreamErr = nil
	}
	if lc.pendingRespAttemptSeq == attemptSeq {
		lc.pendingRespAttemptSeq = 0
		lc.pendingStreamResp = nil
		lc.pendingStreamRespErr = nil
	}
}

func vetoCancelledFallback(ctx *schemas.BifrostContext, bifrostErr *schemas.BifrostError) *schemas.BifrostError {
	if bifrostErr == nil || ctx.Err() == nil {
		return bifrostErr
	}
	if bifrostErr.AllowFallbacks != nil && !*bifrostErr.AllowFallbacks {
		return bifrostErr
	}
	cp := *bifrostErr
	cp.AllowFallbacks = new(false)
	return &cp
}

// RunTerminalBackstops marks the lifecycle settled, invokes every registered
// OnTerminal backstop, releases worker tracking, and executes registered
// cleanups in LIFO order outside lc.mu.
func RunTerminalBackstops(ctx *schemas.BifrostContext, attemptSeq uint64, snap AccountingSnapshot) {
	lc := LifecycleFromContext(ctx)
	if lc == nil {
		return
	}
	lc.settled.Store(true)
	for _, b := range lc.snapshotBackstops() {
		if b.OnTerminal != nil {
			b.OnTerminal(ctx, attemptSeq, snap)
		}
	}
	lc.EndInFlightWorker()
	lc.RunCleanups()
}

func isDroppedChunk(e *schemas.BifrostError) bool {
	return e != nil && e.StreamControl != nil && e.StreamControl.SkipStream != nil && *e.StreamControl.SkipStream
}

func isPIIOutputNonFinalChunk(e *schemas.BifrostError) bool {
	return e != nil && e.IsBifrostError && (isDroppedChunk(e) || (e.Type != nil && strings.HasPrefix(*e.Type, "pii_")))
}

func genericFailedErr(ctx *schemas.BifrostContext) *schemas.BifrostError {
	err := &schemas.BifrostError{
		IsBifrostError: true,
		AllowFallbacks: new(false),
		Error:          &schemas.ErrorField{Message: "stream failed before handoff"},
	}
	if ctx != nil && ctx.Err() != nil {
		err.Type = new(schemas.RequestCancelled)
		err.Error.Type = new(schemas.RequestCancelled)
	}
	return err
}

func setAtomicString(dst *atomic.Pointer[string], s string) {
	if s == "" {
		dst.Store(nil)
		return
	}
	cp := s
	dst.Store(&cp)
}

// requestUsesKeyScopedLookup mirrors core/bifrost.go:8538-8545 and
// core/utils.go:670-690 verbatim.
func requestUsesKeyScopedLookup(req *schemas.BifrostRequest) bool {
	if req == nil {
		return false
	}
	rt := req.RequestType
	if rt == schemas.VideoListRequest {
		return true
	}
	if passesKeyListToProvider(rt) {
		return true
	}
	switch rt {
	case schemas.ContainerFileCreateRequest,
		schemas.VideoRetrieveRequest,
		schemas.VideoDownloadRequest,
		schemas.VideoDeleteRequest,
		schemas.VideoRemixRequest:
		return true
	case schemas.VideoEditRequest:
		return req.VideoEditRequest != nil &&
			req.VideoEditRequest.Input != nil &&
			req.VideoEditRequest.Input.Video.ID != ""
	case schemas.ResponsesRetrieveRequest,
		schemas.ResponsesRetrieveStreamRequest,
		schemas.ResponsesDeleteRequest,
		schemas.ResponsesCancelRequest,
		schemas.ResponsesInputItemsRequest:
		return true
	default:
		return false
	}
}

func passesKeyListToProvider(rt schemas.RequestType) bool {
	switch rt {
	case schemas.BatchCreateRequest,
		schemas.FileUploadRequest,
		schemas.ContainerCreateRequest,
		schemas.ContainerFileCreateRequest,
		schemas.CachedContentCreateRequest:
		return false
	case schemas.BatchListRequest,
		schemas.BatchRetrieveRequest,
		schemas.BatchCancelRequest,
		schemas.BatchDeleteRequest,
		schemas.BatchResultsRequest,
		schemas.FileListRequest,
		schemas.FileRetrieveRequest,
		schemas.FileDeleteRequest,
		schemas.FileContentRequest,
		schemas.ContainerListRequest,
		schemas.ContainerRetrieveRequest,
		schemas.ContainerDeleteRequest,
		schemas.ContainerFileListRequest,
		schemas.ContainerFileRetrieveRequest,
		schemas.ContainerFileContentRequest,
		schemas.ContainerFileDeleteRequest,
		schemas.CachedContentListRequest,
		schemas.CachedContentRetrieveRequest,
		schemas.CachedContentUpdateRequest,
		schemas.CachedContentDeleteRequest:
		return true
	default:
		return false
	}
}
