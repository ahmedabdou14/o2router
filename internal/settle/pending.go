package settle

import (
	"sync"
	"time"

	"github.com/maximhq/bifrost/core/schemas"
)

// Pending tracks deferred streaming startup-error and 1-chunk final-response
// payloads for one attempt. It holds no lock; callers must synchronize access
// with their own record mutex.
type Pending[T any] struct {
	respSeq uint64
	resp    T
	errSeq  uint64
	errVal  T
}

// Set stores val under the response or error slot for attemptSeq. A zero
// attemptSeq is ignored because startup deferral only occurs on lifecycle-
// tracked attempts (attemptSeq >= 1).
func (p *Pending[T]) Set(attemptSeq uint64, val T, isResp bool) {
	if attemptSeq == 0 {
		return
	}
	if isResp {
		p.respSeq = attemptSeq
		p.resp = val
		return
	}
	p.errSeq = attemptSeq
	p.errVal = val
}

// HasAny reports whether either the response or error slot is populated.
func (p *Pending[T]) HasAny() bool {
	return p.respSeq != 0 || p.errSeq != 0
}

// Clear resets both slots and releases any references stored in T.
func (p *Pending[T]) Clear() {
	var zero T
	p.respSeq = 0
	p.resp = zero
	p.errSeq = 0
	p.errVal = zero
}

// ClearErrIf clears the error slot when it matches attemptSeq.
func (p *Pending[T]) ClearErrIf(attemptSeq uint64) {
	if attemptSeq != 0 && p.errSeq == attemptSeq {
		var zero T
		p.errSeq = 0
		p.errVal = zero
	}
}

// MatchResp returns the pending response payload when it belongs to attemptSeq.
func (p *Pending[T]) MatchResp(attemptSeq uint64) (T, bool) {
	if attemptSeq != 0 && p.respSeq == attemptSeq {
		return p.resp, true
	}
	var zero T
	return zero, false
}

// MatchErr returns the pending error payload when it belongs to attemptSeq.
func (p *Pending[T]) MatchErr(attemptSeq uint64) (T, bool) {
	if attemptSeq != 0 && p.errSeq == attemptSeq {
		return p.errVal, true
	}
	var zero T
	return zero, false
}

// Match returns the pending payload for attemptSeq, preferring the response slot.
func (p *Pending[T]) Match(attemptSeq uint64) (val T, isResp, ok bool) {
	if attemptSeq == 0 {
		return val, false, false
	}
	if p.respSeq == attemptSeq {
		return p.resp, true, true
	}
	if p.errSeq == attemptSeq {
		return p.errVal, false, true
	}
	return val, false, false
}

// Peek returns any populated pending payload, preferring the response slot.
func (p *Pending[T]) Peek() (val T, seq uint64, isResp, ok bool) {
	if p.respSeq != 0 {
		return p.resp, p.respSeq, true, true
	}
	if p.errSeq != 0 {
		return p.errVal, p.errSeq, false, true
	}
	return val, 0, false, false
}

// HasOlder reports whether a pending slot belongs to an attempt other than attemptSeq.
func (p *Pending[T]) HasOlder(attemptSeq uint64) bool {
	return (p.respSeq != 0 && p.respSeq != attemptSeq) ||
		(p.errSeq != 0 && p.errSeq != attemptSeq)
}

// PeekOlder returns any pending payload belonging to an attempt other than
// attemptSeq, preferring the response slot.
func (p *Pending[T]) PeekOlder(attemptSeq uint64) (val T, olderSeq uint64, isResp, ok bool) {
	if p.respSeq != 0 && p.respSeq != attemptSeq {
		return p.resp, p.respSeq, true, true
	}
	if p.errSeq != 0 && p.errSeq != attemptSeq {
		return p.errVal, p.errSeq, false, true
	}
	return val, 0, false, false
}

// BeginPrePIIPublish marks an active accounting publisher on lc and runs
// ObservePrePII when lc has entered Core's worker. The returned release closure
// is idempotent.
func BeginPrePIIPublish(ctx *schemas.BifrostContext, lc *Lifecycle, resp *schemas.BifrostResponse, bifrostErr *schemas.BifrostError) func() {
	if lc == nil || !lc.EnteredWorker() {
		return func() {}
	}
	done := lc.BeginAccountingPublish()
	ObservePrePII(ctx, resp, bifrostErr)
	return sync.OnceFunc(done)
}

// WaitExternalClaim runs the external-backstop wait-and-claim loop shared by
// limits and usage: wait for worker exit/grace and active accounting publishers,
// invoke tryClaim, retry while busy, and run lifecycle cleanups once won.
func WaitExternalClaim(
	lc *Lifecycle,
	done <-chan struct{},
	workerGrace time.Duration,
	isOpen func() bool,
	tryClaim func(ignoreDeferred bool) (retry, won bool),
) bool {
	for {
		if !isOpen() {
			return false
		}
		ignoreDeferred := false
		if workerGrace > 0 {
			ignoreDeferred = lc.WaitWorkerExitAndGrace(done, workerGrace)
		}
		lc.WaitAccountingPublish()

		retry, won := tryClaim(ignoreDeferred)
		if retry {
			continue
		}
		if !won {
			return false
		}
		lc.RunCleanups()
		return true
	}
}
