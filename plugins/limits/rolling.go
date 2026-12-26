package limits

import "time"

const (
	defaultRollingSpan = 61 * time.Second
	defaultBurstSpan   = 11 * time.Second

	bucketFlat     = "flat"
	bucketReserved = "reserved"
	bucketShared   = "shared"
)

// callPriority is one request's tier. Protected calls may use the reserved floor.
// Other calls use only the shared remainder and shed above ShedAbove.
type callPriority struct {
	Tier         string
	Protected    bool
	FloorPercent int
	ShedAbove    float64
}

// rollSlot is one second of admitted usage.
type rollSlot struct {
	sec                            int64
	flatReq, flatTok               int64
	resReq, resTok, shrReq, shrTok int64
}

// rollUsage is a sum over a rolling window.
type rollUsage struct {
	flatReq, flatTok               int64
	resReq, resTok, shrReq, shrTok int64
	burstFlat, burstRes, burstShr  int64
}

// rollWindow is a ring of one-second buckets. span is the ring length in
// seconds, which is also how long a bucket stays visible.
type rollWindow struct {
	span  int64
	burst int64
	slots []rollSlot
}

func newRollWindow(span, burst int64) *rollWindow {
	if span < 2 {
		span = 2
	}
	return &rollWindow{span: span, burst: burst, slots: make([]rollSlot, span)}
}

func (w *rollWindow) slot(sec int64) *rollSlot {
	i := sec % w.span
	if i < 0 {
		i += w.span
	}
	sl := &w.slots[i]
	if sl.sec != sec {
		*sl = rollSlot{sec: sec}
	}
	return sl
}

func (w *rollWindow) add(sec int64, tier string, req, tok int64) {
	if w == nil || (req == 0 && tok == 0) {
		return
	}
	sl := w.slot(sec)
	switch tier {
	case bucketReserved:
		sl.resReq, sl.resTok = nonNeg(sl.resReq+req), nonNeg(sl.resTok+tok)
	case bucketShared:
		sl.shrReq, sl.shrTok = nonNeg(sl.shrReq+req), nonNeg(sl.shrTok+tok)
	default:
		sl.flatReq, sl.flatTok = nonNeg(sl.flatReq+req), nonNeg(sl.flatTok+tok)
	}
}

func nonNeg(n int64) int64 {
	if n < 0 {
		return 0
	}
	return n
}

func (sl rollSlot) idle() bool {
	return sl.flatReq|sl.resReq|sl.shrReq|sl.flatTok|sl.resTok|sl.shrTok == 0
}

func (w *rollWindow) usage(now int64) rollUsage {
	var u rollUsage
	if w == nil {
		return u
	}
	for i := range w.slots {
		sl := w.slots[i]
		age := now - sl.sec
		if sl.idle() || age < 0 || age >= w.span {
			continue
		}
		u.flatReq += sl.flatReq
		u.flatTok += sl.flatTok
		u.resReq += sl.resReq
		u.resTok += sl.resTok
		u.shrReq += sl.shrReq
		u.shrTok += sl.shrTok
		if w.burst > 0 && age < w.burst {
			u.burstFlat += sl.flatReq
			u.burstRes += sl.resReq
			u.burstShr += sl.shrReq
		}
	}
	return u
}

// retryAfter is how long until the oldest live bucket leaves the window.
func (w *rollWindow) retryAfter(now int64, burst bool) time.Duration {
	if w == nil {
		return time.Second
	}
	limit := w.span
	if burst {
		limit = w.burst
	}
	if limit <= 0 {
		return time.Second
	}
	oldest := w.oldestAge(now, limit)
	if oldest < 0 {
		return time.Second
	}
	return time.Duration(max(limit-oldest, 1)) * time.Second
}

func (w *rollWindow) oldestAge(now, limit int64) int64 {
	oldest := int64(-1)
	for i := range w.slots {
		sl := w.slots[i]
		age := now - sl.sec
		if sl.idle() || age < 0 || age >= limit || age <= oldest {
			continue
		}
		oldest = age
	}
	return oldest
}

// burstCeiling is the request cap inside the burst window, proportional to rpm.
func burstCeiling(rpm int, spanSec, burstSec int64) int64 {
	if rpm <= 0 || spanSec <= 0 || burstSec <= 0 || burstSec >= spanSec {
		return 0
	}
	v := int64(rpm) * burstSec / spanSec
	if v < 1 {
		return 1
	}
	return v
}

// splitCapacity reserves ceil(ceiling * percent / 100) and leaves the rest shared.
// A ceiling of 1 is entirely reserved.
func splitCapacity(ceiling int64, percent int) (reserved, shared int64) {
	if ceiling <= 0 {
		return 0, 0
	}
	if percent <= 0 {
		return 0, ceiling
	}
	if percent > 90 {
		percent = 90
	}
	reserved = max((ceiling*int64(percent)+99)/100, 1)
	if reserved >= ceiling {
		if ceiling == 1 {
			return 1, 0
		}
		reserved = ceiling - 1
	}
	return reserved, ceiling - reserved
}

type flightCounts struct {
	flat, reserved, shared int64
}

type admitAsk struct {
	scope      ScopeLimit
	estimate   int
	usage      rollUsage
	flight     flightCounts
	minuteWait time.Duration
	burstWait  time.Duration
	burstLimit int64
	spanSec    int64
	burstSec   int64
}

type admitPlan struct {
	refusal     *Refusal
	tier        string
	utilization float64
	addReq      int64
	addTok      int64
}

func planAdmit(a admitAsk) admitPlan {
	if a.scope.priority != nil {
		return planPriority(a)
	}
	return planFlat(a)
}

func planFlat(a admitAsk) admitPlan {
	s := a.scope
	u := a.usage
	util := flatUtilization(s, u, a.flight, a.burstLimit)
	wait := a.minuteWait
	if wait <= 0 {
		wait = time.Second
	}
	if s.RequestsPerMinute > 0 && u.flatReq >= int64(s.RequestsPerMinute) {
		return admitPlan{refusal: &Refusal{Scope: s.Scope, Kind: KindRequests, RetryAfter: wait}, utilization: util}
	}
	if a.burstLimit > 0 && u.burstFlat >= a.burstLimit {
		bw := a.burstWait
		if bw <= 0 {
			bw = time.Second
		}
		return admitPlan{refusal: &Refusal{Scope: s.Scope, Kind: KindRequests, RetryAfter: bw}, utilization: util}
	}
	if overTokens(u.flatTok, int64(s.TokensPerMinute), int64(max(a.estimate, 0))) {
		return admitPlan{refusal: &Refusal{Scope: s.Scope, Kind: KindTokens, RetryAfter: wait}, utilization: util}
	}
	if s.MaxInFlight > 0 && a.flight.flat >= int64(s.MaxInFlight) {
		return admitPlan{refusal: &Refusal{Scope: s.Scope, Kind: KindInFlight, RetryAfter: time.Second}, utilization: util}
	}
	return admitPlan{
		tier:        bucketFlat,
		utilization: util,
		addReq:      requestAdd(s),
		addTok:      tokenAdd(s, a.estimate, int64(s.TokensPerMinute)),
	}
}

func planPriority(a admitAsk) admitPlan {
	s := a.scope
	p := s.priority
	u := a.usage
	totalReq := u.resReq + u.shrReq
	totalTok := u.resTok + u.shrTok
	totalFlight := a.flight.reserved + a.flight.shared
	totalBurst := u.burstRes + u.burstShr
	util := priorityUtilization(s, totalReq, totalTok, totalFlight, u, a.flight, a.burstLimit)
	wait, bw := positiveWait(a.minuteWait), positiveWait(a.burstWait)
	if !p.Protected && p.ShedAbove > 0 && util > p.ShedAbove {
		return admitPlan{refusal: &Refusal{Scope: s.Scope, Kind: KindPriority, RetryAfter: wait}, utilization: util}
	}
	// The split buckets are a floor, not extra capacity. Usage past the whole ceiling is refused.
	if ref := bucketRefusal(s, totalReq, totalTok, totalFlight, totalBurst, int64(s.RequestsPerMinute), int64(s.TokensPerMinute), int64(s.MaxInFlight), a.burstLimit, a.burstLimit, a.estimate, wait, bw); ref != nil {
		return admitPlan{refusal: ref, utilization: util}
	}
	resReq, shrReq := splitCapacity(int64(s.RequestsPerMinute), p.FloorPercent)
	resTok, shrTok := splitCapacity(int64(s.TokensPerMinute), p.FloorPercent)
	resIn, shrIn := splitCapacity(int64(s.MaxInFlight), p.FloorPercent)
	resBurst, shrBurst := splitCapacity(a.burstLimit, p.FloorPercent)
	sharedRef := bucketRefusal(s, u.shrReq, u.shrTok, a.flight.shared, u.burstShr, shrReq, shrTok, shrIn, shrBurst, a.burstLimit, a.estimate, wait, bw)
	if p.Protected {
		if bucketRefusal(s, u.resReq, u.resTok, a.flight.reserved, u.burstRes, resReq, resTok, resIn, resBurst, a.burstLimit, a.estimate, wait, bw) == nil {
			return admitPlan{tier: bucketReserved, utilization: util, addReq: requestAdd(s), addTok: tokenAdd(s, a.estimate, resTok)}
		}
		// The whole burst and in-flight ceilings were checked above. A shared
		// split of zero is the protected floor, not a reason to stop a protected
		// call from using idle shared requests or tokens.
		if ref := sharedQuotaRefusal(s, u.shrReq, u.shrTok, shrReq, shrTok, a.estimate, wait); ref != nil {
			return admitPlan{refusal: ref, utilization: util}
		}
		return admitPlan{tier: bucketShared, utilization: util, addReq: requestAdd(s), addTok: tokenAdd(s, a.estimate, shrTok)}
	}
	if sharedRef != nil {
		return admitPlan{refusal: sharedRef, utilization: util}
	}
	return admitPlan{tier: bucketShared, utilization: util, addReq: requestAdd(s), addTok: tokenAdd(s, a.estimate, shrTok)}
}

func sharedQuotaRefusal(s ScopeLimit, req, tok, capReq, capTok int64, estimate int, wait time.Duration) *Refusal {
	switch {
	case s.RequestsPerMinute > 0 && (capReq <= 0 || req >= capReq):
		return &Refusal{Scope: s.Scope, Kind: KindRequests, RetryAfter: wait}
	case s.TokensPerMinute > 0 && (capTok <= 0 || overTokens(tok, capTok, int64(max(estimate, 0)))):
		return &Refusal{Scope: s.Scope, Kind: KindTokens, RetryAfter: wait}
	default:
		return nil
	}
}

func positiveWait(d time.Duration) time.Duration {
	if d <= 0 {
		return time.Second
	}
	return d
}

// bucketRefusal reports the first cap this bucket cannot satisfy.
// burstOn is the scope's burst ceiling. A zero capBurst with burstOn set means
// this bucket has none of that burst left, which happens when the ceiling is 1
// and the whole burst was reserved for the protected tier.
func bucketRefusal(s ScopeLimit, req, tok, inflight, burst, capReq, capTok, capIn, capBurst, burstOn int64, estimate int, minuteWait, burstWait time.Duration) *Refusal {
	switch {
	case s.RequestsPerMinute > 0 && (capReq <= 0 || req >= capReq):
		return &Refusal{Scope: s.Scope, Kind: KindRequests, RetryAfter: minuteWait}
	case burstOn > 0 && (capBurst <= 0 || burst >= capBurst):
		return &Refusal{Scope: s.Scope, Kind: KindRequests, RetryAfter: burstWait}
	case s.TokensPerMinute > 0 && (capTok <= 0 || overTokens(tok, capTok, int64(max(estimate, 0)))):
		return &Refusal{Scope: s.Scope, Kind: KindTokens, RetryAfter: minuteWait}
	case s.MaxInFlight > 0 && (capIn <= 0 || inflight >= capIn):
		return &Refusal{Scope: s.Scope, Kind: KindInFlight, RetryAfter: time.Second}
	default:
		return nil
	}
}

func requestAdd(s ScopeLimit) int64 {
	if s.RequestsPerMinute > 0 || s.TokensPerMinute > 0 {
		return 1
	}
	return 0
}

func tokenAdd(s ScopeLimit, estimate int, ceiling int64) int64 {
	if s.TokensPerMinute <= 0 || estimate <= 0 || ceiling <= 0 {
		return 0
	}
	return min(int64(estimate), ceiling)
}

func overTokens(used, limit, estimate int64) bool {
	if limit <= 0 {
		return false
	}
	share := min(max(estimate, 0), limit)
	return used >= limit || (used > 0 && used+share > limit)
}

func fillRatio(used, ceiling int64) float64 {
	if ceiling <= 0 || used <= 0 {
		return 0
	}
	return float64(used) / float64(ceiling)
}

func flatUtilization(s ScopeLimit, u rollUsage, f flightCounts, burst int64) float64 {
	util := fillRatio(u.flatReq, int64(s.RequestsPerMinute))
	util = max(util, fillRatio(u.burstFlat, burst))
	util = max(util, fillRatio(u.flatTok, int64(s.TokensPerMinute)))
	util = max(util, fillRatio(f.flat, int64(s.MaxInFlight)))
	return util
}

func priorityUtilization(s ScopeLimit, totalReq, totalTok, totalFlight int64, u rollUsage, f flightCounts, burst int64) float64 {
	util := fillRatio(totalReq, int64(s.RequestsPerMinute))
	util = max(util, fillRatio(u.burstRes+u.burstShr, burst))
	util = max(util, fillRatio(totalTok, int64(s.TokensPerMinute)))
	util = max(util, fillRatio(totalFlight, int64(s.MaxInFlight)))
	resReq, shrReq := splitCapacity(int64(s.RequestsPerMinute), s.priority.FloorPercent)
	_, shrTok := splitCapacity(int64(s.TokensPerMinute), s.priority.FloorPercent)
	_, shrIn := splitCapacity(int64(s.MaxInFlight), s.priority.FloorPercent)
	_, shrBurst := splitCapacity(burst, s.priority.FloorPercent)
	util = max(util, fillRatio(u.shrReq, shrReq))
	util = max(util, fillRatio(u.burstShr, shrBurst))
	util = max(util, fillRatio(u.shrTok, shrTok))
	util = max(util, fillRatio(f.shared, shrIn))
	_ = resReq
	return util
}
