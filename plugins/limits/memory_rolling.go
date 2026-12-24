package limits

import (
	"crypto/rand"
	"math"
	"time"
)

// memDone is one enhanced admission that has already settled or been released.
type memDone struct {
	at      time.Time
	alerts  []BudgetAlert
	charged bool
}

// memCharge is the usage one scope took at admission.
type memCharge struct {
	Scope  string
	ID     string
	Sec    int64
	Window int64
	Tier   string
	Req    int64
	Tok    int64
}

func (m *MemoryStore) enhanced() bool {
	return m != nil && (m.rolling || m.priorityOn)
}

// RollingUtilization is the highest fill ratio seen by the latest admission.
func (m *MemoryStore) RollingUtilization() float64 {
	if m == nil {
		return 0
	}
	return math.Float64frombits(m.utilBits.Load())
}

func (m *MemoryStore) noteUtil(v float64) {
	m.utilBits.Store(math.Float64bits(v))
}

func (m *MemoryStore) admitEnhanced(scopes []ScopeLimit, estimate int) (Held, *Refusal) {
	now := m.nowFn()
	nowMs := now.UnixMilli()
	m.mu.Lock()
	defer m.mu.Unlock()

	starts, ref := m.peekWindows(scopes, estimate, nowMs)
	if ref != nil {
		return Held{}, ref
	}
	plans := make([]admitPlan, len(scopes))
	var util float64
	for i, s := range scopes {
		ask := m.askLocked(s, estimate, now)
		plans[i] = planAdmit(ask)
		if plans[i].utilization > util {
			util = plans[i].utilization
		}
		if plans[i].refusal != nil {
			m.noteUtil(util)
			return Held{}, plans[i].refusal
		}
	}
	member := randText()
	charges := make([]memCharge, len(scopes))
	for i, s := range scopes {
		sec := now.Unix()
		m.commitLocked(s, plans[i], member, sec, now)
		m.countWindowsLocked(s, estimate, nowMs)
		charges[i] = memCharge{Scope: s.Scope, ID: s.ID, Sec: sec, Window: m.fixedWindow(now), Tier: plans[i].tier, Req: plans[i].addReq, Tok: plans[i].addTok}
	}
	m.noteUtil(util)
	m.admissions++
	if m.shouldPruneEnhanced(now) {
		m.admissions = 0
		m.pruneEnhancedLocked(now)
	}
	renew := hasInFlightCap(scopes)
	return Held{
		Tokens:       max(estimate, 0),
		member:       member,
		windowStarts: starts,
		usedLocal:    true,
		localWindow:  now.Unix(),
		RenewLease:   renew,
		charges:      charges,
	}, nil
}

func (m *MemoryStore) askLocked(s ScopeLimit, estimate int, now time.Time) admitAsk {
	u, flight := m.usageLocked(s, now)
	minute := m.minuteWait(s, now)
	burst := time.Second
	if m.rolling {
		burst = m.ringLocked(s).retryAfter(now.Unix(), true)
	}
	return admitAsk{
		scope:      s,
		estimate:   estimate,
		usage:      u,
		flight:     flight,
		minuteWait: minute,
		burstWait:  burst,
		burstLimit: m.burstCeiling(s),
		spanSec:    m.spanSec,
		burstSec:   m.burstSec,
	}
}

func (m *MemoryStore) minuteWait(s ScopeLimit, now time.Time) time.Duration {
	if m.rolling {
		return m.ringLocked(s).retryAfter(now.Unix(), false)
	}
	winMs := m.window.Milliseconds()
	if winMs <= 0 {
		return time.Second
	}
	nowMs := now.UnixMilli()
	remain := (nowMs/winMs+1)*winMs - nowMs
	return max(time.Duration(remain)*time.Millisecond, time.Second)
}

func (m *MemoryStore) usageLocked(s ScopeLimit, now time.Time) (rollUsage, flightCounts) {
	b := m.leaseBucket(s, now)
	if m.rolling {
		return m.ringLocked(s).usage(now.Unix()), countFlight(b)
	}
	m.rollFixed(b, now)
	u := rollUsage{
		flatReq: int64(b.requests), flatTok: int64(b.tokens),
		resReq: int64(b.reservedReq), resTok: int64(b.reservedTok),
		shrReq: int64(b.sharedReq), shrTok: int64(b.sharedTok),
	}
	return u, countFlight(b)
}

func (m *MemoryStore) ringLocked(s ScopeLimit) *rollWindow {
	k := memKey(s)
	w := m.rings[k]
	if w == nil {
		w = newRollWindow(m.spanSec, m.burstSec)
		m.rings[k] = w
	}
	return w
}

func (m *MemoryStore) leaseBucket(s ScopeLimit, now time.Time) *memBucket {
	k := memKey(s)
	b := m.buckets[k]
	if b == nil {
		b = &memBucket{inFlight: map[string]memLease{}}
		m.buckets[k] = b
	}
	if b.inFlight == nil {
		b.inFlight = map[string]memLease{}
	}
	for id, l := range b.inFlight {
		if !now.Before(l.expiry) {
			delete(b.inFlight, id)
		}
	}
	return b
}

func (m *MemoryStore) rollFixed(b *memBucket, now time.Time) {
	winID := now.UnixMilli() / m.window.Milliseconds()
	if b.window != winID {
		b.window = winID
		b.requests, b.tokens = 0, 0
		b.reservedReq, b.sharedReq = 0, 0
		b.reservedTok, b.sharedTok = 0, 0
	}
}

func countFlight(b *memBucket) flightCounts {
	var f flightCounts
	for _, l := range b.inFlight {
		switch l.tier {
		case bucketReserved:
			f.reserved++
		case bucketShared:
			f.shared++
		default:
			f.flat++
		}
	}
	return f
}

func (m *MemoryStore) commitLocked(s ScopeLimit, plan admitPlan, member string, sec int64, now time.Time) {
	if m.rolling {
		m.ringLocked(s).add(sec, plan.tier, plan.addReq, plan.addTok)
	} else {
		b := m.leaseBucket(s, now)
		m.rollFixed(b, now)
		addFixed(b, plan.tier, int(plan.addReq), int(plan.addTok))
	}
	if s.MaxInFlight <= 0 {
		return
	}
	b := m.leaseBucket(s, now)
	expiry := now.Add(m.lease)
	if m.maxHold > 0 {
		if hard := now.Add(m.maxHold); hard.Before(expiry) {
			expiry = hard
		}
	}
	b.inFlight[member] = memLease{admitted: now, expiry: expiry, tier: plan.tier}
}

func addFixed(b *memBucket, tier string, req, tok int) {
	switch tier {
	case bucketReserved:
		b.reservedReq += req
		b.reservedTok += tok
	case bucketShared:
		b.sharedReq += req
		b.sharedTok += tok
	default:
		b.requests += req
		b.tokens += tok
	}
}

func (m *MemoryStore) peekWindows(scopes []ScopeLimit, estimate int, nowMs int64) ([]int64, *Refusal) {
	var starts []int64
	for _, s := range scopes {
		for _, w := range s.Windows {
			start, end := windowBounds(w.Window, nowMs)
			starts = append(starts, start)
			var cur memWindow
			if b := m.windows[memWindowKey(s, w.Window)]; b != nil && b.start == start {
				cur = *b
			}
			if kind := windowRefusal(w, cur.requests, cur.tokens, cur.microUSD, int64(max(estimate, 0))); kind != "" {
				return nil, windowRefusalFor(s, w, kind, end-nowMs)
			}
		}
	}
	return starts, nil
}

func (m *MemoryStore) finishEnhanced(scopes []ScopeLimit, tokens int, cost int64, held Held) ([]BudgetAlert, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if held.member != "" {
		if done, ok := m.settled[held.member]; ok {
			return done.alerts, done.charged
		}
	}
	now := m.nowFn()
	alerts := finishWindows(m.windows, scopes, tokens, cost, held, now.UnixMilli())
	m.applyChargesLocked(held, scopes, int64(max(tokens, 0)), now, false)
	m.releaseLeasesLocked(held.member, scopes)
	if held.member != "" {
		m.rememberLocked(held.member, memDone{alerts: alerts, charged: true}, now)
	}
	return alerts, true
}

// Release returns an enhanced admission's usage once. A second call is a no-op,
// as is a call after Finish.
func (m *MemoryStore) Release(held Held, scopes []ScopeLimit) bool {
	if !m.enhanced() {
		return false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if held.member == "" {
		return false
	}
	if _, ok := m.settled[held.member]; ok {
		return false
	}
	now := m.nowFn()
	m.applyChargesLocked(held, scopes, 0, now, true)
	m.refundWindowsLocked(held, scopes, now.UnixMilli())
	m.releaseLeasesLocked(held.member, scopes)
	m.rememberLocked(held.member, memDone{charged: false}, now)
	return true
}

func (m *MemoryStore) burstCeiling(s ScopeLimit) int64 {
	if !m.rolling {
		return 0
	}
	return burstCeiling(s.RequestsPerMinute, m.spanSec, m.burstSec)
}

func (m *MemoryStore) fixedWindow(now time.Time) int64 {
	if m.rolling || m.window <= 0 {
		return 0
	}
	return now.UnixMilli() / m.window.Milliseconds()
}

func (m *MemoryStore) applyChargesLocked(held Held, scopes []ScopeLimit, actual int64, now time.Time, release bool) {
	nowSec := now.Unix()
	for _, c := range held.charges {
		limit := findScope(scopes, c.Scope, c.ID)
		s := ScopeLimit{Scope: c.Scope, ID: c.ID}
		if m.rolling && nowSec-c.Sec >= m.spanSec {
			if !release && limit.TokensPerMinute > 0 && actual > 0 {
				m.ringLocked(s).add(nowSec, c.Tier, 0, actual)
			}
			continue
		}
		if !m.rolling && c.Window != m.fixedWindow(now) {
			if !release && limit.TokensPerMinute > 0 && actual > 0 {
				b := m.leaseBucket(s, now)
				m.rollFixed(b, now)
				addFixed(b, c.Tier, 0, int(actual))
			}
			continue
		}
		deltaReq := int64(0)
		deltaTok := int64(0)
		if release {
			deltaReq = -c.Req
			deltaTok = -c.Tok
		} else if limit.TokensPerMinute > 0 {
			deltaTok = actual - c.Tok
		}
		if m.rolling {
			m.ringLocked(s).add(c.Sec, c.Tier, deltaReq, deltaTok)
			continue
		}
		b := m.leaseBucket(s, now)
		m.rollFixed(b, now)
		addFixed(b, c.Tier, int(deltaReq), int(deltaTok))
		floorFixed(b)
	}
}

func (m *MemoryStore) refundWindowsLocked(held Held, scopes []ScopeLimit, nowMs int64) {
	est := int64(max(held.Tokens, 0))
	j := -1
	for _, scope := range scopes {
		for _, w := range scope.Windows {
			j++
			if j >= len(held.windowStarts) {
				return
			}
			start, _ := windowBounds(w.Window, nowMs)
			b := m.windows[memWindowKey(scope, w.Window)]
			if b == nil || held.windowStarts[j] != start || b.start != start {
				continue
			}
			if w.MaxRequests > 0 || w.MaxTokens > 0 {
				b.requests = max(b.requests-1, 0)
			}
			if w.MaxTokens > 0 && est > 0 {
				b.tokens = max(b.tokens-min(est, w.MaxTokens), 0)
			}
		}
	}
}

func floorFixed(b *memBucket) {
	b.requests = max(b.requests, 0)
	b.tokens = max(b.tokens, 0)
	b.reservedReq = max(b.reservedReq, 0)
	b.reservedTok = max(b.reservedTok, 0)
	b.sharedReq = max(b.sharedReq, 0)
	b.sharedTok = max(b.sharedTok, 0)
}

func (m *MemoryStore) releaseLeasesLocked(member string, scopes []ScopeLimit) {
	if member == "" {
		return
	}
	for _, s := range scopes {
		b := m.buckets[memKey(s)]
		if b == nil || b.inFlight == nil {
			continue
		}
		delete(b.inFlight, member)
	}
}

func (m *MemoryStore) refreshEnhanced(held Held, scopes []ScopeLimit) bool {
	now := m.nowFn()
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.settled[held.member]; ok {
		return false
	}
	renewed := false
	for _, s := range scopes {
		if s.MaxInFlight <= 0 {
			continue
		}
		b := m.buckets[memKey(s)]
		if b == nil {
			continue
		}
		l, ok := b.inFlight[held.member]
		if !ok || !now.Before(l.expiry) {
			continue
		}
		next := now.Add(m.lease)
		if m.maxHold > 0 {
			hard := l.admitted.Add(m.maxHold)
			if !now.Before(hard) {
				continue
			}
			if next.After(hard) {
				next = hard
			}
		}
		l.expiry = next
		b.inFlight[held.member] = l
		renewed = true
	}
	return renewed
}

func (m *MemoryStore) shouldPruneEnhanced(now time.Time) bool {
	over := len(m.rings)+len(m.buckets) > 1024
	mark := m.pruneMark(now)
	if m.admissions < memPruneEveryAdmissions && (!over || m.lastPruneWin == mark) {
		return false
	}
	if over {
		m.lastPruneWin = mark
	}
	return true
}

func (m *MemoryStore) pruneMark(now time.Time) int64 {
	if m.rolling {
		return now.Unix()
	}
	return m.fixedWindow(now)
}

func (m *MemoryStore) pruneEnhancedLocked(now time.Time) {
	m.dropExpiredLeasesLocked(now)
	for k, w := range m.windows {
		if w.end <= now.UnixMilli() {
			delete(m.windows, k)
		}
	}
	m.dropIdleRingsLocked(now.Unix())
	m.dropIdleBucketsLocked(now)
}

func (m *MemoryStore) dropExpiredLeasesLocked(now time.Time) {
	for _, b := range m.buckets {
		for id, l := range b.inFlight {
			if !now.Before(l.expiry) {
				delete(b.inFlight, id)
			}
		}
	}
}

func (m *MemoryStore) dropIdleRingsLocked(nowSec int64) {
	for k, w := range m.rings {
		if w.usage(nowSec) == (rollUsage{}) {
			delete(m.rings, k)
		}
	}
}

func (m *MemoryStore) dropIdleBucketsLocked(now time.Time) {
	winID := m.fixedWindow(now)
	for k, b := range m.buckets {
		if len(b.inFlight) > 0 {
			continue
		}
		expired := !m.rolling && b.window < winID
		idle := b.requests == 0 && b.tokens == 0 && b.reservedReq == 0 && b.sharedReq == 0 && b.reservedTok == 0 && b.sharedTok == 0
		if expired || idle {
			delete(m.buckets, k)
		}
	}
}

func (m *MemoryStore) rememberLocked(member string, done memDone, now time.Time) {
	if m.settled == nil {
		m.settled = map[string]memDone{}
	}
	cutoff := now.Add(-2 * time.Minute)
	for id, prev := range m.settled {
		if prev.at.Before(cutoff) {
			delete(m.settled, id)
		}
	}
	if len(m.settled) >= 4096 {
		n := 0
		for id := range m.settled {
			if id == member {
				continue
			}
			delete(m.settled, id)
			n++
			if n >= 2048 {
				break
			}
		}
	}
	done.at = now
	m.settled[member] = done
}

func findScope(scopes []ScopeLimit, scope, id string) ScopeLimit {
	for _, s := range scopes {
		if s.Scope == scope && s.ID == id {
			return s
		}
	}
	return ScopeLimit{}
}

func randText() string { return rand.Text() }
