package limits

import (
	"context"
	"crypto/rand"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Kind identifies which limit refused a request.
type Kind string

const (
	KindRequests    Kind = "requests"
	KindTokens      Kind = "tokens"
	KindInFlight    Kind = "in_flight"
	KindBudget      Kind = "budget_exceeded"
	KindUnavailable Kind = "limiter_unavailable"
	// KindPriority is a lower tier shed to protect reserved capacity.
	KindPriority Kind = "priority"
)

// ScopeLimit specifies rate and concurrency limits for one resolved scope instance.
type ScopeLimit struct {
	Scope             string // "vk", "team", "customer", "user", "global"
	ID                string // concrete resolved entity ID
	RequestsPerMinute int
	TokensPerMinute   int
	MaxInFlight       int
	// Windows holds the scope's budgets and quotas, at most one per window.
	Windows []WindowLimit
	// priority is the call's tier, set for one admission. Nil uses the full ceiling.
	priority *callPriority
}

// WindowLimit is one scope's USD budget and request and token quotas over one
// window. A zero field is no limit.
type WindowLimit struct {
	Window        string // a canonical window: "1h", "24h", "7d", "30d" or "monthly"
	MaxRequests   int64
	MaxTokens     int64
	LimitMicroUSD int64
	Alerts        []BudgetThreshold // ascending
}

// BudgetThreshold is a fraction of a budget that raises one alert per window.
type BudgetThreshold struct {
	Fraction float64
	// MicroUSD is the spend that crosses it: ceil(limit * Fraction).
	MicroUSD int64
	// Label names it in the stores; it is Fraction formatted.
	Label string
}

// BudgetAlert reports that settled spend crossed a threshold, or the whole
// budget, for the first time in a window. Each one is returned by exactly one
// Finish call per window across every node sharing the store.
type BudgetAlert struct {
	Scope         string
	ScopeID       string
	Window        string
	WindowStart   time.Time
	Threshold     float64 // 0 when the budget itself was exceeded
	UsedMicroUSD  int64
	LimitMicroUSD int64
}

// Exceeded reports whether the alert is for the whole budget.
func (a BudgetAlert) Exceeded() bool { return a.Threshold == 0 }

// Held records what Admit reserved so Finish reconciles it inside the same windows.
type Held struct {
	Tokens           int
	ReservedMicroUSD int64
	// RenewLease asks Plugin to include this request in its LeaseRefresher loop
	// even when no scope sets max_in_flight (for lease-backed budget reservations;
	// see ADR-0018).
	RenewLease bool
	// State carries opaque store-owned admission state (such as a reservation slot
	// or window timestamp) from Admit or AdmitBudget to Refresh and Finish. Built-in
	// stores leave it nil.
	State        any
	charges      []memCharge // rolling or priority reconciliation; wrappers must not use State for this
	member       string      // the request's slot id, random since callers choose request IDs
	windows      []int64     // minute counter expiry per scope (Valkey)
	windowStarts []int64     // start of each WindowLimit, flattened in scope order
	usedLocal    bool
	localWindow  int64
	skipped      bool
}

// Refusal describes why Admit rejected a request.
type Refusal struct {
	Scope      string
	Kind       Kind
	Window     string // the budget or quota window, empty for per-minute and in-flight limits
	RetryAfter time.Duration
	StatusCode int // 0 defaults to 429; 402 for budgets, 503 on fail_closed outage
}

// Store is the backing admission and settlement port implemented by MemoryStore
// (zero external deps, process-local exact), ValkeyStore (cluster-exact via Lua),
// and PostgresStore (shared counters in PostgreSQL).
//
// Every scope keeps its own counters, keyed by its scope and ID alone, so
// callers that share a scope instance (one global scope, one user under many
// keys) share its limits.
//
// Finish charges costMicroUSD to every budget window and returns the alerts it
// newly crossed, and whether the store recorded the charge.
type Store interface {
	Admit(ctx context.Context, tenant, requestID string, scopes []ScopeLimit, estimate int) (Held, *Refusal)
	Finish(ctx context.Context, tenant, requestID string, scopes []ScopeLimit, tokens int, costMicroUSD int64, held Held) ([]BudgetAlert, bool)
	Close() error
}

// Canonical budget and quota windows. Fixed windows align to the Unix epoch;
// monthly is the UTC calendar month.
const (
	WindowHour    = "1h"
	WindowDay     = "24h"
	WindowWeek    = "7d"
	Window30Days  = "30d"
	WindowMonthly = "monthly"
)

// windowCode is a window's length in milliseconds, or 0 for monthly.
var windowCode = map[string]int64{
	WindowHour:    time.Hour.Milliseconds(),
	WindowDay:     24 * time.Hour.Milliseconds(),
	WindowWeek:    7 * 24 * time.Hour.Milliseconds(),
	Window30Days:  30 * 24 * time.Hour.Milliseconds(),
	WindowMonthly: 0,
}

// canonicalWindow maps a configured window name to its canonical form, or "".
func canonicalWindow(w string) string {
	w = strings.ToLower(strings.TrimSpace(w))
	if w == "1d" {
		return WindowDay
	}
	if _, ok := windowCode[w]; ok {
		return w
	}
	return ""
}

// windowBounds returns the window holding nowMs as [start, end) in Unix
// milliseconds. window.lua computes the same bounds from Valkey's clock.
func windowBounds(window string, nowMs int64) (start, end int64) {
	if length := windowCode[window]; length > 0 {
		start = nowMs - nowMs%length
		return start, start + length
	}
	t := time.UnixMilli(nowMs).UTC()
	first := time.Date(t.Year(), t.Month(), 1, 0, 0, 0, 0, time.UTC)
	return first.UnixMilli(), first.AddDate(0, 1, 0).UnixMilli()
}

// LeaseRefresher is an optional Store capability for renewing active in-flight
// leases while long-running requests remain open. held is what Admit returned.
type LeaseRefresher interface {
	Refresh(ctx context.Context, tenant string, held Held, scopes []ScopeLimit) bool
}

// BudgetReserver is an optional Store capability for stores that reserve an
// estimated USD cost at admission and reconcile it in Finish (see ADR-0018).
// When the active Store implements BudgetReserver, Plugin calls AdmitBudget
// instead of Admit and passes the micro-USD estimate from CostEstimator (0 under
// the default settle-only policy).
type BudgetReserver interface {
	AdmitBudget(ctx context.Context, tenant, requestID string, scopes []ScopeLimit, tokens int, reserveMicroUSD int64) (Held, *Refusal)
}

type memLease struct {
	admitted time.Time
	expiry   time.Time
	tier     string
}

type memBucket struct {
	window      int64
	requests    int
	tokens      int
	reservedReq int
	sharedReq   int
	reservedTok int
	sharedTok   int
	inFlight    map[string]memLease
}

// memWindow is one scope's budget and quota counters for one window.
type memWindow struct {
	start, end int64
	requests   int64
	tokens     int64
	microUSD   int64
	alerted    map[string]bool
}

const (
	memPruneEveryAdmissions = 1024
	memPruneMaxBuckets      = 4096
)

// MemoryOptions tunes MemoryStore behavior. Zero fields use safe defaults.
type MemoryOptions struct {
	Window      time.Duration
	Lease       time.Duration
	MaxHold     time.Duration
	Now         func() time.Time
	Rolling     bool
	RollingSpan time.Duration
	BurstSpan   time.Duration
	PriorityOn  bool
}

// MemoryStore is a zero-dependency process-local Store enforcing exact in-flight
// concurrency leases and optional per-process RPM/TPM windows.
type MemoryStore struct {
	window  time.Duration
	lease   time.Duration
	maxHold time.Duration
	nowFn   func() time.Time

	rolling    bool
	priorityOn bool
	spanSec    int64
	burstSec   int64

	mu           sync.Mutex
	buckets      map[string]*memBucket
	windows      map[string]*memWindow
	rings        map[string]*rollWindow
	settled      map[string]memDone
	admissions   int
	lastPruneWin int64
	utilBits     atomic.Uint64
}

var _ LeaseRefresher = (*MemoryStore)(nil)

// NewMemoryStore creates a process-local Store with default max_hold.
func NewMemoryStore(window, lease time.Duration) *MemoryStore {
	return NewMemoryStoreWithOptions(MemoryOptions{
		Window: window,
		Lease:  lease,
	})
}

// NewMemoryStoreWithOptions creates a process-local Store with explicit options.
func NewMemoryStoreWithOptions(opts MemoryOptions) *MemoryStore {
	window := opts.Window
	if window <= 0 {
		window = defaultWindow
	}
	lease := opts.Lease
	if lease <= 0 {
		lease = defaultLease
	}
	maxHold := opts.MaxHold
	if maxHold <= 0 {
		maxHold = max(defaultMaxHold, lease)
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	var spanSec, burstSec int64
	if opts.Rolling {
		span := opts.RollingSpan
		if span <= 0 {
			span = defaultRollingSpan
		}
		burst := opts.BurstSpan
		if burst <= 0 {
			burst = defaultBurstSpan
		}
		spanSec = int64(span / time.Second)
		burstSec = int64(burst / time.Second)
	}
	m := &MemoryStore{
		window:       window,
		lease:        lease,
		maxHold:      maxHold,
		nowFn:        nowFn,
		rolling:      opts.Rolling,
		priorityOn:   opts.PriorityOn,
		spanSec:      spanSec,
		burstSec:     burstSec,
		buckets:      map[string]*memBucket{},
		windows:      map[string]*memWindow{},
		lastPruneWin: -1,
	}
	if m.enhanced() {
		m.rings = map[string]*rollWindow{}
		m.settled = map[string]memDone{}
	}
	return m
}

func (m *MemoryStore) Admit(ctx context.Context, tenant, requestID string, scopes []ScopeLimit, estimate int) (Held, *Refusal) {
	if m.enhanced() {
		if len(scopes) == 0 {
			return Held{}, nil
		}
		return m.admitEnhanced(scopes, estimate)
	}
	return m.admitLegacy(ctx, tenant, requestID, scopes, estimate)
}

func (m *MemoryStore) admitLegacy(_ context.Context, _, _ string, scopes []ScopeLimit, estimate int) (Held, *Refusal) {
	if len(scopes) == 0 {
		return Held{}, nil
	}
	now := m.nowFn()
	nowMs := now.UnixMilli()
	winMs := m.window.Milliseconds()
	winID := nowMs / winMs
	winEndMs := (winID + 1) * winMs

	m.mu.Lock()
	defer m.mu.Unlock()

	starts, ref := m.checkLocked(scopes, estimate, now, winID, winEndMs-nowMs)
	if ref != nil {
		return Held{}, ref
	}

	// Admit across all scopes atomically.
	var member string
	if hasInFlightCap(scopes) {
		member = rand.Text()
	}
	expiry := now.Add(m.lease)
	if m.maxHold > 0 {
		if hardStop := now.Add(m.maxHold); hardStop.Before(expiry) {
			expiry = hardStop
		}
	}
	for _, s := range scopes {
		b := m.bucketLocked(s, winID, now)
		if s.RequestsPerMinute > 0 || s.TokensPerMinute > 0 {
			b.requests++
			if s.TokensPerMinute > 0 && estimate > 0 {
				b.tokens += min(estimate, s.TokensPerMinute)
			}
		}
		if s.MaxInFlight > 0 {
			b.inFlight[member] = memLease{admitted: now, expiry: expiry}
		}
		m.countWindowsLocked(s, estimate, nowMs)
	}
	m.admissions++
	if m.admissions >= memPruneEveryAdmissions || (len(m.buckets)+len(m.windows) > memPruneMaxBuckets && m.lastPruneWin != winID) {
		m.admissions = 0
		m.pruneStaleLocked(winID, now)
	}
	return Held{Tokens: max(estimate, 0), member: member, windowStarts: starts, usedLocal: true, localWindow: winID}, nil
}

// checkLocked checks every scope's limits, in scope order and each scope's
// windows before its per-minute and in-flight limits as admit.lua does, before
// Admit changes any, so a refusal mutates nothing. It returns each window's
// start for Held.
func (m *MemoryStore) checkLocked(scopes []ScopeLimit, estimate int, now time.Time, winID, remainMs int64) ([]int64, *Refusal) {
	nowMs := now.UnixMilli()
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
		if ref := checkBucketLimit(m.bucketLocked(s, winID, now), s, estimate, remainMs); ref != nil {
			return nil, ref
		}
	}
	return starts, nil
}

// countWindowsLocked counts an admitted request against s's quotas and
// reserves its estimate, as admit.lua does.
func (m *MemoryStore) countWindowsLocked(s ScopeLimit, estimate int, nowMs int64) {
	for _, w := range s.Windows {
		if w.MaxRequests <= 0 && w.MaxTokens <= 0 {
			continue
		}
		b := m.windowLocked(s, w.Window, nowMs)
		b.requests++
		if w.MaxTokens > 0 && estimate > 0 {
			b.tokens += min(int64(estimate), w.MaxTokens)
		}
	}
}

// windowRefusal returns the limit a window's counters refuse, or "". It
// matches the checks in admit.lua.
func windowRefusal(w WindowLimit, requests, tokens, microUSD, estimate int64) Kind {
	switch {
	case w.LimitMicroUSD > 0 && microUSD >= w.LimitMicroUSD:
		return KindBudget
	case w.MaxRequests > 0 && requests >= w.MaxRequests:
		return KindRequests
	case w.MaxTokens > 0 && (tokens >= w.MaxTokens || (tokens > 0 && tokens+min(estimate, w.MaxTokens) > w.MaxTokens)):
		return KindTokens
	}
	return ""
}

func windowRefusalFor(s ScopeLimit, w WindowLimit, kind Kind, remainMs int64) *Refusal {
	r := &Refusal{
		Scope:      s.Scope,
		Kind:       kind,
		Window:     w.Window,
		RetryAfter: max(time.Duration(remainMs)*time.Millisecond, time.Second),
	}
	if kind == KindBudget {
		r.StatusCode = http.StatusPaymentRequired
	}
	return r
}

// windowLocked returns the current counters for one scope's window, starting
// them afresh when the window has moved on.
func (m *MemoryStore) windowLocked(s ScopeLimit, window string, nowMs int64) *memWindow {
	start, end := windowBounds(window, nowMs)
	k := memWindowKey(s, window)
	b := m.windows[k]
	if b == nil || b.start != start {
		b = &memWindow{start: start, end: end}
		m.windows[k] = b
	}
	return b
}

// finishWindowsLocked reconciles token quotas and charges budgets, returning
// the alerts crossed for the first time in their window. It mirrors finish.lua.
func (m *MemoryStore) finishWindowsLocked(scopes []ScopeLimit, tokens int, cost int64, held Held, nowMs int64) []BudgetAlert {
	return finishWindows(m.windows, scopes, tokens, cost, held, nowMs)
}

// finishWindows reconciles token quotas and charges budgets on windows.
// It mirrors finish.lua and returns alerts crossed for the first time.
func finishWindows(windows map[string]*memWindow, scopes []ScopeLimit, tokens int, cost int64, held Held, nowMs int64) []BudgetAlert {
	var alerts []BudgetAlert
	j := -1
	for _, s := range scopes {
		for _, w := range s.Windows {
			j++
			charge := w.LimitMicroUSD > 0 && cost > 0
			if w.MaxTokens <= 0 && !charge {
				continue
			}
			b := windowIn(windows, s, w.Window, nowMs)
			if w.MaxTokens > 0 {
				add := int64(max(tokens, 0))
				if held.Tokens > 0 && j < len(held.windowStarts) && held.windowStarts[j] == b.start {
					add -= min(int64(held.Tokens), w.MaxTokens)
				}
				b.tokens = max(b.tokens+add, 0)
			}
			if !charge {
				continue
			}
			b.microUSD += cost
			alerts = b.cross(s, w, alerts)
		}
	}
	return alerts
}

func windowIn(windows map[string]*memWindow, s ScopeLimit, window string, nowMs int64) *memWindow {
	start, end := windowBounds(window, nowMs)
	k := memWindowKey(s, window)
	b := windows[k]
	if b == nil || b.start != start {
		b = &memWindow{start: start, end: end, alerted: map[string]bool{}}
		windows[k] = b
	}
	return b
}

// cross records and returns the thresholds b's spend newly reached.
func (b *memWindow) cross(s ScopeLimit, w WindowLimit, alerts []BudgetAlert) []BudgetAlert {
	fire := func(label string, fraction float64) {
		if b.alerted == nil {
			b.alerted = map[string]bool{}
		}
		if b.alerted[label] {
			return
		}
		b.alerted[label] = true
		alerts = append(alerts, BudgetAlert{
			Scope: s.Scope, ScopeID: s.ID, Window: w.Window,
			WindowStart: time.UnixMilli(b.start).UTC(), Threshold: fraction,
			UsedMicroUSD: b.microUSD, LimitMicroUSD: w.LimitMicroUSD,
		})
	}
	for _, a := range w.Alerts {
		if b.microUSD >= a.MicroUSD {
			fire(a.Label, a.Fraction)
		}
	}
	if b.microUSD >= w.LimitMicroUSD {
		fire(alertExceeded, 0)
	}
	return alerts
}

// alertExceeded labels the alert for a whole budget.
const alertExceeded = "exceeded"

func memWindowKey(s ScopeLimit, window string) string {
	return s.Scope + ":" + s.ID + ":" + window
}

// Refresh extends an active in-flight lease up to maxHold. It returns false
// when the lease has already finished, expired, or reached its max_hold ceiling.
func (m *MemoryStore) Refresh(_ context.Context, _ string, held Held, scopes []ScopeLimit) bool {
	if len(scopes) == 0 || held.member == "" {
		return false
	}
	if m.enhanced() {
		return m.refreshEnhanced(held, scopes)
	}
	now := m.nowFn()

	m.mu.Lock()
	defer m.mu.Unlock()

	renewed := false
	for _, s := range scopes {
		if s.MaxInFlight <= 0 {
			continue
		}
		b, ok := m.buckets[memKey(s)]
		if !ok {
			continue
		}
		l, ok := b.inFlight[held.member]
		if !ok || !now.Before(l.expiry) {
			continue
		}
		nextExpiry := now.Add(m.lease)
		if m.maxHold > 0 {
			hardStop := l.admitted.Add(m.maxHold)
			if !now.Before(hardStop) {
				continue
			}
			if nextExpiry.After(hardStop) {
				nextExpiry = hardStop
			}
		}
		l.expiry = nextExpiry
		b.inFlight[held.member] = l
		renewed = true
	}
	return renewed
}

func checkBucketLimit(b *memBucket, s ScopeLimit, estimate int, remainMs int64) *Refusal {
	wait := max(time.Duration(remainMs)*time.Millisecond, time.Second)
	if s.RequestsPerMinute > 0 && b.requests >= s.RequestsPerMinute {
		return &Refusal{Scope: s.Scope, Kind: KindRequests, RetryAfter: wait}
	}
	if s.TokensPerMinute > 0 {
		share := min(max(estimate, 0), s.TokensPerMinute)
		if b.tokens >= s.TokensPerMinute || (b.tokens > 0 && b.tokens+share > s.TokensPerMinute) {
			return &Refusal{Scope: s.Scope, Kind: KindTokens, RetryAfter: wait}
		}
	}
	if s.MaxInFlight > 0 && len(b.inFlight) >= s.MaxInFlight {
		return &Refusal{Scope: s.Scope, Kind: KindInFlight, RetryAfter: time.Second}
	}
	return nil
}

func (m *MemoryStore) Finish(ctx context.Context, tenant, requestID string, scopes []ScopeLimit, tokens int, costMicroUSD int64, held Held) ([]BudgetAlert, bool) {
	if m.enhanced() {
		if len(scopes) == 0 || held.skipped {
			return nil, false
		}
		return m.finishEnhanced(scopes, tokens, costMicroUSD, held)
	}
	return m.finishLegacy(ctx, tenant, requestID, scopes, tokens, costMicroUSD, held)
}

func (m *MemoryStore) finishLegacy(_ context.Context, _, _ string, scopes []ScopeLimit, tokens int, costMicroUSD int64, held Held) ([]BudgetAlert, bool) {
	if len(scopes) == 0 || held.skipped {
		return nil, false
	}
	now := m.nowFn()
	winID := now.UnixMilli() / m.window.Milliseconds()

	m.mu.Lock()
	defer m.mu.Unlock()

	alerts := m.finishWindowsLocked(scopes, tokens, costMicroUSD, held, now.UnixMilli())

	for _, s := range scopes {
		k := memKey(s)
		b, ok := m.buckets[k]
		if !ok {
			if s.TokensPerMinute <= 0 || tokens <= 0 {
				continue
			}
			b = &memBucket{window: winID, inFlight: map[string]memLease{}}
			m.buckets[k] = b
		}
		if b.window != winID {
			b.window = winID
			b.requests = 0
			b.tokens = 0
		}
		if s.MaxInFlight > 0 {
			delete(b.inFlight, held.member)
		}
		if s.TokensPerMinute > 0 {
			add := max(tokens, 0)
			if held.Tokens > 0 && held.localWindow == winID {
				add -= min(held.Tokens, s.TokensPerMinute)
			}
			b.tokens = max(b.tokens+add, 0)
		}
		if b.requests == 0 && b.tokens == 0 && len(b.inFlight) == 0 {
			delete(m.buckets, k)
		}
	}
	return alerts, true
}

func (m *MemoryStore) Close() error { return nil }

func (m *MemoryStore) pruneStaleLocked(winID int64, now time.Time) {
	m.lastPruneWin = winID
	for k, w := range m.windows {
		if w.end <= now.UnixMilli() {
			delete(m.windows, k)
		}
	}
	for k, b := range m.buckets {
		for id, l := range b.inFlight {
			if !now.Before(l.expiry) {
				delete(b.inFlight, id)
			}
		}
		if b.window < winID && len(b.inFlight) == 0 {
			delete(m.buckets, k)
		} else if b.requests == 0 && b.tokens == 0 && len(b.inFlight) == 0 {
			delete(m.buckets, k)
		}
	}
}

func (m *MemoryStore) bucketLocked(s ScopeLimit, winID int64, now time.Time) *memBucket {
	k := memKey(s)
	b, ok := m.buckets[k]
	if !ok {
		b = &memBucket{window: winID, inFlight: map[string]memLease{}}
		m.buckets[k] = b
		return b
	}
	if b.window != winID {
		b.window = winID
		b.requests = 0
		b.tokens = 0
	}
	for id, l := range b.inFlight {
		if !now.Before(l.expiry) {
			delete(b.inFlight, id)
		}
	}
	return b
}

func memKey(s ScopeLimit) string {
	return s.Scope + ":" + s.ID
}
