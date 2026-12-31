package limits

import (
	"context"
	"crypto/rand"
	_ "embed"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/redis/go-redis/v9"
	"go.opentelemetry.io/otel/trace"

	"github.com/ahmedabdou14/o2router/internal/valkey"
)

// FailMode controls behavior when Valkey cannot return a usable admission decision.
type FailMode string

const (
	FailOpen      FailMode = "fail_open"
	FailClosed    FailMode = "fail_closed"
	LocalFallback FailMode = "local_fallback"
)

// Keep script digest computation on Valkey for FIPS-only mode; see ADR-0013.
var (
	//go:embed window.lua
	windowLua string

	//go:embed admit.lua
	admitLua string
	admitScr = redis.NewScriptServerSHA(windowLua + admitLua)

	//go:embed finish.lua
	finishLua string
	finishScr = redis.NewScriptServerSHA(windowLua + finishLua)

	//go:embed rollback.lua
	rollbackLua string
	rollbackScr = redis.NewScriptServerSHA(windowLua + rollbackLua)

	//go:embed refresh.lua
	refreshLua string
	refreshScr = redis.NewScriptServerSHA(refreshLua)

	//go:embed rolling_window.lua
	rollingWindowLua string

	//go:embed admit_rolling.lua
	admitRollingLua string
	admitRollingScr = redis.NewScriptServerSHA(rollingWindowLua + admitRollingLua)

	//go:embed finish_rolling.lua
	finishRollingLua string
	finishRollingScr = redis.NewScriptServerSHA(rollingWindowLua + finishRollingLua)

	//go:embed rollback_rolling.lua
	rollbackRollingLua string
	rollbackRollingScr = redis.NewScriptServerSHA(rollingWindowLua + rollbackRollingLua)

	//go:embed refresh_rolling.lua
	refreshRollingLua string
	refreshRollingScr = redis.NewScriptServerSHA(refreshRollingLua)

	//go:embed pressure.lua
	pressureLua string
	pressureScr = redis.NewScriptServerSHA(pressureLua)

	readinessScr = redis.NewScriptServerSHA("return 1")
	scripts      = []*redis.Script{
		admitScr, finishScr, rollbackScr, refreshScr,
		admitRollingScr, finishRollingScr, rollbackRollingScr, refreshRollingScr,
		pressureScr,
	}
)

const (
	defaultWindow           = time.Minute
	defaultLease            = 30 * time.Second
	defaultTimeout          = 500 * time.Millisecond
	defaultMaxHold          = 30 * time.Minute
	defaultFinishRetryDelay = skipFor
	maxPendingFinishRetries = 1024
	// retryFor bounds how long a finish or rollback is retried, counted from
	// before the first call. Each request keeps an end mark and an admit
	// record per hash tag group for twice this, so they cost Valkey memory.
	retryFor       = time.Minute
	passStopsAfter = 3
	skipFor        = time.Second
	replyLogEvery  = time.Minute
	startupTimeout = 5 * time.Second
)

var errClusterNode = errors.New("limits: valkey_url reaches a Valkey Cluster node; add cluster=true to it")

// dialValkey returns a client that fails fast within timeout without retries,
// with the scripts loaded. A server that refuses them (Lua turned off, an ACL
// without scripting) and a cluster node reached without cluster=true fail
// startup: both would otherwise send most requests to fail_mode. A server that
// does not answer is left to fail_mode, and the scripts load on first use.
func dialValkey(rawURL string, timeout time.Duration, log *slog.Logger) (redis.UniversalClient, error) {
	if timeout <= 0 {
		timeout = defaultTimeout
	}
	rdb, err := valkey.Dial(rawURL, valkey.Options{Timeout: timeout, NoRetry: true})
	if err != nil {
		return nil, fmt.Errorf("limits: %w", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), startupTimeout)
	defer cancel()
	if c, ok := rdb.(*redis.Client); ok {
		if info, err := c.Info(ctx, "cluster").Result(); err == nil && strings.Contains(info, "cluster_enabled:1") {
			_ = rdb.Close()
			return nil, errClusterNode
		}
	}
	err = loadScripts(ctx, rdb)
	switch {
	case err == nil:
	case isRedisReply(err) && !isServerWide(err):
		_ = rdb.Close()
		return nil, fmt.Errorf("limits: Valkey refused the limits scripts: %w", err)
	default:
		log.Warn("limits: Valkey unavailable at startup; applying fail_mode until it answers", "error", err)
	}
	return rdb, nil
}

func loadScripts(ctx context.Context, rdb redis.UniversalClient) error {
	load := func(ctx context.Context, c redis.Scripter) error {
		for _, s := range scripts {
			if err := s.Load(ctx, c).Err(); err != nil {
				return err
			}
		}
		return nil
	}
	if cc, ok := rdb.(*redis.ClusterClient); ok {
		return cc.ForEachMaster(ctx, func(ctx context.Context, c *redis.Client) error { return load(ctx, c) })
	}
	return load(ctx, rdb)
}

// openSlot is an admitted request whose slots the store renews, keyed by its
// member so two requests sharing a caller-chosen request ID stay apart.
type openSlot struct {
	tenant    string
	requestID string
	held      Held
	scopes    []ScopeLimit
	admitted  time.Time
	local     bool
}

// retry is one hash tag group's finish or rollback that could not reach
// Valkey, with the script's full arguments. The end mark makes running it
// again after a lost reply change nothing twice.
type retry struct {
	tenant    string
	requestID string
	member    string
	script    *redis.Script
	scopes    []ScopeLimit
	args      scriptArgs
	charge    *lateCharge // finish only
	dueAt     time.Time
	deadline  time.Time
}

// lateCharge is a Finish whose cost some hash tag groups have yet to charge.
// It counts as settled once every one of them has.
type lateCharge struct {
	cost int64
	left atomic.Int32
	lost atomic.Bool
}

// ValkeyStore enforces cluster-exact RPM, TPM (with estimate reconciliation), and leased
// in-flight concurrency caps via Valkey Lua scripts plus a background lease renewal loop.
type ValkeyStore struct {
	rdb              redis.Scripter
	closer           func() error
	timeout          time.Duration
	lease            time.Duration
	window           time.Duration
	maxHold          time.Duration
	finishRetryDelay time.Duration
	failMode         FailMode
	fallback         *MemoryStore
	log              *slog.Logger
	nowFn            func() time.Time
	customClock      bool
	rolling          bool
	priorityOn       bool
	spanSec          int64
	burstSec         int64
	aimd             aimdSettings

	stopRenewal context.CancelFunc
	done        chan struct{}
	retryNotify chan struct{}

	valkeyErrors atomic.Int64
	utilBits     atomic.Uint64

	probeMu    sync.Mutex
	probeUntil time.Time
	probeOK    bool

	mu           sync.Mutex
	closed       bool
	failing      bool
	skipUntil    time.Time
	lostEnds     int
	lastReply    time.Time
	unlogged     int
	open         map[string]openSlot
	retryPending []retry
	// settled receives the cost and alerts of a Finish that completed by retry.
	settled func(cost int64, alerts []BudgetAlert)
}

// ValkeyOptions tunes ValkeyStore behavior.
type ValkeyOptions struct {
	Timeout          time.Duration
	Lease            time.Duration
	Window           time.Duration
	MaxHold          time.Duration
	FinishRetryDelay time.Duration
	FailMode         FailMode
	Now              func() time.Time
	Rolling          bool
	RollingSpan      time.Duration
	BurstSpan        time.Duration
	PriorityOn       bool
	AIMD             aimdSettings
}

// NewValkeyStore creates a ValkeyStore over rdb and starts its background lease renewer.
func NewValkeyStore(rdb redis.Scripter, closer func() error, opts ValkeyOptions, log *slog.Logger) *ValkeyStore {
	if log == nil {
		log = slog.Default()
	}
	if opts.Timeout <= 0 {
		opts.Timeout = defaultTimeout
	}
	if opts.Lease <= 0 {
		opts.Lease = defaultLease
	}
	if opts.Window <= 0 {
		opts.Window = defaultWindow
	}
	if opts.MaxHold <= 0 {
		opts.MaxHold = max(defaultMaxHold, opts.Lease)
	}
	if opts.FinishRetryDelay <= 0 {
		opts.FinishRetryDelay = defaultFinishRetryDelay
	}
	if opts.FailMode == "" {
		opts.FailMode = FailOpen
	}
	customClock := opts.Now != nil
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
	aimd := opts.AIMD
	if aimd.floor <= 0 {
		aimd = aimdFrom(fillPressure(PressureConfig{Enabled: true}))
	}

	ctx, cancel := context.WithCancel(context.Background())
	v := &ValkeyStore{
		rdb:              rdb,
		closer:           closer,
		timeout:          opts.Timeout,
		lease:            opts.Lease,
		window:           opts.Window,
		maxHold:          opts.MaxHold,
		finishRetryDelay: opts.FinishRetryDelay,
		failMode:         opts.FailMode,
		fallback: NewMemoryStoreWithOptions(MemoryOptions{
			Window:      opts.Window,
			Lease:       opts.Lease,
			MaxHold:     opts.MaxHold,
			Now:         nowFn,
			Rolling:     opts.Rolling,
			RollingSpan: opts.RollingSpan,
			BurstSpan:   opts.BurstSpan,
			PriorityOn:  opts.PriorityOn,
		}),
		log:         log,
		nowFn:       nowFn,
		customClock: customClock,
		rolling:     opts.Rolling,
		priorityOn:  opts.PriorityOn,
		spanSec:     spanSec,
		burstSec:    burstSec,
		aimd:        aimd,
		stopRenewal: cancel,
		done:        make(chan struct{}),
		retryNotify: make(chan struct{}, 1),
		open:        map[string]openSlot{},
	}
	go v.renewLoop(ctx)
	return v
}

// Admit runs admit.lua once per hash tag group, in scope order, and registers
// capped requests for renewal. Each call is atomic; when a later group refuses
// or fails, rollback.lua undoes the groups already admitted, so a request is
// counted against all of its scopes or none.
func (v *ValkeyStore) Admit(ctx context.Context, tenant, requestID string, scopes []ScopeLimit, estimate int) (Held, *Refusal) {
	if len(scopes) == 0 {
		return Held{}, nil
	}
	if v.enhanced() {
		return v.admitRolling(ctx, tenant, requestID, scopes, estimate)
	}
	if !v.up() {
		return v.handleUnavailable(ctx, tenant, requestID, scopes, estimate)
	}
	estimate = max(estimate, 0)
	sctx := spanOnly(ctx)
	groups := tagGroups(scopes)
	deadline := v.nowFn().Add(retryFor)
	// The member names the request's slots and end marks. Callers may choose
	// request IDs, so a random one keeps two requests from sharing them.
	held := Held{
		Tokens: estimate, member: rand.Text(),
		windows: make([]int64, len(scopes)), windowStarts: make([]int64, windowCount(scopes)),
	}
	for g, idx := range groups {
		sub := pick(scopes, idx)
		res, err := v.run(sctx, admitScr, tenant, held.member, sub, scriptArgs{
			arg: v.lease.Milliseconds(), estimate: int64(estimate), windows: true,
		})
		if err == nil {
			ref, valid := parseAdmitReply(res, &held, scopes, idx, sub)
			if valid {
				if ref != nil {
					v.rollback(sctx, tenant, requestID, scopes, groups[:g], held, deadline)
					return Held{}, ref
				}
				continue
			}
			v.valkeyErrors.Add(1)
			v.replyFailed(tenant, errors.New("invalid admit reply"))
		}
		v.rollback(sctx, tenant, requestID, scopes, groups[:g], held, deadline)
		// The call may have counted despite the lost or invalid reply.
		// Rollback uses its stored record, or fences an admit yet to run.
		rb := v.newRetry(rollbackScr, tenant, requestID, scopes, idx, held, scriptArgs{})
		rb.deadline = deadline
		v.enqueue(rb)
		return v.handleUnavailable(ctx, tenant, requestID, scopes, estimate)
	}
	v.track(tenant, requestID, held, scopes, false)
	return held, nil
}

// track registers a request holding in-flight slots for renewal.
func (v *ValkeyStore) track(tenant, requestID string, held Held, scopes []ScopeLimit, local bool) {
	if !hasInFlightCap(scopes) || held.member == "" {
		return
	}
	v.mu.Lock()
	if !v.closed {
		v.open[held.member] = openSlot{tenant: tenant, requestID: requestID, held: held, scopes: scopes, admitted: v.nowFn(), local: local}
	}
	v.mu.Unlock()
}

func parseAdmitReply(res any, held *Held, scopes []ScopeLimit, idx []int, sub []ScopeLimit) (*Refusal, bool) {
	r, ok := res.([]any)
	if !ok || len(r) < 4 {
		return nil, false
	}
	i, indexOK := r[0].(int64)
	marker, markerOK := r[1].(string)
	waitMs, waitOK := r[2].(int64)
	if !indexOK || i < 0 || i > int64(len(sub)) || !markerOK || !waitOK {
		return nil, false
	}
	if i == 0 {
		return nil, marker == "" && waitMs == 0 && placeHeld(held, r, scopes, idx, windowCount(sub))
	}
	window, windowOK := r[3].(int64)
	if len(r) != 4 || !windowOK || window < 0 {
		return nil, false
	}
	ref := refusalFrom(sub, int(i)-1, Kind(marker), waitMs, window)
	return ref, ref != nil
}

func refusalFrom(sub []ScopeLimit, scopeIndex int, kind Kind, waitMs, window int64) *Refusal {
	// A minute counter keeps its existing Valkey expiry (PEXPIREAT NX),
	// even if the configured counter window has since been shortened.
	const maxWaitMs = math.MaxInt64 / int64(time.Millisecond)
	if waitMs <= 0 || waitMs > maxWaitMs {
		return nil
	}
	scope := sub[scopeIndex]
	if window > 0 {
		j := window - int64(windowCount(sub[:scopeIndex]))
		if j < 1 || j > int64(len(scope.Windows)) {
			return nil
		}
		w := scope.Windows[j-1]
		maxWait := windowCode[w.Window]
		if w.Window == WindowMonthly {
			maxWait = (31 * 24 * time.Hour).Milliseconds()
		}
		if waitMs > maxWait || !refusalEnabled(kind, w.MaxRequests, w.MaxTokens, 0, w.LimitMicroUSD) {
			return nil
		}
		return windowRefusalFor(scope, w, kind, waitMs)
	}
	if kind == KindInFlight && waitMs != time.Second.Milliseconds() {
		return nil
	}
	if !refusalEnabled(kind, int64(scope.RequestsPerMinute), int64(scope.TokensPerMinute), int64(scope.MaxInFlight), 0) {
		return nil
	}
	return &Refusal{
		Scope:      scope.Scope,
		Kind:       kind,
		RetryAfter: max(time.Duration(waitMs)*time.Millisecond, time.Second),
	}
}

func refusalEnabled(kind Kind, requests, tokens, inFlight, budget int64) bool {
	switch kind {
	case KindRequests:
		return requests > 0
	case KindTokens:
		return tokens > 0
	case KindInFlight:
		return inFlight > 0
	case KindBudget:
		return budget > 0
	default:
		return false
	}
}

// placeHeld copies one group's admission reply into held at the group's
// scope and window positions, reporting false for a malformed reply.
func placeHeld(held *Held, r []any, scopes []ScopeLimit, idx []int, totalWindows int) bool {
	if len(r) != 5 {
		return false
	}
	expiries, expiryOK := r[3].([]any)
	starts, startOK := r[4].([]any)
	if !expiryOK || !startOK || len(expiries) != len(idx) || len(starts) != totalWindows {
		return false
	}
	// Lua computes every quota window in this reply from one Valkey TIME.
	// Their boundaries must overlap, independent of the gateway's clock.
	latest, earliestEnd := int64(math.MinInt64), int64(math.MaxInt64)
	j := 0
	for k, i := range idx {
		s := scopes[i]
		if !validAdmitExpiry(expiries[k], s.RequestsPerMinute > 0 || s.TokensPerMinute > 0) {
			return false
		}
		for _, w := range s.Windows {
			stamp, ok := starts[j].(int64)
			if !ok {
				return false
			}
			start, end := windowBounds(w.Window, stamp)
			latest, earliestEnd = max(latest, start), min(earliestEnd, end)
			if stamp != start || latest >= earliestEnd {
				return false
			}
			j++
		}
	}
	offsets := windowOffsets(scopes)
	j = 0
	for k, i := range idx {
		held.windows[i], _ = expiries[k].(int64)
		for w := range scopes[i].Windows {
			held.windowStarts[offsets[i]+w], _ = starts[j].(int64)
			j++
		}
	}
	return true
}

func validAdmitExpiry(raw any, hasCounter bool) bool {
	expiry, ok := raw.(int64)
	if hasCounter {
		return ok && expiry > 0
	}
	return ok && expiry == 0
}

// rollback undoes the given admitted groups. It runs even while Valkey is
// marked down, since the groups may live on shards that still answer, and
// queues the same rollback for retry until deadline on each group it cannot
// reach.
func (v *ValkeyStore) rollback(ctx context.Context, tenant, requestID string, scopes []ScopeLimit, groups [][]int, held Held, deadline time.Time) {
	for _, idx := range groups {
		r := v.newRetry(v.rollbackScript(), tenant, requestID, scopes, idx, held, scriptArgs{})
		r.deadline = deadline
		_, err := v.call(ctx, r.script, r.member, r.scopes, r.args)
		switch {
		case err == nil, isClosedErr(err):
		case isOutage(err):
			v.valkeyErrors.Add(1)
			v.enqueue(r)
		default:
			v.valkeyErrors.Add(1)
			v.replyFailed(tenant, err)
		}
	}
}

// newRetry returns the script run over the scopes at idx with held's
// reservation for them.
func (v *ValkeyStore) newRetry(script *redis.Script, tenant, requestID string, scopes []ScopeLimit, idx []int, held Held, a scriptArgs) retry {
	a.estimate = int64(held.Tokens)
	a.held = subHeld(held, scopes, idx)
	a.windows = true
	member := held.member
	if member == "" {
		member = requestID
	}
	return retry{tenant: tenant, requestID: requestID, member: member, script: script, scopes: pick(scopes, idx), args: a}
}

// windowAt returns the j-th window (from 1) across scopes in order.
func windowAt(scopes []ScopeLimit, j int) (ScopeLimit, WindowLimit, bool) {
	for _, s := range scopes {
		if j <= len(s.Windows) {
			return s, s.Windows[j-1], true
		}
		j -= len(s.Windows)
	}
	return ScopeLimit{}, WindowLimit{}, false
}

func (v *ValkeyStore) handleUnavailable(ctx context.Context, tenant, requestID string, scopes []ScopeLimit, estimate int) (Held, *Refusal) {
	switch v.failMode {
	case FailClosed:
		return Held{}, &Refusal{
			Scope:      scopeGlobal,
			Kind:       KindUnavailable,
			RetryAfter: time.Second,
			StatusCode: http.StatusServiceUnavailable,
		}
	case LocalFallback:
		held, ref := v.fallback.Admit(ctx, tenant, requestID, scopes, estimate)
		if ref == nil {
			v.track(tenant, requestID, held, scopes, true)
		}
		return held, ref
	default:
		// Mark bypassed admissions skipped so Finish does not charge tokens after Valkey recovers.
		return Held{skipped: true}, nil
	}
}

// Finish frees in-flight slots, reconciles actual tokens against the admission
// estimate, and charges the cost to every budget, once per hash tag group. One
// group failing does not stop the others. Each group that cannot reach Valkey
// is retried with the same arguments, and Finish then reports the charge
// unrecorded; the store hands it to settled once every group has charged it.
func (v *ValkeyStore) Finish(ctx context.Context, tenant, requestID string, scopes []ScopeLimit, tokens int, costMicroUSD int64, held Held) ([]BudgetAlert, bool) {
	if len(scopes) == 0 || held.skipped {
		return nil, false
	}
	v.mu.Lock()
	delete(v.open, held.member)
	v.mu.Unlock()
	if held.usedLocal {
		return v.fallback.Finish(ctx, tenant, requestID, scopes, tokens, costMicroUSD, held)
	}

	sctx := spanOnly(ctx)
	deadline := v.nowFn().Add(retryFor)
	up := v.up()
	a := scriptArgs{arg: int64(max(tokens, 0)), cost: costMicroUSD}
	var alerts []BudgetAlert
	var failed []retry
	var callErr error
	charged := true
	for _, idx := range tagGroups(scopes) {
		r := v.newRetry(v.finishScript(), tenant, requestID, scopes, idx, held, a)
		r.deadline = deadline
		if !up {
			failed = append(failed, r)
			continue
		}
		// Use call, not run, to report health once per Finish; see ADR-0013.
		res, err := v.call(sctx, r.script, r.member, r.scopes, r.args)
		if err == nil {
			alerts = append(alerts, readAlerts(res, r.scopes)...)
			continue
		}
		callErr = v.worse(callErr, err)
		if isOutage(err) {
			failed = append(failed, r)
		} else {
			charged = false
		}
	}
	if up {
		v.noteOutcome(tenant, callErr)
	}
	if len(failed) == 0 {
		return alerts, charged
	}
	charge := &lateCharge{cost: costMicroUSD}
	charge.left.Store(int32(len(failed))) //nolint:gosec // one per hash tag group
	charge.lost.Store(!charged)
	for _, r := range failed {
		r.charge = charge
		v.enqueue(r)
	}
	return alerts, false
}

// worse counts err as a failed Valkey operation and returns whichever of
// first and err says more about Valkey's health, preferring an outage.
func (v *ValkeyStore) worse(first, err error) error {
	if isClosedErr(err) {
		return first
	}
	v.valkeyErrors.Add(1)
	if first == nil || (isOutage(err) && !isOutage(first)) {
		return err
	}
	return first
}

// enqueue queues r for retry, dropping it as lost when the queue is full or r
// is past its deadline.
func (v *ValkeyStore) enqueue(r retry) {
	now := v.nowFn()
	if r.deadline.IsZero() {
		r.deadline = now.Add(retryFor)
	}
	r.dueAt = now.Add(v.finishRetryDelay)
	v.mu.Lock()
	if v.closed {
		v.mu.Unlock()
		return
	}
	if len(v.retryPending) >= maxPendingFinishRetries || r.dueAt.After(r.deadline) {
		v.mu.Unlock()
		v.lose(r)
		return
	}
	v.retryPending = append(v.retryPending, r)
	v.mu.Unlock()

	select {
	case v.retryNotify <- struct{}{}:
	default:
	}
}

func (v *ValkeyStore) lose(r retry) {
	if r.charge != nil {
		r.charge.lost.Store(true)
	}
	v.noteLostEnd(r.tenant, r.requestID)
}

// onSettled sets the receiver of what a Finish completed by retry charged.
func (v *ValkeyStore) onSettled(fn func(cost int64, alerts []BudgetAlert)) {
	v.mu.Lock()
	v.settled = fn
	v.mu.Unlock()
}

// Close stops background lease renewal and finish retries, and closes the underlying Valkey client if owned.
func (v *ValkeyStore) Close() error {
	v.mu.Lock()
	already := v.closed
	v.closed = true
	v.retryPending = nil
	v.mu.Unlock()
	if already {
		<-v.done
		return nil
	}

	v.stopRenewal()
	<-v.done
	if v.closer != nil {
		return v.closer()
	}
	return nil
}

// ErrorsTotal returns total failed Valkey operations observed by this store.
func (v *ValkeyStore) ErrorsTotal() int64 { return v.valkeyErrors.Load() }

// IsDegraded reports whether Valkey is currently marked failing.
func (v *ValkeyStore) IsDegraded() bool {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.failing
}

// Probe the scripting path even without inference traffic. Share the result
// briefly because both listeners expose /readyz without authentication.
func (v *ValkeyStore) ready(ctx context.Context) bool {
	if !v.up() {
		return false
	}
	v.probeMu.Lock()
	defer v.probeMu.Unlock()
	if ctx.Err() != nil {
		return false
	}
	if v.nowFn().Before(v.probeUntil) {
		return v.probeOK
	}
	probeCtx, cancel := context.WithTimeout(ctx, v.timeout)
	defer cancel()
	check := func(ctx context.Context, c redis.Scripter) error {
		return readinessScr.Run(ctx, c, nil).Err()
	}
	if cc, ok := v.rdb.(*redis.ClusterClient); ok {
		var contacted atomic.Bool
		err := cc.ForEachMaster(probeCtx, func(ctx context.Context, c *redis.Client) error {
			contacted.Store(true)
			return check(ctx, c)
		})
		v.probeOK = err == nil && contacted.Load()
	} else {
		v.probeOK = check(probeCtx, v.rdb) == nil
	}
	v.probeUntil = v.nowFn().Add(skipFor)
	return v.probeOK
}

func (v *ValkeyStore) renewLoop(ctx context.Context) {
	defer close(v.done)
	interval := max(v.lease/3, 50*time.Millisecond)
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	var retryTimer *time.Timer
	var retryC <-chan time.Time
	var armedDue time.Time
	stopRetryTimer := func() {
		if retryTimer != nil {
			retryTimer.Stop()
			retryTimer = nil
			retryC = nil
			armedDue = time.Time{}
		}
	}
	defer stopRetryTimer()

	armRetryTimer := func() {
		nextDue, ok := v.nextRetryDue()
		if !ok {
			stopRetryTimer()
			return
		}
		if retryTimer != nil && !nextDue.Before(armedDue) {
			return
		}
		wait := max(nextDue.Sub(v.nowFn()), 0)
		if retryTimer == nil {
			retryTimer = time.NewTimer(wait)
		} else {
			retryTimer.Reset(wait)
		}
		retryC = retryTimer.C
		armedDue = nextDue
	}

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			v.renewPass(ctx)
		case <-v.retryNotify:
			armRetryTimer()
		case <-retryC:
			retryTimer = nil
			retryC = nil
			armedDue = time.Time{}
			v.runDueRetries(ctx)
			armRetryTimer()
		}
	}
}

func (v *ValkeyStore) nextRetryDue() (time.Time, bool) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if len(v.retryPending) == 0 {
		return time.Time{}, false
	}
	earliest := v.retryPending[0].dueAt
	for _, item := range v.retryPending[1:] {
		if item.dueAt.Before(earliest) {
			earliest = item.dueAt
		}
	}
	return earliest, true
}

// takeDueRetries removes the retries due at now, dropping as lost those past
// their deadline.
func (v *ValkeyStore) takeDueRetries(now time.Time) []retry {
	v.mu.Lock()
	var due, expired []retry
	kept := v.retryPending[:0]
	for _, item := range v.retryPending {
		switch {
		case !now.Before(item.deadline):
			expired = append(expired, item)
		case !now.Before(item.dueAt):
			due = append(due, item)
		default:
			kept = append(kept, item)
		}
	}
	clear(v.retryPending[len(kept):])
	v.retryPending = kept
	v.mu.Unlock()
	for _, r := range expired {
		v.lose(r)
	}
	return due
}

// runDueRetries runs the due retries, queueing again each one Valkey does not
// answer. It stops the pass after a few unanswered ones so an outage does not
// hold up lease renewal.
func (v *ValkeyStore) runDueRetries(ctx context.Context) {
	due := v.takeDueRetries(v.nowFn())
	failures := 0
	for i, r := range due {
		if failures == passStopsAfter {
			for _, rest := range due[i:] {
				v.enqueue(rest)
			}
			return
		}
		left := r.deadline.Sub(v.nowFn())
		if left <= 0 {
			v.lose(r)
			continue
		}
		// The end mark outlives the deadline, so no retry lands after it.
		rctx, cancel := context.WithTimeout(ctx, left)
		res, err := v.run(rctx, r.script, r.tenant, r.member, r.scopes, r.args)
		cancel()
		if ctx.Err() != nil {
			return
		}
		switch {
		case isOutage(err):
			failures++
			v.enqueue(r)
		case err != nil:
			if !isClosedErr(err) {
				v.lose(r)
			}
		default:
			v.retried(r, res)
		}
	}
}

// retried hands a finish's alerts, and its cost once its last group charged
// it, to settled.
func (v *ValkeyStore) retried(r retry, res any) {
	if r.charge == nil {
		return
	}
	alerts := readAlerts(res, r.scopes)
	var cost int64
	if r.charge.left.Add(-1) == 0 && !r.charge.lost.Load() {
		cost = r.charge.cost
	}
	v.mu.Lock()
	settled := v.settled
	v.mu.Unlock()
	if settled != nil && (cost > 0 || len(alerts) > 0) {
		settled(cost, alerts)
	}
}

func (v *ValkeyStore) renewPass(ctx context.Context) {
	open, overdue := v.pruneAndList()
	for _, r := range overdue {
		v.log.Warn("limits: request held in-flight slot past max_hold; letting lease expire",
			"tenant", r.tenant, "request_id", r.requestID)
	}
	if len(open) == 0 {
		return
	}
	failures, answered := 0, false
	var lastErr error
	for _, r := range open {
		if !v.isStillOpen(r.held.member) {
			continue
		}
		if r.local {
			v.renewLocal(ctx, r)
			continue
		}
		closed, err := v.renewOne(ctx, r)
		if closed {
			return
		}
		lastErr = err
		if isOutage(err) {
			failures++
			if failures == passStopsAfter {
				break
			}
			continue
		}
		failures = 0
		if err == nil {
			answered = true
		}
	}
	if answered && failures == 0 {
		v.answered()
	} else if failures == passStopsAfter || (!answered && failures > 0) {
		v.note("", lastErr)
	}
}

func (v *ValkeyStore) renewLocal(ctx context.Context, r openSlot) {
	if !v.fallback.Refresh(ctx, r.tenant, r.held, r.scopes) {
		v.mu.Lock()
		delete(v.open, r.held.member)
		v.mu.Unlock()
	}
}

func (v *ValkeyStore) isStillOpen(key string) bool {
	v.mu.Lock()
	_, ok := v.open[key]
	v.mu.Unlock()
	return ok
}

func (v *ValkeyStore) renewOne(ctx context.Context, r openSlot) (closed bool, err error) {
	ttl := v.lease
	if v.maxHold > 0 {
		rem := r.admitted.Add(v.maxHold).Sub(v.nowFn())
		if rem <= 0 {
			return false, nil
		}
		if rem < ttl {
			ttl = rem
		}
	}
	renewed, capped, parsed, err := v.renewGroups(ctx, r, ttl)
	if isClosedErr(err) || ctx.Err() != nil {
		return true, err
	}
	if err != nil {
		v.valkeyErrors.Add(1)
		if !isOutage(err) {
			v.replyFailed(r.tenant, err)
		}
		return false, err
	}
	// Every capped group answered 0: the lease is settled, expired, or gone.
	// Drop it so later passes do not keep sending no-op refreshes.
	if parsed && capped > 0 && renewed == 0 {
		v.mu.Lock()
		delete(v.open, r.held.member)
		v.mu.Unlock()
	}
	return false, nil
}

// renewGroups refreshes every capped hash-tag group. renewed is the sum of the
// script replies, capped is how many groups were called, and parsed is false
// when a reply was not the integer count those scripts return.
func (v *ValkeyStore) renewGroups(ctx context.Context, r openSlot, ttl time.Duration) (renewed int64, capped int, parsed bool, err error) {
	parsed = true
	for _, idx := range tagGroups(r.scopes) {
		sub := pick(r.scopes, idx)
		if !hasInFlightCap(sub) {
			continue
		}
		capped++
		a := scriptArgs{arg: max(ttl.Milliseconds(), 1)}
		if v.enhanced() {
			a.held = subHeld(r.held, r.scopes, idx)
		}
		var res any
		res, err = v.call(ctx, v.refreshScript(), r.held.member, sub, a)
		if err != nil {
			return renewed, capped, parsed, err
		}
		n, ok := res.(int64)
		if !ok {
			parsed = false
			continue
		}
		renewed += n
	}
	return renewed, capped, parsed, nil
}

func (v *ValkeyStore) pruneAndList() (open, overdue []openSlot) {
	v.mu.Lock()
	defer v.mu.Unlock()
	now := v.nowFn()
	open = make([]openSlot, 0, len(v.open))
	for k, r := range v.open {
		if v.maxHold > 0 && !now.Before(r.admitted.Add(v.maxHold)) {
			delete(v.open, k)
			overdue = append(overdue, r)
			continue
		}
		open = append(open, r)
	}
	return open, overdue
}

// scriptArgs are a script's arguments beyond its scopes; window.lua documents them.
type scriptArgs struct {
	arg      int64 // the slot lifetime in ms (admit, refresh) or the tokens used (finish)
	estimate int64
	cost     int64
	held     Held
	windows  bool // pass budget and quota windows
}

func (v *ValkeyStore) run(ctx context.Context, script *redis.Script, tenant, member string, scopes []ScopeLimit, a scriptArgs) (any, error) {
	res, err := v.call(ctx, script, member, scopes, a)
	if ctx.Err() != nil {
		return res, err
	}
	if err != nil && !isClosedErr(err) {
		v.valkeyErrors.Add(1)
	}
	v.noteOutcome(tenant, err)
	return res, err
}

// noteOutcome records how Valkey answered, skipping it for a while after an
// outage.
func (v *ValkeyStore) noteOutcome(tenant string, err error) {
	v.note(tenant, err)
	if isOutage(err) {
		v.mu.Lock()
		v.skipUntil = v.nowFn().Add(skipFor)
		v.mu.Unlock()
	}
}

// call runs script over scopes, which must share one hash tag group. Every key
// of a scope carries the tag {<scope>:<id>}, so callers sharing a scope
// instance share its counters and one call never spans cluster slots.
func (v *ValkeyStore) call(ctx context.Context, script *redis.Script, member string, scopes []ScopeLimit, a scriptArgs) (any, error) {
	if isRollingScript(script) {
		return v.callRolling(ctx, script, member, scopes, a)
	}
	n := len(scopes)
	ks := make([]string, 2*n+2, 2*n+3)
	tag := scopeTag(scopes[0])
	ks[2*n] = "inland:end:" + tag + ":" + member
	ks[2*n+1] = "inland:adm:" + tag + ":" + member
	argv := make([]any, 0, 7+4*n)
	argv = append(argv, member, a.arg, v.window.Milliseconds(), a.estimate, a.cost, n, v.endTTL().Milliseconds())
	for i, s := range scopes {
		tag := scopeTag(s)
		ks[i] = "inland:limit:" + tag
		ks[n+i] = "inland:inflight:" + tag
		argv = append(argv, s.RequestsPerMinute, s.TokensPerMinute, s.MaxInFlight, at(a.held.windows, i))
	}
	if a.windows {
		j := 0
		for i, s := range scopes {
			for _, w := range s.Windows {
				ks = append(ks, "inland:window:"+scopeTag(s)+":"+w.Window)
				argv = append(argv, i+1, windowCode[w.Window], w.MaxRequests, w.MaxTokens, w.LimitMicroUSD,
					at(a.held.windowStarts, j), len(w.Alerts))
				for _, al := range w.Alerts {
					argv = append(argv, al.MicroUSD, al.Label)
				}
				j++
			}
		}
	}
	callCtx, cancel := context.WithTimeout(ctx, v.timeout)
	defer cancel()
	return script.Run(callCtx, v.rdb, ks, argv...).Result()
}

// endTTL is how long the end mark and admit record live. Retries stop
// retryFor after the first call, so twice that, plus slack for each call's
// transit, outlives every retry even when the first call was slow to start.
func (v *ValkeyStore) endTTL() time.Duration {
	return 2*retryFor + 2*v.timeout
}

// scopeTag is the hash tag of every key of scope s.
func scopeTag(s ScopeLimit) string {
	return "{" + s.Scope + ":" + s.ID + "}"
}

// tagGroups returns the indexes of scopes grouped by hash tag, in order of
// each tag's first scope.
func tagGroups(scopes []ScopeLimit) [][]int {
	groups := make([][]int, 0, len(scopes))
	seen := make(map[string]int, len(scopes))
	for i, s := range scopes {
		tag := scopeTag(s)
		if g, ok := seen[tag]; ok {
			groups[g] = append(groups[g], i)
			continue
		}
		seen[tag] = len(groups)
		groups = append(groups, []int{i})
	}
	return groups
}

func pick(scopes []ScopeLimit, idx []int) []ScopeLimit {
	if len(idx) == len(scopes) {
		return scopes
	}
	out := make([]ScopeLimit, len(idx))
	for k, i := range idx {
		out[k] = scopes[i]
	}
	return out
}

// subHeld returns the part of held that belongs to the scopes at idx.
func subHeld(held Held, scopes []ScopeLimit, idx []int) Held {
	sub := Held{Tokens: held.Tokens}
	offsets := windowOffsets(scopes)
	for _, i := range idx {
		sub.windows = append(sub.windows, at(held.windows, i))
		if len(held.charges) > 0 {
			sub.charges = append(sub.charges, at(held.charges, i))
		}
		for w := range scopes[i].Windows {
			sub.windowStarts = append(sub.windowStarts, at(held.windowStarts, offsets[i]+w))
		}
	}
	return sub
}

// windowOffsets returns where each scope's windows start in Held.windowStarts.
func windowOffsets(scopes []ScopeLimit) []int {
	out := make([]int, len(scopes))
	n := 0
	for i, s := range scopes {
		out[i] = n
		n += len(s.Windows)
	}
	return out
}

func windowCount(scopes []ScopeLimit) int {
	n := 0
	for _, s := range scopes {
		n += len(s.Windows)
	}
	return n
}

func (v *ValkeyStore) up() bool {
	v.mu.Lock()
	defer v.mu.Unlock()
	return !v.nowFn().Before(v.skipUntil)
}

func (v *ValkeyStore) note(tenant string, err error) {
	switch {
	case err == nil:
		v.answered()
	case isClosedErr(err):
	case isServerWide(err):
		v.markFailed("limits: Valkey refused request; applying fail_mode", err)
	case isRedisReply(err):
		v.replyFailed(tenant, err)
	default:
		v.markFailed("limits: Valkey unreachable; applying fail_mode", err)
	}
}

func (v *ValkeyStore) markFailed(msg string, err error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if !v.failing {
		v.log.Error(msg, "fail_mode", string(v.failMode), "error", err)
	}
	v.failing = true
}

func (v *ValkeyStore) replyFailed(tenant string, err error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	now := v.nowFn()
	if !v.lastReply.IsZero() && now.Sub(v.lastReply) < replyLogEvery {
		v.unlogged++
		return
	}
	v.log.Error("limits: Valkey script returned an error reply",
		"tenant", tenant, "not_logged", v.unlogged, "error", err)
	v.lastReply = now
	v.unlogged = 0
}

func (v *ValkeyStore) answered() {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.failing {
		v.log.Info("limits: Valkey recovered; distributed limits active", "lost_ends", v.lostEnds)
	}
	v.failing = false
	v.lostEnds = 0
}

func (v *ValkeyStore) noteLostEnd(tenant, requestID string) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.lostEnds == 0 {
		v.log.Error("limits: request finish or rollback lost; its slots expire with their lease and its counts stay as they are",
			"tenant", tenant, "request_id", requestID)
	}
	v.lostEnds++
}

func at[T any](xs []T, i int) T {
	if i < len(xs) {
		return xs[i]
	}
	var zero T
	return zero
}

func ints(xs []any) []int64 {
	out := make([]int64, len(xs))
	for i, x := range xs {
		out[i], _ = x.(int64)
	}
	return out
}

// readAlerts turns finish.lua's reply into alerts.
func readAlerts(res any, scopes []ScopeLimit) []BudgetAlert {
	rows, _ := res.([]any)
	var alerts []BudgetAlert
	for _, row := range rows {
		f, ok := row.([]any)
		if !ok || len(f) != 4 {
			continue
		}
		v := ints(f)
		s, w, ok := windowAt(scopes, int(v[0]))
		if !ok || v[1] < 0 || int(v[1]) > len(w.Alerts) {
			continue
		}
		a := BudgetAlert{
			Scope: s.Scope, ScopeID: s.ID, Window: w.Window,
			WindowStart:  time.UnixMilli(v[3]).UTC(),
			UsedMicroUSD: v[2], LimitMicroUSD: w.LimitMicroUSD,
		}
		if v[1] > 0 {
			a.Threshold = w.Alerts[v[1]-1].Fraction
		}
		alerts = append(alerts, a)
	}
	return alerts
}

func hasInFlightCap(scopes []ScopeLimit) bool {
	for _, s := range scopes {
		if s.MaxInFlight > 0 {
			return true
		}
	}
	return false
}

func spanOnly(ctx context.Context) context.Context {
	if ctx == nil {
		return context.Background()
	}
	span := trace.SpanFromContext(ctx)
	if !span.SpanContext().IsValid() {
		return context.Background()
	}
	return trace.ContextWithSpan(context.Background(), span)
}

func isRedisReply(err error) bool {
	var e redis.Error
	return errors.As(err, &e)
}

func isClosedErr(err error) bool {
	return errors.Is(err, redis.ErrClosed) || errors.Is(err, net.ErrClosed)
}

var untypedServerWidePrefixes = []string{"BUSY ", "MISCONF "}

func isServerWide(err error) bool {
	if redis.IsReadOnlyError(err) || redis.IsLoadingError(err) || redis.IsMasterDownError(err) ||
		redis.IsClusterDownError(err) || redis.IsMaxClientsError(err) || redis.IsAuthError(err) ||
		redis.IsOOMError(err) || redis.IsNoReplicasError(err) {
		return true
	}
	e, ok := errors.AsType[redis.Error](err)
	return ok && slices.ContainsFunc(untypedServerWidePrefixes, func(p string) bool {
		return strings.HasPrefix(e.Error(), p)
	})
}

func isOutage(err error) bool {
	return err != nil && !isClosedErr(err) && (!isRedisReply(err) || isServerWide(err))
}
