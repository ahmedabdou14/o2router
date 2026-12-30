package limits

import (
	"context"
	"crypto/rand"
	"errors"
	"math"
	"time"

	"github.com/redis/go-redis/v9"
)

const (
	utilScaleMicro = 1_000_000
	minPressureTTL = 24 * time.Hour
	maxPressureTTL = 30 * 24 * time.Hour
)

var errValkeyDown = errors.New("limits: valkey is unavailable")

func (v *ValkeyStore) enhanced() bool {
	return v != nil && (v.rolling || v.priorityOn)
}

func (v *ValkeyStore) finishScript() *redis.Script {
	if v.enhanced() {
		return finishRollingScr
	}
	return finishScr
}

func (v *ValkeyStore) rollbackScript() *redis.Script {
	if v.enhanced() {
		return rollbackRollingScr
	}
	return rollbackScr
}

func (v *ValkeyStore) refreshScript() *redis.Script {
	if v.enhanced() {
		return refreshRollingScr
	}
	return refreshScr
}

func isRollingScript(script *redis.Script) bool {
	return script == admitRollingScr || script == finishRollingScr ||
		script == rollbackRollingScr || script == refreshRollingScr
}

// RollingUtilization returns the highest fill ratio seen by the latest admission.
func (v *ValkeyStore) RollingUtilization() float64 {
	if v == nil {
		return 0
	}
	return math.Float64frombits(v.utilBits.Load())
}

func (v *ValkeyStore) noteUtil(u float64) {
	v.utilBits.Store(math.Float64bits(u))
}

func (v *ValkeyStore) admitRolling(ctx context.Context, tenant, requestID string, scopes []ScopeLimit, estimate int) (Held, *Refusal) {
	if !v.up() {
		return v.handleUnavailable(ctx, tenant, requestID, scopes, estimate)
	}
	estimate = max(estimate, 0)
	sctx := spanOnly(ctx)
	groups := tagGroups(scopes)
	deadline := v.nowFn().Add(retryFor)
	held := Held{
		Tokens:       estimate,
		member:       rand.Text(),
		charges:      make([]memCharge, len(scopes)),
		windowStarts: make([]int64, windowCount(scopes)),
	}
	maxUtil := 0.0
	for g, idx := range groups {
		sub := pick(scopes, idx)
		res, err := v.run(sctx, admitRollingScr, tenant, held.member, sub, scriptArgs{
			arg:      v.lease.Milliseconds(),
			estimate: int64(estimate),
			windows:  true,
		})
		if err == nil {
			ref, util, valid := v.parseRollingAdmitReply(res, &held, scopes, idx, sub)
			if valid {
				maxUtil = max(maxUtil, util)
				if ref != nil {
					v.noteUtil(maxUtil)
					v.rollback(sctx, tenant, requestID, scopes, groups[:g], held, deadline)
					return Held{}, ref
				}
				continue
			}
			v.valkeyErrors.Add(1)
			v.replyFailed(tenant, errors.New("invalid rolling admit reply"))
		}
		v.rollback(sctx, tenant, requestID, scopes, groups[:g], held, deadline)
		rb := v.newRetry(rollbackRollingScr, tenant, requestID, scopes, idx, held, scriptArgs{})
		rb.deadline = deadline
		v.enqueue(rb)
		return v.handleUnavailable(ctx, tenant, requestID, scopes, estimate)
	}
	v.noteUtil(maxUtil)
	v.track(tenant, requestID, held, scopes, false)
	return held, nil
}

func (v *ValkeyStore) callRolling(ctx context.Context, script *redis.Script, member string, scopes []ScopeLimit, a scriptArgs) (any, error) {
	n := len(scopes)
	ks := make([]string, 3*n+2, 3*n+3)
	tag := scopeTag(scopes[0])
	ks[3*n] = "inland:end:" + tag + ":" + member
	ks[3*n+1] = "inland:adm:" + tag + ":" + member
	rollingFlag := 0
	if v.rolling {
		rollingFlag = 1
	}
	argv := make([]any, 0, 10+11*n)
	argv = append(argv,
		member, a.arg, v.window.Milliseconds(), a.estimate, a.cost, n, v.endTTL().Milliseconds(),
		rollingFlag, v.spanSec, v.burstSec,
	)
	for i, s := range scopes {
		stag := scopeTag(s)
		ks[i] = "inland:rlimit:" + stag
		ks[n+i] = "inland:inflight:" + stag
		ks[2*n+i] = "inland:inflight:res:" + stag
		hasPrio, protected, floorPct, shedAbove := priorityArgs(s.priority)
		c := at(a.held.charges, i)
		stamp := c.Window
		if v.rolling {
			stamp = c.Sec
		}
		argv = append(argv,
			s.RequestsPerMinute, s.TokensPerMinute, s.MaxInFlight,
			hasPrio, protected, floorPct, shedAbove,
			stamp, tierToCode(c.Tier), c.Req, c.Tok,
		)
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

func priorityArgs(p *callPriority) (hasPrio, protected, floorPct int, shedAbove float64) {
	if p == nil {
		return 0, 0, 0, 0
	}
	if p.Protected {
		protected = 1
	}
	return 1, protected, p.FloorPercent, p.ShedAbove
}

func tierToCode(tier string) int {
	switch tier {
	case bucketReserved:
		return 1
	case bucketShared:
		return 2
	default:
		return 0
	}
}

func codeToTier(code int64) (string, bool) {
	switch code {
	case 0:
		return bucketFlat, true
	case 1:
		return bucketReserved, true
	case 2:
		return bucketShared, true
	default:
		return "", false
	}
}

func (v *ValkeyStore) parseRollingAdmitReply(res any, held *Held, scopes []ScopeLimit, idx []int, sub []ScopeLimit) (*Refusal, float64, bool) {
	r, i, marker, waitMs, ok := parseRollingReplyHeader(res, len(sub))
	if !ok {
		return nil, 0, false
	}
	if i == 0 {
		util, placed := v.placeRollingHeld(held, r, scopes, idx, windowCount(sub))
		return nil, util, marker == "" && waitMs == 0 && placed
	}
	return parseRollingRefusal(r, sub, i, marker, waitMs)
}

func parseRollingReplyHeader(res any, maxScope int) (rows []any, idx int64, marker string, waitMs int64, ok bool) {
	r, isSlice := res.([]any)
	if !isSlice || len(r) < 5 {
		return nil, 0, "", 0, false
	}
	i, indexOK := r[0].(int64)
	m, markerOK := r[1].(string)
	w, waitOK := r[2].(int64)
	if !indexOK || i < 0 || i > int64(maxScope) || !markerOK || !waitOK {
		return nil, 0, "", 0, false
	}
	return r, i, m, w, true
}

func parseRollingRefusal(r []any, sub []ScopeLimit, scopeIdx int64, marker string, waitMs int64) (*Refusal, float64, bool) {
	if len(r) != 5 {
		return nil, 0, false
	}
	window, windowOK := r[3].(int64)
	utilMicro, utilOK := r[4].(int64)
	if !windowOK || window < 0 || !utilOK || utilMicro < 0 {
		return nil, 0, false
	}
	ref := rollingRefusalFrom(sub, int(scopeIdx)-1, Kind(marker), waitMs, window)
	return ref, float64(utilMicro) / utilScaleMicro, ref != nil
}

func rollingRefusalFrom(sub []ScopeLimit, scopeIndex int, kind Kind, waitMs, window int64) *Refusal {
	if window > 0 {
		return refusalFrom(sub, scopeIndex, kind, waitMs, window)
	}
	const maxWaitMs = math.MaxInt64 / int64(time.Millisecond)
	if waitMs <= 0 || waitMs > maxWaitMs {
		return nil
	}
	scope := sub[scopeIndex]
	if kind == KindPriority {
		if scope.priority == nil || scope.priority.Protected || scope.priority.ShedAbove <= 0 {
			return nil
		}
		return &Refusal{
			Scope:      scope.Scope,
			Kind:       KindPriority,
			RetryAfter: max(time.Duration(waitMs)*time.Millisecond, time.Second),
		}
	}
	return refusalFrom(sub, scopeIndex, kind, waitMs, 0)
}

type rollingReplySlices struct {
	stamps    []any
	starts    []any
	tiers     []any
	reqs      []any
	toks      []any
	utilMicro int64
}

func decodeRollingSlices(r []any, scopeCount, totalWindows int) (rollingReplySlices, bool) {
	if len(r) != 9 {
		return rollingReplySlices{}, false
	}
	var s rollingReplySlices
	var ok1, ok2, ok3, ok4, ok5, ok6 bool
	s.stamps, ok1 = r[3].([]any)
	s.starts, ok2 = r[4].([]any)
	s.tiers, ok3 = r[5].([]any)
	s.reqs, ok4 = r[6].([]any)
	s.toks, ok5 = r[7].([]any)
	s.utilMicro, ok6 = r[8].(int64)
	if !ok1 || !ok2 || !ok3 || !ok4 || !ok5 || !ok6 || s.utilMicro < 0 {
		return rollingReplySlices{}, false
	}
	if len(s.stamps) != scopeCount || len(s.tiers) != scopeCount || len(s.reqs) != scopeCount || len(s.toks) != scopeCount || len(s.starts) != totalWindows {
		return rollingReplySlices{}, false
	}
	return s, true
}

func decodeRollingCharge(scope ScopeLimit, rolling bool, rawStamp, rawTier, rawReq, rawTok any) (memCharge, bool) {
	stamp, stampOK := rawStamp.(int64)
	tierCode, tierOK := rawTier.(int64)
	req, reqOK := rawReq.(int64)
	tok, tokOK := rawTok.(int64)
	tier, validTier := codeToTier(tierCode)
	if !stampOK || !tierOK || !reqOK || !tokOK || !validTier || req < 0 || tok < 0 {
		return memCharge{}, false
	}
	c := memCharge{Scope: scope.Scope, ID: scope.ID, Tier: tier, Req: req, Tok: tok}
	if rolling {
		c.Sec = stamp
	} else {
		c.Window = stamp
	}
	return c, true
}

func (v *ValkeyStore) placeRollingHeld(held *Held, r []any, scopes []ScopeLimit, idx []int, totalWindows int) (float64, bool) {
	slices, ok := decodeRollingSlices(r, len(idx), totalWindows)
	if !ok || !validWindowStarts(scopes, idx, slices.starts) {
		return 0, false
	}
	offsets := windowOffsets(scopes)
	j := 0
	for k, i := range idx {
		c, valid := decodeRollingCharge(scopes[i], v.rolling, slices.stamps[k], slices.tiers[k], slices.reqs[k], slices.toks[k])
		if !valid {
			return 0, false
		}
		held.charges[i] = c
		for w := range scopes[i].Windows {
			held.windowStarts[offsets[i]+w], _ = slices.starts[j].(int64)
			j++
		}
	}
	return float64(slices.utilMicro) / utilScaleMicro, true
}

func validWindowStarts(scopes []ScopeLimit, idx []int, starts []any) bool {
	latest, earliestEnd := int64(math.MinInt64), int64(math.MaxInt64)
	j := 0
	for _, i := range idx {
		for _, w := range scopes[i].Windows {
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
	return true
}

// Release returns an enhanced admission's reserved usage once across replicas.
// A second call or a call after Finish is a no-op and returns false.
func (v *ValkeyStore) Release(held Held, scopes []ScopeLimit) bool {
	if !v.enhanced() || len(scopes) == 0 || held.skipped || held.member == "" {
		return false
	}
	v.mu.Lock()
	delete(v.open, held.member)
	v.mu.Unlock()
	if held.usedLocal {
		return v.fallback.Release(held, scopes)
	}
	ctx := context.Background()
	deadline := v.nowFn().Add(retryFor)
	released := false
	var callErr error
	for _, idx := range tagGroups(scopes) {
		r := v.newRetry(rollbackRollingScr, "", held.member, scopes, idx, held, scriptArgs{})
		r.deadline = deadline
		res, err := v.call(ctx, r.script, r.member, r.scopes, r.args)
		if err == nil {
			if n, ok := res.(int64); ok && n == 1 {
				released = true
			}
			continue
		}
		callErr = v.worse(callErr, err)
		if isOutage(err) {
			v.enqueue(r)
		}
	}
	v.noteOutcome("", callErr)
	return released
}

// HeadroomMilli returns the shared AIMD multiplier in thousandths after recovery.
func (v *ValkeyStore) HeadroomMilli(ctx context.Context, provider, model string, now time.Time) (int, time.Time, time.Time, int64, error) {
	return v.touchPressure(ctx, provider, model, now, false)
}

// ObserveUpstream429 halves the shared multiplier unless it is inside the cooldown.
func (v *ValkeyStore) ObserveUpstream429(ctx context.Context, provider, model string, now time.Time) (int, time.Time, time.Time, int64, error) {
	return v.touchPressure(ctx, provider, model, now, true)
}

func (v *ValkeyStore) touchPressure(ctx context.Context, provider, model string, now time.Time, halve bool) (int, time.Time, time.Time, int64, error) {
	if !v.up() {
		return aimdFull, time.Time{}, time.Time{}, 0, errValkeyDown
	}
	key := "inland:pressure:{" + clipRoute(provider) + ":" + clipRoute(model) + "}"
	halveFlag := 0
	if halve {
		halveFlag = 1
	}
	var nowMs int64
	if v.customClock && !now.IsZero() {
		nowMs = now.UnixMilli()
	}
	ttl := max(minPressureTTL, v.aimd.cool*10)
	if v.aimd.every > 0 {
		ttl = max(ttl, min(v.aimd.every*aimdFull, maxPressureTTL))
	}
	callCtx, cancel := context.WithTimeout(spanOnly(ctx), v.timeout)
	defer cancel()
	res, err := pressureScr.Run(callCtx, v.rdb, []string{key},
		halveFlag, v.aimd.floor, v.aimd.step,
		v.aimd.cool.Milliseconds(), v.aimd.every.Milliseconds(),
		ttl.Milliseconds(), nowMs,
	).Result()
	if err != nil {
		if ctx == nil || ctx.Err() == nil {
			if !isClosedErr(err) {
				v.valkeyErrors.Add(1)
			}
			v.noteOutcome("", err)
		}
		return aimdFull, time.Time{}, time.Time{}, 0, err
	}
	v.noteOutcome("", nil)
	return parsePressureReply(res)
}

func parsePressureReply(res any) (int, time.Time, time.Time, int64, error) {
	rows, ok := res.([]any)
	if !ok || len(rows) != 4 {
		return aimdFull, time.Time{}, time.Time{}, 0, errors.New("limits: invalid pressure reply")
	}
	vals := make([]int64, 4)
	for i, raw := range rows {
		n, numOK := raw.(int64)
		if !numOK {
			return aimdFull, time.Time{}, time.Time{}, 0, errors.New("limits: invalid pressure reply")
		}
		vals[i] = n
	}
	var updated, cool time.Time
	if vals[1] > 0 {
		updated = time.UnixMilli(vals[1]).UTC()
	}
	if vals[2] > 0 {
		cool = time.UnixMilli(vals[2]).UTC()
	}
	return int(vals[0]), updated, cool, vals[3], nil
}
