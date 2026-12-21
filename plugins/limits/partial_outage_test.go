package limits

import (
	"context"
	"errors"
	"log/slog"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/alicebob/miniredis/v2/server"
	"github.com/redis/go-redis/v9"
)

var errShardTimeout = errors.New("i/o timeout")

// shardScripter runs scripts on miniredis but lets a test fail the calls of
// one hash tag or replace their reply after they ran.
type shardScripter struct {
	*redis.Client
	mu    sync.Mutex
	down  func(tag, sha string) bool
	lost  func(tag, sha string) bool
	reply func(tag, sha string) []any
}

func (s *shardScripter) set(down, lost func(tag, sha string) bool) {
	s.mu.Lock()
	s.down, s.lost = down, lost
	s.mu.Unlock()
}

func (s *shardScripter) faults(keys []string, sha string) (down, lost bool, reply []any) {
	tag := keys[0][strings.Index(keys[0], "{")+1 : strings.Index(keys[0], "}")]
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.reply != nil {
		reply = s.reply(tag, sha)
	}
	return s.down != nil && s.down(tag, sha), s.lost != nil && s.lost(tag, sha), reply
}

func (s *shardScripter) wrap(ctx context.Context, keys []string, sha string, run func() *redis.Cmd) *redis.Cmd {
	down, lost, reply := s.faults(keys, sha)
	if down {
		cmd := redis.NewCmd(ctx)
		cmd.SetErr(errShardTimeout)
		return cmd
	}
	cmd := run()
	if lost && cmd.Err() == nil {
		cmd = redis.NewCmd(ctx)
		cmd.SetErr(errShardTimeout)
	} else if reply != nil && cmd.Err() == nil {
		cmd.SetVal(reply)
	}
	return cmd
}

func (s *shardScripter) EvalSha(ctx context.Context, sha string, keys []string, args ...any) *redis.Cmd {
	return s.wrap(ctx, keys, sha, func() *redis.Cmd { return s.Client.EvalSha(ctx, sha, keys, args...) })
}

func (s *shardScripter) Eval(ctx context.Context, script string, keys []string, args ...any) *redis.Cmd {
	sha := digest(script)
	return s.wrap(ctx, keys, sha, func() *redis.Cmd { return s.Client.Eval(ctx, script, keys, args...) })
}

func tagIs(want string) func(tag, sha string) bool {
	return func(tag, _ string) bool { return tag == want }
}

func newShardStore(t *testing.T, mode FailMode) (*ValkeyStore, *shardScripter, *miniredis.Miniredis) {
	t.Helper()
	return shardStoreWithOptions(t, ValkeyOptions{FailMode: mode, FinishRetryDelay: 10 * time.Millisecond})
}

func newManualRetryStore(t *testing.T) (*ValkeyStore, *shardScripter, *miniredis.Miniredis, *syncClock) {
	t.Helper()
	clock := newSyncClock(time.Now())
	st, sc, mr := shardStoreWithOptions(t, ValkeyOptions{FailMode: FailClosed, Now: clock.Now})
	// The timer and runDueRetries must not compete for the same queue.
	st.stopRenewal()
	<-st.done
	return st, sc, mr, clock
}

func shardStoreWithOptions(t *testing.T, opts ValkeyOptions) (*ValkeyStore, *shardScripter, *miniredis.Miniredis) {
	t.Helper()
	mr := miniredis.RunT(t)
	// miniredis derives PEXPIRETIME from its clock, which must stand still.
	mr.SetTime(time.Now())
	sc := &shardScripter{Client: NewTestValkeyClient(t, mr)}
	st := NewValkeyStore(sc, sc.Close, opts, slog.New(slog.DiscardHandler))
	t.Cleanup(func() { _ = st.Close() })
	return st, sc, mr
}

// field reads an integer hash field, 0 when unset.
func field(mr *miniredis.Miniredis, key, name string) int64 {
	n, _ := strconv.ParseInt(mr.HGet(key, name), 10, 64)
	return n
}

func slots(mr *miniredis.Miniredis, tag string) int {
	m, _ := mr.ZMembers("inland:inflight:{" + tag + "}")
	return len(m)
}

func waitFor(t *testing.T, what string, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for !ok() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// counted scopes count requests, reserved tokens and slots in a minute
// window and a monthly quota, so a leak in any of them shows.
func counted(scope, id string) ScopeLimit {
	return ScopeLimit{
		Scope: scope, ID: id, RequestsPerMinute: 100, TokensPerMinute: 10_000, MaxInFlight: 5,
		Windows: []WindowLimit{{Window: WindowMonthly, MaxRequests: 100, MaxTokens: 100_000, LimitMicroUSD: 1_000_000}},
	}
}

// requireCounts checks what the user scope holds in Valkey.
func requireCounts(t *testing.T, mr *miniredis.Miniredis, requests, tokens int64, inFlight int) {
	t.Helper()
	got := []int64{
		field(mr, "inland:limit:{user:u1}", "requests"), field(mr, "inland:limit:{user:u1}", "tokens"),
		field(mr, "inland:window:{user:u1}:monthly", "requests"), field(mr, "inland:window:{user:u1}:monthly", "tokens"),
	}
	want := []int64{requests, tokens, requests, tokens}
	for i := range got {
		if got[i] != want[i] {
			t.Fatalf("user minute and monthly requests and tokens = %v, want %v", got, want)
		}
	}
	if n := slots(mr, "user:u1"); n != inFlight {
		t.Fatalf("user slots = %d, want %d", n, inFlight)
	}
}

func requireOutcome(t *testing.T, mode FailMode, held Held, ref *Refusal) {
	t.Helper()
	switch mode {
	case FailClosed:
		if ref == nil || ref.Kind != KindUnavailable {
			t.Fatalf("fail_closed admitted: %+v", held)
		}
	case FailOpen:
		if ref != nil || !held.skipped {
			t.Fatalf("fail_open: held %+v refusal %+v", held, ref)
		}
	case LocalFallback:
		if ref != nil || !held.usedLocal {
			t.Fatalf("local_fallback: held %+v refusal %+v", held, ref)
		}
	}
}

var failModes = []FailMode{FailClosed, FailOpen, LocalFallback}

func TestValkeyStore_FirstAdmissionUsesPreloadedScript(t *testing.T) {
	t.Parallel()
	st, _, mr := newShardStore(t, FailClosed)
	mr.Server().SetPreHook(func(c *server.Peer, cmd string, _ ...string) bool {
		if cmd != "SCRIPT" && cmd != "EVAL" {
			return false
		}
		c.WriteError("ERR script loading disabled after startup")
		return true
	})
	if _, ref := st.Admit(t.Context(), "tenant", "req", []ScopeLimit{counted("user", "u1")}, 30); ref != nil {
		t.Fatal(ref)
	}
	requireCounts(t, mr, 1, 30, 1)
}

// TestValkeyStore_AdmitPartialOutageRollsBackReachableGroup fails the second
// hash tag group of an admission and expects rollback.lua to undo the first
// group on its own shard, even though the failure marked Valkey down.
func TestValkeyStore_AdmitPartialOutageRollsBackReachableGroup(t *testing.T) {
	t.Parallel()
	for _, mode := range failModes {
		t.Run(string(mode), func(t *testing.T) {
			t.Parallel()
			st, sc, mr := newShardStore(t, mode)
			scopes := []ScopeLimit{counted("user", "u1"), counted("team", "t1")}

			if _, ref := st.Admit(t.Context(), "tenant", "other", scopes[:1], 30); ref != nil {
				t.Fatal(ref)
			}
			sc.set(tagIs("team:t1"), nil)
			held, ref := st.Admit(t.Context(), "tenant", "req", scopes, 50)
			requireOutcome(t, mode, held, ref)
			requireCounts(t, mr, 1, 30, 1)
		})
	}
}

// TestValkeyStore_AdmitRollbackRetriedUntilShardAnswers fails the rollback
// itself and expects the queued retry, with rollback.lua's full arguments, to
// undo the first group once its shard answers.
func TestValkeyStore_AdmitRollbackRetriedUntilShardAnswers(t *testing.T) {
	t.Parallel()
	for _, mode := range failModes {
		t.Run(string(mode), func(t *testing.T) {
			t.Parallel()
			st, sc, mr := newShardStore(t, mode)
			scopes := []ScopeLimit{counted("user", "u1"), counted("team", "t1")}
			if _, ref := st.Admit(t.Context(), "tenant", "other", scopes[:1], 30); ref != nil {
				t.Fatal(ref)
			}

			var mu sync.Mutex
			userDown := false
			sc.set(func(tag, sha string) bool {
				mu.Lock()
				defer mu.Unlock()
				if tag == "user:u1" && sha == rollbackScr.Hash() {
					userDown = true
				}
				return tag == "team:t1" || userDown
			}, nil)
			held, ref := st.Admit(t.Context(), "tenant", "req", scopes, 50)
			requireOutcome(t, mode, held, ref)
			requireCounts(t, mr, 2, 80, 2)

			mu.Lock()
			userDown = false
			mu.Unlock()
			sc.set(tagIs("team:t1"), nil)
			waitFor(t, "rollback retry", func() bool { return slots(mr, "user:u1") == 1 })
			requireCounts(t, mr, 1, 30, 1)
		})
	}
}

// TestValkeyStore_AdmitRollbackLostReplyAppliesOnce drops the rollback's reply
// after it ran, so the retry finds the end mark and changes nothing.
func TestValkeyStore_AdmitRollbackLostReplyAppliesOnce(t *testing.T) {
	t.Parallel()
	st, sc, mr := newShardStore(t, FailClosed)
	scopes := []ScopeLimit{counted("user", "u1"), counted("team", "t1")}
	if _, ref := st.Admit(t.Context(), "tenant", "other", scopes[:1], 30); ref != nil {
		t.Fatal(ref)
	}
	if err := rollbackScr.Load(t.Context(), sc.Client).Err(); err != nil {
		t.Fatal(err)
	}
	lostOnce := true
	var mu sync.Mutex
	sc.set(tagIs("team:t1"), func(tag, sha string) bool {
		mu.Lock()
		defer mu.Unlock()
		if tag == "user:u1" && sha == rollbackScr.Hash() && lostOnce {
			lostOnce = false
			return true
		}
		return false
	})
	if _, ref := st.Admit(t.Context(), "tenant", "req", scopes, 50); ref == nil {
		t.Fatal("admitted while the team shard was down")
	}
	waitFor(t, "rollback retry", func() bool {
		mu.Lock()
		defer mu.Unlock()
		return !lostOnce && retriesDrained(st)()
	})
	requireCounts(t, mr, 1, 30, 1)
}

// TestValkeyStore_FinishPartialOutage fails the middle of three hash tag
// groups. The others settle at once, the failed one settles by retry with the
// same tokens and cost, and the cost counts as settled once all three have it.
func TestValkeyStore_FinishPartialOutage(t *testing.T) {
	t.Parallel()
	for _, lost := range []bool{false, true} {
		name := "shard down"
		if lost {
			name = "reply lost"
		}
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			st, sc, mr := newShardStore(t, FailClosed)
			p := NewWithStore(Config{}, "valkey", st, st, slog.New(slog.DiscardHandler))
			scopes := []ScopeLimit{counted("user", "u1"), counted("team", "t1"), counted("global", "g")}
			held, ref := st.Admit(t.Context(), "tenant", "req", scopes, 50)
			if ref != nil {
				t.Fatal(ref)
			}

			if lost {
				sc.set(nil, func(tag, sha string) bool { return tag == "team:t1" && sha == finishScr.Hash() })
			} else {
				sc.set(tagIs("team:t1"), nil)
			}
			if _, charged := st.Finish(t.Context(), "tenant", "req", scopes, 80, 500, held); charged {
				t.Fatal("charge reported recorded with a group unsettled")
			}
			settledOn := func(tag string) bool {
				return field(mr, "inland:window:{"+tag+"}:monthly", "micro_usd") == 500 &&
					field(mr, "inland:window:{"+tag+"}:monthly", "tokens") == 80 &&
					field(mr, "inland:limit:{"+tag+"}", "tokens") == 80 && slots(mr, tag) == 0
			}
			for _, tag := range []string{"user:u1", "global:g"} {
				if !settledOn(tag) {
					t.Fatalf("%s did not settle while another shard was down", tag)
				}
			}
			if got := p.Status()["cost_micro_usd_settled_total"]; got != int64(0) {
				t.Fatalf("settled %v before every group charged", got)
			}

			sc.set(nil, nil)
			waitFor(t, "finish retry", func() bool { return p.Status()["cost_micro_usd_settled_total"] == int64(500) })
			if !settledOn("team:t1") {
				t.Fatalf("team settled micro_usd=%d tokens=%d, want each charged once",
					field(mr, "inland:window:{team:t1}:monthly", "micro_usd"), field(mr, "inland:window:{team:t1}:monthly", "tokens"))
			}
		})
	}
}

// TestValkeyStore_FinishAppliesOncePerRequest runs finish.lua twice for one
// request and expects tokens and cost charged once.
func TestValkeyStore_FinishAppliesOncePerRequest(t *testing.T) {
	t.Parallel()
	st, _, mr := newShardStore(t, FailClosed)
	scopes := []ScopeLimit{{
		Scope: "user", ID: "u1", TokensPerMinute: 10_000,
		Windows: []WindowLimit{{Window: WindowMonthly, MaxTokens: 100_000, LimitMicroUSD: 1_000_000}},
	}}
	held, ref := st.Admit(t.Context(), "tenant", "req", scopes, 50)
	if ref != nil {
		t.Fatal(ref)
	}
	r := st.newRetry(finishScr, "tenant", "req", scopes, []int{0}, held, scriptArgs{arg: 80, cost: 500})
	for range 2 {
		if _, err := st.call(t.Context(), r.script, r.member, r.scopes, r.args); err != nil {
			t.Fatal(err)
		}
	}
	if u, k, m := field(mr, "inland:window:{user:u1}:monthly", "micro_usd"), field(mr, "inland:window:{user:u1}:monthly", "tokens"),
		field(mr, "inland:limit:{user:u1}", "tokens"); u != 500 || k != 80 || m != 80 {
		t.Fatalf("micro_usd=%d monthly tokens=%d minute tokens=%d, want 500, 80, 80", u, k, m)
	}
}

func TestValkeyStore_FinishClampsNegativeTokens(t *testing.T) {
	t.Parallel()
	st, _, mr := newShardStore(t, FailClosed)
	scopes := []ScopeLimit{{Scope: "user", ID: "u1", TokensPerMinute: 10_000}}
	if _, ref := st.Admit(t.Context(), "tenant", "other", scopes, 100); ref != nil {
		t.Fatal(ref)
	}
	held, _ := st.Admit(t.Context(), "tenant", "req", scopes, 0)
	st.Finish(t.Context(), "tenant", "req", scopes, -500, 0, held)
	if got := field(mr, "inland:limit:{user:u1}", "tokens"); got != 100 {
		t.Fatalf("tokens = %d, want the other request's 100", got)
	}
}

// countsOn reads a tag's minute and monthly requests and tokens and its slots.
func countsOn(mr *miniredis.Miniredis, tag string) []int64 {
	return []int64{
		field(mr, "inland:limit:{"+tag+"}", "requests"), field(mr, "inland:limit:{"+tag+"}", "tokens"),
		field(mr, "inland:window:{"+tag+"}:monthly", "requests"), field(mr, "inland:window:{"+tag+"}:monthly", "tokens"),
		int64(slots(mr, tag)),
	}
}

func uncapped(scope, id string) ScopeLimit {
	s := counted(scope, id)
	s.MaxInFlight = 0
	return s
}

func retriesDrained(st *ValkeyStore) func() bool {
	return func() bool {
		st.mu.Lock()
		defer st.mu.Unlock()
		return len(st.retryPending) == 0
	}
}

// TestValkeyStore_AdmitLostReplyRolledBack drops the reply of an admit that
// ran on the second group's shard. The queued rollback reads what it counted
// from its record and undoes it there, with or without an in-flight cap.
func TestValkeyStore_AdmitLostReplyRolledBack(t *testing.T) {
	t.Parallel()
	for name, mk := range map[string]func(string, string) ScopeLimit{"capped": counted, "uncapped": uncapped} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			st, sc, mr := newShardStore(t, FailClosed)
			scopes := []ScopeLimit{mk("user", "u1"), mk("team", "t1")}
			sc.set(nil, func(tag, sha string) bool { return tag == "team:t1" && sha == admitScr.Hash() })
			if _, ref := st.Admit(t.Context(), "tenant", "req", scopes, 50); ref == nil {
				t.Fatal("admitted with a lost reply")
			}
			if got := countsOn(mr, "team:t1"); got[0] != 1 || got[2] != 1 {
				t.Fatalf("team counts before rollback = %v, want the lost admit counted", got)
			}
			waitFor(t, "rollback retry", func() bool { return countsOn(mr, "team:t1")[0] == 0 })
			for _, tag := range []string{"user:u1", "team:t1"} {
				if got := countsOn(mr, tag); got[0]+got[1]+got[2]+got[3]+got[4] != 0 {
					t.Fatalf("%s counts after rollback = %v, want all 0", tag, got)
				}
			}
			if keys := keysWith(mr, "inland:adm:"); len(keys) != 0 {
				t.Fatalf("admit records left: %v", keys)
			}
		})
	}
}

func TestValkeyStore_AdmitUnusableReplyRollsBackAndAppliesFailMode(t *testing.T) {
	t.Parallel()
	for _, mode := range failModes {
		t.Run(string(mode), func(t *testing.T) {
			t.Parallel()
			st, sc, mr := newShardStore(t, mode)
			scopes := []ScopeLimit{counted("user", "u1"), counted("team", "t1")}
			other, ref := st.Admit(t.Context(), "tenant", "other", scopes, 30)
			if ref != nil {
				t.Fatal(ref)
			}
			st.Finish(t.Context(), "tenant", "other", scopes, 30, 0, other)
			for name, reply := range map[string][]any{
				"noninteger decision": {"0", "", int64(0), []any{int64(10)}, []any{int64(0)}},
				"out of range scope":  {int64(2), "requests", int64(1000), int64(0)},
				"unknown refusal":     {int64(1), "unknown", int64(1000), int64(0)},
			} {
				t.Run(name, func(t *testing.T) {
					sc.mu.Lock()
					sc.reply = func(tag, sha string) []any {
						if tag == "team:t1" && sha == admitScr.Hash() {
							return reply
						}
						return nil
					}
					sc.mu.Unlock()
					before := st.ErrorsTotal()
					held, ref := st.Admit(t.Context(), "tenant", "req", scopes, 50)
					requireOutcome(t, mode, held, ref)
					if ref == nil {
						st.Finish(t.Context(), "tenant", "req", scopes, 50, 0, held)
					}
					if got := st.ErrorsTotal() - before; got != 1 {
						t.Fatalf("Valkey errors = %d, want one malformed decision", got)
					}
					want := []int64{1, 30, 1, 30, 0}
					waitFor(t, "both groups rolled back", func() bool {
						return slices.Equal(countsOn(mr, "user:u1"), want) && slices.Equal(countsOn(mr, "team:t1"), want)
					})
					if keys := keysWith(mr, "inland:adm:"); len(keys) != 0 {
						t.Fatalf("admit records left: %v", keys)
					}
				})
			}
		})
	}
}

// TestValkeyStore_AdmitAfterRollbackRefuses runs a request's admit on a shard
// only after its rollback ran there, as a delayed call would. The end mark
// makes it refuse without counting anything.
func TestValkeyStore_AdmitAfterRollbackRefuses(t *testing.T) {
	t.Parallel()
	for name, mk := range map[string]func(string, string) ScopeLimit{"capped": counted, "uncapped": uncapped} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			st, sc, mr, clock := newManualRetryStore(t)
			scopes := []ScopeLimit{mk("user", "u1"), mk("team", "t1")}
			sc.set(func(tag, sha string) bool {
				return tag == "team:t1" && sha == admitScr.Hash()
			}, nil)
			if _, ref := st.Admit(t.Context(), "tenant", "req", scopes, 50); ref == nil {
				t.Fatal("admitted while the team shard was down")
			}
			clock.Advance(st.finishRetryDelay)
			st.runDueRetries(t.Context())
			ends := keysWith(mr, "inland:end:{team:t1}:")
			if len(ends) != 1 {
				t.Fatalf("team end marks = %v, want one", ends)
			}
			member := strings.TrimPrefix(ends[0], "inland:end:{team:t1}:")

			sc.set(nil, nil)
			res, err := st.call(t.Context(), admitScr, member, scopes[1:], scriptArgs{arg: 30_000, estimate: 50, windows: true})
			if err != nil {
				t.Fatal(err)
			}
			if r, _ := res.([]any); len(r) != 4 || r[0] != int64(-1) {
				t.Fatalf("delayed admit reply = %v, want a refusal", res)
			}
			if got := countsOn(mr, "team:t1"); got[0]+got[1]+got[2]+got[3]+got[4] != 0 {
				t.Fatalf("team counts after delayed admit = %v, want all 0", got)
			}
			if keys := keysWith(mr, "inland:adm:"); len(keys) != 0 {
				t.Fatalf("admit records left: %v", keys)
			}
		})
	}
}

func keysWith(mr *miniredis.Miniredis, prefix string) []string {
	var out []string
	for _, k := range mr.Keys() {
		if strings.HasPrefix(k, prefix) {
			out = append(out, k)
		}
	}
	return out
}

// TestValkeyStore_EndMarkOutlivesRetries checks the end mark and admit record
// live for twice the retry window, so no retry reaches Valkey after them.
func TestValkeyStore_EndMarkOutlivesRetries(t *testing.T) {
	t.Parallel()
	st, _, mr := newShardStore(t, FailClosed)
	scopes := []ScopeLimit{counted("user", "u1")}
	held, ref := st.Admit(t.Context(), "tenant", "req", scopes, 0)
	if ref != nil {
		t.Fatal(ref)
	}
	want := 2*retryFor + 2*defaultTimeout
	if got := mr.TTL("inland:adm:{user:u1}:" + held.member); got != want {
		t.Fatalf("admit record TTL = %v, want %v", got, want)
	}
	st.Finish(t.Context(), "tenant", "req", scopes, 0, 0, held)
	if got := mr.TTL("inland:end:{user:u1}:" + held.member); got != want {
		t.Fatalf("end mark TTL = %v, want %v", got, want)
	}
	if mr.Exists("inland:adm:{user:u1}:" + held.member) {
		t.Fatal("finish left the admit record")
	}
}

// TestValkeyStore_RetryDroppedPastDeadline counts the deadline from before the
// first call and drops a retry that is due after it, so it never runs.
func TestValkeyStore_RetryDroppedPastDeadline(t *testing.T) {
	t.Parallel()
	st, sc, mr, clock := newManualRetryStore(t)
	start := clock.Now()
	scopes := []ScopeLimit{counted("user", "u1")}
	held, ref := st.Admit(t.Context(), "tenant", "req", scopes, 0)
	if ref != nil {
		t.Fatal(ref)
	}
	sc.set(tagIs("user:u1"), nil)
	st.Finish(t.Context(), "tenant", "req", scopes, 0, 500, held)
	st.mu.Lock()
	deadline := st.retryPending[0].deadline
	st.mu.Unlock()
	if !deadline.Equal(start.Add(retryFor)) {
		t.Fatalf("deadline = %v, want %v", deadline, start.Add(retryFor))
	}

	sc.set(nil, nil)
	clock.Advance(retryFor)
	st.runDueRetries(t.Context())
	if got := field(mr, "inland:window:{user:u1}:monthly", "micro_usd"); got != 0 {
		t.Fatalf("micro_usd = %d, want the expired retry dropped", got)
	}
	st.mu.Lock()
	pending, lost := len(st.retryPending), st.lostEnds
	st.mu.Unlock()
	if pending != 0 || lost != 1 {
		t.Fatalf("pending = %d, lost = %d, want 0 and 1", pending, lost)
	}
}

// TestValkeyStore_FinishPartialOutageStaysDegraded fails the first group of a
// Finish and lets the second answer; the store must stay degraded.
func TestValkeyStore_FinishPartialOutageStaysDegraded(t *testing.T) {
	t.Parallel()
	st, sc, _ := newShardStore(t, FailClosed)
	scopes := []ScopeLimit{counted("user", "u1"), counted("team", "t1")}
	held, ref := st.Admit(t.Context(), "tenant", "req", scopes, 0)
	if ref != nil {
		t.Fatal(ref)
	}
	sc.set(tagIs("user:u1"), nil)
	st.Finish(t.Context(), "tenant", "req", scopes, 0, 0, held)
	if !st.IsDegraded() {
		t.Fatal("a healthy later shard marked Valkey healthy during a partial outage")
	}
}

// TestValkeyStore_FinishLostReplyReplaysAlert drops the reply of a finish that
// crossed a budget threshold. The retry finds the end mark, charges nothing
// again, and returns the stored alert so it is still raised.
func TestValkeyStore_FinishLostReplyReplaysAlert(t *testing.T) {
	t.Parallel()
	st, sc, mr, clock := newManualRetryStore(t)
	var got []BudgetAlert
	var cost int64
	st.onSettled(func(c int64, alerts []BudgetAlert) {
		cost += c
		got = append(got, alerts...)
	})
	scopes := []ScopeLimit{{Scope: "team", ID: "t1", Windows: []WindowLimit{{
		Window: WindowMonthly, LimitMicroUSD: 1_000,
		Alerts: []BudgetThreshold{{Fraction: 0.5, MicroUSD: 500, Label: "0.5"}},
	}}}}
	held, ref := st.Admit(t.Context(), "tenant", "req", scopes, 0)
	if ref != nil {
		t.Fatal(ref)
	}
	sc.set(nil, func(_, sha string) bool { return sha == finishScr.Hash() })
	if alerts, charged := st.Finish(t.Context(), "tenant", "req", scopes, 0, 600, held); len(alerts) != 0 || charged {
		t.Fatalf("lost finish returned alerts %v charged %v", alerts, charged)
	}
	sc.set(nil, nil)
	clock.Advance(st.finishRetryDelay)
	st.runDueRetries(t.Context())
	if len(got) != 1 || got[0].Threshold != 0.5 || got[0].UsedMicroUSD != 600 || cost != 600 {
		t.Fatalf("replayed alerts %+v cost %d, want the 0.5 alert at 600 once", got, cost)
	}
	if used := field(mr, "inland:window:{team:t1}:monthly", "micro_usd"); used != 600 {
		t.Fatalf("micro_usd = %d, want 600 charged once", used)
	}
}

// TestStores_DuplicateRequestIDsKeepSeparateSlots admits two requests with one
// caller-chosen request ID. Each holds its own slot and renewal, and finishing
// one leaves the other's alone.
func TestStores_DuplicateRequestIDsKeepSeparateSlots(t *testing.T) {
	t.Parallel()
	scopes := []ScopeLimit{{Scope: "vk", ID: "k", MaxInFlight: 2}}

	t.Run("memory", func(t *testing.T) {
		t.Parallel()
		now := time.Unix(10_000, 0)
		st := NewMemoryStoreWithOptions(MemoryOptions{Lease: 10 * time.Second, Now: func() time.Time { return now }})
		a, refA := st.Admit(t.Context(), "t", "dup", scopes, 0)
		b, refB := st.Admit(t.Context(), "t", "dup", scopes, 0)
		if refA != nil || refB != nil || a.member == b.member {
			t.Fatalf("admissions: %+v %+v members %q %q", refA, refB, a.member, b.member)
		}
		if _, ref := st.Admit(t.Context(), "t", "third", scopes, 0); ref == nil || ref.Kind != KindInFlight {
			t.Fatalf("third admission = %+v, want refused with both slots held", ref)
		}
		st.Finish(t.Context(), "t", "dup", scopes, 0, 0, a)
		now = now.Add(8 * time.Second)
		if st.Refresh(t.Context(), "t", a, scopes) || !st.Refresh(t.Context(), "t", b, scopes) {
			t.Fatal("finishing one request changed the other's renewal")
		}
		now = now.Add(8 * time.Second)
		if _, ref := st.Admit(t.Context(), "t", "third", scopes, 0); ref != nil {
			t.Fatalf("third admission = %+v, want one free slot", ref)
		}
		if _, ref := st.Admit(t.Context(), "t", "fourth", scopes, 0); ref == nil {
			t.Fatal("the renewed request's slot expired")
		}
	})

	t.Run("valkey", func(t *testing.T) {
		t.Parallel()
		st, _, mr := newShardStore(t, FailClosed)
		a, refA := st.Admit(t.Context(), "t", "dup", scopes, 0)
		b, refB := st.Admit(t.Context(), "t", "dup", scopes, 0)
		if refA != nil || refB != nil || a.member == b.member {
			t.Fatalf("admissions: %+v %+v", refA, refB)
		}
		st.mu.Lock()
		open := len(st.open)
		st.mu.Unlock()
		if n := slots(mr, "vk:k"); n != 2 || open != 2 {
			t.Fatalf("slots = %d, renewals = %d, want 2 and 2", n, open)
		}
		st.Finish(t.Context(), "t", "dup", scopes, 0, 0, a)
		before, _ := mr.ZScore("inland:inflight:{vk:k}", b.member)
		mr.SetTime(time.Now().Add(10 * time.Second))
		st.renewPass(t.Context())
		after, _ := mr.ZScore("inland:inflight:{vk:k}", b.member)
		st.mu.Lock()
		_, renewing := st.open[b.member]
		open = len(st.open)
		st.mu.Unlock()
		if !renewing || open != 1 || slots(mr, "vk:k") != 1 || after <= before {
			t.Fatalf("after finishing one: renewing other = %v, renewals = %d, slots = %d, score %v -> %v",
				renewing, open, slots(mr, "vk:k"), before, after)
		}
	})
}
