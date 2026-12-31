package limits

import (
	"context"
	"crypto/sha1"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/redis/go-redis/v9"
)

func TestMemoryStore_SkippedFinishNoOp(t *testing.T) {
	t.Parallel()
	st := NewMemoryStore(time.Minute, 5*time.Second)
	defer st.Close()

	scopes := []ScopeLimit{{
		Scope:           "vk",
		ID:              "vk-skip",
		TokensPerMinute: 100,
		MaxInFlight:     1,
	}}

	st.Finish(context.Background(), "t1", "req-skip", scopes, 80, 0, Held{skipped: true})

	st.mu.Lock()
	buckets := len(st.buckets)
	st.mu.Unlock()
	if buckets != 0 {
		t.Fatalf("expected skipped Finish to create no bucket, got %d", buckets)
	}

	// Confirm the 80 tokens were not charged against the 100 TPM budget.
	held, ref := st.Admit(context.Background(), "t1", "req-real", scopes, 90)
	if ref != nil {
		t.Fatalf("expected 90-token request admitted after skipped finish, got %+v", ref)
	}
	st.Finish(context.Background(), "t1", "req-real", scopes, 90, 0, held)
}

func TestMemoryStore_PrunesStaleBuckets(t *testing.T) {
	t.Parallel()

	t.Run("periodic_after_1024_admissions", func(t *testing.T) {
		t.Parallel()
		st := NewMemoryStore(time.Minute, 30*time.Second)
		defer st.Close()

		now := time.Unix(6000, 0)
		st.nowFn = func() time.Time { return now }

		for i := range 200 {
			scopes := []ScopeLimit{{Scope: "vk", ID: fmt.Sprintf("ephemeral-%d", i), RequestsPerMinute: 10}}
			held, ref := st.Admit(context.Background(), "t1", fmt.Sprintf("r-%d", i), scopes, 0)
			if ref != nil {
				t.Fatalf("admit ephemeral-%d: %+v", i, ref)
			}
			st.Finish(context.Background(), "t1", fmt.Sprintf("r-%d", i), scopes, 0, 0, held)
		}

		st.mu.Lock()
		before := len(st.buckets)
		st.mu.Unlock()
		if before != 200 {
			t.Fatalf("expected 200 buckets before window rollover, got %d", before)
		}

		now = now.Add(2 * time.Minute)
		hot := []ScopeLimit{{Scope: "vk", ID: "hot", RequestsPerMinute: 5000}}
		for i := range memPruneEveryAdmissions {
			held, ref := st.Admit(context.Background(), "t1", fmt.Sprintf("hot-%d", i), hot, 0)
			if ref != nil {
				t.Fatalf("admit hot-%d: %+v", i, ref)
			}
			st.Finish(context.Background(), "t1", fmt.Sprintf("hot-%d", i), hot, 0, 0, held)
		}

		st.mu.Lock()
		after := len(st.buckets)
		_, hotPresent := st.buckets["vk:hot"]
		st.mu.Unlock()
		if after != 1 || !hotPresent {
			t.Fatalf("expected only hot bucket after periodic prune, got count=%d hotPresent=%v", after, hotPresent)
		}
	})

	t.Run("high_cardinality_rollover_preserves_active_leases", func(t *testing.T) {
		t.Parallel()
		st := NewMemoryStore(time.Minute, 30*time.Second)
		defer st.Close()

		now := time.Unix(6000, 0) // window 100
		st.nowFn = func() time.Time { return now }

		for i := range memPruneMaxBuckets + 50 {
			scopes := []ScopeLimit{{Scope: "vk", ID: fmt.Sprintf("burst-%d", i), RequestsPerMinute: 10}}
			held, ref := st.Admit(context.Background(), "t1", fmt.Sprintf("b-%d", i), scopes, 0)
			if ref != nil {
				t.Fatalf("admit burst-%d: %+v", i, ref)
			}
			st.Finish(context.Background(), "t1", fmt.Sprintf("b-%d", i), scopes, 0, 0, held)
		}

		// Lease admitted at T0 expires at T0+30s (expired by T0+70s).
		expiredScope := []ScopeLimit{{Scope: "vk", ID: "expired-lease", MaxInFlight: 1}}
		if _, ref := st.Admit(context.Background(), "t1", "req-exp", expiredScope, 0); ref != nil {
			t.Fatalf("admit expired-lease: %+v", ref)
		}

		// Lease admitted at T0+50s (still window 100) expires at T0+80s (still active at T0+70s).
		now = now.Add(50 * time.Second)
		activeScope := []ScopeLimit{{Scope: "vk", ID: "active-lease", MaxInFlight: 1}}
		if _, ref := st.Admit(context.Background(), "t1", "req-act", activeScope, 0); ref != nil {
			t.Fatalf("admit active-lease: %+v", ref)
		}

		// Advance into window 101 at T0+70s: expired-lease is expired, active-lease is live.
		now = time.Unix(6000, 0).Add(70 * time.Second)
		newScope := []ScopeLimit{{Scope: "vk", ID: "new-win", RequestsPerMinute: 10}}
		if _, ref := st.Admit(context.Background(), "t1", "req-new", newScope, 0); ref != nil {
			t.Fatalf("admit new-win: %+v", ref)
		}

		st.mu.Lock()
		gotLen := len(st.buckets)
		_, hasActive := st.buckets["vk:active-lease"]
		_, hasNew := st.buckets["vk:new-win"]
		_, hasExpired := st.buckets["vk:expired-lease"]
		st.mu.Unlock()

		if gotLen != 2 || !hasActive || !hasNew || hasExpired {
			t.Fatalf("expected 2 buckets (active-lease + new-win), got len=%d active=%v new=%v expired=%v",
				gotLen, hasActive, hasNew, hasExpired)
		}
	})
}

type scriptCall struct {
	sha  string
	keys []string
	args []any
}

type controllableScripter struct {
	mu           sync.Mutex
	err          error
	calls        []scriptCall
	finishOKCh   chan scriptCall
	admitCount   atomic.Int64
	finishCount  atomic.Int64
	refreshCount atomic.Int64
}

func newControllableScripter(initialErr error) *controllableScripter {
	return &controllableScripter{
		err:        initialErr,
		finishOKCh: make(chan scriptCall, 32),
	}
}

func (c *controllableScripter) setErr(err error) {
	c.mu.Lock()
	c.err = err
	c.mu.Unlock()
}

func (c *controllableScripter) evalScript(ctx context.Context, sha string, keys []string, args ...any) *redis.Cmd {
	cmd := redis.NewCmd(ctx)
	if ctx.Err() != nil {
		cmd.SetErr(ctx.Err())
		return cmd
	}

	c.mu.Lock()
	err := c.err
	call := scriptCall{sha: sha, keys: append([]string(nil), keys...), args: append([]any(nil), args...)}
	c.calls = append(c.calls, call)
	c.mu.Unlock()

	switch sha {
	case admitScr.Hash():
		c.admitCount.Add(1)
	case finishScr.Hash():
		c.finishCount.Add(1)
	case refreshScr.Hash():
		c.refreshCount.Add(1)
	}

	if err != nil {
		cmd.SetErr(err)
		return cmd
	}

	switch sha {
	case admitScr.Hash():
		scopes, _ := args[5].(int)
		windows := make([]any, scopes)
		for i := range scopes {
			rpm, _ := args[7+4*i].(int)
			tpm, _ := args[8+4*i].(int)
			windows[i] = int64(0)
			if rpm > 0 || tpm > 0 {
				windows[i] = int64(999999)
			}
		}
		starts := make([]any, len(keys)-2*scopes-2)
		for i := range starts {
			starts[i] = int64(0)
		}
		cmd.SetVal([]any{int64(0), "", int64(0), windows, starts})
	case finishScr.Hash():
		cmd.SetVal(int64(0))
		select {
		case c.finishOKCh <- call:
		default:
		}
	case refreshScr.Hash(), refreshRollingScr.Hash():
		// A live lease renews one member. Zero would drop it from the open set.
		cmd.SetVal(int64(1))
	default:
		cmd.SetVal(int64(0))
	}
	return cmd
}

func (c *controllableScripter) Eval(ctx context.Context, script string, keys []string, args ...any) *redis.Cmd {
	return c.evalScript(ctx, digest(script), keys, args...)
}

func (c *controllableScripter) EvalSha(ctx context.Context, sha1 string, keys []string, args ...any) *redis.Cmd {
	return c.evalScript(ctx, sha1, keys, args...)
}

func (c *controllableScripter) EvalRO(ctx context.Context, script string, keys []string, args ...any) *redis.Cmd {
	return c.Eval(ctx, script, keys, args...)
}

func (c *controllableScripter) EvalShaRO(ctx context.Context, sha1 string, keys []string, args ...any) *redis.Cmd {
	return c.EvalSha(ctx, sha1, keys, args...)
}

func (c *controllableScripter) ScriptExists(ctx context.Context, hashes ...string) *redis.BoolSliceCmd {
	cmd := redis.NewBoolSliceCmd(ctx)
	res := make([]bool, len(hashes))
	for i := range res {
		res[i] = true
	}
	cmd.SetVal(res)
	return cmd
}

// ScriptLoad answers with the digest Valkey would give: every script caches
// the first digest it loads, for all tests in the package.
func (c *controllableScripter) ScriptLoad(ctx context.Context, src string) *redis.StringCmd {
	cmd := redis.NewStringCmd(ctx)
	cmd.SetVal(digest(src))
	return cmd
}

func digest(src string) string {
	sum := sha1.Sum([]byte(src))
	return hex.EncodeToString(sum[:])
}

func TestValkeyStore_FailOpenRecoveryFinishNoOp(t *testing.T) {
	t.Parallel()
	discard := slog.New(slog.NewTextHandler(io.Discard, nil))
	scripter := newControllableScripter(errors.New("connection refused"))
	st := NewValkeyStore(scripter, nil, ValkeyOptions{
		FailMode:         FailOpen,
		Lease:            time.Second,
		FinishRetryDelay: 20 * time.Millisecond,
	}, discard)
	defer st.Close()

	scopes := []ScopeLimit{{Scope: "vk", ID: "vk-fo", TokensPerMinute: 100, MaxInFlight: 1}}

	// Admit bypasses under fail_open while Valkey is down.
	held, ref := st.Admit(context.Background(), "t1", "req-bypass", scopes, 50)
	if ref != nil {
		t.Fatalf("expected fail_open admission, got %+v", ref)
	}
	if !held.skipped {
		t.Fatal("expected fail_open admission to set held.skipped=true")
	}
	st.mu.Lock()
	openCount := len(st.open)
	st.mu.Unlock()
	if openCount != 0 {
		t.Fatalf("expected bypassed fail_open admission not to register open renewal slot, got %d", openCount)
	}

	// Simulate Valkey recovering before Finish runs.
	scripter.setErr(nil)
	st.mu.Lock()
	st.skipUntil = time.Time{}
	st.mu.Unlock()

	st.Finish(context.Background(), "t1", "req-bypass", scopes, 80, 0, held)
	if got := scripter.finishCount.Load(); got != 0 {
		t.Fatalf("expected 0 finish.lua calls for fail-open bypassed request after recovery, got %d", got)
	}

	// Normal request admitted after recovery must still call both admit.lua and finish.lua.
	held2, ref2 := st.Admit(context.Background(), "t1", "req-normal", scopes, 25)
	if ref2 != nil || held2.skipped {
		t.Fatalf("expected normal post-recovery admission, got held=%+v ref=%+v", held2, ref2)
	}
	st.Finish(context.Background(), "t1", "req-normal", scopes, 30, 0, held2)
	if got := scripter.finishCount.Load(); got != 1 {
		t.Fatalf("expected 1 finish.lua call for normal post-recovery request, got %d", got)
	}
}

func TestValkeyStore_FinishRetriesBoundedAndCleanShutdown(t *testing.T) {
	t.Parallel()
	discard := slog.New(slog.NewTextHandler(io.Discard, nil))
	scopes := []ScopeLimit{{Scope: "vk", ID: "vk-retry", MaxInFlight: 1}}

	t.Run("retries_after_delay_on_background_goroutine", func(t *testing.T) {
		t.Parallel()
		scripter := newControllableScripter(nil)
		st := NewValkeyStore(scripter, nil, ValkeyOptions{
			FailMode:         FailOpen,
			Lease:            time.Second,
			FinishRetryDelay: 25 * time.Millisecond,
		}, discard)
		defer st.Close()

		held, ref := st.Admit(context.Background(), "t1", "req-retry", scopes, 0)
		if ref != nil {
			t.Fatalf("unexpected refusal: %+v", ref)
		}

		// Fail initial Finish so it enqueues a bounded retry.
		scripter.setErr(errors.New("i/o timeout"))
		st.Finish(context.Background(), "t1", "req-retry", scopes, 40, 0, held)

		// Recover Valkey before FinishRetryDelay fires.
		scripter.setErr(nil)
		select {
		case call := <-scripter.finishOKCh:
			if len(call.args) < 2 || call.args[0] != held.member || call.args[1] != int64(40) {
				t.Fatalf("unexpected retry finish args: %+v", call.args)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for background finish retry")
		}

		st.mu.Lock()
		pending := len(st.retryPending)
		st.mu.Unlock()
		if pending != 0 {
			t.Fatalf("expected retry queue drained to 0, got %d", pending)
		}
	})

	t.Run("bounded_at_1024_pending_retries", func(t *testing.T) {
		t.Parallel()
		scripter := newControllableScripter(errors.New("connection refused"))
		st := NewValkeyStore(scripter, nil, ValkeyOptions{
			FailMode:         FailOpen,
			Lease:            time.Second,
			FinishRetryDelay: 10 * time.Second,
		}, discard)
		defer st.Close()

		const total = maxPendingFinishRetries + 100
		for i := range total {
			st.Finish(context.Background(), "t1", fmt.Sprintf("req-%d", i), scopes, 0, 0, Held{})
		}

		st.mu.Lock()
		pending := len(st.retryPending)
		lost := st.lostEnds
		st.mu.Unlock()

		if pending != maxPendingFinishRetries {
			t.Fatalf("expected pending retries capped at %d, got %d", maxPendingFinishRetries, pending)
		}
		if lost != 100 {
			t.Fatalf("expected 100 overflow retries counted as lostEnds, got %d", lost)
		}
	})

	t.Run("close_stops_pending_retries_cleanly", func(t *testing.T) {
		t.Parallel()
		scripter := newControllableScripter(errors.New("connection refused"))
		st := NewValkeyStore(scripter, nil, ValkeyOptions{
			FailMode:         FailOpen,
			Lease:            time.Second,
			FinishRetryDelay: 30 * time.Millisecond,
		}, discard)

		for i := range 5 {
			st.Finish(context.Background(), "t1", fmt.Sprintf("close-%d", i), scopes, 0, 0, Held{})
		}

		if err := st.Close(); err != nil {
			t.Fatalf("first Close: %v", err)
		}
		if err := st.Close(); err != nil {
			t.Fatalf("second Close: %v", err)
		}

		before := scripter.finishCount.Load()
		scripter.setErr(nil)
		time.Sleep(80 * time.Millisecond)
		if after := scripter.finishCount.Load(); after != before {
			t.Fatalf("expected no finish retries after Close(), before=%d after=%d", before, after)
		}
	})
}

func TestLimitsPlugin_EndRequestsReleasesValkeyLeases(t *testing.T) {
	t.Parallel()
	discard := slog.New(slog.NewTextHandler(io.Discard, nil))
	scripter := newControllableScripter(nil)
	vstore := NewValkeyStore(scripter, nil, ValkeyOptions{
		FailMode:         FailOpen,
		Lease:            time.Second,
		FinishRetryDelay: 25 * time.Millisecond,
	}, discard)

	p := NewWithStore(Config{
		Enabled: true,
		Backend: "valkey",
		Rules:   []ScopeRule{{Scope: "vk", MaxInFlight: 2}},
	}, "valkey", vstore, vstore, discard)
	defer p.Cleanup()

	bc := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
	hreq := &schemas.HTTPRequest{Headers: map[string]string{"x-bf-vk": "vk-valkey-drain"}}
	_, _ = p.HTTPTransportPreHook(bc, hreq)
	if _, sc, err := p.PreLLMHook(bc, &schemas.BifrostRequest{RequestType: schemas.ChatCompletionRequest}); err != nil || sc != nil {
		t.Fatalf("PreLLMHook: sc=%+v err=%v", sc, err)
	}

	vstore.mu.Lock()
	openBefore := len(vstore.open)
	vstore.mu.Unlock()
	if openBefore != 1 {
		t.Fatalf("expected 1 open Valkey lease before drain, got %d", openBefore)
	}

	n, err := p.EndRequests(context.Background())
	if err != nil || n != 1 {
		t.Fatalf("EndRequests: got n=%d err=%v, want n=1 err=nil", n, err)
	}
	if scripter.finishCount.Load() != 1 {
		t.Fatalf("expected EndRequests to execute finish.lua on ValkeyStore, got %d calls", scripter.finishCount.Load())
	}
	vstore.mu.Lock()
	openAfter := len(vstore.open)
	vstore.mu.Unlock()
	if openAfter != 0 {
		t.Fatalf("expected 0 open Valkey leases after drain, got %d", openAfter)
	}
}

func TestToMicroUSD(t *testing.T) {
	t.Parallel()
	nan := math.NaN()
	for usd, want := range map[float64]int64{
		0: 0, -1: 0, nan: 0, math.Inf(1): 0,
		1e-12: 1, 4e-7: 1, 1.4e-6: 1, 1.6e-6: 2, 0.25: 250_000, 1e12: maxMicroUSD,
	} {
		if got := toMicroUSD(usd); got != want {
			t.Errorf("toMicroUSD(%v) = %d, want %d", usd, got, want)
		}
	}
}

func TestValkeyStore_FinishReportsDroppedCharge(t *testing.T) {
	t.Parallel()
	scripter := newControllableScripter(nil)
	st := NewValkeyStore(scripter, nil, ValkeyOptions{FailMode: FailOpen}, slog.New(slog.DiscardHandler))
	defer st.Close()
	scopes := []ScopeLimit{{Scope: "vk", ID: "k", Windows: []WindowLimit{{Window: WindowDay, LimitMicroUSD: 100}}}}

	held, _ := st.Admit(context.Background(), "t", "ok", scopes, 0)
	if _, charged := st.Finish(context.Background(), "t", "ok", scopes, 0, 10, held); !charged {
		t.Fatal("charge reported dropped while Valkey answered")
	}
	held, _ = st.Admit(context.Background(), "t", "down", scopes, 0)
	scripter.setErr(errors.New("i/o timeout"))
	if _, charged := st.Finish(context.Background(), "t", "down", scopes, 0, 10, held); charged {
		t.Fatal("charge reported recorded while Valkey was unreachable")
	}
}
