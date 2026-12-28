package limits

import (
	"context"
	"errors"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestPostgresStore_LiveAdmissionSettlementAndLease(t *testing.T) {
	dsn := os.Getenv("O2ROUTER_TEST_POSTGRES_DSN")
	if dsn == "" {
		dsn = os.Getenv("TEST_POSTGRES_DSN")
	}
	if dsn == "" {
		t.Skip("O2ROUTER_TEST_POSTGRES_DSN is not set")
	}
	schema := "limits_test_" + strconv.FormatInt(time.Now().UnixNano(), 36)
	conn, err := pgx.Connect(t.Context(), dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_, _ = conn.Exec(ctx, "DROP SCHEMA "+schema+" CASCADE")
		_ = conn.Close(ctx)
	})
	if _, err := conn.Exec(t.Context(), "CREATE SCHEMA "+schema); err != nil {
		t.Fatal(err)
	}

	store, err := NewPostgresStore(t.Context(), PostgresOptions{
		DSN: dsn, Schema: schema, QueryTimeout: 5 * time.Second, ConnectTimeout: 5 * time.Second,
		Lease: 300 * time.Millisecond, MaxHold: time.Minute, Span: 61 * time.Second, Burst: 11 * time.Second,
		FailMode: FailClosed,
	}, discardLog())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })

	burstScope := []ScopeLimit{{Scope: "vk", ID: "burst", RequestsPerMinute: 61}}
	var mu sync.Mutex
	okN := 0
	var wg sync.WaitGroup
	for i := range 16 {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			held, ref := store.Admit(t.Context(), "t", "c"+strconv.Itoa(i), burstScope, 0)
			if ref == nil {
				mu.Lock()
				okN++
				mu.Unlock()
				_, _ = store.Finish(t.Context(), "t", "c"+strconv.Itoa(i), burstScope, 0, 0, held)
			}
		}(i)
	}
	wg.Wait()
	if okN != 11 {
		t.Fatalf("admitted %d of 16 inside the 11s burst, want 11", okN)
	}

	budgetScope := []ScopeLimit{{Scope: "vk", ID: "budget", Windows: []WindowLimit{{
		Window: WindowHour, LimitMicroUSD: 100_000,
	}}}}
	held, ref := store.AdmitBudget(t.Context(), "t", "budget", budgetScope, 0, 60_000)
	if ref != nil {
		t.Fatal(ref)
	}
	if _, ref := store.AdmitBudget(t.Context(), "t", "budget-2", budgetScope, 0, 60_000); ref == nil || ref.Kind != KindBudget {
		t.Fatalf("second reservation = %+v, want budget", ref)
	}
	if _, ok := store.Finish(t.Context(), "t", "budget", budgetScope, 0, 10_000, held); !ok {
		t.Fatal("finish did not charge")
	}
	alerts, ok := store.Finish(t.Context(), "t", "budget", budgetScope, 0, 10_000, held)
	if !ok || len(alerts) != 0 {
		t.Fatalf("replay finish = %v %v", alerts, ok)
	}
	if _, ref := store.AdmitBudget(t.Context(), "t", "budget-3", budgetScope, 0, 60_000); ref != nil {
		t.Fatalf("reservation was not released by finish: %+v", ref)
	}

	leaseScope := []ScopeLimit{{Scope: "vk", ID: "lease", MaxInFlight: 1}}
	held, ref = store.Admit(t.Context(), "t", "lease", leaseScope, 0)
	if ref != nil {
		t.Fatal(ref)
	}
	if _, ref := store.Admit(t.Context(), "t", "lease-2", leaseScope, 0); ref == nil {
		t.Fatal("second lease was admitted")
	}
	time.Sleep(500 * time.Millisecond)
	if _, ref := store.Admit(t.Context(), "t", "lease-3", leaseScope, 0); ref != nil {
		t.Fatalf("expired lease still blocked admission: %+v", ref)
	}
	_ = held

	milli, _, _, _, err := store.ObserveUpstream429(t.Context(), "openai", "gpt-4o", time.Now())
	if err != nil || milli != 500 {
		t.Fatalf("observe = %d %v", milli, err)
	}
	other, err := NewPostgresStore(t.Context(), PostgresOptions{
		DSN: dsn, Schema: schema, QueryTimeout: 5 * time.Second, ConnectTimeout: 5 * time.Second,
	}, discardLog())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = other.Close() })
	seen, _, _, _, err := other.HeadroomMilli(t.Context(), "openai", "gpt-4o", time.Now())
	if err != nil || seen != 500 {
		t.Fatalf("shared headroom = %d %v", seen, err)
	}
}

func TestHoldOutlivesTheRollingWindow(t *testing.T) {
	t.Parallel()
	now := time.Unix(1_700_000_000, 0)
	s := &PostgresStore{spanSec: 61, maxHold: 30 * time.Minute, timeout: 2 * time.Second}
	floor := s.holdFloor(now)
	if now.Unix()-70 <= floor {
		t.Fatal("a request that outlived the minute can lose its hold")
	}
	if now.Unix()-int64((40*time.Minute)/time.Second) > floor {
		t.Fatal("an abandoned hold is kept past max_hold and the finish retry")
	}
}

func TestStaleHoldDeleteDoesNotRequireALease(t *testing.T) {
	t.Parallel()
	q, err := newPGSQL("o2router_limits")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(q.deleteStaleHolds, "NOT EXISTS") {
		t.Fatal("hold deletion still requires a live lease")
	}
	for _, stmt := range []string{q.pruneSettle, q.pruneBuckets, q.pruneHolds, q.pruneLeases, q.pruneWindows, q.pruneReserve} {
		if !strings.Contains(stmt, "LIMIT 256") || !strings.Contains(stmt, "clock_timestamp()") {
			t.Fatalf("prune = %s", stmt)
		}
	}
	if !strings.Contains(q.pruneWindows, "floor(") {
		t.Fatalf("window prune rounds the clock: %s", q.pruneWindows)
	}
}

func TestCallerDeadlineDoesNotDegradePostgres(t *testing.T) {
	t.Parallel()
	scopes := []ScopeLimit{{Scope: "vk", ID: "a", TokensPerMinute: 10}}
	s := &PostgresStore{failMode: FailOpen}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, ref := s.failAdmit(ctx, "t", "a", scopes, 0, context.DeadlineExceeded); ref != nil {
		t.Fatalf("fail open refusal = %+v", ref)
	}
	if s.Degraded() || s.ErrorsTotal() != 0 || s.unavailable() {
		t.Fatalf("caller deadline degraded=%v errors=%d down=%v", s.Degraded(), s.ErrorsTotal(), s.unavailable())
	}
	s2 := &PostgresStore{failMode: FailClosed, connectTimeout: time.Second}
	if _, ref := s2.failAdmit(t.Context(), "t", "a", scopes, 0, context.DeadlineExceeded); ref == nil || ref.Kind != KindUnavailable {
		t.Fatalf("query timeout refusal = %+v", ref)
	}
	if !s2.Degraded() || s2.ErrorsTotal() == 0 || !s2.unavailable() {
		t.Fatal("a query timeout was not recorded")
	}
}

func TestProbeSchemaHonorsBackoffUnderTheLock(t *testing.T) {
	t.Parallel()
	s := &PostgresStore{connectTimeout: time.Second}
	s.schemaRetryAt.Store(time.Now().Add(time.Minute).UnixNano())
	probed := false
	s.schemaProbe = func(context.Context) error {
		probed = true
		return nil
	}
	if err := s.probeSchema(t.Context()); !errors.Is(err, errPostgresDown) {
		t.Fatal(err)
	}
	if probed {
		t.Fatal("probe ran during the backoff")
	}
}

func TestPoolWaitDoesNotMarkTheServerDown(t *testing.T) {
	t.Parallel()
	s := &PostgresStore{connectTimeout: time.Second}
	err := poolBusy(context.DeadlineExceeded)
	if serverUnreachable(err) {
		t.Fatal("a pool wait looked like a down server")
	}
	if s.retryAdmit(t.Context(), err) {
		t.Fatal("a pool wait was retried")
	}
	if s.unavailable() {
		t.Fatal("a pool wait armed the gate")
	}
}

func TestWaitSchemaTakesOverAFreeLock(t *testing.T) {
	t.Parallel()
	s := &PostgresStore{connectTimeout: 3 * time.Second}
	s.schemaProbe = func(context.Context) error { return nil }
	start := time.Now()
	if err := s.waitSchema(t.Context()); err != nil {
		t.Fatal(err)
	}
	if time.Since(start) > 200*time.Millisecond {
		t.Fatalf("waiter blocked for %s with the lock free", time.Since(start))
	}
	if !s.schemaReady.Load() {
		t.Fatal("waiter did not probe")
	}
}

func TestMergeChargesKeepsAScopeWhoseHoldWasDeleted(t *testing.T) {
	t.Parallel()
	kept := []memCharge{
		{Scope: "global", ID: "g", Sec: 1, Tier: bucketFlat, Tok: 10},
		{Scope: "vk", ID: "a", Sec: 1, Tier: bucketFlat, Tok: 10},
	}
	deleted := []memCharge{{Scope: "vk", ID: "a", Sec: 1, Tier: bucketReserved, Tok: 99}}
	got := mergeCharges(kept, deleted)
	if len(got) != 2 || got[0].Scope != "global" || got[0].Tok != 10 || got[1].Tier != bucketReserved || got[1].Tok != 99 {
		t.Fatalf("merged = %+v", got)
	}
}

func TestRefreshCallerDeadlineDoesNotDegrade(t *testing.T) {
	t.Parallel()
	s := &PostgresStore{connectTimeout: time.Second, timeout: time.Second}
	ctx, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancel()
	scopes := []ScopeLimit{{Scope: "vk", ID: "a", MaxInFlight: 1}}
	if !s.Refresh(ctx, "t", Held{member: "m"}, scopes) {
		t.Fatal("a caller deadline stopped renewal")
	}
	if s.Degraded() || s.ErrorsTotal() != 0 || s.unavailable() {
		t.Fatalf("deadline degraded=%v errors=%d down=%v", s.Degraded(), s.ErrorsTotal(), s.unavailable())
	}
}

func TestAcquireTimeoutIsPoolBusy(t *testing.T) {
	t.Parallel()
	err := classifyAcquireErr(context.Background(), context.DeadlineExceeded, 4, 4, 2*time.Second, 2*time.Second, 2*time.Second)
	if !errors.Is(err, errPoolBusy) || serverUnreachable(err) {
		t.Fatalf("full pool = %v", err)
	}
	// A 2s probe of a hung server is an outage even when the store budget is 5s.
	err = classifyAcquireErr(context.Background(), context.DeadlineExceeded, 0, 4, 2*time.Second, 2*time.Second, 5*time.Second)
	if errors.Is(err, errPoolBusy) || !serverUnreachable(err) {
		t.Fatalf("hung probe = %v", err)
	}
	// A 150ms store timeout is the whole budget, not a shortened probe.
	err = classifyAcquireErr(context.Background(), context.DeadlineExceeded, 0, 4, 150*time.Millisecond, 150*time.Millisecond, 150*time.Millisecond)
	if errors.Is(err, errPoolBusy) || !serverUnreachable(err) {
		t.Fatalf("short store timeout = %v", err)
	}
	// callerBudget measures a matching deadline a little under the store timeout.
	synctest.Test(t, func(t *testing.T) {
		matched, stop := context.WithTimeout(context.Background(), 150*time.Millisecond)
		defer stop()
		time.Sleep(2 * time.Millisecond)
		effective := callerBudget(matched, 150*time.Millisecond)
		err := classifyAcquireErr(matched, context.DeadlineExceeded, 0, 4, effective, effective, 150*time.Millisecond)
		if effective+acquireBudgetSlack < 150*time.Millisecond {
			t.Fatalf("matching deadline was %s under the store timeout", 150*time.Millisecond-effective)
		}
		if errors.Is(err, errPoolBusy) || !serverUnreachable(err) {
			t.Fatalf("matching deadline effective=%s err=%v", effective, err)
		}
	})
	// The pool freed 100ms ago. The server has not had time to answer.
	err = classifyAcquireErr(context.Background(), context.DeadlineExceeded, 3, 4, 100*time.Millisecond, 2*time.Second, 2*time.Second)
	if !errors.Is(err, errPoolBusy) {
		t.Fatalf("just freed = %v", err)
	}
	// The caller left 50ms of a 2s budget.
	err = classifyAcquireErr(context.Background(), context.DeadlineExceeded, 0, 4, 50*time.Millisecond, 50*time.Millisecond, 2*time.Second)
	if !errors.Is(err, errPoolBusy) {
		t.Fatalf("shortened caller = %v", err)
	}
	// Five milliseconds of a 50ms budget is contention. The slack is half that budget.
	err = classifyAcquireErr(context.Background(), context.DeadlineExceeded, 0, 1, 5*time.Millisecond, 5*time.Millisecond, 50*time.Millisecond)
	if !errors.Is(err, errPoolBusy) {
		t.Fatalf("5ms of 50ms = %v", err)
	}
	err = classifyAcquireErr(context.Background(), context.DeadlineExceeded, 0, 1, 49*time.Millisecond, 49*time.Millisecond, 50*time.Millisecond)
	if errors.Is(err, errPoolBusy) || !serverUnreachable(err) {
		t.Fatalf("50ms budget = %v", err)
	}
	refused := &net.OpError{Op: "dial", Err: errors.New("connect: connection refused")}
	err = classifyAcquireErr(context.Background(), refused, 0, 4, 2*time.Second, 2*time.Second, 2*time.Second)
	if errors.Is(err, errPoolBusy) || !serverUnreachable(err) {
		t.Fatalf("refused dial = %v", err)
	}
	gone, stop := context.WithCancel(context.Background())
	stop()
	err = classifyAcquireErr(gone, context.DeadlineExceeded, 4, 4, 2*time.Second, 2*time.Second, 2*time.Second)
	if errors.Is(err, errPoolBusy) {
		t.Fatal("a cancelled caller was classified as pool contention")
	}
}

func TestReadyStaysFalseWhileSchemaIsBlocked(t *testing.T) {
	t.Parallel()
	s, dials, _ := storeWithBlockedDial(t, 1, 50*time.Millisecond)
	s.degraded.Store(true)
	s.schemaRetryAt.Store(time.Now().Add(time.Minute).UnixNano())
	if s.ready(context.Background()) || !s.Degraded() || dials.Load() != 0 {
		t.Fatal("schema backoff was treated as a healthy server")
	}
}

func TestReadyFollowsTheOutageGate(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		s, _, started := storeWithBlockedDial(t, 1, 2*time.Second)
		holdPoolSlot(t, s, started)
		s.schemaReady.Store(true)
		ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
		defer cancel()
		got := make(chan bool, 1)
		go func() { got <- s.ready(ctx) }()
		synctest.Wait()
		s.armDown()
		if <-got {
			t.Fatal("ready while the gate is refusing traffic")
		}
	})
}

func TestReadyStaysFalseWhileDegraded(t *testing.T) {
	t.Parallel()
	s, _, started := storeWithBlockedDial(t, 1, 2*time.Second)
	holdPoolSlot(t, s, started)
	s.schemaReady.Store(true)
	s.degraded.Store(true)
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
	defer cancel()
	if s.ready(ctx) || !s.Degraded() {
		t.Fatal("an inconclusive probe reported ready while degraded")
	}
}

func TestReadyShortProbeOnAHealthyPoolStaysReady(t *testing.T) {
	t.Parallel()
	s, _, started := storeWithBlockedDial(t, 1, 2*time.Second)
	holdPoolSlot(t, s, started)
	s.schemaReady.Store(true)
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
	defer cancel()
	if !s.ready(ctx) || s.Degraded() || s.unavailable() {
		t.Fatal("a short probe failed a healthy store")
	}
}

func TestReadyMatchingShortTimeoutRecordsTheOutage(t *testing.T) {
	t.Parallel()
	s, _, started := storeWithBlockedDial(t, 1, 150*time.Millisecond)
	holdPoolSlot(t, s, started)
	s.schemaReady.Store(true)
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	start := time.Now()
	ready := s.ready(ctx)
	if ready || time.Since(start) < 80*time.Millisecond || !s.Degraded() || !s.unavailable() || s.ErrorsTotal() == 0 {
		t.Fatalf("ready=%v after %s degraded=%v down=%v errors=%d", ready, time.Since(start), s.Degraded(), s.unavailable(), s.ErrorsTotal())
	}
}

func TestReadyPingSkippedOnlyBelowTheQueryBudget(t *testing.T) {
	t.Parallel()
	if readyPingSkipped(180*time.Millisecond, 150*time.Millisecond) {
		t.Fatal("180ms covers a 150ms query budget")
	}
	if !readyPingSkipped(150*time.Millisecond, 2*time.Second) {
		t.Fatal("150ms of a 2s budget should skip the ping")
	}
	if readyPingSkipped(250*time.Millisecond, 2*time.Second) {
		t.Fatal("250ms is enough to ping")
	}
	if !readyPingSkipped(90*time.Millisecond, 150*time.Millisecond) {
		t.Fatal("90ms of a 150ms budget should skip the ping")
	}
	synctest.Test(t, func(t *testing.T) {
		matched, stop := context.WithTimeout(context.Background(), 150*time.Millisecond)
		time.Sleep(2 * time.Millisecond)
		left := callerBudget(matched, 150*time.Millisecond)
		stop()
		if readyPingSkipped(left, 150*time.Millisecond) {
			t.Fatalf("matching deadline %s skipped the ping", left)
		}
	})
}

func storeWithBlockedDial(t *testing.T, maxConns int32, queryTimeout time.Duration) (*PostgresStore, *atomic.Int32, <-chan struct{}) {
	t.Helper()
	var dials atomic.Int32
	started := make(chan struct{})
	cfg, err := pgxpool.ParseConfig("postgres://limits@127.0.0.1:1/limits?sslmode=disable")
	if err != nil {
		t.Fatal(err)
	}
	cfg.MaxConns = maxConns
	cfg.MinConns = 0
	cfg.HealthCheckPeriod = time.Hour
	cfg.ConnConfig.DialFunc = func(ctx context.Context, _, _ string) (net.Conn, error) {
		if dials.Add(1) == 1 {
			close(started)
		}
		<-ctx.Done()
		return nil, ctx.Err()
	}
	pool, err := pgxpool.NewWithConfig(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	return &PostgresStore{pool: pool, connectTimeout: time.Second, timeout: queryTimeout}, &dials, started
}

// holdPoolSlot takes the only connection and keeps it until the test ends.
// The next acquire waits on the pool instead of dialing.
func holdPoolSlot(t *testing.T, s *PostgresStore, started <-chan struct{}) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = s.acquire(ctx)
	}()
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		cancel()
		<-done
		t.Fatal("dial did not start")
	}
	t.Cleanup(func() {
		cancel()
		<-done
	})
}

func TestReadyProbeRecordsAHungDial(t *testing.T) {
	t.Parallel()
	s := &PostgresStore{connectTimeout: time.Second}
	late, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancel()
	s.noteReadyFailure(late, context.DeadlineExceeded)
	if !s.Degraded() || s.ErrorsTotal() == 0 || !s.unavailable() {
		t.Fatalf("hung probe degraded=%v errors=%d down=%v", s.Degraded(), s.ErrorsTotal(), s.unavailable())
	}
	busy := &PostgresStore{connectTimeout: time.Second}
	busy.noteReadyFailure(late, poolBusy(context.DeadlineExceeded))
	if busy.Degraded() || busy.ErrorsTotal() != 0 || busy.unavailable() {
		t.Fatal("a full pool failed readiness as a down server")
	}
}

func TestAdmissionKeepsTheTierAfterTheHoldIsGone(t *testing.T) {
	t.Parallel()
	plans := []admitPlan{{tier: bucketReserved, addReq: 1, addTok: 10}}
	charges := admissionCharges([]ScopeLimit{{Scope: "vk", ID: "late"}}, plans, 10)
	if len(charges) != 1 || charges[0].Tier != bucketReserved || charges[0].Tok != 10 || charges[0].Sec != 10 {
		t.Fatalf("charges = %+v", charges)
	}
}

func TestPressureOutageIsRecorded(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	store, err := NewPostgresStore(ctx, PostgresOptions{
		DSN:            "postgres://o2router:s3cret@127.0.0.1:1/limits?sslmode=disable",
		ConnectTimeout: 200 * time.Millisecond, QueryTimeout: 200 * time.Millisecond,
	}, discardLog())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	store.schemaReady.Store(true)
	store.noteOK()
	store.errors.Store(0)
	if _, _, _, _, _, err := store.readPressure(t.Context(), "openai", "gpt"); err == nil {
		t.Fatal("expected the headroom read to fail")
	}
	if store.ErrorsTotal() == 0 || !store.Degraded() || !store.unavailable() {
		t.Fatalf("read errors=%d degraded=%v down=%v", store.ErrorsTotal(), store.Degraded(), store.unavailable())
	}
	store.noteOK()
	store.errors.Store(0)
	if _, _, _, _, err := store.writePressure(t.Context(), "openai", "gpt", time.Now(), true); err == nil {
		t.Fatal("expected the headroom write to fail")
	}
	if store.ErrorsTotal() == 0 || !store.Degraded() || !store.unavailable() {
		t.Fatalf("write errors=%d degraded=%v down=%v", store.ErrorsTotal(), store.Degraded(), store.unavailable())
	}
}

func TestDownServerDoesNotStartAdmission(t *testing.T) {
	t.Parallel()
	s := &PostgresStore{failMode: FailClosed, connectTimeout: time.Second, timeout: 2 * time.Second}
	s.schemaReady.Store(true)
	s.armDown()
	start := time.Now()
	_, ref := s.Admit(t.Context(), "t", "a", []ScopeLimit{{Scope: "vk", ID: "a", TokensPerMinute: 10}}, 1)
	if time.Since(start) > 200*time.Millisecond {
		t.Fatalf("admission waited %s on a down server", time.Since(start))
	}
	if ref == nil || ref.Kind != KindUnavailable {
		t.Fatalf("refusal = %+v", ref)
	}
}

func TestTimedOutAdmitDoesNotRetry(t *testing.T) {
	t.Parallel()
	s := &PostgresStore{connectTimeout: 3 * time.Second}
	if s.retryAdmit(t.Context(), context.DeadlineExceeded) {
		t.Fatal("a timeout started a second attempt")
	}
	if !s.unavailable() {
		t.Fatal("timeout did not pause admissions")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	s2 := &PostgresStore{connectTimeout: 3 * time.Second}
	if s2.retryAdmit(ctx, context.DeadlineExceeded) {
		t.Fatal("a cancelled caller retried")
	}
	if s2.unavailable() {
		t.Fatal("a cancelled caller paused healthy admissions")
	}
}

func TestCancelledProbeDoesNotBackOff(t *testing.T) {
	t.Parallel()
	if probeArmsBackoff(context.Canceled, context.Canceled) {
		t.Fatal("cancel started backoff")
	}
	if probeArmsBackoff(context.DeadlineExceeded, context.DeadlineExceeded) {
		t.Fatal("caller deadline started backoff")
	}
	if !probeArmsBackoff(nil, context.DeadlineExceeded) {
		t.Fatal("connect timeout did not start backoff")
	}
	if !probeArmsBackoff(nil, &pgconn.PgError{Code: "42501"}) {
		t.Fatal("permanent schema error did not start backoff")
	}
}

func TestFatalSchemaErrorReleasesWaiters(t *testing.T) {
	t.Parallel()
	s := &PostgresStore{connectTimeout: time.Second}
	started := make(chan struct{})
	release := make(chan struct{})
	var probes atomic.Int32
	s.schemaProbe = func(context.Context) error {
		if probes.Add(1) == 1 {
			close(started)
			<-release
		}
		return &pgconn.PgError{Code: "42501"}
	}
	first := make(chan error, 1)
	go func() { first <- s.ensureSchema(context.Background()) }()
	<-started
	second := make(chan error, 1)
	go func() { second <- s.ensureSchema(context.Background()) }()
	time.Sleep(15 * time.Millisecond)
	close(release)
	if err := <-first; !schemaFatal(err) {
		t.Fatal(err)
	}
	if err := <-second; !errors.Is(err, errPostgresDown) {
		t.Fatal(err)
	}
	if probes.Load() != 1 {
		t.Fatalf("probes = %d", probes.Load())
	}
}

func TestReadyDeadlineDuringSchemaDoesNotArmTheGate(t *testing.T) {
	t.Parallel()
	s, dials, _ := storeWithBlockedDial(t, 1, time.Second)
	s.schemaProbe = func(context.Context) error {
		time.Sleep(40 * time.Millisecond)
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Millisecond)
	defer cancel()
	ready := s.ready(ctx)
	if ready || s.Degraded() || s.unavailable() || s.ErrorsTotal() != 0 || dials.Load() != 0 || !s.schemaReady.Load() {
		t.Fatalf("ready=%v degraded=%v down=%v errors=%d dials=%d schema=%v", ready, s.Degraded(), s.unavailable(), s.ErrorsTotal(), dials.Load(), s.schemaReady.Load())
	}
}

func TestReadyMatchingShortDeadlineRecovers(t *testing.T) {
	store, _, _ := openLiveStore(t, PostgresOptions{
		MaxConns: 2, QueryTimeout: 150 * time.Millisecond, ConnectTimeout: time.Second,
	})
	store.degraded.Store(true)
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	ready := store.ready(ctx)
	if !ready || store.Degraded() || store.unavailable() {
		t.Fatalf("ready=%v degraded=%v down=%v", ready, store.Degraded(), store.unavailable())
	}
}

func TestWaitSchemaSeesFailedProbe(t *testing.T) {
	t.Parallel()
	s := &PostgresStore{connectTimeout: 3 * time.Second}
	s.schemaRetryAt.Store(time.Now().Add(time.Minute).UnixNano())
	start := time.Now()
	err := s.waitSchema(t.Context())
	if !errors.Is(err, errPostgresDown) {
		t.Fatal(err)
	}
	if time.Since(start) > 200*time.Millisecond {
		t.Fatalf("waiter blocked for %s after the probe failed", time.Since(start))
	}
}

func TestCloseStopsPendingRetries(t *testing.T) {
	t.Parallel()
	s := &PostgresStore{timeout: 2 * time.Second}
	for range 8 {
		s.retries = append(s.retries, finishRetry{held: Held{member: "m"}, deadline: time.Now().Add(time.Minute)})
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	start := time.Now()
	s.drainRetries(ctx)
	if time.Since(start) > 200*time.Millisecond {
		t.Fatalf("drain took %s after stop", time.Since(start))
	}
}

func TestRefreshErrorKeepsTheLease(t *testing.T) {
	t.Parallel()
	s := &PostgresStore{connectTimeout: time.Second, timeout: 2 * time.Second}
	s.armDown()
	if !s.Refresh(t.Context(), "t", Held{member: "m"}, []ScopeLimit{{Scope: "vk", ID: "a", MaxInFlight: 1}}) {
		t.Fatal("a down server stopped renewal")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	store, err := NewPostgresStore(ctx, PostgresOptions{
		DSN:            "postgres://o2router:s3cret@127.0.0.1:1/limits?sslmode=disable",
		ConnectTimeout: 200 * time.Millisecond, QueryTimeout: 200 * time.Millisecond,
	}, discardLog())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	store.downUntil.Store(0)
	start := time.Now()
	if !store.Refresh(t.Context(), "t", Held{member: "m"}, []ScopeLimit{{Scope: "vk", ID: "a", MaxInFlight: 1}}) {
		t.Fatal("a query error stopped renewal")
	}
	if time.Since(start) > time.Second {
		t.Fatalf("refresh took %s", time.Since(start))
	}
}

func TestClipRouteKeepsUTF8(t *testing.T) {
	t.Parallel()
	name := strings.Repeat("a", 127) + "€"
	got := clipRoute(name)
	if !utf8.ValidString(got) || strings.Contains(got, "€") {
		t.Fatalf("clip = %q", got)
	}
	if clipRoute(strings.Repeat("a", 128)) != strings.Repeat("a", 128) {
		t.Fatal("ascii clip changed a 128-byte name")
	}
}

func openLiveStore(t *testing.T, opts PostgresOptions) (*PostgresStore, *pgx.Conn, string) {
	t.Helper()
	dsn := os.Getenv("O2ROUTER_TEST_POSTGRES_DSN")
	if dsn == "" {
		dsn = os.Getenv("TEST_POSTGRES_DSN")
	}
	if dsn == "" {
		t.Skip("O2ROUTER_TEST_POSTGRES_DSN is not set")
	}
	schema := "limits_test_" + strconv.FormatInt(time.Now().UnixNano(), 36)
	conn, err := pgx.Connect(t.Context(), dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_, _ = conn.Exec(ctx, "DROP SCHEMA "+schema+" CASCADE")
		_ = conn.Close(ctx)
	})
	if _, err := conn.Exec(t.Context(), "CREATE SCHEMA "+schema); err != nil {
		t.Fatal(err)
	}
	opts.DSN = dsn
	opts.Schema = schema
	if opts.FailMode == "" {
		opts.FailMode = FailClosed
	}
	// Schema setup must not use the short budget the test is about to exercise.
	queryTimeout := opts.QueryTimeout
	connectTimeout := opts.ConnectTimeout
	if opts.QueryTimeout > 0 && opts.QueryTimeout < 2*time.Second {
		opts.QueryTimeout = 2 * time.Second
	}
	if opts.ConnectTimeout > 0 && opts.ConnectTimeout < 2*time.Second {
		opts.ConnectTimeout = 2 * time.Second
	}
	store, err := NewPostgresStore(t.Context(), opts, discardLog())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	if queryTimeout > 0 {
		store.timeout = queryTimeout
	}
	if connectTimeout > 0 {
		store.connectTimeout = connectTimeout
	}
	if !store.schemaReady.Load() {
		t.Fatal("postgres schema was not ready")
	}
	return store, conn, schema
}

func TestPostgresStore_LateFinishChargesEveryScope(t *testing.T) {
	store, conn, schema := openLiveStore(t, PostgresOptions{
		QueryTimeout: 5 * time.Second, ConnectTimeout: 5 * time.Second,
	})
	scopes := []ScopeLimit{
		{Scope: "global", ID: "g", TokensPerMinute: 1000},
		{Scope: "vk", ID: "a", TokensPerMinute: 1000},
	}
	held, ref := store.Admit(t.Context(), "t", "long", scopes, 10)
	if ref != nil {
		t.Fatal(ref)
	}
	table := pgx.Identifier{schema, "o2router_limits_hold"}.Sanitize()
	tag, err := conn.Exec(t.Context(), "DELETE FROM "+table+" WHERE scope = $1 AND member = $2", "global", held.member)
	if err != nil {
		t.Fatal(err)
	}
	if tag.RowsAffected() != 1 {
		t.Fatalf("deleted %d global holds", tag.RowsAffected())
	}
	if _, ok := store.Finish(t.Context(), "t", "long", scopes, 5000, 0, held); !ok {
		t.Fatal("finish did not charge")
	}
	if _, ref := store.Admit(t.Context(), "t", "g2", scopes[:1], 10); ref == nil || ref.Kind != KindTokens {
		t.Fatalf("global after a deleted hold = %+v", ref)
	}
	if _, ref := store.Admit(t.Context(), "t", "a2", scopes[1:], 10); ref == nil || ref.Kind != KindTokens {
		t.Fatalf("vk after the surviving hold = %+v", ref)
	}
}

func TestPostgresStore_AcquireTimeoutDoesNotArmTheGate(t *testing.T) {
	store, _, _ := openLiveStore(t, PostgresOptions{
		MaxConns: 1, QueryTimeout: 300 * time.Millisecond, ConnectTimeout: 2 * time.Second,
	})
	hold, err := store.pool.Acquire(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	store.queries.Store(1)
	t.Cleanup(func() {
		store.queries.Store(0)
		hold.Release()
	})
	start := time.Now()
	_, err = store.acquire(t.Context())
	if !errors.Is(err, errPoolBusy) {
		t.Fatalf("acquire = %v", err)
	}
	if time.Since(start) > time.Second {
		t.Fatalf("acquire took %s", time.Since(start))
	}
	if store.unavailable() || store.Degraded() {
		t.Fatal("waiting for a pool connection marked postgres down")
	}
}
