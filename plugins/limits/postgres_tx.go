package limits

import (
	"context"
	"errors"
	"fmt"
	"net"
	"slices"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

func (s *PostgresStore) ensureSchema(ctx context.Context) error {
	if s.schemaReady.Load() {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if until := s.schemaRetryAt.Load(); until > time.Now().UnixNano() {
		return errPostgresDown
	}
	if !s.schemaMu.TryLock() {
		return s.waitSchema(ctx)
	}
	defer s.schemaMu.Unlock()
	return s.probeSchema(ctx)
}

func (s *PostgresStore) probeSchema(ctx context.Context) error {
	if s.schemaReady.Load() {
		return nil
	}
	if until := s.schemaRetryAt.Load(); until > time.Now().UnixNano() {
		return errPostgresDown
	}
	var err error
	if s.schemaProbe != nil {
		err = s.schemaProbe(ctx)
	} else {
		pctx, cancel := context.WithTimeout(ctx, s.connectTimeout)
		defer cancel()
		err = s.bootstrap(pctx)
	}
	if err == nil {
		s.schemaReady.Store(true)
		s.schemaRetryAt.Store(0)
		return nil
	}
	if !probeArmsBackoff(ctx.Err(), err) {
		return err
	}
	s.schemaRetryAt.Store(time.Now().Add(s.connectTimeout).UnixNano())
	return err
}

// probeArmsBackoff reports whether a failed schema probe should pause other
// callers. A permanent schema error pauses too, so later admissions do not
// each take the lock and probe again. The caller's own cancel or deadline must not.
func probeArmsBackoff(caller, err error) bool {
	if err == nil {
		return false
	}
	if caller != nil && (errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)) {
		return false
	}
	return true
}

func (s *PostgresStore) waitSchema(ctx context.Context) error {
	timer := time.NewTimer(s.connectTimeout)
	defer timer.Stop()
	tick := time.NewTicker(5 * time.Millisecond)
	defer tick.Stop()
	for {
		if s.schemaReady.Load() {
			return nil
		}
		if until := s.schemaRetryAt.Load(); until > time.Now().UnixNano() {
			return errPostgresDown
		}
		if s.schemaMu.TryLock() {
			err := s.probeSchema(ctx)
			s.schemaMu.Unlock()
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-timer.C:
			if s.schemaReady.Load() {
				return nil
			}
			return errPostgresDown
		case <-tick.C:
		}
	}
}

func (s *PostgresStore) bootstrap(ctx context.Context) error {
	if err := s.pool.Ping(ctx); err != nil {
		return err
	}
	return s.withTx(ctx, func(ctx context.Context, tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('o2router.limits.schema', 0))`); err != nil {
			return err
		}
		return execSchema(ctx, tx, s.sql.schema)
	})
}

func execSchema(ctx context.Context, tx pgx.Tx, stmts []string) error {
	for i, stmt := range stmts {
		if err := execSchemaStmt(ctx, tx, i, stmt); err != nil {
			return err
		}
	}
	return nil
}

// execSchemaStmt rolls a duplicate-object error back to a savepoint. The
// statement's transaction is already aborted, so continuing would turn the
// next command into 25P02.
func execSchemaStmt(ctx context.Context, tx pgx.Tx, i int, stmt string) error {
	sp := "limits_schema_" + strconv.Itoa(i)
	if _, err := tx.Exec(ctx, "SAVEPOINT "+sp); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, stmt); err != nil {
		if pgErr, ok := errors.AsType[*pgconn.PgError](err); ok && pgErr.Code == "23505" {
			_, err = tx.Exec(ctx, "ROLLBACK TO SAVEPOINT "+sp)
		}
		return err
	}
	_, err := tx.Exec(ctx, "RELEASE SAVEPOINT "+sp)
	return err
}

func (s *PostgresStore) queryWait() time.Duration {
	if s != nil && s.timeout > 0 {
		return s.timeout
	}
	return defaultPGQueryWait
}

func (s *PostgresStore) withTx(ctx context.Context, fn func(context.Context, pgx.Tx) error) error {
	if ctx == nil {
		ctx = context.Background()
	}
	conn, err := s.acquire(ctx)
	if err != nil {
		return err
	}
	defer s.release(conn)
	qctx, cancel := context.WithTimeout(ctx, s.queryWait())
	defer cancel()
	tx, err := conn.Begin(qctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(qctx) }()
	// Leave room in the context budget for one lock-timeout retry.
	ms := max(int(s.queryWait()/time.Millisecond)/2, 50)
	if _, err := tx.Exec(qctx, `SELECT set_config('lock_timeout', $1, true)`, strconv.Itoa(ms)+"ms"); err != nil {
		return err
	}
	if err := fn(qctx, tx); err != nil {
		return err
	}
	return tx.Commit(qctx)
}

// acquire waits for a pool connection. A timeout is contention only when this
// store's own queries already hold every slot. A hung dial or ping is not.
func (s *PostgresStore) acquire(ctx context.Context) (*pgxpool.Conn, error) {
	if ctx != nil && ctx.Err() != nil {
		// The pool was not asked. Callers that record outages must see that.
		return nil, fmt.Errorf("%w: %w", errCallerDone, ctx.Err())
	}
	budget := s.queryWait()
	effective := callerBudget(ctx, budget)
	actx, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	start := time.Now()
	conn, err := s.pool.Acquire(actx)
	if err != nil {
		return nil, s.classifyAcquire(ctx, err, start, effective)
	}
	s.noteFull(s.queries.Add(1))
	return conn, nil
}

func (s *PostgresStore) release(conn *pgxpool.Conn) {
	if conn != nil {
		conn.Release()
	}
	s.noteFull(s.queries.Add(-1) + 1)
}

func (s *PostgresStore) maxConns() int32 {
	if s == nil || s.pool == nil {
		return 0
	}
	return s.pool.Stat().MaxConns()
}

// noteFull remembers the last moment this store held every pool slot.
func (s *PostgresStore) noteFull(n int32) {
	if limit := s.maxConns(); limit > 0 && n >= limit {
		s.poolFullAt.Store(time.Now().UnixNano())
	}
}

func (s *PostgresStore) serverWait(start time.Time) time.Duration {
	wait := time.Since(start)
	if ns := s.poolFullAt.Load(); ns > 0 {
		full := time.Unix(0, ns)
		if full.After(start) && time.Since(full) < wait {
			return time.Since(full)
		}
	}
	return wait
}

func (s *PostgresStore) classifyAcquire(caller context.Context, err error, start time.Time, effective time.Duration) error {
	return classifyAcquireErr(caller, err, s.queries.Load(), s.maxConns(), s.serverWait(start), effective, s.queryWait())
}

// acquireBudgetSlack is how far under the store timeout a deadline can be
// before it counts as a shorter budget. Reading the deadline takes less than this.
// budgetSlack caps it at half the budget so a timeout of 50ms still has a floor.
const acquireBudgetSlack = 50 * time.Millisecond

func budgetSlack(budget time.Duration) time.Duration {
	if half := budget / 2; half < acquireBudgetSlack {
		return half
	}
	return acquireBudgetSlack
}

func callerBudget(ctx context.Context, budget time.Duration) time.Duration {
	if ctx == nil {
		return budget
	}
	deadline, ok := ctx.Deadline()
	if !ok {
		return budget
	}
	if remain := time.Until(deadline); remain < budget {
		if remain < 0 {
			return 0
		}
		return remain
	}
	return budget
}

func classifyAcquireErr(caller context.Context, err error, queries, maxConns int32, serverWait, effective, storeBudget time.Duration) error {
	if err == nil {
		return nil
	}
	if caller != nil && errors.Is(caller.Err(), context.Canceled) {
		return err
	}
	if dialFailed(err) {
		return err
	}
	timedOut := errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled)
	if !timedOut {
		return err
	}
	if maxConns > 0 && queries >= maxConns {
		return poolBusy(err)
	}
	// time.Until is already a little under a deadline that was just set to the
	// store timeout. That skew is still the whole budget. The 200ms floor
	// applies only when the caller left more than budgetSlack.
	if effective+budgetSlack(storeBudget) < storeBudget && effective < 200*time.Millisecond {
		return poolBusy(err)
	}
	// serverWait is only the time after the pool was last full. effective is
	// the smaller of the query budget and the caller's remaining time.
	if serverWait < effective/2 {
		return poolBusy(err)
	}
	return err
}

func dialFailed(err error) bool {
	if _, ok := errors.AsType[*pgconn.ConnectError](err); ok {
		return true
	}
	// context.DeadlineExceeded implements net.Error. It is a wait timeout, not a dial.
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return false
	}
	var netErr net.Error
	return errors.As(err, &netErr)
}

func (s *PostgresStore) tx(ctx context.Context, fn func(context.Context, pgx.Tx) error) error {
	err := s.withTx(ctx, fn)
	if err == nil || !retryablePG(err) {
		return err
	}
	return s.withTx(ctx, fn)
}

// errPoolBusy is a timeout spent waiting for a free pool connection. Postgres
// itself was not shown to be down, so it must not pause every other caller.
var errPoolBusy = errors.New("limits: postgres pool is busy")

func poolBusy(err error) error {
	return fmt.Errorf("%w: %w", errPoolBusy, err)
}

func serverUnreachable(err error) bool {
	if err == nil || errors.Is(err, context.Canceled) || errors.Is(err, errPostgresDown) || errors.Is(err, errPoolBusy) {
		return false
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	if pgErr, ok := errors.AsType[*pgconn.PgError](err); ok {
		switch pgErr.Code {
		case "57P03", "57P01", "53300", "08000", "08001", "08003", "08004", "08006":
			return true
		default:
			return false
		}
	}
	_, ok := errors.AsType[net.Error](err)
	return ok
}

func retryablePG(err error) bool {
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) {
		return false
	}
	switch pgErr.Code {
	case "40P01", "40001", "55P03":
		return true
	default:
		return false
	}
}

// scopeLockKey is length-prefixed text. PostgreSQL rejects a NUL byte in a
// text value, and a raw separator would collide when a scope id contains it.
func scopeLockKey(scope, id string) string {
	return strconv.Itoa(len(scope)) + ":" + scope + "\n" + strconv.Itoa(len(id)) + ":" + id
}

func memberLockKey(member string) string {
	return "m\n" + strconv.Itoa(len(member)) + ":" + member
}

func pressureLockKey(provider, model string) string {
	return "p\n" + strconv.Itoa(len(provider)) + ":" + provider + "\n" + strconv.Itoa(len(model)) + ":" + model
}

func scopeLockKeys(scopes []ScopeLimit) []string {
	seen := map[string]struct{}{}
	keys := make([]string, 0, len(scopes))
	for _, s := range scopes {
		k := scopeLockKey(s.Scope, s.ID)
		if _, ok := seen[k]; ok {
			continue
		}
		seen[k] = struct{}{}
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

func (s *PostgresStore) lockScopes(ctx context.Context, tx pgx.Tx, scopes []ScopeLimit) error {
	for _, key := range scopeLockKeys(scopes) {
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1::text, 0))`, key); err != nil {
			return err
		}
	}
	return nil
}

func (s *PostgresStore) lockMember(ctx context.Context, tx pgx.Tx, member string) error {
	_, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1::text, 0))`, memberLockKey(member))
	return err
}

func (s *PostgresStore) txNow(ctx context.Context, tx pgx.Tx) (time.Time, error) {
	var now time.Time
	err := tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now)
	return now.UTC(), err
}

func (s *PostgresStore) holdKeepSec() int64 {
	keep := s.maxHold + retryFor + s.timeout
	span := time.Duration(s.spanSec) * time.Second
	if keep < span {
		keep = span
	}
	return max(int64(keep/time.Second), 1)
}

func (s *PostgresStore) holdFloor(now time.Time) int64 {
	return now.Unix() - s.holdKeepSec()
}

func (s *PostgresStore) sweep(ctx context.Context, tx pgx.Tx, scopes []ScopeLimit, now time.Time, member string) error {
	floor := now.Unix() - s.spanSec
	holds := s.holdFloor(now)
	for _, scope := range scopes {
		if _, err := tx.Exec(ctx, s.sql.deleteBuckets, scope.Scope, scope.ID, floor); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, s.sql.deleteLeases, scope.Scope, scope.ID, now); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, s.sql.deleteStaleHolds, scope.Scope, scope.ID, holds, member); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, s.sql.deleteOldWindows, scope.Scope, scope.ID, now.UnixMilli()); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, s.sql.sweepReserve, scope.Scope, scope.ID, now, member); err != nil {
			return err
		}
	}
	return nil
}
