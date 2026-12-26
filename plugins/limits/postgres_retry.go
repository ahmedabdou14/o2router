package limits

import (
	"context"
	"time"
)

type finishRetry struct {
	scopes   []ScopeLimit
	tokens   int
	cost     int64
	held     Held
	release  bool
	deadline time.Time
}

func (s *PostgresStore) enqueueFinish(job finishRetry) {
	if s.closed.Load() || job.held.member == "" {
		return
	}
	s.retryMu.Lock()
	if len(s.retries) >= maxPendingFinishRetries {
		s.retryMu.Unlock()
		return
	}
	s.retries = append(s.retries, job)
	s.retryMu.Unlock()
	select {
	case s.retryNotify <- struct{}{}:
	default:
	}
}

func (s *PostgresStore) retryLoop(ctx context.Context) {
	defer s.retryWG.Done()
	ticker := time.NewTicker(200 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-s.retryNotify:
			s.drainRetries(ctx)
		case <-ticker.C:
			s.drainRetries(ctx)
		}
	}
}

func (s *PostgresStore) drainRetries(ctx context.Context) {
	now := time.Now()
	s.retryMu.Lock()
	jobs := s.retries
	s.retries = nil
	s.retryMu.Unlock()
	var again []finishRetry
	for i, job := range jobs {
		if ctx.Err() != nil {
			return
		}
		if s.unavailable() {
			again = append(again, jobs[i:]...)
			break
		}
		if now.After(job.deadline) {
			continue
		}
		if !s.retryJob(ctx, job) {
			again = append(again, jobs[i:]...)
			break
		}
	}
	if len(again) == 0 || ctx.Err() != nil {
		return
	}
	s.retryMu.Lock()
	s.retries = append(again, s.retries...)
	s.retryMu.Unlock()
}

func (s *PostgresStore) retryJob(ctx context.Context, job finishRetry) bool {
	// withTx bounds the acquire and the query separately. A timeout wrapped
	// around both makes the acquire deadline look like a server failure.
	alerts, charged, err := s.finish(ctx, job.scopes, job.tokens, job.cost, job.held, job.release)
	if err != nil {
		if serverUnreachable(err) && ctx.Err() == nil {
			s.armDown()
		}
		return false
	}
	if charged && !job.release {
		s.reportSettled(job.cost, alerts)
	}
	return true
}

func (s *PostgresStore) reportSettled(cost int64, alerts []BudgetAlert) {
	s.settledMu.Lock()
	fn := s.settledFn
	s.settledMu.Unlock()
	if fn != nil {
		fn(cost, alerts)
	}
}

func (s *PostgresStore) pruneSettlements(ctx context.Context) {
	if s.pool == nil || s.unavailable() {
		return
	}
	if s.pruneTick.Add(1)%64 != 0 {
		return
	}
	// A separate short transaction so this delete does not pin rows across an admission.
	cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Second)
	defer cancel()
	s.pruneIdle(cctx)
}

func (s *PostgresStore) pruneIdle(ctx context.Context) {
	// One counted connection, so a prune waiting on a lock looks like a full
	// pool rather than a hung dial.
	conn, err := s.acquire(ctx)
	if err != nil {
		return
	}
	defer s.release(conn)
	// Age is measured by Postgres, the same clock that wrote the rows.
	_, _ = conn.Exec(ctx, s.sql.pruneSettle)
	_, _ = conn.Exec(ctx, s.sql.pruneBuckets, s.spanSec)
	_, _ = conn.Exec(ctx, s.sql.pruneHolds, s.holdKeepSec())
	_, _ = conn.Exec(ctx, s.sql.pruneLeases)
	_, _ = conn.Exec(ctx, s.sql.pruneWindows)
	_, _ = conn.Exec(ctx, s.sql.pruneReserve)
}
