package limits

import (
	"context"
	"errors"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
)

// HeadroomMilli returns the shared AIMD multiplier in thousandths after recovery.
func (s *PostgresStore) HeadroomMilli(ctx context.Context, provider, model string, now time.Time) (int, time.Time, time.Time, int64, error) {
	return s.touchPressure(ctx, provider, model, now, false)
}

// ObserveUpstream429 halves the shared multiplier unless it is inside the cooldown.
func (s *PostgresStore) ObserveUpstream429(ctx context.Context, provider, model string, now time.Time) (int, time.Time, time.Time, int64, error) {
	return s.touchPressure(ctx, provider, model, now, true)
}

func (s *PostgresStore) touchPressure(ctx context.Context, provider, model string, now time.Time, halve bool) (int, time.Time, time.Time, int64, error) {
	if s.unavailable() {
		return aimdFull, time.Time{}, time.Time{}, 0, errPostgresDown
	}
	if err := s.ensureSchema(ctx); err != nil {
		s.noteOutage(ctx, err)
		return aimdFull, time.Time{}, time.Time{}, 0, err
	}
	provider, model = clipRoute(provider), clipRoute(model)
	if !halve {
		milli, updated, cool, hits, found, err := s.readPressure(ctx, provider, model)
		if err != nil || !found {
			if err != nil {
				return 0, time.Time{}, time.Time{}, 0, err
			}
			return aimdFull, time.Time{}, time.Time{}, 0, nil
		}
		next, nextUpdated := recoverMilli(milli, updated, now, s.aimd.every, s.aimd.step)
		if next == milli && nextUpdated.Equal(updated) {
			return milli, updated, cool, hits, nil
		}
	}
	return s.writePressure(ctx, provider, model, now, halve)
}

func (s *PostgresStore) writePressure(ctx context.Context, provider, model string, now time.Time, halve bool) (int, time.Time, time.Time, int64, error) {
	milli, updated, cool, hits := aimdFull, time.Time{}, time.Time{}, int64(0)
	err := s.tx(ctx, func(ctx context.Context, tx pgx.Tx) error {
		if err := lockPressure(ctx, tx, provider, model); err != nil {
			return err
		}
		var err error
		milli, updated, cool, hits, err = loadPressure(ctx, tx, s.sql.loadPressure, provider, model)
		if err != nil {
			return err
		}
		if halve {
			milli, updated, cool = tighten(milli, updated, cool, now, s.aimd)
			hits++
		} else {
			milli, updated = recoverMilli(milli, updated, now, s.aimd.every, s.aimd.step)
		}
		if updated.IsZero() {
			updated = now
		}
		_, err = tx.Exec(ctx, s.sql.savePressure, provider, model, milli, updated, cool, hits)
		return err
	})
	if err != nil {
		s.noteOutage(ctx, err)
	}
	return milli, updated, cool, hits, err
}

func lockPressure(ctx context.Context, tx pgx.Tx, provider, model string) error {
	_, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1::text, 0))`, pressureLockKey(provider, model))
	return err
}

func loadPressure(ctx context.Context, tx pgx.Tx, query, provider, model string) (int, time.Time, time.Time, int64, error) {
	var milli int
	var updated, cool time.Time
	var hits int64
	err := tx.QueryRow(ctx, query, provider, model).Scan(&milli, &updated, &cool, &hits)
	if errors.Is(err, pgx.ErrNoRows) {
		return aimdFull, time.Time{}, time.Time{}, 0, nil
	}
	return milli, updated, cool, hits, err
}

func (s *PostgresStore) readPressure(ctx context.Context, provider, model string) (int, time.Time, time.Time, int64, bool, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	conn, err := s.acquire(ctx)
	if err != nil {
		s.noteOutage(ctx, err)
		return 0, time.Time{}, time.Time{}, 0, false, err
	}
	defer s.release(conn)
	qctx, cancel := context.WithTimeout(ctx, s.queryWait())
	defer cancel()
	var milli int
	var updated, cool time.Time
	var hits int64
	err = conn.QueryRow(qctx, s.sql.loadPressure, provider, model).Scan(&milli, &updated, &cool, &hits)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, time.Time{}, time.Time{}, 0, false, nil
	}
	if err != nil {
		s.noteOutage(ctx, err)
		return 0, time.Time{}, time.Time{}, 0, false, err
	}
	return milli, updated, cool, hits, true, nil
}

func clipRoute(s string) string {
	if len(s) <= 128 {
		return s
	}
	end := 128
	for end > 0 && !utf8.RuneStart(s[end]) {
		end--
	}
	return s[:end]
}
