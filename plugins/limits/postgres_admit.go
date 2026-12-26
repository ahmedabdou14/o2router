package limits

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
)

type pgWindowRow struct {
	name             string
	start, end       int64
	requests, tokens int64
	micro, reserved  int64
	alerted          []string
}

func (s *PostgresStore) admit(ctx context.Context, scopes []ScopeLimit, estimate int, reserve int64, member string) (Held, *Refusal, error) {
	var (
		held    Held
		refusal *Refusal
	)
	err := s.tx(ctx, func(ctx context.Context, tx pgx.Tx) error {
		// A serialization retry commits a new attempt. A refusal from the
		// attempt that rolled back must not travel with it.
		held = Held{}
		refusal = nil
		if err := s.lockScopes(ctx, tx, scopes); err != nil {
			return err
		}
		now, err := s.txNow(ctx, tx)
		if err != nil {
			return err
		}
		if replay, err := s.replayHold(ctx, tx, member, scopes, estimate, reserve, now); err != nil {
			return err
		} else if replay.member != "" {
			held = replay
			return nil
		}
		if err := s.sweep(ctx, tx, scopes, now, ""); err != nil {
			return err
		}
		starts := make([]int64, 0)
		plans := make([]admitPlan, len(scopes))
		var util float64
		for i, scope := range scopes {
			usage, flight, minuteWait, burstWait, err := s.loadUsage(ctx, tx, scope, now)
			if err != nil {
				return err
			}
			rows, err := s.loadWindows(ctx, tx, scope, now)
			if err != nil {
				return err
			}
			ref, winStarts := s.refuseWindows(scope, rows, estimate, reserve, now)
			if ref != nil {
				refusal = ref
				return nil
			}
			starts = append(starts, winStarts...)
			ask := admitAsk{
				scope: scope, estimate: estimate, usage: usage, flight: flight,
				minuteWait: minuteWait,
				burstWait:  burstWait,
				burstLimit: burstCeiling(scope.RequestsPerMinute, s.spanSec, s.burstSec),
				spanSec:    s.spanSec, burstSec: s.burstSec,
			}
			plans[i] = planAdmit(ask)
			if plans[i].utilization > util {
				util = plans[i].utilization
			}
			if plans[i].refusal != nil {
				s.noteUtil(util)
				refusal = plans[i].refusal
				return nil
			}
		}
		expiry, hard := s.expiry(now)
		for i, scope := range scopes {
			if err := s.writeScope(ctx, tx, member, scope, plans[i], estimate, reserve, now, expiry, hard); err != nil {
				return err
			}
		}
		s.noteUtil(util)
		held = Held{
			Tokens: max(estimate, 0), ReservedMicroUSD: reserve, member: member,
			windowStarts: starts, RenewLease: reserve > 0 || hasInFlightCap(scopes),
			localWindow: now.Unix(), charges: admissionCharges(scopes, plans, now.Unix()),
		}
		return nil
	})
	return held, refusal, err
}

func (s *PostgresStore) expiry(now time.Time) (time.Time, time.Time) {
	expiry := now.Add(s.lease)
	hard := now.Add(s.maxHold)
	if s.maxHold > 0 && hard.Before(expiry) {
		expiry = hard
	}
	return expiry, hard
}

func (s *PostgresStore) loadUsage(ctx context.Context, tx pgx.Tx, scope ScopeLimit, now time.Time) (rollUsage, flightCounts, time.Duration, time.Duration, error) {
	nowSec := now.Unix()
	var u rollUsage
	var oldest, burstOldest int64
	err := tx.QueryRow(ctx, s.sql.sumUsage, scope.Scope, scope.ID, nowSec-s.spanSec, nowSec-s.burstSec, nowSec).Scan(
		&u.flatReq, &u.flatTok, &u.resReq, &u.resTok, &u.shrReq, &u.shrTok, &u.burstFlat, &u.burstRes, &u.burstShr,
		&oldest, &burstOldest,
	)
	if err != nil {
		return u, flightCounts{}, 0, 0, err
	}
	minuteWait := time.Duration(max(s.spanSec-(nowSec-oldest), 1)) * time.Second
	burstWait := time.Duration(max(s.burstSec-(nowSec-burstOldest), 1)) * time.Second
	rows, err := tx.Query(ctx, s.sql.flights, scope.Scope, scope.ID, now)
	if err != nil {
		return u, flightCounts{}, 0, 0, err
	}
	defer rows.Close()
	var flight flightCounts
	for rows.Next() {
		var tier string
		var n int64
		if err := rows.Scan(&tier, &n); err != nil {
			return u, flightCounts{}, 0, 0, err
		}
		switch tier {
		case bucketReserved:
			flight.reserved += n
		case bucketShared:
			flight.shared += n
		default:
			flight.flat += n
		}
	}
	if err := rows.Err(); err != nil {
		return u, flightCounts{}, 0, 0, err
	}
	return u, flight, minuteWait, burstWait, nil
}

func admissionCharges(scopes []ScopeLimit, plans []admitPlan, sec int64) []memCharge {
	charges := make([]memCharge, len(scopes))
	for i, scope := range scopes {
		charges[i] = memCharge{
			Scope: scope.Scope, ID: scope.ID, Sec: sec,
			Tier: plans[i].tier, Req: plans[i].addReq, Tok: plans[i].addTok,
		}
	}
	return charges
}

func (s *PostgresStore) replayHold(ctx context.Context, tx pgx.Tx, member string, scopes []ScopeLimit, estimate int, reserve int64, now time.Time) (Held, error) {
	rows, err := tx.Query(ctx, s.sql.loadHolds, member)
	if err != nil {
		return Held{}, err
	}
	charges, err := scanCharges(rows)
	if err != nil {
		return Held{}, err
	}
	if len(charges) == 0 {
		return Held{}, nil
	}
	starts := make([]int64, 0)
	nowMs := now.UnixMilli()
	for _, scope := range scopes {
		for _, w := range scope.Windows {
			start, _ := windowBounds(w.Window, nowMs)
			starts = append(starts, start)
		}
	}
	return Held{
		Tokens: max(estimate, 0), ReservedMicroUSD: reserve, member: member,
		windowStarts: starts, RenewLease: reserve > 0 || hasInFlightCap(scopes),
		localWindow: now.Unix(), charges: charges,
	}, nil
}

func (s *PostgresStore) loadWindows(ctx context.Context, tx pgx.Tx, scope ScopeLimit, now time.Time) ([]pgWindowRow, error) {
	rows, err := tx.Query(ctx, s.sql.loadWindows, scope.Scope, scope.ID, now.UnixMilli())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []pgWindowRow
	for rows.Next() {
		var row pgWindowRow
		if err := rows.Scan(&row.name, &row.start, &row.end, &row.requests, &row.tokens, &row.micro, &row.reserved, &row.alerted); err != nil {
			return nil, err
		}
		out = append(out, row)
	}
	return out, rows.Err()
}

func (s *PostgresStore) refuseWindows(scope ScopeLimit, rows []pgWindowRow, estimate int, reserve int64, now time.Time) (*Refusal, []int64) {
	nowMs := now.UnixMilli()
	var starts []int64
	for _, w := range scope.Windows {
		start, end := windowBounds(w.Window, nowMs)
		starts = append(starts, start)
		var cur pgWindowRow
		for _, row := range rows {
			if row.name == w.Window && row.start == start {
				cur = row
				break
			}
		}
		if kind := windowRefusal(w, cur.requests, cur.tokens, cur.micro, int64(max(estimate, 0))); kind != "" {
			return windowRefusalFor(scope, w, kind, end-nowMs), nil
		}
		if w.LimitMicroUSD > 0 && reserve > 0 && cur.micro+cur.reserved+reserve > w.LimitMicroUSD {
			return windowRefusalFor(scope, w, KindBudget, end-nowMs), nil
		}
	}
	return nil, starts
}

func (s *PostgresStore) writeScope(ctx context.Context, tx pgx.Tx, member string, scope ScopeLimit, plan admitPlan, estimate int, reserve int64, now, expiry, hard time.Time) error {
	flatReq, flatTok, resReq, resTok, shrReq, shrTok := tierCols(plan.tier, plan.addReq, plan.addTok)
	if plan.addReq != 0 || plan.addTok != 0 {
		if _, err := tx.Exec(ctx, s.sql.upsertBucket, scope.Scope, scope.ID, now.Unix(), flatReq, flatTok, resReq, resTok, shrReq, shrTok); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(ctx, s.sql.insertHold, member, scope.Scope, scope.ID, now.Unix(), plan.tier, plan.addReq, plan.addTok); err != nil {
		return err
	}
	if scope.MaxInFlight > 0 {
		if _, err := tx.Exec(ctx, s.sql.insertLease, member, scope.Scope, scope.ID, plan.tier, now, expiry, hard); err != nil {
			return err
		}
	}
	return s.writeWindows(ctx, tx, member, scope, estimate, reserve, now, expiry, hard)
}

func tierCols(tier string, req, tok int64) (flatReq, flatTok, resReq, resTok, shrReq, shrTok int64) {
	switch tier {
	case bucketReserved:
		return 0, 0, req, tok, 0, 0
	case bucketShared:
		return 0, 0, 0, 0, req, tok
	default:
		return req, tok, 0, 0, 0, 0
	}
}

func (s *PostgresStore) writeWindows(ctx context.Context, tx pgx.Tx, member string, scope ScopeLimit, estimate int, reserve int64, now, expiry, hard time.Time) error {
	nowMs := now.UnixMilli()
	for _, w := range scope.Windows {
		start, end := windowBounds(w.Window, nowMs)
		addReq, addTok := int64(0), int64(0)
		if w.MaxRequests > 0 || w.MaxTokens > 0 {
			addReq = 1
		}
		if w.MaxTokens > 0 && estimate > 0 {
			addTok = min(int64(estimate), w.MaxTokens)
		}
		addReserve := int64(0)
		if w.LimitMicroUSD > 0 && reserve > 0 {
			addReserve = reserve
		}
		if addReq == 0 && addTok == 0 && addReserve == 0 {
			continue
		}
		if _, err := tx.Exec(ctx, s.sql.upsertWindow, scope.Scope, scope.ID, w.Window, start, end, addReq, addTok, addReserve); err != nil {
			return err
		}
		if addReserve > 0 {
			if _, err := tx.Exec(ctx, s.sql.insertReserve, member, scope.Scope, scope.ID, w.Window, start, addReserve, expiry, hard); err != nil {
				return err
			}
		}
	}
	return nil
}
