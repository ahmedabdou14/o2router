package limits

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

func (s *PostgresStore) finish(ctx context.Context, scopes []ScopeLimit, tokens int, cost int64, held Held, release bool) ([]BudgetAlert, bool, error) {
	if held.member == "" {
		return nil, false, nil
	}
	var (
		alerts  []BudgetAlert
		charged bool
	)
	err := s.tx(ctx, func(ctx context.Context, tx pgx.Tx) error {
		if err := s.lockScopes(ctx, tx, scopes); err != nil {
			return err
		}
		if err := s.lockMember(ctx, tx, held.member); err != nil {
			return err
		}
		found, prev, chargedPrev, err := s.loadSettlement(ctx, tx, held.member)
		if err != nil {
			return err
		}
		if found {
			alerts, charged = prev, chargedPrev
			return nil
		}
		now, err := s.txNow(ctx, tx)
		if err != nil {
			return err
		}
		if err := s.sweep(ctx, tx, scopes, now, held.member); err != nil {
			return err
		}
		if release {
			if err := s.rollbackMember(ctx, tx, scopes, held, now); err != nil {
				return err
			}
			charged = false
		} else {
			got, err := s.settleMember(ctx, tx, scopes, tokens, cost, held, now)
			if err != nil {
				return err
			}
			alerts = got
			charged = true
		}
		op := "finish"
		if release {
			op = "release"
		}
		if alerts == nil {
			alerts = []BudgetAlert{}
		}
		body, err := json.Marshal(alerts)
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, s.sql.insertSettle, held.member, op, string(body), charged, now)
		return err
	})
	return alerts, charged, err
}

func (s *PostgresStore) loadSettlement(ctx context.Context, tx pgx.Tx, member string) (bool, []BudgetAlert, bool, error) {
	var raw string
	var charged bool
	err := tx.QueryRow(ctx, s.sql.loadSettle, member).Scan(&raw, &charged)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil, false, nil
	}
	if err != nil {
		return false, nil, false, err
	}
	var alerts []BudgetAlert
	if raw != "" && raw != "null" {
		if err := json.Unmarshal([]byte(raw), &alerts); err != nil {
			return false, nil, false, err
		}
	}
	return true, alerts, charged, nil
}

func (s *PostgresStore) settleMember(ctx context.Context, tx pgx.Tx, scopes []ScopeLimit, tokens int, cost int64, held Held, now time.Time) ([]BudgetAlert, error) {
	if err := s.applyHolds(ctx, tx, scopes, int64(max(tokens, 0)), now, false, held); err != nil {
		return nil, err
	}
	if _, err := tx.Exec(ctx, s.sql.deleteMemberLease, held.member); err != nil {
		return nil, err
	}
	if err := s.releaseReservations(ctx, tx, held.member); err != nil {
		return nil, err
	}
	windows, err := s.preloadWindows(ctx, tx, scopes, now)
	if err != nil {
		return nil, err
	}
	alerts := finishWindows(windows, scopes, tokens, cost, held, now.UnixMilli())
	if err := s.saveWindows(ctx, tx, scopes, windows, now); err != nil {
		return nil, err
	}
	return alerts, nil
}

func (s *PostgresStore) rollbackMember(ctx context.Context, tx pgx.Tx, scopes []ScopeLimit, held Held, now time.Time) error {
	if err := s.applyHolds(ctx, tx, scopes, 0, now, true, held); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, s.sql.deleteMemberLease, held.member); err != nil {
		return err
	}
	if err := s.releaseReservations(ctx, tx, held.member); err != nil {
		return err
	}
	return s.refundQuota(ctx, tx, scopes, held, now)
}

func (s *PostgresStore) refundQuota(ctx context.Context, tx pgx.Tx, scopes []ScopeLimit, held Held, now time.Time) error {
	est := int64(max(held.Tokens, 0))
	nowMs := now.UnixMilli()
	j := -1
	for _, scope := range scopes {
		for _, w := range scope.Windows {
			j++
			if j >= len(held.windowStarts) {
				return nil
			}
			start, _ := windowBounds(w.Window, nowMs)
			if held.windowStarts[j] != start {
				continue
			}
			subReq, subTok := int64(0), int64(0)
			if w.MaxRequests > 0 || w.MaxTokens > 0 {
				subReq = 1
			}
			if w.MaxTokens > 0 && est > 0 {
				subTok = min(est, w.MaxTokens)
			}
			if subReq == 0 && subTok == 0 {
				continue
			}
			if _, err := tx.Exec(ctx, s.sql.refundWindow, scope.Scope, scope.ID, w.Window, start, subReq, subTok); err != nil {
				return err
			}
		}
	}
	return nil
}

func (s *PostgresStore) applyHolds(ctx context.Context, tx pgx.Tx, scopes []ScopeLimit, actual int64, now time.Time, release bool, held Held) error {
	rows, err := tx.Query(ctx, s.sql.deleteHolds, held.member)
	if err != nil {
		return err
	}
	charges, err := scanCharges(rows)
	if err != nil {
		return err
	}
	// A sweep can delete one scope's hold and leave another. Start from the
	// admission and let a surviving row replace its own scope.
	charges = mergeCharges(held.charges, charges)
	nowSec := now.Unix()
	for _, c := range charges {
		limit := findScope(scopes, c.Scope, c.ID)
		if nowSec-c.Sec >= s.spanSec {
			if err := s.chargeCurrent(ctx, tx, c, limit, actual, nowSec, release); err != nil {
				return err
			}
			continue
		}
		deltaReq, deltaTok := int64(0), int64(0)
		if release {
			deltaReq, deltaTok = -c.Req, -c.Tok
		} else if limit.TokensPerMinute > 0 || c.Tok > 0 {
			deltaTok = actual - c.Tok
		}
		flatR, flatT, resR, resT, shrR, shrT := tierCols(c.Tier, deltaReq, deltaTok)
		if _, err := tx.Exec(ctx, s.sql.addBucket, c.Scope, c.ID, c.Sec, flatR, flatT, resR, resT, shrR, shrT); err != nil {
			return err
		}
	}
	return nil
}

func mergeCharges(kept, deleted []memCharge) []memCharge {
	if len(deleted) == 0 {
		return kept
	}
	if len(kept) == 0 {
		return deleted
	}
	repl := make(map[string]memCharge, len(deleted))
	for _, c := range deleted {
		repl[c.Scope+"\n"+c.ID] = c
	}
	out := make([]memCharge, 0, len(kept)+len(deleted))
	seen := make(map[string]struct{}, len(kept))
	for _, c := range kept {
		key := c.Scope + "\n" + c.ID
		if row, ok := repl[key]; ok {
			c = row
		}
		out = append(out, c)
		seen[key] = struct{}{}
	}
	for _, c := range deleted {
		key := c.Scope + "\n" + c.ID
		if _, ok := seen[key]; ok {
			continue
		}
		out = append(out, c)
	}
	return out
}

func scanCharges(rows pgx.Rows) ([]memCharge, error) {
	defer rows.Close()
	var charges []memCharge
	for rows.Next() {
		var c memCharge
		if err := rows.Scan(&c.Scope, &c.ID, &c.Sec, &c.Tier, &c.Req, &c.Tok); err != nil {
			return nil, err
		}
		charges = append(charges, c)
	}
	return charges, rows.Err()
}

// chargeCurrent bills a request whose admission second has rolled out of the
// window onto the current second. Fixed-window memory does the same when the
// minute has moved on.
func (s *PostgresStore) chargeCurrent(ctx context.Context, tx pgx.Tx, c memCharge, limit ScopeLimit, actual, nowSec int64, release bool) error {
	if release || actual <= 0 || (limit.TokensPerMinute <= 0 && c.Tok <= 0) {
		return nil
	}
	flatR, flatT, resR, resT, shrR, shrT := tierCols(c.Tier, 0, actual)
	_, err := tx.Exec(ctx, s.sql.upsertBucket, c.Scope, c.ID, nowSec, flatR, flatT, resR, resT, shrR, shrT)
	return err
}

type releasedReserve struct {
	Scope  string
	ID     string
	Window string
	Start  int64
	Micro  int64
}

func (s *PostgresStore) releaseReservations(ctx context.Context, tx pgx.Tx, member string) error {
	rows, err := tx.Query(ctx, s.sql.deleteMemberReserve, member)
	if err != nil {
		return err
	}
	gone, err := pgx.CollectRows(rows, pgx.RowToStructByPos[releasedReserve])
	if err != nil {
		return err
	}
	table := s.windowTable()
	for _, row := range gone {
		if row.Micro == 0 || table == "" {
			continue
		}
		if _, err := tx.Exec(ctx, `UPDATE `+table+` SET reserved_micro = GREATEST(reserved_micro - $4, 0)
			WHERE scope=$1 AND scope_id=$2 AND window_name=$3 AND window_start=$5`, row.Scope, row.ID, row.Window, row.Micro, row.Start); err != nil {
			return err
		}
	}
	return nil
}

func (s *PostgresStore) windowTable() string {
	// upsertWindow starts with INSERT INTO <table>. The table name is the third token.
	fields := splitSQLIdent(s.sql.upsertWindow)
	if fields == "" {
		return ""
	}
	return fields
}

func (s *PostgresStore) preloadWindows(ctx context.Context, tx pgx.Tx, scopes []ScopeLimit, now time.Time) (map[string]*memWindow, error) {
	out := map[string]*memWindow{}
	for _, scope := range scopes {
		rows, err := s.loadWindows(ctx, tx, scope, now)
		if err != nil {
			return nil, err
		}
		for _, row := range rows {
			b := &memWindow{start: row.start, end: row.end, requests: row.requests, tokens: row.tokens, microUSD: row.micro, alerted: map[string]bool{}}
			for _, label := range row.alerted {
				b.alerted[label] = true
			}
			out[scope.Scope+":"+scope.ID+":"+row.name] = b
		}
	}
	return out, nil
}

func (s *PostgresStore) saveWindows(ctx context.Context, tx pgx.Tx, scopes []ScopeLimit, windows map[string]*memWindow, now time.Time) error {
	nowMs := now.UnixMilli()
	for _, scope := range scopes {
		for _, w := range scope.Windows {
			b := windows[memWindowKey(scope, w.Window)]
			if b == nil {
				continue
			}
			labels := make([]string, 0, len(b.alerted))
			for label := range b.alerted {
				labels = append(labels, label)
			}
			start, _ := windowBounds(w.Window, nowMs)
			if b.start != start && b.end <= nowMs {
				continue
			}
			if _, err := tx.Exec(ctx, `INSERT INTO `+s.windowTable()+` AS u
				(scope, scope_id, window_name, window_start, window_end, requests, tokens, micro_usd, reserved_micro, alerted)
				VALUES ($1,$2,$3,$4,$5,$6,$7,$8,0,$9)
				ON CONFLICT (scope, scope_id, window_name, window_start) DO UPDATE SET
					requests = EXCLUDED.requests,
					tokens = EXCLUDED.tokens,
					micro_usd = EXCLUDED.micro_usd,
					window_end = EXCLUDED.window_end,
					alerted = EXCLUDED.alerted`,
				scope.Scope, scope.ID, w.Window, b.start, b.end, b.requests, b.tokens, b.microUSD, labels); err != nil {
				return err
			}
		}
	}
	return nil
}

func (s *PostgresStore) refresh(ctx context.Context, held Held, scopes []ScopeLimit) (bool, error) {
	var renewed bool
	err := s.tx(ctx, func(ctx context.Context, tx pgx.Tx) error {
		renewed = false
		if err := s.lockScopes(ctx, tx, scopes); err != nil {
			return err
		}
		now, err := s.txNow(ctx, tx)
		if err != nil {
			return err
		}
		next := now.Add(s.lease)
		for _, scope := range scopes {
			tag, err := tx.Exec(ctx, s.sql.refreshLease, held.member, scope.Scope, scope.ID, next, now)
			if err != nil {
				return err
			}
			tag2, err := tx.Exec(ctx, s.sql.refreshReserve, held.member, scope.Scope, scope.ID, next, now)
			if err != nil {
				return err
			}
			if tag.RowsAffected() > 0 || tag2.RowsAffected() > 0 {
				renewed = true
			}
		}
		return nil
	})
	return renewed, err
}

func splitSQLIdent(query string) string {
	const mark = "INSERT INTO "
	if len(query) <= len(mark) || query[:len(mark)] != mark {
		return ""
	}
	rest := query[len(mark):]
	for i := range len(rest) {
		if rest[i] == ' ' {
			return rest[:i]
		}
	}
	return ""
}
