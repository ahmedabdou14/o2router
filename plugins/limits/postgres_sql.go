package limits

import (
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
)

// pgSQL holds sanitized table names and the statements that use them.
type pgSQL struct {
	schema              []string
	sumUsage            string
	flights             string
	loadWindows         string
	deleteBuckets       string
	deleteLeases        string
	sweepReserve        string
	pruneSettle         string
	upsertBucket        string
	insertHold          string
	insertLease         string
	insertReserve       string
	upsertWindow        string
	loadSettle          string
	insertSettle        string
	deleteHolds         string
	deleteStaleHolds    string
	pruneBuckets        string
	pruneHolds          string
	pruneLeases         string
	pruneWindows        string
	pruneReserve        string
	deleteOldWindows    string
	loadHolds           string
	refundWindow        string
	deleteMemberLease   string
	deleteMemberReserve string
	addBucket           string
	loadPressure        string
	savePressure        string
	refreshLease        string
	refreshReserve      string
}

func newPGSQL(prefix string) (pgSQL, error) {
	if !safeIdent(prefix) {
		return pgSQL{}, errors.New("limits: bad postgres table prefix")
	}
	t := func(suffix string) string {
		return pgx.Identifier{prefix + "_" + suffix}.Sanitize()
	}
	bucket := t("bucket")
	lease := t("lease")
	window := t("window")
	reservation := t("reservation")
	settlement := t("settlement")
	hold := t("hold")
	pressure := t("pressure")
	q := pgSQL{
		sumUsage: fmt.Sprintf(`SELECT
			COALESCE(SUM(flat_req),0), COALESCE(SUM(flat_tok),0),
			COALESCE(SUM(res_req),0), COALESCE(SUM(res_tok),0),
			COALESCE(SUM(shr_req),0), COALESCE(SUM(shr_tok),0),
			COALESCE(SUM(flat_req) FILTER (WHERE bucket_sec > $4),0),
			COALESCE(SUM(res_req) FILTER (WHERE bucket_sec > $4),0),
			COALESCE(SUM(shr_req) FILTER (WHERE bucket_sec > $4),0),
			COALESCE(MIN(bucket_sec) FILTER (WHERE flat_req + res_req + shr_req + flat_tok + res_tok + shr_tok > 0), $5),
			COALESCE(MIN(bucket_sec) FILTER (WHERE bucket_sec > $4 AND flat_req + res_req + shr_req > 0), $5)
			FROM %s WHERE scope=$1 AND scope_id=$2 AND bucket_sec > $3 AND bucket_sec <= $5`, bucket),
		flights: fmt.Sprintf(`SELECT tier, count(*) FROM %s
			WHERE scope=$1 AND scope_id=$2 AND expires_at > $3 GROUP BY tier`, lease),
		loadWindows: fmt.Sprintf(`SELECT window_name, window_start, window_end, requests, tokens, micro_usd, reserved_micro, alerted
			FROM %s WHERE scope=$1 AND scope_id=$2 AND window_end > $3`, window),
		deleteBuckets: fmt.Sprintf(`DELETE FROM %s WHERE scope=$1 AND scope_id=$2 AND bucket_sec <= $3`, bucket),
		deleteLeases:  fmt.Sprintf(`DELETE FROM %s WHERE scope=$1 AND scope_id=$2 AND expires_at <= $3`, lease),
		sweepReserve: fmt.Sprintf(`WITH gone AS (
			DELETE FROM %s
			WHERE scope=$1 AND scope_id=$2 AND expires_at <= $3 AND ($4 = '' OR member <> $4)
			RETURNING window_name, window_start, micro_usd
		)
		UPDATE %s AS u SET reserved_micro = GREATEST(u.reserved_micro - g.micro_usd, 0)
		FROM (SELECT window_name, window_start, SUM(micro_usd)::bigint AS micro_usd FROM gone GROUP BY 1, 2) AS g
		WHERE u.scope=$1 AND u.scope_id=$2 AND u.window_name=g.window_name AND u.window_start=g.window_start`, reservation, window),
		// A hold is the unsettled admission. Token-only scopes have no lease, and a
		// request can outlive the rolling window, so age is independent of leases.
		deleteStaleHolds: fmt.Sprintf(`DELETE FROM %s
			WHERE scope=$1 AND scope_id=$2 AND bucket_sec <= $3 AND ($4 = '' OR member <> $4)`, hold),
		deleteOldWindows: fmt.Sprintf(`DELETE FROM %s WHERE scope=$1 AND scope_id=$2 AND window_end <= $3`, window),
		loadHolds:        fmt.Sprintf(`SELECT scope, scope_id, bucket_sec, tier, req, tok FROM %s WHERE member=$1`, hold),
		refundWindow: fmt.Sprintf(`UPDATE %s SET requests = GREATEST(requests - $5, 0), tokens = GREATEST(tokens - $6, 0)
			WHERE scope=$1 AND scope_id=$2 AND window_name=$3 AND window_start=$4`, window),
		upsertBucket: fmt.Sprintf(`INSERT INTO %s AS u
			(scope, scope_id, bucket_sec, flat_req, flat_tok, res_req, res_tok, shr_req, shr_tok)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)
			ON CONFLICT (scope, scope_id, bucket_sec) DO UPDATE SET
				flat_req = u.flat_req + EXCLUDED.flat_req,
				flat_tok = u.flat_tok + EXCLUDED.flat_tok,
				res_req = u.res_req + EXCLUDED.res_req,
				res_tok = u.res_tok + EXCLUDED.res_tok,
				shr_req = u.shr_req + EXCLUDED.shr_req,
				shr_tok = u.shr_tok + EXCLUDED.shr_tok`, bucket),
		insertHold: fmt.Sprintf(`INSERT INTO %s (member, scope, scope_id, bucket_sec, tier, req, tok)
			VALUES ($1,$2,$3,$4,$5,$6,$7)`, hold),
		insertLease: fmt.Sprintf(`INSERT INTO %s
			(member, scope, scope_id, tier, admitted_at, expires_at, hard_stop)
			VALUES ($1,$2,$3,$4,$5,$6,$7)`, lease),
		insertReserve: fmt.Sprintf(`INSERT INTO %s
			(member, scope, scope_id, window_name, window_start, micro_usd, expires_at, hard_stop)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`, reservation),
		upsertWindow: fmt.Sprintf(`INSERT INTO %s AS u
			(scope, scope_id, window_name, window_start, window_end, requests, tokens, micro_usd, reserved_micro, alerted)
			VALUES ($1,$2,$3,$4,$5,$6,$7,0,$8,'{}')
			ON CONFLICT (scope, scope_id, window_name, window_start) DO UPDATE SET
				requests = u.requests + EXCLUDED.requests,
				tokens = u.tokens + EXCLUDED.tokens,
				reserved_micro = u.reserved_micro + EXCLUDED.reserved_micro,
				window_end = EXCLUDED.window_end`, window),
		loadSettle: fmt.Sprintf(`SELECT alerts::text, charged FROM %s WHERE member=$1`, settlement),
		insertSettle: fmt.Sprintf(`INSERT INTO %s (member, op, alerts, charged, created_at)
			VALUES ($1,$2,$3::jsonb,$4,$5) ON CONFLICT (member) DO NOTHING`, settlement),
		deleteHolds: fmt.Sprintf(`DELETE FROM %s WHERE member=$1
			RETURNING scope, scope_id, bucket_sec, tier, req, tok`, hold),
		deleteMemberLease:   fmt.Sprintf(`DELETE FROM %s WHERE member=$1`, lease),
		deleteMemberReserve: fmt.Sprintf(`DELETE FROM %s WHERE member=$1 RETURNING scope, scope_id, window_name, window_start, micro_usd`, reservation),
		addBucket: fmt.Sprintf(`UPDATE %s SET
			flat_req = GREATEST(flat_req + $4, 0), flat_tok = GREATEST(flat_tok + $5, 0),
			res_req = GREATEST(res_req + $6, 0), res_tok = GREATEST(res_tok + $7, 0),
			shr_req = GREATEST(shr_req + $8, 0), shr_tok = GREATEST(shr_tok + $9, 0)
			WHERE scope=$1 AND scope_id=$2 AND bucket_sec=$3`, bucket),
		loadPressure: fmt.Sprintf(`SELECT factor_milli, updated_at, cooldown_until, hits FROM %s WHERE provider=$1 AND model=$2`, pressure),
		savePressure: fmt.Sprintf(`INSERT INTO %s AS u (provider, model, factor_milli, updated_at, cooldown_until, hits)
			VALUES ($1,$2,$3,$4,$5,$6)
			ON CONFLICT (provider, model) DO UPDATE SET
				factor_milli = EXCLUDED.factor_milli,
				updated_at = EXCLUDED.updated_at,
				cooldown_until = EXCLUDED.cooldown_until,
				hits = EXCLUDED.hits`, pressure),
		refreshLease: fmt.Sprintf(`UPDATE %s SET expires_at = least($4, hard_stop)
			WHERE member=$1 AND scope=$2 AND scope_id=$3 AND expires_at > $5 AND hard_stop > $5`, lease),
		refreshReserve: fmt.Sprintf(`UPDATE %s SET expires_at = least($4, hard_stop)
			WHERE member=$1 AND scope=$2 AND scope_id=$3 AND expires_at > $5 AND hard_stop > $5`, reservation),
	}
	q.schema = limitSchema(bucket, lease, window, reservation, settlement, hold, pressure, pgx.Identifier{prefix + "_settlement_created_idx"}.Sanitize())
	q.addPrune(bucket, lease, window, reservation, settlement, hold)
	return q, nil
}

const pgPruneBatch = 256

func pruneLocked(table, where string) string {
	return fmt.Sprintf(`DELETE FROM %s WHERE ctid IN (
		SELECT ctid FROM %s WHERE %s LIMIT %d FOR UPDATE SKIP LOCKED)`, table, table, where, pgPruneBatch)
}

func (q *pgSQL) addPrune(bucket, lease, window, reservation, settlement, hold string) {
	epoch := "floor(extract(epoch from clock_timestamp()))::bigint"
	q.pruneSettle = pruneLocked(settlement, "created_at < clock_timestamp() - interval '24 hours'")
	q.pruneBuckets = pruneLocked(bucket, "bucket_sec <= "+epoch+" - $1")
	q.pruneHolds = pruneLocked(hold, "bucket_sec <= "+epoch+" - $1")
	q.pruneLeases = pruneLocked(lease, "expires_at <= clock_timestamp()")
	q.pruneWindows = pruneLocked(window, "window_end <= floor(extract(epoch from clock_timestamp()) * 1000)::bigint")
	q.pruneReserve = fmt.Sprintf(`WITH gone AS (
		DELETE FROM %s WHERE ctid IN (
			SELECT ctid FROM %s WHERE expires_at <= clock_timestamp() LIMIT %d FOR UPDATE SKIP LOCKED
		)
		RETURNING scope, scope_id, window_name, window_start, micro_usd
	)
	UPDATE %s AS u SET reserved_micro = GREATEST(u.reserved_micro - g.micro_usd, 0)
	FROM (
		SELECT scope, scope_id, window_name, window_start, SUM(micro_usd)::bigint AS micro_usd
		FROM gone GROUP BY 1, 2, 3, 4
	) AS g
	WHERE u.scope=g.scope AND u.scope_id=g.scope_id AND u.window_name=g.window_name AND u.window_start=g.window_start`,
		reservation, reservation, pgPruneBatch, window)
}

func limitSchema(bucket, lease, window, reservation, settlement, hold, pressure, idx string) []string {
	return []string{
		fmt.Sprintf(`CREATE TABLE IF NOT EXISTS %s (
			scope text NOT NULL, scope_id text NOT NULL, bucket_sec bigint NOT NULL,
			flat_req bigint NOT NULL DEFAULT 0, flat_tok bigint NOT NULL DEFAULT 0,
			res_req bigint NOT NULL DEFAULT 0, res_tok bigint NOT NULL DEFAULT 0,
			shr_req bigint NOT NULL DEFAULT 0, shr_tok bigint NOT NULL DEFAULT 0,
			PRIMARY KEY (scope, scope_id, bucket_sec))`, bucket),
		fmt.Sprintf(`CREATE TABLE IF NOT EXISTS %s (
			member text NOT NULL, scope text NOT NULL, scope_id text NOT NULL,
			tier text NOT NULL, admitted_at timestamptz NOT NULL,
			expires_at timestamptz NOT NULL, hard_stop timestamptz NOT NULL,
			PRIMARY KEY (member, scope, scope_id))`, lease),
		fmt.Sprintf(`CREATE TABLE IF NOT EXISTS %s (
			scope text NOT NULL, scope_id text NOT NULL, window_name text NOT NULL,
			window_start bigint NOT NULL, window_end bigint NOT NULL,
			requests bigint NOT NULL DEFAULT 0, tokens bigint NOT NULL DEFAULT 0,
			micro_usd bigint NOT NULL DEFAULT 0, reserved_micro bigint NOT NULL DEFAULT 0,
			alerted text[] NOT NULL DEFAULT '{}',
			PRIMARY KEY (scope, scope_id, window_name, window_start))`, window),
		fmt.Sprintf(`CREATE TABLE IF NOT EXISTS %s (
			member text NOT NULL, scope text NOT NULL, scope_id text NOT NULL,
			window_name text NOT NULL, window_start bigint NOT NULL,
			micro_usd bigint NOT NULL, expires_at timestamptz NOT NULL, hard_stop timestamptz NOT NULL,
			PRIMARY KEY (member, scope, scope_id, window_name))`, reservation),
		fmt.Sprintf(`CREATE TABLE IF NOT EXISTS %s (
			member text PRIMARY KEY, op text NOT NULL, alerts jsonb NOT NULL,
			charged boolean NOT NULL, created_at timestamptz NOT NULL)`, settlement),
		fmt.Sprintf(`CREATE INDEX IF NOT EXISTS %s ON %s (created_at)`, idx, settlement),
		fmt.Sprintf(`CREATE TABLE IF NOT EXISTS %s (
			member text NOT NULL, scope text NOT NULL, scope_id text NOT NULL,
			bucket_sec bigint NOT NULL, tier text NOT NULL, req bigint NOT NULL, tok bigint NOT NULL,
			PRIMARY KEY (member, scope, scope_id))`, hold),
		fmt.Sprintf(`CREATE TABLE IF NOT EXISTS %s (
			provider text NOT NULL, model text NOT NULL, factor_milli integer NOT NULL,
			updated_at timestamptz NOT NULL, cooldown_until timestamptz NOT NULL,
			hits bigint NOT NULL DEFAULT 0, PRIMARY KEY (provider, model))`, pressure),
	}
}
