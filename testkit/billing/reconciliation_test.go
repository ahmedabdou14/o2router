// Package billing_test exercises the optional companion's evidence contract
// without a billing provider, collector, engine or running gateway.
package billing_test

import (
	"database/sql"
	_ "embed"
	"encoding/json"
	"path/filepath"
	"testing"
	"time"

	_ "github.com/mattn/go-sqlite3"

	"github.com/ahmedabdou14/o2router/plugins/usage"
)

//go:embed testdata/compare.sql
var compareSQL string

var midnight = time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)

func exec(t *testing.T, db *sql.DB, stmt string, args ...any) {
	t.Helper()
	if _, err := db.ExecContext(t.Context(), stmt, args...); err != nil {
		t.Fatal(err)
	}
}

func record(t *testing.T, db *sql.DB, id string, ended time.Time) {
	t.Helper()
	wire, err := json.Marshal(usage.NewCloudEvent(usage.Event{
		ID: id, RequestID: "shared-trace", CustomerID: "local-customer",
		Model: "fixed-chat", Provider: "openai", RequestType: "chat_completion", Outcome: "success",
		InputTokens: 32, CachedInputTokens: 16, OutputTokens: 5, StartedAt: ended, EndedAt: ended,
	}))
	if err != nil {
		t.Fatal(err)
	}
	exec(t, db, `INSERT INTO receipts(event) VALUES (?) ON CONFLICT(source,id) DO NOTHING`, string(wire))
}

func fixedPool(t *testing.T) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite3", filepath.Join(t.TempDir(), "local.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	exec(t, db, `
		CREATE TABLE inventory(side TEXT, run TEXT, start_s INTEGER, end_s INTEGER, PRIMARY KEY(side,run));
		CREATE TABLE samples(side TEXT, run TEXT, unit TEXT, t INTEGER, n INTEGER NOT NULL, PRIMARY KEY(side,run,unit,t));
		CREATE TABLE attempt_bounds(unit TEXT, start_s INTEGER, end_s INTEGER, low INTEGER, high INTEGER, CHECK(low <= high));
		CREATE TABLE receipts(event TEXT NOT NULL CHECK(
			(event ->> '$.specversion') IS '1.0' AND (event ->> '$.type') IS 'o2router.usage.v1'
			AND (event ->> '$.source') IS 'o2router/gateway' AND (event ->> '$.data.customer_id') IS 'local-customer'
			AND (event ->> '$.time') IS NOT NULL AND (event ->> '$.time') IS (event ->> '$.data.ended_at')
			AND json_type(event,'$.data.input_tokens') IS 'integer' AND json_type(event,'$.data.cached_input_tokens') IS 'integer'
			AND json_type(event,'$.data.output_tokens') IS 'integer'),
			source TEXT AS (event ->> '$.source') NOT NULL, id TEXT AS (event ->> '$.id') NOT NULL, UNIQUE(source,id));
		INSERT INTO inventory VALUES ('engine','v1',0,86400), ('observed','g1',0,86400), ('billable','g1',0,86400);
		CREATE TABLE provider_units(id TEXT, unit TEXT, n INTEGER, PRIMARY KEY(id,unit));
		INSERT INTO provider_units VALUES ('event-1','input',32), ('event-1','cached',16), ('event-1','output',5);
	`)
	for _, row := range [][2]string{{"engine", "v1"}, {"observed", "g1"}, {"billable", "g1"}} {
		exec(t, db, `INSERT INTO samples VALUES
			(?1,?2,'prompt',0,100), (?1,?2,'prompt',86400,148),
			(?1,?2,'generated',0,40), (?1,?2,'generated',86400,45)`, row[0], row[1])
	}
	record(t, db, "event-1", midnight.Add(time.Minute))
	record(t, db, "event-1", midnight.Add(time.Minute))  // Spool replay.
	record(t, db, "next-day", midnight.AddDate(0, 0, 1)) // Outside the finished day.
	return db
}

func verdict(left, right, low, high sql.NullInt64) string {
	if !left.Valid || !right.Valid || !low.Valid || !high.Valid {
		return "incomplete"
	}
	if d := left.Int64 - right.Int64; d < low.Int64 || d > high.Int64 {
		return "discrepancy"
	}
	if low.Int64 != 0 || high.Int64 != 0 {
		return "incomplete"
	}
	return "match"
}

func TestFixedPool(t *testing.T) {
	zero := sql.NullInt64{Valid: true}
	for _, tc := range []struct {
		name, change, unit string
		work, settlement   string
	}{
		{"prompt including cache", "", "prompt", "match", "match"},
		{"generated", "", "generated", "match", "match"},
		{"engine excess", `UPDATE samples SET n=173 WHERE side='engine' AND t=86400 AND unit='prompt'`, "prompt", "discrepancy", "match"},
		{"failed attempt did work but did not settle", `UPDATE samples SET n=n+4 WHERE side IN ('engine','observed') AND unit='generated' AND t=86400`, "generated", "match", "match"},
		{"all sinks lost event", `DELETE FROM receipts; DELETE FROM provider_units`, "generated", "match", "discrepancy"},
		{"short lived replica unsampled", `INSERT INTO inventory VALUES ('engine','v2',30,45)`, "prompt", "incomplete", "match"},
		{"stale final sample", `UPDATE samples SET t=86399 WHERE side='engine' AND t=86400`, "prompt", "incomplete", "match"},
		{"missing gateway", `DELETE FROM samples WHERE run='g1'`, "generated", "incomplete", "incomplete"},
		{"unexpected engine run", `INSERT INTO samples VALUES ('engine','other','prompt',3600,1)`, "prompt", "incomplete", "match"},
		{"visible reset despite rising end value", `INSERT INTO samples VALUES ('engine','v1','prompt',32000,99)`, "prompt", "incomplete", "match"},
		{"unknown retry work", `INSERT INTO attempt_bounds VALUES ('generated',30,45,0,NULL)`, "generated", "incomplete", "match"},
		{"unbounded UTC rollover", `INSERT INTO attempt_bounds VALUES ('prompt',86398,86402,NULL,NULL)`, "prompt", "incomplete", "match"},
		{"previous UTC day crosses into window", `INSERT INTO attempt_bounds VALUES ('prompt',-2,2,NULL,NULL)`, "prompt", "incomplete", "match"},
		{"next day only", `INSERT INTO attempt_bounds VALUES ('prompt',86400,86402,NULL,NULL)`, "prompt", "match", "match"},
		{"two bounded cancel tails", `INSERT INTO attempt_bounds VALUES ('generated',20,21,0,1),('generated',30,31,0,1);
			UPDATE samples SET n=47 WHERE side='engine' AND t=86400 AND unit='generated'`, "generated", "incomplete", "match"},
		{"cancel tail cannot explain shortfall", `INSERT INTO attempt_bounds VALUES ('generated',30,31,0,2);
			UPDATE samples SET n=43 WHERE side='engine' AND t=86400 AND unit='generated'`, "generated", "discrepancy", "match"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db := fixedPool(t)
			if tc.change != "" {
				exec(t, db, tc.change)
			}
			var engine, observed, billable, durable, low, high sql.NullInt64
			err := db.QueryRowContext(t.Context(), compareSQL, sql.Named("unit", tc.unit),
				sql.Named("start", "2026-12-01T00:00:00.000000Z"), sql.Named("end", "2026-12-02T00:00:00.000000Z"),
			).Scan(&engine, &observed, &billable, &durable, &low, &high)
			if err != nil {
				t.Fatal(err)
			}
			if w, s := verdict(engine, observed, low, high), verdict(billable, durable, zero, zero); w != tc.work || s != tc.settlement {
				t.Fatalf("work %s (%v vs %v), settlement %s (%v vs %v); want %s, %s", w, engine, observed, s, billable, durable, tc.work, tc.settlement)
			}
		})
	}
}

func TestProviderReadback(t *testing.T) {
	db := fixedPool(t)
	// Compare identities and quantities, not just totals. This provider double
	// stores one measurement per event and unit, unlike the record sink.
	check := func(missing, extra int) {
		t.Helper()
		var m, e int
		err := db.QueryRowContext(t.Context(), `
			WITH expected AS (
				SELECT receipts.id, j.key AS unit, j.value AS n FROM receipts,
				json_each(json_object('input',event ->> '$.data.input_tokens',
					'cached',event ->> '$.data.cached_input_tokens','output',event ->> '$.data.output_tokens')) j
				WHERE (event ->> '$.time') >= '2026-12-01T00:00:00.000000Z' AND (event ->> '$.time') < '2026-12-02T00:00:00.000000Z'
			)
			SELECT (SELECT count(*) FROM (SELECT * FROM expected EXCEPT SELECT * FROM provider_units)),
			       (SELECT count(*) FROM (SELECT * FROM provider_units EXCEPT SELECT * FROM expected))`).Scan(&m, &e)
		if err != nil || m != missing || e != extra {
			t.Fatalf("missing/extra = %d/%d (%v), want %d/%d", m, e, err, missing, extra)
		}
	}
	check(0, 0)
	exec(t, db, `UPDATE provider_units SET id='unrelated' WHERE unit='cached'`)
	check(1, 1)
	record(t, db, "event-2", midnight.Add(2*time.Minute)) // Same request ID, distinct settlement.
	check(4, 1)
	exec(t, db, `DELETE FROM receipts; DELETE FROM provider_units`)
	check(0, 0) // Both stores agree even when neither received the event.
}
