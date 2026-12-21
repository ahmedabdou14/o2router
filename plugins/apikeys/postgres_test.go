package apikeys

import (
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// referenceSchema is the table, sequence and trigger the site docs describe.
const referenceSchema = `
CREATE SEQUENCE inland_api_keys_row_version;
CREATE TABLE inland_api_keys (
	id                text PRIMARY KEY,
	key_hash          text NOT NULL UNIQUE,
	name              text,
	user_id           text,
	user_email        text,
	user_cidrs        text[],
	team_id           text,
	team_name         text,
	team_cidrs        text[],
	customer_id       text,
	customer_name     text,
	customer_cidrs    text[],
	key_cidrs         text[],
	allowed_models    text[],
	allowed_mcp_tools text[],
	dedicated_models  text[],
	default_fallbacks text[],
	expires_at        timestamptz,
	revoked_at        timestamptz,
	row_version       bigint NOT NULL
);
CREATE INDEX inland_api_keys_row_version_idx ON inland_api_keys (row_version);
CREATE FUNCTION inland_api_keys_touch() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
	PERFORM pg_advisory_xact_lock(hashtext('inland_api_keys'));
	NEW.row_version := nextval('inland_api_keys_row_version');
	PERFORM pg_notify('inland_api_keys_changed', '');
	RETURN NEW;
END $$;
CREATE TRIGGER inland_api_keys_touch BEFORE INSERT OR UPDATE ON inland_api_keys
	FOR EACH ROW EXECUTE FUNCTION inland_api_keys_touch();`

// TestPostgresSource_Live runs against a real server named by
// O2ROUTER_TEST_POSTGRES_DSN, in a throwaway schema.
func TestPostgresSource_Live(t *testing.T) {
	dsn := os.Getenv("O2ROUTER_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("O2ROUTER_TEST_POSTGRES_DSN is not set")
	}
	conn, err := pgx.Connect(t.Context(), dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close(t.Context()) })
	schema := "apikeys_test_" + strconv.FormatInt(time.Now().UnixNano(), 36)
	for _, q := range []string{"CREATE SCHEMA " + schema, "SET search_path TO " + schema, referenceSchema} {
		if _, err := conn.Exec(t.Context(), q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	t.Cleanup(func() { _, _ = conn.Exec(t.Context(), "DROP SCHEMA "+schema+" CASCADE") })
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := conn.Exec(t.Context(), q, args...); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	alpha, alphaSecret := keyFor(t, "alpha")
	exec("INSERT INTO inland_api_keys (id, key_hash, allowed_models, key_cidrs) VALUES ($1, $2, $3, NULL)", alpha.ID, alpha.Hash, []string{"*"})

	cfg := Config{
		Backend: BackendPostgres, DSN: dsn + "&search_path=" + schema + "&application_name=" + schema, Providers: []string{"openai"},
		SyncInterval: 5 * time.Minute, StaleAfter: 10 * time.Minute, MaxStale: 15 * time.Minute, FullReconcileInterval: 24 * time.Hour,
	}
	var pods []*Plugin
	for range 2 {
		cfg.DBPath = filepath.Join(t.TempDir(), "keys.db")
		p, err := New(t.Context(), cfg, Options{Logger: slog.New(slog.DiscardHandler)})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = p.Cleanup() })
		pods = append(pods, p)
	}
	a, b := pods[0], pods[1]
	if got := authCode(t, b, alphaSecret); got != "ok" {
		t.Fatalf("initial load: %s", got)
	}

	cutListen := func() {
		exec("SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE application_name = $1 AND query LIKE 'LISTEN %'", schema)
	}
	// Both LISTEN connections are cut; each pod reconnects and still wakes.
	cutListen()
	exec("UPDATE inland_api_keys SET revoked_at = now() - interval '1 second' WHERE id = $1", alpha.ID)
	waitFor(t, "b to refuse the revoked key", func() bool { return authCode(t, b, alphaSecret) == "revoked_api_key" })
	waitFor(t, "a to refuse the revoked key", func() bool { return authCode(t, a, alphaSecret) == "revoked_api_key" })

	beta, betaSecret := keyFor(t, "beta")
	exec("INSERT INTO inland_api_keys (id, key_hash, allowed_models) VALUES ($1, $2, $3)", beta.ID, beta.Hash, []string{"gpt-4o"})
	waitFor(t, "b to accept the new key", func() bool { return authCode(t, b, betaSecret) == "ok" })
	waitFor(t, "a to accept the new key", func() bool { return authCode(t, a, betaSecret) == "ok" })

	exec("UPDATE inland_api_keys SET revoked_at = now() WHERE id = $1", beta.ID)
	committed := time.Now()
	waitFor(t, "both connected replicas to refuse the revoked key", func() bool {
		return authCode(t, a, betaSecret) == "revoked_api_key" && authCode(t, b, betaSecret) == "revoked_api_key"
	})
	if elapsed := time.Since(committed); elapsed > time.Second {
		t.Fatalf("revocation reached both replicas after %v, want at most 1s", elapsed)
	}

	// A hard delete sends no notification and leaves no newer row_version, so
	// only the snapshot each pod takes when LISTEN reconnects removes it.
	exec("DELETE FROM inland_api_keys WHERE id = $1", beta.ID)
	cutListen()
	waitFor(t, "b to drop the deleted key", func() bool { return authCode(t, b, betaSecret) == "invalid_api_key" })
	waitFor(t, "a to drop the deleted key", func() bool { return authCode(t, a, betaSecret) == "invalid_api_key" })
	if st := b.Status(); st["row_version"] != int64(2) || st["sync_errors_total"] != int64(0) || st["stale"] != false {
		t.Fatalf("status = %v", st)
	}
}

// waitFor polls in real time, because a live server's I/O cannot run in a
// synctest bubble.
func waitFor(t *testing.T, what string, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !ok() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}
