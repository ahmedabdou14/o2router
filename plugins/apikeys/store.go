package apikeys

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"runtime"
	"time"

	"github.com/mattn/go-sqlite3"
)

// Key is one API key row as the request path reads it. Slices are never nil
// after a lookup: an empty list is the deny-all answer.
type Key struct {
	ID   string
	Name string

	UserID       string
	UserEmail    string
	TeamID       string
	TeamName     string
	CustomerID   string
	CustomerName string

	AllowedModels    []string
	AllowedMCPTools  []string
	DedicatedModels  []string
	DefaultFallbacks []string

	CustomerCIDRs []netip.Prefix
	TeamCIDRs     []netip.Prefix
	UserCIDRs     []netip.Prefix
	KeyCIDRs      []netip.Prefix

	ExpiresAt time.Time
	RevokedAt time.Time
}

// Record is a key row as a source writes it.
type Record struct {
	Hash string
	Key
	RowVersion int64
}

const schemaSQL = `
CREATE TABLE IF NOT EXISTS inland_api_keys (
	key_hash          TEXT PRIMARY KEY,
	id                TEXT NOT NULL UNIQUE,
	name              TEXT NOT NULL,
	user_id           TEXT NOT NULL,
	user_email        TEXT NOT NULL,
	team_id           TEXT NOT NULL,
	team_name         TEXT NOT NULL,
	customer_id       TEXT NOT NULL,
	customer_name     TEXT NOT NULL,
	allowed_models    TEXT NOT NULL,
	allowed_mcp_tools TEXT NOT NULL,
	dedicated_models  TEXT NOT NULL,
	default_fallbacks TEXT NOT NULL,
	customer_cidrs    TEXT NOT NULL,
	team_cidrs        TEXT NOT NULL,
	user_cidrs        TEXT NOT NULL,
	key_cidrs         TEXT NOT NULL,
	expires_at        INTEGER,
	revoked_at        INTEGER,
	row_version       INTEGER NOT NULL
) WITHOUT ROWID;`

const lookupSQL = `SELECT id, name, user_id, user_email, team_id, team_name, customer_id, customer_name,
	allowed_models, allowed_mcp_tools, dedicated_models, default_fallbacks,
	customer_cidrs, team_cidrs, user_cidrs, key_cidrs, expires_at, revoked_at
FROM inland_api_keys WHERE key_hash = ?`

const insertSQL = `INSERT INTO inland_api_keys (key_hash, id, name, user_id, user_email, team_id, team_name,
	customer_id, customer_name, allowed_models, allowed_mcp_tools, dedicated_models, default_fallbacks,
	customer_cidrs, team_cidrs, user_cidrs, key_cidrs, expires_at, revoked_at, row_version)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`

const mmapSize = 256 << 20

type connector struct{ dsn, pragma string }

// Connect avoids sqlite3.SQLiteConn methods, which cgo-free builds lack.
func (c connector) Connect(ctx context.Context) (driver.Conn, error) {
	conn, err := c.Driver().Open(c.dsn)
	if err != nil || c.pragma == "" {
		return conn, err
	}
	if _, err = conn.(driver.ExecerContext).ExecContext(ctx, c.pragma, nil); err != nil { //nolint:errcheck,forcetypeassert // The cgo driver is the only one that opens, and its connections implement it.
		return nil, errors.Join(err, conn.Close())
	}
	return conn, nil
}
func (connector) Driver() driver.Driver { return &sqlite3.SQLiteDriver{} }

// Store is the local SQLite replica every lookup reads. One connection writes;
// a pool of read-only, memory-mapped connections serves the request path through
// a single prepared primary-key lookup, so no key set is ever held in Go memory.
type Store struct {
	writer *sql.DB
	reader *sql.DB
	lookup *sql.Stmt
}

// OpenStore opens or creates the database at path in WAL mode.
func OpenStore(ctx context.Context, path string) (*Store, error) {
	// SQLite gives the WAL and shared-memory files the main file's mode.
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600) //nolint:gosec // operator-configured replica path
	if err != nil {
		return nil, fmt.Errorf("apikeys: open store: %w", err)
	}
	if err := f.Close(); err != nil {
		return nil, fmt.Errorf("apikeys: open store: %w", err)
	}

	wq := url.Values{}
	wq.Set("mode", "rwc")
	wq.Set("_journal_mode", "WAL")
	wq.Set("_synchronous", "NORMAL")
	wq.Set("_txlock", "immediate")
	wq.Set("_busy_timeout", "5000")
	writer := sql.OpenDB(connector{dsn: fileDSN(path, wq)})
	writer.SetMaxOpenConns(1)
	if _, err := writer.ExecContext(ctx, schemaSQL); err != nil {
		_ = writer.Close()
		return nil, fmt.Errorf("apikeys: init schema: %w", err)
	}

	rq := url.Values{}
	rq.Set("mode", "ro")
	rq.Set("_query_only", "true")
	rq.Set("_busy_timeout", "5000")
	reader := sql.OpenDB(connector{dsn: fileDSN(path, rq), pragma: fmt.Sprintf("PRAGMA mmap_size = %d", mmapSize)})
	reader.SetMaxOpenConns(runtime.GOMAXPROCS(0))
	lookup, err := reader.PrepareContext(ctx, lookupSQL)
	if err != nil {
		_ = reader.Close()
		_ = writer.Close()
		return nil, fmt.Errorf("apikeys: prepare lookup: %w", err)
	}
	return &Store{writer: writer, reader: reader, lookup: lookup}, nil
}

func fileDSN(path string, q url.Values) string {
	return (&url.URL{Scheme: "file", Path: path, RawQuery: q.Encode()}).String()
}

// Close releases both handles.
func (s *Store) Close() error {
	return errors.Join(s.lookup.Close(), s.reader.Close(), s.writer.Close())
}

// Replace swaps the whole key set in one transaction, so a reader sees either
// the old set or the new one.
func (s *Store) Replace(ctx context.Context, records []Record) error {
	tx, err := s.writer.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, "DELETE FROM inland_api_keys"); err != nil {
		return err
	}
	stmt, err := tx.PrepareContext(ctx, insertSQL)
	if err != nil {
		return err
	}
	defer func() { _ = stmt.Close() }()
	for i := range records {
		if _, err := stmt.ExecContext(ctx, insertArgs(&records[i])...); err != nil {
			return fmt.Errorf("apikeys: insert key %q: %w", records[i].ID, err)
		}
	}
	return tx.Commit()
}

// upsertSQL updates a row in place when its hash is unchanged.
const upsertSQL = insertSQL + `
ON CONFLICT(key_hash) DO UPDATE SET id = excluded.id, name = excluded.name, user_id = excluded.user_id,
	user_email = excluded.user_email, team_id = excluded.team_id, team_name = excluded.team_name,
	customer_id = excluded.customer_id, customer_name = excluded.customer_name,
	allowed_models = excluded.allowed_models, allowed_mcp_tools = excluded.allowed_mcp_tools,
	dedicated_models = excluded.dedicated_models, default_fallbacks = excluded.default_fallbacks,
	customer_cidrs = excluded.customer_cidrs, team_cidrs = excluded.team_cidrs, user_cidrs = excluded.user_cidrs,
	key_cidrs = excluded.key_cidrs, expires_at = excluded.expires_at, revoked_at = excluded.revoked_at,
	row_version = excluded.row_version`

// UpsertBatch inserts or updates records in one transaction. A key whose hash
// changed replaces its old row, so the old secret stops working in the same
// commit that makes the new one work.
func (s *Store) UpsertBatch(ctx context.Context, records []Record) error {
	if len(records) == 0 {
		return nil
	}
	tx, err := s.writer.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	stale, err := tx.PrepareContext(ctx, "DELETE FROM inland_api_keys WHERE id = ? AND key_hash <> ?")
	if err != nil {
		return err
	}
	defer func() { _ = stale.Close() }()
	upsert, err := tx.PrepareContext(ctx, upsertSQL)
	if err != nil {
		return err
	}
	defer func() { _ = upsert.Close() }()
	for i := range records {
		r := &records[i]
		if _, err := stale.ExecContext(ctx, r.ID, r.Hash); err != nil {
			return fmt.Errorf("apikeys: replace key %q: %w", r.ID, err)
		}
		if _, err := upsert.ExecContext(ctx, insertArgs(r)...); err != nil {
			return fmt.Errorf("apikeys: upsert key %q: %w", r.ID, err)
		}
	}
	return tx.Commit()
}

// DeleteIDs removes the keys with these IDs in one transaction.
func (s *Store) DeleteIDs(ctx context.Context, ids []string) error {
	if len(ids) == 0 {
		return nil
	}
	tx, err := s.writer.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	for _, id := range ids {
		if _, err := tx.ExecContext(ctx, "DELETE FROM inland_api_keys WHERE id = ?", id); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// Count returns how many keys the replica holds.
func (s *Store) Count(ctx context.Context) (int, error) {
	var n int
	err := s.reader.QueryRowContext(ctx, "SELECT COUNT(*) FROM inland_api_keys").Scan(&n)
	return n, err
}

// Lookup returns the key stored under hash, or nil when there is none.
func (s *Store) Lookup(ctx context.Context, hash string) (*Key, error) {
	var (
		k                                         Key
		models, tools, dedicated, fallbacks       string
		customerNets, teamNets, userNets, keyNets string
		expires, revoked                          sql.NullInt64
	)
	// The read stays bounded without cancellation: busy_timeout caps any lock
	// wait, and the pool only queues behind other single-row reads. A
	// cancellable context costs a watcher goroutine per query in database/sql
	// and the driver.
	err := s.lookup.QueryRowContext(context.WithoutCancel(ctx), hash).Scan(
		&k.ID, &k.Name, &k.UserID, &k.UserEmail, &k.TeamID, &k.TeamName, &k.CustomerID, &k.CustomerName,
		&models, &tools, &dedicated, &fallbacks, &customerNets, &teamNets, &userNets, &keyNets, &expires, &revoked)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	for _, f := range []struct {
		raw string
		dst *[]string
	}{{models, &k.AllowedModels}, {tools, &k.AllowedMCPTools}, {dedicated, &k.DedicatedModels}, {fallbacks, &k.DefaultFallbacks}} {
		if err := json.Unmarshal([]byte(f.raw), f.dst); err != nil {
			return nil, fmt.Errorf("apikeys: decode key %q: %w", k.ID, err)
		}
		if *f.dst == nil {
			*f.dst = []string{}
		}
	}
	for _, f := range []struct {
		raw string
		dst *[]netip.Prefix
	}{{customerNets, &k.CustomerCIDRs}, {teamNets, &k.TeamCIDRs}, {userNets, &k.UserCIDRs}, {keyNets, &k.KeyCIDRs}} {
		if *f.dst, err = decodePrefixes(f.raw); err != nil {
			return nil, fmt.Errorf("apikeys: decode key %q: %w", k.ID, err)
		}
	}
	if expires.Valid {
		k.ExpiresAt = time.UnixMilli(expires.Int64)
	}
	if revoked.Valid {
		k.RevokedAt = time.UnixMilli(revoked.Int64)
	}
	return &k, nil
}

func insertArgs(r *Record) []any {
	return []any{
		r.Hash, r.ID, r.Name, r.UserID, r.UserEmail, r.TeamID, r.TeamName, r.CustomerID, r.CustomerName,
		encodeList(r.AllowedModels), encodeList(r.AllowedMCPTools), encodeList(r.DedicatedModels), encodeList(r.DefaultFallbacks),
		encodePrefixes(r.CustomerCIDRs), encodePrefixes(r.TeamCIDRs), encodePrefixes(r.UserCIDRs), encodePrefixes(r.KeyCIDRs),
		nullTime(r.ExpiresAt), nullTime(r.RevokedAt), r.RowVersion,
	}
}

func encodeList(v []string) string {
	if v == nil {
		v = []string{}
	}
	b, _ := json.Marshal(v)
	return string(b)
}

func encodePrefixes(v []netip.Prefix) string {
	out := make([]string, len(v))
	for i, p := range v {
		out[i] = p.String()
	}
	return encodeList(out)
}

func decodePrefixes(raw string) ([]netip.Prefix, error) {
	var list []string
	if err := json.Unmarshal([]byte(raw), &list); err != nil {
		return nil, err
	}
	out := make([]netip.Prefix, len(list))
	for i, s := range list {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return nil, err
		}
		out[i] = p
	}
	return out, nil
}

func nullTime(t time.Time) sql.NullInt64 {
	if t.IsZero() {
		return sql.NullInt64{}
	}
	return sql.NullInt64{Int64: t.UnixMilli(), Valid: true}
}
