// Package spool persists undelivered and refused usage events in a bounded SQLite
// WAL file so metering survives downstream receiver outages and process restarts.
package spool

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/mattn/go-sqlite3"
)

const (
	// formatVersion is stored in the file's user_version. Open refuses a
	// file of another version rather than misread its events.
	formatVersion = 2
	busyTimeout   = 5 * time.Second
	walLimit      = 4 << 20
)

// ErrFull means writing events would exceed the configured byte cap.
var ErrFull = errors.New("usage spool is at its size cap")

var errClosed = errors.New("usage spool is closed")

var schemaSQL = fmt.Sprintf(`
BEGIN;
CREATE TABLE waiting (
	id       INTEGER PRIMARY KEY AUTOINCREMENT,
	event_id TEXT    NOT NULL,
	ended    INTEGER NOT NULL,
	data     BLOB    NOT NULL
);
CREATE INDEX waiting_ended ON waiting (ended);
CREATE TABLE refused (
	id         INTEGER PRIMARY KEY AUTOINCREMENT,
	event_id   TEXT    NOT NULL,
	ended      INTEGER NOT NULL,
	refused_at INTEGER NOT NULL,
	reason     TEXT    NOT NULL,
	data       BLOB    NOT NULL
);
CREATE INDEX refused_ended ON refused (ended);
PRAGMA user_version = %d;
COMMIT;
`, formatVersion)

// Caps bounds each table by serialized payload bytes and configures file lifecycle.
type Caps struct {
	Waiting int64
	Refused int64
	// KeepOpen keeps the SQLite handle open when both tables drain to empty during
	// normal operation (used by write-ahead mode to avoid recreating the file on
	// every flush tick). An empty file is still deleted on Close.
	KeepOpen bool
}

// Entry is one serialized event payload stored in the spool. ID is the row,
// EventID the event's own ID.
type Entry struct {
	ID      int64
	EventID string
	EndedAt time.Time
	Data    []byte
}

// Refusal records an event permanently refused by a downstream sink.
type Refusal struct {
	Entry  Entry
	Reason string
}

// Stats summarizes spool occupancy without hitting disk.
type Stats struct {
	Waiting       int64
	WaitingBytes  int64
	Refused       int64
	RefusedBytes  int64
	OldestWaiting time.Time
}

// Spool owns one sink's SQLite spool file guarded by an exclusive flock.
type Spool struct {
	path string
	caps Caps
	lock *fileLock

	mu     sync.Mutex
	db     *sql.DB
	closed bool

	stats atomic.Pointer[Stats]
}

// Open opens or lazily prepares a spool at path. The database file is only created on
// the first write and deleted automatically once both tables become empty.
func Open(ctx context.Context, path string, caps Caps) (*Spool, error) {
	clean := filepath.Clean(path)
	if err := os.MkdirAll(filepath.Dir(clean), 0o750); err != nil {
		return nil, fmt.Errorf("spool: create parent dir: %w", err)
	}
	if err := rejectSymlinks(clean); err != nil {
		return nil, err
	}
	lock, err := acquireLock(clean)
	if err != nil {
		return nil, err
	}
	s := &Spool{path: clean, caps: caps, lock: lock}
	s.stats.Store(&Stats{})

	if fileExists(clean) {
		db, err := openSQLite(ctx, clean)
		if err != nil {
			_ = lock.release()
			return nil, err
		}
		s.db = db
		if err := s.loadStats(ctx); err != nil {
			_ = s.Close()
			return nil, err
		}
	}
	return s, nil
}

// Stats returns the current cached spool occupancy.
func (s *Spool) Stats() Stats {
	if s == nil {
		return Stats{}
	}
	return *s.stats.Load()
}

// Append writes entries into the waiting table in one transaction.
func (s *Spool) Append(ctx context.Context, entries []Entry) error {
	_, err := s.AppendIDs(ctx, entries)
	return err
}

// AppendIDs writes entries into the waiting table in one transaction and returns
// the assigned row IDs in insertion order.
func (s *Spool) AppendIDs(ctx context.Context, entries []Entry) ([]int64, error) {
	if len(entries) == 0 {
		return nil, nil
	}
	var addBytes int64
	for _, e := range entries {
		addBytes += int64(len(e.Data))
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.caps.Waiting > 0 && s.Stats().WaitingBytes+addBytes > s.caps.Waiting {
		return nil, ErrFull
	}
	ids := make([]int64, len(entries))
	err := s.writeTx(ctx, func(tx *sql.Tx) (statsDelta, error) {
		stmt, err := tx.PrepareContext(ctx, `INSERT INTO waiting (event_id, ended, data) VALUES (?, ?, ?)`)
		if err != nil {
			return statsDelta{}, err
		}
		defer func() { _ = stmt.Close() }()
		for i, e := range entries {
			res, err := stmt.ExecContext(ctx, e.EventID, e.EndedAt.UnixMicro(), e.Data)
			if err != nil {
				return statsDelta{}, err
			}
			id, err := res.LastInsertId()
			if err != nil {
				return statsDelta{}, err
			}
			ids[i] = id
		}
		return statsDelta{waiting: int64(len(entries)), waitingBytes: addBytes}, nil
	})
	if err != nil {
		return nil, err
	}
	return ids, nil
}

// Next reads up to limit waiting entries with ID > after in insertion order.
func (s *Spool) Next(ctx context.Context, after int64, limit int) ([]Entry, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil || limit <= 0 {
		return nil, nil
	}
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, event_id, ended, data FROM waiting WHERE id > ? ORDER BY id LIMIT ?`, after, limit)
	if err != nil {
		return nil, fmt.Errorf("spool: query waiting: %w", err)
	}
	defer func() { _ = rows.Close() }()

	var out []Entry
	for rows.Next() {
		var e Entry
		var endedMicro int64
		if err := rows.Scan(&e.ID, &e.EventID, &endedMicro, &e.Data); err != nil {
			return nil, fmt.Errorf("spool: scan waiting: %w", err)
		}
		e.EndedAt = time.UnixMicro(endedMicro).UTC()
		out = append(out, e)
	}
	return out, rows.Err()
}

// Remove deletes delivered waiting rows by ID.
func (s *Spool) Remove(ctx context.Context, ids []int64) error {
	if len(ids) == 0 {
		return nil
	}
	rawIDs, err := json.Marshal(ids)
	if err != nil {
		return fmt.Errorf("spool: marshal ids: %w", err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return nil
	}
	return s.writeTx(ctx, func(tx *sql.Tx) (statsDelta, error) {
		n, sz, err := countAndSum(tx.QueryContext(ctx,
			`DELETE FROM waiting WHERE id IN (SELECT value FROM json_each(?)) RETURNING length(data)`, rawIDs))
		return statsDelta{waiting: -n, waitingBytes: -sz}, err
	})
}

// Refuse records permanently rejected events into the refused table and removes any waiting IDs.
func (s *Spool) Refuse(ctx context.Context, refusals []Refusal) error {
	if len(refusals) == 0 {
		return nil
	}
	var addBytes int64
	var waitingIDs []int64
	for _, r := range refusals {
		addBytes += int64(len(r.Entry.Data) + len(r.Reason))
		if r.Entry.ID > 0 {
			waitingIDs = append(waitingIDs, r.Entry.ID)
		}
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.caps.Refused > 0 && s.Stats().RefusedBytes+addBytes > s.caps.Refused {
		return ErrFull
	}
	nowMicro := time.Now().UnixMicro()
	return s.writeTx(ctx, func(tx *sql.Tx) (statsDelta, error) {
		stmt, err := tx.PrepareContext(ctx,
			`INSERT INTO refused (event_id, ended, refused_at, reason, data) VALUES (?, ?, ?, ?, ?)`)
		if err != nil {
			return statsDelta{}, err
		}
		defer func() { _ = stmt.Close() }()
		for _, r := range refusals {
			if _, err := stmt.ExecContext(ctx, r.Entry.EventID, r.Entry.EndedAt.UnixMicro(), nowMicro, r.Reason, r.Entry.Data); err != nil {
				return statsDelta{}, err
			}
		}
		d := statsDelta{refused: int64(len(refusals)), refusedBytes: addBytes}
		if len(waitingIDs) > 0 {
			rawIDs, _ := json.Marshal(waitingIDs)
			n, sz, err := countAndSum(tx.QueryContext(ctx,
				`DELETE FROM waiting WHERE id IN (SELECT value FROM json_each(?)) RETURNING length(data)`, rawIDs))
			if err != nil {
				return statsDelta{}, err
			}
			d.waiting = -n
			d.waitingBytes = -sz
		}
		return d, nil
	})
}

// Close closes the database handle, removes the file when both tables are empty,
// and releases the exclusive flock.
func (s *Spool) Close() error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closed = true
	st := s.Stats()
	removeEmpty := s.db != nil && st.Waiting == 0 && st.Refused == 0
	var errs []error
	if s.db != nil {
		if err := s.db.Close(); err != nil {
			errs = append(errs, err)
			removeEmpty = false
		}
		s.db = nil
	}
	if removeEmpty {
		_ = os.Remove(s.path)
		_ = os.Remove(s.path + "-wal")
		_ = os.Remove(s.path + "-shm")
	}
	errs = append(errs, s.lock.release())
	return errors.Join(errs...)
}

type statsDelta struct {
	waiting, waitingBytes int64
	refused, refusedBytes int64
}

func (s *Spool) writeTx(ctx context.Context, fn func(*sql.Tx) (statsDelta, error)) error {
	if s.closed {
		return errClosed
	}
	if s.db == nil {
		db, err := createSQLite(ctx, s.path)
		if err != nil {
			return err
		}
		s.db = db
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("spool: begin tx: %w", err)
	}
	d, err := fn(tx)
	if err != nil {
		_ = tx.Rollback()
		return fmt.Errorf("spool: tx: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("spool: commit: %w", err)
	}

	st := s.Stats()
	st.Waiting = max(st.Waiting+d.waiting, 0)
	st.WaitingBytes = max(st.WaitingBytes+d.waitingBytes, 0)
	st.Refused = max(st.Refused+d.refused, 0)
	st.RefusedBytes = max(st.RefusedBytes+d.refusedBytes, 0)
	if st.Waiting == 0 && st.Refused == 0 {
		if !s.caps.KeepOpen {
			_ = s.db.Close()
			s.db = nil
			_ = os.Remove(s.path)
		}
		s.stats.Store(&Stats{})
		return nil
	}
	if st.Waiting > 0 {
		var oldest sql.NullInt64
		if err := s.db.QueryRowContext(ctx, `SELECT min(ended) FROM waiting`).Scan(&oldest); err == nil && oldest.Valid {
			st.OldestWaiting = time.UnixMicro(oldest.Int64).UTC()
		}
	} else {
		st.OldestWaiting = time.Time{}
	}
	s.stats.Store(&st)
	return nil
}

func (s *Spool) loadStats(ctx context.Context) error {
	var st Stats
	var oldest sql.NullInt64
	err := s.db.QueryRowContext(ctx, `SELECT
		(SELECT count(*) FROM waiting),
		(SELECT coalesce(sum(length(data)), 0) FROM waiting),
		(SELECT count(*) FROM refused),
		(SELECT coalesce(sum(length(data) + length(reason)), 0) FROM refused),
		(SELECT min(ended) FROM waiting)`).
		Scan(&st.Waiting, &st.WaitingBytes, &st.Refused, &st.RefusedBytes, &oldest)
	if err != nil {
		return fmt.Errorf("spool: load stats: %w", err)
	}
	if oldest.Valid {
		st.OldestWaiting = time.UnixMicro(oldest.Int64).UTC()
	}
	s.stats.Store(&st)
	return nil
}

func countAndSum(rows *sql.Rows, err error) (n, sum int64, _ error) {
	if err != nil {
		return 0, 0, err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var v int64
		if err := rows.Scan(&v); err != nil {
			return 0, 0, err
		}
		n++
		sum += v
	}
	return n, sum, rows.Err()
}

type sqliteConnector struct{ dsn string }

// Connect avoids sqlite3.SQLiteConn methods, which cgo-free builds lack.
func (c sqliteConnector) Connect(ctx context.Context) (driver.Conn, error) {
	conn, err := c.Driver().Open(c.dsn)
	if err != nil {
		return nil, err
	}
	if _, err = conn.(driver.ExecerContext).ExecContext(ctx, fmt.Sprintf("PRAGMA journal_size_limit = %d", walLimit), nil); err != nil { //nolint:errcheck,forcetypeassert // The cgo driver is the only one that opens, and its connections implement it.
		return nil, errors.Join(err, conn.Close())
	}
	return conn, nil
}
func (sqliteConnector) Driver() driver.Driver { return &sqlite3.SQLiteDriver{} }

func createSQLite(ctx context.Context, path string) (*sql.DB, error) {
	if err := rejectSymlinks(path); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600) //nolint:gosec // operator-configured spool path
	if err == nil {
		_ = os.Remove(path + "-wal")
		_ = os.Remove(path + "-shm")
		if cerr := f.Close(); cerr != nil {
			return nil, fmt.Errorf("spool: close new file: %w", cerr)
		}
	} else if !errors.Is(err, os.ErrExist) {
		return nil, fmt.Errorf("spool: create file: %w", err)
	}
	return openSQLite(ctx, path)
}

func openSQLite(ctx context.Context, path string) (*sql.DB, error) {
	q := url.Values{}
	q.Set("mode", "rw")
	q.Set("_txlock", "immediate")
	q.Set("_busy_timeout", strconv.FormatInt(busyTimeout.Milliseconds(), 10))
	q.Set("_auto_vacuum", "incremental")
	q.Set("_journal_mode", "WAL")
	q.Set("_synchronous", "NORMAL")
	dsn := (&url.URL{Scheme: "file", Path: path, RawQuery: q.Encode()}).String()
	db := sql.OpenDB(sqliteConnector{dsn: dsn})
	db.SetMaxOpenConns(1)
	if err := checkFormat(ctx, db, path); err != nil {
		_ = db.Close()
		return nil, err
	}
	return db, nil
}

// checkFormat creates the schema in a file that has none and refuses a file
// written in another format.
func checkFormat(ctx context.Context, db *sql.DB, path string) error {
	var version, tables int
	if err := db.QueryRowContext(ctx, `SELECT (SELECT user_version FROM pragma_user_version), (SELECT count(*) FROM sqlite_schema)`).
		Scan(&version, &tables); err != nil {
		return fmt.Errorf("spool: read format: %w", err)
	}
	switch {
	case tables == 0:
		if _, err := db.ExecContext(ctx, schemaSQL); err != nil {
			return fmt.Errorf("spool: init schema: %w", err)
		}
	case version != formatVersion:
		return fmt.Errorf("spool: %s holds events in format %d, not %d; deliver them with the O2 Router version that wrote them or move the file aside", path, version, formatVersion)
	}
	return nil
}

func rejectSymlinks(path string) error {
	for _, f := range []string{path, path + "-wal", path + "-shm"} {
		info, err := os.Lstat(f)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return fmt.Errorf("spool: stat %s: %w", f, err)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("spool: refusing symbolic link %s", f)
		}
	}
	return nil
}

func fileExists(path string) bool {
	_, err := os.Lstat(path)
	return err == nil
}

type fileLock struct{ f *os.File }

func acquireLock(path string) (*fileLock, error) {
	f, err := os.OpenFile(path+".lock", os.O_RDWR|os.O_CREATE|syscall.O_NOFOLLOW, 0o600) //nolint:gosec // lock file next to configured spool path
	if err != nil {
		return nil, fmt.Errorf("spool: open lock: %w", err)
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("spool: %s is already locked by another process: %w", path, err)
	}
	return &fileLock{f: f}, nil
}

func (l *fileLock) release() error {
	if l == nil || l.f == nil {
		return nil
	}
	// A concurrent fork can still hold this file description until exec.
	unlockErr := syscall.Flock(int(l.f.Fd()), syscall.LOCK_UN)
	closeErr := l.f.Close()
	l.f = nil
	return errors.Join(unlockErr, closeErr)
}
