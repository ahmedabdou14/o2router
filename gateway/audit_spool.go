package gateway

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"sync"
	"syscall"

	_ "github.com/mattn/go-sqlite3" // Registers the driver for the audit spool.
)

// errAuditSpoolFull means another entry would pass the spool's byte cap.
var errAuditSpoolFull = errors.New("audit spool is full")

// auditSpool is the webhook overflow file. It follows the usage spool's
// durability choices (WAL, synchronous=NORMAL, an exclusive lock, a byte cap)
// without importing that package.
type auditSpool struct {
	path     string
	maxBytes int64

	mu     sync.Mutex
	db     *sql.DB
	lock   *os.File
	bytes  int64
	closed bool
}

func openAuditSpool(path string, maxBytes int64) (*auditSpool, error) {
	clean := filepath.Clean(path)
	if err := os.MkdirAll(filepath.Dir(clean), 0o700); err != nil {
		return nil, fmt.Errorf("mkdir: %w", err)
	}
	if err := rejectAuditSymlink(clean); err != nil {
		return nil, err
	}
	lock, err := os.OpenFile(clean+".lock", os.O_RDWR|os.O_CREATE|syscall.O_NOFOLLOW, 0o600) //nolint:gosec // lock beside the operator path
	if err != nil {
		return nil, fmt.Errorf("open lock: %w", err)
	}
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = lock.Close()
		return nil, fmt.Errorf("lock: %w", err)
	}
	q := url.Values{}
	q.Set("mode", "rwc")
	q.Set("_txlock", "immediate")
	q.Set("_busy_timeout", "5000")
	q.Set("_journal_mode", "WAL")
	q.Set("_synchronous", "NORMAL")
	dsn := (&url.URL{Scheme: "file", Opaque: clean, RawQuery: q.Encode()}).String()
	db, err := sql.Open("sqlite3", dsn)
	if err != nil {
		_ = lock.Close()
		return nil, err
	}
	db.SetMaxOpenConns(1)
	if _, err := db.ExecContext(context.Background(), `CREATE TABLE IF NOT EXISTS waiting (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		data BLOB NOT NULL
	)`); err != nil {
		_ = db.Close()
		_ = lock.Close()
		return nil, fmt.Errorf("schema: %w", err)
	}
	var n int64
	if err := db.QueryRowContext(context.Background(), `SELECT coalesce(sum(length(data)), 0) FROM waiting`).Scan(&n); err != nil {
		_ = db.Close()
		_ = lock.Close()
		return nil, err
	}
	return &auditSpool{path: clean, maxBytes: maxBytes, db: db, lock: lock, bytes: n}, nil
}

func (s *auditSpool) append(ctx context.Context, data []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return errors.New("audit spool is closed")
	}
	if s.maxBytes > 0 && s.bytes+int64(len(data)) > s.maxBytes {
		return errAuditSpoolFull
	}
	if _, err := s.db.ExecContext(ctx, `INSERT INTO waiting (data) VALUES (?)`, data); err != nil {
		return err
	}
	s.bytes += int64(len(data))
	return nil
}

func (s *auditSpool) next(ctx context.Context) (int64, []byte, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return 0, nil, false, errors.New("audit spool is closed")
	}
	var id int64
	var data []byte
	err := s.db.QueryRowContext(ctx, `SELECT id, data FROM waiting ORDER BY id LIMIT 1`).Scan(&id, &data)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil, false, nil
	}
	if err != nil {
		return 0, nil, false, err
	}
	return id, data, true, nil
}

func (s *auditSpool) remove(ctx context.Context, id int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return errors.New("audit spool is closed")
	}
	var n int64
	err := s.db.QueryRowContext(ctx, `DELETE FROM waiting WHERE id = ? RETURNING length(data)`, id).Scan(&n)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	s.bytes -= n
	if s.bytes < 0 {
		s.bytes = 0
	}
	return nil
}

func (s *auditSpool) Close() error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	s.closed = true
	err := s.db.Close()
	if s.lock != nil {
		err = errors.Join(err, s.lock.Close())
	}
	return err
}

func rejectAuditSymlink(path string) error {
	for _, name := range []string{path, path + "-wal", path + "-shm"} {
		info, err := os.Lstat(name)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("audit spool: refusing symbolic link %s", name)
		}
	}
	return nil
}
