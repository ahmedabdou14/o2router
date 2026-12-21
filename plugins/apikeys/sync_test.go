package apikeys

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/maximhq/bifrost/core/schemas"
)

// memSource is a Source over a map, shared by several plugins the way one
// Postgres table is shared by every node.
type memSource struct {
	mu       sync.Mutex
	rows     map[string]SourceKey
	version  int64
	err      error
	watchers map[chan struct{}]struct{}
	watching atomic.Int64
	closed   atomic.Int64
}

func newMemSource(keys ...StaticKey) *memSource {
	s := &memSource{rows: map[string]SourceKey{}, watchers: map[chan struct{}]struct{}{}}
	for _, k := range keys {
		s.put(k)
	}
	return s
}

// put writes a row with the next row_version and notifies every watcher, as
// the reference trigger does.
func (s *memSource) put(k StaticKey) {
	s.mu.Lock()
	s.version++
	s.rows[k.ID] = SourceKey{StaticKey: k, RowVersion: s.version}
	s.notifyLocked()
	s.mu.Unlock()
}

// hardDelete removes a row without a row_version or notification, which only
// a full reconcile can see.
func (s *memSource) hardDelete(id string) {
	s.mu.Lock()
	delete(s.rows, id)
	s.mu.Unlock()
}

func (s *memSource) setErr(err error) {
	s.mu.Lock()
	s.err = err
	s.mu.Unlock()
}

func (s *memSource) notifyLocked() {
	for ch := range s.watchers {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
}

func (s *memSource) FetchAll(ctx context.Context) ([]SourceKey, int64, error) {
	return s.FetchSince(ctx, -1)
}

func (s *memSource) FetchSince(_ context.Context, version int64) ([]SourceKey, int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.err != nil {
		return nil, version, s.err
	}
	var out []SourceKey
	high := max(version, 0)
	for _, r := range s.rows {
		if r.RowVersion > version {
			out = append(out, r)
			high = max(high, r.RowVersion)
		}
	}
	return out, high, nil
}

func (s *memSource) Watch(ctx context.Context, notify func()) error {
	ch := make(chan struct{}, 1)
	s.mu.Lock()
	s.watchers[ch] = struct{}{}
	s.mu.Unlock()
	s.watching.Add(1)
	defer func() {
		s.mu.Lock()
		delete(s.watchers, ch)
		s.mu.Unlock()
		s.watching.Add(-1)
	}()
	notify()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ch:
			notify()
		}
	}
}

func (s *memSource) Close() error {
	s.closed.Add(1)
	return nil
}

// pgConfig polls and reconciles on fixed, distinct periods, so a test bubble
// knows which loop event a fake clock advance fires.
func pgConfig(t *testing.T) Config {
	t.Helper()
	return Config{
		Backend: BackendPostgres, DSN: "postgres://unused", DBPath: filepath.Join(t.TempDir(), "keys.db"),
		Providers:    []string{"openai"},
		SyncInterval: 5 * time.Minute, FullReconcileInterval: 30 * time.Minute,
		StaleAfter: 10 * time.Minute, MaxStale: 12 * time.Minute,
	}
}

// newReplica starts a replica inside the caller's synctest bubble and waits
// for Watch's first wake-up to settle.
func newReplica(t *testing.T, src Source) *Plugin {
	t.Helper()
	p, err := New(t.Context(), pgConfig(t), Options{Source: src, Logger: slog.New(slog.DiscardHandler)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = p.Cleanup() })
	synctest.Wait()
	return p
}

// keyFor makes a key row and returns it with its secret.
func keyFor(t *testing.T, id string) (StaticKey, string) {
	t.Helper()
	secret, hash, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	return StaticKey{ID: id, Hash: hash, AllowedModels: []string{"*"}}, secret
}

func authCode(t *testing.T, p *Plugin, secret string) string {
	t.Helper()
	_, resp := preAuth(t, p, map[string]string{"Authorization": "Bearer " + secret})
	if resp == nil {
		return "ok"
	}
	var body struct {
		Error struct{ Code string } `json:"error"`
	}
	_ = json.Unmarshal(resp.Body, &body)
	return body.Error.Code
}

func TestReplica_SyncAcrossPods(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		alpha, alphaSecret := keyFor(t, "alpha")
		src := newMemSource(alpha)
		a, b := newReplica(t, src), newReplica(t, src)
		for _, p := range []*Plugin{a, b} {
			if got := authCode(t, p, alphaSecret); got != "ok" {
				t.Fatalf("initial load: %s", got)
			}
			if st := p.Status(); st["keys_cached"] != int64(1) || st["row_version"] != int64(1) || st["stale"] != false {
				t.Fatalf("status = %v", st)
			}
		}

		// The bubble clock stands still until every goroutine blocks, so what
		// settles here was woken by Watch, not by a poll.
		beta, betaSecret := keyFor(t, "beta")
		src.put(beta)
		synctest.Wait()
		if got := authCode(t, b, betaSecret); got != "ok" {
			t.Fatalf("new key: %s", got)
		}
		revoked := alpha
		past := time.Now().Add(-time.Minute)
		revoked.RevokedAt = &past
		src.put(revoked)
		synctest.Wait()
		for _, p := range []*Plugin{a, b} {
			if got := authCode(t, p, alphaSecret); got != "revoked_api_key" {
				t.Fatalf("revoked key: %s", got)
			}
		}
		if v := b.Status()["row_version"]; v != int64(3) {
			t.Errorf("row_version = %v", v)
		}

		// A rotated hash replaces the old secret in the same commit.
		rotated, rotatedSecret := keyFor(t, "beta")
		src.put(rotated)
		synctest.Wait()
		if got := authCode(t, b, rotatedSecret); got != "ok" {
			t.Fatalf("rotated secret: %s", got)
		}
		if got := authCode(t, b, betaSecret); got != "invalid_api_key" {
			t.Errorf("old secret after rotation: %s", got)
		}

		// A row that stops validating takes its key out rather than leaving the
		// last valid copy in place.
		broken := rotated
		broken.CIDRs = []string{"not-a-cidr"}
		src.put(broken)
		synctest.Wait()
		if got := authCode(t, b, rotatedSecret); got != "invalid_api_key" {
			t.Fatalf("invalid row: %s", got)
		}
		if n := b.Status()["invalid_rows_total"]; n != int64(1) {
			t.Errorf("invalid_rows_total = %v", n)
		}

		// A hard delete has no row_version: polls miss it and the full
		// reconcile drops it.
		gamma, gammaSecret := keyFor(t, "gamma")
		src.put(gamma)
		synctest.Wait()
		src.hardDelete("gamma")
		synctest.Sleep(25 * time.Minute)
		if got := authCode(t, b, gammaSecret); got != "ok" {
			t.Fatalf("after polls: %s", got)
		}
		synctest.Sleep(5 * time.Minute)
		if got := authCode(t, b, gammaSecret); got != "invalid_api_key" {
			t.Fatalf("after reconcile: %s", got)
		}
	})
}

func TestReplica_StaleAndRecovery(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		k, secret := keyFor(t, "k")
		src := newMemSource(k)
		p := newReplica(t, src)

		// Polls at 5 and 10 minutes fail.
		src.setErr(errors.New("connection refused"))
		synctest.Sleep(11 * time.Minute)
		st := p.Status()
		if st["stale"] != true || st["cache_expired"] != false || st["sync_errors_total"] != int64(2) || st["last_sync_age_ms"] != (11*time.Minute).Milliseconds() {
			t.Fatalf("status during outage = %v", st)
		}
		// Readiness warns before the cache becomes unusable.
		if got := authCode(t, p, secret); got != "ok" {
			t.Fatalf("during outage: %s", got)
		}
		synctest.Sleep(time.Minute)
		if st := p.Status(); st["stale"] != true || st["cache_expired"] != true {
			t.Fatalf("status at max_stale = %v", st)
		}
		headers := map[string]string{"Authorization": "Bearer " + secret}
		ctx, resp := preAuth(t, p, headers)
		if resp == nil || resp.StatusCode != http.StatusServiceUnavailable || !strings.Contains(string(resp.Body), `"code":"key_store_unavailable"`) {
			t.Fatal("expected a retryable refusal at max_stale")
		}
		if headers["Authorization"] != "" || ctx.Value(schemas.BifrostContextKeyAuthCredential) != nil {
			t.Fatal("stale cache retained a credential or granted access")
		}

		src.setErr(nil)
		synctest.Sleep(3 * time.Minute)
		if st := p.Status(); st["stale"] != false || st["cache_expired"] != false || st["last_sync_age_ms"] != int64(0) {
			t.Fatalf("status after recovery = %v", st)
		}
		if got := authCode(t, p, secret); got != "ok" {
			t.Fatalf("after recovery: %s", got)
		}
	})
}

func TestReplica_ColdStartFailsClosed(t *testing.T) {
	t.Parallel()
	src := newMemSource()
	src.setErr(errors.New("connection refused"))
	if _, err := New(t.Context(), pgConfig(t), Options{Source: src}); err == nil {
		t.Fatal("started without its keys")
	}
	if src.closed.Load() != 1 || src.watching.Load() != 0 {
		t.Fatalf("closed %d, watching %d", src.closed.Load(), src.watching.Load())
	}
}

// synctest.Test fails if a replicator goroutine outlives Cleanup.
func TestReplica_CleanupStopsGoroutines(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		src := newMemSource()
		for range 2 {
			p, err := New(t.Context(), pgConfig(t), Options{Source: src, Logger: slog.New(slog.DiscardHandler)})
			if err != nil {
				t.Fatal(err)
			}
			synctest.Wait()
			done := make(chan error, 2)
			for range 2 {
				go func() { done <- p.Cleanup() }()
			}
			for range 2 {
				if err := <-done; err != nil {
					t.Fatal(err)
				}
			}
		}
		if src.watching.Load() != 0 || src.closed.Load() != 2 {
			t.Fatalf("watching %d, closed %d", src.watching.Load(), src.closed.Load())
		}
	})
}

func TestPostgresConfig(t *testing.T) {
	t.Parallel()
	base := func(f func(*Config)) Config {
		c := Config{Backend: BackendPostgres, DSN: "postgres://u:hunter2@127.0.0.1:1/db"}
		f(&c)
		return c
	}
	for name, cfg := range map[string]Config{
		"no dsn":             base(func(c *Config) { c.DSN = "" }),
		"static keys":        base(func(c *Config) { c.Keys = []StaticKey{{ID: "a", Hash: strings.Repeat("a", 64)}} }),
		"table injection":    base(func(c *Config) { c.Table = `keys; DROP TABLE users; --` }),
		"quoted table":       base(func(c *Config) { c.Table = `"keys"` }),
		"schema table":       base(func(c *Config) { c.Table = "public.keys" }),
		"long table":         base(func(c *Config) { c.Table = strings.Repeat("t", 64) }),
		"channel injection":  base(func(c *Config) { c.ListenChannel = "ch; NOTIFY x" }),
		"fast sync":          base(func(c *Config) { c.SyncInterval = 100 * time.Millisecond }),
		"slow reconcile":     base(func(c *Config) { c.FullReconcileInterval = 48 * time.Hour }),
		"stale before sync":  base(func(c *Config) { c.StaleAfter = 2 * time.Second }),
		"long connect":       base(func(c *Config) { c.ConnectTimeout = time.Hour }),
		"static with dsn":    {Backend: BackendStatic, DSN: "postgres://x"},
		"static with table":  {Backend: BackendStatic, Table: "keys"},
		"static with stale":  {Backend: BackendStatic, StaleAfter: time.Minute},
		"static max stale":   {Backend: BackendStatic, MaxStale: time.Minute},
		"unparseable dsn":    base(func(c *Config) { c.DSN = "postgres://u:hunter2@[::1" }),
		"unreachable server": base(func(c *Config) { c.ConnectTimeout = time.Second }),
	} {
		cfg.DBPath = filepath.Join(t.TempDir(), "keys.db")
		_, err := New(t.Context(), cfg, Options{})
		if err == nil {
			t.Errorf("%s: accepted", name)
			continue
		}
		if strings.Contains(err.Error(), "hunter2") {
			t.Errorf("%s: error leaks the password: %v", name, err)
		}
	}

	cfg := base(func(*Config) {})
	if err := cfg.normalize(); err != nil {
		t.Fatal(err)
	}
	if cfg.Table != defaultTable || cfg.ListenChannel != defaultListenChannel || cfg.SyncInterval != defaultSyncInterval ||
		cfg.FullReconcileInterval != defaultFullReconcile || cfg.StaleAfter != defaultStaleAfter || cfg.MaxStale != 5*time.Minute {
		t.Fatalf("defaults = %+v", cfg)
	}
	for _, limit := range []time.Duration{-1, 29 * time.Second, 15*time.Minute + 1} {
		bad := base(func(c *Config) { c.MaxStale = limit })
		if err := bad.normalize(); err == nil || !strings.Contains(err.Error(), "max_stale") {
			t.Errorf("max_stale %v: %v", limit, err)
		}
	}
	slow := base(func(c *Config) { c.SyncInterval = time.Minute })
	if err := slow.normalize(); err != nil || slow.StaleAfter != 3*time.Minute {
		t.Fatalf("stale_after for a one minute poll = %v, %v", slow.StaleAfter, err)
	}
}

func TestStoreUpsertBatch(t *testing.T) {
	t.Parallel()
	s, err := OpenStore(t.Context(), filepath.Join(t.TempDir(), "keys.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	h1, h2, h3 := strings.Repeat("1", 64), strings.Repeat("2", 64), strings.Repeat("3", 64)
	rec := func(id, hash, name string, v int64) Record {
		return Record{Hash: hash, ID: id, Name: name, RowVersion: v}
	}
	if err := s.UpsertBatch(t.Context(), []Record{rec("inlk_a", h1, "a1", 1), rec("inlk_b", h2, "b1", 2)}); err != nil {
		t.Fatal(err)
	}
	// Same hash updates in place; a new hash for an existing ID replaces it.
	if err := s.UpsertBatch(t.Context(), []Record{rec("inlk_a", h1, "a2", 3), rec("inlk_b", h3, "b2", 4)}); err != nil {
		t.Fatal(err)
	}
	if k, _ := s.Lookup(t.Context(), h1); k == nil || k.Name != "a2" {
		t.Fatalf("a = %+v", k)
	}
	if k, _ := s.Lookup(t.Context(), h2); k != nil {
		t.Fatalf("b's old hash still resolves: %+v", k)
	}
	if k, _ := s.Lookup(t.Context(), h3); k == nil || k.Name != "b2" {
		t.Fatalf("b = %+v", k)
	}
	if err := s.DeleteIDs(t.Context(), []string{"inlk_a", "inlk_missing"}); err != nil {
		t.Fatal(err)
	}
	if n, _ := s.Count(t.Context()); n != 1 {
		t.Fatalf("count = %d", n)
	}
}
