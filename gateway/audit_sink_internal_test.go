package gateway

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestJSONLAuditSink_AppendsAndRefusesLinks(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := filepath.Join(dir, "nested", "audit.jsonl")
	sink, err := NewJSONLAuditSink(path)
	if err != nil {
		t.Fatal(err)
	}
	entry := AuditEntry{ID: 1, EventName: "provider.updated", Before: []byte(`{"k":"secret"}`), After: []byte(`{"k":"next"}`)}
	if err := sink.Write(t.Context(), entry); err != nil {
		t.Fatal(err)
	}
	if err := sink.Close(); err != nil {
		t.Fatal(err)
	}
	if err := sink.Write(t.Context(), entry); err == nil {
		t.Fatal("write after close succeeded")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var got AuditEntry
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatalf("line %q: %v", raw, err)
	}
	if got.EventName != entry.EventName || string(got.Before) != string(entry.Before) {
		t.Fatalf("entry %+v", got)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("file mode %o", info.Mode().Perm())
	}
	parent, err := os.Stat(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	if parent.Mode().Perm() != 0o700 {
		t.Fatalf("dir mode %o", parent.Mode().Perm())
	}

	link := filepath.Join(dir, "link.jsonl")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if _, err := NewJSONLAuditSink(link); err == nil {
		t.Fatal("symlink path was accepted")
	}
	if _, err := NewJSONLAuditSink(dir); err == nil {
		t.Fatal("directory path was accepted")
	}
	if _, err := NewJSONLAuditSink("  "); err == nil {
		t.Fatal("empty path was accepted")
	}
}

func TestWebhookAuditSink_PostsAndDropsWhenFull(t *testing.T) {
	t.Parallel()
	headers := make(chan http.Header, 1)
	block := make(chan struct{})
	var once sync.Once
	unblock := func() { once.Do(func() { close(block) }) }
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case headers <- r.Header.Clone():
		default:
		}
		<-block
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(func() {
		unblock()
		srv.Close()
	})

	sink, err := NewWebhookAuditSink(WebhookAuditConfig{
		URL: srv.URL, Token: "sekret", QueueSize: 1, Timeout: time.Second,
		SpoolPath: filepath.Join(t.TempDir(), "full.sqlite"), SpoolMaxBytes: 1,
	}, srv.Client(), slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	entry := AuditEntry{ID: 7, EventName: "provider.updated", Method: "PUT", Path: "/api/providers/openai"}
	full := false
	for range 4 {
		err := sink.Write(t.Context(), entry)
		if errors.Is(err, ErrAuditQueueFull) {
			full = true
			break
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	if !full {
		t.Fatal("expected ErrAuditQueueFull")
	}
	select {
	case h := <-headers:
		if h.Get("Authorization") != "Bearer sekret" || h.Get("Content-Type") != "application/json" {
			t.Fatalf("headers %v", h)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("webhook was not called")
	}
	unblock()
	if err := sink.Close(); err != nil {
		t.Fatal(err)
	}
	if err := sink.Write(t.Context(), entry); !errors.Is(err, ErrAuditQueueFull) {
		t.Fatalf("write after close: %v", err)
	}

	if _, err := NewWebhookAuditSink(WebhookAuditConfig{URL: "http://siem.example/hook"}, nil, nil); err == nil {
		t.Fatal("plain http to a public host was accepted")
	}
	if _, err := NewWebhookAuditSink(WebhookAuditConfig{URL: "http://127.0.0.1:9/audit", Timeout: -time.Second}, nil, nil); err == nil {
		t.Fatal("negative timeout was accepted")
	}
}

func TestWebhookAuditSink_SpoolsOverflowAndReplays(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "audit.sqlite")
	down := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer down.Close()
	sink, err := NewWebhookAuditSink(WebhookAuditConfig{
		URL: down.URL, QueueSize: 1, Timeout: 50 * time.Millisecond, SpoolPath: path,
	}, down.Client(), slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	for id := int64(1); id <= 3; id++ {
		if err := sink.Write(t.Context(), AuditEntry{ID: id, EventName: "provider.updated"}); err != nil {
			t.Fatal(err)
		}
	}
	if err := sink.Close(); err != nil {
		t.Fatal(err)
	}

	var n atomic.Int32
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		n.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer up.Close()
	again, err := NewWebhookAuditSink(WebhookAuditConfig{
		URL: up.URL, QueueSize: 1, Timeout: time.Second, SpoolPath: path,
	}, up.Client(), slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for n.Load() < 3 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if err := again.Close(); err != nil {
		t.Fatal(err)
	}
	if got := n.Load(); got != 3 {
		t.Fatalf("replayed %d entries, want 3", got)
	}
}

func TestAuditLog_SinksDropSnapshotsUnlessAsked(t *testing.T) {
	t.Parallel()
	var mu sync.Mutex
	var compact, full AuditEntry
	a := newAuditLog(slog.New(slog.DiscardHandler), nil)
	a.attachSink(AuditSinkFunc(func(_ context.Context, e AuditEntry) error {
		mu.Lock()
		compact = e
		mu.Unlock()
		return nil
	}), false)
	a.attachSink(AuditSinkFunc(func(_ context.Context, e AuditEntry) error {
		mu.Lock()
		full = e
		mu.Unlock()
		return nil
	}), true)
	a.attachSink(AuditSinkFunc(func(context.Context, AuditEntry) error {
		return errors.New("disk")
	}), true)
	a.attachSink(AuditSinkFunc(func(context.Context, AuditEntry) error {
		return ErrAuditQueueFull
	}), true)

	a.add(t.Context(), AuditEntry{
		EventName: "provider.updated",
		Before:    []byte(`{"weight":1}`),
		After:     []byte(`{"weight":2}`),
	})
	if compact.Before != nil || compact.After != nil || compact.EventName != "provider.updated" {
		t.Fatalf("compact sink %+v", compact)
	}
	if string(full.Before) != `{"weight":1}` || string(full.After) != `{"weight":2}` {
		t.Fatalf("full sink %+v", full)
	}
	st := a.status()
	if st["sink_errors_total"] != int64(1) || st["sink_dropped_total"] != int64(1) || st["sink_count"] != 4 {
		t.Fatalf("status %v", st)
	}
}
