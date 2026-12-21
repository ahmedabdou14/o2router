package auth

import (
	"context"
	"errors"
	"log/slog"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/redis/go-redis/v9"
)

const testSecret = "super-secret-cookie-encryption-key"

func pods(t *testing.T, secret string) (a, b *wsTickets) {
	t.Helper()
	var err error
	if a, err = newWSTickets(secret, ""); err != nil {
		t.Fatal(err)
	}
	if b, err = newWSTickets(secret, ""); err != nil {
		t.Fatal(err)
	}
	return a, b
}

func consume(t *testing.T, w *wsTickets, tok, subject string, now time.Time) bool {
	t.Helper()
	ok, err := w.consume(t.Context(), tok, subject, now)
	if err != nil {
		t.Fatal(err)
	}
	return ok
}

func TestWSTickets_AcrossReplicas(t *testing.T) {
	t.Parallel()
	a, b := pods(t, testSecret)
	if a.mode != TicketsStateless {
		t.Fatalf("mode = %q", a.mode)
	}
	now := time.Now()
	issue := func() string {
		tok, err := a.issue("user-1", now)
		if err != nil {
			t.Fatal(err)
		}
		return tok
	}

	tok := issue()
	if !consume(t, b, tok, "user-1", now) {
		t.Fatal("pod B refused pod A's ticket")
	}
	if consume(t, b, tok, "user-1", now) {
		t.Fatal("pod B accepted a replay")
	}

	tok = issue()
	if consume(t, b, tok, "user-2", now) {
		t.Fatal("a ticket opened /ws for another subject")
	}
	if consume(t, b, tok, "user-1", now.Add(wsTicketTTL+time.Millisecond)) {
		t.Fatal("an expired ticket was accepted")
	}
	tampered := []byte(tok)
	tampered[len(tampered)/2] ^= 1
	if consume(t, b, string(tampered), "user-1", now) || consume(t, b, "forged", "user-1", now) {
		t.Fatal("a tampered ticket was accepted")
	}
	if other, _ := pods(t, "another-cookie-secret-entirely"); consume(t, other, tok, "user-1", now) {
		t.Fatal("a pod with another cookie_secret accepted the ticket")
	}

	// Tickets and session cookies are sealed with different keys.
	var sess sessionPayload
	if a.cipher.openSession(tok, &sess) == nil {
		t.Fatal("a ticket opened as a session cookie")
	}
}

func TestWSTickets_PerNodeWithoutSecret(t *testing.T) {
	t.Parallel()
	a, b := pods(t, "")
	if a.mode != TicketsPerNode {
		t.Fatalf("mode = %q", a.mode)
	}
	tok, err := a.issue("user-1", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if consume(t, b, tok, "user-1", time.Now()) || !consume(t, a, tok, "user-1", time.Now()) {
		t.Fatal("a ticket sealed with a startup key must open only on its own pod")
	}
}

func TestWSTickets_MemoryReplayIsBounded(t *testing.T) {
	t.Parallel()
	r := &memoryReplay{used: map[string]time.Time{}}
	now := time.Now()
	for i := range maxConsumedTickets {
		r.used[strconv.Itoa(i)] = now.Add(wsTicketTTL)
	}
	if ok, err := r.use(t.Context(), "next", wsTicketTTL, now); ok || !errors.Is(err, errTooManyTickets) {
		t.Fatalf("full replay record: %v %v", ok, err)
	}
	if ok, err := r.use(t.Context(), "next", wsTicketTTL, now.Add(wsTicketTTL+time.Second)); !ok || err != nil || len(r.used) != 1 {
		t.Fatalf("expired entries were not pruned: %v %v %d", ok, err, len(r.used))
	}
}

// fakeValkey is a shared SET NX store, as one Valkey is for every UI server.
type fakeValkey struct {
	mu   sync.Mutex
	keys map[string]time.Duration
	err  error
}

func (f *fakeValkey) SetNX(_ context.Context, key string, _ any, ttl time.Duration) *redis.BoolCmd {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return redis.NewBoolResult(false, f.err)
	}
	if _, ok := f.keys[key]; ok {
		return redis.NewBoolResult(false, nil)
	}
	f.keys[key] = ttl
	return redis.NewBoolResult(true, nil)
}

func (f *fakeValkey) Close() error { return nil }

func TestWSTickets_ValkeySingleUseAcrossReplicas(t *testing.T) {
	t.Parallel()
	a, b := pods(t, testSecret)
	store := &fakeValkey{keys: map[string]time.Duration{}}
	a.replay, b.replay = valkeyReplay{rdb: store}, valkeyReplay{rdb: store}
	now := time.Now()
	tok, err := a.issue("user-1", now)
	if err != nil {
		t.Fatal(err)
	}
	if !consume(t, b, tok, "user-1", now.Add(10*time.Second)) || consume(t, a, tok, "user-1", now.Add(10*time.Second)) {
		t.Fatal("a ticket must open /ws exactly once across replicas")
	}
	for k, ttl := range store.keys {
		if !strings.HasPrefix(k, replayKeyPrefix) || ttl <= 0 || ttl > wsTicketTTL-10*time.Second {
			t.Fatalf("stored %q with ttl %v", k, ttl)
		}
	}

	store.err = errors.New("dial tcp 10.0.0.9:6379: connection refused")
	tok, _ = a.issue("user-1", now)
	if ok, err := b.consume(t.Context(), tok, "user-1", now); ok || !errors.Is(err, errTicketStore) {
		t.Fatalf("a Valkey error must refuse the ticket: %v %v", ok, err)
	}
}

func TestWSTickets_ValkeyURL(t *testing.T) {
	t.Parallel()
	w, err := newWSTickets(testSecret, "redis://:hunter2@127.0.0.1:1/0")
	if err != nil || w.mode != TicketsStatelessValkey {
		t.Fatalf("newWSTickets = %v, %v", w, err)
	}
	// The client dials lazily, so an unreachable server fails the ticket.
	tok, _ := w.issue("user-1", time.Now())
	if ok, err := w.consume(t.Context(), tok, "user-1", time.Now()); ok || !errors.Is(err, errTicketStore) {
		t.Fatalf("unreachable Valkey: %v %v", ok, err)
	}
	if err := w.close(); err != nil {
		t.Fatal(err)
	}

	for _, bad := range []string{"http://:hunter2@host", "rediss://:hunter2@host?skip_verify=true"} {
		if _, err := newWSTickets(testSecret, bad); err == nil || strings.Contains(err.Error(), "hunter2") {
			t.Errorf("%s: err = %v", bad, err)
		}
	}
	if _, err := newWSTickets("", "redis://127.0.0.1:6379"); err == nil {
		t.Error("ws_ticket_valkey_url without cookie_secret was accepted")
	}
}

func TestInitFailureLeavesTicketStoreToClose(t *testing.T) {
	t.Parallel()
	cfg := Config{
		Enabled: true, Issuer: "ftp://idp.example.com", ClientID: "c", ClientSecret: "s",
		RedirectURL: "http://localhost:8082/auth/callback", CookieSecret: testSecret,
		AllowedEmails: []string{"admin@example.com"}, WSTicketValkeyURL: "redis://127.0.0.1:1", SetupToken: "t",
	}
	if _, err := New(cfg, nil, nil); err == nil {
		t.Fatal("New accepted an issuer the verifier refuses")
	}
	m := &Middleware{log: slog.New(slog.DiscardHandler)}
	if err := m.init(cfg, nil); err == nil || m.tickets == nil {
		t.Fatalf("init = %v with tickets %v; the verifier must fail after the ticket store is built", err, m.tickets)
	}
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
	rdb := m.tickets.replay.(valkeyReplay).rdb
	if err := rdb.SetNX(t.Context(), "k", 1, time.Second).Err(); !errors.Is(err, redis.ErrClosed) {
		t.Fatalf("ticket store after Close: %v, want closed", err)
	}
}
