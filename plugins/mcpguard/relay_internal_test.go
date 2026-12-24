package mcpguard

import (
	"io"
	"log/slog"
	"net/url"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestRelayRegisterCloseRaceNoOrphanRoutes(t *testing.T) {
	t.Parallel()

	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	target, err := url.Parse("https://mcp.example.com/v1")
	if err != nil {
		t.Fatalf("parse target URL: %v", err)
	}

	for iter := range 15 {
		r := newTestRelay(t, log, 128)

		var closeReturned atomic.Bool
		start := make(chan struct{})
		var wg sync.WaitGroup

		const workers = 16
		for w := range workers {
			wg.Go(func() {
				<-start
				for j := range 25 {
					wasClosed := closeReturned.Load()
					routeURL, regErr := r.Register("client", &url.URL{
						Scheme: target.Scheme,
						Host:   target.Host,
						Path:   target.Path + "/" + string(rune('a'+w)) + "/" + string(rune('a'+(j%26))),
					}, false)
					if wasClosed && regErr == nil {
						t.Errorf("iter %d worker %d: Register succeeded after Close returned (url=%q)", iter, w, routeURL)
					}
				}
			})
		}

		wg.Go(func() {
			<-start
			if err := r.Close(); err != nil {
				t.Errorf("iter %d: Close: %v", iter, err)
			}
			closeReturned.Store(true)
		})

		close(start)
		wg.Wait()

		if r.Active() {
			t.Fatalf("iter %d: expected relay Active() == false after Close", iter)
		}
		r.mu.Lock()
		closed := r.closed
		byTokenLen := len(r.byToken)
		byKeyLen := len(r.byKey)
		lruLen := r.lru.Len()
		r.mu.Unlock()
		if !closed || byTokenLen != 0 || byKeyLen != 0 || lruLen != 0 {
			t.Fatalf("iter %d: leaked route state after Close: closed=%v byToken=%d byKey=%d lru=%d",
				iter, closed, byTokenLen, byKeyLen, lruLen)
		}
		if routeURL, regErr := r.Register("post-close", target, false); regErr == nil {
			t.Fatalf("iter %d: expected Register after Close to fail, got %q", iter, routeURL)
		}
	}
}

func TestRelayUnexpectedServeExitClearsActive(t *testing.T) {
	t.Parallel()

	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	r := newTestRelay(t, log, 16)
	defer r.Close()

	// Force Serve to exit unexpectedly without calling Close.
	if err := r.ln.Close(); err != nil {
		t.Fatalf("close listener: %v", err)
	}

	select {
	case <-r.done:
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for relay Serve goroutine to exit")
	}

	if r.Active() {
		t.Fatal("expected Active() to become false after unexpected Serve exit")
	}
	target, _ := url.Parse("https://mcp.example.com/v1")
	if routeURL, regErr := r.Register("after-exit", target, false); regErr == nil {
		t.Fatalf("expected Register to fail after Serve exit, got %q", routeURL)
	}
}

func newTestRelay(t *testing.T, log *slog.Logger, maxRoutes int) *relay {
	t.Helper()
	p, err := New(Config{Enabled: true}, log, WithMaxRoutes(maxRoutes))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return p.relay
}

func TestRelayWaitsForHeadersAsLongAsToolTimeout(t *testing.T) {
	t.Parallel()
	p, err := New(Config{Enabled: true, ToolTimeout: 45 * time.Second}, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer p.Cleanup()
	if got := p.relay.transport.ResponseHeaderTimeout; got < 45*time.Second {
		t.Fatalf("relay ResponseHeaderTimeout = %v, want at least tool_timeout", got)
	}
}
