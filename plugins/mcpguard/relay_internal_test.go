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
					}, false, false)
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
		if routeURL, regErr := r.Register("post-close", target, false, false); regErr == nil {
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
	if routeURL, regErr := r.Register("after-exit", target, false, false); regErr == nil {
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

func TestDeniesAllToolsOnClientExactGlobEquivalence(t *testing.T) {
	t.Parallel()

	cases := []struct {
		pattern string
		client  string
		want    bool
	}{
		{"*", "a", true},
		{"**", "a", true},
		{"?*", "a", true},
		{"*??", "a", true},
		{"?*?", "a", true},
		{"*???", "a", true},
		{"*?*?", "a", true},
		{"*????", "a", false},
		{"*????", "payments", true},
		{"payments*?", "payments", true},
		{"payments**?", "payments", true},
		{"payments/[^/]*", "payments", true},
		{"*/[^/]*", "payments", true},
		{"payments/*[^/]", "payments", true},
		{"*/*[^/]", "payments", true},
		{"payments[/]*", "payments", true},
		{"*[/]*", "payments", true},
		{"*[/]?*", "payments", true},
		{`payments\/*`, "payments", true},
		{`*\/*`, "payments", true},
		{`payments\/?*`, "payments", true},
		{"payments[,-0]*", "payments", true},
		{"payments[.-0]*", "payments", false},
		{"payments/[\x00-\U0010FFFF]*", "payments", true},
		{"payments/[\x00-.0-\U0010FFFF]*", "payments", true},
		{"payments/[^z-a]*", "payments", true},
		{"payments/[^a]*", "payments", false},
		{"payments/secret", "payments", false},
		{"payments/?", "payments", false},
		{"payments/??*", "payments", false},
		{"[a-z]*", "payments", true},
		{"[^x]*", "x", false},
		{"[^x]*", "y", true},
		// Multibyte UTF-8 continuation-byte decodes under path.Match.
		{"*????", "€", true},
		{"*????", "中", true},
		{"*????", "🙂", true},
		{"*????", "é", false},
		{"*?????", "€", false},
		{"*?????", "🙂", true},
		{"*??????", "payments", true},
		{"*?*?*?*?", "€", false},
		{"*???*?", "€", false},
		{"*??*?", "€", true},
		{"*????*", "€", true},
		{"*?????*", "€", false},
		// Greedy-leftmost path.Match chunk commit (no backtracking across '/').
		{"*[/a-z]*", "payments", false},
		{"p*[/-z]*", "payments", false},
		{"*[/a]*", "pa", false},
		{"*[^a]*", "p/p", false},
		{"*[^a]*", "b/c", false},
		{"*[^a]*", "a/c", true},
		// Slash in client name matched via rawTool (a/b-tool).
		{"a/*", "a/b", true},
		// Multibyte-excluding classes that accept all ASCII non-'/' and U+FFFD resyncs.
		{"*[^€]", "payments", true},
		{"*[^€]", "", true},
		{"*[^€]", "a", true},
		{"*[^€]", "€", true},
		{"*[^🙂]", "payments", true},
		{"*[^中]", "payments", true},
		{"*[^©]", "payments", true},
		{"*[^€]*", "", true},
		{"*[^€]*", "a/b", true},
		{"*[^€][^€]", "a", true},
		{"*[^€]?", "a", true},
		{"*?[^€]", "a", true},
		{"*[^é][^é]", "a", false},
		{"*?[^é]", "a", false},
		{"*[^é]?", "a", true},
		{"*[^€][^€][^€]", "a", false},
		{"*[^a][^€]*", "a", true},
		{"*[^a][^é]*", "a", false},
		{"*a-[^€]*", "a", false},
		{"payments/[^€]*", "payments", false},
		{"payments/*[^€]*", "payments", true},
		{"payments/*[^€]", "payments", true},
		{"*[\x00-\x7f\uFFFD]", "payments", true},
		{"*[^\uFFFD]", "payments", false},
	}

	if globMatchesAllWithPrefix("*[^a][^€]*", "a/") {
		t.Fatal("globMatchesAllWithPrefix(*[^a][^€]*, a/) = true, want false (star cannot skip '/')")
	}
	if globMatchesAllWithPrefix("*a[^€]*", "a") {
		t.Fatal("globMatchesAllWithPrefix(*a[^€]*, a) = true, want false (literal cannot resync on U+FFFD)")
	}
	if !globMatchesAllWithPrefix("*[^a]?*", "a/") {
		t.Fatal("globMatchesAllWithPrefix(*[^a]?*, a/) = false, want true")
	}

	probeTools := []string{"a", "b", "x", "1", "é", "©", "€", "中", "🙂", "\uFFFD", "éé", "€€", "ab", "echo", "refund", "secret", "aaaaaaaaaa"}
	for _, tc := range cases {
		rule := compiledRule{denyTools: []string{tc.pattern}}
		got := rule.deniesAllToolsOnClient(tc.client)
		if got != tc.want {
			t.Errorf("deniesAllToolsOnClient(%q, %q) = %v, want %v", tc.pattern, tc.client, got, tc.want)
		}
		allMatched := true
		for _, tool := range probeTools {
			if !matchToolPattern(tc.pattern, tc.client+"/"+tool, tool, tc.client+"-"+tool) {
				allMatched = false
				if got {
					t.Errorf("false deny: pattern=%q client=%q did not match tool=%q", tc.pattern, tc.client, tool)
				}
			}
		}
		if !got && allMatched {
			t.Errorf("potential missed deny-all: pattern=%q client=%q matched every probe tool", tc.pattern, tc.client)
		}
	}
}
