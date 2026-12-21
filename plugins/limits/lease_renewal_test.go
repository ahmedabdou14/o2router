package limits

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/maximhq/bifrost/core/schemas"
)

type syncClock struct {
	mu  sync.Mutex
	now time.Time
}

func newSyncClock(start time.Time) *syncClock {
	return &syncClock{now: start}
}

func (c *syncClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *syncClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
}

type syncBuf struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuf) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuf) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func TestLimits_ConfigValidationBounds(t *testing.T) {
	t.Parallel()

	bad := map[string]Config{
		"negative lease":    {Lease: -time.Second},
		"negative window":   {Window: -time.Second},
		"negative timeout":  {Timeout: -time.Second},
		"negative max_hold": {MaxHold: -time.Second},
		"max_hold < lease": {
			Lease:   30 * time.Second,
			MaxHold: 10 * time.Second,
		},
		"max_hold < default lease": {
			MaxHold: 5 * time.Second,
		},
	}
	for name, cfg := range bad {
		if _, err := New(cfg, slog.New(slog.DiscardHandler)); err == nil {
			t.Errorf("%s: expected config error", name)
		}
	}

	okCfg := Config{
		Lease:   10 * time.Second,
		MaxHold: 10 * time.Second,
		Rules:   []ScopeRule{{Scope: "vk", MaxInFlight: 1}},
	}
	p, err := New(okCfg, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatalf("expected valid max_hold == lease config, got %v", err)
	}
	_ = p.Cleanup()
}

func TestMemoryStore_RefreshExtendsBeyondLeaseAndStopsAtMaxHold(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		st := NewMemoryStoreWithOptions(MemoryOptions{
			Window:  time.Minute,
			Lease:   10 * time.Second,
			MaxHold: 35 * time.Second,
		})
		defer st.Close()

		scopes := []ScopeLimit{{Scope: "vk", ID: "vk-long", MaxInFlight: 1}}
		held1, ref := st.Admit(context.Background(), "t1", "req-1", scopes, 0)
		if ref != nil {
			t.Fatalf("admit req-1: %+v", ref)
		}

		// Renew repeatedly across >3x lease: req-2 must stay refused the entire time.
		for _, step := range []time.Duration{8 * time.Second, 8 * time.Second, 8 * time.Second, 6 * time.Second} {
			time.Sleep(step)
			if !st.Refresh(context.Background(), "t1", held1, scopes) {
				t.Fatalf("expected Refresh=true at elapsed=%v (< 35s max_hold)", time.Since(start))
			}
			if _, ref2 := st.Admit(context.Background(), "t1", "req-2", scopes, 0); ref2 == nil || ref2.Kind != KindInFlight {
				t.Fatalf("expected req-2 refused with KindInFlight at elapsed=%v, got %+v",
					time.Since(start), ref2)
			}
		}

		// At t=34s (3.4x lease), still held (expiry capped at t=35s, not t=40s).
		time.Sleep(4 * time.Second)
		if _, ref2 := st.Admit(context.Background(), "t1", "req-2", scopes, 0); ref2 == nil || ref2.Kind != KindInFlight {
			t.Fatalf("expected req-2 still refused at t=34s, got %+v", ref2)
		}

		// At t=35s (== max_hold): Refresh returns false and the orphaned lease expires deterministically.
		time.Sleep(1 * time.Second)
		if st.Refresh(context.Background(), "t1", held1, scopes) {
			t.Fatal("expected Refresh=false once max_hold is reached")
		}
		held2, ref2 := st.Admit(context.Background(), "t1", "req-2", scopes, 0)
		if ref2 != nil {
			t.Fatalf("expected req-2 admitted after orphaned req-1 hit max_hold, got %+v", ref2)
		}

		// Finish req-2 and confirm Refresh never resurrects a finished lease.
		st.Finish(context.Background(), "t1", "req-2", scopes, 0, 0, held2)
		if st.Refresh(context.Background(), "t1", held2, scopes) {
			t.Fatal("expected Refresh=false after Finish")
		}
		st.Finish(context.Background(), "t1", "req-1", scopes, 0, 0, held1)
	})
}

func TestPlugin_MemoryStoreBackgroundRenewalAndMaxHold(t *testing.T) {
	t.Parallel()

	t.Run("live_background_renewal_past_3x_lease_and_clean_stop", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			p, err := New(Config{
				Enabled: true,
				Backend: "memory",
				Lease:   90 * time.Millisecond,
				MaxHold: 2 * time.Second,
				Rules:   []ScopeRule{{Scope: "vk", MaxInFlight: 1}},
			}, slog.New(slog.DiscardHandler))
			if err != nil {
				t.Fatalf("limits.New: %v", err)
			}
			defer func() { _ = p.Cleanup() }()

			streamReq := &schemas.BifrostRequest{RequestType: schemas.ChatCompletionStreamRequest}
			bc1 := schemas.NewBifrostContext(t.Context(), schemas.NoDeadline)
			hreq1 := &schemas.HTTPRequest{Headers: map[string]string{"x-bf-vk": "vk-live-renew"}}
			_, _ = p.HTTPTransportPreHook(bc1, hreq1)
			if _, sc, err := p.PreLLMHook(bc1, streamReq); err != nil || sc != nil {
				t.Fatalf("req-1 PreLLMHook: sc=%+v err=%v", sc, err)
			}

			// Wait >3x lease while req-1 stays open.
			time.Sleep(300 * time.Millisecond)

			bc2 := schemas.NewBifrostContext(t.Context(), schemas.NoDeadline)
			hreq2 := &schemas.HTTPRequest{Headers: map[string]string{"x-bf-vk": "vk-live-renew"}}
			_, _ = p.HTTPTransportPreHook(bc2, hreq2)
			if _, sc, err := p.PreLLMHook(bc2, streamReq); err != nil || sc == nil {
				t.Fatalf("expected req-2 refused after >3x lease while req-1 active, got sc=%+v err=%v", sc, err)
			}

			// Complete req-1 and verify slot is freed and background renewer stops cleanly.
			endCtx := schemas.NewBifrostContext(bc1, schemas.NoDeadline)
			endCtx.SetValue(schemas.BifrostContextKeyStreamEndIndicator, true)
			_, _, _ = p.PostLLMHook(endCtx, &schemas.BifrostResponse{}, nil)

			bc3 := schemas.NewBifrostContext(t.Context(), schemas.NoDeadline)
			hreq3 := &schemas.HTTPRequest{Headers: map[string]string{"x-bf-vk": "vk-live-renew"}}
			_, _ = p.HTTPTransportPreHook(bc3, hreq3)
			if _, sc, err := p.PreLLMHook(bc3, streamReq); err != nil || sc != nil {
				t.Fatalf("expected req-3 admitted after req-1 finished, got sc=%+v err=%v", sc, err)
			}
			endCtx3 := schemas.NewBifrostContext(bc3, schemas.NoDeadline)
			endCtx3.SetValue(schemas.BifrostContextKeyStreamEndIndicator, true)
			_, _, _ = p.PostLLMHook(endCtx3, &schemas.BifrostResponse{}, nil)

			if err := p.Cleanup(); err != nil {
				t.Fatalf("Cleanup: %v", err)
			}
			p.openMu.Lock()
			running := p.renewRunning
			active := p.renewActive
			p.openMu.Unlock()
			if running || active != 0 {
				t.Fatalf("expected renewer stopped with 0 active after Cleanup, got running=%v active=%d", running, active)
			}
		})
	})

	t.Run("deterministic_max_hold_warning_and_expiration", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			start := time.Now()
			var logs syncBuf
			logger := slog.New(slog.NewTextHandler(&logs, nil))

			st := NewMemoryStoreWithOptions(MemoryOptions{
				Window:  time.Minute,
				Lease:   10 * time.Second,
				MaxHold: 25 * time.Second,
			})
			p := NewWithStore(Config{
				Enabled: true,
				Backend: "memory",
				Lease:   10 * time.Second,
				MaxHold: 25 * time.Second,
				Rules:   []ScopeRule{{Scope: "vk", MaxInFlight: 1}},
			}, "memory", st, nil, logger)
			defer func() { _ = p.Cleanup() }()

			req := &schemas.BifrostRequest{RequestType: schemas.ChatCompletionStreamRequest}
			bc1 := schemas.NewBifrostContext(t.Context(), schemas.NoDeadline)
			hreq1 := &schemas.HTTPRequest{Headers: map[string]string{"x-bf-vk": "vk-maxhold"}}
			_, _ = p.HTTPTransportPreHook(bc1, hreq1)
			if _, sc, err := p.PreLLMHook(bc1, req); err != nil || sc != nil {
				t.Fatalf("req-1 PreLLMHook: sc=%+v err=%v", sc, err)
			}

			// Renew at t=8s, t=16s, t=22s -> still active.
			for _, dt := range []time.Duration{8 * time.Second, 8 * time.Second, 6 * time.Second} {
				time.Sleep(dt)
				if !p.renewPass(context.Background()) {
					t.Fatalf("expected renewPass=true before max_hold at elapsed=%v", time.Since(start))
				}
			}

			// Advance to t=25s (== max_hold) -> renewPass stops renewing and logs warning.
			time.Sleep(3 * time.Second)
			if p.renewPass(context.Background()) {
				t.Fatal("expected renewPass=false once max_hold reached")
			}
			if !strings.Contains(logs.String(), "past max_hold") {
				t.Fatalf("expected max_hold warning log, got %q", logs.String())
			}

			// Orphaned slot is now expired so a new request is admitted.
			bc2 := schemas.NewBifrostContext(t.Context(), schemas.NoDeadline)
			hreq2 := &schemas.HTTPRequest{Headers: map[string]string{"x-bf-vk": "vk-maxhold"}}
			_, _ = p.HTTPTransportPreHook(bc2, hreq2)
			if _, sc, err := p.PreLLMHook(bc2, req); err != nil || sc != nil {
				t.Fatalf("expected req-2 admitted after max_hold expiry, got sc=%+v err=%v", sc, err)
			}
		})
	})
}

func TestValkeyStore_MaxHoldPolicyAndLocalFallbackRenewal(t *testing.T) {
	t.Parallel()

	t.Run("caps_final_refresh_ttl_and_stops_at_max_hold", func(t *testing.T) {
		t.Parallel()
		clk := newSyncClock(time.Unix(30000, 0))
		var logs syncBuf
		logger := slog.New(slog.NewTextHandler(&logs, nil))
		scripter := newControllableScripter(nil)

		st := NewValkeyStore(scripter, nil, ValkeyOptions{
			FailMode: FailOpen,
			Lease:    10 * time.Second,
			MaxHold:  25 * time.Second,
			Now:      clk.Now,
		}, logger)
		defer st.Close()

		scopes := []ScopeLimit{{Scope: "vk", ID: "vk-valkey-mh", MaxInFlight: 1}}
		if _, ref := st.Admit(context.Background(), "t1", "req-v1", scopes, 0); ref != nil {
			t.Fatalf("admit req-v1: %+v", ref)
		}

		// At t=8s: refresh uses full 10s lease (10000ms).
		clk.Advance(8 * time.Second)
		st.renewPass(context.Background())
		if got := scripter.refreshCount.Load(); got != 1 {
			t.Fatalf("expected 1 refresh call at t=8s, got %d", got)
		}
		scripter.mu.Lock()
		lastTTL := scripter.calls[len(scripter.calls)-1].args[1]
		scripter.mu.Unlock()
		if lastTTL != int64(10000) {
			t.Fatalf("expected 10000ms refresh TTL at t=8s, got %v", lastTTL)
		}

		// At t=20s: only 5s remain before 25s max_hold, so refresh TTL is capped at 5000ms.
		clk.Advance(12 * time.Second)
		st.renewPass(context.Background())
		if got := scripter.refreshCount.Load(); got != 2 {
			t.Fatalf("expected 2 refresh calls at t=20s, got %d", got)
		}
		scripter.mu.Lock()
		lastTTL = scripter.calls[len(scripter.calls)-1].args[1]
		scripter.mu.Unlock()
		if lastTTL != int64(5000) {
			t.Fatalf("expected capped 5000ms refresh TTL at t=20s, got %v", lastTTL)
		}

		// At t=25s (== max_hold): refresh stops, slot removed from v.open, warning logged.
		clk.Advance(5 * time.Second)
		st.renewPass(context.Background())
		if got := scripter.refreshCount.Load(); got != 2 {
			t.Fatalf("expected no refresh past max_hold, got %d calls", got)
		}
		st.mu.Lock()
		openAfter := len(st.open)
		st.mu.Unlock()
		if openAfter != 0 {
			t.Fatalf("expected open map cleared after max_hold, got %d", openAfter)
		}
		if !strings.Contains(logs.String(), "past max_hold") {
			t.Fatalf("expected max_hold warning log, got %q", logs.String())
		}
	})

	t.Run("local_fallback_renews_in_flight_leases_up_to_max_hold", func(t *testing.T) {
		t.Parallel()
		clk := newSyncClock(time.Unix(40000, 0))
		scripter := newControllableScripter(errors.New("valkey down"))
		st := NewValkeyStore(scripter, nil, ValkeyOptions{
			FailMode: LocalFallback,
			Lease:    10 * time.Second,
			MaxHold:  25 * time.Second,
			Now:      clk.Now,
		}, slog.New(slog.NewTextHandler(io.Discard, nil)))
		defer st.Close()

		scopes := []ScopeLimit{{Scope: "vk", ID: "vk-fb-renew", MaxInFlight: 1}}
		held1, ref := st.Admit(context.Background(), "t1", "req-fb1", scopes, 0)
		if ref != nil || !held1.usedLocal {
			t.Fatalf("expected local_fallback admit, got held=%+v ref=%+v", held1, ref)
		}

		// Renew local fallback lease across >2x lease.
		clk.Advance(8 * time.Second)
		st.renewPass(context.Background())
		clk.Advance(8 * time.Second)
		st.renewPass(context.Background())
		clk.Advance(6 * time.Second)
		st.renewPass(context.Background())

		// At t=22s (> 2x lease), req-fb2 is still refused locally.
		if _, ref2 := st.Admit(context.Background(), "t1", "req-fb2", scopes, 0); ref2 == nil || ref2.Kind != KindInFlight {
			t.Fatalf("expected req-fb2 refused during local_fallback renewal at t=22s, got %+v", ref2)
		}

		// At t=25s (== max_hold), local fallback lease expires and req-fb2 is admitted.
		clk.Advance(3 * time.Second)
		st.renewPass(context.Background())
		if _, ref2 := st.Admit(context.Background(), "t1", "req-fb2", scopes, 0); ref2 != nil {
			t.Fatalf("expected req-fb2 admitted after local_fallback max_hold, got %+v", ref2)
		}
	})

	t.Run("refresh_errors_close_cleanly_without_leak", func(t *testing.T) {
		t.Parallel()
		scripter := newControllableScripter(nil)
		st := NewValkeyStore(scripter, nil, ValkeyOptions{
			FailMode: FailOpen,
			Lease:    150 * time.Millisecond,
			MaxHold:  time.Second,
		}, slog.New(slog.DiscardHandler))

		scopes := []ScopeLimit{{Scope: "vk", ID: "vk-err-close", MaxInFlight: 1}}
		if _, ref := st.Admit(context.Background(), "t1", "req-err", scopes, 0); ref != nil {
			t.Fatalf("admit: %+v", ref)
		}
		scripter.setErr(errors.New("WRONGTYPE refresh error"))
		st.renewPass(context.Background())
		if st.ErrorsTotal() < 1 {
			t.Fatalf("expected valkeyErrors >= 1 after refresh failure, got %d", st.ErrorsTotal())
		}
		if err := st.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}
	})
}
