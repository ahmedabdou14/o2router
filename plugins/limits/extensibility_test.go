package limits_test

import (
	"context"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/maximhq/bifrost/core/schemas"

	"github.com/ahmedabdou14/o2router/plugin"
	"github.com/ahmedabdou14/o2router/plugins/limits"
)

// windowBudgetWrapper demonstrates dropping in ADR-0018 Option 2 (reserving an
// estimated USD cost in a window counter and reconciling it in Finish) around
// any built-in Store without modifying Plugin hooks.
type windowBudgetWrapper struct {
	limits.Store
	mu       sync.Mutex
	settled  map[string]int64
	reserved map[string]int64
}

func newWindowBudgetWrapper(inner limits.Store) *windowBudgetWrapper {
	return &windowBudgetWrapper{
		Store:    inner,
		settled:  map[string]int64{},
		reserved: map[string]int64{},
	}
}

func (w *windowBudgetWrapper) AdmitBudget(ctx context.Context, tenant, requestID string, scopes []limits.ScopeLimit, tokens int, reserveMicroUSD int64) (limits.Held, *limits.Refusal) {
	w.mu.Lock()
	var keys []string
	if reserveMicroUSD > 0 {
		for _, s := range scopes {
			for _, win := range s.Windows {
				if win.LimitMicroUSD <= 0 {
					continue
				}
				k := s.Scope + ":" + s.ID + ":" + win.Window
				if w.settled[k]+w.reserved[k]+reserveMicroUSD > win.LimitMicroUSD {
					w.mu.Unlock()
					return limits.Held{}, &limits.Refusal{
						Scope:      s.Scope,
						Kind:       limits.KindBudget,
						Window:     win.Window,
						RetryAfter: time.Minute,
						StatusCode: http.StatusPaymentRequired,
					}
				}
				keys = append(keys, k)
			}
		}
	}
	held, ref := w.Admit(ctx, tenant, requestID, scopes, tokens)
	if ref != nil {
		w.mu.Unlock()
		return limits.Held{}, ref
	}
	for _, k := range keys {
		w.reserved[k] += reserveMicroUSD
	}
	w.mu.Unlock()
	held.ReservedMicroUSD = reserveMicroUSD
	held.State = keys
	return held, nil
}

func (w *windowBudgetWrapper) Finish(ctx context.Context, tenant, requestID string, scopes []limits.ScopeLimit, tokens int, costMicroUSD int64, held limits.Held) ([]limits.BudgetAlert, bool) {
	if keys, ok := held.State.([]string); ok && len(keys) > 0 {
		w.mu.Lock()
		for _, k := range keys {
			w.reserved[k] = max(w.reserved[k]-held.ReservedMicroUSD, 0)
			w.settled[k] += costMicroUSD
		}
		w.mu.Unlock()
	}
	return w.Store.Finish(ctx, tenant, requestID, scopes, tokens, costMicroUSD, held)
}

func TestLimits_DropInBudgetReserverWrapper(t *testing.T) {
	t.Parallel()

	// $0.10 budget, $0.06 reservation per request: two concurrent requests would
	// exceed the budget ($0.12 > $0.10), so the second is refused with 402 until
	// the first settles at $0.02, after which a third request fits ($0.02 + $0.06).
	const reserveMicroUSD int64 = 60_000
	var wrapped *windowBudgetWrapper

	f := limits.Factory(
		limits.WithCostEstimator(func(_ *schemas.BifrostContext, _ *schemas.BifrostRequest, _ []limits.ScopeLimit) int64 {
			return reserveMicroUSD
		}),
		limits.WithStoreWrapper(func(inner limits.Store) limits.Store {
			wrapped = newWindowBudgetWrapper(inner)
			return wrapped
		}),
	)

	reg := plugin.NewStatusRegistry()
	raw := map[string]any{
		"enabled": true,
		"backend": "memory",
		"rules": []map[string]any{{
			"scope": "vk",
			"budgets": []map[string]any{{
				"window":    "monthly",
				"limit_usd": 0.10,
			}},
		}},
	}
	bp, err := f.New(t.Context(), raw, plugin.Deps{
		Logger: discard,
		Status: reg,
	})
	if err != nil {
		t.Fatalf("Factory.New: %v", err)
	}
	p := bp.(*limits.Plugin)
	t.Cleanup(func() { _ = p.Cleanup() })

	// Start request 1 and hold it in flight.
	bc1, hreq1 := newLimitTestCtx("vk-reserve")
	bc1.SetValue(schemas.BifrostContextKeyModelCatalog, fakeCatalog{usd: 0.02})
	_, _ = p.HTTPTransportPreHook(bc1, hreq1)
	if _, sc, err := p.PreLLMHook(bc1, chatReq); err != nil || sc != nil {
		t.Fatalf("request 1 PreLLMHook: sc=%+v err=%v", sc, err)
	}

	// Concurrent request 2 is refused because $0.06 + $0.06 > $0.10.
	bc2, hreq2 := newLimitTestCtx("vk-reserve")
	bc2.SetValue(schemas.BifrostContextKeyModelCatalog, fakeCatalog{usd: 0.02})
	_, _ = p.HTTPTransportPreHook(bc2, hreq2)
	_, sc2, err := p.PreLLMHook(bc2, chatReq)
	if err != nil || sc2 == nil || sc2.Error == nil || *sc2.Error.StatusCode != http.StatusPaymentRequired || *sc2.Error.Error.Code != "budget_exceeded" {
		t.Fatalf("request 2 expected 402 budget_exceeded, got sc=%+v err=%v", sc2, err)
	}
	if p.Status()["budget_refused_total"] != int64(1) {
		t.Fatalf("budget_refused_total = %v, want 1", p.Status()["budget_refused_total"])
	}

	// Settle request 1 at $0.02, reconciling the $0.06 reservation down to $0.02.
	if _, _, err := p.PostLLMHook(bc1, chatResp(10, 5), nil); err != nil {
		t.Fatalf("request 1 PostLLMHook: %v", err)
	}
	_ = p.HTTPTransportPostHook(bc1, hreq1, nil)

	// Request 3 now fits ($0.02 settled + $0.06 reserved <= $0.10).
	if sc := call(t, p, "vk-reserve", 0.02); sc != nil {
		t.Fatalf("request 3 after reconciliation refused: %+v", sc)
	}
	if wrapped == nil {
		t.Fatal("wrapper was not invoked")
	}
}

// leaseBudgetStore demonstrates ADR-0018 Option 3 (a lease-backed budget
// reservation renewed by Plugin's LeaseRefresher loop even when max_in_flight
// is unset on the scope).
type leaseBudgetStore struct {
	mu           sync.Mutex
	refreshed    atomic.Int32
	refreshCh    chan limits.Held
	finishedHeld limits.Held
	finishedCost int64
	finished     bool
}

func (s *leaseBudgetStore) Admit(_ context.Context, _, _ string, _ []limits.ScopeLimit, _ int) (limits.Held, *limits.Refusal) {
	panic("Admit should not be called when BudgetReserver is implemented")
}

func (s *leaseBudgetStore) AdmitBudget(_ context.Context, _, reqID string, _ []limits.ScopeLimit, tokens int, reserveMicroUSD int64) (limits.Held, *limits.Refusal) {
	return limits.Held{
		Tokens:           tokens,
		ReservedMicroUSD: reserveMicroUSD,
		RenewLease:       true,
		State:            "lease:" + reqID,
	}, nil
}

func (s *leaseBudgetStore) Refresh(_ context.Context, _ string, held limits.Held, _ []limits.ScopeLimit) bool {
	s.mu.Lock()
	done := s.finished
	s.mu.Unlock()
	if done {
		return false
	}
	if s.refreshed.Add(1) == 1 {
		select {
		case s.refreshCh <- held:
		default:
		}
	}
	return true
}

func (s *leaseBudgetStore) Finish(_ context.Context, _, _ string, _ []limits.ScopeLimit, _ int, costMicroUSD int64, held limits.Held) ([]limits.BudgetAlert, bool) {
	s.mu.Lock()
	s.finishedHeld = held
	s.finishedCost = costMicroUSD
	s.finished = true
	s.mu.Unlock()
	return nil, true
}

func (*leaseBudgetStore) Close() error { return nil }

var (
	_ limits.Store          = (*leaseBudgetStore)(nil)
	_ limits.BudgetReserver = (*leaseBudgetStore)(nil)
	_ limits.LeaseRefresher = (*leaseBudgetStore)(nil)
)

func TestLimits_DropInLeaseBackedBudgetReserver(t *testing.T) {
	t.Parallel()
	st := &leaseBudgetStore{refreshCh: make(chan limits.Held, 1)}

	// No max_in_flight on the rule; Held.RenewLease=true opts into renewal.
	cfg := limits.Config{
		Enabled: true,
		Lease:   30 * time.Millisecond,
		Rules: []limits.ScopeRule{{
			Scope:   "vk",
			Budgets: []limits.BudgetRule{{Window: "24h", LimitUSD: 1.00}},
		}},
	}
	p, err := limits.New(cfg, discard,
		limits.WithStore(st),
		limits.WithCostEstimator(func(_ *schemas.BifrostContext, _ *schemas.BifrostRequest, _ []limits.ScopeLimit) int64 {
			return 250_000
		}),
	)
	if err != nil {
		t.Fatalf("limits.New: %v", err)
	}
	t.Cleanup(func() { _ = p.Cleanup() })

	if got := p.Status()["backend"]; got != "custom" {
		t.Fatalf("backend = %v, want custom", got)
	}

	bc, hreq := newLimitTestCtx("vk-lease-budget")
	bc.SetValue(schemas.BifrostContextKeyModelCatalog, fakeCatalog{usd: 0.05})
	_, _ = p.HTTPTransportPreHook(bc, hreq)
	if _, sc, err := p.PreLLMHook(bc, chatReq); err != nil || sc != nil {
		t.Fatalf("PreLLMHook: sc=%+v err=%v", sc, err)
	}

	select {
	case held := <-st.refreshCh:
		if held.ReservedMicroUSD != 250_000 || !held.RenewLease || held.State == "" || held.State == nil {
			t.Fatalf("Refresh received unexpected Held: %+v", held)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for lease renewal on Held.RenewLease=true")
	}

	if _, _, err := p.PostLLMHook(bc, chatResp(10, 5), nil); err != nil {
		t.Fatalf("PostLLMHook: %v", err)
	}
	_ = p.HTTPTransportPostHook(bc, hreq, nil)

	st.mu.Lock()
	defer st.mu.Unlock()
	if !st.finished || st.finishedCost != 50_000 || st.finishedHeld.ReservedMicroUSD != 250_000 || st.finishedHeld.State == nil {
		t.Fatalf("Finish got finished=%v cost=%d held=%+v", st.finished, st.finishedCost, st.finishedHeld)
	}
}

func TestLimits_WithStoreValidatesRulesAndSkipsValkeyDial(t *testing.T) {
	t.Parallel()
	st := limits.NewMemoryStore(time.Minute, time.Second)

	if _, err := limits.New(limits.Config{
		Enabled: true,
		Rules:   []limits.ScopeRule{{Scope: "vk", MaxInFlight: -1}},
	}, discard, limits.WithStore(st)); err == nil {
		t.Fatal("expected rule validation error even with WithStore")
	}

	p, err := limits.New(limits.Config{
		Enabled: true,
		Backend: "valkey", // empty valkey_url would fail without WithStore
		Rules:   []limits.ScopeRule{{Scope: "vk", RequestsPerMinute: 10}},
	}, discard, limits.WithStore(st))
	if err != nil {
		t.Fatalf("WithStore should skip Valkey dial: %v", err)
	}
	_ = p.Cleanup()
}
