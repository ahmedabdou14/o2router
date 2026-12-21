package limits_test

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/framework/grant"

	"github.com/ahmedabdou14/o2router/internal/budgetsubject"
	"github.com/ahmedabdou14/o2router/plugin"
	"github.com/ahmedabdou14/o2router/plugins/limits"
)

var discard = slog.New(slog.NewTextHandler(io.Discard, nil))

// clock is a settable time shared by a MemoryStore and, through miniredis's
// TIME, by the Lua scripts.
type clock struct {
	mu sync.Mutex
	t  time.Time
	mr *miniredis.Miniredis
}

func (c *clock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *clock) set(t time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = t
	if c.mr != nil {
		c.mr.SetTime(t)
	}
}

type backend struct {
	name  string
	clock *clock
	store func(t *testing.T) limits.Store
}

// backends returns a MemoryStore and a ValkeyStore over miniredis, each with
// its own clock starting at start. Every store a backend makes shares one
// Valkey, as replicas would.
func backends(t *testing.T, start time.Time) []backend {
	t.Helper()
	memClock := &clock{t: start}
	mr := miniredis.RunT(t)
	vClock := &clock{mr: mr}
	vClock.set(start)
	return []backend{
		{name: "memory", clock: memClock, store: func(t *testing.T) limits.Store {
			t.Helper()
			s := limits.NewMemoryStoreWithOptions(limits.MemoryOptions{Now: memClock.now})
			t.Cleanup(func() { _ = s.Close() })
			return s
		}},
		{name: "valkey", clock: vClock, store: func(t *testing.T) limits.Store {
			t.Helper()
			rdb := limits.NewTestValkeyClient(t, mr)
			s := limits.NewValkeyStore(rdb, rdb.Close, limits.ValkeyOptions{Now: vClock.now, FailMode: limits.FailClosed}, discard)
			t.Cleanup(func() { _ = s.Close() })
			return s
		}},
	}
}

func date(s string) time.Time {
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		panic(err)
	}
	return t
}

func TestValkeyLongWindowRefusal(t *testing.T) {
	mr := miniredis.RunT(t)
	mr.SetTime(time.UnixMilli(1))
	p, err := limits.New(limits.Config{
		Enabled: true, Backend: "valkey", ValkeyURL: "redis://" + mr.Addr(),
		Window: (1 << 31) * time.Second, FailMode: limits.FailOpen,
		Rules: []limits.ScopeRule{{Scope: "vk", RequestsPerMinute: 1}},
	}, discard)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = p.Cleanup() })
	req := &schemas.BifrostRequest{RequestType: schemas.ChatCompletionRequest}
	for i := range 2 {
		ctx, hreq := newLimitTestCtx("vk-long-window")
		if _, err := p.HTTPTransportPreHook(ctx, hreq); err != nil {
			t.Fatal(err)
		}
		_, sc, err := p.PreLLMHook(ctx, req)
		if err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			if sc != nil {
				t.Fatalf("first request refused: %+v", sc)
			}
			_, _, _ = p.PostLLMHook(ctx, &schemas.BifrostResponse{}, nil)
			continue
		}
		if sc == nil || sc.Error == nil || *sc.Error.StatusCode != http.StatusTooManyRequests || *sc.Error.Type != "requests" {
			t.Fatalf("second request = %+v, want 429 requests despite fail_open", sc)
		}
		resp := &schemas.HTTPResponseMetadata{}
		if err := p.HTTPTransportResponseHeadersHook(ctx, hreq, resp); err != nil {
			t.Fatal(err)
		}
		if got := resp.Header("Retry-After"); got != "2147483648" {
			t.Fatalf("Retry-After = %q, want 2147483648", got)
		}
	}
}

func budgetScope(window string, limitMicro int64, alerts ...limits.BudgetThreshold) []limits.ScopeLimit {
	return []limits.ScopeLimit{{Scope: "team", ID: "t1", Windows: []limits.WindowLimit{
		{Window: window, LimitMicroUSD: limitMicro, Alerts: alerts},
	}}}
}

// spend admits and finishes one request costing micro, returning its alerts.
func spend(t *testing.T, st limits.Store, scopes []limits.ScopeLimit, micro int64) []limits.BudgetAlert {
	t.Helper()
	held, ref := st.Admit(t.Context(), "tenant", "req", scopes, 0)
	if ref != nil {
		t.Fatalf("Admit refused: %+v", ref)
	}
	alerts, _ := st.Finish(t.Context(), "tenant", "req", scopes, 0, micro, held)
	return alerts
}

func TestStores_BudgetAlertsAndRefusal(t *testing.T) {
	t.Parallel()
	for _, b := range backends(t, date("2026-11-10T12:00:00Z")) {
		t.Run(b.name, func(t *testing.T) {
			t.Parallel()
			st := b.store(t)
			scopes := budgetScope(limits.WindowMonthly, 50_000,
				limits.BudgetThreshold{Fraction: 0.8, MicroUSD: 40_000, Label: "0.8"},
				limits.BudgetThreshold{Fraction: 0.95, MicroUSD: 47_500, Label: "0.95"})

			if a := spend(t, st, scopes, 20_000); len(a) != 0 {
				t.Fatalf("alerts at 40%%: %+v", a)
			}
			a := spend(t, st, scopes, 20_000)
			if len(a) != 1 || a[0].Threshold != 0.8 || a[0].UsedMicroUSD != 40_000 || a[0].ScopeID != "t1" ||
				!a[0].WindowStart.Equal(date("2026-11-01T00:00:00Z")) {
				t.Fatalf("alerts at 80%%: %+v", a)
			}
			if a := spend(t, st, scopes, 9_000); len(a) != 1 || a[0].Threshold != 0.95 {
				t.Fatalf("alerts at 98%%: %+v", a)
			}
			if a := spend(t, st, scopes, 1_000); len(a) != 1 || !a[0].Exceeded() || a[0].UsedMicroUSD != 50_000 || a[0].LimitMicroUSD != 50_000 {
				t.Fatalf("alerts at 100%%: %+v", a)
			}
			_, ref := st.Admit(t.Context(), "tenant", "late", scopes, 0)
			if ref == nil || ref.Kind != limits.KindBudget || ref.StatusCode != http.StatusPaymentRequired ||
				ref.Window != limits.WindowMonthly || ref.Scope != "team" {
				t.Fatalf("refusal = %+v", ref)
			}
			if want := date("2026-12-01T00:00:00Z").Sub(date("2026-11-10T12:00:00Z")); ref.RetryAfter != want {
				t.Fatalf("RetryAfter = %v, want %v", ref.RetryAfter, want)
			}
		})
	}
}

func TestStores_MonthlyBoundaries(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name, spent, stillRefused, reset string
	}{
		{"jan31_to_feb1", "2027-01-15T08:00:00Z", "2027-01-31T23:59:59.999Z", "2027-02-01T00:00:00Z"},
		{"leap_feb28_29_mar1", "2028-02-28T23:59:59Z", "2028-02-29T23:59:59.999Z", "2028-03-01T00:00:00Z"},
		{"dec31_to_jan1", "2026-12-31T00:00:00Z", "2026-12-31T23:59:59.999Z", "2027-01-01T00:00:00Z"},
		{"nonleap_feb28_to_mar1", "2027-02-28T10:00:00Z", "2027-02-28T23:59:59.999Z", "2027-03-01T00:00:00Z"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			for _, b := range backends(t, date(c.spent)) {
				t.Run(b.name, func(t *testing.T) {
					st := b.store(t)
					scopes := budgetScope(limits.WindowMonthly, 1_000)
					spend(t, st, scopes, 1_000)

					b.clock.set(date(c.stillRefused))
					_, ref := st.Admit(t.Context(), "tenant", "r2", scopes, 0)
					if ref == nil || ref.Kind != limits.KindBudget || ref.RetryAfter != time.Second {
						t.Fatalf("at %s: refusal = %+v, want budget_exceeded with the 1s floor", c.stillRefused, ref)
					}
					b.clock.set(date(c.reset))
					held, ref := st.Admit(t.Context(), "tenant", "r3", scopes, 0)
					if ref != nil {
						t.Fatalf("at %s: refused %+v, want a fresh month", c.reset, ref)
					}
					a, _ := st.Finish(t.Context(), "tenant", "r3", scopes, 0, 1_000, held)
					if len(a) != 1 || !a[0].WindowStart.Equal(date(c.reset)) {
						t.Fatalf("alerts in new month = %+v", a)
					}
				})
			}
		})
	}
}

func TestStores_MonthlyRetryAfterIsCalendarExact(t *testing.T) {
	t.Parallel()
	for _, now := range []string{"2028-02-29T12:00:00Z", "2027-02-14T00:00:00Z", "2026-12-31T18:30:00Z", "2100-02-28T00:00:00Z", "2000-02-29T00:00:00Z"} {
		t.Run(now, func(t *testing.T) {
			t.Parallel()
			at := date(now)
			want := time.Date(at.Year(), at.Month()+1, 1, 0, 0, 0, 0, time.UTC).Sub(at)
			for _, b := range backends(t, at) {
				st := b.store(t)
				scopes := budgetScope(limits.WindowMonthly, 1)
				spend(t, st, scopes, 1)
				if _, ref := st.Admit(t.Context(), "tenant", "r", scopes, 0); ref == nil || ref.RetryAfter != want {
					t.Fatalf("%s: refusal = %+v, want RetryAfter %v", b.name, ref, want)
				}
			}
		})
	}
}

func TestStores_QuotasPerWindow(t *testing.T) {
	t.Parallel()
	start := date("2026-11-10T12:34:56Z")
	ends := map[string]time.Time{
		limits.WindowHour:    date("2026-11-10T13:00:00Z"),
		limits.WindowDay:     date("2026-11-11T00:00:00Z"),
		limits.WindowWeek:    time.UnixMilli(start.UnixMilli() - start.UnixMilli()%(7*86_400_000) + 7*86_400_000).UTC(),
		limits.Window30Days:  time.UnixMilli(start.UnixMilli() - start.UnixMilli()%(30*86_400_000) + 30*86_400_000).UTC(),
		limits.WindowMonthly: date("2026-12-01T00:00:00Z"),
	}
	for window, end := range ends {
		t.Run(window, func(t *testing.T) {
			t.Parallel()
			for _, b := range backends(t, start) {
				t.Run(b.name, func(t *testing.T) {
					st := b.store(t)
					reqs := []limits.ScopeLimit{{Scope: "vk", ID: "k", Windows: []limits.WindowLimit{{Window: window, MaxRequests: 2}}}}
					for i := range 2 {
						if _, ref := st.Admit(t.Context(), "tenant", "r", reqs, 0); ref != nil {
							t.Fatalf("request %d refused: %+v", i, ref)
						}
					}
					_, ref := st.Admit(t.Context(), "tenant", "r", reqs, 0)
					if ref == nil || ref.Kind != limits.KindRequests || ref.Window != window || ref.StatusCode != 0 || ref.RetryAfter != end.Sub(start) {
						t.Fatalf("third request: %+v, want requests refused until %s", ref, end)
					}

					toks := []limits.ScopeLimit{{Scope: "user", ID: "u", Windows: []limits.WindowLimit{{Window: window, MaxTokens: 100}}}}
					h1, ref := st.Admit(t.Context(), "tenant", "a", toks, 60)
					if ref != nil {
						t.Fatalf("first token admit: %+v", ref)
					}
					if _, ref := st.Admit(t.Context(), "tenant", "b", toks, 60); ref == nil || ref.Kind != limits.KindTokens || ref.Window != window {
						t.Fatalf("60+60 over 100: %+v", ref)
					}
					// The reserve of 60 is reconciled down to the 10 actually used.
					st.Finish(t.Context(), "tenant", "a", toks, 10, 0, h1)
					h2, ref := st.Admit(t.Context(), "tenant", "b", toks, 60)
					if ref != nil {
						t.Fatalf("10+60 under 100 refused: %+v", ref)
					}
					st.Finish(t.Context(), "tenant", "b", toks, 95, 0, h2)
					if _, ref := st.Admit(t.Context(), "tenant", "c", toks, 1); ref == nil || ref.Kind != limits.KindTokens {
						t.Fatalf("105 used of 100: %+v", ref)
					}

					b.clock.set(end)
					if _, ref := st.Admit(t.Context(), "tenant", "d", toks, 60); ref != nil {
						t.Fatalf("next window refused: %+v", ref)
					}
					if _, ref := st.Admit(t.Context(), "tenant", "e", reqs, 0); ref != nil {
						t.Fatalf("requests in next window refused: %+v", ref)
					}
				})
			}
		})
	}
}

func TestStores_OversizedEstimateAdmittedOnEmptyWindow(t *testing.T) {
	t.Parallel()
	for _, b := range backends(t, date("2026-11-10T12:00:00Z")) {
		st := b.store(t)
		toks := []limits.ScopeLimit{{Scope: "vk", ID: "k", Windows: []limits.WindowLimit{{Window: limits.WindowHour, MaxTokens: 100}}}}
		held, ref := st.Admit(t.Context(), "tenant", "big", toks, 5000)
		if ref != nil {
			t.Fatalf("%s: a request larger than the cap is refused on an empty window: %+v", b.name, ref)
		}
		st.Finish(t.Context(), "tenant", "big", toks, 40, 0, held)
		if _, ref := st.Admit(t.Context(), "tenant", "next", toks, 50); ref != nil {
			t.Fatalf("%s: the capped reserve was not reconciled: %+v", b.name, ref)
		}
	}
}

func TestStores_FinishAfterWindowRollChargesNewWindow(t *testing.T) {
	t.Parallel()
	for _, b := range backends(t, date("2026-11-10T12:59:59Z")) {
		st := b.store(t)
		toks := []limits.ScopeLimit{{Scope: "vk", ID: "k", Windows: []limits.WindowLimit{{Window: limits.WindowHour, MaxTokens: 100, LimitMicroUSD: 1000}}}}
		held, ref := st.Admit(t.Context(), "tenant", "r", toks, 90)
		if ref != nil {
			t.Fatal(ref)
		}
		b.clock.set(date("2026-11-10T13:00:01Z"))
		// The 90 reserved in the old window is not refunded from the new one.
		st.Finish(t.Context(), "tenant", "r", toks, 30, 1000, held)
		if _, ref := st.Admit(t.Context(), "tenant", "s", toks, 1); ref == nil || ref.Kind != limits.KindBudget {
			t.Fatalf("%s: cost settled after the roll belongs to the new hour: %+v", b.name, ref)
		}
	}
}

func TestStores_RefusalMutatesNothing(t *testing.T) {
	t.Parallel()
	for _, b := range backends(t, date("2026-11-10T12:00:00Z")) {
		st := b.store(t)
		scopes := []limits.ScopeLimit{
			{Scope: "vk", ID: "k", MaxInFlight: 5, Windows: []limits.WindowLimit{{Window: limits.WindowDay, MaxRequests: 10}}},
			{Scope: "team", ID: "t", Windows: []limits.WindowLimit{{Window: limits.WindowMonthly, LimitMicroUSD: 1}}},
		}
		spend(t, st, scopes, 1)
		for range 20 {
			if _, ref := st.Admit(t.Context(), "tenant", "x", scopes, 0); ref == nil || ref.Kind != limits.KindBudget {
				t.Fatalf("%s: %+v", b.name, ref)
			}
		}
		// Only the first request counted against the vk quota.
		vkOnly := scopes[:1]
		for i := range 9 {
			held, ref := st.Admit(t.Context(), "tenant", "y", vkOnly, 0)
			if ref != nil {
				t.Fatalf("%s: request %d refused: %+v", b.name, i, ref)
			}
			st.Finish(t.Context(), "tenant", "y", vkOnly, 0, 0, held)
		}
		if _, ref := st.Admit(t.Context(), "tenant", "z", vkOnly, 0); ref == nil || ref.Kind != limits.KindRequests {
			t.Fatalf("%s: 11th request: %+v", b.name, ref)
		}
	}
}

// TestValkey_AlertsOncePerWindowAcrossNodes races settlements on two stores
// sharing one Valkey and expects each alert exactly once.
func TestValkey_AlertsOncePerWindowAcrossNodes(t *testing.T) {
	t.Parallel()
	b := backends(t, date("2026-11-10T12:00:00Z"))[1]
	nodes := []limits.Store{b.store(t), b.store(t)}
	scopes := budgetScope(limits.WindowDay, 50_000,
		limits.BudgetThreshold{Fraction: 0.8, MicroUSD: 40_000, Label: "0.8"})

	// Once the budget is spent, a new admission can legitimately refuse.
	// Only settle work that was admitted before racing the threshold marks.
	var holds [40]limits.Held
	for i := range holds {
		h, refusal := nodes[i%2].Admit(t.Context(), "tenant", "r", scopes, 0)
		if refusal != nil {
			t.Fatalf("admission %d on node %d: %+v", i, i%2, refusal)
		}
		holds[i] = h
	}

	var mu sync.Mutex
	got := map[float64]int{}
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i, h := range holds {
		wg.Go(func() {
			<-start
			alerts, charged := nodes[i%2].Finish(t.Context(), "tenant", "r", scopes, 0, 2_500, h)
			if !charged {
				t.Errorf("settlement %d on node %d was not confirmed", i, i%2)
			}
			for _, a := range alerts {
				mu.Lock()
				got[a.Threshold]++
				mu.Unlock()
			}
		})
	}
	close(start)
	wg.Wait()
	if len(got) != 2 || got[0.8] != 1 || got[0] != 1 {
		t.Fatalf("alerts = %v, want one 0.8 threshold and one exceeded", got)
	}
}

// fakeCatalog prices every response at usd, standing in for Bifrost's model
// catalog, which Bifrost stamps on each request context.
type fakeCatalog struct{ usd float64 }

func (fakeCatalog) GetModelInfo(schemas.ModelProvider, string) *schemas.Model { return nil }
func (c fakeCatalog) CalculateRequestCost(_ *schemas.BifrostContext, resp *schemas.BifrostResponse) float64 {
	if resp == nil {
		return 0
	}
	return c.usd
}

func (fakeCatalog) CalculateRequestCostBreakdown(*schemas.BifrostContext, *schemas.BifrostResponse) *schemas.BifrostCost {
	return nil
}

type recorder struct {
	mu     sync.Mutex
	events []plugin.Event
}

func (r *recorder) publish(ev plugin.Event) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.events = append(r.events, ev)
}

func (r *recorder) all() []plugin.Event {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]plugin.Event(nil), r.events...)
}

var chatReq = &schemas.BifrostRequest{RequestType: schemas.ChatCompletionRequest}

func chatResp(prompt, completion int) *schemas.BifrostResponse {
	return &schemas.BifrostResponse{ChatResponse: &schemas.BifrostChatResponse{
		Usage: &schemas.BifrostLLMUsage{PromptTokens: prompt, CompletionTokens: completion},
	}}
}

// call runs one request through p's hooks, priced at usd, and returns the
// short circuit when p refused it.
func call(t *testing.T, p *limits.Plugin, vk string, usd float64) *schemas.LLMPluginShortCircuit {
	t.Helper()
	bc, hreq := newLimitTestCtx(vk)
	bc.SetValue(schemas.BifrostContextKeyModelCatalog, fakeCatalog{usd: usd})
	if _, err := p.HTTPTransportPreHook(bc, hreq); err != nil {
		t.Fatal(err)
	}
	_, sc, err := p.PreLLMHook(bc, chatReq)
	if err != nil {
		t.Fatal(err)
	}
	if sc != nil {
		return sc
	}
	if _, _, err := p.PostLLMHook(bc, chatResp(10, 5), nil); err != nil {
		t.Fatal(err)
	}
	_ = p.HTTPTransportPostHook(bc, hreq, nil)
	return nil
}

func TestPlugin_MappedSubjectOnlyFundsCustomerSpend(t *testing.T) {
	t.Parallel()
	nativeRule := limits.ScopeRule{
		Scope: "customer", RequestsPerMinute: 1, TokensPerMinute: 1, MaxInFlight: 1,
		Budgets: []limits.BudgetRule{{Window: "1h", LimitUSD: 1}},
		Quotas:  []limits.QuotaRule{{Window: "1h", MaxRequests: 1, MaxTokens: 1}},
	}
	mappedRule := nativeRule
	mappedRule.Budgets = []limits.BudgetRule{{Window: "1h", LimitUSD: 0.03}}
	quotaOnly := nativeRule
	quotaOnly.Budgets = nil
	cfg := limits.Config{
		Enabled: true,
		Rules:   []limits.ScopeRule{nativeRule},
		Overrides: map[string]limits.ScopeRule{
			"customer:shared":     mappedRule,
			"customer:quota-only": quotaOnly,
		},
	}
	for _, be := range backends(t, date("2026-11-10T12:00:00Z")) {
		t.Run(be.name, func(t *testing.T) {
			t.Parallel()
			p := limits.NewWithStore(cfg, be.name, be.store(t), nil, discard)
			t.Cleanup(func() { _ = p.Cleanup() })
			admit := func(subject, native string, usd float64, want int) *schemas.BifrostContext {
				t.Helper()
				bc := schemas.NewBifrostContext(t.Context(), schemas.NoDeadline)
				bc.SetValue(schemas.BifrostContextKeyModelCatalog, fakeCatalog{usd: usd})
				if subject != "" {
					budgetsubject.Set(bc, subject)
				}
				if native != "" {
					g := grant.New()
					g.SetIdentity(grant.NewIdentity(grant.NewCredential(grant.CredentialVirtualKey, "vk-test"),
						nil, nil, nil, []schemas.EntityRef{{ID: native}}, nil, nil))
					if !bc.SetGrant(g) {
						t.Fatal("could not set native Grant")
					}
				}
				_, sc, err := p.PreLLMHook(bc, chatReq)
				if err != nil {
					t.Fatal(err)
				}
				got := http.StatusOK
				if sc != nil {
					if sc.Error == nil || sc.Error.StatusCode == nil {
						t.Fatal("limits refusal has no status code")
					}
					got = *sc.Error.StatusCode
				}
				if got != want {
					t.Fatalf("mapped %q, native %q: status %d, want %d", subject, native, got, want)
				}
				return bc
			}
			settle := func(bc *schemas.BifrostContext) {
				t.Helper()
				if _, _, err := p.PostLLMHook(bc, chatResp(10, 5), nil); err != nil {
					t.Fatal(err)
				}
			}

			// A mapped ID neither acquires a concurrency slot nor consumes customer quotas.
			first := admit("shared", "", 0.01, http.StatusOK)
			second := admit("shared", "", 0.01, http.StatusOK)
			budgetsubject.Set(first, "changed-after-admission")
			settle(first)
			settle(second)
			settle(admit("", "shared", 0, http.StatusOK))
			admit("", "shared", 0, http.StatusTooManyRequests)

			// The override applies and both outstanding requests settled to their original ID.
			settle(admit("shared", "", 0.01, http.StatusOK))
			admit("shared", "", 0, http.StatusPaymentRequired)
			settle(admit("other", "", 0, http.StatusOK))

			// A native customer takes precedence over an exhausted mapped budget.
			settle(admit("shared", "native", 1.01, http.StatusOK))
			admit("other", "native", 0, http.StatusPaymentRequired)

			// A quota-only override cannot turn the mapped ID into a quota scope.
			settle(admit("quota-only", "", 0, http.StatusOK))
			settle(admit("quota-only", "", 0, http.StatusOK))
		})
	}
}

// TestPlugins_SharedValkeyBudgetAndQuota runs two plugins, as two pods, on one
// Valkey: a $0.05 budget and a 60-token hourly quota hold across both.
func TestPlugins_SharedValkeyBudgetAndQuota(t *testing.T) {
	t.Parallel()
	b := backends(t, date("2026-11-10T12:00:00Z"))[1]
	cfg := limits.Config{Enabled: true, Rules: []limits.ScopeRule{
		{Scope: "vk", Budgets: []limits.BudgetRule{{Window: "monthly", LimitUSD: 0.05, AlertThresholds: []float64{0.8}}}},
		{Scope: "team", Quotas: []limits.QuotaRule{{Window: "1h", MaxTokens: 60}}},
	}}
	rec := &recorder{}
	pods := make([]*limits.Plugin, 2)
	for i := range pods {
		pods[i] = limits.NewWithStore(cfg, "valkey", b.store(t), nil, discard)
		pods[i].SetClusterPublish(rec.publish)
		t.Cleanup(func() { _ = pods[i].Cleanup() })
	}

	// Each request costs $0.02: pods A, B pass (0.04 spent), A is the third
	// and passes too because spend is checked before it settles; then both refuse.
	for i, pod := range []int{0, 1, 0} {
		if sc := call(t, pods[pod], "sk-bf-raw-secret", 0.02); sc != nil {
			t.Fatalf("request %d on pod %d refused: %s", i, pod, sc.Error.Error.Message)
		}
	}
	for _, pod := range []int{1, 0} {
		sc := call(t, pods[pod], "sk-bf-raw-secret", 0.02)
		if sc == nil || *sc.Error.StatusCode != http.StatusPaymentRequired || *sc.Error.Error.Code != "budget_exceeded" {
			t.Fatalf("pod %d after the budget: %+v", pod, sc)
		}
	}
	events := rec.all()
	if len(events) != 2 || events[0].Type != "budget.threshold" || events[1].Type != "budget.exceeded" {
		t.Fatalf("events = %+v", events)
	}
	for _, ev := range events {
		raw, _ := json.Marshal(ev)
		if strings.Contains(string(raw), "sk-bf-raw-secret") || !strings.HasPrefix(ev.TargetID, "vksha:") || ev.Topic != plugin.TopicBudget {
			t.Fatalf("event leaks or misnames the key: %s", raw)
		}
	}
	var sum int64
	for _, p := range pods {
		st := p.Status()
		sum += st["cost_micro_usd_settled_total"].(int64)
		if st["budgets_configured"] != true || st["quotas_configured"] != true {
			t.Fatalf("status = %v", st)
		}
	}
	if sum != 60_000 {
		t.Fatalf("settled = %d, want 60000", sum)
	}
	if pods[0].Status()["budget_refused_total"].(int64)+pods[1].Status()["budget_refused_total"].(int64) != 2 {
		t.Fatal("budget refusals not counted")
	}

	// The team quota: 15 tokens per request with no budget; the fifth request
	// on either pod is over 60.
	q := limits.Config{Enabled: true, Rules: []limits.ScopeRule{{Scope: "vk", Quotas: []limits.QuotaRule{{Window: "1h", MaxTokens: 60}}}}}
	a := limits.NewWithStore(q, "valkey", b.store(t), nil, discard)
	bb := limits.NewWithStore(q, "valkey", b.store(t), nil, discard)
	t.Cleanup(func() { _, _ = a.Cleanup(), bb.Cleanup() })
	for i, p := range []*limits.Plugin{a, bb, a, bb} {
		if sc := call(t, p, "vk-quota", 0); sc != nil {
			t.Fatalf("quota request %d refused: %s", i, sc.Error.Error.Message)
		}
	}
	sc := call(t, a, "vk-quota", 0)
	if sc == nil || *sc.Error.StatusCode != http.StatusTooManyRequests || *sc.Error.Error.Code != "tokens" ||
		!strings.Contains(sc.Error.Error.Message, "per 1h") {
		t.Fatalf("fifth quota request: %+v", sc)
	}
}

// costSpy counts Finish calls and the cost they charged.
type costSpy struct {
	limits.Store
	finishes atomic.Int64
	cost     atomic.Int64
	tokens   atomic.Int64
}

func (s *costSpy) Finish(ctx context.Context, tenant, id string, scopes []limits.ScopeLimit, tokens int, cost int64, held limits.Held) ([]limits.BudgetAlert, bool) {
	s.finishes.Add(1)
	s.cost.Add(cost)
	s.tokens.Add(int64(tokens))
	return s.Store.Finish(ctx, tenant, id, scopes, tokens, cost, held)
}

func budgetPlugin(t *testing.T) (*limits.Plugin, *costSpy) {
	t.Helper()
	spy := &costSpy{Store: limits.NewMemoryStore(time.Minute, 30*time.Second)}
	p := limits.NewWithStore(limits.Config{Enabled: true, Rules: []limits.ScopeRule{
		{Scope: "vk", MaxInFlight: 4, Budgets: []limits.BudgetRule{{Window: "24h", LimitUSD: 10}}},
	}}, "memory", spy, nil, discard)
	t.Cleanup(func() { _ = p.Cleanup() })
	return p, spy
}

func TestPlugin_CostSettledOnceAcrossFallbacks(t *testing.T) {
	t.Parallel()
	p, spy := budgetPlugin(t)
	bc, hreq := newLimitTestCtx("vk-fallback")
	bc.SetValue(schemas.BifrostContextKeyModelCatalog, fakeCatalog{usd: 0.25})
	_, _ = p.HTTPTransportPreHook(bc, hreq)

	bc.SetValue(schemas.BifrostContextKeyFallbackIndex, 0)
	if _, sc, _ := p.PreLLMHook(bc, withFallback(schemas.ChatCompletionRequest)); sc != nil {
		t.Fatal(sc)
	}
	_, _, _ = p.PostLLMHook(bc, nil, &schemas.BifrostError{Error: &schemas.ErrorField{Message: "upstream 500"}})
	bc.SetValue(schemas.BifrostContextKeyFallbackIndex, 1)
	if _, sc, _ := p.PreLLMHook(bc, withFallback(schemas.ChatCompletionRequest)); sc != nil {
		t.Fatal(sc)
	}
	_, _, _ = p.PostLLMHook(bc, chatResp(10, 5), nil)
	_ = p.HTTPTransportPostHook(bc, hreq, nil)
	if n, _ := p.EndRequests(t.Context()); n != 0 {
		t.Fatalf("EndRequests settled %d", n)
	}
	if spy.finishes.Load() != 1 || spy.cost.Load() != 250_000 {
		t.Fatalf("finishes = %d cost = %d, want one finish charging 250000", spy.finishes.Load(), spy.cost.Load())
	}
}

func TestPlugin_StreamCostSettledOnceOnFinalChunk(t *testing.T) {
	t.Parallel()
	p, spy := budgetPlugin(t)
	streamReq := &schemas.BifrostRequest{RequestType: schemas.ChatCompletionStreamRequest}
	bc, hreq := newLimitTestCtx("vk-stream")
	bc.SetValue(schemas.BifrostContextKeyModelCatalog, fakeCatalog{usd: 0.5})
	_, _ = p.HTTPTransportPreHook(bc, hreq)
	if _, sc, _ := p.PreLLMHook(bc, streamReq); sc != nil {
		t.Fatal(sc)
	}
	content := "hi"
	chunk := &schemas.BifrostResponse{ChatResponse: &schemas.BifrostChatResponse{Choices: []schemas.BifrostResponseChoice{{
		ChatStreamResponseChoice: &schemas.ChatStreamResponseChoice{Delta: &schemas.ChatStreamResponseChoiceDelta{Content: &content}},
	}}}}
	for range 3 {
		_, _, _ = p.PostLLMHook(bc, chunk, nil)
	}
	if spy.finishes.Load() != 0 {
		t.Fatal("a mid-stream chunk settled the request")
	}
	bc.SetValue(schemas.BifrostContextKeyStreamEndIndicator, true)
	_, _, _ = p.PostLLMHook(bc, chatResp(10, 20), nil)
	_ = p.HTTPTransportPostHook(bc, hreq, nil)
	if spy.finishes.Load() != 1 || spy.cost.Load() != 500_000 {
		t.Fatalf("finishes = %d cost = %d", spy.finishes.Load(), spy.cost.Load())
	}
}

func TestPlugin_AbandonedStreamAndDrainChargeNothing(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		p, spy := budgetPlugin(t)
		streamReq := &schemas.BifrostRequest{RequestType: schemas.ChatCompletionStreamRequest}
		root, cancel := context.WithCancel(context.Background())
		bc := schemas.NewBifrostContext(root, schemas.NoDeadline)
		bc.SetValue(schemas.BifrostContextKeyModelCatalog, fakeCatalog{usd: 1})
		_, _ = p.HTTPTransportPreHook(bc, &schemas.HTTPRequest{Headers: map[string]string{"x-bf-vk": "vk-cancel"}})
		if _, sc, _ := p.PreLLMHook(bc, streamReq); sc != nil {
			t.Fatal(sc)
		}
		cancel()
		time.Sleep(time.Minute)
		if spy.finishes.Load() != 1 {
			t.Fatalf("finishes = %d, want the abandoned stream settled", spy.finishes.Load())
		}
		bc.SetValue(schemas.BifrostContextKeyStreamEndIndicator, true)
		_, _, _ = p.PostLLMHook(bc, chatResp(1, 1), nil)

		bc2, hreq2 := newLimitTestCtx("vk-drain")
		_, _ = p.HTTPTransportPreHook(bc2, hreq2)
		_, _, _ = p.PreLLMHook(bc2, chatReq)
		if n, _ := p.EndRequests(t.Context()); n != 1 {
			t.Fatalf("EndRequests settled %d", n)
		}
		_, _, _ = p.PostLLMHook(bc2, chatResp(1, 1), nil)
		if spy.finishes.Load() != 2 || spy.cost.Load() != 0 {
			t.Fatalf("finishes = %d cost = %d, want 2 finishes and no cost", spy.finishes.Load(), spy.cost.Load())
		}
	})
}

func TestConfig_BudgetAndQuotaValidation(t *testing.T) {
	t.Parallel()
	nan, inf := 0.0, 1.0
	nan /= nan
	inf /= 0
	bad := map[string]limits.ScopeRule{
		"zero limit":          {Scope: "vk", Budgets: []limits.BudgetRule{{Window: "1h", LimitUSD: 0}}},
		"negative limit":      {Scope: "vk", Budgets: []limits.BudgetRule{{Window: "1h", LimitUSD: -1}}},
		"nan limit":           {Scope: "vk", Budgets: []limits.BudgetRule{{Window: "1h", LimitUSD: nan}}},
		"inf limit":           {Scope: "vk", Budgets: []limits.BudgetRule{{Window: "1h", LimitUSD: inf}}},
		"sub-micro limit":     {Scope: "vk", Budgets: []limits.BudgetRule{{Window: "1h", LimitUSD: 0.0000001}}},
		"half-micro limit":    {Scope: "vk", Budgets: []limits.BudgetRule{{Window: "1h", LimitUSD: 5e-7}}},
		"huge limit":          {Scope: "vk", Budgets: []limits.BudgetRule{{Window: "1h", LimitUSD: 1e10}}},
		"bad window":          {Scope: "vk", Budgets: []limits.BudgetRule{{Window: "2h", LimitUSD: 1}}},
		"duplicate window":    {Scope: "vk", Budgets: []limits.BudgetRule{{Window: "24h", LimitUSD: 1}, {Window: "1d", LimitUSD: 2}}},
		"threshold one":       {Scope: "vk", Budgets: []limits.BudgetRule{{Window: "1h", LimitUSD: 1, AlertThresholds: []float64{1}}}},
		"threshold zero":      {Scope: "vk", Budgets: []limits.BudgetRule{{Window: "1h", LimitUSD: 1, AlertThresholds: []float64{0}}}},
		"threshold nan":       {Scope: "vk", Budgets: []limits.BudgetRule{{Window: "1h", LimitUSD: 1, AlertThresholds: []float64{nan}}}},
		"duplicate threshold": {Scope: "vk", Budgets: []limits.BudgetRule{{Window: "1h", LimitUSD: 1, AlertThresholds: []float64{0.5, 0.8, 0.5}}}},
		"empty quota":         {Scope: "vk", Quotas: []limits.QuotaRule{{Window: "1h"}}},
		"negative quota":      {Scope: "vk", Quotas: []limits.QuotaRule{{Window: "1h", MaxRequests: -1, MaxTokens: 5}}},
		"inexact requests":    {Scope: "vk", Quotas: []limits.QuotaRule{{Window: "1h", MaxRequests: 1<<53 + 1}}},
		"inexact tokens":      {Scope: "vk", Quotas: []limits.QuotaRule{{Window: "1h", MaxTokens: 1<<53 + 1}}},
		"bad quota window":    {Scope: "vk", Quotas: []limits.QuotaRule{{Window: "week", MaxRequests: 1}}},
		"duplicate quota":     {Scope: "vk", Quotas: []limits.QuotaRule{{Window: "monthly", MaxRequests: 1}, {Window: "MONTHLY", MaxTokens: 1}}},
	}
	for name, rule := range bad {
		if _, err := limits.New(limits.Config{Rules: []limits.ScopeRule{rule}}, discard); err == nil {
			t.Errorf("%s: accepted in rules", name)
		}
		if _, err := limits.New(limits.Config{Rules: []limits.ScopeRule{{Scope: "vk", MaxInFlight: 1}}, Overrides: map[string]limits.ScopeRule{"vk:x": rule}}, discard); err == nil {
			t.Errorf("%s: accepted in overrides", name)
		}
	}
	if _, err := limits.New(limits.Config{Overrides: map[string]limits.ScopeRule{"nope:x": {MaxInFlight: 1}}}, discard); err == nil {
		t.Error("override with an unknown scope accepted")
	}
	ok := limits.ScopeRule{
		Scope:   "team",
		Budgets: []limits.BudgetRule{{Window: "monthly", LimitUSD: 100, AlertThresholds: []float64{0.95, 0.5}}, {Window: "1d", LimitUSD: 5}, {Window: "1h", LimitUSD: 0.000001}},
		Quotas:  []limits.QuotaRule{{Window: "1d", MaxRequests: 100}, {Window: "7d", MaxTokens: 1e6}, {Window: "30d", MaxRequests: 1}, {Window: "1h", MaxTokens: 1 << 53}},
	}
	p, err := limits.New(limits.Config{Rules: []limits.ScopeRule{ok}}, discard)
	if err != nil {
		t.Fatalf("valid config refused: %v", err)
	}
	_ = p.Cleanup()
}
