package limits_test

import (
	"fmt"
	"testing"

	"github.com/ahmedabdou14/o2router/plugins/limits"
)

// TestStores_ScopesSharedAcrossCallers shows that callers sharing a scope
// instance share its budget and quota on both backends, whatever their tenant
// and other scopes.
func TestStores_ScopesSharedAcrossCallers(t *testing.T) {
	t.Parallel()
	windows := []limits.WindowLimit{
		{Window: limits.WindowHour, LimitMicroUSD: 100},
		{Window: limits.WindowDay, MaxRequests: 3},
	}
	cases := []struct {
		name         string
		shared       string
		a, b         []limits.ScopeLimit
		tenantA, tnB string
	}{
		{
			name: "global across customers and keys", shared: "global",
			a:       []limits.ScopeLimit{{Scope: "customer", ID: "c1", RequestsPerMinute: 100}, {Scope: "vk", ID: "k1", RequestsPerMinute: 100}, {Scope: "global", ID: "global"}},
			b:       []limits.ScopeLimit{{Scope: "customer", ID: "c2", RequestsPerMinute: 100}, {Scope: "vk", ID: "k2", RequestsPerMinute: 100}, {Scope: "global", ID: "global"}},
			tenantA: "c1", tnB: "c2",
		},
		{
			name: "user across keys and teams", shared: "user",
			a:       []limits.ScopeLimit{{Scope: "team", ID: "t1", RequestsPerMinute: 100}, {Scope: "vk", ID: "k1", MaxInFlight: 5}, {Scope: "user", ID: "u1"}},
			b:       []limits.ScopeLimit{{Scope: "team", ID: "t2", RequestsPerMinute: 100}, {Scope: "vk", ID: "k2", MaxInFlight: 5}, {Scope: "user", ID: "u1"}},
			tenantA: "t1", tnB: "t2",
		},
		{
			name: "team with and without a customer", shared: "team",
			a:       []limits.ScopeLimit{{Scope: "customer", ID: "c1", RequestsPerMinute: 100}, {Scope: "team", ID: "t1"}},
			b:       []limits.ScopeLimit{{Scope: "team", ID: "t1"}},
			tenantA: "c1", tnB: "t1",
		},
	}
	for _, b := range backends(t, date("2026-11-10T12:00:00Z")) {
		for ci, c := range cases {
			t.Run(b.name+"/"+c.name, func(t *testing.T) {
				t.Parallel()
				// One Valkey serves every case, so each phase gets its own IDs.
				scopes := func(phase string, in []limits.ScopeLimit) []limits.ScopeLimit {
					out := make([]limits.ScopeLimit, len(in))
					for i, s := range in {
						s.ID = fmt.Sprintf("%s-%d-%s", s.ID, ci, phase)
						if s.Scope == c.shared {
							s.Windows = windows
						}
						out[i] = s
					}
					return out
				}
				st := b.store(t)
				n := 0
				run := func(tenant string, sc []limits.ScopeLimit, micro int64) *limits.Refusal {
					n++
					id := fmt.Sprintf("r%d", n)
					held, ref := st.Admit(t.Context(), tenant, id, sc, 0)
					if ref == nil {
						st.Finish(t.Context(), tenant, id, sc, 0, micro, held)
					}
					return ref
				}

				// The day's request quota holds across both callers.
				qa, qb := scopes("quota", c.a), scopes("quota", c.b)
				for i, step := range []struct {
					tenant string
					sc     []limits.ScopeLimit
				}{{c.tenantA, qa}, {c.tnB, qb}, {c.tenantA, qa}} {
					if ref := run(step.tenant, step.sc, 0); ref != nil {
						t.Fatalf("quota request %d refused: %+v", i, ref)
					}
				}
				if ref := run(c.tnB, qb, 0); ref == nil || ref.Kind != limits.KindRequests || ref.Scope != c.shared {
					t.Fatalf("fourth request across callers: %+v, want the shared %s quota", ref, c.shared)
				}

				// The hour's budget holds across both callers.
				ba, bb := scopes("budget", c.a), scopes("budget", c.b)
				if ref := run(c.tenantA, ba, 60); ref != nil {
					t.Fatalf("first spend refused: %+v", ref)
				}
				if ref := run(c.tnB, bb, 60); ref != nil {
					t.Fatalf("second spend refused: %+v", ref)
				}
				if ref := run(c.tenantA, ba, 0); ref == nil || ref.Kind != limits.KindBudget || ref.Scope != c.shared {
					t.Fatalf("after combined spend: %+v, want the shared %s budget", ref, c.shared)
				}
			})
		}
	}
}

// TestStores_RefusalRollsBackEarlierScopes shows that a refusal by a later
// scope, a separate hash tag group on Valkey, leaves the earlier scopes'
// requests, tokens and slots as they were.
func TestStores_RefusalRollsBackEarlierScopes(t *testing.T) {
	t.Parallel()
	for _, b := range backends(t, date("2026-11-10T12:00:00Z")) {
		t.Run(b.name, func(t *testing.T) {
			t.Parallel()
			st := b.store(t)
			vk := limits.ScopeLimit{
				Scope: "vk", ID: "rollback-" + b.name, RequestsPerMinute: 1, TokensPerMinute: 100, MaxInFlight: 1,
				Windows: []limits.WindowLimit{{Window: limits.WindowHour, MaxRequests: 1, MaxTokens: 100}},
			}
			team := limits.ScopeLimit{
				Scope: "team", ID: "rollback-" + b.name,
				Windows: []limits.WindowLimit{{Window: limits.WindowMonthly, LimitMicroUSD: 10}},
			}

			held, ref := st.Admit(t.Context(), "tenant", "spend", []limits.ScopeLimit{team}, 0)
			if ref != nil {
				t.Fatal(ref)
			}
			st.Finish(t.Context(), "tenant", "spend", []limits.ScopeLimit{team}, 0, 10, held)

			both := []limits.ScopeLimit{vk, team}
			for i := range 3 {
				_, ref := st.Admit(t.Context(), "tenant", fmt.Sprintf("refused-%d", i), both, 60)
				if ref == nil || ref.Kind != limits.KindBudget || ref.Scope != "team" {
					t.Fatalf("attempt %d: %+v, want the team budget", i, ref)
				}
			}

			// Each limit on vk allows exactly one request, so this is refused
			// if any refused attempt left a request, its tokens or its slot.
			held, ref = st.Admit(t.Context(), "tenant", "vk-only", []limits.ScopeLimit{vk}, 60)
			if ref != nil {
				t.Fatalf("vk after refused attempts: %+v, want the earlier scopes untouched", ref)
			}
			if _, ref := st.Admit(t.Context(), "tenant", "vk-second", []limits.ScopeLimit{vk}, 0); ref == nil {
				t.Fatal("vk admitted a second request past its limits")
			}
			st.Finish(t.Context(), "tenant", "vk-only", []limits.ScopeLimit{vk}, 60, 0, held)
		})
	}
}
