package limits

import (
	"net/http"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/maximhq/bifrost/core/schemas"
)

func newTestValkeyRollingStore(t *testing.T, mr *miniredis.Miniredis, opts ValkeyOptions) *ValkeyStore {
	t.Helper()
	rdb := NewTestValkeyClient(t, mr)
	st := NewValkeyStore(rdb, rdb.Close, opts, discardLog())
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func TestValkeyRollingWindowBoundaryAndBurst(t *testing.T) {
	t.Parallel()
	start := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	mr := miniredis.RunT(t)
	mr.SetTime(start)
	store := newTestValkeyRollingStore(t, mr, ValkeyOptions{
		Rolling:     true,
		RollingSpan: 61 * time.Second,
		BurstSpan:   11 * time.Second,
	})

	// One request per minute stays visible for 60s and rolls out at 61s.
	scope := []ScopeLimit{{Scope: "global", ID: "global", RequestsPerMinute: 1}}
	if _, ref := store.Admit(t.Context(), "t", "r1", scope, 0); ref != nil {
		t.Fatal(ref)
	}
	mr.SetTime(start.Add(60 * time.Second))
	if _, ref := store.Admit(t.Context(), "t", "r2", scope, 0); ref == nil || ref.Kind != KindRequests {
		t.Fatalf("request at 60s = %+v, want requests", ref)
	}
	if util := store.RollingUtilization(); util < 0.99 {
		t.Fatalf("RollingUtilization = %v, want 1.0", util)
	}
	mr.SetTime(start.Add(61 * time.Second))
	if _, ref := store.Admit(t.Context(), "t", "r3", scope, 0); ref != nil {
		t.Fatalf("request at 61s = %+v", ref)
	}

	mr2 := miniredis.RunT(t)
	mr2.SetTime(start)
	burstStore := newTestValkeyRollingStore(t, mr2, ValkeyOptions{
		Rolling:     true,
		RollingSpan: 61 * time.Second,
		BurstSpan:   11 * time.Second,
	})
	wide := []ScopeLimit{{Scope: "global", ID: "burst", RequestsPerMinute: 61}}
	for i := range 11 {
		if _, ref := burstStore.Admit(t.Context(), "t", "b", wide, 0); ref != nil {
			t.Fatalf("burst admit %d: %+v", i, ref)
		}
	}
	if _, ref := burstStore.Admit(t.Context(), "t", "b-over", wide, 0); ref == nil || ref.Kind != KindRequests {
		t.Fatalf("12th inside 11s = %+v, want requests", ref)
	}
	mr2.SetTime(start.Add(11 * time.Second))
	for i := range 11 {
		if _, ref := burstStore.Admit(t.Context(), "t", "b-after", wide, 0); ref != nil {
			t.Fatalf("burst after 11s %d: %+v", i, ref)
		}
	}
}

func TestValkeyPriorityMultiTierSheddingAndFloor(t *testing.T) {
	t.Parallel()
	for _, rolling := range []bool{true, false} {
		name := "fixed_window"
		if rolling {
			name = "rolling"
		}
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			mr := miniredis.RunT(t)
			cfg := Config{
				Enabled:   true,
				Backend:   backendValkey,
				ValkeyURL: "redis://" + mr.Addr(),
				Priority: &PriorityConfig{
					Enabled:              true,
					ReservedFloorPercent: 30,
					ProtectedTier:        "t0",
					DefaultTier:          "t3",
					Tiers: []TierConfig{
						{Name: "t0", Protected: true},
						{Name: "t1", ShedAbove: 0.90},
						{Name: "t2", ShedAbove: 0.70},
						{Name: "t3", ShedAbove: 0.50},
					},
				},
				Rules: []ScopeRule{{Scope: "global", RequestsPerMinute: 10}},
			}
			if rolling {
				cfg.Rolling = &RollingConfig{Enabled: true, Window: 61 * time.Second, BurstWindow: 60 * time.Second}
			}
			p, err := New(cfg, discardLog())
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = p.Cleanup() })

			// Fill 4 of 7 shared slots (~0.57 shared util): t3 (>0.50) sheds, t2/t1/t0 pass.
			for i := range 4 {
				if sc := admitPriority(t, p, "t2"); sc != nil {
					t.Fatalf("warm t2 %d: %+v", i, sc)
				}
			}
			if sc := admitPriority(t, p, "t3"); sc == nil || *sc.Error.Error.Code != string(KindPriority) {
				t.Fatalf("t3 at 4/7 shared = %+v, want priority", sc)
			}
			if sc := admitPriority(t, p, "unknown-tier"); sc == nil || *sc.Error.Error.Code != string(KindPriority) {
				t.Fatalf("unknown tier = %+v, want default t3 priority shed", sc)
			}
			// 5th shared slot (~0.714 shared util): t2 (>0.70) now sheds, t1/t0 still pass.
			if sc := admitPriority(t, p, "t2"); sc != nil {
				t.Fatalf("5th shared slot (t2): %+v", sc)
			}
			if sc := admitPriority(t, p, "t2"); sc == nil || *sc.Error.Error.Code != string(KindPriority) {
				t.Fatalf("t2 at 5/7 shared = %+v, want priority", sc)
			}
			// 6th shared slot via t1 (~0.857 shared util, or 6/6=1.0 shared burst in rolling mode).
			if sc := admitPriority(t, p, "t1"); sc != nil {
				t.Fatalf("6th shared slot (t1): %+v", sc)
			}
			if !rolling {
				// Fixed window has all 7 shared request slots; rolling has burst=9 (3 reserved, 6 shared).
				if sc := admitPriority(t, p, "t1"); sc != nil {
					t.Fatalf("7th shared slot (t1): %+v", sc)
				}
			}
			if sc := admitPriority(t, p, "t1"); sc == nil || *sc.Error.Error.Code != string(KindPriority) {
				t.Fatalf("t1 at full shared = %+v, want priority", sc)
			}
			// All 3 reserved floor slots stay open for protected t0.
			for i := range 3 {
				if sc := admitPriority(t, p, "t0"); sc != nil {
					t.Fatalf("protected t0 %d: %+v", i, sc)
				}
			}
			if sc := admitPriority(t, p, "t0"); sc == nil || *sc.Error.Error.Code != string(KindRequests) {
				t.Fatalf("over ceiling (t0) = %+v, want requests", sc)
			}
		})
	}
}

func TestValkeyPriorityEdgeCases(t *testing.T) {
	t.Parallel()
	start := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)

	t.Run("protected spill when floor takes whole burst", func(t *testing.T) {
		t.Parallel()
		mr := miniredis.RunT(t)
		mr.SetTime(start)
		st := newTestValkeyRollingStore(t, mr, ValkeyOptions{
			Rolling: true, RollingSpan: 61 * time.Second, BurstSpan: 11 * time.Second, PriorityOn: true,
		})
		scope := []ScopeLimit{{
			Scope: "vk", ID: "a", RequestsPerMinute: 10,
			priority: &callPriority{Tier: "interactive", Protected: true, FloorPercent: 30},
		}}
		now := start
		for i := range 4 {
			mr.SetTime(now)
			if _, ref := st.Admit(t.Context(), "t", "n", scope, 0); ref != nil {
				t.Fatalf("request %d: %+v", i+1, ref)
			}
			now = now.Add(12 * time.Second)
		}
	})

	t.Run("protected spill when in-flight is one", func(t *testing.T) {
		t.Parallel()
		mr := miniredis.RunT(t)
		mr.SetTime(start)
		st := newTestValkeyRollingStore(t, mr, ValkeyOptions{PriorityOn: true, Window: time.Minute})
		scope := []ScopeLimit{{
			Scope: "vk", ID: "a", RequestsPerMinute: 10, MaxInFlight: 1,
			priority: &callPriority{Tier: "interactive", Protected: true, FloorPercent: 30},
		}}
		for i := range 4 {
			held, ref := st.Admit(t.Context(), "t", "n", scope, 0)
			if ref != nil {
				t.Fatalf("request %d: %+v", i+1, ref)
			}
			if _, ok := st.Finish(t.Context(), "t", "n", scope, 0, 0, held); !ok {
				t.Fatal("finish failed")
			}
		}
	})

	t.Run("burst of one does not spill to shared", func(t *testing.T) {
		t.Parallel()
		mr := miniredis.RunT(t)
		mr.SetTime(start)
		st := newTestValkeyRollingStore(t, mr, ValkeyOptions{
			Rolling: true, RollingSpan: 61 * time.Second, BurstSpan: 11 * time.Second, PriorityOn: true,
		})
		scope := []ScopeLimit{{
			Scope: "global", ID: "global", RequestsPerMinute: 10,
			priority: &callPriority{Tier: "interactive", Protected: true, FloorPercent: 30},
		}}
		admitted := 0
		for range 8 {
			if _, ref := st.Admit(t.Context(), "t", "a", scope, 0); ref != nil {
				break
			}
			admitted++
		}
		if admitted != 1 {
			t.Fatalf("admitted %d interactive requests in one second, want 1", admitted)
		}
		scope[0].priority = &callPriority{Tier: "batch", FloorPercent: 30}
		if _, ref := st.Admit(t.Context(), "t", "b", scope, 0); ref == nil {
			t.Fatal("batch used the shared bucket past a burst ceiling of 1")
		}
	})

	t.Run("cap shrink stops shared spill", func(t *testing.T) {
		t.Parallel()
		mr := miniredis.RunT(t)
		mr.SetTime(start)
		st := newTestValkeyRollingStore(t, mr, ValkeyOptions{PriorityOn: true, Window: time.Minute})
		scope := []ScopeLimit{{
			Scope: "vk", ID: "a", RequestsPerMinute: 10,
			priority: &callPriority{Tier: "interactive", Protected: true, FloorPercent: 40},
		}}
		for i := range 4 {
			if _, ref := st.Admit(t.Context(), "t", "warm", scope, 0); ref != nil {
				t.Fatalf("admit %d: %+v", i, ref)
			}
		}
		scope[0].RequestsPerMinute = 5
		scope[0].priority = &callPriority{Tier: "batch", FloorPercent: 40, ShedAbove: 0.8}
		extra := 0
		for range 4 {
			if _, ref := st.Admit(t.Context(), "t", "spill", scope, 0); ref != nil {
				break
			}
			extra++
		}
		if extra != 1 {
			t.Fatalf("admitted %d more after cap shrank to 5, want 1", extra)
		}
	})

	t.Run("reconcile cannot exceed ceiling", func(t *testing.T) {
		t.Parallel()
		mr := miniredis.RunT(t)
		mr.SetTime(start)
		st := newTestValkeyRollingStore(t, mr, ValkeyOptions{PriorityOn: true, Window: time.Minute})
		scope := []ScopeLimit{{
			Scope: "vk", ID: "a", TokensPerMinute: 1000,
			priority: &callPriority{Tier: "interactive", Protected: true, FloorPercent: 30},
		}}
		held, ref := st.Admit(t.Context(), "t", "big", scope, 200)
		if ref != nil {
			t.Fatal(ref)
		}
		if _, ok := st.Finish(t.Context(), "t", "big", scope, 1200, 0, held); !ok {
			t.Fatal("finish failed")
		}
		if _, ref := st.Admit(t.Context(), "t", "next", scope, 10); ref == nil || ref.Kind != KindTokens {
			t.Fatalf("admission after reconcile = %+v, want tokens", ref)
		}
	})
}

func TestValkeyRollingFinishReleaseAndMultiGroupRollback(t *testing.T) {
	t.Parallel()
	start := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)

	t.Run("finish idempotency and post-window token charge", func(t *testing.T) {
		t.Parallel()
		mr := miniredis.RunT(t)
		mr.SetTime(start)
		st := newTestValkeyRollingStore(t, mr, ValkeyOptions{
			Rolling: true, RollingSpan: 61 * time.Second, BurstSpan: 11 * time.Second,
		})
		scope := []ScopeLimit{{
			Scope: "vk", ID: "tok", TokensPerMinute: 100,
			Windows: []WindowLimit{{
				Window: WindowDay, LimitMicroUSD: 1000,
				Alerts: []BudgetThreshold{{Fraction: 0.5, MicroUSD: 500, Label: "0.5"}},
			}},
		}}
		held, ref := st.Admit(t.Context(), "t", "r1", scope, 40)
		if ref != nil {
			t.Fatal(ref)
		}
		alerts1, ok := st.Finish(t.Context(), "t", "r1", scope, 40, 600, held)
		if !ok || len(alerts1) != 1 || alerts1[0].Threshold != 0.5 {
			t.Fatalf("first finish alerts=%+v ok=%v", alerts1, ok)
		}
		alerts2, ok := st.Finish(t.Context(), "t", "r1", scope, 40, 600, held)
		if !ok || len(alerts2) != 1 {
			t.Fatalf("replay finish alerts=%+v ok=%v", alerts2, ok)
		}
		if _, ref := st.Admit(t.Context(), "t", "r2", scope, 50); ref != nil {
			t.Fatalf("replay double-charged tokens: %+v", ref)
		}

		// Finish after the original rolling bucket rolled out charges the current second.
		lateScope := []ScopeLimit{{Scope: "vk", ID: "late", TokensPerMinute: 100}}
		heldLate, ref := st.Admit(t.Context(), "t", "long", lateScope, 10)
		if ref != nil {
			t.Fatal(ref)
		}
		mr.SetTime(start.Add(70 * time.Second))
		if _, ok := st.Finish(t.Context(), "t", "long", lateScope, 80, 0, heldLate); !ok {
			t.Fatal("late finish failed")
		}
		if _, ref := st.Admit(t.Context(), "t", "next", lateScope, 30); ref == nil || ref.Kind != KindTokens {
			t.Fatalf("tokens after late finish = %+v, want tokens", ref)
		}
	})

	t.Run("release refunds rolling counters in-flight and daily quota idempotently", func(t *testing.T) {
		t.Parallel()
		mr := miniredis.RunT(t)
		mr.SetTime(start)
		st := newTestValkeyRollingStore(t, mr, ValkeyOptions{
			Rolling: true, RollingSpan: 61 * time.Second, BurstSpan: 11 * time.Second,
		})
		scope := []ScopeLimit{{
			Scope: "vk", ID: "rel", RequestsPerMinute: 1, TokensPerMinute: 100, MaxInFlight: 1,
			Windows: []WindowLimit{{Window: WindowDay, MaxRequests: 1, MaxTokens: 100}},
		}}
		held, ref := st.Admit(t.Context(), "t", "r1", scope, 80)
		if ref != nil {
			t.Fatal(ref)
		}
		if !st.Release(held, scope) {
			t.Fatal("first Release returned false")
		}
		if st.Release(held, scope) {
			t.Fatal("second Release was not idempotent")
		}
		// Finish after Release must not charge tokens.
		if _, ok := st.Finish(t.Context(), "t", "r1", scope, 90, 0, held); !ok {
			t.Fatal("finish after release failed")
		}
		held2, ref := st.Admit(t.Context(), "t", "r2", scope, 80)
		if ref != nil {
			t.Fatalf("counters stayed consumed after Release: %+v", ref)
		}
		if _, ok := st.Finish(t.Context(), "t", "r2", scope, 80, 0, held2); !ok {
			t.Fatal("finish r2 failed")
		}
		if st.Release(held2, scope) {
			t.Fatal("Release after Finish returned true")
		}
	})

	t.Run("multi-group refusal rolls back earlier admitted group", func(t *testing.T) {
		t.Parallel()
		mr := miniredis.RunT(t)
		mr.SetTime(start)
		st := newTestValkeyRollingStore(t, mr, ValkeyOptions{
			Rolling: true, RollingSpan: 61 * time.Second, BurstSpan: 11 * time.Second,
		})
		s1 := ScopeLimit{Scope: "vk", ID: "v1", RequestsPerMinute: 1, MaxInFlight: 1}
		s2 := ScopeLimit{Scope: "team", ID: "team-full", RequestsPerMinute: 1}
		if _, ref := st.Admit(t.Context(), "t", "fill-team", []ScopeLimit{s2}, 0); ref != nil {
			t.Fatal(ref)
		}
		// Combined admit passes s1 (hash tag {vk:v1}) and fails s2 ({team:team-full}).
		if _, ref := st.Admit(t.Context(), "t", "both", []ScopeLimit{s1, s2}, 0); ref == nil || ref.Scope != "team" {
			t.Fatalf("combined admit = %+v, want team refusal", ref)
		}
		// s1 must have been rolled back cleanly.
		if _, ref := st.Admit(t.Context(), "t", "v1-only", []ScopeLimit{s1}, 0); ref != nil {
			t.Fatalf("s1 was not rolled back after s2 refused: %+v", ref)
		}
	})
}

func TestValkeyRollingLeaseRenewalAndLocalFallback(t *testing.T) {
	t.Parallel()

	t.Run("renewal keeps reserved in-flight slot in reserved zset", func(t *testing.T) {
		t.Parallel()
		mr := miniredis.RunT(t)
		st := newTestValkeyRollingStore(t, mr, ValkeyOptions{
			PriorityOn: true,
			Lease:      180 * time.Millisecond,
			MaxHold:    2 * time.Second,
			Window:     time.Minute,
		})
		resScope := []ScopeLimit{{
			Scope: "vk", ID: "renew", MaxInFlight: 2,
			priority: &callPriority{Tier: "interactive", Protected: true, FloorPercent: 50},
		}}
		held, ref := st.Admit(t.Context(), "t", "long", resScope, 0)
		if ref != nil {
			t.Fatal(ref)
		}
		time.Sleep(320 * time.Millisecond)
		// Lease was renewed; shared slot (1 of 2) is still open for batch.
		batchScope := []ScopeLimit{{
			Scope: "vk", ID: "renew", MaxInFlight: 2,
			priority: &callPriority{Tier: "batch", FloorPercent: 50},
		}}
		heldBatch, ref := st.Admit(t.Context(), "t", "batch", batchScope, 0)
		if ref != nil {
			t.Fatalf("shared slot unexpectedly occupied after reserved renewal: %+v", ref)
		}
		// Now both slots (1 reserved + 1 shared) are full.
		if _, ref := st.Admit(t.Context(), "t", "over", resScope, 0); ref == nil || ref.Kind != KindInFlight {
			t.Fatalf("3rd concurrent call = %+v, want in_flight", ref)
		}
		st.Finish(t.Context(), "t", "long", resScope, 0, 0, held)
		st.Finish(t.Context(), "t", "batch", batchScope, 0, 0, heldBatch)
	})

	t.Run("local_fallback preserves rolling and priority when Valkey is down", func(t *testing.T) {
		t.Parallel()
		start := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
		now := start
		mr := miniredis.RunT(t)
		st := newTestValkeyRollingStore(t, mr, ValkeyOptions{
			Rolling:     true,
			RollingSpan: 61 * time.Second,
			BurstSpan:   60 * time.Second,
			PriorityOn:  true,
			FailMode:    LocalFallback,
			Timeout:     100 * time.Millisecond,
			Now:         func() time.Time { return now },
		})
		mr.Close()

		interactive := []ScopeLimit{{
			Scope: "global", ID: "fb", RequestsPerMinute: 10,
			priority: &callPriority{Tier: "interactive", Protected: true, FloorPercent: 50},
		}}
		batch := []ScopeLimit{{
			Scope: "global", ID: "fb", RequestsPerMinute: 10,
			priority: &callPriority{Tier: "batch", FloorPercent: 50, ShedAbove: 0.4},
		}}
		var helds []Held
		for i := range 5 {
			h, ref := st.Admit(t.Context(), "t", "i", interactive, 0)
			if ref != nil {
				t.Fatalf("fallback interactive %d: %+v", i, ref)
			}
			helds = append(helds, h)
		}
		if _, ref := st.Admit(t.Context(), "t", "b", batch, 0); ref == nil || ref.Kind != KindPriority {
			t.Fatalf("fallback batch = %+v, want priority", ref)
		}
		if !st.Release(helds[0], interactive) || st.Release(helds[0], interactive) {
			t.Fatal("fallback Release was not idempotent")
		}
	})
}

func TestValkeySharedAIMDPressureAcrossReplicas(t *testing.T) {
	t.Parallel()
	mr := miniredis.RunT(t)
	start := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	now := start

	newReplica := func() *Plugin {
		rdb := NewTestValkeyClient(t, mr)
		st := NewValkeyStore(rdb, rdb.Close, ValkeyOptions{
			Rolling:     true,
			RollingSpan: 61 * time.Second,
			BurstSpan:   60 * time.Second,
			Now:         func() time.Time { return now },
			AIMD:        aimdSettings{floor: 250, step: 50, cool: 10 * time.Second, every: time.Minute},
		}, discardLog())
		cfg := Config{
			Enabled: true,
			Backend: backendValkey,
			Rolling: &RollingConfig{Enabled: true, Window: 61 * time.Second, BurstWindow: 60 * time.Second},
			Pressure: &PressureConfig{
				Enabled:      true,
				Floor:        0.25,
				Cooldown:     10 * time.Second,
				RecoverEvery: time.Minute,
				RecoverStep:  0.05,
			},
			// 6 RPM halves to 3 RPM; in a 61s/60s rolling window, burst ceiling is floor(3*60/61)=2.
			Rules: []ScopeRule{{Scope: "global", RequestsPerMinute: 6}},
		}
		p := NewWithStore(cfg, backendValkey, st, st, discardLog())
		p.nowFn = func() time.Time { return now }
		t.Cleanup(func() { _ = p.Cleanup() })
		return p
	}

	replicaA := newReplica()
	replicaB := newReplica()

	// Replica A admits one request and observes an upstream 429 on openai/gpt-4o.
	req := &schemas.BifrostRequest{
		RequestType: schemas.ChatCompletionRequest,
		ChatRequest: &schemas.BifrostChatRequest{Provider: schemas.OpenAI, Model: "gpt-4o"},
	}
	bcA := schemas.NewBifrostContext(t.Context(), schemas.NoDeadline)
	_, _ = replicaA.HTTPTransportPreHook(bcA, &schemas.HTTPRequest{})
	if _, sc, err := replicaA.PreLLMHook(bcA, req); err != nil || sc != nil {
		t.Fatalf("replicaA admit 1: %+v %v", sc, err)
	}
	status := http.StatusTooManyRequests
	up429 := &schemas.BifrostError{
		StatusCode:  &status,
		ExtraFields: schemas.BifrostErrorExtraFields{RoutingInfo: schemas.RoutingInfo{Provider: schemas.OpenAI, Model: "gpt-4o"}},
	}
	if _, _, err := replicaA.PostLLMHook(bcA, nil, up429); err != nil {
		t.Fatal(err)
	}

	// Replica B immediately sees halved headroom (4 * 0.5 = 2 RPM; 1 already used).
	bcB1 := schemas.NewBifrostContext(t.Context(), schemas.NoDeadline)
	_, _ = replicaB.HTTPTransportPreHook(bcB1, &schemas.HTTPRequest{})
	if _, sc, err := replicaB.PreLLMHook(bcB1, req); err != nil || sc != nil {
		t.Fatalf("replicaB admit 2 (under halved cap 2): %+v %v", sc, err)
	}
	bcB2 := schemas.NewBifrostContext(t.Context(), schemas.NoDeadline)
	_, _ = replicaB.HTTPTransportPreHook(bcB2, &schemas.HTTPRequest{})
	if _, sc, err := replicaB.PreLLMHook(bcB2, req); err != nil || sc == nil || *sc.Error.Error.Code != string(KindRequests) {
		t.Fatalf("replicaB admit 3 = %+v %v, want requests under shared halved headroom", sc, err)
	}

	// Verify status exposes shared bucket state without secrets.
	buckets := replicaB.Status()["pressure"].(map[string]any)["buckets"].([]any)
	if len(buckets) != 1 || buckets[0].(map[string]any)["multiplier"] != 0.5 {
		t.Fatalf("replicaB pressure buckets = %#v", buckets)
	}

	// Inside cooldown: a second 429 does not halve again.
	now = start.Add(5 * time.Second)
	milli, _, _, hits, err := replicaB.valkeyRef.ObserveUpstream429(t.Context(), "openai", "gpt-4o", now)
	if err != nil || milli != 500 || hits != 2 {
		t.Fatalf("cooldown 429 = (%d, hits=%d, err=%v), want (500, 2, nil)", milli, hits, err)
	}

	// After cooldown: halves to floor (250) and clamps there.
	now = start.Add(11 * time.Second)
	milli, _, _, hits, err = replicaA.valkeyRef.ObserveUpstream429(t.Context(), "openai", "gpt-4o", now)
	if err != nil || milli != 250 || hits != 3 {
		t.Fatalf("second halve = (%d, hits=%d, err=%v), want (250, 3, nil)", milli, hits, err)
	}
	now = start.Add(22 * time.Second)
	milli, _, _, _, err = replicaB.valkeyRef.ObserveUpstream429(t.Context(), "openai", "gpt-4o", now)
	if err != nil || milli != 250 {
		t.Fatalf("floor clamp = (%d, %v), want 250", milli, err)
	}

	// After 2 clean recovery intervals: recovers additively to 350 across replicas.
	now = start.Add(22*time.Second + 2*time.Minute)
	milli, _, _, _, err = replicaA.valkeyRef.HeadroomMilli(t.Context(), "openai", "gpt-4o", now)
	if err != nil || milli != 350 {
		t.Fatalf("recovery = (%d, %v), want 350", milli, err)
	}
	// Other models stay at full headroom.
	otherMilli, _, _, _, err := replicaB.valkeyRef.HeadroomMilli(t.Context(), "openai", "gpt-4o-mini", now)
	if err != nil || otherMilli != aimdFull {
		t.Fatalf("other model = (%d, %v), want 1000", otherMilli, err)
	}
}
