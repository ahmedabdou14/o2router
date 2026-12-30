package limits

import (
	"encoding/json"
	"io"
	"log/slog"
	"math"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/maximhq/bifrost/core/schemas"
)

func discardLog() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func TestRollingWindowBoundaryAndBurst(t *testing.T) {
	t.Parallel()
	start := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	now := start
	store := NewMemoryStoreWithOptions(MemoryOptions{
		Rolling: true, RollingSpan: 61 * time.Second, BurstSpan: 11 * time.Second,
		Now: func() time.Time { return now },
	})
	// One request per minute. It stays visible for 60s and leaves at 61s,
	// so a fixed minute boundary cannot admit a second full quota.
	scope := []ScopeLimit{{Scope: "global", ID: "global", RequestsPerMinute: 1}}
	if _, ref := store.Admit(t.Context(), "t", "r", scope, 0); ref != nil {
		t.Fatal(ref)
	}
	now = start.Add(60 * time.Second)
	if _, ref := store.Admit(t.Context(), "t", "r", scope, 0); ref == nil || ref.Kind != KindRequests {
		t.Fatalf("request at 60s = %+v, want requests", ref)
	}
	now = start.Add(61 * time.Second)
	if _, ref := store.Admit(t.Context(), "t", "r", scope, 0); ref != nil {
		t.Fatalf("request at 61s = %+v", ref)
	}

	now = start
	burstStore := NewMemoryStoreWithOptions(MemoryOptions{
		Rolling: true, RollingSpan: 61 * time.Second, BurstSpan: 11 * time.Second,
		Now: func() time.Time { return now },
	})
	wide := []ScopeLimit{{Scope: "global", ID: "global", RequestsPerMinute: 61}}
	for i := range 11 {
		if _, ref := burstStore.Admit(t.Context(), "t", "b", wide, 0); ref != nil {
			t.Fatalf("burst admit %d: %+v", i, ref)
		}
	}
	if _, ref := burstStore.Admit(t.Context(), "t", "b", wide, 0); ref == nil || ref.Kind != KindRequests {
		t.Fatalf("12th inside 11s = %+v, want requests", ref)
	}
	now = start.Add(11 * time.Second)
	for i := range 11 {
		if _, ref := burstStore.Admit(t.Context(), "t", "b", wide, 0); ref != nil {
			t.Fatalf("burst after 11s %d: %+v", i, ref)
		}
	}
}

func TestPriorityFloorShedsBatchAndKeepsInteractive(t *testing.T) {
	t.Parallel()
	p := priorityPlugin(t)
	for i := range 5 {
		if sc := admitPriority(t, p, "interactive"); sc != nil {
			t.Fatalf("interactive %d: %+v", i, sc)
		}
	}
	if sc := admitPriority(t, p, "batch"); sc == nil || sc.Error == nil || *sc.Error.Error.Code != string(KindPriority) {
		t.Fatalf("batch under load = %+v, want priority", sc)
	}
	if sc := admitPriority(t, p, "interactive"); sc != nil {
		t.Fatalf("interactive still had shared room: %+v", sc)
	}
	if sc := admitPriority(t, p, "nope"); sc == nil || *sc.Error.Error.Code != string(KindPriority) {
		t.Fatalf("unknown tier = %+v, want the default batch shed", sc)
	}
}

func TestAIMDHalveCooldownFloorAndRecovery(t *testing.T) {
	t.Parallel()
	ctrl := newPressure(aimdSettings{floor: 250, step: 50, cool: 10 * time.Second, every: time.Minute})
	start := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	if got := ctrl.observe429("openai", "gpt-4o", start); got != 500 {
		t.Fatalf("first 429 = %d, want 500", got)
	}
	if got := ctrl.observe429("openai", "gpt-4o", start.Add(time.Second)); got != 500 {
		t.Fatalf("cooldown 429 = %d, want 500", got)
	}
	if got := ctrl.observe429("openai", "gpt-4o", start.Add(11*time.Second)); got != 250 {
		t.Fatalf("second halve = %d, want 250", got)
	}
	if got := ctrl.observe429("openai", "gpt-4o", start.Add(22*time.Second)); got != 250 {
		t.Fatalf("floor clamp = %d, want 250", got)
	}
	if got := ctrl.milli("openai", "gpt-4o", start.Add(22*time.Second+time.Minute)); got != 300 {
		t.Fatalf("one clean minute = %d, want 300", got)
	}
	if got := ctrl.milli("openai", "gpt-4o", start.Add(22*time.Second+3*time.Minute)); got != 400 {
		t.Fatalf("three clean minutes = %d, want 400", got)
	}
	if got := ctrl.milli("openai", "other", start); got != aimdFull {
		t.Fatalf("other model = %d, want full", got)
	}
}

func TestAIMDScalesAdmissionAndStatusStaysSecretFree(t *testing.T) {
	t.Parallel()
	p, err := New(Config{
		Enabled:  true,
		Backend:  "postgres",
		FailMode: FailOpen,
		Pressure: &PressureConfig{Enabled: true},
		Postgres: &PostgresConfig{
			DSN:            "postgres://o2router:s3cret@127.0.0.1:1/o2router?connect_timeout=1",
			ConnectTimeout: 200 * time.Millisecond,
		},
		Rules: []ScopeRule{{Scope: "global", RequestsPerMinute: 2}},
	}, discardLog())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = p.Cleanup() })
	raw, err := json.Marshal(p.Status())
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "s3cret") || strings.Contains(string(raw), "postgres://") {
		t.Fatalf("status leaked the dsn: %s", raw)
	}
	if _, ok := p.Status()["pressure"].(map[string]any); !ok {
		t.Fatalf("status pressure = %#v", p.Status()["pressure"])
	}

	mem, err := New(Config{
		Enabled:  true,
		Pressure: &PressureConfig{Enabled: true},
		Rules:    []ScopeRule{{Scope: "global", RequestsPerMinute: 2}},
	}, discardLog())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = mem.Cleanup() })
	bc := schemas.NewBifrostContext(t.Context(), schemas.NoDeadline)
	_, _ = mem.HTTPTransportPreHook(bc, &schemas.HTTPRequest{})
	req := &schemas.BifrostRequest{RequestType: schemas.ChatCompletionRequest, ChatRequest: &schemas.BifrostChatRequest{Provider: schemas.OpenAI, Model: "gpt-4o"}}
	if _, sc, err := mem.PreLLMHook(bc, req); err != nil || sc != nil {
		t.Fatalf("first admit: %+v %v", sc, err)
	}
	status := http.StatusTooManyRequests
	up := &schemas.BifrostError{StatusCode: &status, ExtraFields: schemas.BifrostErrorExtraFields{RoutingInfo: schemas.RoutingInfo{Provider: schemas.OpenAI, Model: "gpt-4o"}}}
	if _, _, err := mem.PostLLMHook(bc, nil, up); err != nil {
		t.Fatal(err)
	}
	buckets := mem.Status()["pressure"].(map[string]any)["buckets"].([]any)
	if len(buckets) != 1 || buckets[0].(map[string]any)["multiplier"] != 0.5 {
		t.Fatalf("pressure buckets = %#v", buckets)
	}
	bc2 := schemas.NewBifrostContext(t.Context(), schemas.NoDeadline)
	_, _ = mem.HTTPTransportPreHook(bc2, &schemas.HTTPRequest{})
	if _, sc, err := mem.PreLLMHook(bc2, req); err != nil || sc == nil || *sc.Error.Error.Code != string(KindRequests) {
		t.Fatalf("halved headroom = %+v %v", sc, err)
	}
}

func TestEnhancedFinishAndReleaseAreIdempotent(t *testing.T) {
	t.Parallel()
	when := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	store := NewMemoryStoreWithOptions(MemoryOptions{Rolling: true, Now: func() time.Time { return when }})
	scope := []ScopeLimit{{Scope: "vk", ID: "a", TokensPerMinute: 100}}
	held, ref := store.Admit(t.Context(), "t", "r", scope, 40)
	if ref != nil {
		t.Fatal(ref)
	}
	if _, ok := store.Finish(t.Context(), "t", "r", scope, 40, 0, held); !ok {
		t.Fatal("finish did not charge")
	}
	if _, ok := store.Finish(t.Context(), "t", "r", scope, 40, 0, held); !ok {
		t.Fatal("replay finish was not a no-op")
	}
	if _, ref := store.Admit(t.Context(), "t", "r2", scope, 50); ref != nil {
		t.Fatalf("replay double-charged tokens: %+v", ref)
	}

	slots := NewMemoryStoreWithOptions(MemoryOptions{Rolling: true, Now: func() time.Time { return when }})
	limited := []ScopeLimit{{Scope: "vk", ID: "b", MaxInFlight: 1}}
	held, ref = slots.Admit(t.Context(), "t", "slot", limited, 0)
	if ref != nil {
		t.Fatal(ref)
	}
	if !slots.Release(held, limited) || slots.Release(held, limited) {
		t.Fatal("release was not idempotent")
	}
	if _, ref := slots.Admit(t.Context(), "t", "slot-2", limited, 0); ref != nil {
		t.Fatalf("slot stayed after release: %+v", ref)
	}
}

func TestPriorityFixedWindowDropsExpiredBuckets(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	store := NewMemoryStoreWithOptions(MemoryOptions{
		PriorityOn: true, Window: time.Minute, Now: func() time.Time { return now },
	})
	tier := &callPriority{Tier: "interactive", Protected: true, FloorPercent: 30}
	for i := range 1100 {
		scope := []ScopeLimit{{
			Scope: "vk", ID: strconv.Itoa(i), RequestsPerMinute: 10, priority: tier,
		}}
		held, ref := store.Admit(t.Context(), "t", "old", scope, 0)
		if ref != nil {
			t.Fatal(ref)
		}
		if _, ok := store.Finish(t.Context(), "t", "old", scope, 0, 0, held); !ok {
			t.Fatal("finish failed")
		}
	}
	if len(store.buckets) < 1100 {
		t.Fatalf("buckets = %d before the window rolled", len(store.buckets))
	}
	now = now.Add(2 * time.Minute)
	active := []ScopeLimit{{Scope: "vk", ID: "active", RequestsPerMinute: 10, priority: tier}}
	if _, ref := store.Admit(t.Context(), "t", "active", active, 0); ref != nil {
		t.Fatal(ref)
	}
	if len(store.buckets) != 1 {
		t.Fatalf("buckets = %d after the expired windows, want 1", len(store.buckets))
	}
	if _, ref := store.Admit(t.Context(), "t", "active-2", active, 0); ref != nil {
		t.Fatal(ref)
	}
	if len(store.buckets) != 1 {
		t.Fatalf("second admit rescanned into %d buckets", len(store.buckets))
	}
}

func TestReleaseRefundsDailyQuota(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	store := NewMemoryStoreWithOptions(MemoryOptions{
		Rolling: true, Now: func() time.Time { return now },
	})
	scope := []ScopeLimit{{
		Scope: "vk", ID: "a", Windows: []WindowLimit{{Window: WindowDay, MaxRequests: 1}},
	}}
	held, ref := store.Admit(t.Context(), "t", "a", scope, 0)
	if ref != nil {
		t.Fatal(ref)
	}
	if !store.Release(held, scope) {
		t.Fatal("release")
	}
	if _, ref := store.Admit(t.Context(), "t", "b", scope, 0); ref != nil {
		t.Fatalf("daily quota stayed consumed after release: %+v", ref)
	}
}

func TestProtectedSpillWhenTheFloorTakesTheWholeBurst(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	store := NewMemoryStoreWithOptions(MemoryOptions{
		Rolling: true, RollingSpan: 61 * time.Second, BurstSpan: 11 * time.Second,
		PriorityOn: true, Now: func() time.Time { return now },
	})
	scope := []ScopeLimit{{
		Scope: "vk", ID: "a", RequestsPerMinute: 10,
		priority: &callPriority{Tier: "interactive", Protected: true, FloorPercent: 30},
	}}
	for i := range 4 {
		if _, ref := store.Admit(t.Context(), "t", "n", scope, 0); ref != nil {
			t.Fatalf("request %d: %+v", i+1, ref)
		}
		now = now.Add(12 * time.Second)
	}
}

func TestProtectedSpillWhenInFlightIsOne(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	store := NewMemoryStoreWithOptions(MemoryOptions{
		PriorityOn: true, Window: time.Minute, Now: func() time.Time { return now },
	})
	scope := []ScopeLimit{{
		Scope: "vk", ID: "a", RequestsPerMinute: 10, MaxInFlight: 1,
		priority: &callPriority{Tier: "interactive", Protected: true, FloorPercent: 30},
	}}
	for i := range 4 {
		held, ref := store.Admit(t.Context(), "t", "n", scope, 0)
		if ref != nil {
			t.Fatalf("request %d: %+v", i+1, ref)
		}
		if _, ok := store.Finish(t.Context(), "t", "n", scope, 0, 0, held); !ok {
			t.Fatal("finish failed")
		}
	}
}

func TestPriorityBurstOfOneDoesNotSpill(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	store := NewMemoryStoreWithOptions(MemoryOptions{
		Rolling: true, RollingSpan: 61 * time.Second, BurstSpan: 11 * time.Second,
		PriorityOn: true, Now: func() time.Time { return now },
	})
	// rpm 10 over 61s with an 11s burst is a ceiling of 1. The protected floor
	// keeps that one slot; shared traffic cannot ignore the burst.
	scope := []ScopeLimit{{
		Scope: "global", ID: "global", RequestsPerMinute: 10,
		priority: &callPriority{Tier: "interactive", Protected: true, FloorPercent: 30},
	}}
	admitted := 0
	for range 8 {
		if _, ref := store.Admit(t.Context(), "t", "a", scope, 0); ref != nil {
			break
		}
		admitted++
	}
	if admitted != 1 {
		t.Fatalf("admitted %d interactive requests in one second, want 1", admitted)
	}
	scope[0].priority = &callPriority{Tier: "batch", FloorPercent: 30, ShedAbove: 0}
	if _, ref := store.Admit(t.Context(), "t", "b", scope, 0); ref == nil {
		t.Fatal("batch used the shared bucket past a burst ceiling of 1")
	}
}

func TestPriorityCapShrinkStopsSharedSpill(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	store := NewMemoryStoreWithOptions(MemoryOptions{
		PriorityOn: true, Window: time.Minute, Now: func() time.Time { return now },
	})
	scope := []ScopeLimit{{
		Scope: "vk", ID: "a", RequestsPerMinute: 10,
		priority: &callPriority{Tier: "interactive", Protected: true, FloorPercent: 40},
	}}
	for i := range 4 {
		if _, ref := store.Admit(t.Context(), "t", "warm", scope, 0); ref != nil {
			t.Fatalf("admit %d: %v", i, ref)
		}
	}
	scope[0].RequestsPerMinute = 5
	scope[0].priority = &callPriority{Tier: "batch", FloorPercent: 40, ShedAbove: 0.8}
	extra := 0
	for range 4 {
		if _, ref := store.Admit(t.Context(), "t", "spill", scope, 0); ref != nil {
			break
		}
		extra++
	}
	if extra != 1 {
		t.Fatalf("admitted %d more after the cap shrank to 5, want 1", extra)
	}
}

func TestPrioritySubsecondWindowKeepsReconcile(t *testing.T) {
	t.Parallel()
	now := time.UnixMilli(600)
	store := NewMemoryStoreWithOptions(MemoryOptions{
		PriorityOn: true, Window: 500 * time.Millisecond,
		Now: func() time.Time { return now },
	})
	scope := []ScopeLimit{{
		Scope: "vk", ID: "a", TokensPerMinute: 100,
		priority: &callPriority{Tier: "interactive", Protected: true, FloorPercent: 30},
	}}
	held, ref := store.Admit(t.Context(), "t", "late", scope, 10)
	if ref != nil {
		t.Fatal(ref)
	}
	now = time.UnixMilli(605)
	if _, ok := store.Finish(t.Context(), "t", "late", scope, 90, 0, held); !ok {
		t.Fatal("finish failed")
	}
	now = time.UnixMilli(610)
	if _, ref := store.Admit(t.Context(), "t", "next", scope, 20); ref == nil || ref.Kind != KindTokens {
		t.Fatalf("admission after sub-second reconcile = %+v, want tokens", ref)
	}
}

func TestMetadataTierSticksOnTheRecord(t *testing.T) {
	t.Parallel()
	p := &Plugin{priorityPol: policyFrom(fillPriority(PriorityConfig{Enabled: true}))}
	var chat schemas.BifrostChatRequest
	chat.Params = &schemas.ChatParameters{ExtraParams: map[string]any{"o2_priority": "interactive"}}
	rec := &trackedRequest{}
	scopes := p.applyPriority(rec, &schemas.BifrostRequest{ChatRequest: &chat}, []ScopeLimit{{Scope: "global", ID: "g", RequestsPerMinute: 10}})
	if rec.priorityTier != "interactive" || scopes[0].priority == nil || !scopes[0].priority.Protected {
		t.Fatalf("tier %q protected %v", rec.priorityTier, scopes[0].priority)
	}
}

func TestProtectedFlagOnASecondTier(t *testing.T) {
	t.Parallel()
	pol := policyFrom(fillPriority(PriorityConfig{
		Enabled: true,
		Tiers: []TierConfig{
			{Name: "interactive"},
			{Name: "realtime", Protected: true},
			{Name: "batch", ShedAbove: 0.8},
		},
	}))
	if !pol.bind("realtime").Protected {
		t.Fatal("protected: true was ignored")
	}
	if pol.bind("batch").Protected {
		t.Fatal("batch was treated as protected")
	}
}

func TestPriorityReconcileCannotExceedTheCeiling(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	store := NewMemoryStoreWithOptions(MemoryOptions{
		PriorityOn: true, Window: time.Minute, Now: func() time.Time { return now },
	})
	scope := []ScopeLimit{{
		Scope: "vk", ID: "a", TokensPerMinute: 1000,
		priority: &callPriority{Tier: "interactive", Protected: true, FloorPercent: 30},
	}}
	held, ref := store.Admit(t.Context(), "t", "big", scope, 200)
	if ref != nil {
		t.Fatal(ref)
	}
	if _, ok := store.Finish(t.Context(), "t", "big", scope, 1200, 0, held); !ok {
		t.Fatal("finish failed")
	}
	if _, ref := store.Admit(t.Context(), "t", "next", scope, 10); ref == nil || ref.Kind != KindTokens {
		t.Fatalf("admission after reconcile = %+v, want tokens", ref)
	}
}

func TestAIMDCooldownDoesNotRecover(t *testing.T) {
	t.Parallel()
	start := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	ctrl := newPressure(aimdSettings{floor: 250, step: 50, cool: 30 * time.Second, every: 10 * time.Second})
	if got := ctrl.observe429("openai", "gpt", start); got != 500 {
		t.Fatalf("first = %d", got)
	}
	if got := ctrl.observe429("openai", "gpt", start.Add(15*time.Second)); got != 500 {
		t.Fatalf("cooldown 429 raised headroom to %d", got)
	}
	if _, err := New(Config{Enabled: true, Pressure: &PressureConfig{Enabled: true, RecoverStep: 0.0004}}, discardLog()); err == nil {
		t.Fatal("tiny recover_step was accepted")
	}
	if _, err := New(Config{Enabled: true, Pressure: &PressureConfig{Enabled: true, Floor: math.NaN()}}, discardLog()); err == nil {
		t.Fatal("NaN floor was accepted")
	}
}

func TestValkeyAcceptsRollingAndPriority(t *testing.T) {
	t.Parallel()
	p, err := New(Config{
		Backend: backendValkey, ValkeyURL: "redis://127.0.0.1:1",
		Rolling:  &RollingConfig{Enabled: true},
		Priority: &PriorityConfig{Enabled: true},
	}, discardLog())
	if err != nil {
		t.Fatalf("valkey rejected rolling and priority: %v", err)
	}
	_ = p.Cleanup()
	if _, err := New(Config{
		Backend: backendValkey, ValkeyURL: "redis://127.0.0.1:1",
		Rolling: &RollingConfig{Enabled: true, Window: 10 * time.Second, BurstWindow: 10 * time.Second},
	}, discardLog()); err == nil {
		t.Fatal("valkey accepted invalid rolling burst_window >= window")
	}
}

func TestScopeLockKeyIsUTF8AndUnambiguous(t *testing.T) {
	t.Parallel()
	for _, key := range []string{scopeLockKey("vk", "a:b"), scopeLockKey("vk:a", "b"), memberLockKey("m"), pressureLockKey("openai", "gpt")} {
		if strings.ContainsRune(key, 0) {
			t.Fatalf("lock key %q contains a NUL", key)
		}
	}
	if scopeLockKey("a", "b:c") == scopeLockKey("a:b", "c") {
		t.Fatal("lock keys collided")
	}
}

func TestRollingFinishChargesTokensAfterTheWindow(t *testing.T) {
	t.Parallel()
	start := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	now := start
	store := NewMemoryStoreWithOptions(MemoryOptions{
		Rolling: true, RollingSpan: 61 * time.Second, BurstSpan: 11 * time.Second,
		Now: func() time.Time { return now },
	})
	scope := []ScopeLimit{{Scope: "vk", ID: "late", TokensPerMinute: 100}}
	held, ref := store.Admit(t.Context(), "t", "long", scope, 10)
	if ref != nil {
		t.Fatal(ref)
	}
	now = start.Add(70 * time.Second)
	if _, ok := store.Finish(t.Context(), "t", "long", scope, 80, 0, held); !ok {
		t.Fatal("finish failed")
	}
	if _, ref := store.Admit(t.Context(), "t", "next", scope, 30); ref == nil {
		t.Fatal("tokens from a finished long request were not charged to the current window")
	}
}

func TestBackendSelectionRejectsMixedStores(t *testing.T) {
	t.Parallel()
	if _, err := New(Config{Backend: "memory", ValkeyURL: "redis://127.0.0.1:6379"}, discardLog()); err == nil {
		t.Fatal("memory plus valkey_url was accepted")
	}
	if _, err := New(Config{ValkeyURL: "redis://127.0.0.1:6379", Postgres: &PostgresConfig{DSN: "postgres://db/o2"}}, discardLog()); err == nil {
		t.Fatal("valkey and postgres together were accepted")
	}
	if _, err := New(Config{Backend: "postgres"}, discardLog()); err == nil {
		t.Fatal("postgres without a dsn was accepted")
	}
	if _, err := New(Config{Backend: "nope"}, discardLog()); err == nil {
		t.Fatal("unknown backend was accepted")
	}
}

func priorityPlugin(t *testing.T) *Plugin {
	t.Helper()
	p, err := New(Config{
		Enabled: true,
		Rolling: &RollingConfig{Enabled: true, Window: 61 * time.Second, BurstWindow: 60 * time.Second},
		Priority: &PriorityConfig{
			Enabled: true, ReservedFloorPercent: 50,
			ProtectedTier: "interactive", DefaultTier: "batch",
			Tiers: []TierConfig{{Name: "interactive", Protected: true}, {Name: "batch", ShedAbove: 0.4}},
		},
		Rules: []ScopeRule{{Scope: "global", RequestsPerMinute: 10}},
	}, discardLog())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = p.Cleanup() })
	return p
}

func admitPriority(t *testing.T, p *Plugin, tier string) *schemas.LLMPluginShortCircuit {
	t.Helper()
	bc := schemas.NewBifrostContext(t.Context(), schemas.NoDeadline)
	_, _ = p.HTTPTransportPreHook(bc, &schemas.HTTPRequest{Headers: map[string]string{"X-O2-Priority": tier}})
	_, sc, err := p.PreLLMHook(bc, &schemas.BifrostRequest{RequestType: schemas.ChatCompletionRequest})
	if err != nil {
		t.Fatal(err)
	}
	return sc
}
