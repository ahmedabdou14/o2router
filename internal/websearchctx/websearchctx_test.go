package websearchctx

import (
	"testing"
	"time"
)

type mapCtx struct {
	vals map[any]any
}

func newMapCtx() *mapCtx {
	return &mapCtx{vals: map[any]any{}}
}

func (m *mapCtx) Deadline() (time.Time, bool) { return time.Time{}, false }
func (m *mapCtx) Done() <-chan struct{}       { return nil }
func (m *mapCtx) Err() error                  { return nil }
func (m *mapCtx) SetValue(k, v any)           { m.vals[k] = v }
func (m *mapCtx) Value(k any) any             { return m.vals[k] }

func TestTrackerLifecycle(t *testing.T) {
	t.Parallel()

	ctx := newMapCtx()
	if Executed(ctx) || Count(ctx) != 0 {
		t.Fatalf("fresh ctx must not report executed or nonzero count (got %d)", Count(ctx))
	}

	first := ResetTracker(ctx)
	if Executed(ctx) || Count(ctx) != 0 {
		t.Fatalf("reset tracker must start false and 0 (got %d)", Count(ctx))
	}
	first.MarkExecuted()
	first.MarkExecuted()
	if !Executed(ctx) || Count(ctx) != 2 {
		t.Fatalf("marked tracker must report executed and count=2 (got %v, %d)", Executed(ctx), Count(ctx))
	}

	second := ResetTracker(ctx)
	if Executed(ctx) || Count(ctx) != 0 {
		t.Fatalf("new tracker must isolate reused context (got %v, %d)", Executed(ctx), Count(ctx))
	}
	if !first.Executed() || first.Count() != 2 || second.Executed() || second.Count() != 0 {
		t.Fatalf("trackers must remain independent: first=(%v,%d) second=(%v,%d)", first.Executed(), first.Count(), second.Executed(), second.Count())
	}
}

func TestJWTSensitivityAndShadow(t *testing.T) {
	t.Parallel()

	ctx := newMapCtx()
	if _, ok := JWTSensitivity(ctx); ok {
		t.Fatal("expected no sensitivity on fresh ctx")
	}
	SetJWTSensitivity(ctx, "confidential")
	if got, ok := JWTSensitivity(ctx); !ok || got != "confidential" {
		t.Fatalf("JWTSensitivity = (%q, %v), want (confidential, true)", got, ok)
	}

	if ShadowSuppressed(ctx) {
		t.Fatal("expected shadow unsuppressed on fresh ctx")
	}
	SuppressShadow(ctx)
	if !ShadowSuppressed(ctx) {
		t.Fatal("expected shadow suppressed")
	}
	ResetShadowSuppressed(ctx)
	if ShadowSuppressed(ctx) {
		t.Fatal("expected shadow unsuppressed after reset")
	}
}

func TestProtectedExtraParamsRebindAndRestore(t *testing.T) {
	t.Parallel()

	ctx := newMapCtx()
	extra1 := map[string]any{}
	SetProtectedExtraParam(ctx, extra1, "disable_search", true)
	SetProtectedExtraParam(ctx, extra1, "search_domain_filter", []string{"docs.example.com"})

	if !IsProtectedExtraParam(ctx, "disable_search", true) {
		t.Fatal("expected disable_search=true to be protected")
	}
	if IsProtectedExtraParam(ctx, "disable_search", false) {
		t.Fatal("spoofed disable_search=false must not match protected value")
	}
	if !IsProtectedExtraParam(ctx, "search_domain_filter", []string{"docs.example.com"}) {
		t.Fatal("expected exact search_domain_filter slice to be protected")
	}
	if IsProtectedExtraParam(ctx, "search_domain_filter", []string{"evil.test"}) {
		t.Fatal("spoofed search_domain_filter must not match protected value")
	}

	// Simulate cachesalt detaching ExtraParams into a new map.
	extra2 := map[string]any{"cache_salt": "abc"}
	RebindProtectedExtraParams(ctx, extra2)
	if v, ok := extra2["disable_search"].(bool); !ok || !v {
		t.Fatalf("expected RebindProtectedExtraParams to stamp disable_search on new map, got %+v", extra2)
	}

	// Simulate Perplexity converter deleting both keys in place on Turn 1.
	delete(extra2, "disable_search")
	delete(extra2, "search_domain_filter")
	RestoreForRetry(ctx)
	if v, ok := extra2["disable_search"].(bool); !ok || !v {
		t.Fatalf("expected RestoreForRetry to restore disable_search on rebound map, got %+v", extra2)
	}
	if got, _ := extra2["search_domain_filter"].([]string); len(got) != 1 || got[0] != "docs.example.com" {
		t.Fatalf("expected RestoreForRetry to restore search_domain_filter, got %+v", extra2)
	}

	DeleteProtectedExtraParam(ctx, "search_domain_filter")
	if IsProtectedExtraParam(ctx, "search_domain_filter", []string{"docs.example.com"}) {
		t.Fatal("deleted protected param must no longer match")
	}

	// Clearing retry restore clears protected extra params for next attempt.
	SetRetryRestore(ctx, nil)
	if IsProtectedExtraParam(ctx, "disable_search", true) {
		t.Fatal("expected SetRetryRestore(ctx, nil) to clear protected extra params")
	}
}
