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
}
