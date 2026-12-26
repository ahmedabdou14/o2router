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
	if Executed(ctx) {
		t.Fatal("fresh ctx must not report executed")
	}

	first := ResetTracker(ctx)
	if Executed(ctx) {
		t.Fatal("reset tracker must start false")
	}
	first.MarkExecuted()
	if !Executed(ctx) {
		t.Fatal("marked tracker must report executed")
	}

	second := ResetTracker(ctx)
	if Executed(ctx) {
		t.Fatal("new tracker must isolate reused context")
	}
	if !first.Executed() || second.Executed() {
		t.Fatal("trackers must remain independent")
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
