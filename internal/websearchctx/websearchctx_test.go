package websearchctx_test

import (
	"slices"
	"testing"
	"time"

	"github.com/ahmedabdou14/o2router/internal/websearchctx"
)

type mapCtx struct {
	vals map[any]any
}

func newMapCtx() *mapCtx {
	return &mapCtx{vals: map[any]any{}}
}

func (c *mapCtx) Deadline() (time.Time, bool) { return time.Time{}, false }
func (c *mapCtx) Done() <-chan struct{}       { return nil }
func (c *mapCtx) Err() error                  { return nil }
func (c *mapCtx) SetValue(k, v any)           { c.vals[k] = v }
func (c *mapCtx) Value(k any) any             { return c.vals[k] }

func TestProtectedExtraParamsLifecycle(t *testing.T) {
	t.Parallel()

	ctx := newMapCtx()
	orig := map[string]any{"user_param": "keep"}
	websearchctx.SetProtectedExtraParam(ctx, orig, "disable_search", true)
	websearchctx.SetProtectedExtraParam(ctx, orig, "search_domain_filter", []string{"docs.example.com"})

	if !websearchctx.IsProtectedExtraParam(ctx, "disable_search", true) {
		t.Fatal("expected disable_search=true protected")
	}
	if websearchctx.IsProtectedExtraParam(ctx, "disable_search", false) {
		t.Fatal("tampered value must not be treated as protected")
	}
	if !websearchctx.IsProtectedExtraParam(ctx, "search_domain_filter", []string{"docs.example.com"}) {
		t.Fatal("expected slice value protected")
	}

	// Simulate Perplexity converter deleting ExtraParams in place, then retry restoring them.
	delete(orig, "disable_search")
	websearchctx.RestoreForRetry(ctx)
	if orig["disable_search"] != true {
		t.Fatalf("RestoreForRetry did not restore orig=%v", orig)
	}

	// Rebind after a downstream plugin clones ExtraParams.
	cloned := map[string]any{}
	websearchctx.RebindProtectedExtraParams(ctx, cloned)
	delete(cloned, "search_domain_filter")
	websearchctx.RestoreForRetry(ctx)
	got, _ := cloned["search_domain_filter"].([]string)
	if !slices.Equal(got, []string{"docs.example.com"}) {
		t.Fatalf("rebound target not restored: %v", cloned)
	}

	websearchctx.DeleteProtectedExtraParam(ctx, "disable_search")
	if websearchctx.IsProtectedExtraParam(ctx, "disable_search", true) {
		t.Fatal("deleted key still protected")
	}
	websearchctx.ClearProtectedExtraParams(ctx)
	if websearchctx.IsProtectedExtraParam(ctx, "search_domain_filter", []string{"docs.example.com"}) {
		t.Fatal("clearing protected extra params must clear stored entries")
	}
}

func TestTrackerSensitivityAndShadow(t *testing.T) {
	t.Parallel()

	ctx := newMapCtx()
	tr := websearchctx.ResetTracker(ctx)
	if websearchctx.Executed(ctx) || websearchctx.ClaimUnbilled(ctx) != 0 {
		t.Fatal("fresh tracker must report zero")
	}
	tr.MarkExecuted()
	tr.MarkExecuted()
	if !websearchctx.Executed(ctx) {
		t.Fatal("expected Executed=true")
	}
	if claimed := websearchctx.ClaimUnbilled(ctx); claimed != 2 {
		t.Fatalf("ClaimUnbilled = %d, want 2", claimed)
	}
	// ClaimUnbilled clears unbilled delta without clearing Executed.
	if !websearchctx.Executed(ctx) || websearchctx.ClaimUnbilled(ctx) != 0 {
		t.Fatalf("post-claim executed=%v unbilled=%d", websearchctx.Executed(ctx), websearchctx.ClaimUnbilled(ctx))
	}
	tr.MarkExecuted()
	if claimed := websearchctx.ClaimUnbilled(ctx); claimed != 1 || !websearchctx.Executed(ctx) {
		t.Fatalf("second turn claim=%d executed=%v, want 1, true", claimed, websearchctx.Executed(ctx))
	}

	websearchctx.SetJWTSensitivity(ctx, "confidential")
	if got, ok := websearchctx.JWTSensitivity(ctx); !ok || got != "confidential" {
		t.Fatalf("JWTSensitivity = (%q, %v), want (confidential, true)", got, ok)
	}

	websearchctx.SuppressShadow(ctx)
	if !websearchctx.ShadowSuppressed(ctx) {
		t.Fatal("expected shadow suppressed")
	}
	websearchctx.ResetShadowSuppressed(ctx)
	if websearchctx.ShadowSuppressed(ctx) {
		t.Fatal("expected shadow suppression reset")
	}
}
