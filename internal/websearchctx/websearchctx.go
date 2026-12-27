// Package websearchctx carries Bifrost-free request context helpers shared
// across plugins/websearch, plugins/jwtauth, plugins/routing, plugins/cachesalt,
// plugins/usage, and gateway/.
package websearchctx

import (
	"context"
	"slices"
	"sync"
	"sync/atomic"
)

// Header constants for inbound overrides, sensitivity tagging, and response metadata.
const (
	HeaderWebSearch   = "X-O2Router-WebSearch"
	HeaderMode        = "X-O2Router-WebSearch-Mode"
	HeaderProvider    = "X-O2Router-WebSearch-Provider"
	HeaderTool        = "X-O2Router-WebSearch-Tool"
	HeaderSensitivity = "X-O2Router-Sensitivity"

	// ReservedMCPClientKey matches Bifrost's internal MCP client key ("bifrostInternal")
	// without importing Bifrost into this leaf package.
	ReservedMCPClientKey = "bifrostInternal"

	HeaderSafeguardClassifier       = "x-bf-safeguard-classifier"
	HeaderSafeguardStage1Classifier = "x-bf-safeguard-stage1-classifier"
	HeaderSafeguardStage2Classifier = "x-bf-safeguard-stage2-classifier"
)

// EdgeInputKey stores an EdgeInput snapshot captured by edge HTTP middleware
// before Bifrost strips or snapshots headers.
type EdgeInputKey struct{}

// EdgeInput carries edge-captured web search headers, proxy trust state, and
// safeguard classifier headers.
type EdgeInput struct {
	WebSearch            string
	Mode                 string
	Provider             string
	Sensitivity          string
	FromTrustedProxy     bool
	SafeguardClassifiers []string
}

// EdgeInputFrom returns the EdgeInput stored on ctx, if any.
func EdgeInputFrom(ctx context.Context) EdgeInput {
	if ctx == nil {
		return EdgeInput{}
	}
	v, _ := ctx.Value(EdgeInputKey{}).(EdgeInput)
	return v
}

// Setter is the subset of a request context that stores key/value pairs,
// satisfied by *schemas.BifrostContext.
type Setter interface {
	SetValue(key, value any)
}

type (
	jwtSensitivityKey   struct{}
	shadowSuppressedKey struct{}
	trackerKey          struct{}
	retryRestoreKey     struct{}
	protectedExtraKey   struct{}
)

type retryRestore struct{ fn func() }

type protectedExtraState struct {
	mu     sync.Mutex
	target map[string]any
	values map[string]any
}

func cloneProtectedValue(v any) any {
	if ss, ok := v.([]string); ok {
		return slices.Clone(ss)
	}
	return v
}

func protectedValuesEqual(a, b any) bool {
	switch bv := b.(type) {
	case bool:
		av, ok := a.(bool)
		return ok && av == bv
	case string:
		av, ok := a.(string)
		return ok && av == bv
	case []string:
		av, ok := a.([]string)
		return ok && slices.Equal(av, bv)
	default:
		return false
	}
}

// SetProtectedExtraParam records a gateway-enforced ExtraParams entry on ctx,
// binds target as the active request ExtraParams map, and writes the entry.
// Subsequent provider converter mutations (such as Perplexity's in-place delete)
// are restored into the currently bound target map by RestoreForRetry.
func SetProtectedExtraParam(ctx Setter, target map[string]any, key string, val any) {
	if ctx == nil || key == "" {
		return
	}
	var st *protectedExtraState
	if rc, ok := ctx.(context.Context); ok {
		st, _ = rc.Value(protectedExtraKey{}).(*protectedExtraState)
	}
	if st == nil {
		st = &protectedExtraState{values: map[string]any{}}
		ctx.SetValue(protectedExtraKey{}, st)
	}
	st.mu.Lock()
	if st.values == nil {
		st.values = map[string]any{}
	}
	st.values[key] = cloneProtectedValue(val)
	if target != nil {
		st.target = target
		target[key] = cloneProtectedValue(val)
	}
	st.mu.Unlock()
}

// DeleteProtectedExtraParam removes key from the gateway-protected ExtraParams on ctx.
func DeleteProtectedExtraParam(ctx context.Context, key string) {
	if ctx == nil || key == "" {
		return
	}
	if st, _ := ctx.Value(protectedExtraKey{}).(*protectedExtraState); st != nil {
		st.mu.Lock()
		delete(st.values, key)
		st.mu.Unlock()
	}
}

// RebindProtectedExtraParams updates the active ExtraParams map targeted by
// RestoreForRetry when a downstream plugin clones or detaches Params.ExtraParams.
func RebindProtectedExtraParams(ctx context.Context, target map[string]any) {
	if ctx == nil || target == nil {
		return
	}
	if st, _ := ctx.Value(protectedExtraKey{}).(*protectedExtraState); st != nil {
		st.mu.Lock()
		st.target = target
		for k, v := range st.values {
			target[k] = cloneProtectedValue(v)
		}
		st.mu.Unlock()
	}
}

// IsProtectedExtraParam reports whether key and val match a gateway-enforced entry.
func IsProtectedExtraParam(ctx context.Context, key string, val any) bool {
	if ctx == nil || key == "" {
		return false
	}
	st, _ := ctx.Value(protectedExtraKey{}).(*protectedExtraState)
	if st == nil {
		return false
	}
	st.mu.Lock()
	want, ok := st.values[key]
	st.mu.Unlock()
	return ok && protectedValuesEqual(val, want)
}

// SetRetryRestore registers a callback invoked before each same-attempt provider
// retry or continuation conversion. Pass nil to clear both callback and state.
func SetRetryRestore(ctx Setter, fn func()) {
	if ctx == nil {
		return
	}
	ctx.SetValue(retryRestoreKey{}, retryRestore{fn: fn})
	if fn == nil {
		ctx.SetValue(protectedExtraKey{}, (*protectedExtraState)(nil))
	}
}

// RestoreForRetry re-applies all gateway-protected ExtraParams into the active
// bound map and invokes any registered retry-restore callback.
func RestoreForRetry(ctx context.Context) {
	if ctx == nil {
		return
	}
	if st, _ := ctx.Value(protectedExtraKey{}).(*protectedExtraState); st != nil {
		st.mu.Lock()
		if st.target != nil {
			for k, v := range st.values {
				st.target[k] = cloneProtectedValue(v)
			}
		}
		st.mu.Unlock()
	}
	if r, ok := ctx.Value(retryRestoreKey{}).(retryRestore); ok && r.fn != nil {
		r.fn()
	}
}

// ExecutionTracker counts gateway-managed web search calls in the current attempt.
type ExecutionTracker struct {
	count    atomic.Int32
	unbilled atomic.Int32
}

// MarkExecuted increments the attempt's gateway web search call count.
func (t *ExecutionTracker) MarkExecuted() {
	if t != nil {
		t.count.Add(1)
		t.unbilled.Add(1)
	}
}

// Executed reports whether at least one gateway web search executed.
func (t *ExecutionTracker) Executed() bool { return t != nil && t.count.Load() > 0 }

// Count returns how many gateway web search calls executed on this tracker.
func (t *ExecutionTracker) Count() int {
	if t == nil {
		return 0
	}
	return int(t.count.Load())
}

// ClaimUnbilled returns and resets the number of gateway web search calls
// executed since the last claim without clearing Executed or Count.
func (t *ExecutionTracker) ClaimUnbilled() int {
	if t == nil {
		return 0
	}
	return int(t.unbilled.Swap(0))
}

// ResetTracker installs a fresh ExecutionTracker on ctx and returns it.
func ResetTracker(ctx Setter) *ExecutionTracker {
	t := &ExecutionTracker{}
	if ctx != nil {
		ctx.SetValue(trackerKey{}, t)
	}
	return t
}

// Tracker returns the active ExecutionTracker on ctx, if any.
func Tracker(ctx context.Context) *ExecutionTracker {
	if ctx == nil {
		return nil
	}
	t, _ := ctx.Value(trackerKey{}).(*ExecutionTracker)
	return t
}

// Executed reports whether ctx recorded a gateway search execution.
func Executed(ctx context.Context) bool { return Tracker(ctx).Executed() }

// Count returns how many gateway web search calls ran on ctx.
func Count(ctx context.Context) int { return Tracker(ctx).Count() }

// ClaimUnbilled returns and resets unbilled gateway web search calls on ctx.
func ClaimUnbilled(ctx context.Context) int { return Tracker(ctx).ClaimUnbilled() }

// SetJWTSensitivity records a verified JWT sensitivity tier on ctx.
func SetJWTSensitivity(ctx Setter, level string) {
	if ctx != nil && level != "" {
		ctx.SetValue(jwtSensitivityKey{}, level)
	}
}

// JWTSensitivity returns the verified JWT sensitivity tier on ctx, if any.
func JWTSensitivity(ctx context.Context) (string, bool) {
	if ctx == nil {
		return "", false
	}
	v, ok := ctx.Value(jwtSensitivityKey{}).(string)
	return v, ok && v != ""
}

// SuppressShadow marks ctx so plugins/routing skips shadow dispatch.
func SuppressShadow(ctx Setter) {
	if ctx != nil {
		ctx.SetValue(shadowSuppressedKey{}, true)
	}
}

// ResetShadowSuppressed clears shadow suppression for a new attempt on a reused context.
func ResetShadowSuppressed(ctx Setter) {
	if ctx != nil {
		ctx.SetValue(shadowSuppressedKey{}, false)
	}
}

// ShadowSuppressed reports whether shadow dispatch is suppressed for ctx.
func ShadowSuppressed(ctx context.Context) bool {
	if ctx == nil {
		return false
	}
	v, _ := ctx.Value(shadowSuppressedKey{}).(bool)
	return v
}
