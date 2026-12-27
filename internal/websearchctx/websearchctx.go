// Package websearchctx carries Bifrost-free request context helpers shared
// across plugins/websearch, plugins/jwtauth, plugins/routing, internal/settle,
// and gateway/.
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

type retryRestore struct {
	fn func()
}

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

// DeleteProtectedExtraParam removes key from the set of gateway-protected
// ExtraParams on ctx without altering other protected entries.
func DeleteProtectedExtraParam(ctx context.Context, key string) {
	if ctx == nil || key == "" {
		return
	}
	st, _ := ctx.Value(protectedExtraKey{}).(*protectedExtraState)
	if st == nil {
		return
	}
	st.mu.Lock()
	delete(st.values, key)
	st.mu.Unlock()
}

// RebindProtectedExtraParams updates the active ExtraParams map targeted by
// RestoreForRetry when a downstream plugin clones or detaches Params.ExtraParams,
// ensuring every gateway-protected key is present in target.
func RebindProtectedExtraParams(ctx context.Context, target map[string]any) {
	if ctx == nil || target == nil {
		return
	}
	st, _ := ctx.Value(protectedExtraKey{}).(*protectedExtraState)
	if st == nil {
		return
	}
	st.mu.Lock()
	st.target = target
	for k, v := range st.values {
		target[k] = cloneProtectedValue(v)
	}
	st.mu.Unlock()
}

// IsProtectedExtraParam reports whether key and val match an exact
// gateway-enforced ExtraParams entry stamped for this attempt.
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

// SetRetryRestore registers a callback invoked before each same-attempt
// provider retry or continuation conversion so mutating provider converters
// cannot drop policy-enforced ExtraParams. Pass nil to clear both any callback
// and any protected ExtraParams state on ctx.
func SetRetryRestore(ctx Setter, fn func()) {
	if ctx != nil {
		ctx.SetValue(retryRestoreKey{}, retryRestore{fn: fn})
		if fn == nil {
			ctx.SetValue(protectedExtraKey{}, (*protectedExtraState)(nil))
		}
	}
}

// RestoreForRetry re-applies all gateway-protected ExtraParams into the active
// bound ExtraParams map and invokes any registered retry-restore callback.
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

// ExecutionTracker records whether and how many times a gateway-managed web
// search executed during the current request attempt. One fresh pointer is
// installed per request in PreRequestHook so child contexts inherit the shared
// atomic counters.
type ExecutionTracker struct {
	executed atomic.Bool
	count    atomic.Int32
}

// MarkExecuted marks that a gateway web search ran on this tracker and
// increments the attempt's search call count.
func (t *ExecutionTracker) MarkExecuted() {
	if t != nil {
		t.executed.Store(true)
		t.count.Add(1)
	}
}

// Executed reports whether MarkExecuted has been called on this tracker.
func (t *ExecutionTracker) Executed() bool {
	return t != nil && t.executed.Load()
}

// Count returns how many gateway web search calls ran on this tracker.
func (t *ExecutionTracker) Count() int {
	if t == nil {
		return 0
	}
	return int(t.count.Load())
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

// Executed reports whether ctx has an ExecutionTracker that executed a gateway search.
func Executed(ctx context.Context) bool {
	return Tracker(ctx).Executed()
}

// Count returns how many gateway web search calls ran on ctx's ExecutionTracker.
func Count(ctx context.Context) int {
	return Tracker(ctx).Count()
}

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

// SuppressShadow marks ctx so plugins/routing skips shadow dispatch on search-bearing requests.
func SuppressShadow(ctx Setter) {
	if ctx != nil {
		ctx.SetValue(shadowSuppressedKey{}, true)
	}
}

// ResetShadowSuppressed clears shadow suppression on ctx at a new request or attempt boundary.
func ResetShadowSuppressed(ctx Setter) {
	if ctx != nil {
		ctx.SetValue(shadowSuppressedKey{}, false)
	}
}

// ShadowSuppressed reports whether routing shadow dispatch is suppressed for ctx.
func ShadowSuppressed(ctx context.Context) bool {
	if ctx == nil {
		return false
	}
	v, _ := ctx.Value(shadowSuppressedKey{}).(bool)
	return v
}
