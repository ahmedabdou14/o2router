package plugin

import (
	"context"
	"errors"
	"maps"
	"sync"
)

// ReadyCheck reports whether one subsystem is ready to serve traffic.
// Returning nil means ready. Ordinary errors report only "unavailable".
type ReadyCheck func(ctx context.Context) error

// NotReadyError is a public reason code for /readyz. Use a constant, never
// upstream error text, addresses, identifiers or configuration values.
type NotReadyError string

func (e NotReadyError) Error() string { return string(e) }

// StatusRegistry holds secret-free runtime status and readiness providers
// registered by O2 Router middleware and plugins. It powers GET /api/o2router/status,
// GET /readyz, and Bifrost UI overlays.
type StatusRegistry struct {
	mu        sync.RWMutex
	providers map[string]func() any
	ready     map[string]ReadyCheck
}

// NewStatusRegistry creates an empty StatusRegistry.
func NewStatusRegistry() *StatusRegistry {
	return &StatusRegistry{
		providers: map[string]func() any{},
		ready:     map[string]ReadyCheck{},
	}
}

// Register binds a named snapshot provider. Passing nil removes it.
func (r *StatusRegistry) Register(name string, fn func() any) {
	if r == nil || name == "" {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.providers == nil {
		r.providers = map[string]func() any{}
	}
	if fn == nil {
		delete(r.providers, name)
		return
	}
	r.providers[name] = fn
}

// RegisterReady binds a named readiness check for GET /readyz. Passing nil removes it.
func (r *StatusRegistry) RegisterReady(name string, fn ReadyCheck) {
	if r == nil || name == "" {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.ready == nil {
		r.ready = map[string]ReadyCheck{}
	}
	if fn == nil {
		delete(r.ready, name)
		return
	}
	r.ready[name] = fn
}

// Readiness evaluates every registered readiness check and reports whether all
// checks succeeded along with any failing check names and reasons.
func (r *StatusRegistry) Readiness(ctx context.Context) (bool, map[string]string) {
	if r == nil {
		return true, nil
	}
	r.mu.RLock()
	if len(r.ready) == 0 {
		r.mu.RUnlock()
		return true, nil
	}
	checks := make(map[string]ReadyCheck, len(r.ready))
	maps.Copy(checks, r.ready)
	r.mu.RUnlock()

	if ctx == nil {
		ctx = context.Background()
	}
	var failed map[string]string
	for name, fn := range checks {
		if err := fn(ctx); err != nil {
			if failed == nil {
				failed = map[string]string{}
			}
			reason := "unavailable"
			if public, ok := errors.AsType[NotReadyError](err); ok && public != "" {
				reason = string(public)
			}
			failed[name] = reason
		}
	}
	return len(failed) == 0, failed
}

// Value evaluates the provider registered under name, or returns nil.
func (r *StatusRegistry) Value(name string) any {
	if r == nil {
		return nil
	}
	r.mu.RLock()
	fn := r.providers[name]
	r.mu.RUnlock()
	if fn == nil {
		return nil
	}
	return fn()
}

// Snapshot evaluates every registered provider and returns a JSON-serializable map.
func (r *StatusRegistry) Snapshot() map[string]any {
	if r == nil {
		return map[string]any{}
	}
	r.mu.RLock()
	copyMap := make(map[string]func() any, len(r.providers))
	maps.Copy(copyMap, r.providers)
	r.mu.RUnlock()

	out := make(map[string]any, len(copyMap))
	for name, fn := range copyMap {
		out[name] = fn()
	}
	return out
}
