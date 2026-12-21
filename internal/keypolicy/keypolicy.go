// Package keypolicy carries the routing-only policy an O2 Router API key holds from
// the plugin that authenticated the request to the plugins that route it. Who the
// caller is lives on Bifrost's Grant; this package never carries identity.
package keypolicy

import (
	"context"
	"strings"
	"unicode"
)

// Policy is the routing preference attached to one API key.
type Policy struct {
	// DedicatedModels are the provider/model targets the key is pinned to when
	// a request names no model.
	DedicatedModels []string
	// DefaultFallbacks are the provider/model fallback targets used when a
	// request sets none.
	DefaultFallbacks []string
}

type ctxKey struct{}

// Setter is the part of a request context that stores values, satisfied by
// *schemas.BifrostContext.
type Setter interface {
	SetValue(key, value any)
}

// Set records p on ctx.
func Set(ctx Setter, p Policy) {
	if ctx != nil {
		ctx.SetValue(ctxKey{}, p)
	}
}

// From returns the policy recorded on ctx, if any.
func From(ctx context.Context) (Policy, bool) {
	if ctx == nil {
		return Policy{}, false
	}
	p, ok := ctx.Value(ctxKey{}).(Policy)
	return p, ok
}

// ParseTarget splits a "provider/model" target. Routing runs before Bifrost
// resolves bare model names, so a target without a provider cannot be routed.
// Custom provider names are accepted; the model may contain "/" but not start
// with one.
func ParseTarget(raw string) (provider, model string, ok bool) {
	provider, model, found := strings.Cut(raw, "/")
	if !found || provider == "" || model == "" || strings.HasPrefix(model, "/") || strings.ContainsFunc(raw, unicode.IsSpace) {
		return "", "", false
	}
	return provider, model, true
}
