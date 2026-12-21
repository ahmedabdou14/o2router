// Package budgetsubject carries a verified request's fallback USD budget ID to
// O2 Router limits. The ID is not a caller or authorization identity.
package budgetsubject

import "context"

type contextKey struct{}

// Set records an ID on the request context.
func Set(ctx interface{ SetValue(key, value any) }, id string) {
	ctx.SetValue(contextKey{}, id)
}

// From returns the fallback budget ID, or an empty string when none was set.
func From(ctx context.Context) string {
	id, _ := ctx.Value(contextKey{}).(string)
	return id
}
