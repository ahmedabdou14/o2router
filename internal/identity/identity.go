// Package identity resolves caller attribution from a BifrostContext using
// Bifrost's native Grant API with fallback to context keys so O2 Router plugins
// work uniformly with plain virtual keys, Bifrost governance, and jwtauth.
package identity

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"

	"github.com/maximhq/bifrost/core/schemas"
)

// Info holds the resolved Bifrost identity for one request.
type Info struct {
	VirtualKeyID   string
	VirtualKeyName string
	VirtualKeyRaw  string
	TeamID         string
	CustomerID     string
	UserID         string
	UserEmail      string
	RequestID      string
}

// Resolved returns only the native identity paired with resolved access.
// Pre-governance privacy rules cannot use a presented but unresolved key or
// caller-supplied attribution headers to select weaker protection.
func Resolved(ctx *schemas.BifrostContext) schemas.Identity {
	if ctx == nil {
		return nil
	}
	g := ctx.Grant()
	if g == nil || g.Access() == nil {
		return nil
	}
	return g.Identity()
}

// FromContext extracts caller attribution from ctx without mutating it.
func FromContext(ctx *schemas.BifrostContext) Info {
	if ctx == nil {
		return Info{}
	}
	out := Info{
		RequestID:     ctxString(ctx, schemas.BifrostContextKeyRequestID),
		VirtualKeyRaw: ctxString(ctx, schemas.BifrostContextKeyVirtualKey),
	}
	applyGrantIdentity(ctx, &out)
	applyContextFallbacks(ctx, &out)
	return out
}

func applyGrantIdentity(ctx *schemas.BifrostContext, out *Info) {
	grant := ctx.Grant()
	if grant == nil {
		return
	}
	id := grant.Identity()
	if id == nil {
		return
	}
	if vk := id.VirtualKey(); vk != nil {
		out.VirtualKeyID = vk.ID
		out.VirtualKeyName = vk.Name
	}
	if teams := id.Teams(); len(teams) > 0 {
		out.TeamID = teams[0].ID
	}
	if customers := id.Customers(); len(customers) > 0 {
		out.CustomerID = customers[0].ID
	}
	if u := id.User(); u != nil {
		out.UserID = u.ID
		out.UserEmail = u.Email
	}
}

func applyContextFallbacks(ctx *schemas.BifrostContext, out *Info) {
	// Fallback to context keys when a caller or pre-auth plugin populated them directly.
	if out.VirtualKeyID == "" {
		out.VirtualKeyID = ctxString(ctx, schemas.BifrostContextKeyGovernanceVirtualKeyID) //nolint:staticcheck // fallback when Grant is absent
	}
	if out.VirtualKeyName == "" {
		out.VirtualKeyName = ctxString(ctx, schemas.BifrostContextKeyGovernanceVirtualKeyName) //nolint:staticcheck // fallback when Grant is absent
	}
	if out.TeamID == "" {
		out.TeamID = ctxString(ctx, schemas.BifrostContextKeyGovernanceTeamID) //nolint:staticcheck // fallback when Grant is absent
	}
	if out.CustomerID == "" {
		out.CustomerID = ctxString(ctx, schemas.BifrostContextKeyGovernanceCustomerID) //nolint:staticcheck // fallback when Grant is absent
	}
	if out.UserID == "" {
		out.UserID = ctxString(ctx, schemas.BifrostContextKeyUserID) //nolint:staticcheck // fallback when Grant is absent
	}
	if out.UserEmail == "" {
		out.UserEmail = ctxString(ctx, schemas.BifrostContextKeyUserEmail) //nolint:staticcheck // fallback when Grant is absent
	}
}

// EffectiveVirtualKey returns the governance-resolved virtual key ID, falling
// back to a non-reversible digest of the raw header key so virtual key secrets
// never appear in external stores (Valkey keys) or usage sinks.
func (i Info) EffectiveVirtualKey() string {
	if i.VirtualKeyID != "" {
		return i.VirtualKeyID
	}
	if i.VirtualKeyRaw != "" {
		return hashRawKey(i.VirtualKeyRaw)
	}
	return ""
}

// ScopeKey resolves a scope name ("vk", "team", "customer", "user", "global") to an entity key.
// An empty string means the request carries no identity for that scope.
func (i Info) ScopeKey(scope string) string {
	switch strings.ToLower(strings.TrimSpace(scope)) {
	case "vk", "virtual_key", "key":
		return i.EffectiveVirtualKey()
	case "team":
		return i.TeamID
	case "customer", "tenant":
		return i.CustomerID
	case "user":
		return i.UserID
	case "global":
		return "global"
	default:
		return ""
	}
}

// PrimaryTenant returns the coarsest tenant identifier available for hash tagging or metering.
// Raw header virtual keys are hashed before returning so key secrets never leak.
func (i Info) PrimaryTenant() string {
	for _, candidate := range []string{i.CustomerID, i.TeamID, i.VirtualKeyID, i.UserID} {
		if candidate != "" {
			return candidate
		}
	}
	if i.VirtualKeyRaw != "" {
		return hashRawKey(i.VirtualKeyRaw)
	}
	return "default"
}

// VerifiedTenant returns a tenant identifier derived strictly from governance or
// verified JWT claims (never from an unverified caller-chosen raw virtual key header).
// Pre-auth plugins such as PII Presidio fairness buckets use this so unauthenticated
// callers cannot bypass per-tenant fairness caps with random headers.
func (i Info) VerifiedTenant() string {
	for _, candidate := range []string{i.CustomerID, i.TeamID, i.VirtualKeyID, i.UserID} {
		if candidate != "" {
			return candidate
		}
	}
	return "unauthenticated"
}

func hashRawKey(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return "vksha:" + hex.EncodeToString(sum[:12])
}

func ctxString(ctx *schemas.BifrostContext, key schemas.BifrostContextKey) string {
	if v, ok := ctx.Value(key).(string); ok {
		return v
	}
	return ""
}
