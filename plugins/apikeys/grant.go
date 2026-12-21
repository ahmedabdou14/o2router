package apikeys

import (
	"slices"
	"strings"
	"time"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/framework/grant"
)

// Bifrost names for what this plugin authenticates and grants.
const (
	CredentialKind grant.CredentialKind = grant.CredentialKind(PermitType)
	PermitType     grant.PermitType     = "o2router_key"
)

const wildcard = "*"

// buildIdentity is who a key's requests are made by. The key fills the
// VirtualKey slot so Bifrost's object ownership isolates files and batches per key.
func buildIdentity(k *Key) schemas.Identity {
	var user *schemas.UserRef
	if k.UserID != "" {
		user = &schemas.UserRef{ID: k.UserID, Email: k.UserEmail}
	}
	var teams, customers []schemas.EntityRef
	if k.TeamID != "" {
		teams = []schemas.EntityRef{{ID: k.TeamID, Name: k.TeamName}}
	}
	if k.CustomerID != "" {
		customers = []schemas.EntityRef{{ID: k.CustomerID, Name: k.CustomerName}}
	}
	return grant.NewIdentity(
		grant.NewCredential(CredentialKind, k.ID),
		user,
		&schemas.EntityRef{ID: k.ID, Name: k.Name},
		teams, customers, nil, nil,
	)
}

// buildAccess is what a key may reach. The model allowlist is materialized as
// one provider permit per provider, because Bifrost's routing asks the access
// which providers serve a bare model name and an access with none answers nothing.
//
// The key's permit is also the scoping permit, composed by intersection. That
// leaves every answer unchanged, and it stops governance from widening the key
// with default-allowed agents, which it unions into the bases only.
func buildAccess(k *Key, providers []string, now time.Time) schemas.Access {
	permits := make([]schemas.ProviderPermit, 0, len(providers))
	for _, provider := range providers {
		permits = append(permits, schemas.ProviderPermit{
			Provider:      provider,
			AllowedModels: modelsFor(k.AllowedModels, provider, providers),
			KeyIDs:        schemas.WhiteList{wildcard},
		})
	}
	expired := !k.ExpiresAt.IsZero() && !now.Before(k.ExpiresAt)
	permit := grant.NewPermit(PermitType, k.ID, k.Name, k.RevokedAt.IsZero(), expired, permits, nil)
	return &access{
		Access: grant.NewAccess([]schemas.Permit{permit}, "", permit, grant.Intersect, nil),
		permit: permit,
		tools:  k.AllowedMCPTools,
	}
}

// modelsFor is the allowlist on one provider: bare entries apply everywhere and
// "provider/model" entries apply to that provider only. A slash after anything
// but a known provider is part of the model name.
func modelsFor(allowed []string, provider string, providers []string) schemas.WhiteList {
	out := make(schemas.WhiteList, 0, len(allowed))
	for _, m := range allowed {
		if p, model, ok := strings.Cut(m, "/"); ok && model != "" && slices.Contains(providers, p) {
			if p == provider {
				out = append(out, model)
			}
			continue
		}
		out = append(out, m)
	}
	return out
}

// access answers MCP tool questions from the key's own tool list, in Bifrost's
// "<client>-<tool>" and "<client>-*" pattern syntax, so "*" can mean every tool of
// every client without naming clients. Everything else is the stock fold.
type access struct {
	*grant.Access
	permit schemas.Permit
	tools  []string
}

func (a *access) allTools() bool { return slices.Contains(a.tools, wildcard) }

// IsMCPToolAllowed implements schemas.Access.
func (a *access) IsMCPToolAllowed(pattern string) bool {
	if pattern == "" {
		return false
	}
	if a.allTools() {
		return true
	}
	if client, ok := strings.CutSuffix(pattern, "-"+wildcard); ok {
		return slices.ContainsFunc(a.tools, func(t string) bool { return strings.HasPrefix(t, client+"-") })
	}
	return slices.ContainsFunc(a.tools, func(t string) bool { return toolMatches(t, pattern) })
}

func toolMatches(entry, tool string) bool {
	if client, ok := strings.CutSuffix(entry, "-"+wildcard); ok {
		return strings.HasPrefix(tool, client+"-")
	}
	return entry == tool
}

// MCPToolIncludeList implements schemas.Access. Nil means every tool, which
// Bifrost reads as nothing to narrow; an empty list permits none.
func (a *access) MCPToolIncludeList() []string {
	if a.allTools() {
		return nil
	}
	out := make([]string, 0, len(a.tools))
	for _, t := range a.tools {
		if t != "" && !slices.Contains(out, t) {
			out = append(out, t)
		}
	}
	return out
}

// NarrowMCPToolIncludeList implements schemas.Access.
func (a *access) NarrowMCPToolIncludeList(requested []string) []string {
	out := make([]string, 0, len(requested))
	add := func(t string) {
		if !slices.Contains(out, t) {
			out = append(out, t)
		}
	}
	for _, r := range requested {
		switch {
		case r == "":
		case a.allTools():
			add(r)
		case strings.HasSuffix(r, "-"+wildcard):
			client := strings.TrimSuffix(r, wildcard)
			for _, t := range a.tools {
				if t == r || strings.HasPrefix(t, client) {
					add(t)
				}
			}
		case a.IsMCPToolAllowed(r):
			add(r)
		}
	}
	return out
}

// DeniedPermitsForMCPTool implements schemas.Access.
func (a *access) DeniedPermitsForMCPTool(pattern string) []schemas.Permit {
	if a.IsMCPToolAllowed(pattern) {
		return nil
	}
	return []schemas.Permit{a.permit}
}
