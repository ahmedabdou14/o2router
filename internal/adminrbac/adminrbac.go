// Package adminrbac decides what a dashboard role may do on the gateway's
// management API. Classify maps each Bifrost /api route and /ws to one
// permission, a Policy composes built-in and custom roles into permission sets,
// and RedactVirtualKeys hides virtual key values from roles that may not read
// them. It matches routes with the radix tree from Bifrost's router and imports
// nothing from Bifrost, so cmd/o2router-ui stays free of Bifrost and cgo.
package adminrbac

import (
	"fmt"
	"maps"
	"slices"
	"strings"
)

// Permission is one capability on the management API, written resource:action.
type Permission string

// Permissions. All grants every permission, including routes Classify does not know.
const (
	All                    Permission = "*"
	StatusRead             Permission = "status:read"
	AuditRead              Permission = "audit:read"
	LogsStats              Permission = "logs:stats"
	LogsRead               Permission = "logs:read"
	LogsWrite              Permission = "logs:write"
	ProvidersRead          Permission = "providers:read"
	ProvidersWrite         Permission = "providers:write"
	ModelsRead             Permission = "models:read"
	ModelsWrite            Permission = "models:write"
	GovernanceRead         Permission = "governance:read"
	GovernanceWrite        Permission = "governance:write"
	VirtualKeysReadSecrets Permission = "virtual_keys:read_secrets"
	RoutingRead            Permission = "routing:read"
	RoutingWrite           Permission = "routing:write"
	MCPRead                Permission = "mcp:read"
	MCPWrite               Permission = "mcp:write"
	PromptsRead            Permission = "prompts:read"
	PromptsWrite           Permission = "prompts:write"
	SkillsRead             Permission = "skills:read"
	SkillsWrite            Permission = "skills:write"
	AgentsRead             Permission = "agents:read"
	AgentsWrite            Permission = "agents:write"
	RelaysRead             Permission = "relays:read"
	RelaysWrite            Permission = "relays:write"
	CacheWrite             Permission = "cache:write"
	PluginsRead            Permission = "plugins:read"
	PluginsWrite           Permission = "plugins:write"
	ConfigRead             Permission = "config:read"
	ConfigWrite            Permission = "config:write"
	WebhooksRead           Permission = "webhooks:read"
	WebhooksWrite          Permission = "webhooks:write"
	WarpUse                Permission = "warp:use"
	PprofRead              Permission = "pprof:read"
	WSConnect              Permission = "ws:connect"
)

var known = map[Permission]bool{
	All: true, StatusRead: true, AuditRead: true, LogsStats: true, LogsRead: true, LogsWrite: true,
	ProvidersRead: true, ProvidersWrite: true, ModelsRead: true, ModelsWrite: true,
	GovernanceRead: true, GovernanceWrite: true, VirtualKeysReadSecrets: true,
	RoutingRead: true, RoutingWrite: true, MCPRead: true, MCPWrite: true,
	PromptsRead: true, PromptsWrite: true, SkillsRead: true, SkillsWrite: true,
	AgentsRead: true, AgentsWrite: true, RelaysRead: true, RelaysWrite: true, CacheWrite: true,
	PluginsRead: true, PluginsWrite: true, ConfigRead: true, ConfigWrite: true,
	WebhooksRead: true, WebhooksWrite: true, WarpUse: true, PprofRead: true, WSConnect: true,
}

// Built-in role names.
const (
	RoleAdmin    = "admin"
	RoleOperator = "operator"
	RoleAuditor  = "auditor"
	RoleViewer   = "viewer"
)

// builtinOrder lists built-in roles from most to least privileged.
var builtinOrder = []string{RoleAdmin, RoleOperator, RoleAuditor, RoleViewer}

// Plugins stay off every role but admin because a plugin's config can hold raw
// credentials. Warp and pprof stay admin-only: Warp runs management writes
// in-process, past this policy.
var builtinRoles = map[string][]Permission{
	RoleAdmin: {All},
	RoleOperator: {
		StatusRead, AuditRead, LogsStats, LogsRead, WSConnect,
		ProvidersRead, ProvidersWrite, ModelsRead, ModelsWrite, RoutingRead, RoutingWrite,
		MCPRead, MCPWrite, PromptsRead, PromptsWrite, SkillsRead, SkillsWrite,
		AgentsRead, AgentsWrite, RelaysRead, RelaysWrite, CacheWrite, GovernanceRead, ConfigRead,
	},
	RoleAuditor: {
		StatusRead, AuditRead, LogsStats, LogsRead, WSConnect,
		ProvidersRead, ModelsRead, RoutingRead, MCPRead, PromptsRead, SkillsRead,
		AgentsRead, RelaysRead, GovernanceRead, WebhooksRead, ConfigRead,
	},
	RoleViewer: {StatusRead, LogsStats, ProvidersRead, ModelsRead, RoutingRead},
}

// Policy holds the built-in roles and any custom roles. It is immutable.
type Policy struct {
	roles map[string]Grants
	order []string
}

// NewPolicy validates custom roles (name to permission list) and returns a
// Policy. Custom roles cannot reuse a built-in name, and every permission must be known.
func NewPolicy(custom map[string][]string) (*Policy, error) {
	p := &Policy{roles: map[string]Grants{}, order: slices.Clone(builtinOrder)}
	for name, perms := range builtinRoles {
		p.roles[name] = grantsOf(perms)
	}
	for _, name := range slices.Sorted(maps.Keys(custom)) {
		if _, ok := builtinRoles[name]; ok {
			return nil, fmt.Errorf("custom role %q reuses a built-in role name", name)
		}
		if !validRoleName(name) {
			return nil, fmt.Errorf("custom role %q: names use lowercase letters, digits, '_' and '-'", name)
		}
		if len(custom[name]) == 0 {
			return nil, fmt.Errorf("custom role %q has no permissions", name)
		}
		perms := make([]Permission, 0, len(custom[name]))
		for _, raw := range custom[name] {
			perm := Permission(strings.TrimSpace(raw))
			if !known[perm] {
				return nil, fmt.Errorf("custom role %q: unknown permission %q", name, raw)
			}
			perms = append(perms, perm)
		}
		p.roles[name] = grantsOf(perms)
		p.order = append(p.order, name)
	}
	return p, nil
}

func validRoleName(s string) bool {
	if s == "" {
		return false
	}
	for _, c := range s {
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '_' && c != '-' {
			return false
		}
	}
	return true
}

func grantsOf(perms []Permission) Grants {
	g := Grants{}
	for _, p := range perms {
		g[p] = true
	}
	return g
}

// Has reports whether role is defined.
func (p *Policy) Has(role string) bool {
	_, ok := p.roles[role]
	return ok
}

// Roles returns every defined role: built-in roles from most to least
// privileged, then custom roles by name.
func (p *Policy) Roles() []string { return slices.Clone(p.order) }

// Normalize drops unknown and duplicate roles and orders the rest as Roles
// does, so the first role is the most privileged.
func (p *Policy) Normalize(roles []string) []string {
	out := make([]string, 0, len(roles))
	for _, r := range p.order {
		if slices.Contains(roles, r) {
			out = append(out, r)
		}
	}
	return out
}

// Grants returns the union of the permissions of roles. Unknown roles grant nothing.
func (p *Policy) Grants(roles []string) Grants {
	g := Grants{}
	for _, r := range roles {
		maps.Copy(g, p.roles[r])
	}
	return g
}

// Grants is a set of permissions.
type Grants map[Permission]bool

// Allows reports whether the set holds perm or All.
func (g Grants) Allows(perm Permission) bool { return g[All] || g[perm] }

// List returns the permissions in the set, sorted.
func (g Grants) List() []string {
	out := make([]string, 0, len(g))
	for p := range g {
		out = append(out, string(p))
	}
	slices.Sort(out)
	return out
}

// Decision is what a set of grants may do with one request.
type Decision struct {
	// Required is the permission the route needs; All for a route Classify does not know.
	Required Permission
	Allowed  bool
	// RedactVirtualKeys means the response must have virtual key values removed.
	RedactVirtualKeys bool
}

// Decide classifies a request and checks it against g. Unknown routes need All.
func (g Grants) Decide(method, rawPath string) Decision {
	perm, scrub, ok := Classify(method, rawPath)
	if !ok {
		perm = All
	}
	return Decision{
		Required:          perm,
		Allowed:           g.Allows(perm),
		RedactVirtualKeys: scrub == ScrubVirtualKeys && !g.Allows(VirtualKeysReadSecrets),
	}
}
