package pii

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/maximhq/bifrost/core/schemas"

	"github.com/ahmedabdou14/o2router/internal/cfgutil"
	"github.com/ahmedabdou14/o2router/internal/identity"
)

// ScopePolicy adds protection to the operator and matching organization rules.
// Empty fields inherit; neither an empty list nor mask_restore cancels a block.
type ScopePolicy struct {
	Mode     Mode     `json:"mode,omitempty" yaml:"mode,omitempty"`
	Entities []Entity `json:"entities,omitempty" yaml:"entities,omitempty"`
}

type privacyPolicy struct {
	mode      Mode
	entities  []Entity
	overrides map[string]ScopePolicy
	scopes    map[string]bool
}

func newPrivacyPolicy(cfg Config, entities []Entity) (*privacyPolicy, error) {
	mode, err := resolveMode(cfg.Mode)
	if err != nil {
		return nil, err
	}
	p := &privacyPolicy{mode: mode, entities: slices.Clone(entities)}
	if len(cfg.Overrides) == 0 {
		return p, nil
	}
	p.overrides = make(map[string]ScopePolicy, len(cfg.Overrides))
	p.scopes = make(map[string]bool)
	for k, rule := range cfg.Overrides {
		scope, id, err := parseOverrideScope(k)
		if err != nil {
			return nil, err
		}
		key := scope + ":" + id
		if _, ok := p.overrides[key]; ok {
			return nil, errors.New("pii: duplicate override for the same scope and ID")
		}
		if _, err := resolveMode(rule.Mode); err != nil {
			return nil, err
		}
		for _, e := range rule.Entities {
			if strings.TrimSpace(string(e)) == "" {
				return nil, errors.New("pii: empty override entity")
			}
		}
		p.overrides[key] = ScopePolicy{Mode: rule.Mode, Entities: slices.Clone(rule.Entities)}
		if (rule.Mode == ModeBlock && p.mode != ModeBlock) || slices.ContainsFunc(rule.Entities, func(e Entity) bool {
			return !slices.Contains(p.entities, e)
		}) {
			p.scopes[scope] = true
		}
	}
	return p, nil
}

func parseOverrideScope(k string) (string, string, error) {
	scope, id, ok := strings.Cut(k, ":")
	if !ok || strings.TrimSpace(id) == "" || strings.TrimSpace(id) != id {
		return "", "", errors.New("pii: override must name <scope>:<id>")
	}
	switch scope {
	case "vk":
		return "key", id, nil
	case "customer", "team", "user", "key":
		return scope, id, nil
	default:
		return "", "", errors.New("pii: unknown override scope")
	}
}

func (p *privacyPolicy) resolve(ctx *schemas.BifrostContext) (ScopePolicy, bool) {
	result := ScopePolicy{Mode: p.mode, Entities: slices.Clip(p.entities)}
	if len(p.scopes) == 0 {
		return result, true
	}
	id := identity.Resolved(ctx)
	if id == nil || !p.hasScopeIDs(id) {
		return ScopePolicy{}, false
	}
	add := func(scope, ref string) {
		if rule, ok := p.overrides[scope+":"+ref]; ok {
			if rule.Mode == ModeBlock {
				result.Mode = ModeBlock
			}
			result.Entities = unionEntities(result.Entities, rule.Entities)
		}
	}
	for _, c := range id.Customers() {
		add("customer", c.ID)
	}
	for _, t := range id.Teams() {
		add("team", t.ID)
	}
	if u := id.User(); u != nil {
		add("user", u.ID)
	}
	if k := id.VirtualKey(); k != nil {
		add("key", k.ID)
	}
	return result, true
}

func (p *privacyPolicy) hasScopeIDs(id schemas.Identity) bool {
	hasID := func(e schemas.EntityRef) bool { return e.ID != "" }
	if p.scopes["customer"] && !slices.ContainsFunc(id.Customers(), hasID) {
		return false
	}
	if p.scopes["team"] && !slices.ContainsFunc(id.Teams(), hasID) {
		return false
	}
	if p.scopes["user"] && (id.User() == nil || id.User().ID == "") {
		return false
	}
	return !p.scopes["key"] || (id.VirtualKey() != nil && id.VirtualKey().ID != "")
}

func unionEntities(base, additions []Entity) []Entity {
	for _, e := range additions {
		if !slices.Contains(base, e) {
			base = append(base, e)
		}
	}
	return base
}

func policyEntities(base []Entity, overrides map[string]ScopePolicy) []Entity {
	all := slices.Clip(base)
	for _, rule := range overrides {
		all = unionEntities(all, rule.Entities)
	}
	return all
}

func (p *Plugin) CompilePolicy(ctx context.Context, raw any) (any, error) {
	var cfg Config
	if err := cfgutil.DecodeLiteral(raw, &cfg); err != nil {
		return nil, err
	}
	entities := resolveConfiguredEntities(cfg.Entities, p.defaultEntities, p.secretPack)
	rules, err := newPrivacyPolicy(cfg, entities)
	if err != nil {
		return nil, err
	}
	// Output settings only change with a restart, so they are the running ones.
	var output []Entity
	if p.output != nil {
		output = p.output.entities
	}
	_, remote := splitLocalEntities(unionEntities(policyEntities(entities, cfg.Overrides), output))
	switch a := p.analyzer.(type) {
	case *RegexAnalyzer:
		if len(remote) > 0 {
			return nil, fmt.Errorf("pii: entities %v have no local detector", remote)
		}
	case *localFirstAnalyzer:
		if len(remote) == 0 {
			return nil, errors.New("pii: backend presidio requires a remote entity")
		}
		// Startup already checked these (or deferred to the existing
		// request-time check during an outage). Only additions need a probe.
		known := unionEntities(policyEntities(p.entities, p.overrides), output)
		added := slices.DeleteFunc(remote, func(e Entity) bool { return slices.Contains(known, e) })
		if pa, ok := a.remote.(*PresidioAnalyzer); ok && len(added) > 0 {
			if err := pa.checkEntities(ctx, added); err != nil {
				return nil, fmt.Errorf("pii: cannot verify policy entities: %w", err)
			}
		}
	}
	return rules, nil
}
