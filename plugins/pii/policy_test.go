package pii

import (
	"slices"
	"testing"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/framework/grant"
)

func TestScopedPolicyNeverDropsCustomerProtection(t *testing.T) {
	cfg := Config{Mode: ModeMaskRestore, Overrides: map[string]ScopePolicy{
		"customer:second": {Mode: ModeBlock, Entities: []Entity{EntityEmail}},
		"team:t":          {Entities: []Entity{EntityCreditCard}},
		"user:u":          {Entities: []Entity{EntitySSN}},
	}}
	for _, tt := range []struct {
		name string
		rule *ScopePolicy
	}{
		{"no_key_rule", nil},
		{"omitted_fields", &ScopePolicy{}},
		{"explicit_weaker_and_empty", &ScopePolicy{Mode: ModeMaskRestore, Entities: []Entity{}}},
		{"list_omits_required_entity", &ScopePolicy{Entities: []Entity{EntityCreditCard}}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			delete(cfg.Overrides, "key:k")
			if tt.rule != nil {
				cfg.Overrides["key:k"] = *tt.rule
			}
			p, err := newPrivacyPolicy(cfg, []Entity{EntityIPAddress})
			if err != nil {
				t.Fatal(err)
			}
			ctx := schemas.NewBifrostContext(t.Context(), schemas.NoDeadline)
			g := grant.New()
			ctx.SetGrant(g)
			g.SetIdentity(grant.NewIdentity(grant.NewCredential("test", "k"),
				&schemas.UserRef{ID: "u"}, &schemas.EntityRef{ID: "k"},
				[]schemas.EntityRef{{ID: "t"}}, []schemas.EntityRef{{ID: "first"}, {ID: "second"}}, nil, nil))
			if _, ok := p.resolve(ctx); ok {
				t.Fatal("presented identity without resolved access selected scoped protection")
			}
			g.SetAccess(grant.NewAccess(nil, "", nil, grant.Intersect, nil))
			got, ok := p.resolve(ctx)
			if !ok || got.Mode != ModeBlock || !slices.Equal(got.Entities, []Entity{EntityIPAddress, EntityEmail, EntityCreditCard, EntitySSN}) {
				t.Fatalf("effective policy: %+v, resolved=%t", got, ok)
			}
		})
	}
}

func TestScopedPolicyRejectsUnresolvedIdentityAndInvalidRules(t *testing.T) {
	for _, overrides := range []map[string]ScopePolicy{
		{"customer:a": {Mode: "off"}},
		{"key:": {}},
		{"role:admin": {}},
		{"key:k": {}, "vk:k": {}},
		{"customer:c": {Entities: []Entity{""}}},
	} {
		if _, err := newPrivacyPolicy(Config{Overrides: overrides}, nil); err == nil {
			t.Fatal("accepted invalid overrides", overrides)
		}
	}
	cfg := Config{Overrides: map[string]ScopePolicy{"customer:c": {Mode: ModeBlock}}}
	p, err := New(cfg, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx := schemas.NewBifrostContext(t.Context(), schemas.NoDeadline)
	ctx.SetValue(schemas.BifrostContextKeyVirtualKey, "caller-supplied")
	_, sc, err := p.PreLLMHook(ctx, &schemas.BifrostRequest{})
	if err != nil || sc == nil || sc.Error == nil || sc.Error.Type == nil || *sc.Error.Type != "pii_identity_unavailable" {
		t.Fatalf("unresolved caller selected a policy: %+v, %v", sc, err)
	}
}

func TestKeyAddsProtectionButCannotStandInForMissingCustomer(t *testing.T) {
	p, err := newPrivacyPolicy(Config{Overrides: map[string]ScopePolicy{
		"customer:c": {Entities: []Entity{EntityEmail}},
		"key:k":      {Mode: ModeBlock, Entities: []Entity{EntitySSN}},
	}}, []Entity{EntityIPAddress})
	if err != nil {
		t.Fatal(err)
	}
	ctx := schemas.NewBifrostContext(t.Context(), schemas.NoDeadline)
	g := grant.New()
	ctx.SetGrant(g)
	g.SetAccess(grant.NewAccess(nil, "", nil, grant.Intersect, nil))
	setCustomer := func(customers []schemas.EntityRef) {
		g.SetIdentity(grant.NewIdentity(grant.NewCredential("test", "k"),
			nil, &schemas.EntityRef{ID: "k"}, nil, customers, nil, nil))
	}
	setCustomer(nil)
	if _, ok := p.resolve(ctx); ok {
		t.Fatal("key without a resolved customer bypassed the customer floor")
	}
	setCustomer([]schemas.EntityRef{{ID: "c"}})
	got, ok := p.resolve(ctx)
	if !ok || got.Mode != ModeBlock || !slices.Equal(got.Entities, []Entity{EntityIPAddress, EntityEmail, EntitySSN}) {
		t.Fatalf("key did not add protection: %+v, resolved=%t", got, ok)
	}
}

func TestInheritingKeyRuleRequiresNoAdditionalIdentity(t *testing.T) {
	p, err := newPrivacyPolicy(Config{Mode: ModeBlock, Overrides: map[string]ScopePolicy{
		"key:empty": {},
		"key:weak":  {Mode: ModeMaskRestore, Entities: []Entity{EntityEmail}},
	}}, []Entity{EntityEmail})
	if err != nil {
		t.Fatal(err)
	}
	got, ok := p.resolve(nil)
	if !ok || got.Mode != ModeBlock || !slices.Equal(got.Entities, []Entity{EntityEmail}) {
		t.Fatalf("no-op rules changed inherited protection: %+v, resolved=%t", got, ok)
	}
}
