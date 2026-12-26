package gateway

import (
	"context"
	"errors"
	"net/netip"
	"sync"
	"testing"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/valyala/fasthttp"

	"github.com/ahmedabdou14/o2router/edge"
	"github.com/ahmedabdou14/o2router/internal/livepolicy"
	"github.com/ahmedabdou14/o2router/plugin"
	"github.com/ahmedabdou14/o2router/plugins/limits"
)

func TestReloadPolicyKeepsLastGoodPin(t *testing.T) {
	first := FileConfig{Edge: &edge.Config{AllowedCIDRs: []string{"192.0.2.0/24"}}}
	next := first
	var sourceErr error
	g, err := New(WithPolicyProvider(first, func(context.Context) (FileConfig, error) {
		return next, sourceErr
	}))
	if err != nil {
		t.Fatal(err)
	}
	old := g.policy.active.Current()
	if err := g.ReloadPolicy(t.Context()); err != nil || g.policy.active.Current() != old {
		t.Fatalf("no-op reload replaced the snapshot: %v", err)
	}
	if len(old.Metadata.Hash) != 64 || old.Metadata.LoadedAt.IsZero() {
		t.Fatal("missing policy metadata")
	}
	for _, invalid := range []FileConfig{
		{},
		{Edge: &edge.Config{AllowedCIDRs: []string{"192.0.2.17/24"}}},
		{Edge: &edge.Config{MaxBody: 1024, AllowedCIDRs: []string{"198.51.100.0/24"}}},
		{Edge: first.Edge, Plugins: map[string]any{"mcpguard": map[string]any{"enabled": true}}},
	} {
		next = invalid
		if err := g.ReloadPolicy(t.Context()); err == nil || g.policy.active.Current() != old {
			t.Fatal("invalid or restart-only change replaced the active policy")
		}
	}
	next = FileConfig{Edge: &edge.Config{AllowedCIDRs: []string{"198.51.100.0/24"}}}
	sourceErr = errors.New("source unavailable")
	if err := g.ReloadPolicy(t.Context()); !errors.Is(err, sourceErr) || g.policy.active.Current() != old {
		t.Fatal("source failure was not atomic")
	}
	sourceErr = nil
	m := func(s *livepolicy.Snapshot) string {
		return livepolicy.Part[[]netip.Prefix](s, "edge", nil)[0].String()
	}
	var ctx fasthttp.RequestCtx
	g.policy.pin(func(ctx *fasthttp.RequestCtx) {
		if err := g.ReloadPolicy(t.Context()); err != nil {
			t.Fatal(err)
		}
		newer := g.policy.active.Current()
		if newer.Metadata.Hash == old.Metadata.Hash || m(newer) != "198.51.100.0/24" ||
			m(livepolicy.From(ctx)) != "192.0.2.0/24" {
			t.Fatal("publication did not preserve the request's original policy")
		}
	})(&ctx)
	next = first
	if err := g.ReloadPolicy(t.Context()); err != nil || g.policy.active.Current().Metadata.Hash != old.Metadata.Hash {
		t.Fatalf("rollback did not restore the original content hash: %v", err)
	}
}

func TestConcurrentPolicyReaders(t *testing.T) {
	var n int
	initial := FileConfig{Edge: &edge.Config{}}
	g, err := New(WithPolicyProvider(initial, func(context.Context) (FileConfig, error) {
		n++ // The gateway serializes source reads as well as publication.
		if n%2 == 0 {
			return initial, nil
		}
		return FileConfig{Edge: &edge.Config{AllowedCIDRs: []string{"192.0.2.0/24"}}}, nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			for range 100 {
				var ctx fasthttp.RequestCtx
				g.policy.pin(func(ctx *fasthttp.RequestCtx) {
					before := livepolicy.From(ctx)
					if err := g.ReloadPolicy(t.Context()); err != nil {
						t.Error(err)
					}
					if before != livepolicy.From(ctx) {
						t.Error("request pin changed")
					}
				})(&ctx)
			}
		})
	}
	wg.Wait()
}

type externalPlugin struct {
	name    string
	section string
	fields  []string
	compile func(raw map[string]any) (any, error)
}

func (p *externalPlugin) GetName() string        { return p.name }
func (p *externalPlugin) Cleanup() error         { return nil }
func (p *externalPlugin) PolicySection() string  { return p.section }
func (p *externalPlugin) PolicyFields() []string { return p.fields }

func (p *externalPlugin) CompilePolicy(_ context.Context, raw any) (any, error) {
	return p.compile(raw.(map[string]any))
}

func compileRule(raw map[string]any) (any, error) {
	cfg := struct {
		Rule string `json:"rule"`
	}{"default"}
	if err := (plugin.Deps{}).DecodeSection(raw, &cfg); err != nil {
		return nil, err
	}
	delete(raw, "rule")
	switch cfg.Rule {
	case "nil":
		return nil, nil
	case "nil pointer":
		return (*string)(nil), nil
	case "panic":
		panic("unexpected rule")
	}
	return cfg.Rule, nil
}

func TestExternalPolicySection(t *testing.T) {
	t.Setenv("O2ROUTER_TEST_RULE", "env.O2ROUTER_TEST_UNSET")
	// The section shares its name with the gateway's own edge policy.
	p := &externalPlugin{"acme.edge", "edge", []string{"rule"}, compileRule}
	doc := func(section map[string]any) FileConfig {
		section["enabled"] = true
		return FileConfig{Edge: &edge.Config{AllowedCIDRs: []string{"192.0.2.0/24"}}, Plugins: map[string]any{"edge": section}}
	}
	next := doc(map[string]any{"rule": "first", "url": "a"})
	g, err := New(WithPlugin(p, "", 0), WithPolicyProvider(next, func(context.Context) (FileConfig, error) { return next, nil }))
	if err != nil {
		t.Fatal(err)
	}
	current := func() (rule string) {
		var ctx fasthttp.RequestCtx
		g.policy.pin(func(ctx *fasthttp.RequestCtx) {
			rule = plugin.PolicyFrom(ctx, p, "startup")
			if cidrs := livepolicy.Part[[]netip.Prefix](livepolicy.From(ctx), "edge", nil); len(cidrs) != 1 {
				t.Error("an external section replaced the edge address policy")
			}
		})(&ctx)
		return rule
	}
	if got := current(); got != "first" {
		t.Fatalf("startup revision: %q", got)
	}
	for _, tc := range []struct {
		name    string
		section map[string]any
		reject  bool
		want    string
	}{
		{"a compiler that edits its input cannot hide a change", map[string]any{"rule": "second", "url": "a"}, false, "second"},
		{"an unlisted field needs a restart", map[string]any{"rule": "third", "url": "b"}, true, "second"},
		{"a nil policy is refused", map[string]any{"rule": "nil", "url": "a"}, true, "second"},
		{"a nil pointer is refused", map[string]any{"rule": "nil pointer", "url": "a"}, true, "second"},
		{"a panic is refused", map[string]any{"rule": "panic", "url": "a"}, true, "second"},
		{"a removed field returns to its default", map[string]any{"url": "a"}, false, "default"},
		{"a reference is expanded once", map[string]any{"rule": "env.O2ROUTER_TEST_RULE", "url": "a"}, false, "env.O2ROUTER_TEST_UNSET"},
	} {
		next = doc(tc.section)
		if err := g.ReloadPolicy(t.Context()); (err != nil) != tc.reject || current() != tc.want {
			t.Errorf("%s: policy %q, error %v", tc.name, current(), err)
		}
	}
}

func TestExternalPolicyDeclaration(t *testing.T) {
	builtin, err := limits.New(limits.Config{Enabled: true, Rules: []limits.ScopeRule{{Scope: "global", MaxInFlight: 1}}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	valid := &externalPlugin{"acme.rules", "rules", nil, compileRule}
	for _, tc := range []struct {
		name   string
		reject bool
		second schemas.BasePlugin
	}{
		{"no reloadable fields", false, nil},
		{"a section of another external plugin", true, &externalPlugin{"acme.twin", "rules", nil, compileRule}},
		{"a section of a built-in plugin", true, &externalPlugin{"acme.limits", "limits", nil, compileRule}},
		{"the name of the gateway's own policy hook", true, &externalPlugin{"o2router.policy", "other", nil, compileRule}},
		{"no section name", true, &externalPlugin{"acme.unnamed", "", nil, compileRule}},
		{"a reloadable switch", true, &externalPlugin{"acme.switch", "switch", []string{"enabled"}, compileRule}},
	} {
		_, err := New(WithPlugin(builtin, "", 0), WithPlugin(valid, "", 0), WithPlugin(tc.second, "", 0),
			WithPolicyProvider(FileConfig{}, func(context.Context) (FileConfig, error) { return FileConfig{}, nil }))
		if (err != nil) != tc.reject {
			t.Errorf("%s: error %v", tc.name, err)
		}
	}
}
