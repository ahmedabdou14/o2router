package gateway

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"strings"
	"sync"

	"github.com/valyala/fasthttp"

	"github.com/ahmedabdou14/o2router/internal/cfgutil"
	"github.com/ahmedabdou14/o2router/internal/livepolicy"
	"github.com/ahmedabdou14/o2router/internal/netutil"
)

// PolicyProvider reads a complete o2router.yaml configuration on a reload
// trigger. It is never called on a request or to poll for changes.
type PolicyProvider func(context.Context) (FileConfig, error)

// WithPolicyProvider enables live policy on the public HTTP listener. initial
// must be the same FileConfig used to configure the gateway and plugins.
// ReloadPolicy rejects changes outside the supported policy fields.
func WithPolicyProvider(initial FileConfig, load PolicyProvider) Option {
	return func(o *options) { o.policy = &policySource{initial, load} }
}

type policySource struct {
	initial FileConfig
	load    PolicyProvider
}

type policyReload struct {
	mu        sync.Mutex
	load      PolicyProvider
	active    livepolicy.Publisher
	compilers map[string]livepolicy.Compiler
	statuses  map[string]func(*livepolicy.Snapshot) map[string]any
	fixedHash [32]byte
}

func newPolicyReload(src *policySource, entries []pluginEntry) (*policyReload, error) {
	if src == nil {
		return nil, nil
	}
	if src.load == nil {
		return nil, errors.New("o2router: missing policy provider")
	}
	p := &policyReload{
		load:      src.load,
		compilers: make(map[string]livepolicy.Compiler),
		statuses:  make(map[string]func(*livepolicy.Snapshot) map[string]any),
	}
	for _, e := range entries {
		if c, ok := e.plugin.(livepolicy.Compiler); ok {
			p.compilers[e.plugin.GetName()] = c
		}
		if s, ok := e.plugin.(interface {
			PolicyStatus(*livepolicy.Snapshot) map[string]any
		}); ok {
			p.statuses[strings.TrimPrefix(e.plugin.GetName(), "o2router.")] = s.PolicyStatus
		}
	}
	if err := p.publish(context.Background(), src.initial, true); err != nil {
		return nil, err
	}
	return p, nil
}

// ReloadPolicy serializes reading, validating and publishing an entire
// revision. An error leaves the previous revision serving.
func (g *Gateway) ReloadPolicy(ctx context.Context) error {
	p := g.policy
	if p == nil {
		return errors.New("o2router: no policy provider configured")
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if g.draining.Load() {
		return errors.New("o2router: cannot reload policy while shutting down")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	cfg, err := p.load(ctx)
	if err != nil {
		return err
	}
	return p.publish(ctx, cfg, false)
}

func (p *policyReload) pin(next fasthttp.RequestHandler) fasthttp.RequestHandler {
	return func(ctx *fasthttp.RequestCtx) {
		ctx.SetUserValue(livepolicy.Key, p.active.Current())
		next(ctx)
	}
}

// Only non-secret policy fields enter the public fingerprint. Everything
// else, including shadow credentials and listener settings, is restart-only.
func (p *policyReload) publish(ctx context.Context, cfg FileConfig, initial bool) error {
	parts := make(map[string]any)
	inputs := make(map[string]any)
	if cfg.Edge != nil {
		edge := *cfg.Edge
		nets, err := netutil.ParseClientCIDRs(edge.AllowedCIDRs, false)
		if err != nil {
			return fmt.Errorf("edge.allowed_cidrs: %w", err)
		}
		parts["edge"], inputs["edge"] = nets, edge.AllowedCIDRs
		edge.AllowedCIDRs = nil
		cfg.Edge = &edge
	}
	var err error
	cfg.Plugins, err = p.compilePlugins(ctx, cfg.Plugins, parts, inputs)
	if err != nil {
		return err
	}
	fixed, err := json.Marshal(cfg)
	if err != nil {
		return err
	}
	fixedHash := sha256.Sum256(fixed)
	if !initial && fixedHash != p.fixedHash {
		return errors.New("o2router: configuration contains restart-only changes")
	}
	b, err := json.Marshal(inputs)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(b)
	hash := hex.EncodeToString(sum[:])
	if err := ctx.Err(); err != nil {
		return err
	}
	if active := p.active.Current(); active != nil && hash == active.Metadata.Hash {
		return nil
	}
	p.fixedHash = fixedHash
	p.active.Publish(hash, parts)
	return nil
}

func (p *policyReload) compilePlugins(ctx context.Context, rawPlugins, parts, inputs map[string]any) (map[string]any, error) {
	// Embedders may return typed plugin configs instead of YAML maps.
	plugins, err := cfgutil.LiteralObject(rawPlugins)
	if err != nil {
		return nil, err
	}
	for name, raw := range plugins {
		fullName := "o2router." + name
		c := p.compilers[fullName]
		section, ok := raw.(map[string]any)
		if c == nil || !ok || !sectionEnabled(section) {
			continue
		}
		section = maps.Clone(section)
		input := splitPolicy(name, section)
		plugins[name] = section
		input, err := cfgutil.ResolveSecretRefs(input)
		if err != nil {
			return nil, fmt.Errorf("policy %s: %w", name, err)
		}
		parts[fullName], err = c.CompilePolicy(ctx, input)
		if err != nil {
			return nil, fmt.Errorf("policy %s: %w", name, err)
		}
		inputs[fullName] = input
	}
	return plugins, nil
}

func (g *Gateway) moduleStatus() map[string]any {
	p := g.policy
	if p == nil {
		return g.status.Snapshot()
	}
	before := p.active.Current()
	modules := g.status.Snapshot()
	if s := p.active.Current(); s != before {
		// A publish raced the registry callbacks. Render the policy fields
		// from one pin without holding a lock across custom status callbacks.
		modules["policy"] = s.Metadata
		for name, status := range p.statuses {
			modules[name] = status(s)
		}
	}
	return modules
}

func splitPolicy(name string, fixed map[string]any) any {
	dynamic := make(map[string]any)
	switch name {
	case "pii", "limits":
		fields := []string{"mode", "entities", "overrides"}
		if name == "limits" {
			fields = []string{"rules", "overrides"}
		}
		for _, k := range fields {
			if v, ok := fixed[k]; ok {
				dynamic[k] = v
				delete(fixed, k)
			}
		}
	case "routing":
		if presets, ok := fixed["presets"].(map[string]any); ok {
			rest := maps.Clone(presets)
			for k, v := range presets {
				if pr, ok := v.(map[string]any); ok {
					r := maps.Clone(pr)
					dynamic[k] = r["models"]
					delete(r, "models")
					rest[k] = r
				}
			}
			fixed["presets"] = rest
		}
	}
	return dynamic
}
