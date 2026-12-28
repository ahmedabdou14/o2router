package gateway

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strings"
	"sync"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/valyala/fasthttp"

	"github.com/ahmedabdou14/o2router/internal/cfgutil"
	"github.com/ahmedabdou14/o2router/internal/livepolicy"
	"github.com/ahmedabdou14/o2router/internal/netutil"
	"github.com/ahmedabdou14/o2router/plugin"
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
	compilers map[string]sectionCompiler
	statuses  map[string]func(*livepolicy.Snapshot) map[string]any
	fixedHash [32]byte
}

// sectionCompiler compiles the reloadable fields of one config section.
type sectionCompiler struct {
	key     string
	compile func(context.Context, any) (any, error)
	// external marks a plugin.PolicyCompiler. It lists its own fields, and its
	// input keeps env.* references for Deps.DecodeSection to resolve.
	external bool
	fields   []string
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
		compilers: make(map[string]sectionCompiler),
		statuses:  make(map[string]func(*livepolicy.Snapshot) map[string]any),
	}
	for _, e := range entries {
		if err := p.addCompiler(e.plugin); err != nil {
			return nil, err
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

func (p *policyReload) addCompiler(bp schemas.BasePlugin) error {
	var section string
	var c sectionCompiler
	switch impl := bp.(type) {
	case plugin.PolicyCompiler:
		section = impl.PolicySection()
		c = sectionCompiler{key: livepolicy.SectionKey(section), compile: impl.CompilePolicy, external: true, fields: slices.Clone(impl.PolicyFields())}
		// The switch must stay in the restart-only hash. Otherwise a reload that
		// turns the section off would drop its policy while the plugin still runs.
		if section == "" || slices.Contains(c.fields, "enabled") {
			return fmt.Errorf("o2router: plugin %q: a policy section needs a name and cannot reload \"enabled\"", bp.GetName())
		}
	case livepolicy.Compiler:
		name, builtin := strings.CutPrefix(bp.GetName(), "o2router.")
		if !builtin {
			return nil
		}
		section = name
		c = sectionCompiler{key: bp.GetName(), compile: impl.CompilePolicy}
	default:
		return nil
	}
	if _, taken := p.compilers[section]; taken {
		return fmt.Errorf("o2router: plugin %q: policy section %q belongs to another plugin", bp.GetName(), section)
	}
	p.compilers[section] = c
	return nil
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
	if err := p.publish(ctx, cfg, false); err != nil {
		return err
	}
	g.closeRealtimeConnsIfRestrictive()
	return nil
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
		c, live := p.compilers[name]
		section, ok := raw.(map[string]any)
		if !live || !ok || !sectionEnabled(section) {
			continue
		}
		section = maps.Clone(section)
		plugins[name] = section
		part, input, err := c.compileSection(ctx, name, section)
		if err != nil {
			return nil, fmt.Errorf("policy %s: %w", name, err)
		}
		parts[c.key], inputs[c.key] = part, input
	}
	return plugins, nil
}

// compileSection moves the reloadable fields out of section, leaving the
// restart-only ones, and returns the compiled policy with its fingerprint input.
func (c sectionCompiler) compileSection(ctx context.Context, name string, section map[string]any) (any, json.RawMessage, error) {
	var raw any
	if c.external {
		raw = takeFields(section, c.fields)
	} else {
		raw = splitPolicy(name, section)
	}
	resolved, err := cfgutil.ResolveSecretRefs(raw)
	if err != nil {
		return nil, nil, err
	}
	// Encode before compiling: a compiler that edits its input must not hide a
	// change from the fingerprint.
	input, err := json.Marshal(resolved)
	if err != nil {
		return nil, nil, err
	}
	if !c.external {
		raw = resolved
	}
	part, err := c.safeCompile(ctx, raw)
	if err != nil {
		return nil, nil, err
	}
	// A nil slice or map is an empty policy, but a nil pointer is a mistake that
	// PolicyFrom would hand to every request.
	if v := reflect.ValueOf(part); part == nil || v.Kind() == reflect.Pointer && v.IsNil() {
		return nil, nil, errors.New("compiled to a nil policy")
	}
	return part, input, nil
}

// safeCompile turns a panic into a rejected revision. A reload runs outside any
// request, so nothing else would stop the panic from ending the process.
func (c sectionCompiler) safeCompile(ctx context.Context, raw any) (part any, err error) {
	defer func() {
		if r := recover(); r != nil {
			part, err = nil, fmt.Errorf("compiler panicked: %v", r)
		}
	}()
	return c.compile(ctx, raw)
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

func takeFields(section map[string]any, fields []string) map[string]any {
	taken := make(map[string]any)
	for _, k := range fields {
		if v, ok := section[k]; ok {
			taken[k] = v
			delete(section, k)
		}
	}
	return taken
}

func splitPolicy(name string, fixed map[string]any) any {
	dynamic := make(map[string]any)
	switch name {
	case "pii":
		return takeFields(fixed, []string{"mode", "entities", "overrides"})
	case "limits":
		return takeFields(fixed, []string{"rules", "overrides"})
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
