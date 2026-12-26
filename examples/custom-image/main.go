// Command custom-image demonstrates building a custom O2 Router gateway binary that
// attaches a user-defined Bifrost schemas.LLMPlugin alongside O2 Router's built-in
// plugin factories.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"

	"github.com/maximhq/bifrost/core/schemas"

	"github.com/ahmedabdou14/o2router/gateway"
	"github.com/ahmedabdou14/o2router/plugin"
	"github.com/ahmedabdou14/o2router/plugins/jwtauth"
	"github.com/ahmedabdou14/o2router/plugins/limits"
	"github.com/ahmedabdou14/o2router/plugins/pii"
	"github.com/ahmedabdou14/o2router/plugins/routing"
	"github.com/ahmedabdou14/o2router/plugins/scrub"
	"github.com/ahmedabdou14/o2router/plugins/usage"
)

type taggerConfig struct {
	Enabled     bool   `json:"enabled,omitempty"`
	Environment string `json:"environment,omitempty"`
}

const taggerSection = "custom_tagger"

type taggerPlugin struct {
	env string
	log *slog.Logger
}

var (
	_ schemas.LLMPlugin     = (*taggerPlugin)(nil)
	_ plugin.PolicyCompiler = (*taggerPlugin)(nil)
)

func (p *taggerPlugin) GetName() string { return "custom.tagger" }
func (p *taggerPlugin) Cleanup() error  { return nil }

func (p *taggerPlugin) PolicySection() string  { return taggerSection }
func (p *taggerPlugin) PolicyFields() []string { return []string{"environment"} }

func (p *taggerPlugin) CompilePolicy(_ context.Context, raw any) (any, error) {
	return taggerEnvironment(raw)
}

func (p *taggerPlugin) PreRequestHook(_ *schemas.BifrostContext, _ *schemas.BifrostRequest) error {
	return nil
}

func (p *taggerPlugin) PreLLMHook(ctx *schemas.BifrostContext, req *schemas.BifrostRequest) (*schemas.BifrostRequest, *schemas.LLMPluginShortCircuit, error) {
	if req != nil {
		provider, model, _ := req.GetRequestFields()
		p.log.Debug("custom tagger observed request", "environment", plugin.PolicyFrom(ctx, p, p.env), "provider", provider, "model", model)
	}
	return req, nil, nil
}

func (p *taggerPlugin) PostLLMHook(ctx *schemas.BifrostContext, resp *schemas.BifrostResponse, bifrostErr *schemas.BifrostError) (*schemas.BifrostResponse, *schemas.BifrostError, error) {
	p.log.Debug("custom tagger observed response", "environment", plugin.PolicyFrom(ctx, p, p.env), "failed", bifrostErr != nil)
	return resp, bifrostErr, nil
}

// taggerEnvironment serves both startup and reload, so they share validation.
func taggerEnvironment(raw any) (string, error) {
	var cfg taggerConfig
	if err := (plugin.Deps{}).DecodeSection(raw, &cfg); err != nil {
		return "", fmt.Errorf("custom_tagger config: %w", err)
	}
	if cfg.Environment == "" {
		return "production", nil
	}
	return cfg.Environment, nil
}

func taggerFactory() plugin.Factory {
	return plugin.Factory{
		Name:      taggerSection,
		Placement: schemas.PluginPlacementPostBuiltin,
		Order:     100,
		New: func(_ context.Context, raw any, deps plugin.Deps) (schemas.BasePlugin, error) {
			env, err := taggerEnvironment(raw)
			if err != nil {
				return nil, err
			}
			deps.Status.Register(taggerSection, func() any {
				return map[string]any{"enabled": true}
			})
			return &taggerPlugin{env: env, log: deps.Logger}, nil
		},
	}
}

func main() {
	err := gateway.Main(
		context.Background(),
		scrub.Factory(),
		jwtauth.Factory(),
		limits.Factory(),
		routing.Factory(),
		pii.Factory(),
		usage.Factory(),
		taggerFactory(),
	)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			os.Exit(0)
		}
		_, _ = fmt.Fprintf(os.Stderr, "custom-o2router: %v\n", err)
		os.Exit(1)
	}
}
