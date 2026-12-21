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

type taggerPlugin struct {
	env string
	log *slog.Logger
}

var _ schemas.LLMPlugin = (*taggerPlugin)(nil)

func (p *taggerPlugin) GetName() string { return "custom.tagger" }
func (p *taggerPlugin) Cleanup() error  { return nil }

func (p *taggerPlugin) PreRequestHook(_ *schemas.BifrostContext, _ *schemas.BifrostRequest) error {
	return nil
}

func (p *taggerPlugin) PreLLMHook(_ *schemas.BifrostContext, req *schemas.BifrostRequest) (*schemas.BifrostRequest, *schemas.LLMPluginShortCircuit, error) {
	if req != nil {
		provider, model, _ := req.GetRequestFields()
		p.log.Debug("custom tagger observed request", "environment", p.env, "provider", provider, "model", model)
	}
	return req, nil, nil
}

func (p *taggerPlugin) PostLLMHook(_ *schemas.BifrostContext, resp *schemas.BifrostResponse, bifrostErr *schemas.BifrostError) (*schemas.BifrostResponse, *schemas.BifrostError, error) {
	return resp, bifrostErr, nil
}

func taggerFactory() plugin.Factory {
	return plugin.Factory{
		Name:      "custom_tagger",
		Placement: schemas.PluginPlacementPostBuiltin,
		Order:     100,
		New: func(_ context.Context, raw any, deps plugin.Deps) (schemas.BasePlugin, error) {
			var cfg taggerConfig
			if err := deps.DecodeSection(raw, &cfg); err != nil {
				return nil, fmt.Errorf("custom_tagger config: %w", err)
			}
			if cfg.Environment == "" {
				cfg.Environment = "production"
			}
			p := &taggerPlugin{env: cfg.Environment, log: deps.Logger}
			deps.Status.Register("custom_tagger", func() any {
				return map[string]any{"enabled": true, "environment": p.env}
			})
			return p, nil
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
