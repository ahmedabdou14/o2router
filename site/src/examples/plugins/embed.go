// Package recipes contains the Go settings shown alongside the configuration files in the docs.
package recipes

import (
	"context"
	"errors"
	"log/slog"

	"go.opentelemetry.io/otel"

	"github.com/ahmedabdou14/o2router"
	"github.com/ahmedabdou14/o2router/gateway"
	"github.com/ahmedabdou14/o2router/plugin"
	"github.com/ahmedabdou14/o2router/plugins/limits"
)

// LimitedGateway builds a loopback gateway with the rate policy from the limits recipe.
func LimitedGateway(ctx context.Context, appDir string) (*o2router.Gateway, error) {
	factory := limits.Factory()
	status := plugin.NewStatusRegistry()
	limiter, err := factory.New(ctx, LimitsSettings(), plugin.Deps{
		Logger: slog.Default(), Meter: otel.Meter("o2router"), Status: status,
	})
	if err != nil {
		return nil, err
	}
	gw, err := gateway.New(
		gateway.WithAppDir(appDir),
		gateway.WithListen("127.0.0.1", 8080),
		gateway.WithStatusRegistry(status),
		o2router.WithPlugin(limiter, factory.Placement, factory.Order),
	)
	if err != nil {
		return nil, errors.Join(err, limiter.Cleanup())
	}
	return gw, nil
}
