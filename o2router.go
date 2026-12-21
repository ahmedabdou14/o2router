// Package o2router embeds the gateway with the same configuration and built-in
// plugins as the command. For a custom set of factories, use package gateway.
package o2router

import (
	"context"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/valyala/fasthttp"

	"github.com/ahmedabdou14/o2router/gateway"
	"github.com/ahmedabdou14/o2router/plugin"
	"github.com/ahmedabdou14/o2router/plugins/apikeys"
	"github.com/ahmedabdou14/o2router/plugins/cachesalt"
	"github.com/ahmedabdou14/o2router/plugins/compaction"
	"github.com/ahmedabdou14/o2router/plugins/jwtauth"
	"github.com/ahmedabdou14/o2router/plugins/limits"
	"github.com/ahmedabdou14/o2router/plugins/mcpguard"
	"github.com/ahmedabdou14/o2router/plugins/pii"
	"github.com/ahmedabdou14/o2router/plugins/routing"
	"github.com/ahmedabdou14/o2router/plugins/scrub"
	"github.com/ahmedabdou14/o2router/plugins/usage"
)

type (
	Gateway = gateway.Gateway
	Option  = gateway.Option
)

// New reads the process environment and optional o2router.yaml, then applies opts.
// Run owns process signals. Use Bootstrap, Handler and Close inside a larger server.
func New(ctx context.Context, opts ...Option) (*Gateway, error) {
	return gateway.NewFromEnv(ctx, Factories(), opts...)
}

// WithPlugin registers a compiled Bifrost plugin at its declared hook position.
func WithPlugin(p schemas.BasePlugin, placement schemas.PluginPlacement, order int) Option {
	return gateway.WithPlugin(p, placement, order)
}

// WithRoute adds a literal public route. The listener allowlist still applies.
func WithRoute(method, path string, handler fasthttp.RequestHandler) Option {
	return gateway.WithRoute(method, path, handler)
}

// WithRouteOverride replaces an exact native HTTP inference handler at startup.
// Bifrost's handlers.PathToTypeMapping lists the paths. Models use GET, others POST.
func WithRouteOverride(method, path string, handler fasthttp.RequestHandler) Option {
	return gateway.WithRouteOverride(method, path, handler)
}

// Factories returns a fresh set of built-in wired plugins for the command and embedders.
func Factories() []plugin.Factory {
	return []plugin.Factory{
		scrub.Factory(),
		jwtauth.Factory(),
		apikeys.Factory(),
		routing.Factory(),
		pii.Factory(),
		compaction.Factory(),
		limits.Factory(),
		cachesalt.Factory(),
		mcpguard.Factory(),
		usage.Factory(),
	}
}
