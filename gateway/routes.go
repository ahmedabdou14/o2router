package gateway

import (
	"fmt"
	"net/url"
	"path"
	"slices"
	"strings"
	"sync/atomic"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/plugins/governance"
	"github.com/maximhq/bifrost/transports/v2/bifrost-http/handlers"
	"github.com/maximhq/bifrost/transports/v2/bifrost-http/lib"
	"github.com/valyala/fasthttp"

	"github.com/ahmedabdou14/o2router/edge"
	"github.com/ahmedabdou14/o2router/internal/compactapi"
)

type publicRoute struct {
	method, path string
	handler      fasthttp.RequestHandler
	override     bool
}

type routeCancelKey struct{}

type routeCancel func()

func (cancel routeCancel) Close() error {
	cancel()
	return nil
}

// WithRoute adds a literal public HTTP route behind the edge and inference
// transport hooks. Handlers making model calls must use the Bifrost client
// with the request context for model authorization, limits and metering.
func WithRoute(method, path string, handler fasthttp.RequestHandler) Option {
	return func(o *options) {
		o.routes = append(o.routes, publicRoute{method: method, path: path, handler: handler})
	}
}

// WithRouteOverride replaces an existing literal HTTP inference route.
// Bootstrap rejects handlers with dedicated authentication or upgrade logic.
func WithRouteOverride(method, path string, handler fasthttp.RequestHandler) Option {
	return func(o *options) {
		o.routes = append(o.routes, publicRoute{method: method, path: path, handler: handler, override: true})
	}
}

func (r publicRoute) checkOverride(paths []string) error {
	if !slices.Contains(paths, r.path) {
		return fmt.Errorf("o2router: no literal route to override for %s %s", r.method, r.path)
	}
	// Only these handlers use the exact middleware chain we can recreate.
	// GET /v1/responses, for example, upgrades to a WebSocket.
	kind, native := handlers.PathToTypeMapping[r.path]
	method := fasthttp.MethodPost
	if kind == schemas.ListModelsRequest {
		method = fasthttp.MethodGet
	}
	if !native || r.method != method {
		return fmt.Errorf("o2router: cannot override %s %s: expected a native HTTP inference route", r.method, r.path)
	}
	return nil
}

func validateRoutes(routes []publicRoute) error {
	seen := make(map[string]bool, len(routes))
	for _, r := range routes {
		switch r.method {
		case fasthttp.MethodGet, fasthttp.MethodHead, fasthttp.MethodPost, fasthttp.MethodPut, fasthttp.MethodPatch, fasthttp.MethodDelete:
		default:
			return fmt.Errorf("o2router: unsupported route method %q", r.method)
		}
		key := r.method + " " + r.path
		class, _ := edge.Classify(r.method, r.path)
		switch {
		case r.handler == nil:
			return fmt.Errorf("o2router: nil handler for %q", key)
		case path.Clean(r.path) != r.path || (&url.URL{Path: r.path}).EscapedPath() != r.path:
			return fmt.Errorf("o2router: expected a literal route path in %q", key)
		case class != edge.ClassPublic, r.path == "/livez", r.path == "/readyz", r.path == compactapi.Path, r.path == "/oauth2/authorize":
			return fmt.Errorf("o2router: reserved route %q", key)
		case seen[key]:
			return fmt.Errorf("o2router: duplicate route %q", key)
		}
		seen[key] = true
	}
	return nil
}

func (g *Gateway) registerPublicRoutes() error {
	if len(g.opts.routes) == 0 {
		return nil
	}
	s := g.srv
	if _, err := lib.FindPluginAs[governance.BaseGovernancePlugin](s.Config, governance.PluginName); err != nil {
		return fmt.Errorf("o2router: public routes require Bifrost governance: %w", err)
	}
	chain := []schemas.BifrostHTTPMiddleware{handlers.RegisterRequestTypeMiddleware}
	chain = append(chain, handlers.InferenceOuterMiddlewares(s.TracingMiddleware, s.CORSMiddleware)...)
	chain = append(chain, s.PrepareCommonMiddlewares()...)
	chain = append(chain, handlers.RefuseCrossOriginOnOpenInference(s.Config), handlers.TransportPreAuthInterceptorMiddleware(s.Config))
	if s.AuthMiddleware != nil {
		chain = append(chain, s.AuthMiddleware.InferenceMiddleware())
	}
	chain = append(chain, handlers.TransportInterceptorMiddleware(s.Config), g.admitPublicRoute)

	for _, r := range g.opts.routes {
		paths := s.Router.List()[r.method]
		if r.override {
			if err := r.checkOverride(paths); err != nil {
				return err
			}
		} else {
			// The dashboard's catch-all is never served on either listener.
			var match fasthttp.RequestCtx
			h, redirect := s.Router.Lookup(r.method, r.path, &match)
			if redirect || (h != nil && match.UserValue("filepath") != strings.TrimPrefix(r.path, "/")) {
				return fmt.Errorf("o2router: route %s %s conflicts with an existing route", r.method, r.path)
			}
		}
		s.Router.Mutable(r.override)
		s.Router.Handle(r.method, r.path, lib.ChainMiddlewares(r.handler, chain...))
		if r.override {
			s.Router.Mutable(false)
			// Handle appends even on replacement. Both edge tables need one entry.
			s.Router.List()[r.method] = paths
		}
	}
	return nil
}

func (g *Gateway) admitPublicRoute(next fasthttp.RequestHandler) fasthttp.RequestHandler {
	return func(ctx *fasthttp.RequestCtx) {
		cfg := g.srv.Config
		for _, name := range cfg.ClientSettings().RequiredHeaders {
			if ctx.Request.Header.Peek(name) == nil {
				handlers.SendError(ctx, fasthttp.StatusBadRequest, "missing required header: "+name)
				return
			}
		}
		// InferenceMiddleware delegates authentication to governance. A local
		// endpoint has no provider to verify a direct key, just like a relay.
		p, err := lib.FindPluginAs[governance.BaseGovernancePlugin](cfg, governance.PluginName)
		if err != nil {
			handlers.SendError(ctx, fasthttp.StatusServiceUnavailable, "governance unavailable")
			return
		}
		request, cancel := lib.ConvertToBifrostContext(ctx, cfg)
		defer finishPublicRoute(ctx, routeCancel(cancel))
		if _, denied := p.Evaluate(request, &governance.EvaluationRequest{RequestType: schemas.RelayRequest}); denied != nil {
			handlers.SendBifrostError(ctx, denied)
			return
		}
		next(ctx)
	}
}

func finishPublicRoute(ctx *fasthttp.RequestCtx, cancel routeCancel) {
	deferred, _ := ctx.UserValue(schemas.BifrostContextKeyDeferTraceCompletion).(bool)
	if !ctx.Response.IsBodyStream() || deferred {
		// A native stream already owns its transport and trace completion.
		ctx.SetUserValue(routeCancelKey{}, cancel)
		return
	}

	// The interceptor fills the slot after this handler returns. fasthttp
	// closes request values after draining the response or losing the client.
	var slot atomic.Value
	ctx.SetUserValue(schemas.BifrostContextKeyDeferTraceCompletion, true)
	ctx.SetUserValue(schemas.BifrostContextKeyTransportPostHookCompleter, &slot)
	trace, _ := ctx.UserValue(schemas.BifrostContextKeyTraceCompleter).(func([]schemas.PluginLogEntry))
	ctx.SetUserValue(routeCancelKey{}, routeCancel(func() {
		defer cancel()
		var logs []schemas.PluginLogEntry
		if post, ok := slot.Load().(func() ([]schemas.PluginLogEntry, error)); ok {
			lib.RunRecovered("stream transport post-hook completer", func() { logs, _ = post() })
		}
		if trace != nil {
			lib.RunRecovered("stream trace completer", func() { trace(logs) })
		}
	}))
}
