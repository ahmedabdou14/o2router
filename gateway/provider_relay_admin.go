package gateway

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
	"sync"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/framework/configstore"
	"github.com/maximhq/bifrost/transports/v2/bifrost-http/handlers"
	"github.com/maximhq/bifrost/transports/v2/bifrost-http/lib"
	"github.com/tidwall/gjson"
	"github.com/valyala/fasthttp"

	"github.com/ahmedabdou14/o2router/internal/providerrelay"
)

type providerAdminRouteKind int

const (
	providerRouteCreate providerAdminRouteKind = iota + 1
	providerRouteUpdate
	providerRouteDelete
)

type providerAdminRouteSpec struct {
	method  string
	pattern string
	lookup  string
	kind    providerAdminRouteKind
}

const providersAdminPath = "/api/providers"

var providerAdminRoutes = []providerAdminRouteSpec{
	{method: fasthttp.MethodPost, pattern: providersAdminPath, lookup: providersAdminPath, kind: providerRouteCreate},
	{method: fasthttp.MethodPut, pattern: providersAdminPath + "/{provider}", lookup: providersAdminPath + "/_", kind: providerRouteUpdate},
	{method: fasthttp.MethodDelete, pattern: providersAdminPath + "/{provider}", lookup: providersAdminPath + "/_", kind: providerRouteDelete},
}

// wrapProviderRelayAdminRoutes wraps Bifrost's three mutating /api/providers
// routes on g.srv.Router so internal loopback relay URLs, forced max_retries
// overrides, and X-O2Router-Relay-* headers never leak into admin responses,
// audit snapshots, or persisted ConfigStore rows. GET /api/providers[/{provider}]
// reads ConfigStore directly (and answers 503 without one), so it never reads
// the rewritten LiveStore record.
//
// Wrapping inside g.srv.Router (rather than outside ServerRootHandler) runs
// after RequestBodyMiddleware, BasePathRootHandler, SecurityHeadersMiddleware,
// CORSMiddleware, RecoveryMiddleware, and RequestDecompressionMiddleware, stays
// inside auditLog.wrap and clusterSync.wrap, and covers BifrostMCP (/v1/mcp)
// calls dispatched through s.Server.Handler.
func (g *Gateway) wrapProviderRelayAdminRoutes() error {
	if g == nil || g.providerRelay == nil || g.srv == nil || g.srv.Router == nil {
		return nil
	}

	var authOnce sync.Once
	var authWrap func(fasthttp.RequestHandler) fasthttp.RequestHandler
	rejectWithAuth := func(ctx *fasthttp.RequestCtx, status int, msg string) {
		reject := func(c *fasthttp.RequestCtx) {
			handlers.SendError(c, status, msg)
		}
		if g.srv.AuthMiddleware != nil {
			authOnce.Do(func() {
				setup := g.srv.AuthMiddleware.SetupLockMiddleware()
				api := g.srv.AuthMiddleware.APIMiddleware()
				authWrap = func(h fasthttp.RequestHandler) fasthttp.RequestHandler {
					return setup(api(h))
				}
			})
			authWrap(reject)(ctx)
			return
		}
		reject(ctx)
	}

	// Serialize provider mutations from pre-read through post-response/audit
	// sanitization so an overlapping DELETE or concurrent PUT cannot remove or
	// swap the stored row before sanitization finishes.
	var writeMu sync.Mutex

	r := g.srv.Router
	r.Mutable(true)
	defer r.Mutable(false)

	for _, spec := range providerAdminRoutes {
		orig, _ := r.Lookup(spec.method, spec.lookup, nil)
		if orig == nil {
			return fmt.Errorf("o2router: provider_relay: expected Bifrost admin route %s %s", spec.method, spec.pattern)
		}
		wrapped := g.wrapProviderAdminRoute(spec.kind, orig, &writeMu, rejectWithAuth)
		r.Handle(spec.method, spec.pattern, wrapped)
		// Router.Handle appends pattern to registeredPaths even when replacing
		// an existing handler; trim the duplicate so Router.List() stays clean
		// for edge.NewForSurface.
		if paths := r.List()[spec.method]; len(paths) > 0 && paths[len(paths)-1] == spec.pattern {
			r.List()[spec.method] = paths[:len(paths)-1]
		}
	}
	return nil
}

func (g *Gateway) wrapProviderAdminRoute(
	kind providerAdminRouteKind,
	orig fasthttp.RequestHandler,
	writeMu *sync.Mutex,
	rejectWithAuth func(*fasthttp.RequestCtx, int, string),
) fasthttp.RequestHandler {
	return func(ctx *fasthttp.RequestCtx) {
		if (kind == providerRouteCreate || kind == providerRouteUpdate) && g.guardProviderAdminWrite(ctx, rejectWithAuth) {
			return
		}

		writeMu.Lock()
		defer writeMu.Unlock()

		var deleteProvider string
		var deleteBefore *configstore.ProviderConfig
		if kind == providerRouteDelete {
			deleteProvider = providerFromRouteCtx(ctx)
			// Snapshot from the in-memory original map before auth so an
			// unauthenticated DELETE never queries ConfigStore, while a
			// committed DELETE still gets the pre-rewrite config before
			// RemoveProvider clears it.
			deleteBefore = g.providerRelay.originalConfig(deleteProvider)
		}

		orig(ctx)

		status := ctx.Response.StatusCode()
		if status >= fasthttp.StatusOK && status < fasthttp.StatusMultipleChoices {
			g.sanitizeProviderAdminSuccess(ctx, kind, deleteProvider, deleteBefore)
		}
	}
}

func (g *Gateway) guardProviderAdminWrite(
	ctx *fasthttp.RequestCtx,
	rejectWithAuth func(*fasthttp.RequestCtx, int, string),
) bool {
	if g.hasNoConfigStore() {
		return false
	}
	if encoded(&ctx.Request.Header) || ctx.Request.IsBodyStream() {
		rejectWithAuth(ctx, fasthttp.StatusUnsupportedMediaType, "compressed or streamed request bodies are not accepted on provider write endpoints while provider_relay is enabled")
		return true
	}
	if reason := findForbiddenRelayWrite(ctx.PostBody(), g.providerRelay.relay); reason != "" {
		rejectWithAuth(ctx, fasthttp.StatusBadRequest, reason)
		return true
	}
	return false
}

func (g *Gateway) sanitizeProviderAdminSuccess(
	ctx *fasthttp.RequestCtx,
	kind providerAdminRouteKind,
	deleteProvider string,
	deleteBefore *configstore.ProviderConfig,
) {
	switch kind {
	case providerRouteCreate, providerRouteUpdate:
		name, clean := g.sanitizeSingleProviderResponse(ctx)
		if name != "" && clean != nil {
			sanitizeProviderAuditChanges(ctx, name, clean, nil)
		}
	case providerRouteDelete:
		if deleteProvider != "" && deleteBefore != nil {
			sanitizeProviderAuditChanges(ctx, deleteProvider, nil, deleteBefore)
		}
	}
}

func providerFromRouteCtx(ctx *fasthttp.RequestCtx) string {
	raw, ok := ctx.UserValue("provider").(string)
	if !ok || raw == "" {
		return ""
	}
	decoded, err := url.PathUnescape(raw)
	if err != nil {
		return ""
	}
	return decoded
}

func (g *Gateway) hasNoConfigStore() bool {
	return g == nil || g.srv == nil || g.srv.Config == nil || g.srv.Config.ConfigStore == nil
}

func (g *Gateway) cleanProviderConfig(ctx context.Context, name string) *configstore.ProviderConfig {
	if g == nil || name == "" {
		return nil
	}
	if !g.hasNoConfigStore() {
		stored, err := g.srv.Config.ConfigStore.GetProviderConfig(ctx, schemas.ModelProvider(name))
		if err == nil && stored != nil {
			return stored.Redacted()
		}
	}
	if g.providerRelay != nil {
		return g.providerRelay.originalConfig(name)
	}
	return nil
}

func (g *Gateway) sanitizeSingleProviderResponse(ctx *fasthttp.RequestCtx) (string, *configstore.ProviderConfig) {
	body := ctx.Response.Body()
	if len(body) == 0 {
		return "", nil
	}
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(body, &doc); err != nil {
		return "", nil
	}
	name, clean, changed := g.sanitizeProviderDoc(ctx, doc)
	if !changed {
		return name, clean
	}
	encoded, err := json.Marshal(doc)
	if err != nil {
		return name, clean
	}
	ctx.SetBody(append(encoded, '\n'))
	return name, clean
}

func (g *Gateway) sanitizeProviderDoc(
	ctx context.Context,
	doc map[string]json.RawMessage,
) (string, *configstore.ProviderConfig, bool) {
	rawName, ok := doc["name"]
	if !ok {
		return "", nil, false
	}
	var name string
	if err := json.Unmarshal(rawName, &name); err != nil || name == "" {
		return "", nil, false
	}
	clean := g.cleanProviderConfig(ctx, name)
	if clean == nil {
		return name, nil, false
	}
	if err := applyCleanFieldsToProviderDoc(doc, clean); err != nil {
		return name, clean, false
	}
	return name, clean, true
}

func applyCleanFieldsToProviderDoc(doc map[string]json.RawMessage, clean *configstore.ProviderConfig) error {
	netCfg := schemas.DefaultNetworkConfig
	if clean.NetworkConfig != nil {
		netCfg = *clean.NetworkConfig
	}
	rawNet, err := json.Marshal(handlers.ProviderNetworkConfigResponse{NetworkConfig: netCfg})
	if err != nil {
		return err
	}
	doc["network_config"] = rawNet

	rawProxy, err := json.Marshal(clean.ProxyConfig)
	if err != nil {
		return err
	}
	doc["proxy_config"] = rawProxy

	if clean.CustomProviderConfig != nil {
		rawCustom, err := json.Marshal(clean.CustomProviderConfig)
		if err != nil {
			return err
		}
		doc["custom_provider_config"] = rawCustom
	} else {
		delete(doc, "custom_provider_config")
	}
	return nil
}

func sanitizeProviderAuditChanges(
	ctx *fasthttp.RequestCtx,
	name string,
	cleanAfter, cleanBefore *configstore.ProviderConfig,
) {
	changes, ok := ctx.UserValue(configstore.AuditChangesUserValueKey).([]configstore.AuditChange)
	if !ok || len(changes) == 0 {
		return
	}
	updated := false
	for i := range changes {
		if changes[i].TargetType != "provider" || changes[i].TargetID != name {
			continue
		}
		switch changes[i].EventName {
		case "provider.created", "provider.updated":
			if cleanAfter != nil {
				changes[i].After = lib.AuditSnapshot(cleanAfter, "keys")
				updated = true
			}
		case "provider.deleted":
			if cleanBefore != nil {
				changes[i].Before = lib.AuditSnapshot(cleanBefore, "keys")
				updated = true
			}
		}
	}
	if updated {
		ctx.SetUserValue(configstore.AuditChangesUserValueKey, changes)
	}
}

func findForbiddenRelayWrite(body []byte, relay *providerrelay.Relay) string {
	if relay == nil {
		return ""
	}
	// Reject non-RFC-8259 payloads (including raw control bytes inside strings
	// that sonic accepts while gjson rejects) so malformed JSON cannot slip
	// relay URLs or reserved headers past the write guard.
	if len(body) == 0 || !gjson.ValidBytes(body) {
		return "Invalid request payload"
	}
	root := gjson.ParseBytes(body)
	if !root.IsObject() {
		return "Invalid request payload"
	}
	var reason string
	root.ForEach(func(k, v gjson.Result) bool {
		switch {
		case strings.EqualFold(k.String(), "network_config") && v.IsObject():
			reason = findForbiddenNetworkConfig(v, relay)
		case strings.EqualFold(k.String(), "custom_provider_config") && v.IsObject():
			reason = findForbiddenCustomConfig(v, relay)
		}
		return reason == ""
	})
	return reason
}

func findForbiddenNetworkConfig(obj gjson.Result, relay *providerrelay.Relay) string {
	var reason string
	obj.ForEach(func(k, v gjson.Result) bool {
		switch {
		case strings.EqualFold(k.String(), "base_url") && v.Type == gjson.String:
			if relay.IsSelfURL(v.String()) {
				reason = "network_config.base_url must not point to the provider_relay loopback listener"
			}
		case strings.EqualFold(k.String(), "extra_headers") && v.IsObject():
			v.ForEach(func(hk, _ gjson.Result) bool {
				if providerrelay.HasRelayHeaderPrefix(strings.TrimSpace(hk.String())) {
					reason = "network_config.extra_headers must not include reserved X-O2Router-Relay-* headers"
					return false
				}
				return true
			})
		}
		return reason == ""
	})
	return reason
}

func findForbiddenCustomConfig(obj gjson.Result, relay *providerrelay.Relay) string {
	var reason string
	obj.ForEach(func(k, v gjson.Result) bool {
		if strings.EqualFold(k.String(), "request_path_overrides") && v.IsObject() {
			v.ForEach(func(_, ov gjson.Result) bool {
				if ov.Type == gjson.String && relay.IsSelfURL(ov.String()) {
					reason = "custom_provider_config.request_path_overrides must not point to the provider_relay loopback listener"
					return false
				}
				return true
			})
		}
		return reason == ""
	})
	return reason
}
