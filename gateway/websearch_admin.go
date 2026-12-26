package gateway

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
	"sync"

	"github.com/fasthttp/router"
	"github.com/maximhq/bifrost/core/mcp"
	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/v2/bifrost-http/handlers"
	"github.com/tidwall/gjson"
	"github.com/valyala/fasthttp"
)

const webSearchKeyAliasConflictMsg = "provider key alias changes require a gateway restart while websearch is active"

type mcpAdminRouteSpec struct {
	method          string
	pattern         string
	lookup          string
	hasID           bool
	hasBody         bool
	isCompleteOAuth bool
}

var webSearchMCPAdminRoutes = []mcpAdminRouteSpec{
	{method: fasthttp.MethodPost, pattern: "/api/mcp/client", lookup: "/api/mcp/client", hasBody: true},
	{method: fasthttp.MethodPut, pattern: "/api/mcp/client/{id}", lookup: "/api/mcp/client/_", hasID: true, hasBody: true},
	{method: fasthttp.MethodDelete, pattern: "/api/mcp/client/{id}", lookup: "/api/mcp/client/_", hasID: true},
	{method: fasthttp.MethodPost, pattern: "/api/mcp/client/{id}/reconnect", lookup: "/api/mcp/client/_/reconnect", hasID: true},
	{method: fasthttp.MethodPost, pattern: "/api/mcp/client/{id}/refresh-tools", lookup: "/api/mcp/client/_/refresh-tools", hasID: true},
	{method: fasthttp.MethodPost, pattern: "/api/mcp/client/{id}/complete-oauth", lookup: "/api/mcp/client/_/complete-oauth", hasID: true, isCompleteOAuth: true},
	{method: fasthttp.MethodPost, pattern: "/api/mcp/client/{id}/initiate-verification", lookup: "/api/mcp/client/_/initiate-verification", hasID: true},
	{method: fasthttp.MethodPost, pattern: "/api/mcp/client/{id}/reauthorize", lookup: "/api/mcp/client/_/reauthorize", hasID: true},
	{method: fasthttp.MethodPost, pattern: "/api/mcp/client/{id}/reregister", lookup: "/api/mcp/client/_/reregister", hasID: true},
	{method: fasthttp.MethodPost, pattern: "/api/mcp/client/{id}/verify-headers", lookup: "/api/mcp/client/_/verify-headers", hasID: true},
	{method: fasthttp.MethodPost, pattern: "/api/mcp/client/{id}/verify-exchange", lookup: "/api/mcp/client/_/verify-exchange", hasID: true},
}

func (g *Gateway) makeAdminRejectWithAuth() func(*fasthttp.RequestCtx, int, string) {
	var authOnce sync.Once
	var authWrap func(fasthttp.RequestHandler) fasthttp.RequestHandler
	return func(ctx *fasthttp.RequestCtx, status int, msg string) {
		reject := func(c *fasthttp.RequestCtx) {
			handlers.SendError(c, status, msg)
		}
		if g.srv != nil && g.srv.AuthMiddleware != nil {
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
}

func wrapAdminRouterRoute(
	r *router.Router,
	method, pattern, lookup string,
	wrap func(fasthttp.RequestHandler) fasthttp.RequestHandler,
) error {
	orig, _ := r.Lookup(method, lookup, nil)
	if orig == nil {
		return fmt.Errorf("o2router: expected Bifrost admin route %s %s", method, pattern)
	}
	r.Handle(method, pattern, wrap(orig))
	// Router.Handle appends pattern to registeredPaths even when replacing an
	// existing handler; trim the duplicate so Router.List() stays clean.
	if paths := r.List()[method]; len(paths) > 0 && paths[len(paths)-1] == pattern {
		r.List()[method] = paths[:len(paths)-1]
	}
	return nil
}

func routeParamUnescaped(ctx *fasthttp.RequestCtx, key string) string {
	raw, ok := ctx.UserValue(key).(string)
	if !ok || raw == "" {
		return ""
	}
	decoded, err := url.PathUnescape(raw)
	if err != nil {
		return raw
	}
	return decoded
}

func (g *Gateway) wrapWebSearchAdminRoutes() error {
	if g == nil || g.webSearch == nil || g.srv == nil || g.srv.Router == nil {
		return nil
	}
	rejectWithAuth := g.makeAdminRejectWithAuth()
	r := g.srv.Router
	r.Mutable(true)
	defer r.Mutable(false)

	if err := g.wrapWebSearchMCPRoutes(r, rejectWithAuth); err != nil {
		return err
	}
	if err := g.wrapWebSearchPluginRoutes(r, rejectWithAuth); err != nil {
		return err
	}
	if err := g.wrapWebSearchProviderKeyRoutes(r, rejectWithAuth); err != nil {
		return err
	}
	return g.wrapWebSearchProviderReadRoutes(r)
}

func (g *Gateway) wrapWebSearchMCPRoutes(
	r *router.Router,
	rejectWithAuth func(*fasthttp.RequestCtx, int, string),
) error {
	for _, spec := range webSearchMCPAdminRoutes {
		s := spec
		err := wrapAdminRouterRoute(r, s.method, s.pattern, s.lookup, func(orig fasthttp.RequestHandler) fasthttp.RequestHandler {
			return func(ctx *fasthttp.RequestCtx) {
				if g.guardWebSearchMCPAdmin(ctx, s, rejectWithAuth) {
					return
				}
				orig(ctx)
			}
		})
		if err != nil {
			return err
		}
	}
	return nil
}

func (g *Gateway) guardWebSearchMCPAdmin(
	ctx *fasthttp.RequestCtx,
	spec mcpAdminRouteSpec,
	rejectWithAuth func(*fasthttp.RequestCtx, int, string),
) bool {
	if spec.hasBody {
		if encoded(&ctx.Request.Header) || ctx.Request.IsBodyStream() {
			rejectWithAuth(ctx, fasthttp.StatusUnsupportedMediaType, "compressed or streamed request bodies are not accepted on MCP client write endpoints while websearch is active")
			return true
		}
		if reason := findReservedMCPBodyTarget(ctx.PostBody()); reason != "" {
			rejectWithAuth(ctx, fasthttp.StatusBadRequest, reason)
			return true
		}
	}
	if spec.hasID {
		id := strings.TrimSpace(routeParamUnescaped(ctx, "id"))
		if g.isReservedMCPAdminTarget(ctx, id, spec.isCompleteOAuth) {
			rejectWithAuth(ctx, fasthttp.StatusBadRequest, fmt.Sprintf("MCP client identifier %q is reserved while websearch is active", mcp.BifrostMCPClientKey))
			return true
		}
	}
	return false
}

func findReservedMCPBodyTarget(body []byte) string {
	if len(body) == 0 {
		return ""
	}
	if !gjson.ValidBytes(body) {
		return invalidRequestPayloadMsg
	}
	root := gjson.ParseBytes(body)
	if !root.IsObject() {
		return invalidRequestPayloadMsg
	}
	var reason string
	root.ForEach(func(k, v gjson.Result) bool {
		if v.Type != gjson.String {
			return true
		}
		key := k.String()
		if (strings.EqualFold(key, "id") || strings.EqualFold(key, "client_id") || strings.EqualFold(key, "name")) &&
			strings.TrimSpace(v.String()) == mcp.BifrostMCPClientKey {
			reason = fmt.Sprintf("MCP client identifier %q is reserved while websearch is active", mcp.BifrostMCPClientKey)
			return false
		}
		return true
	})
	return reason
}

func (g *Gateway) isReservedMCPAdminTarget(ctx context.Context, id string, isCompleteOAuth bool) bool {
	if id == "" {
		return false
	}
	if id == mcp.BifrostMCPClientKey || g.isReservedMCPInLiveStore(id) {
		return true
	}
	if g.hasNoConfigStore() {
		return false
	}
	return g.isReservedMCPInConfigStore(ctx, id, isCompleteOAuth)
}

func (g *Gateway) isReservedMCPInLiveStore(id string) bool {
	if g.srv == nil || g.srv.Config == nil || g.srv.Config.LiveStore == nil {
		return false
	}
	rec, ok := g.srv.Config.LiveStore.Collections.MCPClients.Get(id)
	return ok && mcpIdentityIsReserved(rec.Config.ID, rec.Config.Name)
}

func (g *Gateway) isReservedMCPInConfigStore(ctx context.Context, id string, isCompleteOAuth bool) bool {
	store := g.srv.Config.ConfigStore
	if row, err := store.GetMCPClientByID(ctx, id); err == nil && row != nil && mcpIdentityIsReserved(row.ClientID, row.Name) {
		return true
	}
	if !isCompleteOAuth {
		return false
	}
	if oauthCfg, err := store.GetOauthConfigByID(ctx, id); err == nil && oauthCfg != nil &&
		oauthCfg.MCPClientConfigJSON != nil && oauthConfigTargetsReservedMCP(*oauthCfg.MCPClientConfigJSON) {
		return true
	}
	byOAuth, err := store.GetMCPClientByOauthConfigID(ctx, id)
	return err == nil && byOAuth != nil && mcpIdentityIsReserved(byOAuth.ClientID, byOAuth.Name)
}

func (g *Gateway) wrapWebSearchPluginRoutes(
	r *router.Router,
	rejectWithAuth func(*fasthttp.RequestCtx, int, string),
) error {
	specs := []struct {
		method   string
		pattern  string
		lookup   string
		isCreate bool
	}{
		{method: fasthttp.MethodPost, pattern: "/api/plugins", lookup: "/api/plugins", isCreate: true},
		{method: fasthttp.MethodPut, pattern: "/api/plugins/{name}", lookup: "/api/plugins/_", isCreate: false},
	}
	for _, spec := range specs {
		isCreate := spec.isCreate
		err := wrapAdminRouterRoute(r, spec.method, spec.pattern, spec.lookup, func(orig fasthttp.RequestHandler) fasthttp.RequestHandler {
			return func(ctx *fasthttp.RequestCtx) {
				if g.guardWebSearchPluginWrite(ctx, isCreate, rejectWithAuth) {
					return
				}
				orig(ctx)
			}
		})
		if err != nil {
			return err
		}
	}
	return nil
}

func (g *Gateway) guardWebSearchPluginWrite(
	ctx *fasthttp.RequestCtx,
	isCreate bool,
	rejectWithAuth func(*fasthttp.RequestCtx, int, string),
) bool {
	if encoded(&ctx.Request.Header) || ctx.Request.IsBodyStream() {
		rejectWithAuth(ctx, fasthttp.StatusUnsupportedMediaType, "compressed or streamed request bodies are not accepted on plugin write endpoints while websearch is active")
		return true
	}
	body := ctx.PostBody()
	if len(body) == 0 || !gjson.ValidBytes(body) {
		rejectWithAuth(ctx, fasthttp.StatusBadRequest, invalidRequestPayloadMsg)
		return true
	}
	var payload struct {
		Name      string                   `json:"name"`
		Enabled   bool                     `json:"enabled"`
		Placement *schemas.PluginPlacement `json:"placement"`
		Order     *int                     `json:"order"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		rejectWithAuth(ctx, fasthttp.StatusBadRequest, invalidRequestPayloadMsg)
		return true
	}
	name := strings.TrimSpace(payload.Name)
	if !isCreate {
		name = strings.TrimSpace(routeParamUnescaped(ctx, "name"))
	}
	if !payload.Enabled || name == "" {
		return false
	}
	placement, order := g.resolveEffectivePluginOrder(ctx, name, isCreate, payload.Placement, payload.Order)
	if isUnsafeSemanticCachePlacement(name, placement, order) {
		rejectWithAuth(ctx, fasthttp.StatusBadRequest, fmt.Sprintf("plugin %q placement cannot precede %s (builtin order %d) while websearch is active", name, webSearchCacheGuardPluginName, webSearchCacheGuardOrder))
		return true
	}
	return false
}

func (g *Gateway) resolveEffectivePluginOrder(
	ctx context.Context,
	name string,
	isCreate bool,
	placement *schemas.PluginPlacement,
	order *int,
) (*schemas.PluginPlacement, *int) {
	if isCreate || (placement != nil && order != nil) || g.hasNoConfigStore() {
		return placement, order
	}
	existing, err := g.srv.Config.ConfigStore.GetPlugin(ctx, name)
	if err != nil || existing == nil {
		return placement, order
	}
	if placement == nil {
		placement = existing.Placement
	}
	if order == nil {
		order = existing.Order
	}
	return placement, order
}

func (g *Gateway) wrapWebSearchProviderKeyRoutes(
	r *router.Router,
	rejectWithAuth func(*fasthttp.RequestCtx, int, string),
) error {
	specs := []struct {
		method   string
		pattern  string
		lookup   string
		isUpdate bool
	}{
		{method: fasthttp.MethodPost, pattern: providersAdminPath + "/{provider}/keys", lookup: providersAdminPath + "/_/keys", isUpdate: false},
		{method: fasthttp.MethodPut, pattern: providersAdminPath + "/{provider}/keys/{key_id}", lookup: providersAdminPath + "/_/keys/_", isUpdate: true},
	}
	for _, spec := range specs {
		isUpdate := spec.isUpdate
		err := wrapAdminRouterRoute(r, spec.method, spec.pattern, spec.lookup, func(orig fasthttp.RequestHandler) fasthttp.RequestHandler {
			return func(ctx *fasthttp.RequestCtx) {
				if g.guardWebSearchProviderKeyWrite(ctx, isUpdate, rejectWithAuth) {
					return
				}
				orig(ctx)
			}
		})
		if err != nil {
			return err
		}
	}
	return nil
}

func (g *Gateway) guardWebSearchProviderKeyWrite(
	ctx *fasthttp.RequestCtx,
	isUpdate bool,
	rejectWithAuth func(*fasthttp.RequestCtx, int, string),
) bool {
	if encoded(&ctx.Request.Header) || ctx.Request.IsBodyStream() {
		rejectWithAuth(ctx, fasthttp.StatusUnsupportedMediaType, "compressed or streamed request bodies are not accepted on provider key write endpoints while websearch is active")
		return true
	}
	body := ctx.PostBody()
	if len(body) == 0 || !gjson.ValidBytes(body) {
		rejectWithAuth(ctx, fasthttp.StatusBadRequest, invalidRequestPayloadMsg)
		return true
	}
	rawAliases, hasAliases, errMsg := extractKeyAliasesField(body)
	if errMsg != "" {
		rejectWithAuth(ctx, fasthttp.StatusBadRequest, errMsg)
		return true
	}
	if !hasAliases {
		return false
	}
	incoming, err := decodeIncomingKeyAliases(rawAliases)
	if err != nil {
		rejectWithAuth(ctx, fasthttp.StatusBadRequest, "Invalid aliases payload")
		return true
	}
	if !isUpdate {
		if len(incoming) > 0 {
			rejectWithAuth(ctx, fasthttp.StatusConflict, webSearchKeyAliasConflictMsg)
			return true
		}
		return false
	}
	provider := schemas.ModelProvider(providerFromRouteCtx(ctx))
	keyID := routeParamUnescaped(ctx, "key_id")
	bootAliases, _ := g.webSearch.bootAliasesForKey(provider, keyID)
	if !keyAliasesEqual(incoming, bootAliases) && !keyAliasesEqual(incoming, redactKeyAliases(bootAliases)) {
		rejectWithAuth(ctx, fasthttp.StatusConflict, webSearchKeyAliasConflictMsg)
		return true
	}
	return false
}

func extractKeyAliasesField(body []byte) (string, bool, string) {
	root := gjson.ParseBytes(body)
	if !root.IsObject() {
		return "", false, invalidRequestPayloadMsg
	}
	var raw string
	var found bool
	root.ForEach(func(k, v gjson.Result) bool {
		if strings.EqualFold(k.String(), "aliases") {
			raw = v.Raw
			found = true
			return false
		}
		return true
	})
	return raw, found, ""
}

func decodeIncomingKeyAliases(raw string) (schemas.KeyAliases, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed == "null" {
		return nil, nil
	}
	var aliases schemas.KeyAliases
	if err := json.Unmarshal([]byte(trimmed), &aliases); err != nil {
		return nil, err
	}
	return aliases, nil
}

func redactKeyAliases(src schemas.KeyAliases) schemas.KeyAliases {
	if len(src) == 0 {
		return nil
	}
	out := make(schemas.KeyAliases, len(src))
	for k, v := range src {
		out[k] = v.Redacted()
	}
	return out
}

func (g *Gateway) wrapWebSearchProviderReadRoutes(r *router.Router) error {
	if err := wrapAdminRouterRoute(r, fasthttp.MethodGet, providersAdminPath, providersAdminPath, func(orig fasthttp.RequestHandler) fasthttp.RequestHandler {
		return func(ctx *fasthttp.RequestCtx) {
			orig(ctx)
			status := ctx.Response.StatusCode()
			if status >= fasthttp.StatusOK && status < fasthttp.StatusMultipleChoices {
				g.stripSyntheticToolsFromListProvidersResponse(ctx)
			}
		}
	}); err != nil {
		return err
	}
	return wrapAdminRouterRoute(r, fasthttp.MethodGet, providersAdminPath+"/{provider}", providersAdminPath+"/_", func(orig fasthttp.RequestHandler) fasthttp.RequestHandler {
		return func(ctx *fasthttp.RequestCtx) {
			orig(ctx)
			status := ctx.Response.StatusCode()
			if status >= fasthttp.StatusOK && status < fasthttp.StatusMultipleChoices {
				g.stripSyntheticToolsFromSingleProviderResponse(ctx)
			}
		}
	})
}

func (g *Gateway) stripSyntheticToolsFromSingleProviderResponse(ctx *fasthttp.RequestCtx) {
	body := ctx.Response.Body()
	if len(body) == 0 || g.webSearch == nil {
		return
	}
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(body, &doc); err != nil {
		return
	}
	if !g.webSearch.stripSyntheticToolsFromDoc(doc) {
		return
	}
	if encoded, err := json.Marshal(doc); err == nil {
		ctx.SetBody(append(encoded, '\n'))
	}
}

func (g *Gateway) stripSyntheticToolsFromListProvidersResponse(ctx *fasthttp.RequestCtx) {
	body := ctx.Response.Body()
	if len(body) == 0 || g.webSearch == nil {
		return
	}
	var wrapper map[string]json.RawMessage
	if err := json.Unmarshal(body, &wrapper); err != nil {
		return
	}
	rawProviders, ok := wrapper["providers"]
	if !ok {
		return
	}
	var docs []map[string]json.RawMessage
	if err := json.Unmarshal(rawProviders, &docs); err != nil {
		return
	}
	changed := false
	for _, doc := range docs {
		if g.webSearch.stripSyntheticToolsFromDoc(doc) {
			changed = true
		}
	}
	if !changed {
		return
	}
	encProviders, err := json.Marshal(docs)
	if err != nil {
		return
	}
	wrapper["providers"] = encProviders
	if encoded, err := json.Marshal(wrapper); err == nil {
		ctx.SetBody(append(encoded, '\n'))
	}
}

func (ws *webSearchRuntime) stripSyntheticInjectedTools(tools []schemas.InjectedTool) ([]schemas.InjectedTool, bool) {
	if ws == nil || len(tools) == 0 {
		return tools, false
	}
	changed := false
	out := make([]schemas.InjectedTool, 0, len(tools))
	for _, it := range tools {
		if ws.isSyntheticInjectedTool(it) {
			changed = true
			continue
		}
		out = append(out, it)
	}
	return out, changed
}

func (ws *webSearchRuntime) stripSyntheticToolsFromDoc(doc map[string]json.RawMessage) bool {
	if ws == nil || doc == nil {
		return false
	}
	raw, ok := doc["injected_tools"]
	if !ok || len(raw) == 0 {
		return false
	}
	var tools []schemas.InjectedTool
	if err := json.Unmarshal(raw, &tools); err != nil {
		return false
	}
	filtered, changed := ws.stripSyntheticInjectedTools(tools)
	if !changed {
		return false
	}
	if len(filtered) == 0 {
		delete(doc, "injected_tools")
		return true
	}
	enc, err := json.Marshal(filtered)
	if err != nil {
		return false
	}
	doc["injected_tools"] = enc
	return true
}

func (ws *webSearchRuntime) findForbiddenProviderWrite(body []byte, isCreate bool) (int, string) {
	if ws == nil {
		return 0, ""
	}
	if len(body) == 0 || !gjson.ValidBytes(body) {
		return fasthttp.StatusBadRequest, invalidRequestPayloadMsg
	}
	root := gjson.ParseBytes(body)
	if !root.IsObject() {
		return fasthttp.StatusBadRequest, invalidRequestPayloadMsg
	}
	hasCodeMode := ws.bridge != nil && ws.bridge.HasCodeModeMCPClients()
	var status int
	var reason string
	root.ForEach(func(k, v gjson.Result) bool {
		key := k.String()
		switch {
		case strings.EqualFold(key, "injected_tools") && v.IsArray():
			status, reason = ws.checkInjectedToolsArray(v.Raw, hasCodeMode)
		case isCreate && strings.EqualFold(key, "keys") && v.IsArray():
			if keysHaveNonEmptyAliases(v) {
				status = fasthttp.StatusConflict
				reason = webSearchKeyAliasConflictMsg
			}
		}
		return reason == ""
	})
	return status, reason
}

func (ws *webSearchRuntime) checkInjectedToolsArray(raw string, hasCodeMode bool) (int, string) {
	var tools []schemas.InjectedTool
	if err := json.Unmarshal([]byte(raw), &tools); err != nil {
		return fasthttp.StatusBadRequest, "Invalid injected tools config"
	}
	for _, it := range tools {
		if err := ws.validateOperatorInjectedTool(it, hasCodeMode); err != nil {
			return fasthttp.StatusBadRequest, err.Error()
		}
	}
	return 0, ""
}

func keysHaveNonEmptyAliases(keys gjson.Result) bool {
	found := false
	keys.ForEach(func(_, elem gjson.Result) bool {
		if !elem.IsObject() {
			return true
		}
		elem.ForEach(func(ek, ev gjson.Result) bool {
			if strings.EqualFold(ek.String(), "aliases") && ev.IsObject() {
				if aliases, err := decodeIncomingKeyAliases(ev.Raw); err == nil && len(aliases) > 0 {
					found = true
					return false
				}
			}
			return true
		})
		return !found
	})
	return found
}
