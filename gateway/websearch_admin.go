package gateway

import (
	"bytes"
	"encoding/json"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"sync"

	"github.com/fasthttp/router"
	"github.com/maximhq/bifrost/core/mcp"
	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/v2/bifrost-http/handlers"
	"github.com/valyala/fasthttp"
)

const webSearchKeyAliasConflictMsg = "provider key alias changes require a gateway restart while websearch is active"

type presentJSON struct {
	set bool
	raw jsontext.Value
}

func (p *presentJSON) UnmarshalJSONFrom(dec *jsontext.Decoder) error {
	val, err := dec.ReadValue()
	if err != nil {
		return err
	}
	p.set, p.raw = true, slices.Clone(val)
	return nil
}

func (p presentJSON) hasNonNull() bool {
	return p.set && !bytes.Equal(bytes.TrimSpace(p.raw), []byte("null"))
}

func unmarshalAdminObject(body []byte, dst any) error {
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return errors.New("not a JSON object")
	}
	return jsonv2.Unmarshal(trimmed, dst, jsonv2.MatchCaseInsensitiveNames(true))
}

func (g *Gateway) makeAdminRejectWithAuth() func(*fasthttp.RequestCtx, int, string) {
	var authOnce sync.Once
	var authWrap func(fasthttp.RequestHandler) fasthttp.RequestHandler
	return func(ctx *fasthttp.RequestCtx, status int, msg string) {
		reject := func(c *fasthttp.RequestCtx) { handlers.SendError(c, status, msg) }
		if g.srv != nil && g.srv.AuthMiddleware != nil {
			authOnce.Do(func() {
				setup := g.srv.AuthMiddleware.SetupLockMiddleware()
				api := g.srv.AuthMiddleware.APIMiddleware()
				authWrap = func(h fasthttp.RequestHandler) fasthttp.RequestHandler { return setup(api(h)) }
			})
			authWrap(reject)(ctx)
			return
		}
		reject(ctx)
	}
}

func wrapAdminRouterRoute(r *router.Router, method, pattern string, wrap func(fasthttp.RequestHandler) fasthttp.RequestHandler) error {
	orig, _ := r.Lookup(method, pattern, nil)
	if orig == nil {
		return fmt.Errorf("o2router: expected Bifrost admin route %s %s", method, pattern)
	}
	r.Handle(method, pattern, wrap(orig))
	// Router.Handle appends pattern to registeredPaths even when replacing
	// an existing handler; trim the duplicate so Router.List() stays clean
	// for edge.NewForSurface.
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
	if decoded, err := url.PathUnescape(raw); err == nil {
		return decoded
	}
	return raw
}

func readAdminJSONBody(ctx *fasthttp.RequestCtx, endpoint string, rejectWithAuth func(*fasthttp.RequestCtx, int, string)) ([]byte, bool) {
	if encoded(&ctx.Request.Header) || ctx.Request.IsBodyStream() {
		rejectWithAuth(ctx, fasthttp.StatusUnsupportedMediaType, "compressed or streamed request bodies are not accepted on "+endpoint+" endpoints while websearch is active")
		return nil, false
	}
	body := ctx.PostBody()
	if len(body) == 0 {
		rejectWithAuth(ctx, fasthttp.StatusBadRequest, invalidRequestPayloadMsg)
		return nil, false
	}
	return body, true
}

func (g *Gateway) wrapWebSearchAdminRoutes() error {
	if g == nil || g.webSearch == nil || g.srv == nil || g.srv.Router == nil {
		return nil
	}
	rejectWithAuth := g.makeAdminRejectWithAuth()
	mcpGuard := func(hasID, hasBody, isCompleteOAuth bool) func(*fasthttp.RequestCtx) bool {
		return func(ctx *fasthttp.RequestCtx) bool {
			return g.guardWebSearchMCPAdmin(ctx, hasID, hasBody, isCompleteOAuth, rejectWithAuth)
		}
	}
	routes := []struct {
		method, pattern string
		guard           func(*fasthttp.RequestCtx) bool
	}{
		{fasthttp.MethodPost, "/api/mcp/client", mcpGuard(false, true, false)},
		{fasthttp.MethodPut, "/api/mcp/client/{id}", mcpGuard(true, true, false)},
		{fasthttp.MethodDelete, "/api/mcp/client/{id}", mcpGuard(true, false, false)},
		{fasthttp.MethodPost, "/api/mcp/client/{id}/reconnect", mcpGuard(true, false, false)},
		{fasthttp.MethodPost, "/api/mcp/client/{id}/refresh-tools", mcpGuard(true, false, false)},
		{fasthttp.MethodPost, "/api/mcp/client/{id}/complete-oauth", mcpGuard(true, false, true)},
		{fasthttp.MethodPost, "/api/mcp/client/{id}/initiate-verification", mcpGuard(true, false, false)},
		{fasthttp.MethodPost, "/api/mcp/client/{id}/reauthorize", mcpGuard(true, false, false)},
		{fasthttp.MethodPost, "/api/mcp/client/{id}/reregister", mcpGuard(true, false, false)},
		{fasthttp.MethodPost, "/api/mcp/client/{id}/verify-headers", mcpGuard(true, false, false)},
		{fasthttp.MethodPost, "/api/mcp/client/{id}/verify-exchange", mcpGuard(true, false, false)},
		{fasthttp.MethodPost, "/api/plugins", func(ctx *fasthttp.RequestCtx) bool { return g.guardWebSearchPluginWrite(ctx, true, rejectWithAuth) }},
		{fasthttp.MethodPut, "/api/plugins/{name}", func(ctx *fasthttp.RequestCtx) bool { return g.guardWebSearchPluginWrite(ctx, false, rejectWithAuth) }},
		{fasthttp.MethodPost, providersAdminPath + "/{provider}/keys", func(ctx *fasthttp.RequestCtx) bool {
			return g.guardWebSearchProviderKeyWrite(ctx, false, rejectWithAuth)
		}},
		{fasthttp.MethodPut, providersAdminPath + "/{provider}/keys/{key_id}", func(ctx *fasthttp.RequestCtx) bool {
			return g.guardWebSearchProviderKeyWrite(ctx, true, rejectWithAuth)
		}},
	}
	r := g.srv.Router
	r.Mutable(true)
	defer r.Mutable(false)
	for _, rt := range routes {
		guard := rt.guard
		if err := wrapAdminRouterRoute(r, rt.method, rt.pattern, func(orig fasthttp.RequestHandler) fasthttp.RequestHandler {
			return func(ctx *fasthttp.RequestCtx) {
				if guard(ctx) {
					return
				}
				orig(ctx)
			}
		}); err != nil {
			return err
		}
	}
	return nil
}

func (g *Gateway) guardWebSearchMCPAdmin(ctx *fasthttp.RequestCtx, hasID, hasBody, isCompleteOAuth bool, rejectWithAuth func(*fasthttp.RequestCtx, int, string)) bool {
	if hasBody {
		if encoded(&ctx.Request.Header) || ctx.Request.IsBodyStream() {
			rejectWithAuth(ctx, fasthttp.StatusUnsupportedMediaType, "compressed or streamed request bodies are not accepted on MCP client write endpoints while websearch is active")
			return true
		}
		if reason := findReservedMCPBodyTarget(ctx.PostBody()); reason != "" {
			rejectWithAuth(ctx, fasthttp.StatusBadRequest, reason)
			return true
		}
	}
	if hasID {
		id := strings.TrimSpace(routeParamUnescaped(ctx, "id"))
		readCtx, cancel := storeReadContext()
		defer cancel()
		if g.webSearch.isReservedMCPTarget(readCtx, id, isCompleteOAuth) {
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
	var payload struct {
		ID       string `json:"id"`
		ClientID string `json:"client_id"`
		Name     string `json:"name"`
	}
	if err := unmarshalAdminObject(body, &payload); err != nil {
		return invalidRequestPayloadMsg
	}
	if mcpIdentityIsReserved(strings.TrimSpace(payload.ID), strings.TrimSpace(payload.Name)) ||
		strings.TrimSpace(payload.ClientID) == mcp.BifrostMCPClientKey {
		return fmt.Sprintf("MCP client identifier %q is reserved while websearch is active", mcp.BifrostMCPClientKey)
	}
	return ""
}

func (g *Gateway) guardWebSearchPluginWrite(ctx *fasthttp.RequestCtx, isCreate bool, rejectWithAuth func(*fasthttp.RequestCtx, int, string)) bool {
	body, ok := readAdminJSONBody(ctx, "plugin write", rejectWithAuth)
	if !ok {
		return true
	}
	var payload struct {
		Name      string                   `json:"name"`
		Enabled   bool                     `json:"enabled"`
		Placement *schemas.PluginPlacement `json:"placement"`
		Order     *int                     `json:"order"`
	}
	if err := unmarshalAdminObject(body, &payload); err != nil {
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
	placement, order := g.resolveEffectivePluginOrder(name, isCreate, payload.Placement, payload.Order)
	if isUnsafeSemanticCachePlacement(name, placement, order) {
		rejectWithAuth(ctx, fasthttp.StatusBadRequest, fmt.Sprintf("plugin %q placement cannot precede %s (builtin order %d) while websearch is active", name, webSearchCacheGuardPluginName, webSearchCacheGuardOrder))
		return true
	}
	return false
}

func (g *Gateway) resolveEffectivePluginOrder(name string, isCreate bool, placement *schemas.PluginPlacement, order *int) (*schemas.PluginPlacement, *int) {
	if isCreate || (placement != nil && order != nil) || g.hasNoConfigStore() {
		return placement, order
	}
	ctx, cancel := storeReadContext()
	defer cancel()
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

func (g *Gateway) guardWebSearchProviderKeyWrite(ctx *fasthttp.RequestCtx, isUpdate bool, rejectWithAuth func(*fasthttp.RequestCtx, int, string)) bool {
	body, ok := readAdminJSONBody(ctx, "provider key write", rejectWithAuth)
	if !ok {
		return true
	}
	var payload struct {
		Aliases presentJSON `json:"aliases"`
	}
	if err := unmarshalAdminObject(body, &payload); err != nil {
		rejectWithAuth(ctx, fasthttp.StatusBadRequest, invalidRequestPayloadMsg)
		return true
	}
	if !payload.Aliases.set {
		return false
	}
	incoming, err := decodeIncomingKeyAliases(payload.Aliases.raw)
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

func decodeIncomingKeyAliases(raw []byte) (schemas.KeyAliases, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil, nil
	}
	var aliases schemas.KeyAliases
	return aliases, jsonv2.Unmarshal(trimmed, &aliases, jsonv2.MatchCaseInsensitiveNames(true))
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
	if enc, err := json.Marshal(filtered); err == nil {
		doc["injected_tools"] = enc
		return true
	}
	return false
}

func (ws *webSearchRuntime) findForbiddenProviderWrite(body []byte, isCreate bool) (int, string) {
	if ws == nil {
		return 0, ""
	}
	var payload struct {
		InjectedTools presentJSON `json:"injected_tools"`
		Keys          presentJSON `json:"keys"`
	}
	if err := unmarshalAdminObject(body, &payload); err != nil {
		return fasthttp.StatusBadRequest, invalidRequestPayloadMsg
	}
	if payload.InjectedTools.hasNonNull() {
		if status, msg := ws.validateProviderInjectedTools(payload.InjectedTools.raw); status != 0 {
			return status, msg
		}
	}
	if isCreate && payload.Keys.hasNonNull() {
		return validateProviderCreateKeys(payload.Keys.raw)
	}
	return 0, ""
}

func (ws *webSearchRuntime) validateProviderInjectedTools(raw jsontext.Value) (int, string) {
	var tools []schemas.InjectedTool
	if err := jsonv2.Unmarshal(raw, &tools, jsonv2.MatchCaseInsensitiveNames(true)); err != nil {
		return fasthttp.StatusBadRequest, "Invalid injected tools config"
	}
	for _, it := range tools {
		if err := ws.validateOperatorInjectedTool(it); err != nil {
			return fasthttp.StatusBadRequest, err.Error()
		}
	}
	return 0, ""
}

func validateProviderCreateKeys(raw jsontext.Value) (int, string) {
	var keys []struct {
		Aliases presentJSON `json:"aliases"`
	}
	if err := jsonv2.Unmarshal(raw, &keys, jsonv2.MatchCaseInsensitiveNames(true)); err != nil {
		return fasthttp.StatusBadRequest, invalidRequestPayloadMsg
	}
	for _, k := range keys {
		if !k.Aliases.set {
			continue
		}
		aliases, err := decodeIncomingKeyAliases(k.Aliases.raw)
		if err != nil {
			return fasthttp.StatusBadRequest, "Invalid aliases payload"
		}
		if len(aliases) > 0 {
			return fasthttp.StatusConflict, webSearchKeyAliasConflictMsg
		}
	}
	return 0, ""
}
