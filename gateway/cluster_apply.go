package gateway

import (
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/framework/configstore"
	"github.com/maximhq/bifrost/framework/configstore/tables"
	"github.com/maximhq/bifrost/framework/livestore"
	"github.com/maximhq/bifrost/framework/livestore/registry"
	"github.com/maximhq/bifrost/transports/v2/bifrost-http/handlers"
	"github.com/maximhq/bifrost/transports/v2/bifrost-http/lib"
	bifrostserver "github.com/maximhq/bifrost/transports/v2/bifrost-http/server"

	"github.com/ahmedabdou14/o2router/cluster"
)

// applier replays one kind of config change on this node.
type applier func(s *clusterSync, ctx context.Context, ev cluster.Event) error

// eventRef carries the IDs and flags a peer needs that an AuditChange keeps
// outside TargetID. It never carries names, values or snapshots.
type eventRef struct {
	Provider        string `json:"provider,omitempty"`
	VirtualKeyID    string `json:"virtual_key_id,omitempty"`
	MCPClientID     string `json:"mcp_client_id,omitempty"`
	ClientIDChanged bool   `json:"client_id_changed,omitempty"`
}

func refOf(ev cluster.Event) eventRef {
	var r eventRef
	_ = json.Unmarshal(ev.Payload, &r)
	return r
}

// configAppliers maps each Bifrost AuditChange target type that changes a
// node's memory to how a peer replays it, through Bifrost's own reload and
// remove methods. Target types missing here change only stores every node
// reads on demand, so they are not published.
var configAppliers = map[string]applier{
	"virtual_key":  entity(row((*server).ReloadVirtualKey), (*server).RemoveVirtualKey),
	"team":         applyTeam,
	"customer":     applyCustomer,
	"model_config": applyModelConfig,
	// Provider governance is a provider-scoped model config the event does not
	// name, so every model config is converged.
	"provider_governance": func(s *clusterSync, ctx context.Context, _ cluster.Event) error { return s.resyncModelConfigs(ctx) },
	"routing_rule":        entity((*server).ReloadRoutingRule, (*server).RemoveRoutingRule),
	"webhook":             entity((*server).ReloadWebhookEndpoint, (*server).RemoveWebhookEndpoint),
	"virtual_mcp":         (*clusterSync).applyVirtualMCP,
	"model_router":        (*clusterSync).applyModelRouter,
	"complexity_analyzer_config": func(s *clusterSync, ctx context.Context, _ cluster.Event) error {
		return s.srv.ReloadComplexityAnalyzerConfig(ctx, peerRefresh...)
	},
	"provider": func(s *clusterSync, ctx context.Context, ev cluster.Event) error {
		p := schemas.ModelProvider(ev.TargetID)
		from := since(s, providerKey(p), s.providerState(p))
		return s.settle(providerKey(p), from, s.applyProvider(ctx, p, deleted(ev)))
	},
	"provider_key":     (*clusterSync).applyProviderKey,
	"config":           syncClientConfig,
	"framework_config": syncFrameworkConfig,
	"auth_config": func(s *clusterSync, ctx context.Context, _ cluster.Event) error {
		return s.resyncAuthConfig(ctx)
	},
	"proxy_config": syncProxyConfig,
	"pricing":      (*clusterSync).reloadPricing,
	"model_catalog": func(s *clusterSync, ctx context.Context, _ cluster.Event) error {
		if s.srv.Config.ModelCatalog == nil {
			return nil
		}
		return s.srv.Config.ModelCatalog.ReloadPricing(ctx)
	},
	"pricing_override": entity(func(srv *server, ctx context.Context, id string, opts ...livestore.RefreshOption) error {
		return srv.UpsertPricingOverride(ctx, &tables.TablePricingOverride{ID: id}, opts...)
	}, (*server).DeletePricingOverride),
	"datasheet_override": func(s *clusterSync, ctx context.Context, _ cluster.Event) error {
		if s.srv.Config.ModelCatalog == nil {
			return nil
		}
		return s.srv.Config.ModelCatalog.ReloadDatasheetOverrides(ctx)
	},
	"plugin":         (*clusterSync).applyPlugin,
	"prompt":         reloadPrompts,
	"prompt_folder":  reloadPrompts,
	"prompt_version": reloadPrompts,
	// A commit creates a version.
	"prompt_session": reloadPrompts,
	"feature_flag":   (*clusterSync).applyFeatureFlag,
	"user_agent_mapping": func(s *clusterSync, ctx context.Context, _ cluster.Event) error {
		return s.srv.ReloadUserAgentMappings(ctx)
	},
	"notification":          (*clusterSync).applyNotification,
	"mcp_client":            (*clusterSync).applyMCPClient,
	"mcp_header_credential": (*clusterSync).applyMCPCredential,
	"mcp_session":           (*clusterSync).applyMCPCredential,
	"oauth_config": func(s *clusterSync, ctx context.Context, ev cluster.Event) error {
		// The revoked tokens are named by ID only on the node that revoked
		// them, so evict by the client that uses this OAuth config.
		client, err := s.srv.Config.ConfigStore.GetMCPClientByOauthConfigID(ctx, ev.TargetID)
		if err != nil || client == nil {
			return s.resyncMCPCaches(ctx)
		}
		s.srv.EvictOauthTokenCacheByMCPClient(ctx, client.ClientID)
		return nil
	},
	"agent": func(s *clusterSync, ctx context.Context, ev cluster.Event) error {
		h := s.srv.AgentGatewayHandler
		switch {
		case h == nil:
			return nil
		case deleted(ev):
			return h.RemoveRegistration(ctx, ev.TargetID)
		}
		return h.ReloadRegistration(ctx, ev.TargetID)
	},
	"relay": func(s *clusterSync, ctx context.Context, ev cluster.Event) error {
		h := s.srv.RelaysHandler
		switch {
		case h == nil:
		case deleted(ev):
			h.RemoveRelay(ev.TargetID)
		default:
			return h.ReloadRelay(ctx, ev.TargetID)
		}
		return nil
	},
}

func adminCredentialsChanged(before, after *configstore.AuthConfig) bool {
	if before == nil || after == nil {
		return before != after
	}
	return before.IsEnabled != after.IsEnabled ||
		!before.AdminUserName.Equals(after.AdminUserName) ||
		!before.AdminPassword.Equals(after.AdminPassword)
}

// The appliers a resync also converges its kind through.
var (
	applyTeam        = entity(row((*server).ReloadTeam), (*server).RemoveTeam)
	applyCustomer    = entity(row((*server).ReloadCustomer), (*server).RemoveCustomer)
	applyModelConfig = entity(row((*server).ReloadModelConfig), (*server).RemoveModelConfig)
)

// localOnly lists events whose effect belongs to the node that served them:
// a warmup, a reconnect or a live model fetch each peer runs on its own.
var localOnly = map[string]bool{
	"provider.models_refreshed":          true,
	"provider_key.models_refreshed":      true,
	"model_router.warmup_retried":        true,
	"mcp_client.reconnected":             true,
	"mcp_client.reauthorization_started": true,
	"mcp_client.verification_initiated":  true,
	"mcp_session.reauth_started":         true,
	"mcp_client.tools_refreshed":         true,
	"webhook.redelivered":                true,
}

// applyTimeout bounds one replayed event, so a slow upstream cannot stall the
// stream.
const applyTimeout = 15 * time.Second

var errNoRef = errors.New("event is missing the ID it refers to")

func deleted(ev cluster.Event) bool { return strings.HasSuffix(ev.Type, ".deleted") }

type server = bifrostserver.BifrostHTTPServer

// peerRefresh is how a peer re-reads rows: it retries a failed read, but not
// a missing row, as lib.RefreshRetry() does for a row written elsewhere. The
// node that took the write committed it before publishing, so a row a peer
// does not find was deleted since, and waiting for it would stall the stream.
// Retries are counted, not timed: a timed budget runs to the context's
// deadline, which would let one bad row hold configMu for a whole step.
var peerRefresh = []livestore.RefreshOption{livestore.RetryErrors(2, livestore.DefaultWriteRetryWait)}

type (
	reloadFunc func(srv *server, ctx context.Context, id string, opts ...livestore.RefreshOption) error
	removeFunc func(srv *server, ctx context.Context, id string) error
)

// row adapts a reload that also returns the row it read.
func row[T any](reload func(*server, context.Context, string, ...livestore.RefreshOption) (T, error)) reloadFunc {
	return func(srv *server, ctx context.Context, id string, opts ...livestore.RefreshOption) error {
		_, err := reload(srv, ctx, id, opts...)
		return err
	}
}

// entity replays a change to one row: a delete removes it from memory, and
// anything else reloads it. A reload that finds no row removes it too: the
// row was deleted after the event was published, and its delete follows.
func entity(reload reloadFunc, remove removeFunc) applier {
	return func(s *clusterSync, ctx context.Context, ev cluster.Event) error {
		if !deleted(ev) {
			err := reload(s.srv, ctx, ev.TargetID, peerRefresh...)
			if !errors.Is(err, configstore.ErrNotFound) {
				return err
			}
		}
		return remove(s.srv, ctx, ev.TargetID)
	}
}

func (s *clusterSync) applyVirtualMCP(ctx context.Context, ev cluster.Event) error {
	n, err := strconv.ParseUint(ev.TargetID, 10, 0)
	if err != nil {
		return err
	}
	id := uint(n)
	if deleted(ev) {
		return s.srv.RemoveVirtualMCP(ctx, id)
	}
	// A reload that finds no row drops the definition.
	if err := s.srv.ReloadVirtualMCP(ctx, id, peerRefresh...); err != nil {
		return err
	}
	vk := refOf(ev).VirtualKeyID
	if vk == "" {
		return nil
	}
	// Assignments live on the key's record, which this re-reads from the
	// store, so replaying an attach or detach twice or out of order leaves
	// the right assignment.
	return s.srv.ReloadVirtualMCPAssignment(ctx, vk, id, ev.Type != "virtual_mcp.virtual_key_detached", peerRefresh...)
}

func (s *clusterSync) applyModelRouter(ctx context.Context, ev cluster.Event) error {
	err := configstore.ErrNotFound
	switch ev.Type {
	case "model_router.deleted":
		return s.srv.RemoveModelRouter(ctx, ev.TargetID)
	case "model_router.targets_updated":
		err = s.srv.ReloadModelRouterTargets(ctx, ev.TargetID, peerRefresh...)
	case "model_router.routing_updated":
		err = s.srv.ReloadModelRouterRouting(ctx, ev.TargetID, peerRefresh...)
	}
	// A partial reload also finds nothing when this node does not serve the
	// router yet, so the whole router is loaded.
	if errors.Is(err, configstore.ErrNotFound) {
		err = s.srv.ReloadModelRouter(ctx, ev.TargetID, peerRefresh...)
	}
	if errors.Is(err, configstore.ErrNotFound) {
		return s.srv.RemoveModelRouter(ctx, ev.TargetID)
	}
	return err
}

// refresh re-reads rows another node wrote into the live store.
func (s *clusterSync) refresh(ctx context.Context, refs ...livestore.Ref) error {
	return lib.RefreshLiveStore(ctx, s.srv.Config.LiveStore, refs, peerRefresh...)
}

// applyProvider brings one provider's record, then its client, then its
// models up to what the store holds.
func (s *clusterSync) applyProvider(ctx context.Context, p schemas.ModelProvider, remove bool) error {
	_, held := s.srv.Config.LiveStore.Collections.Providers.Get(string(p))
	if !remove {
		_, err := s.srv.Config.ConfigStore.GetProvider(ctx, p)
		switch {
		case err == nil:
			if err := s.refresh(ctx, livestore.Ref{Kind: livestore.KindProvider, ID: string(p)}); err != nil {
				return err
			}
			if err := s.srv.Client.UpdateProvider(p); err != nil {
				return err
			}
			_, err = s.srv.ReloadProvider(ctx, p, !held, peerRefresh...)
			return err
		case !errors.Is(err, configstore.ErrNotFound):
			return err
		}
	}
	if !held {
		return nil
	}
	return s.srv.RemoveProvider(ctx, p)
}

// applyProviderKey re-reads one key, rebuilds its provider's client and
// fetches models for that key only. Key events name the key; the provider
// comes from the route.
func (s *clusterSync) applyProviderKey(ctx context.Context, ev cluster.Event) (err error) {
	p := schemas.ModelProvider(refOf(ev).Provider)
	if p == "" {
		return errNoRef
	}
	from := since(s, providerKey(p), s.providerState(p))
	defer func() { err = s.settle(providerKey(p), from, err) }()
	live := s.srv.Config.LiveStore.Collections
	if _, held := live.Providers.Get(string(p)); !held {
		return s.applyProvider(ctx, p, false)
	}
	err = s.refresh(ctx, livestore.Ref{Kind: livestore.KindProviderKey, ID: ev.TargetID, Remove: deleted(ev)})
	// The client is rebuilt even when the re-read failed, so it follows
	// whatever memory now holds.
	if uerr := s.srv.Client.UpdateProvider(p); uerr != nil {
		err = errors.Join(err, uerr)
	}
	if err != nil {
		return err
	}
	rec, ok := live.ProviderKeys.Get(ev.TargetID)
	switch {
	case !ok || rec.Provider != p:
		return s.srv.OnKeyDeleted(ctx, p, ev.TargetID)
	case ev.Type == "provider_key.created":
		return s.srv.OnKeyAdded(ctx, p, rec.Key)
	}
	return s.srv.OnKeyUpdated(ctx, p, rec.Key)
}

func (s *clusterSync) reloadPricing(ctx context.Context, _ cluster.Event) error {
	return s.srv.ReloadPricingFromDBAndPopulateModelPool(ctx)
}

// refreshKinds re-reads whole kinds into the live store, which is all a
// change to them needs: their readers read the live store.
func refreshKinds(kinds ...livestore.Kind) applier {
	return func(s *clusterSync, ctx context.Context, _ cluster.Event) error {
		var errs []error
		for _, k := range kinds {
			errs = append(errs, s.srv.Config.LiveStore.RefreshKind(ctx, k))
		}
		return errors.Join(errs...)
	}
}

// reloadPrompts re-reads every folder, prompt and version: version events do
// not name their prompt, and these kinds are small.
var reloadPrompts = refreshKinds(livestore.KindFolder, livestore.KindPrompt, livestore.KindPromptVersion)

func (s *clusterSync) applyPlugin(ctx context.Context, ev cluster.Event) error {
	rec, err := s.srv.Config.ConfigStore.GetPlugin(ctx, ev.TargetID)
	if err != nil && !errors.Is(err, configstore.ErrNotFound) {
		return err
	}
	if rec != nil && rec.Enabled {
		return s.srv.ReloadPlugin(ctx, rec.Name, rec.Path, rec.Config, rec.Placement, rec.Order)
	}
	if !s.srv.Config.IsPluginLoaded(ev.TargetID) {
		return nil
	}
	if rec != nil {
		ctx = context.WithValue(ctx, handlers.PluginDisabledKey, true)
	}
	return s.srv.RemovePlugin(ctx, ev.TargetID)
}

func (s *clusterSync) applyFeatureFlag(ctx context.Context, ev cluster.Event) error {
	flags := s.srv.Config.FeatureFlags
	if flags == nil {
		return nil
	}
	rows, err := s.srv.Config.ConfigStore.ListFeatureFlags(ctx)
	if err != nil {
		return err
	}
	for _, r := range rows {
		if ev.TargetID == "" || r.ID == ev.TargetID {
			flags.ApplyRemote(r.ID, r.Enabled, r.UpdatedAt)
		}
	}
	return nil
}

// mcpConnection is the part of an MCP client config that needs a reconnect
// when it changes.
func mcpConnection(c *schemas.MCPClientConfig) any {
	return []any{
		c.ConnectionType, c.ConnectionString, c.StdioConfig, c.TLSConfig, c.OpenAPIConfig,
		c.AuthType, c.OauthConfigID, c.Headers, c.TokenExchange,
	}
}

// sharedMCPAuthChanged reports whether a shared connection's client
// credentials or SigV4 settings changed from old to next. A normal redial can
// keep serving on the old connection if the new dial fails, so a peer closes
// it first rather than retain a rotated credential. Per-call clients use the
// updated settings on their next call.
func sharedMCPAuthChanged(perCall func(*schemas.MCPClientConfig) bool, old, next *schemas.MCPClientConfig) bool {
	if next.AuthType != schemas.MCPAuthTypeClientCredentials && next.AuthType != schemas.MCPAuthTypeAWSSigV4 {
		return false
	}
	if old == nil || next.Disabled || next.ConnectionType == schemas.MCPConnectionTypeOpenAPI || perCall(next) {
		return false
	}
	// UpdateMCPClient already dials on enable and on a per-call to sticky
	// transition. It also rebuilds OpenAPI's signed client.
	return !old.Disabled && !perCall(old) &&
		(!old.ClientCredentials.Equal(next.ClientCredentials) || !old.AWSSigV4.Equal(next.AWSSigV4))
}

// mcpReconnectEvents re-apply a client's credentials even when its row's
// connection fields are unchanged: the token behind them was replaced.
var mcpReconnectEvents = map[string]bool{
	"mcp_client.oauth_completed": true,
}

func (s *clusterSync) applyMCPClient(ctx context.Context, ev cluster.Event) error {
	grants := s.grantingKeys(ctx, ev.TargetID)
	err := s.syncMCPClient(ctx, ev.TargetID, deleted(ev), mcpReconnectEvents[ev.Type])
	// A re-registration that replaced the OAuth client invalidated the shared
	// connection's bearer, so peers close it and wait for consent; one that
	// kept the client changed nothing to reconnect.
	if ev.Type == "mcp_client.reregistered" && refOf(ev).ClientIDChanged {
		if cerr := s.srv.CloseAndMarkNeedsReauth(ctx, ev.TargetID); cerr != nil && !errors.Is(cerr, schemas.ErrMCPReconnectNotApplicable) {
			err = errors.Join(err, cerr)
		}
	}
	s.evictMCPClientCaches(ctx, ev.TargetID)
	// Virtual keys carry the clients they grant, so the keys that grant this
	// one are reloaded.
	if len(grants) > 0 {
		err = errors.Join(err, s.srv.ReloadVirtualKeys(ctx, grants, peerRefresh...))
	}
	return err
}

// evictMCPClientCaches drops every per-user token, header credential and tool
// discovery this node cached for an MCP client.
func (s *clusterSync) evictMCPClientCaches(ctx context.Context, clientID string) {
	s.srv.EvictOauthTokenCacheByMCPClient(ctx, clientID)
	s.srv.EvictMCPHeaderCredentialCacheByMCPClient(ctx, clientID)
	s.srv.EvictMCPPerUserDiscoveryCacheByMCPClient(ctx, clientID)
}

// grantingKeys lists the virtual keys that grant an MCP client, from the
// store and from memory, so a client deleted from the store still finds the
// keys that held it.
func (s *clusterSync) grantingKeys(ctx context.Context, clientID string) []string {
	var ids []string
	if row, err := s.srv.Config.ConfigStore.GetMCPClientByID(ctx, clientID); err == nil && row != nil {
		if grants, err := s.srv.Config.ConfigStore.GetVirtualKeyMCPConfigsByMCPClientID(ctx, row.ID); err == nil {
			for _, g := range grants {
				ids = append(ids, g.VirtualKeyID)
			}
		}
	}
	s.srv.Config.LiveStore.Collections.VirtualKeys.Range(func(vk *registry.VirtualKey) bool {
		if vk.Grants != nil && slices.ContainsFunc(vk.Grants.MCP, func(g registry.MCPGrant) bool { return g.ClientID == clientID }) {
			ids = append(ids, vk.ID)
		}
		return true
	})
	slices.Sort(ids)
	return slices.Compact(ids)
}

// syncMCPClient adds, updates, reconnects or removes one MCP client so it
// matches its row.
func (s *clusterSync) syncMCPClient(ctx context.Context, id string, remove, reconnect bool) error {
	live := s.srv.Config.LiveStore.Collections.MCPClients
	before, held := live.Get(id)
	stored, row, err := s.loadMCPClientRow(ctx, id, remove)
	if err != nil {
		return err
	}
	key := "mcp_client:" + id
	if stored && s.shouldWithholdMCPClient(id, row) {
		return s.withholdMCPClient(ctx, id, key)
	}
	switch {
	case !stored && held:
		delete(s.pending, key)
		return s.srv.RemoveMCPClient(ctx, id)
	case stored && !held:
		return s.addSyncedMCPClient(ctx, id, key)
	case !stored:
		return nil
	}
	_, failed := s.pending[key]
	from := since(s, key, &before.Config)
	err = s.srv.UpdateMCPClient(ctx, id, nil, peerRefresh...)
	if after, ok := live.Get(id); err == nil && ok {
		err = s.syncMCPClientRuntime(ctx, id, from, &after.Config, reconnect || failed)
	}
	return s.settle(key, from, err)
}

func (s *clusterSync) loadMCPClientRow(ctx context.Context, id string, remove bool) (bool, *tables.TableMCPClient, error) {
	if remove {
		return false, nil, nil
	}
	row, err := s.srv.Config.ConfigStore.GetMCPClientByID(ctx, id)
	if err != nil {
		if errors.Is(err, configstore.ErrNotFound) {
			return false, nil, nil
		}
		return false, nil, err
	}
	return row != nil, row, nil
}

func (s *clusterSync) withholdMCPClient(ctx context.Context, id, key string) error {
	// Remove only the runtime connection and keep the LiveStore record
	// refreshed from the database row so operators can fix or disable the
	// client via PUT /api/mcp/client/{id} without getting 404.
	delete(s.pending, key)
	_ = s.srv.Client.RemoveMCPClient(id)
	err := s.refresh(ctx, livestore.Ref{Kind: livestore.KindMCPClient, ID: id})
	s.srv.SyncMCPServersAfterToolsChange(ctx, id)
	return err
}

func (s *clusterSync) addSyncedMCPClient(ctx context.Context, id, key string) error {
	seq := s.mcpPolicySeq(id)
	err := s.srv.AddMCPClient(ctx, &schemas.MCPClientConfig{ID: id}, peerRefresh...)
	if err != nil && s.wasMCPPolicyBlockedSince(id, seq) {
		return s.withholdMCPClient(ctx, id, key)
	}
	return err
}

func (s *clusterSync) syncMCPClientRuntime(ctx context.Context, id string, from, after *schemas.MCPClientConfig, reconnect bool) error {
	if !after.Disabled && !s.isMCPClientRegistered(id) {
		if !reconnect && s.isMCPPolicyBlocked(id) && mcpPolicyInputsEqual(from, after) {
			return nil
		}
		seq := s.mcpPolicySeq(id)
		err := s.srv.ReconnectMCPClient(ctx, id)
		if errors.Is(err, schemas.ErrMCPReconnectNotApplicable) {
			return nil
		}
		if err != nil && s.wasMCPPolicyBlockedSince(id, seq) {
			_ = s.srv.Client.RemoveMCPClient(id)
			s.srv.SyncMCPServersAfterToolsChange(ctx, id)
			return nil
		}
		return err
	}
	return s.reconnectMCPClient(ctx, id, from, after, reconnect)
}

func (s *clusterSync) mcpPolicySeq(id string) uint64 {
	if s.mcpPolicyAttemptSeq == nil {
		return 0
	}
	return s.mcpPolicyAttemptSeq(id)
}

func (s *clusterSync) isMCPPolicyBlocked(id string) bool {
	return s.mcpPolicyBlocked != nil && s.mcpPolicyBlocked(id)
}

func (s *clusterSync) wasMCPPolicyBlockedSince(id string, prevSeq uint64) bool {
	return s.mcpPolicyBlockedSince != nil && s.mcpPolicyBlockedSince(id, prevSeq)
}

func mcpPolicyInputsEqual(before, after *schemas.MCPClientConfig) bool {
	if before == nil || after == nil {
		return before == after
	}
	return before.Disabled == after.Disabled &&
		before.Name == after.Name &&
		reflect.DeepEqual(before.AllowedExtraHeaders, after.AllowedExtraHeaders) &&
		reflect.DeepEqual(mcpConnection(before), mcpConnection(after))
}

func (s *clusterSync) isMCPClientRegistered(id string) bool {
	clients, err := s.srv.Client.GetMCPClients()
	if err != nil {
		return false
	}
	for _, c := range clients {
		if c.Config != nil && c.Config.ID == id {
			return true
		}
	}
	return false
}

func (s *clusterSync) shouldWithholdMCPClient(id string, row *tables.TableMCPClient) bool {
	if s.mcpWithholdConfig == nil || row == nil || row.Disabled {
		return false
	}
	cfg := &schemas.MCPClientConfig{
		ID:                  id,
		Name:                row.Name,
		ConnectionType:      schemas.MCPConnectionType(row.ConnectionType),
		AllowedExtraHeaders: row.AllowedExtraHeaders,
	}
	reason, withheld := s.mcpWithholdConfig(cfg)
	if !withheld {
		return false
	}
	s.log.Error("o2router: cluster sync withholding MCP client blocked by connection policy",
		"client_id", id,
		"client", row.Name,
		"reason", reason,
	)
	return true
}

// reconnectMCPClient reconnects a client whose connection or shared auth
// changed. Bifrost reports a client with no persistent connection as
// ErrMCPReconnectNotApplicable.
func (s *clusterSync) reconnectMCPClient(ctx context.Context, id string, before, after *schemas.MCPClientConfig, reconnect bool) error {
	if sharedMCPAuthChanged(s.srv.RequiresPerCallConnection, before, after) {
		if err := s.srv.CloseAndMarkNeedsReauth(ctx, id); err != nil {
			return err
		}
		reconnect = true
	}
	if !reconnect && reflect.DeepEqual(mcpConnection(before), mcpConnection(after)) {
		return nil
	}
	seq := s.mcpPolicySeq(id)
	err := s.srv.UpdateMCPClientCredentials(ctx, id, nil, peerRefresh...)
	if errors.Is(err, schemas.ErrMCPReconnectNotApplicable) {
		return nil
	}
	if err != nil && s.wasMCPPolicyBlockedSince(id, seq) {
		_ = s.srv.Client.RemoveMCPClient(id)
		s.srv.SyncMCPServersAfterToolsChange(ctx, id)
		return nil
	}
	return err
}

// applyMCPCredential evicts a revoked or replaced per-user credential. The
// row ID is a token or a header credential, so both caches drop it; the
// caller's tool discovery is evicted for the whole client, because the event
// does not carry the caller's identity.
func (s *clusterSync) applyMCPCredential(ctx context.Context, ev cluster.Event) error {
	if ev.TargetID != "" {
		s.srv.EvictOauthTokenCacheByID(ctx, ev.TargetID)
		s.srv.EvictMCPHeaderCredentialCacheByID(ctx, ev.TargetID)
	}
	if client := refOf(ev).MCPClientID; client != "" {
		s.srv.EvictMCPPerUserDiscoveryCacheByMCPClient(ctx, client)
	}
	return nil
}

// configEvents turns a request's AuditChanges into the events peers replay,
// once each. Only IDs are copied: Before and After can hold secrets.
func configEvents(changes []configstore.AuditChange, path string) []cluster.Event {
	var out []cluster.Event
	seen := map[string]bool{}
	for _, c := range changes {
		if configAppliers[c.TargetType] == nil || localOnly[c.EventName] {
			continue
		}
		ev := cluster.Event{Type: c.EventName, TargetType: c.TargetType, TargetID: c.TargetID}
		if ref := refFor(c, path); ref != (eventRef{}) {
			ev.Payload, _ = json.Marshal(ref)
		}
		key := ev.Type + "\x00" + ev.TargetType + "\x00" + ev.TargetID + "\x00" + string(ev.Payload)
		if !seen[key] {
			seen[key] = true
			out = append(out, ev)
		}
	}
	return out
}

func refFor(c configstore.AuditChange, path string) eventRef {
	var r eventRef
	switch c.TargetType {
	case "provider_key":
		r.Provider = providerFromPath(path)
	case "virtual_mcp":
		r.VirtualKeyID = snapshotField(c, "virtual_key_id")
	case "mcp_header_credential", "mcp_session":
		r.MCPClientID = snapshotField(c, "mcp_client_id")
	case "mcp_client":
		if c.EventName == "mcp_client.reregistered" {
			var after struct {
				ClientIDChanged bool `json:"client_id_changed"`
			}
			_ = json.Unmarshal(c.After, &after)
			r.ClientIDChanged = after.ClientIDChanged
		}
	}
	return r
}

// snapshotField reads one string field from the After or Before snapshot.
func snapshotField(c configstore.AuditChange, name string) string {
	for _, raw := range []json.RawMessage{c.After, c.Before} {
		var m map[string]json.RawMessage
		var v string
		if json.Unmarshal(raw, &m) == nil && json.Unmarshal(m[name], &v) == nil && v != "" {
			return v
		}
	}
	return ""
}

// providerFromPath reads {provider} from /api/providers/{provider}/keys/...
func providerFromPath(path string) string {
	rest, ok := strings.CutPrefix(path, "/api/providers/")
	if !ok {
		return ""
	}
	seg, _, _ := strings.Cut(rest, "/")
	p, err := url.PathUnescape(seg)
	if err != nil {
		return ""
	}
	return p
}

// applyConfig replays a peer's change. Errors are counted and logged, never
// returned, so one entity that cannot be reloaded never stalls the stream.
func (s *clusterSync) applyConfig(ctx context.Context, ev cluster.Event) error {
	if ev.NodeID == s.nodeID {
		return nil
	}
	s.configMu.Lock()
	defer s.configMu.Unlock()
	apply := configAppliers[ev.TargetType]
	if apply == nil || localOnly[ev.Type] {
		s.stats.configIgnored.inc(ctx)
		return nil
	}
	actx, cancel := context.WithTimeout(ctx, applyTimeout)
	defer cancel()
	if err := safely(func() error { return apply(s, actx, ev) }); err != nil {
		s.stats.configErrors.inc(ctx)
		s.log.Warn("o2router: cluster: apply config change", "type", ev.Type, "target_type", ev.TargetType, "target_id", ev.TargetID, "error", err)
		return nil
	}
	s.stats.configApplied.inc(ctx)
	s.broadcastStoreUpdate(storeTags[ev.TargetType])
	return nil
}

var errPanic = errors.New("reload panicked")

// safely runs a Bifrost reload, turning a panic into an error so one bad
// entity cannot stop this node's subscriber.
func safely(f func() error) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = errPanic
		}
	}()
	return f()
}
