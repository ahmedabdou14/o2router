package gateway

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"time"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/framework/configstore"
	"github.com/maximhq/bifrost/framework/configstore/tables"
	"github.com/maximhq/bifrost/framework/livestore"
	"github.com/maximhq/bifrost/framework/livestore/registry"
	"github.com/maximhq/bifrost/transports/v2/bifrost-http/lib"

	"github.com/ahmedabdou14/o2router/cluster"
)

// resyncTimeout bounds a whole reload and resyncStepTimeout one step of it,
// so a slow store or upstream cannot hold the subscriber, or Close, for long,
// nor starve the steps after it.
const (
	resyncTimeout     = 2 * time.Minute
	resyncStepTimeout = time.Minute
)

// resync reloads everything config sync covers from the config store, after
// the bus lost events this node had not read.
//
// Plugins are not re-instantiated (that would reset the governance store and
// every other plugin's memory).
func (s *clusterSync) resync(ctx context.Context, reason string) {
	s.stats.configGaps.inc(ctx)
	s.log.Warn("o2router: cluster: config events were lost; reloading all state from the config store", "reason", reason)
	s.reload(ctx, false)
	s.stats.configResyncs.inc(ctx)
	s.broadcastStoreUpdate(allStoreTags)
}

// reconcileEvery reloads from the config store every interval until ctx ends,
// so a change whose publish failed after it committed reaches this node
// anyway. It tells no /ws client to refetch: nothing says a reload changed
// anything.
func (s *clusterSync) reconcileEvery(ctx context.Context, interval time.Duration) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.reload(ctx, true)
			s.stats.configReconciles.inc(ctx)
		}
	}
}

// reload runs the resync steps, or for a periodic reconcile those not in
// gapOnly. Each step holds configMu, so it never overlaps a peer event being
// applied, and events waiting on the lock run between steps. It runs under
// ctx, so Close cancels it. A step that fails is logged and the rest still
// run.
func (s *clusterSync) reload(ctx context.Context, periodic bool) {
	ctx, cancel := context.WithTimeout(ctx, resyncTimeout)
	defer cancel()
	var errs []error
	for _, step := range resyncSteps {
		if periodic && gapOnly[step.name] {
			continue
		}
		s.configMu.Lock()
		sctx, cancel := context.WithTimeout(ctx, resyncStepTimeout)
		if err := safely(func() error { return step.run(s, sctx) }); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", step.name, err))
		}
		cancel()
		s.configMu.Unlock()
	}
	if err := errors.Join(errs...); err != nil {
		s.stats.configErrors.inc(ctx)
		s.log.Warn("o2router: cluster: reload from the config store incomplete", "periodic", periodic, "error", err)
	}
}

type resyncStep struct {
	name string
	run  func(s *clusterSync, ctx context.Context) error
}

func whole(a applier) func(*clusterSync, context.Context) error {
	return func(s *clusterSync, ctx context.Context) error { return a(s, ctx, cluster.Event{}) }
}

var resyncSteps = []resyncStep{
	{"client_config", whole(syncClientConfig)},
	{"framework_config", whole(syncFrameworkConfig)},
	{"auth_config", (*clusterSync).resyncAuthConfig},
	{"proxy_config", whole(syncProxyConfig)},
	{"providers", (*clusterSync).resyncProviders},
	{"mcp_clients", (*clusterSync).resyncMCPClients},
	{"virtual_keys", (*clusterSync).resyncVirtualKeys},
	{"teams", (*clusterSync).resyncTeams},
	{"customers", (*clusterSync).resyncCustomers},
	{"model_configs", (*clusterSync).resyncModelConfigs},
	{"routing_rules", whole(refreshKinds(livestore.KindRoutingRule))},
	{"complexity_analyzer", whole(configAppliers["complexity_analyzer_config"])},
	{"model_routers", (*clusterSync).resyncModelRouters},
	{"virtual_mcps", (*clusterSync).resyncVirtualMCPs},
	{"webhooks", whole(refreshKinds(livestore.KindWebhookEndpoint))},
	{"pricing", whole((*clusterSync).reloadPricing)},
	{"pricing_overrides", whole(refreshKinds(livestore.KindPricingOverride))},
	{"prompts", whole(reloadPrompts)},
	{"feature_flags", whole((*clusterSync).applyFeatureFlag)},
	{"user_agent_mappings", whole(configAppliers["user_agent_mapping"])},
	{"agents", func(s *clusterSync, ctx context.Context) error {
		if h := s.srv.AgentGatewayHandler; h != nil {
			return h.ResyncFromStore(ctx)
		}
		return nil
	}},
	{"relays", func(s *clusterSync, ctx context.Context) error {
		if h := s.srv.RelaysHandler; h != nil {
			return h.ReloadFromStore(ctx)
		}
		return nil
	}},
	{"mcp_caches", (*clusterSync).resyncMCPCaches},
}

// gapOnly lists the resync steps the periodic reconcile skips, because
// running them when nothing changed costs more than the missed publish they
// would catch: every classifier config reload restarts its semantic warmup,
// agents and relays are rebuilt whole, and the cache flush makes every MCP
// caller reload its credentials.
var gapOnly = map[string]bool{"complexity_analyzer": true, "model_routers": true, "agents": true, "relays": true, "mcp_caches": true}

var (
	syncClientConfig    = settings("client_config", (*lib.Config).ClientSettings, (*lib.Config).RefreshClientSettings, (*server).ReloadClientConfigFromConfigStore)
	syncFrameworkConfig = settings("framework_config", (*lib.Config).FrameworkSettings, (*lib.Config).RefreshFrameworkSettings, (*server).UpdateSyncConfig)
	syncProxyConfig     = settings("proxy_config", (*lib.Config).GlobalProxyConfig, (*lib.Config).RefreshGlobalProxySettings, (*server).ReloadProxyConfig)
)

type settingsReload func(*server, context.Context, ...livestore.RefreshOption) error

// settings re-reads one settings record and applies it only when it changed:
// applying rebuilds what follows the record (the client, the refreshers, the
// providers that inherit the proxy).
func settings[T any](key string, read func(*lib.Config) *T, refresh func(*lib.Config, context.Context, ...livestore.RefreshOption) error, apply settingsReload) applier {
	return func(s *clusterSync, ctx context.Context, _ cluster.Event) error {
		from := since(s, key, read(s.srv.Config))
		if err := refresh(s.srv.Config, ctx, peerRefresh...); err != nil {
			return err
		}
		if reflect.DeepEqual(from, read(s.srv.Config)) {
			return nil
		}
		return s.settle(key, from, apply(s.srv, ctx, peerRefresh...))
	}
}

// since returns what key looked like when its side effect last succeeded:
// memory's state now, or what pending kept from a failed apply.
func since[T any](s *clusterSync, key string, now T) T {
	if from, ok := s.pending[key].(T); ok {
		return from
	}
	return now
}

// settle keeps from pending for key while err is set.
func (s *clusterSync) settle(key string, from any, err error) error {
	if err != nil {
		s.pending[key] = from
	} else {
		delete(s.pending, key)
	}
	return err
}

// Use the same snapshot for middleware and socket revocation. Only an
// existing admin account should retire the one-time bootstrap token.
func (s *clusterSync) resyncAuthConfig(ctx context.Context) error {
	c := s.srv.Config
	before := c.AuthSettings()
	if err := c.RefreshAuthSettings(ctx, peerRefresh...); err != nil {
		return err
	}
	auth := c.AuthSettings()
	if am := s.srv.AuthMiddleware; am != nil {
		am.UpdateAuthConfig(auth)
		if auth != nil && auth.AdminUserName.GetValue() != "" {
			am.ClearBootstrapToken()
		}
	}
	if ws := s.srv.WebSocketHandler; ws != nil && adminCredentialsChanged(before, auth) {
		ws.CloseAllClients()
	}
	return nil
}

// converge reloads every ID the store holds and removes every ID only memory
// still holds.
func converge(stored, inMemory []string, reload, remove func(string) error) error {
	var errs []error
	for _, id := range stored {
		errs = append(errs, reload(id))
	}
	for _, id := range inMemory {
		if !slices.Contains(stored, id) {
			errs = append(errs, remove(id))
		}
	}
	return errors.Join(errs...)
}

// resyncKind converges one kind. It reads memory before the store: Bifrost
// commits a new entity to the store before it loads it, so one this node
// creates meanwhile is listed and not removed.
func resyncKind[R, T any](ctx context.Context, c *livestore.Collection[R], heldID func(*R) string,
	list func(context.Context) ([]T, error), rowID func(*T) string, reload, remove func(string) error,
) error {
	inMemory := held(c, heldID)
	rows, err := list(ctx)
	if err != nil {
		return err
	}
	return converge(ids(rows, rowID), inMemory, reload, remove)
}

func ids[T any](rows []T, id func(*T) string) []string {
	out := make([]string, 0, len(rows))
	for i := range rows {
		out = append(out, id(&rows[i]))
	}
	return out
}

// held lists the IDs of the records a live-store collection holds.
func held[T any](c *livestore.Collection[T], id func(*T) string) []string {
	var out []string
	c.Range(func(r *T) bool {
		out = append(out, id(r))
		return true
	})
	return out
}

func (s *clusterSync) live() *livestore.Collections { return s.srv.Config.LiveStore.Collections }

// replay replays a stored row as written and a row only memory holds as
// deleted, through the kind's applier.
func (s *clusterSync) replay(ctx context.Context, apply applier, kind string) (reload, remove func(string) error) {
	return func(id string) error { return apply(s, ctx, cluster.Event{Type: kind + ".updated", TargetID: id}) },
		func(id string) error { return apply(s, ctx, cluster.Event{Type: kind + ".deleted", TargetID: id}) }
}

// resyncVirtualKeys reloads only the keys whose records a re-read changed,
// since reloading a key drops its MCP caller caches and discoveries; a gap
// resync drops them for every key in resyncMCPCaches.
func (s *clusterSync) resyncVirtualKeys(ctx context.Context) error {
	keys := s.live().VirtualKeys
	before := map[string]*registry.VirtualKey{}
	keys.Range(func(v *registry.VirtualKey) bool {
		before[v.ID] = v
		return true
	})
	rows, err := s.srv.Config.ConfigStore.GetVirtualKeys(ctx)
	if err != nil {
		return err
	}
	stored := ids(rows, func(r *tables.TableVirtualKey) string { return r.ID })
	refs := make([]livestore.Ref, 0, len(stored))
	for _, id := range stored {
		refs = append(refs, livestore.Ref{Kind: livestore.KindVirtualKey, ID: id})
	}
	changed := stored
	if s.refresh(ctx, refs...) == nil {
		changed = slices.DeleteFunc(slices.Clone(stored), func(id string) bool {
			now, ok := keys.Get(id)
			return ok && reflect.DeepEqual(before[id], now)
		})
	}
	// One unreadable key fails the batch, so each key is then reloaded on its
	// own, and one found gone is removed.
	batchErr := s.srv.ReloadVirtualKeys(ctx, changed, peerRefresh...)
	reload, remove := s.replay(ctx, configAppliers["virtual_key"], "virtual_key")
	return converge(stored, slices.Collect(maps.Keys(before)), func(id string) error {
		if batchErr == nil || !slices.Contains(changed, id) {
			return nil
		}
		return reload(id)
	}, remove)
}

func (s *clusterSync) resyncTeams(ctx context.Context) error {
	reload, remove := s.replay(ctx, applyTeam, "team")
	return resyncKind(ctx, s.live().Teams, registry.TeamID,
		func(ctx context.Context) ([]tables.TableTeam, error) {
			return s.srv.Config.ConfigStore.GetTeams(ctx, "")
		},
		func(r *tables.TableTeam) string { return r.ID }, reload, remove)
}

func (s *clusterSync) resyncCustomers(ctx context.Context) error {
	reload, remove := s.replay(ctx, applyCustomer, "customer")
	return resyncKind(ctx, s.live().Customers, func(c *registry.Customer) string { return c.ID },
		s.srv.Config.ConfigStore.GetCustomers, func(r *tables.TableCustomer) string { return r.ID }, reload, remove)
}

func (s *clusterSync) resyncModelConfigs(ctx context.Context) error {
	reload, remove := s.replay(ctx, applyModelConfig, "model_config")
	return resyncKind(ctx, s.live().ModelConfigs, registry.ModelConfigID,
		s.srv.Config.ConfigStore.GetModelConfigs, func(r *tables.TableModelConfig) string { return r.ID }, reload, remove)
}

// providerState is what decides whether a provider's client and models need
// a reload: its record and its keys.
func (s *clusterSync) providerState(p schemas.ModelProvider) any {
	rec, _ := s.live().Providers.Get(string(p))
	return []any{rec, s.srv.Config.GetProviderKeys(p)}
}

func providerKey(p schemas.ModelProvider) string { return "provider:" + string(p) }

func (s *clusterSync) resyncProviders(ctx context.Context) error {
	inMemory := held(s.live().Providers, func(p *registry.Provider) string { return string(p.Name) })
	stored, err := s.srv.Config.ConfigStore.GetProvidersConfig(ctx)
	if err != nil {
		return err
	}
	var errs []error
	for p := range stored {
		// An unchanged provider is skipped: reloading one refetches its live
		// models from the upstream.
		from := since(s, providerKey(p), s.providerState(p))
		if err := s.refresh(ctx, livestore.Ref{Kind: livestore.KindProvider, ID: string(p)}); err != nil {
			errs = append(errs, err)
			continue
		}
		if slices.Contains(inMemory, string(p)) && reflect.DeepEqual(from, s.providerState(p)) {
			continue
		}
		errs = append(errs, s.settle(providerKey(p), from, s.applyProvider(ctx, p, false)))
	}
	for _, p := range inMemory {
		if _, ok := stored[schemas.ModelProvider(p)]; !ok {
			errs = append(errs, s.applyProvider(ctx, schemas.ModelProvider(p), true))
		}
	}
	return errors.Join(errs...)
}

func (s *clusterSync) resyncMCPClients(ctx context.Context) error {
	return resyncKind(ctx, s.live().MCPClients, registry.MCPClientID,
		s.srv.Config.ConfigStore.GetMCPClients, func(r *tables.TableMCPClient) string { return r.ClientID },
		func(id string) error { return s.syncMCPClient(ctx, id, false, false) },
		func(id string) error {
			if s.isReservedWebSearchMCPClient(ctx, id) {
				return nil
			}
			err := s.syncMCPClient(ctx, id, true, false)
			s.evictMCPClientCaches(ctx, id)
			return err
		})
}

func (s *clusterSync) resyncModelRouters(ctx context.Context) error {
	if !s.srv.RoutingPluginLoaded() {
		return nil
	}
	// GetModelRouters leaves out a row it cannot decode, so a router only
	// memory holds is reloaded, which removes it only when its row is gone.
	reload, _ := s.replay(ctx, (*clusterSync).applyModelRouter, "model_router")
	return resyncKind(ctx, s.live().ModelRouters, registry.ModelRouterID,
		s.srv.Config.ConfigStore.GetModelRouters, func(r *configstore.ModelRouter) string { return r.ID }, reload, reload)
}

// resyncVirtualMCPs converges the definitions. Their assignments live on the
// virtual key records, which resyncVirtualKeys re-reads.
func (s *clusterSync) resyncVirtualMCPs(ctx context.Context) error {
	reload, remove := s.replay(ctx, (*clusterSync).applyVirtualMCP, "virtual_mcp")
	return resyncKind(ctx, s.live().VirtualMCPs, func(v *registry.VirtualMCP) string { return registry.NumericID(v.ID) },
		s.srv.Config.ConfigStore.GetVirtualMCPs, func(r *tables.TableVirtualMCP) string { return registry.NumericID(r.ID) }, reload, remove)
}

// resyncMCPCaches drops every per-user MCP token, header credential and tool
// discovery this node cached, and every virtual key's MCP caller caches; they
// refill from the store on next use.
func (s *clusterSync) resyncMCPCaches(ctx context.Context) error {
	for _, id := range held(s.live().MCPClients, registry.MCPClientID) {
		if s.isReservedWebSearchMCPClient(ctx, id) {
			continue
		}
		s.evictMCPClientCaches(ctx, id)
	}
	return s.srv.ReloadVirtualKeys(ctx, held(s.live().VirtualKeys, func(v *registry.VirtualKey) string { return v.ID }), peerRefresh...)
}
