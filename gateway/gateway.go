// Package gateway embeds unforked Bifrost OSS and lets operators and Go developers
// compose standard Bifrost schemas.BasePlugin plugins and edge hardening
// without forking Bifrost or inventing a second plugin framework.
//
// The public listener serves inference and probe routes only. Bifrost's
// management API is served on an opt-in admin listener, which drains Bifrost's
// admin change records into an audit log.
package gateway

import (
	"context"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	_ "time/tzdata" // Calendar periods need IANA zones in minimal Alpine runtime images.

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/v2/bifrost-http/handlers"
	"github.com/maximhq/bifrost/transports/v2/bifrost-http/lib"
	bifrostserver "github.com/maximhq/bifrost/transports/v2/bifrost-http/server"
	"github.com/valyala/fasthttp"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/metric"

	"github.com/ahmedabdou14/o2router/cluster"
	"github.com/ahmedabdou14/o2router/edge"
	"github.com/ahmedabdou14/o2router/internal/compactapi"
	"github.com/ahmedabdou14/o2router/internal/egress"
	"github.com/ahmedabdou14/o2router/internal/settle"
	"github.com/ahmedabdou14/o2router/internal/version"
	"github.com/ahmedabdou14/o2router/plugin"
)

var (
	bootstrapGlobalMu   sync.Mutex
	installLoggersOnce  sync.Once
	sharedBifrostLogger = newBifrostLogger(nil, slog.LevelInfo)
)

type pluginEntry struct {
	plugin    schemas.BasePlugin
	placement schemas.PluginPlacement
	order     int
	coreOwned bool
}

type options struct {
	useSetupEnv      bool
	host             string
	port             int
	appDir           string
	logLevel         string
	drainTimeout     time.Duration
	logger           *slog.Logger
	meter            metric.Meter
	status           *plugin.StatusRegistry
	edgeCfg          *edge.Config
	adminCfg         *AdminAPIConfig
	clusterCfg       cluster.Config
	clusterBus       cluster.EventBus
	egressOpts       egress.Options
	providerRelayCfg *ProviderRelayConfig
	auditSinks       []AuditSink
	plugins          []pluginEntry
	factoryOverrides []plugin.Factory
	routes           []publicRoute
	policy           *policySource
}

// Option configures a Gateway constructed by New.
type Option func(*options)

// WithListen sets the bind host and port (default "0.0.0.0", 8080 matching stock Bifrost).
func WithListen(host string, port int) Option {
	return func(o *options) {
		if host != "" {
			o.host = host
		}
		if port > 0 {
			o.port = port
		}
	}
}

// WithAppDir sets Bifrost's -app-dir containing config.json and local state.
func WithAppDir(dir string) Option {
	return func(o *options) { o.appDir = dir }
}

// WithLogLevel sets the log verbosity ("debug", "info", "warn", "error").
func WithLogLevel(level string) Option {
	return func(o *options) { o.logLevel = level }
}

// WithDrainTimeout sets the maximum wait for in-flight requests before Drainer
// plugins settle remaining open requests on shutdown.
func WithDrainTimeout(d time.Duration) Option {
	return func(o *options) { o.drainTimeout = d }
}

// WithLogger sets the structured slog logger used by O2 Router and Bifrost.
func WithLogger(log *slog.Logger) Option {
	return func(o *options) { o.logger = log }
}

// WithMeter sets the OpenTelemetry meter passed to plugins.
func WithMeter(m metric.Meter) Option {
	return func(o *options) { o.meter = m }
}

// WithStatusRegistry attaches a shared StatusRegistry exposed on the admin
// listener's /api/o2router/status.
func WithStatusRegistry(r *plugin.StatusRegistry) Option {
	return func(o *options) { o.status = r }
}

// WithEdge configures edge hardening on the public listener.
func WithEdge(cfg edge.Config) Option {
	return func(o *options) {
		c := cfg
		o.edgeCfg = &c
	}
}

// WithAdminAPI configures the opt-in admin listener for Bifrost's management API.
func WithAdminAPI(cfg AdminAPIConfig) Option {
	return func(o *options) {
		c := cfg
		o.adminCfg = &c
	}
}

// WithCluster configures opt-in multi-node mode. See cluster.Config.
func WithCluster(cfg cluster.Config) Option {
	return func(o *options) { o.clusterCfg = cfg }
}

// WithClusterBus supplies the cluster event bus (for example Postgres
// LISTEN/NOTIFY, NATS or Kafka) in place of cluster.backend, which must then be
// empty with cluster.enabled true. The gateway closes it on Close.
func WithClusterBus(bus cluster.EventBus) Option {
	return func(o *options) { o.clusterBus = bus }
}

// WithEgress sets the outbound HTTP policy for gateway-owned clients, such as
// the audit webhook, and for plugin.Deps.Egress. It replaces the egress section
// and TLS_CA_FILE. To extend them, start from LoadFileConfig. mcpguard keeps its
// own address and host lists.
func WithEgress(eg plugin.EgressOptions) Option {
	return func(o *options) { o.egressOpts = eg }
}

// WithAuditSink attaches a custom AuditSink that receives every admin audit
// entry alongside the in-memory ring and structured logs. The gateway closes it
// on Close.
func WithAuditSink(sink AuditSink) Option {
	return func(o *options) {
		if sink != nil {
			o.auditSinks = append(o.auditSinks, sink)
		}
	}
}

// WithPlugin registers any standard Bifrost schemas.BasePlugin (first-party,
// stock, or third-party) at the given placement and order.
func WithPlugin(p schemas.BasePlugin, placement schemas.PluginPlacement, order int) Option {
	return func(o *options) {
		if p != nil {
			o.plugins = append(o.plugins, pluginEntry{
				plugin:    p,
				placement: placement,
				order:     order,
			})
		}
	}
}

// WithFactory overrides or appends a plugin.Factory used by Main when loading
// plugins from o2router.yaml. Replacing a built-in factory with the same Name
// lets Go embedders customize plugin construction (for example custom search
// backends or middleware on websearch).
func WithFactory(f plugin.Factory) Option {
	return func(o *options) {
		if f.Name != "" && f.New != nil {
			o.factoryOverrides = append(o.factoryOverrides, f)
		}
	}
}

// Gateway owns one unforked BifrostHTTPServer plus attached middleware and plugins.
type Gateway struct {
	opts          options
	srv           *bifrostserver.BifrostHTTPServer
	log           *slog.Logger
	status        *plugin.StatusRegistry
	admin         *adminBind
	audit         *auditLog
	drainers      []plugin.Drainer
	policy        *policyReload
	providerRelay *providerRelayRuntime
	webSearch     *webSearchRuntime

	clusterCfg cluster.Config
	bus        cluster.EventBus
	busBackend string
	nodeID     string
	cursors    map[string]string
	sync       *clusterSync

	adminHandler fasthttp.RequestHandler
	draining     atomic.Bool

	runMu  sync.Mutex
	bootMu sync.Mutex
	booted bool
	closed bool
	cancel context.CancelFunc
}

// New validates options and builds a Gateway ready for Bootstrap or Run.
func New(opts ...Option) (*Gateway, error) {
	o := defaultOptions()
	o.apply(opts)
	if err := o.initDependencies(); err != nil {
		return nil, err
	}
	return newGateway(o)
}

func defaultOptions() options {
	return options{
		host:         "0.0.0.0",
		port:         8080,
		logLevel:     "info",
		drainTimeout: 30 * time.Second,
	}
}

func (o *options) apply(opts []Option) {
	for _, fn := range opts {
		if fn != nil {
			fn(o)
		}
	}
}

func (o *options) initDependencies() error {
	level, err := checkPortAndLevel(o.port, o.logLevel)
	if err != nil {
		return err
	}
	if o.logger == nil {
		o.logger = slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: level}))
	}
	if o.meter == nil {
		o.meter = otel.Meter("o2router")
	}
	if o.status == nil {
		o.status = plugin.NewStatusRegistry()
	}
	return nil
}

func validatePluginNames(o options) error {
	names := make(map[string]bool, len(o.plugins)+1)
	if o.policy != nil {
		names[policyPin{}.GetName()] = true
	}
	for _, entry := range o.plugins {
		name := entry.plugin.GetName()
		if names[name] {
			return fmt.Errorf("o2router: duplicate plugin %q", name)
		}
		names[name] = true
	}
	return nil
}

func newGateway(o options) (*Gateway, error) {
	if err := validatePluginNames(o); err != nil {
		return nil, err
	}
	if err := validateRoutes(o.routes); err != nil {
		return nil, err
	}
	if err := validateCluster(o.clusterCfg, o.clusterBus); err != nil {
		return nil, err
	}
	if err := validateProviderRelay(o.providerRelayCfg, o.egressOpts); err != nil {
		return nil, err
	}
	policy, err := newPolicyReload(o.policy, o.plugins)
	if err != nil {
		return nil, err
	}
	o.policy = nil
	if policy != nil {
		o.plugins = slices.Concat([]pluginEntry{policyPin{&policy.active}.entry()}, o.plugins)
	}
	admin, err := newAdminBind(o.adminCfg, o.host, o.port, o.logger)
	if err != nil {
		return nil, err
	}

	audit, err := buildAuditLog(admin, o.auditSinks, o.egressOpts, o.logger, o.meter)
	if err != nil {
		return nil, err
	}

	g := &Gateway{
		opts:       o,
		log:        o.logger,
		status:     o.status,
		admin:      admin,
		audit:      audit,
		policy:     policy,
		clusterCfg: o.clusterCfg.WithDefaults(),
	}
	g.status.Register("settlement", func() any {
		return map[string]any{
			"accounting_panics_total": settle.AccountingPanics(),
			"forced_abandons_total":   settle.ForcedAbandons(),
		}
	})
	if policy != nil {
		g.status.Register("policy", func() any { return policy.active.Current().Metadata })
		for name, status := range policy.statuses {
			g.status.Register(name, func() any { return status(policy.active.Current()) })
		}
	}
	// Gateways sharing a process need their own IDs, or each would skip the
	// other's events as its own.
	if g.clusterCfg.Enabled && g.clusterCfg.NodeID == "" {
		g.clusterCfg.NodeID = cluster.NewNodeID()
	}

	// The gateway is headless: cmd/o2router-ui serves the dashboard, so Bifrost gets
	// an empty UI filesystem.
	srv := bifrostserver.NewBifrostHTTPServer(version.Version, embed.FS{})
	srv.Host = o.host
	srv.Port = strconv.Itoa(o.port)
	srv.AppDir = o.appDir
	srv.LogLevel = o.logLevel
	g.srv = srv
	if host := findWebSearchHost(o.plugins); host != nil {
		g.webSearch = newWebSearchRuntime(host, g.srv, g.policy, o.plugins, g.log)
	}
	return g, nil
}

// Bootstrap initializes Bifrost, registers all configured plugins and the
// /api/o2router/* routes, and installs the public and admin handler chains. It is
// idempotent after success. A failed startup closes the gateway.
func (g *Gateway) Bootstrap(ctx context.Context) error {
	g.bootMu.Lock()
	if g.closed {
		g.bootMu.Unlock()
		return errors.New("o2router: gateway is closed")
	}
	if g.booted {
		g.bootMu.Unlock()
		return nil
	}
	err := g.bootstrap(ctx)
	g.booted, g.closed = err == nil, err != nil
	g.bootMu.Unlock()
	if err != nil {
		return errors.Join(err, g.cleanup(false))
	}
	return nil
}

func (g *Gateway) bootstrap(ctx context.Context) error {
	if err := g.openBus(ctx); err != nil {
		return err
	}
	ctx, g.cancel = context.WithCancel(ctx)
	bootstrapGlobalMu.Lock()
	level, _ := parseLogLevel(g.opts.logLevel) // validated by New
	sharedBifrostLogger.set(g.log, level)
	installLoggersOnce.Do(func() {
		lib.SetLogger(sharedBifrostLogger)
		bifrostserver.SetLogger(sharedBifrostLogger)
		handlers.SetLogger(sharedBifrostLogger)
	})
	preRegistered, clearHook := g.installPreBootstrapHooks()
	err := g.bootstrapWithRelay(ctx)
	clearHook()
	// Drain under the bootstrap lock even on error; see ADR-0001.
	startupChanges := lib.DrainStartupAuditChanges()
	bootstrapGlobalMu.Unlock()
	g.markPreRegisteredOwned(preRegistered)
	if err != nil {
		return fmt.Errorf("o2router: bootstrap bifrost: %w", err)
	}
	if g.providerRelay != nil {
		if err := g.providerRelay.verifyConfiguredTargets(g.srv.Config.LiveStore, g.srv.Config.GlobalProxyConfig()); err != nil {
			return err
		}
		g.providerRelay.attachRemovals(g.srv.Config.LiveStore)
		g.status.Register("provider_relay", func() any { return g.providerRelay.relay.Status() })
	}
	if g.webSearch != nil {
		if err := g.webSearch.postBootstrap(); err != nil {
			return err
		}
	}
	if g.srv.BasePath != "" {
		return errBasePath
	}
	if err := g.setupCluster(ctx); err != nil {
		return err
	}
	g.audit.recordStartup(ctx, startupChanges)

	if err := g.registerPlugins(preRegistered); err != nil {
		return err
	}

	if err := g.installHandlers(); err != nil {
		return err
	}
	if g.sync != nil {
		g.sync.start()
	}
	g.status.RegisterReady("gateway", func(context.Context) error {
		if g.draining.Load() {
			return plugin.NotReadyError("draining")
		}
		return nil
	})

	return nil
}

func preRegisterMCPPlugin(cfg *lib.Config, entry pluginEntry) error {
	name := entry.plugin.GetName()
	if cfg.IsPluginLoaded(name) ||
		lib.IsBuiltinPlugin(name) ||
		lib.IsFixedBuiltinPlugin(name) ||
		slices.ContainsFunc(cfg.PluginConfigs, func(pc *schemas.PluginConfig) bool {
			return pc != nil && pc.Name == name && pc.Enabled && pc.Path != nil && strings.TrimSpace(*pc.Path) != ""
		}) {
		return fmt.Errorf("o2router: duplicate plugin %q already loaded by Bifrost", name)
	}
	placement, order := entry.placement, entry.order
	if err := cfg.ReloadPlugin(entry.plugin); err != nil {
		return fmt.Errorf("o2router: register plugin %q: %w", name, err)
	}
	cfg.SetPluginOrderInfo(name, &placement, &order)
	cfg.UpdatePluginOverallStatus(name, name, schemas.PluginStatusActive,
		[]string{fmt.Sprintf("plugin %s loaded", name)}, bifrostserver.InferPluginTypes(entry.plugin))
	return nil
}

// installPreBootstrapHooks pre-registers compiled-in MCPConnectionPlugin
// instances and runs pre-bootstrap websearch store validation and discovery
// store wiring via RegisterLiveStoreLoadHook before LoadPlugins, bifrost.Init,
// and DialBootMCPClients run.
func (g *Gateway) installPreBootstrapHooks() (map[string]bool, func()) {
	var mcpEntries []pluginEntry
	for _, entry := range g.opts.plugins {
		if _, ok := entry.plugin.(schemas.MCPConnectionPlugin); ok {
			mcpEntries = append(mcpEntries, entry)
		}
	}
	if len(mcpEntries) == 0 && g.webSearch == nil {
		return nil, func() {}
	}
	preRegistered := make(map[string]bool, len(mcpEntries))
	lib.RegisterLiveStoreLoadHook(func(ctx context.Context, cfg *lib.Config) error {
		for _, entry := range mcpEntries {
			if err := preRegisterMCPPlugin(cfg, entry); err != nil {
				return err
			}
			preRegistered[entry.plugin.GetName()] = true
		}
		if g.webSearch != nil {
			if err := g.webSearch.validatePreBootstrap(ctx, cfg); err != nil {
				return err
			}
		}
		return nil
	})
	return preRegistered, func() { lib.RegisterLiveStoreLoadHook(nil) }
}

func (g *Gateway) markPreRegisteredOwned(preRegistered map[string]bool) {
	if g.srv.Client == nil || len(preRegistered) == 0 {
		return
	}
	for i, entry := range g.opts.plugins {
		if !preRegistered[entry.plugin.GetName()] {
			continue
		}
		if loaded, err := g.srv.Config.FindPluginByName(entry.plugin.GetName()); err == nil && loaded == entry.plugin {
			g.opts.plugins[i].coreOwned = true
		}
	}
}

// Keep compiled-in plugins out of PluginConfigs so Bifrost never opens them as .so files.
func (g *Gateway) registerPlugins(preRegistered map[string]bool) error {
	for i, entry := range g.opts.plugins {
		name := entry.plugin.GetName()
		if preRegistered[name] {
			loaded, err := g.srv.Config.FindPluginByName(name)
			if err != nil || loaded != entry.plugin {
				return fmt.Errorf("o2router: duplicate plugin %q already loaded by Bifrost", name)
			}
			// Restore active status in case a stale path-less or disabled
			// PluginConfigs row caused loadCustomPlugins to overwrite it.
			g.srv.Config.UpdatePluginOverallStatus(name, name, schemas.PluginStatusActive,
				[]string{fmt.Sprintf("plugin %s loaded", name)}, bifrostserver.InferPluginTypes(entry.plugin))
		} else {
			if g.srv.Config.IsPluginLoaded(name) {
				return fmt.Errorf("o2router: duplicate plugin %q already loaded by Bifrost", name)
			}
			placement, order := entry.placement, entry.order
			if err := g.srv.SyncLoadedPlugin(g.srv.PluginInitContext(), name, entry.plugin, &placement, &order); err != nil {
				return fmt.Errorf("o2router: register plugin %q: %w", name, err)
			}
		}
		// Client.Shutdown calls Cleanup on both of these plugin lists.
		_, llm := entry.plugin.(schemas.LLMPlugin)
		_, mcp := entry.plugin.(schemas.MCPPlugin)
		g.opts.plugins[i].coreOwned = llm || mcp
		if d, ok := entry.plugin.(plugin.Drainer); ok {
			g.drainers = append(g.drainers, d)
		}
		if p, ok := entry.plugin.(plugin.ClusterPublisher); ok && g.sync != nil {
			p.SetClusterPublish(g.sync.publishEvent)
		}
	}
	return g.registerInternalGatewayPlugins()
}

func (g *Gateway) registerInternalGatewayPlugins() error {
	if g.webSearch != nil {
		internalPlugins := []struct {
			plugin    schemas.BasePlugin
			placement schemas.PluginPlacement
			order     int
		}{
			{g.webSearch.settleGuard, schemas.PluginPlacementPreBuiltin, webSearchSettleGuardOrder},
			{g.webSearch.cacheGuard, schemas.PluginPlacementBuiltin, webSearchCacheGuardOrder},
			{g.webSearch.postBuiltin, schemas.PluginPlacementPostBuiltin, webSearchPostBuiltinOrder},
		}
		for _, ip := range internalPlugins {
			placement, order := ip.placement, ip.order
			if err := g.srv.SyncLoadedPlugin(g.srv.PluginInitContext(), ip.plugin.GetName(), ip.plugin, &placement, &order); err != nil {
				return fmt.Errorf("o2router: register plugin %q: %w", ip.plugin.GetName(), err)
			}
		}
	}
	if g.providerRelay != nil {
		placement, order := schemas.PluginPlacementPostBuiltin, providerRelayOrder
		if err := g.srv.SyncLoadedPlugin(g.srv.PluginInitContext(), g.providerRelay.plugin.GetName(), g.providerRelay.plugin, &placement, &order); err != nil {
			return fmt.Errorf("o2router: register plugin %q: %w", g.providerRelay.plugin.GetName(), err)
		}
	}
	return nil
}

func (g *Gateway) hasPlugin(name string) bool {
	return slices.ContainsFunc(g.opts.plugins, func(entry pluginEntry) bool {
		return entry.plugin.GetName() == name
	})
}

func (g *Gateway) jwtauthRequiresMTLS() bool {
	entry, ok := g.status.Snapshot()["jwtauth"].(map[string]any)
	if !ok {
		return false
	}
	required, _ := entry["mtls_binding_required"].(bool)
	return required
}

func buildAuditLog(admin *adminBind, custom []AuditSink, eg egress.Options, log *slog.Logger, meter metric.Meter) (*auditLog, error) {
	a := newAuditLog(log, meter)
	if admin != nil && admin.cfg.Audit != nil {
		a.auditReads = admin.cfg.Audit.AuditReads
		if err := attachAuditSinks(a, *admin.cfg.Audit, eg, log); err != nil {
			_ = a.close()
			return nil, fmt.Errorf("o2router: admin_api.audit: %w", err)
		}
	}
	for _, s := range custom {
		a.attachSink(s, true)
	}
	return a, nil
}

func attachAuditSinks(a *auditLog, ac AuditConfig, eg egress.Options, log *slog.Logger) error {
	if strings.TrimSpace(ac.FilePath) != "" {
		fs, err := NewJSONLAuditSink(ac.FilePath)
		if err != nil {
			return err
		}
		a.attachSink(fs, ac.IncludeSnapshots)
		a.fileEnabled = true
	}
	if strings.TrimSpace(ac.WebhookURL) == "" {
		return nil
	}
	timeout := ac.WebhookTimeout
	if timeout <= 0 {
		timeout = defaultAuditWebhookTimeout
	}
	client, err := egress.NewClient(egress.ApplyOperator(eg, timeout))
	if err != nil {
		return err
	}
	ws, err := NewWebhookAuditSink(WebhookAuditConfig{
		URL: ac.WebhookURL, Token: ac.WebhookToken, AllowHTTP: ac.AllowHTTP,
		Timeout: timeout, SpoolPath: ac.WebhookSpoolPath,
	}, client, log)
	if err != nil {
		return err
	}
	ws.onError = a.recordSinkError
	a.attachSink(ws, ac.IncludeSnapshots)
	a.webhookEnabled = true
	return nil
}

// Run bootstraps and runs the HTTP server as a process-main entrypoint until ctx
// is cancelled or SIGINT/SIGTERM arrives, then drains open requests and cleans up
// plugins. Because BifrostHTTPServer.Start traps process signals internally, Run
// sends SIGTERM to the current process when ctx cancels; library callers embedding
// O2 Router inside a larger process should use Bootstrap, Handler, and Close directly.
func (g *Gateway) Run(ctx context.Context) error {
	if !g.runMu.TryLock() {
		return errors.New("o2router: gateway is already running")
	}
	defer g.runMu.Unlock()

	startup, stopSignals := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
	defer stopSignals()

	bifrostStopped := false
	defer func() {
		if cerr := g.close(bifrostStopped); cerr != nil {
			g.log.Warn("o2router: cleanup error", "error", cerr)
		}
	}()

	if err := g.Bootstrap(startup); err != nil {
		return err
	}

	stopDraining := context.AfterFunc(startup, func() { g.draining.Store(true) })
	defer stopDraining()

	if len(g.drainers) != 0 && g.opts.drainTimeout > 0 {
		stopDrain := endAfterDrain(startup.Done(), g.drainers, g.opts.drainTimeout, g.log, trackActiveTCP(g.srv.Server))
		defer stopDrain()
	}

	// The admin listener is served by Bifrost's own server, so the Shutdown that
	// Start runs on SIGTERM drains it before Bifrost's client and stores close.
	if g.admin != nil {
		ln, err := (&net.ListenConfig{}).Listen(startup, "tcp", g.admin.addr)
		if err != nil {
			return fmt.Errorf("o2router: admin listener: %w", err)
		}
		defer func() { _ = ln.Close() }()
		g.log.Info("o2router: admin API listening", "listen", ln.Addr().String())
		go func() {
			if err := g.srv.Server.Serve(ln); err != nil && !errors.Is(err, net.ErrClosed) {
				g.log.Error("o2router: admin listener stopped", "error", err)
			}
		}()
	}

	terminate := func() error {
		return syscall.Kill(os.Getpid(), syscall.SIGTERM)
	}
	if err := startAndRelayStop(startup, g.srv.Start, liveProbe(g.opts.host, g.opts.port), terminate, g.log); err != nil {
		return fmt.Errorf("o2router: serve: %w", err)
	}
	bifrostStopped = true
	return nil
}

// Close releases gateway resources. Drain external servers before calling it.
// When using Run, cancel its context instead. Run owns shutdown.
func (g *Gateway) Close() error {
	return g.close(false)
}

func (g *Gateway) close(bifrostStopped bool) error {
	g.draining.Store(true)
	g.bootMu.Lock()
	if g.closed {
		g.bootMu.Unlock()
		return nil
	}
	g.closed = true
	g.bootMu.Unlock()
	return g.cleanup(bifrostStopped)
}

func (g *Gateway) cleanup(bifrostStopped bool) error {
	if g.sync != nil {
		g.sync.stop()
	}
	var errs []error
	if g.cancel != nil {
		g.cancel()
		if !bifrostStopped {
			errs = append(errs, g.stopEmbeddedServer())
		}
	}
	for _, entry := range slices.Backward(g.opts.plugins) {
		if entry.coreOwned {
			continue
		}
		p := entry.plugin
		if err := p.Cleanup(); err != nil {
			errs = append(errs, fmt.Errorf("cleanup %s: %w", p.GetName(), err))
		}
	}
	if g.providerRelay != nil {
		if err := g.providerRelay.close(); err != nil {
			errs = append(errs, fmt.Errorf("close provider relay: %w", err))
		}
	}
	if g.audit != nil {
		if err := g.audit.close(); err != nil {
			errs = append(errs, fmt.Errorf("close audit sinks: %w", err))
		}
	}
	bus := g.bus
	if bus == nil {
		bus = g.opts.clusterBus
	}
	if bus != nil {
		if err := bus.Close(); err != nil {
			errs = append(errs, fmt.Errorf("close cluster bus: %w", err))
		}
	}
	return errors.Join(errs...)
}

// Handler returns the root fasthttp.RequestHandler (available after Bootstrap).
// It sends each connection to the admin chain when it arrived on the admin
// listener and to the public chain otherwise.
func (g *Gateway) Handler() fasthttp.RequestHandler {
	g.bootMu.Lock()
	defer g.bootMu.Unlock()
	if !g.booted || g.closed {
		return nil
	}
	return g.srv.Server.Handler
}

// AdminHandler returns the admin listener's handler chain (available after
// Bootstrap), or nil when the admin listener is off.
func (g *Gateway) AdminHandler() fasthttp.RequestHandler {
	g.bootMu.Lock()
	defer g.bootMu.Unlock()
	if !g.booted || g.closed {
		return nil
	}
	return g.adminHandler
}

// installHandlers builds the public and admin chains over Bifrost's handler.
// Both listeners share one fasthttp.Server, so server-wide bounds come from the
// public edge config.
func (g *Gateway) installHandlers() error {
	g.registerNativeO2RouterRoutes()
	if err := g.registerCompactRoute(); err != nil {
		return err
	}
	if err := g.registerPublicRoutes(); err != nil {
		return err
	}
	if err := g.wrapProviderRelayAdminRoutes(); err != nil {
		return err
	}
	if err := g.wrapWebSearchAdminRoutes(); err != nil {
		return err
	}
	bifrost := g.withWebSearchHeaders(withRelayHeaderStrip(g.withUsageLabels(g.srv.Server.Handler)))
	routes := g.srv.Router.List()

	publicCfg := edge.Config{Mode: edge.ModePassthrough}
	if g.opts.edgeCfg != nil {
		publicCfg = *g.opts.edgeCfg
	}
	// Bifrost's own request body middleware still bounds bodies on a listener whose
	// edge sets no cap, so the two listeners' caps are independent.
	var adminCfg edge.Config
	if g.admin != nil && g.admin.cfg.Edge != nil {
		adminCfg = *g.admin.cfg.Edge
	}
	if g.hasPlugin("o2router.jwtauth") {
		publicCfg.EmitClientCertHeader = true
		adminCfg.EmitClientCertHeader = true
		if g.jwtauthRequiresMTLS() && !publicCfg.ClientCert.Enabled {
			g.log.Warn("o2router: jwtauth requires mTLS binding but edge.client_cert.enabled is false; bearer tokens will fail mTLS binding")
		}
	}

	pub, err := edge.NewForSurface(
		publicCfg,
		edge.Surface{Routes: routes},
		g.log,
		edge.WithMeter(g.opts.meter),
		edge.WithListenerName("public"),
		edge.WithReadyCheck(g.status.Readiness),
	)
	if err != nil {
		return fmt.Errorf("o2router: install edge: %w", err)
	}
	edge.ApplyServerLimits(g.srv.Server, publicCfg, g.log)
	g.status.Register("edge", func() any { return pub.Status() })
	public := pub.Wrap(bifrost)
	if g.policy != nil {
		public = g.policy.pin(public)
	}
	g.srv.Server.Handler = public
	if g.admin == nil {
		return nil
	}
	return g.installAdmin(adminCfg, routes, bifrost, public)
}

// installAdmin builds the admin chain and routes each connection by the listener
// it arrived on.
func (g *Gateway) installAdmin(adminCfg edge.Config, routes map[string][]string, bifrost, public fasthttp.RequestHandler) error {
	adm, err := edge.NewForSurface(
		adminCfg,
		edge.Surface{Admin: true, BifrostMCP: g.admin.cfg.BifrostMCP, MCPOAuthConsent: g.admin.cfg.MCPOAuthConsent, Routes: routes},
		g.log,
		edge.WithMeter(g.opts.meter),
		edge.WithListenerName("admin"),
		edge.WithReadyCheck(g.status.Readiness),
	)
	if err != nil {
		return fmt.Errorf("o2router: install admin_api.edge: %w", err)
	}
	g.status.Register("admin_api", func() any {
		return map[string]any{
			"listen":            g.admin.addr,
			"bifrost_mcp":       g.admin.cfg.BifrostMCP,
			"mcp_oauth_consent": g.admin.cfg.MCPOAuthConsent,
			"edge":              adm.Status(),
			"audit":             g.audit.status(),
		}
	})
	if am := g.srv.AuthMiddleware; g.admin.exposed() && (am == nil || (!am.IsDashboardAuthActive() && !am.HasSetupToken())) {
		g.log.Warn("o2router: Bifrost dashboard auth is off, so the admin listener is a full admin surface for anyone who can reach it", "listen", g.admin.addr)
	}
	next := g.audit.wrap(bifrost)
	if g.sync != nil && g.sync.config {
		next = g.sync.wrap(next)
	}
	if g.clusterCfg.BlockGovernance() {
		next = singleNodeGovernanceGuard(next)
	}
	admin := adm.Wrap(next)
	g.adminHandler = admin
	bind := g.admin
	g.srv.Server.Handler = func(ctx *fasthttp.RequestCtx) {
		if bind.isAdminConn(ctx) {
			admin(ctx)
			return
		}
		public(ctx)
	}
	return nil
}

// Server returns the underlying BifrostHTTPServer for advanced callers.
func (g *Gateway) Server() *bifrostserver.BifrostHTTPServer { return g.srv }

// Status returns the gateway's StatusRegistry.
func (g *Gateway) Status() *plugin.StatusRegistry { return g.status }

func (g *Gateway) registerCompactRoute() error {
	for _, entry := range g.opts.plugins {
		if entry.plugin.GetName() != compactapi.PluginName {
			continue
		}
		handler, _ := g.srv.Router.Lookup(fasthttp.MethodPost, "/v1/chat/completions", nil)
		if handler == nil {
			return errors.New("o2router: compaction requires the Bifrost chat inference handler")
		}
		// Reuse the whole inference middleware chain, not a second client or
		// a direct call that skips caller auth and usage settlement.
		g.srv.Router.POST(compactapi.Path, g.compactHandler(handler))
		break
	}
	return nil
}

func (g *Gateway) compactHandler(next fasthttp.RequestHandler) fasthttp.RequestHandler {
	cfg := g.srv.Config
	mayClassify := compactRoutingCheck(cfg)
	injectsTools := func(provider string) bool {
		record, ok := cfg.LiveStore.Collections.Providers.Get(provider)
		if !ok {
			return true
		}
		for _, it := range record.Config.InjectedTools {
			if g.webSearch != nil && g.webSearch.isSyntheticInjectedTool(it) {
				continue
			}
			return true
		}
		return false
	}
	return func(ctx *fasthttp.RequestCtx) {
		if string(ctx.Request.URI().PathOriginal()) != compactapi.Path || !cfg.IsPluginLoaded(compactapi.PluginName) {
			ctx.NotFound()
			return
		}
		retainsContent := cfg.ObjectStore != nil && cfg.ClientSettings().RetainContentInObjectStorage
		// A semantic lookup can call an additional embedding provider; the
		// pinned plugin only lets requests bypass writes, not lookups.
		if retainsContent || cfg.IsPluginLoaded("semantic_cache") {
			ctx.SetStatusCode(fasthttp.StatusServiceUnavailable)
			ctx.SetContentType("application/json")
			ctx.SetBodyString(`{"error":{"code":"compaction_retention_policy","message":"Portable compaction requires semantic caching and hidden content retention to be off."}}`)
			return
		}
		if mayClassify() {
			ctx.SetStatusCode(fasthttp.StatusServiceUnavailable)
			ctx.SetContentType("application/json")
			ctx.SetBodyString(`{"error":{"code":"compaction_routing_policy","message":"Portable compaction requires routing without model-based classification."}}`)
			return
		}
		ctx.SetUserValue(compactapi.ProviderInjectsTools{}, injectsTools)
		next(ctx)
	}
}

func (g *Gateway) registerNativeO2RouterRoutes() {
	var mws []schemas.BifrostHTTPMiddleware
	if g.srv.AuthMiddleware != nil {
		mws = append(mws, g.srv.AuthMiddleware.SetupLockMiddleware(), g.srv.AuthMiddleware.APIMiddleware())
	}
	g.srv.Router.GET("/api/o2router/status", lib.ChainMiddlewares(func(ctx *fasthttp.RequestCtx) {
		ctx.SetStatusCode(fasthttp.StatusOK)
		ctx.SetContentType("application/json")
		b, _ := json.Marshal(map[string]any{
			"version": version.Version,
			"modules": g.moduleStatus(),
		})
		ctx.SetBody(b)
	}, mws...))
	g.srv.Router.GET("/api/o2router/me", lib.ChainMiddlewares(func(ctx *fasthttp.RequestCtx) {
		ctx.SetStatusCode(fasthttp.StatusOK)
		ctx.SetContentType("application/json")
		resp := map[string]any{
			"authenticated": false,
			"auth_mode":     "none",
			"role":          "",
		}
		if g.srv.AuthMiddleware != nil {
			resp["authenticated"] = true
			resp["auth_mode"] = "bifrost"
			resp["role"] = "admin"
		}
		b, _ := json.Marshal(resp)
		ctx.SetBody(b)
	}, mws...))
	g.srv.Router.GET("/api/o2router/audit", lib.ChainMiddlewares(g.audit.serve, mws...))
	g.srv.Router.GET("/api/o2router/cluster/events", lib.ChainMiddlewares(g.serveClusterEvents, mws...))
}
