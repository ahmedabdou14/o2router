// Package limits provides distributed rate limiting (RPM, TPM with input-estimate
// reconciliation), leased in-flight concurrency caps, request and token quotas over
// longer windows, and USD budgets as a standard Bifrost plugin.
//
// It runs behind a clean Store port with three built-in backends: MemoryStore (zero
// external dependencies, process-local exact), ValkeyStore (cluster-exact Lua
// scripts with background lease renewal and configurable fail_open, fail_closed, or
// local_fallback behavior), and PostgresStore (shared counters in PostgreSQL).
// Each logical request is counted once across fallback attempts,
// and its cost, priced by Bifrost's model catalog, is charged once when it settles.
package limits

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	bifrost "github.com/maximhq/bifrost/core"
	"github.com/maximhq/bifrost/core/schemas"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"

	"github.com/ahmedabdou14/o2router/internal/budgetsubject"
	"github.com/ahmedabdou14/o2router/internal/cfgutil"
	"github.com/ahmedabdou14/o2router/internal/identity"
	"github.com/ahmedabdou14/o2router/internal/livepolicy"
	"github.com/ahmedabdou14/o2router/internal/settle"
	"github.com/ahmedabdou14/o2router/plugin"
)

// PluginName is the Bifrost plugin name for limits.
const PluginName = "o2router.limits"

const (
	backendValkey   = "valkey"
	backendPostgres = "postgres"
	scopeGlobal     = "global"
)

// ScopeRule defines rate and concurrency limits for one identity scope.
type ScopeRule struct {
	Scope             string       `json:"scope" yaml:"scope"` // "vk", "team", "customer", "user", "global"
	RequestsPerMinute int          `json:"requests_per_minute,omitempty" yaml:"requests_per_minute,omitempty"`
	TokensPerMinute   int          `json:"tokens_per_minute,omitempty" yaml:"tokens_per_minute,omitempty"`
	MaxInFlight       int          `json:"max_in_flight,omitempty" yaml:"max_in_flight,omitempty"`
	Budgets           []BudgetRule `json:"budgets,omitempty" yaml:"budgets,omitempty"`
	Quotas            []QuotaRule  `json:"quotas,omitempty" yaml:"quotas,omitempty"`
}

// BudgetRule caps the USD a scope spends per window. Window is "1h", "24h"
// (or "1d"), "7d", "30d" or "monthly" (the UTC calendar month).
type BudgetRule struct {
	Window   string  `json:"window" yaml:"window"`
	LimitUSD float64 `json:"limit_usd" yaml:"limit_usd"`
	// AlertThresholds are fractions of LimitUSD, each in (0, 1), that raise one
	// budget.threshold alert per window.
	AlertThresholds []float64 `json:"alert_thresholds,omitempty" yaml:"alert_thresholds,omitempty"`
}

// QuotaRule caps a scope's requests and tokens per window, with the windows
// of BudgetRule. A zero field is no cap.
type QuotaRule struct {
	Window      string `json:"window" yaml:"window"`
	MaxRequests int64  `json:"max_requests,omitempty" yaml:"max_requests,omitempty"`
	MaxTokens   int64  `json:"max_tokens,omitempty" yaml:"max_tokens,omitempty"`
}

// Config configures the limits plugin.
type Config struct {
	TokenCountsPerMinute *int            `json:"token_counts_per_minute,omitempty" yaml:"token_counts_per_minute,omitempty"`
	Enabled              bool            `json:"enabled,omitempty" yaml:"enabled,omitempty"`
	Backend              string          `json:"backend,omitempty" yaml:"backend,omitempty"` // "memory" (default), "valkey", or "postgres"
	ValkeyURL            string          `json:"valkey_url,omitempty" yaml:"valkey_url,omitempty"`
	Postgres             *PostgresConfig `json:"postgres,omitempty" yaml:"postgres,omitempty"`
	Rolling              *RollingConfig  `json:"rolling,omitempty" yaml:"rolling,omitempty"`
	Priority             *PriorityConfig `json:"priority,omitempty" yaml:"priority,omitempty"`
	Pressure             *PressureConfig `json:"pressure,omitempty" yaml:"pressure,omitempty"`
	FailMode             FailMode        `json:"fail_mode,omitempty" yaml:"fail_mode,omitempty"` // "fail_open" (default), "fail_closed", "local_fallback"
	Timeout              time.Duration   `json:"timeout,omitempty" yaml:"timeout,omitempty"`
	Lease                time.Duration   `json:"lease,omitempty" yaml:"lease,omitempty"`
	Window               time.Duration   `json:"window,omitempty" yaml:"window,omitempty"`
	MaxHold              time.Duration   `json:"max_hold,omitempty" yaml:"max_hold,omitempty"`
	Rules                []ScopeRule     `json:"rules,omitempty" yaml:"rules,omitempty"`
	// Overrides maps "<scope>:<id>" (e.g. "vk:vk-vip") to custom limits overriding Rules for that scope.
	Overrides map[string]ScopeRule `json:"overrides,omitempty" yaml:"overrides,omitempty"`
}

type (
	recordKey      struct{}
	retryMillisKey struct{}
)

const (
	reqStateNew int32 = iota
	reqStateAdmitted
	reqStateEnded
)

type trackedRequest struct {
	headerVK      string
	priorityTier  string
	routeProvider string
	routeModel    string
	tenant        string
	requestID     string
	scopes        []ScopeLimit
	held          Held
	requestType   schemas.RequestType
	admitted      time.Time
	needsRenew    bool
	budgeted      bool
	state         atomic.Int32
	retryAfter    atomic.Int64
	transport     *trackedRequest
	// attemptActive is true only while a single synchronous PreLLMHook->upstream->PostLLMHook
	// attempt (or pre-stream attempt before the first chunk) is executing.
	attemptActive          atomic.Bool
	committed              atomic.Bool
	sawOutputBeforeHandoff atomic.Bool
	overdueLogged          atomic.Bool
	observedAttemptSeq     atomic.Uint64
	lifecycle              atomic.Pointer[settle.Lifecycle]
	fallbacks              settle.Fallbacks

	// billedMu guards accumulated intermediate charges, pending deferred startup
	// charges, deduplication sequences, and terminal state claims.
	billedMu              sync.Mutex
	billedTokens          int
	billedCost            int64
	foldedAttemptSeq      uint64
	chunkAttemptSeq       uint64
	chunkSeq              uint64
	pendingErrAttemptSeq  uint64
	pendingErrTokens      int
	pendingErrCost        int64
	pendingRespAttemptSeq uint64
	pendingRespTokens     int
	pendingRespCost       int64

	abandon  settle.Abandon
	reported settle.Reported
	root     *schemas.BifrostContext
	done     chan struct{}
}

func (r *trackedRequest) isCommitted(ctx *schemas.BifrostContext) bool {
	return r.committed.Load() || (r.sawOutputBeforeHandoff.Load() && settle.IsStreamHandedOff(ctx))
}

func (r *trackedRequest) resetAttemptOutputLocked() {
	r.reported.Reset()
	r.sawOutputBeforeHandoff.Store(false)
}

func (r *trackedRequest) clearPendingLocked() {
	r.pendingErrAttemptSeq = 0
	r.pendingErrTokens = 0
	r.pendingErrCost = 0
	r.pendingRespAttemptSeq = 0
	r.pendingRespTokens = 0
	r.pendingRespCost = 0
}

// Plugin implements Bifrost LLMPlugin, HTTPTransportPlugin (backstop & Retry-After header),
// and plugin.Drainer (releasing active leases before shutdown closes the store).
type Plugin struct {
	cfg           Config
	policy        *ruleSet
	backend       string
	store         Store
	wrapStore     func(Store) Store
	costEstimator CostEstimator
	refresher     LeaseRefresher
	valkeyRef     *ValkeyStore
	postgresRef   *PostgresStore
	aimd          *pressure
	priorityPol   priorityPolicy
	shedTotal     atomic.Int64
	lease         time.Duration
	maxHold       time.Duration
	nowFn         func() time.Time
	log           *slog.Logger

	openMu       sync.Mutex
	open         map[*trackedRequest]struct{}
	closed       bool
	renewActive  int
	renewRunning bool
	renewStop    context.CancelFunc
	renewWG      sync.WaitGroup
	cleanupOnce  sync.Once
	cleanupErr   error

	admittedTotal atomic.Int64
	refusedTotal  atomic.Int64
	inFlightNow   atomic.Int64
	fallbackIDSeq atomic.Int64

	budgetRefused atomic.Int64
	budgetAlerts  atomic.Int64
	costSettled   atomic.Int64
	meter         metric.Meter
	metrics       metrics
	publish       atomic.Pointer[func(plugin.Event)]
}

// metrics are the plugin's OpenTelemetry instruments; nil ones record nothing.
type metrics struct {
	admitted      metric.Int64Counter
	refused       metric.Int64Counter
	budgetRefused metric.Int64Counter
	budgetAlerts  metric.Int64Counter
	costSettled   metric.Int64Counter
	gaugeReg      metric.Registration
	refuseOpts    map[refuseKey]metric.AddOption
	budgetOpts    map[budgetKey]metric.AddOption
}

type refuseKey struct {
	scope string
	kind  Kind
}

type budgetKey struct {
	scope  string
	window string
}

var (
	_ schemas.LLMPlugin           = (*Plugin)(nil)
	_ schemas.HTTPTransportPlugin = (*Plugin)(nil)
	_ plugin.Drainer              = (*Plugin)(nil)
	_ plugin.ClusterPublisher     = (*Plugin)(nil)
)

// CostEstimator returns the micro-USD budget reservation to request at admission
// for a budgeted request. Returning 0 or leaving it unset keeps the default
// settle-only budget policy (ADR-0018).
type CostEstimator func(ctx *schemas.BifrostContext, req *schemas.BifrostRequest, scopes []ScopeLimit) int64

// Option configures a Plugin.
type Option func(*Plugin)

const customerScope = "customer"

// WithMeter records rate-limit, concurrency, budget, cost, and Valkey health metrics on m.
func WithMeter(m metric.Meter) Option {
	return func(p *Plugin) {
		p.meter = m
	}
}

func (p *Plugin) initMetrics() {
	m := p.meter
	if m == nil {
		return
	}
	p.metrics.admitted, _ = m.Int64Counter("o2router.limits.admitted", metric.WithUnit("{request}"))
	p.metrics.refused, _ = m.Int64Counter("o2router.limits.refused", metric.WithUnit("{request}"))
	p.metrics.budgetRefused, _ = m.Int64Counter("o2router.limits.budget.refused", metric.WithUnit("{request}"))
	p.metrics.budgetAlerts, _ = m.Int64Counter("o2router.limits.budget.alerts", metric.WithUnit("{alert}"))
	p.metrics.costSettled, _ = m.Int64Counter("o2router.limits.cost.settled", metric.WithUnit("{micro_usd}"))

	scopes := []string{"vk", "team", customerScope, "user", scopeGlobal, "token_count"}
	kinds := []Kind{KindRequests, KindTokens, KindInFlight, KindBudget, KindUnavailable, KindPriority}
	p.metrics.refuseOpts = make(map[refuseKey]metric.AddOption, len(scopes)*len(kinds))
	for _, sc := range scopes {
		for _, k := range kinds {
			p.metrics.refuseOpts[refuseKey{scope: sc, kind: k}] = metric.WithAttributes(
				attribute.String("scope", sc),
				attribute.String("kind", string(k)),
			)
		}
	}
	windows := []string{WindowHour, WindowDay, WindowWeek, Window30Days, WindowMonthly}
	p.metrics.budgetOpts = make(map[budgetKey]metric.AddOption, len(scopes)*len(windows))
	for _, sc := range scopes {
		for _, w := range windows {
			p.metrics.budgetOpts[budgetKey{scope: sc, window: w}] = metric.WithAttributes(
				attribute.String("scope", sc),
				attribute.String("window", w),
			)
		}
	}

	inFlight, err1 := m.Int64ObservableGauge("o2router.limits.in_flight", metric.WithUnit("{request}"))
	degraded, err2 := m.Int64ObservableGauge("o2router.limits.valkey.degraded", metric.WithUnit("1"))
	if err1 == nil && err2 == nil {
		p.metrics.gaugeReg, _ = m.RegisterCallback(func(_ context.Context, o metric.Observer) error {
			o.ObserveInt64(inFlight, p.inFlightNow.Load())
			var d int64
			if p.valkeyRef != nil && p.valkeyRef.IsDegraded() {
				d = 1
			}
			o.ObserveInt64(degraded, d)
			return nil
		}, inFlight, degraded)
	}
}

// WithCostEstimator installs a custom admission-time cost estimator for budgeted
// scopes. When the active Store implements BudgetReserver, Plugin passes the
// returned micro-USD amount to AdmitBudget instead of calling Admit.
func WithCostEstimator(fn CostEstimator) Option {
	return func(p *Plugin) {
		p.costEstimator = fn
	}
}

// WithStore replaces the built-in memory or valkey Store with a custom Store.
// When supplied to New or Factory, built-in backend construction is skipped while
// rules, fail_mode, and durations are still validated.
func WithStore(s Store) Option {
	return func(p *Plugin) {
		if s != nil {
			p.store = s
		}
	}
}

// WithStoreWrapper wraps the active Store (built-in or supplied via WithStore)
// with a decorator such as a drop-in BudgetReserver. Multiple wrappers compose
// in the order registered.
func WithStoreWrapper(fn func(Store) Store) Option {
	return func(p *Plugin) {
		if fn == nil {
			return
		}
		prev := p.wrapStore
		if prev == nil {
			p.wrapStore = fn
			return
		}
		p.wrapStore = func(s Store) Store {
			return fn(prev(s))
		}
	}
}

// New builds a limits Plugin using either MemoryStore or ValkeyStore according to cfg,
// or a custom Store supplied via WithStore.
func New(cfg Config, log *slog.Logger, opts ...Option) (*Plugin, error) {
	if log == nil {
		log = slog.Default()
	}
	p := &Plugin{log: log, nowFn: time.Now, open: map[*trackedRequest]struct{}{}}
	for _, o := range opts {
		if o != nil {
			o(p)
		}
	}
	customStore := p.store != nil
	backend := resolveBackend(cfg, customStore)
	var err error
	cfg, err = prepareConfig(cfg, backend, customStore)
	if err != nil {
		return nil, err
	}

	var vstore *ValkeyStore
	if !customStore {
		var err error
		p.store, vstore, err = buildBackendStore(cfg, backend, log)
		if err != nil {
			return nil, err
		}
	} else if vs, ok := p.store.(*ValkeyStore); ok {
		vstore = vs
	}
	p.finishInit(cfg, backend, vstore)
	return p, nil
}

func resolveBackend(cfg Config, customStore bool) string {
	if backend := strings.ToLower(strings.TrimSpace(cfg.Backend)); backend != "" {
		return backend
	}
	switch {
	case customStore:
		return "custom"
	case strings.TrimSpace(cfg.ValkeyURL) != "":
		return backendValkey
	case strings.TrimSpace(cfg.postgresCfg().DSN) != "":
		return backendPostgres
	default:
		return "memory"
	}
}

func buildBackendStore(cfg Config, backend string, log *slog.Logger) (Store, *ValkeyStore, error) {
	window := cfg.Window
	if window <= 0 {
		window = defaultWindow
	}
	lease := cfg.Lease
	if lease <= 0 {
		lease = defaultLease
	}
	maxHold := cfg.MaxHold
	if maxHold <= 0 {
		maxHold = max(defaultMaxHold, lease)
	}
	switch backend {
	case "memory":
		return NewMemoryStoreWithOptions(MemoryOptions{
			Window:      window,
			Lease:       lease,
			MaxHold:     maxHold,
			Rolling:     cfg.rollingCfg().Enabled,
			RollingSpan: cfg.rollingCfg().Window,
			BurstSpan:   cfg.rollingCfg().BurstWindow,
			PriorityOn:  cfg.priorityCfg().Enabled,
		}), nil, nil
	case backendPostgres:
		store, err := NewPostgresStore(context.Background(), postgresOptions(cfg), log)
		if err != nil {
			return nil, nil, err
		}
		return store, nil, nil
	case backendValkey:
		rdb, err := dialValkey(cfg.ValkeyURL, cfg.Timeout, log)
		if err != nil {
			return nil, nil, err
		}
		vstore := NewValkeyStore(rdb, rdb.Close, ValkeyOptions{
			Timeout:  cfg.Timeout,
			Lease:    lease,
			Window:   window,
			MaxHold:  maxHold,
			FailMode: cfg.FailMode,
		}, log)
		return vstore, vstore, nil
	default:
		return nil, nil, fmt.Errorf("limits: unknown backend %q (want memory, valkey, or postgres)", backend)
	}
}

// NewWithStore builds a limits Plugin with an explicit Store (useful for tests or
// custom stores). cfg is not validated; New validates it.
func NewWithStore(cfg Config, backend string, store Store, vstore *ValkeyStore, log *slog.Logger, opts ...Option) *Plugin {
	if log == nil {
		log = slog.Default()
	}
	p := &Plugin{
		store: store,
		nowFn: time.Now,
		log:   log,
		open:  map[*trackedRequest]struct{}{},
	}
	for _, o := range opts {
		if o != nil {
			o(p)
		}
	}
	if vstore != nil && p.store != Store(vstore) {
		vstore, _ = p.store.(*ValkeyStore)
	}
	p.finishInit(cfg, backend, vstore)
	return p
}

func (p *Plugin) finishInit(cfg Config, backend string, vstore *ValkeyStore) {
	if cfg.TokenCountsPerMinute == nil {
		cfg.TokenCountsPerMinute = new(1000)
	}
	if cfg.FailMode == "" {
		cfg.FailMode = FailOpen
	}
	lease := cfg.Lease
	if lease <= 0 {
		lease = defaultLease
	}
	maxHold := cfg.MaxHold
	if maxHold <= 0 {
		maxHold = max(defaultMaxHold, lease)
	}
	baseStore := p.store
	if p.wrapStore != nil && baseStore != nil {
		if wrapped := p.wrapStore(baseStore); wrapped != nil {
			p.store = wrapped
		}
	}
	var refresher LeaseRefresher
	if r, ok := p.store.(LeaseRefresher); ok {
		refresher = r
	} else if vstore == nil && baseStore != nil {
		refresher, _ = baseStore.(LeaseRefresher)
	}
	p.cfg = cfg
	p.backend = backend
	p.refresher = refresher
	p.valkeyRef = vstore
	if pg, ok := p.store.(*PostgresStore); ok {
		p.postgresRef = pg
	} else if pg, ok := baseStore.(*PostgresStore); ok {
		p.postgresRef = pg
	}
	p.priorityPol = policyFrom(cfg.priorityCfg())
	if cfg.pressureCfg().Enabled {
		p.aimd = newPressure(aimdFrom(cfg.pressureCfg()))
	}
	p.lease = lease
	p.maxHold = maxHold
	p.policy = compileRules(cfg)
	p.wireLateSettlement(vstore)
	p.initMetrics()
}

func (p *Plugin) wireLateSettlement(vstore *ValkeyStore) {
	fn := func(cost int64, alerts []BudgetAlert) { p.settled(context.Background(), cost, alerts) }
	if vstore != nil {
		vstore.onSettled(fn)
	}
	if p.postgresRef != nil {
		p.postgresRef.onSettled(fn)
	}
}

// SetClusterPublish implements plugin.ClusterPublisher: budget alerts are
// also published to every node.
func (p *Plugin) SetClusterPublish(publish func(plugin.Event)) {
	if publish == nil {
		p.publish.Store(nil)
		return
	}
	p.publish.Store(&publish)
}

// Factory returns the plugin.Factory registering limits at PostBuiltin (-500) so it sees
// Bifrost governance-resolved team/customer/vk identities while still running before usage.
// Optional Option arguments (such as WithCostEstimator, WithStore, or WithStoreWrapper)
// customize the plugin constructed from o2router.yaml.
func Factory(opts ...Option) plugin.Factory {
	extraOpts := slices.Clone(opts)
	return plugin.Factory{
		Name:      "limits",
		Placement: schemas.PluginPlacementPostBuiltin,
		Order:     -500,
		New: func(_ context.Context, raw any, deps plugin.Deps) (schemas.BasePlugin, error) {
			var cfg Config
			if err := deps.DecodeSection(raw, &cfg); err != nil {
				return nil, fmt.Errorf("limits config: %w", err)
			}
			callOpts := make([]Option, 0, len(extraOpts)+1)
			callOpts = append(callOpts, WithMeter(deps.Meter))
			callOpts = append(callOpts, extraOpts...)
			p, err := New(cfg, deps.Logger, callOpts...)
			if err != nil {
				return nil, err
			}
			deps.Status.Register("limits", func() any { return p.Status() })
			deps.Status.RegisterReady("limits", p.Ready)
			return p, nil
		},
	}
}

func validateConfig(cfg Config, backend string, customStore bool) error {
	if cfg.TokenCountsPerMinute != nil && *cfg.TokenCountsPerMinute < 0 {
		return errors.New("limits: token_counts_per_minute must not be negative")
	}
	if !customStore && backend == backendValkey && strings.TrimSpace(cfg.ValkeyURL) == "" {
		return errors.New("limits: valkey_url is required when backend is valkey")
	}
	if !customStore && backend == backendPostgres && strings.TrimSpace(cfg.postgresCfg().DSN) == "" {
		return errors.New("limits: postgres.dsn is required when backend is postgres")
	}
	if cfg.FailMode != "" && cfg.FailMode != FailOpen && cfg.FailMode != FailClosed && cfg.FailMode != LocalFallback {
		return fmt.Errorf("limits: unknown fail_mode %q", cfg.FailMode)
	}
	if err := validateDurations(cfg); err != nil {
		return err
	}
	return validateRules(cfg)
}

func validateRules(cfg Config) error {
	for _, r := range cfg.Rules {
		if !knownScope(r.Scope) {
			return fmt.Errorf("limits: unknown scope %q", r.Scope)
		}
		if err := validateRule(r); err != nil {
			return fmt.Errorf("limits: rule for scope %q: %w", r.Scope, err)
		}
	}
	for key, r := range cfg.Overrides {
		scope, id, ok := strings.Cut(key, ":")
		if !ok || id == "" || !knownScope(scope) {
			return fmt.Errorf("limits: override %q must be <scope>:<id> with a known scope", key)
		}
		if err := validateRule(r); err != nil {
			return fmt.Errorf("limits: override %q: %w", key, err)
		}
	}
	return nil
}

func knownScope(s string) bool {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "vk", "virtual_key", "key", "team", customerScope, "tenant", "user", scopeGlobal:
		return true
	}
	return false
}

func validateRule(r ScopeRule) error {
	if r.RequestsPerMinute < 0 || r.TokensPerMinute < 0 || r.MaxInFlight < 0 {
		return errors.New("limits must be non-negative")
	}
	seen := map[string]bool{}
	for _, b := range r.Budgets {
		w, err := uniqueWindow("budget", b.Window, seen)
		if err != nil {
			return err
		}
		if err := validateBudget(w, b); err != nil {
			return err
		}
	}
	clear(seen)
	for _, q := range r.Quotas {
		w, err := uniqueWindow("quota", q.Window, seen)
		if err != nil {
			return err
		}
		if q.MaxRequests < 0 || q.MaxTokens < 0 || (q.MaxRequests == 0 && q.MaxTokens == 0) {
			return fmt.Errorf("quota %s: set max_requests or max_tokens above 0, and neither below", w)
		}
		if q.MaxRequests > maxMicroUSD || q.MaxTokens > maxMicroUSD {
			return fmt.Errorf("quota %s: max_requests and max_tokens must be at most %d", w, int64(maxMicroUSD))
		}
	}
	return nil
}

// uniqueWindow returns window's canonical name, refusing an unknown window
// or one already in seen.
func uniqueWindow(kind, window string, seen map[string]bool) (string, error) {
	w := canonicalWindow(window)
	if w == "" {
		return "", fmt.Errorf("%s window %q must be 1h, 24h, 1d, 7d, 30d or monthly", kind, window)
	}
	if seen[w] {
		return "", fmt.Errorf("two %ss for window %s", kind, w)
	}
	seen[w] = true
	return w, nil
}

func validateBudget(w string, b BudgetRule) error {
	if math.IsNaN(b.LimitUSD) || math.IsInf(b.LimitUSD, 0) || b.LimitUSD <= 0 {
		return fmt.Errorf("budget %s: limit_usd must be a positive number", w)
	}
	if m := math.Round(b.LimitUSD * microPerUSD); b.LimitUSD < 1.0/microPerUSD || m > maxMicroUSD {
		return fmt.Errorf("budget %s: limit_usd must be between 0.000001 and %d", w, int64(maxMicroUSD/microPerUSD))
	}
	sorted := slices.Sorted(slices.Values(b.AlertThresholds))
	for i, f := range sorted {
		if math.IsNaN(f) || f <= 0 || f >= 1 {
			return fmt.Errorf("budget %s: alert thresholds must be fractions between 0 and 1", w)
		}
		if i > 0 && f == sorted[i-1] {
			return fmt.Errorf("budget %s: duplicate alert threshold %v", w, f)
		}
	}
	return nil
}

const (
	microPerUSD = 1_000_000
	// maxMicroUSD keeps every amount, and every quota count, exact in Lua's
	// double-precision numbers.
	maxMicroUSD = 1 << 53
)

// toMicroUSD converts dollars to whole micro-dollars the same way usage events do.
func toMicroUSD(usd float64) int64 { return settle.MicroUSD(usd) }

// compiledRule is a ScopeRule with its budgets and quotas merged per window.
type compiledRule struct {
	ScopeRule
	scope   string
	windows []WindowLimit
}

func (r compiledRule) limited() bool {
	return r.RequestsPerMinute > 0 || r.TokensPerMinute > 0 || r.MaxInFlight > 0 || len(r.windows) > 0
}

type ruleSet struct {
	rules     []compiledRule
	overrides map[string]compiledRule
}

func (*Plugin) CompilePolicy(_ context.Context, raw any) (any, error) {
	var cfg Config
	if err := cfgutil.DecodeLiteral(raw, &cfg); err != nil {
		return nil, err
	}
	if err := validateRules(cfg); err != nil {
		return nil, err
	}
	rules := compileRules(cfg)
	if len(rules.overrides) != len(cfg.Overrides) {
		return nil, errors.New("limits: duplicate override for the same scope and ID")
	}
	seen := map[string]bool{}
	for _, r := range rules.rules {
		if seen[r.scope] {
			return nil, fmt.Errorf("limits: duplicate rule for scope %q", r.scope)
		}
		seen[r.scope] = true
	}
	return rules, nil
}

func compileRules(cfg Config) *ruleSet {
	compile := func(r ScopeRule) compiledRule {
		return compiledRule{ScopeRule: r, scope: normalizeScope(r.Scope), windows: compileWindows(r)}
	}
	rules := make([]compiledRule, 0, len(cfg.Rules))
	for _, r := range cfg.Rules {
		rules = append(rules, compile(r))
	}
	overrides := make(map[string]compiledRule, len(cfg.Overrides))
	for key, r := range cfg.Overrides {
		scope, id, _ := strings.Cut(key, ":")
		overrides[normalizeScope(scope)+":"+id] = compile(r)
	}
	return &ruleSet{rules, overrides}
}

// windowOrder is the order of a scope's windows in Held and the Lua scripts.
var windowOrder = []string{WindowHour, WindowDay, WindowWeek, Window30Days, WindowMonthly}

func compileWindows(r ScopeRule) []WindowLimit {
	byWindow := map[string]*WindowLimit{}
	get := func(name string) *WindowLimit {
		w := canonicalWindow(name)
		if w == "" {
			return nil
		}
		if byWindow[w] == nil {
			byWindow[w] = &WindowLimit{Window: w}
		}
		return byWindow[w]
	}
	for _, b := range r.Budgets {
		if w := get(b.Window); w != nil {
			w.LimitMicroUSD = toMicroUSD(b.LimitUSD)
			w.Alerts = thresholds(w.LimitMicroUSD, b.AlertThresholds)
		}
	}
	for _, q := range r.Quotas {
		if w := get(q.Window); w != nil {
			w.MaxRequests, w.MaxTokens = max(q.MaxRequests, 0), max(q.MaxTokens, 0)
		}
	}
	var out []WindowLimit
	for _, name := range windowOrder {
		if w := byWindow[name]; w != nil && (w.LimitMicroUSD > 0 || w.MaxRequests > 0 || w.MaxTokens > 0) {
			out = append(out, *w)
		}
	}
	return out
}

func thresholds(limit int64, fractions []float64) []BudgetThreshold {
	if limit <= 0 {
		return nil
	}
	var out []BudgetThreshold
	for _, f := range slices.Sorted(slices.Values(fractions)) {
		if f <= 0 || f >= 1 {
			continue
		}
		// The slack absorbs float error such as 50000*0.8 = 40000.000000000004.
		amount := max(int64(math.Ceil(float64(limit)*f-1e-6)), 1)
		out = append(out, BudgetThreshold{Fraction: f, MicroUSD: amount, Label: strconv.FormatFloat(f, 'f', -1, 64)})
	}
	return out
}

func validateDurations(cfg Config) error {
	if cfg.Timeout < 0 || cfg.Lease < 0 || cfg.Window < 0 || cfg.MaxHold < 0 {
		return errors.New("limits: timeout, lease, window, and max_hold must be non-negative")
	}
	effectiveLease := cfg.Lease
	if effectiveLease <= 0 {
		effectiveLease = defaultLease
	}
	if cfg.MaxHold > 0 && cfg.MaxHold < effectiveLease {
		return errors.New("limits: max_hold must be at least lease")
	}
	return nil
}

func (p *Plugin) GetName() string { return PluginName }

// EndRequests implements plugin.Drainer by releasing every still-open lease before
// graceful shutdown closes the backing store.
func (p *Plugin) EndRequests(ctx context.Context) (int, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	p.openMu.Lock()
	snapshot := make([]*trackedRequest, 0, len(p.open))
	for rec := range p.open {
		snapshot = append(snapshot, rec)
	}
	p.openMu.Unlock()

	settled := 0
	for _, rec := range snapshot {
		if rec.root != nil {
			rec.root.Cancel()
		} else if p.settleTerminal(ctx, rec, true, 0, nil, rec.resolveExternalBackstopLocked) {
			settled++
		}
	}
	for _, rec := range snapshot {
		if rec.done == nil {
			continue
		}
		select {
		case <-rec.done:
			settled++
		case <-ctx.Done():
			rec.lifecycle.Load().ForceAbandon()
			if p.settleTerminal(ctx, rec, true, 0, nil, rec.resolveExternalBackstopLocked) {
				settled++
			}
		}
	}
	return settled, ctx.Err()
}

// Ready reports whether the limits backend can admit traffic. Only fail_closed
// Valkey deployments fail readiness while Valkey is degraded; fail_open and
// local_fallback continue serving traffic.
func (p *Plugin) Ready(ctx context.Context) error {
	if p.valkeyRef != nil && p.cfg.FailMode == FailClosed && !p.valkeyRef.ready(ctx) {
		return plugin.NotReadyError("valkey_unavailable")
	}
	if p.postgresRef != nil && p.cfg.FailMode == FailClosed && !p.postgresRef.ready(ctx) {
		return plugin.NotReadyError("postgres_unavailable")
	}
	return nil
}

func (p *Plugin) Cleanup() error {
	p.cleanupOnce.Do(func() { p.cleanupErr = p.close() })
	return p.cleanupErr
}

func (p *Plugin) close() error {
	p.openMu.Lock()
	p.closed = true
	cancel := p.renewStop
	p.renewStop = nil
	p.openMu.Unlock()
	if cancel != nil {
		cancel()
	}
	p.renewWG.Wait()
	var err error
	if p.metrics.gaugeReg != nil {
		err = p.metrics.gaugeReg.Unregister()
		p.metrics.gaugeReg = nil
	}
	if p.store != nil {
		err = errors.Join(err, p.store.Close())
	}
	return err
}

// Status returns a secret-free runtime summary for /api/o2router/status.
func (p *Plugin) Status() map[string]any {
	return p.PolicyStatus(nil)
}

func (p *Plugin) PolicyStatus(s *livepolicy.Snapshot) map[string]any {
	rules := livepolicy.Part(s, PluginName, p.policy)
	budgets, quotas := rules.configured()
	out := map[string]any{
		"enabled":                      true,
		"backend":                      p.backend,
		"fail_mode":                    string(p.cfg.FailMode),
		"rule_count":                   len(rules.rules),
		"admitted_total":               p.admittedTotal.Load(),
		"refused_total":                p.refusedTotal.Load(),
		"in_flight":                    p.inFlightNow.Load(),
		"budgets_configured":           budgets,
		"quotas_configured":            quotas,
		"budget_refused_total":         p.budgetRefused.Load(),
		"budget_alerts_total":          p.budgetAlerts.Load(),
		"cost_micro_usd_settled_total": p.costSettled.Load(),
	}
	if p.valkeyRef != nil {
		out["valkey_degraded"] = p.valkeyRef.IsDegraded()
		out["valkey_errors_total"] = p.valkeyRef.ErrorsTotal()
	}
	if p.postgresRef != nil {
		out["postgres_degraded"] = p.postgresRef.Degraded()
		out["postgres_errors_total"] = p.postgresRef.ErrorsTotal()
	}
	out["pressure"] = p.pressureStatus()
	return out
}

func (p *Plugin) pressureStatus() map[string]any {
	util := 0.0
	if rep, ok := p.store.(interface{ RollingUtilization() float64 }); ok && rep != nil {
		util = math.Round(rep.RollingUtilization()*aimdFull) / aimdFull
	}
	snap := map[string]any{
		"enabled":             p.cfg.pressureCfg().Enabled,
		"rolling_utilization": util,
		"tier_shed_total":     p.shedTotal.Load(),
		"buckets":             []any{},
	}
	if p.aimd == nil {
		return snap
	}
	rows := p.aimd.bucketsAt(p.nowFn())
	buckets := make([]any, 0, len(rows))
	for _, row := range rows {
		buckets = append(buckets, map[string]any{
			"provider":           row.Provider,
			"model":              row.Model,
			"multiplier":         roundMilli(row.Milli),
			"upstream_429_total": row.Hits,
		})
	}
	snap["buckets"] = buckets
	return snap
}

// configured reports whether any rule or override sets a budget or a quota.
func (p *ruleSet) configured() (budgets, quotas bool) {
	check := func(r compiledRule) {
		for _, w := range r.windows {
			budgets = budgets || w.LimitMicroUSD > 0
			quotas = quotas || w.MaxRequests > 0 || w.MaxTokens > 0
		}
	}
	for _, r := range p.rules {
		check(r)
	}
	for _, r := range p.overrides {
		check(r)
	}
	return budgets, quotas
}

func (p *Plugin) HTTPTransportPreAuthHook(_ *schemas.BifrostContext, _ *schemas.HTTPRequest) (*schemas.HTTPResponse, error) {
	return nil, nil
}

// HTTPTransportPreHook allocates the shared trackedRequest pointer so LLM hooks,
// HTTPTransportResponseHeadersHook, and HTTPTransportPostHook observe the same state.
func (p *Plugin) HTTPTransportPreHook(ctx *schemas.BifrostContext, req *schemas.HTTPRequest) (*schemas.HTTPResponse, error) {
	var hdrVK, tier string
	if req != nil {
		hdrVK = strings.TrimSpace(req.CaseInsensitiveHeaderLookup("x-bf-vk"))
		if p.priorityPol.enabled && p.priorityPol.header != "" {
			tier = strings.TrimSpace(req.CaseInsensitiveHeaderLookup(p.priorityPol.header))
			if len(tier) > 32 {
				tier = tier[:32]
			}
		}
	}
	ctx.SetValue(recordKey{}, &trackedRequest{headerVK: hdrVK, priorityTier: tier})
	ctx.SetValue(retryMillisKey{}, new(atomic.Int64))
	return nil, nil
}

// HTTPTransportPostHook releases slots left held after transport completion.
func (p *Plugin) HTTPTransportPostHook(ctx *schemas.BifrostContext, _ *schemas.HTTPRequest, resp *schemas.HTTPResponse) error {
	rec, ok := ctx.Value(recordKey{}).(*trackedRequest)
	if !ok || rec == nil || rec.state.Load() != reqStateAdmitted {
		return nil
	}
	endedSSE := settle.EndedSSE(rec.requestType, resp)
	if rec.shouldYieldHTTPPostHook(endedSSE) {
		return nil
	}
	if p.settleTerminal(ctx, rec, true, 0, nil, rec.resolveExternalBackstopLocked) && endedSSE {
		p.log.Warn("limits: stream ended without a terminal LLM hook", "request_type", rec.requestType)
	}
	return nil
}

func (r *trackedRequest) shouldYieldHTTPPostHook(endedSSE bool) bool {
	if endedSSE {
		return false
	}
	if r.attemptActive.Load() {
		return true
	}
	return r.lifecycle.Load() != nil && r.root != nil && r.root.Err() != nil
}

// HTTPTransportResponseHeadersHook emits Retry-After when limits refused the request.
func (p *Plugin) HTTPTransportResponseHeadersHook(ctx *schemas.BifrostContext, _ *schemas.HTTPRequest, resp *schemas.HTTPResponseMetadata) error {
	if ctx == nil || resp == nil {
		return nil
	}
	if ms, ok := ctx.Value(retryMillisKey{}).(*atomic.Int64); ok && ms.Load() > 0 {
		resp.SetHeader("retry-after-ms", strconv.FormatInt(ms.Load(), 10))
	}
	if rec, ok := ctx.Value(recordKey{}).(*trackedRequest); ok && rec != nil {
		if secs := rec.retryAfter.Load(); secs > 0 {
			resp.SetHeader("Retry-After", strconv.FormatInt(secs, 10))
		}
	}
	return nil
}

func (p *Plugin) HTTPTransportStreamChunkHook(_ *schemas.BifrostContext, _ *schemas.HTTPRequest, chunk *schemas.BifrostStreamChunk) (*schemas.BifrostStreamChunk, error) {
	return chunk, nil
}

func (p *Plugin) PreRequestHook(_ *schemas.BifrostContext, _ *schemas.BifrostRequest) error {
	return nil
}

// PreLLMHook admits the request once on its first attempt across any fallback chain.
func (p *Plugin) PreLLMHook(ctx *schemas.BifrostContext, req *schemas.BifrostRequest) (*schemas.BifrostRequest, *schemas.LLMPluginShortCircuit, error) {
	if req == nil || !isMeteredRequestType(req.RequestType) {
		return req, nil, nil
	}
	if skip, _ := ctx.Value(schemas.BifrostContextKeySkipBudgetAndRateLimits).(bool); skip {
		return req, nil, nil
	}

	rec := p.turnRecord(ctx, req.RequestType)
	rec.attemptActive.Store(true)
	if rec.requestType == "" {
		rec.requestType = req.RequestType
	}
	rec.fallbacks.Observe(req)

	switch rec.state.Load() {
	case reqStateAdmitted:
		// Fallback attempt for an already-admitted request: do not double count.
		return req, nil, nil
	case reqStateEnded:
		rec.attemptActive.Store(false)
		return req, shortCircuit(http.StatusConflict, "request_ended", "Request has already ended."), nil
	}

	id := identity.FromContext(ctx)
	if id.VirtualKeyRaw == "" && rec.headerVK != "" {
		id.VirtualKeyRaw = rec.headerVK
	}
	scopes := livepolicy.Part(livepolicy.From(ctx), PluginName, p.policy).resolveScopes(id, budgetsubject.From(ctx))
	if req.RequestType == schemas.CountTokensRequest {
		scopes = nil
		if rpm := *p.cfg.TokenCountsPerMinute; rpm > 0 {
			key := id.EffectiveVirtualKey()
			if key == "" {
				key = "anonymous"
			}
			scopes = []ScopeLimit{{Scope: "token_count", ID: key, RequestsPerMinute: rpm}}
		}
	}
	if len(scopes) == 0 {
		rec.attemptActive.Store(false)
		return req, nil, nil
	}

	if sc := p.admitAndRecord(ctx, req, rec, id, scopes); sc != nil {
		return req, sc, nil
	}
	return req, nil, nil
}

func (p *Plugin) prepareScopes(ctx context.Context, req *schemas.BifrostRequest, rec *trackedRequest, scopes []ScopeLimit) []ScopeLimit {
	provider, model := "", ""
	if req != nil {
		prov, mod, _ := req.GetRequestFields()
		provider, model = string(prov), mod
	}
	if rec != nil {
		rec.routeProvider, rec.routeModel = provider, model
	}
	milli := aimdFull
	if p.aimd != nil {
		milli = p.headroomMilli(ctx, provider, model)
	}
	return p.applyPriority(rec, req, scaleScopes(scopes, milli))
}

func (p *Plugin) headroomMilli(ctx context.Context, provider, model string) int {
	now := p.nowFn()
	if p.postgresRef != nil {
		milli, updated, cool, hits, err := p.postgresRef.HeadroomMilli(ctx, provider, model, now)
		if err == nil {
			if hits > 0 || milli < aimdFull {
				p.aimd.adopt(provider, model, milli, updated, cool, hits)
			}
			return milli
		}
	}
	return p.aimd.milli(provider, model, now)
}

func (p *Plugin) applyPriority(rec *trackedRequest, req *schemas.BifrostRequest, scopes []ScopeLimit) []ScopeLimit {
	if !p.priorityPol.enabled {
		return scopes
	}
	name := ""
	if rec != nil {
		name = rec.priorityTier
	}
	if name == "" {
		name = metadataTier(req, p.priorityPol.metadataKey)
		if rec != nil {
			rec.priorityTier = name
		}
	}
	cp := p.priorityPol.bind(name)
	out := make([]ScopeLimit, len(scopes))
	for i, s := range scopes {
		out[i] = s
		out[i].Windows = slices.Clone(s.Windows)
		out[i].priority = cp
	}
	return out
}

func metadataTier(req *schemas.BifrostRequest, key string) string {
	if req == nil || req.ChatRequest == nil || req.ChatRequest.Params == nil || key == "" {
		return ""
	}
	v, ok := req.ChatRequest.Params.ExtraParams[key]
	if !ok {
		return ""
	}
	s, ok := v.(string)
	if !ok {
		return ""
	}
	s = strings.TrimSpace(s)
	if len(s) > 32 {
		s = s[:32]
	}
	return s
}

func (p *Plugin) observeUpstream(ctx *schemas.BifrostContext, rec *trackedRequest, resp *schemas.BifrostResponse, bifrostErr *schemas.BifrostError) {
	if p.aimd == nil || bifrostErr == nil || bifrostErr.IsBifrostError || ownRefusal(bifrostErr) {
		return
	}
	if bifrostErr.EffectiveHTTPStatus() != http.StatusTooManyRequests {
		return
	}
	provider, model := routeOf(ctx, resp, bifrostErr)
	if provider == "" && rec != nil {
		provider, model = rec.routeProvider, rec.routeModel
	}
	if provider == "" {
		provider = "unknown"
	}
	now := p.nowFn()
	if p.postgresRef != nil {
		if milli, updated, cool, hits, err := p.postgresRef.ObserveUpstream429(ctx, provider, model, now); err == nil {
			p.aimd.adopt(provider, model, milli, updated, cool, hits)
			return
		}
	}
	p.aimd.observe429(provider, model, now)
}

func ownRefusal(err *schemas.BifrostError) bool {
	if err == nil || err.Error == nil || err.Error.Code == nil {
		return false
	}
	switch Kind(*err.Error.Code) {
	case KindRequests, KindTokens, KindInFlight, KindBudget, KindUnavailable, KindPriority:
		return true
	default:
		return false
	}
}

func routeOf(ctx *schemas.BifrostContext, resp *schemas.BifrostResponse, failure *schemas.BifrostError) (string, string) {
	if failure != nil && failure.ExtraFields.RoutingInfo.Provider != "" {
		return string(failure.ExtraFields.RoutingInfo.Provider), failure.ExtraFields.RoutingInfo.Model
	}
	if resp != nil {
		if fields := resp.GetExtraFields(); fields != nil && fields.RoutingInfo.Provider != "" {
			return string(fields.RoutingInfo.Provider), fields.RoutingInfo.Model
		}
	}
	if ctx != nil {
		if route, ok := ctx.Value(schemas.BifrostContextKeyRoutingInfo).(schemas.RoutingInfo); ok && route.Provider != "" {
			return string(route.Provider), route.Model
		}
	}
	return "", ""
}

func (p *Plugin) admitStore(ctx *schemas.BifrostContext, req *schemas.BifrostRequest, tenant, reqID string, scopes []ScopeLimit, estimate int, budgeted bool) (Held, *Refusal) {
	if br, ok := p.store.(BudgetReserver); ok {
		var reserveMicroUSD int64
		if p.costEstimator != nil && budgeted {
			reserveMicroUSD = max(p.costEstimator(ctx, req, scopes), 0)
		}
		return br.AdmitBudget(ctx, tenant, reqID, scopes, estimate, reserveMicroUSD)
	}
	return p.store.Admit(ctx, tenant, reqID, scopes, estimate)
}

func (p *Plugin) admitAndRecord(ctx *schemas.BifrostContext, req *schemas.BifrostRequest, rec *trackedRequest, id identity.Info, scopes []ScopeLimit) *schemas.LLMPluginShortCircuit {
	reqID := id.RequestID
	if reqID == "" {
		reqID = "o2router-" + strconv.FormatInt(p.fallbackIDSeq.Add(1), 10)
	}
	tenant := id.PrimaryTenant()
	estimate := 0
	if hasTokenLimit(scopes) {
		estimate = estimateInputTokens(req)
	}

	scopes = p.prepareScopes(ctx, req, rec, scopes)
	budgeted := hasBudget(scopes)
	held, refusal := p.admitStore(ctx, req, tenant, reqID, scopes, estimate, budgeted)
	if refusal != nil {
		rec.attemptActive.Store(false)
		return p.rejectAdmission(ctx, rec, refusal)
	}

	p.registerAdmittedRecord(ctx, req, rec, tenant, reqID, scopes, held, budgeted)
	return nil
}

func (p *Plugin) registerAdmittedRecord(
	ctx *schemas.BifrostContext,
	req *schemas.BifrostRequest,
	rec *trackedRequest,
	tenant, reqID string,
	scopes []ScopeLimit,
	held Held,
	budgeted bool,
) {
	rec.tenant = tenant
	rec.requestID = reqID
	rec.scopes = scopes
	rec.held = held
	rec.admitted = p.nowFn()
	rec.needsRenew = hasInFlightCap(scopes) || held.RenewLease
	rec.budgeted = budgeted

	isMCPTool := req.RequestType == schemas.MCPToolExecutionRequest
	var lc *settle.Lifecycle
	if !isMCPTool {
		lc = settle.LifecycleFromContext(ctx)
		if lc != nil {
			rec.lifecycle.Store(lc)
		}
	}
	watchAbandon := bifrost.IsStreamRequestType(req.RequestType) || isMCPTool || lc != nil
	if watchAbandon {
		rec.root = ctx.Root()
		rec.done = make(chan struct{})
	}
	p.trackOpenAdmitted(ctx, rec)
	if watchAbandon {
		root := rec.root
		rec.abandon.Watch(root, func() {
			p.settleTerminal(root, rec, true, settle.Grace, nil, rec.resolveExternalBackstopLocked)
		})
	}
	if lc != nil {
		lc.RegisterBackstop(p.lifecycleBackstop(rec))
	}
}

func (p *Plugin) trackOpenAdmitted(ctx *schemas.BifrostContext, rec *trackedRequest) {
	p.openMu.Lock()
	if p.open == nil {
		p.open = map[*trackedRequest]struct{}{}
	}
	p.open[rec] = struct{}{}
	rec.state.Store(reqStateAdmitted)
	p.admittedTotal.Add(1)
	if c := p.metrics.admitted; c != nil {
		c.Add(ctx, 1)
	}
	p.inFlightNow.Add(1)
	if p.refresher != nil && rec.needsRenew && !p.closed {
		p.renewActive++
		if !p.renewRunning {
			p.startRenewerLocked()
		}
	}
	p.openMu.Unlock()
}

func (p *Plugin) rejectAdmission(ctx *schemas.BifrostContext, rec *trackedRequest, refusal *Refusal) *schemas.LLMPluginShortCircuit {
	p.refusedTotal.Add(1)
	if ms, ok := ctx.Value(retryMillisKey{}).(*atomic.Int64); ok {
		delay := refusal.RetryAfter
		if delay <= 0 {
			delay = time.Second
		}
		ms.Store(1 + int64((delay-1)/time.Millisecond))
	}
	if c, opt := p.metrics.refused, p.metrics.refuseOpts[refuseKey{scope: refusal.Scope, kind: refusal.Kind}]; c != nil && opt != nil {
		c.Add(ctx, 1, opt)
	}
	if refusal.Kind == KindPriority {
		p.shedTotal.Add(1)
	}
	if refusal.Kind == KindBudget {
		p.budgetRefused.Add(1)
		if c, opt := p.metrics.budgetRefused, p.metrics.budgetOpts[budgetKey{scope: refusal.Scope, window: refusal.Window}]; c != nil && opt != nil {
			c.Add(ctx, 1, opt)
		}
	}
	waitSecs := 1 + int64((max(refusal.RetryAfter, time.Nanosecond)-1)/time.Second)
	rec.retryAfter.Store(waitSecs)
	if rec.transport != nil {
		rec.transport.retryAfter.Store(waitSecs)
	}
	status := refusal.StatusCode
	if status == 0 {
		status = http.StatusTooManyRequests
	}
	return shortCircuit(status, string(refusal.Kind), refusalMessage(refusal, waitSecs))
}

// PostLLMHook releases in-flight leases and reconciles actual token counts once the
// request's final attempt (or final stream chunk) completes.
func (p *Plugin) PostLLMHook(ctx *schemas.BifrostContext, resp *schemas.BifrostResponse, bifrostErr *schemas.BifrostError) (*schemas.BifrostResponse, *schemas.BifrostError, error) {
	rec, ok := ctx.Value(recordKey{}).(*trackedRequest)
	p.observeUpstream(ctx, rec, resp, bifrostErr)
	if !ok || rec == nil {
		return resp, bifrostErr, nil
	}

	streamEnd, _ := ctx.Value(schemas.BifrostContextKeyStreamEndIndicator).(bool)
	if bifrostErr == nil && !streamEnd && bifrost.IsStreamRequestType(rec.requestType) {
		p.handlePostHookStreamChunk(ctx, rec, resp)
		return resp, bifrostErr, nil
	}

	keepAttemptActive := false
	defer func() {
		if !keepAttemptActive {
			rec.attemptActive.Store(false)
		}
	}()

	attemptSeq := settle.CurrentAttemptSeq(ctx)
	lc := rec.lifecycle.Load()
	releasePub := beginPrePIIPublish(ctx, lc, resp, bifrostErr)
	defer releasePub()

	tokens, cost := p.attemptUsage(ctx, rec, resp, bifrostErr)
	if p.maybeDeferStartup(ctx, rec, attemptSeq, resp, bifrostErr, tokens, cost) {
		keepAttemptActive = true
		releasePub()
		return resp, bifrostErr, nil
	}

	if bifrostErr != nil && rec.fallbacks.Continue(ctx, rec.isCommitted(ctx), bifrostErr) {
		p.foldIntermediateFallback(rec, lc, attemptSeq, bifrostErr, tokens, cost, releasePub)
		return resp, bifrostErr, nil
	}

	if attemptSeq != 0 {
		rec.observedAttemptSeq.Store(attemptSeq)
	}
	p.settleTerminal(ctx, rec, false, 0, releasePub, func() (int, int64, bool) {
		return resolvePostHookTerminalLocked(rec, lc, attemptSeq, resp, bifrostErr, tokens, cost)
	})
	return resp, bifrostErr, nil
}

func (p *Plugin) handlePostHookStreamChunk(ctx *schemas.BifrostContext, rec *trackedRequest, resp *schemas.BifrostResponse) {
	attemptSeq := settle.CurrentAttemptSeq(ctx)
	rec.billedMu.Lock()
	if attemptSeq != rec.chunkAttemptSeq {
		rec.chunkAttemptSeq = attemptSeq
		rec.chunkSeq = 0
	}
	rec.chunkSeq++
	rec.billedMu.Unlock()

	pendingTTFT := settle.StreamFirstTokenPending(ctx)
	if settle.HasOutput(resp) {
		rec.reported.Observe(ctx, resp, rec.budgeted)
		if pendingTTFT {
			rec.sawOutputBeforeHandoff.Store(true)
		} else {
			rec.committed.Store(true)
		}
	}
	if !pendingTTFT {
		// Clear attemptActive once streaming chunks commit so HTTPTransportPostHook can
		// backstop an abandoned stream that never delivers a final streamEnd chunk.
		rec.attemptActive.Store(false)
	}
}

func beginPrePIIPublish(ctx *schemas.BifrostContext, lc *settle.Lifecycle, resp *schemas.BifrostResponse, bifrostErr *schemas.BifrostError) func() {
	if lc == nil || !lc.EnteredWorker() {
		return func() {}
	}
	donePub := lc.BeginAccountingPublish()
	settle.ObservePrePII(ctx, resp, bifrostErr)
	return func() {
		if donePub != nil {
			fn := donePub
			donePub = nil
			fn()
		}
	}
}

func isStartupErrDeferCandidate(ctx *schemas.BifrostContext, rec *trackedRequest, bifrostErr *schemas.BifrostError) bool {
	return bifrostErr != nil &&
		bifrost.IsStreamRequestType(bifrostErr.ExtraFields.RequestType) &&
		bifrostErr.ExtraFields.BilledUsage != nil &&
		!bifrostErr.IsBifrostError &&
		!settle.Cancelled(bifrostErr) &&
		ctx.Err() == nil &&
		!rec.isCommitted(ctx)
}

func isStartupSuccessDeferCandidate(ctx *schemas.BifrostContext, resp *schemas.BifrostResponse, bifrostErr *schemas.BifrostError) bool {
	return resp != nil &&
		bifrostErr == nil &&
		bifrost.IsFinalChunk(ctx) &&
		ctx.Value(schemas.BifrostContextKeyStreamAttemptAbort) != nil
}

// maybeDeferStartup tentatively stores pending startup charges under rec.billedMu
// BEFORE calling pure ShouldDeferStreamStartup* so a racing abandon/EndRequests sees them.
func (p *Plugin) maybeDeferStartup(
	ctx *schemas.BifrostContext,
	rec *trackedRequest,
	attemptSeq uint64,
	resp *schemas.BifrostResponse,
	bifrostErr *schemas.BifrostError,
	tokens int,
	cost int64,
) bool {
	if isStartupErrDeferCandidate(ctx, rec, bifrostErr) {
		rec.storeTentativePendingErr(attemptSeq, tokens, cost)
		return settle.ShouldDeferStreamStartupError(ctx, rec.isCommitted(ctx), bifrostErr)
	}
	if isStartupSuccessDeferCandidate(ctx, resp, bifrostErr) {
		rec.storeTentativePendingResp(attemptSeq, tokens, cost)
		return settle.ShouldDeferStreamStartupSuccess(ctx, resp, bifrostErr)
	}
	return false
}

func (r *trackedRequest) storeTentativePendingErr(attemptSeq uint64, tokens int, cost int64) {
	r.billedMu.Lock()
	if r.state.Load() == reqStateAdmitted && (attemptSeq == 0 || r.foldedAttemptSeq != attemptSeq) {
		r.pendingErrAttemptSeq = attemptSeq
		r.pendingErrTokens = tokens
		r.pendingErrCost = cost
	}
	r.billedMu.Unlock()
	if attemptSeq != 0 {
		r.observedAttemptSeq.Store(attemptSeq)
	}
}

func (r *trackedRequest) storeTentativePendingResp(attemptSeq uint64, tokens int, cost int64) {
	r.billedMu.Lock()
	if r.state.Load() == reqStateAdmitted && (attemptSeq == 0 || r.foldedAttemptSeq != attemptSeq) {
		r.pendingRespAttemptSeq = attemptSeq
		r.pendingRespTokens = tokens
		r.pendingRespCost = cost
	}
	r.billedMu.Unlock()
	if attemptSeq != 0 {
		r.observedAttemptSeq.Store(attemptSeq)
	}
}

func (p *Plugin) foldIntermediateFallback(
	rec *trackedRequest,
	lc *settle.Lifecycle,
	attemptSeq uint64,
	bifrostErr *schemas.BifrostError,
	tokens int,
	cost int64,
	releasePub func(),
) {
	rec.billedMu.Lock()
	if rec.state.Load() != reqStateAdmitted || (attemptSeq != 0 && rec.foldedAttemptSeq == attemptSeq) {
		rec.billedMu.Unlock()
		releasePub()
		return
	}
	if !rec.consumeHeldChargeForFallbackLocked(lc, attemptSeq, bifrostErr) {
		rec.billedTokens += tokens
		rec.billedCost += cost
		if attemptSeq != 0 && rec.pendingErrAttemptSeq == attemptSeq {
			rec.pendingErrAttemptSeq = 0
			rec.pendingErrTokens = 0
			rec.pendingErrCost = 0
		}
		if attemptSeq != 0 {
			rec.foldedAttemptSeq = attemptSeq
		}
		if bifrostErr.ExtraFields.BilledUsage != nil || tokens > 0 || cost > 0 {
			rec.resetAttemptOutputLocked()
		}
	}
	rec.billedMu.Unlock()
	releasePub()
	if attemptSeq != 0 {
		rec.observedAttemptSeq.Store(attemptSeq)
	}
}

func (r *trackedRequest) consumeHeldChargeForFallbackLocked(lc *settle.Lifecycle, attemptSeq uint64, bifrostErr *schemas.BifrostError) bool {
	if attemptSeq == 0 || bifrostErr.ExtraFields.BilledUsage != nil {
		return false
	}
	toks, cost, ok := r.lookupMatchingHeldOrCapturedLocked(lc, attemptSeq)
	if !ok {
		return false
	}
	r.billedTokens += toks
	r.billedCost += cost
	r.clearPendingLocked()
	r.foldedAttemptSeq = attemptSeq
	r.resetAttemptOutputLocked()
	return true
}

func (r *trackedRequest) lookupMatchingHeldOrCapturedLocked(lc *settle.Lifecycle, attemptSeq uint64) (int, int64, bool) {
	switch {
	case r.pendingRespAttemptSeq == attemptSeq:
		return r.pendingRespTokens, r.pendingRespCost, true
	case r.pendingErrAttemptSeq == attemptSeq:
		return r.pendingErrTokens, r.pendingErrCost, true
	case lc != nil:
		if captured := lc.LatestCapturedAccounting(); captured != nil && captured.AttemptSeq == attemptSeq && captured.Snap.HasBilledUsage() {
			var c int64
			if r.budgeted {
				c = captured.Snap.CostMicroUSD
			}
			return captured.Snap.TotalTokens, c, true
		}
	}
	return 0, 0, false
}

func resolvePostHookTerminalLocked(
	rec *trackedRequest,
	lc *settle.Lifecycle,
	attemptSeq uint64,
	resp *schemas.BifrostResponse,
	bifrostErr *schemas.BifrostError,
	tokens int,
	cost int64,
) (int, int64, bool) {
	if rec.foldedAttemptSeq != 0 && rec.foldedAttemptSeq == attemptSeq && bifrostErr != nil {
		return 0, 0, bifrostErr.ExtraFields.BilledUsage == nil
	}
	if attemptSeq != 0 && resp == nil && bifrostErr != nil && bifrostErr.ExtraFields.BilledUsage == nil {
		if toks, c, ok := rec.lookupMatchingHeldOrCapturedLocked(lc, attemptSeq); ok {
			return toks, c, false
		}
	}
	return tokens, cost, bifrostErr != nil && bifrostErr.ExtraFields.BilledUsage == nil
}

// attemptUsage returns the tokens and micro-USD one attempt used, including
// what a failed attempt's provider still billed.
func (p *Plugin) attemptUsage(ctx *schemas.BifrostContext, rec *trackedRequest, resp *schemas.BifrostResponse, bifrostErr *schemas.BifrostError) (int, int64) {
	tokens := settle.TotalTokens(resp, bifrostErr)
	if !rec.budgeted || rec.state.Load() != reqStateAdmitted {
		return tokens, 0
	}
	return tokens, settle.CalculateCost(ctx, resp, bifrostErr)
}

func (r *trackedRequest) resolveExternalBackstopLocked() (int, int64, bool) {
	if r.pendingRespAttemptSeq != 0 {
		return r.pendingRespTokens, r.pendingRespCost, false
	}
	if r.pendingErrAttemptSeq != 0 {
		return r.pendingErrTokens, r.pendingErrCost, false
	}
	if lc := r.lifecycle.Load(); lc != nil {
		if captured := lc.LatestCapturedAccounting(); captured != nil && captured.AttemptSeq != 0 && captured.AttemptSeq != r.foldedAttemptSeq {
			var cost int64
			if r.budgeted {
				cost = captured.Snap.CostMicroUSD
			}
			return captured.Snap.TotalTokens, cost, captured.Snap.Resp == nil && !captured.Snap.HasBilledUsage()
		}
	}
	return 0, 0, true
}

func (p *Plugin) finishOnce(ctx context.Context, rec *trackedRequest, tokens int, cost int64) bool {
	return p.settleTerminal(ctx, rec, false, 0, nil, func() (int, int64, bool) {
		return tokens, cost, true
	})
}

func (r *trackedRequest) drainTerminalTotalsLocked(resolveLocked func() (int, int64, bool)) (int, int64) {
	tokens, cost, allowFallback := resolveLocked()
	if allowFallback && tokens == 0 && cost == 0 {
		if u, c := r.reported.Last(); u != nil {
			tokens = settle.LLMTokens(u)
			if r.budgeted {
				cost = c
			}
		}
	}
	tokens += r.billedTokens
	cost += r.billedCost
	r.billedTokens, r.billedCost = 0, 0
	r.clearPendingLocked()
	return tokens, cost
}

func claimExternalTerminal(
	rec *trackedRequest,
	workerGrace time.Duration,
	resolveLocked func() (int, int64, bool),
) (tokens int, cost int64, won bool) {
	for {
		if rec.state.Load() != reqStateAdmitted {
			return 0, 0, false
		}
		lc := rec.lifecycle.Load()
		ignoreDeferred := false
		if workerGrace > 0 {
			ignoreDeferred = lc.WaitWorkerExitAndGrace(rec.done, workerGrace)
		}
		lc.WaitAccountingPublish()

		rec.billedMu.Lock()
		if rec.state.Load() != reqStateAdmitted {
			rec.billedMu.Unlock()
			return 0, 0, false
		}
		busy := lc.RunIfIdle(workerGrace, ignoreDeferred, func() {
			won = rec.state.CompareAndSwap(reqStateAdmitted, reqStateEnded)
		})
		if busy {
			rec.billedMu.Unlock()
			continue
		}
		if !won {
			rec.billedMu.Unlock()
			return 0, 0, false
		}
		tokens, cost = rec.drainTerminalTotalsLocked(resolveLocked)
		rec.billedMu.Unlock()
		rec.attemptActive.Store(false)
		lc.RunCleanups()
		return tokens, cost, true
	}
}

func claimDirectTerminal(rec *trackedRequest, resolveLocked func() (int, int64, bool)) (tokens int, cost int64, won bool) {
	rec.billedMu.Lock()
	if !rec.state.CompareAndSwap(reqStateAdmitted, reqStateEnded) {
		rec.billedMu.Unlock()
		return 0, 0, false
	}
	tokens, cost = rec.drainTerminalTotalsLocked(resolveLocked)
	rec.billedMu.Unlock()
	rec.attemptActive.Store(false)
	return tokens, cost, true
}

func (p *Plugin) settleTerminal(
	ctx context.Context,
	rec *trackedRequest,
	isExternalBackstop bool,
	workerGrace time.Duration,
	afterUnlock func(),
	resolveLocked func() (tokens int, cost int64, allowReportedFallback bool),
) bool {
	var tokens int
	var cost int64
	var won bool
	if isExternalBackstop {
		tokens, cost, won = claimExternalTerminal(rec, workerGrace, resolveLocked)
	} else {
		tokens, cost, won = claimDirectTerminal(rec, resolveLocked)
	}
	if afterUnlock != nil {
		afterUnlock()
	}
	if !won {
		return false
	}
	p.finishSettledRecord(ctx, rec, tokens, cost)
	return true
}

func (p *Plugin) finishSettledRecord(ctx context.Context, rec *trackedRequest, tokens int, cost int64) {
	rec.abandon.Stop()
	var cancel context.CancelFunc
	p.openMu.Lock()
	if rec.done == nil {
		delete(p.open, rec)
	}
	if p.refresher != nil && rec.needsRenew {
		rec.needsRenew = false
		p.renewActive--
		if p.renewActive <= 0 && p.renewStop != nil {
			cancel = p.renewStop
			p.renewStop = nil
		}
	}
	p.openMu.Unlock()
	if cancel != nil {
		cancel()
	}
	p.inFlightNow.Add(-1)
	alerts, charged := p.store.Finish(ctx, rec.tenant, rec.requestID, rec.scopes, tokens, cost, rec.held)
	if !charged {
		cost = 0
	}
	p.settled(ctx, cost, alerts)
	if rec.done != nil {
		// EndRequests can take its snapshot while the store is reconciling.
		p.openMu.Lock()
		delete(p.open, rec)
		close(rec.done)
		p.openMu.Unlock()
	}
}

func (p *Plugin) lifecycleBackstop(rec *trackedRequest) settle.Backstop {
	return settle.Backstop{
		OnStreamChunk: func(ctx *schemas.BifrostContext, attemptSeq, chunkSeq uint64, resp *schemas.BifrostResponse) {
			p.observeSkippedStreamChunk(ctx, rec, attemptSeq, chunkSeq, resp)
		},
		OnStreamHandoff: func(*schemas.BifrostContext) {
			if rec.sawOutputBeforeHandoff.Load() {
				rec.committed.Store(true)
			}
			rec.billedMu.Lock()
			hasPending := rec.pendingErrAttemptSeq != 0 || rec.pendingRespAttemptSeq != 0
			rec.billedMu.Unlock()
			if !hasPending {
				rec.attemptActive.Store(false)
			}
		},
		OnDeferStreamStartupError: func(_ *schemas.BifrostContext, attemptSeq uint64, snap settle.AccountingSnapshot) {
			p.observeSkippedDeferred(rec, attemptSeq, snap, false)
		},
		OnDeferStreamStartupSuccess: func(_ *schemas.BifrostContext, attemptSeq uint64, snap settle.AccountingSnapshot) {
			p.observeSkippedDeferred(rec, attemptSeq, snap, true)
		},
		OnFlushPendingAsIntermediate: func(_ *schemas.BifrostContext, prevAttemptSeq uint64, sameAttemptRetry bool, _ settle.RetryRoute) {
			p.onFlushPendingAsIntermediate(rec, prevAttemptSeq, sameAttemptRetry)
		},
		OnIntermediateFailure: func(_ *schemas.BifrostContext, attemptSeq uint64, snap settle.AccountingSnapshot) {
			p.observeSkippedIntermediateFailure(rec, attemptSeq, snap)
		},
		OnTerminal: func(ctx *schemas.BifrostContext, attemptSeq uint64, snap settle.AccountingSnapshot) {
			p.onTerminalBackstop(ctx, rec, attemptSeq, snap)
		},
	}
}

func (p *Plugin) observeSkippedStreamChunk(ctx *schemas.BifrostContext, rec *trackedRequest, attemptSeq, chunkSeq uint64, resp *schemas.BifrostResponse) {
	if resp == nil {
		return
	}
	rec.billedMu.Lock()
	if attemptSeq != rec.chunkAttemptSeq {
		rec.chunkAttemptSeq = attemptSeq
		rec.chunkSeq = 0
	}
	if rec.chunkSeq >= chunkSeq {
		rec.billedMu.Unlock()
		return
	}
	rec.chunkSeq = chunkSeq
	rec.billedMu.Unlock()

	pendingTTFT := settle.StreamFirstTokenPending(ctx)
	if settle.HasOutput(resp) {
		rec.reported.Observe(ctx, resp, rec.budgeted)
		if pendingTTFT {
			rec.sawOutputBeforeHandoff.Store(true)
		} else {
			rec.committed.Store(true)
		}
	}
	if !pendingTTFT {
		rec.attemptActive.Store(false)
	}
}

func (p *Plugin) observeSkippedDeferred(rec *trackedRequest, attemptSeq uint64, snap settle.AccountingSnapshot, isResp bool) {
	if attemptSeq == 0 || rec.observedAttemptSeq.Load() == attemptSeq {
		return
	}
	cost := int64(0)
	if rec.budgeted && snap.CostComputed {
		cost = snap.CostMicroUSD
	}
	rec.billedMu.Lock()
	if rec.state.Load() == reqStateAdmitted && rec.foldedAttemptSeq != attemptSeq {
		if isResp {
			rec.pendingRespAttemptSeq = attemptSeq
			rec.pendingRespTokens = snap.TotalTokens
			rec.pendingRespCost = cost
		} else {
			rec.pendingErrAttemptSeq = attemptSeq
			rec.pendingErrTokens = snap.TotalTokens
			rec.pendingErrCost = cost
		}
	}
	rec.billedMu.Unlock()
	rec.observedAttemptSeq.Store(attemptSeq)
}

func (p *Plugin) onFlushPendingAsIntermediate(rec *trackedRequest, prevAttemptSeq uint64, sameAttemptRetry bool) {
	rec.billedMu.Lock()
	defer rec.billedMu.Unlock()
	if rec.state.Load() != reqStateAdmitted {
		return
	}
	flushed := false
	if rec.pendingRespAttemptSeq != 0 {
		rec.billedTokens += rec.pendingRespTokens
		rec.billedCost += rec.pendingRespCost
		rec.foldedAttemptSeq = rec.pendingRespAttemptSeq
		flushed = true
	} else if rec.pendingErrAttemptSeq != 0 {
		rec.billedTokens += rec.pendingErrTokens
		rec.billedCost += rec.pendingErrCost
		rec.foldedAttemptSeq = rec.pendingErrAttemptSeq
		flushed = true
	}
	if flushed {
		rec.clearPendingLocked()
		rec.resetAttemptOutputLocked()
		return
	}
	if sameAttemptRetry && prevAttemptSeq != 0 && rec.foldedAttemptSeq != prevAttemptSeq {
		rec.resetAttemptOutputLocked()
	}
}

func (p *Plugin) observeSkippedIntermediateFailure(rec *trackedRequest, attemptSeq uint64, snap settle.AccountingSnapshot) {
	rec.billedMu.Lock()
	if rec.state.Load() != reqStateAdmitted || (attemptSeq != 0 && rec.foldedAttemptSeq == attemptSeq) {
		rec.billedMu.Unlock()
		return
	}
	if attemptSeq != 0 && (rec.pendingRespAttemptSeq == attemptSeq || rec.pendingErrAttemptSeq == attemptSeq) {
		if rec.pendingRespAttemptSeq == attemptSeq {
			rec.billedTokens += rec.pendingRespTokens
			rec.billedCost += rec.pendingRespCost
		} else {
			rec.billedTokens += rec.pendingErrTokens
			rec.billedCost += rec.pendingErrCost
		}
		rec.clearPendingLocked()
		rec.foldedAttemptSeq = attemptSeq
		rec.resetAttemptOutputLocked()
		rec.billedMu.Unlock()
		return
	}
	if attemptSeq == 0 || rec.observedAttemptSeq.Load() == attemptSeq {
		rec.billedMu.Unlock()
		return
	}
	cost := int64(0)
	if rec.budgeted && snap.CostComputed {
		cost = snap.CostMicroUSD
	}
	rec.billedTokens += snap.TotalTokens
	rec.billedCost += cost
	rec.foldedAttemptSeq = attemptSeq
	if snap.CostComputed || snap.TotalTokens > 0 || snap.HasBilledUsage() {
		rec.resetAttemptOutputLocked()
	}
	rec.billedMu.Unlock()
	rec.observedAttemptSeq.Store(attemptSeq)
}

func (p *Plugin) onTerminalBackstop(ctx *schemas.BifrostContext, rec *trackedRequest, attemptSeq uint64, snap settle.AccountingSnapshot) {
	p.settleTerminal(ctx, rec, false, 0, nil, func() (int, int64, bool) {
		return resolveOnTerminalBackstopLocked(rec, attemptSeq, snap)
	})
}

func resolveOnTerminalBackstopLocked(rec *trackedRequest, attemptSeq uint64, snap settle.AccountingSnapshot) (int, int64, bool) {
	if rec.pendingRespAttemptSeq != 0 && rec.pendingRespAttemptSeq == attemptSeq {
		return rec.pendingRespTokens, rec.pendingRespCost, false
	}
	if rec.pendingErrAttemptSeq != 0 && rec.pendingErrAttemptSeq == attemptSeq && snap.Resp == nil {
		return rec.pendingErrTokens, rec.pendingErrCost, false
	}
	rec.foldOlderPendingLocked(attemptSeq)
	if rec.foldedAttemptSeq != 0 && rec.foldedAttemptSeq == attemptSeq && snap.Err != nil {
		return 0, 0, !snap.HasBilledUsage()
	}
	snap = adoptLatestCapturedIfEmpty(rec, attemptSeq, snap)
	var cost int64
	if rec.budgeted && snap.CostComputed {
		cost = snap.CostMicroUSD
	}
	return snap.TotalTokens, cost, snap.Resp == nil && !snap.HasBilledUsage()
}

func (r *trackedRequest) foldOlderPendingLocked(attemptSeq uint64) {
	switch {
	case r.pendingRespAttemptSeq != 0 && r.pendingRespAttemptSeq != attemptSeq:
		r.billedTokens += r.pendingRespTokens
		r.billedCost += r.pendingRespCost
		r.clearPendingLocked()
		r.resetAttemptOutputLocked()
	case r.pendingErrAttemptSeq != 0 && r.pendingErrAttemptSeq != attemptSeq:
		r.billedTokens += r.pendingErrTokens
		r.billedCost += r.pendingErrCost
		r.clearPendingLocked()
		r.resetAttemptOutputLocked()
	}
}

func adoptLatestCapturedIfEmpty(rec *trackedRequest, attemptSeq uint64, snap settle.AccountingSnapshot) settle.AccountingSnapshot {
	if snap.Resp != nil || snap.Err != nil || snap.CostComputed {
		return snap
	}
	lc := rec.lifecycle.Load()
	if lc == nil {
		return snap
	}
	if captured := lc.LatestCapturedAccounting(); captured != nil && captured.AttemptSeq == attemptSeq && captured.Snap.HasBilledUsage() && rec.foldedAttemptSeq != attemptSeq {
		return captured.Snap
	}
	return snap
}

// settled counts the cost a store recorded against every budget and raises
// the alerts it crossed.
func (p *Plugin) settled(ctx context.Context, cost int64, alerts []BudgetAlert) {
	if cost > 0 {
		p.costSettled.Add(cost)
		if c := p.metrics.costSettled; c != nil {
			c.Add(ctx, cost)
		}
	}
	for _, a := range alerts {
		p.alert(ctx, a)
	}
}

// budgetAlert is the payload of a budget event.
type budgetAlert struct {
	Scope         string    `json:"scope"`
	ScopeID       string    `json:"scope_id"`
	Window        string    `json:"window"`
	WindowStart   time.Time `json:"window_start"`
	Threshold     float64   `json:"threshold,omitempty"`
	UsedMicroUSD  int64     `json:"used_micro_usd"`
	LimitMicroUSD int64     `json:"limit_micro_usd"`
}

// alert logs a and publishes it to the cluster. The store returns each alert
// once per window across every node sharing it, so nothing here deduplicates.
func (p *Plugin) alert(ctx context.Context, a BudgetAlert) {
	p.budgetAlerts.Add(1)
	typ := "budget.threshold"
	if a.Exceeded() {
		typ = "budget.exceeded"
	}
	if c := p.metrics.budgetAlerts; c != nil {
		c.Add(ctx, 1, metric.WithAttributes(attribute.String("type", typ), attribute.String("scope", a.Scope), attribute.String("window", a.Window)))
	}
	p.log.Warn("limits: "+typ, "scope", a.Scope, "scope_id", a.ScopeID, "window", a.Window,
		"window_start", a.WindowStart, "threshold", a.Threshold,
		"used_micro_usd", a.UsedMicroUSD, "limit_micro_usd", a.LimitMicroUSD)
	publish := p.publish.Load()
	if publish == nil {
		return
	}
	payload, err := json.Marshal(budgetAlert(a))
	if err != nil {
		return
	}
	(*publish)(plugin.Event{
		Topic: plugin.TopicBudget, Type: typ,
		TargetType: a.Scope, TargetID: a.ScopeID, Payload: payload,
	})
}

func (p *Plugin) startRenewerLocked() {
	rctx, cancel := context.WithCancel(context.Background())
	p.renewRunning = true
	p.renewStop = cancel
	p.renewWG.Add(1)
	go p.renewLoop(rctx, cancel)
}

func (p *Plugin) renewInterval() time.Duration {
	d := p.lease / 3
	if d < 10*time.Millisecond {
		return 10 * time.Millisecond
	}
	if d > 10*time.Second {
		return 10 * time.Second
	}
	return d
}

func (p *Plugin) renewLoop(ctx context.Context, cancel context.CancelFunc) {
	defer func() {
		cancel()
		p.openMu.Lock()
		p.renewRunning = false
		p.renewStop = nil
		if p.renewActive > 0 && !p.closed {
			p.startRenewerLocked()
		}
		p.openMu.Unlock()
		p.renewWG.Done()
	}()

	ticker := time.NewTicker(p.renewInterval())
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if !p.renewPass(ctx) {
				return
			}
		}
	}
}

// renewPass refreshes all active in-flight leases for LeaseRefresher stores and
// returns true if any leases remain eligible for further renewal.
func (p *Plugin) renewPass(ctx context.Context) bool {
	if p.refresher == nil {
		return false
	}
	p.openMu.Lock()
	snapshot := make([]*trackedRequest, 0, p.renewActive)
	for rec := range p.open {
		if rec.needsRenew {
			snapshot = append(snapshot, rec)
		}
	}
	p.openMu.Unlock()

	if len(snapshot) == 0 {
		return false
	}

	now := p.nowFn()
	remaining := 0
	for _, rec := range snapshot {
		if ctx.Err() != nil {
			return false
		}
		if rec.state.Load() != reqStateAdmitted {
			continue
		}
		if p.refresher.Refresh(ctx, rec.tenant, rec.held, rec.scopes) {
			remaining++
			continue
		}
		if p.maxHold > 0 && !now.Before(rec.admitted.Add(p.maxHold)) && !rec.overdueLogged.Swap(true) {
			p.log.Warn("limits: request held in-flight slot past max_hold; letting lease expire",
				"tenant", rec.tenant, "request_id", rec.requestID)
		}
		p.openMu.Lock()
		if rec.needsRenew {
			rec.needsRenew = false
			p.renewActive--
		}
		p.openMu.Unlock()
	}
	return remaining > 0
}

func (p *Plugin) getOrCreateRecord(ctx *schemas.BifrostContext) *trackedRequest {
	if rec, ok := ctx.Value(recordKey{}).(*trackedRequest); ok && rec != nil {
		return rec
	}
	rec := &trackedRequest{}
	ctx.Root().SetValue(recordKey{}, rec)
	return rec
}

// turnRecord returns the request's record, or a fresh one for an MCP agent
// continuation or a sequential request on a reused Go context after the
// previous turn/request ended. transport stays the first turn's record, which
// the transport hooks hold.
func (p *Plugin) turnRecord(ctx *schemas.BifrostContext, rt schemas.RequestType) *trackedRequest {
	ended := p.getOrCreateRecord(ctx)
	if ended.state.Load() != reqStateEnded {
		return ended
	}
	lc := settle.LifecycleFromContext(ctx)
	if !settle.AgentTurn(ctx, rt) && (lc == nil || ended.lifecycle.Load() == lc) {
		return ended
	}
	first := ended.transport
	if first == nil {
		first = ended
	}
	rec := &trackedRequest{headerVK: ended.headerVK, priorityTier: ended.priorityTier, transport: first}
	ctx.Root().SetValue(recordKey{}, rec)
	return rec
}

func (p *ruleSet) resolveScopes(id identity.Info, budgetID string) []ScopeLimit {
	out := make([]ScopeLimit, 0, len(p.rules))
	for _, r := range p.rules {
		entityID := id.ScopeKey(r.scope)
		budgetOnly := r.scope == customerScope && entityID == ""
		if budgetOnly {
			entityID = budgetID
		}
		if entityID == "" {
			continue
		}
		eff := r
		if ov, ok := p.overrides[r.scope+":"+entityID]; ok {
			eff = ov
		}
		if budgetOnly {
			if windows := usdWindows(eff.windows); len(windows) > 0 {
				out = append(out, ScopeLimit{Scope: r.scope, ID: entityID, Windows: windows})
			}
			continue
		}
		if !eff.limited() {
			continue
		}
		out = append(out, ScopeLimit{
			Scope:             r.scope,
			ID:                entityID,
			RequestsPerMinute: eff.RequestsPerMinute,
			TokensPerMinute:   eff.TokensPerMinute,
			MaxInFlight:       eff.MaxInFlight,
			Windows:           eff.windows,
		})
	}
	return out
}

// A compiled window can carry both USD limits and request or token quotas.
func usdWindows(windows []WindowLimit) []WindowLimit {
	var out []WindowLimit
	for _, w := range windows {
		if w.LimitMicroUSD > 0 {
			out = append(out, WindowLimit{Window: w.Window, LimitMicroUSD: w.LimitMicroUSD, Alerts: w.Alerts})
		}
	}
	return out
}

func normalizeScope(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "vk", "virtual_key", "key":
		return "vk"
	case customerScope, "tenant":
		return customerScope
	default:
		return strings.ToLower(strings.TrimSpace(s))
	}
}

func hasTokenLimit(scopes []ScopeLimit) bool {
	for _, s := range scopes {
		if s.TokensPerMinute > 0 || slices.ContainsFunc(s.Windows, func(w WindowLimit) bool { return w.MaxTokens > 0 }) {
			return true
		}
	}
	return false
}

func hasBudget(scopes []ScopeLimit) bool {
	for _, s := range scopes {
		if slices.ContainsFunc(s.Windows, func(w WindowLimit) bool { return w.LimitMicroUSD > 0 }) {
			return true
		}
	}
	return false
}

// isMeteredRequestType reports whether limits counts a request type: every
// type that does inference and that Bifrost's model catalog can price.
func isMeteredRequestType(rt schemas.RequestType) bool {
	switch rt {
	case schemas.ChatCompletionRequest, schemas.ChatCompletionStreamRequest,
		schemas.TextCompletionRequest, schemas.TextCompletionStreamRequest,
		schemas.ResponsesRequest, schemas.ResponsesStreamRequest, schemas.WebSocketResponsesRequest,
		schemas.EmbeddingRequest, schemas.RerankRequest, schemas.DecisionRequest, schemas.CountTokensRequest,
		schemas.SpeechRequest, schemas.SpeechStreamRequest,
		schemas.TranscriptionRequest, schemas.TranscriptionStreamRequest,
		schemas.ImageGenerationRequest, schemas.ImageGenerationStreamRequest,
		schemas.ImageEditRequest, schemas.ImageEditStreamRequest, schemas.ImageVariationRequest,
		schemas.VideoGenerationRequest, schemas.VideoRemixRequest, schemas.VideoEditRequest,
		schemas.OCRRequest, schemas.CompactionRequest, schemas.ContainerCreateRequest,
		schemas.PassthroughRequest, schemas.PassthroughStreamRequest:
		return true
	default:
		return false
	}
}

func estimateInputTokens(req *schemas.BifrostRequest) int {
	const bytesPerToken = 4
	bytesCount, tokenIDs := 0, 0
	switch {
	case req.ChatRequest != nil:
		bytesCount = estimateChatBytes(req.ChatRequest.Input)
		if p := req.ChatRequest.Params; p != nil {
			bytesCount += schemaSizes(p.Tools, p.ResponseFormat, p.ExtraParams)
		}
	case req.TextCompletionRequest != nil && req.TextCompletionRequest.Input != nil:
		bytesCount = estimateCompletionBytes(req.TextCompletionRequest.Input)
	case req.ResponsesRequest != nil:
		bytesCount = estimateResponsesBytes(req.ResponsesRequest)
	case req.EmbeddingRequest != nil:
		bytesCount, tokenIDs = estimateEmbeddingInput(req.EmbeddingRequest.Input)
	case req.RerankRequest != nil:
		bytesCount = estimateRerankBytes(req.RerankRequest)
	}
	return (bytesCount+bytesPerToken-1)/bytesPerToken + tokenIDs
}

func estimateChatBytes(msgs []schemas.ChatMessage) int {
	n := 0
	for i := range msgs {
		if a := msgs[i].ChatAssistantMessage; a != nil {
			n += textSize(a.Reasoning) + textSize(a.Refusal)
			for j := range a.ReasoningDetails {
				n += textSize(a.ReasoningDetails[j].Text) + textSize(a.ReasoningDetails[j].Summary)
			}
			for j := range a.ToolCalls {
				f := &a.ToolCalls[j].Function
				n += textSize(f.Name) + len(f.Arguments)
			}
		}
		c := msgs[i].Content
		if c == nil {
			continue
		}
		if c.ContentStr != nil {
			n += len(*c.ContentStr)
		}
		for j := range c.ContentBlocks {
			n += textSize(c.ContentBlocks[j].Text) + textSize(c.ContentBlocks[j].Refusal)
		}
	}
	return n
}

func estimateCompletionBytes(in *schemas.TextCompletionInput) int {
	n := 0
	if in.PromptStr != nil {
		n += len(*in.PromptStr)
	}
	for _, p := range in.PromptArray {
		n += len(p)
	}
	return n
}

func estimateResponsesBytes(req *schemas.BifrostResponsesRequest) int {
	n := 0
	if p := req.Params; p != nil {
		n += textSize(p.Instructions) + schemaSizes(p.Tools, nil, p.ExtraParams)
		if p.Text != nil && p.Text.Format != nil {
			n += jsonSize(p.Text.Format)
		}
	}
	for i := range req.Input {
		m := &req.Input[i]
		if c := m.Content; c != nil {
			n += responsesTextSize(c.ContentStr, c.ContentBlocks)
		}
		if t := m.ResponsesToolMessage; t != nil {
			n += textSize(t.Name) + textSize(t.Arguments)
			if o := t.Output; o != nil {
				n += responsesTextSize(o.ResponsesToolCallOutputStr, o.ResponsesFunctionToolCallOutputBlocks)
			}
		}
		if r := m.ResponsesReasoning; r != nil {
			for j := range r.Summary {
				n += len(r.Summary[j].Text)
			}
		}
	}
	return n
}

func responsesTextSize(s *string, blocks []schemas.ResponsesMessageContentBlock) int {
	n := textSize(s)
	for i := range blocks {
		n += textSize(blocks[i].Text)
	}
	return n
}

func textSize(s *string) int {
	if s == nil {
		return 0
	}
	return len(*s)
}

// Count schema bytes only for token-limited scopes. Media bytes are not tokens.
func schemaSizes[T any](tools []T, format *any, extra map[string]any) int {
	n := 0
	for _, k := range []string{"tools", "functions", "response_format"} {
		if v := extra[k]; v != nil {
			n += jsonSize(v)
		} else if k == "tools" && len(tools) > 0 {
			n += jsonSize(tools)
		} else if k == "response_format" && format != nil {
			n += jsonSize(*format)
		}
	}
	return n
}

func jsonSize(v any) int {
	b, _ := json.Marshal(v)
	return len(b)
}

func estimateEmbeddingInput(items []schemas.EmbeddingInputItem) (bytesCount, tokenIDs int) {
	for _, item := range items {
		for _, part := range item.Content {
			if part.Text != nil {
				bytesCount += len(*part.Text)
			}
			tokenIDs += len(part.Tokens)
		}
	}
	return bytesCount, tokenIDs
}

func estimateRerankBytes(req *schemas.BifrostRerankRequest) int {
	n := len(req.Query) * len(req.Documents)
	for _, doc := range req.Documents {
		n += len(doc.Text)
	}
	return n
}

func refusalMessage(r *Refusal, waitSecs int64) string {
	switch {
	case r.Kind == KindUnavailable:
		return "Rate limiter backend unavailable; retry shortly."
	case r.Kind == KindBudget:
		return fmt.Sprintf("Budget exceeded (%s budget on scope %s). Retry in %ds.", r.Window, r.Scope, waitSecs)
	case r.Kind == KindPriority:
		return fmt.Sprintf("Lower priority traffic is shedding on scope %s. Retry in %ds.", r.Scope, waitSecs)
	case r.Window != "":
		return fmt.Sprintf("Quota exceeded (%s per %s on scope %s). Retry in %ds.", r.Kind, r.Window, r.Scope, waitSecs)
	}
	return fmt.Sprintf("Rate limit exceeded (%s on scope %s). Retry in %ds.", r.Kind, r.Scope, waitSecs)
}

func shortCircuit(status int, code, msg string) *schemas.LLMPluginShortCircuit {
	return &schemas.LLMPluginShortCircuit{
		Error: &schemas.BifrostError{
			StatusCode:     new(status),
			Type:           new(code),
			AllowFallbacks: new(false),
			Error: &schemas.ErrorField{
				Code:    new(code),
				Type:    new(code),
				Message: msg,
			},
		},
	}
}
