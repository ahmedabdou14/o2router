// Package apikeys authenticates O2 Router API keys (sk-inl-) against a local
// SQLite replica of hashed keys and projects each key into Bifrost's native
// Grant, so stock governance, routing, logging and object ownership enforce
// what the key may reach. See ADR-0010.
//
// The pre-auth hook validates the key, applies its client network scopes, and
// removes the secret from the request before Bifrost reads any header. The
// request, LLM and MCP hooks then install the key's Identity and Access on the
// request's Grant before the built-in governance plugin evaluates it.
package apikeys

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/framework/grant"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"

	"github.com/ahmedabdou14/o2router/internal/clientip"
	"github.com/ahmedabdou14/o2router/internal/keypolicy"
	"github.com/ahmedabdou14/o2router/plugin"
)

// PluginName is the Bifrost plugin name for apikeys.
const PluginName = "o2router.apikeys"

// Options are the dependencies New takes besides Config.
type Options struct {
	// ConfiguredProviders lists the providers to materialize permits for when
	// Config.Providers is empty. Nil means every built-in Bifrost provider.
	ConfiguredProviders func() []string
	// Source replaces the Postgres source of the postgres backend.
	Source Source
	Logger *slog.Logger
	// Meter records API key authentication, sync error, and staleness metrics.
	Meter metric.Meter
}

type apikeysMetrics struct {
	requests     metric.Int64Counter
	rejections   metric.Int64Counter
	syncErrors   metric.Int64Counter
	staleReg     metric.Registration
	acceptedOpt  metric.AddOption
	rejectedOpt  metric.AddOption
	codeOpts     map[string]metric.AddOption
	codeOtherOpt metric.AddOption
}

var knownRejectCodes = []string{
	"ambiguous_credentials",
	"missing_api_key",
	"invalid_api_key",
	"key_store_unavailable",
	"revoked_api_key",
	"expired_api_key",
	"address_not_allowed",
}

func (p *Plugin) initMetrics(m metric.Meter) {
	if m == nil {
		return
	}
	p.metrics.requests, _ = m.Int64Counter("o2router.apikeys.requests", metric.WithUnit("{request}"))
	p.metrics.rejections, _ = m.Int64Counter("o2router.apikeys.rejections", metric.WithUnit("{request}"))
	p.metrics.syncErrors, _ = m.Int64Counter("o2router.apikeys.sync.errors", metric.WithUnit("{error}"))
	p.metrics.acceptedOpt = metric.WithAttributes(attribute.String("outcome", "accepted"))
	p.metrics.rejectedOpt = metric.WithAttributes(attribute.String("outcome", "rejected"))
	p.metrics.codeOpts = make(map[string]metric.AddOption, len(knownRejectCodes))
	for _, code := range knownRejectCodes {
		p.metrics.codeOpts[code] = metric.WithAttributes(attribute.String("code", code))
	}
	p.metrics.codeOtherOpt = metric.WithAttributes(attribute.String("code", "other"))
}

func (p *Plugin) registerStalenessGauge(m metric.Meter) {
	if m == nil {
		return
	}
	replica := p.repl
	if gauge, err := m.Int64ObservableGauge("o2router.apikeys.cache.stale", metric.WithUnit("1")); err == nil {
		p.metrics.staleReg, _ = m.RegisterCallback(func(_ context.Context, o metric.Observer) error {
			var v int64
			if replica != nil && replica.past(replica.staleAfter) {
				v = 1
			}
			o.ObserveInt64(gauge, v)
			return nil
		}, gauge)
	}
}

type (
	resolvedKeyCtx struct{}
	installedCtx   struct{}
)

// Plugin is the apikeys Bifrost plugin.
type Plugin struct {
	backend   string
	mode      string
	store     *Store
	tmpDir    string
	providers func() []string
	log       *slog.Logger
	metrics   apikeysMetrics

	loadedAt      time.Time
	keys          int
	repl          *replicator // postgres backend only
	acceptedTotal atomic.Int64
	rejectedTotal atomic.Int64
	cleanupOnce   sync.Once
	cleanupErr    error
}

var (
	_ schemas.HTTPTransportPlugin = (*Plugin)(nil)
	_ schemas.LLMPlugin           = (*Plugin)(nil)
	_ schemas.MCPConnectionPlugin = (*Plugin)(nil)
)

// New validates cfg, loads its keys into the local store, and builds the plugin.
func New(ctx context.Context, cfg Config, opts Options) (*Plugin, error) {
	if err := cfg.normalize(); err != nil {
		return nil, err
	}
	var records []Record
	var err error
	if cfg.Backend == BackendStatic {
		if records, err = cfg.records(); err != nil {
			return nil, err
		}
	}
	p := &Plugin{
		backend:   cfg.Backend,
		mode:      cfg.Mode,
		providers: providerSource(cfg.Providers, opts.ConfiguredProviders),
		log:       opts.Logger,
	}
	if p.log == nil {
		p.log = slog.Default()
	}
	p.initMetrics(opts.Meter)
	path := cfg.DBPath
	if path == "" {
		if p.tmpDir, err = os.MkdirTemp("", "o2router-apikeys-"); err != nil {
			return nil, fmt.Errorf("apikeys: create store dir: %w", err)
		}
		path = filepath.Join(p.tmpDir, "keys.db")
	}
	if p.store, err = OpenStore(ctx, path); err != nil {
		p.removeTmp()
		return nil, err
	}
	if cfg.Backend == BackendPostgres {
		if err := p.startReplica(ctx, cfg, opts.Source); err != nil {
			_ = p.Cleanup()
			return nil, err
		}
	} else {
		if err := p.store.Replace(ctx, records); err != nil {
			_ = p.Cleanup()
			return nil, fmt.Errorf("apikeys: load keys: %w", err)
		}
		p.keys = len(records)
		p.loadedAt = time.Now()
	}
	p.registerStalenessGauge(opts.Meter)
	return p, nil
}

// startReplica loads every key from the source before the plugin serves, so a
// cold start with the source unreachable fails closed, then keeps the replica
// in sync in the background.
func (p *Plugin) startReplica(ctx context.Context, cfg Config, src Source) error {
	if src == nil {
		pg, err := newPostgresSource(cfg, p.log)
		if err != nil {
			return err
		}
		src = pg
	}
	p.repl = &replicator{
		src: src, store: p.store, log: p.log,
		interval:      cfg.SyncInterval,
		full:          cfg.FullReconcileInterval,
		staleAfter:    cfg.StaleAfter,
		maxStale:      cfg.MaxStale,
		syncErrMetric: p.metrics.syncErrors,
	}
	if err := p.repl.reconcile(ctx); err != nil {
		return fmt.Errorf("apikeys: initial load from postgres: %w", err)
	}
	p.repl.start()
	return nil
}

func providerSource(fixed []string, configured func() []string) func() []string {
	if len(fixed) > 0 {
		return func() []string { return fixed }
	}
	if configured != nil {
		return configured
	}
	standard := make([]string, len(schemas.StandardProviders))
	for i, p := range schemas.StandardProviders {
		standard[i] = string(p)
	}
	return func() []string { return standard }
}

// Factory returns the plugin.Factory for apikeys.
func Factory() plugin.Factory {
	return plugin.Factory{
		Name:      "apikeys",
		Placement: schemas.PluginPlacementPreBuiltin,
		Order:     -950,
		New: func(ctx context.Context, raw any, deps plugin.Deps) (schemas.BasePlugin, error) {
			var cfg Config
			if err := deps.DecodeSection(raw, &cfg); err != nil {
				return nil, fmt.Errorf("apikeys config: %w", err)
			}
			if !cfg.Enabled {
				return nil, nil
			}
			p, err := New(ctx, cfg, Options{Logger: deps.Logger, Meter: deps.Meter})
			if err != nil {
				return nil, err
			}
			deps.Status.Register("apikeys", func() any { return p.Status() })
			deps.Status.RegisterReady("apikeys", p.Ready)
			return p, nil
		},
	}
}

func (p *Plugin) GetName() string { return PluginName }

// Ready reports whether the local API key replica is fresh enough to serve traffic.
func (p *Plugin) Ready(context.Context) error {
	if p.repl != nil && p.repl.past(p.repl.staleAfter) {
		return plugin.NotReadyError("key_cache_stale")
	}
	return nil
}

// Cleanup stops syncing, unregisters metric callbacks, closes the source and
// the store, and removes a temporary replica.
func (p *Plugin) Cleanup() error {
	// Bifrost cleans up each hook family that registered this instance.
	p.cleanupOnce.Do(func() { p.cleanupErr = p.close() })
	return p.cleanupErr
}

func (p *Plugin) close() error {
	var err error
	if p.metrics.staleReg != nil {
		err = p.metrics.staleReg.Unregister()
	}
	if p.repl != nil {
		p.repl.stop()
		err = errors.Join(err, p.repl.src.Close())
	}
	if p.store != nil {
		err = errors.Join(err, p.store.Close())
	}
	p.removeTmp()
	return err
}

func (p *Plugin) removeTmp() {
	if p.tmpDir != "" {
		_ = os.RemoveAll(p.tmpDir)
	}
}

// Status returns a secret-free runtime summary for /api/o2router/status.
func (p *Plugin) Status() map[string]any {
	st := map[string]any{
		"enabled":          true,
		"backend":          p.backend,
		"mode":             p.mode,
		"keys_cached":      p.keys,
		"stale":            false,
		"last_sync_age_ms": time.Since(p.loadedAt).Milliseconds(),
		"accepted_total":   p.acceptedTotal.Load(),
		"rejected_total":   p.rejectedTotal.Load(),
	}
	if p.repl != nil {
		p.repl.status(st)
	}
	return st
}

// HTTPTransportPreAuthHook authenticates an sk-inl- key before Bifrost auth runs.
func (p *Plugin) HTTPTransportPreAuthHook(ctx *schemas.BifrostContext, req *schemas.HTTPRequest) (*schemas.HTTPResponse, error) {
	if req == nil {
		return nil, nil
	}
	addr, addrOK := clientAddr(req.Headers, clientip.Header)
	blankHeader(req.Headers, clientip.Header)

	cred := scan(req.Headers)
	for _, h := range cred.headers {
		req.Headers[h] = ""
	}
	if cred.ambiguous {
		return p.reject(http.StatusBadRequest, "ambiguous_credentials", "Send either an O2 Router API key or another credential, not both."), nil
	}
	if cred.secret == "" {
		if p.mode == ModeHybrid {
			return nil, nil
		}
		return p.reject(http.StatusUnauthorized, "missing_api_key", "An O2 Router API key is required."), nil
	}

	key, resp := p.authenticate(ctx, cred.secret)
	if resp != nil {
		return resp, nil
	}
	if !networkAllowed(key, addr, addrOK) {
		return p.reject(http.StatusForbidden, "address_not_allowed", "This API key may not be used from this address."), nil
	}

	ctx.SetValue(resolvedKeyCtx{}, key)
	ctx.SetValue(schemas.BifrostContextKeyAuthCredential, grant.NewCredential(CredentialKind, key.ID))
	keypolicy.Set(ctx, keypolicy.Policy{DedicatedModels: key.DedicatedModels, DefaultFallbacks: key.DefaultFallbacks})
	p.acceptedTotal.Add(1)
	if p.metrics.requests != nil {
		p.metrics.requests.Add(context.Background(), 1, p.metrics.acceptedOpt)
	}
	return nil, nil
}

func (p *Plugin) authenticate(ctx context.Context, secret string) (*Key, *schemas.HTTPResponse) {
	if !IsWellFormed(secret) {
		return nil, p.reject(http.StatusUnauthorized, "invalid_api_key", "The API key is not valid.")
	}
	if r := p.repl; r != nil && r.past(r.maxStale) {
		return nil, p.reject(http.StatusServiceUnavailable, "key_store_unavailable", "API keys cannot be verified right now.")
	}
	key, err := p.store.Lookup(ctx, HashKey(secret))
	if err != nil {
		p.log.Error("apikeys: key lookup failed", "error", err)
		return nil, p.reject(http.StatusServiceUnavailable, "key_store_unavailable", "API keys cannot be verified right now.")
	}
	if key == nil {
		return nil, p.reject(http.StatusUnauthorized, "invalid_api_key", "The API key is not valid.")
	}
	now := time.Now()
	if !key.RevokedAt.IsZero() && !now.Before(key.RevokedAt) {
		return nil, p.reject(http.StatusUnauthorized, "revoked_api_key", "The API key has been revoked.")
	}
	if !key.ExpiresAt.IsZero() && !now.Before(key.ExpiresAt) {
		return nil, p.reject(http.StatusUnauthorized, "expired_api_key", "The API key has expired.")
	}
	return key, nil
}

// ensureGrant installs the authenticated key's Identity and Access on the
// request's Grant, once. Every hook that can be the first to reach governance
// calls it, because governance reads an access already recorded instead of
// resolving its own.
func (p *Plugin) ensureGrant(ctx *schemas.BifrostContext) {
	if ctx == nil {
		return
	}
	key, ok := ctx.Value(resolvedKeyCtx{}).(*Key)
	if !ok {
		return
	}
	g := ctx.Grant()
	if g == nil {
		g = grant.New()
		if !ctx.SetGrant(g) {
			return
		}
	}
	if installed, ok := ctx.Value(installedCtx{}).(schemas.Access); ok && g.Access() == installed {
		return
	}
	acc := buildAccess(key, p.providers(), time.Now())
	g.SetIdentity(buildIdentity(key))
	g.SetAccess(acc)
	ctx.SetValue(installedCtx{}, acc)

	ctx.SetValue(schemas.BifrostContextKeyGovernanceVirtualKeyID, key.ID)     //nolint:staticcheck // read by code that predates Grant
	ctx.SetValue(schemas.BifrostContextKeyGovernanceVirtualKeyName, key.Name) //nolint:staticcheck // read by code that predates Grant
	if key.TeamID != "" {
		ctx.SetValue(schemas.BifrostContextKeyGovernanceTeamID, key.TeamID) //nolint:staticcheck // read by code that predates Grant
	}
	if key.CustomerID != "" {
		ctx.SetValue(schemas.BifrostContextKeyGovernanceCustomerID, key.CustomerID) //nolint:staticcheck // read by code that predates Grant
	}
	if key.UserID != "" {
		ctx.SetValue(schemas.BifrostContextKeyUserID, key.UserID) //nolint:staticcheck // read by code that predates Grant
		if key.UserEmail != "" {
			ctx.SetValue(schemas.BifrostContextKeyUserEmail, key.UserEmail) //nolint:staticcheck // read by code that predates Grant
		}
	}
}

func (p *Plugin) PreRequestHook(ctx *schemas.BifrostContext, _ *schemas.BifrostRequest) error {
	p.ensureGrant(ctx)
	return nil
}

func (p *Plugin) PreLLMHook(ctx *schemas.BifrostContext, req *schemas.BifrostRequest) (*schemas.BifrostRequest, *schemas.LLMPluginShortCircuit, error) {
	p.ensureGrant(ctx)
	if req != nil && req.PassthroughRequest != nil {
		// Pre-auth can blank but not delete a transport header. Passthrough
		// copies even empty headers into this lower-case provider header map.
		delete(req.PassthroughRequest.SafeHeaders, strings.ToLower(clientip.Header))
	}
	return req, nil, nil
}

// PostLLMHook drops models the key may not use from a model listing.
func (p *Plugin) PostLLMHook(ctx *schemas.BifrostContext, resp *schemas.BifrostResponse, bifrostErr *schemas.BifrostError) (*schemas.BifrostResponse, *schemas.BifrostError, error) {
	if resp == nil || resp.ListModelsResponse == nil || ctx == nil {
		return resp, bifrostErr, nil
	}
	acc, ok := ctx.Value(installedCtx{}).(schemas.Access)
	if !ok {
		return resp, bifrostErr, nil
	}
	kept := resp.ListModelsResponse.Data[:0]
	for _, m := range resp.ListModelsResponse.Data {
		provider, model := schemas.ParseModelString(m.ID, "")
		if acc.IsModelAllowed(string(provider), model) {
			kept = append(kept, m)
		}
	}
	resp.ListModelsResponse.Data = kept
	return resp, bifrostErr, nil
}

func (p *Plugin) PreMCPHook(ctx *schemas.BifrostContext, req *schemas.BifrostMCPRequest) (*schemas.BifrostMCPRequest, *schemas.MCPPluginShortCircuit, error) {
	p.ensureGrant(ctx)
	return req, nil, nil
}

func (p *Plugin) PostMCPHook(_ *schemas.BifrostContext, resp *schemas.BifrostMCPResponse, bifrostErr *schemas.BifrostError) (*schemas.BifrostMCPResponse, *schemas.BifrostError, error) {
	return resp, bifrostErr, nil
}

func (p *Plugin) PreMCPConnectionHook(ctx *schemas.BifrostContext, req *schemas.BifrostMCPConnectRequest) (*schemas.BifrostMCPConnectRequest, *schemas.MCPConnectionShortCircuit, error) {
	p.ensureGrant(ctx)
	return req, nil, nil
}

func (p *Plugin) PostMCPConnectionHook(_ *schemas.BifrostContext, resp *schemas.BifrostMCPConnectResponse, bifrostErr *schemas.BifrostError) (*schemas.BifrostMCPConnectResponse, *schemas.BifrostError, error) {
	return resp, bifrostErr, nil
}

func (p *Plugin) HTTPTransportPreHook(_ *schemas.BifrostContext, _ *schemas.HTTPRequest) (*schemas.HTTPResponse, error) {
	return nil, nil
}

func (p *Plugin) HTTPTransportPostHook(_ *schemas.BifrostContext, _ *schemas.HTTPRequest, _ *schemas.HTTPResponse) error {
	return nil
}

func (p *Plugin) HTTPTransportResponseHeadersHook(_ *schemas.BifrostContext, _ *schemas.HTTPRequest, _ *schemas.HTTPResponseMetadata) error {
	return nil
}

func (p *Plugin) HTTPTransportStreamChunkHook(_ *schemas.BifrostContext, _ *schemas.HTTPRequest, chunk *schemas.BifrostStreamChunk) (*schemas.BifrostStreamChunk, error) {
	return chunk, nil
}

func (p *Plugin) reject(status int, code, message string) *schemas.HTTPResponse {
	p.rejectedTotal.Add(1)
	if p.metrics.requests != nil {
		p.metrics.requests.Add(context.Background(), 1, p.metrics.rejectedOpt)
	}
	if p.metrics.rejections != nil {
		opt, ok := p.metrics.codeOpts[code]
		if !ok {
			opt = p.metrics.codeOtherOpt
		}
		p.metrics.rejections.Add(context.Background(), 1, opt)
	}
	errType := "authentication_error"
	switch status {
	case http.StatusBadRequest:
		errType = "invalid_request_error"
	case http.StatusForbidden:
		errType = "permission_error"
	case http.StatusServiceUnavailable:
		errType = "api_error"
	}
	body, _ := json.Marshal(map[string]any{
		"error": map[string]any{"code": code, "message": message, "type": errType},
	})
	headers := map[string]string{"Content-Type": "application/json"}
	if status == http.StatusUnauthorized {
		headers["WWW-Authenticate"] = `Bearer error="invalid_token"`
	}
	return &schemas.HTTPResponse{StatusCode: status, Headers: headers, Body: body}
}
