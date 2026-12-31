package gateway

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"math"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	bifrost "github.com/maximhq/bifrost/core"
	"github.com/maximhq/bifrost/core/network"
	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/framework/configstore"
	configstoreTables "github.com/maximhq/bifrost/framework/configstore/tables"
	"github.com/maximhq/bifrost/framework/livestore"
	"github.com/maximhq/bifrost/framework/livestore/registry"
	"github.com/maximhq/bifrost/transports/v2/bifrost-http/lib"
	"github.com/valyala/fasthttp"

	"github.com/ahmedabdou14/o2router/internal/egress"
	"github.com/ahmedabdou14/o2router/internal/providerrelay"
	"github.com/ahmedabdou14/o2router/internal/settle"
)

const (
	providerRelayPluginName = "o2router.provider_relay"
	providerRelayOrder      = math.MaxInt - 1
	bifrostExtraHeaderPref  = "x-bf-eh-"
)

// ProviderRelayConfig configures the opt-in loopback send-boundary relay for
// upstream LLM provider calls. Disabled by default so stock drop-in mode is
// completely unaffected.
type ProviderRelayConfig struct {
	Enabled               bool                                 `json:"enabled,omitempty" yaml:"enabled,omitempty"`
	AllowHTTP             bool                                 `json:"allow_http,omitempty" yaml:"allow_http,omitempty"`
	AllowPrivate          bool                                 `json:"allow_private,omitempty" yaml:"allow_private,omitempty"`
	AllowedHosts          []string                             `json:"allowed_hosts,omitempty" yaml:"allowed_hosts,omitempty"`
	AllowCIDRs            []string                             `json:"allow_cidrs,omitempty" yaml:"allow_cidrs,omitempty"`
	DenyCIDRs             []string                             `json:"deny_cidrs,omitempty" yaml:"deny_cidrs,omitempty"`
	MaxRedirects          int                                  `json:"max_redirects,omitempty" yaml:"max_redirects,omitempty"`
	MaxBodyBytes          int64                                `json:"max_body_bytes,omitempty" yaml:"max_body_bytes,omitempty"`
	MaxResponseBytes      int64                                `json:"max_response_bytes,omitempty" yaml:"max_response_bytes,omitempty"`
	RequireAttempt        bool                                 `json:"require_attempt,omitempty" yaml:"require_attempt,omitempty"`
	AttemptTTL            time.Duration                        `json:"attempt_ttl,omitempty" yaml:"attempt_ttl,omitempty"`
	MaxActiveAttempts     int                                  `json:"max_active_attempts,omitempty" yaml:"max_active_attempts,omitempty"`
	DialTimeout           time.Duration                        `json:"dial_timeout,omitempty" yaml:"dial_timeout,omitempty"`
	ResponseHeaderTimeout time.Duration                        `json:"response_header_timeout,omitempty" yaml:"response_header_timeout,omitempty"`
	Providers             map[string]ProviderRelayTargetConfig `json:"providers,omitempty" yaml:"providers,omitempty"`
}

// ProviderRelayTargetConfig configures one provider under provider_relay.providers.
type ProviderRelayTargetConfig struct {
	UpstreamURL string                         `json:"upstream_url,omitempty" yaml:"upstream_url,omitempty"`
	Credential  *ProviderRelayCredentialConfig `json:"credential,omitempty" yaml:"credential,omitempty"`
}

// ProviderRelayCredentialConfig configures optional provider credential
// injection strictly at the validated send boundary.
type ProviderRelayCredentialConfig struct {
	Header       string   `json:"header,omitempty" yaml:"header,omitempty"`
	Prefix       string   `json:"prefix,omitempty" yaml:"prefix,omitempty"`
	Value        string   `json:"value,omitempty" yaml:"value,omitempty"`
	StripHeaders []string `json:"strip_headers,omitempty" yaml:"strip_headers,omitempty"`
}

// WithProviderRelay configures the opt-in provider send-boundary relay.
func WithProviderRelay(cfg ProviderRelayConfig) Option {
	return func(o *options) {
		c := cloneProviderRelayConfig(cfg)
		o.providerRelayCfg = &c
	}
}

// RelayAttemptOptions sets the provider_relay limits, target and transport of
// one provider attempt.
type RelayAttemptOptions = providerrelay.AttemptOptions

type relayAttemptOptionsKey struct{}

func relayAttemptOptions(ctx context.Context) RelayAttemptOptions {
	if ctx == nil {
		return RelayAttemptOptions{}
	}
	opts, _ := ctx.Value(relayAttemptOptionsKey{}).(RelayAttemptOptions)
	return opts
}

// WithRelayAttemptOptions applies opts to every relayed attempt under ctx,
// fallbacks included. To vary them by attempt, call SetRelayAttemptOptions from
// a PreLLMHook that runs before the provider relay plugin.
func WithRelayAttemptOptions(ctx context.Context, opts RelayAttemptOptions) context.Context {
	return context.WithValue(ctx, relayAttemptOptionsKey{}, opts)
}

// SetRelayAttemptOptions is WithRelayAttemptOptions for a BifrostContext.
func SetRelayAttemptOptions(ctx *schemas.BifrostContext, opts RelayAttemptOptions) {
	if ctx == nil {
		return
	}
	ctx.SetValue(relayAttemptOptionsKey{}, opts)
}

// WithExpectedBodySHA256 sets only RelayAttemptOptions.ExpectedBodySHA256.
func WithExpectedBodySHA256(ctx context.Context, sha256Hex string) context.Context {
	opts := relayAttemptOptions(ctx)
	opts.ExpectedBodySHA256 = sha256Hex
	return WithRelayAttemptOptions(ctx, opts)
}

// SetExpectedBodySHA256 is WithExpectedBodySHA256 for a BifrostContext.
func SetExpectedBodySHA256(ctx *schemas.BifrostContext, sha256Hex string) {
	if ctx == nil {
		return
	}
	opts := relayAttemptOptions(ctx)
	opts.ExpectedBodySHA256 = sha256Hex
	SetRelayAttemptOptions(ctx, opts)
}

// RelayBodyDigest returns the SHA-256 of the whole provider request body to a
// RelayAttemptOptions.WrapTransport transport. It reports false when the relay
// streams the body without hashing all of it.
func RelayBodyDigest(ctx context.Context) ([sha256.Size]byte, bool) {
	return providerrelay.BodyDigest(ctx)
}

// RelayRoundTripper sends requests that do not go through Bifrost under the
// provider_relay egress policy, limits and opts. The target is the request URL
// unless opts.UpstreamURL replaces it. A named provider must be relayed and lends
// its CA bundle and timeout, plus its credential and private-network allowance on
// its own origin. An empty provider lends nothing. Call it after Bootstrap: every
// send fails when provider_relay is off or closed.
func (g *Gateway) RelayRoundTripper(provider string, opts RelayAttemptOptions) http.RoundTripper {
	g.bootMu.Lock()
	rt := g.providerRelay
	g.bootMu.Unlock()
	var relay *providerrelay.Relay
	if rt != nil {
		relay = rt.relay
	}
	return relay.RoundTripper(provider, opts)
}

func cloneProviderRelayConfig(cfg ProviderRelayConfig) ProviderRelayConfig {
	out := cfg
	out.AllowedHosts = append([]string(nil), cfg.AllowedHosts...)
	out.AllowCIDRs = append([]string(nil), cfg.AllowCIDRs...)
	out.DenyCIDRs = append([]string(nil), cfg.DenyCIDRs...)
	if len(cfg.Providers) > 0 {
		out.Providers = make(map[string]ProviderRelayTargetConfig, len(cfg.Providers))
		for k, v := range cfg.Providers {
			cp := ProviderRelayTargetConfig{UpstreamURL: v.UpstreamURL}
			if v.Credential != nil {
				c := *v.Credential
				c.StripHeaders = append([]string(nil), v.Credential.StripHeaders...)
				cp.Credential = &c
			}
			out.Providers[k] = cp
		}
	}
	return out
}

func validateProviderRelay(cfg *ProviderRelayConfig, eg egress.Options) error {
	if cfg == nil || !cfg.Enabled {
		return nil
	}
	if _, err := providerrelay.ValidateConfig(toRelayConfig(*cfg, eg, nil)); err != nil {
		return fmt.Errorf("o2router: provider_relay: %w", err)
	}
	for name, target := range cfg.Providers {
		if err := validateProviderRelayTarget(name, target); err != nil {
			return err
		}
	}
	return nil
}

func validateProviderRelayTarget(name string, target ProviderRelayTargetConfig) error {
	if strings.TrimSpace(name) == "" {
		return errors.New("o2router: provider_relay.providers: provider name must not be empty")
	}
	if isUnsupportedRelayProvider(schemas.ModelProvider(name)) {
		return fmt.Errorf("o2router: provider_relay.providers.%s: provider uses per-key, cloud-SDK, or out-of-band endpoints rather than NetworkConfig.BaseURL and cannot be relayed", name)
	}
	raw := strings.TrimSpace(target.UpstreamURL)
	if target.Credential != nil && raw == "" {
		return fmt.Errorf("o2router: provider_relay.providers.%s.upstream_url: required when credential injection is configured", name)
	}
	if raw != "" {
		u, err := url.Parse(raw)
		scheme := ""
		if u != nil {
			scheme = strings.ToLower(u.Scheme)
		}
		if err != nil || (scheme != "http" && scheme != "https") || u.Hostname() == "" || u.User != nil {
			return fmt.Errorf("o2router: provider_relay.providers.%s.upstream_url: invalid URL", name)
		}
	}
	if target.Credential != nil {
		if _, err := providerrelay.ValidateCredential(toRelayCredential(target.Credential)); err != nil {
			return fmt.Errorf("o2router: provider_relay.providers.%s.credential: %w", name, err)
		}
	}
	return nil
}

func toRelayConfig(cfg ProviderRelayConfig, eg egress.Options, log *slog.Logger) providerrelay.Config {
	return providerrelay.Config{
		AllowHTTP:             cfg.AllowHTTP,
		AllowPrivate:          cfg.AllowPrivate,
		AllowedHosts:          cfg.AllowedHosts,
		AllowCIDRs:            cfg.AllowCIDRs,
		DenyCIDRs:             cfg.DenyCIDRs,
		MaxRedirects:          cfg.MaxRedirects,
		MaxBodyBytes:          cfg.MaxBodyBytes,
		MaxResponseBytes:      cfg.MaxResponseBytes,
		RequireAttempt:        cfg.RequireAttempt,
		AttemptTTL:            cfg.AttemptTTL,
		MaxActiveAttempts:     cfg.MaxActiveAttempts,
		DialTimeout:           cfg.DialTimeout,
		ResponseHeaderTimeout: cfg.ResponseHeaderTimeout,
		Egress:                eg,
		Logger:                log,
	}
}

func toRelayCredential(c *ProviderRelayCredentialConfig) *providerrelay.CredentialConfig {
	if c == nil {
		return nil
	}
	return &providerrelay.CredentialConfig{
		Header:       c.Header,
		Prefix:       c.Prefix,
		Value:        c.Value,
		StripHeaders: append([]string(nil), c.StripHeaders...),
	}
}

type providerRelayRuntime struct {
	cfg                ProviderRelayConfig
	relay              *providerrelay.Relay
	plugin             *providerRelayPlugin
	log                *slog.Logger
	closeOnce          sync.Once
	unsubProviders     func()
	unsubProviderKeys  func()
	unsubProxySettings func()
	globalProxyActive  atomic.Bool

	mu                sync.Mutex
	internedProviders map[*registry.Provider]struct{}
	internedProxies   map[*configstoreTables.GlobalProxyConfig]struct{}
	originals         map[string]*configstore.ProviderConfig
	skipped           map[string]string
	explicitErrs      map[string]error
	baseTypes         map[string]schemas.ModelProvider
	wifProviders      map[string]bool
	globalProxyErr    error
}

func (g *Gateway) bootstrapWithRelay(ctx context.Context) error {
	if g.opts.providerRelayCfg != nil && g.opts.providerRelayCfg.Enabled {
		rt, err := newProviderRelayRuntimeOnly(*g.opts.providerRelayCfg, g.opts.egressOpts, g.log)
		if err != nil {
			return err
		}
		g.providerRelay = rt
	}
	if g.providerRelay != nil || g.webSearch != nil {
		live, err := buildLiveStore(g.providerRelay, g.webSearch)
		if err != nil {
			return err
		}
		lib.SetLiveStore(live)
		defer lib.SetLiveStore(nil)
	}
	return g.bootstrapServer(ctx)
}

func newProviderRelayRuntimeOnly(cfg ProviderRelayConfig, eg egress.Options, log *slog.Logger) (*providerRelayRuntime, error) {
	relay, err := providerrelay.New(toRelayConfig(cfg, eg, log))
	if err != nil {
		return nil, fmt.Errorf("o2router: provider_relay: %w", err)
	}
	rt := &providerRelayRuntime{
		cfg:               cfg,
		relay:             relay,
		log:               log,
		internedProviders: make(map[*registry.Provider]struct{}),
		internedProxies:   make(map[*configstoreTables.GlobalProxyConfig]struct{}),
		originals:         make(map[string]*configstore.ProviderConfig),
		skipped:           make(map[string]string),
		explicitErrs:      make(map[string]error),
		baseTypes:         make(map[string]schemas.ModelProvider),
		wifProviders:      make(map[string]bool),
	}
	rt.plugin = &providerRelayPlugin{relay: relay, rt: rt}
	return rt, nil
}

func newProviderRelayRuntime(cfg ProviderRelayConfig, eg egress.Options, log *slog.Logger) (*providerRelayRuntime, *livestore.Store, error) {
	rt, err := newProviderRelayRuntimeOnly(cfg, eg, log)
	if err != nil {
		return nil, nil, err
	}
	live, err := buildLiveStore(rt, nil)
	if err != nil {
		_ = rt.close()
		return nil, nil, fmt.Errorf("o2router: provider_relay livestore: %w", err)
	}
	return rt, live, nil
}

func (rt *providerRelayRuntime) attachRemovals(live *livestore.Store) {
	if rt == nil || live == nil {
		return
	}
	rt.unsubProviders = live.Collections.Providers.Subscribe(func(_ context.Context, changes []livestore.Change[registry.Provider]) {
		for _, ch := range changes {
			if ch.New == nil {
				rt.relay.RemoveProvider(ch.ID)
				rt.clearProviderState(ch.ID)
				continue
			}
			rt.refreshWorkloadIdentity(live, ch.ID)
		}
	})
	rt.unsubProviderKeys = live.Collections.ProviderKeys.Subscribe(func(_ context.Context, changes []livestore.Change[registry.ProviderKey]) {
		affected := make(map[string]struct{})
		for _, ch := range changes {
			if ch.New != nil {
				affected[string(ch.New.Provider)] = struct{}{}
			}
			if ch.Old != nil {
				affected[string(ch.Old.Provider)] = struct{}{}
			}
		}
		for name := range affected {
			rt.refreshWorkloadIdentity(live, name)
		}
	})
	rt.unsubProxySettings = live.Singletons.ProxySettings.Subscribe(func(_ context.Context, changes []livestore.Change[configstoreTables.GlobalProxyConfig]) {
		for _, ch := range changes {
			if ch.New == nil {
				rt.globalProxyActive.Store(false)
				rt.mu.Lock()
				rt.globalProxyErr = nil
				rt.mu.Unlock()
			}
		}
	})
}

func (rt *providerRelayRuntime) verifyConfiguredTargets(live *livestore.Store, globalProxy *configstoreTables.GlobalProxyConfig) error {
	if rt == nil {
		return nil
	}
	rt.mu.Lock()
	proxyErr := rt.globalProxyErr
	rt.mu.Unlock()
	if proxyErr != nil {
		return proxyErr
	}
	if isGlobalInferenceProxyActive(globalProxy) {
		return errors.New("o2router: provider_relay cannot be used while Bifrost global proxy has enable_for_inference enabled")
	}
	if err := rt.verifyExplicitProviders(live); err != nil {
		return err
	}
	return rt.verifyWorkloadIdentityKeys(live)
}

func (rt *providerRelayRuntime) verifyExplicitProviders(live *livestore.Store) error {
	if len(rt.cfg.Providers) == 0 {
		return nil
	}
	names := slices.Sorted(maps.Keys(rt.cfg.Providers))
	rt.mu.Lock()
	defer rt.mu.Unlock()
	for _, name := range names {
		if err := rt.explicitErrs[name]; err != nil {
			return err
		}
		if live == nil {
			return fmt.Errorf("o2router: provider_relay.providers.%s: provider store unavailable", name)
		}
		if _, ok := live.Collections.Providers.Get(name); !ok {
			return fmt.Errorf("o2router: provider_relay.providers.%s: provider is not configured in Bifrost", name)
		}
		if !rt.relay.HasProvider(name) {
			return fmt.Errorf("o2router: provider_relay.providers.%s: provider could not be registered with relay", name)
		}
	}
	return nil
}

func (rt *providerRelayRuntime) verifyWorkloadIdentityKeys(live *livestore.Store) error {
	if live == nil {
		return nil
	}
	for _, name := range rt.relay.Status().Providers {
		if rt.refreshWorkloadIdentity(live, name) {
			return fmt.Errorf(
				"o2router: provider_relay: provider %q uses Anthropic workload identity keys, whose OAuth token exchange does not send relay headers; exclude it by listing relayed providers explicitly under provider_relay.providers",
				name,
			)
		}
	}
	return nil
}

func (rt *providerRelayRuntime) refreshWorkloadIdentity(live *livestore.Store, name string) bool {
	hasWIF := false
	for _, pk := range live.Collections.ProviderKeys.List(livestore.ParentIndex(livestore.KindProvider), name) {
		if isAnthropicWorkloadIdentityKey(pk.Key) {
			hasWIF = true
			break
		}
	}
	rt.mu.Lock()
	if hasWIF {
		rt.wifProviders[name] = true
	} else {
		delete(rt.wifProviders, name)
	}
	rt.mu.Unlock()
	return hasWIF
}

func (rt *providerRelayRuntime) hasWorkloadIdentity(name string) bool {
	rt.mu.Lock()
	has := rt.wifProviders[name]
	rt.mu.Unlock()
	return has
}

func (rt *providerRelayRuntime) usesResponseURLVideoDownload(name string) bool {
	rt.mu.Lock()
	bt := rt.baseTypes[name]
	rt.mu.Unlock()
	return responseURLVideoDownloadProviders[bt]
}

// claimProviderRecord distinguishes livestore's pre-publish share(next) call
// from its subsequent release(old/next) call. Interns runs the same callback
// for both, so mutating or rewriting on release would race with concurrent
// readers holding the published record and overwrite refreshed relay state.
func (rt *providerRelayRuntime) claimProviderRecord(rec *registry.Provider) bool {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	if _, seen := rt.internedProviders[rec]; seen {
		delete(rt.internedProviders, rec)
		return false
	}
	rt.internedProviders[rec] = struct{}{}
	return true
}

func (rt *providerRelayRuntime) claimProxyRecord(rec *configstoreTables.GlobalProxyConfig) bool {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	if _, seen := rt.internedProxies[rec]; seen {
		delete(rt.internedProxies, rec)
		return false
	}
	rt.internedProxies[rec] = struct{}{}
	return true
}

func (rt *providerRelayRuntime) internProxySettings(rec *configstoreTables.GlobalProxyConfig) **struct{} {
	if rt == nil || rec == nil {
		return nil
	}
	if !rt.claimProxyRecord(rec) {
		return nil
	}
	if isGlobalInferenceProxyActive(rec) {
		rt.globalProxyActive.Store(true)
		rt.mu.Lock()
		rt.globalProxyErr = errors.New("o2router: provider_relay cannot be used while Bifrost global proxy has enable_for_inference enabled")
		rt.mu.Unlock()
		// Keep EnableForInference intact so non-relayed providers still honor
		// the operator's corporate egress proxy, while adding 127.0.0.1 to
		// NoProxy so relayed loopback traffic and boot discovery never send
		// relay tokens through the external proxy.
		if !network.MatchesNoProxy("127.0.0.1", rec.NoProxy) {
			if strings.TrimSpace(rec.NoProxy) == "" {
				rec.NoProxy = "127.0.0.1"
			} else {
				rec.NoProxy = strings.TrimSpace(rec.NoProxy) + ",127.0.0.1"
			}
		}
		rt.log.Warn("o2router: provider_relay added 127.0.0.1 to global proxy no_proxy and blocked relayed requests while enable_for_inference is enabled")
		return nil
	}
	rt.globalProxyActive.Store(false)
	rt.mu.Lock()
	rt.globalProxyErr = nil
	rt.mu.Unlock()
	return nil
}

func isGlobalInferenceProxyActive(cfg *configstoreTables.GlobalProxyConfig) bool {
	if cfg == nil || !cfg.Enabled || !cfg.EnableForInference || strings.TrimSpace(cfg.URL) == "" {
		return false
	}
	switch cfg.Type {
	case network.GlobalProxyTypeHTTP, network.GlobalProxyTypeSOCKS5, "":
		return true
	default:
		return false
	}
}

func isAnthropicWorkloadIdentityKey(key schemas.Key) bool {
	return key.AnthropicKeyConfig.HasWorkloadIdentity() && strings.TrimSpace(key.Value.GetValue()) == ""
}

func (rt *providerRelayRuntime) recordSkipOrError(name string, explicit bool, reason string) {
	rt.mu.Lock()
	if explicit {
		rt.explicitErrs[name] = fmt.Errorf("o2router: provider_relay.providers.%s: %s", name, reason)
		delete(rt.skipped, name)
	} else {
		rt.skipped[name] = reason
		delete(rt.explicitErrs, name)
	}
	rt.syncSkippedLocked()
	rt.mu.Unlock()
	rt.log.Warn("o2router: provider_relay skipping provider", "provider", name, "reason", reason)
}

func (rt *providerRelayRuntime) clearProviderIssue(name string) {
	rt.mu.Lock()
	delete(rt.explicitErrs, name)
	delete(rt.skipped, name)
	rt.syncSkippedLocked()
	rt.mu.Unlock()
}

func (rt *providerRelayRuntime) clearProviderState(name string) {
	rt.mu.Lock()
	delete(rt.explicitErrs, name)
	delete(rt.skipped, name)
	delete(rt.baseTypes, name)
	delete(rt.wifProviders, name)
	delete(rt.originals, name)
	rt.syncSkippedLocked()
	rt.mu.Unlock()
}

func (rt *providerRelayRuntime) recordOriginalConfig(name string, cfg configstore.ProviderConfig) {
	if cfg.NetworkConfig != nil && strings.HasPrefix(cfg.NetworkConfig.BaseURL, rt.relay.RoutePrefix()) {
		return
	}
	redacted := cfg.Redacted()
	rt.mu.Lock()
	rt.originals[name] = redacted
	rt.mu.Unlock()
}

func (rt *providerRelayRuntime) originalConfig(name string) *configstore.ProviderConfig {
	rt.mu.Lock()
	orig := rt.originals[name]
	rt.mu.Unlock()
	if orig == nil {
		return nil
	}
	return orig.Redacted()
}

func (rt *providerRelayRuntime) syncSkippedLocked() {
	if len(rt.skipped) == 0 {
		rt.relay.SetSkippedProviders(nil)
		return
	}
	rt.relay.SetSkippedProviders(slices.Sorted(maps.Keys(rt.skipped)))
}

func (rt *providerRelayRuntime) close() error {
	if rt == nil {
		return nil
	}
	var err error
	rt.closeOnce.Do(func() {
		if rt.unsubProviders != nil {
			rt.unsubProviders()
		}
		if rt.unsubProviderKeys != nil {
			rt.unsubProviderKeys()
		}
		if rt.unsubProxySettings != nil {
			rt.unsubProxySettings()
		}
		err = rt.relay.Close()
	})
	return err
}

func (rt *providerRelayRuntime) rewriteProvider(rec *registry.Provider) **struct{} {
	if rec == nil || rt == nil || rt.relay == nil {
		return nil
	}
	if !rt.claimProviderRecord(rec) {
		return nil
	}
	if rec.Name == "" {
		return nil
	}
	name := string(rec.Name)
	targetCfg, explicit, selected := rt.selectTargetConfig(name)
	if !selected {
		return nil
	}
	rt.recordOriginalConfig(name, rec.Config)
	rt.clearProviderIssue(name)

	baseType := providerBaseType(rec)
	caCertPEM, reason := checkProviderRelayCompatibility(rec, baseType)
	if reason != "" {
		rt.handleRewriteReject(rec, name, explicit, reason)
		return nil
	}

	upstreamURL, urlReason := rt.resolveRewriteUpstreamURL(name, targetCfg, rec, baseType)
	if urlReason != "" {
		forceFailClosed := explicit || strings.Contains(urlReason, "relay loopback")
		rt.handleRewriteReject(rec, name, forceFailClosed, urlReason)
		return nil
	}

	overrides, clonedCustom := rt.rewritePathOverrides(name, rec.Config.CustomProviderConfig)
	opts := rt.buildProviderOptions(rec, baseType, caCertPEM)
	reg, err := rt.relay.SetProvider(name, upstreamURL, toRelayCredential(targetCfg.Credential), overrides, opts)
	if err != nil {
		rt.handleRewriteReject(rec, name, explicit, err.Error())
		return nil
	}
	if rec.Config.NetworkConfig != nil && rec.Config.NetworkConfig.MaxRetries > 0 {
		rt.log.Warn("o2router: provider_relay forcing max_retries to 0 (429 rate-limit key rotation is disabled on relayed providers)",
			"provider", name,
			"configured_max_retries", rec.Config.NetworkConfig.MaxRetries,
		)
	}
	rt.mu.Lock()
	rt.baseTypes[name] = baseType
	rt.mu.Unlock()
	applyRewrittenProvider(rec, reg, clonedCustom)
	return nil
}

func (rt *providerRelayRuntime) selectTargetConfig(name string) (ProviderRelayTargetConfig, bool, bool) {
	if len(rt.cfg.Providers) == 0 {
		return ProviderRelayTargetConfig{}, false, true
	}
	cfg, ok := rt.cfg.Providers[name]
	return cfg, true, ok
}

func (rt *providerRelayRuntime) handleRewriteReject(rec *registry.Provider, name string, failClosed bool, reason string) {
	rt.relay.RemoveProvider(name)
	rt.mu.Lock()
	delete(rt.baseTypes, name)
	rt.mu.Unlock()
	rt.recordSkipOrError(name, failClosed, reason)
	if failClosed {
		rt.failClosedProvider(rec, name)
		return
	}
	stripProviderRelayHeaders(rec)
}

func stripProviderRelayHeaders(rec *registry.Provider) {
	if rec == nil || rec.Config.NetworkConfig == nil || len(rec.Config.NetworkConfig.ExtraHeaders) == 0 {
		return
	}
	hasRelay := false
	for k := range rec.Config.NetworkConfig.ExtraHeaders {
		if providerrelay.HasRelayHeaderPrefix(k) {
			hasRelay = true
			break
		}
	}
	if !hasRelay {
		return
	}
	nc := cloneNetworkConfig(rec.Config.NetworkConfig)
	rec.Config.NetworkConfig = &nc
}

func applyRewrittenProvider(rec *registry.Provider, reg providerrelay.ProviderRegistration, clonedCustom *schemas.CustomProviderConfig) {
	nc := cloneNetworkConfig(rec.Config.NetworkConfig)
	nc.BaseURL = reg.RouteURL
	nc.MaxRetries = 0
	nc.InsecureSkipVerify = false
	nc.CACertPEM = nil
	if nc.ExtraHeaders == nil {
		nc.ExtraHeaders = make(map[string]schemas.SecretVar, 1)
	}
	nc.ExtraHeaders[providerrelay.HeaderProviderToken] = *schemas.NewSecretVar(reg.ProviderToken)
	rec.Config.NetworkConfig = &nc
	// Keep the local loopback hop off provider proxies so relay tokens never
	// traverse an external proxy.
	rec.Config.ProxyConfig = &schemas.ProxyConfig{Type: schemas.NoProxy}
	if clonedCustom != nil {
		rec.Config.CustomProviderConfig = clonedCustom
	}
}

func (rt *providerRelayRuntime) failClosedProvider(rec *registry.Provider, name string) {
	rt.relay.RemoveProvider(name)
	nc := cloneNetworkConfig(rec.Config.NetworkConfig)
	nc.BaseURL = rt.relay.RouteURL(name)
	nc.MaxRetries = 0
	nc.InsecureSkipVerify = false
	nc.CACertPEM = nil
	rec.Config.NetworkConfig = &nc
	rec.Config.ProxyConfig = &schemas.ProxyConfig{Type: schemas.NoProxy}
	if _, clonedCustom := rt.rewritePathOverrides(name, rec.Config.CustomProviderConfig); clonedCustom != nil {
		rec.Config.CustomProviderConfig = clonedCustom
	}
}

func providerBaseType(rec *registry.Provider) schemas.ModelProvider {
	if rec.Config.CustomProviderConfig != nil && rec.Config.CustomProviderConfig.BaseProviderType != "" {
		return rec.Config.CustomProviderConfig.BaseProviderType
	}
	return rec.Name
}

func checkProviderRelayCompatibility(rec *registry.Provider, baseType schemas.ModelProvider) (caCertPEM, reason string) {
	if isUnsupportedRelayProvider(baseType) {
		return "", fmt.Sprintf("base provider %q uses per-key, cloud-SDK, or out-of-band endpoints and cannot be relayed", baseType)
	}
	if rec.Config.NetworkConfig != nil && rec.Config.NetworkConfig.InsecureSkipVerify {
		return "", "network_config.insecure_skip_verify is not supported with provider_relay"
	}
	if rec.Config.ProxyConfig != nil && rec.Config.ProxyConfig.Type != "" && rec.Config.ProxyConfig.Type != schemas.NoProxy {
		return "", fmt.Sprintf("proxy_config.type %q is not supported with provider_relay", rec.Config.ProxyConfig.Type)
	}
	if rec.Config.NetworkConfig != nil && rec.Config.NetworkConfig.CACertPEM != nil {
		ca := rec.Config.NetworkConfig.CACertPEM
		if ca.IsFromSecret() && ca.GetValue() == "" {
			return "", "network_config.ca_cert_pem secret reference resolved to an empty value"
		}
		caCertPEM = ca.GetValue()
	}
	return caCertPEM, ""
}

func (rt *providerRelayRuntime) resolveRewriteUpstreamURL(
	name string,
	targetCfg ProviderRelayTargetConfig,
	rec *registry.Provider,
	baseType schemas.ModelProvider,
) (upstreamURL, reason string) {
	if rec.Config.NetworkConfig != nil && strings.HasPrefix(rec.Config.NetworkConfig.BaseURL, rt.relay.RoutePrefix()) {
		if u := strings.TrimSpace(targetCfg.UpstreamURL); u != "" {
			return u, ""
		}
		if rec.Config.NetworkConfig.BaseURL == rt.relay.RouteURL(name) {
			if prev, ok := rt.relay.UpstreamURL(name); ok {
				return prev, ""
			}
		}
		return "", "base_url points to relay loopback without a registered upstream target"
	}
	upstreamURL = resolveUpstreamBaseURL(targetCfg, rec, baseType)
	if upstreamURL == "" {
		return "", "provider has no base_url"
	}
	return upstreamURL, ""
}

func (rt *providerRelayRuntime) buildProviderOptions(
	rec *registry.Provider,
	baseType schemas.ModelProvider,
	caCertPEM string,
) providerrelay.ProviderOptions {
	opts := providerrelay.ProviderOptions{
		CACertPEM:                 caCertPEM,
		DisableDuplicatePOSTCheck: baseType == schemas.Runware,
	}
	if nc := rec.Config.NetworkConfig; nc != nil {
		opts.AllowPrivate = nc.AllowPrivateNetwork
		if rt.cfg.ResponseHeaderTimeout == 0 && nc.DefaultRequestTimeoutInSeconds > 0 {
			opts.ResponseHeaderTimeout = time.Duration(nc.DefaultRequestTimeoutInSeconds) * time.Second
		}
	}
	return opts
}

func resolveUpstreamBaseURL(targetCfg ProviderRelayTargetConfig, rec *registry.Provider, baseType schemas.ModelProvider) string {
	if u := strings.TrimSpace(targetCfg.UpstreamURL); u != "" {
		return u
	}
	if rec.Config.NetworkConfig != nil {
		if u := strings.TrimSpace(rec.Config.NetworkConfig.BaseURL); u != "" {
			return u
		}
	}
	return defaultProviderBaseURL(baseType)
}

func (rt *providerRelayRuntime) rewritePathOverrides(name string, src *schemas.CustomProviderConfig) (map[string]string, *schemas.CustomProviderConfig) {
	if src == nil || len(src.RequestPathOverrides) == 0 {
		return nil, nil
	}
	var overrides map[string]string
	var cloned *schemas.CustomProviderConfig
	for reqType, rawOverride := range src.RequestPathOverrides {
		key := string(reqType)
		var upstreamOverride string
		switch {
		case rawOverride == rt.relay.OverrideRouteURL(name, key):
			if orig, ok := rt.relay.OverrideUpstreamURL(name, key); ok {
				upstreamOverride = orig
			} else {
				upstreamOverride = rawOverride
			}
		case isAbsoluteURLOverride(rawOverride):
			upstreamOverride = rawOverride
		default:
			continue
		}
		if cloned == nil {
			cp := *src
			cp.RequestPathOverrides = maps.Clone(src.RequestPathOverrides)
			cloned = &cp
			overrides = make(map[string]string)
		}
		overrides[key] = upstreamOverride
		cloned.RequestPathOverrides[reqType] = rt.relay.OverrideRouteURL(name, key)
	}
	return overrides, cloned
}

func cloneNetworkConfig(src *schemas.NetworkConfig) schemas.NetworkConfig {
	nc := schemas.DefaultNetworkConfig
	if src == nil {
		return nc
	}
	nc = *src
	if src.ExtraHeaders != nil {
		nc.ExtraHeaders = make(map[string]schemas.SecretVar, len(src.ExtraHeaders))
		for k, v := range src.ExtraHeaders {
			if providerrelay.HasRelayHeaderPrefix(k) {
				continue
			}
			nc.ExtraHeaders[k] = v
		}
	}
	return nc
}

func isAbsoluteURLOverride(raw string) bool {
	s := strings.TrimSpace(raw)
	if s == "" {
		return false
	}
	lower := strings.ToLower(s)
	if strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://") || strings.HasPrefix(s, "//") {
		return true
	}
	if idx := strings.Index(s, "://"); idx > 0 {
		return !strings.ContainsAny(s[:idx], "/?#")
	}
	return false
}

var unsupportedRelayProviders = map[schemas.ModelProvider]bool{
	schemas.Azure:         true,
	schemas.Bedrock:       true,
	schemas.BedrockMantle: true,
	schemas.SageMaker:     true,
	schemas.Vertex:        true,
	schemas.Databricks:    true,
	schemas.VLLM:          true,
	schemas.Ollama:        true,
	schemas.SGL:           true,
	schemas.GithubCopilot: true,
	schemas.Replicate:     true,
	schemas.HuggingFace:   true,
	schemas.Soniox:        true,
	schemas.Baseten:       true,
}

var responseURLVideoDownloadProviders = map[schemas.ModelProvider]bool{
	schemas.Gemini:   true,
	schemas.BytePlus: true,
	schemas.MiniMax:  true,
	schemas.Runway:   true,
	schemas.Runware:  true,
}

func isUnsupportedRelayProvider(p schemas.ModelProvider) bool {
	return unsupportedRelayProviders[p]
}

var defaultProviderBaseURLs = map[schemas.ModelProvider]string{
	schemas.Anthropic:   "https://api.anthropic.com",
	schemas.BytePlus:    "https://ark.ap-southeast.bytepluses.com",
	schemas.Cerebras:    "https://api.cerebras.ai",
	schemas.Cloudflare:  "https://api.cloudflare.com/client/v4",
	schemas.Cohere:      "https://api.cohere.ai",
	schemas.DeepSeek:    "https://api.deepseek.com",
	schemas.Elevenlabs:  "https://api.elevenlabs.io",
	schemas.Fireworks:   "https://api.fireworks.ai/inference",
	schemas.Gemini:      "https://generativelanguage.googleapis.com/v1beta",
	schemas.Groq:        "https://api.groq.com/openai",
	schemas.Kimchi:      "https://llm.kimchi.dev/openai",
	schemas.MachGen:     "https://api.machgen.ai",
	schemas.MiniMax:     "https://api.minimax.io",
	schemas.Mistral:     "https://api.mistral.ai",
	schemas.Nebius:      "https://api.tokenfactory.nebius.com",
	schemas.OpenAI:      "https://api.openai.com",
	schemas.OpencodeGo:  "https://opencode.ai/zen/go",
	schemas.OpencodeZen: "https://opencode.ai/zen",
	schemas.OpenRouter:  "https://openrouter.ai/api",
	schemas.Parasail:    "https://api.parasail.io",
	schemas.Perplexity:  "https://api.perplexity.ai",
	schemas.Runware:     "https://api.runware.ai/v1",
	schemas.Runway:      "https://api.dev.runwayml.com",
	schemas.Sarvam:      "https://api.sarvam.ai",
	schemas.Typesafe:    "https://api.typesafe.ai",
	schemas.Wafer:       "https://pass.wafer.ai/v1",
	schemas.XAI:         "https://api.x.ai",
}

func defaultProviderBaseURL(p schemas.ModelProvider) string {
	return defaultProviderBaseURLs[p]
}

// withRelayHeaderStrip removes caller-supplied X-O2Router-Relay-* and
// x-bf-eh-x-o2router-relay-* headers on every public request so callers cannot
// smuggle relay tokens into Bifrost's extra-header forwarding even when
// provider_relay is disabled.
func withRelayHeaderStrip(next fasthttp.RequestHandler) fasthttp.RequestHandler {
	return func(ctx *fasthttp.RequestCtx) {
		stripFastHTTPRelayHeaders(&ctx.Request.Header)
		next(ctx)
	}
}

func stripFastHTTPRelayHeaders(h *fasthttp.RequestHeader) {
	var toDelete []string
	for k := range h.All() {
		name := string(k)
		if providerrelay.HasRelayHeaderPrefix(name) || hasBifrostExtraRelayPrefix(name) {
			toDelete = append(toDelete, name)
		}
	}
	for _, name := range toDelete {
		h.Del(name)
	}
}

func hasBifrostExtraRelayPrefix(name string) bool {
	if len(name) < len(bifrostExtraHeaderPref)+len(providerrelay.HeaderPrefix) {
		return false
	}
	return strings.EqualFold(name[:len(bifrostExtraHeaderPref)], bifrostExtraHeaderPref) &&
		providerrelay.HasRelayHeaderPrefix(name[len(bifrostExtraHeaderPref):])
}

type relayAttemptKey struct{}

type relayAttemptSlot struct {
	attempt  *providerrelay.Attempt
	isStream bool
	abandon  settle.Abandon
}

func (s *relayAttemptSlot) release() {
	if s == nil {
		return
	}
	s.abandon.Stop()
	s.attempt.Release()
}

var _ schemas.LLMPlugin = (*providerRelayPlugin)(nil)

type providerRelayPlugin struct {
	relay *providerrelay.Relay
	rt    *providerRelayRuntime
}

func (p *providerRelayPlugin) GetName() string { return providerRelayPluginName }

func (p *providerRelayPlugin) PreRequestHook(_ *schemas.BifrostContext, _ *schemas.BifrostRequest) error {
	return nil
}

func (p *providerRelayPlugin) PreLLMHook(
	ctx *schemas.BifrostContext,
	req *schemas.BifrostRequest,
) (*schemas.BifrostRequest, *schemas.LLMPluginShortCircuit, error) {
	releaseContextAttempt(ctx)

	provider, _, _ := req.GetRequestFields()
	name := string(provider)
	if !p.relay.HasProvider(name) {
		setExtraRelayToken(ctx, "")
		return req, nil, nil
	}

	if sc := p.rejectUnsupportedRequest(ctx, name, req); sc != nil {
		setExtraRelayToken(ctx, "")
		return req, sc, nil
	}

	attempt, err := p.relay.BeginAttempt(name, relayAttemptOptions(ctx))
	if err != nil {
		setExtraRelayToken(ctx, "")
		if errors.Is(err, providerrelay.ErrInvalidDigest) {
			return req, relayShortCircuit(http.StatusBadRequest, "invalid_body_digest", err.Error()), nil
		}
		if errors.Is(err, providerrelay.ErrInvalidOptions) {
			return req, relayShortCircuit(http.StatusBadRequest, "invalid_relay_options", err.Error()), nil
		}
		return req, relayShortCircuit(http.StatusServiceUnavailable, "provider_relay_unavailable", "provider send relay unavailable"), nil
	}

	slot := &relayAttemptSlot{
		attempt:  attempt,
		isStream: bifrost.IsStreamRequestType(req.RequestType),
	}
	slot.abandon.Watch(ctx, slot.release)
	ctx.SetValue(relayAttemptKey{}, slot)
	setExtraRelayToken(ctx, attempt.Token())
	return req, nil, nil
}

func (p *providerRelayPlugin) rejectUnsupportedRequest(
	ctx *schemas.BifrostContext,
	name string,
	req *schemas.BifrostRequest,
) *schemas.LLMPluginShortCircuit {
	if p.rt != nil && p.rt.globalProxyActive.Load() {
		return relayShortCircuit(http.StatusServiceUnavailable, "provider_relay_unavailable", "global inference proxy is incompatible with provider relay")
	}
	if p.rt != nil && p.rt.hasWorkloadIdentity(name) {
		return relayShortCircuit(http.StatusNotImplemented, "workload_identity_unsupported", "anthropic workload identity keys are not supported with provider relay")
	}
	if req.RequestType == schemas.RealtimeRequest || req.RequestType == schemas.LiveRequest {
		return relayShortCircuit(http.StatusNotImplemented, "websocket_unsupported", "realtime websocket requests are not supported with provider relay")
	}
	if req.RequestType == schemas.VideoDownloadRequest && p.rt != nil && p.rt.usesResponseURLVideoDownload(name) {
		return relayShortCircuit(http.StatusNotImplemented, "video_download_unsupported", "video download fetches a response-supplied URL outside the provider relay")
	}
	if req.PassthroughRequest != nil && strings.TrimSpace(req.PassthroughRequest.UpstreamURL) != "" {
		return relayShortCircuit(http.StatusForbidden, "ssrf_blocked", "passthrough upstream_url override is not permitted with provider relay")
	}
	if rawPath, ok := ctx.Value(schemas.BifrostContextKeyURLPath).(string); ok && isAbsoluteURLOverride(rawPath) {
		return relayShortCircuit(http.StatusForbidden, "ssrf_blocked", "absolute URL path override is not permitted with provider relay")
	}
	return nil
}

func (p *providerRelayPlugin) PostLLMHook(
	ctx *schemas.BifrostContext,
	result *schemas.BifrostResponse,
	bifrostErr *schemas.BifrostError,
) (*schemas.BifrostResponse, *schemas.BifrostError, error) {
	slot, _ := ctx.Value(relayAttemptKey{}).(*relayAttemptSlot)
	if slot == nil {
		return result, bifrostErr, nil
	}
	streamEnd, _ := ctx.Value(schemas.BifrostContextKeyStreamEndIndicator).(bool)
	if bifrostErr != nil || !slot.isStream || streamEnd {
		slot.release()
		ctx.SetValue(relayAttemptKey{}, (*relayAttemptSlot)(nil))
		setExtraRelayToken(ctx, "")
	}
	return result, bifrostErr, nil
}

func (p *providerRelayPlugin) Cleanup() error { return nil }

func releaseContextAttempt(ctx *schemas.BifrostContext) {
	if slot, _ := ctx.Value(relayAttemptKey{}).(*relayAttemptSlot); slot != nil {
		slot.release()
		ctx.SetValue(relayAttemptKey{}, (*relayAttemptSlot)(nil))
	}
}

func setExtraRelayToken(ctx *schemas.BifrostContext, token string) {
	existing, _ := ctx.Value(schemas.BifrostContextKeyExtraHeaders).(map[string][]string)
	if len(existing) == 0 && token == "" {
		return
	}
	cloned := make(map[string][]string, len(existing)+1)
	for k, vals := range existing {
		if providerrelay.HasRelayHeaderPrefix(k) {
			continue
		}
		cloned[k] = append([]string(nil), vals...)
	}
	if token != "" {
		cloned[providerrelay.HeaderToken] = []string{token}
	}
	ctx.SetValue(schemas.BifrostContextKeyExtraHeaders, cloned)
}

func relayShortCircuit(status int, code, message string) *schemas.LLMPluginShortCircuit {
	sc := status
	c := code
	allowFallbacks := false
	return &schemas.LLMPluginShortCircuit{
		Error: &schemas.BifrostError{
			IsBifrostError: false,
			StatusCode:     &sc,
			AllowFallbacks: &allowFallbacks,
			Error: &schemas.ErrorField{
				Type:    &c,
				Code:    &c,
				Message: message,
			},
		},
	}
}
