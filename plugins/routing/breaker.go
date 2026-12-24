package routing

import (
	"cmp"
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/maximhq/bifrost/core/schemas"
)

const defaultMaxEndpoints = 4096

// maxRetryAfterOpen caps how long a provider's retry hint, or a peer replica
// relaying one, can hold a breaker open.
const maxRetryAfterOpen = 5 * time.Minute

// BreakerState is the circuit breaker state for one provider/model endpoint.
type BreakerState string

const (
	StateClosed   BreakerState = "closed"
	StateOpen     BreakerState = "open"
	StateHalfOpen BreakerState = "half_open"
)

// BreakerConfig tunes adaptive EWMA tracking and the Closed/Open/Half-Open circuit breaker.
type BreakerConfig struct {
	Enabled           *bool         `json:"enabled,omitempty" yaml:"enabled,omitempty"`
	FailureThreshold  int           `json:"failure_threshold,omitempty" yaml:"failure_threshold,omitempty"`
	Cooldown          time.Duration `json:"cooldown,omitempty" yaml:"cooldown,omitempty"`
	HalfOpenMaxProbes int           `json:"half_open_max_probes,omitempty" yaml:"half_open_max_probes,omitempty"`
	EWMAAlpha         float64       `json:"ewma_alpha,omitempty" yaml:"ewma_alpha,omitempty"`
	MaxEndpoints      int           `json:"max_endpoints,omitempty" yaml:"max_endpoints,omitempty"`
	ValkeyURL         string        `json:"valkey_url,omitempty" yaml:"valkey_url,omitempty"`
	ValkeyPrefix      string        `json:"valkey_prefix,omitempty" yaml:"valkey_prefix,omitempty"`
	SyncInterval      time.Duration `json:"sync_interval,omitempty" yaml:"sync_interval,omitempty"`
	ValkeyTimeout     time.Duration `json:"valkey_timeout,omitempty" yaml:"valkey_timeout,omitempty"`
}

// EndpointSnapshot is the secret-free status of one tracked provider/model endpoint
// exposed on /api/o2router/status and rendered by the Circuit Breaker UI overlay.
type EndpointSnapshot struct {
	Provider            string       `json:"provider"`
	Model               string       `json:"model"`
	State               BreakerState `json:"state"`
	EWMALatencyMs       float64      `json:"ewma_latency_ms"`
	EWMAErrorRate       float64      `json:"ewma_error_rate"`
	ConsecutiveFailures int          `json:"consecutive_failures"`
	TotalRequests       int64        `json:"total_requests"`
	TotalFailures       int64        `json:"total_failures"`
	OpenedUntil         *time.Time   `json:"opened_until,omitempty"`
	LastError           string       `json:"last_error,omitempty"`
}

type endpointKey struct {
	provider schemas.ModelProvider
	model    string
}

type endpointHealth struct {
	state               BreakerState
	openUntil           time.Time
	lastSeen            time.Time
	remoteOpened        bool
	halfOpenInFlight    int
	consecutiveFailures int
	ewmaLatencyMs       float64
	ewmaErrorRate       float64
	samples             int64
	failures            int64
	lastError           string
}

// Tracker maintains adaptive EWMA health metrics and circuit breakers per provider/model.
type Tracker struct {
	enabled           bool
	failureThreshold  int
	cooldown          time.Duration
	halfOpenMaxProbes int
	maxEndpoints      int
	alpha             float64
	nowFn             func() time.Time
	onTransition      func(provider schemas.ModelProvider, model string, state BreakerState, cooldown time.Duration)
	onTrip            func()

	mu        sync.Mutex
	endpoints map[endpointKey]*endpointHealth
}

// NewTracker builds a Tracker with sane defaults applied to cfg.
func NewTracker(cfg BreakerConfig) *Tracker {
	enabled := true
	if cfg.Enabled != nil {
		enabled = *cfg.Enabled
	}
	threshold := cfg.FailureThreshold
	if threshold <= 0 {
		threshold = 5
	}
	cooldown := cfg.Cooldown
	if cooldown <= 0 {
		cooldown = 30 * time.Second
	}
	probes := cfg.HalfOpenMaxProbes
	if probes <= 0 {
		probes = 1
	}
	maxEndpoints := cfg.MaxEndpoints
	if maxEndpoints <= 0 {
		maxEndpoints = defaultMaxEndpoints
	}
	alpha := cfg.EWMAAlpha
	if alpha <= 0 || alpha > 1 {
		alpha = 0.25
	}
	return &Tracker{
		enabled:           enabled,
		failureThreshold:  threshold,
		cooldown:          cooldown,
		halfOpenMaxProbes: probes,
		maxEndpoints:      maxEndpoints,
		alpha:             alpha,
		nowFn:             time.Now,
		endpoints:         map[endpointKey]*endpointHealth{},
	}
}

// SetClock overrides the clock for deterministic tests.
func (t *Tracker) SetClock(fn func() time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.nowFn = fn
}

// Now returns the current time according to the tracker's clock.
func (t *Tracker) Now() time.Time {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.nowFn()
}

// SetTransitionHook registers a callback invoked outside the tracker lock when
// a local breaker transitions to Open or Closed.
func (t *Tracker) SetTransitionHook(fn func(provider schemas.ModelProvider, model string, state BreakerState, cooldown time.Duration)) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.onTransition = fn
}

// ApplyRemoteOpen merges remotely opened circuit breaker entries from a shared
// store into local state and clears remotely opened breakers once they expire or close.
// When truncated is true, entries is an incomplete snapshot, so existing remotely opened
// breakers absent from entries are left untouched instead of being closed prematurely.
func (t *Tracker) ApplyRemoteOpen(entries []OpenBreakerEntry, truncated bool) {
	if !t.enabled {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	now := t.nowFn()

	var activeRemote map[endpointKey]struct{}
	if !truncated {
		activeRemote = make(map[endpointKey]struct{}, len(entries))
	}
	for _, e := range entries {
		if e.Provider == "" || e.Model == "" || e.Remaining <= 0 {
			continue
		}
		k := endpointKey{provider: e.Provider, model: e.Model}
		if !truncated {
			activeRemote[k] = struct{}{}
		}
		t.applyOneRemoteOpenLocked(k, e.Remaining, now)
	}
	if !truncated {
		t.clearExpiredRemoteLocked(activeRemote)
	}
}

func (t *Tracker) applyOneRemoteOpenLocked(k endpointKey, remaining time.Duration, now time.Time) {
	until := now.Add(min(remaining, max(t.cooldown, maxRetryAfterOpen)))

	h := t.getOrCreateEndpointLocked(k, now)
	if h == nil {
		return
	}
	if h.state == StateOpen && h.openUntil.After(until) {
		return
	}
	if h.state != StateOpen {
		h.remoteOpened = true
	}
	h.state = StateOpen
	h.openUntil = until
	if h.lastError == "" {
		h.lastError = "remote_circuit_open"
	}
}

func (t *Tracker) clearExpiredRemoteLocked(activeRemote map[endpointKey]struct{}) {
	for k, h := range t.endpoints {
		if !h.remoteOpened || h.state != StateOpen {
			continue
		}
		if _, stillOpen := activeRemote[k]; stillOpen {
			continue
		}
		if h.consecutiveFailures < t.failureThreshold {
			h.state = StateClosed
			h.remoteOpened = false
		}
	}
}

// IsAvailable reports whether (provider, model) is currently eligible to serve
// traffic without reserving a half-open probe slot or mutating breaker state.
func (t *Tracker) IsAvailable(provider schemas.ModelProvider, model string) bool {
	if !t.enabled {
		return true
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	now := t.nowFn()
	h, ok := t.endpoints[endpointKey{provider: provider, model: model}]
	if !ok || h.state == StateClosed {
		return true
	}
	if h.state == StateOpen && now.Before(h.openUntil) {
		return false
	}
	return h.halfOpenInFlight < t.halfOpenMaxProbes
}

// Allow reports whether (provider, model) can accept traffic right now.
// When a circuit transitions from Open to HalfOpen after cooldown, Allow reserves
// a probe slot (and returns isProbe=true) which RecordOutcome or ReleaseProbe releases.
func (t *Tracker) Allow(provider schemas.ModelProvider, model string) (allowed, isProbe bool) {
	if !t.enabled {
		return true, false
	}
	k := endpointKey{provider: provider, model: model}

	t.mu.Lock()
	defer t.mu.Unlock()
	now := t.nowFn()
	h, ok := t.endpoints[k]
	if !ok {
		return true, false
	}
	h.lastSeen = now
	if h.state == StateClosed {
		return true, false
	}
	if h.state == StateOpen {
		if now.Before(h.openUntil) {
			return false, false
		}
		h.state = StateHalfOpen
		h.halfOpenInFlight = 0
	}
	if h.halfOpenInFlight >= t.halfOpenMaxProbes {
		return false, false
	}
	h.halfOpenInFlight++
	return true, true
}

// ReleaseProbe releases an in-flight half-open probe slot without closing the
// circuit, resetting consecutiveFailures, or recording an EWMA sample.
func (t *Tracker) ReleaseProbe(provider schemas.ModelProvider, model string) {
	if provider == "" || model == "" {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	h, ok := t.endpoints[endpointKey{provider: provider, model: model}]
	if !ok {
		return
	}
	if h.halfOpenInFlight > 0 {
		h.halfOpenInFlight--
	}
}

// PeekState returns the current effective breaker state without reserving a probe slot.
func (t *Tracker) PeekState(provider schemas.ModelProvider, model string) BreakerState {
	if !t.enabled {
		return StateClosed
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	now := t.nowFn()
	h, ok := t.endpoints[endpointKey{provider: provider, model: model}]
	if !ok {
		return StateClosed
	}
	if h.state == StateOpen && !now.Before(h.openUntil) {
		return StateHalfOpen
	}
	return h.state
}

// Stats returns the current EWMA latency (ms) and error rate (0..1) for sorting candidates.
func (t *Tracker) Stats(provider schemas.ModelProvider, model string) (latencyMs, errorRate float64, samples int64) {
	t.mu.Lock()
	defer t.mu.Unlock()
	h, ok := t.endpoints[endpointKey{provider: provider, model: model}]
	if !ok {
		return 0, 0, 0
	}
	return h.ewmaLatencyMs, h.ewmaErrorRate, h.samples
}

// RecordOutcome updates EWMA latency/error rate and advances the circuit breaker state machine.
func (t *Tracker) RecordOutcome(provider schemas.ModelProvider, model string, latency time.Duration, failureReason string, wasProbe bool) {
	t.recordOutcome(provider, model, latency, failureReason, wasProbe, 0)
}

// recordOutcome is RecordOutcome with the provider's retry hint, which, when
// set, replaces the configured cooldown if this failure opens the breaker.
func (t *Tracker) recordOutcome(provider schemas.ModelProvider, model string, latency time.Duration, failureReason string, wasProbe bool, retryAfter time.Duration) {
	if provider == "" || model == "" {
		return
	}
	failed := failureReason != ""
	openFor := t.cooldown
	if retryAfter > 0 {
		openFor = min(retryAfter, maxRetryAfterOpen)
	}
	latMs := float64(latency) / float64(time.Millisecond)
	k := endpointKey{provider: provider, model: model}

	t.mu.Lock()
	now := t.nowFn()
	h := t.getOrCreateEndpointLocked(k, now)
	notifyState, tripped := t.recordSampleLocked(h, latMs, failureReason, failed, wasProbe, now.Add(openFor))
	onTrip, hook := t.onTrip, t.onTransition
	t.mu.Unlock()

	if tripped && onTrip != nil {
		onTrip()
	}
	if notifyState != "" && hook != nil {
		hook(provider, model, notifyState, openFor)
	}
}

func (t *Tracker) recordSampleLocked(h *endpointHealth, latency float64, reason string, failed, wasProbe bool, openUntil time.Time) (BreakerState, bool) {
	if h == nil {
		return "", false
	}
	h.recordSample(latency, failed, reason, t.alpha)
	if wasProbe && h.halfOpenInFlight > 0 {
		h.halfOpenInFlight--
	}
	if !t.enabled {
		return "", false
	}
	previous := h.state
	t.updateBreakerStateLocked(h, failed, openUntil)
	switch {
	case h.state == StateOpen && (previous != StateOpen || failed):
		return StateOpen, previous != StateOpen
	case h.state == StateClosed && previous != StateClosed:
		return StateClosed, false
	default:
		return "", false
	}
}

func (t *Tracker) getOrCreateEndpointLocked(k endpointKey, now time.Time) *endpointHealth {
	h, ok := t.endpoints[k]
	if !ok {
		if len(t.endpoints) >= t.maxEndpoints && !t.evictOneLocked() {
			return nil
		}
		h = &endpointHealth{state: StateClosed}
		t.endpoints[k] = h
	}
	h.lastSeen = now
	return h
}

func (h *endpointHealth) recordSample(latMs float64, failed bool, failureReason string, alpha float64) {
	h.samples++
	errSample := 0.0
	if failed {
		errSample = 1.0
		h.failures++
		h.lastError = failureReason
	}
	if h.samples == 1 {
		h.ewmaLatencyMs = latMs
		h.ewmaErrorRate = errSample
		return
	}
	h.ewmaLatencyMs = alpha*latMs + (1-alpha)*h.ewmaLatencyMs
	h.ewmaErrorRate = alpha*errSample + (1-alpha)*h.ewmaErrorRate
}

func (t *Tracker) updateBreakerStateLocked(h *endpointHealth, failed bool, openUntil time.Time) {
	if !failed {
		h.consecutiveFailures = 0
		if h.state == StateHalfOpen || h.state == StateOpen {
			h.state = StateClosed
			h.remoteOpened = false
			h.halfOpenInFlight = 0
		}
		return
	}
	h.consecutiveFailures++
	if h.state == StateHalfOpen || h.consecutiveFailures >= t.failureThreshold {
		h.state = StateOpen
		h.openUntil = openUntil
		h.remoteOpened = false
		h.halfOpenInFlight = 0
	}
}

func (t *Tracker) evictOneLocked() bool {
	var (
		bestClosedKey  endpointKey
		bestClosedTime time.Time
		hasClosed      bool

		bestAnyKey  endpointKey
		bestAnyTime time.Time
		hasAny      bool
	)
	for k, h := range t.endpoints {
		if h.halfOpenInFlight > 0 {
			continue
		}
		if h.state == StateClosed && (!hasClosed || isOlderCandidate(h.lastSeen, k, bestClosedTime, bestClosedKey)) {
			bestClosedKey = k
			bestClosedTime = h.lastSeen
			hasClosed = true
		}
		if !hasAny || isOlderCandidate(h.lastSeen, k, bestAnyTime, bestAnyKey) {
			bestAnyKey = k
			bestAnyTime = h.lastSeen
			hasAny = true
		}
	}
	if hasClosed {
		delete(t.endpoints, bestClosedKey)
		return true
	}
	if hasAny {
		delete(t.endpoints, bestAnyKey)
		return true
	}
	return false
}

func isOlderCandidate(tA time.Time, kA endpointKey, tB time.Time, kB endpointKey) bool {
	if !tA.Equal(tB) {
		return tA.Before(tB)
	}
	if kA.provider != kB.provider {
		return kA.provider < kB.provider
	}
	return kA.model < kB.model
}

// Snapshot returns a deterministic, secret-free slice of all tracked endpoints.
func (t *Tracker) Snapshot() []EndpointSnapshot {
	t.mu.Lock()
	now := t.nowFn()
	out := make([]EndpointSnapshot, 0, len(t.endpoints))
	for k, h := range t.endpoints {
		state := h.state
		var openedUntil *time.Time
		if state == StateOpen {
			until := h.openUntil
			if now.Before(until) {
				openedUntil = &until
			} else {
				state = StateHalfOpen
			}
		}
		out = append(out, EndpointSnapshot{
			Provider:            string(k.provider),
			Model:               k.model,
			State:               state,
			EWMALatencyMs:       h.ewmaLatencyMs,
			EWMAErrorRate:       h.ewmaErrorRate,
			ConsecutiveFailures: h.consecutiveFailures,
			TotalRequests:       h.samples,
			TotalFailures:       h.failures,
			OpenedUntil:         openedUntil,
			LastError:           h.lastError,
		})
	}
	t.mu.Unlock()

	slices.SortFunc(out, func(a, b EndpointSnapshot) int {
		if c := cmp.Compare(a.Provider, b.Provider); c != 0 {
			return c
		}
		return cmp.Compare(a.Model, b.Model)
	})
	return out
}

func isCancelledError(err *schemas.BifrostError) bool {
	if err == nil {
		return false
	}
	if err.Type != nil && *err.Type == schemas.RequestCancelled {
		return true
	}
	if err.Error != nil {
		if err.Error.Type != nil && *err.Error.Type == schemas.RequestCancelled {
			return true
		}
		if errors.Is(err.Error.Error, context.Canceled) {
			return true
		}
	}
	return false
}

// breakerFailure classifies whether err indicates an upstream health failure
// that should count against the endpoint's circuit breaker (5xx, 429, or network timeout).
// Caller 4xx errors, client cancellations, and local gateway/plugin policy rejections
// (governance or O2 Router rate/budget/guardrail short-circuits) do not trip the breaker.
// For a 429 it also returns the provider's retry hint, zero when there is none.
func breakerFailure(err *schemas.BifrostError) (reason string, retryAfter time.Duration) {
	if err == nil || isCancelledError(err) || isGatewayPolicyRejection(err) {
		return "", 0
	}
	status := err.EffectiveHTTPStatus()
	switch {
	case status == 429:
		return "rate_limited_429", time.Duration(err.ExtraFields.RetryAfter) * time.Millisecond
	case status >= 500:
		return "upstream_5xx", 0
	case status == 0 && err.Error != nil && err.Error.Error != nil:
		return "upstream_network_error", 0
	default:
		return "", 0
	}
}

func isGatewayPolicyRejection(err *schemas.BifrostError) bool {
	if err == nil {
		return false
	}
	return slices.ContainsFunc(errorIdentifiers(err), isLocalPolicyCode)
}

func errorIdentifiers(err *schemas.BifrostError) []string {
	out := make([]string, 0, 3)
	if err.Type != nil && *err.Type != "" {
		out = append(out, *err.Type)
	}
	if err.Error != nil {
		if err.Error.Type != nil && *err.Error.Type != "" {
			out = append(out, *err.Error.Type)
		}
		if err.Error.Code != nil && *err.Error.Code != "" {
			out = append(out, *err.Error.Code)
		}
	}
	return out
}

func isLocalPolicyCode(raw string) bool {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" {
		return false
	}
	if strings.HasPrefix(s, "policy_") ||
		strings.HasPrefix(s, "pii_") ||
		strings.HasPrefix(s, "prompt_injection_") ||
		strings.HasPrefix(s, "mcp_") {
		return true
	}
	switch s {
	case "requests", "tokens", "in_flight", "priority", "limiter_unavailable",
		"rate_limit_exceeded", "concurrency_limit_exceeded",
		"budget_exceeded", "virtual_key_required", "provider_blocked",
		"zdr_async_blocked", "disallowed_extra_param", "missing_tenant_identity",
		"circuit_open", "request_ended":
		return true
	default:
		return false
	}
}
