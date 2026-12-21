package routing

import (
	"context"
	"errors"
	"fmt"
	"hash/fnv"
	"math"
	"math/rand/v2"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/tidwall/gjson"
)

const defaultCanaryMinSamples = 20

// CanaryGuardConfig defines metric-gated auto-demotion thresholds for non-primary
// (canary) candidates in a preset.
type CanaryGuardConfig struct {
	Enabled        bool          `json:"enabled,omitempty" yaml:"enabled,omitempty"`
	MinSamples     int           `json:"min_samples,omitempty" yaml:"min_samples,omitempty"`
	MaxErrorRate   float64       `json:"max_error_rate,omitempty" yaml:"max_error_rate,omitempty"`
	MaxLatency     time.Duration `json:"max_latency,omitempty" yaml:"max_latency,omitempty"`
	Cooldown       time.Duration `json:"cooldown,omitempty" yaml:"cooldown,omitempty"`
	AutoDemoteOnly bool          `json:"auto_demote_only,omitempty" yaml:"auto_demote_only,omitempty"`
}

type stickyMode int

const (
	stickyNone stickyMode = iota
	stickyHeader
	stickySessionID
	stickyPromptCacheKey
	stickyUser
)

type stickySpec struct {
	mode       stickyMode
	headerName string
}

type weightedCandidate struct {
	fb       schemas.Fallback
	weight   float64
	isCanary bool
}

type canaryKey struct {
	preset   string
	provider schemas.ModelProvider
	model    string
}

type canaryEntry struct {
	demotedUntil    time.Time
	baselineSamples int64
}

type canaryGuardState struct {
	mu     sync.Mutex
	states map[canaryKey]*canaryEntry
}

func newCanaryGuardState() *canaryGuardState {
	return &canaryGuardState{states: map[canaryKey]*canaryEntry{}}
}

func validatePresetRollout(name string, pr Preset) error {
	if err := validatePresetWeights(name, pr.Models, pr.Weights); err != nil {
		return err
	}
	if _, err := parseStickySpec(pr.StickyBy); err != nil {
		return fmt.Errorf("routing: preset %q: %w", name, err)
	}
	if err := validateCanaryGuard(name, pr.CanaryGuard); err != nil {
		return err
	}
	return nil
}

func validatePresetWeights(name string, models []string, weights []float64) error {
	if len(weights) == 0 {
		return nil
	}
	if len(weights) != len(models) {
		return fmt.Errorf("routing: preset %q has %d weights for %d models", name, len(weights), len(models))
	}
	sum := 0.0
	for i, w := range weights {
		if math.IsNaN(w) || math.IsInf(w, 0) || w < 0 {
			return fmt.Errorf("routing: preset %q weight[%d] must be a finite non-negative number", name, i)
		}
		sum += w
	}
	if sum <= 0 {
		return fmt.Errorf("routing: preset %q weights must sum to a positive value", name)
	}
	return nil
}

func validateCanaryGuard(name string, guard *CanaryGuardConfig) error {
	if guard == nil || !guard.Enabled {
		return nil
	}
	if guard.MinSamples < 0 {
		return fmt.Errorf("routing: preset %q canary_guard.min_samples must be non-negative", name)
	}
	if math.IsNaN(guard.MaxErrorRate) || math.IsInf(guard.MaxErrorRate, 0) || guard.MaxErrorRate < 0 || guard.MaxErrorRate > 1 {
		return fmt.Errorf("routing: preset %q canary_guard.max_error_rate must be between 0 and 1", name)
	}
	if guard.MaxLatency < 0 {
		return fmt.Errorf("routing: preset %q canary_guard.max_latency must be non-negative", name)
	}
	if guard.Cooldown < 0 {
		return fmt.Errorf("routing: preset %q canary_guard.cooldown must be non-negative", name)
	}
	if guard.MaxErrorRate == 0 && guard.MaxLatency == 0 {
		return fmt.Errorf("routing: preset %q canary_guard requires max_error_rate or max_latency when enabled", name)
	}
	return nil
}

func parseStickySpec(raw string) (stickySpec, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return stickySpec{mode: stickyNone}, nil
	}
	lower := strings.ToLower(trimmed)
	switch lower {
	case "session_id":
		return stickySpec{mode: stickySessionID}, nil
	case "prompt_cache_key":
		return stickySpec{mode: stickyPromptCacheKey}, nil
	case "user":
		return stickySpec{mode: stickyUser}, nil
	}
	if strings.HasPrefix(lower, "header:") {
		hdr := strings.TrimSpace(trimmed[len("header:"):])
		if hdr == "" {
			return stickySpec{}, errors.New("sticky_by header name cannot be empty")
		}
		return stickySpec{mode: stickyHeader, headerName: hdr}, nil
	}
	return stickySpec{}, fmt.Errorf("unsupported sticky_by %q (want header:<name>, session_id, prompt_cache_key, or user)", raw)
}

func extractStickyValue(rawSpec string, req *schemas.HTTPRequest, body []byte) string {
	spec, err := parseStickySpec(rawSpec)
	if err != nil || spec.mode == stickyNone {
		return ""
	}
	switch spec.mode {
	case stickyNone:
		return ""
	case stickyHeader:
		if req == nil {
			return ""
		}
		return strings.TrimSpace(req.CaseInsensitiveHeaderLookup(spec.headerName))
	case stickySessionID:
		if val := extractJSONScalar(body, "session_id"); val != "" {
			return val
		}
		return extractJSONScalar(body, "metadata.session_id")
	case stickyPromptCacheKey:
		return extractJSONScalar(body, "prompt_cache_key")
	case stickyUser:
		return extractJSONScalar(body, "user")
	default:
		return ""
	}
}

func extractJSONScalar(body []byte, path string) string {
	res := gjson.GetBytes(body, path)
	if !res.Exists() {
		return ""
	}
	switch res.Type {
	case gjson.String, gjson.Number:
		return strings.TrimSpace(res.String())
	default:
		return ""
	}
}

// stickyUnitFloat hashes (presetName, stickyVal) using FNV-1a 64-bit into a
// deterministic uniform float64 in [0.0, 1.0).
func stickyUnitFloat(presetName, stickyVal string) float64 {
	h := fnv.New64a()
	_, _ = h.Write([]byte(presetName))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(stickyVal))
	// Avalanche single-byte suffix differences into the upper mantissa bits.
	v := h.Sum64()
	v ^= v >> 33
	v *= 0xff51afd7ed558ccd
	v ^= v >> 33
	return float64(v>>11) / (1 << 53)
}

func pickWeightedIndex(items []weightedCandidate, u float64) int {
	if len(items) <= 1 {
		return 0
	}
	total := 0.0
	lastPositive := -1
	for i, item := range items {
		if item.weight > 0 {
			total += item.weight
			lastPositive = i
		}
	}
	if total <= 0 || lastPositive < 0 {
		return 0
	}
	target := u * total
	acc := 0.0
	for i, item := range items {
		if item.weight <= 0 {
			continue
		}
		acc += item.weight
		if target < acc {
			return i
		}
	}
	return lastPositive
}

func reorderPrimaryFirst(items []weightedCandidate, primaryIdx int) []weightedCandidate {
	if primaryIdx <= 0 || primaryIdx >= len(items) {
		return items
	}
	out := make([]weightedCandidate, 0, len(items))
	out = append(out, items[primaryIdx])
	out = append(out, items[:primaryIdx]...)
	out = append(out, items[primaryIdx+1:]...)
	return out
}

func canaryBreached(guard *CanaryGuardConfig, latMs, errRate float64) bool {
	if guard.MaxErrorRate > 0 && errRate > guard.MaxErrorRate {
		return true
	}
	if guard.MaxLatency > 0 {
		maxMs := float64(guard.MaxLatency) / float64(time.Millisecond)
		if latMs > maxMs {
			return true
		}
	}
	return false
}

func (g *canaryGuardState) shouldDemote(presetName string, guard *CanaryGuardConfig, c schemas.Fallback, tr *Tracker) bool {
	if guard == nil || !guard.Enabled {
		return false
	}
	minSamples := int64(guard.MinSamples)
	if minSamples <= 0 {
		minSamples = defaultCanaryMinSamples
	}
	latMs, errRate, samples := tr.Stats(c.Provider, c.Model)
	now := tr.Now()
	breached := canaryBreached(guard, latMs, errRate)

	key := canaryKey{preset: presetName, provider: c.Provider, model: c.Model}
	g.mu.Lock()
	defer g.mu.Unlock()

	entry := g.states[key]
	if entry != nil && !entry.demotedUntil.IsZero() {
		return evaluateDemotedCooldown(entry, breached, samples, now)
	}
	return g.evaluateFreshCanaryLocked(key, entry, guard, breached, samples, minSamples, now)
}

func evaluateDemotedCooldown(entry *canaryEntry, breached bool, samples int64, now time.Time) bool {
	if !breached {
		entry.demotedUntil = time.Time{}
		entry.baselineSamples = 0
		return false
	}
	if now.Before(entry.demotedUntil) {
		return true
	}
	entry.demotedUntil = time.Time{}
	entry.baselineSamples = samples
	return false
}

func (g *canaryGuardState) evaluateFreshCanaryLocked(
	key canaryKey,
	entry *canaryEntry,
	guard *CanaryGuardConfig,
	breached bool,
	samples, minSamples int64,
	now time.Time,
) bool {
	baseline := int64(0)
	if entry != nil && samples >= entry.baselineSamples {
		baseline = entry.baselineSamples
	}
	if samples-baseline < minSamples || !breached {
		return false
	}
	if guard.Cooldown > 0 {
		if entry == nil {
			entry = &canaryEntry{}
			g.states[key] = entry
		}
		entry.demotedUntil = now.Add(guard.Cooldown)
	}
	return true
}

func buildPresetCandidates(pr *Preset, defaultProvider schemas.ModelProvider, maxChain int) []weightedCandidate {
	limit := min(len(pr.Models), maxChain)
	out := make([]weightedCandidate, 0, limit)
	seen := make(map[endpointKey]bool, limit)
	hasWeights := len(pr.Weights) == len(pr.Models)

	for i := range limit {
		fb := parseModelTarget(pr.Models[i], defaultProvider)
		if fb.Model == "" {
			continue
		}
		if fb.Provider == "" {
			fb.Provider = defaultProvider
		}
		k := endpointKey{provider: fb.Provider, model: fb.Model}
		if seen[k] {
			continue
		}
		seen[k] = true
		w := 0.0
		if hasWeights {
			w = pr.Weights[i]
		}
		out = append(out, weightedCandidate{
			fb:       fb,
			weight:   w,
			isCanary: i > 0,
		})
	}
	return out
}

func (p *Plugin) resolvePresetCandidates(st *routeState, defaultProvider schemas.ModelProvider) []schemas.Fallback {
	pr := st.preset
	items := buildPresetCandidates(pr, defaultProvider, p.maxChain)
	if len(items) == 0 {
		return nil
	}
	if st.prefs != nil {
		items = slices.DeleteFunc(items, func(item weightedCandidate) bool {
			return !p.providerAllowed(st, item.fb.Provider)
		})
		if len(items) == 0 {
			return nil
		}
	}

	healthy, demoted := p.partitionCanaries(st.presetName, pr.CanaryGuard, items)
	hasWeights := len(pr.Weights) > 0
	if hasWeights && len(healthy) > 1 {
		healthy = selectWeightedPrimary(st.presetName, pr.StickyBy, st.stickyKey, healthy)
	}

	out := p.orderHealthyCandidates(healthy, st.prefs, hasWeights)
	if shouldSkipDemoted(pr.CanaryGuard, len(out)) {
		return out
	}
	return append(out, demoted...)
}

func (p *Plugin) partitionCanaries(presetName string, guard *CanaryGuardConfig, items []weightedCandidate) (healthy []weightedCandidate, demoted []schemas.Fallback) {
	healthy = make([]weightedCandidate, 0, len(items))
	guardEnabled := guard != nil && guard.Enabled
	for _, item := range items {
		if item.isCanary && guardEnabled && p.canary.shouldDemote(presetName, guard, item.fb, p.tracker) {
			p.canaryDemotions.Add(1)
			if p.metrics.rewrites != nil {
				p.metrics.rewrites.Add(context.Background(), 1, p.metrics.optCanaryDemotion)
			}
			demoted = append(demoted, item.fb)
			continue
		}
		healthy = append(healthy, item)
	}
	return healthy, demoted
}

func selectWeightedPrimary(presetName, stickyBy, stickyKey string, healthy []weightedCandidate) []weightedCandidate {
	u := rand.Float64() //nolint:gosec // traffic splitting does not require cryptographic randomness
	if stickyBy != "" && stickyKey != "" {
		u = stickyUnitFloat(presetName, stickyKey)
	}
	return reorderPrimaryFirst(healthy, pickWeightedIndex(healthy, u))
}

func (p *Plugin) orderHealthyCandidates(healthy []weightedCandidate, prefs *ProviderPrefs, hasWeights bool) []schemas.Fallback {
	out := make([]schemas.Fallback, len(healthy))
	for i, item := range healthy {
		out[i] = item.fb
	}
	if prefs == nil || len(out) <= 1 {
		return out
	}
	if hasWeights {
		// Keep the weighted primary pinned at index 0 and sort fallbacks only.
		sortedRest := p.sortByPrefs(out[1:], prefs)
		return append(slices.Clone(out[:1]), sortedRest...)
	}
	return p.sortByPrefs(out, prefs)
}

func shouldSkipDemoted(guard *CanaryGuardConfig, healthyCount int) bool {
	return guard != nil && guard.Enabled && guard.AutoDemoteOnly && healthyCount > 0
}
