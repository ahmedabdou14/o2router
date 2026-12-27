package websearch

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/maximhq/bifrost/core/schemas"
	"golang.org/x/net/idna"

	"github.com/ahmedabdou14/o2router/internal/websearchctx"
)

type ruleScope int

const (
	scopeCustomer ruleScope = 1
	scopeTeam     ruleScope = 2
	scopeVK       ruleScope = 3
	scopeUser     ruleScope = 4
)

type compiledRule struct {
	scope              ruleScope
	id                 string
	mode               string
	chain              []string
	deny               bool
	airgapMode         bool
	vpcOnly            bool
	onDenied           string
	allowUpstreamState *bool
	defaultSensitivity string
	maxSensitivity     string
	allowedDomains     []string
	blockedDomains     []string
	maxUses            *int
	allowWebFetch      *bool
	allowXSearch       *bool
}

// CompiledPolicy is an immutable compiled snapshot of live-reloadable policy fields.
type CompiledPolicy struct {
	mode                   string
	defaultChain           []string
	llmProviderModes       map[string]string
	rules                  []compiledRule
	airgapMode             bool
	vpcOnly                bool
	onDenied               string
	allowUpstreamState     bool
	allowedDomains         []string
	blockedDomains         []string
	gatewayMaxUses         int
	explicitMaxUses        *int
	sensitivityRank        map[string]int
	highestSensitivityRank int
	defaultSensitivity     string
	maxSensitivity         string
	allowClientRaise       bool
	allowClientOverride    bool
	allowCodeExecSearch    bool
	allowWebFetch          *bool
	allowXSearch           *bool
	additionalImplicit     []string
	allowedExtraParams     map[string]bool
	gatewayRestrictive     bool
	allowsGatewayExecution bool
}

// EffectivePolicy is the resolved policy for one request and target LLM provider.
type EffectivePolicy struct {
	Mode                   string
	Chain                  []string
	Denied                 bool
	AirgapMode             bool
	VPCOnly                bool
	OnDenied               string
	AllowUpstreamState     bool
	AllowedDomains         []string
	AllowedDomainsDenyAll  bool
	BlockedDomains         []string
	ExplicitMaxUses        *int
	GatewayMaxUses         int
	AllowWebFetch          *bool
	AllowXSearch           *bool
	AllowCodeExecSearch    bool
	AllowClientOverride    bool
	AllowClientRaise       bool
	DefaultSensitivity     string
	MaxSensitivity         string
	SensitivityRank        map[string]int
	HighestSensitivityRank int
	AdditionalImplicit     []string
	AllowedExtraParams     map[string]bool
	IdentityUnresolved     bool
	HasAnyRestrictiveRule  bool
}

func compilePolicy(pc PolicyConfig, knownProviders map[string]bool) (*CompiledPolicy, error) {
	applyPolicyDefaults(&pc)
	if err := validateMode(pc.Mode); err != nil {
		return nil, err
	}
	if err := validateOnDenied(pc.OnDenied); err != nil {
		return nil, err
	}
	if err := validateChainRefs(pc.DefaultChain, knownProviders); err != nil {
		return nil, fmt.Errorf("default_chain: %w", err)
	}
	if pc.MaxUses != nil && *pc.MaxUses < 0 {
		return nil, errors.New("max_uses must be >= 0")
	}
	allowedDomains, err := validateAndNormalizeDomainList(pc.AllowedDomains)
	if err != nil {
		return nil, fmt.Errorf("allowed_domains: %w", err)
	}
	blockedDomains, err := validateAndNormalizeDomainList(pc.BlockedDomains)
	if err != nil {
		return nil, fmt.Errorf("blocked_domains: %w", err)
	}
	ranks, err := validateSensitivityConfig(pc)
	if err != nil {
		return nil, err
	}
	provModes, err := compileProviderModes(pc.LLMProviderModes)
	if err != nil {
		return nil, err
	}
	rules, err := compileRules(pc.Rules, knownProviders)
	if err != nil {
		return nil, err
	}

	cp := &CompiledPolicy{
		mode:                   pc.Mode,
		defaultChain:           slices.Clone(pc.DefaultChain),
		llmProviderModes:       provModes,
		rules:                  rules,
		airgapMode:             pc.AirgapMode,
		vpcOnly:                pc.VPCOnly,
		onDenied:               pc.OnDenied,
		allowUpstreamState:     pc.AllowUpstreamState,
		allowedDomains:         allowedDomains,
		blockedDomains:         blockedDomains,
		gatewayMaxUses:         pc.GatewayMaxUses,
		explicitMaxUses:        clonePtr(pc.MaxUses),
		sensitivityRank:        ranks,
		highestSensitivityRank: max(len(ranks)-1, 0),
		defaultSensitivity:     strings.ToLower(strings.TrimSpace(pc.DefaultSensitivity)),
		maxSensitivity:         strings.ToLower(strings.TrimSpace(pc.MaxSensitivity)),
		allowClientRaise:       *pc.AllowClientRaiseSensitivity,
		allowClientOverride:    pc.AllowClientOverride,
		allowCodeExecSearch:    pc.AllowCodeExecutionSearch,
		allowWebFetch:          clonePtr(pc.AllowWebFetch),
		allowXSearch:           clonePtr(pc.AllowXSearch),
		additionalImplicit:     normalizeStringList(pc.AdditionalImplicitSearchModels),
		allowedExtraParams:     toLowerSet(pc.AllowedExtraParams),
	}
	cp.gatewayRestrictive = cp.computeGatewayRestrictive()
	cp.allowsGatewayExecution = cp.computeAllowsGatewayExecution()
	return cp, nil
}

func compileProviderModes(in map[string]string) (map[string]string, error) {
	if len(in) == 0 {
		return nil, nil
	}
	out := make(map[string]string, len(in))
	for prov, mode := range in {
		key := strings.ToLower(strings.TrimSpace(prov))
		if key == "" {
			return nil, errors.New("llm_provider_modes: empty provider key")
		}
		if err := validateMode(mode); err != nil {
			return nil, fmt.Errorf("llm_provider_modes[%q]: %w", prov, err)
		}
		out[key] = mode
	}
	return out, nil
}

func compileRules(in []RuleConfig, knownProviders map[string]bool) ([]compiledRule, error) {
	out := make([]compiledRule, 0, len(in))
	for i, r := range in {
		cr, err := compileOneRule(r, knownProviders)
		if err != nil {
			return nil, fmt.Errorf("rules[%d]: %w", i, err)
		}
		out = append(out, cr)
	}
	return out, nil
}

func compileOneRule(r RuleConfig, knownProviders map[string]bool) (compiledRule, error) {
	scope, err := parseRuleScope(r.Scope)
	if err != nil {
		return compiledRule{}, err
	}
	id := strings.TrimSpace(r.ID)
	if id == "" {
		return compiledRule{}, errors.New("id is required")
	}
	if r.Mode != "" {
		if err := validateMode(r.Mode); err != nil {
			return compiledRule{}, err
		}
	}
	if r.OnDenied != "" {
		if err := validateOnDenied(r.OnDenied); err != nil {
			return compiledRule{}, err
		}
	}
	if err := validateChainRefs(r.Chain, knownProviders); err != nil {
		return compiledRule{}, fmt.Errorf("chain: %w", err)
	}
	if r.MaxUses != nil && *r.MaxUses < 0 {
		return compiledRule{}, errors.New("max_uses must be >= 0")
	}
	allowedDomains, err := validateAndNormalizeDomainList(r.AllowedDomains)
	if err != nil {
		return compiledRule{}, fmt.Errorf("allowed_domains: %w", err)
	}
	blockedDomains, err := validateAndNormalizeDomainList(r.BlockedDomains)
	if err != nil {
		return compiledRule{}, fmt.Errorf("blocked_domains: %w", err)
	}
	return compiledRule{
		scope:              scope,
		id:                 id,
		mode:               r.Mode,
		chain:              slices.Clone(r.Chain),
		deny:               r.Deny,
		airgapMode:         r.AirgapMode,
		vpcOnly:            r.VPCOnly,
		onDenied:           r.OnDenied,
		allowUpstreamState: clonePtr(r.AllowUpstreamState),
		defaultSensitivity: strings.ToLower(strings.TrimSpace(r.DefaultSensitivity)),
		maxSensitivity:     strings.ToLower(strings.TrimSpace(r.MaxSensitivity)),
		allowedDomains:     allowedDomains,
		blockedDomains:     blockedDomains,
		maxUses:            clonePtr(r.MaxUses),
		allowWebFetch:      clonePtr(r.AllowWebFetch),
		allowXSearch:       clonePtr(r.AllowXSearch),
	}, nil
}

func parseRuleScope(raw string) (ruleScope, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "customer":
		return scopeCustomer, nil
	case "team":
		return scopeTeam, nil
	case "vk", "virtual_key":
		return scopeVK, nil
	case "user":
		return scopeUser, nil
	default:
		return 0, fmt.Errorf("invalid scope %q", raw)
	}
}

func (cp *CompiledPolicy) computeGatewayRestrictive() bool {
	if cp == nil {
		return false
	}
	if isPolicyRestrictiveFields(
		cp.airgapMode, cp.mode, cp.vpcOnly, cp.maxSensitivity,
		len(cp.allowedDomains) > 0, len(cp.blockedDomains) > 0, cp.explicitMaxUses,
		cp.allowWebFetch, cp.allowXSearch,
	) {
		return true
	}
	for _, mode := range cp.llmProviderModes {
		if mode == ModeDeny || mode == ModeGatewayOnly {
			return true
		}
	}
	for _, r := range cp.rules {
		if r.isRestrictive() {
			return true
		}
	}
	return false
}

func (cp *CompiledPolicy) computeAllowsGatewayExecution() bool {
	if cp == nil {
		return false
	}
	if !cp.airgapMode && (cp.mode == ModeNativeWithFallback || cp.mode == ModeGatewayOnly) {
		return true
	}
	for _, mode := range cp.llmProviderModes {
		if !cp.airgapMode && (mode == ModeNativeWithFallback || mode == ModeGatewayOnly) {
			return true
		}
	}
	for _, r := range cp.rules {
		if !cp.airgapMode && !r.airgapMode && !r.deny && (r.mode == ModeNativeWithFallback || r.mode == ModeGatewayOnly) {
			return true
		}
	}
	return false
}

func (r compiledRule) isRestrictive() bool {
	return r.deny || isPolicyRestrictiveFields(
		r.airgapMode, r.mode, r.vpcOnly, r.maxSensitivity,
		len(r.allowedDomains) > 0, len(r.blockedDomains) > 0, r.maxUses,
		r.allowWebFetch, r.allowXSearch,
	)
}

// IsRestrictive returns the canonical non-circular restrictiveness predicate.
func (e EffectivePolicy) IsRestrictive() bool {
	return e.Denied || isPolicyRestrictiveFields(
		e.AirgapMode, e.Mode, e.VPCOnly, e.MaxSensitivity,
		len(e.AllowedDomains) > 0 || e.AllowedDomainsDenyAll, len(e.BlockedDomains) > 0,
		e.ExplicitMaxUses, e.AllowWebFetch, e.AllowXSearch,
	)
}

func isPolicyRestrictiveFields(
	airgap bool,
	mode string,
	vpcOnly bool,
	maxSens string,
	hasAllowed, hasBlocked bool,
	maxUses *int,
	allowFetch, allowX *bool,
) bool {
	if airgap || vpcOnly || maxSens != "" || hasAllowed || hasBlocked || maxUses != nil {
		return true
	}
	if mode == ModeDeny || mode == ModeGatewayOnly {
		return true
	}
	if allowFetch != nil && !*allowFetch {
		return true
	}
	return allowX != nil && !*allowX
}

// AllowWebFetchEffective returns whether hosted web_fetch is allowed.
func (e EffectivePolicy) AllowWebFetchEffective() bool {
	if e.AirgapMode || e.VPCOnly || e.SearchDenied() {
		return false
	}
	if e.AllowWebFetch != nil {
		return *e.AllowWebFetch
	}
	return !e.IsRestrictive()
}

// AllowXSearchEffective returns whether hosted x_search is allowed.
func (e EffectivePolicy) AllowXSearchEffective() bool {
	if e.AirgapMode || e.VPCOnly || e.SearchDenied() || e.Mode == ModeGatewayOnly {
		return false
	}
	if e.AllowXSearch != nil {
		return *e.AllowXSearch
	}
	return !e.IsRestrictive()
}

// SearchDenied reports whether web search is unconditionally denied.
func (e EffectivePolicy) SearchDenied() bool {
	return e.Denied || e.AirgapMode || e.Mode == ModeDeny || e.AllowedDomainsDenyAll ||
		(e.ExplicitMaxUses != nil && *e.ExplicitMaxUses == 0)
}

// GatewayBudget returns the active per-request search call budget.
func (e EffectivePolicy) GatewayBudget() int {
	if e.ExplicitMaxUses != nil {
		return *e.ExplicitMaxUses
	}
	return e.GatewayMaxUses
}

// Evaluate computes the resolved policy for id and targetProvider.
func (cp *CompiledPolicy) Evaluate(id schemas.Identity, targetProvider string) EffectivePolicy {
	eff := cp.baseEffective(targetProvider)
	if len(cp.rules) == 0 {
		return eff
	}
	if id == nil {
		eff.IdentityUnresolved = true
		return eff
	}

	matched := cp.matchingRules(id)
	if len(matched) == 0 {
		return eff
	}
	applyMonotonicRules(&eff, matched)
	applySelectedRuleFields(&eff, matched)
	return eff
}

func (cp *CompiledPolicy) baseEffective(targetProvider string) EffectivePolicy {
	mode := cp.mode
	if m, ok := cp.llmProviderModes[strings.ToLower(strings.TrimSpace(targetProvider))]; ok {
		mode = m
	}
	anyRestrictive := false
	for _, r := range cp.rules {
		if r.isRestrictive() {
			anyRestrictive = true
			break
		}
	}
	return EffectivePolicy{
		Mode:                   mode,
		Chain:                  slices.Clone(cp.defaultChain),
		Denied:                 mode == ModeDeny || cp.airgapMode,
		AirgapMode:             cp.airgapMode,
		VPCOnly:                cp.vpcOnly,
		OnDenied:               cp.onDenied,
		AllowUpstreamState:     cp.allowUpstreamState,
		AllowedDomains:         slices.Clone(cp.allowedDomains),
		BlockedDomains:         slices.Clone(cp.blockedDomains),
		ExplicitMaxUses:        clonePtr(cp.explicitMaxUses),
		GatewayMaxUses:         cp.gatewayMaxUses,
		AllowWebFetch:          clonePtr(cp.allowWebFetch),
		AllowXSearch:           clonePtr(cp.allowXSearch),
		AllowCodeExecSearch:    cp.allowCodeExecSearch,
		AllowClientOverride:    cp.allowClientOverride,
		AllowClientRaise:       cp.allowClientRaise,
		DefaultSensitivity:     cp.defaultSensitivity,
		MaxSensitivity:         cp.maxSensitivity,
		SensitivityRank:        cp.sensitivityRank,
		HighestSensitivityRank: cp.highestSensitivityRank,
		AdditionalImplicit:     cp.additionalImplicit,
		AllowedExtraParams:     cp.allowedExtraParams,
		HasAnyRestrictiveRule:  anyRestrictive,
	}
}

func (cp *CompiledPolicy) matchingRules(id schemas.Identity) []compiledRule {
	var matched []compiledRule
	for _, r := range cp.rules {
		if ruleMatchesIdentity(r, id) {
			matched = append(matched, r)
		}
	}
	return matched
}

func ruleMatchesIdentity(r compiledRule, id schemas.Identity) bool {
	switch r.scope {
	case scopeUser:
		u := id.User()
		return u != nil && u.ID == r.id
	case scopeVK:
		vk := id.VirtualKey()
		return vk != nil && (vk.ID == r.id || vk.Name == r.id)
	case scopeTeam:
		for _, t := range id.Teams() {
			if t.ID == r.id || t.Name == r.id {
				return true
			}
		}
		return false
	case scopeCustomer:
		for _, c := range id.Customers() {
			if c.ID == r.id || c.Name == r.id {
				return true
			}
		}
		return false
	default:
		return false
	}
}

func applyMonotonicRules(eff *EffectivePolicy, rules []compiledRule) {
	for _, r := range rules {
		if r.deny || r.mode == ModeDeny || r.airgapMode {
			eff.Denied = true
		}
		eff.AirgapMode = eff.AirgapMode || r.airgapMode
		eff.VPCOnly = eff.VPCOnly || r.vpcOnly
		if r.maxSensitivity != "" {
			eff.MaxSensitivity = stricterSensitivity(eff.MaxSensitivity, r.maxSensitivity, eff.SensitivityRank)
		}
		if r.defaultSensitivity != "" {
			eff.DefaultSensitivity = higherSensitivity(eff.DefaultSensitivity, r.defaultSensitivity, eff.SensitivityRank)
		}
		if r.maxUses != nil {
			eff.ExplicitMaxUses = minIntPtr(eff.ExplicitMaxUses, r.maxUses)
		}
		if len(r.allowedDomains) > 0 {
			eff.AllowedDomains, eff.AllowedDomainsDenyAll = intersectDomainLists(
				eff.AllowedDomains, eff.AllowedDomainsDenyAll, r.allowedDomains,
			)
		}
		if len(r.blockedDomains) > 0 {
			eff.BlockedDomains = unionDomainLists(eff.BlockedDomains, r.blockedDomains)
		}
		eff.AllowWebFetch = combineOptionalBoolStrict(eff.AllowWebFetch, r.allowWebFetch)
		eff.AllowXSearch = combineOptionalBoolStrict(eff.AllowXSearch, r.allowXSearch)
	}
}

func applySelectedRuleFields(eff *EffectivePolicy, rules []compiledRule) {
	if m, ok := selectScopedMode(rules); ok {
		eff.Mode = m
	}
	if eff.Denied || eff.AirgapMode {
		eff.Mode = ModeDeny
	}
	if od, ok := selectScopedOnDenied(rules); ok {
		eff.OnDenied = od
	}
	if up, ok := selectScopedUpstreamState(rules); ok {
		eff.AllowUpstreamState = up
	}
	if ch, ok := selectScopedChain(rules); ok {
		eff.Chain = ch
	}
}

func selectScopedMode(rules []compiledRule) (string, bool) {
	var bestScope ruleScope
	bestMode := ""
	for _, r := range rules {
		if r.mode == "" || r.scope < bestScope {
			continue
		}
		if r.scope > bestScope || modeStrictness(r.mode) > modeStrictness(bestMode) {
			bestScope = r.scope
			bestMode = r.mode
		}
	}
	return bestMode, bestMode != ""
}

func modeStrictness(m string) int {
	switch m {
	case ModeDeny:
		return 4
	case ModeGatewayOnly:
		return 3
	case ModeNativeWithFallback:
		return 2
	case ModeNativeOnly:
		return 1
	default:
		return 0
	}
}

func selectScopedOnDenied(rules []compiledRule) (string, bool) {
	var bestScope ruleScope
	best := ""
	for _, r := range rules {
		if r.onDenied == "" || r.scope < bestScope {
			continue
		}
		if r.scope > bestScope || (best != OnDeniedReject && r.onDenied == OnDeniedReject) {
			bestScope = r.scope
			best = r.onDenied
		}
	}
	return best, best != ""
}

func selectScopedUpstreamState(rules []compiledRule) (bool, bool) {
	var bestScope ruleScope
	found := false
	best := false
	for _, r := range rules {
		if r.allowUpstreamState == nil || r.scope < bestScope {
			continue
		}
		if r.scope > bestScope || !found {
			bestScope = r.scope
			best = *r.allowUpstreamState
			found = true
		} else if !*r.allowUpstreamState {
			best = false
		}
	}
	return best, found
}

func selectScopedChain(rules []compiledRule) ([]string, bool) {
	var bestScope ruleScope
	var candidates []compiledRule
	for _, r := range rules {
		if len(r.chain) == 0 || r.scope < bestScope {
			continue
		}
		if r.scope > bestScope {
			bestScope = r.scope
			candidates = candidates[:0]
		}
		candidates = append(candidates, r)
	}
	if len(candidates) == 0 {
		return nil, false
	}
	slices.SortFunc(candidates, func(a, b compiledRule) int {
		return strings.Compare(a.id, b.id)
	})
	chain := slices.Clone(candidates[0].chain)
	for _, c := range candidates[1:] {
		chain = intersectChain(chain, c.chain)
	}
	return chain, true
}

type searchModeBits uint8

const (
	modeBitNative searchModeBits = 1 << iota
	modeBitGateway
)

func modeBits(mode string, vpcOnly bool) searchModeBits {
	var b searchModeBits
	switch mode {
	case ModeNativeWithFallback:
		b = modeBitNative | modeBitGateway
	case ModeNativeOnly:
		b = modeBitNative
	case ModeGatewayOnly:
		b = modeBitGateway
	case ModeDeny:
		b = 0
	}
	if vpcOnly {
		b &^= modeBitNative
	}
	return b
}

func modeFromBits(b searchModeBits) string {
	switch b {
	case modeBitNative | modeBitGateway:
		return ModeNativeWithFallback
	case modeBitNative:
		return ModeNativeOnly
	case modeBitGateway:
		return ModeGatewayOnly
	default:
		return ModeDeny
	}
}

func intersectModes(a, b string, vpcOnly bool) string {
	return modeFromBits(modeBits(a, vpcOnly) & modeBits(b, vpcOnly))
}

// Tighten monotonically narrows a pinned request policy against a live reload snapshot.
func Tighten(pinned, live EffectivePolicy) EffectivePolicy {
	out := pinned
	tightenModeAndFlags(&out, pinned, live)
	tightenSensitivityAndLimits(&out, pinned, live)
	tightenDomainsAndChain(&out, pinned, live)
	tightenHostedAllowances(&out, pinned, live)
	return out
}

func tightenModeAndFlags(out *EffectivePolicy, pinned, live EffectivePolicy) {
	out.AirgapMode = pinned.AirgapMode || live.AirgapMode
	out.VPCOnly = pinned.VPCOnly || live.VPCOnly
	out.Denied = pinned.Denied || live.Denied || out.AirgapMode || live.Mode == ModeDeny
	if out.Denied {
		out.Mode = ModeDeny
	} else {
		out.Mode = modeFromBits(modeBits(pinned.Mode, out.VPCOnly) & modeBits(live.Mode, out.VPCOnly))
		if out.Mode == ModeDeny {
			out.Denied = true
		}
	}
	out.AllowCodeExecSearch = pinned.AllowCodeExecSearch && live.AllowCodeExecSearch
}

func tightenHostedAllowances(out *EffectivePolicy, pinned, live EffectivePolicy) {
	allowFetch := pinned.AllowWebFetchEffective() && live.AllowWebFetchEffective() &&
		!out.AirgapMode && !out.VPCOnly && !out.SearchDenied()
	out.AllowWebFetch = new(allowFetch)
	allowX := pinned.AllowXSearchEffective() && live.AllowXSearchEffective() &&
		!out.AirgapMode && !out.VPCOnly && !out.SearchDenied() && out.Mode != ModeGatewayOnly
	out.AllowXSearch = new(allowX)
}

func tightenSensitivityAndLimits(out *EffectivePolicy, pinned, live EffectivePolicy) {
	if live.MaxSensitivity != "" {
		out.MaxSensitivity = stricterSensitivity(pinned.MaxSensitivity, live.MaxSensitivity, live.SensitivityRank)
		if len(live.SensitivityRank) > 0 {
			out.SensitivityRank = live.SensitivityRank
			out.HighestSensitivityRank = live.HighestSensitivityRank
		}
	}
	pinnedHasBudget := pinned.ExplicitMaxUses != nil || pinned.GatewayMaxUses > 0
	liveHasBudget := live.ExplicitMaxUses != nil || live.GatewayMaxUses > 0
	switch {
	case pinnedHasBudget && liveHasBudget:
		budget := min(pinned.GatewayBudget(), live.GatewayBudget())
		out.GatewayMaxUses = budget
		if pinned.ExplicitMaxUses != nil || live.ExplicitMaxUses != nil {
			out.ExplicitMaxUses = new(budget)
		} else {
			out.ExplicitMaxUses = nil
		}
	case liveHasBudget:
		out.GatewayMaxUses = live.GatewayMaxUses
		out.ExplicitMaxUses = clonePtr(live.ExplicitMaxUses)
	}
}

func tightenDomainsAndChain(out *EffectivePolicy, pinned, live EffectivePolicy) {
	if live.AllowedDomainsDenyAll {
		out.AllowedDomains = nil
		out.AllowedDomainsDenyAll = true
	} else if len(live.AllowedDomains) > 0 {
		out.AllowedDomains, out.AllowedDomainsDenyAll = intersectDomainLists(
			out.AllowedDomains, out.AllowedDomainsDenyAll, live.AllowedDomains,
		)
	}
	if len(live.BlockedDomains) > 0 {
		out.BlockedDomains = unionDomainLists(out.BlockedDomains, live.BlockedDomains)
	}
	out.AllowedDomains, out.AllowedDomainsDenyAll, out.BlockedDomains = pruneDomainFilters(
		out.AllowedDomains, out.AllowedDomainsDenyAll, out.BlockedDomains,
	)
	out.Chain = intersectChain(pinned.Chain, live.Chain)
}

// CheckSensitivity enforces the sensitivity ladder across trusted and opt-in client sources.
func CheckSensitivity(eff EffectivePolicy, jwtSens string, edge websearchctx.EdgeInput) (denied, unknownLabel bool) {
	headerSens := strings.ToLower(strings.TrimSpace(edge.Sensitivity))
	jwtNorm := strings.ToLower(strings.TrimSpace(jwtSens))
	defNorm := strings.ToLower(strings.TrimSpace(eff.DefaultSensitivity))

	if hasUnknownSensitivity(eff.SensitivityRank, jwtNorm, headerSens) {
		return true, true
	}
	if eff.MaxSensitivity == "" {
		return false, false
	}

	maxRank, ok := eff.SensitivityRank[eff.MaxSensitivity]
	if !ok {
		return true, true
	}
	effRank, hasAny := computeSensitivityRank(eff, defNorm, jwtNorm, headerSens, edge.FromTrustedProxy)
	if !hasAny {
		// Defense in depth: missing label at runtime equals highest tier.
		effRank = eff.HighestSensitivityRank
	}
	return effRank > maxRank, false
}

func hasUnknownSensitivity(ranks map[string]int, labels ...string) bool {
	if len(ranks) == 0 {
		return false
	}
	for _, label := range labels {
		if label == "" {
			continue
		}
		if _, ok := ranks[label]; !ok {
			return true
		}
	}
	return false
}

func computeSensitivityRank(eff EffectivePolicy, defNorm, jwtNorm, headerSens string, fromTrustedProxy bool) (int, bool) {
	best := -1
	consider := func(label string) {
		if label == "" {
			return
		}
		if r, ok := eff.SensitivityRank[label]; ok && r > best {
			best = r
		}
	}
	consider(defNorm)
	consider(jwtNorm)
	if fromTrustedProxy || eff.AllowClientRaise {
		consider(headerSens)
	}
	return best, best >= 0
}

func stricterSensitivity(cur, next string, ranks map[string]int) string {
	if cur == "" {
		return next
	}
	if next == "" {
		return cur
	}
	cr, cok := ranks[cur]
	nr, nok := ranks[next]
	if !nok {
		return cur
	}
	if !cok || nr < cr {
		return next
	}
	return cur
}

func higherSensitivity(cur, next string, ranks map[string]int) string {
	if cur == "" {
		return next
	}
	if next == "" {
		return cur
	}
	cr, cok := ranks[cur]
	nr, nok := ranks[next]
	if !nok {
		return cur
	}
	if !cok || nr > cr {
		return next
	}
	return cur
}

func minIntPtr(a, b *int) *int {
	if a == nil {
		return clonePtr(b)
	}
	if b == nil {
		return clonePtr(a)
	}
	if *b < *a {
		return clonePtr(b)
	}
	return clonePtr(a)
}

func combineOptionalBoolStrict(a, b *bool) *bool {
	if b == nil {
		return a
	}
	if a == nil {
		return clonePtr(b)
	}
	if !*a || !*b {
		return new(false)
	}
	return new(true)
}

func intersectChain(a, b []string) []string {
	if len(a) == 0 || len(b) == 0 {
		return nil
	}
	allowed := make(map[string]bool, len(b))
	for _, s := range b {
		allowed[s] = true
	}
	var out []string
	for _, s := range a {
		if allowed[s] {
			out = append(out, s)
		}
	}
	return out
}

func parseAndNormalizeDomain(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", errors.New("domain cannot be empty")
	}
	if strings.Contains(s, "://") || strings.ContainsAny(s, " \t\r\n/\\:?#@") {
		return "", fmt.Errorf("invalid domain %q: must be a bare hostname without scheme, port, path, or whitespace", raw)
	}
	s = strings.ToLower(s)
	s = strings.TrimPrefix(s, "*.")
	s = strings.TrimPrefix(s, ".")
	s = strings.TrimSuffix(s, ".")
	if s == "" || strings.Contains(s, "*") {
		return "", fmt.Errorf("invalid domain %q", raw)
	}
	ascii, err := idna.Lookup.ToASCII(s)
	if err != nil || ascii == "" {
		return "", fmt.Errorf("invalid domain %q", raw)
	}
	ascii = strings.ToLower(ascii)
	if len(ascii) > 253 {
		return "", fmt.Errorf("invalid domain %q: exceeds 253 bytes", raw)
	}
	for label := range strings.SplitSeq(ascii, ".") {
		if err := validateDomainLabel(label, raw); err != nil {
			return "", err
		}
	}
	return ascii, nil
}

func validateDomainLabel(label, raw string) error {
	if len(label) == 0 || len(label) > 63 {
		return fmt.Errorf("invalid domain %q: malformed label", raw)
	}
	if label[0] == '-' || label[len(label)-1] == '-' {
		return fmt.Errorf("invalid domain %q: label cannot start or end with hyphen", raw)
	}
	for i := range len(label) {
		c := label[i]
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
			return fmt.Errorf("invalid domain %q: invalid character in label", raw)
		}
	}
	return nil
}

func validateAndNormalizeDomainList(in []string) ([]string, error) {
	if len(in) == 0 {
		return nil, nil
	}
	seen := make(map[string]bool, len(in))
	out := make([]string, 0, len(in))
	for _, raw := range in {
		d, err := parseAndNormalizeDomain(raw)
		if err != nil {
			return nil, err
		}
		if seen[d] {
			continue
		}
		seen[d] = true
		out = append(out, d)
	}
	return out, nil
}

func normalizeDomain(raw string) string {
	d, err := parseAndNormalizeDomain(raw)
	if err != nil {
		return ""
	}
	return d
}

func normalizeDomainList(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]bool, len(in))
	out := make([]string, 0, len(in))
	for _, raw := range in {
		d := normalizeDomain(raw)
		if d == "" || seen[d] {
			continue
		}
		seen[d] = true
		out = append(out, d)
	}
	return out
}

// pruneDomainFilters drops allowed domains completely shadowed by blocked domains
// (returning denyAll=true if none survive) and drops blocked domains that do not
// sit under any remaining allowed domain.
func pruneDomainFilters(allowed []string, denyAll bool, blocked []string) ([]string, bool, []string) {
	if denyAll {
		return nil, true, nil
	}
	if len(allowed) == 0 || len(blocked) == 0 {
		return allowed, false, blocked
	}
	keptAllowed := make([]string, 0, len(allowed))
	for _, a := range allowed {
		shadowed := false
		for _, b := range blocked {
			if domainMatches(a, b) {
				shadowed = true
				break
			}
		}
		if !shadowed {
			keptAllowed = append(keptAllowed, a)
		}
	}
	if len(keptAllowed) == 0 {
		return nil, true, nil
	}
	keptBlocked := make([]string, 0, len(blocked))
	for _, b := range blocked {
		relevant := false
		for _, a := range keptAllowed {
			if domainMatches(b, a) {
				relevant = true
				break
			}
		}
		if relevant {
			keptBlocked = append(keptBlocked, b)
		}
	}
	if len(keptBlocked) == 0 {
		keptBlocked = nil
	}
	return keptAllowed, false, keptBlocked
}

func intersectDomainLists(cur []string, curDenyAll bool, add []string) ([]string, bool) {
	if curDenyAll {
		return nil, true
	}
	norm := normalizeDomainList(add)
	if len(norm) == 0 {
		return cur, false
	}
	if len(cur) == 0 {
		return norm, false
	}
	var out []string
	seen := map[string]bool{}
	for _, a := range cur {
		for _, b := range norm {
			if narrow, ok := narrowDomainPair(a, b); ok && !seen[narrow] {
				seen[narrow] = true
				out = append(out, narrow)
			}
		}
	}
	if len(out) == 0 {
		return nil, true
	}
	return out, false
}

func narrowDomainPair(a, b string) (string, bool) {
	if a == b || strings.HasSuffix(a, "."+b) {
		return a, true
	}
	if strings.HasSuffix(b, "."+a) {
		return b, true
	}
	return "", false
}

func unionDomainLists(a, b []string) []string {
	seen := make(map[string]bool, len(a)+len(b))
	out := make([]string, 0, len(a)+len(b))
	for _, list := range [][]string{a, b} {
		for _, raw := range list {
			d := normalizeDomain(raw)
			if d == "" || seen[d] {
				continue
			}
			seen[d] = true
			out = append(out, d)
		}
	}
	return out
}

func domainAllowed(host string, allowed []string, denyAll bool, blocked []string) bool {
	if denyAll {
		return false
	}
	h := normalizeDomain(host)
	if h == "" {
		return false
	}
	for _, b := range blocked {
		if domainMatches(h, b) {
			return false
		}
	}
	if len(allowed) == 0 {
		return true
	}
	for _, a := range allowed {
		if domainMatches(h, a) {
			return true
		}
	}
	return false
}

func domainMatches(host, rule string) bool {
	return host == rule || strings.HasSuffix(host, "."+rule)
}

func normalizeStringList(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	out := make([]string, 0, len(in))
	for _, s := range in {
		if v := strings.ToLower(strings.TrimSpace(s)); v != "" {
			out = append(out, v)
		}
	}
	return out
}

func toLowerSet(in []string) map[string]bool {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]bool, len(in))
	for _, s := range in {
		if v := strings.ToLower(strings.TrimSpace(s)); v != "" {
			out[v] = true
		}
	}
	return out
}
