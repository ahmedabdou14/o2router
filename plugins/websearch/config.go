// Package websearch provides first-class web search governance, provider-native
// search normalization, and opt-in gateway-managed search execution over named
// backends (searxng, brave, tavily, exa, custom, and Go SDK).
package websearch

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/ahmedabdou14/o2router/internal/websearchctx"
	"github.com/ahmedabdou14/o2router/plugin"
)

const (
	// SectionName is the o2router.yaml plugins key and status section name.
	SectionName = "websearch"
	// PluginName is the registered Bifrost plugin name.
	PluginName = "o2router.websearch"
	// CanonicalToolName is the primary gateway-injected search tool name.
	CanonicalToolName = "o2_web_search"

	clientWebSearchName = "web_search"
	toolTypeFunction    = "function"
	jsonKeyQuery        = "query"

	ModeNativeWithFallback = "native_with_fallback"
	ModeGatewayOnly        = "gateway_only"
	ModeNativeOnly         = "native_only"
	ModeDeny               = "deny"

	OnDeniedReject = "reject"
	OnDeniedStrip  = "strip"

	defaultMaxResults            = 5
	hardMaxResults               = 20
	defaultMaxOutputBytes        = 16384
	defaultGatewayMaxUses        = 5
	defaultProviderTimeout       = 8 * time.Second
	defaultPerCallTimeout        = 15 * time.Second
	defaultMaxConcurrentSearches = 128
)

var (
	toolNameRe = regexp.MustCompile(`^[a-z][a-z0-9_]{1,63}$`)

	codeModeToolNames = map[string]bool{
		"listToolFiles":   true,
		"readToolFile":    true,
		"getToolDocs":     true,
		"executeToolCode": true,
	}
)

// Config holds the full websearch plugin configuration decoded from o2router.yaml.
type Config struct {
	// Restart-only fields.
	Enabled               bool                      `json:"enabled,omitempty" yaml:"enabled,omitempty"`
	AllowWebRTCRealtime   bool                      `json:"allow_webrtc_realtime,omitempty" yaml:"allow_webrtc_realtime,omitempty"`
	SearchProviders       map[string]ProviderConfig `json:"search_providers,omitempty" yaml:"search_providers,omitempty"`
	Tools                 []ToolConfig              `json:"tools,omitempty" yaml:"tools,omitempty"`
	MaxResults            int                       `json:"max_results,omitempty" yaml:"max_results,omitempty"`
	MaxOutputBytes        int                       `json:"max_output_bytes,omitempty" yaml:"max_output_bytes,omitempty"`
	PerCallTimeout        time.Duration             `json:"per_call_timeout,omitempty" yaml:"per_call_timeout,omitempty"`
	MaxConcurrentSearches int                       `json:"max_concurrent_searches,omitempty" yaml:"max_concurrent_searches,omitempty"`

	// Live-reloadable policy fields.
	PolicyConfig `yaml:",inline"`
}

// PolicyConfig holds the live-reloadable subset of Config governed by PolicyCompiler.
type PolicyConfig struct {
	Mode                           string            `json:"mode,omitempty" yaml:"mode,omitempty"`
	DefaultChain                   []string          `json:"default_chain,omitempty" yaml:"default_chain,omitempty"`
	LLMProviderModes               map[string]string `json:"llm_provider_modes,omitempty" yaml:"llm_provider_modes,omitempty"`
	Rules                          []RuleConfig      `json:"rules,omitempty" yaml:"rules,omitempty"`
	AirgapMode                     bool              `json:"airgap_mode,omitempty" yaml:"airgap_mode,omitempty"`
	VPCOnly                        bool              `json:"vpc_only,omitempty" yaml:"vpc_only,omitempty"`
	OnDenied                       string            `json:"on_denied,omitempty" yaml:"on_denied,omitempty"`
	AllowUpstreamState             bool              `json:"allow_upstream_state,omitempty" yaml:"allow_upstream_state,omitempty"`
	AllowedDomains                 []string          `json:"allowed_domains,omitempty" yaml:"allowed_domains,omitempty"`
	BlockedDomains                 []string          `json:"blocked_domains,omitempty" yaml:"blocked_domains,omitempty"`
	GatewayMaxUses                 int               `json:"gateway_max_uses,omitempty" yaml:"gateway_max_uses,omitempty"`
	MaxUses                        *int              `json:"max_uses,omitempty" yaml:"max_uses,omitempty"`
	SensitivityLevels              []string          `json:"sensitivity_levels,omitempty" yaml:"sensitivity_levels,omitempty"`
	DefaultSensitivity             string            `json:"default_sensitivity,omitempty" yaml:"default_sensitivity,omitempty"`
	MaxSensitivity                 string            `json:"max_sensitivity,omitempty" yaml:"max_sensitivity,omitempty"`
	AllowClientRaiseSensitivity    *bool             `json:"allow_client_raise_sensitivity,omitempty" yaml:"allow_client_raise_sensitivity,omitempty"`
	AllowClientOverride            bool              `json:"allow_client_override,omitempty" yaml:"allow_client_override,omitempty"`
	AllowCodeExecutionSearch       bool              `json:"allow_code_execution_search,omitempty" yaml:"allow_code_execution_search,omitempty"`
	AllowWebFetch                  *bool             `json:"allow_web_fetch,omitempty" yaml:"allow_web_fetch,omitempty"`
	AllowXSearch                   *bool             `json:"allow_x_search,omitempty" yaml:"allow_x_search,omitempty"`
	AdditionalImplicitSearchModels []string          `json:"additional_implicit_search_models,omitempty" yaml:"additional_implicit_search_models,omitempty"`
	AllowedExtraParams             []string          `json:"allowed_extra_params,omitempty" yaml:"allowed_extra_params,omitempty"`
}

// ProviderConfig configures one named gateway search backend.
type ProviderConfig struct {
	Type           string            `json:"type" yaml:"type"`
	URL            string            `json:"url,omitempty" yaml:"url,omitempty"`
	APIKey         string            `json:"api_key,omitempty" yaml:"api_key,omitempty"`
	Timeout        time.Duration     `json:"timeout,omitempty" yaml:"timeout,omitempty"`
	AllowHTTP      bool              `json:"allow_http,omitempty" yaml:"allow_http,omitempty"`
	AllowPrivate   bool              `json:"allow_private,omitempty" yaml:"allow_private,omitempty"`
	RequirePrivate bool              `json:"require_private,omitempty" yaml:"require_private,omitempty"`
	VPCSafe        bool              `json:"vpc_safe,omitempty" yaml:"vpc_safe,omitempty"`
	Headers        map[string]string `json:"headers,omitempty" yaml:"headers,omitempty"`

	// Custom JSON backend options.
	Method      string `json:"method,omitempty" yaml:"method,omitempty"`
	Auth        string `json:"auth,omitempty" yaml:"auth,omitempty"`
	QueryParam  string `json:"query_param,omitempty" yaml:"query_param,omitempty"`
	ResultsPath string `json:"results_path,omitempty" yaml:"results_path,omitempty"`
	TitlePath   string `json:"title_path,omitempty" yaml:"title_path,omitempty"`
	URLPath     string `json:"url_path,omitempty" yaml:"url_path,omitempty"`
	SnippetPath string `json:"snippet_path,omitempty" yaml:"snippet_path,omitempty"`
	DatePath    string `json:"date_path,omitempty" yaml:"date_path,omitempty"`
}

// ToolConfig defines an extra operator-configured named search tool.
type ToolConfig struct {
	Name           string   `json:"name" yaml:"name"`
	Description    string   `json:"description,omitempty" yaml:"description,omitempty"`
	Chain          []string `json:"chain,omitempty" yaml:"chain,omitempty"`
	AllowedDomains []string `json:"allowed_domains,omitempty" yaml:"allowed_domains,omitempty"`
	BlockedDomains []string `json:"blocked_domains,omitempty" yaml:"blocked_domains,omitempty"`
	MaxUses        *int     `json:"max_uses,omitempty" yaml:"max_uses,omitempty"`
}

// RuleConfig overrides search policy for one customer, team, virtual key, or user.
type RuleConfig struct {
	Scope              string   `json:"scope" yaml:"scope"`
	ID                 string   `json:"id,omitempty" yaml:"id,omitempty"`
	Mode               string   `json:"mode,omitempty" yaml:"mode,omitempty"`
	Chain              []string `json:"chain,omitempty" yaml:"chain,omitempty"`
	Deny               bool     `json:"deny,omitempty" yaml:"deny,omitempty"`
	AirgapMode         bool     `json:"airgap_mode,omitempty" yaml:"airgap_mode,omitempty"`
	VPCOnly            bool     `json:"vpc_only,omitempty" yaml:"vpc_only,omitempty"`
	OnDenied           string   `json:"on_denied,omitempty" yaml:"on_denied,omitempty"`
	AllowUpstreamState *bool    `json:"allow_upstream_state,omitempty" yaml:"allow_upstream_state,omitempty"`
	DefaultSensitivity string   `json:"default_sensitivity,omitempty" yaml:"default_sensitivity,omitempty"`
	MaxSensitivity     string   `json:"max_sensitivity,omitempty" yaml:"max_sensitivity,omitempty"`
	AllowedDomains     []string `json:"allowed_domains,omitempty" yaml:"allowed_domains,omitempty"`
	BlockedDomains     []string `json:"blocked_domains,omitempty" yaml:"blocked_domains,omitempty"`
	MaxUses            *int     `json:"max_uses,omitempty" yaml:"max_uses,omitempty"`
	AllowWebFetch      *bool    `json:"allow_web_fetch,omitempty" yaml:"allow_web_fetch,omitempty"`
	AllowXSearch       *bool    `json:"allow_x_search,omitempty" yaml:"allow_x_search,omitempty"`
}

// SyntheticToolSpec describes a gateway-injected search tool registered with Bifrost.
type SyntheticToolSpec struct {
	Name           string
	Description    string
	Chain          []string
	AllowedDomains []string
	BlockedDomains []string
	MaxUses        *int
	IsCanonical    bool
}

var livePolicyFields = []string{
	"mode",
	"default_chain",
	"llm_provider_modes",
	"rules",
	"airgap_mode",
	"vpc_only",
	"on_denied",
	"allow_upstream_state",
	"allowed_domains",
	"blocked_domains",
	"gateway_max_uses",
	"max_uses",
	"sensitivity_levels",
	"default_sensitivity",
	"max_sensitivity",
	"allow_client_raise_sensitivity",
	"allow_client_override",
	"allow_code_execution_search",
	"allow_web_fetch",
	"allow_x_search",
	"additional_implicit_search_models",
	"allowed_extra_params",
}

// PolicySection implements plugin.PolicyCompiler.
func (p *Plugin) PolicySection() string { return SectionName }

// PolicyFields implements plugin.PolicyCompiler.
func (p *Plugin) PolicyFields() []string { return slices.Clone(livePolicyFields) }

// CompilePolicy implements plugin.PolicyCompiler.
func (p *Plugin) CompilePolicy(_ context.Context, raw any) (any, error) {
	var pc PolicyConfig
	if err := (plugin.Deps{}).DecodeSection(raw, &pc); err != nil {
		return nil, fmt.Errorf("websearch policy: %w", err)
	}
	return compilePolicy(pc, p.knownProviders)
}

func applyConfigDefaults(cfg *Config) {
	if cfg.MaxResults <= 0 {
		cfg.MaxResults = defaultMaxResults
	}
	if cfg.MaxResults > hardMaxResults {
		cfg.MaxResults = hardMaxResults
	}
	if cfg.MaxOutputBytes <= 0 {
		cfg.MaxOutputBytes = defaultMaxOutputBytes
	}
	if cfg.PerCallTimeout <= 0 {
		cfg.PerCallTimeout = defaultPerCallTimeout
	}
	if cfg.MaxConcurrentSearches <= 0 {
		cfg.MaxConcurrentSearches = defaultMaxConcurrentSearches
	}
	applyPolicyDefaults(&cfg.PolicyConfig)
}

func applyPolicyDefaults(pc *PolicyConfig) {
	if pc.Mode == "" {
		pc.Mode = ModeNativeWithFallback
	}
	if pc.OnDenied == "" {
		pc.OnDenied = OnDeniedReject
	}
	if pc.GatewayMaxUses <= 0 {
		pc.GatewayMaxUses = defaultGatewayMaxUses
	}
	if pc.AllowClientRaiseSensitivity == nil {
		pc.AllowClientRaiseSensitivity = new(true)
	}
}

func validateExtraTools(tools []ToolConfig, knownProviders map[string]bool) ([]SyntheticToolSpec, error) {
	seen := map[string]bool{CanonicalToolName: true}
	specs := make([]SyntheticToolSpec, 0, 1+len(tools))
	specs = append(specs, SyntheticToolSpec{
		Name:        CanonicalToolName,
		Description: "Search the public or configured internal web for current information and return structured results. Cite factual claims inline using markdown links with the exact returned URLs (for example [Title](https://example.com)). Never invent URLs.",
		IsCanonical: true,
	})
	for i, tc := range tools {
		if err := validateExtraToolName(tc.Name); err != nil {
			return nil, fmt.Errorf("tools[%d]: %w", i, err)
		}
		if seen[tc.Name] {
			return nil, fmt.Errorf("tools[%d]: duplicate tool name %q", i, tc.Name)
		}
		seen[tc.Name] = true
		if err := validateChainRefs(tc.Chain, knownProviders); err != nil {
			return nil, fmt.Errorf("tools[%d].chain: %w", i, err)
		}
		if tc.MaxUses != nil && *tc.MaxUses < 0 {
			return nil, fmt.Errorf("tools[%d].max_uses must be >= 0", i)
		}
		allowed, err := validateAndNormalizeDomainList(tc.AllowedDomains)
		if err != nil {
			return nil, fmt.Errorf("tools[%d].allowed_domains: %w", i, err)
		}
		blocked, err := validateAndNormalizeDomainList(tc.BlockedDomains)
		if err != nil {
			return nil, fmt.Errorf("tools[%d].blocked_domains: %w", i, err)
		}
		desc := strings.TrimSpace(tc.Description)
		if desc == "" {
			desc = "Search configured web sources using " + tc.Name + "."
		}
		specs = append(specs, SyntheticToolSpec{
			Name:           tc.Name,
			Description:    desc,
			Chain:          slices.Clone(tc.Chain),
			AllowedDomains: allowed,
			BlockedDomains: blocked,
			MaxUses:        clonePtr(tc.MaxUses),
		})
	}
	return specs, nil
}

func validateExtraToolName(name string) error {
	if !toolNameRe.MatchString(name) {
		return fmt.Errorf("invalid tool name %q: must match %s", name, toolNameRe.String())
	}
	if isForbiddenExtraToolName(name) {
		return fmt.Errorf("tool name %q is reserved", name)
	}
	return nil
}

func isForbiddenExtraToolName(name string) bool {
	if name == clientWebSearchName || name == CanonicalToolName || name == "bifrost_tool_search" {
		return true
	}
	if name == websearchctx.ReservedMCPClientKey || strings.HasPrefix(name, websearchctx.ReservedMCPClientKey+"-") {
		return true
	}
	return codeModeToolNames[name]
}

func validateMode(mode string) error {
	switch mode {
	case ModeNativeWithFallback, ModeGatewayOnly, ModeNativeOnly, ModeDeny:
		return nil
	default:
		return fmt.Errorf("invalid mode %q", mode)
	}
}

func validateOnDenied(v string) error {
	switch v {
	case OnDeniedReject, OnDeniedStrip:
		return nil
	default:
		return fmt.Errorf("invalid on_denied %q", v)
	}
}

func validateChainRefs(chain []string, knownProviders map[string]bool) error {
	for _, name := range chain {
		if !knownProviders[name] {
			return fmt.Errorf("unknown search provider %q", name)
		}
	}
	return nil
}

func validateSensitivityConfig(pc PolicyConfig) (map[string]int, error) {
	ranks := make(map[string]int, len(pc.SensitivityLevels))
	for i, raw := range pc.SensitivityLevels {
		lvl := strings.ToLower(strings.TrimSpace(raw))
		if lvl == "" {
			return nil, errors.New("sensitivity_levels cannot contain empty entries")
		}
		if _, dup := ranks[lvl]; dup {
			return nil, fmt.Errorf("duplicate sensitivity level %q", lvl)
		}
		ranks[lvl] = i
	}
	if err := validateSensitivityPair("global", pc.DefaultSensitivity, pc.MaxSensitivity, ranks, pc.DefaultSensitivity != ""); err != nil {
		return nil, err
	}
	globalHasDefault := strings.TrimSpace(pc.DefaultSensitivity) != ""
	for i, r := range pc.Rules {
		ctxName := fmt.Sprintf("rules[%d]", i)
		if err := validateSensitivityPair(ctxName, r.DefaultSensitivity, r.MaxSensitivity, ranks, globalHasDefault); err != nil {
			return nil, err
		}
	}
	return ranks, nil
}

func validateSensitivityPair(label, defSens, maxSens string, ranks map[string]int, hasInheritedDefault bool) error {
	defNorm := strings.ToLower(strings.TrimSpace(defSens))
	maxNorm := strings.ToLower(strings.TrimSpace(maxSens))
	if defNorm != "" {
		if _, ok := ranks[defNorm]; !ok {
			return fmt.Errorf("%s: default_sensitivity %q not in sensitivity_levels", label, defSens)
		}
	}
	if maxNorm == "" {
		return nil
	}
	if _, ok := ranks[maxNorm]; !ok {
		return fmt.Errorf("%s: max_sensitivity %q not in sensitivity_levels", label, maxSens)
	}
	if defNorm == "" && !hasInheritedDefault {
		return fmt.Errorf("%s: max_sensitivity requires default_sensitivity to be configured", label)
	}
	return nil
}

func clonePtr[T any](v *T) *T {
	if v == nil {
		return nil
	}
	cp := *v
	return &cp
}
