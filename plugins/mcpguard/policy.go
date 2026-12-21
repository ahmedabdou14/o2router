package mcpguard

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"path"
	"strings"
	"time"

	"github.com/maximhq/bifrost/core/schemas"

	"github.com/ahmedabdou14/o2router/internal/egress"
	"github.com/ahmedabdou14/o2router/internal/identity"
)

const (
	defaultPolicyAllow = "allow"
	defaultPolicyDeny  = "deny"

	scopeGlobal   = "global"
	scopeCustomer = "customer"
	scopeTeam     = "team"
	scopeVK       = "vk"
	scopeUser     = "user"
)

var (
	errSSRFBlocked     = errors.New("mcp target blocked by ssrf policy")
	errRedirectBlocked = errors.New("mcp redirect blocked by policy")
)

// ssrfValidator adds mcpguard's scheme rules to the shared egress SSRF policy.
// Without allowed_cidrs, private, loopback, CGNAT and every special-use range
// are refused; denied_cidrs win over everything.
type ssrfValidator struct {
	allowHTTP bool
	policy    *egress.Policy
}

// relayEgress narrows the process egress options to the tenant policy. The
// proxy is dropped because a proxy resolves names itself, while the relay
// dials only the addresses it checked. Streamable HTTP may send response
// headers only when a tool finishes, so the header wait is tool_timeout.
func relayEgress(cfg Config, base egress.Options, dialTimeout, toolTimeout time.Duration) egress.Options {
	base.AllowPrivate = false
	base.AllowedHosts = cfg.AllowedHosts
	base.AllowCIDRs = cfg.AllowedCIDRs
	base.DenyCIDRs = cfg.DeniedCIDRs
	base.ProxyURL = ""
	base.DialTimeout = dialTimeout
	base.ResponseHeaderTimeout = toolTimeout
	return base
}

func newSSRFValidator(allowHTTP bool, opts egress.Options) (*ssrfValidator, error) {
	if err := egress.CheckTenantCIDRs(opts.AllowCIDRs); err != nil {
		return nil, fmt.Errorf("mcpguard: allowed_cidrs: %w", err)
	}
	pol, err := egress.NewPolicy(opts)
	if err != nil {
		return nil, fmt.Errorf("mcpguard: %w", err)
	}
	return &ssrfValidator{allowHTTP: allowHTTP, policy: pol}, nil
}

func (v *ssrfValidator) parseAndValidateURL(ctx context.Context, raw string) (*url.URL, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, fmt.Errorf("%w: empty connection URL", errSSRFBlocked)
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid URL", errSSRFBlocked)
	}
	if err := v.validateURL(ctx, u); err != nil {
		return nil, err
	}
	return u, nil
}

func (v *ssrfValidator) validateURL(ctx context.Context, u *url.URL) error {
	if u == nil || u.Opaque != "" {
		return fmt.Errorf("%w: malformed target URL", errSSRFBlocked)
	}
	scheme := strings.ToLower(u.Scheme)
	switch scheme {
	case "https":
	case "http":
		if !v.allowHTTP {
			return fmt.Errorf("%w: http scheme is not allowed (https required)", errSSRFBlocked)
		}
	default:
		return fmt.Errorf("%w: scheme %q is not allowed", errSSRFBlocked, scheme)
	}
	if u.Hostname() == "" {
		return fmt.Errorf("%w: target URL missing host", errSSRFBlocked)
	}
	_, err := v.policy.Resolve(ctx, u.Hostname())
	return err
}

// isBlocked reports whether err is a policy refusal rather than an upstream failure.
func isBlocked(err error) bool {
	return errors.Is(err, errSSRFBlocked) || errors.Is(err, egress.ErrBlocked)
}

type compiledRule struct {
	scope        string
	specificity  int
	id           string
	allowClients []string
	denyClients  []string
	allowTools   []string
	denyTools    []string
}

func (r compiledRule) matchesIdentity(id identity.Info) bool {
	if r.scope == scopeGlobal {
		return true
	}
	entityID := id.ScopeKey(r.scope)
	if entityID == "" {
		return false
	}
	return r.id == "*" || r.id == entityID
}

func (r compiledRule) hasAllowlist(includeTools bool) bool {
	if len(r.allowClients) > 0 {
		return true
	}
	return includeTools && len(r.allowTools) > 0
}

func (r compiledRule) denies(clientName, bareTool, rawTool string, includeTools bool) bool {
	if clientName != "" && matchesAnyPattern(r.denyClients, clientName) {
		return true
	}
	if !includeTools {
		return false
	}
	return matchesAnyToolPattern(r.denyTools, clientName, bareTool, rawTool)
}

func (r compiledRule) allows(clientName, bareTool, rawTool string, includeTools bool) bool {
	if !r.hasAllowlist(includeTools) {
		return false
	}
	if len(r.allowClients) > 0 {
		if clientName == "" || !matchesAnyPattern(r.allowClients, clientName) {
			return false
		}
	}
	if includeTools && len(r.allowTools) > 0 {
		if !matchesAnyToolPattern(r.allowTools, clientName, bareTool, rawTool) {
			return false
		}
	}
	return true
}

type toolPolicy struct {
	defaultAllow bool
	rules        []compiledRule
}

type toolDecision struct {
	allowed bool
	scope   string
}

func newToolPolicy(cfg Config) (*toolPolicy, error) {
	var defaultAllow bool
	switch strings.ToLower(strings.TrimSpace(cfg.DefaultToolPolicy)) {
	case "", defaultPolicyAllow:
		defaultAllow = true
	case defaultPolicyDeny:
		defaultAllow = false
	default:
		return nil, fmt.Errorf("mcpguard: unknown default_tool_policy %q (want allow or deny)", cfg.DefaultToolPolicy)
	}

	rules := make([]compiledRule, 0, len(cfg.Rules))
	for i, r := range cfg.Rules {
		cr, err := compileToolRule(r)
		if err != nil {
			return nil, fmt.Errorf("mcpguard: rule[%d]: %w", i, err)
		}
		rules = append(rules, cr)
	}
	return &toolPolicy{
		defaultAllow: defaultAllow,
		rules:        rules,
	}, nil
}

func compileToolRule(r ToolRule) (compiledRule, error) {
	scope, spec, err := normalizeScope(r.Scope)
	if err != nil {
		return compiledRule{}, err
	}
	id := strings.TrimSpace(r.ID)
	if scope != scopeGlobal && id == "" {
		return compiledRule{}, fmt.Errorf("scope %q requires a non-empty id (or \"*\")", scope)
	}
	if scope == scopeGlobal && id != "" && id != "*" && id != scopeGlobal {
		return compiledRule{}, fmt.Errorf("global scope rule cannot specify id %q", id)
	}

	allowClients, err := validatePatterns("allow_clients", r.AllowClients)
	if err != nil {
		return compiledRule{}, err
	}
	denyClients, err := validatePatterns("deny_clients", r.DenyClients)
	if err != nil {
		return compiledRule{}, err
	}
	allowTools, err := validatePatterns("allow_tools", r.AllowTools)
	if err != nil {
		return compiledRule{}, err
	}
	denyTools, err := validatePatterns("deny_tools", r.DenyTools)
	if err != nil {
		return compiledRule{}, err
	}

	return compiledRule{
		scope:        scope,
		specificity:  spec,
		id:           id,
		allowClients: allowClients,
		denyClients:  denyClients,
		allowTools:   allowTools,
		denyTools:    denyTools,
	}, nil
}

func normalizeScope(raw string) (string, int, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case scopeGlobal:
		return scopeGlobal, 1, nil
	case scopeCustomer, "tenant":
		return scopeCustomer, 2, nil
	case scopeTeam:
		return scopeTeam, 3, nil
	case scopeVK, "virtual_key", "key":
		return scopeVK, 4, nil
	case scopeUser:
		return scopeUser, 5, nil
	default:
		return "", 0, fmt.Errorf("unknown scope %q (want global, customer, team, vk, or user)", raw)
	}
}

func validatePatterns(field string, patterns []string) ([]string, error) {
	out := make([]string, 0, len(patterns))
	for _, raw := range patterns {
		p := strings.TrimSpace(raw)
		if p == "" {
			return nil, fmt.Errorf("%s pattern cannot be empty", field)
		}
		if _, err := path.Match(p, ""); err != nil {
			return nil, fmt.Errorf("invalid %s pattern %q: %w", field, raw, err)
		}
		out = append(out, p)
	}
	return out, nil
}

// evaluate enforces deny-precedence across every matching rule. If any matching
// rule declares an allowlist (AllowClients, or AllowTools when includeTools is
// true), at least one matching allowlist rule must permit the call; otherwise
// DefaultToolPolicy decides. Non-tool MCP requests pass includeTools=false so
// client rules still apply while tool-name rules are skipped.
func (tp *toolPolicy) evaluate(id identity.Info, clientName, bareTool, rawTool string, includeTools bool) toolDecision {
	var (
		denied         bool
		denyScope      string
		denySpec       int
		hasAllowlist   bool
		allowlistScope string
		allowlistSpec  int
		allowed        bool
		allowScope     string
		allowSpec      int
	)

	for _, r := range tp.rules {
		if !r.matchesIdentity(id) {
			continue
		}
		if r.denies(clientName, bareTool, rawTool, includeTools) && (!denied || r.specificity > denySpec) {
			denied = true
			denyScope = r.scope
			denySpec = r.specificity
		}
		if r.hasAllowlist(includeTools) {
			if !hasAllowlist || r.specificity > allowlistSpec {
				hasAllowlist = true
				allowlistScope = r.scope
				allowlistSpec = r.specificity
			}
			if r.allows(clientName, bareTool, rawTool, includeTools) && (!allowed || r.specificity > allowSpec) {
				allowed = true
				allowScope = r.scope
				allowSpec = r.specificity
			}
		}
	}

	if denied {
		return toolDecision{allowed: false, scope: denyScope}
	}
	if hasAllowlist {
		if allowed {
			return toolDecision{allowed: true, scope: allowScope}
		}
		return toolDecision{allowed: false, scope: allowlistScope}
	}
	return toolDecision{allowed: tp.defaultAllow, scope: "default"}
}

func matchesAnyPattern(patterns []string, value string) bool {
	for _, p := range patterns {
		if ok, err := path.Match(p, value); err == nil && ok {
			return true
		}
	}
	return false
}

func matchesAnyToolPattern(patterns []string, clientName, bareTool, rawTool string) bool {
	qualified := ""
	if clientName != "" && bareTool != "" {
		qualified = clientName + "/" + bareTool
	}
	for _, p := range patterns {
		if matchToolPattern(p, qualified, bareTool, rawTool) {
			return true
		}
	}
	return false
}

func matchToolPattern(pattern, qualified, bareTool, rawTool string) bool {
	if strings.Contains(pattern, "/") {
		return matchGlob(pattern, qualified) || (strings.Contains(rawTool, "/") && matchGlob(pattern, rawTool))
	}
	return matchGlob(pattern, bareTool) || (rawTool != bareTool && matchGlob(pattern, rawTool))
}

func matchGlob(pattern, value string) bool {
	if value == "" {
		return false
	}
	ok, err := path.Match(pattern, value)
	return err == nil && ok
}

func extractClientAndTool(req *schemas.BifrostMCPRequest) (clientName, bareTool, rawTool string) {
	if req == nil {
		return "", "", ""
	}
	clientName = strings.TrimSpace(req.ClientName)
	rawTool = strings.TrimSpace(req.GetToolName())
	bareTool = rawTool

	if clientName == "" {
		if c, t, ok := strings.Cut(rawTool, "/"); ok && c != "" && t != "" {
			clientName = c
			bareTool = t
		}
		return clientName, bareTool, rawTool
	}
	if stripped, ok := strings.CutPrefix(rawTool, clientName+"/"); ok && stripped != "" {
		bareTool = stripped
	} else if stripped, ok := strings.CutPrefix(rawTool, clientName+"-"); ok && stripped != "" {
		bareTool = stripped
	}
	return clientName, bareTool, rawTool
}
