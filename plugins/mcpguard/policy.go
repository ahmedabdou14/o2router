package mcpguard

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/url"
	"path"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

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
	return tp.evalRules(
		id,
		func(r compiledRule) bool { return r.denies(clientName, bareTool, rawTool, includeTools) },
		func(r compiledRule) bool { return r.hasAllowlist(includeTools) },
		func(r compiledRule) bool { return r.allows(clientName, bareTool, rawTool, includeTools) },
	)
}

// mayAllowClient checks whether any tool on clientName could pass tp for id.
// Code mode dials before the nested tool hook runs, so this refuses denied
// clients before STS exchange while leaving exact tool rules to PreMCPHook.
func (tp *toolPolicy) mayAllowClient(id identity.Info, clientName string) toolDecision {
	return tp.evalRules(
		id,
		func(r compiledRule) bool { return r.deniesAllToolsOnClient(clientName) },
		func(r compiledRule) bool { return r.hasAllowlist(true) },
		func(r compiledRule) bool { return r.mayAllowClient(clientName) },
	)
}

func (tp *toolPolicy) evalRules(
	id identity.Info,
	denies func(compiledRule) bool,
	hasAllow func(compiledRule) bool,
	allows func(compiledRule) bool,
) toolDecision {
	var (
		denied, hasAllowlist, allowed         bool
		denyScope, allowlistScope, allowScope string
		denySpec, allowlistSpec, allowSpec    int
	)
	for _, r := range tp.rules {
		if !r.matchesIdentity(id) {
			continue
		}
		if denies(r) && (!denied || r.specificity > denySpec) {
			denied, denyScope, denySpec = true, r.scope, r.specificity
		}
		if !hasAllow(r) {
			continue
		}
		if !hasAllowlist || r.specificity > allowlistSpec {
			hasAllowlist, allowlistScope, allowlistSpec = true, r.scope, r.specificity
		}
		if allows(r) && (!allowed || r.specificity > allowSpec) {
			allowed, allowScope, allowSpec = true, r.scope, r.specificity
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

func isCodeModeMetaTool(name string) bool {
	switch name {
	case "listToolFiles", "readToolFile", "getToolDocs", "executeToolCode":
		return true
	default:
		return false
	}
}

type globTokenKind uint8

const (
	globStar globTokenKind = iota
	globByte
	globQuestion
	globClass
)

type runeRange struct{ lo, hi rune }

type globToken struct {
	kind        globTokenKind
	b           byte
	negated     bool
	ranges      []runeRange
	minRejWidth uint8 // smallest UTF-8 byte width (1..4) of a rejected non-'/' scalar, or 5 if none
}

func (t globToken) matchPrefixStep(prefix string, j int) (int, bool) {
	if j >= len(prefix) {
		return 0, false
	}
	switch t.kind {
	case globStar:
		return 0, false
	case globByte:
		if prefix[j] == t.b {
			return j + 1, true
		}
	case globQuestion:
		if prefix[j] != '/' {
			_, sz := utf8.DecodeRuneInString(prefix[j:])
			return j + sz, true
		}
	case globClass:
		r, sz := utf8.DecodeRuneInString(prefix[j:])
		matched := false
		for _, rr := range t.ranges {
			if rr.lo <= r && r <= rr.hi {
				matched = true
				break
			}
		}
		if matched != t.negated {
			return j + sz, true
		}
	}
	return 0, false
}

func parseGlobTokens(pattern string) ([]globToken, bool) {
	if _, err := path.Match(pattern, ""); err != nil {
		return nil, false
	}
	tokens := make([]globToken, 0, len(pattern))
	for i := 0; i < len(pattern); {
		switch pattern[i] {
		case '*':
			for i < len(pattern) && pattern[i] == '*' {
				i++
			}
			tokens = append(tokens, globToken{kind: globStar})
		case '?':
			tokens = append(tokens, globToken{kind: globQuestion, minRejWidth: 5})
			i++
		case '\\':
			if i+1 >= len(pattern) {
				return nil, false
			}
			tokens = append(tokens, globToken{kind: globByte, b: pattern[i+1], minRejWidth: 1})
			i += 2
		case '[':
			tok, next, ok := parseGlobClass(pattern, i+1)
			if !ok {
				return nil, false
			}
			tokens = append(tokens, tok)
			i = next
		default:
			tokens = append(tokens, globToken{kind: globByte, b: pattern[i], minRejWidth: 1})
			i++
		}
	}
	return tokens, true
}

func parseGlobClass(pattern string, start int) (globToken, int, bool) {
	i := start
	negated := false
	if i < len(pattern) && pattern[i] == '^' {
		negated = true
		i++
	}
	var ranges []runeRange
	for {
		if i < len(pattern) && pattern[i] == ']' && len(ranges) > 0 {
			i++
			break
		}
		lo, rest, ok := parseGlobClassEsc(pattern[i:])
		if !ok {
			return globToken{}, 0, false
		}
		hi := lo
		if len(rest) > 0 && rest[0] == '-' {
			hi, rest, ok = parseGlobClassEsc(rest[1:])
			if !ok {
				return globToken{}, 0, false
			}
		}
		ranges = append(ranges, runeRange{lo: lo, hi: hi})
		i = len(pattern) - len(rest)
	}
	return globToken{
		kind:        globClass,
		negated:     negated,
		ranges:      ranges,
		minRejWidth: classMinRejectedUTF8Width(negated, ranges),
	}, i, true
}

func parseGlobClassEsc(s string) (rune, string, bool) {
	if len(s) == 0 || s[0] == '-' || s[0] == ']' {
		return 0, "", false
	}
	if s[0] == '\\' {
		s = s[1:]
		if len(s) == 0 {
			return 0, "", false
		}
	}
	r, n := utf8.DecodeRuneInString(s)
	if r == utf8.RuneError && n == 1 {
		return 0, "", false
	}
	rest := s[n:]
	if len(rest) == 0 {
		return 0, "", false
	}
	return r, rest, true
}

func rangeHitsBand(r runeRange, lo, hi rune) bool {
	return r.lo <= hi && r.hi >= lo
}

func rejectedRangeMinWidth(r runeRange) uint8 {
	if r.lo > r.hi {
		return 5
	}
	if rangeHitsBand(r, 0, '/'-1) || rangeHitsBand(r, '/'+1, 0x7F) || rangeHitsBand(r, utf8.RuneError, utf8.RuneError) {
		return 1
	}
	if rangeHitsBand(r, 0x80, 0x7FF) {
		return 2
	}
	if rangeHitsBand(r, 0x800, 0xD7FF) || rangeHitsBand(r, 0xE000, utf8.RuneError-1) || rangeHitsBand(r, utf8.RuneError+1, 0xFFFF) {
		return 3
	}
	if rangeHitsBand(r, 0x10000, utf8.MaxRune) {
		return 4
	}
	return 5
}

// classMinRejectedUTF8Width returns the smallest UTF-8 byte width (1..4) of any
// valid non-'/' scalar rejected by the class, or 5 when all match. Rejecting
// U+FFFD returns 1 because path.Match decodes any resync continuation byte as U+FFFD.
func classMinRejectedUTF8Width(negated bool, ranges []runeRange) uint8 {
	if negated {
		minW := uint8(5)
		for _, r := range ranges {
			minW = min(minW, rejectedRangeMinWidth(r))
		}
		return minW
	}
	ivs := make([]runeRange, 0, len(ranges)+2)
	for _, r := range ranges {
		if r.lo <= r.hi {
			ivs = append(ivs, r)
		}
	}
	ivs = append(ivs, runeRange{lo: '/', hi: '/'}, runeRange{lo: 0xD800, hi: 0xDFFF})
	slices.SortFunc(ivs, func(a, b runeRange) int {
		if c := cmp.Compare(a.lo, b.lo); c != 0 {
			return c
		}
		return cmp.Compare(a.hi, b.hi)
	})
	minW := uint8(5)
	next := rune(0)
	for _, iv := range ivs {
		if iv.lo > next {
			minW = min(minW, rejectedRangeMinWidth(runeRange{lo: next, hi: iv.lo - 1}))
		}
		if iv.hi+1 > next {
			next = iv.hi + 1
		}
	}
	if next <= utf8.MaxRune {
		minW = min(minW, rejectedRangeMinWidth(runeRange{lo: next, hi: utf8.MaxRune}))
	}
	return minW
}

type globChunk struct {
	star   bool
	tokens []globToken
}

func parseGlobChunks(pattern string) ([]globChunk, bool) {
	tokens, ok := parseGlobTokens(pattern)
	if !ok {
		return nil, false
	}
	var chunks []globChunk
	for i := 0; i < len(tokens); {
		star := false
		if tokens[i].kind == globStar {
			star = true
			i++
		}
		start := i
		for i < len(tokens) && tokens[i].kind != globStar {
			i++
		}
		chunks = append(chunks, globChunk{
			star:   star,
			tokens: tokens[start:i],
		})
	}
	return chunks, true
}

func finalStarChunkMatchesAll(tokens []globToken) bool {
	for j, tok := range tokens {
		// Under path.Match, a leading '*' may resync onto the w-1 continuation
		// bytes of a rejected w-byte UTF-8 rune, covering tokens[0..j] iff j+2 <= w.
		if tok.minRejWidth < 5 && int(tok.minRejWidth) < j+2 {
			return false
		}
	}
	return true
}

// matchGlobChunk matches tokens sequentially against s[0:]. When ok is true and
// leftover is empty, tokens fit inside s[:consumed]. When ok is true and
// leftover is non-empty, tokens matched all of s and leftover spills past s.
func matchGlobChunk(tokens []globToken, s string) (int, []globToken, bool) {
	pos := 0
	for i, tok := range tokens {
		if pos >= len(s) {
			return pos, tokens[i:], true
		}
		nextPos, matched := tok.matchPrefixStep(s, pos)
		if !matched {
			return 0, nil, false
		}
		pos = nextPos
	}
	return pos, nil, true
}

// maxDecodeSteps returns the maximum number of utf8.DecodeRuneInString steps
// reachable from any byte suffix rem[i:] (0 <= i <= len(rem)), matching how
// path.Match's star loop can resume on continuation bytes of multibyte runes.
func maxDecodeSteps(rem string) int {
	n := len(rem)
	steps := make([]int, n+1)
	best := 0
	for i := n - 1; i >= 0; i-- {
		_, sz := utf8.DecodeRuneInString(rem[i:])
		steps[i] = 1 + steps[i+sz]
		if steps[i] > best {
			best = steps[i]
		}
	}
	return best
}

// globMatchesAllWithPrefix reports whether path.Match(pattern, prefix+tool) is
// true for every non-empty tool name containing no '/', mirroring path.Match's
// leftmost-commit chunk semantics without backtracking across chunks.
func globMatchesAllWithPrefix(pattern, prefix string) bool {
	chunks, ok := parseGlobChunks(pattern)
	if !ok || len(chunks) == 0 {
		return false
	}
	rem := prefix
	for ci, ch := range chunks {
		if ci == len(chunks)-1 {
			if !ch.star || strings.ContainsRune(rem, '/') {
				return false
			}
			if len(ch.tokens) == 0 {
				return true
			}
			return finalStarChunkMatchesAll(ch.tokens) && len(ch.tokens) <= maxDecodeSteps(rem)+1
		}
		nextRem, done, matched := advanceGlobChunk(ch, rem, chunks[ci+1:])
		if !matched {
			return false
		}
		if done {
			return true
		}
		rem = nextRem
	}
	return false
}

func advanceGlobChunk(ch globChunk, rem string, rest []globChunk) (string, bool, bool) {
	canSpill := len(rest) == 1 && rest[0].star && len(rest[0].tokens) == 0
	limit := 0
	if ch.star {
		limit = strings.IndexByte(rem, '/')
		if limit < 0 {
			limit = len(rem)
		}
	}
	for off := 0; off <= limit; off++ {
		consumed, leftover, ok := matchGlobChunk(ch.tokens, rem[off:])
		if !ok {
			continue
		}
		if len(leftover) == 0 {
			return rem[off+consumed:], false, true
		}
		if canSpill {
			if len(leftover) == 1 && spillSingleMatchesAll(ch, leftover[0], !strings.ContainsRune(rem, '/')) {
				return "", true, true
			}
			continue
		}
		// If every leftover token can match some non-slash rune, a tool of
		// length len(leftover) matching those runes commits at this offset,
		// exhausts the string, and fails the non-empty remaining chunks.
		if tokensSatisfiableNonSlash(leftover) {
			return "", false, false
		}
	}
	return "", false, false
}

func tokensSatisfiableNonSlash(tokens []globToken) bool {
	for _, tok := range tokens {
		if !tok.matchesAnyNonSlash() {
			return false
		}
	}
	return true
}

// spillSingleMatchesAll reports whether a single leftover token spilling past
// rem into a non-empty tool T matches every valid UTF-8 T under trailing '*'.
// When ch.star is true and rem has no '/', any rune r of width w rejected by
// last still matches if ch.tokens all accept U+FFFD and fit in r's w-1
// continuation bytes.
func spillSingleMatchesAll(ch globChunk, last globToken, canResyncIntoTool bool) bool {
	if last.minRejWidth == 5 {
		return true
	}
	if !ch.star || !canResyncIntoTool || int(last.minRejWidth) < len(ch.tokens)+1 {
		return false
	}
	for _, tok := range ch.tokens {
		if tok.kind != globQuestion && tok.kind != globClass {
			return false
		}
		if _, ok := tok.matchPrefixStep("\uFFFD", 0); !ok {
			return false
		}
	}
	return true
}

func (t globToken) matchesAnyNonSlash() bool {
	switch t.kind {
	case globStar, globQuestion:
		return true
	case globByte:
		return t.b != '/'
	case globClass:
		if t.negated {
			return classMinRejectedUTF8Width(false, t.ranges) < 5
		}
		for _, r := range t.ranges {
			if r.lo <= r.hi && (r.lo != '/' || r.hi != '/') {
				return true
			}
		}
		return false
	}
	return false
}

func (r compiledRule) deniesAllToolsOnClient(clientName string) bool {
	if clientName != "" && matchesAnyPattern(r.denyClients, clientName) {
		return true
	}
	for _, p := range r.denyTools {
		if strings.Contains(p, "/") {
			if clientName == "" {
				continue
			}
			if globMatchesAllWithPrefix(p, clientName+"/") ||
				(strings.Contains(clientName, "/") && globMatchesAllWithPrefix(p, clientName+"-")) {
				return true
			}
			continue
		}
		if globMatchesAllWithPrefix(p, "") || (clientName != "" && globMatchesAllWithPrefix(p, clientName+"-")) {
			return true
		}
	}
	return false
}

func (r compiledRule) mayAllowClient(clientName string) bool {
	if len(r.allowClients) > 0 && (clientName == "" || !matchesAnyPattern(r.allowClients, clientName)) {
		return false
	}
	if len(r.allowTools) == 0 {
		return true
	}
	for _, p := range r.allowTools {
		prefix, _, hasSlash := strings.Cut(p, "/")
		if hasSlash {
			if matchGlob(prefix, clientName) {
				return true
			}
			continue
		}
		if !isCodeModeMetaTool(p) {
			return true
		}
	}
	return false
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
