package pii

import (
	"regexp"
	"strings"
	"sync"

	"github.com/wasilibs/go-re2/experimental"
)

//go:generate go run ./internal/secretrulegen -o secretrules_gen.go

// tokenRule is a provider token format imported from Betterleaks. Every match
// starts with prefix, so a text without it is skipped before the regex runs.
type tokenRule struct {
	id     string
	prefix string
	regex  string
}

type compiledTokenRule struct {
	prefix string
	re     *regex
}

// compiledTokenRules compiles tokenRules on first use, so processes that never
// scan for provider keys skip the compile cost.
var compiledTokenRules = sync.OnceValue(func() []compiledTokenRule {
	out := make([]compiledTokenRule, len(tokenRules))
	for i, r := range tokenRules {
		out[i] = compiledTokenRule{prefix: r.prefix, re: newRegex(r.regex)}
	}
	return out
})

// tokenPrefixSet matches every rule's prefix at once; pattern i is rule i.
var tokenPrefixSet = sync.OnceValue(func() *experimental.Set {
	prefixes := make([]string, len(tokenRules))
	for i, r := range tokenRules {
		prefixes[i] = regexp.QuoteMeta(r.prefix)
	}
	set, err := experimental.CompileSet(prefixes)
	if err != nil {
		panic("pii: compile token prefix set: " + err.Error())
	}
	return set
})

// presentTokenRules returns the rules whose prefix occurs in text. A long
// text is checked in one RE2 set pass rather than one search per rule; if the
// set cannot evaluate, every rule is checked one by one.
func presentTokenRules(text string) []compiledTokenRule {
	rules := compiledTokenRules()
	var out []compiledTokenRule
	if useRE2(text) {
		if hits, err := tokenPrefixSet().FindAllStringWithError(text, -1); err == nil {
			for _, i := range hits {
				out = append(out, rules[i])
			}
			return out
		}
	}
	for _, r := range rules {
		if strings.Contains(text, r.prefix) {
			out = append(out, r)
		}
	}
	return out
}

// appendTokenSpans masks each rule's secret: its first non-empty capture
// group, as in Betterleaks, or the whole match when it has none.
func appendTokenSpans(spans []Span, text string) []Span {
	for _, r := range presentTokenRules(text) {
		for _, m := range r.re.FindAllStringSubmatchIndex(text, -1) {
			start, end := m[0], m[1]
			for g := 2; g+1 < len(m); g += 2 {
				if m[g] >= 0 && m[g+1] > m[g] {
					start, end = m[g], m[g+1]
					break
				}
			}
			if isPlaceholderSecret(text[start:end]) {
				continue
			}
			spans = append(spans, Span{Entity: EntityProviderAPIKey, Start: start, End: end, Score: 0.99})
		}
	}
	return spans
}
