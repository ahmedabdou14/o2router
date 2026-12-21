package pii

import (
	"context"
	"net/netip"
	"slices"
	"strings"
)

type regexRule struct {
	entity   Entity
	pattern  *regex
	score    float64
	validate func(match string) bool
}

var builtinRegexRules = []regexRule{
	{
		entity:  EntityEmail,
		pattern: mustRegex(`\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b`),
		score:   0.95,
	},
	{
		entity:  EntityJWTToken,
		pattern: mustRegex(`\beyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\b`),
		score:   0.99,
	},
	{
		entity:  EntityAWSAccessKey,
		pattern: mustRegex(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`),
		score:   0.99,
	},
	{
		entity:   EntityAPIKey,
		pattern:  mustRegex(`\b(?:sk-(?:proj-|ant-api\d+-|live_|test_)?[A-Za-z0-9_\-]{20,}|gh[po]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|xox[baprs]-[A-Za-z0-9\-]{16,})\b`),
		score:    0.98,
		validate: validTokenSecret,
	},
	{
		entity:   EntityIBAN,
		pattern:  mustRegex(`\b[A-Z]{2}[0-9]{2}(?:[ ]?[A-Z0-9]{4}){2,7}(?:[ ]?[A-Z0-9]{1,4})?\b`),
		score:    0.92,
		validate: validIBAN,
	},
	{
		entity:   EntityCreditCard,
		pattern:  mustRegex(`\b(?:\d[ -]*?){13,19}\b`),
		score:    0.90,
		validate: validLuhnCard,
	},
	{
		entity:  EntitySSN,
		pattern: mustRegex(`\b[0-9]{3}-[0-9]{2}-[0-9]{4}\b`),
		score:   0.90,
		validate: func(s string) bool {
			return !strings.HasPrefix(s, "000") && !strings.HasPrefix(s, "666") && !strings.HasPrefix(s, "9")
		},
	},
	{
		entity:  EntityIPAddress,
		pattern: mustRegex(`\b(?:\d{1,3}\.){3}\d{1,3}\b`),
		score:   0.85,
		validate: func(s string) bool {
			addr, err := netip.ParseAddr(s)
			return err == nil && addr.Is4()
		},
	},
	{
		entity:  EntityPhone,
		pattern: mustRegex(`(?:\+\d{1,3}[\s.-]?)?(?:\(\d{2,4}\)[\s.-]?|\d{2,4}[\s.-])\d{3,4}[\s.-]\d{3,4}\b`),
		score:   0.75,
		validate: func(s string) bool {
			digits := countDigits(s)
			return digits >= 10 && digits <= 15
		},
	},
}

// RegexAnalyzer is a zero-dependency in-process PII and secrets analyzer using
// compiled regular expressions plus Luhn (credit card), IBAN mod-97, and IPv4
// validators. It scans a folded copy of each text (see foldText).
type RegexAnalyzer struct {
	rules []regexRule
}

// NewRegexAnalyzer constructs a RegexAnalyzer with the built-in PII and secret rules.
func NewRegexAnalyzer() *RegexAnalyzer {
	return &RegexAnalyzer{rules: builtinRegexRules}
}

const (
	backendRegex    = "regex"
	backendPresidio = "presidio"
)

func (a *RegexAnalyzer) Name() string { return backendRegex }

func (a *RegexAnalyzer) Analyze(_ context.Context, _ string, texts []string, entities []Entity) ([][]Span, error) {
	out := make([][]Span, len(texts))
	for i, text := range texts {
		folded, fm := foldText(text)
		spans := a.scan(folded, entities)
		if fm != nil {
			for j := range spans {
				spans[j] = fm.span(spans[j])
			}
		}
		out[i] = resolveSpans(spans)
	}
	return out, nil
}

func (a *RegexAnalyzer) scan(text string, entities []Entity) []Span {
	var spans []Span
	for _, rule := range a.rules {
		if len(entities) > 0 && !slices.Contains(entities, rule.entity) {
			continue
		}
		for _, idx := range rule.pattern.FindAllStringIndex(text, -1) {
			if rule.validate != nil && !rule.validate(text[idx[0]:idx[1]]) {
				continue
			}
			spans = append(spans, Span{
				Entity: rule.entity,
				Start:  idx[0],
				End:    idx[1],
				Score:  rule.score,
			})
		}
	}
	return append(spans, scanSecretSpans(text, entities)...)
}

func countDigits(s string) int {
	n := 0
	for i := range len(s) {
		if s[i] >= '0' && s[i] <= '9' {
			n++
		}
	}
	return n
}

func validLuhnCard(s string) bool {
	var digits []int
	for i := range len(s) {
		c := s[i]
		if c >= '0' && c <= '9' {
			digits = append(digits, int(c-'0'))
		} else if c != ' ' && c != '-' {
			return false
		}
	}
	if len(digits) < 13 || len(digits) > 19 {
		return false
	}
	sum := 0
	alt := false
	for _, d := range slices.Backward(digits) {
		if alt {
			d *= 2
			if d > 9 {
				d -= 9
			}
		}
		sum += d
		alt = !alt
	}
	return sum%10 == 0
}

func validIBAN(s string) bool {
	compact := strings.ReplaceAll(s, " ", "")
	if len(compact) < 15 || len(compact) > 34 {
		return false
	}
	rearranged := compact[4:] + compact[:4]
	rem := 0
	for i := range len(rearranged) {
		c := rearranged[i]
		switch {
		case c >= '0' && c <= '9':
			rem = (rem*10 + int(c-'0')) % 97
		case c >= 'A' && c <= 'Z':
			val := int(c-'A') + 10
			rem = (rem*100 + val) % 97
		default:
			return false
		}
	}
	return rem == 1
}
