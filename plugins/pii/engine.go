package pii

import (
	"regexp"
	"unicode/utf8"

	re2 "github.com/wasilibs/go-re2"
)

// re2MinBytes is the input size where RE2 starts to win. Below it, copying the
// input into RE2's WebAssembly memory costs more than stdlib's matcher.
const re2MinBytes = 2048

// regex is a pattern compiled for both engines. Long inputs run on RE2, whose
// DFA is many times faster than stdlib's NFA on long prompts; short ones stay
// on regexp. Invalid UTF-8 always stays on regexp: RE2 stops matching at the
// first invalid byte, which would let later values through. FuzzRegexEngines
// checks that both engines report the same matches for every pattern.
type regex struct {
	std *regexp.Regexp
	re2 *re2.Regexp
}

// regexes lists every pattern built by mustRegex, for FuzzRegexEngines.
var regexes []*regex

func mustRegex(expr string) *regex {
	r := newRegex(expr)
	regexes = append(regexes, r)
	return r
}

func newRegex(expr string) *regex {
	return &regex{std: regexp.MustCompile(expr), re2: re2.MustCompile(expr)}
}

func useRE2(s string) bool { return len(s) >= re2MinBytes && utf8.ValidString(s) }

func (r *regex) MatchString(s string) bool {
	if useRE2(s) {
		return r.re2.MatchString(s)
	}
	return r.std.MatchString(s)
}

func (r *regex) FindAllString(s string, n int) []string {
	if useRE2(s) {
		return r.re2.FindAllString(s, n)
	}
	return r.std.FindAllString(s, n)
}

func (r *regex) FindAllStringIndex(s string, n int) [][]int {
	if useRE2(s) {
		return r.re2.FindAllStringIndex(s, n)
	}
	return r.std.FindAllStringIndex(s, n)
}

func (r *regex) FindAllStringSubmatchIndex(s string, n int) [][]int {
	if useRE2(s) {
		return r.re2.FindAllStringSubmatchIndex(s, n)
	}
	return r.std.FindAllStringSubmatchIndex(s, n)
}
