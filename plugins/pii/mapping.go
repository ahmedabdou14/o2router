package pii

import (
	"cmp"
	"encoding/json"
	"slices"
	"strconv"
	"strings"
)

// resolveSpans merges overlapping spans so no slice of a sensitive value remains unmasked.
// On overlap, the higher-score (then longer) entity type wins.
func resolveSpans(spans []Span) []Span {
	if len(spans) <= 1 {
		return spans
	}
	slices.SortFunc(spans, func(a, b Span) int { return cmp.Compare(a.Start, b.Start) })
	out := make([]Span, 0, len(spans))
	for _, s := range spans {
		last := len(out) - 1
		if last < 0 || s.Start >= out[last].End {
			out = append(out, s)
			continue
		}
		merged := &out[last]
		if s.Score > merged.Score || (s.Score == merged.Score && s.End-s.Start > merged.End-merged.Start) {
			merged.Entity = s.Entity
			merged.Score = s.Score
		}
		merged.End = max(merged.End, s.End)
	}
	return out
}

var placeholderPattern = mustRegex(`<[A-Z0-9_]+_[1-9][0-9]*>`)

type mappedValue struct {
	entity Entity
	text   string
}

// mapping tracks per-request placeholders so identical values reuse the same token
// and never collide with placeholders already written by the caller.
type mapping struct {
	placeholders map[mappedValue]string
	last         map[Entity]int
	taken        map[string]bool
	order        []mappedValue
	held         []string
}

func newMapping() mapping {
	return mapping{
		placeholders: map[mappedValue]string{},
		last:         map[Entity]int{},
		taken:        map[string]bool{},
	}
}

func (m *mapping) noteTaken(text string) {
	if !strings.Contains(text, "<") {
		return
	}
	for _, p := range placeholderPattern.FindAllString(text, -1) {
		m.taken[p] = true
	}
}

func (m *mapping) placeholder(e Entity, text string) string {
	v := mappedValue{entity: e, text: text}
	if p, ok := m.placeholders[v]; ok {
		return p
	}
	var p string
	for {
		m.last[e]++
		p = "<" + string(e) + "_" + strconv.Itoa(m.last[e]) + ">"
		if !m.taken[p] {
			break
		}
	}
	m.placeholders[v] = p
	m.order = append(m.order, v)
	m.held = append(m.held, p)
	return p
}

func (m *mapping) replace(text string, spans []Span) string {
	if len(spans) == 0 {
		return text
	}
	var b strings.Builder
	b.Grow(len(text))
	at := 0
	for _, s := range spans {
		if s.Start < at || s.End > len(text) || s.Start >= s.End {
			continue
		}
		b.WriteString(text[at:s.Start])
		b.WriteString(m.placeholder(s.Entity, text[s.Start:s.End]))
		at = s.End
	}
	b.WriteString(text[at:])
	return b.String()
}

func (m *mapping) restorers() (plain, inJSON *strings.Replacer) {
	pairs := make([]string, 0, 2*len(m.order))
	escaped := make([]string, 0, 2*len(m.order))
	for _, v := range m.order {
		p := m.placeholders[v]
		pairs = append(pairs, p, v.text)
		escaped = append(escaped, p, jsonEscape(v.text))
	}
	return strings.NewReplacer(pairs...), strings.NewReplacer(escaped...)
}

func (m *mapping) restoreMaps() (plain, inJSON map[string]string) {
	plain = make(map[string]string, len(m.order))
	inJSON = make(map[string]string, len(m.order))
	for _, v := range m.order {
		p := m.placeholders[v]
		plain[p] = v.text
		inJSON[p] = jsonEscape(v.text)
	}
	return plain, inJSON
}

func jsonEscape(s string) string {
	out, _ := encodeJSON(s)
	return out[1 : len(out)-1]
}

func encodeJSON(v any) (string, error) {
	var b strings.Builder
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)
	if err := e.Encode(v); err != nil {
		return "", err
	}
	return strings.TrimSuffix(b.String(), "\n"), nil
}

// heldSuffix returns how many trailing bytes could be the prefix of one of this
// request's placeholders and must wait for the next stream delta.
func (m *mapping) heldSuffix(text string) int {
	i := strings.LastIndexByte(text, '<')
	if i < 0 {
		return 0
	}
	tail := text[i:]
	for _, p := range m.held {
		if len(tail) < len(p) && strings.HasPrefix(p, tail) {
			return len(tail)
		}
	}
	return 0
}
