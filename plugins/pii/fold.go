package pii

import (
	"cmp"
	"slices"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"
)

// The detectors match ASCII, but a model reads "٤١١١", "４１１１" and "4111"
// (with a no-break space or an en dash between groups) as the same number. So
// detection runs on a folded copy of the text: every decimal digit becomes its
// ASCII digit, Unicode spaces and dashes become ' ' and '-', fullwidth forms
// and tag characters become their ASCII letters, and other invisible format
// characters (zero-width spaces, bidi controls) are dropped. Spans found in the
// copy are mapped back to the original bytes, so masking and restore still
// replace exactly what the caller sent.

type foldKind uint8

const (
	foldDigit foldKind = iota
	foldSpace
	foldDash
	foldDrop
	foldShift
)

type foldRange struct {
	lo, hi rune
	kind   foldKind
	shift  rune
}

// shiftRanges are fullwidth ASCII and the tag characters, which map onto ASCII
// by a fixed offset.
var shiftRanges = []foldRange{
	{lo: 0xFF01, hi: 0xFF5E, kind: foldShift, shift: 0xFEE0},
	{lo: 0xE0020, hi: 0xE007E, kind: foldShift, shift: 0xE0000},
}

var foldRanges = buildFoldRanges()

func buildFoldRanges() []foldRange {
	out := slices.Clone(shiftRanges)
	add := func(t *unicode.RangeTable, kind foldKind) {
		each := func(lo, hi, stride rune) {
			if stride != 1 {
				for r := lo; r <= hi; r += stride {
					out = appendOutsideShift(out, foldRange{lo: r, hi: r, kind: kind})
				}
				return
			}
			out = appendOutsideShift(out, foldRange{lo: lo, hi: hi, kind: kind})
		}
		for _, r := range t.R16 {
			each(rune(r.Lo), rune(r.Hi), rune(r.Stride))
		}
		for _, r := range t.R32 {
			each(rune(r.Lo), rune(r.Hi), rune(r.Stride)) //nolint:gosec // Unicode tables hold code points below 0x110000
		}
	}
	add(unicode.Nd, foldDigit)
	add(unicode.Zs, foldSpace)
	add(unicode.Pd, foldDash)
	add(unicode.Cf, foldDrop)
	slices.SortFunc(out, func(a, b foldRange) int { return cmp.Compare(a.lo, b.lo) })
	return out
}

// appendOutsideShift appends the parts of fr that are not ASCII and not inside
// a shift range. General categories never overlap, so only the shift ranges can.
func appendOutsideShift(out []foldRange, fr foldRange) []foldRange {
	fr.lo = max(fr.lo, utf8.RuneSelf)
	if fr.lo > fr.hi {
		return out
	}
	for _, s := range shiftRanges {
		if fr.hi < s.lo || fr.lo > s.hi {
			continue
		}
		if fr.lo < s.lo {
			below := fr
			below.hi = s.lo - 1
			out = appendOutsideShift(out, below)
		}
		if fr.hi > s.hi {
			above := fr
			above.lo = s.hi + 1
			out = appendOutsideShift(out, above)
		}
		return out
	}
	return append(out, fr)
}

// foldRune returns the ASCII rune r folds to, -1 to drop r, and false when r
// stays as it is.
func foldRune(r rune) (rune, bool) {
	i, ok := slices.BinarySearchFunc(foldRanges, r, func(fr foldRange, r rune) int {
		switch {
		case r < fr.lo:
			return 1
		case r > fr.hi:
			return -1
		}
		return 0
	})
	if !ok {
		return 0, false
	}
	fr := foldRanges[i]
	switch fr.kind {
	case foldDigit:
		// Unicode encodes every decimal digit set as a run of ten from 0 to 9.
		return '0' + (r-fr.lo)%10, true
	case foldSpace:
		return ' ', true
	case foldDash:
		return '-', true
	case foldShift:
		return r - fr.shift, true
	case foldDrop:
	}
	return -1, true
}

type foldPoint struct{ folded, orig int }

// foldMap maps byte offsets in folded text back to the original. Each point
// starts a run where folded and original bytes correspond one to one.
type foldMap []foldPoint

func (m foldMap) orig(p int) int {
	i := sort.Search(len(m), func(i int) bool { return m[i].folded > p }) - 1
	return m[i].orig + p - m[i].folded
}

// span maps s from folded to original offsets. Every folded byte comes from a
// distinct original rune, so the mapped span stays non-empty and on rune
// boundaries.
func (m foldMap) span(s Span) Span {
	s.Start, s.End = m.orig(s.Start), m.orig(s.End)
	return s
}

// foldText returns the folded copy of s and its offset map, or s and nil when
// nothing folds. Invalid UTF-8 is never folded, since its rune boundaries are
// not stable.
func foldText(s string) (string, foldMap) {
	start := 0
	for start < len(s) && s[start] < utf8.RuneSelf {
		start++
	}
	if start == len(s) || !utf8.ValidString(s[start:]) {
		return s, nil
	}
	var b strings.Builder
	var m foldMap
	copied := 0
	for i := start; i < len(s); {
		if s[i] < utf8.RuneSelf {
			i++
			continue
		}
		r, size := utf8.DecodeRuneInString(s[i:])
		out, ok := foldRune(r)
		if !ok {
			i += size
			continue
		}
		if m == nil {
			b.Grow(len(s))
			m = foldMap{{}}
		}
		b.WriteString(s[copied:i])
		if out >= 0 {
			b.WriteRune(out)
		}
		i += size
		copied = i
		m = append(m, foldPoint{folded: b.Len(), orig: i})
	}
	if m == nil {
		return s, nil
	}
	b.WriteString(s[copied:])
	return b.String(), m
}
