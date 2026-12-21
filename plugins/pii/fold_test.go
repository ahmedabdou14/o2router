package pii

import (
	"testing"
	"unicode"
	"unicode/utf8"
)

// foldRune's digit value relies on every decimal digit set being a run of ten.
func TestFoldRanges_DigitRunsOfTen(t *testing.T) {
	t.Parallel()
	check := func(lo, hi, stride uint32) {
		if stride != 1 || (hi-lo+1)%10 != 0 {
			t.Errorf("Nd range %#x-%#x stride %d is not whole runs of ten", lo, hi, stride)
		}
	}
	for _, r := range unicode.Nd.R16 {
		check(uint32(r.Lo), uint32(r.Hi), uint32(r.Stride))
	}
	for _, r := range unicode.Nd.R32 {
		check(r.Lo, r.Hi, r.Stride)
	}
	for r, want := range map[rune]rune{
		'٠': '0', '٩': '9', '۷': '7', '９': '9', '७': '7', '\U0001D7D8': '0', '\U0001D7FF': '9',
		'\u00a0': ' ', '\u3000': ' ', '\u2013': '-', '－': '-', 'Ａ': 'A', '＠': '@',
		'\U000E0041': 'A', '\u200b': -1, '\u202e': -1, '\U000E007F': -1,
	} {
		if got, ok := foldRune(r); !ok || got != want {
			t.Errorf("foldRune(%U) = %q, %t; want %q", r, got, ok, want)
		}
	}
	for _, r := range []rune{'a', 'é', 'ب', '中', '\U0001F600'} {
		if _, ok := foldRune(r); ok {
			t.Errorf("foldRune(%U) folded a plain letter", r)
		}
	}
}

// FuzzFoldText checks that the offset map is exact: each folded rune maps back
// to original bytes that fold to exactly that rune.
func FuzzFoldText(f *testing.F) {
	for _, s := range []string{
		"", "plain ascii", "٤١١١ ١١١١", "４１１１－１１１１", "\u200b\u200b4\u200b", "a\u00a0b\u2013c",
		"مرحبا ١٢٣", "\U000E0041\U000E0042", "\xff٤", "é中\U0001F600٣",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		folded, m := foldText(s)
		if m == nil {
			if folded != s {
				t.Fatalf("no map but folded %q to %q", s, folded)
			}
			return
		}
		if !utf8.ValidString(folded) {
			t.Fatalf("folded %q to invalid UTF-8", s)
		}
		if got := m.orig(len(folded)); got != len(s) {
			t.Fatalf("end maps to %d, want %d", got, len(s))
		}
		if f, _ := foldText(s[:m.orig(0)]); f != "" {
			t.Fatalf("bytes before the first folded rune fold to %q", f)
		}
		for p := 0; p < len(folded); {
			_, size := utf8.DecodeRuneInString(folded[p:])
			q := p + size
			from, to := m.orig(p), m.orig(q)
			if from >= to || !utf8.RuneStart(s[from]) || (to < len(s) && !utf8.RuneStart(s[to])) {
				t.Fatalf("rune %q at %d maps to bad range %d-%d of %q", folded[p:q], p, from, to, s)
			}
			if f, _ := foldText(s[from:to]); f != folded[p:q] {
				t.Fatalf("original %q folds to %q, want %q", s[from:to], f, folded[p:q])
			}
			p = q
		}
	})
}

// TestDecodeJSONPart_StrictValues pins which tool argument texts are masked
// structurally: exactly one RFC 7493 value.
func TestDecodeJSONPart_StrictValues(t *testing.T) {
	t.Parallel()
	cases := []struct {
		text string
		want bool
	}{
		{`{"a":"x","b":[1,{"c":null}]}`, true},
		{" \n{\"a\":1}\t", true},
		{`"just a string"`, true},
		{`1e400`, true},
		{`{"a":1,"a":2}`, false},
		{`{"a":1,"a":2}`, false},
		{`{"x":{"a":1,"a":2}}`, false},
		{`[{"a":1},{"a":1,"a":3}]`, false},
		{`{"a":1}{"b":2}`, false},
		{`{"a":1} x`, false},
		{`[1,]`, false},
		{"", false},
		{"   ", false},
		{"\"\xff\"", false},
		{`"\ud800"`, false},
		{`"\udc00\ud800"`, false},
	}
	for _, tc := range cases {
		text := tc.text
		if _, got := decodeJSONPart(textPart{text: &text, json: true}); got != tc.want {
			t.Errorf("decodeJSONPart(%q) = %t, want %t", tc.text, got, tc.want)
		}
	}
}
