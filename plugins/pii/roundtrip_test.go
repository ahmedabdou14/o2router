package pii

import (
	"context"
	"encoding/json"
	"log/slog"
	"reflect"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/maximhq/bifrost/core/schemas"
)

func roundTripPlugin(tb testing.TB) *Plugin {
	tb.Helper()
	p, err := newPlugin(Config{SecretScanner: true}, resolveConfiguredEntities(nil, DefaultRegexEntities, true), NewRegexAnalyzer(), nil, slog.New(slog.DiscardHandler))
	if err != nil {
		tb.Fatal(err)
	}
	return p
}

func maskForTest(t *testing.T, p *Plugin, text string, isJSON bool) (*Masking, string) {
	t.Helper()
	m := newMasking("t", ModeMaskRestore, p.entities)
	masked := text
	if err := p.maskRequestParts(context.Background(), m, []textPart{{text: &masked, json: isJSON}}); err != nil {
		t.Fatalf("mask: %v", err)
	}
	m.streaming = true
	return m, masked
}

// streamBack sends answer through Restore as chat stream deltas cut by cuts,
// as content or as one tool call's arguments, and joins what comes out.
func streamBack(m *Masking, answer string, cuts []byte, tool bool) string {
	var out strings.Builder
	for i := 0; len(answer) > 0; i++ {
		n := len(answer)
		if i < len(cuts) {
			n = min(n, int(cuts[i])%24+1)
		}
		piece := answer[:n]
		answer = answer[n:]
		final := answer == ""
		delta := &schemas.ChatStreamResponseChoiceDelta{}
		if tool {
			delta.ToolCalls = []schemas.ChatAssistantMessageToolCall{{Function: schemas.ChatAssistantMessageToolCallFunction{Arguments: piece}}}
		} else {
			delta.Content = &piece
		}
		choice := schemas.BifrostResponseChoice{ChatStreamResponseChoice: &schemas.ChatStreamResponseChoice{Delta: delta}}
		if final {
			choice.FinishReason = new("stop")
		}
		resp := m.Restore(&schemas.BifrostResponse{ChatResponse: &schemas.BifrostChatResponse{Choices: []schemas.BifrostResponseChoice{choice}}}, final)
		d := resp.ChatResponse.Choices[0].Delta
		if d.Content != nil {
			out.WriteString(*d.Content)
		}
		for _, tc := range d.ToolCalls {
			out.WriteString(tc.Function.Arguments)
		}
	}
	return out.String()
}

// FuzzMaskRestoreRoundTrip masks a prompt, has the model echo it back cut into
// arbitrary stream deltas (as text and as JSON tool arguments), and checks the
// caller gets exactly the original back.
func FuzzMaskRestoreRoundTrip(f *testing.F) {
	f.Add("Mail alice@example.com or call +974 5512 3456 about card ٤١١١ ١١١١ ١١١١ ١١١١.", []byte{3, 7, 1, 250, 9})
	f.Add("Caller wrote <EMAIL_ADDRESS_1> and bob@example.org, SSN 123-45-6789, token=9fK2mP8xQ4wL7vN1zR5tY3bC", []byte{16, 1, 1})
	f.Add("رقم الهوية ١٠٢٣٤٥٦٧٨٩ و784-1990-1234567-6 \"quoted\" \\ back slash", []byte{2})
	p := roundTripPlugin(f)
	f.Fuzz(func(t *testing.T, text string, cuts []byte) {
		if !utf8.ValidString(text) || strings.TrimSpace(text) == "" {
			return
		}
		m, masked := maskForTest(t, p, text, false)
		if got := streamBack(m, masked, cuts, false); got != text {
			t.Fatalf("content round trip:\n got %q\nwant %q\nmasked %q", got, text, masked)
		}

		want, err := encodeJSON(map[string]any{"v": text})
		if err != nil {
			t.Fatal(err)
		}
		answer, err := encodeJSON(map[string]any{"v": masked})
		if err != nil {
			t.Fatal(err)
		}
		if got := streamBack(m, answer, cuts, true); got != want {
			t.Fatalf("tool argument round trip:\n got %q\nwant %q", got, want)
		}
	})
}

// FuzzMaskRestoreJSONPart masks a JSON tool result structurally and checks
// that restoring the masked JSON yields the same value.
func FuzzMaskRestoreJSONPart(f *testing.F) {
	f.Add("alice@example.com", "card 4111 1111 1111 1111")
	f.Add("<EMAIL_ADDRESS_1>", "١٢٣-٤٥-٦٧٨٩")
	p := roundTripPlugin(f)
	f.Fuzz(func(t *testing.T, a, b string) {
		if !utf8.ValidString(a) || !utf8.ValidString(b) {
			return
		}
		original := map[string]any{"a": a, "list": []any{b, a}, b: "key"}
		text, err := encodeJSON(original)
		if err != nil {
			t.Fatal(err)
		}
		m, masked := maskForTest(t, p, text, true)
		if !json.Valid([]byte(masked)) {
			t.Fatalf("masked JSON is invalid: %q", masked)
		}
		restored := masked
		if m.inJSON != nil {
			restored = m.inJSON.Replace(masked)
		}
		var got any
		if err := json.Unmarshal([]byte(restored), &got); err != nil {
			t.Fatalf("restored JSON: %v", err)
		}
		var want any
		_ = json.Unmarshal([]byte(text), &want)
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("JSON round trip:\n got %#v\nwant %#v", got, want)
		}
	})
}
