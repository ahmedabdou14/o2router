package routing

import (
	"bytes"
	"context"
	"encoding/json/jsontext"
	"log/slog"
	"net/http"
	"strings"
	"testing"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/v2/bifrost-http/handlers"
	"github.com/tidwall/gjson"
)

// FuzzRoutingFieldsMatchBifrost checks that whenever routing accepts a body, it
// reads model the way Bifrost's own decoder does and leaves no models or
// provider member behind for Bifrost to pass upstream as an extra parameter.
func FuzzRoutingFieldsMatchBifrost(f *testing.F) {
	for _, seed := range []string{
		`{"model":"@preset/fast","messages":[{"role":"user","content":"hi"}]}`,
		`{"models":["openai/a","anthropic/b"],"provider":{"sort":"latency"},"messages":[]}`,
		"{\"mod\x5cu0065ls\":[\"openai/a\"],\"model\":\"openai/b\",\"messages\":[]}",
		`{"model":"@preset/fast","model":"openai/gpt-4o","messages":[]}`,
		`{"model":"openai/gpt-4o","models":["openai/a","openai/b"],"models":["openai/c"]}`,
		`{"model":"openai/gpt-4o","provider":{"data_collection":"deny"},"provider":{"only":["openai"]}}`,
		`{"model":"openai/x","Model":"@preset/fast","messages":[]}`,
		`{"models":["openai/a"],"Models":["openai/b"],"messages":[]}`,
		`{"Provider":{"only":["openai"]},"models":["openai/a"]}`,
		`{"model":"openai/x","models":["openai/a"],"provider":{"only":["a"],"only":["b"]}}`,
		"{\"model\":\"@preset/fast\",\"messages\":[{\"role\":\"user\",\"content\":\"\x5cud83d \xff\"}]}",
	} {
		f.Add([]byte(seed))
	}
	p, err := New(Config{Presets: map[string]Preset{
		"fast": {Models: []string{"openai/gpt-4o-mini", "anthropic/claude-3-5-haiku"}},
	}}, slog.New(slog.DiscardHandler))
	if err != nil {
		f.Fatal(err)
	}

	f.Fuzz(func(t *testing.T, body []byte) {
		ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
		req := &schemas.HTTPRequest{Method: http.MethodPost, Path: "/v1/chat/completions", Body: bytes.Clone(body)}
		resp, err := p.HTTPTransportPreHook(ctx, req)
		if err != nil {
			t.Fatal(err)
		}
		if st, _ := ctx.Value(routeCtxKey{}).(*routeState); resp != nil || st == nil {
			return
		}
		for _, b := range [][]byte{body, req.Body} {
			if model, ok := bifrostModel(b); ok && model != gjson.GetBytes(b, "model").String() {
				t.Fatalf("routing reads model %q but Bifrost reads %q in %s", gjson.GetBytes(b, "model").String(), model, b)
			}
		}
		for _, name := range topLevelNames(t, req.Body) {
			if strings.EqualFold(name, "models") || strings.EqualFold(name, "provider") {
				t.Fatalf("member %q reaches Bifrost in %s", name, req.Body)
			}
		}
	})
}

// bifrostModel decodes body with the request type Bifrost's chat handler uses.
func bifrostModel(body []byte) (string, bool) {
	var req handlers.ChatRequest
	if err := req.UnmarshalJSON(body); err != nil {
		return "", false
	}
	return req.Model, true
}

func topLevelNames(t *testing.T, body []byte) []string {
	t.Helper()
	dec := jsontext.NewDecoder(bytes.NewReader(body), jsontext.AllowInvalidUTF8(true))
	if _, err := dec.ReadToken(); err != nil {
		t.Fatalf("rewritten body is not JSON: %v: %s", err, body)
	}
	var names []string
	for dec.PeekKind() == '"' {
		tok, err := dec.ReadToken()
		if err != nil {
			t.Fatalf("rewritten body: %v: %s", err, body)
		}
		names = append(names, tok.String())
		if err := dec.SkipValue(); err != nil {
			t.Fatalf("rewritten body: %v: %s", err, body)
		}
	}
	return names
}
