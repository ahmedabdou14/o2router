package conformance_test

import (
	"bytes"
	"math"
	"net/http"
	"testing"

	"github.com/maximhq/bifrost/core/schemas"

	"github.com/ahmedabdou14/o2router/gateway"
	"github.com/ahmedabdou14/o2router/internal/usagemeta"
	"github.com/ahmedabdou14/o2router/plugins/usage"
	"github.com/ahmedabdou14/o2router/testkit"
)

func TestUsageLabelsPassthrough(t *testing.T) {
	for _, mode := range []string{"with usage", "without usage"} {
		t.Run(mode, func(t *testing.T) {
			upstream := &keyUpstream{}
			var opts []gateway.Option
			if mode == "with usage" {
				p, err := usage.NewWithSinks(t.Context(), usage.Config{Enabled: true}, []usage.NamedSink{{Name: "capture", Sink: &captureSink{}}}, nil)
				if err != nil {
					t.Fatal(err)
				}
				opts = append(opts, gateway.WithPlugin(p, schemas.PluginPlacementPostBuiltin, math.MaxInt))
			}
			h := testkit.Start(t, upstream, opts...)
			const path = "/openai_passthrough/v1/chat/completions"
			body := []byte(`{"model":"gpt-4o","messages":[{"role":"user","content":"hi"}]}`)
			const marker = "private-cutover"
			for _, tc := range []struct{ name, value string }{
				{"X-Inland-Session-Id", marker},
				{"x-inland-tags", marker},
				{"X-Bf-Eh-X-Inland-Session-Id", marker},
				{"x-bf-eh-x-inland-tags", marker},
				{"X-Inland-Tags", ""},
			} {
				resp := h.Do(http.MethodPost, path, map[string]string{"Content-Type": "application/json", tc.name: tc.value}, body)
				if resp.StatusCode() != http.StatusBadRequest || bytes.Contains(resp.Body(), []byte(marker)) || bytes.Contains(resp.Header.Header(), []byte(marker)) {
					t.Errorf("%s: expected a redacted rejection, got status %d", tc.name, resp.StatusCode())
				}
			}
			if calls := len(upstream.snapshot()); calls != 0 {
				t.Fatalf("retired headers caused %d provider calls", calls)
			}

			resp := h.Do(http.MethodPost, path, map[string]string{
				"Content-Type":                       "application/json",
				"X-Public":                           "keep",
				usagemeta.SessionHeader:              marker,
				usagemeta.TagsHeader:                 marker,
				"x-bf-eh-" + usagemeta.SessionHeader: marker,
				"x-bf-eh-" + usagemeta.TagsHeader:    marker,
			}, body)
			calls := upstream.snapshot()
			if resp.StatusCode() != http.StatusOK || len(calls) != 1 || calls[0].Get("X-Public") != "keep" {
				t.Fatalf("passthrough control: status %d, provider calls %d", resp.StatusCode(), len(calls))
			}
			if calls[0].Values(usagemeta.SessionHeader) != nil || calls[0].Values(usagemeta.TagsHeader) != nil {
				t.Error("private labels reached provider")
			}
		})
	}
}
