package conformance_test

import (
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/tidwall/gjson"

	"github.com/ahmedabdou14/o2router/plugins/pii"
)

func TestConformance_InlineImage(t *testing.T) {
	const png = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+aL5sAAAAASUVORK5CYII="
	const uri = "data:image/png;base64," + png
	const email = "pat@example.org"
	for _, c := range []struct {
		name  string
		allow bool
	}{{"default", false}, {"allow_non_text", true}} {
		t.Run(c.name, func(t *testing.T) {
			var calls atomic.Int32
			h := startFullStack(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if handleModelsList(w, r) {
					return
				}
				calls.Add(1)
				raw := string(mustReadBody(t, r))
				image := "input.0.content.1.image_url"
				if r.URL.Path == "/v1/chat/completions" {
					image = "messages.0.content.1.image_url.url"
				}
				if gjson.Get(raw, image).String() != uri || strings.Contains(raw, email) || !strings.Contains(raw, "EMAIL_ADDRESS_1") {
					t.Error("provider did not receive intact inline image and masked sibling text")
				}
				if r.URL.Path == "/v1/chat/completions" {
					replyMockChat(w, "gpt-4o-mini", "ok")
					return
				}
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, `{"id":"resp-img","object":"response","status":"completed","model":"gpt-4o-mini","output":[{"type":"message","id":"msg","role":"assistant","content":[{"type":"output_text","text":"ok"}]}],"usage":{"input_tokens":8,"output_tokens":1,"total_tokens":9}}`)
			}), stackConfig{piiCfg: pii.Config{AllowNonText: c.allow}})
			for _, tc := range []struct{ path, body string }{
				{"/v1/chat/completions", `{"model":"openai/gpt-4o-mini","messages":[{"role":"user","content":[{"type":"text","text":"` + email + `"},{"type":"image_url","image_url":{"url":"` + uri + `"}}]}]}`},
				{"/v1/responses", `{"model":"openai/gpt-4o-mini","input":[{"role":"user","content":[{"type":"input_text","text":"` + email + `"},{"type":"input_image","image_url":"` + uri + `"}]}]}`},
				{"/anthropic/v1/messages", `{"model":"openai/gpt-4o-mini","max_tokens":16,"messages":[{"role":"user","content":[{"type":"text","text":"` + email + `"},{"type":"image","source":{"type":"base64","media_type":"image/png","data":"` + png + `"}}]}]}`},
			} {
				before := calls.Load()
				resp := h.Do(http.MethodPost, tc.path, map[string]string{"Content-Type": "application/json", "x-bf-vk": "sk-bf-vk-image", "anthropic-version": "2023-06-01"}, []byte(tc.body))
				if c.allow {
					if resp.StatusCode() != 200 || calls.Load() != before+1 {
						t.Errorf("%s: status=%d provider calls=%d", tc.path, resp.StatusCode(), calls.Load()-before)
					}
				} else if resp.StatusCode() != 400 || calls.Load() != before {
					t.Errorf("%s: expected local refusal, status=%d provider calls=%d", tc.path, resp.StatusCode(), calls.Load()-before)
				}
			}
		})
	}
}
