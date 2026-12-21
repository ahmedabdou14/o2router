package conformance_test

import (
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/ahmedabdou14/o2router/internal/usagemeta"
)

func TestUsageLabelsStayInsideGateway(t *testing.T) {
	var calls atomic.Int32
	s := startFullStack(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if handleModelsList(w, r) {
			return
		}
		calls.Add(1)
		if len(r.Header.Values(usagemeta.SessionHeader))+len(r.Header.Values(usagemeta.TagsHeader)) != 0 {
			t.Error("private headers reached provider")
		}
		body := string(mustReadBody(t, r))
		if strings.Contains(body, "dev@example.org") {
			t.Error("unmasked prompt")
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"id":"c","model":"gpt-4o","choices":[{"index":0,"message":{"role":"assistant","content":"ok"},"finish_reason":"stop"}],"usage":{"prompt_tokens":3,"completion_tokens":1,"total_tokens":4}}`)
	}), stackConfig{})
	post := func(session, tags string) int {
		return s.Do("POST", "/v1/chat/completions", map[string]string{"Content-Type": "application/json", usagemeta.SessionHeader: session, usagemeta.TagsHeader: tags, "x-bf-eh-X-O2Router-Session-Id": session},
			[]byte(`{"model":"openai/gpt-4o","messages":[{"role":"user","content":"email dev@example.org"}]}`)).StatusCode()
	}
	for _, tt := range []struct{ session, tags string }{{"id!", "one"}, {"ok", "UPPER"}, {"ok", "a,b,c,d,e,f,g,h,i"}} {
		if code := post(tt.session, tt.tags); code != 400 {
			t.Fatalf("invalid labels returned %d", code)
		}
	}
	if code := post("s:A.1", "one,two,one"); code != 200 {
		t.Fatalf("valid labels returned %d", code)
	}
	ev := waitUsageEvents(t, s, 1)[0]
	if ev.SessionID != "s:A.1" || strings.Join(ev.Tags, ",") != "one,two" || ev.PIIEntities != 1 || calls.Load() != 1 {
		t.Fatalf("labels/count: %+v (provider calls %d)", ev, calls.Load())
	}
}
