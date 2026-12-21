package scrub_test

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/maximhq/bifrost/core/schemas"

	"github.com/ahmedabdou14/o2router/gateway"
	"github.com/ahmedabdou14/o2router/internal/metrictest"
	"github.com/ahmedabdou14/o2router/plugins/scrub"
	"github.com/ahmedabdou14/o2router/testkit"
)

func TestScrub_PostLLMHookAndResponseHeaders(t *testing.T) {
	t.Parallel()
	rec := metrictest.New(t)
	p := scrub.New(scrub.Config{Enabled: true}, slog.New(slog.NewTextHandler(io.Discard, nil)), scrub.WithMeter(rec))

	// Internal Go error must be scrubbed without mutating original struct.
	origErr := &schemas.BifrostError{
		StatusCode: new(502),
		Error: &schemas.ErrorField{
			Message: schemas.ErrProviderDoRequest,
			Type:    new("upstream_error"),
			Error:   errors.New("dial tcp 10.0.1.42:8000: connection refused"),
		},
	}
	_, gotErr, err := p.PostLLMHook(nil, nil, origErr)
	if err != nil {
		t.Fatalf("unexpected hook error: %v", err)
	}
	if gotErr == origErr {
		t.Fatal("expected PostLLMHook to return a scrubbed copy")
	}
	if strings.Contains(gotErr.Error.Message, "10.0.1.42") {
		t.Fatalf("internal IP leaked into message: %q", gotErr.Error.Message)
	}
	if gotErr.Error.Error != nil {
		t.Fatalf("expected underlying Go error cleared, got %v", gotErr.Error.Error)
	}
	if gotErr.EffectiveHTTPStatus() != 502 || *gotErr.Error.Type != "upstream_error" {
		t.Fatalf("status or type altered: status=%d type=%v", gotErr.EffectiveHTTPStatus(), gotErr.Error.Type)
	}
	if origErr.Error.Error == nil {
		t.Fatal("original error was mutated in place")
	}

	// Clean provider error without Go error passes through untouched.
	cleanErr := &schemas.BifrostError{
		StatusCode: new(429),
		Error:      &schemas.ErrorField{Message: "rate limit reached"},
	}
	_, gotClean, _ := p.PostLLMHook(nil, nil, cleanErr)
	if gotClean != cleanErr || gotClean.Error.Message != "rate limit reached" {
		t.Fatalf("clean error should pass unchanged, got %+v", gotClean)
	}

	// Response header stripping preserves x-bifrost-request-id and drops internal headers.
	meta := &schemas.HTTPResponseMetadata{
		StatusCode: 200,
		Headers: map[string]string{
			"X-Bifrost-Request-Id": "req-123",
			"X-Bifrost-Provider":   "openai",
			"x-bifrost-key-id":     "key-secret",
			"Content-Type":         "application/json",
		},
	}
	if err := p.HTTPTransportResponseHeadersHook(nil, nil, meta); err != nil {
		t.Fatalf("header hook failed: %v", err)
	}
	if meta.Headers["X-Bifrost-Request-Id"] != "req-123" {
		t.Fatalf("x-bifrost-request-id was stripped: %+v", meta.Headers)
	}
	if _, ok := meta.Headers["X-Bifrost-Provider"]; ok {
		t.Fatal("X-Bifrost-Provider should have been stripped")
	}
	if _, ok := meta.Headers["x-bifrost-key-id"]; ok {
		t.Fatal("x-bifrost-key-id should have been stripped")
	}
	if meta.Headers["Content-Type"] != "application/json" {
		t.Fatal("non-bifrost header should remain")
	}
	rec.Sum(t, "o2router.scrub.errors", "{error}", 1)
	rec.Sum(t, "o2router.scrub.headers_stripped", "{header}", 2)
}

func TestScrub_EndToEndInBifrost(t *testing.T) {
	t.Parallel()
	// Upstream returns HTML error page or closes connection to trigger a Go error in Bifrost.
	upstream := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hj, ok := w.(http.Hijacker)
		if !ok {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		conn, _, err := hj.Hijack()
		if err == nil {
			_ = conn.Close()
		}
	})

	p := scrub.New(scrub.Config{Enabled: true}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	h := testkit.Start(t, upstream, gateway.WithPlugin(p, schemas.PluginPlacementPreBuiltin, math.MinInt))

	body := []byte(`{"model":"openai/gpt-4o-mini","messages":[{"role":"user","content":"hi"}]}`)
	resp := h.Do("POST", "/v1/chat/completions", map[string]string{"Content-Type": "application/json"}, body)
	if resp.StatusCode() < 500 {
		t.Fatalf("expected 5xx from closed upstream, got %d: %s", resp.StatusCode(), string(resp.Body()))
	}
	if strings.Contains(string(resp.Body()), "127.0.0.1") || strings.Contains(string(resp.Body()), "EOF") {
		t.Fatalf("internal network details leaked in body: %s", string(resp.Body()))
	}
	if st := p.Status(); st["scrubbed_errors_total"].(int64) < 1 {
		t.Fatalf("expected scrubbed_errors_total >= 1, got %+v", st)
	}
}

func TestScrub_LogOmitsURLFromURLError(t *testing.T) {
	t.Parallel()
	var logs bytes.Buffer
	p := scrub.New(scrub.Config{Enabled: true}, slog.New(slog.NewTextHandler(&logs, nil)))

	urlErr := &url.Error{
		Op:  "Post",
		URL: "https://aiplatform.example/v1/models/gemini:generateContent?key=secret-api-key",
		Err: &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("connection refused")},
	}
	_, _, err := p.PostLLMHook(nil, nil, &schemas.BifrostError{
		StatusCode: new(502),
		Error:      &schemas.ErrorField{Message: schemas.ErrProviderDoRequest, Error: fmt.Errorf("vertex: %w", urlErr)},
	})
	if err != nil {
		t.Fatalf("unexpected hook error: %v", err)
	}
	out := logs.String()
	if strings.Contains(out, "secret-api-key") || strings.Contains(out, "aiplatform.example") {
		t.Fatalf("request URL leaked into log: %s", out)
	}
	if !strings.Contains(out, "op=Post") || !strings.Contains(out, "connection refused") {
		t.Fatalf("expected the operation and inner network error in log: %s", out)
	}
}
