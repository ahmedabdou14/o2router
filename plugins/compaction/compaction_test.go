package compaction

import (
	"bytes"
	"encoding/json/jsontext"
	"net/http"
	"testing"

	"github.com/maximhq/bifrost/core/schemas"
	"go.opentelemetry.io/otel/attribute"

	"github.com/ahmedabdou14/o2router/internal/compactapi"
	"github.com/ahmedabdou14/o2router/internal/metrictest"
	"github.com/ahmedabdou14/o2router/plugin"
)

func TestCompactRequestMetrics(t *testing.T) {
	t.Parallel()
	rec := metrictest.New(t)
	base, err := Factory().New(t.Context(), Config{InputBudgets: map[string]int{"openai/model": 1024}}, plugin.Deps{Meter: rec})
	if err != nil {
		t.Fatal(err)
	}
	p := base.(schemas.HTTPTransportPlugin)
	for _, tt := range []struct {
		body    string
		status  int
		outcome string
	}{
		{`{}`, http.StatusBadRequest, "refused"},
		{`{"model":"openai/model","messages":[{"role":"user","content":"private"}]}`, http.StatusOK, "completed"},
		{`{"model":"openai/model","messages":[{"role":"user","content":"private"}]}`, http.StatusServiceUnavailable, "failed"},
	} {
		ctx := schemas.NewBifrostContext(t.Context(), schemas.NoDeadline)
		req := &schemas.HTTPRequest{Path: compactapi.Path, Method: http.MethodPost, Body: []byte(tt.body)}
		resp, err := p.HTTPTransportPreHook(ctx, req)
		if err != nil {
			t.Fatal(err)
		}
		if resp == nil {
			resp = &schemas.HTTPResponse{StatusCode: tt.status, Headers: map[string]string{}}
		}
		if err := p.HTTPTransportPostHook(ctx, req, resp); err != nil || resp.StatusCode != tt.status {
			t.Fatalf("compact response: %d, err=%v", resp.StatusCode, err)
		}
		rec.Sum(t, "o2router.compaction.requests", "{request}", 1, attribute.String("o2router.outcome", tt.outcome))
	}
}

func TestFinishRejectsIncompleteReplacement(t *testing.T) {
	p, err := New(Config{InputBudgets: map[string]int{"openai/model": 180}})
	if err != nil {
		t.Fatal(err)
	}
	call := &summaryCall{
		request: compactRequest{Model: "openai/model", Messages: []jsontext.Value{
			[]byte(`{"role":"user","content":"old"}`),
			[]byte(`{"role":"user","content":"preserve"}`),
		}},
		cut: 1, targetBudget: 180,
	}
	for _, tt := range []struct {
		choice string
		code   string
	}{
		{`{"message":{"role":"assistant","content":"truncated"},"finish_reason":"length"}`, "invalid_compact_summary"},
		{`{"message":{"role":"assistant","content":" "},"finish_reason":"stop"}`, "invalid_compact_summary"},
		{`{"message":{"role":"assistant","content":"summary","refusal":"denied"},"finish_reason":"stop"}`, "invalid_compact_summary"},
		{`{"message":{"role":"assistant","content":"` + string(bytes.Repeat([]byte("a"), 200)) + `"},"finish_reason":"stop"}`, "compact_summary_too_large"},
	} {
		response := p.finish(call, &schemas.HTTPResponse{
			StatusCode: http.StatusOK,
			Body:       []byte(`{"choices":[` + tt.choice + `]}`),
		})
		if response.StatusCode != http.StatusBadGateway || !bytes.Contains(response.Body, []byte(tt.code)) ||
			bytes.Contains(response.Body, []byte(`"messages"`)) {
			t.Fatalf("returned an invalid replacement: %s", response.Body)
		}
	}
}
