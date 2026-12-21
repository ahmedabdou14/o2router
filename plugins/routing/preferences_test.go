package routing_test

import (
	"context"
	"log/slog"
	"net/http"
	"testing"
	"time"

	"github.com/maximhq/bifrost/core/schemas"

	"github.com/ahmedabdou14/o2router/plugins/routing"
)

func TestProviderPreferencesAfterNativeRouting(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name  string
		body  string
		index int
		allow bool
	}{
		{"retargeted primary", `{"provider":{"data_collection":"deny"}}`, 0, false},
		{"preset", `{"model":"@preset/private"}`, 0, false},
		{"preset with caller order", `{"model":"@preset/private","provider":{"order":["openai"]}}`, 1, false},
		{"only", `{"provider":{"only":["OpenAI"]}}`, 0, false},
		{"ignored fallback", `{"provider":{"ignore":[" Groq "]}}`, 1, false},
		{"allowed fallback", `{"provider":{"only":["openai","groq"]}}`, 1, true},
		{"order is a preference", `{"provider":{"order":["openai"]}}`, 0, true},
		{"unconstrained", `{}`, 1, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			p, err := routing.New(routing.Config{
				Enabled:                    true,
				ZeroDataRetentionProviders: []string{"openai"},
				CircuitBreaker:             routing.BreakerConfig{FailureThreshold: 1, Cooldown: time.Second, HalfOpenMaxProbes: 1},
				Presets: map[string]routing.Preset{
					"private": {Models: []string{"openai/m"}, Provider: &routing.ProviderPrefs{DataCollection: "deny"}},
				},
			}, slog.New(slog.DiscardHandler))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = p.Cleanup() })
			now := time.Unix(1000, 0)
			p.Tracker().SetClock(func() time.Time { return now })
			p.Tracker().RecordOutcome(schemas.Groq, "other", time.Millisecond, "upstream_5xx", false)
			now = now.Add(2 * time.Second)
			ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
			if resp, err := p.HTTPTransportPreHook(ctx, &schemas.HTTPRequest{Body: []byte(tc.body)}); err != nil || resp != nil {
				t.Fatalf("routing directives: %v %v", resp, err)
			}
			req := &schemas.BifrostRequest{
				RequestType: schemas.ChatCompletionRequest,
				ChatRequest: &schemas.BifrostChatRequest{Provider: schemas.OpenAI, Model: "m"},
			}
			if err := p.PreRequestHook(ctx, req); err != nil {
				t.Fatal(err)
			}
			req.SetProvider(schemas.Groq)
			req.SetModel("other")
			ctx.SetValue(schemas.BifrostContextKeyFallbackIndex, tc.index)
			_, sc, err := p.PreLLMHook(ctx, req)
			if err != nil {
				t.Fatal(err)
			}
			if tc.allow {
				if sc != nil {
					t.Fatalf("allowed attempt rejected: %v", sc)
				}
				return
			}
			if sc == nil || sc.Error == nil || sc.Error.EffectiveHTTPStatus() != http.StatusBadRequest ||
				sc.Error.Type == nil || *sc.Error.Type != "no_eligible_provider" {
				t.Fatalf("wanted no_eligible_provider, got %v", sc)
			}
			if ok, probe := p.Tracker().Allow(schemas.Groq, "other"); !ok || !probe {
				t.Fatal("rejected attempt consumed the half-open probe")
			}
		})
	}
}

func TestDisabledFallbacksRemoveInferredChain(t *testing.T) {
	t.Parallel()
	p, err := routing.New(routing.Config{Enabled: true}, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = p.Cleanup() })
	ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
	body := []byte(`{"model":"shared","provider":{"allow_fallbacks":false}}`)
	if resp, err := p.HTTPTransportPreHook(ctx, &schemas.HTTPRequest{Body: body}); err != nil || resp != nil {
		t.Fatalf("routing directives: %v %v", resp, err)
	}
	req := &schemas.BifrostRequest{
		RequestType: schemas.ChatCompletionStreamRequest,
		ChatRequest: &schemas.BifrostChatRequest{Model: "shared"},
	}
	if err := p.PreRequestHook(ctx, req); err != nil {
		t.Fatal(err)
	}
	req.SetProvider(schemas.OpenAI)
	req.SetFallbacks([]schemas.Fallback{{Provider: schemas.Groq, Model: "shared", Inferred: true}})
	if _, sc, err := p.PreLLMHook(ctx, req); err != nil || sc != nil {
		t.Fatalf("primary rejected: %v %v", sc, err)
	}
	if _, _, fallbacks := req.GetRequestFields(); len(fallbacks) != 0 {
		t.Fatalf("disabled fallback chain restored: %v", fallbacks)
	}
	ctx.SetValue(schemas.BifrostContextKeyFallbackIndex, 1)
	req.SetProvider(schemas.Groq)
	_, sc, err := p.PreLLMHook(ctx, req)
	if err != nil || sc == nil || sc.Error == nil || sc.Error.AllowFallbacks == nil || *sc.Error.AllowFallbacks {
		t.Fatalf("expected fallback to stop before dispatch: %v %v", sc, err)
	}
}
