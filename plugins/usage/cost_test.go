package usage_test

import (
	"context"
	"log/slog"
	"net/http"
	"testing"
	"time"

	"github.com/maximhq/bifrost/core/schemas"

	"github.com/ahmedabdou14/o2router/plugins/usage"
)

type flatCatalog struct{ dollars float64 }

func (flatCatalog) GetModelInfo(schemas.ModelProvider, string) *schemas.Model { return nil }

func (f flatCatalog) CalculateRequestCost(*schemas.BifrostContext, *schemas.BifrostResponse) float64 {
	return f.dollars
}

func (flatCatalog) CalculateRequestCostBreakdown(*schemas.BifrostContext, *schemas.BifrostResponse) *schemas.BifrostCost {
	return nil
}

func chatReq(model string, fallbacks ...schemas.Fallback) *schemas.BifrostRequest {
	return &schemas.BifrostRequest{
		RequestType: schemas.ChatCompletionRequest,
		ChatRequest: &schemas.BifrostChatRequest{
			Provider:  schemas.OpenAI,
			Model:     model,
			Fallbacks: fallbacks,
		},
	}
}

func chatResp(prompt, completion int) *schemas.BifrostResponse {
	return &schemas.BifrostResponse{ChatResponse: &schemas.BifrostChatResponse{
		Usage: &schemas.BifrostLLMUsage{PromptTokens: prompt, CompletionTokens: completion},
	}}
}

func TestUsage_WastedAttemptsRollOntoTheWinner(t *testing.T) {
	t.Parallel()
	p, sink := newCapturePlugin(t)
	bc := requestCtx(context.Background())
	bc.SetValue(schemas.BifrostContextKeyModelCatalog, flatCatalog{dollars: 0.25})
	_, _ = p.HTTPTransportPreHook(bc, &schemas.HTTPRequest{Headers: map[string]string{
		"x-bf-vk":              "vk-waste",
		"X-O2Router-Call-Site": "fihris.node_summary",
	}})
	primary := chatReq("gpt-4o", schemas.Fallback{Provider: schemas.OpenAI, Model: "gpt-4o-mini"})
	_, _, _ = p.PreLLMHook(bc, primary)
	failed := billedErr("", 7, 1)
	failed.ExtraFields.BilledUsage.PromptTokensDetails = &schemas.ChatPromptTokensDetails{CachedReadTokens: 3}
	failed.StatusCode = new(http.StatusServiceUnavailable)
	failed.AllowFallbacks = new(true)
	_, _, _ = p.PostLLMHook(bc, nil, failed)

	bc.SetValue(schemas.BifrostContextKeyFallbackIndex, 1)
	_, _, _ = p.PreLLMHook(bc, chatReq("gpt-4o-mini"))
	_, _, _ = p.PostLLMHook(bc, chatResp(9, 3), nil)

	ev := onlyEvent(t, p, sink)
	if ev.Model != "gpt-4o-mini" || ev.Outcome != usage.OutcomeSuccess || ev.InputTokens != 9 || ev.OutputTokens != 3 {
		t.Fatalf("winner = %+v", ev)
	}
	if ev.CostMicroUSD != 250_000 || ev.WastedInputTokens != 4 || ev.WastedOutputTokens != 1 || ev.WastedCostMicroUSD != 250_000 {
		t.Fatalf("cost = %+v", ev)
	}
	if ev.CallSiteID != "fihris.node_summary" || ev.AttemptIndex != 0 || ev.RequestID != "" {
		t.Fatalf("labels = %+v", ev)
	}
	ce := usage.NewCloudEvent(ev)
	if ce.Data.CostMicroUSD != ev.CostMicroUSD || ce.Data.WastedCostMicroUSD != ev.WastedCostMicroUSD || ce.Data.CallSiteID != ev.CallSiteID {
		t.Fatalf("cloudevent data = %+v", ce.Data)
	}
}

func TestUsage_PerAttemptEmitsEachTry(t *testing.T) {
	t.Parallel()
	sink := &captureSink{}
	p, err := usage.NewWithSinks(context.Background(), usage.Config{
		PerAttempt:   true,
		FlushEvery:   10 * time.Millisecond,
		DrainTimeout: time.Second,
	}, []usage.NamedSink{{Name: "capture", Sink: sink}}, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = p.Cleanup() })

	bc := requestCtx(context.Background())
	bc.SetValue(schemas.BifrostContextKeyRequestID, "req-1")
	bc.SetValue(schemas.BifrostContextKeyModelCatalog, flatCatalog{dollars: 0.1})
	_, _ = p.HTTPTransportPreHook(bc, &schemas.HTTPRequest{})
	_, _, _ = p.PreLLMHook(bc, chatReq("gpt-4o", schemas.Fallback{Provider: schemas.OpenAI, Model: "mini"}))
	failed := billedErr("", 6, 0)
	failed.ExtraFields.BilledUsage.PromptTokensDetails = &schemas.ChatPromptTokensDetails{CachedReadTokens: 4}
	failed.AllowFallbacks = new(true)
	failed.StatusCode = new(http.StatusServiceUnavailable)
	_, _, _ = p.PostLLMHook(bc, nil, failed)

	bc.SetValue(schemas.BifrostContextKeyFallbackIndex, 1)
	_, _, _ = p.PreLLMHook(bc, chatReq("mini"))
	_, _, _ = p.PostLLMHook(bc, chatResp(8, 2), nil)
	if err := p.Cleanup(); err != nil {
		t.Fatal(err)
	}
	events := sink.snapshot()
	if len(events) != 2 {
		t.Fatalf("events = %+v", events)
	}
	if events[0].ID == events[1].ID || events[0].RequestID != "req-1" || events[1].RequestID != "req-1" {
		t.Fatalf("ids = %+v %+v", events[0], events[1])
	}
	if events[0].AttemptIndex != 1 || events[0].Outcome != usage.OutcomeFailed || events[0].InputTokens != 2 || events[0].CachedInputTokens != 4 || events[0].WastedInputTokens != 0 {
		t.Fatalf("failed attempt = %+v", events[0])
	}
	if events[1].AttemptIndex != 2 || events[1].Outcome != usage.OutcomeSuccess || events[1].InputTokens != 8 || events[1].CostMicroUSD != 100_000 || events[1].WastedCostMicroUSD != 0 {
		t.Fatalf("winning attempt = %+v", events[1])
	}
}

func TestUsage_CatalogTypesAreMetered(t *testing.T) {
	t.Parallel()
	p, sink := newCapturePlugin(t)
	bc := requestCtx(context.Background())
	_, _ = p.HTTPTransportPreHook(bc, &schemas.HTTPRequest{})
	_, _, _ = p.PreLLMHook(bc, &schemas.BifrostRequest{RequestType: schemas.SpeechRequest, SpeechRequest: &schemas.BifrostSpeechRequest{Provider: schemas.OpenAI, Model: "tts-1"}})
	_, _, _ = p.PostLLMHook(bc, &schemas.BifrostResponse{}, nil)
	if ev := onlyEvent(t, p, sink); ev.RequestType != string(schemas.SpeechRequest) || ev.CostMicroUSD != 0 {
		t.Fatalf("speech event = %+v", ev)
	}

	p2, sink2 := newCapturePlugin(t)
	bc = requestCtx(context.Background())
	_, _ = p2.HTTPTransportPreHook(bc, &schemas.HTTPRequest{})
	_, _, _ = p2.PreLLMHook(bc, &schemas.BifrostRequest{RequestType: schemas.ListModelsRequest})
	_, _, _ = p2.PostLLMHook(bc, &schemas.BifrostResponse{}, nil)
	if err := p2.Cleanup(); err != nil {
		t.Fatal(err)
	}
	if got := sink2.snapshot(); len(got) != 0 {
		t.Fatalf("list models emitted %+v", got)
	}
}
