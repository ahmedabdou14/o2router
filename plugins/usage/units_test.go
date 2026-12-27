package usage_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/maximhq/bifrost/core/schemas"
	"go.yaml.in/yaml/v3"

	"github.com/ahmedabdou14/o2router/internal/usagemeta"
	"github.com/ahmedabdou14/o2router/internal/websearchctx"
	"github.com/ahmedabdou14/o2router/plugins/usage"
)

func TestResponseMeterUnits(t *testing.T) {
	for _, tt := range []struct {
		rt                              schemas.RequestType
		r                               *schemas.BifrostResponse
		in, out, counted, chars, images int
		seconds                         float64
	}{
		{rt: schemas.CountTokensRequest, r: &schemas.BifrostResponse{CountTokensResponse: &schemas.BifrostCountTokensResponse{InputTokens: 187}}, counted: 187},
		{rt: schemas.SpeechRequest, r: &schemas.BifrostResponse{SpeechResponse: &schemas.BifrostSpeechResponse{Usage: &schemas.SpeechUsage{InputChars: 14, AudioSeconds: 2}}}, chars: 14, seconds: 2},
		{rt: schemas.TranscriptionStreamRequest, r: &schemas.BifrostResponse{TranscriptionStreamResponse: &schemas.BifrostTranscriptionStreamResponse{Usage: &schemas.TranscriptionUsage{Seconds: new(1.25), InputTokens: new(7)}}}, seconds: 1.25, in: 7},
		{rt: schemas.ImageGenerationRequest, r: &schemas.BifrostResponse{ImageGenerationResponse: &schemas.BifrostImageGenerationResponse{Data: []schemas.ImageData{{}, {}}}}, images: 2},
		{rt: schemas.ImageEditStreamRequest, r: &schemas.BifrostResponse{ImageGenerationStreamResponse: &schemas.BifrostImageGenerationStreamResponse{Type: schemas.ImageEditEventTypeCompleted, Usage: &schemas.ImageUsage{InputTokens: 3, OutputTokens: 5}}}, images: 1, in: 3, out: 5},
	} {
		t.Run(string(tt.rt), func(t *testing.T) {
			p, sink := newCapturePlugin(t)
			ctx := requestCtx(t.Context())
			_, _, _ = p.PreLLMHook(ctx, &schemas.BifrostRequest{RequestType: tt.rt})
			ctx.SetValue(schemas.BifrostContextKeyStreamEndIndicator, true)
			_, _, _ = p.PostLLMHook(ctx, tt.r, nil)
			ev := onlyEvent(t, p, sink)
			data := usage.NewCloudEvent(ev).Data
			if data.Outcome != usage.OutcomeSuccess || data.InputTokens != tt.in || data.OutputTokens != tt.out || data.Characters != tt.chars || data.ImageCount != tt.images || data.AudioSeconds != tt.seconds || data.CountedTokens != tt.counted {
				t.Fatalf("units: %+v", data)
			}
		})
	}
}

func TestToolUsageIsOneLabelledNonTokenEvent(t *testing.T) {
	p, sink := newCapturePlugin(t)
	ctx := requestCtx(t.Context())
	ctx.SetValue(usagemeta.LabelsKey{}, usagemeta.Labels{Session: "abc", Tags: []string{"agent"}})
	_, _ = p.HTTPTransportPreHook(ctx, &schemas.HTTPRequest{Headers: map[string]string{"x-bf-vk": "unit-key"}})
	_, _, _ = p.PreMCPHook(ctx, &schemas.BifrostMCPRequest{RequestType: schemas.MCPRequestTypeListTools})
	_, _, _ = p.PostMCPHook(ctx, nil, nil)
	req := &schemas.BifrostMCPRequest{RequestType: schemas.MCPRequestTypeExecuteTool, ChatAssistantMessageToolCall: &schemas.ChatAssistantMessageToolCall{Function: schemas.ChatAssistantMessageToolCallFunction{Name: new("demo-echo")}}}
	_, _, _ = p.PreMCPHook(ctx, req)
	_, _, _ = p.PostMCPHook(ctx, &schemas.BifrostMCPResponse{ChatMessage: &schemas.ChatMessage{ChatToolMessage: &schemas.ChatToolMessage{IsError: new(true)}}}, nil)
	_, _, _ = p.PostMCPHook(ctx, nil, nil)
	ev := onlyEvent(t, p, sink)
	if ev.RequestType != "mcp_tool_call" || ev.MCPToolCall != "demo-echo" || ev.Outcome != usage.OutcomeFailed || ev.SessionID != "abc" || len(ev.Tags) != 1 || ev.HasTokens() || ev.VirtualKeyID == "" || ev.VirtualKeyID == "unit-key" {
		t.Fatalf("tool event: %+v", ev)
	}
}

func TestCloudEventLabelMaskAlsoMasksSubject(t *testing.T) {
	for _, fields := range [][]string{nil, {}, {"session_id", "tags"}} {
		var got usage.CloudEvent
		srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
			if err := json.NewDecoder(r.Body).Decode(&got); err != nil {
				t.Error(err)
			}
		}))
		s, err := usage.NewCloudEventsSink(usage.CloudEventsSinkConfig{URL: srv.URL, SingleEvent: true, Fields: fields}, srv.Client())
		if err != nil {
			t.Fatal(err)
		}
		_, err = s.Send(context.Background(), []usage.Event{{ID: "event", CustomerID: "account", TeamID: "team", UserID: "user", SessionID: "sid", Tags: []string{"private"}, InputTokens: 3}})
		srv.Close()
		if err != nil {
			t.Fatal(err)
		}
		if got.Data.InputTokens != 3 || (got.Subject == "account") != (fields == nil) || (got.Data.UserID == "user") != (fields == nil) || (got.Data.SessionID == "sid") != (len(fields) > 0) || (len(got.Data.Tags) > 0) != (len(fields) > 0) {
			t.Fatalf("mask %v: %+v", fields, got)
		}
	}
}

func TestEmptyCloudEventMaskSurvivesConfigRoundTrip(t *testing.T) {
	for _, fields := range []usage.LabelFields{nil, {}} {
		cfg := usage.SinkConfig{Type: "cloudevents", Fields: fields}
		for _, codec := range []struct {
			encode func(any) ([]byte, error)
			decode func([]byte, any) error
		}{{json.Marshal, json.Unmarshal}, {yaml.Marshal, yaml.Unmarshal}} {
			raw, err := codec.encode(cfg)
			if err != nil {
				t.Fatal(err)
			}
			var roundTrip usage.SinkConfig
			if err := codec.decode(raw, &roundTrip); err != nil || (roundTrip.Fields == nil) != (fields == nil) {
				t.Fatalf("mask roundtrip %q: %+v, %v", raw, roundTrip, err)
			}
		}
	}
}

func TestWebSearchCallsMetering(t *testing.T) {
	t.Parallel()

	t.Run("unary_native_plus_gateway_tracker", func(t *testing.T) {
		t.Parallel()
		p, sink := newCapturePlugin(t)
		ctx := requestCtx(t.Context())
		tr := websearchctx.ResetTracker(ctx)
		tr.MarkExecuted()
		_, _, _ = p.PreLLMHook(ctx, &schemas.BifrostRequest{RequestType: schemas.ChatCompletionRequest})
		_, _, _ = p.PostLLMHook(ctx, &schemas.BifrostResponse{
			ChatResponse: &schemas.BifrostChatResponse{
				Usage: &schemas.BifrostLLMUsage{
					PromptTokens:     10,
					CompletionTokens: 5,
					ToolUsage:        &schemas.ToolUsage{WebSearch: &schemas.WebSearchToolUsage{NumRequests: 2}},
				},
			},
		}, nil)
		ev := onlyEvent(t, p, sink)
		ce := usage.NewCloudEvent(ev)
		if ev.WebSearchCalls != 3 || ce.Data.WebSearchCalls != 3 {
			t.Fatalf("WebSearchCalls = (%d, %d), want 3", ev.WebSearchCalls, ce.Data.WebSearchCalls)
		}
	})

	t.Run("interrupted_stream_keeps_completed_search_past_provisional_zero", func(t *testing.T) {
		t.Parallel()
		p, sink := newCapturePlugin(t)
		reqCtx, cancel := context.WithCancel(t.Context())
		ctx := requestCtx(reqCtx)
		_, _, _ = p.PreLLMHook(ctx, &schemas.BifrostRequest{RequestType: schemas.ResponsesStreamRequest})
		_, _, _ = p.PostLLMHook(ctx, &schemas.BifrostResponse{
			ResponsesStreamResponse: &schemas.BifrostResponsesStreamResponse{
				Type: schemas.ResponsesStreamResponseTypeCreated,
				Response: &schemas.BifrostResponsesResponse{
					Usage: &schemas.ResponsesResponseUsage{
						ServerSideToolUsageDetails: &schemas.ResponsesServerSideToolUsageDetails{WebSearchCalls: 0},
					},
				},
			},
		}, nil)
		_, _, _ = p.PostLLMHook(ctx, &schemas.BifrostResponse{
			ResponsesStreamResponse: &schemas.BifrostResponsesStreamResponse{
				Type:        schemas.ResponsesStreamResponseTypeWebSearchCallCompleted,
				ItemID:      new("ws_1"),
				OutputIndex: new(0),
			},
		}, nil)
		cancel()
		ctx.SetValue(schemas.BifrostContextKeyStreamEndIndicator, true)
		_, _, _ = p.PostLLMHook(ctx, nil, &schemas.BifrostError{
			Error: &schemas.ErrorField{Type: new(schemas.RequestCancelled)},
		})
		ev := onlyEvent(t, p, sink)
		if ev.Outcome != usage.OutcomePartial || ev.WebSearchCalls != 1 {
			t.Fatalf("outcome=%q web_search_calls=%d, want partial, 1", ev.Outcome, ev.WebSearchCalls)
		}
	})

	t.Run("terminal_open_page_reconciles_to_zero", func(t *testing.T) {
		t.Parallel()
		p, sink := newCapturePlugin(t)
		ctx := requestCtx(t.Context())
		_, _, _ = p.PreLLMHook(ctx, &schemas.BifrostRequest{RequestType: schemas.ResponsesStreamRequest})
		_, _, _ = p.PostLLMHook(ctx, &schemas.BifrostResponse{
			ResponsesStreamResponse: &schemas.BifrostResponsesStreamResponse{
				Type:        schemas.ResponsesStreamResponseTypeWebSearchCallCompleted,
				ItemID:      new("ws_open"),
				OutputIndex: new(0),
			},
		}, nil)
		ctx.SetValue(schemas.BifrostContextKeyStreamEndIndicator, true)
		_, _, _ = p.PostLLMHook(ctx, &schemas.BifrostResponse{
			ResponsesStreamResponse: &schemas.BifrostResponsesStreamResponse{
				Type: schemas.ResponsesStreamResponseTypeCompleted,
				Response: &schemas.BifrostResponsesResponse{
					Usage: &schemas.ResponsesResponseUsage{InputTokens: 5, OutputTokens: 3},
					Output: []schemas.ResponsesMessage{{
						ID:     new("ws_open"),
						Type:   new(schemas.ResponsesMessageTypeWebSearchCall),
						Status: new(schemas.ResponsesResponseStatusCompleted),
						ResponsesToolMessage: &schemas.ResponsesToolMessage{
							Action: &schemas.ResponsesToolMessageActionStruct{
								ResponsesWebSearchToolCallAction: &schemas.ResponsesWebSearchToolCallAction{Type: "open_page"},
							},
						},
					}},
				},
			},
		}, nil)
		ev := onlyEvent(t, p, sink)
		if ev.WebSearchCalls != 0 {
			t.Fatalf("WebSearchCalls = %d, want 0 for open_page", ev.WebSearchCalls)
		}
	})

	t.Run("post_search_failure_settles_without_transport_backstop", func(t *testing.T) {
		t.Parallel()
		p, sink := newCapturePlugin(t)
		ctx := requestCtx(t.Context())
		req := chatReq("primary", schemas.Fallback{Provider: schemas.OpenAI, Model: "backup"})
		_, _, _ = p.PreLLMHook(ctx, req)
		websearchctx.ResetTracker(ctx).MarkExecuted()
		_, _, _ = p.PostLLMHook(ctx, nil, &schemas.BifrostError{
			Error:      &schemas.ErrorField{Message: "upstream failure after search"},
			StatusCode: new(502),
		})
		if p.Status()["open_requests"] != 0 {
			t.Fatalf("post-search failure left request open: %+v", p.Status())
		}
		// A second request admits immediately without relying on transport cleanup.
		ctx2 := requestCtx(t.Context())
		_, _, _ = p.PreLLMHook(ctx2, chatReq("second"))
		_, _, _ = p.PostLLMHook(ctx2, &schemas.BifrostResponse{
			ChatResponse: &schemas.BifrostChatResponse{Usage: &schemas.BifrostLLMUsage{PromptTokens: 2, CompletionTokens: 1}},
		}, nil)
		if err := p.Cleanup(); err != nil {
			t.Fatal(err)
		}
		events := sink.snapshot()
		if len(events) != 2 || events[0].Outcome != usage.OutcomeFailed || events[0].WebSearchCalls != 1 || events[1].Outcome != usage.OutcomeSuccess {
			t.Fatalf("events = %+v, want [failed(ws=1), success]", events)
		}
	})

	t.Run("billed_error_explicit_zero_overrides_inferred_stream_search", func(t *testing.T) {
		t.Parallel()
		p, sink := newCapturePlugin(t)
		reqCtx, cancel := context.WithCancel(t.Context())
		ctx := requestCtx(reqCtx)
		_, _, _ = p.PreLLMHook(ctx, &schemas.BifrostRequest{RequestType: schemas.ResponsesStreamRequest})
		_, _, _ = p.PostLLMHook(ctx, &schemas.BifrostResponse{
			ResponsesStreamResponse: &schemas.BifrostResponsesStreamResponse{
				Type:        schemas.ResponsesStreamResponseTypeWebSearchCallCompleted,
				ItemID:      new("ws_err"),
				OutputIndex: new(0),
			},
		}, nil)
		cancel()
		ctx.SetValue(schemas.BifrostContextKeyStreamEndIndicator, true)
		errResp := &schemas.BifrostError{
			Error: &schemas.ErrorField{Type: new(schemas.RequestCancelled)},
		}
		errResp.ExtraFields.BilledUsage = &schemas.BifrostLLMUsage{
			ToolUsage: &schemas.ToolUsage{WebSearch: &schemas.WebSearchToolUsage{NumRequests: 0}},
		}
		_, _, _ = p.PostLLMHook(ctx, nil, errResp)
		ev := onlyEvent(t, p, sink)
		if ev.Outcome != usage.OutcomePartial || ev.WebSearchCalls != 0 {
			t.Fatalf("outcome=%q web_search_calls=%d, want partial, 0", ev.Outcome, ev.WebSearchCalls)
		}
	})
}
