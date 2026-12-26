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

func TestWebSearchCallMetering(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		name         string
		rt           schemas.RequestType
		gatewayCalls int
		resp         *schemas.BifrostResponse
		want         int
	}{
		{
			name: "native_chat_tool_usage",
			rt:   schemas.ChatCompletionRequest,
			resp: &schemas.BifrostResponse{
				ChatResponse: &schemas.BifrostChatResponse{
					Usage: &schemas.BifrostLLMUsage{
						PromptTokens:     10,
						CompletionTokens: 5,
						ToolUsage:        &schemas.ToolUsage{WebSearch: &schemas.WebSearchToolUsage{NumRequests: 2}},
					},
				},
			},
			want: 2,
		},
		{
			name: "native_responses_mirrored_tool_usage",
			rt:   schemas.ResponsesRequest,
			resp: &schemas.BifrostResponse{
				ResponsesResponse: &schemas.BifrostResponsesResponse{
					ToolUsage: &schemas.ToolUsage{WebSearch: &schemas.WebSearchToolUsage{NumRequests: 3}},
					Usage: &schemas.ResponsesResponseUsage{
						InputTokens:  12,
						OutputTokens: 8,
						ToolUsage:    &schemas.ToolUsage{WebSearch: &schemas.WebSearchToolUsage{NumRequests: 3}},
					},
				},
			},
			want: 3,
		},
		{
			name: "native_xai_server_side_tool_details",
			rt:   schemas.ResponsesRequest,
			resp: &schemas.BifrostResponse{
				ResponsesResponse: &schemas.BifrostResponsesResponse{
					Usage: &schemas.ResponsesResponseUsage{
						InputTokens:  15,
						OutputTokens: 9,
						ServerSideToolUsageDetails: &schemas.ResponsesServerSideToolUsageDetails{
							WebSearchCalls: 4,
						},
					},
				},
			},
			want: 4,
		},
		{
			name:         "gateway_tracker_counts_without_mutating_provider_usage",
			rt:           schemas.ChatCompletionRequest,
			gatewayCalls: 2,
			resp: &schemas.BifrostResponse{
				ChatResponse: &schemas.BifrostChatResponse{
					Usage: &schemas.BifrostLLMUsage{PromptTokens: 20, CompletionTokens: 10},
				},
			},
			want: 2,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			p, sink := newCapturePlugin(t)
			ctx := requestCtx(t.Context())
			if tt.gatewayCalls > 0 {
				tr := websearchctx.ResetTracker(ctx)
				for range tt.gatewayCalls {
					tr.MarkExecuted()
				}
			}
			_, _, _ = p.PreLLMHook(ctx, &schemas.BifrostRequest{RequestType: tt.rt})
			ctx.SetValue(schemas.BifrostContextKeyStreamEndIndicator, true)
			_, _, _ = p.PostLLMHook(ctx, tt.resp, nil)
			ev := onlyEvent(t, p, sink)
			data := usage.NewCloudEvent(ev).Data
			if ev.WebSearchCalls != tt.want || data.WebSearchCalls != tt.want {
				t.Fatalf("WebSearchCalls: ev=%d ce=%d, want %d", ev.WebSearchCalls, data.WebSearchCalls, tt.want)
			}
		})
	}

	t.Run("mcp_tool_event_does_not_inherit_gateway_search_count", func(t *testing.T) {
		t.Parallel()
		p, sink := newCapturePlugin(t)
		ctx := requestCtx(t.Context())
		tr := websearchctx.ResetTracker(ctx)
		tr.MarkExecuted()
		req := &schemas.BifrostMCPRequest{
			RequestType: schemas.MCPRequestTypeExecuteTool,
			ChatAssistantMessageToolCall: &schemas.ChatAssistantMessageToolCall{
				Function: schemas.ChatAssistantMessageToolCallFunction{Name: new("bifrostInternal-o2_web_search")},
			},
		}
		_, _, _ = p.PreMCPHook(ctx, req)
		_, _, _ = p.PostMCPHook(ctx, &schemas.BifrostMCPResponse{ChatMessage: &schemas.ChatMessage{}}, nil)
		ev := onlyEvent(t, p, sink)
		if ev.WebSearchCalls != 0 {
			t.Fatalf("mcp_tool_call event inherited WebSearchCalls=%d, want 0", ev.WebSearchCalls)
		}
	})

	t.Run("failed_request_with_billed_usage_records_web_search_calls", func(t *testing.T) {
		t.Parallel()
		p, sink := newCapturePlugin(t)
		ctx := requestCtx(t.Context())
		_, _, _ = p.PreLLMHook(ctx, &schemas.BifrostRequest{RequestType: schemas.ChatCompletionRequest})
		billedErr := &schemas.BifrostError{
			StatusCode: new(502),
			Error:      &schemas.ErrorField{Message: "upstream failure"},
			ExtraFields: schemas.BifrostErrorExtraFields{
				RequestType: schemas.ChatCompletionRequest,
				BilledUsage: &schemas.BifrostLLMUsage{
					PromptTokens: 15,
					ToolUsage:    &schemas.ToolUsage{WebSearch: &schemas.WebSearchToolUsage{NumRequests: 2}},
				},
			},
		}
		_, _, _ = p.PostLLMHook(ctx, nil, billedErr)
		ev := onlyEvent(t, p, sink)
		if ev.Outcome != usage.OutcomeFailed {
			t.Fatalf("Outcome = %q, want %q", ev.Outcome, usage.OutcomeFailed)
		}
		if ev.WebSearchCalls != 2 {
			t.Fatalf("WebSearchCalls = %d, want 2", ev.WebSearchCalls)
		}
	})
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
