package usage_test

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/maximhq/bifrost/core/schemas"

	"github.com/ahmedabdou14/o2router/internal/settle"
	"github.com/ahmedabdou14/o2router/plugins/usage"
)

func newCapturePlugin(t *testing.T) (*usage.Plugin, *captureSink) {
	t.Helper()
	sink := &captureSink{}
	p, err := usage.NewWithSinks(context.Background(), usage.Config{
		FlushEvery:   10 * time.Millisecond,
		DrainTimeout: time.Second,
	}, []usage.NamedSink{{Name: "capture", Sink: sink}}, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatalf("NewWithSinks: %v", err)
	}
	t.Cleanup(func() { _ = p.Cleanup() })
	return p, sink
}

// requestCtx is a request context as real Bifrost builds it: the fallback
// index is set, to 0, on the primary attempt of every request.
func requestCtx(parent context.Context) *schemas.BifrostContext {
	bc := schemas.NewBifrostContext(parent, schemas.NoDeadline)
	bc.SetValue(schemas.BifrostContextKeyFallbackIndex, 0)
	return bc
}

func billedErr(errType string, prompt, completion int) *schemas.BifrostError {
	e := &schemas.BifrostError{Error: &schemas.ErrorField{Message: "upstream failed"}}
	if errType != "" {
		e.Error.Type = new(errType)
	}
	e.ExtraFields.BilledUsage = &schemas.BifrostLLMUsage{PromptTokens: prompt, CompletionTokens: completion}
	return e
}

func onlyEvent(t *testing.T, p *usage.Plugin, sink *captureSink) usage.Event {
	t.Helper()
	if err := p.Cleanup(); err != nil {
		t.Fatalf("Cleanup: %v", err)
	}
	events := sink.snapshot()
	if len(events) != 1 {
		t.Fatalf("got %d events, want 1: %+v", len(events), events)
	}
	return events[0]
}

func TestUsagePlugin_TerminalErrorSettlesBilledUsage(t *testing.T) {
	t.Parallel()
	for name, errType := range map[string]string{"upstream": "", "timeout": schemas.RequestTimedOut} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			p, sink := newCapturePlugin(t)
			bc := requestCtx(context.Background())
			hreq := &schemas.HTTPRequest{Headers: map[string]string{"x-bf-vk": "vk-terminal"}}
			_, _ = p.HTTPTransportPreHook(bc, hreq)
			req := &schemas.BifrostRequest{RequestType: schemas.ChatCompletionRequest, ChatRequest: &schemas.BifrostChatRequest{Provider: schemas.OpenAI, Model: "gpt-4o"}}
			_, _, _ = p.PreLLMHook(bc, req)
			_, _, _ = p.PostLLMHook(bc, nil, billedErr(errType, 5, 2))
			if p.Status()["open_requests"] != 0 {
				t.Fatalf("the last attempt's error left the request open: %+v", p.Status())
			}
			_ = p.HTTPTransportPostHook(bc, hreq, nil)
			ev := onlyEvent(t, p, sink)
			if ev.Outcome != usage.OutcomeFailed || ev.InputTokens != 5 || ev.OutputTokens != 2 {
				t.Fatalf("event = %+v, want a failed event with the billed usage", ev)
			}
		})
	}
}

// TestUsagePlugin_CancelledStreamSettlesBilledUsage cancels the client's
// context first, as a disconnect does, and runs Bifrost's cancellation
// PostLLMHook after: the event carries what the stream billed.
func TestUsagePlugin_CancelledStreamSettlesBilledUsage(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		p, sink := newCapturePlugin(t)
		root, cancel := context.WithCancel(context.Background())
		bc := requestCtx(root)
		hreq := &schemas.HTTPRequest{Headers: map[string]string{"x-bf-vk": "vk-disconnect"}}
		_, _ = p.HTTPTransportPreHook(bc, hreq)
		_, _, _ = p.PreLLMHook(bc, newUsageStreamReq("gpt-4o"))
		_, _, _ = p.PostLLMHook(bc, newChatOutputChunk("hello"), nil)

		cancel()
		synctest.Wait()
		bc.SetValue(schemas.BifrostContextKeyStreamEndIndicator, true)
		_, _, _ = p.PostLLMHook(bc, nil, billedErr(schemas.RequestCancelled, 9, 4))
		time.Sleep(2 * time.Second)
		ev := onlyEvent(t, p, sink)
		if ev.Outcome != usage.OutcomePartial || ev.InputTokens != 9 || ev.OutputTokens != 4 {
			t.Fatalf("event = %+v, want a partial event with the billed usage", ev)
		}
	})
}

// TestUsagePlugin_SSEBackstopReadsInferenceCancellation covers a native SSE
// stream the client cancelled before output: the transport context stays live,
// so only the inference root shows the cancellation.
func TestUsagePlugin_SSEBackstopReadsInferenceCancellation(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		p, sink := newCapturePlugin(t)
		transport := requestCtx(context.Background())
		hreq := &schemas.HTTPRequest{}
		_, _ = p.HTTPTransportPreHook(transport, hreq)
		inference := requestCtx(transport)
		pluginCtx := inference.WithPluginScope(new(p.GetName()))
		_, _, _ = p.PreLLMHook(pluginCtx, newUsageStreamReq("gpt-4o"))
		pluginCtx.ReleasePluginScope()
		inference.Cancel()

		hresp := &schemas.HTTPResponse{StatusCode: http.StatusOK, Headers: map[string]string{"Content-Type": "text/event-stream"}}
		for range 2 {
			_ = p.HTTPTransportPostHook(transport, hreq, hresp)
		}
		if p.Status()["open_requests"] != 0 {
			t.Fatal("transport backstop did not settle immediately")
		}
		inference.SetValue(schemas.BifrostContextKeyStreamEndIndicator, true)
		_, _, _ = p.PostLLMHook(inference, nil, billedErr(schemas.RequestCancelled, 9, 4))
		time.Sleep(2 * time.Second)
		if ev := onlyEvent(t, p, sink); ev.Outcome != usage.OutcomeCancelled || ev.HasTokens() {
			t.Fatalf("event = %+v, want one cancelled event with no tokens", ev)
		}
	})
}

func TestUsagePlugin_UnaryBackstopIgnoresInferenceCleanup(t *testing.T) {
	t.Parallel()
	p, sink := newCapturePlugin(t)
	transport := requestCtx(context.Background())
	hreq := &schemas.HTTPRequest{}
	_, _ = p.HTTPTransportPreHook(transport, hreq)
	inference := requestCtx(transport)
	_, _, _ = p.PreLLMHook(inference, chatReq("primary", schemas.Fallback{Provider: schemas.OpenAI, Model: "next"}))
	_, _, _ = p.PostLLMHook(inference, nil, billedErr("", 4, 1))

	// No fallback ran. The unary handler cancels inference on return, before
	// the middleware invokes the post-hook with the still-live transport.
	inference.Cancel()
	_ = p.HTTPTransportPostHook(transport, hreq, &schemas.HTTPResponse{StatusCode: http.StatusBadGateway})
	if ev := onlyEvent(t, p, sink); ev.Outcome != usage.OutcomeFailed || ev.WastedInputTokens != 4 || ev.WastedOutputTokens != 1 {
		t.Fatalf("want one failed event carrying the skipped fallback chain's usage, got %+v", ev)
	}
}

func TestUsagePlugin_PerAttemptSkipsUnadmittedFallback(t *testing.T) {
	t.Parallel()
	sink := &captureSink{}
	p, err := usage.NewWithSinks(t.Context(), usage.Config{PerAttempt: true}, []usage.NamedSink{{Name: "capture", Sink: sink}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = p.Cleanup() })
	transport := requestCtx(t.Context())
	hreq := &schemas.HTTPRequest{}
	_, _ = p.HTTPTransportPreHook(transport, hreq)
	inference := requestCtx(transport)
	inference.SetValue(schemas.BifrostContextKeyModelCatalog, flatCatalog{dollars: 0.1})
	_, _, _ = p.PreLLMHook(inference, chatReq("primary", schemas.Fallback{Provider: schemas.Anthropic, Model: "skipped"}))
	_, _, _ = p.PostLLMHook(inference, nil, billedErr("", 4, 1))

	// Bifrost advances the index before checking the fallback provider's configuration.
	inference.SetValue(schemas.BifrostContextKeyFallbackIndex, 1)
	inference.Cancel()
	for range 2 {
		_ = p.HTTPTransportPostHook(transport, hreq, &schemas.HTTPResponse{StatusCode: http.StatusBadGateway})
	}
	if p.Status()["open_requests"] != 0 {
		t.Fatalf("skipped fallback left request open: %+v", p.Status())
	}
	ev := onlyEvent(t, p, sink)
	if ev.Outcome != usage.OutcomeFailed || ev.Model != "primary" || ev.AttemptIndex != 1 ||
		ev.InputTokens != 4 || ev.OutputTokens != 1 || ev.CostMicroUSD != 100_000 {
		t.Fatalf("want the failed primary's usage, got %+v", ev)
	}
}

// TestUsagePlugin_AbandonedStreamSettlesAfterGrace covers a stream Bifrost
// never reports after the client went away.
func TestUsagePlugin_AbandonedStreamSettlesAfterGrace(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		p, sink := newCapturePlugin(t)
		root, cancel := context.WithCancel(context.Background())
		bc := requestCtx(root)
		_, _ = p.HTTPTransportPreHook(bc, &schemas.HTTPRequest{})
		_, _, _ = p.PreLLMHook(bc, newUsageStreamReq("gpt-4o"))
		_, _, _ = p.PostLLMHook(bc, newChatOutputChunk("hello"), nil)

		cancel()
		time.Sleep(500 * time.Millisecond)
		if p.Status()["open_requests"] != 1 {
			t.Fatalf("settled before Bifrost had a chance to report: %+v", p.Status())
		}
		time.Sleep(time.Second)
		if p.Status()["open_requests"] != 0 {
			t.Fatalf("abandoned stream still open: %+v", p.Status())
		}
		if ev := onlyEvent(t, p, sink); ev.Outcome != usage.OutcomePartial {
			t.Fatalf("event = %+v, want partial", ev)
		}
	})
}

// TestUsagePlugin_EventIDsAreServerMinted reuses one caller request ID for
// two requests: each event still gets its own ID, and the caller's request ID
// travels as data.
func TestUsagePlugin_EventIDsAreServerMinted(t *testing.T) {
	t.Parallel()
	var buf bytes.Buffer
	p, err := usage.NewWithSinks(context.Background(), usage.Config{
		FlushEvery:   10 * time.Millisecond,
		DrainTimeout: time.Second,
	}, []usage.NamedSink{{Name: "jsonl", Sink: usage.NewJSONLSink(&buf)}}, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatalf("NewWithSinks: %v", err)
	}
	req := &schemas.BifrostRequest{RequestType: schemas.ChatCompletionRequest, ChatRequest: &schemas.BifrostChatRequest{Provider: schemas.OpenAI, Model: "gpt-4o"}}
	resp := &schemas.BifrostResponse{ChatResponse: &schemas.BifrostChatResponse{Usage: &schemas.BifrostLLMUsage{PromptTokens: 1, CompletionTokens: 1}}}
	for range 2 {
		bc := requestCtx(context.Background())
		bc.SetValue(schemas.BifrostContextKeyRequestID, "caller-chosen")
		_, _ = p.HTTPTransportPreHook(bc, &schemas.HTTPRequest{})
		_, _, _ = p.PreLLMHook(bc, req)
		_, _, _ = p.PostLLMHook(bc, resp, nil)
	}
	if err := p.Cleanup(); err != nil {
		t.Fatalf("Cleanup: %v", err)
	}

	ids := map[string]bool{}
	for line := range strings.Lines(buf.String()) {
		var ev usage.Event
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			t.Fatal(err)
		}
		var ce map[string]any
		raw, _ := json.Marshal(usage.NewCloudEvent(ev))
		_ = json.Unmarshal(raw, &ce)
		id, _ := ce["id"].(string)
		if id == "" || id == "caller-chosen" || ids[id] {
			t.Fatalf("CloudEvent id %q is empty, the caller's request ID or a repeat", id)
		}
		ids[id] = true
		if data, _ := ce["data"].(map[string]any); data["request_id"] != "caller-chosen" {
			t.Fatalf("CloudEvent data lacks the caller's request ID: %s", raw)
		}
	}
	if len(ids) != 2 {
		t.Fatalf("got %d events, want 2", len(ids))
	}
}

// TestUsagePlugin_EstimatedStreamUsage settles a cancelled stream whose usage
// Bifrost estimated: the event says so, unless the exact tokenizer recounts
// every estimated number.
func TestUsagePlugin_EstimatedStreamUsage(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name       string
		est        schemas.TokenUsageEstimation
		tokenizer  bool
		wantOutput int
		wantSource string
	}{
		{"estimate only", schemas.TokenUsageEstimation{Prompt: true, Completion: true}, false, 4, usage.TokenSourceEstimate},
		{"tokenizer recounts the output", schemas.TokenUsageEstimation{Completion: true}, true, 2, usage.TokenSourceEngineTokenize},
		{"prompt stays estimated", schemas.TokenUsageEstimation{Prompt: true, Completion: true}, true, 2, usage.TokenSourceEstimate},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			p, sink := newCapturePlugin(t)
			if tc.tokenizer {
				p.SetTokenCounter(&stubTokenCounter{})
			}
			bc := requestCtx(context.Background())
			_, _ = p.HTTPTransportPreHook(bc, &schemas.HTTPRequest{})
			_, _, _ = p.PreLLMHook(bc, newUsageStreamReq("gpt-4o"))
			_, _, _ = p.PostLLMHook(bc, newChatOutputChunk("two words"), nil)

			bc.Cancel()
			bc.SetValue(schemas.BifrostContextKeyStreamEndIndicator, true)
			cancelled := billedErr(schemas.RequestCancelled, 9, 4)
			est := tc.est
			est.Tokenizer = "o200k_base"
			cancelled.ExtraFields.BilledUsage.Estimation = &est
			_, _, _ = p.PostLLMHook(bc, nil, cancelled)

			ev := onlyEvent(t, p, sink)
			if ev.InputTokens != 9 || ev.OutputTokens != tc.wantOutput || ev.TokenSource != tc.wantSource {
				t.Fatalf("event = %+v, want input 9, output %d, token_source %q", ev, tc.wantOutput, tc.wantSource)
			}
		})
	}
}

func TestUsagePlugin_ConcurrentPostHookAndEndRequestsDoubleSettle(t *testing.T) {
	t.Parallel()
	for _, withLifecycle := range []bool{false, true} {
		name := "without_lifecycle"
		if withLifecycle {
			name = "with_lifecycle"
		}
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			for range 12 {
				p, sink := newCapturePlugin(t)
				bc := requestCtx(context.Background())
				var lc *settle.Lifecycle
				if withLifecycle {
					lc = settle.ResetRequestLifecycle(bc, nil)
				}
				_, _ = p.HTTPTransportPreHook(bc, &schemas.HTTPRequest{})
				req := &schemas.BifrostRequest{
					RequestType: schemas.ChatCompletionRequest,
					ChatRequest: &schemas.BifrostChatRequest{Provider: schemas.OpenAI, Model: "gpt-4o"},
				}
				if lc != nil {
					lc.BeginAttempt(bc, req)
					lc.EnterWorker()
					lc.BeginLLMCallSpan()
				}
				_, _, _ = p.PreLLMHook(bc, req)

				resp := &schemas.BifrostResponse{
					ChatResponse: &schemas.BifrostChatResponse{
						Usage: &schemas.BifrostLLMUsage{PromptTokens: 13, CompletionTokens: 8},
						ExtraFields: schemas.BifrostResponseExtraFields{
							RequestType: schemas.ChatCompletionRequest,
							RoutingInfo: schemas.RoutingInfo{Provider: schemas.OpenAI},
						},
					},
				}

				start := make(chan struct{})
				var wg sync.WaitGroup
				wg.Go(func() {
					<-start
					_, _, _ = p.PostLLMHook(bc, resp, nil)
					if lc != nil {
						lc.LeaveWorker(bc, nil)
					}
				})
				wg.Go(func() {
					<-start
					_, _ = p.EndRequests(context.Background())
				})
				close(start)
				wg.Wait()

				ev := onlyEvent(t, p, sink)
				if ev.Outcome == usage.OutcomeSuccess && (ev.InputTokens != 13 || ev.OutputTokens != 8) {
					t.Fatalf("success event tokens = (%d, %d), want (13, 8)", ev.InputTokens, ev.OutputTokens)
				}
			}
		})
	}
}

func TestUsagePlugin_InterruptedStreamPreservesNativeWebSearchCalls(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name        string
		cancelFirst bool
		errType     string
		wantOutcome string
	}{
		{name: "cancelled_partial_stream", cancelFirst: true, errType: schemas.RequestCancelled, wantOutcome: usage.OutcomePartial},
		{name: "failed_stream_after_search", cancelFirst: false, errType: "", wantOutcome: usage.OutcomeFailed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			p, sink := newCapturePlugin(t)
			root, cancel := context.WithCancel(t.Context())
			defer cancel()
			bc := requestCtx(root)
			_, _ = p.HTTPTransportPreHook(bc, &schemas.HTTPRequest{Headers: map[string]string{"x-bf-vk": "vk-ws-stream"}})
			req := &schemas.BifrostRequest{
				RequestType: schemas.ResponsesStreamRequest,
				ResponsesRequest: &schemas.BifrostResponsesRequest{
					Provider: schemas.OpenAI,
					Model:    "gpt-4o-mini",
				},
			}
			_, _, _ = p.PreLLMHook(bc, req)

			// Chunks 1-2: two native web_search_call.completed events before any text or final usage.
			for range 2 {
				_, _, _ = p.PostLLMHook(bc, &schemas.BifrostResponse{
					ResponsesStreamResponse: &schemas.BifrostResponsesStreamResponse{
						Type: schemas.ResponsesStreamResponseTypeWebSearchCallCompleted,
					},
				}, nil)
			}
			// Chunk 2: partial text output commits the stream.
			_, _, _ = p.PostLLMHook(bc, &schemas.BifrostResponse{
				ResponsesStreamResponse: &schemas.BifrostResponsesStreamResponse{
					Type:  schemas.ResponsesStreamResponseTypeOutputTextDelta,
					Delta: new("partial answer"),
				},
			}, nil)

			if tc.cancelFirst {
				cancel()
			}
			bc.SetValue(schemas.BifrostContextKeyStreamEndIndicator, true)
			_, _, _ = p.PostLLMHook(bc, nil, billedErr(tc.errType, 12, 4))

			ev := onlyEvent(t, p, sink)
			if ev.Outcome != tc.wantOutcome {
				t.Fatalf("outcome = %q, want %q (ev=%+v)", ev.Outcome, tc.wantOutcome, ev)
			}
			if ev.WebSearchCalls != 2 {
				t.Fatalf("WebSearchCalls = %d, want 2 (ev=%+v)", ev.WebSearchCalls, ev)
			}
		})
	}
}

func TestUsagePlugin_Round7ResponsesStreamWebSearchReconciliation(t *testing.T) {
	t.Parallel()

	t.Run("provisional_zero_on_response_created_preserves_interrupted_searches", func(t *testing.T) {
		t.Parallel()
		p, sink := newCapturePlugin(t)
		root, cancel := context.WithCancel(t.Context())
		defer cancel()
		bc := requestCtx(root)
		_, _ = p.HTTPTransportPreHook(bc, &schemas.HTTPRequest{Headers: map[string]string{"x-bf-vk": "vk-ws-r7"}})
		_, _, _ = p.PreLLMHook(bc, &schemas.BifrostRequest{
			RequestType: schemas.ResponsesStreamRequest,
			ResponsesRequest: &schemas.BifrostResponsesRequest{
				Provider: schemas.OpenAI,
				Model:    "gpt-4o-mini",
			},
		})

		_, _, _ = p.PostLLMHook(bc, &schemas.BifrostResponse{
			ResponsesStreamResponse: &schemas.BifrostResponsesStreamResponse{
				Type: schemas.ResponsesStreamResponseTypeCreated,
				Response: &schemas.BifrostResponsesResponse{
					ToolUsage: &schemas.ToolUsage{WebSearch: &schemas.WebSearchToolUsage{NumRequests: 0}},
				},
			},
		}, nil)
		for i, id := range []string{"ws_1", "ws_2"} {
			_, _, _ = p.PostLLMHook(bc, &schemas.BifrostResponse{
				ResponsesStreamResponse: &schemas.BifrostResponsesStreamResponse{
					Type:        schemas.ResponsesStreamResponseTypeWebSearchCallCompleted,
					ItemID:      new(id),
					OutputIndex: new(i),
				},
			}, nil)
		}
		_, _, _ = p.PostLLMHook(bc, &schemas.BifrostResponse{
			ResponsesStreamResponse: &schemas.BifrostResponsesStreamResponse{
				Type:  schemas.ResponsesStreamResponseTypeOutputTextDelta,
				Delta: new("partial"),
			},
		}, nil)
		cancel()
		bc.SetValue(schemas.BifrostContextKeyStreamEndIndicator, true)
		_, _, _ = p.PostLLMHook(bc, nil, billedErr(schemas.RequestCancelled, 12, 4))

		ev := onlyEvent(t, p, sink)
		if ev.WebSearchCalls != 2 {
			t.Fatalf("WebSearchCalls = %d, want 2 (ev=%+v)", ev.WebSearchCalls, ev)
		}
	})

	t.Run("terminal_completed_reconciles_open_page_without_output_item_done", func(t *testing.T) {
		t.Parallel()
		p, sink := newCapturePlugin(t)
		bc := requestCtx(t.Context())
		_, _ = p.HTTPTransportPreHook(bc, &schemas.HTTPRequest{Headers: map[string]string{"x-bf-vk": "vk-ws-r7-term"}})
		_, _, _ = p.PreLLMHook(bc, &schemas.BifrostRequest{
			RequestType: schemas.ResponsesStreamRequest,
			ResponsesRequest: &schemas.BifrostResponsesRequest{
				Provider: schemas.OpenAI,
				Model:    "gpt-4o-mini",
			},
		})

		_, _, _ = p.PostLLMHook(bc, &schemas.BifrostResponse{
			ResponsesStreamResponse: &schemas.BifrostResponsesStreamResponse{
				Type:        schemas.ResponsesStreamResponseTypeWebSearchCallCompleted,
				ItemID:      new("ws_open"),
				OutputIndex: new(0),
			},
		}, nil)
		openPage := schemas.ResponsesMessage{
			ID:     new("ws_open"),
			Type:   new(schemas.ResponsesMessageTypeWebSearchCall),
			Status: new(schemas.ResponsesResponseStatusCompleted),
			ResponsesToolMessage: &schemas.ResponsesToolMessage{
				Action: &schemas.ResponsesToolMessageActionStruct{
					ResponsesWebSearchToolCallAction: &schemas.ResponsesWebSearchToolCallAction{
						Type: "open_page",
						URL:  new("https://docs.example.com"),
					},
				},
			},
		}
		bc.SetValue(schemas.BifrostContextKeyStreamEndIndicator, true)
		_, _, _ = p.PostLLMHook(bc, &schemas.BifrostResponse{
			ResponsesStreamResponse: &schemas.BifrostResponsesStreamResponse{
				Type: schemas.ResponsesStreamResponseTypeCompleted,
				Response: &schemas.BifrostResponsesResponse{
					Output: []schemas.ResponsesMessage{openPage},
					Usage:  &schemas.ResponsesResponseUsage{InputTokens: 10, OutputTokens: 5},
				},
			},
		}, nil)

		ev := onlyEvent(t, p, sink)
		if ev.WebSearchCalls != 0 {
			t.Fatalf("terminal open_page WebSearchCalls = %d, want 0 (ev=%+v)", ev.WebSearchCalls, ev)
		}
	})
}
