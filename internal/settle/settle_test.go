package settle_test

import (
	"context"
	"net/http"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/maximhq/bifrost/core/schemas"

	"github.com/ahmedabdou14/o2router/internal/settle"
)

func TestAbandon(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		run  func(a *settle.Abandon, cancel func())
		want int32
	}{
		{"settles a grace after cancel", func(_ *settle.Abandon, cancel func()) { cancel() }, 1},
		{"stopped before cancel", func(a *settle.Abandon, cancel func()) { a.Stop(); cancel() }, 0},
		{"stopped within the grace", func(a *settle.Abandon, cancel func()) {
			cancel()
			time.Sleep(settle.Grace / 2)
			a.Stop()
		}, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				var a settle.Abandon
				var settled atomic.Int32
				root, cancel := context.WithCancel(t.Context())
				a.Watch(root, func() { settled.Add(1) })
				tc.run(&a, cancel)
				time.Sleep(settle.Grace - time.Nanosecond)
				synctest.Wait()
				if tc.want == 1 && settled.Load() != 0 {
					t.Fatal("settled before the grace ended")
				}
				time.Sleep(time.Minute)
				if got := settled.Load(); got != tc.want {
					t.Fatalf("settled %d times, want %d", got, tc.want)
				}
			})
		})
	}

	t.Run("stopped before watch", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			var a settle.Abandon
			a.Stop()
			root, cancel := context.WithCancel(t.Context())
			cancel()
			a.Watch(root, func() { t.Error("settled after Stop") })
			time.Sleep(time.Minute)
		})
	})
}

func TestFallbacksContinue(t *testing.T) {
	t.Parallel()
	named := []schemas.Fallback{{Provider: schemas.OpenAI, Model: "b"}}
	inferred := []schemas.Fallback{{Provider: schemas.OpenAI, Model: "b", Inferred: true}}
	upstream := &schemas.BifrostError{Error: &schemas.ErrorField{Message: "overloaded"}, StatusCode: new(http.StatusServiceUnavailable)}
	refused := &schemas.BifrostError{Error: &schemas.ErrorField{Message: "bad request"}, StatusCode: new(http.StatusBadRequest)}
	noKey := &schemas.BifrostError{Type: new(schemas.NoKeySupportsModel), Error: &schemas.ErrorField{Message: "no key"}, StatusCode: new(http.StatusBadRequest)}
	cancelled := &schemas.BifrostError{Error: &schemas.ErrorField{Type: new(schemas.RequestCancelled)}}
	final := &schemas.BifrostError{Error: &schemas.ErrorField{Message: "x"}, AllowFallbacks: new(false)}

	cases := []struct {
		name      string
		fallbacks []schemas.Fallback
		index     int
		committed bool
		err       *schemas.BifrostError
		want      bool
	}{
		{"no fallbacks", nil, 0, false, upstream, false},
		{"primary with a fallback left", named, 0, false, upstream, true},
		{"last fallback", named, 1, false, upstream, false},
		{"output already sent", named, 0, true, upstream, false},
		{"client cancelled", named, 0, false, cancelled, false},
		{"fallbacks not allowed", named, 0, false, final, false},
		{"named fallback after a refusal", named, 0, false, refused, true},
		{"inferred fallback after a refusal", inferred, 0, false, refused, false},
		{"inferred fallback after no key fits", inferred, 0, false, noKey, true},
		{"inferred fallback after an outage", inferred, 0, false, upstream, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var f settle.Fallbacks
			f.Observe(&schemas.BifrostRequest{RequestType: schemas.ChatCompletionRequest, ChatRequest: &schemas.BifrostChatRequest{Fallbacks: tc.fallbacks}})
			ctx := schemas.NewBifrostContext(t.Context(), schemas.NoDeadline)
			ctx.SetValue(schemas.BifrostContextKeyFallbackIndex, tc.index)
			if got := f.Continue(ctx, tc.committed, tc.err); got != tc.want {
				t.Fatalf("Continue = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestReportedTracksWebSearchCallsAcrossChunks(t *testing.T) {
	t.Parallel()
	ctx := schemas.NewBifrostContext(t.Context(), schemas.NoDeadline)
	var r settle.Reported

	// Two completed native web_search_call stream events without token usage.
	for range 2 {
		r.Observe(ctx, &schemas.BifrostResponse{
			ResponsesStreamResponse: &schemas.BifrostResponsesStreamResponse{
				Type: schemas.ResponsesStreamResponseTypeWebSearchCallCompleted,
			},
		}, true)
	}
	if got := r.LastWebSearchCalls(); got != 2 {
		t.Fatalf("LastWebSearchCalls after stream search events = %d, want 2", got)
	}

	// Explicit ToolUsage chunk with zero tokens raises the observed maximum.
	r.Observe(ctx, &schemas.BifrostResponse{
		ChatResponse: &schemas.BifrostChatResponse{
			Usage: &schemas.BifrostLLMUsage{
				ToolUsage: &schemas.ToolUsage{
					WebSearch: &schemas.WebSearchToolUsage{NumRequests: 3},
				},
			},
		},
	}, true)
	if got := r.LastWebSearchCalls(); got != 3 {
		t.Fatalf("LastWebSearchCalls after ToolUsage chunk = %d, want 3", got)
	}

	// Later token-bearing chunk without search items must not erase the count.
	r.Observe(ctx, &schemas.BifrostResponse{
		ChatResponse: &schemas.BifrostChatResponse{
			Usage: &schemas.BifrostLLMUsage{PromptTokens: 10, CompletionTokens: 5},
		},
	}, true)
	if got := r.LastWebSearchCalls(); got != 3 {
		t.Fatalf("LastWebSearchCalls after token chunk = %d, want 3", got)
	}
}
