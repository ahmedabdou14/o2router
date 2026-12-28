package settle_test

import (
	"testing"

	"github.com/maximhq/bifrost/core/schemas"

	"github.com/ahmedabdou14/o2router/internal/settle"
)

func wsItem(id, status, actionType string) schemas.ResponsesMessage {
	msg := schemas.ResponsesMessage{
		ID:     new(id),
		Type:   new(schemas.ResponsesMessageTypeWebSearchCall),
		Status: new(status),
	}
	if actionType != "" {
		action := &schemas.ResponsesToolMessageActionStruct{}
		if actionType == "find_in_page" {
			action.ResponsesComputerToolCallAction = &schemas.ResponsesComputerToolCallAction{Type: actionType}
		} else {
			action.ResponsesWebSearchToolCallAction = &schemas.ResponsesWebSearchToolCallAction{Type: actionType}
		}
		msg.ResponsesToolMessage = &schemas.ResponsesToolMessage{Action: action}
	}
	return msg
}

func TestWebSearchCallsUnary(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name    string
		resp    *schemas.BifrostResponse
		failure *schemas.BifrostError
		want    int
	}{
		{
			name: "chat_tool_usage",
			resp: &schemas.BifrostResponse{
				ChatResponse: &schemas.BifrostChatResponse{
					Usage: &schemas.BifrostLLMUsage{ToolUsage: &schemas.ToolUsage{WebSearch: &schemas.WebSearchToolUsage{NumRequests: 2}}},
				},
			},
			want: 2,
		},
		{
			name: "responses_explicit_zero_wins_over_items",
			resp: &schemas.BifrostResponse{
				ResponsesResponse: &schemas.BifrostResponsesResponse{
					Usage:  &schemas.ResponsesResponseUsage{ServerSideToolUsageDetails: &schemas.ResponsesServerSideToolUsageDetails{WebSearchCalls: 0}},
					Output: []schemas.ResponsesMessage{wsItem("ws_1", "completed", "search")},
				},
			},
			want: 0,
		},
		{
			name: "responses_infers_search_and_excludes_non_search",
			resp: &schemas.BifrostResponse{
				ResponsesResponse: &schemas.BifrostResponsesResponse{
					Output: []schemas.ResponsesMessage{
						wsItem("ws_1", "completed", "search"),
						wsItem("ws_2", "completed", "open_page"),
						wsItem("ws_3", "completed", "find"),
						wsItem("ws_4", "completed", "find_in_page"),
						wsItem("ws_5", "in_progress", "search"),
						wsItem("ws_6", "completed", ""),
					},
				},
			},
			want: 2,
		},
		{
			name: "billed_usage_on_failure",
			failure: &schemas.BifrostError{
				ExtraFields: schemas.BifrostErrorExtraFields{
					BilledUsage: &schemas.BifrostLLMUsage{ToolUsage: &schemas.ToolUsage{WebSearch: &schemas.WebSearchToolUsage{NumRequests: 1}}},
				},
			},
			want: 1,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := settle.WebSearchCalls(tc.resp, tc.failure); got != tc.want {
				t.Fatalf("WebSearchCalls = %d, want %d", got, tc.want)
			}
		})
	}
}

func TestReportedStreamWebSearchReconciliation(t *testing.T) {
	t.Parallel()

	t.Run("provisional_zero_does_not_wipe_interrupted_stream", func(t *testing.T) {
		t.Parallel()
		var rep settle.Reported
		rep.ObserveWebSearch(&schemas.BifrostResponse{
			ResponsesStreamResponse: &schemas.BifrostResponsesStreamResponse{
				Type: schemas.ResponsesStreamResponseTypeCreated,
				Response: &schemas.BifrostResponsesResponse{
					Usage: &schemas.ResponsesResponseUsage{
						ServerSideToolUsageDetails: &schemas.ResponsesServerSideToolUsageDetails{WebSearchCalls: 0},
					},
				},
			},
		})
		rep.ObserveWebSearch(&schemas.BifrostResponse{
			ResponsesStreamResponse: &schemas.BifrostResponsesStreamResponse{
				Type:        schemas.ResponsesStreamResponseTypeWebSearchCallCompleted,
				ItemID:      new("ws_1"),
				OutputIndex: new(0),
			},
		})
		got, explicit := rep.LastWebSearchCallsWithExplicit()
		if got != 1 || explicit {
			t.Fatalf("got (%d, %v), want (1, false)", got, explicit)
		}
	})

	t.Run("open_page_reconciled_on_completed_response", func(t *testing.T) {
		t.Parallel()
		var rep settle.Reported
		rep.ObserveWebSearch(&schemas.BifrostResponse{
			ResponsesStreamResponse: &schemas.BifrostResponsesStreamResponse{
				Type:        schemas.ResponsesStreamResponseTypeWebSearchCallCompleted,
				ItemID:      new("ws_open"),
				OutputIndex: new(0),
			},
		})
		rep.ObserveWebSearch(&schemas.BifrostResponse{
			ResponsesStreamResponse: &schemas.BifrostResponsesStreamResponse{
				Type: schemas.ResponsesStreamResponseTypeCompleted,
				Response: &schemas.BifrostResponsesResponse{
					Output: []schemas.ResponsesMessage{wsItem("ws_open", "completed", "open_page")},
				},
			},
		})
		got, explicit := rep.LastWebSearchCallsWithExplicit()
		if got != 0 || explicit {
			t.Fatalf("got (%d, %v), want (0, false)", got, explicit)
		}
	})

	t.Run("terminal_explicit_zero_overrides_and_reset_clears", func(t *testing.T) {
		t.Parallel()
		var rep settle.Reported
		rep.ObserveWebSearch(&schemas.BifrostResponse{
			ResponsesStreamResponse: &schemas.BifrostResponsesStreamResponse{
				Type:   schemas.ResponsesStreamResponseTypeWebSearchCallCompleted,
				ItemID: new("ws_1"),
			},
		})
		rep.ObserveWebSearch(&schemas.BifrostResponse{
			ResponsesStreamResponse: &schemas.BifrostResponsesStreamResponse{
				Type: schemas.ResponsesStreamResponseTypeCompleted,
				Response: &schemas.BifrostResponsesResponse{
					Usage: &schemas.ResponsesResponseUsage{
						ServerSideToolUsageDetails: &schemas.ResponsesServerSideToolUsageDetails{WebSearchCalls: 0},
					},
				},
			},
		})
		if got, explicit := rep.LastWebSearchCallsWithExplicit(); got != 0 || !explicit {
			t.Fatalf("got (%d, %v), want (0, true)", got, explicit)
		}
		rep.Reset()
		if got, explicit := rep.LastWebSearchCallsWithExplicit(); got != 0 || explicit {
			t.Fatalf("after Reset: got (%d, %v), want (0, false)", got, explicit)
		}
	})
}
