package usage_test

import (
	"net/http"
	"testing"

	"github.com/maximhq/bifrost/core/schemas"

	"github.com/ahmedabdou14/o2router/plugins/usage"
)

func TestStreamErrorAccounting(t *testing.T) {
	for _, tt := range []struct {
		name, kind, outcome string
		status              int
		output, internal    bool
		in, out             int
	}{
		{"cancel before output", schemas.RequestCancelled, usage.OutcomeCancelled, 499, false, false, 0, 0},
		{"timeout before output", schemas.RequestTimedOut, usage.OutcomeFailed, 504, false, false, 0, 0},
		{"timeout after output", schemas.RequestTimedOut, usage.OutcomePartial, 504, true, false, 8, 3},
		{"provider error after output", "", usage.OutcomeFailed, http.StatusBadGateway, true, false, 0, 0},
		{"internal panic after output", "server_error", usage.OutcomeFailed, http.StatusInternalServerError, true, true, 0, 0},
	} {
		t.Run(tt.name, func(t *testing.T) {
			p, sink := newCapturePlugin(t)
			ctx := requestCtx(t.Context())
			_, _, _ = p.PreLLMHook(ctx, newUsageStreamReq("gpt-4o"))
			if tt.output {
				_, _, _ = p.PostLLMHook(ctx, newChatOutputChunk("visible"), nil)
			}
			e := billedErr(tt.kind, 8, 3)
			e.StatusCode, e.IsBifrostError = &tt.status, tt.internal
			ctx.SetValue(schemas.BifrostContextKeyStreamEndIndicator, true)
			_, _, _ = p.PostLLMHook(ctx, nil, e)
			_ = p.HTTPTransportPostHook(ctx, nil, nil)
			ev := onlyEvent(t, p, sink)
			if ev.Outcome != tt.outcome || ev.InputTokens != tt.in || ev.CachedInputTokens != 0 || ev.OutputTokens != tt.out {
				t.Fatalf("settled %+v", ev)
			}
		})
	}
}
