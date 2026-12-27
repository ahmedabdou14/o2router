package settle

import (
	"sync/atomic"

	"github.com/maximhq/bifrost/core/schemas"
)

// Reported keeps the last cumulative measurement from a chunk. A backstop
// may run while the provider still owns its mutable accumulator; it must
// never reach into BifrostContextKeyStreamAccumulatedUsage to read it.
type Reported struct{ last atomic.Pointer[measurement] }

type measurement struct {
	usage                *schemas.BifrostLLMUsage
	cost                 int64
	webSearchCalls       int
	streamWebSearchCalls int
}

func (r *Reported) Observe(ctx *schemas.BifrostContext, resp *schemas.BifrostResponse, price bool) {
	u := LLMUsage(resp)
	hasUsage := u != nil && (u.PromptTokens != 0 || u.CompletionTokens != 0)
	ws := WebSearchCalls(resp, nil)
	completedSearchEvent := resp != nil && resp.ResponsesStreamResponse != nil &&
		resp.ResponsesStreamResponse.Type == schemas.ResponsesStreamResponseTypeWebSearchCallCompleted
	if !hasUsage && ws <= 0 && !completedSearchEvent {
		return
	}
	prev := r.last.Load()
	m := &measurement{}
	if prev != nil {
		m.usage = prev.usage
		m.cost = prev.cost
		m.webSearchCalls = prev.webSearchCalls
		m.streamWebSearchCalls = prev.streamWebSearchCalls
	}
	if hasUsage {
		m.usage = u.DeepCopy()
		if price {
			m.cost = CalculateCost(ctx, resp, nil)
		}
	}
	if completedSearchEvent {
		m.streamWebSearchCalls++
	}
	m.webSearchCalls = max(m.webSearchCalls, ws, m.streamWebSearchCalls)
	r.last.Store(m)
}

func (r *Reported) Last() (*schemas.BifrostLLMUsage, int64) {
	if m := r.last.Load(); m != nil {
		return m.usage, m.cost
	}
	return nil, 0
}

// LastWebSearchCalls returns the maximum provider-native web search call count
// observed across stream chunks for the current attempt.
func (r *Reported) LastWebSearchCalls() int {
	if m := r.last.Load(); m != nil {
		return m.webSearchCalls
	}
	return 0
}

// Reset clears the last observed chunk measurement when an attempt is discarded
// or folded as intermediate so a later settlement never reuses stale stream usage.
func (r *Reported) Reset() {
	r.last.Store(nil)
}
