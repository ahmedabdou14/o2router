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
	usage                  *schemas.BifrostLLMUsage
	cost                   int64
	providerWebSearchCalls int
	outputWebSearchCalls   int
	streamWebSearchCalls   int
	streamSearchDone       int
	streamNonSearchDone    int
}

func (r *Reported) Observe(ctx *schemas.BifrostContext, resp *schemas.BifrostResponse, price bool) {
	u := LLMUsage(resp)
	hasUsage := u != nil && (u.PromptTokens != 0 || u.CompletionTokens != 0)
	explicitWS := explicitResponseWebSearchCalls(resp)
	fallbackWS := WebSearchCalls(resp, nil)
	completedSearchEvent, doneSearch, doneNonSearch := classifyStreamSearchEvent(resp)
	if !hasUsage && explicitWS <= 0 && fallbackWS <= 0 && !completedSearchEvent && !doneSearch && !doneNonSearch {
		return
	}
	prev := r.last.Load()
	m := &measurement{}
	if prev != nil {
		*m = *prev
	}
	if hasUsage {
		m.usage = u.DeepCopy()
		if price {
			m.cost = CalculateCost(ctx, resp, nil)
		}
	}
	m.providerWebSearchCalls = max(m.providerWebSearchCalls, explicitWS)
	m.outputWebSearchCalls = max(m.outputWebSearchCalls, fallbackWS)
	if completedSearchEvent {
		m.streamWebSearchCalls++
	}
	if doneSearch {
		m.streamSearchDone++
	}
	if doneNonSearch {
		m.streamNonSearchDone++
	}
	r.last.Store(m)
}

func classifyStreamSearchEvent(resp *schemas.BifrostResponse) (completedEvent, doneSearch, doneNonSearch bool) {
	if resp == nil || resp.ResponsesStreamResponse == nil {
		return false, false, false
	}
	typ := resp.ResponsesStreamResponse.Type
	if typ == schemas.ResponsesStreamResponseTypeWebSearchCallCompleted {
		return true, false, false
	}
	if typ == schemas.ResponsesStreamResponseTypeOutputItemDone {
		if completed, nonSearch := classifyCompletedWebSearchItem(resp.ResponsesStreamResponse.Item); completed {
			return false, !nonSearch, nonSearch
		}
	}
	return false, false, false
}

func (r *Reported) Last() (*schemas.BifrostLLMUsage, int64) {
	if m := r.last.Load(); m != nil {
		return m.usage, m.cost
	}
	return nil, 0
}

// LastWebSearchCalls returns the observed provider-native web search call count
// for the current attempt. Explicit provider counters take precedence over
// output-item or stream-event inference.
func (r *Reported) LastWebSearchCalls() int {
	m := r.last.Load()
	if m == nil {
		return 0
	}
	if m.providerWebSearchCalls > 0 {
		return m.providerWebSearchCalls
	}
	streamEffective := max(0, m.streamWebSearchCalls-m.streamNonSearchDone)
	return max(m.outputWebSearchCalls, m.streamSearchDone, streamEffective)
}

// Reset clears the last observed chunk measurement when an attempt is discarded
// or folded as intermediate so a later settlement never reuses stale stream usage.
func (r *Reported) Reset() {
	r.last.Store(nil)
}
