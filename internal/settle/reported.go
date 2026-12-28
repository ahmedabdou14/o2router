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
	usage *schemas.BifrostLLMUsage
	cost  int64
	ws    webSearchState
}

func (r *Reported) Observe(ctx *schemas.BifrostContext, resp *schemas.BifrostResponse, price bool) {
	u := LLMUsage(resp)
	hasUsage := u != nil && (u.PromptTokens != 0 || u.CompletionTokens != 0)
	prev := r.last.Load()
	m := &measurement{}
	if prev != nil {
		*m = *prev
	}
	wsChanged := observeResponseWebSearch(&m.ws, resp)
	if !hasUsage && !wsChanged {
		return
	}
	if hasUsage {
		m.usage = u.DeepCopy()
		if price {
			m.cost = MicroUSD(ctx.CalculateCost(resp))
		}
	}
	r.last.Store(m)
}

// ObserveWebSearch reconciles web search counters and output items from resp
// into Reported without altering recorded token usage or cost.
func (r *Reported) ObserveWebSearch(resp *schemas.BifrostResponse) {
	if resp == nil {
		return
	}
	prev := r.last.Load()
	m := &measurement{}
	if prev != nil {
		*m = *prev
	}
	if !observeResponseWebSearch(&m.ws, resp) {
		return
	}
	r.last.Store(m)
}

func (r *Reported) Last() (*schemas.BifrostLLMUsage, int64) {
	if m := r.last.Load(); m != nil {
		return m.usage, m.cost
	}
	return nil, 0
}

// LastWebSearchCallsWithExplicit returns the observed provider-native web search
// call count together with whether an explicit provider counter was observed.
func (r *Reported) LastWebSearchCallsWithExplicit() (count int, explicit bool) {
	if m := r.last.Load(); m != nil {
		return m.ws.count()
	}
	return 0, false
}

// Reset clears the last observed chunk measurement when a fallback attempt
// fails so a later attempt does not inherit stale stream measurements.
func (r *Reported) Reset() {
	r.last.Store(nil)
}
