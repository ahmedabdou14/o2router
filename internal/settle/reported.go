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
}

func (r *Reported) Observe(ctx *schemas.BifrostContext, resp *schemas.BifrostResponse, price bool) {
	u := LLMUsage(resp)
	if u == nil || (u.PromptTokens == 0 && u.CompletionTokens == 0) {
		return
	}
	m := &measurement{usage: u.DeepCopy()}
	if price {
		m.cost = CalculateCost(ctx, resp, nil)
	}
	r.last.Store(m)
}

func (r *Reported) Last() (*schemas.BifrostLLMUsage, int64) {
	if m := r.last.Load(); m != nil {
		return m.usage, m.cost
	}
	return nil, 0
}

// Reset clears the last observed chunk measurement when an attempt is discarded
// or folded as intermediate so a later settlement never reuses stale stream usage.
func (r *Reported) Reset() {
	r.last.Store(nil)
}
