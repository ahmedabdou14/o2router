package settle

import (
	"maps"
	"strconv"
	"strings"
	"sync/atomic"

	"github.com/maximhq/bifrost/core/schemas"
)

// Reported keeps the last cumulative measurement from a chunk. A backstop
// may run while the provider still owns its mutable accumulator; it must
// never reach into BifrostContextKeyStreamAccumulatedUsage to read it.
type Reported struct{ last atomic.Pointer[measurement] }

type streamSearchItemState uint8

const (
	streamItemUnset streamSearchItemState = iota
	streamItemPendingCompleted
	streamItemConfirmedSearch
	streamItemConfirmedNonSearch
)

type streamSearchEvent struct {
	kind      streamSearchItemState
	itemID    string
	hasOutIdx bool
	outIdx    int
}

type measurement struct {
	usage                  *schemas.BifrostLLMUsage
	cost                   int64
	providerWebSearchKnown bool
	providerWebSearchCalls int
	outputWebSearchCalls   int
	streamItems            map[string]streamSearchItemState
	streamIdxKey           map[int]string
	unkeyedCompleted       int
	unkeyedSearchDone      int
	unkeyedNonSearchDone   int
}

func (r *Reported) Observe(ctx *schemas.BifrostContext, resp *schemas.BifrostResponse, price bool) {
	u := LLMUsage(resp)
	hasUsage := u != nil && (u.PromptTokens != 0 || u.CompletionTokens != 0)
	explicitWS, explicitKnown := observedExplicitWebSearchCalls(resp)
	fallbackWS := 0
	if resp == nil || resp.ResponsesStreamResponse == nil {
		fallbackWS = WebSearchCalls(resp, nil)
	}
	ev := classifyStreamSearchEvent(resp)
	completedItems := classifyCompletedResponseSearchEvents(resp)
	if !hasUsage && !explicitKnown && fallbackWS <= 0 && ev.kind == streamItemUnset && len(completedItems) == 0 {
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
	applyObservedWebSearch(m, explicitWS, explicitKnown, fallbackWS, ev, completedItems)
	r.last.Store(m)
}

// ObserveWebSearch reconciles web search counters and output items from resp
// (such as a terminal response.completed stream chunk) into Reported without
// altering recorded token usage or cost.
func (r *Reported) ObserveWebSearch(resp *schemas.BifrostResponse) {
	if resp == nil {
		return
	}
	explicitWS, explicitKnown := observedExplicitWebSearchCalls(resp)
	fallbackWS := 0
	if resp.ResponsesStreamResponse == nil {
		fallbackWS = WebSearchCalls(resp, nil)
	}
	ev := classifyStreamSearchEvent(resp)
	completedItems := classifyCompletedResponseSearchEvents(resp)
	if !explicitKnown && fallbackWS <= 0 && ev.kind == streamItemUnset && len(completedItems) == 0 {
		return
	}
	prev := r.last.Load()
	m := &measurement{}
	if prev != nil {
		*m = *prev
	}
	applyObservedWebSearch(m, explicitWS, explicitKnown, fallbackWS, ev, completedItems)
	r.last.Store(m)
}

func observedExplicitWebSearchCalls(resp *schemas.BifrostResponse) (int, bool) {
	n, known := explicitResponseWebSearchCalls(resp)
	if !known {
		return 0, false
	}
	// OpenAI Responses streams can emit a provisional 0 counter on non-terminal
	// lifecycle events (such as response.created) before any search executes.
	// Accept explicit 0 only on terminal stream events or non-stream responses.
	if n == 0 && resp != nil && resp.ResponsesStreamResponse != nil &&
		!isTerminalResponsesStreamEvent(resp.ResponsesStreamResponse.Type) {
		return 0, false
	}
	return n, true
}

func isTerminalResponsesStreamEvent(t schemas.ResponsesStreamResponseType) bool {
	return t == schemas.ResponsesStreamResponseTypeCompleted ||
		t == schemas.ResponsesStreamResponseTypeIncomplete ||
		t == schemas.ResponsesStreamResponseTypeFailed
}

func applyObservedWebSearch(
	m *measurement,
	explicitWS int,
	explicitKnown bool,
	fallbackWS int,
	ev streamSearchEvent,
	completedItems []streamSearchEvent,
) {
	if explicitKnown {
		if m.providerWebSearchKnown {
			m.providerWebSearchCalls = max(m.providerWebSearchCalls, explicitWS)
		} else {
			m.providerWebSearchKnown = true
			m.providerWebSearchCalls = explicitWS
		}
	}
	m.outputWebSearchCalls = max(m.outputWebSearchCalls, fallbackWS)
	if ev.kind != streamItemUnset {
		recordStreamSearchEvent(m, ev)
	}
	for _, itemEv := range completedItems {
		recordStreamSearchEvent(m, itemEv)
	}
}

func classifyCompletedResponseSearchEvents(resp *schemas.BifrostResponse) []streamSearchEvent {
	if resp == nil || resp.ResponsesStreamResponse == nil || resp.ResponsesStreamResponse.Response == nil {
		return nil
	}
	out := resp.ResponsesStreamResponse.Response.Output
	if len(out) == 0 {
		return nil
	}
	var events []streamSearchEvent
	for i := range out {
		completed, nonSearch := classifyCompletedWebSearchItem(&out[i])
		if !completed {
			continue
		}
		ev := streamSearchEvent{
			hasOutIdx: true,
			outIdx:    i,
			kind:      streamItemConfirmedSearch,
		}
		if out[i].ID != nil {
			ev.itemID = strings.TrimSpace(*out[i].ID)
		}
		if nonSearch {
			ev.kind = streamItemConfirmedNonSearch
		}
		events = append(events, ev)
	}
	return events
}

func recordStreamSearchEvent(m *measurement, ev streamSearchEvent) {
	key, hasKey := resolveStreamSearchKey(m, ev)
	if !hasKey {
		switch ev.kind {
		case streamItemPendingCompleted:
			m.unkeyedCompleted++
		case streamItemConfirmedSearch:
			m.unkeyedSearchDone++
		case streamItemConfirmedNonSearch:
			m.unkeyedNonSearchDone++
		case streamItemUnset:
		}
		return
	}
	items := maps.Clone(m.streamItems)
	if items == nil {
		items = make(map[string]streamSearchItemState, 4)
	}
	idxKey := maps.Clone(m.streamIdxKey)
	if ev.hasOutIdx {
		if idxKey == nil {
			idxKey = make(map[int]string, 4)
		}
		if prevKey, ok := idxKey[ev.outIdx]; ok && prevKey != key {
			if prevState, exists := items[prevKey]; exists && items[key] == streamItemUnset {
				items[key] = prevState
			}
			delete(items, prevKey)
		}
		idxKey[ev.outIdx] = key
	}
	cur := items[key]
	if ev.kind == streamItemPendingCompleted {
		if cur == streamItemUnset {
			items[key] = streamItemPendingCompleted
		}
	} else {
		items[key] = ev.kind
	}
	m.streamItems = items
	m.streamIdxKey = idxKey
}

func resolveStreamSearchKey(m *measurement, ev streamSearchEvent) (string, bool) {
	if ev.itemID != "" {
		return "id:" + ev.itemID, true
	}
	if ev.hasOutIdx {
		if existing, ok := m.streamIdxKey[ev.outIdx]; ok && existing != "" {
			return existing, true
		}
		return "idx:" + strconv.Itoa(ev.outIdx), true
	}
	return "", false
}

func classifyStreamSearchEvent(resp *schemas.BifrostResponse) streamSearchEvent {
	if resp == nil || resp.ResponsesStreamResponse == nil {
		return streamSearchEvent{}
	}
	sr := resp.ResponsesStreamResponse
	var ev streamSearchEvent
	if sr.ItemID != nil {
		ev.itemID = strings.TrimSpace(*sr.ItemID)
	}
	if sr.OutputIndex != nil {
		ev.hasOutIdx = true
		ev.outIdx = *sr.OutputIndex
	}
	if sr.Type == schemas.ResponsesStreamResponseTypeWebSearchCallCompleted {
		ev.kind = streamItemPendingCompleted
		return ev
	}
	if sr.Type != schemas.ResponsesStreamResponseTypeOutputItemDone {
		return streamSearchEvent{}
	}
	return classifyOutputItemDoneSearchEvent(sr.Item, ev)
}

func classifyOutputItemDoneSearchEvent(item *schemas.ResponsesMessage, ev streamSearchEvent) streamSearchEvent {
	completed, nonSearch := classifyCompletedWebSearchItem(item)
	if !completed {
		return streamSearchEvent{}
	}
	if item != nil && item.ID != nil {
		if id := strings.TrimSpace(*item.ID); id != "" {
			ev.itemID = id
		}
	}
	if nonSearch {
		ev.kind = streamItemConfirmedNonSearch
	} else {
		ev.kind = streamItemConfirmedSearch
	}
	return ev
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
	n, _ := r.LastWebSearchCallsWithExplicit()
	return n
}

// LastWebSearchCallsWithExplicit returns the observed native web search call
// count together with whether an explicit provider counter was observed.
func (r *Reported) LastWebSearchCallsWithExplicit() (count int, explicit bool) {
	m := r.last.Load()
	if m == nil {
		return 0, false
	}
	if m.providerWebSearchKnown {
		return m.providerWebSearchCalls, true
	}
	keyedCount := 0
	for _, st := range m.streamItems {
		if st == streamItemPendingCompleted || st == streamItemConfirmedSearch {
			keyedCount++
		}
	}
	unkeyedCount := max(m.unkeyedSearchDone, max(0, m.unkeyedCompleted-m.unkeyedNonSearchDone))
	return max(m.outputWebSearchCalls, keyedCount+unkeyedCount), false
}

// Reset clears the last observed chunk measurement when an attempt is discarded
// or folded as intermediate so a later settlement never reuses stale stream usage.
func (r *Reported) Reset() {
	r.last.Store(nil)
}
