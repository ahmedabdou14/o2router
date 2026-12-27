package settle

import (
	"maps"
	"strconv"
	"strings"

	"github.com/maximhq/bifrost/core/schemas"
)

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

type webSearchState struct {
	explicitKnown    bool
	explicitTerminal bool
	explicitCalls    int
	outputCalls      int
	streamItems      map[string]streamSearchItemState
	streamIdxKey     map[int]string
	unkeyedCompleted int
	unkeyedSearch    int
	unkeyedNonSearch int
}

// WebSearchCalls returns the number of provider-native web search calls reported
// by resp or billed on failure. Explicit provider counters take precedence over
// inferred completed web_search_call output items, and non-search actions
// (open_page, find, find_in_page) are excluded.
func WebSearchCalls(resp *schemas.BifrostResponse, failure *schemas.BifrostError) int {
	if failure != nil {
		if failure.ExtraFields.BilledUsage != nil {
			n, _ := llmUsageWebSearchCallsExplicit(failure.ExtraFields.BilledUsage)
			return n
		}
		return 0
	}
	if resp == nil {
		return 0
	}
	switch {
	case resp.ChatResponse != nil:
		n, _ := llmUsageWebSearchCallsExplicit(resp.ChatResponse.Usage)
		return n
	case resp.ResponsesResponse != nil:
		return responsesWebSearchCalls(resp.ResponsesResponse)
	case resp.ResponsesStreamResponse != nil:
		return responsesWebSearchCalls(resp.ResponsesStreamResponse.Response)
	case resp.PassthroughResponse != nil && resp.PassthroughResponse.PassthroughUsage != nil:
		n, _ := llmUsageWebSearchCallsExplicit(resp.PassthroughResponse.PassthroughUsage.LLMUsage)
		return n
	default:
		return 0
	}
}

func llmUsageWebSearchCallsExplicit(u *schemas.BifrostLLMUsage) (count int, explicit bool) {
	if u == nil {
		return 0, false
	}
	if u.ToolUsage != nil && u.ToolUsage.WebSearch != nil {
		count = max(count, max(u.ToolUsage.WebSearch.NumRequests, 0))
		explicit = true
	}
	//nolint:staticcheck // SA1019: still populated by Bifrost until 3.0.0
	if u.CompletionTokensDetails != nil && u.CompletionTokensDetails.NumSearchQueries != nil {
		//nolint:staticcheck // SA1019: still populated by Bifrost until 3.0.0
		count = max(count, max(*u.CompletionTokensDetails.NumSearchQueries, 0))
		explicit = true
	}
	return count, explicit
}

func explicitResponseWebSearchCalls(r *schemas.BifrostResponse) (count int, explicit bool) {
	if r == nil {
		return 0, false
	}
	switch {
	case r.ChatResponse != nil:
		return llmUsageWebSearchCallsExplicit(r.ChatResponse.Usage)
	case r.ResponsesResponse != nil:
		return explicitResponsesWebSearchCalls(r.ResponsesResponse)
	case r.ResponsesStreamResponse != nil:
		return explicitResponsesWebSearchCalls(r.ResponsesStreamResponse.Response)
	case r.PassthroughResponse != nil && r.PassthroughResponse.PassthroughUsage != nil:
		return llmUsageWebSearchCallsExplicit(r.PassthroughResponse.PassthroughUsage.LLMUsage)
	default:
		return 0, false
	}
}

func explicitResponsesWebSearchCalls(rr *schemas.BifrostResponsesResponse) (count int, explicit bool) {
	if rr == nil {
		return 0, false
	}
	if rr.ToolUsage != nil && rr.ToolUsage.WebSearch != nil {
		count = max(count, max(rr.ToolUsage.WebSearch.NumRequests, 0))
		explicit = true
	}
	if rr.Usage == nil {
		return count, explicit
	}
	if rr.Usage.ToolUsage != nil && rr.Usage.ToolUsage.WebSearch != nil {
		count = max(count, max(rr.Usage.ToolUsage.WebSearch.NumRequests, 0))
		explicit = true
	}
	if rr.Usage.ServerSideToolUsageDetails != nil {
		count = max(count, max(rr.Usage.ServerSideToolUsageDetails.WebSearchCalls, 0))
		explicit = true
	}
	//nolint:staticcheck // SA1019: still populated by Bifrost until 3.0.0
	if rr.Usage.OutputTokensDetails != nil && rr.Usage.OutputTokensDetails.NumSearchQueries != nil {
		//nolint:staticcheck // SA1019: still populated by Bifrost until 3.0.0
		count = max(count, max(*rr.Usage.OutputTokensDetails.NumSearchQueries, 0))
		explicit = true
	}
	return count, explicit
}

func responsesWebSearchCalls(rr *schemas.BifrostResponsesResponse) int {
	if rr == nil {
		return 0
	}
	if n, explicit := explicitResponsesWebSearchCalls(rr); explicit {
		return n
	}
	n := 0
	for i := range rr.Output {
		if completed, nonSearch := classifyCompletedWebSearchItem(&rr.Output[i]); completed && !nonSearch {
			n++
		}
	}
	return n
}

func classifyCompletedWebSearchItem(item *schemas.ResponsesMessage) (completed, nonSearch bool) {
	if item == nil || item.Type == nil || *item.Type != schemas.ResponsesMessageTypeWebSearchCall {
		return false, false
	}
	if item.Status == nil || !strings.EqualFold(*item.Status, schemas.ResponsesResponseStatusCompleted) {
		return false, false
	}
	if actionType := webSearchCallActionType(item); actionType != "" && !strings.EqualFold(actionType, "search") {
		return true, true
	}
	return true, false
}

func webSearchCallActionType(item *schemas.ResponsesMessage) string {
	if item == nil || item.ResponsesToolMessage == nil || item.Action == nil {
		return ""
	}
	a := item.Action
	switch {
	case a.ResponsesWebSearchToolCallAction != nil:
		return strings.TrimSpace(a.ResponsesWebSearchToolCallAction.Type)
	case a.ResponsesComputerToolCallAction != nil:
		// Bifrost decodes OpenAI action types outside {"search","open_page","find"}
		// (including "find_in_page") into ResponsesComputerToolCallAction.
		return strings.TrimSpace(a.ResponsesComputerToolCallAction.Type)
	case a.ResponsesWebFetchToolCallAction != nil:
		return strings.TrimSpace(a.ResponsesWebFetchToolCallAction.Type)
	case a.ResponsesLocalShellToolCallAction != nil:
		return strings.TrimSpace(a.ResponsesLocalShellToolCallAction.Type)
	case a.ResponsesMCPApprovalRequestAction != nil:
		return strings.TrimSpace(a.ResponsesMCPApprovalRequestAction.Type)
	default:
		return ""
	}
}

func observedExplicitWebSearchCalls(resp *schemas.BifrostResponse) (n int, known, terminal bool) {
	n, known = explicitResponseWebSearchCalls(resp)
	if !known {
		return 0, false, false
	}
	if resp == nil || resp.ResponsesStreamResponse == nil {
		return n, true, true
	}
	t := resp.ResponsesStreamResponse.Type
	terminal = t == schemas.ResponsesStreamResponseTypeCompleted ||
		t == schemas.ResponsesStreamResponseTypeIncomplete ||
		t == schemas.ResponsesStreamResponseTypeFailed
	// OpenAI Responses streams can emit a provisional 0 counter on non-terminal
	// events (such as response.created) before any search runs.
	if n == 0 && !terminal {
		return 0, false, false
	}
	return n, true, terminal
}

func observeResponseWebSearch(ws *webSearchState, resp *schemas.BifrostResponse) bool {
	if resp == nil {
		return false
	}
	explicitWS, explicitKnown, explicitTerminal := observedExplicitWebSearchCalls(resp)
	fallbackWS := 0
	if resp.ResponsesStreamResponse == nil {
		fallbackWS = WebSearchCalls(resp, nil)
	}
	ev := classifyStreamSearchEvent(resp)
	completedItems := classifyCompletedResponseSearchEvents(resp)
	if !explicitKnown && fallbackWS <= 0 && ev.kind == streamItemUnset && len(completedItems) == 0 {
		return false
	}
	if explicitKnown {
		switch {
		case explicitTerminal:
			ws.explicitKnown = true
			ws.explicitTerminal = true
			ws.explicitCalls = explicitWS
		case ws.explicitTerminal:
		case ws.explicitKnown:
			ws.explicitCalls = max(ws.explicitCalls, explicitWS)
		default:
			ws.explicitKnown = true
			ws.explicitCalls = explicitWS
		}
	}
	ws.outputCalls = max(ws.outputCalls, fallbackWS)
	if ev.kind != streamItemUnset {
		recordStreamSearchEvent(ws, ev)
	}
	for _, itemEv := range completedItems {
		recordStreamSearchEvent(ws, itemEv)
	}
	return true
}

func classifyCompletedResponseSearchEvents(resp *schemas.BifrostResponse) []streamSearchEvent {
	if resp == nil || resp.ResponsesStreamResponse == nil || resp.ResponsesStreamResponse.Response == nil {
		return nil
	}
	output := resp.ResponsesStreamResponse.Response.Output
	if len(output) == 0 {
		return nil
	}
	var events []streamSearchEvent
	for i := range output {
		ev := classifyOutputItemDoneSearchEvent(&output[i], streamSearchEvent{hasOutIdx: true, outIdx: i})
		if ev.kind != streamItemUnset {
			events = append(events, ev)
		}
	}
	return events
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

func recordStreamSearchEvent(ws *webSearchState, ev streamSearchEvent) {
	key, ok := resolveStreamSearchKey(ws, ev)
	if !ok {
		switch ev.kind {
		case streamItemUnset:
		case streamItemPendingCompleted:
			ws.unkeyedCompleted++
		case streamItemConfirmedSearch:
			ws.unkeyedSearch++
		case streamItemConfirmedNonSearch:
			ws.unkeyedNonSearch++
		}
		return
	}
	items := maps.Clone(ws.streamItems)
	if items == nil {
		items = make(map[string]streamSearchItemState, 4)
	}
	idxKey := maps.Clone(ws.streamIdxKey)
	if ev.hasOutIdx {
		if idxKey == nil {
			idxKey = make(map[int]string, 4)
		}
		if prevKey, exists := idxKey[ev.outIdx]; exists && prevKey != key {
			if prevState, hadPrev := items[prevKey]; hadPrev && items[key] == streamItemUnset {
				items[key] = prevState
			}
			delete(items, prevKey)
		}
		idxKey[ev.outIdx] = key
	}
	if ev.kind != streamItemPendingCompleted || items[key] == streamItemUnset {
		items[key] = ev.kind
	}
	ws.streamItems = items
	ws.streamIdxKey = idxKey
}

func resolveStreamSearchKey(ws *webSearchState, ev streamSearchEvent) (string, bool) {
	if ev.itemID != "" {
		return "id:" + ev.itemID, true
	}
	if ev.hasOutIdx {
		if existing, ok := ws.streamIdxKey[ev.outIdx]; ok && existing != "" {
			return existing, true
		}
		return "idx:" + strconv.Itoa(ev.outIdx), true
	}
	return "", false
}

func (ws *webSearchState) count() (calls int, explicit bool) {
	if ws.explicitKnown {
		return ws.explicitCalls, true
	}
	keyed := 0
	for _, st := range ws.streamItems {
		if st == streamItemPendingCompleted || st == streamItemConfirmedSearch {
			keyed++
		}
	}
	unkeyed := max(ws.unkeyedSearch, max(0, ws.unkeyedCompleted-ws.unkeyedNonSearch))
	return max(ws.outputCalls, keyed+unkeyed), false
}
