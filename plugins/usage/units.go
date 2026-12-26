package usage

import (
	"math"

	"github.com/maximhq/bifrost/core/schemas"
)

func (e *Event) servedRoute(ctx *schemas.BifrostContext, resp *schemas.BifrostResponse, failure *schemas.BifrostError) {
	route := reportedRoute(ctx, resp, failure)
	if route.Provider != "" {
		e.Provider = string(route.Provider)
	}
	e.ServedKey, e.ServedModel = route.Key, route.Model
	switch {
	case route.ServerSideFallbackModel != nil && *route.ServerSideFallbackModel != "":
		e.ServedModel = *route.ServerSideFallbackModel
	case route.ResolvedKeyAlias != nil && route.ResolvedKeyAlias.ModelID != "":
		e.ServedModel = route.ResolvedKeyAlias.ModelID
	default:
		if a := schemas.GetResolvedAlias(ctx); a != nil && a.Config != nil && a.Config.ModelID != "" && (a.Key == route.Model || route.Model == "") {
			e.ServedModel = a.Config.ModelID
		}
	}
}

func reportedRoute(ctx *schemas.BifrostContext, resp *schemas.BifrostResponse, failure *schemas.BifrostError) schemas.RoutingInfo {
	if failure != nil && failure.ExtraFields.RoutingInfo.Provider != "" {
		return failure.ExtraFields.RoutingInfo
	}
	if resp != nil {
		if f := resp.GetExtraFields(); f != nil && f.RoutingInfo.Provider != "" {
			return f.RoutingInfo
		}
	}
	if ctx != nil {
		route, _ := ctx.Value(schemas.BifrostContextKeyRoutingInfo).(schemas.RoutingInfo)
		return route
	}
	return schemas.RoutingInfo{}
}

func (e *Event) tokenizerModel() string {
	if e.ServedModel != "" {
		return e.ServedModel
	}
	return e.Model
}

func (e *Event) recordResponseUnits(r *schemas.BifrostResponse, failure *schemas.BifrostError) {
	if r == nil || failure != nil {
		return
	}
	switch {
	case r.CountTokensResponse != nil:
		// This is the size of the input inspected, not billable inference.
		e.CountedTokens = max(r.CountTokensResponse.InputTokens, 0)
		e.Outcome = OutcomeSuccess
	case r.SpeechResponse != nil:
		e.speechUnits(r.SpeechResponse.Usage)
	case r.SpeechStreamResponse != nil:
		e.speechUnits(r.SpeechStreamResponse.Usage)
	case r.TranscriptionResponse != nil:
		e.transcriptionUnits(r.TranscriptionResponse.Usage)
	case r.TranscriptionStreamResponse != nil:
		e.transcriptionUnits(r.TranscriptionStreamResponse.Usage)
	case r.ImageGenerationResponse != nil:
		e.ImageCount = len(r.ImageGenerationResponse.Data)
	case r.ImageGenerationStreamResponse != nil && r.ImageGenerationStreamResponse.Usage != nil:
		u := r.ImageGenerationStreamResponse.Usage
		e.InputTokens, e.OutputTokens = max(u.InputTokens, 0), max(u.OutputTokens, 0)
	}
	if n := responseNativeWebSearchCalls(r); n > 0 {
		e.WebSearchCalls += n
	}
	if e.Outcome == OutcomeUnknown && e.hasResponseUnits() {
		e.Outcome = OutcomeSuccess
	}
}

func (e *Event) hasResponseUnits() bool {
	return e.ImageCount > 0 || e.AudioSeconds > 0 || e.Characters > 0 || e.WebSearchCalls > 0 || e.HasTokens()
}

func responseNativeWebSearchCalls(r *schemas.BifrostResponse) int {
	if r == nil {
		return 0
	}
	switch {
	case r.ChatResponse != nil:
		return llmUsageWebSearchCalls(r.ChatResponse.Usage)
	case r.ResponsesResponse != nil:
		return responsesWebSearchCalls(r.ResponsesResponse)
	case r.ResponsesStreamResponse != nil:
		return responsesWebSearchCalls(r.ResponsesStreamResponse.Response)
	default:
		return 0
	}
}

func llmUsageWebSearchCalls(u *schemas.BifrostLLMUsage) int {
	if u == nil || u.ToolUsage == nil || u.ToolUsage.WebSearch == nil {
		return 0
	}
	return max(u.ToolUsage.WebSearch.NumRequests, 0)
}

func responsesWebSearchCalls(rr *schemas.BifrostResponsesResponse) int {
	if rr == nil {
		return 0
	}
	n := 0
	if rr.ToolUsage != nil && rr.ToolUsage.WebSearch != nil {
		n = max(n, rr.ToolUsage.WebSearch.NumRequests)
	}
	if rr.Usage != nil {
		if rr.Usage.ToolUsage != nil && rr.Usage.ToolUsage.WebSearch != nil {
			n = max(n, rr.Usage.ToolUsage.WebSearch.NumRequests)
		}
		if rr.Usage.ServerSideToolUsageDetails != nil {
			n = max(n, rr.Usage.ServerSideToolUsageDetails.WebSearchCalls)
		}
	}
	return n
}

func (e *Event) speechUnits(u *schemas.SpeechUsage) {
	if u == nil {
		return
	}
	e.Characters, e.AudioSeconds = max(u.InputChars, 0), float64(max(u.AudioSeconds, 0))
	e.InputTokens, e.OutputTokens = max(u.InputTokens, 0), max(u.OutputTokens, 0)
}

func (e *Event) transcriptionUnits(u *schemas.TranscriptionUsage) {
	if u == nil {
		return
	}
	if u.Seconds != nil && *u.Seconds > 0 && !math.IsInf(*u.Seconds, 0) {
		e.AudioSeconds = *u.Seconds
	}
	if u.InputTokens != nil {
		e.InputTokens = max(*u.InputTokens, 0)
	}
	if u.OutputTokens != nil {
		e.OutputTokens = max(*u.OutputTokens, 0)
	}
}
