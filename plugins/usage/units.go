package usage

import (
	"math"

	"github.com/maximhq/bifrost/core/schemas"

	"github.com/ahmedabdou14/o2router/internal/settle"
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

func (e *Event) recordResponseUnits(r *schemas.BifrostResponse, failure *schemas.BifrostError, snapWebSearchCalls int, snapWebSearchKnown bool) {
	if r != nil && failure == nil {
		e.recordTypedResponseUnits(r)
	}
	switch {
	case failure != nil:
		if n, explicit := settle.BilledWebSearchCalls(failure); explicit {
			e.WebSearchCalls += n
		} else if e.Outcome == OutcomePartial && snapWebSearchCalls > 0 {
			e.WebSearchCalls += snapWebSearchCalls
		}
	case snapWebSearchKnown:
		if snapWebSearchCalls > 0 {
			e.WebSearchCalls += snapWebSearchCalls
		}
	case snapWebSearchCalls > 0:
		e.WebSearchCalls += max(snapWebSearchCalls, settle.WebSearchCalls(r, nil))
	default:
		if n := settle.WebSearchCalls(r, nil); n > 0 {
			e.WebSearchCalls += n
		}
	}
	if failure == nil && e.Outcome == OutcomeUnknown && e.hasResponseUnits() {
		e.Outcome = OutcomeSuccess
	}
}

func (e *Event) recordTypedResponseUnits(r *schemas.BifrostResponse) {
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
}

func (e *Event) hasResponseUnits() bool {
	return e.ImageCount > 0 || e.AudioSeconds > 0 || e.Characters > 0 || e.WebSearchCalls > 0 || e.HasTokens()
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
