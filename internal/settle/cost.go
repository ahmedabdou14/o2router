package settle

import (
	"math"
	"slices"

	"github.com/maximhq/bifrost/core/schemas"
)

const (
	microPerUSD = 1_000_000
	// maxMicroUSD keeps every amount exact in a float64 and in Lua's doubles.
	maxMicroUSD = 1 << 53
)

// MicroUSD converts a catalog dollar amount to whole micro-dollars. A value
// that is not a positive finite amount is 0. Any positive amount is at least 1,
// so a tiny cost still counts.
func MicroUSD(usd float64) int64 {
	if math.IsNaN(usd) || math.IsInf(usd, 0) || usd <= 0 {
		return 0
	}
	return int64(max(min(math.Round(usd*microPerUSD), maxMicroUSD), 1))
}

// CostedResponse returns the response to price: resp, or, for a failed request
// whose provider still billed usage, a response carrying that usage in the
// shape Bifrost's catalog prices. Plugins call ctx.CalculateCost on the result
// inside the hook.
func CostedResponse(resp *schemas.BifrostResponse, bifrostErr *schemas.BifrostError) *schemas.BifrostResponse {
	if resp != nil || bifrostErr == nil || bifrostErr.ExtraFields.BilledUsage == nil {
		return resp
	}
	e := bifrostErr.ExtraFields
	u := e.BilledUsage
	routing := e.RoutingInfo
	if routing.ServerSideFallbackModel == nil {
		routing.ServerSideFallbackModel = u.ServerSideFallbackModel
	}
	// Bifrost's pricing reads the deprecated fields when RoutingInfo is unset.
	//nolint:staticcheck // see above
	extra := schemas.BifrostResponseExtraFields{
		RequestType:            e.RequestType,
		RoutingInfo:            routing,
		Provider:               e.Provider,
		OriginalModelRequested: e.OriginalModelRequested,
		ResolvedModelUsed:      e.ResolvedModelUsed,
	}
	responses := e.RequestType == schemas.ResponsesRequest || e.RequestType == schemas.ResponsesStreamRequest
	audio := slices.Contains([]schemas.RequestType{
		schemas.SpeechRequest, schemas.SpeechStreamRequest, schemas.TranscriptionRequest, schemas.TranscriptionStreamRequest,
	}, e.RequestType)
	if responses || audio {
		usage := u.ToResponsesResponseUsage()
		usage.AudioSeconds = u.AudioSeconds
		if audio {
			usage.InputTokensDetails = nil
		}
		return &schemas.BifrostResponse{ResponsesResponse: &schemas.BifrostResponsesResponse{
			Usage: usage, Speed: u.Speed, InferenceGeo: u.InferenceGeo, ExtraFields: extra,
		}}
	}
	return &schemas.BifrostResponse{ChatResponse: &schemas.BifrostChatResponse{
		Usage: u, Speed: u.Speed, InferenceGeo: u.InferenceGeo, ExtraFields: extra,
	}}
}
