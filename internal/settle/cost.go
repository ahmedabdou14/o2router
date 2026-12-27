package settle

import (
	"context"
	"fmt"
	"log/slog"
	"math"
	"slices"
	"strings"
	"sync/atomic"

	"github.com/maximhq/bifrost/core/schemas"
)

const (
	microPerUSD = 1_000_000
	// maxMicroUSD keeps every amount exact in a float64 and in Lua's doubles.
	maxMicroUSD = 1 << 53
)

var accountingPanics atomic.Uint64

// AccountingPanics reports how many panics in cost calculation, failure
// classification, or accounting snapshot cloning were recovered safely.
func AccountingPanics() uint64 {
	return accountingPanics.Load()
}

func recordAccountingPanic(hook string, r any) {
	accountingPanics.Add(1)
	slog.Warn("settle: recovered accounting panic",
		"hook", hook,
		"panic_type", fmt.Sprintf("%T", r),
	)
}

// MicroUSD converts a catalog dollar amount to whole micro-dollars. A value
// that is not a positive finite amount is 0. Any positive amount is at least 1,
// so a tiny cost still counts.
func MicroUSD(usd float64) int64 {
	if math.IsNaN(usd) || math.IsInf(usd, 0) || usd <= 0 {
		return 0
	}
	return int64(max(min(math.Round(usd*microPerUSD), maxMicroUSD), 1))
}

// PricingTierSnapshot holds immutable response tier fields observed during an
// attempt so final/cancel pricing keeps priority/flex/fast/residency rates even
// if a later turn or BilledUsage envelope omits them.
type PricingTierSnapshot struct {
	ServiceTier  *schemas.BifrostServiceTier
	Speed        *string
	InferenceGeo *string
}

// ExtractPricingTier clones any non-nil pricing tier fields carried by resp.
func ExtractPricingTier(resp *schemas.BifrostResponse) (*schemas.BifrostServiceTier, *string, *string) {
	if resp == nil {
		return nil, nil, nil
	}
	switch {
	case resp.ChatResponse != nil:
		return clonePtr(resp.ChatResponse.ServiceTier),
			clonePtr(resp.ChatResponse.Speed),
			clonePtr(resp.ChatResponse.InferenceGeo)
	case resp.ResponsesResponse != nil:
		return clonePtr(resp.ResponsesResponse.ServiceTier),
			clonePtr(resp.ResponsesResponse.Speed),
			clonePtr(resp.ResponsesResponse.InferenceGeo)
	case resp.ResponsesStreamResponse != nil && resp.ResponsesStreamResponse.Response != nil:
		r := resp.ResponsesStreamResponse.Response
		return clonePtr(r.ServiceTier),
			clonePtr(r.Speed),
			clonePtr(r.InferenceGeo)
	case resp.PassthroughResponse != nil && resp.PassthroughResponse.PassthroughUsage != nil:
		u := resp.PassthroughResponse.PassthroughUsage
		return clonePtr(u.ServiceTier),
			clonePtr(u.Speed),
			clonePtr(u.InferenceGeo)
	}
	return nil, nil, nil
}

func needsTierOverlay(curTier *schemas.BifrostServiceTier, curSpeed, curGeo *string, tier *PricingTierSnapshot) bool {
	return (curTier == nil && tier.ServiceTier != nil) ||
		(curSpeed == nil && tier.Speed != nil) ||
		(curGeo == nil && tier.InferenceGeo != nil)
}

func fillTierFields(dstTier **schemas.BifrostServiceTier, dstSpeed, dstGeo **string, tier *PricingTierSnapshot) {
	if *dstTier == nil {
		*dstTier = clonePtr(tier.ServiceTier)
	}
	if *dstSpeed == nil {
		*dstSpeed = clonePtr(tier.Speed)
	}
	if *dstGeo == nil {
		*dstGeo = clonePtr(tier.InferenceGeo)
	}
}

// OverlayPricingTier returns costed (or a shallow copy with missing pricing
// tier fields filled from tier) without mutating the original response.
func OverlayPricingTier(costed *schemas.BifrostResponse, tier *PricingTierSnapshot) *schemas.BifrostResponse {
	if costed == nil || tier == nil {
		return costed
	}
	switch {
	case costed.ChatResponse != nil:
		cr := costed.ChatResponse
		if !needsTierOverlay(cr.ServiceTier, cr.Speed, cr.InferenceGeo, tier) {
			return costed
		}
		cp := *costed
		crCopy := *cr
		fillTierFields(&crCopy.ServiceTier, &crCopy.Speed, &crCopy.InferenceGeo, tier)
		cp.ChatResponse = &crCopy
		return &cp

	case costed.ResponsesResponse != nil:
		rr := costed.ResponsesResponse
		if !needsTierOverlay(rr.ServiceTier, rr.Speed, rr.InferenceGeo, tier) {
			return costed
		}
		cp := *costed
		rrCopy := *rr
		fillTierFields(&rrCopy.ServiceTier, &rrCopy.Speed, &rrCopy.InferenceGeo, tier)
		cp.ResponsesResponse = &rrCopy
		return &cp

	case costed.ResponsesStreamResponse != nil && costed.ResponsesStreamResponse.Response != nil:
		rs := costed.ResponsesStreamResponse
		rr := rs.Response
		if !needsTierOverlay(rr.ServiceTier, rr.Speed, rr.InferenceGeo, tier) {
			return costed
		}
		cp := *costed
		rsCopy := *rs
		rrCopy := *rr
		fillTierFields(&rrCopy.ServiceTier, &rrCopy.Speed, &rrCopy.InferenceGeo, tier)
		rsCopy.Response = &rrCopy
		cp.ResponsesStreamResponse = &rsCopy
		return &cp
	}
	return costed
}

// AttemptSelectedKeyID returns the provider key ID selected for the active
// attempt, preserving key-scoped pricing overrides even after Bifrost clears
// BifrostContextKeySelectedKeyID on error exits.
func AttemptSelectedKeyID(ctx *schemas.BifrostContext) string {
	if ctx == nil {
		return ""
	}
	if lc := LifecycleFromContext(ctx); lc != nil {
		return lc.AttemptSelectedKeyID()
	}
	trail, _ := ctx.Value(schemas.BifrostContextKeyAttemptTrail).([]schemas.KeyAttemptRecord)
	for _, rec := range slices.Backward(trail) {
		if rec.KeyID != "" {
			return rec.KeyID
		}
	}
	return ""
}

// CalculateCost prices (resp, err) in micro-USD without mutating ctx or resp,
// preserving key-scoped pricing overrides and attempt pricing tier fields, and
// recovering safely from any catalog panic.
func CalculateCost(ctx *schemas.BifrostContext, resp *schemas.BifrostResponse, err *schemas.BifrostError) int64 {
	cost, _ := CalculateCostWithFlag(ctx, resp, err)
	return cost
}

// CalculateCostWithFlag prices (resp, err) in micro-USD and reports whether a
// priceable response or billed error was evaluated without a panic.
func CalculateCostWithFlag(ctx *schemas.BifrostContext, resp *schemas.BifrostResponse, err *schemas.BifrostError) (int64, bool) {
	return calculateCost(ctx, resp, err)
}

func servedProviderForPricing(costed *schemas.BifrostResponse, lc *Lifecycle) schemas.ModelProvider {
	ef := costed.GetExtraFields()
	if ef != nil {
		if ef.RoutingInfo.Provider != "" {
			return ef.RoutingInfo.Provider
		}
		// Fallback for legacy responses where RoutingInfo is unset.
		//nolint:staticcheck // SA1019: backward-compatible fallback when RoutingInfo is unset
		if ef.Provider != "" {
			//nolint:staticcheck // SA1019: backward-compatible fallback when RoutingInfo is unset
			return ef.Provider
		}
	}
	if lc != nil {
		return lc.AttemptProvider()
	}
	return ""
}

func resolvePricingContext(ctx *schemas.BifrostContext, lc *Lifecycle, costed *schemas.BifrostResponse, err *schemas.BifrostError) *schemas.BifrostContext {
	servedProv := servedProviderForPricing(costed, lc)
	keyedLookup := lc != nil &&
		lc.usesKeyScopedLookup.Load() &&
		err == nil &&
		lc.EnteredWorker() &&
		lc.attemptProviderRequiresKeyCheck(servedProv)

	curKeyID, _ := ctx.Value(schemas.BifrostContextKeySelectedKeyID).(string)
	if lc != nil && !keyedLookup {
		wantKeyID := lc.AttemptSelectedKeyID()
		if curKeyID != wantKeyID {
			return ephemeralKeyPricingCtx(ctx, wantKeyID)
		}
		return ctx
	}
	if err != nil && curKeyID == "" {
		if keyID := AttemptSelectedKeyID(ctx); keyID != "" {
			return ephemeralKeyPricingCtx(ctx, keyID)
		}
	}
	return ctx
}

func ephemeralKeyPricingCtx(ctx *schemas.BifrostContext, keyID string) *schemas.BifrostContext {
	ephemeral := schemas.NewBifrostContext(context.WithoutCancel(ctx.Root()), schemas.NoDeadline)
	ephemeral.SetValue(schemas.BifrostContextKeySelectedKeyID, keyID)
	return ephemeral
}

// calculateCost is lifecycle-lock-free: it acquires zero Lifecycle, tracer, or
// plugin locks and never mutates ctx or live resp.
func calculateCost(ctx *schemas.BifrostContext, resp *schemas.BifrostResponse, err *schemas.BifrostError) (cost int64, ok bool) {
	costed := CostedResponse(resp, err)
	if ctx == nil || costed == nil {
		return 0, false
	}

	lc := LifecycleFromContext(ctx)
	if lc != nil {
		if tierSnap := lc.AttemptPricingTier(); tierSnap != nil {
			costed = OverlayPricingTier(costed, tierSnap)
		}
	}
	pricingCtx := resolvePricingContext(ctx, lc, costed, err)

	defer func() {
		if r := recover(); r != nil {
			recordAccountingPanic("CalculateCost", r)
			cost = 0
			ok = false
		}
	}()
	usd := pricingCtx.CalculateCost(costed)
	return MicroUSD(usd), true
}

// CostedResponse returns the response to price: resp, or, for a failed request
// whose provider still billed usage, a response carrying that usage in the
// shape Bifrost's catalog prices. Plugins call CalculateCost on the result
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

// TotalTokens counts billed tokens across every response type and failed-request
// BilledUsage, matching plugins/limits accounting.
func TotalTokens(resp *schemas.BifrostResponse, bifrostErr *schemas.BifrostError) int {
	if bifrostErr != nil {
		return LLMTokens(bifrostErr.ExtraFields.BilledUsage)
	}
	if resp == nil {
		return 0
	}
	if n, ok := mediaTokens(resp); ok {
		return n
	}
	return LLMTokens(LLMUsage(resp))
}

// LLMTokens returns non-negative prompt + completion tokens from u.
func LLMTokens(u *schemas.BifrostLLMUsage) int {
	if u == nil {
		return 0
	}
	return max(u.PromptTokens, 0) + max(u.CompletionTokens, 0)
}

func mediaTokens(resp *schemas.BifrostResponse) (int, bool) {
	switch {
	case resp.PassthroughResponse != nil && resp.PassthroughResponse.PassthroughUsage != nil:
		u := resp.PassthroughResponse.PassthroughUsage
		return LLMTokens(u.LLMUsage) + imageTokens(u.ImageUsage), true
	case resp.SpeechStreamResponse != nil:
		return speechTokens(resp.SpeechStreamResponse.Usage), true
	case resp.TranscriptionResponse != nil:
		return transcriptionTokens(resp.TranscriptionResponse.Usage), true
	case resp.TranscriptionStreamResponse != nil:
		return transcriptionTokens(resp.TranscriptionStreamResponse.Usage), true
	case resp.ImageGenerationResponse != nil:
		return imageTokens(resp.ImageGenerationResponse.Usage), true
	case resp.ImageGenerationStreamResponse != nil:
		return imageTokens(resp.ImageGenerationStreamResponse.Usage), true
	case resp.VideoGenerationResponse != nil && resp.VideoGenerationResponse.Usage != nil:
		return max(resp.VideoGenerationResponse.Usage.OutputTokens, 0), true
	}
	return 0, false
}

func speechTokens(u *schemas.SpeechUsage) int {
	if u == nil {
		return 0
	}
	return max(u.InputTokens, 0) + max(u.OutputTokens, 0)
}

func transcriptionTokens(u *schemas.TranscriptionUsage) int {
	if u == nil {
		return 0
	}
	n := 0
	for _, v := range []*int{u.InputTokens, u.OutputTokens} {
		if v != nil {
			n += max(*v, 0)
		}
	}
	if n == 0 && u.TotalTokens != nil {
		n = max(*u.TotalTokens, 0)
	}
	return n
}

func imageTokens(u *schemas.ImageUsage) int {
	if u == nil {
		return 0
	}
	if n := max(u.InputTokens, 0) + max(u.OutputTokens, 0); n > 0 {
		return n
	}
	return max(u.TotalTokens, 0)
}

// WebSearchCalls returns provider-reported native web search calls from
// bifrostErr's BilledUsage or resp (never summing both), deduplicating
// mirrored provider counters with max.
func WebSearchCalls(resp *schemas.BifrostResponse, bifrostErr *schemas.BifrostError) int {
	n, _ := WebSearchCallsWithExplicit(resp, bifrostErr)
	return n
}

// WebSearchCallsWithExplicit returns the native web search call count together
// with whether an authoritative provider counter was explicitly present
// (including an explicit zero).
func WebSearchCallsWithExplicit(resp *schemas.BifrostResponse, bifrostErr *schemas.BifrostError) (count int, explicit bool) {
	if bifrostErr != nil && bifrostErr.ExtraFields.BilledUsage != nil {
		return llmUsageWebSearchCallsExplicit(bifrostErr.ExtraFields.BilledUsage)
	}
	if n, known := explicitResponseWebSearchCalls(resp); known {
		return n, true
	}
	return responseWebSearchCalls(resp), false
}

func responseWebSearchCalls(r *schemas.BifrostResponse) int {
	if r == nil {
		return 0
	}
	switch {
	case r.ChatResponse != nil:
		n, _ := llmUsageWebSearchCallsExplicit(r.ChatResponse.Usage)
		return n
	case r.ResponsesResponse != nil:
		return responsesWebSearchCalls(r.ResponsesResponse)
	case r.ResponsesStreamResponse != nil:
		return responsesWebSearchCalls(r.ResponsesStreamResponse.Response)
	case r.PassthroughResponse != nil && r.PassthroughResponse.PassthroughUsage != nil:
		n, _ := llmUsageWebSearchCallsExplicit(r.PassthroughResponse.PassthroughUsage.LLMUsage)
		return n
	default:
		return 0
	}
}

func llmUsageWebSearchCallsExplicit(u *schemas.BifrostLLMUsage) (count int, explicit bool) {
	if u == nil {
		return 0, false
	}
	n := 0
	known := false
	if u.ToolUsage != nil && u.ToolUsage.WebSearch != nil {
		n = max(n, max(u.ToolUsage.WebSearch.NumRequests, 0))
		known = true
	}
	//nolint:staticcheck // SA1019: still populated by Bifrost until 3.0.0
	if u.CompletionTokensDetails != nil && u.CompletionTokensDetails.NumSearchQueries != nil {
		//nolint:staticcheck // SA1019: still populated by Bifrost until 3.0.0
		n = max(n, max(*u.CompletionTokensDetails.NumSearchQueries, 0))
		known = true
	}
	return n, known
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
	n := 0
	known := false
	if rr.ToolUsage != nil && rr.ToolUsage.WebSearch != nil {
		n = max(n, max(rr.ToolUsage.WebSearch.NumRequests, 0))
		known = true
	}
	if rr.Usage != nil {
		if rr.Usage.ToolUsage != nil && rr.Usage.ToolUsage.WebSearch != nil {
			n = max(n, max(rr.Usage.ToolUsage.WebSearch.NumRequests, 0))
			known = true
		}
		if rr.Usage.ServerSideToolUsageDetails != nil {
			n = max(n, max(rr.Usage.ServerSideToolUsageDetails.WebSearchCalls, 0))
			known = true
		}
		//nolint:staticcheck // SA1019: still populated by Bifrost until 3.0.0
		if rr.Usage.OutputTokensDetails != nil && rr.Usage.OutputTokensDetails.NumSearchQueries != nil {
			//nolint:staticcheck // SA1019: still populated by Bifrost until 3.0.0
			n = max(n, max(*rr.Usage.OutputTokensDetails.NumSearchQueries, 0))
			known = true
		}
	}
	return n, known
}

func responsesWebSearchCalls(rr *schemas.BifrostResponsesResponse) int {
	if rr == nil {
		return 0
	}
	if n, explicit := explicitResponsesWebSearchCalls(rr); explicit {
		return n
	}
	completedItems := 0
	for i := range rr.Output {
		if completed, nonSearch := classifyCompletedWebSearchItem(&rr.Output[i]); completed && !nonSearch {
			completedItems++
		}
	}
	return completedItems
}

// classifyCompletedWebSearchItem reports whether item is a completed
// web_search_call output item, and whether its action is explicitly non-search
// (such as "open_page", "find", or "find_in_page").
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
		// Bifrost decodes OpenAI Responses action types outside {"search","open_page","find"}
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
