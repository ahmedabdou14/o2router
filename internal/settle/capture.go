package settle

import (
	bifrost "github.com/maximhq/bifrost/core"
	"github.com/maximhq/bifrost/core/schemas"
)

// AccountingSnapshot holds an immutable, live-priced, deep-cloned copy of the
// accounting, pricing, unit, routing, and error-classification fields for one
// attempt. No live Core *BifrostResponse or *BifrostError pointer and no prompt,
// completion, image, audio, or raw body payload is retained.
type AccountingSnapshot struct {
	Resp                   *schemas.BifrostResponse
	Err                    *schemas.BifrostError
	CostMicroUSD           int64
	CostComputed           bool
	TotalTokens            int
	WebSearchCalls         int
	WebSearchCallsExplicit bool
	HadBilledUsage         bool
	ErrCancelled           bool
	ErrFailureClass        schemas.FailureClass
}

// HasBilledUsage reports whether the captured error carried provider-billed usage.
func (s AccountingSnapshot) HasBilledUsage() bool {
	return s.HadBilledUsage || (s.Err != nil && s.Err.ExtraFields.BilledUsage != nil)
}

// CaptureAccounting synchronously prices, classifies, and deep-clones all
// accounting fields from (resp, err) under isolated panic guards so a catalog
// or cloning panic never escapes a PostLLMHook or corrupts fallback routing.
func CaptureAccounting(ctx *schemas.BifrostContext, resp *schemas.BifrostResponse, err *schemas.BifrostError) AccountingSnapshot {
	var snap AccountingSnapshot

	snap.CostMicroUSD, snap.CostComputed = calculateCost(ctx, resp, err)
	snap.TotalTokens = safeTotalTokens(resp, err)
	snap.WebSearchCalls, snap.WebSearchCallsExplicit = safeWebSearchCalls(resp, err)

	if err != nil {
		snap.HadBilledUsage, snap.ErrCancelled, snap.ErrFailureClass = safeClassifyError(err)
	}

	snap.Resp, snap.Err = safeCloneAccounting(resp, err)
	return snap
}

func safeTotalTokens(resp *schemas.BifrostResponse, err *schemas.BifrostError) (tokens int) {
	defer func() {
		if r := recover(); r != nil {
			recordAccountingPanic("TotalTokens", r)
			tokens = 0
		}
	}()
	return TotalTokens(resp, err)
}

func safeWebSearchCalls(resp *schemas.BifrostResponse, err *schemas.BifrostError) (calls int, explicit bool) {
	defer func() {
		if r := recover(); r != nil {
			recordAccountingPanic("WebSearchCalls", r)
			calls = 0
			explicit = false
		}
	}()
	return WebSearchCallsWithExplicit(resp, err)
}

func safeClassifyError(err *schemas.BifrostError) (hadBilled, cancelled bool, fc schemas.FailureClass) {
	defer func() {
		if r := recover(); r != nil {
			recordAccountingPanic("ClassifyError", r)
		}
	}()
	hadBilled = err.ExtraFields.BilledUsage != nil
	cancelled = Cancelled(err)
	fc = bifrost.ClassifyFailure(err)
	return hadBilled, cancelled, fc
}

func safeCloneAccounting(resp *schemas.BifrostResponse, err *schemas.BifrostError) (clonedResp *schemas.BifrostResponse, clonedErr *schemas.BifrostError) {
	defer func() {
		if r := recover(); r != nil {
			recordAccountingPanic("CloneAccounting", r)
			if resp != nil {
				clonedResp = &schemas.BifrostResponse{}
			}
			if err != nil {
				clonedErr = cloneMinimalError(err)
			}
		}
	}()
	if resp != nil {
		clonedResp = cloneAccountingResponse(resp)
	}
	if err != nil {
		clonedErr = CloneAccountingError(err)
	}
	return clonedResp, clonedErr
}

// cloneMinimalError builds a payload-free fallback error carrying only routing
// and classification identity if full cloning panics.
func cloneMinimalError(err *schemas.BifrostError) (out *schemas.BifrostError) {
	if err == nil {
		return nil
	}
	out = &schemas.BifrostError{}
	defer func() {
		if r := recover(); r != nil {
			recordAccountingPanic("CloneMinimalError", r)
		}
	}()
	out.IsBifrostError = err.IsBifrostError
	out.AllowFallbacks = clonePtr(err.AllowFallbacks)
	out.StatusCode = clonePtr(err.StatusCode)
	out.Type = clonePtr(err.Type)
	if err.Error != nil {
		out.Error = &schemas.ErrorField{
			Type: clonePtr(err.Error.Type),
			Code: clonePtr(err.Error.Code),
		}
	}
	//nolint:staticcheck // preserve deprecated fallback fields for pricing/routing compatibility
	out.ExtraFields = schemas.BifrostErrorExtraFields{
		RequestType:            err.ExtraFields.RequestType,
		Provider:               err.ExtraFields.Provider,
		OriginalModelRequested: err.ExtraFields.OriginalModelRequested,
		ResolvedModelUsed:      err.ExtraFields.ResolvedModelUsed,
	}
	return out
}

// CloneAccountingError deep-clones the accounting, routing, stream-control, and
// classification fields of err without retaining raw bodies or live pointers.
func CloneAccountingError(err *schemas.BifrostError) *schemas.BifrostError {
	if err == nil {
		return nil
	}
	out := &schemas.BifrostError{
		EventID:        clonePtr(err.EventID),
		Type:           clonePtr(err.Type),
		IsBifrostError: err.IsBifrostError,
		StatusCode:     clonePtr(err.StatusCode),
		AllowFallbacks: clonePtr(err.AllowFallbacks),
	}
	if err.Error != nil {
		out.Error = &schemas.ErrorField{
			Type:    clonePtr(err.Error.Type),
			Code:    clonePtr(err.Error.Code),
			Message: err.Error.Message,
			Error:   err.Error.Error,
			EventID: clonePtr(err.Error.EventID),
		}
	}
	if err.StreamControl != nil {
		out.StreamControl = &schemas.StreamControl{
			LogError:   clonePtr(err.StreamControl.LogError),
			SkipStream: clonePtr(err.StreamControl.SkipStream),
		}
	}
	//nolint:staticcheck // preserve deprecated fields for Bifrost pricing/routing fallback
	out.ExtraFields = schemas.BifrostErrorExtraFields{
		RoutingInfo:            cloneRoutingInfo(err.ExtraFields.RoutingInfo),
		Provider:               err.ExtraFields.Provider,
		OriginalModelRequested: err.ExtraFields.OriginalModelRequested,
		ResolvedModelUsed:      err.ExtraFields.ResolvedModelUsed,
		RequestType:            err.ExtraFields.RequestType,
		ErrorType:              err.ExtraFields.ErrorType,
		BilledUsage:            CloneLLMUsage(err.ExtraFields.BilledUsage),
	}
	return out
}

func cloneAccountingResponse(resp *schemas.BifrostResponse) *schemas.BifrostResponse {
	if resp == nil {
		return nil
	}
	out := &schemas.BifrostResponse{}
	cloneCoreLLMResponses(resp, out)
	cloneMediaAndAuxResponses(resp, out)
	return out
}

func cloneCoreLLMResponses(resp, out *schemas.BifrostResponse) {
	if cr := resp.ChatResponse; cr != nil {
		out.ChatResponse = &schemas.BifrostChatResponse{
			Model:        cr.Model,
			ServiceTier:  clonePtr(cr.ServiceTier),
			Speed:        clonePtr(cr.Speed),
			InferenceGeo: clonePtr(cr.InferenceGeo),
			Usage:        CloneLLMUsage(cr.Usage),
			ExtraFields:  cloneResponseExtraFields(cr.ExtraFields),
		}
	}
	if rr := resp.ResponsesResponse; rr != nil {
		out.ResponsesResponse = cloneAccountingResponsesResponse(rr)
	}
	if rs := resp.ResponsesStreamResponse; rs != nil {
		out.ResponsesStreamResponse = &schemas.BifrostResponsesStreamResponse{
			Type:           rs.Type,
			SequenceNumber: rs.SequenceNumber,
			Response:       cloneAccountingResponsesResponse(rs.Response),
			ExtraFields:    cloneResponseExtraFields(rs.ExtraFields),
		}
	}
	if comp := resp.CompactionResponse; comp != nil {
		out.CompactionResponse = &schemas.BifrostCompactionResponse{
			Model:       comp.Model,
			Usage:       cloneResponsesUsage(comp.Usage),
			ExtraFields: cloneResponseExtraFields(comp.ExtraFields),
		}
	}
	if tr := resp.TextCompletionResponse; tr != nil {
		out.TextCompletionResponse = &schemas.BifrostTextCompletionResponse{
			Model:       tr.Model,
			Usage:       CloneLLMUsage(tr.Usage),
			ExtraFields: cloneResponseExtraFields(tr.ExtraFields),
		}
	}
	if er := resp.EmbeddingResponse; er != nil {
		out.EmbeddingResponse = &schemas.BifrostEmbeddingResponse{
			Model:       er.Model,
			Usage:       CloneLLMUsage(er.Usage),
			ExtraFields: cloneResponseExtraFields(er.ExtraFields),
		}
	}
	if rr := resp.RerankResponse; rr != nil {
		out.RerankResponse = &schemas.BifrostRerankResponse{
			Model:       rr.Model,
			Usage:       CloneLLMUsage(rr.Usage),
			ExtraFields: cloneResponseExtraFields(rr.ExtraFields),
		}
	}
	if dr := resp.DecisionResponse; dr != nil {
		out.DecisionResponse = &schemas.BifrostDecisionResponse{
			Model:       dr.Model,
			Usage:       CloneLLMUsage(dr.Usage),
			ExtraFields: cloneResponseExtraFields(dr.ExtraFields),
		}
	}
}

func cloneMediaAndAuxResponses(resp, out *schemas.BifrostResponse) {
	if ctr := resp.CountTokensResponse; ctr != nil {
		out.CountTokensResponse = &schemas.BifrostCountTokensResponse{
			Model:              ctr.Model,
			InputTokens:        ctr.InputTokens,
			InputTokensDetails: cloneResponsesInputTokens(ctr.InputTokensDetails),
			OutputTokens:       clonePtr(ctr.OutputTokens),
			TotalTokens:        clonePtr(ctr.TotalTokens),
			ExtraFields:        cloneResponseExtraFields(ctr.ExtraFields),
		}
	}
	if sr := resp.SpeechResponse; sr != nil {
		out.SpeechResponse = &schemas.BifrostSpeechResponse{
			Usage:       cloneSpeechUsage(sr.Usage),
			ExtraFields: cloneResponseExtraFields(sr.ExtraFields),
		}
	}
	if ssr := resp.SpeechStreamResponse; ssr != nil {
		out.SpeechStreamResponse = &schemas.BifrostSpeechStreamResponse{
			Type:        ssr.Type,
			Usage:       cloneSpeechUsage(ssr.Usage),
			ExtraFields: cloneResponseExtraFields(ssr.ExtraFields),
		}
	}
	if tr := resp.TranscriptionResponse; tr != nil {
		out.TranscriptionResponse = &schemas.BifrostTranscriptionResponse{
			Duration:    clonePtr(tr.Duration),
			Usage:       cloneTranscriptionUsage(tr.Usage),
			ExtraFields: cloneResponseExtraFields(tr.ExtraFields),
		}
	}
	if tsr := resp.TranscriptionStreamResponse; tsr != nil {
		out.TranscriptionStreamResponse = &schemas.BifrostTranscriptionStreamResponse{
			Type:        tsr.Type,
			Usage:       cloneTranscriptionUsage(tsr.Usage),
			ExtraFields: cloneResponseExtraFields(tsr.ExtraFields),
		}
	}
	cloneVisualAndPassthroughResponses(resp, out)
}

func cloneVisualAndPassthroughResponses(resp, out *schemas.BifrostResponse) {
	if ir := resp.ImageGenerationResponse; ir != nil {
		cp := &schemas.BifrostImageGenerationResponse{
			Model:       ir.Model,
			Usage:       ir.Usage.DeepCopy(),
			ExtraFields: cloneResponseExtraFields(ir.ExtraFields),
		}
		if len(ir.Data) > 0 {
			cp.Data = make([]schemas.ImageData, len(ir.Data))
		}
		if ir.ImageGenerationResponseParameters != nil {
			cp.ImageGenerationResponseParameters = &schemas.ImageGenerationResponseParameters{
				Size:         ir.Size,
				Quality:      ir.Quality,
				AspectRatio:  ir.AspectRatio,
				Background:   ir.Background,
				OutputFormat: ir.OutputFormat,
			}
		}
		out.ImageGenerationResponse = cp
	}
	if isr := resp.ImageGenerationStreamResponse; isr != nil {
		out.ImageGenerationStreamResponse = &schemas.BifrostImageGenerationStreamResponse{
			Type:         isr.Type,
			Size:         isr.Size,
			AspectRatio:  isr.AspectRatio,
			Quality:      isr.Quality,
			Background:   isr.Background,
			OutputFormat: isr.OutputFormat,
			Usage:        isr.Usage.DeepCopy(),
			ExtraFields:  cloneResponseExtraFields(isr.ExtraFields),
		}
	}
	if vr := resp.VideoGenerationResponse; vr != nil {
		cp := &schemas.BifrostVideoGenerationResponse{
			Model:       vr.Model,
			Status:      vr.Status,
			Seconds:     clonePtr(vr.Seconds),
			Size:        vr.Size,
			Usage:       cloneVideoUsage(vr.Usage),
			ExtraFields: cloneResponseExtraFields(vr.ExtraFields),
		}
		if len(vr.Videos) > 0 {
			cp.Videos = make([]schemas.VideoOutput, len(vr.Videos))
		}
		out.VideoGenerationResponse = cp
	}
	if or := resp.OCRResponse; or != nil {
		cp := &schemas.BifrostOCRResponse{
			Model:       or.Model,
			UsageInfo:   cloneOCRUsageInfo(or.UsageInfo),
			ExtraFields: cloneResponseExtraFields(or.ExtraFields),
		}
		if len(or.Pages) > 0 {
			cp.Pages = make([]schemas.OCRPage, len(or.Pages))
		}
		out.OCRResponse = cp
	}
	if pr := resp.PassthroughResponse; pr != nil {
		out.PassthroughResponse = &schemas.BifrostPassthroughResponse{
			StatusCode:       pr.StatusCode,
			Path:             pr.Path,
			ServedModel:      pr.ServedModel,
			PassthroughUsage: clonePassthroughUsage(pr.PassthroughUsage),
			ExtraFields:      cloneResponseExtraFields(pr.ExtraFields),
		}
	}
}

func cloneAccountingResponsesResponse(rr *schemas.BifrostResponsesResponse) *schemas.BifrostResponsesResponse {
	if rr == nil {
		return nil
	}
	return &schemas.BifrostResponsesResponse{
		Model:        rr.Model,
		Status:       clonePtr(rr.Status),
		ServiceTier:  clonePtr(rr.ServiceTier),
		Speed:        clonePtr(rr.Speed),
		InferenceGeo: clonePtr(rr.InferenceGeo),
		Usage:        cloneResponsesUsage(rr.Usage),
		ToolUsage:    rr.ToolUsage.DeepCopy(),
		ExtraFields:  cloneResponseExtraFields(rr.ExtraFields),
	}
}

// CloneLLMUsage deep-clones u including AudioSeconds and Iterations.
func CloneLLMUsage(u *schemas.BifrostLLMUsage) *schemas.BifrostLLMUsage {
	if u == nil {
		return nil
	}
	cp := u.DeepCopy()
	cp.AudioSeconds = clonePtr(u.AudioSeconds)
	if len(u.Iterations) > 0 {
		cp.Iterations = make([]schemas.ResponsesResponseUsage, len(u.Iterations))
		for i := range u.Iterations {
			if c := cloneResponsesUsage(&u.Iterations[i]); c != nil {
				cp.Iterations[i] = *c
			}
		}
	}
	return cp
}

func cloneResponsesUsage(u *schemas.ResponsesResponseUsage) *schemas.ResponsesResponseUsage {
	if u == nil {
		return nil
	}
	cp := *u
	cp.Estimation = clonePtr(u.Estimation)
	cp.Type = clonePtr(u.Type)
	cp.Model = clonePtr(u.Model)
	cp.InputTokensDetails = cloneResponsesInputTokens(u.InputTokensDetails)
	cp.OutputTokensDetails = cloneResponsesOutputTokens(u.OutputTokensDetails)
	cp.AudioSeconds = clonePtr(u.AudioSeconds)
	cp.Cost = u.Cost.DeepCopy()
	cp.ToolUsage = u.ToolUsage.DeepCopy()
	cp.Avatar = u.Avatar.DeepCopy()
	cp.NumSourcesUsed = clonePtr(u.NumSourcesUsed)
	cp.NumServerSideToolsUsed = clonePtr(u.NumServerSideToolsUsed)
	cp.CostInUsdTicks = clonePtr(u.CostInUsdTicks)
	cp.ServerSideToolUsageDetails = clonePtr(u.ServerSideToolUsageDetails)
	cp.ContextDetails = clonePtr(u.ContextDetails)
	if len(u.Iterations) > 0 {
		cp.Iterations = make([]schemas.ResponsesResponseUsage, len(u.Iterations))
		for i := range u.Iterations {
			if c := cloneResponsesUsage(&u.Iterations[i]); c != nil {
				cp.Iterations[i] = *c
			}
		}
	}
	return &cp
}

func cloneResponsesInputTokens(d *schemas.ResponsesResponseInputTokens) *schemas.ResponsesResponseInputTokens {
	if d == nil {
		return nil
	}
	cp := *d
	cp.CachedWriteTokenDetails = clonePtr(d.CachedWriteTokenDetails)
	return &cp
}

func cloneResponsesOutputTokens(d *schemas.ResponsesResponseOutputTokens) *schemas.ResponsesResponseOutputTokens {
	if d == nil {
		return nil
	}
	cp := *d
	cp.ImageTokens = clonePtr(d.ImageTokens)
	cp.CitationTokens = clonePtr(d.CitationTokens)
	//nolint:staticcheck // SA1019: still populated by Bifrost until 3.0.0
	cp.NumSearchQueries = clonePtr(d.NumSearchQueries)
	return &cp
}

func cloneSpeechUsage(u *schemas.SpeechUsage) *schemas.SpeechUsage {
	if u == nil {
		return nil
	}
	cp := *u
	cp.InputTokenDetails = clonePtr(u.InputTokenDetails)
	cp.Cost = u.Cost.DeepCopy()
	return &cp
}

func cloneTranscriptionUsage(u *schemas.TranscriptionUsage) *schemas.TranscriptionUsage {
	if u == nil {
		return nil
	}
	cp := *u
	cp.InputTokens = clonePtr(u.InputTokens)
	cp.OutputTokens = clonePtr(u.OutputTokens)
	cp.TotalTokens = clonePtr(u.TotalTokens)
	cp.Seconds = clonePtr(u.Seconds)
	cp.InputTokenDetails = clonePtr(u.InputTokenDetails)
	cp.Cost = u.Cost.DeepCopy()
	return &cp
}

func cloneVideoUsage(u *schemas.VideoUsage) *schemas.VideoUsage {
	if u == nil {
		return nil
	}
	return &schemas.VideoUsage{
		Cost:         u.Cost.DeepCopy(),
		OutputTokens: u.OutputTokens,
	}
}

func cloneOCRUsageInfo(u *schemas.OCRUsageInfo) *schemas.OCRUsageInfo {
	if u == nil {
		return nil
	}
	return &schemas.OCRUsageInfo{
		PagesProcessed: u.PagesProcessed,
		DocSizeBytes:   u.DocSizeBytes,
		Cost:           u.Cost.DeepCopy(),
	}
}

func clonePassthroughUsage(u *schemas.BifrostPassthroughUsage) *schemas.BifrostPassthroughUsage {
	if u == nil {
		return nil
	}
	cp := &schemas.BifrostPassthroughUsage{
		LLMUsage:            CloneLLMUsage(u.LLMUsage),
		ServiceTier:         clonePtr(u.ServiceTier),
		Speed:               clonePtr(u.Speed),
		InferenceGeo:        clonePtr(u.InferenceGeo),
		ImageUsage:          u.ImageUsage.DeepCopy(),
		ImageSize:           u.ImageSize,
		ImageQuality:        u.ImageQuality,
		AudioInputChars:     u.AudioInputChars,
		AudioSeconds:        clonePtr(u.AudioSeconds),
		VideoSeconds:        clonePtr(u.VideoSeconds),
		ContainerIdentifier: u.ContainerIdentifier,
		Cost:                u.Cost.DeepCopy(),
		AudioTokenDetails:   clonePtr(u.AudioTokenDetails),
	}
	if len(u.Iterations) > 0 {
		cp.Iterations = make([]schemas.ResponsesResponseUsage, len(u.Iterations))
		for i := range u.Iterations {
			if c := cloneResponsesUsage(&u.Iterations[i]); c != nil {
				cp.Iterations[i] = *c
			}
		}
	}
	return cp
}

func cloneResponseExtraFields(e schemas.BifrostResponseExtraFields) schemas.BifrostResponseExtraFields {
	//nolint:staticcheck // preserve deprecated fields for Bifrost pricing/routing fallback
	return schemas.BifrostResponseExtraFields{
		RequestType:            e.RequestType,
		RoutingInfo:            cloneRoutingInfo(e.RoutingInfo),
		Provider:               e.Provider,
		OriginalModelRequested: e.OriginalModelRequested,
		ResolvedModelUsed:      e.ResolvedModelUsed,
	}
}

func cloneRoutingInfo(ri schemas.RoutingInfo) schemas.RoutingInfo {
	cp := ri
	if ri.ResolvedKeyAlias != nil {
		a := *ri.ResolvedKeyAlias
		a.ModelName = clonePtr(ri.ResolvedKeyAlias.ModelName)
		a.ModelFamily = clonePtr(ri.ResolvedKeyAlias.ModelFamily)
		cp.ResolvedKeyAlias = &a
	}
	cp.PrimaryProvider = clonePtr(ri.PrimaryProvider)
	cp.PrimaryModel = clonePtr(ri.PrimaryModel)
	cp.ServerSideFallbackModel = clonePtr(ri.ServerSideFallbackModel)
	return cp
}

func clonePtr[T any](p *T) *T {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}
