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
	Resp            *schemas.BifrostResponse
	Err             *schemas.BifrostError
	CostMicroUSD    int64
	CostComputed    bool
	TotalTokens     int
	HadBilledUsage  bool
	ErrCancelled    bool
	ErrFailureClass schemas.FailureClass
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
	out.AllowFallbacks = cloneBoolPtr(err.AllowFallbacks)
	out.StatusCode = cloneIntPtr(err.StatusCode)
	out.Type = cloneStringPtr(err.Type)
	if err.Error != nil {
		out.Error = &schemas.ErrorField{
			Type: cloneStringPtr(err.Error.Type),
			Code: cloneStringPtr(err.Error.Code),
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
		EventID:        cloneStringPtr(err.EventID),
		Type:           cloneStringPtr(err.Type),
		IsBifrostError: err.IsBifrostError,
		StatusCode:     cloneIntPtr(err.StatusCode),
		AllowFallbacks: cloneBoolPtr(err.AllowFallbacks),
	}
	if err.Error != nil {
		out.Error = &schemas.ErrorField{
			Type:    cloneStringPtr(err.Error.Type),
			Code:    cloneStringPtr(err.Error.Code),
			Message: err.Error.Message,
			Error:   err.Error.Error,
			EventID: cloneStringPtr(err.Error.EventID),
		}
	}
	if err.StreamControl != nil {
		out.StreamControl = &schemas.StreamControl{
			LogError:   cloneBoolPtr(err.StreamControl.LogError),
			SkipStream: cloneBoolPtr(err.StreamControl.SkipStream),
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
			ServiceTier:  cloneServiceTierPtr(cr.ServiceTier),
			Speed:        cloneStringPtr(cr.Speed),
			InferenceGeo: cloneStringPtr(cr.InferenceGeo),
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
			OutputTokens:       cloneIntPtr(ctr.OutputTokens),
			TotalTokens:        cloneIntPtr(ctr.TotalTokens),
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
			Duration:    cloneFloat64Ptr(tr.Duration),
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
			Seconds:     cloneStringPtr(vr.Seconds),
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
		Status:       cloneStringPtr(rr.Status),
		ServiceTier:  cloneServiceTierPtr(rr.ServiceTier),
		Speed:        cloneStringPtr(rr.Speed),
		InferenceGeo: cloneStringPtr(rr.InferenceGeo),
		Usage:        cloneResponsesUsage(rr.Usage),
		ExtraFields:  cloneResponseExtraFields(rr.ExtraFields),
	}
}

// CloneLLMUsage deep-clones u including AudioSeconds and Iterations.
func CloneLLMUsage(u *schemas.BifrostLLMUsage) *schemas.BifrostLLMUsage {
	if u == nil {
		return nil
	}
	cp := u.DeepCopy()
	cp.AudioSeconds = cloneFloat64Ptr(u.AudioSeconds)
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
	if u.Estimation != nil {
		e := *u.Estimation
		cp.Estimation = &e
	}
	cp.Type = cloneStringPtr(u.Type)
	cp.Model = cloneStringPtr(u.Model)
	cp.InputTokensDetails = cloneResponsesInputTokens(u.InputTokensDetails)
	cp.OutputTokensDetails = cloneResponsesOutputTokens(u.OutputTokensDetails)
	cp.AudioSeconds = cloneFloat64Ptr(u.AudioSeconds)
	cp.Cost = u.Cost.DeepCopy()
	cp.ToolUsage = u.ToolUsage.DeepCopy()
	cp.Avatar = u.Avatar.DeepCopy()
	cp.NumSourcesUsed = cloneIntPtr(u.NumSourcesUsed)
	cp.NumServerSideToolsUsed = cloneIntPtr(u.NumServerSideToolsUsed)
	cp.CostInUsdTicks = cloneInt64Ptr(u.CostInUsdTicks)
	if u.ServerSideToolUsageDetails != nil {
		d := *u.ServerSideToolUsageDetails
		cp.ServerSideToolUsageDetails = &d
	}
	if u.ContextDetails != nil {
		d := *u.ContextDetails
		cp.ContextDetails = &d
	}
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
	if d.CachedWriteTokenDetails != nil {
		cw := *d.CachedWriteTokenDetails
		cp.CachedWriteTokenDetails = &cw
	}
	return &cp
}

func cloneResponsesOutputTokens(d *schemas.ResponsesResponseOutputTokens) *schemas.ResponsesResponseOutputTokens {
	if d == nil {
		return nil
	}
	cp := *d
	cp.ImageTokens = cloneIntPtr(d.ImageTokens)
	cp.CitationTokens = cloneIntPtr(d.CitationTokens)
	//nolint:staticcheck // SA1019: still populated by Bifrost until 3.0.0
	cp.NumSearchQueries = cloneIntPtr(d.NumSearchQueries)
	return &cp
}

func cloneSpeechUsage(u *schemas.SpeechUsage) *schemas.SpeechUsage {
	if u == nil {
		return nil
	}
	cp := *u
	if u.InputTokenDetails != nil {
		d := *u.InputTokenDetails
		cp.InputTokenDetails = &d
	}
	cp.Cost = u.Cost.DeepCopy()
	return &cp
}

func cloneTranscriptionUsage(u *schemas.TranscriptionUsage) *schemas.TranscriptionUsage {
	if u == nil {
		return nil
	}
	cp := *u
	cp.InputTokens = cloneIntPtr(u.InputTokens)
	cp.OutputTokens = cloneIntPtr(u.OutputTokens)
	cp.TotalTokens = cloneIntPtr(u.TotalTokens)
	cp.Seconds = cloneFloat64Ptr(u.Seconds)
	if u.InputTokenDetails != nil {
		d := *u.InputTokenDetails
		cp.InputTokenDetails = &d
	}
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
		ServiceTier:         cloneServiceTierPtr(u.ServiceTier),
		Speed:               cloneStringPtr(u.Speed),
		InferenceGeo:        cloneStringPtr(u.InferenceGeo),
		ImageUsage:          u.ImageUsage.DeepCopy(),
		ImageSize:           u.ImageSize,
		ImageQuality:        u.ImageQuality,
		AudioInputChars:     u.AudioInputChars,
		AudioSeconds:        cloneIntPtr(u.AudioSeconds),
		VideoSeconds:        cloneIntPtr(u.VideoSeconds),
		ContainerIdentifier: u.ContainerIdentifier,
		Cost:                u.Cost.DeepCopy(),
	}
	if u.AudioTokenDetails != nil {
		d := *u.AudioTokenDetails
		cp.AudioTokenDetails = &d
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
		a.ModelName = cloneStringPtr(ri.ResolvedKeyAlias.ModelName)
		if ri.ResolvedKeyAlias.ModelFamily != nil {
			f := *ri.ResolvedKeyAlias.ModelFamily
			a.ModelFamily = &f
		}
		cp.ResolvedKeyAlias = &a
	}
	if ri.PrimaryProvider != nil {
		p := *ri.PrimaryProvider
		cp.PrimaryProvider = &p
	}
	cp.PrimaryModel = cloneStringPtr(ri.PrimaryModel)
	cp.ServerSideFallbackModel = cloneStringPtr(ri.ServerSideFallbackModel)
	return cp
}

func cloneServiceTierPtr(p *schemas.BifrostServiceTier) *schemas.BifrostServiceTier {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}

func cloneStringPtr(p *string) *string {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}

func cloneIntPtr(p *int) *int {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}

func cloneInt64Ptr(p *int64) *int64 {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}

func cloneFloat64Ptr(p *float64) *float64 {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}

func cloneBoolPtr(p *bool) *bool {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}
