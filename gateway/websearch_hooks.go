package gateway

import (
	"context"

	bifrost "github.com/maximhq/bifrost/core"
	providerUtils "github.com/maximhq/bifrost/core/providers/utils"
	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/framework/tracing"

	"github.com/ahmedabdou14/o2router/internal/websearchctx"
)

const (
	webSearchCacheGuardPluginName  = "o2router.websearch_cache_guard"
	webSearchCacheGuardOrder       = 6
	webSearchPostBuiltinPluginName = "o2router.websearch_post_builtin"
	webSearchPostBuiltinOrder      = -520
)

var (
	_ schemas.LLMPlugin = (*webSearchCacheGuardPlugin)(nil)
	_ schemas.LLMPlugin = (*webSearchPostBuiltinPlugin)(nil)
	_ schemas.Tracer    = (*retryRestoreTracer)(nil)
	_ interface {
		ClearPausedStreamBuffer(string) error
		TransformPausedStreamBuffer(string, schemas.PausedStreamBufferTransform) error
	} = (*retryRestoreTracer)(nil)
	_ interface{ A2AContentDemand() (bool, bool) } = (*retryRestoreTracer)(nil)
)

// retryRestoreTracer wraps Bifrost's concrete *tracing.Tracer so protected
// ExtraParams keys (such as Perplexity disable_search and search_domain_filter)
// deleted in place by provider converters are restored before every convertor
// call across Turn 1, injected-tool continuations, retries, and streams.
type retryRestoreTracer struct {
	*tracing.Tracer
}

func (t *retryRestoreTracer) StartSpanID(ctx context.Context, name string, kind schemas.SpanKind) (string, schemas.SpanHandle) {
	if kind == schemas.SpanKindInternal && name == "convertor" {
		websearchctx.RestoreForRetry(ctx)
	}
	return t.Tracer.StartSpanID(ctx, name, kind)
}

func clearReusedStreamContextKeys(ctx *schemas.BifrostContext) {
	providerUtils.ResetStreamAttemptState(ctx)
	ctx.ClearValue(schemas.BifrostContextKeyStreamStartTime)
	ctx.ClearValue(schemas.BifrostContextKeyConnectionClosed)
	ctx.ClearValue(schemas.BifrostContextKeyStreamTurnPending)
	ctx.ClearValue(schemas.BifrostContextKeyStreamAccumulatedUsage)
	ctx.ClearValue(schemas.BifrostContextKeyAnthropicStreamDeltaPromptUsage)
	ctx.ClearValue(schemas.BifrostContextKeyHasEmittedMessageDelta)
	ctx.ClearValue(schemas.BifrostContextKeyStructuredOutputToolName)
	ctx.ClearValue(schemas.BifrostContextKeyStructuredOutputGrammarRetry)
	ctx.ClearValue(schemas.BifrostContextKeyIsResponsesToChatCompletionFallback)
}

type webSearchCacheGuardPlugin struct{ ws *webSearchRuntime }

func (p *webSearchCacheGuardPlugin) GetName() string { return webSearchCacheGuardPluginName }
func (p *webSearchCacheGuardPlugin) Cleanup() error  { return nil }
func (p *webSearchCacheGuardPlugin) PreRequestHook(_ *schemas.BifrostContext, _ *schemas.BifrostRequest) error {
	return nil
}

func (p *webSearchCacheGuardPlugin) PreLLMHook(ctx *schemas.BifrostContext, req *schemas.BifrostRequest) (*schemas.BifrostRequest, *schemas.LLMPluginShortCircuit, error) {
	if p.ws != nil && p.ws.host != nil {
		p.ws.host.InspectCacheGuard(ctx, req)
	}
	return req, nil, nil
}

func (p *webSearchCacheGuardPlugin) PostLLMHook(ctx *schemas.BifrostContext, resp *schemas.BifrostResponse, bifrostErr *schemas.BifrostError) (*schemas.BifrostResponse, *schemas.BifrostError, error) {
	if p.ws == nil || p.ws.bridge == nil || ctx == nil {
		return resp, bifrostErr, nil
	}
	isStream := resp != nil && bifrost.IsStreamRequestType(resp.GetExtraFields().RequestType)
	if bifrostErr != nil || !isStream || bifrost.IsFinalChunk(ctx) {
		p.ws.bridge.RestoreCacheIsolation(ctx)
	}
	return resp, bifrostErr, nil
}

type webSearchPostBuiltinPlugin struct{ ws *webSearchRuntime }

func (p *webSearchPostBuiltinPlugin) GetName() string { return webSearchPostBuiltinPluginName }
func (p *webSearchPostBuiltinPlugin) Cleanup() error  { return nil }

func (p *webSearchPostBuiltinPlugin) PreRequestHook(ctx *schemas.BifrostContext, req *schemas.BifrostRequest) error {
	if ctx == nil {
		return nil
	}
	clearReusedStreamContextKeys(ctx)
	websearchctx.ResetShadowSuppressed(ctx)
	if req != nil && p.ws != nil && p.ws.host != nil &&
		bifrost.IsStreamRequestType(req.RequestType) && p.ws.host.AllowsGatewayExecutionAnyPolicy(ctx) {
		ctx.ClearValue(schemas.BifrostContextKeyStreamFirstTokenTimeout)
	}
	return nil
}

func (p *webSearchPostBuiltinPlugin) PreLLMHook(ctx *schemas.BifrostContext, req *schemas.BifrostRequest) (*schemas.BifrostRequest, *schemas.LLMPluginShortCircuit, error) {
	if p.ws != nil && p.ws.host != nil {
		outReq, sc := p.ws.host.VerifyPostBuiltin(ctx, req)
		if outReq != nil {
			req = outReq
		}
		if sc != nil {
			return req, sc, nil
		}
	}
	return req, nil, nil
}

func (p *webSearchPostBuiltinPlugin) PostLLMHook(_ *schemas.BifrostContext, resp *schemas.BifrostResponse, bifrostErr *schemas.BifrostError) (*schemas.BifrostResponse, *schemas.BifrostError, error) {
	return resp, bifrostErr, nil
}
