package gateway

import (
	"context"
	"crypto/rand"
	"errors"
	"math"
	"net/http"

	bifrost "github.com/maximhq/bifrost/core"
	providerUtils "github.com/maximhq/bifrost/core/providers/utils"
	"github.com/maximhq/bifrost/core/schemas"

	"github.com/ahmedabdou14/o2router/internal/settle"
	"github.com/ahmedabdou14/o2router/internal/websearchctx"
)

const (
	webSearchSettleGuardPluginName = "o2router.websearch_settle_guard"
	webSearchSettleGuardOrder      = math.MinInt + 2

	webSearchCacheGuardPluginName = "o2router.websearch_cache_guard"
	webSearchCacheGuardOrder      = 6

	webSearchPostBuiltinPluginName = "o2router.websearch_post_builtin"
	webSearchPostBuiltinOrder      = -520
)

var (
	_ schemas.LLMPlugin = (*webSearchSettleGuardPlugin)(nil)
	_ schemas.LLMPlugin = (*webSearchCacheGuardPlugin)(nil)
	_ schemas.LLMPlugin = (*webSearchPostBuiltinPlugin)(nil)
)

type webSearchSettleGuardPlugin struct {
	ws *webSearchRuntime
}

func (p *webSearchSettleGuardPlugin) GetName() string { return webSearchSettleGuardPluginName }
func (p *webSearchSettleGuardPlugin) Cleanup() error  { return nil }

func (p *webSearchSettleGuardPlugin) PreRequestHook(ctx *schemas.BifrostContext, _ *schemas.BifrostRequest) error {
	if ctx == nil {
		return nil
	}
	clearReusedStreamContextKeys(ctx)
	websearchctx.ResetShadowSuppressed(ctx)
	settle.ResetRequestLifecycle(ctx, p.ws.providerRequiresKey)
	return nil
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
	ctx.ClearValue(schemas.BifrostContextKeyInjectedToolsExecuted)
}

func (p *webSearchSettleGuardPlugin) PreLLMHook(
	ctx *schemas.BifrostContext,
	req *schemas.BifrostRequest,
) (*schemas.BifrostRequest, *schemas.LLMPluginShortCircuit, error) {
	if ctx == nil {
		return req, nil, nil
	}
	lc := settle.LifecycleFromContext(ctx)
	if lc == nil {
		lc = settle.ResetRequestLifecycle(ctx, p.ws.providerRequiresKey)
	}
	if lc.InFallback() && ctx.Err() != nil {
		settle.RunTerminalBackstops(ctx, lc.AttemptSeq(), settle.AccountingSnapshot{})
		return req, &schemas.LLMPluginShortCircuit{ //nolint:nilerr // short-circuit returns cancellation via LLMPluginShortCircuit.Error
			Error: newCtxDoneBifrostError(ctx.Err()),
		}, nil
	}
	if !lc.InFallback() && lc.IsSettled() {
		lc = settle.ResetRequestLifecycle(ctx, p.ws.providerRequiresKey)
	}
	if req != nil && bifrost.IsStreamRequestType(req.RequestType) {
		ensureSyntheticStreamTraceID(ctx, lc)
	}
	lc.BeginAttempt(ctx, req)
	return req, nil, nil
}

func ensureSyntheticStreamTraceID(ctx *schemas.BifrostContext, lc *settle.Lifecycle) {
	if tid, _ := ctx.Value(schemas.BifrostContextKeyTraceID).(string); tid != "" {
		return
	}
	synID := syntheticTraceIDPrefix + rand.Text()
	ctx.SetValue(schemas.BifrostContextKeyTraceID, synID)
	lc.RegisterCleanup(func() {
		if cur, _ := ctx.Value(schemas.BifrostContextKeyTraceID).(string); cur == synID {
			ctx.SetValue(schemas.BifrostContextKeyTraceID, "")
		}
	})
}

func newCtxDoneBifrostError(err error) *schemas.BifrostError {
	if errors.Is(err, context.DeadlineExceeded) {
		return &schemas.BifrostError{
			IsBifrostError: true,
			StatusCode:     new(http.StatusGatewayTimeout),
			Type:           new(schemas.RequestTimedOut),
			AllowFallbacks: new(false),
			Error: &schemas.ErrorField{
				Type:    new(schemas.RequestTimedOut),
				Message: "request timed out",
				Error:   err,
			},
		}
	}
	return &schemas.BifrostError{
		IsBifrostError: true,
		StatusCode:     new(499),
		Type:           new(schemas.RequestCancelled),
		AllowFallbacks: new(false),
		Error: &schemas.ErrorField{
			Type:    new(schemas.RequestCancelled),
			Message: "request cancelled",
			Error:   err,
		},
	}
}

func (p *webSearchSettleGuardPlugin) PostLLMHook(
	ctx *schemas.BifrostContext,
	resp *schemas.BifrostResponse,
	bifrostErr *schemas.BifrostError,
) (*schemas.BifrostResponse, *schemas.BifrostError, error) {
	outResp, outErr := settle.ResolvePostHookTerminal(ctx, resp, bifrostErr)
	return outResp, outErr, nil
}

type webSearchCacheGuardPlugin struct {
	ws *webSearchRuntime
}

func (p *webSearchCacheGuardPlugin) GetName() string { return webSearchCacheGuardPluginName }
func (p *webSearchCacheGuardPlugin) Cleanup() error  { return nil }

func (p *webSearchCacheGuardPlugin) PreRequestHook(_ *schemas.BifrostContext, _ *schemas.BifrostRequest) error {
	return nil
}

func (p *webSearchCacheGuardPlugin) PreLLMHook(
	ctx *schemas.BifrostContext,
	req *schemas.BifrostRequest,
) (*schemas.BifrostRequest, *schemas.LLMPluginShortCircuit, error) {
	if p.ws != nil && p.ws.host != nil {
		p.ws.host.InspectCacheGuard(ctx, req)
	}
	return req, nil, nil
}

func (p *webSearchCacheGuardPlugin) PostLLMHook(
	ctx *schemas.BifrostContext,
	resp *schemas.BifrostResponse,
	bifrostErr *schemas.BifrostError,
) (*schemas.BifrostResponse, *schemas.BifrostError, error) {
	settle.ObservePrePII(ctx, resp, bifrostErr)
	if p.ws == nil || p.ws.bridge == nil || ctx == nil {
		return resp, bifrostErr, nil
	}
	lc := settle.LifecycleFromContext(ctx)
	isStream := lc != nil && lc.IsStream()
	if bifrostErr != nil || !isStream || bifrost.IsFinalChunk(ctx) {
		committed := lc != nil && lc.IsStreamCommitted()
		if !settle.ShouldDeferStreamStartupError(ctx, committed, bifrostErr) &&
			!settle.ShouldDeferStreamStartupSuccess(ctx, resp, bifrostErr) {
			p.ws.bridge.RestoreCacheIsolation(ctx)
		}
	}
	return resp, bifrostErr, nil
}

type webSearchPostBuiltinPlugin struct {
	ws *webSearchRuntime
}

func (p *webSearchPostBuiltinPlugin) GetName() string { return webSearchPostBuiltinPluginName }
func (p *webSearchPostBuiltinPlugin) Cleanup() error  { return nil }

func (p *webSearchPostBuiltinPlugin) PreRequestHook(ctx *schemas.BifrostContext, req *schemas.BifrostRequest) error {
	if ctx == nil || req == nil || p.ws == nil || p.ws.host == nil {
		return nil
	}
	if bifrost.IsStreamRequestType(req.RequestType) && p.ws.host.AllowsGatewayExecutionAnyPolicy(ctx) {
		ctx.ClearValue(schemas.BifrostContextKeyStreamFirstTokenTimeout)
	}
	return nil
}

func (p *webSearchPostBuiltinPlugin) PreLLMHook(
	ctx *schemas.BifrostContext,
	req *schemas.BifrostRequest,
) (*schemas.BifrostRequest, *schemas.LLMPluginShortCircuit, error) {
	if p.ws != nil && p.ws.host != nil {
		outReq, sc := p.ws.host.VerifyPostBuiltin(ctx, req)
		if outReq != nil {
			req = outReq
		}
		if sc != nil {
			return req, sc, nil
		}
	}
	if lc := settle.LifecycleFromContext(ctx); lc != nil {
		lc.SetAttemptRoute(req)
	}
	return req, nil, nil
}

func (p *webSearchPostBuiltinPlugin) PostLLMHook(
	ctx *schemas.BifrostContext,
	resp *schemas.BifrostResponse,
	bifrostErr *schemas.BifrostError,
) (*schemas.BifrostResponse, *schemas.BifrostError, error) {
	settle.ObservePrePII(ctx, resp, bifrostErr)
	return resp, bifrostErr, nil
}
