// Package settle holds the request settlement rules plugins/limits and
// plugins/usage share, so both settle a request the same way across fallback
// chains, streams and client disconnects.
package settle

import (
	"context"
	"math"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	bifrost "github.com/maximhq/bifrost/core"
	"github.com/maximhq/bifrost/core/schemas"

	"github.com/ahmedabdou14/o2router/internal/websearchctx"
)

// Grace is how long an abandoned stream waits for Bifrost's cancellation
// PostLLMHook, which carries the usage the stream billed, before settling
// without it. Bifrost runs that hook well within it once the stream's reader
// sees the context cancelled.
const Grace = time.Second

// Abandon settles a stream whose client went away and that Bifrost never
// reports. A disconnect cancels the root context before Bifrost runs
// PostLLMHook, so settling at once would lose what the stream billed. The zero
// value is ready to use.
type Abandon struct {
	mu      sync.Mutex
	stopped bool
	stop    func() bool
	timer   *time.Timer
}

// Watch runs settle Grace after root is cancelled, unless Stop runs first.
// settle may still run after Stop when its timer had already fired, so it must
// be a no-op for a request that already settled.
func (a *Abandon) Watch(root context.Context, settle func()) {
	stop := context.AfterFunc(root, func() {
		a.mu.Lock()
		defer a.mu.Unlock()
		if !a.stopped {
			a.timer = time.AfterFunc(Grace, settle)
		}
	})
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.stopped {
		stop()
		return
	}
	a.stop = stop
}

// Stop cancels Watch.
func (a *Abandon) Stop() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.stopped = true
	if a.stop != nil {
		a.stop()
	}
	if a.timer != nil {
		a.timer.Stop()
	}
}

// Fallbacks tracks the fallbacks a request's latest attempt carries, so
// PostLLMHook can tell whether Bifrost will try another attempt. The zero
// value is ready to use.
type Fallbacks struct {
	n        atomic.Int32
	inferred atomic.Bool
}

// Observe records the fallbacks of one attempt's request. Call it on every
// PreLLMHook.
func (f *Fallbacks) Observe(req *schemas.BifrostRequest) {
	if req == nil {
		f.ObserveList(nil)
		return
	}
	_, _, fallbacks := req.GetRequestFields()
	f.ObserveList(fallbacks)
}

// ObserveList records an explicit fallback slice.
func (f *Fallbacks) ObserveList(fallbacks []schemas.Fallback) {
	f.n.Store(int32(min(len(fallbacks), math.MaxInt32)))
	f.inferred.Store(len(fallbacks) > 0 && fallbacks[0].Inferred)
}

// Total returns the number of fallbacks observed on the latest attempt.
func (f *Fallbacks) Total() int {
	return int(f.n.Load())
}

// Continue reports whether Bifrost will run another attempt after err, so the
// request must stay open. committed is whether the stream already sent the
// client output, after which nothing falls back.
func (f *Fallbacks) Continue(ctx *schemas.BifrostContext, committed bool, err *schemas.BifrostError) bool {
	if err == nil {
		return false
	}
	return f.ContinueSnap(ctx, committed, AccountingSnapshot{Err: err})
}

// ContinueSnap reports whether Bifrost will run another attempt after snap,
// consulting pre-computed cancellation and failure-class fields when present.
func (f *Fallbacks) ContinueSnap(ctx *schemas.BifrostContext, committed bool, snap AccountingSnapshot) bool {
	if !canContinueFallback(ctx, committed, snap) {
		return false
	}
	// Bifrost sets the fallback index on every attempt, 0 for the primary, so
	// only an index short of the request's fallbacks leaves one to try. The
	// HTTPTransportPostHook backstop settles a request whose fallbacks were all
	// skipped.
	idx, _ := ctx.Value(schemas.BifrostContextKeyFallbackIndex).(int)
	if idx >= int(f.n.Load()) {
		return false
	}
	return !f.isInferredCallerFault(idx, snap)
}

func canContinueFallback(ctx *schemas.BifrostContext, committed bool, snap AccountingSnapshot) bool {
	if ctx == nil || snap.Err == nil {
		return false
	}
	if committed || ctx.Err() != nil || snap.ErrCancelled || Cancelled(snap.Err) || websearchctx.Executed(ctx) {
		return false
	}
	if lc := LifecycleFromContext(ctx); lc != nil && lc.StreamHandedOff() {
		return false
	}
	return snap.Err.AllowFallbacks == nil || *snap.Err.AllowFallbacks
}

func (f *Fallbacks) isInferredCallerFault(idx int, snap AccountingSnapshot) bool {
	// Mirrors Bifrost's shouldTryFallbacks: fallbacks it inferred itself are
	// not tried when the primary refused the request.
	if idx != 0 || !f.inferred.Load() {
		return false
	}
	if snap.Err.Type != nil && *snap.Err.Type == schemas.NoKeySupportsModel {
		return false
	}
	fc := snap.ErrFailureClass
	if fc == "" {
		fc = bifrost.ClassifyFailure(snap.Err)
	}
	return fc == schemas.FailureClassCallerFault
}

// Cancelled reports whether err is Bifrost's client cancellation.
func Cancelled(err *schemas.BifrostError) bool {
	return err != nil && err.Error != nil && err.Error.Type != nil && *err.Error.Type == schemas.RequestCancelled
}

// EndedSSE recognizes Bifrost's native SSE completion path from a recorded
// stream and its response snapshot. In v2.6 and v2.8 the native writer runs
// the deferred post-hook after draining the stream channel. The completer
// slot is private to the fasthttp request and is not in the plugin snapshot;
// this inference is not a general guarantee for other HTTP transports.
func EndedSSE(rt schemas.RequestType, resp *schemas.HTTPResponse) bool {
	if !bifrost.IsStreamRequestType(rt) || resp == nil || resp.StatusCode != http.StatusOK {
		return false
	}
	for name, value := range resp.Headers {
		if strings.EqualFold(name, "Content-Type") {
			mediaType, _, _ := strings.Cut(value, ";")
			return strings.EqualFold(strings.TrimSpace(mediaType), "text/event-stream")
		}
	}
	return false
}

// LLMUsage returns the token usage resp reports, including the final event of
// a Responses stream, which BifrostResponse.NormalizedUsage skips.
func LLMUsage(resp *schemas.BifrostResponse) *schemas.BifrostLLMUsage {
	if resp != nil && resp.ResponsesStreamResponse != nil && resp.ResponsesStreamResponse.Response != nil {
		return resp.ResponsesStreamResponse.Response.Usage.ToBifrostLLMUsage()
	}
	return resp.NormalizedUsage()
}

// HasOutput reports whether a stream chunk carries output the client sees.
// Startup frames (a created or in-progress Responses event, an empty assistant
// role delta) do not, so a request can still fall back after them.
func HasOutput(resp *schemas.BifrostResponse) bool {
	if resp == nil {
		return false
	}
	if rs := resp.ResponsesStreamResponse; rs != nil {
		return responsesStreamHasOutput(rs)
	}
	if cr := resp.ChatResponse; cr != nil {
		return chatResponseHasOutput(cr)
	}
	if tr := resp.TextCompletionResponse; tr != nil {
		return textResponseHasOutput(tr)
	}
	return true
}

func hasNonEmptyStr(s *string) bool {
	return s != nil && *s != ""
}

func responsesStreamHasOutput(rs *schemas.BifrostResponsesStreamResponse) bool {
	switch rs.Type {
	case schemas.ResponsesStreamResponseTypeCreated,
		schemas.ResponsesStreamResponseTypeInProgress,
		schemas.ResponsesStreamResponseTypeQueued,
		schemas.ResponsesStreamResponseTypePing,
		schemas.ResponsesStreamResponseTypeSafeguardsUpdate:
		return responsesPreambleHasPayload(rs) || rs.Item != nil || rs.Part != nil
	case schemas.ResponsesStreamResponseTypeOutputItemAdded:
		return responsesOutputItemAddedHasOutput(rs)
	case schemas.ResponsesStreamResponseTypeContentPartAdded:
		return responsesContentPartAddedHasOutput(rs)
	default:
		return true
	}
}

func responsesPreambleHasPayload(rs *schemas.BifrostResponsesStreamResponse) bool {
	return responsesStreamHasErrorOrText(rs) ||
		responsesStreamHasMedia(rs) ||
		responsesObjectHasOutput(rs.Response)
}

func responsesStreamHasErrorOrText(rs *schemas.BifrostResponsesStreamResponse) bool {
	return rs.Error != nil || rs.Code != nil || rs.Message != nil || rs.Param != nil ||
		hasNonEmptyStr(rs.Delta) || hasNonEmptyStr(rs.Text) ||
		hasNonEmptyStr(rs.Refusal) || hasNonEmptyStr(rs.Arguments) ||
		hasNonEmptyStr(rs.Signature) || hasNonEmptyStr(rs.PartialImageB64)
}

func responsesStreamHasMedia(rs *schemas.BifrostResponsesStreamResponse) bool {
	return rs.Annotation != nil || len(rs.LogProbs) > 0 ||
		len(rs.SearchResults) > 0 || len(rs.Videos) > 0 || len(rs.Citations) > 0
}

func responsesObjectHasOutput(r *schemas.BifrostResponsesResponse) bool {
	if r == nil {
		return false
	}
	if r.Status != nil && *r.Status != "queued" && *r.Status != "in_progress" {
		return true
	}
	return r.Error != nil || r.IncompleteDetails != nil || r.CompletedAt != nil ||
		len(r.Output) > 0 || len(r.SearchResults) > 0 || len(r.Videos) > 0 ||
		len(r.Citations) > 0 || len(r.ProviderExtraFields) > 0
}

func responsesOutputItemAddedHasOutput(rs *schemas.BifrostResponsesStreamResponse) bool {
	if responsesPreambleHasPayload(rs) || rs.Response != nil || rs.Part != nil {
		return true
	}
	return responsesItemHasOutput(rs.Item)
}

func responsesItemHasOutput(item *schemas.ResponsesMessage) bool {
	if item == nil {
		return false
	}
	if (item.Type != nil && *item.Type != schemas.ResponsesMessageTypeMessage) ||
		(item.Role != nil && *item.Role != schemas.ResponsesInputMessageRoleAssistant) ||
		(item.Status != nil && *item.Status != "in_progress") {
		return true
	}
	if item.Content != nil && (hasNonEmptyStr(item.Content.ContentStr) || len(item.Content.ContentBlocks) > 0) {
		return true
	}
	return responsesItemHasExtras(item)
}

func responsesItemHasExtras(item *schemas.ResponsesMessage) bool {
	return item.ResponsesToolMessage != nil || item.ResponsesReasoning != nil ||
		len(item.Author) > 0 || len(item.Recipient) > 0 ||
		len(item.ToolSearchOutputTools) > 0 || len(item.AdditionalTools) > 0 ||
		len(item.ProviderNativeParts) > 0 || item.CacheControl != nil
}

func responsesContentPartAddedHasOutput(rs *schemas.BifrostResponsesStreamResponse) bool {
	if responsesPreambleHasPayload(rs) || rs.Response != nil || rs.Item != nil {
		return true
	}
	return responsesPartHasOutput(rs.Part)
}

func responsesPartHasOutput(part *schemas.ResponsesMessageContentBlock) bool {
	if part == nil {
		return false
	}
	if (part.Type != "" && part.Type != schemas.ResponsesOutputMessageContentTypeText) ||
		hasNonEmptyStr(part.Text) {
		return true
	}
	if txt := part.ResponsesOutputMessageContentText; txt != nil &&
		(len(txt.Annotations) > 0 || len(txt.LogProbs) > 0) {
		return true
	}
	return responsesPartHasMedia(part) || responsesPartHasStructuredPayload(part)
}

func responsesPartHasMedia(part *schemas.ResponsesMessageContentBlock) bool {
	return part.FileID != nil || part.Signature != nil || part.EncryptedContent != nil ||
		part.Audio != nil || part.CacheControl != nil || part.Citations != nil ||
		part.PromptCacheBreakpoint != nil
}

func responsesPartHasStructuredPayload(part *schemas.ResponsesMessageContentBlock) bool {
	return part.ResponsesInputMessageContentBlockImage != nil ||
		part.ResponsesInputMessageContentBlockFile != nil ||
		part.ResponsesOutputMessageContentRefusal != nil ||
		part.ResponsesOutputMessageContentRenderedContent != nil ||
		part.ResponsesOutputMessageContentCompaction != nil ||
		part.ResponsesOutputMessageContentFallback != nil
}

func chatResponseHasOutput(cr *schemas.BifrostChatResponse) bool {
	if cr.Usage != nil ||
		len(cr.SearchResults) > 0 || len(cr.Videos) > 0 ||
		len(cr.Citations) > 0 || len(cr.ExtraParams) > 0 {
		return true
	}
	for i := range cr.Choices {
		if chatChoiceHasOutput(&cr.Choices[i]) {
			return true
		}
	}
	return false
}

func chatChoiceHasOutput(ch *schemas.BifrostResponseChoice) bool {
	if hasNonEmptyStr(ch.FinishReason) || ch.LogProbs != nil ||
		ch.ChatNonStreamResponseChoice != nil ||
		ch.TextCompletionResponseChoice != nil {
		return true
	}
	if sc := ch.ChatStreamResponseChoice; sc != nil && sc.Delta != nil {
		return chatDeltaHasOutput(sc.Delta)
	}
	return false
}

func chatDeltaHasOutput(dl *schemas.ChatStreamResponseChoiceDelta) bool {
	return (hasNonEmptyStr(dl.Role) && *dl.Role != string(schemas.ChatMessageRoleAssistant)) ||
		hasNonEmptyStr(dl.Content) ||
		hasNonEmptyStr(dl.Refusal) ||
		hasNonEmptyStr(dl.Reasoning) ||
		len(dl.ReasoningDetails) > 0 ||
		len(dl.Annotations) > 0 ||
		len(dl.ToolCalls) > 0 ||
		len(dl.ExtraContent) > 0 ||
		dl.Audio != nil
}

func textResponseHasOutput(tr *schemas.BifrostTextCompletionResponse) bool {
	if tr.Usage != nil {
		return true
	}
	for i := range tr.Choices {
		ch := &tr.Choices[i]
		if ch.FinishReason != nil || ch.LogProbs != nil ||
			ch.ChatNonStreamResponseChoice != nil ||
			ch.ChatStreamResponseChoice != nil {
			return true
		}
		if ch.TextCompletionResponseChoice != nil && hasNonEmptyStr(ch.Text) {
			return true
		}
	}
	return false
}

// AgentTurn reports a continuation of Bifrost's synchronous MCP loop. Core
// installs this reserved route after turn one; a request ID change alone is
// not a turn boundary (and a new ID generator is optional).
func AgentTurn(ctx *schemas.BifrostContext, rt schemas.RequestType) bool {
	route, _ := ctx.Value(schemas.BifrostContextKeyMCPAgentServedRoute).(*schemas.RoutingInfo)
	return route != nil && (rt == schemas.ChatCompletionRequest || rt == schemas.ResponsesRequest)
}
