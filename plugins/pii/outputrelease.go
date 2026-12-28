package pii

import (
	"crypto/sha256"
	"encoding/json"
	"net/http"
	"strings"
	"sync"

	bifrost "github.com/maximhq/bifrost/core"
	"github.com/maximhq/bifrost/core/schemas"

	"github.com/ahmedabdou14/o2router/internal/compactapi"
)

// outputRelease is the positive evidence, shared by every hook of one request,
// that output was cleared. It holds digests, never text. A stream chunk is
// attested as one digest. A unary response is attested text by text, because
// integration routes give the same text a different JSON shape.
type outputRelease struct {
	mu       sync.Mutex
	expected bool
	stream   bool
	cleared  bool
	composed bool
	refusal  *schemas.BifrostError // why a stream was withheld
	chunks   map[[sha256.Size]byte]int
	texts    map[[sha256.Size]byte]struct{}
	counted  map[[sha256.Size]byte]struct{} // findings already in the counters
}

// uncounted returns the values not seen before in this request, because a stream
// repeats its text in several closing events, and whether they are the first.
func (r *outputRelease) uncounted(found []mappedValue) (fresh []mappedValue, first bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.counted == nil {
		r.counted = map[[sha256.Size]byte]struct{}{}
	}
	first = len(r.counted) == 0 && len(found) > 0
	for _, v := range found {
		key := hashString(string(v.entity) + "\x00" + v.text)
		if _, seen := r.counted[key]; !seen {
			r.counted[key] = struct{}{}
			fresh = append(fresh, v)
		}
	}
	return fresh, first
}

// expectRelease records that the HTTP response to this request needs an
// attestation. It runs in PreRequestHook, which no other plugin can skip by
// answering the request itself. Without the HTTP transport there is no holder yet,
// and no later hook to check the attestation. An async job shares its request's
// values, but the response to that request is the job's state.
func (p *Plugin) expectRelease(ctx *schemas.BifrostContext, req *schemas.BifrostRequest) {
	if p.output == nil || !p.output.enforces() || !inspectsOutput(req.RequestType) {
		return
	}
	holder, _ := ctx.Value(maskingCtxKey{}).(*maskingHolder)
	if async, _ := ctx.Value(schemas.BifrostIsAsyncRequest).(bool); holder == nil || async {
		return
	}
	r := &holder.release
	r.mu.Lock()
	defer r.mu.Unlock()
	r.expected = true
	r.stream = r.stream || bifrost.IsStreamRequestType(req.RequestType)
}

func (r *outputRelease) attestChunk(resp *schemas.BifrostResponse) error {
	body, err := encodeOutput(resp)
	if err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.expected {
		return nil
	}
	if r.chunks == nil {
		r.chunks = map[[sha256.Size]byte]int{}
	}
	r.chunks[sha256.Sum256(body)]++
	r.cleared = true
	return nil
}

// takeChunk consumes the attestation of resp, so each one releases one chunk. Once
// the stream was withheld it returns the reason instead.
func (r *outputRelease) takeChunk(resp *schemas.BifrostResponse) (attested bool, refusal *schemas.BifrostError) {
	body, err := encodeOutput(resp)
	sum := sha256.Sum256(body)
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.refusal != nil || err != nil || r.chunks[sum] == 0 || resp.GetExtraFields().RawResponse != nil {
		return false, r.refusal
	}
	if r.chunks[sum]--; r.chunks[sum] == 0 {
		delete(r.chunks, sum)
	}
	return true, nil
}

func (r *outputRelease) attestTexts(resp *schemas.BifrostResponse) error {
	body, err := encodeOutput(resp)
	if err != nil {
		return err
	}
	v, err := decodeOutput(body)
	if err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.expected {
		return nil
	}
	if r.texts == nil {
		r.texts = map[[sha256.Size]byte]struct{}{}
	}
	walkJSON(v, func(s string) string {
		r.attestText(s, 0)
		return s
	})
	r.cleared = true
	return nil
}

// attestText also attests the strings inside a JSON document, such as tool
// arguments that a route sends as an object.
func (r *outputRelease) attestText(s string, depth int) {
	r.texts[hashString(s)] = struct{}{}
	if doc, ok := decodeDocument(s, depth); ok {
		walkJSON(doc, func(s string) string {
			r.attestText(s, depth+1)
			return s
		})
	}
}

func (r *outputRelease) attested(s string, depth int) bool {
	if _, ok := r.texts[hashString(s)]; ok || strings.TrimSpace(s) == "" {
		return true
	}
	doc, ok := decodeDocument(s, depth)
	if !ok {
		return false
	}
	all := true
	walkJSON(doc, func(s string) string {
		all = all && r.attested(s, depth+1)
		return s
	})
	return all
}

// bodyCheck compares a client response body with the attested texts.
type bodyCheck struct {
	// altered: the body holds model text that inspection did not clear, or cannot
	// be read.
	altered bool
	// added lists strings inspection never saw that Bifrost may have written.
	added []string
}

func (r *outputRelease) check(body []byte, summary bool) bodyCheck {
	r.mu.Lock()
	defer r.mu.Unlock()
	switch {
	case !r.expected, r.stream && len(body) == 0: // stream chunks were released one by one
		return bodyCheck{}
	case !r.cleared || len(body) == 0:
		return bodyCheck{altered: true}
	case summary:
		return bodyCheck{}
	}
	v, err := decodeOutput(body)
	if err != nil {
		return bodyCheck{altered: !r.attested(string(body), 0)}
	}
	scope := scopeAny
	if top, ok := v.(map[string]any); ok {
		if top["object"] == "response" {
			scope = scopeResponse
		}
		if extra, ok := top["extra_fields"].(map[string]any); ok && extra["raw_response"] != nil {
			return bodyCheck{altered: true}
		}
		delete(top, "extra_fields")
	}
	var c bodyCheck
	eachOutputText(v, scope, "", func(s, field string) {
		if !r.attested(s, 0) {
			c.added = append(c.added, s)
			// The MCP agent composes one message from cleared turns and tool output.
			c.altered = c.altered || textKeys[field] && !r.composed
		}
	})
	return c
}

// inspectOutput returns resp cleaned, restored and attested.
func (p *Plugin) inspectOutput(ctx *schemas.BifrostContext, a *outputAttempt, holder *maskingHolder, resp *schemas.BifrostResponse) (*schemas.BifrostResponse, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.withheld {
		return nil, errOutputDropped
	}
	a.startRetry(ctx)
	if a.bypassed {
		return p.restoreOutput(ctx, resp), nil
	}
	if p.output.gated() && speaks(resp) || unparsed(resp) {
		return nil, errOutputUnsupported
	}
	if !a.inspected {
		a.inspected = true
		p.output.inspected.Add(1)
	}
	if err := p.detectRaw(ctx, holder, resp); err != nil {
		return nil, err
	}
	final, _ := ctx.Value(schemas.BifrostContextKeyStreamEndIndicator).(bool)
	m := holder.get()
	out := withoutRawOutput(resp)
	s := &streamInspection{p: p, ctx: ctx, a: a, r: &holder.release, m: m, windowed: map[string]bool{}, pushed: map[outputField]bool{}}
	tails, err := s.deltas(out, final)
	if err != nil {
		return nil, err
	}
	if out, err = p.inspectFields(ctx, a, &holder.release, m, out, s.windowed); err != nil || !p.output.enforces() {
		return out, err
	}
	out = p.restoreOutputPending(ctx, out, s.pending)
	if !a.stream {
		return out, holder.release.attestTexts(out)
	}
	if out.ResponsesStreamResponse != nil {
		if err := a.holdEvent(ctx, holder, out.ResponsesStreamResponse, tails, final); err != nil {
			return nil, err
		}
	}
	return out, holder.release.attestChunk(out)
}

// deltas runs the stream windows over the chunk in out.
func (s *streamInspection) deltas(out *schemas.BifrostResponse, final bool) (tails map[string]string, err error) {
	if !s.a.stream {
		return nil, nil
	}
	switch {
	case out.ChatResponse != nil:
		out.ChatResponse.Choices, err = s.choices(out.ChatResponse.Choices, final)
	case out.TextCompletionResponse != nil:
		out.TextCompletionResponse.Choices, err = s.choices(out.TextCompletionResponse.Choices, final)
	case out.ResponsesStreamResponse != nil:
		out.ResponsesStreamResponse, tails, err = s.event(out.ResponsesStreamResponse, final)
	}
	if err == nil && s.held {
		markStarted(out)
	}
	return tails, err
}

// releaseChunk ends a stream that PostLLMHook withheld. Behind the gate it lets a
// chunk out only when PostLLMHook attested exactly this content. It runs after
// every plugin's PostLLMHook.
func (p *Plugin) releaseChunk(ctx *schemas.BifrostContext, chunk *schemas.BifrostStreamChunk) (out *schemas.BifrostStreamChunk, err error) {
	defer func() {
		if r := recover(); r != nil {
			p.logPanic(r)
			if out, err = chunk, nil; p.output.gated() {
				out, err = nil, &schemas.StreamInterceptionError{BifrostError: p.refuseRelease()}
			}
		}
	}()
	resp := &schemas.BifrostResponse{
		TextCompletionResponse:        chunk.BifrostTextCompletionResponse,
		ChatResponse:                  chunk.BifrostChatResponse,
		ResponsesStreamResponse:       chunk.BifrostResponsesStreamResponse,
		SpeechStreamResponse:          chunk.BifrostSpeechStreamResponse,
		TranscriptionStreamResponse:   chunk.BifrostTranscriptionStreamResponse,
		ImageGenerationStreamResponse: chunk.BifrostImageGenerationStreamResponse,
		PassthroughResponse:           chunk.BifrostPassthroughResponse,
	}
	if setVariants(resp) == 0 {
		return chunk, nil
	}
	attested, refusal := false, (*schemas.BifrostError)(nil)
	if holder, _ := ctx.Value(maskingCtxKey{}).(*maskingHolder); holder != nil {
		attested, refusal = holder.release.takeChunk(resp)
	}
	switch {
	case attested, refusal == nil && !p.output.gated():
		return chunk, nil
	case refusal == nil:
		refusal = p.refuseRelease()
	}
	return nil, &schemas.StreamInterceptionError{BifrostError: refusal}
}

// withholdStream returns what PostLLMHook answers for a stream it stops. Bifrost's
// integration routes return on an error chunk while the provider goroutine still
// uses the request's trace, but they cancel and drain the provider when the chunk
// hook refuses a chunk. So on HTTP the chunk hook ends the stream, at a chunk
// that carries no text and no attestation.
func (r *outputRelease) withholdStream(resp *schemas.BifrostResponse, refusal *schemas.BifrostError) (*schemas.BifrostResponse, *schemas.BifrostError) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.expected || !r.stream || resp == nil {
		return nil, refusal
	}
	r.refusal = refusal
	out := &schemas.BifrostResponse{}
	switch {
	case resp.ResponsesStreamResponse != nil:
		out.ResponsesStreamResponse = &schemas.BifrostResponsesStreamResponse{Type: schemas.ResponsesStreamResponseTypeError}
	case resp.TextCompletionResponse != nil:
		out.TextCompletionResponse = &schemas.BifrostTextCompletionResponse{Choices: []schemas.BifrostResponseChoice{{}}}
	default:
		out.ChatResponse = &schemas.BifrostChatResponse{}
	}
	markStarted(out)
	return out, nil
}

func (p *Plugin) refuseRelease() *schemas.BifrostError {
	p.output.record(&p.output.refused, "release_refused")
	p.log.Error("pii: refused to release output that was not verified")
	return outputError(http.StatusBadGateway, outputCodeUnverified, "The model response could not be verified as inspected.")
}

// releaseBody checks a unary response body against the attested texts after
// Bifrost and every inner plugin finished with it.
func (p *Plugin) releaseBody(ctx *schemas.BifrostContext, resp *schemas.HTTPResponse) {
	defer func() {
		if r := recover(); r != nil {
			p.logPanic(r)
			replaceBody(resp, p.refuseRelease())
		}
	}()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return
	}
	holder, _ := ctx.Value(maskingCtxKey{}).(*maskingHolder)
	if holder == nil {
		replaceBody(resp, p.refuseRelease())
		return
	}
	// A compaction body is the caller's own history around the cleared summary.
	c := holder.release.check(resp.Body, compactapi.IsSummaryCall(ctx))
	switch {
	case c.altered:
		replaceBody(resp, p.refuseRelease())
	case len(c.added) > 0:
		p.releaseAdded(ctx, holder, resp, c.added)
	}
}

// releaseAdded inspects the strings Bifrost wrote after the hooks: names and
// timestamps of the route's own format, and the message its MCP agent composes
// from cleared turns and tool output.
func (p *Plugin) releaseAdded(ctx *schemas.BifrostContext, holder *maskingHolder, resp *schemas.HTTPResponse, texts []string) {
	clean, found, err := p.cleanTexts(ctx, holder.get(), texts)
	if err == nil {
		err = p.reportFindings(&holder.release, found)
	}
	if err != nil {
		_, refusal := p.outputFailure(ctx, nil, nil, nil, err)
		replaceBody(resp, refusal)
		return
	}
	if clean.empty() {
		return
	}
	v, err := decodeOutput(resp.Body)
	if err != nil {
		replaceBody(resp, p.refuseRelease())
		return
	}
	body, err := encodeJSON(walkJSON(v, clean.rebuild))
	if err != nil {
		replaceBody(resp, p.refuseRelease())
		return
	}
	resp.Body = []byte(body)
}

// replaceBody answers with err in a shape both OpenAI and Anthropic clients read.
func replaceBody(resp *schemas.HTTPResponse, err *schemas.BifrostError) {
	resp.StatusCode = err.EffectiveHTTPStatus()
	if resp.Headers == nil {
		resp.Headers = map[string]string{}
	}
	resp.Headers["Content-Type"] = "application/json"
	resp.Body, _ = json.Marshal(map[string]any{
		"type":  "error",
		"error": map[string]any{"type": err.Type, "code": err.Type, "message": err.Error.Message},
	})
}

func (p *Plugin) PreMCPHook(_ *schemas.BifrostContext, req *schemas.BifrostMCPRequest) (*schemas.BifrostMCPRequest, *schemas.MCPPluginShortCircuit, error) {
	return req, nil, nil
}

// PostMCPHook notes that a tool ran in this request, so its output may be part
// of the final body.
func (p *Plugin) PostMCPHook(ctx *schemas.BifrostContext, resp *schemas.BifrostMCPResponse, bifrostErr *schemas.BifrostError) (*schemas.BifrostMCPResponse, *schemas.BifrostError, error) {
	if holder, _ := ctx.Value(maskingCtxKey{}).(*maskingHolder); p.output != nil && holder != nil {
		holder.release.mu.Lock()
		holder.release.composed = true
		holder.release.mu.Unlock()
	}
	return resp, bifrostErr, nil
}
