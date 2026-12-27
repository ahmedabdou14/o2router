package pii

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"reflect"
	"runtime/debug"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"
	"unicode/utf8"

	bifrost "github.com/maximhq/bifrost/core"
	"github.com/maximhq/bifrost/core/schemas"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"

	"github.com/ahmedabdou14/o2router/internal/settle"
)

// OutputMode selects what happens to sensitive data the model wrote itself.
type OutputMode string

const (
	OutputDetect OutputMode = "detect"
	OutputRedact OutputMode = "redact"
	OutputBlock  OutputMode = "block"
)

const (
	defaultOutputTimeout = 10 * time.Second

	outputCodePrefix      = "pii_output_"
	outputCodeBlocked     = outputCodePrefix + "blocked"
	outputCodeUnavailable = outputCodePrefix + "unavailable"
	outputCodeUnsupported = outputCodePrefix + "unsupported"
	outputCodeUnverified  = outputCodePrefix + "unverified"
)

// OutputConfig configures inspection of model output. The zero value is off.
type OutputConfig struct {
	Mode       OutputMode    `json:"mode,omitempty" yaml:"mode,omitempty"`               // "detect", "redact" or "block"
	Entities   []Entity      `json:"entities,omitempty" yaml:"entities,omitempty"`       // default: the entities checked in the request
	FailClosed *bool         `json:"fail_closed,omitempty" yaml:"fail_closed,omitempty"` // default true
	Timeout    time.Duration `json:"timeout,omitempty" yaml:"timeout,omitempty"`         // one analyzer call, default 10s
}

var (
	errOutputUnsupported = errors.New("pii: response type cannot be inspected")
	errOutputStream      = errors.New("pii: stream cannot be held for inspection")
	errOutputPanic       = errors.New("pii: panic during output inspection")
	errOutputDropped     = errors.New("pii: output already withheld")
	errOutputSkipChunk   = errors.New("pii: skip dropped annotation event")
	errOutputTooLong     = errors.New("pii: held output is too long")
	errOutputReopened    = errors.New("pii: stream went on after it closed a field")
	errAnalyzerContract  = errors.New("pii: analyzer returned an invalid result")
)

type outputGuard struct {
	mode       OutputMode
	entities   []Entity
	failClosed bool
	timeout    time.Duration

	inspected atomic.Int64
	redacted  atomic.Int64
	blocked   atomic.Int64
	flagged   atomic.Int64
	failed    atomic.Int64
	refused   atomic.Int64

	mu     sync.Mutex
	counts map[Entity]int64
	total  metric.Int64Counter
}

func newOutputGuard(cfg OutputConfig, meter metric.Meter) (*outputGuard, error) {
	switch cfg.Mode {
	case "":
		return nil, nil
	case OutputDetect, OutputRedact, OutputBlock:
	default:
		return nil, fmt.Errorf("pii: unknown output mode %q (want %q, %q or %q)", cfg.Mode, OutputDetect, OutputRedact, OutputBlock)
	}
	if slices.ContainsFunc(cfg.Entities, func(e Entity) bool { return strings.TrimSpace(string(e)) == "" }) {
		return nil, errors.New("pii: empty output entity")
	}
	g := &outputGuard{
		mode:       cfg.Mode,
		entities:   slices.Clone(cfg.Entities),
		failClosed: cfg.FailClosed == nil || *cfg.FailClosed,
		timeout:    cfg.Timeout,
		counts:     map[Entity]int64{},
	}
	if g.timeout <= 0 {
		g.timeout = defaultOutputTimeout
	}
	if meter != nil {
		g.total, _ = meter.Int64Counter("o2router.pii.output", metric.WithUnit("{event}"))
	}
	return g, nil
}

func (g *outputGuard) enforces() bool { return g.mode != OutputDetect }

// gated reports whether output needs a release attestation to reach the caller.
func (g *outputGuard) gated() bool { return g.enforces() && g.failClosed }

func (g *outputGuard) record(n *atomic.Int64, action string) {
	n.Add(1)
	if g.total != nil {
		g.total.Add(context.Background(), 1, metric.WithAttributes(attribute.String("action", action)))
	}
}

// countEntities counts the values r has not counted yet, and reports whether they
// are the first of its request.
func (g *outputGuard) countEntities(r *outputRelease, found []mappedValue) (first bool) {
	fresh, first := r.uncounted(found)
	g.mu.Lock()
	defer g.mu.Unlock()
	for _, v := range fresh {
		g.counts[v.entity]++
	}
	return first
}

// recordFindings counts found, and the response it was found in once.
func (g *outputGuard) recordFindings(r *outputRelease, found []mappedValue) {
	if first := g.countEntities(r, found); !first {
		return
	}
	switch g.mode {
	case OutputRedact:
		g.record(&g.redacted, "redacted")
	case OutputDetect:
		g.record(&g.flagged, "flagged")
	case OutputBlock:
	}
}

func (g *outputGuard) status() map[string]any {
	g.mu.Lock()
	counts := make(map[string]int64, len(g.counts))
	for e, n := range g.counts {
		counts[string(e)] = n
	}
	g.mu.Unlock()
	return map[string]any{
		"mode":                  string(g.mode),
		"fail_closed":           g.failClosed,
		"inspected_total":       g.inspected.Load(),
		"redacted_total":        g.redacted.Load(),
		"blocked_total":         g.blocked.Load(),
		"flagged_total":         g.flagged.Load(),
		"errors_total":          g.failed.Load(),
		"release_refused_total": g.refused.Load(),
		"entity_counts":         counts,
	}
}

type outputAttemptKey struct{}

// outputAttempt is the inspection state of one provider attempt. PreLLMHook
// opens a new one, so a fallback never inherits held text.
type streamEditLog struct {
	origLen int
	newLen  int
	edits   []textEdit
}

type outputAttempt struct {
	mu        sync.Mutex
	stream    bool
	exempt    bool
	inspected bool
	withheld  bool
	bypassed  bool
	retries   int
	paused    bool
	windows   map[outputField]*outputWindow
	edits     map[outputField]*streamEditLog
	clean     map[[32]byte]struct{} // texts already inspected
}

// carriesNoText lists request types whose responses hold no model-written text.
func carriesNoText(t schemas.RequestType) bool {
	switch t {
	case schemas.EmbeddingRequest, schemas.CountTokensRequest, schemas.ListModelsRequest, schemas.ModelRetrieveRequest:
		return true
	default:
		return false
	}
}

// inspectsOutput lists request types whose whole output passes PostLLMHook in a
// typed form. Bifrost's native Responses WebSocket relay writes the provider's
// bytes to the caller whatever PostLLMHook returns, and audio, images and
// passthrough bodies are opaque, so those are refused instead.
func inspectsOutput(t schemas.RequestType) bool {
	switch t {
	case schemas.TextCompletionRequest, schemas.TextCompletionStreamRequest,
		schemas.ChatCompletionRequest, schemas.ChatCompletionStreamRequest,
		schemas.ResponsesRequest, schemas.ResponsesStreamRequest,
		schemas.ResponsesRetrieveRequest, schemas.ResponsesRetrieveStreamRequest,
		schemas.RerankRequest:
		return true
	default:
		return false
	}
}

// staysUnparsed reports whether Bifrost will forward the answer without parsing it.
func staysUnparsed(req *schemas.BifrostRequest) bool {
	return req.RequestType == schemas.TextCompletionStreamRequest && req.TextCompletionRequest != nil && req.TextCompletionRequest.Provider == schemas.Bedrock
}

func wantsAudio(req *schemas.BifrostRequest) bool {
	if req.ChatRequest == nil || req.ChatRequest.Params == nil {
		return false
	}
	params := req.ChatRequest.Params
	return params.Audio != nil || slices.Contains(params.Modalities, "audio")
}

func (p *Plugin) openOutput(ctx *schemas.BifrostContext, req *schemas.BifrostRequest) *schemas.LLMPluginShortCircuit {
	g := p.output
	if g == nil {
		return nil
	}
	a := &outputAttempt{
		stream:  bifrost.IsStreamRequestType(req.RequestType),
		exempt:  carriesNoText(req.RequestType),
		windows: map[outputField]*outputWindow{},
		edits:   map[outputField]*streamEditLog{},
		clean:   map[[32]byte]struct{}{},
	}
	ctx.SetValue(outputAttemptKey{}, a)
	if a.exempt || !g.enforces() {
		return nil
	}
	if g.failClosed && (!inspectsOutput(req.RequestType) || staysUnparsed(req) || wantsAudio(req)) {
		return piiShortCircuit(http.StatusBadRequest, outputCodeUnsupported, "Output inspection does not support this request type.")
	}
	if refusal, _ := ctx.Value(schemas.BifrostContextKeyGenAITranslationRefusal).(string); refusal != "" {
		// Such a request only works as raw bytes. Bifrost would refuse it with advice
		// to use the provider it already goes to.
		return piiShortCircuit(http.StatusBadRequest, outputCodeUnsupported, "Output inspection does not support Interactions fields that only Google serves.")
	}
	disableRawBodyPassthrough(ctx)
	// While this is unset, Bifrost renders replies to Claude Code from the raw frames
	// that inspection drops.
	ctx.SetValue(schemas.BifrostContextKeyUseRawRequestBody, false)
	return nil
}

// OutputEnforces reports whether output PII enforcement (redact or block) is active.
func (p *Plugin) OutputEnforces() bool {
	return p != nil && p.output != nil && p.output.enforces()
}

// guardOutput inspects one response or stream chunk, restores the caller's
// placeholders and attests the result. Bifrost turns a panic in PostLLMHook into
// a pass-through of the untouched response, so the recovery here is what keeps
// uninspected output from the caller.
func (p *Plugin) guardOutput(ctx *schemas.BifrostContext, resp *schemas.BifrostResponse, bifrostErr *schemas.BifrostError) (out *schemas.BifrostResponse, outErr *schemas.BifrostError) {
	g := p.output
	a, _ := ctx.Value(outputAttemptKey{}).(*outputAttempt)
	holder, _ := ctx.Value(maskingCtxKey{}).(*maskingHolder)
	if resp != nil && (resp.ListModelsResponse != nil || (a != nil && a.exempt)) {
		return p.restoreOutput(ctx, resp), bifrostErr
	}
	defer func() {
		if r := recover(); r != nil {
			p.logPanic(r)
			out, outErr = p.outputFailure(ctx, a, resp, bifrostErr, errOutputPanic)
		}
	}()
	settle.ObservePrePII(ctx, resp, bifrostErr)
	if resp == nil {
		if isSkipStreamError(bifrostErr) {
			return nil, bifrostErr
		}
		return nil, p.guardError(ctx, a, holder, bifrostErr)
	}
	if a == nil || holder == nil || holder.get() == nil {
		return p.outputFailure(ctx, a, resp, bifrostErr, errOutputUnsupported)
	}
	clean, err := p.inspectOutput(ctx, a, holder, resp)
	switch {
	case errors.Is(err, errOutputDropped):
		return nil, droppedChunk()
	case errors.Is(err, errOutputSkipChunk):
		return nil, skipStreamChunk()
	case err != nil:
		return p.outputFailure(ctx, a, resp, bifrostErr, err)
	case !g.enforces():
		return p.restoreOutput(ctx, resp), bifrostErr
	default:
		return clean, bifrostErr
	}
}

// outputFailure decides what the caller gets when output was not cleared.
func (p *Plugin) outputFailure(ctx *schemas.BifrostContext, a *outputAttempt, resp *schemas.BifrostResponse, bifrostErr *schemas.BifrostError, err error) (*schemas.BifrostResponse, *schemas.BifrostError) {
	g := p.output
	detected, blocked := errors.AsType[*DetectedError](err)
	if !blocked && a != nil && a.stream && errors.Is(ctx.Err(), context.Canceled) {
		// The caller hung up, which also ends Bifrost's stream gate.
		a.withhold(ctx)
		return nil, droppedChunk()
	}
	if !blocked {
		p.recordOutputError(ctx, err)
		if !g.gated() {
			if a != nil {
				a.bypass(ctx)
			}
			return p.restoreOutput(ctx, resp), bifrostErr
		}
	}
	refusal := outputError(http.StatusServiceUnavailable, outputCodeUnavailable, "Output inspection is temporarily unavailable.")
	if blocked {
		g.record(&g.blocked, "blocked")
		p.log.Warn("pii: blocked model output", "entities", detected.Entities)
		refusal = outputError(http.StatusUnprocessableEntity, outputCodeBlocked, "The model response was withheld because it contains sensitive data: "+entityNames(detected.Entities)+".")
	}
	if a == nil {
		return nil, refusal
	}
	a.withhold(ctx)
	if holder, _ := ctx.Value(maskingCtxKey{}).(*maskingHolder); a.stream && holder != nil {
		return holder.release.withholdStream(resp, refusal)
	}
	return nil, refusal
}

// reportFindings counts found and, in block mode, turns it into the error that
// withholds the response.
func (p *Plugin) reportFindings(r *outputRelease, found []mappedValue) error {
	if len(found) == 0 {
		return nil
	}
	p.output.recordFindings(r, found)
	if p.output.mode == OutputBlock {
		return detectedIn(found)
	}
	return nil
}

func detectedIn(found []mappedValue) *DetectedError {
	var entities []Entity
	for _, v := range found {
		if !slices.Contains(entities, v.entity) {
			entities = append(entities, v.entity)
		}
	}
	slices.Sort(entities)
	return &DetectedError{Entities: entities}
}

func (p *Plugin) recordOutputError(ctx context.Context, err error) {
	if errors.Is(ctx.Err(), context.Canceled) {
		return // the caller hung up, which is no fault of the inspection
	}
	p.output.record(&p.output.failed, "error")
	// A custom analyzer's error text could quote the output, so only errors this
	// package builds are logged in full.
	attrs := []any{"backend", p.analyzer.Name(), "error_type", fmt.Sprintf("%T", err)}
	for _, known := range []error{ErrUnavailable, errOutputUnsupported, errOutputStream, errOutputPanic, errOutputTooLong, errOutputReopened, errAnalyzerContract, context.DeadlineExceeded} {
		if errors.Is(err, known) {
			attrs = append(attrs, "reason", known.Error())
			break
		}
	}
	p.log.Warn("pii: output inspection failed", attrs...)
}

// guardError ends the attempt's held output and cleans the text of an upstream
// error, which can quote the response the provider refused to finish.
func (p *Plugin) guardError(ctx *schemas.BifrostContext, a *outputAttempt, holder *maskingHolder, bifrostErr *schemas.BifrostError) *schemas.BifrostError {
	if a != nil {
		a.mu.Lock()
		dropped := a.stream && a.withheld
		a.discard(ctx)
		a.mu.Unlock()
		if dropped {
			return droppedChunk()
		}
	}
	if bifrostErr == nil || !p.output.enforces() || isGuardError(bifrostErr) {
		return bifrostErr
	}
	var m *Masking
	if holder != nil {
		m = holder.get()
	}
	out, err := p.cleanError(ctx, holder, m, bifrostErr)
	if err != nil {
		p.recordOutputError(ctx, err)
		out.Type, out.EventID = nil, nil
		out.Error = &schemas.ErrorField{Message: "The provider returned an error."}
	}
	return &out
}

// cleanError returns a copy of bifrostErr with every string the caller sees
// cleaned.
func (p *Plugin) cleanError(ctx context.Context, holder *maskingHolder, m *Masking, bifrostErr *schemas.BifrostError) (schemas.BifrostError, error) {
	out := *bifrostErr
	out.ExtraFields.RawRequest, out.ExtraFields.RawResponse, out.ExtraFields.NativeErrorResponse = nil, nil, nil
	seen := out
	seen.ExtraFields = schemas.BifrostErrorExtraFields{}
	body, err := schemas.Marshal(&seen)
	if err != nil {
		return out, err
	}
	v, err := decodeOutput(body)
	if err != nil {
		return out, err
	}
	var texts []string
	walkJSON(v, func(s string) string {
		texts = append(texts, s)
		return s
	})
	clean, found, err := p.cleanTexts(ctx, m, texts)
	if err != nil {
		return out, err
	}
	if len(found) == 0 {
		return out, nil
	}
	if holder != nil {
		p.output.recordFindings(&holder.release, found)
	}
	if out.Error != nil && out.Error.Error != nil {
		field := *out.Error
		field.Error = errors.New(clean.rebuild(field.Error.Error()))
		seen.Error = &field
	}
	if v, changed := rewriteStrings(reflect.ValueOf(seen), clean.rebuild); changed {
		seen, _ = reflect.TypeAssert[schemas.BifrostError](v)
	}
	seen.ExtraFields = out.ExtraFields
	return seen, nil
}

func isGuardError(err *schemas.BifrostError) bool {
	return err.Type != nil && strings.HasPrefix(*err.Type, "pii_")
}

// outputError never retries or falls back: the provider answered and was billed.
func outputError(status int, code, msg string) *schemas.BifrostError {
	err := piiShortCircuit(status, code, msg).Error
	err.IsBifrostError = true
	return err
}

func entityNames(entities []Entity) string {
	names := make([]string, len(entities))
	for i, e := range entities {
		names[i] = string(e)
	}
	return strings.Join(names, ", ")
}

func (p *Plugin) outputEntities(m *Masking) []Entity {
	switch {
	case len(p.output.entities) > 0:
		return p.output.entities
	case m != nil:
		return m.entities
	default:
		return p.entities
	}
}

// findOutput returns, for each text, the sensitive spans the model wrote itself.
// It runs before placeholders are restored, so a caller's value is never
// reported, redacted or sent to a remote analyzer a second time.
func (p *Plugin) findOutput(ctx context.Context, m *Masking, texts []string) ([][]Span, error) {
	if len(texts) == 0 {
		return nil, nil
	}
	found, err := p.analyzeOutput(ctx, m, texts)
	if err != nil {
		if p.output.gated() {
			return nil, err
		}
		p.recordOutputError(ctx, err)
		return make([][]Span, len(texts)), nil
	}
	for i, text := range texts {
		found[i] = m.withoutCallerValues(text, resolveSpans(found[i]))
	}
	return found, nil
}

// analyzeOutput turns every way an analyzer can fail, a panic included, into an
// error, so one failure policy covers them all.
func (p *Plugin) analyzeOutput(ctx context.Context, m *Masking, texts []string) (found [][]Span, err error) {
	defer func() {
		if r := recover(); r != nil {
			p.logPanic(r)
			found, err = nil, errOutputPanic
		}
	}()
	// A stream can cut its newest rune short, and one invalid byte keeps the
	// detectors from matching digits and letters of other scripts.
	texts = slices.Clone(texts)
	for i := range texts {
		texts[i] = wholeRunes(texts[i])
	}
	ctx, cancel := context.WithTimeout(ctx, p.output.timeout)
	defer cancel()
	tenant := ""
	if m != nil {
		tenant = m.tenant
	}
	found, err = p.analyzer.Analyze(ctx, tenant, texts, p.outputEntities(m))
	if err != nil {
		return nil, err
	}
	if len(found) != len(texts) {
		return nil, errAnalyzerContract
	}
	for i, text := range texts {
		for _, s := range found[i] {
			if s.Start < 0 || s.End > len(text) || s.Start >= s.End {
				return nil, errAnalyzerContract
			}
		}
	}
	return found, nil
}

// wholeRunes returns s without an incomplete rune at its end.
func wholeRunes(s string) string {
	for n := 1; n < utf8.UTFMax && n <= len(s); n++ {
		if tail := s[len(s)-n:]; utf8.RuneStart(tail[0]) {
			if !utf8.FullRuneInString(tail) {
				return s[:len(s)-n]
			}
			break
		}
	}
	return s
}

// logPanic leaves out the panic value, which can wrap output text.
func (p *Plugin) logPanic(r any) {
	p.log.Error("pii: recovered from a panic in the output guard", "panic_type", fmt.Sprintf("%T", r), "stack", string(debug.Stack()))
}

// withoutCallerValues drops what this request's own input supplied: its
// placeholders, and any value they stand for.
func (m *Masking) withoutCallerValues(text string, spans []Span) []Span {
	if m == nil || len(spans) == 0 {
		return spans
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	var held []Span
	for _, p := range m.mapping.held {
		for at := 0; ; {
			i := strings.Index(text[at:], p)
			if i < 0 {
				break
			}
			held = append(held, Span{Start: at + i, End: at + i + len(p)})
			at += i + len(p)
		}
	}
	slices.SortFunc(held, func(a, b Span) int { return a.Start - b.Start })
	var out []Span
	for _, s := range spans {
		for _, h := range held {
			if h.End <= s.Start || h.Start >= s.End {
				continue
			}
			if head := (Span{Entity: s.Entity, Start: s.Start, End: h.Start, Score: s.Score}); head.End > head.Start {
				out = append(out, head)
			}
			s.Start = h.End
		}
		if s.Start < s.End {
			out = append(out, s)
		}
	}
	return slices.DeleteFunc(out, func(s Span) bool {
		value := text[s.Start:s.End]
		if !strings.ContainsFunc(value, func(r rune) bool { return unicode.IsLetter(r) || unicode.IsNumber(r) }) {
			return true
		}
		return slices.ContainsFunc(m.mapping.order, func(v mappedValue) bool { return v.text == value })
	})
}

// redactRangeWithEdits returns text[from:to] with every span replaced, what the
// spans held, and sorted UTF-8 byte edits relative to from. The marker never
// has the form of a placeholder, or Restore would put a caller's value in its place.
func redactRangeWithEdits(text string, from, to int, spans []Span) (string, []mappedValue, []textEdit) {
	var b strings.Builder
	var found []mappedValue
	var edits []textEdit
	at := from
	for _, s := range spans {
		if s.End <= at || s.Start >= to {
			continue
		}
		if s.Start > at {
			b.WriteString(text[at:s.Start])
		}
		origStart := max(s.Start, at) - from
		origEnd := min(s.End, to) - from
		newStart := b.Len()
		b.WriteString("[REDACTED_" + string(s.Entity) + "]")
		newEnd := b.Len()
		edits = append(edits, textEdit{
			origStart: origStart,
			origEnd:   origEnd,
			newStart:  newStart,
			newEnd:    newEnd,
		})
		found = append(found, mappedValue{entity: s.Entity, text: text[s.Start:s.End]})
		at = min(s.End, to)
	}
	if len(found) == 0 {
		return text[from:to], nil, nil
	}
	b.WriteString(text[at:to])
	return b.String(), found, edits
}

// cleanedTexts maps each text that held sensitive data to its redacted form
// alongside per-string UTF-8 byte edits for citation offset remapping.
type cleanedTexts struct {
	replaced map[string]string
	edits    map[string][]textEdit
}

func (c cleanedTexts) empty() bool { return len(c.replaced) == 0 }

// cleanTexts inspects texts, including the strings of any JSON document among
// them, and returns the replacements and what was found.
func (p *Plugin) cleanTexts(ctx context.Context, m *Masking, texts []string) (cleanedTexts, []mappedValue, error) {
	var units []string
	seen := map[string]bool{}
	for _, t := range texts {
		eachUnit(t, 0, func(u string) {
			if !seen[u] && strings.TrimSpace(u) != "" {
				seen[u] = true
				units = append(units, u)
			}
		})
	}
	spans, err := p.findOutput(ctx, m, units)
	if err != nil {
		return cleanedTexts{}, nil, err
	}
	clean := cleanedTexts{
		replaced: map[string]string{},
		edits:    map[string][]textEdit{},
	}
	var found []mappedValue
	for i, u := range units {
		if len(spans[i]) == 0 {
			continue
		}
		redacted, values, edits := redactRangeWithEdits(u, 0, len(u), spans[i])
		clean.replaced[u] = redacted
		if len(edits) > 0 {
			clean.edits[u] = edits
		}
		found = append(found, values...)
	}
	return clean, found, nil
}

// maxOutputNesting bounds how many JSON documents encoded inside JSON strings
// are decoded before the rest is inspected as plain text.
const maxOutputNesting = 4

// eachUnit passes fn every string to inspect in text: the keys, strings and
// numbers of a JSON document, or the text itself.
func eachUnit(text string, depth int, fn func(string)) {
	if doc, ok := decodeDocument(text, depth); ok {
		walkJSON(doc, func(s string) string {
			eachUnit(s, depth+1, fn)
			return s
		})
		return
	}
	fn(unescapeJSON(text))
}

func (c cleanedTexts) rebuild(text string) string {
	if c.empty() {
		return text
	}
	return c.rebuildAt(text, 0)
}

func (c cleanedTexts) rebuildAt(text string, depth int) string {
	if doc, ok := decodeDocument(text, depth); ok {
		changed := false
		doc = walkJSON(doc, func(s string) string {
			out := c.rebuildAt(s, depth+1)
			changed = changed || out != s
			return out
		})
		if !changed {
			return text
		}
		if out, err := encodeJSON(doc); err == nil {
			return out
		}
		return text
	}
	if out, ok := c.replaced[unescapeJSON(text)]; ok {
		return out
	}
	return text
}

func startsDocument(text string) bool {
	text = strings.TrimLeft(text, " \t\r\n")
	return text != "" && (text[0] == '{' || text[0] == '[')
}

func decodeDocument(text string, depth int) (any, bool) {
	if depth >= maxOutputNesting || !startsDocument(text) {
		return nil, false
	}
	j, ok := decodeJSONPart(textPart{text: &text})
	return j.value, ok
}

// unescapeJSON decodes \uXXXX escapes in text that is not a valid JSON document,
// such as arguments cut off by a token limit, which a lenient client would still
// decode.
func unescapeJSON(text string) string {
	if !strings.Contains(text, `\u`) {
		return text
	}
	var b strings.Builder
	for i := 0; i < len(text); {
		if r, ok := unicodeEscape(text[i:]); ok {
			b.WriteRune(r)
			i += 6
			continue
		}
		r, size := utf8.DecodeRuneInString(text[i:])
		b.WriteRune(r)
		i += size
	}
	return b.String()
}

func unicodeEscape(s string) (rune, bool) {
	if len(s) < 6 || s[0] != '\\' || s[1] != 'u' {
		return 0, false
	}
	var r rune
	for _, c := range []byte(s[2:6]) {
		r <<= 4
		switch {
		case c >= '0' && c <= '9':
			r |= rune(c - '0')
		case c >= 'a' && c <= 'f':
			r |= rune(c-'a') + 10
		case c >= 'A' && c <= 'F':
			r |= rune(c-'A') + 10
		default:
			return 0, false
		}
	}
	return r, true
}
