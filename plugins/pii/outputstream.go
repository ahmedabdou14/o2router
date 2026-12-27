package pii

import (
	"bytes"
	"cmp"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/maximhq/bifrost/core/schemas"
)

const (
	// outputHoldBytes of a stream's newest text always wait for what follows, so
	// a value written with spaces, such as a card number, is whole when judged.
	// A value without spaces is held to its end whatever its length.
	outputHoldBytes = 256
	// outputContextBytes of released text stay for detectors that look left, such
	// as the key name in an assignment.
	outputContextBytes = 256
	// maxHeldBytes bounds the text one field may hold back.
	maxHeldBytes = 1 << 20
	// Bytes to gather before the next analyzer call, local and remote.
	outputStrideLocal  = 64
	outputStrideRemote = 512
)

// outputField identifies one text a stream builds up from deltas.
type outputField struct {
	choice int
	name   string
	index  int
}

const (
	fieldText             = "text"
	fieldContent          = "content"
	fieldReasoningText    = "reasoning_details.text"
	fieldReasoningSummary = "reasoning_details.summary"
	fieldToolArguments    = "tool_calls.arguments"
	fieldToolInput        = "tool_calls.input"
)

// outputWindow holds the part of a streamed text that is not yet safe to send.
type outputWindow struct {
	raw      []byte
	released int
	boundary int // last break at least outputHoldBytes from the end
	scanned  int
	judged   int
	// whole keeps the rest of the text until its field ends. JSON needs it: a
	// client decodes escapes that split or hide a value.
	whole   bool
	started bool
	closed  bool // the provider ended the field

	kind  schemas.BifrostReasoningDetailsType
	event *schemas.BifrostResponsesStreamResponse // last delta, for its indexes
}

func (w *outputWindow) write(s string) {
	if !w.started {
		if t := strings.TrimLeft(s, " \t\r\n"); t != "" {
			w.started = true
			w.whole = startsDocument(t)
		}
	}
	w.raw = append(w.raw, s...)
	w.whole = w.whole || bytes.Contains(w.raw[max(w.released, len(w.raw)-len(s)-1):], []byte(`\u`))
	limit := len(w.raw) - outputHoldBytes
	for w.scanned < limit {
		r, size := utf8.DecodeRune(w.raw[w.scanned:])
		if w.scanned+size > limit {
			break
		}
		if w.scanned += size; isTextBreak(r) {
			w.boundary = w.scanned
		}
	}
}

// isTextBreak reports whether no detector matches a value across r without the
// hold window seeing it whole: spaces, and letters that do not fold to ASCII.
func isTextBreak(r rune) bool {
	if r < utf8.RuneSelf {
		return unicode.IsSpace(r)
	}
	folded, folds := foldRune(r)
	return !folds && r != utf8.RuneError || folds && folded == ' '
}

func (w *outputWindow) advance(to int) {
	w.released = to
	keep := max(0, to-outputContextBytes)
	for keep < to && !utf8.RuneStart(w.raw[keep]) {
		keep++
	}
	w.raw = w.raw[:copy(w.raw, w.raw[keep:])]
	w.released -= keep
	w.boundary = max(0, w.boundary-keep)
	w.scanned = max(0, w.scanned-keep)
	w.judged = max(0, w.judged-keep)
}

// streamInspection cleans the deltas of one chunk.
type streamInspection struct {
	p        *Plugin
	ctx      *schemas.BifrostContext
	a        *outputAttempt
	r        *outputRelease
	m        *Masking
	windowed map[string]bool
	pushed   map[outputField]bool // fields this chunk has text for
	pending  map[carryKey]string  // unreleased redacted text previewed for mid-stream annotations
	held     bool                 // text arrived and none of it may be sent yet
}

func (s *streamInspection) recordStreamEdits(f outputField, origSegLen, newSegLen int, edits []textEdit) {
	if s.p.output.mode != OutputRedact {
		return
	}
	if s.a.edits == nil {
		s.a.edits = map[outputField]*streamEditLog{}
	}
	log := s.a.edits[f]
	if log == nil {
		log = &streamEditLog{}
		s.a.edits[f] = log
	}
	origBase := log.origLen
	newBase := log.newLen
	log.origLen += origSegLen
	log.newLen += newSegLen
	for _, e := range edits {
		log.edits = append(log.edits, textEdit{
			origStart: origBase + e.origStart,
			origEnd:   origBase + e.origEnd,
			newStart:  newBase + e.newStart,
			newEnd:    newBase + e.newEnd,
		})
	}
}

func (s *streamInspection) effectiveStreamEdits(f outputField) ([]textEdit, int, string, error) {
	var edits []textEdit
	origBase, newBase := 0, 0
	if log := s.a.edits[f]; log != nil {
		edits = log.edits
		origBase, newBase = log.origLen, log.newLen
	}
	w := s.a.windows[f]
	if w == nil || w.released >= len(w.raw) {
		return edits, newBase, "", nil
	}
	pendingOut, segEdits, err := s.previewWindowRedaction(w)
	if err != nil {
		return nil, 0, "", err
	}
	if len(segEdits) == 0 {
		return edits, newBase + len(pendingOut), pendingOut, nil
	}
	combined := make([]textEdit, 0, len(edits)+len(segEdits))
	combined = append(combined, edits...)
	for _, e := range segEdits {
		combined = append(combined, textEdit{
			origStart: origBase + e.origStart,
			origEnd:   origBase + e.origEnd,
			newStart:  newBase + e.newStart,
			newEnd:    newBase + e.newEnd,
		})
	}
	return combined, newBase + len(pendingOut), pendingOut, nil
}

func (s *streamInspection) previewWindowRedaction(w *outputWindow) (string, []textEdit, error) {
	origSegLen := len(w.raw) - w.released
	if origSegLen <= 0 {
		return "", nil, nil
	}
	if w.whole {
		return s.previewWholeWindowRedaction(w, origSegLen)
	}
	text := string(w.raw)
	spans, err := s.p.findOutput(s.ctx, s.m, []string{text})
	if err != nil {
		return "", nil, err
	}
	out, _, edits := redactRangeWithEdits(text, w.released, len(w.raw), spans[0])
	return out, edits, nil
}

func (s *streamInspection) previewWholeWindowRedaction(w *outputWindow, origSegLen int) (string, []textEdit, error) {
	before, text := unescapeJSON(string(w.raw[:w.released])), string(w.raw[w.released:])
	if before == "" {
		clean, found, err := s.p.cleanTexts(s.ctx, s.m, []string{text})
		if err != nil {
			return "", nil, err
		}
		out := clean.rebuild(text)
		if len(found) == 0 {
			return out, nil, nil
		}
		if es := clean.edits[text]; len(es) > 0 && out == clean.replaced[text] {
			return out, es, nil
		}
		return out, []textEdit{{origStart: 0, origEnd: origSegLen, newStart: 0, newEnd: len(out)}}, nil
	}
	plain := before + unescapeJSON(text)
	spans, err := s.p.findOutput(s.ctx, s.m, []string{plain})
	if err != nil {
		return "", nil, err
	}
	out, found, edits := redactRangeWithEdits(plain, len(before), len(plain), spans[0])
	if len(found) == 0 {
		return text, nil, nil
	}
	if len(plain)-len(before) == origSegLen {
		return out, edits, nil
	}
	return out, []textEdit{{origStart: 0, origEnd: origSegLen, newStart: 0, newEnd: len(out)}}, nil
}

// release returns the text of w that is now safe to send, or all of it when the
// field has ended.
func (s *streamInspection) release(f outputField, w *outputWindow, ended bool) (string, error) {
	end := len(w.raw)
	if !ended {
		stride := outputStrideLocal
		if _, local := s.p.analyzer.(*RegexAnalyzer); !local {
			stride = outputStrideRemote
		}
		if w.whole || w.boundary-max(w.released, w.judged) < stride {
			return "", nil
		}
		end = w.boundary
		w.judged = w.boundary
	}
	if w.whole {
		return s.releaseWhole(f, w)
	}
	text := string(w.raw)
	spans, err := s.p.findOutput(s.ctx, s.m, []string{text})
	if err != nil {
		return "", err
	}
	if !ended && slices.Contains(s.p.outputEntities(s.m), EntityPrivateKey) {
		if open := openPrivateKey(text); open >= 0 {
			end = min(end, open)
		}
	}
	for _, span := range spans[0] {
		if span.Start < end && span.End > end {
			end = span.Start
			break
		}
	}
	if end <= w.released {
		return "", nil
	}
	origSegLen := end - w.released
	out, found, edits := redactRangeWithEdits(text, w.released, end, spans[0])
	if err := s.p.reportFindings(s.r, found); err != nil {
		return "", err
	}
	s.recordStreamEdits(f, origSegLen, len(out), edits)
	w.advance(end)
	return out, nil
}

// rest returns everything w still holds, because its field has ended.
func (s *streamInspection) rest(f outputField, w *outputWindow) (string, error) {
	if w.released == len(w.raw) {
		return "", nil
	}
	return s.release(f, w, true)
}

func (s *streamInspection) releaseWhole(f outputField, w *outputWindow) (string, error) {
	origSegLen := len(w.raw) - w.released
	before, text := unescapeJSON(string(w.raw[:w.released])), string(w.raw[w.released:])
	w.advance(len(w.raw))
	if before == "" {
		clean, found, err := s.p.cleanTexts(s.ctx, s.m, []string{text})
		if err != nil {
			return "", err
		}
		out := clean.rebuild(text)
		if err := s.p.reportFindings(s.r, found); err != nil {
			return "", err
		}
		switch {
		case len(found) == 0:
			s.recordStreamEdits(f, origSegLen, len(out), nil)
		case len(clean.edits[text]) > 0 && out == clean.replaced[text]:
			s.recordStreamEdits(f, origSegLen, len(out), clean.edits[text])
		default:
			s.recordStreamEdits(f, origSegLen, len(out), []textEdit{{origStart: 0, origEnd: origSegLen, newStart: 0, newEnd: len(out)}})
		}
		return out, nil
	}
	plain := before + unescapeJSON(text)
	spans, err := s.p.findOutput(s.ctx, s.m, []string{plain})
	if err != nil {
		return "", err
	}
	out, found, edits := redactRangeWithEdits(plain, len(before), len(plain), spans[0])
	if len(found) == 0 {
		s.recordStreamEdits(f, origSegLen, len(text), nil)
		return text, nil
	}
	if err := s.p.reportFindings(s.r, found); err != nil {
		return "", err
	}
	if len(plain)-len(before) == origSegLen {
		s.recordStreamEdits(f, origSegLen, len(out), edits)
	} else {
		s.recordStreamEdits(f, origSegLen, len(out), []textEdit{{origStart: 0, origEnd: origSegLen, newStart: 0, newEnd: len(out)}})
	}
	return out, nil
}

func (s *streamInspection) window(f outputField) *outputWindow {
	w := s.a.windows[f]
	if w == nil {
		w = &outputWindow{}
		s.a.windows[f] = w
	}
	return w
}

// push replaces *text, a delta of f, with what may be sent now.
func (s *streamInspection) push(f outputField, text *string) (*string, error) {
	if text == nil {
		return nil, nil
	}
	w := s.window(f)
	if w.closed && *text != "" && s.p.output.gated() {
		// What the closing event carried has left, and could have been half a value.
		return nil, errOutputReopened
	}
	w.write(*text)
	s.pushed[f] = s.pushed[f] || *text != ""
	if len(w.raw)-w.released > maxHeldBytes {
		if s.p.output.gated() {
			return nil, errOutputTooLong
		}
		s.p.recordOutputError(s.ctx, errOutputTooLong)
		out := string(w.raw[w.released:])
		s.recordStreamEdits(f, len(out), len(out), nil)
		w.advance(len(w.raw))
		return &out, nil
	}
	out, err := s.release(f, w, false)
	s.held = s.held || *text != "" && out == ""
	return &out, err
}

// markStarted keeps Bifrost from taking a chunk without text for a startup event:
// it would count the time to first token on, and end the attempt after 64 of them.
// Both fields are absent from the client's JSON.
func markStarted(out *schemas.BifrostResponse) {
	if r := out.ChatResponse; r != nil && len(r.ExtraParams) == 0 {
		r.ExtraParams = map[string]any{"output_held": true}
	}
	if r := out.TextCompletionResponse; r != nil && len(r.Choices) > 0 && r.Choices[0].ChatStreamResponseChoice == nil {
		r.Choices[0].ChatStreamResponseChoice = &schemas.ChatStreamResponseChoice{}
	}
}

// fields returns the open fields that match keep, in a stable order.
func (s *streamInspection) fields(keep func(outputField, *outputWindow) bool) []outputField {
	var out []outputField
	for f, w := range s.a.windows {
		if keep(f, w) {
			out = append(out, f)
		}
	}
	slices.SortFunc(out, func(a, b outputField) int {
		return cmp.Or(cmp.Compare(a.choice, b.choice), cmp.Compare(a.name, b.name), cmp.Compare(a.index, b.index))
	})
	return out
}

// choices cleans chat and text completion deltas. A choice's held text goes out
// with its finish reason, or on the last chunk when the provider sent none.
func (s *streamInspection) choices(in []schemas.BifrostResponseChoice, final bool) ([]schemas.BifrostResponseChoice, error) {
	out := slices.Clone(in)
	for i := range out {
		if err := s.choice(&out[i]); err != nil {
			return nil, err
		}
		if final || finished(&out[i]) {
			if err := s.finishChoice(&out[i], final); err != nil {
				return nil, err
			}
		}
	}
	for final && len(s.a.windows) > 0 {
		f := s.fields(func(outputField, *outputWindow) bool { return true })[0]
		c := schemas.BifrostResponseChoice{Index: f.choice}
		if err := s.finishChoice(&c, final); err != nil {
			return nil, err
		}
		if c.ChatStreamResponseChoice != nil || c.TextCompletionResponseChoice != nil {
			out = append(out, c)
		}
	}
	for i := range out {
		if err := s.remapChoiceCitations(&out[i]); err != nil {
			return nil, err
		}
		s.markWindowed(&out[i])
	}
	return out, nil
}

func (s *streamInspection) remapChoiceCitations(c *schemas.BifrostResponseChoice) error {
	if s.p.output.mode != OutputRedact || c.ChatStreamResponseChoice == nil || c.Delta == nil || len(c.Delta.Annotations) == 0 {
		return nil
	}
	f := outputField{choice: c.Index, name: fieldContent}
	edits, newLen, pending, err := s.effectiveStreamEdits(f)
	if err != nil {
		return err
	}
	if pending != "" {
		if s.pending == nil {
			s.pending = map[carryKey]string{}
		}
		s.pending[carryKey{field: "choice" + strconv.Itoa(c.Index) + "." + fieldContent}] = pending
	}
	if len(edits) == 0 {
		return nil
	}
	next, changed := remapChatAnnotations(c.Delta.Annotations, edits, newLen, true)
	if !changed {
		return nil
	}
	sc := *c.ChatStreamResponseChoice
	d := *c.Delta
	d.Annotations = next
	sc.Delta = &d
	c.ChatStreamResponseChoice = &sc
	return nil
}

func (s *streamInspection) choice(c *schemas.BifrostResponseChoice) (err error) {
	if t := c.TextCompletionResponseChoice; t != nil {
		text := *t
		if text.Text, err = s.push(outputField{choice: c.Index, name: fieldText}, text.Text); err != nil {
			return err
		}
		c.TextCompletionResponseChoice = &text
	}
	if c.ChatStreamResponseChoice == nil || c.Delta == nil {
		return nil
	}
	d := *c.Delta
	for _, field := range chatTextFields(&d) {
		if *field.text, err = s.push(outputField{choice: c.Index, name: field.name}, *field.text); err != nil {
			return err
		}
	}
	if err := s.reasoningDetails(c.Index, &d); err != nil {
		return err
	}
	if err := s.toolCalls(c.Index, &d); err != nil {
		return err
	}
	c.ChatStreamResponseChoice = &schemas.ChatStreamResponseChoice{Delta: &d}
	return s.flushEarlier(c)
}

// chatPhase orders the parts of a chat answer: reasoning, text, tool calls.
func chatPhase(field string) int {
	switch field {
	case fieldContent, "refusal":
		return 1
	case fieldToolArguments, fieldToolInput:
		return 2
	default:
		return 0
	}
}

// flushEarlier sends what earlier parts of the answer still hold once a later one
// starts, so reasoning does not arrive after the text it led to. Their windows
// stay, so a value that continues in a later part is still recognized.
func (s *streamInspection) flushEarlier(c *schemas.BifrostResponseChoice) error {
	phase := 0
	if len(c.Delta.ToolCalls) > 0 {
		phase = 2
	} else if slices.ContainsFunc(c.Delta.ReasoningDetails, signed) {
		phase = 1
	}
	for f, text := range s.pushed {
		if text && f.choice == c.Index {
			phase = max(phase, chatPhase(f.name))
		}
	}
	for _, f := range s.fields(func(f outputField, w *outputWindow) bool {
		return f.choice == c.Index && chatPhase(f.name) < phase && !s.pushed[f] && w.released < len(w.raw)
	}) {
		w := s.a.windows[f]
		rest, err := s.rest(f, w)
		if err != nil {
			return err
		}
		placeRest(c, f, w.kind, rest)
	}
	return nil
}

// signed reports whether r carries the signature that closes a block of readable
// reasoning. An encrypted entry signs only itself.
func signed(r schemas.ChatReasoningDetails) bool {
	return r.Type != schemas.BifrostReasoningDetailsTypeEncrypted && r.Signature != nil && *r.Signature != ""
}

// holdsKind reports whether text of an entry of type kind belongs in r. Gemini and
// Bedrock give a text entry and an encrypted one the same index.
func holdsKind(r schemas.ChatReasoningDetails, kind schemas.BifrostReasoningDetailsType) bool {
	return r.Type == kind || r.Type == "" || kind == "" && r.Type != schemas.BifrostReasoningDetailsTypeEncrypted
}

func (s *streamInspection) reasoningDetails(choice int, d *schemas.ChatStreamResponseChoiceDelta) (err error) {
	d.ReasoningDetails = slices.Clone(d.ReasoningDetails)
	for i := range d.ReasoningDetails {
		r := &d.ReasoningDetails[i]
		for _, part := range []chatTextField{{fieldReasoningText, &r.Text}, {fieldReasoningSummary, &r.Summary}} {
			f := outputField{choice: choice, name: part.name, index: r.Index}
			pushed := *part.text != nil
			if *part.text, err = s.push(f, *part.text); err != nil {
				return err
			}
			w := s.a.windows[f]
			if w == nil {
				continue
			}
			if pushed {
				w.kind = cmp.Or(w.kind, r.Type)
			}
			if !signed(*r) || !holdsKind(*r, w.kind) {
				continue
			}
			rest, err := s.rest(f, w)
			if err != nil {
				return err
			}
			*part.text = appendHeld(*part.text, rest)
		}
	}
	return nil
}

func (s *streamInspection) toolCalls(choice int, d *schemas.ChatStreamResponseChoiceDelta) error {
	d.ToolCalls = slices.Clone(d.ToolCalls)
	for i := range d.ToolCalls {
		c := &d.ToolCalls[i]
		args, err := s.push(outputField{choice: choice, name: fieldToolArguments, index: int(c.Index)}, &c.Function.Arguments)
		if err != nil {
			return err
		}
		c.Function.Arguments = *args
		if c.Custom == nil {
			continue
		}
		custom := *c.Custom
		input, err := s.push(outputField{choice: choice, name: fieldToolInput, index: int(c.Index)}, &custom.Input)
		if err != nil {
			return err
		}
		custom.Input = *input
		c.Custom = &custom
	}
	return nil
}

// finishChoice sends what c still holds. The windows stay to the end of the
// stream, to notice a provider that goes on after a finish reason.
func (s *streamInspection) finishChoice(c *schemas.BifrostResponseChoice, final bool) error {
	for _, f := range s.fields(func(f outputField, _ *outputWindow) bool { return f.choice == c.Index }) {
		w := s.a.windows[f]
		w.closed = true
		rest, err := s.rest(f, w)
		if err != nil {
			return err
		}
		if rest != "" {
			placeRest(c, f, w.kind, rest)
		}
		if final {
			delete(s.a.windows, f)
		}
	}
	return nil
}

// placeRest appends a finished field's held text to the delta c carries.
func placeRest(c *schemas.BifrostResponseChoice, f outputField, kind schemas.BifrostReasoningDetailsType, rest string) {
	if f.name == fieldText {
		if c.TextCompletionResponseChoice == nil {
			c.TextCompletionResponseChoice = &schemas.TextCompletionResponseChoice{}
		}
		c.Text = appendHeld(c.Text, rest)
		return
	}
	if c.ChatStreamResponseChoice == nil || c.Delta == nil {
		c.ChatStreamResponseChoice = &schemas.ChatStreamResponseChoice{Delta: &schemas.ChatStreamResponseChoiceDelta{}}
	}
	d := c.Delta
	for _, field := range chatTextFields(d) {
		if field.name == f.name {
			*field.text = appendHeld(*field.text, rest)
			return
		}
	}
	if f.name == fieldReasoningText || f.name == fieldReasoningSummary {
		placeReasoning(d, f, kind, rest)
		return
	}
	i := slices.IndexFunc(d.ToolCalls, func(t schemas.ChatAssistantMessageToolCall) bool { return int(t.Index) == f.index })
	if i < 0 {
		i = len(d.ToolCalls)
		d.ToolCalls = append(d.ToolCalls, schemas.ChatAssistantMessageToolCall{Index: uint16(f.index)}) //nolint:gosec // f.index came from this uint16
	}
	t := &d.ToolCalls[i]
	if f.name == fieldToolArguments {
		t.Function.Arguments += rest
		return
	}
	if t.Custom == nil {
		t.Custom = &schemas.ChatAssistantMessageToolCallCustom{}
	}
	t.Custom.Input += rest
}

func placeReasoning(d *schemas.ChatStreamResponseChoiceDelta, f outputField, kind schemas.BifrostReasoningDetailsType, rest string) {
	i := slices.IndexFunc(d.ReasoningDetails, func(r schemas.ChatReasoningDetails) bool {
		return r.Index == f.index && holdsKind(r, kind)
	})
	if i < 0 {
		// Held text is older than the entries of this chunk that follow it.
		if i = slices.IndexFunc(d.ReasoningDetails, func(r schemas.ChatReasoningDetails) bool { return r.Index >= f.index }); i < 0 {
			i = len(d.ReasoningDetails)
		}
		d.ReasoningDetails = slices.Insert(d.ReasoningDetails, i, schemas.ChatReasoningDetails{Index: f.index, Type: kind})
	}
	if r := &d.ReasoningDetails[i]; f.name == fieldReasoningText {
		r.Text = appendHeld(r.Text, rest)
	} else {
		r.Summary = appendHeld(r.Summary, rest)
	}
}

// markWindowed tells inspectFields which strings of c the windows cleaned.
func (s *streamInspection) markWindowed(c *schemas.BifrostResponseChoice) {
	mark := func(texts ...*string) {
		for _, t := range texts {
			if t != nil {
				s.windowed[*t] = true
			}
		}
	}
	if c.TextCompletionResponseChoice != nil {
		mark(c.Text)
	}
	if c.ChatStreamResponseChoice == nil || c.Delta == nil {
		return
	}
	d := c.Delta
	mark(d.Content, d.Refusal, d.Reasoning)
	for i := range d.ReasoningDetails {
		mark(d.ReasoningDetails[i].Text, d.ReasoningDetails[i].Summary)
	}
	for i := range d.ToolCalls {
		mark(&d.ToolCalls[i].Function.Arguments)
		if d.ToolCalls[i].Custom != nil {
			mark(&d.ToolCalls[i].Custom.Input)
		}
	}
}

// event cleans one Responses event. tails holds the text still owed to fields
// this event ends; each belongs in the field's last delta, before this event.
func (s *streamInspection) event(in *schemas.BifrostResponsesStreamResponse, final bool) (*schemas.BifrostResponsesStreamResponse, map[string]string, error) {
	e := *in
	if e.ShellOutputDelta != nil && s.p.output.enforces() {
		// The matching .done event carries the output whole.
		e.ShellOutputDelta = &schemas.ResponsesShellCallOutputDelta{}
	}
	if text := deltaText(&e); text != nil {
		f := outputField{name: responsesKey(&e)}
		out, err := s.push(f, *text)
		if err != nil {
			return nil, nil, err
		}
		s.a.windows[f].event = in
		*text = out
		s.windowed[*out] = true
		if !final {
			if _, err := s.remapEventAnnotation(&e); err != nil {
				return nil, nil, err
			}
			return &e, nil, nil
		}
	}
	if e.Type == schemas.ResponsesStreamResponseTypeFailed || e.Type == schemas.ResponsesStreamResponseTypeError {
		clear(s.a.windows)
		return &e, nil, nil
	}
	tails, err := s.closeFields(&e, in, final)
	if err != nil {
		return nil, nil, err
	}
	droppedAnn, err := s.remapEventAnnotation(&e)
	if err != nil {
		return nil, nil, err
	}
	if droppedAnn && !final && len(tails) == 0 && e.Type == schemas.ResponsesStreamResponseTypeOutputTextAnnotationAdded {
		return nil, nil, errOutputSkipChunk
	}
	return &e, tails, nil
}

func (s *streamInspection) resolveResponsesField(e *schemas.BifrostResponsesStreamResponse) outputField {
	exact := outputField{name: responsesKey(e)}
	if s.a.edits[exact] != nil || s.a.windows[exact] != nil {
		return exact
	}
	suffix := responsesIndexSuffix(e)
	var matched outputField
	found := false
	check := func(f outputField) bool {
		if f.choice != 0 || f.index != 0 || !strings.HasSuffix(f.name, suffix) {
			return true
		}
		if found && matched != f {
			found = false
			return false
		}
		matched = f
		found = true
		return true
	}
	for f := range s.a.edits {
		if !check(f) {
			return exact
		}
	}
	for f := range s.a.windows {
		if !check(f) {
			return exact
		}
	}
	if found {
		return matched
	}
	return exact
}

func (s *streamInspection) remapEventAnnotation(e *schemas.BifrostResponsesStreamResponse) (bool, error) {
	if s.p.output.mode != OutputRedact || e.Annotation == nil || e.Annotation.Type != urlCitationType {
		return false, nil
	}
	f := s.resolveResponsesField(e)
	edits, newLen, pending, err := s.effectiveStreamEdits(f)
	if err != nil {
		return false, err
	}
	if pending != "" {
		if s.pending == nil {
			s.pending = map[carryKey]string{}
		}
		s.pending[carryKey{field: f.name}] = pending
	}
	if len(edits) == 0 {
		return false, nil
	}
	remapped, changed, keep := remapResponsesAnnotation(e.Annotation, edits, newLen, true)
	if !keep {
		e.Annotation = nil
		return true, nil
	}
	if changed {
		e.Annotation = remapped
	}
	return false, nil
}

// closeFields takes the rest of every field that e, the cleaned copy of in, ends.
func (s *streamInspection) closeFields(e, in *schemas.BifrostResponsesStreamResponse, final bool) (map[string]string, error) {
	tails := map[string]string{}
	for _, f := range s.fields(func(f outputField, w *outputWindow) bool { return final || endsField(e, f, w.event) }) {
		w := s.a.windows[f]
		// Without an item ID the key can come back for another item.
		w.closed = w.closed || e.ItemID != nil && *e.ItemID != "" && responsesKey(e) == f.name
		rest, err := s.rest(f, w)
		switch {
		case err != nil:
			return nil, err
		case w.event == in:
			text := deltaText(e)
			*text = new(**text + rest)
			s.windowed[**text] = true
		case s.p.output.enforces():
			if tail := s.m.restoreTail(w.event, rest); tail != "" {
				tails[f.name] = tail
			}
		}
	}
	return tails, nil
}

// deltaText returns the field that holds the text of a delta event, or nil. A
// refusal that Bifrost converts from a chat stream comes in Refusal.
func deltaText(e *schemas.BifrostResponsesStreamResponse) **string {
	switch {
	case !strings.HasSuffix(string(e.Type), ".delta"):
		return nil
	case e.Delta != nil:
		return &e.Delta
	case e.Refusal != nil:
		return &e.Refusal
	default:
		return nil
	}
}

// endsField reports whether e closes the field whose last delta was d.
func endsField(e *schemas.BifrostResponsesStreamResponse, f outputField, d *schemas.BifrostResponsesStreamResponse) bool {
	same := func(a, b *int) bool { return a == nil && b == nil || a != nil && b != nil && *a == *b }
	switch e.Type {
	case schemas.ResponsesStreamResponseTypeCompleted, schemas.ResponsesStreamResponseTypeIncomplete:
		return true
	case schemas.ResponsesStreamResponseTypeOutputItemDone:
		return same(e.OutputIndex, d.OutputIndex)
	case schemas.ResponsesStreamResponseTypeContentPartDone, schemas.ResponsesStreamResponseTypeReasoningSummaryPartDone:
		return same(e.OutputIndex, d.OutputIndex) && same(e.ContentIndex, d.ContentIndex) && same(e.SummaryIndex, d.SummaryIndex)
	default:
		family, isDelta := strings.CutSuffix(string(d.Type), ".delta")
		return isDelta && string(e.Type) == family+".done" && responsesKey(e) == f.name
	}
}

// restoreTail restores placeholders in the last piece of the field e belongs to,
// along with any partial placeholder Restore still holds for it.
func (m *Masking) restoreTail(e *schemas.BifrostResponsesStreamResponse, tail string) string {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.mode != ModeMaskRestore || m.plain == nil {
		return tail
	}
	restores, inJSON := m.restoresDelta(e)
	if !restores {
		return tail
	}
	key := carryKey{field: responsesKey(e)}
	return *m.delta(key, &tail, inJSON) + m.flush(key, inJSON)
}

// holdEvent keeps the last delta of every open field in Bifrost's stream gate,
// because a hook can only return one event for the one it was given: when a
// field ends, its remaining text is added to that delta, which then still
// precedes the closing event. What the gate holds is already clean, so a stream
// that breaks off can flush it. Once held, the stream stays held to its last
// event: after a resume the gate can send an event ahead of the delta its flusher
// is still sending.
func (a *outputAttempt) holdEvent(ctx *schemas.BifrostContext, holder *maskingHolder, e *schemas.BifrostResponsesStreamResponse, tails map[string]string, final bool) error {
	if a.paused {
		current := ""
		if deltaText(e) != nil {
			current = responsesKey(e)
		}
		if err := a.releaseHeld(ctx, holder, current, tails); err != nil {
			return err
		}
	}
	if len(tails) > 0 {
		return errOutputStream
	}
	switch {
	case final:
		a.resume(ctx)
	case len(a.windows) > 0 && !a.paused:
		ctx.PauseStream()
		if !ctx.IsStreamPaused() {
			return errOutputStream
		}
		a.paused = true
	}
	return nil
}

// releaseHeld adds tails to the deltas the gate holds and sends everything up to
// the oldest delta that must still wait. current is the field whose newer delta
// takes over that role.
func (a *outputAttempt) releaseHeld(ctx *schemas.BifrostContext, holder *maskingHolder, current string, tails map[string]string) error {
	return ctx.TransformPausedStreamBuffer(func(chunks []*schemas.BifrostStreamChunk) (schemas.PausedStreamBufferTransformResult, error) {
		out := slices.Clone(chunks)
		release := len(out)
		seen := map[string]bool{current: true}
		for i, chunk := range slices.Backward(chunks) {
			e := chunk.BifrostResponsesStreamResponse
			if e == nil || deltaText(e) == nil {
				continue
			}
			key := responsesKey(e)
			if tail, owed := tails[key]; owed {
				delete(tails, key)
				filled := *e
				text := deltaText(&filled)
				*text = new(**text + tail)
				c := *chunk
				c.BifrostResponsesStreamResponse = &filled
				out[i] = &c
				if err := holder.release.attestChunk(&schemas.BifrostResponse{ResponsesStreamResponse: &filled}); err != nil {
					return schemas.PausedStreamBufferTransformResult{}, err
				}
				continue
			}
			if w := a.windows[outputField{name: key}]; w != nil && w.released < len(w.raw) && !seen[key] {
				seen[key] = true
				release = i
			}
		}
		return schemas.PausedStreamBufferTransformResult{Chunks: out, ReleaseCount: release}, nil
	})
}

func (a *outputAttempt) resume(ctx *schemas.BifrostContext) {
	if a.paused {
		a.paused = false
		ctx.ResumeStream()
	}
}

// startRetry forgets the previous try, because Bifrost retries inside one attempt
// without running PreLLMHook again. The caller holds a.mu.
func (a *outputAttempt) startRetry(ctx *schemas.BifrostContext) {
	if retries, _ := ctx.Value(schemas.BifrostContextKeyNumberOfRetries).(int); retries != a.retries {
		a.retries, a.bypassed = retries, false
		a.discard(ctx)
	}
}

// discard drops held text. The caller holds a.mu.
func (a *outputAttempt) discard(ctx *schemas.BifrostContext) {
	clear(a.windows)
	clear(a.edits)
	a.resume(ctx)
}

func (a *outputAttempt) withhold(ctx *schemas.BifrostContext) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.withheld = true
	if a.paused {
		_ = ctx.ClearPausedStreamBuffer() // clean text, dropped so the refusal is next
	}
	a.discard(ctx)
}

func (a *outputAttempt) bypass(ctx *schemas.BifrostContext) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.bypassed = true
	a.discard(ctx)
}

// droppedChunk tells Bifrost to skip a chunk that follows a withheld one. More of
// them arrive until the provider stream is cancelled or ends.
func droppedChunk() *schemas.BifrostError {
	err := outputError(http.StatusUnprocessableEntity, outputCodeBlocked, "The model response was withheld.")
	err.StreamControl = &schemas.StreamControl{SkipStream: new(true)}
	return err
}

func skipStreamChunk() *schemas.BifrostError {
	return &schemas.BifrostError{StreamControl: &schemas.StreamControl{SkipStream: new(true)}}
}

func isSkipStreamError(err *schemas.BifrostError) bool {
	return err != nil && err.StreamControl != nil && err.StreamControl.SkipStream != nil && *err.StreamControl.SkipStream
}
