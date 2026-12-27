package pii

import (
	"iter"
	"slices"
	"strings"

	"github.com/maximhq/bifrost/core/schemas"
)

const urlCitationType = "url_citation"

// textEdit records one non-overlapping replacement in UTF-8 byte coordinates.
type textEdit struct {
	origStart, origEnd int
	newStart, newEnd   int
}

type streamEditLog struct {
	origLen int
	newLen  int
	edits   []textEdit
}

func appendShiftedEdits(dst, edits []textEdit, origBase, newBase int) []textEdit {
	for _, e := range edits {
		dst = append(dst, textEdit{
			origStart: origBase + e.origStart, origEnd: origBase + e.origEnd,
			newStart: newBase + e.newStart, newEnd: newBase + e.newEnd,
		})
	}
	return dst
}

func (l *streamEditLog) record(origSegLen, newSegLen int, edits []textEdit) {
	origBase, newBase := l.origLen, l.newLen
	l.origLen += origSegLen
	l.newLen += newSegLen
	l.edits = appendShiftedEdits(l.edits, edits, origBase, newBase)
}

func (l *streamEditLog) withPending(pendingNewLen int, segEdits []textEdit) ([]textEdit, int) {
	var baseEdits []textEdit
	origBase, newBase := 0, 0
	if l != nil {
		baseEdits, origBase, newBase = l.edits, l.origLen, l.newLen
	}
	if len(segEdits) == 0 {
		return baseEdits, newBase + pendingNewLen
	}
	combined := make([]textEdit, 0, len(baseEdits)+len(segEdits))
	combined = append(combined, baseEdits...)
	return appendShiftedEdits(combined, segEdits, origBase, newBase), newBase + pendingNewLen
}

// resolveUniqueKey returns exact if hasExact is true; otherwise it returns the
// unique key satisfying match across sources, or exact if zero or multiple match.
func resolveUniqueKey[K comparable](exact K, hasExact bool, match func(K) bool, sources ...iter.Seq[K]) K {
	if hasExact {
		return exact
	}
	var matched K
	found := false
	for _, seq := range sources {
		for k := range seq {
			if !match(k) {
				continue
			}
			if found && matched != k {
				return exact
			}
			matched, found = k, true
		}
	}
	if found {
		return matched
	}
	return exact
}

// remapOffsetRange maps [start, end) in an original UTF-8 string to [newStart,
// newEnd) after sorted non-overlapping edits. When dropOverlap is true (output
// PII redaction), any citation overlapping an edited span returns keep=false;
// otherwise (placeholder restoration) interior endpoints snap outward.
func remapOffsetRange(start, end int, edits []textEdit, newLen int, dropOverlap bool) (int, int, bool) {
	if len(edits) == 0 {
		s := min(max(start, 0), newLen)
		return s, min(max(end, s), newLen), true
	}
	if dropOverlap {
		for _, e := range edits {
			if e.origStart < end && e.origEnd > start {
				return 0, 0, false
			}
		}
	}
	ns := min(max(mapEditPoint(start, false, edits), 0), newLen)
	ne := min(max(mapEditPoint(end, true, edits), ns), newLen)
	return ns, ne, true
}

func mapEditPoint(pos int, isEnd bool, edits []textEdit) int {
	delta := 0
	for _, e := range edits {
		switch {
		case pos < e.origStart:
			return pos + delta
		case pos == e.origStart:
			return e.newStart
		case pos < e.origEnd:
			if isEnd {
				return e.newEnd
			}
			return e.newStart
		case pos == e.origEnd:
			return e.newEnd
		default:
			delta = e.newEnd - e.origEnd
		}
	}
	return pos + delta
}

// replaceWithEdits replaces placeholder keys present in repl and returns the
// resulting string alongside sorted UTF-8 byte edits in linear time.
func replaceWithEdits(orig string, repl map[string]string) (string, []textEdit) {
	if len(repl) == 0 || strings.IndexByte(orig, '<') < 0 {
		return orig, nil
	}
	matches := placeholderPattern.FindAllStringIndex(orig, -1)
	if len(matches) == 0 {
		return orig, nil
	}
	var b strings.Builder
	var edits []textEdit
	at := 0
	for _, span := range matches {
		start, end := span[0], span[1]
		val, ok := repl[orig[start:end]]
		if !ok {
			continue
		}
		if b.Len() == 0 {
			b.Grow(len(orig))
		}
		b.WriteString(orig[at:start])
		newStart := b.Len()
		b.WriteString(val)
		edits = append(edits, textEdit{origStart: start, origEnd: end, newStart: newStart, newEnd: b.Len()})
		at = end
	}
	if len(edits) == 0 {
		return orig, nil
	}
	b.WriteString(orig[at:])
	return b.String(), edits
}

func remapSlice[T any](items []T, remap func(T) (T, bool, bool)) ([]T, bool) {
	var out []T
	changed := false
	for i, item := range items {
		next, itemChanged, keep := remap(item)
		if !keep {
			if out == nil {
				out = append(make([]T, 0, len(items)-1), items[:i]...)
			}
			changed = true
			continue
		}
		if itemChanged {
			if out == nil {
				out = append(make([]T, 0, len(items)), items[:i]...)
			}
			changed = true
		}
		if out != nil {
			out = append(out, next)
		}
	}
	if !changed {
		return items, false
	}
	return out, true
}

func remapChatAnnotations(anns []schemas.ChatAssistantMessageAnnotation, edits []textEdit, newLen int, dropOverlap bool) ([]schemas.ChatAssistantMessageAnnotation, bool) {
	if len(anns) == 0 || len(edits) == 0 {
		return anns, false
	}
	return remapSlice(anns, func(a schemas.ChatAssistantMessageAnnotation) (schemas.ChatAssistantMessageAnnotation, bool, bool) {
		if a.Type != urlCitationType {
			return a, false, true
		}
		ns, ne, keep := remapOffsetRange(a.URLCitation.StartIndex, a.URLCitation.EndIndex, edits, newLen, dropOverlap)
		if !keep {
			return a, true, false
		}
		if ns == a.URLCitation.StartIndex && ne == a.URLCitation.EndIndex {
			return a, false, true
		}
		a.URLCitation.StartIndex, a.URLCitation.EndIndex = ns, ne
		return a, true, true
	})
}

func remapResponsesAnnotation(a *schemas.ResponsesOutputMessageContentTextAnnotation, edits []textEdit, newLen int, dropOverlap bool) (*schemas.ResponsesOutputMessageContentTextAnnotation, bool, bool) {
	if a == nil || a.Type != urlCitationType || a.StartIndex == nil || a.EndIndex == nil || len(edits) == 0 {
		return a, false, true
	}
	ns, ne, keep := remapOffsetRange(*a.StartIndex, *a.EndIndex, edits, newLen, dropOverlap)
	if !keep {
		return nil, true, false
	}
	if ns == *a.StartIndex && ne == *a.EndIndex {
		return a, false, true
	}
	cp := *a
	cp.StartIndex, cp.EndIndex = new(ns), new(ne)
	return &cp, true, true
}

func remapResponsesAnnotations(anns []schemas.ResponsesOutputMessageContentTextAnnotation, edits []textEdit, newLen int, dropOverlap bool) ([]schemas.ResponsesOutputMessageContentTextAnnotation, bool) {
	if len(anns) == 0 || len(edits) == 0 {
		return anns, false
	}
	return remapSlice(anns, func(a schemas.ResponsesOutputMessageContentTextAnnotation) (schemas.ResponsesOutputMessageContentTextAnnotation, bool, bool) {
		next, changed, keep := remapResponsesAnnotation(&a, edits, newLen, dropOverlap)
		if !keep || next == nil {
			return a, true, false
		}
		return *next, changed, true
	})
}

// remapResponseCitations updates url_citation byte offsets on redacted responses
// using copy-on-write clones so orig is never mutated.
func remapResponseCitations(orig, redacted *schemas.BifrostResponse, edits map[string][]textEdit) *schemas.BifrostResponse {
	if orig == nil || redacted == nil || len(edits) == 0 {
		return redacted
	}
	switch {
	case orig.ChatResponse != nil && redacted.ChatResponse != nil:
		if cr, changed := remapChatResponseCitations(orig.ChatResponse, redacted.ChatResponse, edits); changed {
			cp := *redacted
			cp.ChatResponse = cr
			return &cp
		}
	case orig.ResponsesResponse != nil && redacted.ResponsesResponse != nil:
		if rr, changed := remapResponsesObjectCitations(orig.ResponsesResponse, redacted.ResponsesResponse, edits); changed {
			cp := *redacted
			cp.ResponsesResponse = rr
			return &cp
		}
	case orig.ResponsesStreamResponse != nil && redacted.ResponsesStreamResponse != nil:
		if ev, changed := remapResponsesStreamCitations(orig.ResponsesStreamResponse, redacted.ResponsesStreamResponse, edits); changed {
			cp := *redacted
			cp.ResponsesStreamResponse = ev
			return &cp
		}
	}
	return redacted
}

func remapChatResponseCitations(orig, redacted *schemas.BifrostChatResponse, edits map[string][]textEdit) (*schemas.BifrostChatResponse, bool) {
	n := min(len(orig.Choices), len(redacted.Choices))
	var choices []schemas.BifrostResponseChoice
	for i := range n {
		oc, rc := orig.Choices[i], redacted.Choices[i]
		if oc.ChatNonStreamResponseChoice == nil || oc.Message == nil ||
			rc.ChatNonStreamResponseChoice == nil || rc.Message == nil ||
			rc.Message.ChatAssistantMessage == nil || len(rc.Message.Annotations) == 0 {
			continue
		}
		msgEdits, newLen := chatMessageEdits(oc.Message, rc.Message, edits)
		next, changed := remapChatAnnotations(rc.Message.Annotations, msgEdits, newLen, true)
		if !changed {
			continue
		}
		if choices == nil {
			choices = slices.Clone(redacted.Choices)
		}
		ns, msg, am := *rc.ChatNonStreamResponseChoice, *rc.Message, *rc.Message.ChatAssistantMessage
		am.Annotations = next
		msg.ChatAssistantMessage = &am
		ns.Message = &msg
		choices[i].ChatNonStreamResponseChoice = &ns
	}
	if choices == nil {
		return redacted, false
	}
	cp := *redacted
	cp.Choices = choices
	return &cp, true
}

func chatMessageEdits(orig, redacted *schemas.ChatMessage, edits map[string][]textEdit) ([]textEdit, int) {
	if orig.Content == nil || redacted.Content == nil {
		return nil, 0
	}
	if orig.Content.ContentStr != nil && redacted.Content.ContentStr != nil {
		return edits[*orig.Content.ContentStr], len(*redacted.Content.ContentStr)
	}
	n := min(len(orig.Content.ContentBlocks), len(redacted.Content.ContentBlocks))
	var combined []textEdit
	origOff, newOff := 0, 0
	first := true
	for i := range n {
		ob, rb := orig.Content.ContentBlocks[i], redacted.Content.ContentBlocks[i]
		if ob.Type != schemas.ChatContentBlockTypeText || ob.Text == nil || rb.Text == nil {
			continue
		}
		if !first {
			origOff += 2 // "\n\n"
			newOff += 2
		}
		first = false
		combined = appendShiftedEdits(combined, edits[*ob.Text], origOff, newOff)
		origOff += len(*ob.Text)
		newOff += len(*rb.Text)
	}
	return combined, newOff
}

func remapResponsesObjectCitations(orig, redacted *schemas.BifrostResponsesResponse, edits map[string][]textEdit) (*schemas.BifrostResponsesResponse, bool) {
	n := min(len(orig.Output), len(redacted.Output))
	var outItems []schemas.ResponsesMessage
	for i := range n {
		item, changed := remapResponsesMessageCitations(orig.Output[i], redacted.Output[i], edits)
		if !changed {
			continue
		}
		if outItems == nil {
			outItems = slices.Clone(redacted.Output)
		}
		outItems[i] = item
	}
	if outItems == nil {
		return redacted, false
	}
	cp := *redacted
	cp.Output = outItems
	return &cp, true
}

func remapResponsesStreamCitations(orig, redacted *schemas.BifrostResponsesStreamResponse, edits map[string][]textEdit) (*schemas.BifrostResponsesStreamResponse, bool) {
	cp := *redacted
	changed := false
	if orig.Part != nil && redacted.Part != nil {
		if part, ok := remapResponsesBlockCitations(*orig.Part, *redacted.Part, edits); ok {
			cp.Part, changed = &part, true
		}
	}
	if orig.Item != nil && redacted.Item != nil {
		if item, ok := remapResponsesMessageCitations(*orig.Item, *redacted.Item, edits); ok {
			cp.Item, changed = &item, true
		}
	}
	if orig.Response != nil && redacted.Response != nil {
		if rr, ok := remapResponsesObjectCitations(orig.Response, redacted.Response, edits); ok {
			cp.Response, changed = rr, true
		}
	}
	if !changed {
		return redacted, false
	}
	return &cp, true
}

func remapResponsesMessageCitations(orig, redacted schemas.ResponsesMessage, edits map[string][]textEdit) (schemas.ResponsesMessage, bool) {
	if orig.Content == nil || redacted.Content == nil {
		return redacted, false
	}
	n := min(len(orig.Content.ContentBlocks), len(redacted.Content.ContentBlocks))
	var blocks []schemas.ResponsesMessageContentBlock
	for i := range n {
		b, changed := remapResponsesBlockCitations(orig.Content.ContentBlocks[i], redacted.Content.ContentBlocks[i], edits)
		if !changed {
			continue
		}
		if blocks == nil {
			blocks = slices.Clone(redacted.Content.ContentBlocks)
		}
		blocks[i] = b
	}
	if blocks == nil {
		return redacted, false
	}
	content := *redacted.Content
	content.ContentBlocks = blocks
	redacted.Content = &content
	return redacted, true
}

func remapResponsesBlockCitations(orig, redacted schemas.ResponsesMessageContentBlock, edits map[string][]textEdit) (schemas.ResponsesMessageContentBlock, bool) {
	if orig.Text == nil || redacted.Text == nil || redacted.ResponsesOutputMessageContentText == nil || len(redacted.Annotations) == 0 {
		return redacted, false
	}
	next, changed := remapResponsesAnnotations(redacted.Annotations, edits[*orig.Text], len(*redacted.Text), true)
	if !changed {
		return redacted, false
	}
	tm := *redacted.ResponsesOutputMessageContentText
	tm.Annotations = next
	redacted.ResponsesOutputMessageContentText = &tm
	return redacted, true
}
