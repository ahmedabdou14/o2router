package pii

import (
	"slices"
	"strings"

	"github.com/maximhq/bifrost/core/schemas"
)

const urlCitationType = "url_citation"

// textEdit records one non-overlapping replacement in UTF-8 byte coordinates.
type textEdit struct {
	origStart int
	origEnd   int
	newStart  int
	newEnd    int
}

// remapOffsetRange maps [start, end) in an original UTF-8 string to the
// corresponding [newStart, newEnd) byte range after applying sorted,
// non-overlapping edits. When dropOverlap is true (output PII redaction), any
// citation overlapping an edited span returns keep=false so redacted PII spans
// are never referenced by stale or mangled citations. Otherwise (input
// placeholder restoration), endpoints inside an edited span snap to the
// replacement's outer boundaries.
func remapOffsetRange(start, end int, edits []textEdit, newLen int, dropOverlap bool) (int, int, bool) {
	if len(edits) == 0 {
		s := clampInt(start, 0, newLen)
		e := clampInt(end, s, newLen)
		return s, e, true
	}
	if dropOverlap {
		for _, e := range edits {
			if e.origStart < end && e.origEnd > start {
				return 0, 0, false
			}
		}
	}
	ns := mapEditPoint(start, false, edits)
	ne := mapEditPoint(end, true, edits)
	ns = clampInt(ns, 0, newLen)
	ne = clampInt(ne, ns, newLen)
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

func clampInt(v, lo, hi int) int {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

func replKeyBounds(repl map[string]string) (maxKeyLen int, hasInnerLT bool) {
	for k := range repl {
		if len(k) > maxKeyLen {
			maxKeyLen = len(k)
		}
		if len(k) > 1 && strings.IndexByte(k[1:], '<') >= 0 {
			hasInnerLT = true
		}
	}
	return maxKeyLen, hasInnerLT
}

func scanPlaceholderSpan(orig string, start, limit int, hasInnerLT bool) (end, nextStart int) {
	for j := start + 1; j < limit; j++ {
		switch orig[j] {
		case '>':
			return j + 1, -1
		case '<':
			if !hasInnerLT {
				return -1, j
			}
		}
	}
	return -1, -1
}

// replaceWithEdits replaces every placeholder key present in repl and returns
// the resulting string along with sorted UTF-8 byte edits in linear time.
func replaceWithEdits(orig string, repl map[string]string) (string, []textEdit) {
	if len(repl) == 0 || strings.IndexByte(orig, '<') < 0 {
		return orig, nil
	}
	maxKeyLen, hasInnerLT := replKeyBounds(repl)
	if maxKeyLen < 2 {
		return orig, nil
	}
	var b strings.Builder
	var edits []textEdit
	at := 0
	for i := 0; i < len(orig); {
		lt := strings.IndexByte(orig[i:], '<')
		if lt < 0 {
			break
		}
		start := i + lt
		limit := min(len(orig), start+maxKeyLen)
		end, nextStart := scanPlaceholderSpan(orig, start, limit, hasInnerLT)
		if end > 0 {
			if val, ok := repl[orig[start:end]]; ok {
				if b.Len() == 0 {
					b.Grow(len(orig))
				}
				b.WriteString(orig[at:start])
				newStart := b.Len()
				b.WriteString(val)
				edits = append(edits, textEdit{
					origStart: start,
					origEnd:   end,
					newStart:  newStart,
					newEnd:    b.Len(),
				})
				at, i = end, end
				continue
			}
		}
		switch {
		case nextStart >= 0:
			i = nextStart
		case !hasInnerLT && end > 0:
			i = end
		case !hasInnerLT:
			i = limit
		default:
			i = start + 1
		}
	}
	if len(edits) == 0 {
		return orig, nil
	}
	b.WriteString(orig[at:])
	return b.String(), edits
}

func remapChatAnnotations(
	anns []schemas.ChatAssistantMessageAnnotation,
	edits []textEdit,
	newLen int,
	dropOverlap bool,
) ([]schemas.ChatAssistantMessageAnnotation, bool) {
	if len(anns) == 0 || len(edits) == 0 {
		return anns, false
	}
	var out []schemas.ChatAssistantMessageAnnotation
	changed := false
	for i, a := range anns {
		if a.Type != urlCitationType {
			if out != nil {
				out = append(out, a)
			}
			continue
		}
		ns, ne, keep := remapOffsetRange(a.URLCitation.StartIndex, a.URLCitation.EndIndex, edits, newLen, dropOverlap)
		if !keep {
			if out == nil {
				out = append(make([]schemas.ChatAssistantMessageAnnotation, 0, len(anns)-1), anns[:i]...)
			}
			changed = true
			continue
		}
		if ns != a.URLCitation.StartIndex || ne != a.URLCitation.EndIndex {
			if out == nil {
				out = append(make([]schemas.ChatAssistantMessageAnnotation, 0, len(anns)), anns[:i]...)
			}
			a.URLCitation.StartIndex = ns
			a.URLCitation.EndIndex = ne
			changed = true
		}
		if out != nil {
			out = append(out, a)
		}
	}
	if !changed {
		return anns, false
	}
	return out, true
}

func remapResponsesAnnotation(
	a *schemas.ResponsesOutputMessageContentTextAnnotation,
	edits []textEdit,
	newLen int,
	dropOverlap bool,
) (*schemas.ResponsesOutputMessageContentTextAnnotation, bool, bool) {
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
	cp.StartIndex = new(ns)
	cp.EndIndex = new(ne)
	return &cp, true, true
}

func remapResponsesAnnotations(
	anns []schemas.ResponsesOutputMessageContentTextAnnotation,
	edits []textEdit,
	newLen int,
	dropOverlap bool,
) ([]schemas.ResponsesOutputMessageContentTextAnnotation, bool) {
	if len(anns) == 0 || len(edits) == 0 {
		return anns, false
	}
	var out []schemas.ResponsesOutputMessageContentTextAnnotation
	changed := false
	for i, a := range anns {
		if a.Type != urlCitationType || a.StartIndex == nil || a.EndIndex == nil {
			if out != nil {
				out = append(out, a)
			}
			continue
		}
		ns, ne, keep := remapOffsetRange(*a.StartIndex, *a.EndIndex, edits, newLen, dropOverlap)
		if !keep {
			if out == nil {
				out = append(make([]schemas.ResponsesOutputMessageContentTextAnnotation, 0, len(anns)-1), anns[:i]...)
			}
			changed = true
			continue
		}
		if ns != *a.StartIndex || ne != *a.EndIndex {
			if out == nil {
				out = append(make([]schemas.ResponsesOutputMessageContentTextAnnotation, 0, len(anns)), anns[:i]...)
			}
			a.StartIndex = new(ns)
			a.EndIndex = new(ne)
			changed = true
		}
		if out != nil {
			out = append(out, a)
		}
	}
	if !changed {
		return anns, false
	}
	return out, true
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

func remapChatResponseCitations(
	orig, redacted *schemas.BifrostChatResponse,
	edits map[string][]textEdit,
) (*schemas.BifrostChatResponse, bool) {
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
		if len(msgEdits) == 0 {
			continue
		}
		next, changed := remapChatAnnotations(rc.Message.Annotations, msgEdits, newLen, true)
		if !changed {
			continue
		}
		if choices == nil {
			choices = slices.Clone(redacted.Choices)
		}
		ns := *rc.ChatNonStreamResponseChoice
		msg := *rc.Message
		am := *msg.ChatAssistantMessage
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
		if es := edits[*orig.Content.ContentStr]; len(es) > 0 {
			return es, len(*redacted.Content.ContentStr)
		}
		return nil, len(*redacted.Content.ContentStr)
	}
	n := min(len(orig.Content.ContentBlocks), len(redacted.Content.ContentBlocks))
	if n == 0 {
		return nil, 0
	}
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
		if es := edits[*ob.Text]; len(es) > 0 {
			for _, e := range es {
				combined = append(combined, textEdit{
					origStart: origOff + e.origStart,
					origEnd:   origOff + e.origEnd,
					newStart:  newOff + e.newStart,
					newEnd:    newOff + e.newEnd,
				})
			}
		}
		origOff += len(*ob.Text)
		newOff += len(*rb.Text)
	}
	return combined, newOff
}

func remapResponsesObjectCitations(
	orig, redacted *schemas.BifrostResponsesResponse,
	edits map[string][]textEdit,
) (*schemas.BifrostResponsesResponse, bool) {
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

func remapResponsesStreamCitations(
	orig, redacted *schemas.BifrostResponsesStreamResponse,
	edits map[string][]textEdit,
) (*schemas.BifrostResponsesStreamResponse, bool) {
	cp := *redacted
	changed := false
	if orig.Part != nil && redacted.Part != nil {
		if part, ok := remapResponsesBlockCitations(*orig.Part, *redacted.Part, edits); ok {
			cp.Part = &part
			changed = true
		}
	}
	if orig.Item != nil && redacted.Item != nil {
		if item, ok := remapResponsesMessageCitations(*orig.Item, *redacted.Item, edits); ok {
			cp.Item = &item
			changed = true
		}
	}
	if orig.Response != nil && redacted.Response != nil {
		if rr, ok := remapResponsesObjectCitations(orig.Response, redacted.Response, edits); ok {
			cp.Response = rr
			changed = true
		}
	}
	if !changed {
		return redacted, false
	}
	return &cp, true
}

func remapResponsesMessageCitations(
	orig, redacted schemas.ResponsesMessage,
	edits map[string][]textEdit,
) (schemas.ResponsesMessage, bool) {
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

func remapResponsesBlockCitations(
	orig, redacted schemas.ResponsesMessageContentBlock,
	edits map[string][]textEdit,
) (schemas.ResponsesMessageContentBlock, bool) {
	if orig.Text == nil || redacted.Text == nil ||
		redacted.ResponsesOutputMessageContentText == nil || len(redacted.Annotations) == 0 {
		return redacted, false
	}
	es := edits[*orig.Text]
	if len(es) == 0 {
		return redacted, false
	}
	next, changed := remapResponsesAnnotations(redacted.Annotations, es, len(*redacted.Text), true)
	if !changed {
		return redacted, false
	}
	tm := *redacted.ResponsesOutputMessageContentText
	tm.Annotations = next
	redacted.ResponsesOutputMessageContentText = &tm
	return redacted, true
}
