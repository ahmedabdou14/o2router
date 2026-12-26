package pii

import (
	"cmp"
	"slices"
	"strconv"
	"strings"

	"github.com/maximhq/bifrost/core/schemas"
)

// Restore copies any mutated parts of resp and puts the caller's original values back
// in place of placeholders. On streaming chunks, held suffixes are buffered until
// resolved or flushed on the final chunk.
func (m *Masking) Restore(resp *schemas.BifrostResponse, final bool) *schemas.BifrostResponse {
	return m.restoreWithPending(resp, final, nil)
}

func (m *Masking) restoreWithPending(resp *schemas.BifrostResponse, final bool, pending map[carryKey]string) *schemas.BifrostResponse {
	if resp == nil {
		return resp
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.plain == nil || len(m.mapping.order) == 0 {
		return resp
	}
	if len(pending) == 0 && m.canReuseChatStream(resp.ChatResponse, final) {
		return resp
	}
	out := *resp
	switch {
	case resp.ChatResponse != nil:
		c := *resp.ChatResponse
		c.Choices = m.choices(c.Choices, final, pending)
		out.ChatResponse = &c
	case resp.TextCompletionResponse != nil:
		t := *resp.TextCompletionResponse
		t.Choices = m.choices(t.Choices, final, nil)
		out.TextCompletionResponse = &t
	case resp.ResponsesResponse != nil:
		out.ResponsesResponse = m.responsesResponse(resp.ResponsesResponse)
	case resp.ResponsesStreamResponse != nil:
		out.ResponsesStreamResponse = m.responsesEvent(resp.ResponsesStreamResponse, pending)
	case resp.RerankResponse != nil:
		r := *resp.RerankResponse
		r.Results = append([]schemas.RerankResult(nil), r.Results...)
		for i := range r.Results {
			if d := r.Results[i].Document; d != nil {
				doc := *d
				doc.Text = m.plain.Replace(doc.Text)
				r.Results[i].Document = &doc
			}
		}
		out.RerankResponse = &r
	default:
		return resp
	}
	return &out
}

func (m *Masking) canReuseChatStream(r *schemas.BifrostChatResponse, final bool) bool {
	if r == nil || final || len(m.carried) != 0 || len(r.Choices) == 0 {
		return false
	}
	for i := range r.Choices {
		if !unchangedChatStreamChoice(&r.Choices[i]) {
			return false
		}
	}
	for i := range r.Choices {
		s := r.Choices[i].ChatStreamResponseChoice
		if s != nil && s.Delta != nil && s.Delta.Content != nil && *s.Delta.Content != "" {
			k := carryKey{field: "choice" + strconv.Itoa(r.Choices[i].Index) + "." + fieldContent}
			n := len(*s.Delta.Content)
			if m.streamOrigLen == nil {
				m.streamOrigLen = map[carryKey]int{}
				m.streamNewLen = map[carryKey]int{}
			}
			m.streamOrigLen[k] += n
			m.streamNewLen[k] += n
		}
	}
	return true
}

func unchangedChatStreamChoice(c *schemas.BifrostResponseChoice) bool {
	s := c.ChatStreamResponseChoice
	if finished(c) || c.TextCompletionResponseChoice != nil || c.ChatNonStreamResponseChoice != nil ||
		s == nil || s.Delta == nil || s.Delta.ReasoningDetails != nil || s.Delta.ToolCalls != nil ||
		len(s.Delta.Annotations) > 0 {
		return false
	}
	for _, field := range chatTextFields(s.Delta) {
		if t := *field.text; t != nil && strings.IndexByte(*t, '<') >= 0 {
			return false
		}
	}
	return true
}

func (m *Masking) restored(s *string) *string { return restoredWith(s, m.plain) }

func (m *Masking) answerRestorer() *strings.Replacer {
	if m.jsonAnswer {
		return m.inJSON
	}
	return m.plain
}

type carryKey struct {
	field string
	tool  uint16
}

func (m *Masking) restoreMap(inJSON bool) map[string]string {
	if inJSON {
		return m.inJSONMap
	}
	return m.plainMap
}

func tracksStreamEdits(key carryKey) bool {
	return key.tool == 0 && (strings.HasSuffix(key.field, "."+fieldContent) || strings.HasSuffix(key.field, ".output_text"))
}

func (m *Masking) replaceAndRecordStream(key carryKey, seg string, inJSON bool) string {
	if m.streamOrigLen == nil {
		m.streamOrigLen = map[carryKey]int{}
		m.streamNewLen = map[carryKey]int{}
	}
	origBase := m.streamOrigLen[key]
	newBase := m.streamNewLen[key]
	replaced, edits := replaceWithEdits(seg, m.restoreMap(inJSON))
	m.streamOrigLen[key] = origBase + len(seg)
	m.streamNewLen[key] = newBase + len(replaced)
	if len(edits) > 0 {
		if m.streamEdits == nil {
			m.streamEdits = map[carryKey][]textEdit{}
		}
		for _, e := range edits {
			m.streamEdits[key] = append(m.streamEdits[key], textEdit{
				origStart: origBase + e.origStart,
				origEnd:   origBase + e.origEnd,
				newStart:  newBase + e.newStart,
				newEnd:    newBase + e.newEnd,
			})
		}
	}
	return replaced
}

func (m *Masking) effectiveRestoreEdits(key carryKey, pending string, inJSON bool) ([]textEdit, int) {
	edits := m.streamEdits[key]
	origBase := m.streamOrigLen[key]
	newBase := m.streamNewLen[key]
	carried := m.carried[key]
	if pending == "" && carried == "" {
		return edits, newBase
	}
	seg := carried + pending
	replaced, segEdits := replaceWithEdits(seg, m.restoreMap(inJSON))
	if len(segEdits) == 0 {
		return edits, newBase + len(replaced)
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
	return combined, newBase + len(replaced)
}

func (m *Masking) delta(key carryKey, s *string, inJSON bool) *string {
	if s == nil {
		return nil
	}
	text := m.carried[key] + *s
	held := m.mapping.heldSuffix(text)
	if held > 0 {
		m.carried[key] = text[len(text)-held:]
	} else {
		delete(m.carried, key)
	}
	prefix := text[:len(text)-held]
	if tracksStreamEdits(key) {
		out := m.replaceAndRecordStream(key, prefix, inJSON)
		return &out
	}
	r := m.plain
	if inJSON {
		r = m.inJSON
	}
	return new(r.Replace(prefix))
}

func (m *Masking) flush(key carryKey, inJSON bool) string {
	text, ok := m.carried[key]
	if !ok {
		return ""
	}
	delete(m.carried, key)
	if tracksStreamEdits(key) {
		return m.replaceAndRecordStream(key, text, inJSON)
	}
	if inJSON {
		return m.inJSON.Replace(text)
	}
	return m.plain.Replace(text)
}

// finished reports whether c ends its answer. Some providers send an empty finish
// reason with every delta, and Bifrost reads that as none.
func finished(c *schemas.BifrostResponseChoice) bool {
	return c.FinishReason != nil && *c.FinishReason != ""
}

func (m *Masking) choices(choices []schemas.BifrostResponseChoice, final bool, pending map[carryKey]string) []schemas.BifrostResponseChoice {
	out := append([]schemas.BifrostResponseChoice(nil), choices...)
	for i := range out {
		c := &out[i]
		key := "choice" + strconv.Itoa(c.Index) + "."
		if t := c.TextCompletionResponseChoice; t != nil {
			restored := *t
			restored.Text = m.delta(carryKey{field: key + "text"}, t.Text, false)
			if final || finished(c) {
				restored.Text = appendHeld(restored.Text, m.flush(carryKey{field: key + "text"}, false))
			}
			c.TextCompletionResponseChoice = &restored
		}
		if n := c.ChatNonStreamResponseChoice; n != nil && n.Message != nil {
			restored := *n
			restored.Message = m.message(n.Message)
			c.ChatNonStreamResponseChoice = &restored
		}
		if s := c.ChatStreamResponseChoice; s != nil && s.Delta != nil {
			restored := *s
			restored.Delta = m.chatDelta(key, s.Delta, final || finished(c), pending)
			c.ChatStreamResponseChoice = &restored
		}
	}
	return out
}

func appendHeld(s *string, held string) *string {
	if held == "" {
		return s
	}
	if s == nil {
		return &held
	}
	return new(*s + held)
}

func (m *Masking) message(msg *schemas.ChatMessage) *schemas.ChatMessage {
	out := *msg
	hasAnnotations := msg.ChatAssistantMessage != nil && len(msg.Annotations) > 0
	var msgEdits []textEdit
	newLen := 0
	if msg.Content != nil {
		out.Content, msgEdits, newLen = m.restoreMessageContent(msg, hasAnnotations)
	}
	if a := msg.ChatAssistantMessage; a != nil {
		assistant := *a
		assistant.Refusal, assistant.Reasoning = m.restored(a.Refusal), m.restored(a.Reasoning)
		assistant.ReasoningDetails = append([]schemas.ChatReasoningDetails(nil), a.ReasoningDetails...)
		for i := range assistant.ReasoningDetails {
			d := &assistant.ReasoningDetails[i]
			d.Text, d.Summary = m.restored(d.Text), m.restored(d.Summary)
		}
		assistant.ToolCalls = append([]schemas.ChatAssistantMessageToolCall(nil), a.ToolCalls...)
		for i := range assistant.ToolCalls {
			f := &assistant.ToolCalls[i].Function
			f.Arguments = m.inJSON.Replace(f.Arguments)
		}
		if len(msgEdits) > 0 && len(assistant.Annotations) > 0 {
			if remapped, changed := remapChatAnnotations(assistant.Annotations, msgEdits, newLen, false); changed {
				assistant.Annotations = remapped
			}
		}
		out.ChatAssistantMessage = &assistant
	}
	return &out
}

func (m *Masking) restoreMessageContent(msg *schemas.ChatMessage, trackEdits bool) (*schemas.ChatMessageContent, []textEdit, int) {
	content := *msg.Content
	inJSON := msg.Role == schemas.ChatMessageRoleAssistant && m.jsonAnswer
	replacer := m.plain
	if inJSON {
		replacer = m.inJSON
	}
	var edits []textEdit
	newLen := 0
	if trackEdits && content.ContentStr != nil {
		replaced, es := replaceWithEdits(*content.ContentStr, m.restoreMap(inJSON))
		content.ContentStr = &replaced
		edits, newLen = es, len(replaced)
	} else {
		content.ContentStr = restoredWith(content.ContentStr, replacer)
	}
	content.ContentBlocks = append([]schemas.ChatContentBlock(nil), content.ContentBlocks...)
	if trackEdits && content.ContentStr == nil && len(content.ContentBlocks) > 0 {
		edits, newLen = m.restoreContentBlocksTracked(content.ContentBlocks, inJSON)
		return &content, edits, newLen
	}
	for i := range content.ContentBlocks {
		b := &content.ContentBlocks[i]
		b.Text, b.Refusal = restoredWith(b.Text, replacer), m.restored(b.Refusal)
	}
	return &content, edits, newLen
}

func (m *Masking) restoreContentBlocksTracked(blocks []schemas.ChatContentBlock, inJSON bool) ([]textEdit, int) {
	replMap := m.restoreMap(inJSON)
	var edits []textEdit
	origOff, newOff := 0, 0
	firstText := true
	for i := range blocks {
		b := &blocks[i]
		if b.Type == schemas.ChatContentBlockTypeText && b.Text != nil {
			if !firstText {
				origOff += 2
				newOff += 2
			}
			firstText = false
			origBlock := *b.Text
			replaced, es := replaceWithEdits(origBlock, replMap)
			b.Text = &replaced
			for _, e := range es {
				edits = append(edits, textEdit{
					origStart: origOff + e.origStart,
					origEnd:   origOff + e.origEnd,
					newStart:  newOff + e.newStart,
					newEnd:    newOff + e.newEnd,
				})
			}
			origOff += len(origBlock)
			newOff += len(replaced)
		}
		b.Refusal = m.restored(b.Refusal)
	}
	return edits, newOff
}

func restoredWith(s *string, replacer *strings.Replacer) *string {
	if s == nil {
		return nil
	}
	return new(replacer.Replace(*s))
}

type chatTextField struct {
	name string
	text **string
}

func chatTextFields(d *schemas.ChatStreamResponseChoiceDelta) [3]chatTextField {
	return [3]chatTextField{
		{name: fieldContent, text: &d.Content},
		{name: "refusal", text: &d.Refusal},
		{name: "reasoning", text: &d.Reasoning},
	}
}

func (m *Masking) chatDelta(key string, d *schemas.ChatStreamResponseChoiceDelta, final bool, pending map[carryKey]string) *schemas.ChatStreamResponseChoiceDelta {
	out := *d
	for _, field := range chatTextFields(&out) {
		inJSON := m.jsonAnswer && field.name == "content"
		*field.text = m.delta(carryKey{field: key + field.name}, *field.text, inJSON)
	}
	out.ReasoningDetails = append([]schemas.ChatReasoningDetails(nil), d.ReasoningDetails...)
	for i := range out.ReasoningDetails {
		r := &out.ReasoningDetails[i]
		m.restoreChatReasoning(chatReasoningKey{choice: key, index: r.Index}, r)
	}
	out.ToolCalls = append([]schemas.ChatAssistantMessageToolCall(nil), d.ToolCalls...)
	for i := range out.ToolCalls {
		f := &out.ToolCalls[i].Function
		f.Arguments = *m.delta(carryKey{field: key + "tool", tool: out.ToolCalls[i].Index}, &f.Arguments, true)
	}
	if final {
		m.flushChat(key, &out)
		m.flushChatReasoning(key, &out)
	}
	if len(out.Annotations) > 0 {
		ck := carryKey{field: key + fieldContent}
		if edits, newLen := m.effectiveRestoreEdits(ck, pending[ck], m.jsonAnswer); len(edits) > 0 {
			if remapped, changed := remapChatAnnotations(out.Annotations, edits, newLen, false); changed {
				out.Annotations = remapped
			}
		}
	}
	return &out
}

func (m *Masking) flushChat(key string, d *schemas.ChatStreamResponseChoiceDelta) {
	for _, field := range chatTextFields(d) {
		inJSON := m.jsonAnswer && field.name == "content"
		*field.text = appendHeld(*field.text, m.flush(carryKey{field: key + field.name}, inJSON))
	}
	toolField := key + "tool"
	for i := range slices.Backward(d.ToolCalls) {
		if held := m.flush(carryKey{field: toolField, tool: d.ToolCalls[i].Index}, true); held != "" {
			d.ToolCalls[i].Function.Arguments += held
		}
	}
	var tools []carryKey
	for k := range m.carried {
		if k.field == toolField {
			tools = append(tools, k)
		}
	}
	slices.SortFunc(tools, func(a, b carryKey) int { return cmp.Compare(a.tool, b.tool) })
	for _, k := range tools {
		held := m.flush(k, true)
		if held == "" {
			continue
		}
		d.ToolCalls = append(d.ToolCalls, schemas.ChatAssistantMessageToolCall{
			Index:    k.tool,
			Function: schemas.ChatAssistantMessageToolCallFunction{Arguments: held},
		})
	}
}

type chatReasoningKey struct {
	choice string
	index  int
}

func (k chatReasoningKey) fields() (text, summary carryKey) {
	detail := k.choice + "reasoning_details" + strconv.Itoa(k.index) + "."
	return carryKey{field: detail + "text"}, carryKey{field: detail + "summary"}
}

type chatReasoningIdentity struct {
	kind     schemas.BifrostReasoningDetailsType
	id       *string
	conflict bool
	signed   bool
}

func (r chatReasoningIdentity) matches(d *schemas.ChatReasoningDetails) bool {
	return (r.kind == "" || d.Type == "" || r.kind == d.Type) &&
		(r.id == nil || d.ID == nil || *r.id == *d.ID)
}

// opaque reports whether d only holds ciphertext, which can share its index with a
// text entry that goes on after it.
func opaque(d *schemas.ChatReasoningDetails) bool {
	return d.Type == schemas.BifrostReasoningDetailsTypeEncrypted && d.Text == nil && d.Summary == nil
}

func (m *Masking) restoreChatReasoning(key chatReasoningKey, d *schemas.ChatReasoningDetails) {
	if opaque(d) {
		return
	}
	text, summary := key.fields()
	identity := m.chatReasoning[key]
	if !identity.matches(d) {
		delete(m.carried, text)
		delete(m.carried, summary)
		identity = chatReasoningIdentity{conflict: true}
	}
	d.Text = m.delta(text, d.Text, false)
	d.Summary = m.delta(summary, d.Summary, false)
	if m.chatReasoning == nil {
		m.chatReasoning = make(map[chatReasoningKey]chatReasoningIdentity)
	}
	identity.signed = identity.signed || signed(*d)
	if d.Type != "" {
		identity.kind = d.Type
	}
	if d.ID != nil {
		identity.id = d.ID
	}
	m.chatReasoning[key] = identity
}

func (m *Masking) flushChatReasoning(choice string, d *schemas.ChatStreamResponseChoiceDelta) {
	for i, detail := range slices.Backward(d.ReasoningDetails) {
		if !opaque(&detail) {
			m.flushReasoningDetail(chatReasoningKey{choice: choice, index: detail.Index}, &d.ReasoningDetails[i])
		}
	}
	start := len(d.ReasoningDetails)
	for key, identity := range m.chatReasoning {
		if key.choice != choice {
			continue
		}
		detail := schemas.ChatReasoningDetails{Index: key.index, Type: identity.kind, ID: identity.id}
		if m.flushReasoningDetail(key, &detail) {
			d.ReasoningDetails = append(d.ReasoningDetails, detail)
		}
	}
	slices.SortFunc(d.ReasoningDetails[start:], func(a, b schemas.ChatReasoningDetails) int {
		return cmp.Compare(a.Index, b.Index)
	})
}

func (m *Masking) flushReasoningDetail(key chatReasoningKey, d *schemas.ChatReasoningDetails) bool {
	identity, ok := m.chatReasoning[key]
	if !ok {
		return false
	}
	delete(m.chatReasoning, key)
	text, summary := key.fields()
	heldText, heldSummary := m.flush(text, false), m.flush(summary, false)
	if identity.conflict || !identity.matches(d) {
		return false
	}
	if identity.kind == schemas.BifrostReasoningDetailsTypeText && !identity.signed {
		d.Text = appendHeld(d.Text, heldText)
		return heldText != ""
	}
	if identity.kind == schemas.BifrostReasoningDetailsTypeSummary {
		d.Summary = appendHeld(d.Summary, heldSummary)
		return heldSummary != ""
	}
	return false
}

func (m *Masking) responsesResponse(r *schemas.BifrostResponsesResponse) *schemas.BifrostResponsesResponse {
	out := *r
	out.Output = append([]schemas.ResponsesMessage(nil), r.Output...)
	for i := range out.Output {
		out.Output[i] = m.responsesItem(out.Output[i])
	}
	return &out
}

func (m *Masking) responsesItem(item schemas.ResponsesMessage) schemas.ResponsesMessage {
	if item.Content != nil {
		content := *item.Content
		replacer := m.plain
		if item.Role != nil && *item.Role == schemas.ResponsesInputMessageRoleAssistant {
			replacer = m.answerRestorer()
		}
		content.ContentStr = restoredWith(content.ContentStr, replacer)
		content.ContentBlocks = m.blocks(content.ContentBlocks)
		item.Content = &content
	}
	if item.ResponsesReasoning != nil {
		reasoning := *item.ResponsesReasoning
		reasoning.Summary = append([]schemas.ResponsesReasoningSummary(nil), reasoning.Summary...)
		for i := range reasoning.Summary {
			reasoning.Summary[i].Text = m.plain.Replace(reasoning.Summary[i].Text)
		}
		item.ResponsesReasoning = &reasoning
	}
	if t := item.ResponsesToolMessage; t != nil && t.Arguments != nil {
		tool := *t
		tool.Arguments = new(m.inJSON.Replace(*t.Arguments))
		item.ResponsesToolMessage = &tool
	}
	return item
}

func (m *Masking) blocks(blocks []schemas.ResponsesMessageContentBlock) []schemas.ResponsesMessageContentBlock {
	out := append([]schemas.ResponsesMessageContentBlock(nil), blocks...)
	for i := range out {
		out[i] = m.block(out[i])
	}
	return out
}

func (m *Masking) block(b schemas.ResponsesMessageContentBlock) schemas.ResponsesMessageContentBlock {
	inJSON := b.Type == schemas.ResponsesOutputMessageContentTypeText && m.jsonAnswer
	replacer := m.plain
	if inJSON {
		replacer = m.inJSON
	}
	if b.Text != nil && b.ResponsesOutputMessageContentText != nil && len(b.Annotations) > 0 {
		replaced, edits := replaceWithEdits(*b.Text, m.restoreMap(inJSON))
		b.Text = &replaced
		if len(edits) > 0 {
			if remapped, changed := remapResponsesAnnotations(b.Annotations, edits, len(replaced), false); changed {
				tm := *b.ResponsesOutputMessageContentText
				tm.Annotations = remapped
				b.ResponsesOutputMessageContentText = &tm
			}
		}
	} else {
		b.Text = restoredWith(b.Text, replacer)
	}
	if r := b.ResponsesOutputMessageContentRefusal; r != nil {
		b.ResponsesOutputMessageContentRefusal = &schemas.ResponsesOutputMessageContentRefusal{Refusal: m.plain.Replace(r.Refusal)}
	}
	return b
}

func (m *Masking) resolveResponsesRestoreKey(e *schemas.BifrostResponsesStreamResponse, pending map[carryKey]string) carryKey {
	exact := carryKey{field: responsesKey(e)}
	if _, ok := m.streamOrigLen[exact]; ok {
		return exact
	}
	if _, ok := m.carried[exact]; ok {
		return exact
	}
	if pending[exact] != "" {
		return exact
	}
	suffix := responsesIndexSuffix(e)
	var matched carryKey
	found := false
	check := func(k carryKey) bool {
		if k.tool != 0 || !strings.HasSuffix(k.field, suffix) {
			return true
		}
		if found && matched != k {
			found = false
			return false
		}
		matched = k
		found = true
		return true
	}
	for k := range m.streamOrigLen {
		if !check(k) {
			return exact
		}
	}
	for k := range m.carried {
		if !check(k) {
			return exact
		}
	}
	for k := range pending {
		if !check(k) {
			return exact
		}
	}
	if found {
		return matched
	}
	return exact
}

func (m *Masking) responsesEvent(e *schemas.BifrostResponsesStreamResponse, pending map[carryKey]string) *schemas.BifrostResponsesStreamResponse {
	out := *e
	key := carryKey{field: responsesKey(e)}
	if restores, inJSON := m.restoresDelta(e); restores {
		if text := deltaText(&out); text != nil {
			*text = m.delta(key, *text, inJSON)
		}
		return &out
	}
	textReplacer := m.plain
	if m.jsonAnswer && e.Type == schemas.ResponsesStreamResponseTypeOutputTextDone {
		textReplacer = m.inJSON
	}
	out.Text, out.Refusal, out.Input = restoredWith(e.Text, textReplacer), m.restored(e.Refusal), m.restored(e.Input)
	if e.Arguments != nil {
		out.Arguments = new(m.inJSON.Replace(*e.Arguments))
	}
	if e.Part != nil {
		out.Part = new(m.block(*e.Part))
	}
	if e.Item != nil {
		out.Item = new(m.responsesItem(*e.Item))
	}
	if e.Response != nil {
		out.Response = m.responsesResponse(e.Response)
	}
	if out.Annotation != nil && out.Annotation.Type == urlCitationType {
		ck := m.resolveResponsesRestoreKey(e, pending)
		if edits, newLen := m.effectiveRestoreEdits(ck, pending[ck], m.jsonAnswer); len(edits) > 0 {
			if remapped, changed, _ := remapResponsesAnnotation(out.Annotation, edits, newLen, false); changed {
				out.Annotation = remapped
			}
		}
	}
	m.finishResponsesDone(key, &out)
	return &out
}

// restoresDelta reports whether e is a delta whose placeholders are restored, and
// whether its text is JSON.
func (m *Masking) restoresDelta(e *schemas.BifrostResponsesStreamResponse) (restores, inJSON bool) {
	switch e.Type {
	case schemas.ResponsesStreamResponseTypeOutputTextDelta:
		return true, m.jsonAnswer
	case schemas.ResponsesStreamResponseTypeRefusalDelta,
		schemas.ResponsesStreamResponseTypeReasoningTextDelta, schemas.ResponsesStreamResponseTypeReasoningSummaryTextDelta,
		schemas.ResponsesStreamResponseTypeCustomToolCallInputDelta:
		return true, false
	case schemas.ResponsesStreamResponseTypeFunctionCallArgumentsDelta:
		return true, true
	default:
		return false, false
	}
}

func (m *Masking) finishResponsesDone(key carryKey, out *schemas.BifrostResponsesStreamResponse) {
	if field, inJSON := m.responsesDoneField(out); field != nil {
		if *field != nil && **field != "" {
			delete(m.carried, key)
			return
		}
		if held := m.flush(key, inJSON); held != "" {
			*field = new(held)
		}
		return
	}
	if strings.HasSuffix(string(out.Type), ".done") {
		delete(m.carried, key)
	}
}

func (m *Masking) responsesDoneField(e *schemas.BifrostResponsesStreamResponse) (field **string, inJSON bool) {
	switch e.Type {
	case schemas.ResponsesStreamResponseTypeOutputTextDone:
		return &e.Text, m.jsonAnswer
	case schemas.ResponsesStreamResponseTypeReasoningTextDone,
		schemas.ResponsesStreamResponseTypeReasoningSummaryTextDone:
		return &e.Text, false
	case schemas.ResponsesStreamResponseTypeRefusalDone:
		return &e.Refusal, false
	case schemas.ResponsesStreamResponseTypeCustomToolCallInputDone:
		return &e.Input, false
	case schemas.ResponsesStreamResponseTypeFunctionCallArgumentsDone:
		return &e.Arguments, true
	default:
		return nil, false
	}
}

func responsesKey(e *schemas.BifrostResponsesStreamResponse) string {
	if e.ItemID == nil || *e.ItemID == "" {
		return responsesIndexSuffix(e)
	}
	return *e.ItemID + responsesIndexSuffix(e)
}

func responsesIndexSuffix(e *schemas.BifrostResponsesStreamResponse) string {
	var b strings.Builder
	for _, i := range []*int{e.OutputIndex, e.ContentIndex, e.SummaryIndex, e.CommandIndex} {
		b.WriteByte('.')
		if i != nil {
			b.WriteString(strconv.Itoa(*i))
		}
	}
	family, _, _ := strings.Cut(strings.TrimPrefix(string(e.Type), "response."), ".")
	return b.String() + "." + family
}
