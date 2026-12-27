package websearch

import (
	"cmp"
	"encoding/json"
	"maps"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/maximhq/bifrost/core/schemas"
	"mvdan.cc/xurls/v2"
)

const (
	annotationTypeURLCitation = "url_citation"
	maxStreamCitationBytes    = 256 << 10
	maxCitationScanBytes      = maxStreamCitationBytes
)

var strictURLRe = xurls.Strict()

type executedSearchCall struct {
	callID  string
	query   string
	status  string // "completed" | "failed"
	results []SearchResult
}

type groundedCitation struct {
	startIndex int // UTF-8 byte offset inclusive
	endIndex   int // UTF-8 byte offset exclusive
	url        string
	title      string
	text       string
}

func canonicalCitationURL(raw string) string {
	u, asciiHost, ok := parseNormalizedHTTPURL(raw)
	if !ok {
		return ""
	}
	port := u.Port()
	if (u.Scheme == "http" && port == "80") || (u.Scheme == "https" && port == "443") {
		u.Host = asciiHost
	}
	u.Fragment, u.RawFragment = "", ""
	if u.Path != "" {
		u.Path = strings.TrimRight(u.Path, "/")
	}
	if u.RawPath != "" {
		u.RawPath = strings.TrimRight(u.RawPath, "/")
	}
	return u.String()
}

func lookupCatalogURL(raw string, catalog map[string]SearchResult) (SearchResult, bool) {
	if len(catalog) == 0 {
		return SearchResult{}, false
	}
	if res, ok := catalog[raw]; ok {
		return res, true
	}
	if canon := canonicalCitationURL(raw); canon != "" {
		if res, ok := catalog[canon]; ok {
			return res, true
		}
	}
	return SearchResult{}, false
}

func capCitationScanText(text string) string {
	if len(text) <= maxCitationScanBytes {
		return text
	}
	cut := truncateUTF8(text, maxCitationScanBytes)
	if idx := strings.LastIndexAny(cut, " \t\r\n"); idx > 0 {
		return cut[:idx]
	}
	return cut
}

func isEscapedAt(s string, idx int) bool {
	bs := 0
	for i := idx - 1; i >= 0 && s[i] == '\\'; i-- {
		bs++
	}
	return bs%2 == 1
}

func skipSpaceTabs(s string, pos int) int {
	for pos < len(s) && (s[pos] == ' ' || s[pos] == '\t') {
		pos++
	}
	return pos
}

func findOpeningMarkdownBracket(scan string, closeBracket int) int {
	depth := 0
	for i := closeBracket - 1; i >= 0; i-- {
		if scan[i] == '\n' || scan[i] == '\r' {
			return -1
		}
		if isEscapedAt(scan, i) {
			continue
		}
		if scan[i] == ']' {
			depth++
			continue
		}
		if scan[i] != '[' {
			continue
		}
		if depth == 0 {
			return i
		}
		depth--
	}
	return -1
}

func unwrapAngleURL(scan string, uStart, uEnd int) (before, after int, ok bool) {
	if uStart > 0 && scan[uStart-1] == '<' {
		if uEnd >= len(scan) || scan[uEnd] != '>' {
			return 0, 0, false
		}
		return uStart - 1, uEnd + 1, true
	}
	return uStart, uEnd, true
}

func skipSpaceTabsBackward(s string, pos int) int {
	for pos > 0 && (s[pos-1] == ' ' || s[pos-1] == '\t') {
		pos--
	}
	return pos
}

// enclosingMarkdownLink checks whether scan[uStart:uEnd] is the URL destination
// of an inline Markdown link `[label](url)` or image `![alt](url)`.
func enclosingMarkdownLink(scan string, uStart, uEnd int) (start, end int, isImage, ok bool) {
	before, after, valid := unwrapAngleURL(scan, uStart, uEnd)
	if !valid {
		return 0, 0, false, false
	}
	before = skipSpaceTabsBackward(scan, before)
	if before < 2 || scan[before-1] != '(' || scan[before-2] != ']' || isEscapedAt(scan, before-2) {
		return 0, 0, false, false
	}
	closeBracket := before - 2
	openBracket := findOpeningMarkdownBracket(scan, closeBracket)
	if openBracket < 0 || openBracket+1 >= closeBracket {
		return 0, 0, false, false
	}
	pos := skipOptionalMarkdownTitle(scan, after)
	if pos < 0 || pos >= len(scan) || scan[pos] != ')' {
		return 0, 0, false, false
	}
	if openBracket > 0 && scan[openBracket-1] == '!' && !isEscapedAt(scan, openBracket-1) {
		return openBracket - 1, pos + 1, true, true
	}
	return openBracket, pos + 1, false, true
}

func markdownTitleCloseChar(ch byte) byte {
	switch ch {
	case '"', '\'':
		return ch
	case '(':
		return ')'
	default:
		return 0
	}
}

func skipOptionalMarkdownTitle(scan string, after int) int {
	pos := skipSpaceTabs(scan, after)
	if pos == after || pos >= len(scan) {
		return pos
	}
	closeCh := markdownTitleCloseChar(scan[pos])
	if closeCh == 0 {
		return pos
	}
	pos++
	for pos < len(scan) && scan[pos] != closeCh {
		if scan[pos] == '\n' || scan[pos] == '\r' || (closeCh == ')' && scan[pos] == '(') {
			return -1
		}
		pos++
	}
	if pos >= len(scan) {
		return -1
	}
	return skipSpaceTabs(scan, pos+1)
}

// extractGroundedCitations finds inline Markdown links and bare HTTP(S) URLs
// (via mvdan.cc/xurls/v2) whose targets match the attempt's sanitized gateway
// search catalog. Offsets are UTF-8 byte indices, matching Bifrost's adapters.
func extractGroundedCitations(text string, catalog map[string]SearchResult) []groundedCitation {
	if text == "" || len(catalog) == 0 || !strings.Contains(text, "://") {
		return nil
	}
	scan := capCitationScanText(text)
	locs := strictURLRe.FindAllStringIndex(scan, -1)
	if len(locs) == 0 {
		return nil
	}

	var out []groundedCitation
	consumedEnd := 0
	for _, loc := range locs {
		if loc[0] < consumedEnd {
			continue
		}
		rawURL := scan[loc[0]:loc[1]]
		if linkStart, linkEnd, isImage, isLink := enclosingMarkdownLink(scan, loc[0], loc[1]); isLink {
			// Drop any earlier bare-URL citations that fell inside this link/image label.
			out = slices.DeleteFunc(out, func(c groundedCitation) bool {
				return c.startIndex >= linkStart && c.endIndex <= linkEnd
			})
			consumedEnd = max(consumedEnd, linkEnd)
			if isImage {
				continue
			}
			if res, ok := lookupCatalogURL(rawURL, catalog); ok {
				out = append(out, groundedCitation{
					startIndex: linkStart, endIndex: linkEnd,
					url: res.URL, title: citationTitle(res), text: scan[linkStart:linkEnd],
				})
			}
			continue
		}
		if res, ok := lookupCatalogURL(rawURL, catalog); ok {
			out = append(out, groundedCitation{
				startIndex: loc[0], endIndex: loc[1],
				url: res.URL, title: citationTitle(res), text: rawURL,
			})
		}
	}
	return dedupeGroundedCitations(out)
}

func citationTitle(res SearchResult) string {
	if strings.TrimSpace(res.Title) != "" {
		return res.Title
	}
	if u, err := url.Parse(res.URL); err == nil && u.Hostname() != "" {
		return u.Hostname()
	}
	return res.URL
}

func dedupeGroundedCitations(in []groundedCitation) []groundedCitation {
	if len(in) <= 1 {
		return in
	}
	slices.SortStableFunc(in, func(a, b groundedCitation) int {
		if c := cmp.Compare(a.startIndex, b.startIndex); c != 0 {
			return c
		}
		if c := cmp.Compare(a.endIndex, b.endIndex); c != 0 {
			return c
		}
		return cmp.Compare(a.url, b.url)
	})
	type citeKey struct {
		url        string
		start, end int
	}
	seen := make(map[citeKey]struct{}, len(in))
	out := make([]groundedCitation, 0, len(in))
	for _, c := range in {
		k := citeKey{url: c.url, start: c.startIndex, end: c.endIndex}
		if _, dup := seen[k]; !dup {
			seen[k] = struct{}{}
			out = append(out, c)
		}
	}
	return out
}

func applyGatewayCitations(resp *schemas.BifrostResponse, d *attemptDecision, isStream, isFinal bool) *schemas.BifrostResponse {
	if resp == nil || d == nil {
		return resp
	}
	switch {
	case resp.ChatResponse != nil && isStream:
		return applyChatStreamCitations(resp, d, isFinal)
	case resp.ChatResponse != nil:
		calls, catalog := d.snapshotSearchExecution()
		if !d.useNative && !d.hasHostedWebFetch.Load() {
			resp = filterResponseCitations(resp, catalogURLPredicate(catalog))
		}
		if len(calls) == 0 {
			return resp
		}
		return applyChatUnaryCitations(resp, d, catalog)
	case resp.ResponsesResponse != nil:
		calls, catalog := d.snapshotSearchExecution()
		if !d.useNative && !d.hasHostedWebFetch.Load() {
			resp = filterResponseCitations(resp, catalogURLPredicate(catalog))
		}
		if len(calls) == 0 {
			return resp
		}
		rr, changed := enrichResponsesObject(resp.ResponsesResponse, d, calls, catalog, false)
		if !changed {
			return resp
		}
		out := *resp
		out.ResponsesResponse = rr
		return &out
	case resp.ResponsesStreamResponse != nil:
		return applyResponsesStreamCitations(resp, d)
	default:
		return resp
	}
}

func catalogURLPredicate(catalog map[string]SearchResult) func(string) bool {
	return func(raw string) bool {
		_, ok := lookupCatalogURL(raw, catalog)
		return ok
	}
}

func applyChatUnaryCitations(resp *schemas.BifrostResponse, d *attemptDecision, catalog map[string]SearchResult) *schemas.BifrostResponse {
	cr := resp.ChatResponse
	if cr == nil || len(cr.Choices) == 0 {
		return resp
	}
	var clonedChoices []schemas.BifrostResponseChoice
	for i, ch := range cr.Choices {
		if ch.ChatNonStreamResponseChoice == nil || ch.Message == nil {
			continue
		}
		cites := d.extractGroundedCitationsCached(chatMessagePlainText(ch.Message), catalog)
		if len(cites) == 0 {
			continue
		}
		if clonedChoices == nil {
			clonedChoices = slices.Clone(cr.Choices)
		}
		ns := *ch.ChatNonStreamResponseChoice
		msg := *ch.Message
		var am schemas.ChatAssistantMessage
		if msg.ChatAssistantMessage != nil {
			am = *msg.ChatAssistantMessage
		}
		am.Annotations = appendChatAnnotations(am.Annotations, cites)
		msg.ChatAssistantMessage = &am
		ns.Message = &msg
		clonedChoices[i].ChatNonStreamResponseChoice = &ns
	}
	if clonedChoices == nil {
		return resp
	}
	out := *resp
	crCopy := *cr
	crCopy.Choices = clonedChoices
	crCopy.ExtraFields.RawResponse = nil
	out.ChatResponse = &crCopy
	return &out
}

func inspectChatStreamChoices(cr *schemas.BifrostChatResponse, d *attemptDecision, isFinal bool) (hasTerminal, hasPreExisting bool) {
	hasPreExisting = len(cr.SearchResults) > 0 || len(cr.Videos) > 0 || len(cr.Citations) > 0
	for i := range cr.Choices {
		ch := cr.Choices[i]
		if ch.ChatStreamResponseChoice == nil {
			continue
		}
		if ch.Delta != nil {
			if ch.Delta.Content != nil && *ch.Delta.Content != "" {
				d.appendStreamText(ch.Index, *ch.Delta.Content)
			}
			if len(ch.Delta.Annotations) > 0 {
				hasPreExisting = true
			}
		}
		if isTerminalChatStreamChoice(ch.FinishReason, isFinal) {
			hasTerminal = true
		}
	}
	return hasTerminal, hasPreExisting
}

func appendTerminalChatStreamCitations(cr *schemas.BifrostChatResponse, d *attemptDecision, catalog map[string]SearchResult, isFinal bool) []schemas.BifrostResponseChoice {
	var clonedChoices []schemas.BifrostResponseChoice
	for i, ch := range cr.Choices {
		if ch.ChatStreamResponseChoice == nil || !isTerminalChatStreamChoice(ch.FinishReason, isFinal) {
			continue
		}
		fullText := d.streamTextFor(ch.Index)
		if fullText == "" || !d.markStreamChoiceEmitted(ch.Index) {
			continue
		}
		cites := d.extractGroundedCitationsCached(fullText, catalog)
		if len(cites) == 0 {
			continue
		}
		if clonedChoices == nil {
			clonedChoices = slices.Clone(cr.Choices)
		}
		sc := *ch.ChatStreamResponseChoice
		var dl schemas.ChatStreamResponseChoiceDelta
		if ch.Delta != nil {
			dl = *ch.Delta
		}
		dl.Annotations = appendChatAnnotations(dl.Annotations, cites)
		sc.Delta = &dl
		clonedChoices[i].ChatStreamResponseChoice = &sc
	}
	return clonedChoices
}

func applyChatStreamCitations(resp *schemas.BifrostResponse, d *attemptDecision, isFinal bool) *schemas.BifrostResponse {
	cr := resp.ChatResponse
	if cr == nil {
		return resp
	}
	hasTerminal, hasPreExisting := inspectChatStreamChoices(cr, d, isFinal)
	if !hasTerminal && !hasPreExisting {
		return resp
	}
	calls, catalog := d.snapshotSearchExecution()
	if !d.useNative && !d.hasHostedWebFetch.Load() && hasPreExisting {
		resp = filterResponseCitations(resp, catalogURLPredicate(catalog))
		cr = resp.ChatResponse
	}
	if !hasTerminal || len(calls) == 0 || len(cr.Choices) == 0 {
		return resp
	}
	clonedChoices := appendTerminalChatStreamCitations(cr, d, catalog, isFinal)
	if clonedChoices == nil {
		return resp
	}
	out := *resp
	crCopy := *cr
	crCopy.Choices = clonedChoices
	crCopy.ExtraFields.RawResponse = nil
	out.ChatResponse = &crCopy
	return &out
}

func isTerminalChatStreamChoice(finishReason *string, isFinal bool) bool {
	if finishReason != nil && *finishReason != "" {
		return *finishReason != "tool_calls" && *finishReason != "function_call"
	}
	return isFinal
}

func chatMessagePlainText(msg *schemas.ChatMessage) string {
	if msg == nil || msg.Content == nil {
		return ""
	}
	if msg.Content.ContentStr != nil {
		return *msg.Content.ContentStr
	}
	parts := make([]string, 0, len(msg.Content.ContentBlocks))
	for _, b := range msg.Content.ContentBlocks {
		if b.Type == schemas.ChatContentBlockTypeText && b.Text != nil {
			parts = append(parts, *b.Text)
		}
	}
	return strings.Join(parts, "\n\n")
}

func appendChatAnnotations(existing []schemas.ChatAssistantMessageAnnotation, cites []groundedCitation) []schemas.ChatAssistantMessageAnnotation {
	out := slices.Clone(existing)
	type annKey struct {
		url        string
		start, end int
	}
	seen := make(map[annKey]struct{}, len(out)+len(cites))
	for _, a := range out {
		u := ""
		if a.URLCitation.URL != nil {
			u = *a.URLCitation.URL
		}
		seen[annKey{url: u, start: a.URLCitation.StartIndex, end: a.URLCitation.EndIndex}] = struct{}{}
	}
	for _, c := range cites {
		k := annKey{url: c.url, start: c.startIndex, end: c.endIndex}
		if _, dup := seen[k]; dup {
			continue
		}
		seen[k] = struct{}{}
		out = append(out, schemas.ChatAssistantMessageAnnotation{
			Type: annotationTypeURLCitation,
			URLCitation: schemas.ChatAssistantMessageAnnotationCitation{
				StartIndex: c.startIndex, EndIndex: c.endIndex, Title: c.title, URL: new(c.url),
			},
		})
	}
	return out
}

func responsesStreamEventNeedsCatalog(ev *schemas.BifrostResponsesStreamResponse) bool {
	if ev == nil {
		return false
	}
	if ev.Annotation != nil || len(ev.SearchResults) > 0 || len(ev.Videos) > 0 || len(ev.Citations) > 0 {
		return true
	}
	switch ev.Type {
	case schemas.ResponsesStreamResponseTypeContentPartDone,
		schemas.ResponsesStreamResponseTypeOutputItemDone,
		schemas.ResponsesStreamResponseTypeCompleted:
		return true
	default:
		return ev.Part != nil || ev.Item != nil || ev.Response != nil
	}
}

func applyResponsesStreamCitations(resp *schemas.BifrostResponse, d *attemptDecision) *schemas.BifrostResponse {
	ev := resp.ResponsesStreamResponse
	if !responsesStreamEventNeedsCatalog(ev) {
		return resp
	}
	calls, catalog := d.snapshotSearchExecution()
	if !d.useNative && !d.hasHostedWebFetch.Load() {
		resp = filterResponseCitations(resp, catalogURLPredicate(catalog))
		ev = resp.ResponsesStreamResponse
	}
	if len(calls) == 0 || ev == nil {
		return resp
	}
	evCopy, changed := enrichResponsesStreamEvent(ev, d, calls, catalog)
	if !changed {
		return resp
	}
	out := *resp
	evCopy.ExtraFields.RawResponse = nil
	out.ResponsesStreamResponse = evCopy
	return &out
}

func enrichResponsesStreamEvent(ev *schemas.BifrostResponsesStreamResponse, d *attemptDecision, calls []executedSearchCall, catalog map[string]SearchResult) (*schemas.BifrostResponsesStreamResponse, bool) {
	evCopy := *ev
	switch ev.Type {
	case schemas.ResponsesStreamResponseTypeContentPartDone:
		if ev.Part != nil {
			if partCopy, ok := enrichResponsesContentBlock(*ev.Part, d, catalog); ok {
				evCopy.Part = &partCopy
				return &evCopy, true
			}
		}
	case schemas.ResponsesStreamResponseTypeOutputItemDone:
		if ev.Item != nil {
			if itemCopy, ok := enrichResponsesMessage(*ev.Item, d, catalog); ok {
				evCopy.Item = &itemCopy
				return &evCopy, true
			}
		}
	case schemas.ResponsesStreamResponseTypeCompleted:
		if ev.Response != nil {
			// Streaming Responses appends synthetic web_search_call items on
			// response.completed so already-streamed output_index values never shift.
			if rr, ok := enrichResponsesObject(ev.Response, d, calls, catalog, true); ok {
				evCopy.Response = rr
				return &evCopy, true
			}
		}
	default:
	}
	return ev, false
}

func enrichResponsesObject(rr *schemas.BifrostResponsesResponse, d *attemptDecision, calls []executedSearchCall, catalog map[string]SearchResult, appendSynthetic bool) (*schemas.BifrostResponsesResponse, bool) {
	if rr == nil {
		return nil, false
	}
	existingIDs := make(map[string]struct{}, len(rr.Output))
	for i := range rr.Output {
		if rr.Output[i].Type != nil && *rr.Output[i].Type == schemas.ResponsesMessageTypeWebSearchCall && rr.Output[i].ID != nil {
			existingIDs[*rr.Output[i].ID] = struct{}{}
		}
	}
	wsItems := buildWebSearchCallItems(calls, d.clientOpts.includeSources, existingIDs)
	output := slices.Clone(rr.Output)
	changed := len(wsItems) > 0
	for i := range output {
		if enriched, ok := enrichResponsesMessage(output[i], d, catalog); ok {
			output[i], changed = enriched, true
		}
	}
	if !changed {
		return rr, false
	}
	if len(wsItems) > 0 {
		if appendSynthetic {
			output = append(output, wsItems...)
		} else {
			output = append(wsItems, output...)
		}
	}
	cp := *rr
	cp.Output = output
	cp.ExtraFields.RawResponse = nil
	return &cp, true
}

func buildWebSearchCallItems(calls []executedSearchCall, includeSources bool, existingIDs map[string]struct{}) []schemas.ResponsesMessage {
	items := make([]schemas.ResponsesMessage, 0, len(calls))
	for i, c := range calls {
		id := syntheticWebSearchCallID(c.callID, i)
		if _, exists := existingIDs[id]; exists {
			continue
		}
		status := cmp.Or(c.status, "completed")
		action := &schemas.ResponsesWebSearchToolCallAction{Type: "search", Query: new(c.query), Queries: []string{c.query}}
		if includeSources && len(c.results) > 0 {
			sources := make([]schemas.ResponsesWebSearchToolCallActionSearchSource, 0, len(c.results))
			for _, r := range c.results {
				src := schemas.ResponsesWebSearchToolCallActionSearchSource{Type: "url", URL: r.URL, Title: new(citationTitle(r))}
				if r.PublishedDate != "" {
					src.PageAge = new(r.PublishedDate)
				}
				if u, err := url.Parse(r.URL); err == nil && u.Hostname() != "" {
					src.Domain = new(u.Hostname())
				}
				sources = append(sources, src)
			}
			action.Sources = sources
		}
		items = append(items, schemas.ResponsesMessage{
			ID: new(id), Type: new(schemas.ResponsesMessageTypeWebSearchCall), Status: new(status),
			ResponsesToolMessage: &schemas.ResponsesToolMessage{
				CallID: new(id),
				Action: &schemas.ResponsesToolMessageActionStruct{ResponsesWebSearchToolCallAction: action},
			},
		})
	}
	return items
}

func syntheticWebSearchCallID(raw string, idx int) string {
	var b strings.Builder
	b.WriteString("ws_")
	for i := range len(raw) {
		c := raw[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-' {
			b.WriteByte(c)
		}
	}
	if b.Len() == 3 {
		b.WriteString("o2_")
		b.WriteString(strconv.Itoa(idx + 1))
	}
	return b.String()
}

func enrichResponsesMessage(msg schemas.ResponsesMessage, d *attemptDecision, catalog map[string]SearchResult) (schemas.ResponsesMessage, bool) {
	if msg.Content == nil || len(msg.Content.ContentBlocks) == 0 {
		return msg, false
	}
	var blocks []schemas.ResponsesMessageContentBlock
	for i := range msg.Content.ContentBlocks {
		b, changed := enrichResponsesContentBlock(msg.Content.ContentBlocks[i], d, catalog)
		if !changed {
			continue
		}
		if blocks == nil {
			blocks = slices.Clone(msg.Content.ContentBlocks)
		}
		blocks[i] = b
	}
	if blocks == nil {
		return msg, false
	}
	content := *msg.Content
	content.ContentBlocks = blocks
	msg.Content = &content
	return msg, true
}

func enrichResponsesContentBlock(block schemas.ResponsesMessageContentBlock, d *attemptDecision, catalog map[string]SearchResult) (schemas.ResponsesMessageContentBlock, bool) {
	if block.Text == nil || *block.Text == "" || (block.Type != "" && block.Type != schemas.ResponsesOutputMessageContentTypeText) {
		return block, false
	}
	cites := d.extractGroundedCitationsCached(*block.Text, catalog)
	if len(cites) == 0 {
		return block, false
	}
	var textMeta schemas.ResponsesOutputMessageContentText
	if block.ResponsesOutputMessageContentText != nil {
		textMeta = *block.ResponsesOutputMessageContentText
	}
	next, added := appendResponsesAnnotations(textMeta.Annotations, cites, d.clientOpts.wire != wireOpenAI)
	if !added {
		return block, false
	}
	textMeta.Annotations = next
	block.ResponsesOutputMessageContentText = &textMeta
	return block, true
}

func appendResponsesAnnotations(existing []schemas.ResponsesOutputMessageContentTextAnnotation, cites []groundedCitation, includeCitedText bool) ([]schemas.ResponsesOutputMessageContentTextAnnotation, bool) {
	out := slices.Clone(existing)
	type annKey struct {
		url        string
		start, end int
	}
	seen := make(map[annKey]struct{}, len(out)+len(cites))
	for _, a := range out {
		if a.Type != annotationTypeURLCitation {
			continue
		}
		u, st, en := "", -1, -1
		if a.URL != nil {
			u = *a.URL
		}
		if a.StartIndex != nil {
			st = *a.StartIndex
		}
		if a.EndIndex != nil {
			en = *a.EndIndex
		}
		seen[annKey{url: u, start: st, end: en}] = struct{}{}
	}
	added := false
	for _, c := range cites {
		k := annKey{url: c.url, start: c.startIndex, end: c.endIndex}
		if _, dup := seen[k]; dup {
			continue
		}
		seen[k] = struct{}{}
		ann := schemas.ResponsesOutputMessageContentTextAnnotation{
			Type: annotationTypeURLCitation, URL: new(c.url), Title: new(c.title),
			StartIndex: new(c.startIndex), EndIndex: new(c.endIndex),
		}
		if includeCitedText {
			ann.Text = new(c.text)
		}
		out = append(out, ann)
		added = true
	}
	return out, added
}

// filterNativeResponseCitations strips any citation or search source whose URL
// violates the active policy's allowed_domains or blocked_domains.
func filterNativeResponseCitations(resp *schemas.BifrostResponse, allowed []string, denyAll bool, blocked []string) *schemas.BifrostResponse {
	if resp == nil || (!denyAll && len(allowed) == 0 && len(blocked) == 0) {
		return resp
	}
	return filterResponseCitations(resp, func(raw string) bool {
		_, _, ok := sanitizeResultURLWithHost(raw, allowed, denyAll, blocked)
		return ok
	})
}

func filterResponseCitations(resp *schemas.BifrostResponse, allowURL func(string) bool) *schemas.BifrostResponse {
	if resp == nil || allowURL == nil {
		return resp
	}
	switch {
	case resp.ChatResponse != nil:
		return filterChatResponseCitations(resp, allowURL)
	case resp.ResponsesResponse != nil:
		rr, changed := filterResponsesObjectCitations(resp.ResponsesResponse, allowURL)
		if !changed {
			return resp
		}
		out := *resp
		out.ResponsesResponse = rr
		return &out
	case resp.ResponsesStreamResponse != nil:
		return filterResponsesStreamCitations(resp, allowURL)
	case resp.ResponsesInputItemsResponse != nil:
		ir, changed := filterResponsesInputItemsCitations(resp.ResponsesInputItemsResponse, allowURL)
		if !changed {
			return resp
		}
		out := *resp
		out.ResponsesInputItemsResponse = ir
		return &out
	default:
		return resp
	}
}

func filterResponsesInputItemsCitations(ir *schemas.BifrostResponsesInputItemsResponse, allowURL func(string) bool) (*schemas.BifrostResponsesInputItemsResponse, bool) {
	if ir == nil || len(ir.Data) == 0 {
		return ir, false
	}
	changed := false
	data := slices.Clone(ir.Data)
	for i := range data {
		if m, ok := filterResponsesMessageCitations(data[i], allowURL); ok {
			data[i], changed = m, true
		}
	}
	if !changed {
		return ir, false
	}
	cp := *ir
	cp.Data = data
	cp.ExtraFields.RawResponse = nil
	return &cp, true
}

func filterChatResponseCitations(resp *schemas.BifrostResponse, allowURL func(string) bool) *schemas.BifrostResponse {
	cr := resp.ChatResponse
	changed := false
	choices := slices.Clone(cr.Choices)
	for i := range choices {
		ch := &choices[i]
		if ch.ChatNonStreamResponseChoice != nil && ch.Message != nil && ch.Message.ChatAssistantMessage != nil && len(ch.Message.Annotations) > 0 {
			if filtered, dropped := filterChatAnnotationSlice(ch.Message.Annotations, allowURL); dropped {
				ns, msg, am := *ch.ChatNonStreamResponseChoice, *ch.Message, *ch.Message.ChatAssistantMessage
				am.Annotations = filtered
				msg.ChatAssistantMessage = &am
				ns.Message = &msg
				ch.ChatNonStreamResponseChoice = &ns
				changed = true
			}
		}
		if ch.ChatStreamResponseChoice != nil && ch.Delta != nil && len(ch.Delta.Annotations) > 0 {
			if filtered, dropped := filterChatAnnotationSlice(ch.Delta.Annotations, allowURL); dropped {
				sc, dl := *ch.ChatStreamResponseChoice, *ch.Delta
				dl.Annotations = filtered
				sc.Delta = &dl
				ch.ChatStreamResponseChoice = &sc
				changed = true
			}
		}
	}
	searchResults, srDropped := filterSchemaSearchResults(cr.SearchResults, allowURL)
	videos, vDropped := filterSchemaVideoResults(cr.Videos, allowURL)
	citations, cDropped := filterStringURLSlice(cr.Citations, allowURL)
	if !changed && !srDropped && !vDropped && !cDropped {
		return resp
	}
	out := *resp
	crCopy := *cr
	crCopy.Choices, crCopy.SearchResults, crCopy.Videos, crCopy.Citations = choices, searchResults, videos, citations
	crCopy.ExtraFields.RawResponse = nil
	out.ChatResponse = &crCopy
	return &out
}

func filterResponsesStreamCitations(resp *schemas.BifrostResponse, allowURL func(string) bool) *schemas.BifrostResponse {
	ev := resp.ResponsesStreamResponse
	changed := false
	evCopy := *ev
	if ev.Annotation != nil && ev.Annotation.Type == annotationTypeURLCitation && (ev.Annotation.URL == nil || !allowURL(*ev.Annotation.URL)) {
		evCopy.Annotation, changed = nil, true
	}
	if p, pChanged := filterResponsesStreamPart(ev.Part, allowURL); pChanged {
		evCopy.Part, changed = p, true
	}
	if ev.Item != nil {
		if it, ok := filterResponsesMessageCitations(*ev.Item, allowURL); ok {
			evCopy.Item, changed = &it, true
		}
	}
	if ev.Response != nil {
		if rr, ok := filterResponsesObjectCitations(ev.Response, allowURL); ok {
			evCopy.Response, changed = rr, true
		}
	}
	if sr, dropped := filterSchemaSearchResults(ev.SearchResults, allowURL); dropped {
		evCopy.SearchResults, changed = sr, true
	}
	if vs, dropped := filterSchemaVideoResults(ev.Videos, allowURL); dropped {
		evCopy.Videos, changed = vs, true
	}
	if cs, dropped := filterStringURLSlice(ev.Citations, allowURL); dropped {
		evCopy.Citations, changed = cs, true
	}
	if !changed {
		return resp
	}
	out := *resp
	evCopy.ExtraFields.RawResponse = nil
	out.ResponsesStreamResponse = &evCopy
	return &out
}

func filterResponsesStreamPart(part *schemas.ResponsesMessageContentBlock, allowURL func(string) bool) (*schemas.ResponsesMessageContentBlock, bool) {
	if part == nil {
		return nil, false
	}
	if isRenderedContentBlock(*part) {
		return nil, true
	}
	p, changed := filterResponsesBlockCitations(*part, allowURL)
	if !changed {
		return part, false
	}
	return &p, true
}

func filterResponsesObjectCitations(rr *schemas.BifrostResponsesResponse, allowURL func(string) bool) (*schemas.BifrostResponsesResponse, bool) {
	changed := false
	output := slices.Clone(rr.Output)
	for i := range output {
		if m, ok := filterResponsesMessageCitations(output[i], allowURL); ok {
			output[i], changed = m, true
		}
	}
	searchResults, srDropped := filterSchemaSearchResults(rr.SearchResults, allowURL)
	videos, vDropped := filterSchemaVideoResults(rr.Videos, allowURL)
	citations, cDropped := filterStringURLSlice(rr.Citations, allowURL)
	extraFields, efChanged := filterResponsesProviderExtraFields(rr.ProviderExtraFields, allowURL)
	if !changed && !srDropped && !vDropped && !cDropped && !efChanged {
		return rr, false
	}
	cp := *rr
	cp.Output, cp.SearchResults, cp.Videos, cp.Citations, cp.ProviderExtraFields = output, searchResults, videos, citations, extraFields
	cp.ExtraFields.RawResponse = nil
	return &cp, true
}

var opaqueSearchProviderExtraKeys = []string{"additionalCandidates", "serverSideToolParts", "steps", "search_suggestions"}

func filterResponsesProviderExtraFields(extra map[string]any, allowURL func(string) bool) (map[string]any, bool) {
	if len(extra) == 0 {
		return extra, false
	}
	var out map[string]any
	ensureClone := func() {
		if out == nil {
			out = maps.Clone(extra)
		}
	}
	if ucm, ok := extra["urlContextMetadata"]; ok && ucm != nil {
		if filtered, dropKey, changed := filterGeminiURLContextMetadataValue(ucm, allowURL); changed {
			ensureClone()
			if dropKey {
				delete(out, "urlContextMetadata")
			} else {
				out["urlContextMetadata"] = filtered
			}
		}
	}
	for _, k := range opaqueSearchProviderExtraKeys {
		if _, ok := extra[k]; ok {
			ensureClone()
			delete(out, k)
		}
	}
	if out == nil {
		return extra, false
	}
	if len(out) == 0 {
		return nil, true
	}
	return out, true
}

func filterGeminiURLMetadataList(entriesRaw any, allowURL func(string) bool) (kept []any, changed, ok bool) {
	entries, ok := entriesRaw.([]any)
	if !ok {
		return nil, false, false
	}
	kept = make([]any, 0, len(entries))
	for _, item := range entries {
		if m, isMap := item.(map[string]any); isMap && geminiURLMetadataEntryAllowed(m, allowURL) {
			kept = append(kept, m)
		} else {
			changed = true
		}
	}
	return kept, changed, true
}

func decodeGeminiURLContextObject(val any) (map[string]any, bool) {
	raw, err := json.Marshal(val)
	if err != nil {
		return nil, false
	}
	var obj map[string]any
	if err := json.Unmarshal(raw, &obj); err != nil || obj == nil {
		return nil, false
	}
	for k := range obj {
		if k != "urlMetadata" && k != "url_metadata" {
			return nil, false
		}
	}
	return obj, true
}

func filterGeminiURLContextMetadataValue(val any, allowURL func(string) bool) (filtered any, dropKey, changed bool) {
	obj, ok := decodeGeminiURLContextObject(val)
	if !ok {
		return nil, true, true
	}
	sawList, remaining := false, 0
	for _, key := range []string{"urlMetadata", "url_metadata"} {
		entriesRaw, present := obj[key]
		if !present || entriesRaw == nil {
			continue
		}
		sawList = true
		kept, listChanged, valid := filterGeminiURLMetadataList(entriesRaw, allowURL)
		if !valid {
			return nil, true, true
		}
		changed = changed || listChanged
		if len(kept) == 0 {
			delete(obj, key)
			continue
		}
		obj[key] = kept
		remaining += len(kept)
	}
	if !sawList || (changed && remaining == 0) {
		return nil, true, true
	}
	if !changed {
		return val, false, false
	}
	return obj, false, true
}

func geminiURLMetadataEntryAllowed(m map[string]any, allowURL func(string) bool) bool {
	hasURL := false
	for k, v := range m {
		switch k {
		case "retrievedUrl", "retrieved_url":
			s, ok := v.(string)
			if !ok || strings.TrimSpace(s) == "" || !allowURL(strings.TrimSpace(s)) {
				return false
			}
			hasURL = true
		case "urlRetrievalStatus", "url_retrieval_status":
		default:
			return false
		}
	}
	return hasURL
}

func isRenderedContentBlock(b schemas.ResponsesMessageContentBlock) bool {
	return b.Type == schemas.ResponsesOutputMessageContentTypeRenderedContent ||
		b.ResponsesOutputMessageContentRenderedContent != nil
}

func filterResponsesMessageCitations(msg schemas.ResponsesMessage, allowURL func(string) bool) (schemas.ResponsesMessage, bool) {
	changed := false
	if msg.Content != nil && len(msg.Content.ContentBlocks) > 0 {
		out := make([]schemas.ResponsesMessageContentBlock, 0, len(msg.Content.ContentBlocks))
		blocksChanged := false
		for i := range msg.Content.ContentBlocks {
			if isRenderedContentBlock(msg.Content.ContentBlocks[i]) {
				blocksChanged = true
				continue
			}
			b, ok := filterResponsesBlockCitations(msg.Content.ContentBlocks[i], allowURL)
			if ok {
				blocksChanged = true
			}
			out = append(out, b)
		}
		if blocksChanged {
			content := *msg.Content
			content.ContentBlocks = out
			msg.Content = &content
			changed = true
		}
	}
	if tm, tmChanged := filterResponsesToolMessage(msg, allowURL); tmChanged {
		msg.ResponsesToolMessage, changed = tm, true
	}
	if len(msg.ProviderNativeParts) > 0 {
		msg.ProviderNativeParts, changed = nil, true
	}
	if changed && msg.IsVerbatimItem() {
		msg = msg.WithoutPreservedBytes()
	}
	return msg, changed
}

func filterResponsesToolMessage(msg schemas.ResponsesMessage, allowURL func(string) bool) (*schemas.ResponsesToolMessage, bool) {
	if msg.ResponsesToolMessage == nil {
		return nil, false
	}
	dropFetch := shouldDropWebFetchCall(msg, allowURL)
	newAction, actionChanged := filterResponsesToolActionURLs(msg.Action, allowURL)
	if !dropFetch && !actionChanged {
		return msg.ResponsesToolMessage, false
	}
	tm := *msg.ResponsesToolMessage
	if dropFetch {
		tm.ResponsesWebFetchCall = nil
	}
	if actionChanged {
		tm.Action = newAction
	}
	return &tm, true
}

func shouldDropWebFetchCall(msg schemas.ResponsesMessage, allowURL func(string) bool) bool {
	if msg.ResponsesToolMessage == nil || msg.ResponsesWebFetchCall == nil {
		return false
	}
	var urls []string
	if msg.Action != nil && msg.Action.ResponsesWebFetchToolCallAction != nil {
		urls = append(urls, msg.Action.ResponsesWebFetchToolCallAction.URL)
	}
	wf := msg.ResponsesWebFetchCall
	if wf.URL != nil {
		urls = append(urls, *wf.URL)
	}
	if wf.Document != nil && wf.Document.Source != nil && wf.Document.Source.URL != nil {
		urls = append(urls, *wf.Document.Source.URL)
	}
	hasAllowed := false
	for _, rawURL := range urls {
		if u := strings.TrimSpace(rawURL); u != "" {
			if !allowURL(u) {
				return true
			}
			hasAllowed = true
		}
	}
	return msg.Document != nil && !hasAllowed
}

func filterResponsesToolActionURLs(action *schemas.ResponsesToolMessageActionStruct, allowURL func(string) bool) (*schemas.ResponsesToolMessageActionStruct, bool) {
	if action == nil {
		return nil, false
	}
	act := *action
	changed := false
	if act.ResponsesWebSearchToolCallAction != nil {
		if wsAct, ok := filterWebSearchActionURLs(act.ResponsesWebSearchToolCallAction, allowURL); ok {
			act.ResponsesWebSearchToolCallAction, changed = wsAct, true
		}
	}
	if act.ResponsesWebFetchToolCallAction != nil && act.ResponsesWebFetchToolCallAction.URL != "" && !allowURL(act.ResponsesWebFetchToolCallAction.URL) {
		wfAct := *act.ResponsesWebFetchToolCallAction
		wfAct.URL = ""
		act.ResponsesWebFetchToolCallAction, changed = &wfAct, true
	}
	if !changed {
		return action, false
	}
	return &act, true
}

func filterWebSearchActionURLs(ws *schemas.ResponsesWebSearchToolCallAction, allowURL func(string) bool) (*schemas.ResponsesWebSearchToolCallAction, bool) {
	wsAct := *ws
	changed := false
	if wsAct.URL != nil && strings.TrimSpace(*wsAct.URL) != "" && !allowURL(*wsAct.URL) {
		wsAct.URL, changed = nil, true
	}
	if len(wsAct.Sources) > 0 {
		kept := make([]schemas.ResponsesWebSearchToolCallActionSearchSource, 0, len(wsAct.Sources))
		srcChanged := false
		for _, s := range wsAct.Sources {
			if s.URL == "" || !allowURL(s.URL) {
				srcChanged = true
				continue
			}
			if s.ImageURL != nil && strings.TrimSpace(*s.ImageURL) != "" && !allowURL(*s.ImageURL) {
				s.ImageURL, srcChanged = nil, true
			}
			kept = append(kept, s)
		}
		if srcChanged {
			wsAct.Sources, changed = kept, true
		}
	}
	if !changed {
		return ws, false
	}
	return &wsAct, true
}

func filterResponsesBlockCitations(b schemas.ResponsesMessageContentBlock, allowURL func(string) bool) (schemas.ResponsesMessageContentBlock, bool) {
	if b.ResponsesOutputMessageContentText == nil || len(b.Annotations) == 0 {
		return b, false
	}
	kept := make([]schemas.ResponsesOutputMessageContentTextAnnotation, 0, len(b.Annotations))
	for _, a := range b.Annotations {
		if a.Type == annotationTypeURLCitation && (a.URL == nil || !allowURL(*a.URL)) {
			continue
		}
		kept = append(kept, a)
	}
	if len(kept) == len(b.Annotations) {
		return b, false
	}
	tm := *b.ResponsesOutputMessageContentText
	tm.Annotations = kept
	b.ResponsesOutputMessageContentText = &tm
	return b, true
}

func filterChatAnnotationSlice(anns []schemas.ChatAssistantMessageAnnotation, allowURL func(string) bool) ([]schemas.ChatAssistantMessageAnnotation, bool) {
	kept := make([]schemas.ChatAssistantMessageAnnotation, 0, len(anns))
	for _, a := range anns {
		if a.Type == annotationTypeURLCitation && (a.URLCitation.URL == nil || !allowURL(*a.URLCitation.URL)) {
			continue
		}
		kept = append(kept, a)
	}
	return kept, len(kept) != len(anns)
}

func filterSchemaSearchResults(in []schemas.SearchResult, allowURL func(string) bool) ([]schemas.SearchResult, bool) {
	if len(in) == 0 {
		return in, false
	}
	kept := make([]schemas.SearchResult, 0, len(in))
	for _, r := range in {
		if r.URL != "" && allowURL(r.URL) {
			kept = append(kept, r)
		}
	}
	return kept, len(kept) != len(in)
}

func filterSchemaVideoResults(in []schemas.VideoResult, allowURL func(string) bool) ([]schemas.VideoResult, bool) {
	if len(in) == 0 {
		return in, false
	}
	kept := make([]schemas.VideoResult, 0, len(in))
	changed := false
	for _, v := range in {
		if v.URL == "" || !allowURL(v.URL) {
			changed = true
			continue
		}
		if v.ThumbnailURL != nil && strings.TrimSpace(*v.ThumbnailURL) != "" && !allowURL(*v.ThumbnailURL) {
			v.ThumbnailURL, changed = nil, true
		}
		kept = append(kept, v)
	}
	if !changed {
		return in, false
	}
	return kept, true
}

func filterStringURLSlice(in []string, allowURL func(string) bool) ([]string, bool) {
	if len(in) == 0 {
		return in, false
	}
	kept := make([]string, 0, len(in))
	for _, u := range in {
		if allowURL(u) {
			kept = append(kept, u)
		}
	}
	return kept, len(kept) != len(in)
}
