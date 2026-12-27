package websearch

import (
	"cmp"
	"encoding/json"
	"maps"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/maximhq/bifrost/core/schemas"
)

const (
	annotationTypeURLCitation = "url_citation"
	maxStreamCitationBytes    = 256 << 10
	maxCitationScanBytes      = maxStreamCitationBytes
)

// citationScanRe scans text once in linear RE2 time, leftmost-first:
//   - escaped punctuation (`\[`, `\!`, etc.)
//   - inline Markdown links/images with angle-bracket or balanced-paren destinations
//   - bare http(s) URLs outside handled Markdown link/image spans
var citationScanRe = regexp.MustCompile(
	`\\[^\w\s]|` +
		`(!?)\[(?:\\[^\r\n]|[^\[\]\\\r\n]|\[(?:\\[^\r\n]|[^\[\]\\\r\n])*\])+\]\([ \t]*(?:<((?i:https?)://[^<>\r\n]*)>|((?i:https?)://(?:[^\s()<>]|\((?:[^\s()<>]|\([^\s()<>]*\))*\))+))(?:[ \t]+(?:"[^"\r\n]*"|'[^'\r\n]*'|\([^()\r\n]*\)))?[ \t]*\)|` +
		`((?i:https?)://[^\s<>"'\[\]{}\\` + "`" + `]+)`,
)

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
	u.Fragment = ""
	u.RawFragment = ""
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

// extractGroundedCitations finds inline Markdown links and bare URLs in text
// whose targets match the attempt's sanitized gateway search catalog.
// Offsets are UTF-8 byte indices, matching Bifrost's Anthropic and Gemini adapters.
func extractGroundedCitations(text string, catalog map[string]SearchResult) []groundedCitation {
	if text == "" || len(catalog) == 0 || !strings.Contains(text, "://") {
		return nil
	}
	scan := capCitationScanText(text)
	locs := citationScanRe.FindAllStringIndex(scan, -1)
	if len(locs) == 0 {
		return nil
	}

	var out []groundedCitation
	for _, loc := range locs {
		span := scan[loc[0]:loc[1]]
		if len(span) == 0 {
			continue
		}
		switch span[0] {
		case '\\', '!':
			// Escaped punctuation or Markdown image: consume span without citing.
			continue
		case '[':
			m := citationScanRe.FindStringSubmatchIndex(span)
			if len(m) < 8 {
				continue
			}
			var rawURL string
			switch {
			case m[4] >= 0:
				rawURL = span[m[4]:m[5]]
			case m[6] >= 0:
				rawURL = span[m[6]:m[7]]
			default:
				continue
			}
			if res, matched := lookupCatalogURL(rawURL, catalog); matched {
				out = append(out, groundedCitation{
					startIndex: loc[0],
					endIndex:   loc[1],
					url:        res.URL,
					title:      citationTitle(res),
					text:       span,
				})
			}
		default:
			raw := trimBareURLTail(span)
			if raw == "" {
				continue
			}
			if res, matched := lookupCatalogURL(raw, catalog); matched {
				absEnd := loc[0] + len(raw)
				out = append(out, groundedCitation{
					startIndex: loc[0],
					endIndex:   absEnd,
					url:        res.URL,
					title:      citationTitle(res),
					text:       scan[loc[0]:absEnd],
				})
			}
		}
	}
	return dedupeGroundedCitations(out)
}

func trimBareURLTail(raw string) string {
	opens, closes := 0, 0
	for i := range len(raw) {
		switch raw[i] {
		case '(':
			opens++
		case ')':
			closes++
		}
	}
	end := len(raw)
	for end > 0 {
		switch raw[end-1] {
		case '.', ',', ';', ':', '!', '?':
			end--
		case ')':
			if closes > opens {
				closes--
				end--
			} else {
				return raw[:end]
			}
		default:
			return raw[:end]
		}
	}
	return ""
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
	out := make([]groundedCitation, 0, len(in))
	type citeKey struct {
		url   string
		start int
		end   int
	}
	seen := make(map[citeKey]struct{}, len(in))
	for _, c := range in {
		k := citeKey{url: c.url, start: c.startIndex, end: c.endIndex}
		if _, dup := seen[k]; dup {
			continue
		}
		seen[k] = struct{}{}
		out = append(out, c)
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
		return applyResponsesUnaryCitations(resp, d, calls, catalog)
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
	for i := range cr.Choices {
		ch := cr.Choices[i]
		if ch.ChatNonStreamResponseChoice == nil || ch.Message == nil {
			continue
		}
		text := chatMessagePlainText(ch.Message)
		cites := d.extractGroundedCitationsCached(text, catalog)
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

func chatStreamChunkNeedsCatalog(cr *schemas.BifrostChatResponse, isFinal bool) (hasTerminal, hasPreExisting bool) {
	if len(cr.SearchResults) > 0 || len(cr.Videos) > 0 || len(cr.Citations) > 0 {
		hasPreExisting = true
	}
	for i := range cr.Choices {
		ch := cr.Choices[i]
		if ch.ChatStreamResponseChoice == nil {
			continue
		}
		if ch.Delta != nil && len(ch.Delta.Annotations) > 0 {
			hasPreExisting = true
		}
		if isTerminalChatStreamChoice(ch.FinishReason, isFinal) {
			hasTerminal = true
		}
	}
	return hasTerminal, hasPreExisting
}

func collectChatStreamText(cr *schemas.BifrostChatResponse, d *attemptDecision) {
	for i := range cr.Choices {
		ch := cr.Choices[i]
		if ch.ChatStreamResponseChoice != nil && ch.Delta != nil && ch.Delta.Content != nil && *ch.Delta.Content != "" {
			d.appendStreamText(ch.Index, *ch.Delta.Content)
		}
	}
}

func applyChatStreamCitations(resp *schemas.BifrostResponse, d *attemptDecision, isFinal bool) *schemas.BifrostResponse {
	cr := resp.ChatResponse
	if cr == nil {
		return resp
	}
	collectChatStreamText(cr, d)

	hasTerminal, hasPreExisting := chatStreamChunkNeedsCatalog(cr, isFinal)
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

	var clonedChoices []schemas.BifrostResponseChoice
	for i := range cr.Choices {
		next, changed := applyChatStreamChoiceCitations(cr.Choices[i], d, catalog, isFinal)
		if !changed {
			continue
		}
		if clonedChoices == nil {
			clonedChoices = slices.Clone(cr.Choices)
		}
		clonedChoices[i] = next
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

func applyChatStreamChoiceCitations(
	ch schemas.BifrostResponseChoice,
	d *attemptDecision,
	catalog map[string]SearchResult,
	isFinal bool,
) (schemas.BifrostResponseChoice, bool) {
	if ch.ChatStreamResponseChoice == nil || !isTerminalChatStreamChoice(ch.FinishReason, isFinal) {
		return ch, false
	}
	fullText := d.streamTextFor(ch.Index)
	if fullText == "" || !d.markStreamChoiceEmitted(ch.Index) {
		return ch, false
	}
	cites := d.extractGroundedCitationsCached(fullText, catalog)
	if len(cites) == 0 {
		return ch, false
	}
	sc := *ch.ChatStreamResponseChoice
	var dl schemas.ChatStreamResponseChoiceDelta
	if ch.Delta != nil {
		dl = *ch.Delta
	}
	dl.Annotations = appendChatAnnotations(dl.Annotations, cites)
	sc.Delta = &dl
	ch.ChatStreamResponseChoice = &sc
	return ch, true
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
	if len(msg.Content.ContentBlocks) == 0 {
		return ""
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
		url   string
		start int
		end   int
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
				StartIndex: c.startIndex,
				EndIndex:   c.endIndex,
				Title:      c.title,
				URL:        new(c.url),
			},
		})
	}
	return out
}

func applyResponsesUnaryCitations(
	resp *schemas.BifrostResponse,
	d *attemptDecision,
	calls []executedSearchCall,
	catalog map[string]SearchResult,
) *schemas.BifrostResponse {
	rr, changed := enrichResponsesObject(resp.ResponsesResponse, d, calls, catalog, false)
	if !changed {
		return resp
	}
	out := *resp
	out.ResponsesResponse = rr
	return &out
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
	switch ev.Type {
	case schemas.ResponsesStreamResponseTypeContentPartDone:
		if ev.Part == nil {
			return resp
		}
		partCopy, changed := enrichResponsesContentBlock(*ev.Part, d, catalog)
		if !changed {
			return resp
		}
		out := *resp
		evCopy := *ev
		evCopy.Part = &partCopy
		evCopy.ExtraFields.RawResponse = nil
		out.ResponsesStreamResponse = &evCopy
		return &out
	case schemas.ResponsesStreamResponseTypeOutputItemDone:
		if ev.Item == nil {
			return resp
		}
		itemCopy, changed := enrichResponsesMessage(*ev.Item, d, catalog)
		if !changed {
			return resp
		}
		out := *resp
		evCopy := *ev
		evCopy.Item = &itemCopy
		evCopy.ExtraFields.RawResponse = nil
		out.ResponsesStreamResponse = &evCopy
		return &out
	case schemas.ResponsesStreamResponseTypeCompleted:
		if ev.Response == nil {
			return resp
		}
		// Bifrost PostLLMHook transforms chunks 1-to-1, so streaming Responses
		// appends synthetic web_search_call items to response.completed without
		// shifting already-streamed output_index values.
		rr, changed := enrichResponsesObject(ev.Response, d, calls, catalog, true)
		if !changed {
			return resp
		}
		out := *resp
		evCopy := *ev
		evCopy.Response = rr
		evCopy.ExtraFields.RawResponse = nil
		out.ResponsesStreamResponse = &evCopy
		return &out
	default:
		return resp
	}
}

func enrichResponsesObject(
	rr *schemas.BifrostResponsesResponse,
	d *attemptDecision,
	calls []executedSearchCall,
	catalog map[string]SearchResult,
	appendSynthetic bool,
) (*schemas.BifrostResponsesResponse, bool) {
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
		enriched, itemChanged := enrichResponsesMessage(output[i], d, catalog)
		if itemChanged {
			output[i] = enriched
			changed = true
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
		status := c.status
		if status == "" {
			status = "completed"
		}
		action := &schemas.ResponsesWebSearchToolCallAction{
			Type:    "search",
			Query:   new(c.query),
			Queries: []string{c.query},
		}
		if includeSources && len(c.results) > 0 {
			sources := make([]schemas.ResponsesWebSearchToolCallActionSearchSource, 0, len(c.results))
			for _, r := range c.results {
				src := schemas.ResponsesWebSearchToolCallActionSearchSource{
					Type:  "url",
					URL:   r.URL,
					Title: new(citationTitle(r)),
				}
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
		callID := id
		items = append(items, schemas.ResponsesMessage{
			ID:     new(id),
			Type:   new(schemas.ResponsesMessageTypeWebSearchCall),
			Status: new(status),
			ResponsesToolMessage: &schemas.ResponsesToolMessage{
				CallID: new(callID),
				Action: &schemas.ResponsesToolMessageActionStruct{
					ResponsesWebSearchToolCallAction: action,
				},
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

func enrichResponsesContentBlock(
	block schemas.ResponsesMessageContentBlock,
	d *attemptDecision,
	catalog map[string]SearchResult,
) (schemas.ResponsesMessageContentBlock, bool) {
	if block.Text == nil || *block.Text == "" {
		return block, false
	}
	if block.Type != "" && block.Type != schemas.ResponsesOutputMessageContentTypeText {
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

func appendResponsesAnnotations(
	existing []schemas.ResponsesOutputMessageContentTextAnnotation,
	cites []groundedCitation,
	includeCitedText bool,
) ([]schemas.ResponsesOutputMessageContentTextAnnotation, bool) {
	out := slices.Clone(existing)
	type annKey struct {
		url   string
		start int
		end   int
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
			Type:       annotationTypeURLCitation,
			URL:        new(c.url),
			Title:      new(c.title),
			StartIndex: new(c.startIndex),
			EndIndex:   new(c.endIndex),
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
// violates the active policy's allowed_domains / blocked_domains.
func filterNativeResponseCitations(
	resp *schemas.BifrostResponse,
	allowed []string,
	denyAll bool,
	blocked []string,
) *schemas.BifrostResponse {
	if resp == nil || (!denyAll && len(allowed) == 0 && len(blocked) == 0) {
		return resp
	}
	return filterResponseCitations(resp, func(raw string) bool {
		_, ok := sanitizeResultURL(raw, allowed, denyAll, blocked)
		return ok
	})
}

// filterResponseCitations strips url_citation annotations, search results,
// citations, and web_search_call sources whose URL does not satisfy allowURL,
// preserving non-URL annotations and clearing stale RawResponse when changed.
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
	default:
		return resp
	}
}

func filterChatResponseCitations(resp *schemas.BifrostResponse, allowURL func(string) bool) *schemas.BifrostResponse {
	cr := resp.ChatResponse
	changed := false
	choices := slices.Clone(cr.Choices)
	for i := range choices {
		ch := &choices[i]
		if ch.ChatNonStreamResponseChoice != nil && ch.Message != nil && ch.Message.ChatAssistantMessage != nil && len(ch.Message.Annotations) > 0 {
			filtered, dropped := filterChatAnnotationSlice(ch.Message.Annotations, allowURL)
			if dropped {
				ns := *ch.ChatNonStreamResponseChoice
				msg := *ch.Message
				am := *msg.ChatAssistantMessage
				am.Annotations = filtered
				msg.ChatAssistantMessage = &am
				ns.Message = &msg
				ch.ChatNonStreamResponseChoice = &ns
				changed = true
			}
		}
		if ch.ChatStreamResponseChoice != nil && ch.Delta != nil && len(ch.Delta.Annotations) > 0 {
			filtered, dropped := filterChatAnnotationSlice(ch.Delta.Annotations, allowURL)
			if dropped {
				sc := *ch.ChatStreamResponseChoice
				dl := *ch.Delta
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
	crCopy.Choices = choices
	crCopy.SearchResults = searchResults
	crCopy.Videos = videos
	crCopy.Citations = citations
	crCopy.ExtraFields.RawResponse = nil
	out.ChatResponse = &crCopy
	return &out
}

func filterResponsesStreamCitations(resp *schemas.BifrostResponse, allowURL func(string) bool) *schemas.BifrostResponse {
	ev := resp.ResponsesStreamResponse
	changed := false
	evCopy := *ev
	if ev.Annotation != nil && ev.Annotation.Type == annotationTypeURLCitation &&
		(ev.Annotation.URL == nil || !allowURL(*ev.Annotation.URL)) {
		evCopy.Annotation = nil
		changed = true
	}
	if ev.Part != nil {
		p, pChanged := filterResponsesBlockCitations(*ev.Part, allowURL)
		if pChanged {
			evCopy.Part = &p
			changed = true
		}
	}
	if ev.Item != nil {
		it, iChanged := filterResponsesMessageCitations(*ev.Item, allowURL)
		if iChanged {
			evCopy.Item = &it
			changed = true
		}
	}
	if ev.Response != nil {
		rr, rChanged := filterResponsesObjectCitations(ev.Response, allowURL)
		if rChanged {
			evCopy.Response = rr
			changed = true
		}
	}
	if sr, dropped := filterSchemaSearchResults(ev.SearchResults, allowURL); dropped {
		evCopy.SearchResults = sr
		changed = true
	}
	if vs, dropped := filterSchemaVideoResults(ev.Videos, allowURL); dropped {
		evCopy.Videos = vs
		changed = true
	}
	if cs, dropped := filterStringURLSlice(ev.Citations, allowURL); dropped {
		evCopy.Citations = cs
		changed = true
	}
	if !changed {
		return resp
	}
	out := *resp
	evCopy.ExtraFields.RawResponse = nil
	out.ResponsesStreamResponse = &evCopy
	return &out
}

func filterResponsesObjectCitations(
	rr *schemas.BifrostResponsesResponse,
	allowURL func(string) bool,
) (*schemas.BifrostResponsesResponse, bool) {
	changed := false
	output := slices.Clone(rr.Output)
	for i := range output {
		m, mChanged := filterResponsesMessageCitations(output[i], allowURL)
		if mChanged {
			output[i] = m
			changed = true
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
	cp.Output = output
	cp.SearchResults = searchResults
	cp.Videos = videos
	cp.Citations = citations
	cp.ProviderExtraFields = extraFields
	cp.ExtraFields.RawResponse = nil
	return &cp, true
}

// opaqueSearchProviderExtraKeys lists ProviderExtraFields keys that carry raw
// provider-native candidates, search steps, or rendered suggestion HTML whose
// embedded URLs cannot be verified against a domain or catalog filter.
var opaqueSearchProviderExtraKeys = []string{
	"additionalCandidates",
	"serverSideToolParts",
	"steps",
	"search_suggestions",
}

func filterResponsesProviderExtraFields(
	extra map[string]any,
	allowURL func(string) bool,
) (map[string]any, bool) {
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
		filtered, dropKey, changed := filterGeminiURLContextMetadataValue(ucm, allowURL)
		if changed {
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
	sawList := false
	remaining := 0
	for _, key := range []string{"urlMetadata", "url_metadata"} {
		entriesRaw, ok := obj[key]
		if !ok || entriesRaw == nil {
			continue
		}
		sawList = true
		kept, invalid, listChanged := filterGeminiURLMetadataList(entriesRaw, allowURL)
		if invalid {
			return nil, true, true
		}
		if listChanged {
			changed = true
		}
		if len(kept) == 0 {
			delete(obj, key)
			continue
		}
		obj[key] = kept
		remaining += len(kept)
	}
	if !sawList {
		return nil, true, true
	}
	if !changed {
		return val, false, false
	}
	if remaining == 0 {
		return nil, true, true
	}
	return obj, false, true
}

func filterGeminiURLMetadataList(entriesRaw any, allowURL func(string) bool) (kept []any, invalid, changed bool) {
	entries, ok := entriesRaw.([]any)
	if !ok {
		return nil, true, true
	}
	kept = make([]any, 0, len(entries))
	for _, item := range entries {
		m, ok := item.(map[string]any)
		if !ok || !geminiURLMetadataEntryAllowed(m, allowURL) {
			changed = true
			continue
		}
		kept = append(kept, m)
	}
	if len(kept) != len(entries) {
		changed = true
	}
	return kept, false, changed
}

func geminiURLMetadataEntryAllowed(m map[string]any, allowURL func(string) bool) bool {
	hasURL := false
	for k, v := range m {
		switch k {
		case "retrievedUrl", "retrieved_url":
			s, ok := v.(string)
			if !ok {
				return false
			}
			trimmed := strings.TrimSpace(s)
			if trimmed == "" || !allowURL(trimmed) {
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

func filterResponsesMessageCitations(msg schemas.ResponsesMessage, allowURL func(string) bool) (schemas.ResponsesMessage, bool) {
	changed := false
	if msg.Content != nil && len(msg.Content.ContentBlocks) > 0 {
		blocks := slices.Clone(msg.Content.ContentBlocks)
		for i := range blocks {
			b, bChanged := filterResponsesBlockCitations(blocks[i], allowURL)
			if bChanged {
				blocks[i] = b
				changed = true
			}
		}
		if changed {
			content := *msg.Content
			content.ContentBlocks = blocks
			msg.Content = &content
		}
	}
	if tm, tmChanged := filterResponsesToolMessage(msg, allowURL); tmChanged {
		msg.ResponsesToolMessage = tm
		changed = true
	}
	if len(msg.ProviderNativeParts) > 0 {
		msg.ProviderNativeParts = nil
		changed = true
	}
	if changed && msg.IsVerbatimItem() {
		msg = msg.WithoutPreservedBytes()
	}
	return msg, changed
}

func filterResponsesToolMessage(
	msg schemas.ResponsesMessage,
	allowURL func(string) bool,
) (*schemas.ResponsesToolMessage, bool) {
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
	hasAllowed := false
	for _, rawURL := range webFetchCandidateURLs(msg) {
		u := strings.TrimSpace(rawURL)
		if u == "" {
			continue
		}
		if !allowURL(u) {
			return true
		}
		hasAllowed = true
	}
	return msg.Document != nil && !hasAllowed
}

func webFetchCandidateURLs(msg schemas.ResponsesMessage) []string {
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
	return urls
}

func filterResponsesToolActionURLs(
	action *schemas.ResponsesToolMessageActionStruct,
	allowURL func(string) bool,
) (*schemas.ResponsesToolMessageActionStruct, bool) {
	if action == nil {
		return nil, false
	}
	act := *action
	changed := false
	if act.ResponsesWebSearchToolCallAction != nil {
		wsAct, wsChanged := filterWebSearchActionURLs(act.ResponsesWebSearchToolCallAction, allowURL)
		if wsChanged {
			act.ResponsesWebSearchToolCallAction = wsAct
			changed = true
		}
	}
	if act.ResponsesWebFetchToolCallAction != nil &&
		act.ResponsesWebFetchToolCallAction.URL != "" &&
		!allowURL(act.ResponsesWebFetchToolCallAction.URL) {
		wfAct := *act.ResponsesWebFetchToolCallAction
		wfAct.URL = ""
		act.ResponsesWebFetchToolCallAction = &wfAct
		changed = true
	}
	if !changed {
		return action, false
	}
	return &act, true
}

func filterWebSearchActionURLs(
	ws *schemas.ResponsesWebSearchToolCallAction,
	allowURL func(string) bool,
) (*schemas.ResponsesWebSearchToolCallAction, bool) {
	wsAct := *ws
	changed := false
	if wsAct.URL != nil && strings.TrimSpace(*wsAct.URL) != "" && !allowURL(*wsAct.URL) {
		wsAct.URL = nil
		changed = true
	}
	if len(wsAct.Sources) > 0 {
		orig := wsAct.Sources
		kept := make([]schemas.ResponsesWebSearchToolCallActionSearchSource, 0, len(orig))
		srcChanged := false
		for _, s := range orig {
			if s.URL == "" || !allowURL(s.URL) {
				srcChanged = true
				continue
			}
			if s.ImageURL != nil && strings.TrimSpace(*s.ImageURL) != "" && !allowURL(*s.ImageURL) {
				s.ImageURL = nil
				srcChanged = true
			}
			kept = append(kept, s)
		}
		if srcChanged {
			wsAct.Sources = kept
			changed = true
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
			v.ThumbnailURL = nil
			changed = true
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
