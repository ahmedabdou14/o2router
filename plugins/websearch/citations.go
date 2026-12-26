package websearch

import (
	"cmp"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/maximhq/bifrost/core/schemas"
	"golang.org/x/net/idna"
)

const (
	annotationTypeURLCitation = "url_citation"
	maxStreamCitationBytes    = 256 << 10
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

type byteSpan struct {
	start int
	end   int
}

func canonicalCitationURL(raw string) string {
	cleaned := strings.TrimSpace(stripControlAndBidi(raw))
	if cleaned == "" {
		return ""
	}
	u, err := url.Parse(cleaned)
	if err != nil {
		return ""
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return ""
	}
	host := u.Hostname()
	if host == "" {
		return ""
	}
	asciiHost, err := idna.Lookup.ToASCII(strings.TrimSuffix(strings.ToLower(host), "."))
	if err != nil || asciiHost == "" {
		return ""
	}
	port := u.Port()
	if (scheme == "http" && port == "80") || (scheme == "https" && port == "443") {
		port = ""
	}
	u.Scheme = scheme
	u.User = nil
	if port != "" {
		u.Host = asciiHost + ":" + port
	} else {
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

// extractGroundedCitations finds inline markdown links and bare URLs in text
// whose targets match the attempt's sanitized gateway search catalog.
// Offsets are UTF-8 byte indices, matching Bifrost's Anthropic and Gemini adapters.
func extractGroundedCitations(text string, catalog map[string]SearchResult) []groundedCitation {
	if text == "" || len(catalog) == 0 {
		return nil
	}
	var out []groundedCitation
	var covered []byteSpan

	// Pass 1: inline markdown links [label](url) or [label](url "title").
	// Markdown images ![alt](url) are marked covered so Pass 2 does not cite their URL.
	for i := 0; i < len(text); {
		if text[i] != '[' {
			i++
			continue
		}
		matchEnd, rawURL, ok := parseMarkdownLinkAt(text, i)
		if !ok {
			i++
			continue
		}
		covered = append(covered, byteSpan{start: i, end: matchEnd})
		if i == 0 || text[i-1] != '!' {
			if res, matched := lookupCatalogURL(rawURL, catalog); matched {
				out = append(out, groundedCitation{
					startIndex: i,
					endIndex:   matchEnd,
					url:        res.URL,
					title:      citationTitle(res),
					text:       text[i:matchEnd],
				})
			}
		}
		i = matchEnd
	}

	// Pass 2: bare http:// or https:// URLs outside markdown link spans.
	scanBareURLs(text, covered, catalog, &out)
	return dedupeGroundedCitations(out)
}

func parseMarkdownLinkAt(s string, start int) (end int, rawURL string, ok bool) {
	closeBracket := findClosingBracket(s, start+1)
	if closeBracket < 0 || closeBracket+1 >= len(s) || s[closeBracket+1] != '(' {
		return 0, "", false
	}
	closeParen := findClosingParen(s, closeBracket+2)
	if closeParen < 0 {
		return 0, "", false
	}
	dest := strings.TrimSpace(s[closeBracket+2 : closeParen])
	if dest == "" {
		return 0, "", false
	}
	if strings.HasPrefix(dest, "<") {
		if gt := strings.IndexByte(dest, '>'); gt > 1 {
			dest = dest[1:gt]
		} else {
			return 0, "", false
		}
	} else if sp := strings.IndexAny(dest, " \t"); sp > 0 {
		dest = dest[:sp]
	}
	if !hasHTTPSchemePrefix(dest) {
		return 0, "", false
	}
	return closeParen + 1, dest, true
}

func findClosingBracket(s string, from int) int {
	for i := from; i < len(s); i++ {
		switch s[i] {
		case '\\':
			i++
		case '\n', '\r', '[':
			return -1
		case ']':
			if i == from {
				return -1
			}
			return i
		}
	}
	return -1
}

func findClosingParen(s string, from int) int {
	depth := 0
	for i := from; i < len(s); i++ {
		switch s[i] {
		case '\n', '\r':
			return -1
		case '(':
			depth++
		case ')':
			if depth == 0 {
				return i
			}
			depth--
		}
	}
	return -1
}

func scanBareURLs(text string, covered []byteSpan, catalog map[string]SearchResult, out *[]groundedCitation) {
	pos := 0
	for _, span := range covered {
		if span.start > pos {
			scanBareURLSegment(text, pos, span.start, catalog, out)
		}
		if span.end > pos {
			pos = span.end
		}
	}
	if pos < len(text) {
		scanBareURLSegment(text, pos, len(text), catalog, out)
	}
}

func scanBareURLSegment(text string, segStart, segEnd int, catalog map[string]SearchResult, out *[]groundedCitation) {
	seg := text[segStart:segEnd]
	for i := 0; i < len(seg); {
		rel := nextHTTPIndex(seg[i:])
		if rel < 0 {
			return
		}
		urlStart := i + rel
		urlEnd := scanURLTokenEnd(seg, urlStart)
		raw := trimBareURLTail(seg[urlStart:urlEnd])
		if raw != "" {
			if res, matched := lookupCatalogURL(raw, catalog); matched {
				absStart := segStart + urlStart
				absEnd := absStart + len(raw)
				*out = append(*out, groundedCitation{
					startIndex: absStart,
					endIndex:   absEnd,
					url:        res.URL,
					title:      citationTitle(res),
					text:       text[absStart:absEnd],
				})
			}
		}
		i = max(urlEnd, urlStart+1)
	}
}

func nextHTTPIndex(s string) int {
	iHTTPS := strings.Index(s, "https://")
	iHTTP := strings.Index(s, "http://")
	switch {
	case iHTTPS < 0:
		return iHTTP
	case iHTTP < 0:
		return iHTTPS
	default:
		return min(iHTTPS, iHTTP)
	}
}

func scanURLTokenEnd(s string, start int) int {
	i := start
	for i < len(s) {
		r, size := utf8.DecodeRuneInString(s[i:])
		if r <= 0x20 || strings.ContainsRune(`<>\"'[]{}`+"`", r) {
			break
		}
		i += size
	}
	return i
}

func trimBareURLTail(raw string) string {
	for len(raw) > 0 {
		last := raw[len(raw)-1]
		switch last {
		case '.', ',', ';', ':', '!', '?':
			raw = raw[:len(raw)-1]
		case ')':
			if strings.Count(raw, "(") < strings.Count(raw, ")") {
				raw = raw[:len(raw)-1]
			} else {
				return raw
			}
		default:
			return raw
		}
	}
	return raw
}

func hasHTTPSchemePrefix(s string) bool {
	if len(s) < 7 {
		return false
	}
	return strings.EqualFold(s[:7], "http://") || (len(s) >= 8 && strings.EqualFold(s[:8], "https://"))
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
	calls, catalog := d.snapshotSearchExecution()
	if len(calls) == 0 {
		return resp
	}
	switch {
	case resp.ChatResponse != nil && isStream:
		return applyChatStreamCitations(resp, d, catalog, isFinal)
	case resp.ChatResponse != nil:
		return applyChatUnaryCitations(resp, catalog)
	case resp.ResponsesResponse != nil:
		return applyResponsesUnaryCitations(resp, calls, catalog, d.clientOpts)
	case resp.ResponsesStreamResponse != nil:
		return applyResponsesStreamCitations(resp, calls, catalog, d.clientOpts)
	default:
		return resp
	}
}

func applyChatUnaryCitations(resp *schemas.BifrostResponse, catalog map[string]SearchResult) *schemas.BifrostResponse {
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
		cites := extractGroundedCitations(text, catalog)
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

func applyChatStreamCitations(resp *schemas.BifrostResponse, d *attemptDecision, catalog map[string]SearchResult, isFinal bool) *schemas.BifrostResponse {
	cr := resp.ChatResponse
	if cr == nil || len(cr.Choices) == 0 {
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
	if ch.ChatStreamResponseChoice == nil {
		return ch, false
	}
	if ch.Delta != nil && ch.Delta.Content != nil && *ch.Delta.Content != "" {
		d.appendStreamText(ch.Index, *ch.Delta.Content)
	}
	if !isTerminalChatStreamChoice(ch.FinishReason, isFinal) {
		return ch, false
	}
	fullText := d.streamTextFor(ch.Index)
	if fullText == "" || !d.markStreamChoiceEmitted(ch.Index) {
		return ch, false
	}
	cites := extractGroundedCitations(fullText, catalog)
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
	calls []executedSearchCall,
	catalog map[string]SearchResult,
	opts clientSearchOptions,
) *schemas.BifrostResponse {
	rr, changed := enrichResponsesObject(resp.ResponsesResponse, calls, catalog, opts)
	if !changed {
		return resp
	}
	out := *resp
	out.ResponsesResponse = rr
	return &out
}

func applyResponsesStreamCitations(
	resp *schemas.BifrostResponse,
	calls []executedSearchCall,
	catalog map[string]SearchResult,
	opts clientSearchOptions,
) *schemas.BifrostResponse {
	ev := resp.ResponsesStreamResponse
	if ev == nil {
		return resp
	}
	switch ev.Type {
	case schemas.ResponsesStreamResponseTypeContentPartDone:
		if ev.Part == nil {
			return resp
		}
		partCopy, changed := enrichResponsesContentBlock(*ev.Part, catalog, opts.wire)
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
		itemCopy, changed := enrichResponsesMessage(*ev.Item, catalog, opts.wire)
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
		rr, changed := enrichResponsesObject(ev.Response, calls, catalog, opts)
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
	calls []executedSearchCall,
	catalog map[string]SearchResult,
	opts clientSearchOptions,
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

	wsItems := buildWebSearchCallItems(calls, opts.includeSources, existingIDs)
	output := slices.Clone(rr.Output)
	changed := len(wsItems) > 0
	for i := range output {
		enriched, itemChanged := enrichResponsesMessage(output[i], catalog, opts.wire)
		if itemChanged {
			output[i] = enriched
			changed = true
		}
	}
	if !changed {
		return rr, false
	}
	if len(wsItems) > 0 {
		output = append(wsItems, output...)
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

func enrichResponsesMessage(msg schemas.ResponsesMessage, catalog map[string]SearchResult, wire wireProtocol) (schemas.ResponsesMessage, bool) {
	if msg.Content == nil || len(msg.Content.ContentBlocks) == 0 {
		return msg, false
	}
	var blocks []schemas.ResponsesMessageContentBlock
	for i := range msg.Content.ContentBlocks {
		b, changed := enrichResponsesContentBlock(msg.Content.ContentBlocks[i], catalog, wire)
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
	catalog map[string]SearchResult,
	wire wireProtocol,
) (schemas.ResponsesMessageContentBlock, bool) {
	if block.Text == nil || *block.Text == "" {
		return block, false
	}
	if block.Type != "" && block.Type != schemas.ResponsesOutputMessageContentTypeText {
		return block, false
	}
	cites := extractGroundedCitations(*block.Text, catalog)
	if len(cites) == 0 {
		return block, false
	}
	var textMeta schemas.ResponsesOutputMessageContentText
	if block.ResponsesOutputMessageContentText != nil {
		textMeta = *block.ResponsesOutputMessageContentText
	}
	next, added := appendResponsesAnnotations(textMeta.Annotations, cites, wire != wireOpenAI)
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
	switch {
	case resp.ChatResponse != nil:
		return filterChatNativeCitations(resp, allowed, denyAll, blocked)
	case resp.ResponsesResponse != nil:
		rr, changed := filterResponsesObjectCitations(resp.ResponsesResponse, allowed, denyAll, blocked)
		if !changed {
			return resp
		}
		out := *resp
		out.ResponsesResponse = rr
		return &out
	case resp.ResponsesStreamResponse != nil:
		return filterResponsesStreamNativeCitations(resp, allowed, denyAll, blocked)
	default:
		return resp
	}
}

func citationURLAllowed(raw string, allowed []string, denyAll bool, blocked []string) bool {
	_, ok := sanitizeResultURL(raw, allowed, denyAll, blocked)
	return ok
}

func filterChatNativeCitations(resp *schemas.BifrostResponse, allowed []string, denyAll bool, blocked []string) *schemas.BifrostResponse {
	cr := resp.ChatResponse
	changed := false
	choices := slices.Clone(cr.Choices)
	for i := range choices {
		ch := &choices[i]
		if ch.ChatNonStreamResponseChoice != nil && ch.Message != nil && ch.Message.ChatAssistantMessage != nil && len(ch.Message.Annotations) > 0 {
			filtered, dropped := filterChatAnnotationSlice(ch.Message.Annotations, allowed, denyAll, blocked)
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
			filtered, dropped := filterChatAnnotationSlice(ch.Delta.Annotations, allowed, denyAll, blocked)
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
	searchResults, srDropped := filterSchemaSearchResults(cr.SearchResults, allowed, denyAll, blocked)
	citations, cDropped := filterStringURLSlice(cr.Citations, allowed, denyAll, blocked)
	if !changed && !srDropped && !cDropped {
		return resp
	}
	out := *resp
	crCopy := *cr
	crCopy.Choices = choices
	crCopy.SearchResults = searchResults
	crCopy.Citations = citations
	crCopy.ExtraFields.RawResponse = nil
	out.ChatResponse = &crCopy
	return &out
}

func filterResponsesStreamNativeCitations(resp *schemas.BifrostResponse, allowed []string, denyAll bool, blocked []string) *schemas.BifrostResponse {
	ev := resp.ResponsesStreamResponse
	changed := false
	evCopy := *ev
	if ev.Annotation != nil && ev.Annotation.Type == annotationTypeURLCitation && ev.Annotation.URL != nil &&
		!citationURLAllowed(*ev.Annotation.URL, allowed, denyAll, blocked) {
		evCopy.Annotation = nil
		changed = true
	}
	if ev.Part != nil {
		p, pChanged := filterResponsesBlockCitations(*ev.Part, allowed, denyAll, blocked)
		if pChanged {
			evCopy.Part = &p
			changed = true
		}
	}
	if ev.Item != nil {
		it, iChanged := filterResponsesMessageCitations(*ev.Item, allowed, denyAll, blocked)
		if iChanged {
			evCopy.Item = &it
			changed = true
		}
	}
	if ev.Response != nil {
		rr, rChanged := filterResponsesObjectCitations(ev.Response, allowed, denyAll, blocked)
		if rChanged {
			evCopy.Response = rr
			changed = true
		}
	}
	if sr, dropped := filterSchemaSearchResults(ev.SearchResults, allowed, denyAll, blocked); dropped {
		evCopy.SearchResults = sr
		changed = true
	}
	if cs, dropped := filterStringURLSlice(ev.Citations, allowed, denyAll, blocked); dropped {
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
	allowed []string,
	denyAll bool,
	blocked []string,
) (*schemas.BifrostResponsesResponse, bool) {
	changed := false
	output := slices.Clone(rr.Output)
	for i := range output {
		m, mChanged := filterResponsesMessageCitations(output[i], allowed, denyAll, blocked)
		if mChanged {
			output[i] = m
			changed = true
		}
	}
	searchResults, srDropped := filterSchemaSearchResults(rr.SearchResults, allowed, denyAll, blocked)
	citations, cDropped := filterStringURLSlice(rr.Citations, allowed, denyAll, blocked)
	if !changed && !srDropped && !cDropped {
		return rr, false
	}
	cp := *rr
	cp.Output = output
	cp.SearchResults = searchResults
	cp.Citations = citations
	cp.ExtraFields.RawResponse = nil
	return &cp, true
}

func filterResponsesMessageCitations(msg schemas.ResponsesMessage, allowed []string, denyAll bool, blocked []string) (schemas.ResponsesMessage, bool) {
	changed := false
	if msg.Content != nil && len(msg.Content.ContentBlocks) > 0 {
		blocks := slices.Clone(msg.Content.ContentBlocks)
		for i := range blocks {
			b, bChanged := filterResponsesBlockCitations(blocks[i], allowed, denyAll, blocked)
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
	if msg.ResponsesToolMessage != nil && msg.Action != nil &&
		msg.Action.ResponsesWebSearchToolCallAction != nil &&
		len(msg.Action.ResponsesWebSearchToolCallAction.Sources) > 0 {
		orig := msg.Action.ResponsesWebSearchToolCallAction.Sources
		kept := make([]schemas.ResponsesWebSearchToolCallActionSearchSource, 0, len(orig))
		for _, s := range orig {
			if s.URL == "" || citationURLAllowed(s.URL, allowed, denyAll, blocked) {
				kept = append(kept, s)
			}
		}
		if len(kept) != len(orig) {
			tm := *msg.ResponsesToolMessage
			act := *tm.Action
			wsAct := *act.ResponsesWebSearchToolCallAction
			wsAct.Sources = kept
			act.ResponsesWebSearchToolCallAction = &wsAct
			tm.Action = &act
			msg.ResponsesToolMessage = &tm
			changed = true
		}
	}
	return msg, changed
}

func filterResponsesBlockCitations(b schemas.ResponsesMessageContentBlock, allowed []string, denyAll bool, blocked []string) (schemas.ResponsesMessageContentBlock, bool) {
	if b.ResponsesOutputMessageContentText == nil || len(b.Annotations) == 0 {
		return b, false
	}
	kept := make([]schemas.ResponsesOutputMessageContentTextAnnotation, 0, len(b.Annotations))
	for _, a := range b.Annotations {
		if a.Type == annotationTypeURLCitation && a.URL != nil && !citationURLAllowed(*a.URL, allowed, denyAll, blocked) {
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

func filterChatAnnotationSlice(anns []schemas.ChatAssistantMessageAnnotation, allowed []string, denyAll bool, blocked []string) ([]schemas.ChatAssistantMessageAnnotation, bool) {
	kept := make([]schemas.ChatAssistantMessageAnnotation, 0, len(anns))
	for _, a := range anns {
		if a.Type == annotationTypeURLCitation && a.URLCitation.URL != nil &&
			!citationURLAllowed(*a.URLCitation.URL, allowed, denyAll, blocked) {
			continue
		}
		kept = append(kept, a)
	}
	return kept, len(kept) != len(anns)
}

func filterSchemaSearchResults(in []schemas.SearchResult, allowed []string, denyAll bool, blocked []string) ([]schemas.SearchResult, bool) {
	if len(in) == 0 {
		return in, false
	}
	kept := make([]schemas.SearchResult, 0, len(in))
	for _, r := range in {
		if r.URL == "" || citationURLAllowed(r.URL, allowed, denyAll, blocked) {
			kept = append(kept, r)
		}
	}
	return kept, len(kept) != len(in)
}

func filterStringURLSlice(in, allowed []string, denyAll bool, blocked []string) ([]string, bool) {
	if len(in) == 0 {
		return in, false
	}
	kept := make([]string, 0, len(in))
	for _, u := range in {
		if citationURLAllowed(u, allowed, denyAll, blocked) {
			kept = append(kept, u)
		}
	}
	return kept, len(kept) != len(in)
}
