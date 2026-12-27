package pii

import (
	"bytes"
	"context"
	"encoding/json"
	"maps"
	"reflect"
	"regexp"
	"slices"
	"strings"

	"github.com/maximhq/bifrost/core/schemas"
)

// outputView is every client-facing part of a response as it serializes, so
// inspection covers fields the Go types keep outside their exported fields.
type outputView struct {
	Chat      *schemas.BifrostChatResponse            `json:"chat,omitempty"`
	Text      *schemas.BifrostTextCompletionResponse  `json:"text_completion,omitempty"`
	Responses *schemas.BifrostResponsesResponse       `json:"responses,omitempty"`
	Event     *schemas.BifrostResponsesStreamResponse `json:"event,omitempty"`
	Rerank    *schemas.BifrostRerankResponse          `json:"rerank,omitempty"`
	// Native holds provider fragments the types omit from JSON but Bifrost's
	// Gemini routes write to the caller.
	Native []json.RawMessage `json:"native,omitempty"`
}

// encodeOutput serializes what the caller will see of resp. Gateway metadata in
// ExtraFields is left out: Bifrost keeps writing it after the hooks ran.
func encodeOutput(resp *schemas.BifrostResponse) ([]byte, error) {
	var v outputView
	variants := 0
	if r := resp.ChatResponse; r != nil {
		c := *r
		c.ExtraFields = schemas.BifrostResponseExtraFields{}
		v.Chat = &c
		variants++
	}
	if r := resp.TextCompletionResponse; r != nil {
		c := *r
		c.ExtraFields = schemas.BifrostResponseExtraFields{}
		v.Text = &c
		variants++
	}
	if r := resp.ResponsesResponse; r != nil {
		c := *r
		c.ExtraFields = schemas.BifrostResponseExtraFields{}
		v.Responses, v.Native = &c, nativeParts(v.Native, c.Output)
		variants++
	}
	if r := resp.ResponsesStreamResponse; r != nil {
		c := *r
		c.ExtraFields = schemas.BifrostResponseExtraFields{}
		if c.Response != nil {
			inner := *c.Response
			inner.ExtraFields = schemas.BifrostResponseExtraFields{}
			c.Response = &inner
			v.Native = nativeParts(v.Native, inner.Output)
		}
		if c.Item != nil {
			v.Native = nativeParts(v.Native, []schemas.ResponsesMessage{*c.Item})
		}
		v.Event = &c
		variants++
	}
	if r := resp.RerankResponse; r != nil {
		c := *r
		c.ExtraFields = schemas.BifrostResponseExtraFields{}
		v.Rerank = &c
		variants++
	}
	if variants == 0 || variants != setVariants(resp) {
		return nil, errOutputUnsupported
	}
	return schemas.MarshalSorted(v)
}

// speaks reports whether resp holds a spoken answer, which nothing here can
// inspect.
func speaks(resp *schemas.BifrostResponse) bool {
	return resp.ChatResponse != nil && slices.ContainsFunc(resp.ChatResponse.Choices, func(c schemas.BifrostResponseChoice) bool {
		if c.ChatStreamResponseChoice != nil && c.Delta != nil {
			return c.Delta.Audio != nil
		}
		return c.ChatNonStreamResponseChoice != nil && c.Message != nil && c.Message.ChatAssistantMessage != nil && c.Message.Audio != nil
	})
}

// unparsed reports whether the provider's own bytes are all that resp holds, as with
// a Bedrock text completion stream.
func unparsed(resp *schemas.BifrostResponse) bool {
	r := resp.TextCompletionResponse
	return r != nil && len(r.Choices) == 0 && r.Usage == nil && r.ExtraFields.RawResponse != nil
}

// rawEvent returns the provider's own bytes of a stream event when they can hold
// text that its typed form lacks. Bifrost has no form for some events, and it opens
// a resumed Interactions stream with events that carry the first frame only as bytes.
func rawEvent(resp *schemas.BifrostResponse) (string, bool) {
	e := resp.ResponsesStreamResponse
	if e == nil || deltaText(e) != nil {
		return "", false
	}
	switch e.Type {
	case "", schemas.ResponsesStreamResponseTypeInteractionEvent:
	case schemas.ResponsesStreamResponseTypeCompleted, schemas.ResponsesStreamResponseTypeIncomplete, schemas.ResponsesStreamResponseTypeFailed:
		return "", false // repeats the whole answer, and the caller's input
	default:
		if e.ExtraFields.RawResponseFormat != schemas.RawResponseFormatGeminiInteractionsStreamEvent {
			return "", false
		}
	}
	raw, ok := e.ExtraFields.RawResponse.(string)
	return raw, ok
}

// detectRaw counts what the raw event of resp, one or more JSON frames, holds. Other
// modes drop those bytes.
func (p *Plugin) detectRaw(ctx context.Context, holder *maskingHolder, resp *schemas.BifrostResponse) error {
	raw, ok := rawEvent(resp)
	if !ok || p.output.enforces() {
		return nil
	}
	var texts []string
	d := json.NewDecoder(strings.NewReader(raw))
	d.UseNumber()
	for d.More() {
		var v any
		if err := d.Decode(&v); err != nil {
			return errOutputUnsupported
		}
		eachOutputText(v, scopeAny, "", func(s, _ string) { texts = append(texts, s) })
	}
	_, found, err := p.cleanTexts(ctx, holder.get(), texts)
	if err != nil {
		return err
	}
	return p.reportFindings(&holder.release, found)
}

func setVariants(resp *schemas.BifrostResponse) int {
	n := 0
	for _, f := range reflect.ValueOf(resp).Elem().Fields() {
		if f.Kind() == reflect.Pointer && !f.IsNil() {
			n++
		}
	}
	return n
}

func nativeParts(out []json.RawMessage, items []schemas.ResponsesMessage) []json.RawMessage {
	for i := range items {
		if len(items[i].ProviderNativeParts) > 0 {
			out = append(out, items[i].ProviderNativeParts)
		}
	}
	return out
}

func decodeOutput(body []byte) (any, error) {
	d := json.NewDecoder(bytes.NewReader(body))
	d.UseNumber()
	var v any
	if err := d.Decode(&v); err != nil {
		return nil, err
	}
	return v, nil
}

func keySet(names string) map[string]bool {
	set := map[string]bool{}
	for name := range strings.FieldsSeq(names) {
		set[name] = true
	}
	return set
}

var (
	// metadataKeys name response fields whose strings the provider or gateway
	// sets: enumerations, and opaque blobs a pattern could only match by chance.
	metadataKeys = keySet(`object type role status model modelVersion
		finish_reason finishReason stop_reason stopReason system_fingerprint service_tier obfuscation
		signature thought_signature thoughtSignature encrypted_content encrypted_index b64_json partial_image_b64`)
	// echoKeys name the request settings a Responses object repeats to the caller
	// who sent them.
	echoKeys = keySet(`instructions tools tool_choice metadata prompt prompt_cache_key prompt_cache_retention
		safety_identifier user text reasoning include truncation conversation background store`)
	// textKeys name the fields that hold model text in any response format Bifrost
	// writes, and openKeys those that hold a JSON value a model or tool made up,
	// such as arguments sent as an object.
	textKeys = keySet(`text content thinking refusal reasoning reasoning_content summary
		arguments input args partial_json`)
	openKeys = keySet("arguments input args response attributes")
)

func isMetadataKey(k string) bool {
	return metadataKeys[k] || k == "id" || strings.HasSuffix(k, "_id") || strings.HasSuffix(k, "Id")
}

// outputScope says where a decoded value sits, so a Responses object's request
// echo is skipped there and nowhere else.
type outputScope int

const (
	scopeAny outputScope = iota
	scopeView
	scopeEvent
	scopeResponse
)

func (s outputScope) child(key string) outputScope {
	switch {
	case s == scopeView && key == "event":
		return scopeEvent
	case s == scopeView && key == "responses", s == scopeEvent && key == "response":
		return scopeResponse
	default:
		return scopeAny
	}
}

// eachOutputText passes visit every inspected string of a decoded response with
// the field that holds it. An object key that may hold data has no field. In an
// open value every key, string and number counts, whatever its name.
func eachOutputText(v any, scope outputScope, field string, visit func(s, field string)) {
	switch t := v.(type) {
	case string:
		if textKeys[field] || !isBlob(t) {
			visit(t, field)
		}
	case json.Number:
		if openKeys[field] {
			visit(string(t), field)
		}
	case []any:
		for _, e := range t {
			eachOutputText(e, scopeAny, field, visit)
		}
	case map[string]any:
		for k, e := range t {
			switch {
			case openKeys[field]:
				visit(k, "")
				eachOutputText(e, scopeAny, field, visit)
			default:
				encrypted := k == "data" && (t["type"] == "reasoning.encrypted" || t["type"] == "redacted_thinking")
				eachFieldText(k, e, scope, encrypted || isMetadataKey(k), visit)
			}
		}
	}
}

func eachFieldText(k string, v any, scope outputScope, metadata bool, visit func(s, field string)) {
	if scope == scopeResponse && echoKeys[k] {
		return
	}
	if !isFieldName(k) {
		visit(k, "")
	}
	if s, leaf := v.(string); leaf && metadata && isIdentifier(s) {
		return
	}
	if inner := scope.child(k); inner != scopeAny {
		eachOutputText(v, inner, "", visit)
		return
	}
	eachOutputText(v, scopeAny, k, visit)
}

// minBlobBytes is longer than any key or token that uses only base64 characters.
const minBlobBytes = 4096

var mediaType = regexp.MustCompile(`^data:[a-z]+/[a-z.+-]*[0-9]{0,4}[a-z.+-]*$`)

// isBlob reports whether s is encoded binary content, such as a generated image,
// that a pattern could only match by chance.
func isBlob(s string) bool {
	if len(s) < minBlobBytes {
		return false
	}
	if head, blob, ok := strings.Cut(s, ";base64,"); ok && mediaType.MatchString(head) {
		s = blob
	}
	return !strings.ContainsFunc(s, func(r rune) bool { return !isAlphanumeric(r) && !strings.ContainsRune("+/=", r) })
}

// isIdentifier reports whether s can be an enumeration, an ID or ciphertext, and
// not a sentence or an address.
func isIdentifier(s string) bool {
	return !strings.ContainsFunc(s, func(r rune) bool { return !isAlphanumeric(r) && !strings.ContainsRune("+/=_-.:|~", r) })
}

func isAlphanumeric(r rune) bool {
	return r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9'
}

// isFieldName reports whether k can only be a schema field. Any other key came
// from an open-ended object and may hold data.
func isFieldName(k string) bool {
	return len(k) < 24 && !strings.ContainsFunc(k, func(r rune) bool {
		return r != '_' && (r < 'a' || r > 'z') && (r < 'A' || r > 'Z')
	})
}

func outputTexts(body []byte) ([]string, error) {
	v, err := decodeOutput(body)
	if err != nil {
		return nil, err
	}
	var texts []string
	eachOutputText(v, scopeView, "", func(s, _ string) { texts = append(texts, s) })
	return texts, nil
}

// inspectFields cleans every text of resp except those in windowed, which the
// stream windows already cleaned.
func (p *Plugin) inspectFields(ctx context.Context, a *outputAttempt, r *outputRelease, m *Masking, resp *schemas.BifrostResponse, windowed map[string]bool) (*schemas.BifrostResponse, error) {
	body, err := encodeOutput(resp)
	if err != nil {
		return nil, err
	}
	texts, err := outputTexts(body)
	if err != nil {
		return nil, err
	}
	texts = slices.DeleteFunc(texts, func(s string) bool {
		_, seen := a.clean[hashString(s)]
		return seen || windowed[s]
	})
	if len(texts) == 0 {
		return resp, nil
	}
	clean, found, err := p.cleanTexts(ctx, m, texts)
	if err != nil {
		return nil, err
	}
	if !clean.empty() && p.output.mode == OutputRedact {
		out, err := redactFields(resp, clean)
		if err != nil {
			return nil, err
		}
		if out == nil {
			p.output.countEntities(r, found)
			return nil, detectedIn(found)
		}
		resp = out
	}
	if err := p.reportFindings(r, found); err != nil {
		return nil, err
	}
	for _, s := range texts {
		if p.output.enforces() {
			s = clean.rebuild(s)
		}
		a.clean[hashString(s)] = struct{}{}
	}
	return resp, nil
}

// redactFields rewrites resp, then serializes it again to prove the rewrite
// reached every field. It returns nil when one still holds sensitive data, as
// with items Bifrost keeps as raw bytes.
func redactFields(resp *schemas.BifrostResponse, clean cleanedTexts) (*schemas.BifrostResponse, error) {
	v, _ := rewriteStrings(reflect.ValueOf(resp), clean.rebuild)
	out, ok := reflect.TypeAssert[*schemas.BifrostResponse](v)
	if !ok {
		return nil, errOutputUnsupported
	}
	out = remapResponseCitations(resp, out, clean.edits)
	body, err := encodeOutput(out)
	if err != nil {
		return nil, err
	}
	texts, err := outputTexts(body)
	if err != nil {
		return nil, err
	}
	if slices.ContainsFunc(texts, func(s string) bool { return clean.rebuild(s) != s }) {
		return nil, nil
	}
	return out, nil
}

var rawMessageType = reflect.TypeFor[json.RawMessage]()

// rewriteStrings returns v with fn applied to every reachable string, copying
// only what changes: logging and tracing may still hold the original.
func rewriteStrings(v reflect.Value, fn func(string) string) (reflect.Value, bool) {
	switch v.Kind() {
	case reflect.String:
		if v.Type() == reflect.TypeFor[json.Number]() {
			return v, false
		}
		if s := fn(v.String()); s != v.String() {
			return reflect.ValueOf(s).Convert(v.Type()), true
		}
	case reflect.Pointer:
		if v.IsNil() {
			return v, false
		}
		if e, changed := rewriteStrings(v.Elem(), fn); changed {
			out := reflect.New(v.Type().Elem())
			out.Elem().Set(e)
			return out, true
		}
	case reflect.Interface:
		return rewriteInterface(v, fn)
	case reflect.Struct:
		return rewriteStruct(v, fn)
	case reflect.Slice:
		if v.Type() == rawMessageType {
			return rewriteRaw(v, fn)
		}
		return rewriteSlice(v, fn)
	case reflect.Map:
		return rewriteMap(v, fn)
	default:
	}
	return v, false
}

// rewriteInterface also replaces a number, since only an open value can hold text
// in its place.
func rewriteInterface(v reflect.Value, fn func(string) string) (reflect.Value, bool) {
	if v.IsNil() {
		return v, false
	}
	n, ok := numberText(v.Elem())
	if !ok {
		return rewriteStrings(v.Elem(), fn)
	}
	if s := fn(n); s != n && v.NumMethod() == 0 {
		return reflect.ValueOf(s), true
	}
	return v, false
}

// rewriteRaw applies fn to a raw JSON value: to the string or number it holds, or
// to the text of a whole document.
func rewriteRaw(v reflect.Value, fn func(string) string) (reflect.Value, bool) {
	text := string(v.Bytes())
	value, _ := decodeOutput(v.Bytes())
	switch value.(type) {
	case string, json.Number:
		out := walkJSON(value, fn)
		s, err := encodeJSON(out)
		return reflect.ValueOf(json.RawMessage(s)), out != value && err == nil
	}
	s := fn(text)
	return reflect.ValueOf(json.RawMessage(s)), s != text
}

// numberText returns the number v holds as it serializes.
func numberText(v reflect.Value) (string, bool) {
	if n, ok := reflect.TypeAssert[json.Number](v); ok {
		return n.String(), true
	}
	if !v.CanInt() && !v.CanUint() && !v.CanFloat() {
		return "", false
	}
	b, err := json.Marshal(v.Interface())
	return string(b), err == nil
}

func rewriteStruct(v reflect.Value, fn func(string) string) (reflect.Value, bool) {
	var out reflect.Value
	for i := range v.NumField() {
		if !v.Type().Field(i).IsExported() {
			continue
		}
		f, changed := rewriteStrings(v.Field(i), fn)
		if !changed {
			continue
		}
		if !out.IsValid() {
			out = reflect.New(v.Type()).Elem()
			out.Set(v)
		}
		out.Field(i).Set(f)
	}
	if !out.IsValid() {
		return v, false
	}
	return out, true
}

func rewriteSlice(v reflect.Value, fn func(string) string) (reflect.Value, bool) {
	if v.Type().Elem().Kind() == reflect.Uint8 {
		return v, false
	}
	var out reflect.Value
	for i := range v.Len() {
		e, changed := rewriteStrings(v.Index(i), fn)
		if !changed {
			continue
		}
		if !out.IsValid() {
			out = reflect.MakeSlice(v.Type(), v.Len(), v.Len())
			reflect.Copy(out, v)
		}
		out.Index(i).Set(e)
	}
	if !out.IsValid() {
		return v, false
	}
	return out, true
}

func rewriteMap(v reflect.Value, fn func(string) string) (reflect.Value, bool) {
	out, changed := reflect.MakeMapWithSize(v.Type(), v.Len()), false
	for iter := v.MapRange(); iter.Next(); {
		k, kc := rewriteStrings(iter.Key(), fn)
		e, ec := rewriteStrings(iter.Value(), fn)
		out.SetMapIndex(k, e)
		changed = changed || kc || ec
	}
	if !changed {
		return v, false
	}
	return out, true
}

// withoutRawOutput returns resp without the copies of the output that repeat it
// outside its text fields: the captured provider bodies, and log probabilities,
// which spell the text out one token at a time.
func withoutRawOutput(resp *schemas.BifrostResponse) *schemas.BifrostResponse {
	out := *resp
	if r := resp.ChatResponse; r != nil {
		c := *r
		dropRawBodies(&c.ExtraFields)
		c.Choices = withoutChoiceLogProbs(c.Choices)
		out.ChatResponse = &c
	}
	if r := resp.TextCompletionResponse; r != nil {
		c := *r
		dropRawBodies(&c.ExtraFields)
		c.Choices = withoutChoiceLogProbs(c.Choices)
		out.TextCompletionResponse = &c
	}
	if r := resp.ResponsesResponse; r != nil {
		out.ResponsesResponse = withoutResponseLogProbs(r)
	}
	if r := resp.ResponsesStreamResponse; r != nil {
		c := *r
		dropRawBodies(&c.ExtraFields)
		c.LogProbs = nil
		if c.Part != nil {
			c.Part = new(withoutBlockLogProbs(*c.Part))
		}
		if c.Item != nil {
			c.Item = new(withoutItemLogProbs(*c.Item))
		}
		if c.Response != nil {
			c.Response = withoutResponseLogProbs(c.Response)
		}
		out.ResponsesStreamResponse = &c
	}
	if r := resp.RerankResponse; r != nil {
		c := *r
		dropRawBodies(&c.ExtraFields)
		out.RerankResponse = &c
	}
	return &out
}

// dropRawBodies also drops the request, because Bifrost's injected tools send the
// text of one turn back with the next before any hook has seen it.
func dropRawBodies(extra *schemas.BifrostResponseExtraFields) {
	extra.RawRequest, extra.RawResponse = nil, nil
}

func withoutChoiceLogProbs(choices []schemas.BifrostResponseChoice) []schemas.BifrostResponseChoice {
	out := slices.Clone(choices)
	for i := range out {
		out[i].LogProbs = nil
	}
	return out
}

func withoutResponseLogProbs(r *schemas.BifrostResponsesResponse) *schemas.BifrostResponsesResponse {
	out := *r
	dropRawBodies(&out.ExtraFields)
	out.Output = slices.Clone(r.Output)
	for i := range out.Output {
		out.Output[i] = withoutItemLogProbs(out.Output[i])
	}
	out.ProviderExtraFields = withoutGeminiLogProbs(r.ProviderExtraFields)
	return &out
}

const (
	geminiLogProbs   = "logprobsResult"
	geminiCandidates = "additionalCandidates"
)

// withoutGeminiLogProbs drops the log probabilities Bifrost keeps for its Gemini
// routes, which read these fields back from Go values and from decoded JSON alike.
func withoutGeminiLogProbs(fields map[string]any) map[string]any {
	if fields[geminiLogProbs] == nil && fields[geminiCandidates] == nil {
		return fields
	}
	out := maps.Clone(fields)
	delete(out, geminiLogProbs)
	body, err := schemas.Marshal(out[geminiCandidates])
	if err != nil || !bytes.Contains(body, []byte(geminiLogProbs)) {
		return out
	}
	decoded, _ := decodeOutput(body)
	candidates, _ := decoded.([]any)
	for _, c := range candidates {
		candidate, _ := c.(map[string]any)
		delete(candidate, geminiLogProbs)
	}
	out[geminiCandidates] = candidates
	return out
}

func withoutItemLogProbs(item schemas.ResponsesMessage) schemas.ResponsesMessage {
	if item.Content == nil || !slices.ContainsFunc(item.Content.ContentBlocks, hasLogProbs) {
		return item
	}
	content := *item.Content
	content.ContentBlocks = slices.Clone(content.ContentBlocks)
	for i := range content.ContentBlocks {
		content.ContentBlocks[i] = withoutBlockLogProbs(content.ContentBlocks[i])
	}
	item.Content = &content
	return item
}

func hasLogProbs(b schemas.ResponsesMessageContentBlock) bool {
	return b.ResponsesOutputMessageContentText != nil && len(b.LogProbs) > 0
}

func withoutBlockLogProbs(b schemas.ResponsesMessageContentBlock) schemas.ResponsesMessageContentBlock {
	if hasLogProbs(b) {
		text := *b.ResponsesOutputMessageContentText
		text.LogProbs = nil
		b.ResponsesOutputMessageContentText = &text
	}
	return b
}
