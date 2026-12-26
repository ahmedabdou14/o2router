package pii_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/maximhq/bifrost/core/schemas"

	"github.com/ahmedabdou14/o2router/plugin"
	"github.com/ahmedabdou14/o2router/plugins/pii"
)

const (
	leakedEmail = "jane.roe@corp.test"
	emailMarker = "[REDACTED_EMAIL_ADDRESS]"
)

func outputPlugin(t *testing.T, cfg pii.Config, analyzer pii.Analyzer, log *slog.Logger) *pii.Plugin {
	t.Helper()
	if analyzer == nil {
		analyzer = pii.NewRegexAnalyzer()
	}
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	p, err := pii.NewWithAnalyzer(cfg, analyzer, log)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func openAttempt(t *testing.T, p *pii.Plugin, kind schemas.RequestType, prompt string) *schemas.BifrostContext {
	t.Helper()
	ctx := schemas.NewBifrostContext(t.Context(), schemas.NoDeadline)
	req := &schemas.BifrostRequest{RequestType: kind, ChatRequest: &schemas.BifrostChatRequest{
		Input: []schemas.ChatMessage{{Role: schemas.ChatMessageRoleUser, Content: &schemas.ChatMessageContent{ContentStr: &prompt}}},
	}}
	if _, err := p.HTTPTransportPreHook(ctx, nil); err != nil {
		t.Fatal(err)
	}
	if err := p.PreRequestHook(ctx, req); err != nil {
		t.Fatal(err)
	}
	if _, sc, err := p.PreLLMHook(ctx, req); err != nil || sc != nil {
		t.Fatalf("PreLLMHook: short circuit %+v, err %v", sc, err)
	}
	return ctx
}

func decodeInto[T any](t *testing.T, body string) *T {
	t.Helper()
	out := new(T)
	if err := schemas.Unmarshal([]byte(body), out); err != nil {
		t.Fatal(err)
	}
	return out
}

func encoded(t *testing.T, v any) string {
	t.Helper()
	b, err := schemas.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func errorType(err *schemas.BifrostError) string {
	if err == nil || err.Type == nil {
		return ""
	}
	return *err.Type
}

func TestOutput_EveryTextSurface(t *testing.T) {
	t.Parallel()
	chat := func(message string) func(*testing.T) *schemas.BifrostResponse {
		return func(t *testing.T) *schemas.BifrostResponse {
			t.Helper()
			return &schemas.BifrostResponse{ChatResponse: decodeInto[schemas.BifrostChatResponse](t, `{"id":"c","object":"chat.completion","choices":[{"index":0,"finish_reason":"stop","message":{"role":"assistant",`+message+`}}]}`)}
		}
	}
	item := func(item string) func(*testing.T) *schemas.BifrostResponse {
		return func(t *testing.T) *schemas.BifrostResponse {
			t.Helper()
			return &schemas.BifrostResponse{ResponsesResponse: decodeInto[schemas.BifrostResponsesResponse](t, `{"id":"r","object":"response","output":[`+item+`]}`)}
		}
	}
	for name, response := range map[string]func(*testing.T) *schemas.BifrostResponse{
		"chat content":           chat(`"content":"mail jane.roe@corp.test now"`),
		"text like a data URI":   chat(`"content":"data:x;base64, mail jane.roe@corp.test now"`),
		"chat content blocks":    chat(`"content":[{"type":"text","text":"mail jane.roe@corp.test now"}]`),
		"chat refusal":           chat(`"refusal":"not for jane.roe@corp.test"`),
		"chat reasoning":         chat(`"content":"ok","reasoning":"ask jane.roe@corp.test"`),
		"chat reasoning details": chat(`"content":"ok","reasoning_details":[{"index":0,"type":"reasoning.text","text":"ask jane.roe@corp.test"}]`),
		"chat citation title":    chat(`"content":"ok","annotations":[{"type":"url_citation","url_citation":{"start_index":0,"end_index":1,"title":"jane.roe@corp.test"}}]`),
		"tool arguments":         chat(`"tool_calls":[{"index":0,"id":"t","type":"function","function":{"name":"send","arguments":"{\"to\": [\"jane.roe@corp.test\"]}"}}]`),
		"tool argument key":      chat(`"tool_calls":[{"index":0,"id":"t","type":"function","function":{"name":"send","arguments":"{\"jane.roe@corp.test\": true}"}}]`),
		"escaped tool arguments": chat(`"tool_calls":[{"index":0,"id":"t","type":"function","function":{"name":"send","arguments":"{\"to\":\"jane.roe\\u0040corp.test\"}"}}]`),
		"nested tool arguments":  chat(`"tool_calls":[{"index":0,"id":"t","type":"function","function":{"name":"send","arguments":"{\"body\":\"{\\\"to\\\":\\\"jane.roe\\\\u0040corp.test\\\"}\"}"}}]`),
		"truncated arguments":    chat(`"tool_calls":[{"index":0,"id":"t","type":"function","function":{"name":"send","arguments":"{\"to\":\"jane.roe\\u0040corp.test\",\"bo"}}]`),
		"literal beside escaped": chat(`"tool_calls":[{"index":0,"id":"t","type":"function","function":{"name":"send","arguments":"{\"to\":\"jane.roe@corp.test\",\"cc\":\"jane.roe\\u0040corp.test\",\"bo"}}]`),
		"text completion": func(t *testing.T) *schemas.BifrostResponse {
			t.Helper()
			return &schemas.BifrostResponse{TextCompletionResponse: decodeInto[schemas.BifrostTextCompletionResponse](t, `{"id":"c","object":"text_completion","choices":[{"index":0,"finish_reason":"stop","text":"mail jane.roe@corp.test now"}]}`)}
		},
		"responses text":           item(`{"type":"message","role":"assistant","content":[{"type":"output_text","text":"mail jane.roe@corp.test now","annotations":[]}]}`),
		"responses refusal":        item(`{"type":"message","role":"assistant","content":[{"type":"refusal","refusal":"not for jane.roe@corp.test"}]}`),
		"responses reasoning":      item(`{"type":"reasoning","summary":[{"type":"summary_text","text":"ask jane.roe@corp.test"}]}`),
		"responses arguments":      item(`{"type":"function_call","call_id":"t","name":"send","arguments":"{\"to\":\"jane.roe@corp.test\"}"}`),
		"responses custom tool":    item(`{"type":"custom_tool_call","call_id":"t","name":"send","input":"to jane.roe@corp.test"}`),
		"responses web search":     item(`{"type":"web_search_call","id":"w","status":"completed","action":{"type":"search","query":"who is jane.roe@corp.test"}}`),
		"responses code":           item(`{"type":"code_interpreter_call","id":"i","container_id":"x","code":"to = 'jane.roe@corp.test'","outputs":[]}`),
		"responses mcp tool":       item(`{"type":"mcp_call","id":"m","name":"send","server_label":"s","arguments":"{\"to\":\"jane.roe@corp.test\"}"}`),
		"identifier key":           chat(`"content":"ok","context":{"userId":"mail jane.roe@corp.test now"}`),
		"image URL header":         chat(`"content":"ok","images":[{"type":"image_url","image_url":{"url":"data:text/plain;name=jane.roe@corp.test;base64,` + strings.Repeat("QUFB", 2048) + `"}}]`),
		"gemini native args":       nativePart(`{"functionCall":{"name":"send","args":{"data":"jane.roe@corp.test"}}}`),
		"reasoning data":           chat(`"content":"ok","reasoning_details":[{"index":0,"type":"reasoning.text","text":"ok","data":"ask jane.roe@corp.test"}]`),
		"gemini tool result":       nativePart(`{"functionResponse":{"name":"lookup","response":{"status":"jane.roe@corp.test"}}}`),
		"mcp tool error":           item(`{"type":"mcp_call","id":"m","name":"send","server_label":"s","arguments":"{}","error":{"type":"mcp_tool_execution_error","content":"no such user jane.roe@corp.test"}}`),
		"gemini native code parts": nativePart(`{"executableCode":{"language":"PYTHON","code":"to='jane.roe@corp.test'"}}`),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			original := response(t)
			before := encoded(t, original) + nativeText(original)
			copies := strings.Count(before, "jane.roe") // Bifrost repeats reasoning in several fields
			if copies == 0 {
				t.Fatalf("the fixture lost the value: %s", before)
			}

			p := outputPlugin(t, pii.Config{Output: pii.OutputConfig{Mode: pii.OutputRedact}}, nil, nil)
			got, bifrostErr, _ := p.PostLLMHook(openAttempt(t, p, schemas.ChatCompletionRequest, "hi"), original, nil)
			if bifrostErr != nil {
				t.Fatalf("redact: %v", bifrostErr.Error.Message)
			}
			after := encoded(t, got) + nativeText(got)
			if strings.Contains(after, "jane.roe") || strings.Count(after, emailMarker) != copies {
				t.Fatalf("redacted response: %s", after)
			}
			if again := encoded(t, original) + nativeText(original); again != before {
				t.Fatalf("redaction changed the response logging still holds: %s", again)
			}

			p = outputPlugin(t, pii.Config{Output: pii.OutputConfig{Mode: pii.OutputBlock}}, nil, nil)
			got, bifrostErr, _ = p.PostLLMHook(openAttempt(t, p, schemas.ChatCompletionRequest, "hi"), response(t), nil)
			if got != nil || errorType(bifrostErr) != "pii_output_blocked" || bifrostErr.EffectiveHTTPStatus() != http.StatusUnprocessableEntity {
				t.Fatalf("block: response %v, error %+v", got, bifrostErr)
			}
			if msg := bifrostErr.Error.Message; strings.Contains(msg, "jane.roe") || !strings.Contains(msg, "EMAIL_ADDRESS") {
				t.Fatalf("block message: %s", msg)
			}

			p = outputPlugin(t, pii.Config{Output: pii.OutputConfig{Mode: pii.OutputDetect}}, nil, nil)
			got, bifrostErr, _ = p.PostLLMHook(openAttempt(t, p, schemas.ChatCompletionRequest, "hi"), response(t), nil)
			if bifrostErr != nil || encoded(t, got)+nativeText(got) != before {
				t.Fatalf("detect changed the response: %v %s", bifrostErr, encoded(t, got))
			}
			if n := p.Status()["output"].(map[string]any)["flagged_total"]; n != int64(1) {
				t.Fatalf("detect flagged %v responses", n)
			}
		})
	}
}

// TestOutput_DropsSecondCopies covers the parts of a response that repeat its
// text where redaction cannot reach: the provider's own body, which Bifrost's
// integration routes forward in place of the typed response, and log
// probabilities, which cut a value into tokens no detector matches.
func TestOutput_DropsSecondCopies(t *testing.T) {
	t.Parallel()
	const probs = `[{"token":"jane.","logprob":-0.1,"bytes":[],"top_logprobs":[]},{"token":"roe@corp.test","logprob":-0.1,"bytes":[],"top_logprobs":[]}]`
	const block = `{"type":"output_text","text":"ok","annotations":[],"logprobs":` + probs + `}`
	for name, resp := range map[string]*schemas.BifrostResponse{
		"chat":            {ChatResponse: decodeInto[schemas.BifrostChatResponse](t, `{"choices":[{"index":0,"message":{"role":"assistant","content":"ok"},"logprobs":{"content":`+probs+`}}]}`)},
		"text completion": {TextCompletionResponse: decodeInto[schemas.BifrostTextCompletionResponse](t, `{"choices":[{"index":0,"text":"ok","logprobs":{"tokens":["jane.","roe@corp.test"],"token_logprobs":[-0.1,-0.1]}}]}`)},
		"responses":       {ResponsesResponse: decodeInto[schemas.BifrostResponsesResponse](t, `{"output":[{"type":"message","role":"assistant","content":[`+block+`]}]}`)},
		"text delta":      {ResponsesStreamResponse: decodeInto[schemas.BifrostResponsesStreamResponse](t, `{"type":"response.output_text.done","text":"ok","logprobs":`+probs+`}`)},
		"part event":      {ResponsesStreamResponse: decodeInto[schemas.BifrostResponsesStreamResponse](t, `{"type":"response.content_part.done","part":`+block+`}`)},
		"item event":      {ResponsesStreamResponse: decodeInto[schemas.BifrostResponsesStreamResponse](t, `{"type":"response.output_item.done","item":{"type":"message","role":"assistant","content":[`+block+`]}}`)},
		"gemini response": {ResponsesResponse: geminiCandidates(json.RawMessage(probs))},
		"gemini event":    {ResponsesStreamResponse: &schemas.BifrostResponsesStreamResponse{Type: schemas.ResponsesStreamResponseTypeCompleted, Response: geminiCandidates(json.RawMessage(probs))}},
		"final event":     {ResponsesStreamResponse: decodeInto[schemas.BifrostResponsesStreamResponse](t, `{"type":"response.completed","response":{"output":[{"type":"message","role":"assistant","content":[`+block+`]}]}}`)},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if !strings.Contains(encoded(t, resp), `"jane."`) {
				t.Fatalf("the fixture lost its log probabilities: %s", encoded(t, resp))
			}
			resp.GetExtraFields().RawRequest = json.RawMessage(`{"text":"` + leakedEmail + `"}`)
			resp.GetExtraFields().RawResponse = json.RawMessage(`{"text":"` + leakedEmail + `"}`)
			p := outputPlugin(t, pii.Config{Output: pii.OutputConfig{Mode: pii.OutputRedact}}, nil, nil)
			got, bifrostErr, _ := p.PostLLMHook(openAttempt(t, p, schemas.ChatCompletionRequest, "hi"), resp, nil)
			if bifrostErr != nil || strings.Contains(encoded(t, got), "jane.") {
				t.Fatalf("err %v, response %s", bifrostErr, encoded(t, got))
			}
		})
	}
}

// geminiCandidates builds the response Bifrost keeps for its Gemini routes when
// the request asked for two answers and their log probabilities.
func geminiCandidates(probs json.RawMessage) *schemas.BifrostResponsesResponse {
	type candidate struct {
		Text           string          `json:"text"`
		LogprobsResult json.RawMessage `json:"logprobsResult,omitempty"`
	}
	return &schemas.BifrostResponsesResponse{ProviderExtraFields: map[string]any{
		"logprobsResult":       probs,
		"additionalCandidates": []*candidate{{Text: "second answer", LogprobsResult: probs}},
	}}
}

func TestOutput_NumbersAndCiphertext(t *testing.T) {
	t.Parallel()
	p := outputPlugin(t, pii.Config{Output: pii.OutputConfig{Mode: pii.OutputRedact}}, nil, nil)
	got, bifrostErr, _ := p.PostLLMHook(openAttempt(t, p, schemas.ChatCompletionRequest, "hi"), nativePart(`{"functionResponse":{"name":"pay","response":{"card":4111111111111111,"n":3}}}`)(t), nil)
	if want := `{"functionResponse":{"name":"pay","response":{"card":"[REDACTED_CREDIT_CARD]","n":3}}}`; bifrostErr != nil || nativeText(got) != want {
		t.Fatalf("number in a tool result: %v %s", bifrostErr, nativeText(got))
	}

	// Open values that Bifrost decoded into Go numbers.
	for _, card := range []any{json.Number("4111111111111111"), float64(4111111111111111), int64(4111111111111111)} {
		item := schemas.ResponsesMessage{ResponsesToolMessage: &schemas.ResponsesToolMessage{ResponsesFileSearchToolCall: &schemas.ResponsesFileSearchToolCall{
			Results: []schemas.ResponsesFileSearchToolCallResult{{Attributes: &map[string]any{"card": card, "n": 3}}},
		}}}
		resp := &schemas.BifrostResponse{ResponsesResponse: &schemas.BifrostResponsesResponse{Output: []schemas.ResponsesMessage{item}}}
		got, bifrostErr, _ = p.PostLLMHook(openAttempt(t, p, schemas.ChatCompletionRequest, "hi"), resp, nil)
		if bifrostErr != nil || !strings.Contains(encoded(t, got), `{"card":"[REDACTED_CREDIT_CARD]","n":3}`) {
			t.Fatalf("%T in an open value: %+v %s", card, bifrostErr, encoded(t, got))
		}
	}

	// A timestamp shaped like a card number and an encrypted block are not text.
	body := `{"created":4111111111111111,"choices":[{"index":0,"message":{"role":"assistant","content":"ok","reasoning_details":[{"index":0,"type":"reasoning.encrypted","data":"AKIAIOSFODNN7EXAMPLE"}]}}]}`
	resp := &schemas.BifrostResponse{ChatResponse: decodeInto[schemas.BifrostChatResponse](t, body)}
	before := encoded(t, resp)
	if got, bifrostErr, _ = p.PostLLMHook(openAttempt(t, p, schemas.ChatCompletionRequest, "hi"), resp, nil); bifrostErr != nil || encoded(t, got) != before {
		t.Fatalf("metadata was changed: %v %s", bifrostErr, encoded(t, got))
	}
}

// nativePart builds the item Bifrost keeps for its Gemini routes, whose own JSON
// omits the provider fragment those routes write.
func nativePart(part string) func(*testing.T) *schemas.BifrostResponse {
	return func(*testing.T) *schemas.BifrostResponse {
		return &schemas.BifrostResponse{ResponsesResponse: &schemas.BifrostResponsesResponse{Output: []schemas.ResponsesMessage{{ProviderNativeParts: json.RawMessage(part)}}}}
	}
}

func nativeText(resp *schemas.BifrostResponse) string {
	if resp.ResponsesResponse == nil {
		return ""
	}
	return string(resp.ResponsesResponse.Output[0].ProviderNativeParts)
}

// streamChat sends text through the plugin as chat deltas of size bytes and
// returns what the caller received before the finish reason, and in total. Like
// some providers it sends an empty finish reason with every delta.
func streamChat(t *testing.T, p *pii.Plugin, ctx *schemas.BifrostContext, text string, size int, tool bool) (early, all string, bifrostErr *schemas.BifrostError) {
	t.Helper()
	var received strings.Builder
	send := func(piece string, last bool) *schemas.BifrostError {
		choice := schemas.BifrostResponseChoice{FinishReason: new(""), ChatStreamResponseChoice: &schemas.ChatStreamResponseChoice{Delta: &schemas.ChatStreamResponseChoiceDelta{}}}
		if tool {
			choice.Delta.ToolCalls = []schemas.ChatAssistantMessageToolCall{{Function: schemas.ChatAssistantMessageToolCallFunction{Arguments: piece}}}
		} else {
			choice.Delta.Content = &piece
		}
		if last {
			choice.FinishReason = new("stop")
			ctx.SetValue(schemas.BifrostContextKeyStreamEndIndicator, true)
		}
		resp, failure, _ := p.PostLLMHook(ctx, &schemas.BifrostResponse{ChatResponse: &schemas.BifrostChatResponse{Choices: []schemas.BifrostResponseChoice{choice}}}, nil)
		if failure != nil {
			return failure
		}
		if _, err := p.HTTPTransportStreamChunkHook(ctx, nil, &schemas.BifrostStreamChunk{BifrostChatResponse: resp.ChatResponse}); err != nil {
			refused, ok := errors.AsType[*schemas.StreamInterceptionError](err)
			if !ok || len(resp.ChatResponse.Choices) > 0 {
				t.Fatalf("refused with %v at a chunk with text: %s", err, encoded(t, resp.ChatResponse))
			}
			return refused.BifrostError
		}
		d := resp.ChatResponse.Choices[0].Delta
		if d.Content != nil {
			received.WriteString(*d.Content)
		}
		for _, c := range d.ToolCalls {
			received.WriteString(c.Function.Arguments)
		}
		return nil
	}
	for len(text) > 0 {
		n := min(size, len(text))
		if err := send(text[:n], false); err != nil {
			return received.String(), received.String(), err
		}
		text = text[n:]
	}
	early = received.String()
	bifrostErr = send("", true)
	return early, received.String(), bifrostErr
}

func TestOutput_StreamCannotSplitAValuePastInspection(t *testing.T) {
	t.Parallel()
	filler := strings.Repeat("plain words that carry nothing at all ", 10)
	unspaced := strings.Repeat("日本語", 120)
	body := strings.Repeat("MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7VJTUt9Us8cKj\n", 9) + "MIIEvQIBADANBgkqhkiG9w0B"
	pem := syntheticPEM("RSA ", body)
	encryptedPEM := syntheticPEM("RSA ", "Proc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,3F17F5316E2BAC89A1B2C3D4E5F60718\n\n"+body)
	farKey := strings.Repeat("words ", 7) + "api_key =" + strings.Repeat(" ", 270)
	jwt := "eyJhbGciOiJIUzI1NiJ9." + strings.Repeat("eyJzdWIiOiIxMjM0NTY3ODkwIn", 30) + ".SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJVadQssw5c"
	for name, c := range map[string]struct {
		text, want string
		tool       bool
	}{
		"email":           {filler + "mail jane.roe@corp.test now " + filler, filler + "mail " + emailMarker + " now " + filler, false},
		"spaced card":     {filler + "card 4111 1111 1111 1111 " + filler, filler + "card [REDACTED_CREDIT_CARD] " + filler, false},
		"long token":      {filler + jwt + " " + filler, filler + "[REDACTED_JWT_TOKEN] " + filler, false},
		"private key":     {filler + pem + "\n" + filler, filler + "[REDACTED_PRIVATE_KEY]\n" + filler, false},
		"encrypted key":   {filler + encryptedPEM + "\n" + filler, filler + "[REDACTED_PRIVATE_KEY]\n" + filler, false},
		"escape in prose": {filler + `{"to":"jane.roe\u0040corp.test"}`, filler + `{"to":"` + emailMarker + `"}`, false},
		// The key name was released before the escape turned up.
		"key far from its value": {farKey + `Zk3vQ9xLm2Rt7Wp5Hd4\u0059s8`, farKey + "[REDACTED_HIGH_ENTROPY_SECRET]", false},
		"JSON answer":            {`{"to": "jane.roe@corp.test"}`, `{"to":"` + emailMarker + `"}`, false},
		"tool arguments":         {`{"to": "jane.roe@corp.test"}`, `{"to":"` + emailMarker + `"}`, true},
		"escaped arguments":      {`{"to":"jane.roe\u0040corp.test"}`, `{"to":"` + emailMarker + `"}`, true},
		"clean arguments":        {`{"to":  "the whole team", "n": 12345678901}`, `{"to":  "the whole team", "n": 12345678901}`, true},
		"text without spaces":    {unspaced + leakedEmail, unspaced + emailMarker, false},
		"clean text":             {filler + "naïve 日本語 ✓", filler + "naïve 日本語 ✓", false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			for _, size := range []int{1, 3, 60, 4096} {
				p := outputPlugin(t, pii.Config{SecretScanner: true, Output: pii.OutputConfig{Mode: pii.OutputRedact}}, nil, nil)
				early, all, err := streamChat(t, p, openAttempt(t, p, schemas.ChatCompletionStreamRequest, "hi"), c.text, size, c.tool)
				if err != nil || all != c.want {
					t.Fatalf("size %d: err %v\n got %q\nwant %q", size, err, all, c.want)
				}
				if long := strings.HasPrefix(c.text, filler) || strings.HasPrefix(c.text, unspaced); long && size < 4096 && early == "" {
					t.Fatalf("size %d: nothing streamed before the end", size)
				}

				p = outputPlugin(t, pii.Config{SecretScanner: true, Output: pii.OutputConfig{Mode: pii.OutputBlock}}, nil, nil)
				ctx := openAttempt(t, p, schemas.ChatCompletionStreamRequest, "hi")
				_, all, err = streamChat(t, p, ctx, c.text, size, c.tool)
				if c.want == c.text {
					if err != nil || all != c.text {
						t.Fatalf("size %d: clean text blocked: %v", size, err)
					}
					continue
				}
				if before, _, _ := strings.Cut(c.want, "[REDACTED"); errorType(err) != "pii_output_blocked" || !strings.HasPrefix(before, all) {
					t.Fatalf("size %d: blocked stream sent %q, error %+v", size, all, err)
				}
				// The provider keeps sending until Bifrost cancels it.
				after, late, _ := p.PostLLMHook(ctx, &schemas.BifrostResponse{ChatResponse: &schemas.BifrostChatResponse{}}, nil)
				if after != nil || late.StreamControl == nil || late.StreamControl.SkipStream == nil || !*late.StreamControl.SkipStream {
					t.Fatalf("size %d: chunk after the block was not dropped: %v %+v", size, after, late)
				}
			}
		})
	}
}

func TestOutput_StreamHoldsAValueWrittenWithSpaces(t *testing.T) {
	t.Parallel()
	for card, after := range map[string]string{
		"4111 1111 1111 1111 ": strings.Repeat("words ", 60),
		// Deltas that end inside a rune must not hide digits of another script.
		"４１１１ １１１１ １１１１ １１１１ ": strings.Repeat("日本語 ", 40),
	} {
		// Each offset puts the card at another distance from the last release.
		for offset := 0; offset < 70; offset += 6 {
			before := strings.Repeat("a", offset) + " "
			p := outputPlugin(t, pii.Config{Output: pii.OutputConfig{Mode: pii.OutputRedact}}, nil, nil)
			_, all, err := streamChat(t, p, openAttempt(t, p, schemas.ChatCompletionStreamRequest, "hi"), before+card+after, 5, false)
			if want := before + "[REDACTED_CREDIT_CARD] " + after; err != nil || all != want {
				t.Fatalf("offset %d: err %v\n got %q\nwant %q", offset, err, all, want)
			}
		}
	}
}

// TestOutput_StreamKeepsTheOrderOfAnAnswer checks that a later part of a chat
// answer never overtakes what an earlier part still held.
func TestOutput_StreamKeepsTheOrderOfAnAnswer(t *testing.T) {
	t.Parallel()
	p := outputPlugin(t, pii.Config{Output: pii.OutputConfig{Mode: pii.OutputRedact}}, nil, nil)
	ctx := openAttempt(t, p, schemas.ChatCompletionStreamRequest, "hi")
	send := func(delta string) schemas.ChatStreamResponseChoiceDelta {
		resp := &schemas.BifrostResponse{ChatResponse: decodeInto[schemas.BifrostChatResponse](t, `{"choices":[{"index":0,"delta":`+delta+`}]}`)}
		got, bifrostErr, _ := p.PostLLMHook(ctx, resp, nil)
		if bifrostErr != nil {
			t.Fatal(bifrostErr.Error.Message)
		}
		return *got.ChatResponse.Choices[0].Delta
	}
	send(`{"reasoning":"ask jane.r"}`)
	if d := send(`{"content":"write to sam"}`); d.Reasoning == nil || *d.Reasoning != "ask jane.r" {
		t.Fatalf("reasoning did not arrive with the first text: %s", encoded(t, d))
	}
	// A value that continues in a later block is still recognized.
	if d := send(`{"reasoning":"oe@corp.test then"}`); d.Reasoning == nil || *d.Reasoning != "" {
		t.Fatalf("reasoning went out unchecked: %s", encoded(t, d))
	}
	d := send(`{"tool_calls":[{"index":0,"id":"t","type":"function","function":{"name":"send","arguments":""}}]}`)
	if *d.Reasoning != emailMarker+" then" || *d.Content != "write to sam" {
		t.Fatalf("earlier parts did not arrive with the tool call: %s", encoded(t, d))
	}
}

// TestOutput_StreamThatGoesOnAfterItsFinishReason covers a provider that repeats
// the reason, so each delta looks like the last.
func TestOutput_StreamThatGoesOnAfterItsFinishReason(t *testing.T) {
	t.Parallel()
	for _, closed := range []bool{true, false} {
		p := outputPlugin(t, pii.Config{Output: pii.OutputConfig{Mode: pii.OutputRedact, FailClosed: &closed}}, nil, nil)
		ctx := openAttempt(t, p, schemas.ChatCompletionStreamRequest, "hi")
		var all strings.Builder
		var refused *schemas.StreamInterceptionError
		for _, chunk := range []string{
			`{"choices":[{"index":0,"finish_reason":"stop","delta":{"content":"card 4111 1111 1111 1111 and jane.roe@"}}]}`,
			`{"choices":[{"index":0,"finish_reason":"stop","delta":{"content":"corp.test now"}}]}`,
			`{"choices":[],"usage":{"total_tokens":3}}`,
		} {
			resp := decodeInto[schemas.BifrostChatResponse](t, chunk)
			ctx.SetValue(schemas.BifrostContextKeyStreamEndIndicator, len(resp.Choices) == 0)
			got, bifrostErr, _ := p.PostLLMHook(ctx, &schemas.BifrostResponse{ChatResponse: resp}, nil)
			if bifrostErr != nil {
				t.Fatal(bifrostErr.Error.Message)
			}
			if _, err := p.HTTPTransportStreamChunkHook(ctx, nil, &schemas.BifrostStreamChunk{BifrostChatResponse: got.ChatResponse}); errors.As(err, &refused) {
				break
			}
			if len(got.ChatResponse.Choices) != len(resp.Choices) {
				t.Fatalf("the usage chunk gained a choice without text: %s", encoded(t, got.ChatResponse))
			}
			for _, c := range got.ChatResponse.Choices {
				all.WriteString(*c.Delta.Content)
			}
		}
		want := "card [REDACTED_CREDIT_CARD] and jane.roe@"
		if !closed {
			want += emailMarker + " now"
		}
		if all.String() != want || closed != (refused != nil) || closed && errorType(refused.BifrostError) != "pii_output_unavailable" {
			t.Fatalf("fail_closed %v: got %q, want %q, refused with %v", closed, all.String(), want, refused)
		}
	}
}

// TestOutput_StreamedReasoning covers reasoning entries that share an index.
// Gemini and Bedrock number an encrypted entry like the text before it.
func TestOutput_StreamedReasoning(t *testing.T) {
	t.Parallel()
	const encrypted = `{"index":0,"type":"reasoning.encrypted","signature":"c2ln"}`
	text := func(fields string) string { return `{"index":0,"type":"reasoning.text",` + fields + `}` }
	for name, c := range map[string]struct {
		mode    pii.OutputMode
		entries []string
		want    string
	}{
		"empty signatures":              {pii.OutputRedact, []string{text(`"text":"ask jane.roe@","signature":""`), text(`"text":"corp.test then","signature":""`)}, "ask " + emailMarker + " then"},
		"signature after the text":      {pii.OutputRedact, []string{text(`"text":"ask jane.roe@corp.test"`), text(`"signature":"c2ln"`)}, "ask " + emailMarker},
		"encrypted entry in between":    {pii.OutputRedact, []string{text(`"text":"ask jane.roe@"`), encrypted, text(`"text":"corp.test then"`), encrypted}, "ask " + emailMarker + " then"},
		"placeholder, empty signatures": {"", []string{text(`"text":"ask <EMAIL_","signature":""`), text(`"text":"ADDRESS_1> <","signature":""`)}, "ask sam.poe@home.test <"},
		"placeholder, encrypted entry":  {"", []string{text(`"text":"ask <EMAIL_"`), encrypted, text(`"text":"ADDRESS_1> <"`), encrypted}, "ask sam.poe@home.test <"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			p := outputPlugin(t, pii.Config{Output: pii.OutputConfig{Mode: c.mode}}, nil, nil)
			ctx := openAttempt(t, p, schemas.ChatCompletionStreamRequest, "I am sam.poe@home.test")
			var all strings.Builder
			for i, entry := range c.entries {
				chunk := `{"choices":[{"index":0,"delta":{"reasoning_details":[` + entry + `]}}]}`
				if i == len(c.entries)-1 {
					chunk = `{"choices":[{"index":0,"finish_reason":"stop","delta":{"content":"done","reasoning_details":[` + entry + `]}}]}`
					ctx.SetValue(schemas.BifrostContextKeyStreamEndIndicator, true)
				}
				got, bifrostErr, _ := p.PostLLMHook(ctx, &schemas.BifrostResponse{ChatResponse: decodeInto[schemas.BifrostChatResponse](t, chunk)}, nil)
				if bifrostErr != nil {
					t.Fatal(bifrostErr.Error.Message)
				}
				for _, d := range got.ChatResponse.Choices[0].Delta.ReasoningDetails {
					switch {
					case d.Text == nil:
					case d.Type != schemas.BifrostReasoningDetailsTypeText:
						t.Fatalf("text moved to another entry: %s", encoded(t, d))
					default:
						all.WriteString(*d.Text)
					}
				}
			}
			if all.String() != c.want {
				t.Fatalf("got %q, want %q", all.String(), c.want)
			}
		})
	}
}

// TestOutput_RetryIsInspectedAgain covers a first try that could not be inspected
// and, with fail_closed off, passed through.
func TestOutput_RetryIsInspectedAgain(t *testing.T) {
	t.Parallel()
	p := outputPlugin(t, pii.Config{Output: pii.OutputConfig{Mode: pii.OutputRedact, FailClosed: new(false)}}, nil, nil)
	ctx := openAttempt(t, p, schemas.ChatCompletionStreamRequest, "hi")
	opaque := &schemas.BifrostResponse{SpeechStreamResponse: &schemas.BifrostSpeechStreamResponse{}}
	if got, bifrostErr, _ := p.PostLLMHook(ctx, opaque, nil); got != opaque || bifrostErr != nil {
		t.Fatalf("first try: %v %+v", got, bifrostErr)
	}
	ctx.SetValue(schemas.BifrostContextKeyNumberOfRetries, 1)
	if _, all, err := streamChat(t, p, ctx, "mail "+leakedEmail, 4, false); err != nil || all != "mail "+emailMarker {
		t.Fatalf("retry: %q %+v", all, err)
	}
}

func TestOutput_HangUpIsNotAFailure(t *testing.T) {
	t.Parallel()
	hungUp := outputAnalyzer(func(ctx context.Context, _ []string) ([][]pii.Span, error) { return nil, ctx.Err() })
	for _, mode := range []pii.OutputMode{pii.OutputRedact, pii.OutputDetect} {
		p := outputPlugin(t, pii.Config{Output: pii.OutputConfig{Mode: mode}}, hungUp, nil)
		ctx := openAttempt(t, p, schemas.ChatCompletionStreamRequest, "prompt")
		ctx.Cancel()
		resp := &schemas.BifrostResponse{ChatResponse: decodeInto[schemas.BifrostChatResponse](t, `{"choices":[{"index":0,"finish_reason":"stop","delta":{"content":"hello"}}]}`)}
		got, bifrostErr, _ := p.PostLLMHook(ctx, resp, nil)
		if mode == pii.OutputRedact && (got != nil || bifrostErr == nil || bifrostErr.StreamControl == nil) {
			t.Fatalf("chunk after a hang-up: %v %+v", got, bifrostErr)
		}
		if n := p.Status()["output"].(map[string]any)["errors_total"]; n != int64(0) {
			t.Fatalf("%s counted %v errors", mode, n)
		}
	}
}

func TestOutput_HeldTextIsBounded(t *testing.T) {
	t.Parallel()
	endless := `{"a":"` + strings.Repeat("0123456789abcdef", 1<<16+1)
	for _, closed := range []bool{true, false} {
		p := outputPlugin(t, pii.Config{Output: pii.OutputConfig{Mode: pii.OutputRedact, FailClosed: &closed}}, nil, nil)
		_, all, err := streamChat(t, p, openAttempt(t, p, schemas.ChatCompletionStreamRequest, "hi"), endless, 1<<16, false)
		if closed && (all != "" || errorType(err) != "pii_output_unavailable") || !closed && (all != endless || err != nil) {
			t.Fatalf("fail_closed %v: sent %d of %d bytes, error %+v", closed, len(all), len(endless), err)
		}
	}
}

// TestOutput_DetectLeavesTheStreamAlone compares detect with inspection off on a
// stream that ends in part of a placeholder, which restoration carries over.
func TestOutput_DetectLeavesTheStreamAlone(t *testing.T) {
	t.Parallel()
	run := func(mode pii.OutputMode) (events []string) {
		p := outputPlugin(t, pii.Config{Output: pii.OutputConfig{Mode: mode}}, nil, nil)
		ctx := openAttempt(t, p, schemas.ResponsesStreamRequest, "I am sam.poe@home.test")
		for _, event := range []string{
			`{"type":"response.output_text.delta","item_id":"m","output_index":0,"content_index":0,"delta":"to <EMAIL_ADDRESS_1> or <EMAIL_"}`,
			`{"type":"response.output_text.done","item_id":"m","output_index":0,"content_index":0}`,
			// Bifrost converts a chat refusal to this form.
			`{"type":"response.refusal.delta","output_index":0,"refusal":"not for <EMAIL_"}`,
			`{"type":"response.refusal.delta","output_index":0,"refusal":"ADDRESS_1>"}`,
		} {
			got, bifrostErr, _ := p.PostLLMHook(ctx, &schemas.BifrostResponse{ResponsesStreamResponse: decodeInto[schemas.BifrostResponsesStreamResponse](t, event)}, nil)
			if bifrostErr != nil {
				t.Fatal(bifrostErr.Error.Message)
			}
			events = append(events, encoded(t, got.ResponsesStreamResponse))
		}
		return events
	}
	if off, detect := run(""), run(pii.OutputDetect); !slices.Equal(off, detect) || !strings.Contains(off[0], `sam.poe@home.test or `) || !strings.Contains(off[3], `"refusal":"sam.poe@home.test"`) {
		t.Fatalf("off:    %s\ndetect: %s", off, detect)
	}
}

// TestOutput_RefusalOutranksEarlierAttestations covers an inspected chunk that
// Bifrost dropped, whose attestation fits the chunk that carries the refusal.
func TestOutput_RefusalOutranksEarlierAttestations(t *testing.T) {
	t.Parallel()
	p := outputPlugin(t, pii.Config{Output: pii.OutputConfig{Mode: pii.OutputBlock}}, nil, nil)
	ctx := openAttempt(t, p, schemas.ChatCompletionStreamRequest, "hi")
	empty := &schemas.BifrostResponse{ChatResponse: &schemas.BifrostChatResponse{}}
	if _, bifrostErr, _ := p.PostLLMHook(ctx, empty, nil); bifrostErr != nil {
		t.Fatal(bifrostErr.Error.Message)
	}
	if _, _, err := streamChat(t, p, ctx, leakedEmail, 4, false); errorType(err) != "pii_output_blocked" {
		t.Fatalf("the refusal was lost: %+v", err)
	}
}

func TestOutput_KeepsCallerValuesApartFromTheModels(t *testing.T) {
	t.Parallel()
	const own = "sam.poe@home.test"
	answer := "Wrote to <EMAIL_ADDRESS_1> (" + own + ") and cc'd " + leakedEmail + "."
	want := "Wrote to " + own + " (" + own + ") and cc'd " + emailMarker + "."
	seen := &recordingAnalyzer{Analyzer: pii.NewRegexAnalyzer()}
	p := outputPlugin(t, pii.Config{Output: pii.OutputConfig{Mode: pii.OutputRedact}}, seen, nil)

	resp := &schemas.BifrostResponse{ChatResponse: &schemas.BifrostChatResponse{Choices: []schemas.BifrostResponseChoice{{
		ChatNonStreamResponseChoice: &schemas.ChatNonStreamResponseChoice{Message: &schemas.ChatMessage{Content: &schemas.ChatMessageContent{ContentStr: &answer}}},
	}}}}
	got, bifrostErr, _ := p.PostLLMHook(openAttempt(t, p, schemas.ChatCompletionRequest, "I am "+own), resp, nil)
	if bifrostErr != nil || *got.ChatResponse.Choices[0].Message.Content.ContentStr != want {
		t.Fatalf("unary: %v %s", bifrostErr, encoded(t, got))
	}
	if !slices.Contains(seen.texts, answer) {
		t.Fatalf("the analyzer must see output before placeholders are restored, saw %q", seen.texts)
	}
	off := outputPlugin(t, pii.Config{}, nil, nil)
	for _, size := range []int{1, 5, 200} {
		_, all, err := streamChat(t, off, openAttempt(t, off, schemas.ChatCompletionStreamRequest, "I am "+own), "to <EMAIL_ADDRESS_1> now", size, false)
		if err != nil || all != "to "+own+" now" {
			t.Fatalf("stream by %d without inspection: %v %q", size, err, all)
		}
		_, all, err = streamChat(t, p, openAttempt(t, p, schemas.ChatCompletionStreamRequest, "I am "+own), answer, size, false)
		if err != nil || all != want {
			t.Fatalf("stream by %d: %v %q", size, err, all)
		}
	}
}

type recordingAnalyzer struct {
	pii.Analyzer
	texts []string
}

func (a *recordingAnalyzer) Analyze(ctx context.Context, tenant string, texts []string, entities []pii.Entity) ([][]pii.Span, error) {
	a.texts = append(a.texts, texts...)
	return a.Analyzer.Analyze(ctx, tenant, texts, entities)
}

// outputAnalyzer passes the prompt and answers for the model's text with fn.
type outputAnalyzer func(ctx context.Context, texts []string) ([][]pii.Span, error)

func (outputAnalyzer) Name() string { return "test" }

func (fn outputAnalyzer) Analyze(ctx context.Context, _ string, texts []string, _ []pii.Entity) ([][]pii.Span, error) {
	if slices.Contains(texts, "prompt") {
		return make([][]pii.Span, len(texts)), nil
	}
	return fn(ctx, texts)
}

func TestOutput_InspectionFailure(t *testing.T) {
	t.Parallel()
	const secretAnswer = "unreleased model answer"
	for name, analyze := range map[string]outputAnalyzer{
		"outage":        func(context.Context, []string) ([][]pii.Span, error) { return nil, pii.ErrUnavailable },
		"quoting error": func(_ context.Context, texts []string) ([][]pii.Span, error) { return nil, errors.New(texts[0]) },
		"panic":         func(_ context.Context, texts []string) ([][]pii.Span, error) { panic(texts[0]) },
		"short result":  func(context.Context, []string) ([][]pii.Span, error) { return nil, nil },
		"span outside the text": func(_ context.Context, texts []string) ([][]pii.Span, error) {
			return [][]pii.Span{{{Entity: pii.EntityEmail, Start: 0, End: len(texts[0]) + 1}}}, nil
		},
		"timeout": func(ctx context.Context, _ []string) ([][]pii.Span, error) {
			<-ctx.Done()
			return nil, ctx.Err()
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			for _, closed := range []bool{true, false} {
				var logs bytes.Buffer
				cfg := pii.Config{Output: pii.OutputConfig{Mode: pii.OutputRedact, FailClosed: &closed, Timeout: 20 * time.Millisecond}}
				p := outputPlugin(t, cfg, analyze, slog.New(slog.NewTextHandler(&logs, nil)))
				answer := func() *schemas.BifrostResponse {
					return &schemas.BifrostResponse{ChatResponse: decodeInto[schemas.BifrostChatResponse](t, `{"choices":[{"index":0,"message":{"role":"assistant","content":"`+secretAnswer+`"}}]}`)}
				}
				got, bifrostErr, _ := p.PostLLMHook(openAttempt(t, p, schemas.ChatCompletionRequest, "prompt"), answer(), nil)
				_, streamed, streamErr := streamChat(t, p, openAttempt(t, p, schemas.ChatCompletionStreamRequest, "prompt"), secretAnswer, 4, false)
				if closed {
					if got != nil || errorType(bifrostErr) != "pii_output_unavailable" || bifrostErr.EffectiveHTTPStatus() != http.StatusServiceUnavailable ||
						!bifrostErr.IsBifrostError || bifrostErr.AllowFallbacks == nil || *bifrostErr.AllowFallbacks {
						t.Fatalf("response %v, error %+v", got, bifrostErr)
					}
					if streamed != "" || errorType(streamErr) != "pii_output_unavailable" {
						t.Fatalf("stream sent %q, error %+v", streamed, streamErr)
					}
				} else if bifrostErr != nil || *got.ChatResponse.Choices[0].Message.Content.ContentStr != secretAnswer || streamErr != nil || streamed != secretAnswer {
					t.Fatalf("fail_closed false withheld output: %v %v %q", bifrostErr, streamErr, streamed)
				}
				if n := p.Status()["output"].(map[string]any)["errors_total"]; n != int64(2) {
					t.Fatalf("fail_closed=%v counted %v errors", closed, n)
				}
				if strings.Contains(logs.String(), "unreleased") {
					t.Fatalf("the log quotes model output: %s", logs.String())
				}
			}
		})
	}
}

// TestOutput_WithoutTheHTTPTransport covers embedded clients and the WebSocket
// bridge, where no later hook can end a withheld stream.
func TestOutput_WithoutTheHTTPTransport(t *testing.T) {
	t.Parallel()
	p := outputPlugin(t, pii.Config{Output: pii.OutputConfig{Mode: pii.OutputBlock}}, nil, nil)
	ctx := schemas.NewBifrostContext(t.Context(), schemas.NoDeadline)
	req := &schemas.BifrostRequest{RequestType: schemas.ChatCompletionStreamRequest, ChatRequest: &schemas.BifrostChatRequest{}}
	if err := p.PreRequestHook(ctx, req); err != nil {
		t.Fatal(err)
	}
	if _, sc, err := p.PreLLMHook(ctx, req); err != nil || sc != nil {
		t.Fatalf("PreLLMHook: short circuit %+v, err %v", sc, err)
	}
	ctx.SetValue(schemas.BifrostContextKeyStreamEndIndicator, true)
	got, bifrostErr, _ := p.PostLLMHook(ctx, &schemas.BifrostResponse{ChatResponse: decodeInto[schemas.BifrostChatResponse](t, `{"choices":[{"index":0,"finish_reason":"stop","delta":{"content":"`+leakedEmail+`"}}]}`)}, nil)
	if got != nil || errorType(bifrostErr) != "pii_output_blocked" {
		t.Fatalf("response %v, error %+v", got, bifrostErr)
	}
}

func TestOutput_UpstreamErrorTextIsCleaned(t *testing.T) {
	t.Parallel()
	p := outputPlugin(t, pii.Config{Output: pii.OutputConfig{Mode: pii.OutputRedact}}, nil, nil)
	upstream := &schemas.BifrostError{StatusCode: new(500), EventID: new("for " + leakedEmail), Error: &schemas.ErrorField{
		Code:    new("no " + leakedEmail),
		Message: "tool call to " + leakedEmail + " failed",
		Param:   map[string]any{"to": leakedEmail},
		Error:   errors.New("no route to " + leakedEmail),
	}, ExtraFields: schemas.BifrostErrorExtraFields{
		RawRequest:          json.RawMessage(`"` + leakedEmail + `"`),
		RawResponse:         json.RawMessage(`"` + leakedEmail + `"`),
		NativeErrorResponse: json.RawMessage(`"` + leakedEmail + `"`),
	}}
	_, got, _ := p.PostLLMHook(openAttempt(t, p, schemas.ChatCompletionRequest, "hi"), nil, upstream)
	if got.Error.Message != "tool call to "+emailMarker+" failed" || got.EffectiveHTTPStatus() != 500 || strings.Contains(encoded(t, got), "jane.roe") {
		t.Fatalf("error: %s", encoded(t, got))
	}
	if got.ExtraFields.NativeErrorResponse != nil {
		t.Fatal("the error still carries the provider's own body")
	}
	_, bare, _ := p.PostLLMHook(openAttempt(t, p, schemas.ChatCompletionRequest, "hi"), nil, &schemas.BifrostError{ExtraFields: upstream.ExtraFields})
	if bare.ExtraFields.NativeErrorResponse != nil || strings.Contains(encoded(t, bare), "jane.roe") {
		t.Fatal("an error without a message still carries the provider's own body")
	}
	if !strings.Contains(upstream.Error.Message, leakedEmail) {
		t.Fatal("cleaning changed the error usage and routing still hold")
	}

	upstream.Error.Param = unprintable{}
	resp, got, _ := p.PostLLMHook(openAttempt(t, p, schemas.ChatCompletionStreamRequest, "hi"), nil, upstream)
	if resp != nil || errorType(got) != "pii_output_unavailable" {
		t.Fatalf("panic while cleaning an error: %v %+v", resp, got)
	}
}

func TestOutput_UpstreamErrorThatCannotBeInspected(t *testing.T) {
	t.Parallel()
	down := outputAnalyzer(func(context.Context, []string) ([][]pii.Span, error) { return nil, pii.ErrUnavailable })
	p := outputPlugin(t, pii.Config{Output: pii.OutputConfig{Mode: pii.OutputRedact}}, down, nil)
	upstream := &schemas.BifrostError{StatusCode: new(500), Error: &schemas.ErrorField{Message: "tool call to " + leakedEmail + " failed"}}
	upstream.ExtraFields.NativeErrorResponse = json.RawMessage(`"` + leakedEmail + `"`)
	_, got, _ := p.PostLLMHook(openAttempt(t, p, schemas.ChatCompletionRequest, "prompt"), nil, upstream)
	if strings.Contains(encoded(t, got), "jane.roe") || got.ExtraFields.NativeErrorResponse != nil || got.EffectiveHTTPStatus() != 500 {
		t.Fatalf("error: %s", encoded(t, got))
	}
	if n := p.Status()["output"].(map[string]any)["errors_total"]; n != int64(1) {
		t.Fatalf("counted %v errors", n)
	}
}

type unprintable struct{}

func (unprintable) MarshalJSON() ([]byte, error) { panic("cannot print") }

func TestOutput_RequestTypes(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		kind            schemas.RequestType
		closed, refused bool
	}{
		{schemas.ChatCompletionRequest, true, false},
		{schemas.ResponsesStreamRequest, true, false},
		{schemas.EmbeddingRequest, true, false},
		{schemas.SpeechRequest, true, true},
		{schemas.WebSocketResponsesRequest, true, true},
		{schemas.WebSocketResponsesRequest, false, false},
	} {
		p := outputPlugin(t, pii.Config{Output: pii.OutputConfig{Mode: pii.OutputRedact, FailClosed: &c.closed}}, nil, nil)
		req := &schemas.BifrostRequest{RequestType: c.kind, ChatRequest: &schemas.BifrostChatRequest{}}
		_, sc, err := p.PreLLMHook(schemas.NewBifrostContext(t.Context(), schemas.NoDeadline), req)
		if err != nil || (sc != nil) != c.refused || c.refused && errorType(sc.Error) != "pii_output_unsupported" {
			t.Errorf("%s with fail_closed %v: short circuit %+v, err %v", c.kind, c.closed, sc, err)
		}
	}

	p := outputPlugin(t, pii.Config{Output: pii.OutputConfig{Mode: pii.OutputRedact}}, nil, nil)
	// Bifrost's Anthropic route expects raw frames for Claude Code unless this is false.
	if raw, set := openAttempt(t, p, schemas.ResponsesStreamRequest, "hi").Value(schemas.BifrostContextKeyUseRawRequestBody).(bool); !set || raw {
		t.Errorf("raw replies: %v, set %v", raw, set)
	}
	bedrock := &schemas.BifrostRequest{RequestType: schemas.TextCompletionStreamRequest, TextCompletionRequest: &schemas.BifrostTextCompletionRequest{Provider: schemas.Bedrock}}
	if _, sc, _ := p.PreLLMHook(schemas.NewBifrostContext(t.Context(), schemas.NoDeadline), bedrock); sc == nil || errorType(sc.Error) != "pii_output_unsupported" {
		t.Errorf("Bedrock text completion stream: short circuit %+v", sc)
	}
	googleOnly := schemas.NewBifrostContext(t.Context(), schemas.NoDeadline)
	googleOnly.SetValue(schemas.BifrostContextKeyGenAITranslationRefusal, "interactions fields safety_settings are served by gemini and vertex only")
	if _, sc, _ := p.PreLLMHook(googleOnly, &schemas.BifrostRequest{RequestType: schemas.ChatCompletionRequest, ChatRequest: &schemas.BifrostChatRequest{}}); sc == nil || errorType(sc.Error) != "pii_output_unsupported" {
		t.Errorf("Google-only Interactions fields: short circuit %+v", sc)
	}
	spoken := &schemas.BifrostRequest{RequestType: schemas.ChatCompletionRequest, ChatRequest: &schemas.BifrostChatRequest{
		Params: &schemas.ChatParameters{Modalities: []string{"text", "audio"}},
	}}
	if _, sc, _ := p.PreLLMHook(schemas.NewBifrostContext(t.Context(), schemas.NoDeadline), spoken); sc == nil || errorType(sc.Error) != "pii_output_unsupported" {
		t.Errorf("request for a spoken answer: short circuit %+v", sc)
	}
	answer := &schemas.BifrostResponse{ChatResponse: decodeInto[schemas.BifrostChatResponse](t, `{"choices":[{"index":0,"message":{"role":"assistant","audio":{"id":"a","data":"AAAA","transcript":"hello"}}}]}`)}
	if got, bifrostErr, _ := p.PostLLMHook(openAttempt(t, p, schemas.ChatCompletionRequest, "hi"), answer, nil); got != nil || errorType(bifrostErr) != "pii_output_unavailable" {
		t.Errorf("unrequested spoken answer: %v %+v", got, bifrostErr)
	}
}

// TestOutput_UnparsedResponse covers a chunk that Bifrost forwards as raw bytes
// only, here from a Bedrock provider under a custom name.
func TestOutput_UnparsedResponse(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		mode     pii.OutputMode
		closed   bool
		withheld bool
	}{{pii.OutputRedact, true, true}, {pii.OutputBlock, true, true}, {pii.OutputRedact, false, false}, {pii.OutputDetect, true, false}} {
		p := outputPlugin(t, pii.Config{Output: pii.OutputConfig{Mode: c.mode, FailClosed: &c.closed}}, nil, nil)
		ctx := openAttempt(t, p, schemas.TextCompletionStreamRequest, "hi")
		raw := `{"outputs":[{"text":"mail ` + leakedEmail + `"}]}`
		chunk := &schemas.BifrostResponse{TextCompletionResponse: &schemas.BifrostTextCompletionResponse{ExtraFields: schemas.BifrostResponseExtraFields{RawResponse: raw}}}
		got, bifrostErr, _ := p.PostLLMHook(ctx, chunk, nil)
		if bifrostErr != nil {
			t.Fatal(bifrostErr.Error.Message)
		}
		released, err := p.HTTPTransportStreamChunkHook(ctx, nil, &schemas.BifrostStreamChunk{BifrostTextCompletionResponse: got.TextCompletionResponse})
		refused, _ := errors.AsType[*schemas.StreamInterceptionError](err)
		if c.withheld {
			if refused == nil || errorType(refused.BifrostError) != "pii_output_unavailable" || strings.Contains(encoded(t, got), "jane.roe") {
				t.Errorf("%s: released %s with %v", c.mode, encoded(t, got), err)
			}
		} else if err != nil || released.BifrostTextCompletionResponse.ExtraFields.RawResponse != raw {
			t.Errorf("%s with fail_closed %v: chunk %+v, %v", c.mode, c.closed, released, err)
		}
		if n := p.Status()["output"].(map[string]any)["errors_total"]; n != int64(1) {
			t.Errorf("%s with fail_closed %v counted %v errors", c.mode, c.closed, n)
		}
	}
}

// TestOutput_RawEvents covers stream events whose text reaches the caller only when
// Bifrost forwards the provider's own stream, as it does in detect mode.
func TestOutput_RawEvents(t *testing.T) {
	t.Parallel()
	const maps = `{"event_type":"step.start","index":1,"step":{"type":"google_maps_result","result":[{"name":"HQ","contact":"jane.roe@corp.test"}]}}`
	for name, event := range map[string]schemas.BifrostResponsesStreamResponse{
		"Anthropic block without a typed form": {ExtraFields: schemas.BifrostResponseExtraFields{
			RawResponse: `{"type":"content_block_start","index":1,"content_block":{"type":"mcp_tool_result","tool_use_id":"m","content":[{"type":"text","text":"owner is jane.roe@corp.test"}]}}`,
		}},
		"Interactions step without a typed form": {Type: schemas.ResponsesStreamResponseTypeInteractionEvent, ExtraFields: schemas.BifrostResponseExtraFields{RawResponse: maps}},
		"first frame of a resumed stream": {Type: schemas.ResponsesStreamResponseTypeCreated, ExtraFields: schemas.BifrostResponseExtraFields{
			RawResponse: `{"event_type":"interaction.status_update"}` + "\n" + maps, RawResponseFormat: schemas.RawResponseFormatGeminiInteractionsStreamEvent,
		}},
	} {
		for mode, flagged := range map[pii.OutputMode]int64{pii.OutputDetect: 1, pii.OutputRedact: 0} {
			p := outputPlugin(t, pii.Config{Output: pii.OutputConfig{Mode: mode}}, nil, nil)
			raw := event.ExtraFields.RawResponse
			got, bifrostErr, _ := p.PostLLMHook(openAttempt(t, p, schemas.ResponsesStreamRequest, "hi"), &schemas.BifrostResponse{ResponsesStreamResponse: &event}, nil)
			if bifrostErr != nil {
				t.Fatal(bifrostErr.Error.Message)
			}
			if sent := got.ResponsesStreamResponse.ExtraFields.RawResponse; mode == pii.OutputDetect && sent != raw || mode == pii.OutputRedact && sent != nil {
				t.Errorf("%s, %s: sent %v", name, mode, sent)
			}
			if status := p.Status()["output"].(map[string]any); status["flagged_total"] != flagged || status["errors_total"] != int64(0) {
				t.Errorf("%s, %s: %v", name, mode, status)
			}
		}
	}
}

func TestOutput_OffByDefault(t *testing.T) {
	t.Parallel()
	p := outputPlugin(t, pii.Config{}, nil, nil)
	ctx := openAttempt(t, p, schemas.ChatCompletionRequest, "hi")
	resp := &schemas.BifrostResponse{SpeechResponse: &schemas.BifrostSpeechResponse{}}
	failure := &schemas.BifrostError{Error: &schemas.ErrorField{Message: leakedEmail}}
	if got, gotErr, _ := p.PostLLMHook(ctx, resp, failure); got != resp || gotErr != failure {
		t.Fatalf("PostLLMHook changed its input: %v %v", got, gotErr)
	}
	chunk := &schemas.BifrostStreamChunk{BifrostChatResponse: &schemas.BifrostChatResponse{ID: leakedEmail}}
	if got, err := p.HTTPTransportStreamChunkHook(ctx, nil, chunk); got != chunk || err != nil {
		t.Fatalf("stream chunk hook: %v %v", got, err)
	}
	body := &schemas.HTTPResponse{StatusCode: http.StatusOK, Body: []byte(leakedEmail)}
	if err := p.HTTPTransportPostHook(ctx, nil, body); err != nil || string(body.Body) != leakedEmail || body.StatusCode != http.StatusOK {
		t.Fatalf("transport hook: %v %+v", err, body)
	}
	if _, reported := p.Status()["output"]; reported {
		t.Fatal("status reports output inspection while it is off")
	}
}

func TestOutput_Config(t *testing.T) {
	t.Parallel()
	var cfg pii.Config
	raw := map[string]any{"output": map[string]any{"mode": "block", "entities": []any{"SSN"}, "fail_closed": false, "timeout": "2s"}}
	if err := (plugin.Deps{}).DecodeSection(raw, &cfg); err != nil {
		t.Fatal(err)
	}
	if cfg.Output.Mode != pii.OutputBlock || !slices.Equal(cfg.Output.Entities, []pii.Entity{pii.EntitySSN}) || *cfg.Output.FailClosed || cfg.Output.Timeout != 2*time.Second {
		t.Fatalf("decoded %+v", cfg.Output)
	}
	for _, bad := range []pii.OutputConfig{
		{Mode: "mask"},
		{Mode: pii.OutputRedact, Entities: []pii.Entity{" "}},
		{Mode: pii.OutputRedact, Entities: []pii.Entity{pii.EntityPerson}},
	} {
		if _, err := pii.New(pii.Config{Output: bad}, nil, nil); err == nil {
			t.Errorf("accepted %+v", bad)
		}
	}

	if _, err := pii.New(pii.Config{Output: pii.OutputConfig{Entities: []pii.Entity{pii.EntityPerson}}}, nil, nil); err != nil {
		t.Errorf("checked the entities of an inspection that is off: %v", err)
	}

	srv := presidioServer(t, []pii.Entity{pii.EntityPerson}, func(http.ResponseWriter, *http.Request) {})
	names, err := pii.New(pii.Config{
		Backend: "presidio", PresidioURLs: map[string]string{"en": srv.URL}, Entities: []pii.Entity{pii.EntityEmail},
		Output: pii.OutputConfig{Mode: pii.OutputRedact, Entities: []pii.Entity{pii.EntityPerson}},
	}, srv.Client(), nil)
	if err != nil {
		t.Fatalf("refused an entity only the output needs Presidio for: %v", err)
	}
	if _, err := names.CompilePolicy(t.Context(), map[string]any{"entities": []any{"EMAIL_ADDRESS"}}); err != nil {
		t.Errorf("refused the same settings on a policy reload: %v", err)
	}

	// Output entities replace the request's: an address passes, an SSN does not.
	p := outputPlugin(t, pii.Config{Output: pii.OutputConfig{Mode: pii.OutputRedact, Entities: []pii.Entity{pii.EntitySSN}}}, nil, nil)
	far := strings.Repeat(" words", 80) + " "
	_, all, bifrostErr := streamChat(t, p, openAttempt(t, p, schemas.ChatCompletionStreamRequest, "hi"), leakedEmail+" has 536-90-4399"+far+"536-90-4398", 9, false)
	if want := leakedEmail + " has [REDACTED_SSN]" + far + "[REDACTED_SSN]"; bifrostErr != nil || all != want {
		t.Fatalf("got %q, want %q (%+v)", all, want, bifrostErr)
	}
	status := fmt.Sprint(p.Status()["output"])
	if strings.Contains(status, "536-90") || !strings.Contains(status, "entity_counts:map[SSN:2]") || !strings.Contains(status, "redacted_total:1 ") {
		t.Fatalf("status: %s", status)
	}
}
