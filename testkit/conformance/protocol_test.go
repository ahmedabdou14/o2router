package conformance_test

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"

	anthropic "github.com/anthropics/anthropic-sdk-go/v2"
	anthropicoption "github.com/anthropics/anthropic-sdk-go/v2/option"
	"github.com/openai/openai-go/v3"
	"github.com/openai/openai-go/v3/option"
	"github.com/openai/openai-go/v3/responses"
	"github.com/openai/openai-go/v3/shared"

	"github.com/ahmedabdou14/o2router/edge"
	"github.com/ahmedabdou14/o2router/plugins/usage"
)

func TestConformance_OpenAIChatCompletions(t *testing.T) {
	var mu sync.Mutex
	var upstreamBodies []string

	const (
		rawEmail = "alice-conformance@acme.example"
		rawSSN   = "123-45-6789"
	)

	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if handleModelsList(w, r) {
			return
		}
		raw := mustReadBody(t, r)
		mu.Lock()
		upstreamBodies = append(upstreamBodies, string(raw))
		mu.Unlock()

		var req struct {
			Model          string           `json:"model"`
			Stream         bool             `json:"stream"`
			Tools          []map[string]any `json:"tools"`
			ResponseFormat map[string]any   `json:"response_format"`
			Messages       []struct {
				Role    string `json:"role"`
				Content string `json:"content"`
			} `json:"messages"`
		}
		_ = json.Unmarshal(raw, &req)
		prompt := ""
		if len(req.Messages) > 0 {
			prompt = req.Messages[0].Content
		}

		// Inject a synthetic internal Bifrost header to prove scrub strips it.
		w.Header().Set("X-Bifrost-Internal-Debug", "must-be-stripped")

		switch {
		case len(req.Tools) > 0 && req.Stream:
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			fl, _ := w.(http.Flusher)
			chunks := []string{
				`data: {"id":"chatcmpl-ptc-s","object":"chat.completion.chunk","created":1700000000,"model":"` + req.Model + `","choices":[{"index":0,"delta":{"role":"assistant","tool_calls":[{"index":0,"id":"call_a","type":"function","function":{"name":"lookup_email","arguments":"{\"email\":\"<EMA"}},{"index":1,"id":"call_b","type":"function","function":{"name":"verify_ssn","arguments":"{\"ssn\":\"<SS"}}]},"finish_reason":null}]}` + "\n\n",
				`data: {"id":"chatcmpl-ptc-s","object":"chat.completion.chunk","created":1700000000,"model":"` + req.Model + `","choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"function":{"arguments":"IL_ADDRESS_1>\"}"}},{"index":1,"function":{"arguments":"N_1>\"}"}}]},"finish_reason":"tool_calls"}],"usage":{"prompt_tokens":20,"completion_tokens":14,"total_tokens":34}}` + "\n\n",
				"data: [DONE]\n\n",
			}
			for _, ch := range chunks {
				_, _ = io.WriteString(w, ch)
				if fl != nil {
					fl.Flush()
				}
			}

		case len(req.Tools) > 0:
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":      "chatcmpl-ptc",
				"object":  "chat.completion",
				"created": 1700000000,
				"model":   req.Model,
				"choices": []map[string]any{{
					"index": 0,
					"message": map[string]any{
						"role":    "assistant",
						"content": nil,
						"tool_calls": []map[string]any{
							{
								"id":   "call_email_1",
								"type": "function",
								"function": map[string]any{
									"name":      "lookup_email",
									"arguments": `{"email":"<EMAIL_ADDRESS_1>"}`,
								},
							},
							{
								"id":   "call_ssn_2",
								"type": "function",
								"function": map[string]any{
									"name":      "verify_ssn",
									"arguments": `{"ssn":"<SSN_1>"}`,
								},
							},
						},
					},
					"finish_reason": "tool_calls",
				}},
				"usage": map[string]any{"prompt_tokens": 18, "completion_tokens": 12, "total_tokens": 30},
			})

		case req.ResponseFormat != nil:
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":      "chatcmpl-json",
				"object":  "chat.completion",
				"created": 1700000000,
				"model":   req.Model,
				"choices": []map[string]any{{
					"index": 0,
					"message": map[string]any{
						"role":    "assistant",
						"content": `{"contact":"<EMAIL_ADDRESS_1>","verified":true}`,
					},
					"finish_reason": "stop",
				}},
				"usage": map[string]any{"prompt_tokens": 15, "completion_tokens": 9, "total_tokens": 24},
			})

		case strings.Contains(prompt, "REASONING_TEST") && req.Stream:
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			fl, _ := w.(http.Flusher)
			chunks := []string{
				`data: {"id":"chatcmpl-rs","object":"chat.completion.chunk","created":1700000000,"model":"` + req.Model + `","choices":[{"index":0,"delta":{"role":"assistant","reasoning_content":"Thinking about <EMA"},"finish_reason":null}]}` + "\n\n",
				`data: {"id":"chatcmpl-rs","object":"chat.completion.chunk","created":1700000000,"model":"` + req.Model + `","choices":[{"index":0,"delta":{"reasoning_content":"IL_ADDRESS_1> now."},"finish_reason":null}]}` + "\n\n",
				`data: {"id":"chatcmpl-rs","object":"chat.completion.chunk","created":1700000000,"model":"` + req.Model + `","choices":[{"index":0,"delta":{"content":"Answer for <EMAIL_ADDRESS_1>"},"finish_reason":"stop"}],"usage":{"prompt_tokens":16,"completion_tokens":11,"total_tokens":27}}` + "\n\n",
				"data: [DONE]\n\n",
			}
			for _, ch := range chunks {
				_, _ = io.WriteString(w, ch)
				if fl != nil {
					fl.Flush()
				}
			}

		case strings.Contains(prompt, "REASONING_TEST"):
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":      "chatcmpl-r",
				"object":  "chat.completion",
				"created": 1700000000,
				"model":   req.Model,
				"choices": []map[string]any{{
					"index": 0,
					"message": map[string]any{
						"role":              "assistant",
						"reasoning_content": "Checked account <EMAIL_ADDRESS_1> carefully.",
						"content":           "Done for <EMAIL_ADDRESS_1>.",
					},
					"finish_reason": "stop",
				}},
				"usage": map[string]any{"prompt_tokens": 14, "completion_tokens": 10, "total_tokens": 24},
			})

		case req.Stream:
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			fl, _ := w.(http.Flusher)
			chunks := []string{
				`data: {"id":"chatcmpl-s","object":"chat.completion.chunk","created":1700000000,"model":"` + req.Model + `","choices":[{"index":0,"delta":{"role":"assistant","content":"Hello <EMA"},"finish_reason":null}]}` + "\n\n",
				`data: {"id":"chatcmpl-s","object":"chat.completion.chunk","created":1700000000,"model":"` + req.Model + `","choices":[{"index":0,"delta":{"content":"IL_ADDRESS_"},"finish_reason":null}]}` + "\n\n",
				`data: {"id":"chatcmpl-s","object":"chat.completion.chunk","created":1700000000,"model":"` + req.Model + `","choices":[{"index":0,"delta":{"content":"1>!"},"finish_reason":"stop"}],"usage":{"prompt_tokens":10,"completion_tokens":6,"total_tokens":16}}` + "\n\n",
				"data: [DONE]\n\n",
			}
			for _, ch := range chunks {
				_, _ = io.WriteString(w, ch)
				if fl != nil {
					fl.Flush()
				}
			}

		default:
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":      "chatcmpl-ns",
				"object":  "chat.completion",
				"created": 1700000000,
				"model":   req.Model,
				"choices": []map[string]any{{
					"index": 0,
					"message": map[string]any{
						"role":    "assistant",
						"content": "Confirmed for <EMAIL_ADDRESS_1>.",
					},
					"finish_reason": "stop",
				}},
				"usage": map[string]any{"prompt_tokens": 12, "completion_tokens": 5, "total_tokens": 17},
			})
		}
	})

	s := startFullStack(t, upstream, stackConfig{})
	c := newSDKClients(t, s, "sk-bf-vk-proto-chat")
	ctx := t.Context()
	const model = "openai/gpt-4o-mini"

	// The public listener never serves the admin API.
	if adminResp := s.Do(http.MethodGet, "/api/providers", nil, nil); adminResp.StatusCode() != http.StatusNotFound {
		t.Fatalf("expected /api/providers 404 on the public listener, got %d", adminResp.StatusCode())
	}

	// 1. Non-streaming chat completion.
	var httpResp *http.Response
	chat, err := c.OpenAI.Chat.Completions.New(ctx, openai.ChatCompletionNewParams{
		Model:    model,
		Messages: []openai.ChatCompletionMessageParamUnion{openai.UserMessage("Contact " + rawEmail)},
	}, option.WithResponseInto(&httpResp))
	if err != nil {
		t.Fatalf("non-stream chat: %v", err)
	}
	if len(chat.Choices) != 1 || chat.Choices[0].Message.Content != "Confirmed for "+rawEmail+"." {
		t.Fatalf("unexpected non-stream content: %s", chat.RawJSON())
	}
	if chat.Usage.PromptTokens != 12 || chat.Usage.CompletionTokens != 5 {
		t.Fatalf("non-stream chat usage = %+v", chat.Usage)
	}
	if got := httpResp.Header.Get("X-O2Router-PII-Masked"); got != "EMAIL_ADDRESS=1" {
		t.Fatalf("expected X-O2Router-PII-Masked=EMAIL_ADDRESS=1, got %q", got)
	}
	if got := httpResp.Header.Get("X-Bifrost-Internal-Debug"); got != "" {
		t.Fatalf("expected scrub to strip X-Bifrost-Internal-Debug, got %q", got)
	}

	// 2. Streaming chat completion with a placeholder split across chunks.
	streamed, _ := c.streamChat(t, openai.ChatCompletionNewParams{
		Model:    model,
		Messages: []openai.ChatCompletionMessageParamUnion{openai.UserMessage("Stream to " + rawEmail)},
	})
	if got := streamed.Choices[0].Message.Content; got != "Hello "+rawEmail+"!" {
		t.Fatalf("streamed chat content = %q, want %q", got, "Hello "+rawEmail+"!")
	}
	if streamed.Usage.PromptTokens != 10 || streamed.Usage.CompletionTokens != 6 {
		t.Fatalf("streamed chat usage = %+v", streamed.Usage)
	}

	// 3. Parallel tool calls, non-streaming and streaming.
	tools := []openai.ChatCompletionToolUnionParam{
		openai.ChatCompletionFunctionTool(shared.FunctionDefinitionParam{Name: "lookup_email", Parameters: shared.FunctionParameters{"type": "object"}}),
		openai.ChatCompletionFunctionTool(shared.FunctionDefinitionParam{Name: "verify_ssn", Parameters: shared.FunctionParameters{"type": "object"}}),
	}
	assertToolArgs := func(label string, calls []openai.ChatCompletionMessageToolCallUnion) {
		t.Helper()
		if len(calls) != 2 {
			t.Fatalf("%s: expected 2 parallel tool calls, got %d", label, len(calls))
		}
		var arg0, arg1 map[string]string
		if err := json.Unmarshal([]byte(calls[0].Function.Arguments), &arg0); err != nil {
			t.Fatalf("%s: tool call 0 arguments %q: %v", label, calls[0].Function.Arguments, err)
		}
		if err := json.Unmarshal([]byte(calls[1].Function.Arguments), &arg1); err != nil {
			t.Fatalf("%s: tool call 1 arguments %q: %v", label, calls[1].Function.Arguments, err)
		}
		if arg0["email"] != rawEmail || arg1["ssn"] != rawSSN {
			t.Fatalf("%s: tool call arguments not restored: arg0=%v arg1=%v", label, arg0, arg1)
		}
	}
	toolChat, err := c.OpenAI.Chat.Completions.New(ctx, openai.ChatCompletionNewParams{
		Model:    model,
		Tools:    tools,
		Messages: []openai.ChatCompletionMessageParamUnion{openai.UserMessage("Check " + rawEmail + " and SSN " + rawSSN)},
	})
	if err != nil {
		t.Fatalf("parallel tools: %v", err)
	}
	assertToolArgs("non-stream", toolChat.Choices[0].Message.ToolCalls)

	toolStream, _ := c.streamChat(t, openai.ChatCompletionNewParams{
		Model:    model,
		Tools:    tools,
		Messages: []openai.ChatCompletionMessageParamUnion{openai.UserMessage("Stream check " + rawEmail + " and SSN " + rawSSN)},
	})
	assertToolArgs("stream", toolStream.Choices[0].Message.ToolCalls)

	// 4. JSON structured output (response_format).
	jsonChat, err := c.OpenAI.Chat.Completions.New(ctx, openai.ChatCompletionNewParams{
		Model: model,
		ResponseFormat: openai.ChatCompletionNewParamsResponseFormatUnion{
			OfJSONSchema: &shared.ResponseFormatJSONSchemaParam{JSONSchema: shared.ResponseFormatJSONSchemaJSONSchemaParam{
				Name:   "contact_result",
				Strict: openai.Bool(true),
				Schema: map[string]any{
					"type": "object",
					"properties": map[string]any{
						"contact":  map[string]any{"type": "string"},
						"verified": map[string]any{"type": "boolean"},
					},
					"required": []string{"contact", "verified"},
				},
			}},
		},
		Messages: []openai.ChatCompletionMessageParamUnion{openai.UserMessage("Return JSON for " + rawEmail)},
	})
	if err != nil {
		t.Fatalf("json response_format: %v", err)
	}
	var structured struct {
		Contact  string `json:"contact"`
		Verified bool   `json:"verified"`
	}
	if err := json.Unmarshal([]byte(jsonChat.Choices[0].Message.Content), &structured); err != nil {
		t.Fatalf("structured content %q: %v", jsonChat.Choices[0].Message.Content, err)
	}
	if structured.Contact != rawEmail || !structured.Verified {
		t.Fatalf("unexpected structured output: %+v", structured)
	}

	// 5. Reasoning fields, non-streaming and streaming. The SDK does not type
	// reasoning_content, so it is read from the fields it leaves untyped.
	reasonChat, err := c.OpenAI.Chat.Completions.New(ctx, openai.ChatCompletionNewParams{
		Model:    model,
		Messages: []openai.ChatCompletionMessageParamUnion{openai.UserMessage("REASONING_TEST for " + rawEmail)},
	})
	if err != nil {
		t.Fatalf("reasoning non-stream: %v", err)
	}
	msg := reasonChat.Choices[0].Message
	if got := extraText(t, msg.JSON.ExtraFields, "reasoning_content", "reasoning"); got != "Checked account "+rawEmail+" carefully." {
		t.Fatalf("non-stream reasoning not restored: %q", got)
	}
	if msg.Content != "Done for "+rawEmail+"." {
		t.Fatalf("non-stream content after reasoning = %q", msg.Content)
	}

	reasonStream, chunks := c.streamChat(t, openai.ChatCompletionNewParams{
		Model:    model,
		Messages: []openai.ChatCompletionMessageParamUnion{openai.UserMessage("REASONING_TEST stream for " + rawEmail)},
	})
	var reasoning strings.Builder
	for _, chunk := range chunks {
		for _, choice := range chunk.Choices {
			reasoning.WriteString(extraText(t, choice.Delta.JSON.ExtraFields, "reasoning_content", "reasoning"))
		}
	}
	if reasoning.String() != "Thinking about "+rawEmail+" now." {
		t.Fatalf("streamed reasoning mismatch: got %q", reasoning.String())
	}
	if got := reasonStream.Choices[0].Message.Content; got != "Answer for "+rawEmail {
		t.Fatalf("streamed content mismatch: got %q", got)
	}

	// Verify upstream never saw raw PII on any of the 7 chat requests.
	mu.Lock()
	capturedUpstream := append([]string(nil), upstreamBodies...)
	mu.Unlock()
	if len(capturedUpstream) != 7 {
		t.Fatalf("expected 7 upstream chat requests, got %d", len(capturedUpstream))
	}
	for i, body := range capturedUpstream {
		assertNoSubstrings(t, "chat upstream request", body, rawEmail, rawSSN)
		var decoded struct {
			Messages []struct {
				Content string `json:"content"`
			} `json:"messages"`
		}
		if err := json.Unmarshal([]byte(body), &decoded); err != nil {
			t.Fatalf("unmarshal upstream chat request %d: %v", i, err)
		}
		if len(decoded.Messages) == 0 || !strings.Contains(decoded.Messages[0].Content, "<EMAIL_ADDRESS_1>") {
			t.Fatalf("upstream chat request %d missing masked placeholder: %s", i, body)
		}
	}

	// Verify single settlement per request and zero leaked in-flight leases.
	events := waitUsageEvents(t, s, 7)
	for _, ev := range events {
		if ev.Outcome != usage.OutcomeSuccess || ev.InputTokens <= 0 || ev.OutputTokens <= 0 {
			t.Fatalf("unexpected chat usage event: %+v", ev)
		}
	}
	assertZeroInFlight(t, s.Limits)
}

func TestConformance_OpenAIResponsesAPI(t *testing.T) {
	var mu sync.Mutex
	var upstreamBodies []string

	const (
		userEmail  = "requester@sovereign.example"
		shellEmail = "shell-ops@sovereign.example"
		shellSSN   = "123-45-6789"
	)

	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if handleModelsList(w, r) {
			return
		}
		if r.URL.Path != "/v1/responses" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		raw := mustReadBody(t, r)
		mu.Lock()
		upstreamBodies = append(upstreamBodies, string(raw))
		mu.Unlock()

		var req struct {
			Model  string `json:"model"`
			Stream bool   `json:"stream"`
		}
		_ = json.Unmarshal(raw, &req)
		if req.Model == "" {
			req.Model = "gpt-4o-mini"
		}

		if req.Stream {
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			fl, _ := w.(http.Flusher)
			sseFrames := []struct{ typ, data string }{
				{"response.created", `{"type":"response.created","sequence_number":0,"response":{"id":"resp_s1","object":"response","status":"in_progress","model":"` + req.Model + `","output":[]}}`},
				{"response.in_progress", `{"type":"response.in_progress","sequence_number":1,"response":{"id":"resp_s1","object":"response","status":"in_progress","model":"` + req.Model + `","output":[]}}`},
				{"response.output_item.added", `{"type":"response.output_item.added","sequence_number":2,"output_index":0,"item":{"id":"fc_1","type":"function_call","call_id":"call_resp_1","name":"audit_shell","arguments":"","status":"in_progress"}}`},
				{"response.function_call_arguments.delta", `{"type":"response.function_call_arguments.delta","sequence_number":3,"item_id":"fc_1","output_index":0,"delta":"{\"owner\":\"<EMA"}`},
				{"response.function_call_arguments.delta", `{"type":"response.function_call_arguments.delta","sequence_number":4,"item_id":"fc_1","output_index":0,"delta":"IL_ADDRESS_2>\",\"ssn\":\"<SSN_1>\"}"}`},
				{"response.function_call_arguments.done", `{"type":"response.function_call_arguments.done","sequence_number":5,"item_id":"fc_1","output_index":0,"arguments":"{\"owner\":\"<EMAIL_ADDRESS_2>\",\"ssn\":\"<SSN_1>\"}"}`},
				{"response.output_item.done", `{"type":"response.output_item.done","sequence_number":6,"output_index":0,"item":{"id":"fc_1","type":"function_call","call_id":"call_resp_1","name":"audit_shell","arguments":"{\"owner\":\"<EMAIL_ADDRESS_2>\",\"ssn\":\"<SSN_1>\"}","status":"completed"}}`},
				{"response.output_item.added", `{"type":"response.output_item.added","sequence_number":7,"output_index":1,"item":{"id":"msg_1","type":"message","role":"assistant","status":"in_progress","content":[]}}`},
				{"response.content_part.added", `{"type":"response.content_part.added","sequence_number":8,"item_id":"msg_1","output_index":1,"content_index":0,"part":{"type":"output_text","text":"","annotations":[]}}`},
				{"response.output_text.delta", `{"type":"response.output_text.delta","sequence_number":9,"item_id":"msg_1","output_index":1,"content_index":0,"delta":"Notified <EMA"}`},
				{"response.output_text.delta", `{"type":"response.output_text.delta","sequence_number":10,"item_id":"msg_1","output_index":1,"content_index":0,"delta":"IL_ADDRESS_1> about <EMAIL_ADDRESS_2> and <SSN_1>."}`},
				{"response.output_text.done", `{"type":"response.output_text.done","sequence_number":11,"item_id":"msg_1","output_index":1,"content_index":0,"text":"Notified <EMAIL_ADDRESS_1> about <EMAIL_ADDRESS_2> and <SSN_1>."}`},
				{"response.content_part.done", `{"type":"response.content_part.done","sequence_number":12,"item_id":"msg_1","output_index":1,"content_index":0,"part":{"type":"output_text","text":"Notified <EMAIL_ADDRESS_1> about <EMAIL_ADDRESS_2> and <SSN_1>.","annotations":[]}}`},
				{"response.output_item.done", `{"type":"response.output_item.done","sequence_number":13,"output_index":1,"item":{"id":"msg_1","type":"message","role":"assistant","status":"completed","content":[{"type":"output_text","text":"Notified <EMAIL_ADDRESS_1> about <EMAIL_ADDRESS_2> and <SSN_1>.","annotations":[]}]}}`},
				{"response.completed", `{"type":"response.completed","sequence_number":14,"response":{"id":"resp_s1","object":"response","status":"completed","model":"` + req.Model + `","output":[{"id":"fc_1","type":"function_call","call_id":"call_resp_1","name":"audit_shell","arguments":"{\"owner\":\"<EMAIL_ADDRESS_2>\",\"ssn\":\"<SSN_1>\"}","status":"completed"},{"id":"msg_1","type":"message","role":"assistant","status":"completed","content":[{"type":"output_text","text":"Notified <EMAIL_ADDRESS_1> about <EMAIL_ADDRESS_2> and <SSN_1>.","annotations":[]}]}],"usage":{"input_tokens":22,"output_tokens":13,"total_tokens":35}}}`},
			}
			for _, f := range sseFrames {
				_, _ = io.WriteString(w, "event: "+f.typ+"\ndata: "+f.data+"\n\n")
				if fl != nil {
					fl.Flush()
				}
			}
			return
		}

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id":     "resp_ns1",
			"object": "response",
			"status": "completed",
			"model":  req.Model,
			"output": []map[string]any{
				{
					"id":        "fc_ns_1",
					"type":      "function_call",
					"call_id":   "call_shell_audit",
					"name":      "audit_shell",
					"arguments": `{"owner":"<EMAIL_ADDRESS_2>","ssn":"<SSN_1>"}`,
					"status":    "completed",
				},
				{
					"id":     "msg_ns_1",
					"type":   "message",
					"role":   "assistant",
					"status": "completed",
					"content": []map[string]any{{
						"type":        "output_text",
						"text":        "Summary for <EMAIL_ADDRESS_1>: stdout had <EMAIL_ADDRESS_2>, stderr had <SSN_1>.",
						"annotations": []any{},
					}},
				},
			},
			"usage": map[string]any{
				"input_tokens":  25,
				"output_tokens": 15,
				"total_tokens":  40,
			},
		})
	})

	s := startFullStack(t, upstream, stackConfig{})
	c := newSDKClients(t, s, "sk-bf-vk-proto-responses")
	params := responses.ResponseNewParams{
		Model: "openai/gpt-4o-mini",
		Tools: []responses.ToolUnionParam{{OfFunction: &responses.FunctionToolParam{
			Name:       "audit_shell",
			Parameters: map[string]any{"type": "object"},
		}}},
		Input: responses.ResponseNewParamsInputUnion{OfInputItemList: responses.ResponseInputParam{
			responses.ResponseInputItemParamOfMessage("Review command output for "+userEmail, responses.EasyInputMessageRoleUser),
			responses.ResponseInputItemParamOfShellCallOutput("shell_1", []responses.ResponseFunctionShellCallOutputContentParam{{
				Stdout:  "OWNER_EMAIL=" + shellEmail,
				Stderr:  "LEAKED_SSN=" + shellSSN,
				Outcome: responses.ResponseFunctionShellCallOutputContentOutcomeUnionParam{OfExit: &responses.ResponseFunctionShellCallOutputContentOutcomeExitParam{ExitCode: 0}},
			}}),
		}},
	}
	assertArgs := func(label, raw string) {
		t.Helper()
		var args map[string]string
		if err := json.Unmarshal([]byte(raw), &args); err != nil {
			t.Fatalf("%s: function_call arguments %q: %v", label, raw, err)
		}
		if args["owner"] != shellEmail || args["ssn"] != shellSSN {
			t.Fatalf("%s: function_call arguments not restored: %+v", label, args)
		}
	}

	// 1. Non-streaming /v1/responses with tool call + shell_call_output PII restoration.
	resp, err := c.OpenAI.Responses.New(t.Context(), params)
	if err != nil {
		t.Fatalf("responses non-stream: %v", err)
	}
	if resp.Status != responses.ResponseStatusCompleted || len(resp.Output) != 2 {
		t.Fatalf("unexpected responses non-stream payload: %s", resp.RawJSON())
	}
	assertArgs("non-stream", resp.Output[0].AsFunctionCall().Arguments)
	wantText := "Summary for " + userEmail + ": stdout had " + shellEmail + ", stderr had " + shellSSN + "."
	if got := resp.OutputText(); got != wantText {
		t.Fatalf("responses text = %q, want %q", got, wantText)
	}
	if resp.Usage.InputTokens != 25 || resp.Usage.OutputTokens != 15 {
		t.Fatalf("responses non-stream usage = %+v", resp.Usage)
	}

	// 2. Streaming /v1/responses with placeholders split across tool call arguments and output text.
	stream := c.OpenAI.Responses.NewStreaming(t.Context(), params)
	var argDeltas, textDeltas strings.Builder
	var doneArgs, doneText string
	var completed *responses.Response
	for stream.Next() {
		if completed != nil {
			t.Fatalf("event after response.completed: %s", stream.Current().RawJSON())
		}
		switch ev := stream.Current().AsAny().(type) {
		case responses.ResponseFunctionCallArgumentsDeltaEvent:
			argDeltas.WriteString(ev.Delta)
		case responses.ResponseFunctionCallArgumentsDoneEvent:
			doneArgs = ev.Arguments
		case responses.ResponseTextDeltaEvent:
			textDeltas.WriteString(ev.Delta)
		case responses.ResponseTextDoneEvent:
			doneText = ev.Text
		case responses.ResponseCompletedEvent:
			completed = &ev.Response
		}
	}
	if err := stream.Err(); err != nil {
		t.Fatalf("responses stream: %v", err)
	}
	c.assertNoDone(t)
	if completed == nil {
		t.Fatal("Responses stream did not end with response.completed")
	}
	assertArgs("stream deltas", argDeltas.String())
	assertArgs("response.function_call_arguments.done", doneArgs)
	wantStreamText := "Notified " + userEmail + " about " + shellEmail + " and " + shellSSN + "."
	if textDeltas.String() != wantStreamText {
		t.Fatalf("streamed Responses text deltas = %q, want %q", textDeltas.String(), wantStreamText)
	}
	if doneText != wantStreamText {
		t.Fatalf("response.output_text.done = %q, want %q", doneText, wantStreamText)
	}
	if completed.Usage.InputTokens != 22 || completed.Usage.OutputTokens != 13 {
		t.Fatalf("response.completed usage = %+v", completed.Usage)
	}

	// Verify upstream never saw raw PII in either /v1/responses request (including shell_call_output).
	mu.Lock()
	capturedUpstream := append([]string(nil), upstreamBodies...)
	mu.Unlock()
	if len(capturedUpstream) != 2 {
		t.Fatalf("expected 2 upstream /v1/responses calls, got %d", len(capturedUpstream))
	}
	for _, body := range capturedUpstream {
		assertNoSubstrings(t, "responses upstream request", body, userEmail, shellEmail, shellSSN)
		// Decode JSON strings so HTML-escaped angle brackets (\u003c / \u003e) match cleanly.
		var decoded struct {
			Input []struct {
				Type   string `json:"type"`
				Output []struct {
					Stdout string `json:"stdout"`
					Stderr string `json:"stderr"`
				} `json:"output"`
			} `json:"input"`
		}
		if err := json.Unmarshal([]byte(body), &decoded); err != nil {
			t.Fatalf("unmarshal upstream /v1/responses body: %v", err)
		}
		foundShell := false
		for _, item := range decoded.Input {
			if item.Type == "shell_call_output" && len(item.Output) == 1 {
				foundShell = true
				if !strings.Contains(item.Output[0].Stdout, "<EMAIL_ADDRESS_2>") || !strings.Contains(item.Output[0].Stderr, "<SSN_1>") {
					t.Fatalf("upstream shell_call_output missing masked placeholders: %+v", item.Output[0])
				}
			}
		}
		if !foundShell {
			t.Fatalf("upstream /v1/responses missing shell_call_output item: %s", body)
		}
	}

	events := waitUsageEvents(t, s, 2)
	if events[0].InputTokens != 25 || events[0].OutputTokens != 15 {
		t.Fatalf("unexpected non-stream responses usage: %+v", events[0])
	}
	if events[1].InputTokens != 22 || events[1].OutputTokens != 13 {
		t.Fatalf("unexpected stream responses usage: %+v", events[1])
	}
	assertZeroInFlight(t, s.Limits)
}

func TestConformance_AnthropicMessagesAPI(t *testing.T) {
	const rawEmail = "claude-client@sovereign.example"

	var mu sync.Mutex
	var upstreamBodies []string

	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if handleModelsList(w, r) {
			return
		}
		raw := mustReadBody(t, r)
		mu.Lock()
		upstreamBodies = append(upstreamBodies, string(raw))
		mu.Unlock()

		var req struct {
			Model  string `json:"model"`
			Stream bool   `json:"stream"`
		}
		_ = json.Unmarshal(raw, &req)
		if req.Model == "" {
			req.Model = "gpt-4o-mini"
		}

		if req.Stream {
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			fl, _ := w.(http.Flusher)
			frames := []struct{ typ, data string }{
				{"response.created", `{"type":"response.created","sequence_number":0,"response":{"id":"resp_a1","object":"response","status":"in_progress","model":"` + req.Model + `","output":[]}}`},
				{"response.output_item.added", `{"type":"response.output_item.added","sequence_number":1,"output_index":0,"item":{"id":"msg_a1","type":"message","role":"assistant","status":"in_progress","content":[]}}`},
				{"response.content_part.added", `{"type":"response.content_part.added","sequence_number":2,"item_id":"msg_a1","output_index":0,"content_index":0,"part":{"type":"output_text","text":"","annotations":[]}}`},
				{"response.output_text.delta", `{"type":"response.output_text.delta","sequence_number":3,"item_id":"msg_a1","output_index":0,"content_index":0,"delta":"Hello via Anthropic to <EMA"}`},
				{"response.output_text.delta", `{"type":"response.output_text.delta","sequence_number":4,"item_id":"msg_a1","output_index":0,"content_index":0,"delta":"IL_ADDRESS_1>."}`},
				{"response.output_text.done", `{"type":"response.output_text.done","sequence_number":5,"item_id":"msg_a1","output_index":0,"content_index":0,"text":"Hello via Anthropic to <EMAIL_ADDRESS_1>."}`},
				{"response.content_part.done", `{"type":"response.content_part.done","sequence_number":6,"item_id":"msg_a1","output_index":0,"content_index":0,"part":{"type":"output_text","text":"Hello via Anthropic to <EMAIL_ADDRESS_1>.","annotations":[]}}`},
				{"response.output_item.done", `{"type":"response.output_item.done","sequence_number":7,"output_index":0,"item":{"id":"msg_a1","type":"message","role":"assistant","status":"completed","content":[{"type":"output_text","text":"Hello via Anthropic to <EMAIL_ADDRESS_1>.","annotations":[]}]}}`},
				{"response.completed", `{"type":"response.completed","sequence_number":8,"response":{"id":"resp_a1","object":"response","status":"completed","model":"` + req.Model + `","output":[{"id":"msg_a1","type":"message","role":"assistant","status":"completed","content":[{"type":"output_text","text":"Hello via Anthropic to <EMAIL_ADDRESS_1>.","annotations":[]}]}],"usage":{"input_tokens":19,"output_tokens":8,"total_tokens":27}}}`},
			}
			for _, f := range frames {
				_, _ = io.WriteString(w, "event: "+f.typ+"\ndata: "+f.data+"\n\n")
				if fl != nil {
					fl.Flush()
				}
			}
			return
		}

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id":     "resp_a_ns",
			"object": "response",
			"status": "completed",
			"model":  req.Model,
			"output": []map[string]any{{
				"id":     "msg_a_ns",
				"type":   "message",
				"role":   "assistant",
				"status": "completed",
				"content": []map[string]any{{
					"type":        "output_text",
					"text":        "Anthropic reply for <EMAIL_ADDRESS_1>.",
					"annotations": []any{},
				}},
			}},
			"usage": map[string]any{
				"input_tokens":  17,
				"output_tokens": 7,
				"total_tokens":  24,
			},
		})
	})

	params := func(prompt string) anthropic.MessageNewParams {
		return anthropic.MessageNewParams{
			Model:     "openai/gpt-4o-mini",
			MaxTokens: 128,
			Messages:  []anthropic.MessageParam{anthropic.NewUserMessage(anthropic.NewTextBlock(prompt))},
		}
	}

	// The edge allowlist blocks /anthropic/v1/messages when GroupAnthropic is
	// omitted, with the documented error body.
	noAnthroEdge := edge.Config{
		Mode:          edge.ModeAllowlist,
		AllowedGroups: []edge.RouteGroup{edge.GroupHealth, edge.GroupInference},
	}
	blocked := newSDKClients(t, startFullStack(t, upstream, stackConfig{edgeCfg: &noAnthroEdge}), "sk-bf-vk-proto-anthropic")
	_, err := blocked.Anthropic.Messages.New(t.Context(), params("hi"))
	if apiErr, ok := errors.AsType[*anthropic.Error](err); !ok || apiErr.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 without GroupAnthropic, got %v", err)
	}

	s := startFullStack(t, upstream, stackConfig{})
	c := newSDKClients(t, s, "sk-bf-vk-proto-anthropic")

	// 1. Non-streaming Anthropic Messages API.
	var httpResp *http.Response
	msg, err := c.Anthropic.Messages.New(t.Context(), params("Contact "+rawEmail), anthropicoption.WithResponseInto(&httpResp))
	if err != nil {
		t.Fatalf("anthropic non-stream: %v", err)
	}
	if len(msg.Content) == 0 || msg.Content[0].Text != "Anthropic reply for "+rawEmail+"." {
		t.Fatalf("anthropic non-stream content: %s", msg.RawJSON())
	}
	if msg.Usage.InputTokens != 17 || msg.Usage.OutputTokens != 7 {
		t.Fatalf("anthropic non-stream usage = %+v", msg.Usage)
	}
	if got := httpResp.Header.Get("X-O2Router-PII-Masked"); got != "EMAIL_ADDRESS=1" {
		t.Fatalf("expected X-O2Router-PII-Masked=EMAIL_ADDRESS=1 on Anthropic route, got %q", got)
	}

	// 2. Streaming Anthropic Messages API, accumulated as the SDK does.
	stream := c.Anthropic.Messages.NewStreaming(t.Context(), params("Stream reply to "+rawEmail))
	var streamed anthropic.Message
	var last string
	for stream.Next() {
		ev := stream.Current()
		if err := streamed.Accumulate(ev); err != nil {
			t.Fatalf("accumulate %s: %v", ev.Type, err)
		}
		last = ev.Type
	}
	if err := stream.Err(); err != nil {
		t.Fatalf("anthropic stream: %v", err)
	}
	c.assertNoDone(t)
	if last != "message_stop" {
		t.Fatalf("Anthropic stream ended with %q, want message_stop", last)
	}
	if len(streamed.Content) == 0 || streamed.Content[0].Text != "Hello via Anthropic to "+rawEmail+"." {
		t.Fatalf("Anthropic streamed message: %+v", streamed.Content)
	}
	if streamed.Usage.InputTokens != 19 || streamed.Usage.OutputTokens != 8 {
		t.Fatalf("Anthropic streamed usage = %+v", streamed.Usage)
	}

	mu.Lock()
	capturedUpstream := append([]string(nil), upstreamBodies...)
	mu.Unlock()
	if len(capturedUpstream) != 2 {
		t.Fatalf("expected 2 upstream calls from Anthropic route, got %d", len(capturedUpstream))
	}
	for _, body := range capturedUpstream {
		assertNoSubstrings(t, "anthropic upstream request", body, rawEmail)
	}

	events := waitUsageEvents(t, s, 2)
	for _, ev := range events {
		if ev.Outcome != usage.OutcomeSuccess || ev.InputTokens <= 0 || ev.OutputTokens <= 0 {
			t.Fatalf("unexpected anthropic usage event: %+v", ev)
		}
	}
	assertZeroInFlight(t, s.Limits)
}
