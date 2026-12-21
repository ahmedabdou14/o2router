package pii_test

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/maximhq/bifrost/core/schemas"
	"go.opentelemetry.io/otel/attribute"

	"github.com/ahmedabdou14/o2router/gateway"
	"github.com/ahmedabdou14/o2router/internal/metrictest"
	"github.com/ahmedabdou14/o2router/plugins/pii"
	"github.com/ahmedabdou14/o2router/testkit"
)

func TestRegexAnalyzer_DetectsPIIAndSecrets(t *testing.T) {
	t.Parallel()
	an := pii.NewRegexAnalyzer()
	sample := "Email alice@example.com, SSN 123-45-6789, IP 192.168.1.42, AWS AKIAIOSFODNN7EXAMPLE, " +
		"Card 4111-1111-1111-1111, BadCard 4111-1111-1111-1112, IBAN GB82WEST12345698765432, " +
		"Key sk-proj-1234567890abcdefghijklmnop"

	res, err := an.Analyze(context.Background(), "t1", []string{sample}, pii.DefaultRegexEntities)
	if err != nil {
		t.Fatalf("Analyze: %v", err)
	}
	found := map[pii.Entity]string{}
	for _, s := range res[0] {
		found[s.Entity] = sample[s.Start:s.End]
	}

	want := map[pii.Entity]string{
		pii.EntityEmail:        "alice@example.com",
		pii.EntitySSN:          "123-45-6789",
		pii.EntityIPAddress:    "192.168.1.42",
		pii.EntityAWSAccessKey: "AKIAIOSFODNN7EXAMPLE",
		pii.EntityCreditCard:   "4111-1111-1111-1111",
		pii.EntityIBAN:         "GB82WEST12345698765432",
		pii.EntityAPIKey:       "sk-proj-1234567890abcdefghijklmnop",
	}
	for ent, val := range want {
		if got := found[ent]; got != val {
			t.Errorf("entity %s: got %q, want %q", ent, got, val)
		}
	}
	// Invalid Luhn card number must not be matched.
	if strings.Contains(found[pii.EntityCreditCard], "1112") {
		t.Errorf("invalid Luhn card was falsely detected: %q", found[pii.EntityCreditCard])
	}
}

// presidioServer answers /supportedentities with supported for every language
// and passes /analyze to analyze.
func presidioServer(t *testing.T, supported []pii.Entity, analyze http.HandlerFunc) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("GET /supportedentities", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(supported)
	})
	mux.Handle("POST /analyze", analyze)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func TestPresidioAnalyzer_MultiLanguageAndUnicodeOffsets(t *testing.T) {
	t.Parallel()
	var seenLangs []string
	var mu sync.Mutex
	presidioSrv := presidioServer(t, []pii.Entity{pii.EntityPerson}, func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Text     []string     `json:"text"`
			Language string       `json:"language"`
			Entities []pii.Entity `json:"entities"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		mu.Lock()
		seenLangs = append(seenLangs, req.Language)
		mu.Unlock()

		resp := make([][]map[string]any, len(req.Text))
		for i, txt := range req.Text {
			if req.Language == "ar" {
				// Return rune offset of "أحمد" (starts at rune 6, ends at rune 10 in "مرحبا أحمد").
				runes := []rune(txt)
				for idx := range runes {
					if idx+4 <= len(runes) && string(runes[idx:idx+4]) == "أحمد" {
						resp[i] = append(resp[i], map[string]any{
							"entity_type": "PERSON",
							"start":       idx,
							"end":         idx + 4,
							"score":       0.95,
						})
					}
				}
			}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
	})

	an, err := pii.NewPresidioAnalyzer(pii.PresidioConfig{
		Endpoints: map[string]string{
			"en": presidioSrv.URL,
			"ar": presidioSrv.URL,
		},
	}, presidioSrv.Client())
	if err != nil {
		t.Fatalf("NewPresidioAnalyzer: %v", err)
	}

	txt := "مرحبا أحمد"
	got, err := an.Analyze(context.Background(), "t1", []string{txt}, []pii.Entity{pii.EntityPerson})
	if err != nil {
		t.Fatalf("Analyze: %v", err)
	}
	if len(got) != 1 || len(got[0]) != 1 {
		t.Fatalf("expected 1 Arabic PERSON span, got %+v", got)
	}
	if matched := txt[got[0][0].Start:got[0][0].End]; matched != "أحمد" {
		t.Fatalf("rune-to-byte offset mismatch: got %q, want %q", matched, "أحمد")
	}
}

type inspectPromptPlugin struct {
	mu          sync.Mutex
	seenPrompts []string
}

var _ schemas.LLMPlugin = (*inspectPromptPlugin)(nil)

func (i *inspectPromptPlugin) GetName() string { return "inspect-prompt" }
func (i *inspectPromptPlugin) Cleanup() error  { return nil }
func (i *inspectPromptPlugin) PreRequestHook(_ *schemas.BifrostContext, _ *schemas.BifrostRequest) error {
	return nil
}

func (i *inspectPromptPlugin) PreLLMHook(_ *schemas.BifrostContext, req *schemas.BifrostRequest) (*schemas.BifrostRequest, *schemas.LLMPluginShortCircuit, error) {
	if req.ChatRequest != nil && len(req.ChatRequest.Input) > 0 && req.ChatRequest.Input[0].Content != nil && req.ChatRequest.Input[0].Content.ContentStr != nil {
		i.mu.Lock()
		i.seenPrompts = append(i.seenPrompts, *req.ChatRequest.Input[0].Content.ContentStr)
		i.mu.Unlock()
	}
	return req, nil, nil
}

func (i *inspectPromptPlugin) PostLLMHook(_ *schemas.BifrostContext, resp *schemas.BifrostResponse, err *schemas.BifrostError) (*schemas.BifrostResponse, *schemas.BifrostError, error) {
	return resp, err, nil
}

func TestPIIPlugin_MaskRestoreStreamingAndPlacementBeforeBuiltins(t *testing.T) {
	t.Parallel()
	var upstreamPrompt string
	var mu sync.Mutex

	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Stream   bool `json:"stream"`
			Messages []struct {
				Content string `json:"content"`
			} `json:"messages"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		mu.Lock()
		if len(body.Messages) > 0 {
			upstreamPrompt = body.Messages[0].Content
		}
		mu.Unlock()

		if body.Stream {
			// Split the placeholder <EMAIL_ADDRESS_1> across 3 chunks to verify carry buffer restoration!
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			chunks := []string{
				`data: {"id":"c1","object":"chat.completion.chunk","created":1,"model":"gpt-4o-mini","choices":[{"index":0,"delta":{"role":"assistant","content":"Sent to <EMA"},"finish_reason":null}]}` + "\n\n",
				`data: {"id":"c1","object":"chat.completion.chunk","created":1,"model":"gpt-4o-mini","choices":[{"index":0,"delta":{"content":"IL_ADDRESS_"},"finish_reason":null}]}` + "\n\n",
				`data: {"id":"c1","object":"chat.completion.chunk","created":1,"model":"gpt-4o-mini","choices":[{"index":0,"delta":{"content":"1> ok!"},"finish_reason":"stop"}]}` + "\n\n",
				"data: [DONE]\n\n",
			}
			for _, ch := range chunks {
				_, _ = io.WriteString(w, ch)
			}
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id":      "c2",
			"object":  "chat.completion",
			"created": 1,
			"model":   "gpt-4o-mini",
			"choices": []map[string]any{{
				"index":         0,
				"message":       map[string]any{"role": "assistant", "content": "Confirmed for <EMAIL_ADDRESS_1>."},
				"finish_reason": "stop",
			}},
		})
	})

	p, err := pii.New(pii.Config{
		Enabled: true,
		Mode:    pii.ModeMaskRestore,
		Backend: "regex",
	}, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatalf("pii.New: %v", err)
	}

	downstreamObserver := &inspectPromptPlugin{}
	h := testkit.Start(t, upstream,
		gateway.WithPlugin(p, schemas.PluginPlacementPreBuiltin, -200),
		gateway.WithPlugin(downstreamObserver, schemas.PluginPlacementPostBuiltin, 0),
	)

	// 1. Non-streaming mask & restore.
	reqBody := []byte(`{"model":"openai/gpt-4o-mini","messages":[{"role":"user","content":"Contact bob@acme.test please"}]}`)
	resp := h.Do("POST", "/v1/chat/completions", map[string]string{"Content-Type": "application/json"}, reqBody)
	if resp.StatusCode() != 200 {
		t.Fatalf("expected 200, got %d: %s", resp.StatusCode(), string(resp.Body()))
	}
	mu.Lock()
	gotUpstream := upstreamPrompt
	mu.Unlock()
	if strings.Contains(gotUpstream, "bob@acme.test") || !strings.Contains(gotUpstream, "<EMAIL_ADDRESS_1>") {
		t.Fatalf("upstream saw raw PII or missed placeholder: %q", gotUpstream)
	}
	if !strings.Contains(string(resp.Body()), "Confirmed for bob@acme.test.") {
		t.Fatalf("response did not restore original email: %s", string(resp.Body()))
	}
	if hdr := string(resp.Header.Peek("X-O2Router-PII-Masked")); hdr != "EMAIL_ADDRESS=1" {
		t.Fatalf("expected X-O2Router-PII-Masked=EMAIL_ADDRESS=1, got %q", hdr)
	}
	// Downstream plugin (after builtins) must never see raw PII.
	downstreamObserver.mu.Lock()
	seenDownstream := downstreamObserver.seenPrompts[0]
	downstreamObserver.mu.Unlock()
	if strings.Contains(seenDownstream, "bob@acme.test") {
		t.Fatalf("downstream plugin saw unmasked PII: %q", seenDownstream)
	}

	// 2. Streaming mask & restore across split placeholder chunks.
	streamReq := []byte(`{"model":"openai/gpt-4o-mini","stream":true,"messages":[{"role":"user","content":"Email bob@acme.test"}]}`)
	streamResp := h.Do("POST", "/v1/chat/completions", map[string]string{"Content-Type": "application/json"}, streamReq)
	if streamResp.StatusCode() != 200 {
		t.Fatalf("expected 200 stream, got %d: %s", streamResp.StatusCode(), string(streamResp.Body()))
	}
	if !strings.Contains(string(streamResp.Body()), "bob@acme.test") {
		t.Fatalf("stream response did not restore split placeholder: %s", string(streamResp.Body()))
	}
}

func TestPIIPlugin_BlockMode(t *testing.T) {
	t.Parallel()
	rec := metrictest.New(t)
	p, err := pii.New(pii.Config{
		Enabled: true,
		Mode:    pii.ModeBlock,
		Backend: "regex",
	}, nil, slog.New(slog.NewTextHandler(io.Discard, nil)), pii.WithMeter(rec))
	if err != nil {
		t.Fatalf("pii.New: %v", err)
	}
	h := testkit.Start(t, nil, gateway.WithPlugin(p, schemas.PluginPlacementPreBuiltin, -200))

	reqBody := []byte(`{"model":"openai/gpt-4o-mini","messages":[{"role":"user","content":"My SSN is 123-45-6789"}]}`)
	resp := h.Do("POST", "/v1/chat/completions", map[string]string{"Content-Type": "application/json"}, reqBody)
	if resp.StatusCode() != 400 {
		t.Fatalf("expected 400 in block mode, got %d: %s", resp.StatusCode(), string(resp.Body()))
	}
	if strings.Contains(string(resp.Body()), "123-45-6789") {
		t.Fatalf("block response must never echo raw PII: %s", string(resp.Body()))
	}
	if !strings.Contains(string(resp.Body()), "SSN") {
		t.Fatalf("block response should name detected entity type: %s", string(resp.Body()))
	}
	rec.Sum(t, "o2router.pii.requests", "{request}", 1, attribute.String("action", "checked"))
	rec.Sum(t, "o2router.pii.requests", "{request}", 1, attribute.String("action", "blocked"))
	rec.Sum(t, "o2router.pii.detections", "{detection}", 1, attribute.String("entity", "SSN"))
}

func newMaskRestorePlugin(t *testing.T) *pii.Plugin {
	t.Helper()
	p, err := pii.New(pii.Config{
		Enabled: true,
		Mode:    pii.ModeMaskRestore,
		Backend: "regex",
	}, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatalf("pii.New: %v", err)
	}
	return p
}

type unavailableAnalyzer struct{}

func (unavailableAnalyzer) Name() string { return "offline" }
func (unavailableAnalyzer) Analyze(context.Context, string, []string, []pii.Entity) ([][]pii.Span, error) {
	return nil, pii.ErrUnavailable
}

func TestAnalyzerOutageMetrics(t *testing.T) {
	t.Parallel()
	for _, closed := range []bool{false, true} {
		rec := metrictest.New(t)
		p, err := pii.NewWithAnalyzer(pii.Config{FailClosed: &closed}, unavailableAnalyzer{}, slog.New(slog.DiscardHandler), pii.WithMeter(rec))
		if err != nil {
			t.Fatal(err)
		}
		ctx := schemas.NewBifrostContext(t.Context(), schemas.NoDeadline)
		req := &schemas.BifrostRequest{RequestType: schemas.ChatCompletionRequest, ChatRequest: &schemas.BifrostChatRequest{
			Input: []schemas.ChatMessage{{Role: schemas.ChatMessageRoleUser, Content: &schemas.ChatMessageContent{ContentStr: new("private message")}}},
		}}
		_, sc, err := p.PreLLMHook(ctx, req)
		if err != nil || (sc != nil) != closed || (closed && sc.Error.EffectiveHTTPStatus() != http.StatusServiceUnavailable) {
			t.Fatalf("fail_closed=%v: short circuit=%v err=%v", closed, sc, err)
		}
		rec.Sum(t, "o2router.pii.requests", "{request}", 1, attribute.String("action", "error"))
	}
}

func maskEmailPrompt(t *testing.T, p *pii.Plugin, reqType schemas.RequestType, email string) *schemas.BifrostContext {
	t.Helper()
	bctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
	req := &schemas.BifrostRequest{
		RequestType: reqType,
		ChatRequest: &schemas.BifrostChatRequest{
			Provider: schemas.OpenAI,
			Model:    "gpt-4o-mini",
			Input: []schemas.ChatMessage{{
				Role: schemas.ChatMessageRoleUser,
				Content: &schemas.ChatMessageContent{
					ContentStr: new("Contact " + email),
				},
			}},
		},
	}
	if reqType == schemas.ResponsesStreamRequest {
		req = &schemas.BifrostRequest{
			RequestType: reqType,
			ResponsesRequest: &schemas.BifrostResponsesRequest{
				Provider: schemas.OpenAI,
				Model:    "gpt-4o-mini",
				Input: []schemas.ResponsesMessage{{
					Role: new(schemas.ResponsesInputMessageRoleUser),
					Content: &schemas.ResponsesMessageContent{
						ContentStr: new("Contact " + email),
					},
				}},
			},
		}
	}
	_, sc, err := p.PreLLMHook(bctx, req)
	if err != nil || sc != nil {
		t.Fatalf("PreLLMHook unexpected err=%v shortCircuit=%v", err, sc)
	}
	return bctx
}

func TestPIIPlugin_ResponsesDoneFlushesCarryOrRestoresFullTextWithoutDuplication(t *testing.T) {
	t.Parallel()

	t.Run("empty_and_nil_done_flushes_carry", func(t *testing.T) {
		t.Parallel()
		cases := []struct {
			name      string
			deltaType schemas.ResponsesStreamResponseType
			doneType  schemas.ResponsesStreamResponseType
			makeDone  func(emptyStr bool) *schemas.BifrostResponsesStreamResponse
			readDone  func(*schemas.BifrostResponsesStreamResponse) *string
		}{
			{
				name:      "output_text",
				deltaType: schemas.ResponsesStreamResponseTypeOutputTextDelta,
				doneType:  schemas.ResponsesStreamResponseTypeOutputTextDone,
				makeDone: func(emptyStr bool) *schemas.BifrostResponsesStreamResponse {
					ev := &schemas.BifrostResponsesStreamResponse{
						Type:         schemas.ResponsesStreamResponseTypeOutputTextDone,
						ItemID:       new("item_1"),
						OutputIndex:  new(0),
						ContentIndex: new(0),
					}
					if emptyStr {
						ev.Text = new("")
					}
					return ev
				},
				readDone: func(ev *schemas.BifrostResponsesStreamResponse) *string { return ev.Text },
			},
			{
				name:      "reasoning_text",
				deltaType: schemas.ResponsesStreamResponseTypeReasoningTextDelta,
				doneType:  schemas.ResponsesStreamResponseTypeReasoningTextDone,
				makeDone: func(emptyStr bool) *schemas.BifrostResponsesStreamResponse {
					ev := &schemas.BifrostResponsesStreamResponse{
						Type:         schemas.ResponsesStreamResponseTypeReasoningTextDone,
						ItemID:       new("item_1"),
						OutputIndex:  new(0),
						ContentIndex: new(0),
					}
					if emptyStr {
						ev.Text = new("")
					}
					return ev
				},
				readDone: func(ev *schemas.BifrostResponsesStreamResponse) *string { return ev.Text },
			},
			{
				name:      "reasoning_summary_text",
				deltaType: schemas.ResponsesStreamResponseTypeReasoningSummaryTextDelta,
				doneType:  schemas.ResponsesStreamResponseTypeReasoningSummaryTextDone,
				makeDone: func(emptyStr bool) *schemas.BifrostResponsesStreamResponse {
					ev := &schemas.BifrostResponsesStreamResponse{
						Type:         schemas.ResponsesStreamResponseTypeReasoningSummaryTextDone,
						ItemID:       new("item_1"),
						OutputIndex:  new(0),
						ContentIndex: new(0),
					}
					if emptyStr {
						ev.Text = new("")
					}
					return ev
				},
				readDone: func(ev *schemas.BifrostResponsesStreamResponse) *string { return ev.Text },
			},
			{
				name:      "refusal",
				deltaType: schemas.ResponsesStreamResponseTypeRefusalDelta,
				doneType:  schemas.ResponsesStreamResponseTypeRefusalDone,
				makeDone: func(emptyStr bool) *schemas.BifrostResponsesStreamResponse {
					ev := &schemas.BifrostResponsesStreamResponse{
						Type:         schemas.ResponsesStreamResponseTypeRefusalDone,
						ItemID:       new("item_1"),
						OutputIndex:  new(0),
						ContentIndex: new(0),
					}
					if emptyStr {
						ev.Refusal = new("")
					}
					return ev
				},
				readDone: func(ev *schemas.BifrostResponsesStreamResponse) *string { return ev.Refusal },
			},
			{
				name:      "custom_tool_call_input",
				deltaType: schemas.ResponsesStreamResponseTypeCustomToolCallInputDelta,
				doneType:  schemas.ResponsesStreamResponseTypeCustomToolCallInputDone,
				makeDone: func(emptyStr bool) *schemas.BifrostResponsesStreamResponse {
					ev := &schemas.BifrostResponsesStreamResponse{
						Type:         schemas.ResponsesStreamResponseTypeCustomToolCallInputDone,
						ItemID:       new("item_1"),
						OutputIndex:  new(0),
						ContentIndex: new(0),
					}
					if emptyStr {
						ev.Input = new("")
					}
					return ev
				},
				readDone: func(ev *schemas.BifrostResponsesStreamResponse) *string { return ev.Input },
			},
			{
				name:      "function_call_arguments",
				deltaType: schemas.ResponsesStreamResponseTypeFunctionCallArgumentsDelta,
				doneType:  schemas.ResponsesStreamResponseTypeFunctionCallArgumentsDone,
				makeDone: func(emptyStr bool) *schemas.BifrostResponsesStreamResponse {
					ev := &schemas.BifrostResponsesStreamResponse{
						Type:         schemas.ResponsesStreamResponseTypeFunctionCallArgumentsDone,
						ItemID:       new("item_1"),
						OutputIndex:  new(0),
						ContentIndex: new(0),
					}
					if emptyStr {
						ev.Arguments = new("")
					}
					return ev
				},
				readDone: func(ev *schemas.BifrostResponsesStreamResponse) *string { return ev.Arguments },
			},
		}

		for _, tc := range cases {
			for _, emptyStr := range []bool{false, true} {
				p := newMaskRestorePlugin(t)
				bctx := maskEmailPrompt(t, p, schemas.ResponsesStreamRequest, "alice@example.com")

				// Split partial placeholder prefix across two deltas so carry holds "<EMAIL_ADDRESS_1".
				d1, _, err := p.PostLLMHook(bctx, &schemas.BifrostResponse{
					ResponsesStreamResponse: &schemas.BifrostResponsesStreamResponse{
						Type:         tc.deltaType,
						ItemID:       new("item_1"),
						OutputIndex:  new(0),
						ContentIndex: new(0),
						Delta:        new("prefix <EMA"),
					},
				}, nil)
				if err != nil {
					t.Fatalf("%s delta1 error: %v", tc.name, err)
				}
				if got := *d1.ResponsesStreamResponse.Delta; got != "prefix " {
					t.Fatalf("%s delta1: got %q, want %q", tc.name, got, "prefix ")
				}

				d2, _, err := p.PostLLMHook(bctx, &schemas.BifrostResponse{
					ResponsesStreamResponse: &schemas.BifrostResponsesStreamResponse{
						Type:         tc.deltaType,
						ItemID:       new("item_1"),
						OutputIndex:  new(0),
						ContentIndex: new(0),
						Delta:        new("IL_ADDRESS_1"),
					},
				}, nil)
				if err != nil {
					t.Fatalf("%s delta2 error: %v", tc.name, err)
				}
				if got := *d2.ResponsesStreamResponse.Delta; got != "" {
					t.Fatalf("%s delta2: got %q, want empty while buffered", tc.name, got)
				}

				doneResp, _, err := p.PostLLMHook(bctx, &schemas.BifrostResponse{
					ResponsesStreamResponse: tc.makeDone(emptyStr),
				}, nil)
				if err != nil {
					t.Fatalf("%s done error: %v", tc.name, err)
				}
				gotDone := tc.readDone(doneResp.ResponsesStreamResponse)
				if gotDone == nil || *gotDone != "<EMAIL_ADDRESS_1" {
					t.Fatalf("%s (emptyStr=%v): expected flushed carry suffix %q, got %v", tc.name, emptyStr, "<EMAIL_ADDRESS_1", gotDone)
				}

				// Carry buffer must be deleted after flush: a subsequent nil .done emits nil.
				again, _, err := p.PostLLMHook(bctx, &schemas.BifrostResponse{
					ResponsesStreamResponse: tc.makeDone(false),
				}, nil)
				if err != nil {
					t.Fatalf("%s second done error: %v", tc.name, err)
				}
				if got := tc.readDone(again.ResponsesStreamResponse); got != nil {
					t.Fatalf("%s second done expected nil after carry cleared, got %q", tc.name, *got)
				}
			}
		}
	})

	t.Run("full_text_done_restores_without_duplicating_carry", func(t *testing.T) {
		t.Parallel()
		p := newMaskRestorePlugin(t)
		bctx := maskEmailPrompt(t, p, schemas.ResponsesStreamRequest, "alice@example.com")

		_, _, err := p.PostLLMHook(bctx, &schemas.BifrostResponse{
			ResponsesStreamResponse: &schemas.BifrostResponsesStreamResponse{
				Type:         schemas.ResponsesStreamResponseTypeOutputTextDelta,
				ItemID:       new("item_2"),
				OutputIndex:  new(0),
				ContentIndex: new(0),
				Delta:        new("Sent to <EMA"),
			},
		}, nil)
		if err != nil {
			t.Fatalf("delta error: %v", err)
		}

		doneResp, _, err := p.PostLLMHook(bctx, &schemas.BifrostResponse{
			ResponsesStreamResponse: &schemas.BifrostResponsesStreamResponse{
				Type:         schemas.ResponsesStreamResponseTypeOutputTextDone,
				ItemID:       new("item_2"),
				OutputIndex:  new(0),
				ContentIndex: new(0),
				Text:         new("Sent to <EMAIL_ADDRESS_1>!"),
			},
		}, nil)
		if err != nil {
			t.Fatalf("done error: %v", err)
		}
		if doneResp.ResponsesStreamResponse.Text == nil || *doneResp.ResponsesStreamResponse.Text != "Sent to alice@example.com!" {
			t.Fatalf("expected restored full text without duplication, got %v", doneResp.ResponsesStreamResponse.Text)
		}

		// Carry must have been discarded: a subsequent empty .done does not re-emit "<EMA".
		afterResp, _, err := p.PostLLMHook(bctx, &schemas.BifrostResponse{
			ResponsesStreamResponse: &schemas.BifrostResponsesStreamResponse{
				Type:         schemas.ResponsesStreamResponseTypeOutputTextDone,
				ItemID:       new("item_2"),
				OutputIndex:  new(0),
				ContentIndex: new(0),
			},
		}, nil)
		if err != nil {
			t.Fatalf("after done error: %v", err)
		}
		if afterResp.ResponsesStreamResponse.Text != nil {
			t.Fatalf("expected carry discarded after full-text done, got %q", *afterResp.ResponsesStreamResponse.Text)
		}
	})
}

func TestPIIPlugin_ChatStreamToolCallFlushMergesExistingIndexWithoutDuplicate(t *testing.T) {
	t.Parallel()

	t.Run("merges_into_same_index_on_final_chunk", func(t *testing.T) {
		t.Parallel()
		p := newMaskRestorePlugin(t)
		bctx := maskEmailPrompt(t, p, schemas.ChatCompletionStreamRequest, "alice@example.com")

		chunk1 := &schemas.BifrostResponse{
			ChatResponse: &schemas.BifrostChatResponse{
				Choices: []schemas.BifrostResponseChoice{{
					Index: 0,
					ChatStreamResponseChoice: &schemas.ChatStreamResponseChoice{
						Delta: &schemas.ChatStreamResponseChoiceDelta{
							ToolCalls: []schemas.ChatAssistantMessageToolCall{{
								Index: 0,
								ID:    new("call_1"),
								Function: schemas.ChatAssistantMessageToolCallFunction{
									Name:      new("send_email"),
									Arguments: `{"to":"<EMA`,
								},
							}},
						},
					},
				}},
			},
		}
		out1, _, err := p.PostLLMHook(bctx, chunk1, nil)
		if err != nil {
			t.Fatalf("chunk1 PostLLMHook: %v", err)
		}
		tc1 := out1.ChatResponse.Choices[0].Delta.ToolCalls
		if len(tc1) != 1 || tc1[0].Function.Arguments != `{"to":"` {
			t.Fatalf("chunk1 unexpected tool calls: %+v", tc1)
		}

		// Final chunk carries another prefix fragment for the same tool call index 0.
		bctx.SetValue(schemas.BifrostContextKeyStreamEndIndicator, true)
		chunk2 := &schemas.BifrostResponse{
			ChatResponse: &schemas.BifrostChatResponse{
				Choices: []schemas.BifrostResponseChoice{{
					Index:        0,
					FinishReason: new("tool_calls"),
					ChatStreamResponseChoice: &schemas.ChatStreamResponseChoice{
						Delta: &schemas.ChatStreamResponseChoiceDelta{
							ToolCalls: []schemas.ChatAssistantMessageToolCall{{
								Index: 0,
								Function: schemas.ChatAssistantMessageToolCallFunction{
									Arguments: "IL",
								},
							}},
						},
					},
				}},
			},
		}
		out2, _, err := p.PostLLMHook(bctx, chunk2, nil)
		if err != nil {
			t.Fatalf("chunk2 PostLLMHook: %v", err)
		}
		tc2 := out2.ChatResponse.Choices[0].Delta.ToolCalls
		if len(tc2) != 1 {
			t.Fatalf("expected 1 merged tool call (no duplicate), got %d: %+v", len(tc2), tc2)
		}
		if tc2[0].Index != 0 || tc2[0].Function.Arguments != "<EMAIL" {
			t.Fatalf("unexpected merged tool call: %+v", tc2[0])
		}
	})

	t.Run("merges_present_index_and_synthesizes_missing_index", func(t *testing.T) {
		t.Parallel()
		p := newMaskRestorePlugin(t)
		bctx := maskEmailPrompt(t, p, schemas.ChatCompletionStreamRequest, "alice@example.com")

		chunk1 := &schemas.BifrostResponse{
			ChatResponse: &schemas.BifrostChatResponse{
				Choices: []schemas.BifrostResponseChoice{{
					Index: 0,
					ChatStreamResponseChoice: &schemas.ChatStreamResponseChoice{
						Delta: &schemas.ChatStreamResponseChoiceDelta{
							ToolCalls: []schemas.ChatAssistantMessageToolCall{
								{
									Index:    0,
									ID:       new("call_0"),
									Function: schemas.ChatAssistantMessageToolCallFunction{Arguments: `{"a":"<EMA`},
								},
								{
									Index:    1,
									ID:       new("call_1"),
									Function: schemas.ChatAssistantMessageToolCallFunction{Arguments: `{"b":"<EMA`},
								},
							},
						},
					},
				}},
			},
		}
		if _, _, err := p.PostLLMHook(bctx, chunk1, nil); err != nil {
			t.Fatalf("chunk1 PostLLMHook: %v", err)
		}

		// Final chunk only includes tool index 1; index 1 merges in-place while index 0 gets a synthetic call.
		bctx.SetValue(schemas.BifrostContextKeyStreamEndIndicator, true)
		chunk2 := &schemas.BifrostResponse{
			ChatResponse: &schemas.BifrostChatResponse{
				Choices: []schemas.BifrostResponseChoice{{
					Index:        0,
					FinishReason: new("tool_calls"),
					ChatStreamResponseChoice: &schemas.ChatStreamResponseChoice{
						Delta: &schemas.ChatStreamResponseChoiceDelta{
							ToolCalls: []schemas.ChatAssistantMessageToolCall{{
								Index:    1,
								Function: schemas.ChatAssistantMessageToolCallFunction{Arguments: "IL"},
							}},
						},
					},
				}},
			},
		}
		out2, _, err := p.PostLLMHook(bctx, chunk2, nil)
		if err != nil {
			t.Fatalf("chunk2 PostLLMHook: %v", err)
		}
		tc2 := out2.ChatResponse.Choices[0].Delta.ToolCalls
		if len(tc2) != 2 {
			t.Fatalf("expected 2 tool calls (1 merged + 1 synthetic), got %d: %+v", len(tc2), tc2)
		}
		if tc2[0].Index != 1 || tc2[0].Function.Arguments != "<EMAIL" {
			t.Fatalf("expected existing index 1 merged in-place, got %+v", tc2[0])
		}
		if tc2[1].Index != 0 || tc2[1].Function.Arguments != "<EMA" {
			t.Fatalf("expected synthetic index 0 for missing call, got %+v", tc2[1])
		}
	})
}

func TestPIIPlugin_DisablesRawBodyPassthroughAndRejectsNonTextWhenFailClosed(t *testing.T) {
	t.Parallel()
	p, err := pii.New(pii.Config{
		Enabled: true,
		Mode:    pii.ModeMaskRestore,
		Backend: "regex",
	}, nil, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatalf("pii.New: %v", err)
	}

	// 1. When Bifrost marks UseRawRequestBody (e.g. Claude Code UA on /anthropic/v1/messages),
	// masking PII must disable raw-body passthrough so unmasked bytes are never forwarded.
	bctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
	bctx.SetValue(schemas.BifrostContextKeyUseRawRequestBody, true)
	bctx.SetValue(schemas.BifrostContextKeySendBackRawResponse, true)
	bctx.SetValue(schemas.BifrostContextKeyPassthroughOverridesPresent, true)

	prompt := "Contact alice@example.com immediately."
	req := &schemas.BifrostRequest{
		RequestType: schemas.ChatCompletionRequest,
		ChatRequest: &schemas.BifrostChatRequest{
			Input: []schemas.ChatMessage{{
				Role:    schemas.ChatMessageRoleUser,
				Content: &schemas.ChatMessageContent{ContentStr: &prompt},
			}},
		},
	}
	_, sc, err := p.PreLLMHook(bctx, req)
	if err != nil || sc != nil {
		t.Fatalf("unexpected error/short-circuit: err=%v sc=%+v", err, sc)
	}
	if strings.Contains(prompt, "alice@example.com") {
		t.Fatalf("expected email masked, got %q", prompt)
	}
	if useRaw, _ := bctx.Value(schemas.BifrostContextKeyUseRawRequestBody).(bool); useRaw {
		t.Fatal("expected BifrostContextKeyUseRawRequestBody disabled after masking PII")
	}
	if rawResp, _ := bctx.Value(schemas.BifrostContextKeySendBackRawResponse).(bool); rawResp {
		t.Fatal("expected BifrostContextKeySendBackRawResponse disabled after masking PII")
	}

	// 2. Non-text multimodal parts (e.g. image_url / file / input_audio) must be refused under fail_closed by default.
	imgCtx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
	imgReq := &schemas.BifrostRequest{
		RequestType: schemas.ChatCompletionRequest,
		ChatRequest: &schemas.BifrostChatRequest{
			Input: []schemas.ChatMessage{{
				Role: schemas.ChatMessageRoleUser,
				Content: &schemas.ChatMessageContent{
					ContentBlocks: []schemas.ChatContentBlock{{
						Type:           schemas.ChatContentBlockTypeImage,
						ImageURLStruct: &schemas.ChatInputImage{URL: "https://example.com/id-card.png"},
					}},
				},
			}},
		},
	}
	_, scImg, err := p.PreLLMHook(imgCtx, imgReq)
	if err != nil {
		t.Fatalf("unexpected error on non-text request: %v", err)
	}
	if scImg == nil || scImg.Error == nil || scImg.Error.StatusCode == nil || *scImg.Error.StatusCode != 400 {
		t.Fatalf("expected 400 pii_unsupported_request for non-text block under fail_closed, got %+v", scImg)
	}

	// 3. Large payload passthrough mode must also be refused under fail_closed.
	lpCtx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
	lpCtx.SetValue(schemas.BifrostContextKeyLargePayloadMode, true)
	clean := "hello"
	_, scLP, err := p.PreLLMHook(lpCtx, &schemas.BifrostRequest{
		RequestType: schemas.ChatCompletionRequest,
		ChatRequest: &schemas.BifrostChatRequest{
			Input: []schemas.ChatMessage{{
				Role:    schemas.ChatMessageRoleUser,
				Content: &schemas.ChatMessageContent{ContentStr: &clean},
			}},
		},
	})
	if err != nil {
		t.Fatalf("unexpected error on large payload mode: %v", err)
	}
	if scLP == nil || scLP.Error == nil || scLP.Error.StatusCode == nil || *scLP.Error.StatusCode != 400 {
		t.Fatalf("expected 400 pii_unsupported_request for large payload mode under fail_closed, got %+v", scLP)
	}

	// 4. Responses shell_call_output stdout/stderr must be inspected and masked.
	shellCtx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
	shellReq := &schemas.BifrostRequest{
		RequestType: schemas.ResponsesRequest,
		ResponsesRequest: &schemas.BifrostResponsesRequest{
			Input: []schemas.ResponsesMessage{{
				ResponsesToolMessage: &schemas.ResponsesToolMessage{
					Output: &schemas.ResponsesToolMessageOutputStruct{
						ResponsesShellCallOutput: []schemas.ResponsesShellCallOutputContent{{
							Stdout: "API_EMAIL=ops@acme.test",
							Stderr: "SSN=123-45-6789",
						}},
					},
				},
			}},
		},
	}
	_, scShell, err := p.PreLLMHook(shellCtx, shellReq)
	if err != nil || scShell != nil {
		t.Fatalf("unexpected shell_call_output error/short-circuit: err=%v sc=%+v", err, scShell)
	}
	outItem := shellReq.ResponsesRequest.Input[0].Output.ResponsesShellCallOutput[0]
	if strings.Contains(outItem.Stdout, "ops@acme.test") || strings.Contains(outItem.Stderr, "123-45-6789") {
		t.Fatalf("expected shell_call_output stdout/stderr masked, got stdout=%q stderr=%q", outItem.Stdout, outItem.Stderr)
	}

	// 5. Uninspected / non-text Responses tool items (e.g. image_generation_call) must be refused under fail_closed.
	imgGenCtx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
	imgGenReq := &schemas.BifrostRequest{
		RequestType: schemas.ResponsesRequest,
		ResponsesRequest: &schemas.BifrostResponsesRequest{
			Input: []schemas.ResponsesMessage{{
				ResponsesToolMessage: &schemas.ResponsesToolMessage{
					ResponsesImageGenerationCall: &schemas.ResponsesImageGenerationCall{
						Result: "base64-image-bytes",
					},
				},
			}},
		},
	}
	_, scImgGen, err := p.PreLLMHook(imgGenCtx, imgGenReq)
	if err != nil {
		t.Fatalf("unexpected error on image_generation_call: %v", err)
	}
	if scImgGen == nil || scImgGen.Error == nil || scImgGen.Error.StatusCode == nil || *scImgGen.Error.StatusCode != 400 {
		t.Fatalf("expected 400 pii_unsupported_request for image_generation_call under fail_closed, got %+v", scImgGen)
	}
}
