package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"runtime/debug"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/anthropics/anthropic-sdk-go/v2"
	anthropicoption "github.com/anthropics/anthropic-sdk-go/v2/option"
	"github.com/openai/openai-go/v3"
	"github.com/openai/openai-go/v3/option"
	"github.com/openai/openai-go/v3/packages/ssestream"
	"github.com/openai/openai-go/v3/responses"

	"github.com/ahmedabdou14/o2router/dev/mock-upstream/mockupstream"
)

var (
	targetURL     = flag.String("target-url", "", "API base URL without /v1 (default: start the local mock)")
	anthropicPath = flag.String("anthropic-path", "/anthropic", "Anthropic API prefix before /v1; use an empty string on a native engine")
	textModel     = flag.String("text-model", "", "model for text completions")
	chatModel     = flag.String("chat-model", "", "model for chat completions")
	responseModel = flag.String("responses-model", "", "model for the Responses API")
	messageModel  = flag.String("messages-model", "", "model for Anthropic messages and token counts")
	embedModel    = flag.String("embedding-model", "", "embedding model")
	rankModel     = flag.String("rerank-model", "", "reranking model")
	replyTokens   = flag.Int64("max-output-tokens", 512, "output budget including reasoning for Chat, Responses and Messages")
	fimSuffix     = flag.String("fim-suffix", "", "suffix for a fill-in-the-middle text model")
	engine        = flag.String("engine", "external", "engine name recorded in the test report")
	revision      = flag.String("revision", "", "source revision if not stamped in the test binary")
)

func TestSDKConformance(t *testing.T) {
	base, key, prefix, label := strings.TrimRight(*targetURL, "/"), os.Getenv("O2ROUTER_CONFORMANCE_KEY"), *anthropicPath, *engine
	text, chat, messages, embedding, rerank := *textModel, *chatModel, *messageModel, *embedModel, *rankModel
	respModel := *responseModel
	if *replyTokens <= 0 {
		t.Fatal("max-output-tokens must be positive")
	}
	if *targetURL == "" {
		s := httptest.NewServer(sdkMock())
		t.Cleanup(s.Close)
		base, prefix, key, label = s.URL, "", "mock-key", "mock-upstream"
		text, chat, messages, embedding, rerank = "mock-fast", "mock-gpt-4o", "mock-claude-sonnet", "mock-fast", "mock-fast"
		respModel = chat
	} else {
		u, err := url.Parse(base)
		if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
			t.Fatal("target-url must be an HTTP(S) base URL without credentials, query or fragment")
		}
		if chat == "" && text == "" && messages == "" && embedding == "" && rerank == "" && respModel == "" {
			t.Fatal("set at least one model flag for an external target")
		}
	}
	t.Logf("engine=%q revision=%q target=%q chat=%q text=%q responses=%q messages=%q embedding=%q rerank=%q max_output_tokens=%d", label, reportRevision(), base, chat, text, respModel, messages, embedding, rerank, *replyTokens)
	client := &http.Client{Timeout: 2 * time.Minute, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	// Service constructors, unlike NewClient, do not forward ambient OpenAI credentials or headers.
	opts := []option.RequestOption{option.WithBaseURL(base + "/v1/"), option.WithHTTPClient(client), option.WithAPIKey(key), option.WithMaxRetries(0)}
	oa := openai.Client{
		Options: opts, Models: openai.NewModelService(opts...), Chat: openai.NewChatService(opts...),
		Completions: openai.NewCompletionService(opts...), Embeddings: openai.NewEmbeddingService(opts...), Responses: responses.NewResponseService(opts...),
	}
	an := anthropic.NewClient(anthropicoption.WithoutEnvironmentDefaults(), anthropicoption.WithBaseURL(strings.TrimRight(base+"/"+strings.Trim(prefix, "/"), "/")+"/"),
		anthropicoption.WithHTTPClient(client), anthropicoption.WithAPIKey(key), anthropicoption.WithMaxRetries(0))

	t.Run("models", func(t *testing.T) {
		list, err := oa.Models.List(t.Context())
		checkCall(t, err)
		ids := map[string]bool{}
		for _, model := range list.Data {
			ids[model.ID] = true
		}
		for _, id := range []string{chat, text, respModel, messages, embedding, rerank} {
			if id != "" && !ids[id] {
				t.Errorf("model %q missing from /v1/models", id)
			}
		}
	})
	t.Run("text", func(t *testing.T) {
		requireModel(t, text)
		p := openai.CompletionNewParams{Model: openai.CompletionNewParamsModel(text), Prompt: openai.CompletionNewParamsPromptUnion{OfString: openai.String("One plus one is")}, MaxTokens: openai.Int(32)}
		if *fimSuffix != "" {
			p.Suffix = openai.String(*fimSuffix)
		}
		r, err := oa.Completions.New(t.Context(), p)
		checkCall(t, err)
		if len(r.Choices) != 1 || r.Choices[0].Text == "" || r.Choices[0].FinishReason == "" || r.Usage.PromptTokens <= 0 {
			t.Fatal("expected text, finish reason and prompt usage")
		}
		t.Run("stream", func(t *testing.T) {
			s := oa.Completions.NewStreaming(t.Context(), p)
			defer s.Close()
			var content, finished bool
			for s.Next() {
				for _, c := range s.Current().Choices {
					content = content || c.Text != ""
					finished = finished || c.FinishReason != ""
				}
			}
			checkCall(t, s.Err())
			if !content || !finished {
				t.Fatal("text stream missing text or finish reason")
			}
			checkDone(t, &oa, "completions", p)
		})
	})
	t.Run("chat", func(t *testing.T) {
		requireModel(t, chat)
		p := openai.ChatCompletionNewParams{Model: chat, MaxCompletionTokens: openai.Int(*replyTokens), Messages: []openai.ChatCompletionMessageParamUnion{openai.UserMessage("Say hello.")}}
		r, err := oa.Chat.Completions.New(t.Context(), p)
		checkCall(t, err)
		checkChatReply(t, r)
		t.Run("stream", func(t *testing.T) {
			p.StreamOptions.IncludeUsage = openai.Bool(true)
			s := oa.Chat.Completions.NewStreaming(t.Context(), p)
			defer s.Close()
			var acc openai.ChatCompletionAccumulator
			for s.Next() {
				if !acc.AddChunk(s.Current()) {
					t.Fatal("chat accumulator rejected chunk")
				}
			}
			checkCall(t, s.Err())
			checkChatReply(t, &acc.ChatCompletion)
			checkDone(t, &oa, "chat/completions", p)
		})
	})
	t.Run("responses", func(t *testing.T) {
		requireModel(t, respModel)
		p := responses.ResponseNewParams{Model: respModel, Input: responses.ResponseNewParamsInputUnion{OfString: openai.String("Say hello.")}, MaxOutputTokens: openai.Int(*replyTokens)}
		r, err := oa.Responses.New(t.Context(), p)
		checkCall(t, err)
		checkResponseReply(t, r)
		t.Run("stream", func(t *testing.T) {
			s := oa.Responses.NewStreaming(t.Context(), p)
			defer s.Close()
			prev := int64(-1)
			var last string
			var streamed strings.Builder
			for s.Next() {
				ev := s.Current()
				if ev.SequenceNumber <= prev {
					t.Fatal("Responses sequence numbers must increase")
				}
				prev, last = ev.SequenceNumber, ev.Type
				switch e := ev.AsAny().(type) {
				case responses.ResponseTextDeltaEvent:
					streamed.WriteString(e.Delta)
				case responses.ResponseCompletedEvent:
					checkResponseReply(t, &e.Response)
					if e.Response.OutputText() != streamed.String() {
						t.Fatal("deltas do not match completed text")
					}
				}
			}
			checkCall(t, s.Err())
			if strings.TrimSpace(streamed.String()) == "" || last != "response.completed" {
				t.Fatalf("expected visible response text and response.completed: last=%q", last)
			}
		})
	})
	t.Run("messages", func(t *testing.T) {
		requireModel(t, messages)
		in := []anthropic.MessageParam{anthropic.NewUserMessage(anthropic.NewTextBlock("Say hello."))}
		count, err := an.Messages.CountTokens(t.Context(), anthropic.MessageCountTokensParams{Model: messages, Messages: in})
		checkCall(t, err)
		p := anthropic.MessageNewParams{Model: messages, MaxTokens: *replyTokens, Messages: in}
		r, err := an.Messages.New(t.Context(), p)
		checkCall(t, err)
		checkMessageReply(t, r, count.InputTokens)
		t.Run("stream", func(t *testing.T) {
			s := an.Messages.NewStreaming(t.Context(), p)
			defer s.Close()
			var msg anthropic.Message
			var last string
			for s.Next() {
				ev := s.Current()
				checkCall(t, msg.Accumulate(ev))
				last = ev.Type
			}
			checkCall(t, s.Err())
			checkMessageReply(t, &msg, count.InputTokens)
			if last != "message_stop" {
				t.Fatalf("expected terminal message_stop: last=%q", last)
			}
		})
	})
	t.Run("embedding", func(t *testing.T) {
		requireModel(t, embedding)
		r, err := oa.Embeddings.New(t.Context(), openai.EmbeddingNewParams{
			Model: embedding,
			Input: openai.EmbeddingNewParamsInputUnion{OfString: openai.String("synthetic embedding")}, EncodingFormat: openai.EmbeddingNewParamsEncodingFormatFloat,
		})
		checkCall(t, err)
		if len(r.Data) != 1 || r.Data[0].Index != 0 || len(r.Data[0].Embedding) == 0 || r.Usage.PromptTokens <= 0 {
			t.Fatal("expected an indexed vector and prompt usage")
		}
	})
	t.Run("rerank", func(t *testing.T) {
		requireModel(t, rerank)
		var r struct {
			Results []struct {
				Index *int
				Score *float64 `json:"relevance_score"`
			}
		}
		checkCall(t, oa.Post(t.Context(), "rerank", map[string]any{"model": rerank, "query": "weather", "documents": []string{"an apple", "sunny"}, "top_n": 1}, &r))
		if len(r.Results) != 1 || r.Results[0].Index == nil || *r.Results[0].Index < 0 || *r.Results[0].Index > 1 || r.Results[0].Score == nil {
			t.Fatal("expected top_n=1 scored result with a valid document index")
		}
	})
}

func checkChatReply(t *testing.T, r *openai.ChatCompletion) {
	t.Helper()
	if len(r.Choices) != 1 {
		t.Fatalf("expected one chat choice, got %d", len(r.Choices))
	}
	c := r.Choices[0]
	visible := strings.TrimSpace(c.Message.Content) != ""
	if !visible || c.Message.Role != "assistant" || c.FinishReason != "stop" || r.Usage.PromptTokens <= 0 || r.Usage.CompletionTokens <= 0 {
		t.Fatalf("expected completed visible assistant reply and usage: visible=%t finish=%q input=%d output=%d", visible, c.FinishReason, r.Usage.PromptTokens, r.Usage.CompletionTokens)
	}
}

func checkResponseReply(t *testing.T, r *responses.Response) {
	t.Helper()
	visible := slices.ContainsFunc(r.Output, func(item responses.ResponseOutputItemUnion) bool {
		return item.Type == "message" && item.Role == "assistant" && slices.ContainsFunc(item.Content, func(b responses.ResponseOutputMessageContentUnion) bool {
			return b.Type == "output_text" && strings.TrimSpace(b.Text) != ""
		})
	})
	if !visible || r.Status != "completed" || r.Usage.InputTokens <= 0 || r.Usage.OutputTokens <= 0 {
		t.Fatalf("expected completed visible response and usage: visible=%t status=%q reason=%q input=%d output=%d", visible, r.Status, r.IncompleteDetails.Reason, r.Usage.InputTokens, r.Usage.OutputTokens)
	}
}

func checkMessageReply(t *testing.T, r *anthropic.Message, counted int64) {
	t.Helper()
	visible := slices.ContainsFunc(r.Content, func(b anthropic.ContentBlockUnion) bool { return b.Type == "text" && strings.TrimSpace(b.Text) != "" })
	input := r.Usage.InputTokens + r.Usage.CacheCreationInputTokens + r.Usage.CacheReadInputTokens
	if !visible || r.Role != "assistant" || r.StopReason != anthropic.StopReasonEndTurn || counted <= 0 || input != counted || r.Usage.OutputTokens <= 0 {
		t.Fatalf("expected completed visible message and matching usage: visible=%t stop=%q input=%d counted=%d output=%d", visible, r.StopReason, input, counted, r.Usage.OutputTokens)
	}
}

func sdkMock() http.Handler {
	return mockupstream.NewHandler(slog.New(slog.DiscardHandler))
}

func requireModel(t *testing.T, model string) {
	t.Helper()
	if model == "" {
		t.Skip("no model specified for this capability")
	}
}

func reportRevision() string {
	if *revision != "" {
		return *revision
	}
	var rev, dirty string
	if info, ok := debug.ReadBuildInfo(); ok {
		for _, s := range info.Settings {
			switch s.Key {
			case "vcs.revision":
				rev = s.Value
			case "vcs.modified":
				if s.Value == "true" {
					dirty = "+dirty"
				}
			}
		}
	}
	if rev == "" {
		return "unrecorded"
	}
	return rev + dirty
}

func checkCall(t *testing.T, err error) {
	t.Helper()
	if err == nil {
		return
	}
	if e, ok := errors.AsType[*openai.Error](err); ok {
		t.Fatalf("OpenAI API: HTTP %d", e.StatusCode)
	}
	if e, ok := errors.AsType[*anthropic.Error](err); ok {
		t.Fatalf("Anthropic API: HTTP %d", e.StatusCode)
	}
	t.Fatal(err)
}

// The typed stream stops on either [DONE] or EOF. Decode another short response
// to EOF to distinguish a missing terminal marker and data sent after it.
func checkDone(t *testing.T, c *openai.Client, path string, p any) {
	t.Helper()
	var resp *http.Response
	checkCall(t, c.Post(t.Context(), path, p, &resp, option.WithJSONSet("stream", true)))
	defer resp.Body.Close()
	if media, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type")); media != "text/event-stream" {
		t.Fatalf("expected event stream, got %q", media)
	}
	d := ssestream.NewDecoder(resp)
	var done bool
	for d.Next() {
		if done {
			t.Fatal("data after [DONE]")
		}
		done = strings.TrimSuffix(string(d.Event().Data), "\n") == "[DONE]"
	}
	checkCall(t, d.Err())
	if !done {
		t.Fatal("missing terminal data: [DONE]")
	}
}

// The runner is only useful if it fails a broken target. Run the test binary
// as an operator would, against the mock behind a non-root, authenticated
// mount, and check its verdict.
func TestSDKRunnerVerdict(t *testing.T) {
	const budget = "173"
	limitField := map[string]string{"/v1/chat/completions": "max_completion_tokens", "/v1/responses": "max_output_tokens", "/v1/messages": "max_tokens"}
	// Reasoning-only replies that still claim success and report usage.
	noVisibleText := map[string]string{
		"/v1/chat/completions": `{"choices":[{"message":{"role":"assistant","content":" ","reasoning":"internal"},"finish_reason":"stop"}],"usage":{"prompt_tokens":11,"completion_tokens":40}}`,
		"/v1/responses":        `{"status":"completed","output":[{"type":"reasoning","summary":[]}],"usage":{"input_tokens":11,"output_tokens":40}}`,
		"/v1/messages":         `{"role":"assistant","content":[{"type":"thinking","thinking":"internal"}],"stop_reason":"end_turn","usage":{"input_tokens":4,"output_tokens":40}}`,
	}
	for _, tc := range []struct {
		name               string
		dropDone, noText   bool
		wantFail, wantText string
	}{
		{name: "pass"},
		{name: "missing-done", dropDone: true, wantFail: "text", wantText: "missing terminal data: [DONE]"},
		{name: "no-visible-text", noText: true, wantFail: "chat", wantText: "visible=false"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := sdkMock()
			s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("Authorization") != "Bearer local-fixture" {
					w.WriteHeader(http.StatusUnauthorized)
					return
				}
				r.URL.Path = strings.TrimPrefix(strings.TrimPrefix(r.URL.Path, "/proxy"), "/anthropic")
				if field, ok := limitField[r.URL.Path]; ok {
					body, _ := io.ReadAll(r.Body)
					var p map[string]json.RawMessage
					if json.Unmarshal(body, &p) != nil || string(p[field]) != budget {
						http.Error(w, "wrong output budget", http.StatusBadRequest)
						return
					}
					if tc.noText && string(p["stream"]) != "true" {
						w.Header().Set("Content-Type", "application/json")
						_, _ = io.WriteString(w, noVisibleText[r.URL.Path])
						return
					}
					r.Body = io.NopCloser(bytes.NewReader(body))
				}
				if tc.dropDone && r.URL.Path == "/v1/completions" {
					rec := httptest.NewRecorder()
					m.ServeHTTP(rec, r)
					w.Header().Set("Content-Type", rec.Header().Get("Content-Type"))
					_, _ = io.WriteString(w, strings.ReplaceAll(rec.Body.String(), "data: [DONE]\n\n", ""))
					return
				}
				m.ServeHTTP(w, r)
			}))
			t.Cleanup(s.Close)
			cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestSDKConformance$", "-test.v", "-target-url="+s.URL+"/proxy",
				"-max-output-tokens="+budget, "-text-model=mock-fast", "-chat-model=mock-fast", "-responses-model=mock-fast", "-messages-model=mock-fast")
			cmd.Env = append(os.Environ(), "O2ROUTER_CONFORMANCE_KEY=local-fixture")
			out, err := cmd.CombinedOutput()
			if tc.wantFail == "" {
				if err != nil {
					t.Fatalf("runner failed a conforming target: %v\n%s", err, out)
				}
				return
			}
			if err == nil || !strings.Contains(string(out), "--- FAIL: TestSDKConformance/"+tc.wantFail) || !strings.Contains(string(out), tc.wantText) {
				t.Fatalf("runner did not fail %s with %q: %v\n%s", tc.wantFail, tc.wantText, err, out)
			}
		})
	}
}
