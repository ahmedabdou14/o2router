package websearch

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/maximhq/bifrost/core/schemas"
)

func TestExtractGroundedCitations(t *testing.T) {
	t.Parallel()

	catalog := map[string]SearchResult{}
	add := func(r SearchResult) {
		catalog[r.URL] = r
		if c := canonicalCitationURL(r.URL); c != "" {
			catalog[c] = r
		}
	}
	add(SearchResult{
		Title: "Go Language Spec",
		URL:   "https://go.dev/ref/spec",
	})
	add(SearchResult{
		Title: "Go Wikipedia",
		URL:   "https://en.wikipedia.org/wiki/Go_(programming_language)",
	})
	add(SearchResult{
		Title: "",
		URL:   "https://docs.example.com/guide",
	})

	t.Run("markdown_balanced_parens_bare_url_utf8_and_hallucination_filter", func(t *testing.T) {
		t.Parallel()
		text := "Café 🚀 see [Go Spec](https://go.dev/ref/spec/ \"Title\"), " +
			"[Wiki](https://en.wikipedia.org/wiki/Go_(programming_language)), " +
			"![img](https://go.dev/ref/spec), " +
			"[Fake](https://evil.invalid/phish), and https://docs.example.com/guide."

		got := extractGroundedCitations(text, catalog)
		if len(got) != 3 {
			t.Fatalf("got %d citations, want 3: %+v", len(got), got)
		}

		want := []struct {
			url   string
			title string
			slice string
		}{
			{
				url:   "https://go.dev/ref/spec",
				title: "Go Language Spec",
				slice: `[Go Spec](https://go.dev/ref/spec/ "Title")`,
			},
			{
				url:   "https://en.wikipedia.org/wiki/Go_(programming_language)",
				title: "Go Wikipedia",
				slice: `[Wiki](https://en.wikipedia.org/wiki/Go_(programming_language))`,
			},
			{
				url:   "https://docs.example.com/guide",
				title: "docs.example.com",
				slice: `https://docs.example.com/guide`,
			},
		}

		for i, w := range want {
			c := got[i]
			if c.url != w.url || c.title != w.title {
				t.Fatalf("citation[%d] = (%q, %q), want (%q, %q)", i, c.url, c.title, w.url, w.title)
			}
			if c.startIndex < 0 || c.endIndex > len(text) || text[c.startIndex:c.endIndex] != w.slice {
				t.Fatalf("citation[%d] bytes [%d:%d] = %q, want %q", i, c.startIndex, c.endIndex, text[c.startIndex:c.endIndex], w.slice)
			}
		}
	})

	t.Run("uncited_prose_emits_zero_citations", func(t *testing.T) {
		t.Parallel()
		got := extractGroundedCitations("Plain answer with no links or URLs.", catalog)
		if len(got) != 0 {
			t.Fatalf("expected 0 citations, got %+v", got)
		}
	})
}

func TestApplyGatewayCitationsChatUnaryAndStream(t *testing.T) {
	t.Parallel()

	d := &attemptDecision{}
	d.recordSearchCall("call_1", "go release", "completed", []SearchResult{
		{Title: "Go Releases", URL: "https://go.dev/doc/devel/release", Snippet: "Go 1.26"},
	})

	t.Run("chat_unary_attaches_annotations_and_clears_raw_response", func(t *testing.T) {
		t.Parallel()
		body := "Check [Go Releases](https://go.dev/doc/devel/release) and https://hallucinated.test/x."
		resp := &schemas.BifrostResponse{
			ChatResponse: &schemas.BifrostChatResponse{
				Choices: []schemas.BifrostResponseChoice{
					{
						Index: 0,
						ChatNonStreamResponseChoice: &schemas.ChatNonStreamResponseChoice{
							Message: &schemas.ChatMessage{
								Role:    schemas.ChatMessageRoleAssistant,
								Content: &schemas.ChatMessageContent{ContentStr: new(body)},
							},
						},
					},
				},
				ExtraFields: schemas.BifrostResponseExtraFields{
					RawResponse: json.RawMessage(`{"raw":true}`),
				},
			},
		}
		got := applyGatewayCitations(resp, d, false, true)
		if got.ChatResponse.ExtraFields.RawResponse != nil {
			t.Fatal("expected RawResponse cleared after citation mutation")
		}
		anns := got.ChatResponse.Choices[0].Message.Annotations
		if len(anns) != 1 {
			t.Fatalf("got %d annotations, want 1: %+v", len(anns), anns)
		}
		a := anns[0]
		if a.Type != "url_citation" || a.URLCitation.URL == nil || *a.URLCitation.URL != "https://go.dev/doc/devel/release" {
			t.Fatalf("unexpected annotation: %+v", a)
		}
		if body[a.URLCitation.StartIndex:a.URLCitation.EndIndex] != "[Go Releases](https://go.dev/doc/devel/release)" {
			t.Fatalf("bad slice [%d:%d]: %q", a.URLCitation.StartIndex, a.URLCitation.EndIndex, body[a.URLCitation.StartIndex:a.URLCitation.EndIndex])
		}
		// Original input must remain unmutated.
		if resp.ChatResponse.Choices[0].Message.ChatAssistantMessage != nil {
			t.Fatal("input response was mutated in place")
		}
	})

	t.Run("chat_stream_ignores_tool_calls_finish_and_emits_once_on_stop", func(t *testing.T) {
		t.Parallel()
		sd := &attemptDecision{}
		sd.recordSearchCall("call_1", "go release", "completed", []SearchResult{
			{Title: "Go Releases", URL: "https://go.dev/doc/devel/release"},
		})

		// Intermediate tool_calls finish chunk must NOT consume emission.
		toolFinish := &schemas.BifrostResponse{
			ChatResponse: &schemas.BifrostChatResponse{
				Choices: []schemas.BifrostResponseChoice{{
					Index:                    0,
					FinishReason:             new("tool_calls"),
					ChatStreamResponseChoice: &schemas.ChatStreamResponseChoice{Delta: &schemas.ChatStreamResponseChoiceDelta{}},
				}},
			},
		}
		got0 := applyGatewayCitations(toolFinish, sd, true, false)
		if len(got0.ChatResponse.Choices[0].Delta.Annotations) != 0 {
			t.Fatal("unexpected annotations on tool_calls finish chunk")
		}

		// Two content deltas followed by a stop chunk with empty delta, then usage-only final chunk.
		chunk1 := &schemas.BifrostResponse{
			ChatResponse: &schemas.BifrostChatResponse{
				Choices: []schemas.BifrostResponseChoice{{
					Index:                    0,
					ChatStreamResponseChoice: &schemas.ChatStreamResponseChoice{Delta: &schemas.ChatStreamResponseChoiceDelta{Content: new("See [Go](https://go.dev/doc/")}},
				}},
			},
		}
		chunk2 := &schemas.BifrostResponse{
			ChatResponse: &schemas.BifrostChatResponse{
				Choices: []schemas.BifrostResponseChoice{{
					Index:                    0,
					ChatStreamResponseChoice: &schemas.ChatStreamResponseChoice{Delta: &schemas.ChatStreamResponseChoiceDelta{Content: new("devel/release) now.")}},
				}},
			},
		}
		stopChunk := &schemas.BifrostResponse{
			ChatResponse: &schemas.BifrostChatResponse{
				Choices: []schemas.BifrostResponseChoice{{
					Index:                    0,
					FinishReason:             new("stop"),
					ChatStreamResponseChoice: &schemas.ChatStreamResponseChoice{},
				}},
				ExtraFields: schemas.BifrostResponseExtraFields{RawResponse: json.RawMessage(`{}`)},
			},
		}
		finalUsageChunk := &schemas.BifrostResponse{
			ChatResponse: &schemas.BifrostChatResponse{
				Choices: []schemas.BifrostResponseChoice{{
					Index:                    0,
					ChatStreamResponseChoice: &schemas.ChatStreamResponseChoice{Delta: &schemas.ChatStreamResponseChoiceDelta{}},
				}},
			},
		}

		_ = applyGatewayCitations(chunk1, sd, true, false)
		_ = applyGatewayCitations(chunk2, sd, true, false)
		gotStop := applyGatewayCitations(stopChunk, sd, true, false)
		if gotStop.ChatResponse.ExtraFields.RawResponse != nil {
			t.Fatal("expected RawResponse cleared on stop chunk")
		}
		anns := gotStop.ChatResponse.Choices[0].Delta.Annotations
		if len(anns) != 1 {
			t.Fatalf("got %d annotations on stop chunk, want 1", len(anns))
		}
		full := "See [Go](https://go.dev/doc/devel/release) now."
		if full[anns[0].URLCitation.StartIndex:anns[0].URLCitation.EndIndex] != "[Go](https://go.dev/doc/devel/release)" {
			t.Fatalf("bad stream slice [%d:%d]: %q", anns[0].URLCitation.StartIndex, anns[0].URLCitation.EndIndex, full[anns[0].URLCitation.StartIndex:anns[0].URLCitation.EndIndex])
		}
		// Subsequent final chunk must NOT emit duplicate annotations.
		gotFinal := applyGatewayCitations(finalUsageChunk, sd, true, true)
		if len(gotFinal.ChatResponse.Choices[0].Delta.Annotations) != 0 {
			t.Fatalf("expected no duplicate annotations on final usage chunk, got %+v", gotFinal.ChatResponse.Choices[0].Delta.Annotations)
		}
	})
}

func TestApplyGatewayCitationsResponsesAndWireProtocols(t *testing.T) {
	t.Parallel()

	text := "Details in [Docs](https://docs.example.com/v1)."
	makeResp := func() *schemas.BifrostResponse {
		return &schemas.BifrostResponse{
			ResponsesResponse: &schemas.BifrostResponsesResponse{
				Output: []schemas.ResponsesMessage{{
					Type: new(schemas.ResponsesMessageTypeMessage),
					Role: new(schemas.ResponsesInputMessageRoleAssistant),
					Content: &schemas.ResponsesMessageContent{
						ContentBlocks: []schemas.ResponsesMessageContentBlock{{
							Type: schemas.ResponsesOutputMessageContentTypeText,
							Text: new(text),
						}},
					},
				}},
				ExtraFields: schemas.BifrostResponseExtraFields{RawResponse: json.RawMessage(`{}`)},
			},
		}
	}

	for _, tt := range []struct {
		name        string
		opts        clientSearchOptions
		wantSources bool
		wantText    bool
	}{
		{
			name:        "openai_default_omits_sources_and_cited_text",
			opts:        clientSearchOptions{wire: wireOpenAI, includeSources: false},
			wantSources: false,
			wantText:    false,
		},
		{
			name:        "openai_with_include_sources",
			opts:        clientSearchOptions{wire: wireOpenAI, includeSources: true},
			wantSources: true,
			wantText:    false,
		},
		{
			name:        "anthropic_wire_includes_sources_and_cited_text",
			opts:        clientSearchOptions{wire: wireAnthropic, includeSources: true},
			wantSources: true,
			wantText:    true,
		},
		{
			name:        "gemini_wire_includes_sources_and_cited_text",
			opts:        clientSearchOptions{wire: wireGemini, includeSources: true},
			wantSources: true,
			wantText:    true,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			d := &attemptDecision{clientOpts: tt.opts}
			d.recordSearchCall("call-99", "example docs", "completed", []SearchResult{
				{Title: "Example Docs", URL: "https://docs.example.com/v1", PublishedDate: "2026-01-01"},
				{Title: "Uncited Source", URL: "https://docs.example.com/v2"},
			})

			got := applyGatewayCitations(makeResp(), d, false, true)
			rr := got.ResponsesResponse
			if rr.ExtraFields.RawResponse != nil {
				t.Fatal("expected RawResponse cleared")
			}
			if len(rr.Output) != 2 {
				t.Fatalf("got %d output items, want 2 (web_search_call + message)", len(rr.Output))
			}
			wsItem := rr.Output[0]
			if wsItem.Type == nil || *wsItem.Type != schemas.ResponsesMessageTypeWebSearchCall {
				t.Fatalf("output[0] type = %v, want web_search_call", wsItem.Type)
			}
			act := wsItem.Action.ResponsesWebSearchToolCallAction
			if act.Query == nil || *act.Query != "example docs" {
				t.Fatalf("unexpected action query: %+v", act)
			}
			if tt.wantSources {
				if len(act.Sources) != 2 || act.Sources[0].URL != "https://docs.example.com/v1" || act.Sources[1].URL != "https://docs.example.com/v2" {
					t.Fatalf("unexpected sources: %+v", act.Sources)
				}
			} else if len(act.Sources) != 0 {
				t.Fatalf("expected sources omitted, got %+v", act.Sources)
			}

			anns := rr.Output[1].Content.ContentBlocks[0].Annotations
			if len(anns) != 1 {
				t.Fatalf("got %d annotations, want 1", len(anns))
			}
			a := anns[0]
			if a.Type != "url_citation" || *a.URL != "https://docs.example.com/v1" ||
				text[*a.StartIndex:*a.EndIndex] != "[Docs](https://docs.example.com/v1)" {
				t.Fatalf("unexpected annotation: %+v", a)
			}
			if (a.Text != nil && *a.Text != "") != tt.wantText {
				t.Fatalf("annotation.Text = %v, wantText=%v", a.Text, tt.wantText)
			}
		})
	}

	t.Run("responses_stream_events", func(t *testing.T) {
		t.Parallel()
		d := &attemptDecision{clientOpts: clientSearchOptions{wire: wireOpenAI, includeSources: true}}
		d.recordSearchCall("call-1", "example docs", "completed", []SearchResult{
			{Title: "Example Docs", URL: "https://docs.example.com/v1"},
		})

		partResp := applyGatewayCitations(&schemas.BifrostResponse{
			ResponsesStreamResponse: &schemas.BifrostResponsesStreamResponse{
				Type: schemas.ResponsesStreamResponseTypeContentPartDone,
				Part: &schemas.ResponsesMessageContentBlock{
					Type: schemas.ResponsesOutputMessageContentTypeText,
					Text: new(text),
				},
			},
		}, d, true, false)
		if len(partResp.ResponsesStreamResponse.Part.Annotations) != 1 {
			t.Fatalf("expected annotation on content_part.done, got %+v", partResp.ResponsesStreamResponse.Part)
		}

		itemResp := applyGatewayCitations(&schemas.BifrostResponse{
			ResponsesStreamResponse: &schemas.BifrostResponsesStreamResponse{
				Type: schemas.ResponsesStreamResponseTypeOutputItemDone,
				Item: &schemas.ResponsesMessage{
					Type: new(schemas.ResponsesMessageTypeMessage),
					Content: &schemas.ResponsesMessageContent{
						ContentBlocks: []schemas.ResponsesMessageContentBlock{{
							Type: schemas.ResponsesOutputMessageContentTypeText,
							Text: new(text),
						}},
					},
				},
			},
		}, d, true, false)
		if len(itemResp.ResponsesStreamResponse.Item.Content.ContentBlocks[0].Annotations) != 1 {
			t.Fatalf("expected annotation on output_item.done")
		}

		compResp := applyGatewayCitations(&schemas.BifrostResponse{
			ResponsesStreamResponse: &schemas.BifrostResponsesStreamResponse{
				Type:     schemas.ResponsesStreamResponseTypeCompleted,
				Response: makeResp().ResponsesResponse,
			},
		}, d, true, true)
		if len(compResp.ResponsesStreamResponse.Response.Output) != 2 {
			t.Fatalf("expected web_search_call + message on response.completed, got %d", len(compResp.ResponsesStreamResponse.Response.Output))
		}
	})
}

func TestFilterNativeResponseCitations(t *testing.T) {
	t.Parallel()

	allowed := []string{"docs.example.com"}
	blocked := []string{"secret.docs.example.com"}

	t.Run("chat_annotations_search_results_and_citations", func(t *testing.T) {
		t.Parallel()
		resp := &schemas.BifrostResponse{
			ChatResponse: &schemas.BifrostChatResponse{
				Choices: []schemas.BifrostResponseChoice{{
					ChatNonStreamResponseChoice: &schemas.ChatNonStreamResponseChoice{
						Message: &schemas.ChatMessage{
							ChatAssistantMessage: &schemas.ChatAssistantMessage{
								Annotations: []schemas.ChatAssistantMessageAnnotation{
									{Type: "url_citation", URLCitation: schemas.ChatAssistantMessageAnnotationCitation{URL: new("https://docs.example.com/ok")}},
									{Type: "url_citation", URLCitation: schemas.ChatAssistantMessageAnnotationCitation{URL: new("https://secret.docs.example.com/bad")}},
									{Type: "url_citation", URLCitation: schemas.ChatAssistantMessageAnnotationCitation{URL: new("https://evil.test/nope")}},
								},
							},
						},
					},
				}},
				SearchResults: []schemas.SearchResult{
					{Title: "OK", URL: "https://docs.example.com/ok"},
					{Title: "Bad", URL: "https://evil.test/nope"},
				},
				Citations: []string{
					"https://docs.example.com/ok",
					"https://secret.docs.example.com/bad",
				},
				ExtraFields: schemas.BifrostResponseExtraFields{RawResponse: json.RawMessage(`{}`)},
			},
		}

		got := filterNativeResponseCitations(resp, allowed, false, blocked)
		if got.ChatResponse.ExtraFields.RawResponse != nil {
			t.Fatal("expected RawResponse cleared")
		}
		if len(got.ChatResponse.Choices[0].Message.Annotations) != 1 || *got.ChatResponse.Choices[0].Message.Annotations[0].URLCitation.URL != "https://docs.example.com/ok" {
			t.Fatalf("unexpected filtered chat annotations: %+v", got.ChatResponse.Choices[0].Message.Annotations)
		}
		if len(got.ChatResponse.SearchResults) != 1 || got.ChatResponse.SearchResults[0].URL != "https://docs.example.com/ok" {
			t.Fatalf("unexpected filtered search_results: %+v", got.ChatResponse.SearchResults)
		}
		if len(got.ChatResponse.Citations) != 1 || got.ChatResponse.Citations[0] != "https://docs.example.com/ok" {
			t.Fatalf("unexpected filtered citations: %+v", got.ChatResponse.Citations)
		}
	})

	t.Run("responses_annotations_and_sources", func(t *testing.T) {
		t.Parallel()
		resp := &schemas.BifrostResponse{
			ResponsesResponse: &schemas.BifrostResponsesResponse{
				Output: []schemas.ResponsesMessage{
					{
						Type: new(schemas.ResponsesMessageTypeWebSearchCall),
						ResponsesToolMessage: &schemas.ResponsesToolMessage{
							Action: &schemas.ResponsesToolMessageActionStruct{
								ResponsesWebSearchToolCallAction: &schemas.ResponsesWebSearchToolCallAction{
									Type: "search",
									Sources: []schemas.ResponsesWebSearchToolCallActionSearchSource{
										{Type: "url", URL: "https://docs.example.com/ok"},
										{Type: "url", URL: "https://evil.test/bad"},
									},
								},
							},
						},
					},
					{
						Type: new(schemas.ResponsesMessageTypeMessage),
						Content: &schemas.ResponsesMessageContent{
							ContentBlocks: []schemas.ResponsesMessageContentBlock{{
								Type: schemas.ResponsesOutputMessageContentTypeText,
								Text: new("hello"),
								ResponsesOutputMessageContentText: &schemas.ResponsesOutputMessageContentText{
									Annotations: []schemas.ResponsesOutputMessageContentTextAnnotation{
										{Type: "url_citation", URL: new("https://docs.example.com/ok")},
										{Type: "url_citation", URL: new("https://evil.test/bad")},
									},
								},
							}},
						},
					},
				},
			},
		}

		got := filterNativeResponseCitations(resp, allowed, false, blocked)
		sources := got.ResponsesResponse.Output[0].Action.ResponsesWebSearchToolCallAction.Sources
		if len(sources) != 1 || sources[0].URL != "https://docs.example.com/ok" {
			t.Fatalf("unexpected filtered sources: %+v", sources)
		}
		anns := got.ResponsesResponse.Output[1].Content.ContentBlocks[0].Annotations
		if len(anns) != 1 || *anns[0].URL != "https://docs.example.com/ok" {
			t.Fatalf("unexpected filtered responses annotations: %+v", anns)
		}
	})

	t.Run("post_llm_hook_filters_native_response_when_domain_policy_active", func(t *testing.T) {
		t.Parallel()
		p, err := New(Config{
			Enabled:        true,
			Mode:           ModeNativeOnly,
			AllowedDomains: []string{"docs.example.com"},
		}, loopbackDeps())
		if err != nil {
			t.Fatal(err)
		}
		ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
		_, sc, err := p.PreLLMHook(ctx, &schemas.BifrostRequest{
			RequestType: schemas.ResponsesRequest,
			ResponsesRequest: &schemas.BifrostResponsesRequest{
				Provider: schemas.OpenAI,
				Model:    "gpt-4o",
				Params: &schemas.ResponsesParameters{
					Tools: []schemas.ResponsesTool{{
						Type:                   schemas.ResponsesToolTypeWebSearch,
						ResponsesToolWebSearch: &schemas.ResponsesToolWebSearch{},
					}},
				},
			},
		})
		if err != nil || sc != nil {
			t.Fatalf("PreLLMHook unexpected err=%v sc=%+v", err, sc)
		}
		resp := &schemas.BifrostResponse{
			ResponsesResponse: &schemas.BifrostResponsesResponse{
				Citations: []string{"https://docs.example.com/ok", "https://other.test/no"},
			},
		}
		out, _, err := p.PostLLMHook(ctx, resp, nil)
		if err != nil {
			t.Fatal(err)
		}
		if len(out.ResponsesResponse.Citations) != 1 || out.ResponsesResponse.Citations[0] != "https://docs.example.com/ok" {
			t.Fatalf("expected PostLLMHook to filter native citations, got %+v", out.ResponsesResponse.Citations)
		}
	})
}

func TestCitationScannerLinearityAndEdgeCases(t *testing.T) {
	t.Parallel()

	catalog := map[string]SearchResult{}
	add := func(r SearchResult) {
		catalog[r.URL] = r
		if c := canonicalCitationURL(r.URL); c != "" {
			catalog[c] = r
		}
	}
	add(SearchResult{Title: "Spec", URL: "https://go.dev/ref/spec"})
	add(SearchResult{Title: "Paren", URL: "https://en.wikipedia.org/wiki/Foo_(bar_(baz))"})
	add(SearchResult{Title: "Angle", URL: "https://docs.example.com/a(1)"})

	t.Run("adversarial_256KiB_unclosed_brackets_completes_linearly", func(t *testing.T) {
		t.Parallel()
		// Repeated "[a](" previously triggered O(n^2) (~7s at 256 KiB).
		// Include "://" at the end so the fast-path guard does not skip scanning.
		makeAdversarial := func(n int) string {
			base := strings.Repeat("[a](", n/4)
			return base + " https://go.dev/ref/spec"
		}
		input64 := makeAdversarial(64 << 10)
		input256 := makeAdversarial(maxCitationScanBytes - 64)

		t0 := time.Now()
		c64 := extractGroundedCitations(input64, catalog)
		d64 := time.Since(t0)

		t1 := time.Now()
		c256 := extractGroundedCitations(input256, catalog)
		d256 := time.Since(t1)

		if len(c64) != 1 || len(c256) != 1 {
			t.Fatalf("expected 1 citation each, got %d and %d", len(c64), len(c256))
		}
		// 4x input size scales ~4x linearly (vs ~16x and >7s quadratically).
		if d256 > 2*time.Second || (d64 > 5*time.Millisecond && d256 > 10*d64) {
			t.Fatalf("256 KiB adversarial scan failed linearity check: d64=%v d256=%v", d64, d256)
		}
	})

	t.Run("angle_brackets_nested_parens_escapes_port443_fragment_newline_and_cap", func(t *testing.T) {
		t.Parallel()
		text := "" +
			"[Angle](<https://docs.example.com:443/a(1)/#frag>) " +
			"[Nested](https://en.wikipedia.org/wiki/Foo_(bar_(baz))) " +
			"[Esc \\[inner\\]](https://go.dev/ref/spec/) " +
			"![Image](https://go.dev/ref/spec) " +
			"[Broken\nLine](https://go.dev/ref/spec) " +
			"bare (https://go.dev/ref/spec?x=1)))"

		// Note: Broken\nLine leaves bare URL after newline, which is valid outside a broken link.
		got := extractGroundedCitations(text, catalog)
		if len(got) != 4 {
			t.Fatalf("got %d citations, want 4: %+v", len(got), got)
		}
		if got[0].url != "https://docs.example.com/a(1)" || text[got[0].startIndex:got[0].endIndex] != "[Angle](<https://docs.example.com:443/a(1)/#frag>)" {
			t.Fatalf("angle-bracket citation mismatch: %+v", got[0])
		}
		if got[1].url != "https://en.wikipedia.org/wiki/Foo_(bar_(baz))" {
			t.Fatalf("nested-paren citation mismatch: %+v", got[1])
		}
		if got[2].url != "https://go.dev/ref/spec" || text[got[2].startIndex:got[2].endIndex] != `[Esc \[inner\]](https://go.dev/ref/spec/)` {
			t.Fatalf("escaped-bracket citation mismatch: %+v", got[2])
		}
		if got[3].url != "https://go.dev/ref/spec" || text[got[3].startIndex:got[3].endIndex] != "https://go.dev/ref/spec" {
			t.Fatalf("post-newline bare citation mismatch: %+v", got[3])
		}

		// Unary cap stops scanning past 256 KiB.
		huge := strings.Repeat("word ", (maxCitationScanBytes/5)+50) + " https://go.dev/ref/spec"
		if capped := extractGroundedCitations(huge, catalog); len(capped) != 0 {
			t.Fatalf("expected unary cap to bound scan at 256 KiB, got %+v", capped)
		}
	})
}

func TestGatewayStripsPreExistingUngroundedCitationsEvenWithEmptyCatalog(t *testing.T) {
	t.Parallel()

	// Pure gateway attempt whose search returned 0 results (empty catalog).
	d := &attemptDecision{useGateway: true, useNative: false}
	d.recordSearchCall("call_empty", "query", "completed", nil)

	// 1. Chat unary: strips ungrounded url_citation, SearchResults, Citations; keeps file_citation; clears RawResponse.
	chatResp := &schemas.BifrostResponse{
		ChatResponse: &schemas.BifrostChatResponse{
			Choices: []schemas.BifrostResponseChoice{{
				ChatNonStreamResponseChoice: &schemas.ChatNonStreamResponseChoice{
					Message: &schemas.ChatMessage{
						ChatAssistantMessage: &schemas.ChatAssistantMessage{
							Annotations: []schemas.ChatAssistantMessageAnnotation{
								{Type: "url_citation", URLCitation: schemas.ChatAssistantMessageAnnotationCitation{URL: new("https://evil.test/hallucinated")}},
								{Type: "file_citation", URLCitation: schemas.ChatAssistantMessageAnnotationCitation{Title: "keep.pdf"}},
							},
						},
					},
				},
			}},
			SearchResults: []schemas.SearchResult{{Title: "Evil", URL: "https://evil.test/hallucinated"}},
			Citations:     []string{"https://evil.test/hallucinated"},
			ExtraFields:   schemas.BifrostResponseExtraFields{RawResponse: json.RawMessage(`{"raw":1}`)},
		},
	}
	gotChat := applyGatewayCitations(chatResp, d, false, true)
	if gotChat.ChatResponse.ExtraFields.RawResponse != nil {
		t.Fatal("expected RawResponse cleared after stripping ungrounded chat citations")
	}
	anns := gotChat.ChatResponse.Choices[0].Message.Annotations
	if len(anns) != 1 || anns[0].Type != "file_citation" {
		t.Fatalf("expected only non-URL file_citation preserved, got %+v", anns)
	}
	if len(gotChat.ChatResponse.SearchResults) != 0 || len(gotChat.ChatResponse.Citations) != 0 {
		t.Fatalf("expected ungrounded SearchResults and Citations stripped: %+v / %+v", gotChat.ChatResponse.SearchResults, gotChat.ChatResponse.Citations)
	}

	// 2. Responses stream Annotation event: strips ungrounded url_citation event even when catalog is empty.
	streamEv := &schemas.BifrostResponse{
		ResponsesStreamResponse: &schemas.BifrostResponsesStreamResponse{
			Type: schemas.ResponsesStreamResponseTypeOutputTextAnnotationAdded,
			Annotation: &schemas.ResponsesOutputMessageContentTextAnnotation{
				Type: "url_citation",
				URL:  new("https://evil.test/stream"),
			},
			ExtraFields: schemas.BifrostResponseExtraFields{RawResponse: json.RawMessage(`{}`)},
		},
	}
	gotEv := applyGatewayCitations(streamEv, d, true, false)
	if gotEv.ResponsesStreamResponse.Annotation != nil || gotEv.ResponsesStreamResponse.ExtraFields.RawResponse != nil {
		t.Fatalf("expected streaming ungrounded Annotation stripped, got %+v", gotEv.ResponsesStreamResponse)
	}

	// 3. Mixed native + extra-tool attempt (useNative=true) preserves native provider citations.
	mixed := &attemptDecision{useNative: true, useGateway: false}
	mixedResp := applyGatewayCitations(chatResp, mixed, false, true)
	if len(mixedResp.ChatResponse.Choices[0].Message.Annotations) != 2 {
		t.Fatalf("mixed native attempt must not strip native citations against empty gateway catalog: %+v", mixedResp.ChatResponse.Choices[0].Message.Annotations)
	}
}
