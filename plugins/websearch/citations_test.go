package websearch

import (
	"encoding/json"
	"log/slog"
	"testing"

	"github.com/maximhq/bifrost/core/schemas"

	"github.com/ahmedabdou14/o2router/plugin"
)

func TestExtractGroundedCitations(t *testing.T) {
	guideURL := "https://docs.example.com/guide"
	wikiURL := "https://en.wikipedia.org/wiki/Go_(programming_language)"
	catalog := map[string]SearchResult{
		guideURL:                       {Title: "Guide", URL: guideURL},
		canonicalCitationURL(guideURL): {Title: "Guide", URL: guideURL},
		wikiURL:                        {Title: "Go Wiki", URL: wikiURL},
		canonicalCitationURL(wikiURL):  {Title: "Go Wiki", URL: wikiURL},
	}

	tests := []struct {
		name      string
		text      string
		wantURLs  []string
		wantSpans []string
	}{
		{
			name:      "bare url with trailing punctuation",
			text:      "Read https://docs.example.com/guide. Also (https://docs.example.com/guide/)!",
			wantURLs:  []string{guideURL, guideURL},
			wantSpans: []string{"https://docs.example.com/guide", "https://docs.example.com/guide/"},
		},
		{
			name:      "balanced parens url",
			text:      "See https://en.wikipedia.org/wiki/Go_(programming_language).",
			wantURLs:  []string{wikiURL},
			wantSpans: []string{wikiURL},
		},
		{
			name:      "markdown link and angle bracket title",
			text:      `Check [Docs](https://docs.example.com/guide#sec) and [Ref](<HTTPS://DOCS.EXAMPLE.COM:443/guide/> "t").`,
			wantURLs:  []string{guideURL, guideURL},
			wantSpans: []string{`[Docs](https://docs.example.com/guide#sec)`, `[Ref](<HTTPS://DOCS.EXAMPLE.COM:443/guide/> "t")`},
		},
		{
			name:     "markdown image ignored",
			text:     "Image ![alt](https://docs.example.com/guide) is not cited.",
			wantURLs: nil,
		},
		{
			name:     "url inside ungrounded markdown link label ignored",
			text:     "Link [https://docs.example.com/guide](https://evil.example.net/x) stays uncited.",
			wantURLs: nil,
		},
		{
			name:      "multibyte utf8 prefix produces exact byte offsets",
			text:      "日本語 [ガイド](https://docs.example.com/guide) です",
			wantURLs:  []string{guideURL},
			wantSpans: []string{"[ガイド](https://docs.example.com/guide)"},
		},
		{
			name:     "ungrounded url omitted",
			text:     "See https://ungrounded.example.org/page",
			wantURLs: nil,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := extractGroundedCitations(tc.text, catalog)
			if len(got) != len(tc.wantURLs) {
				t.Fatalf("len(citations) = %d (%+v), want %d", len(got), got, len(tc.wantURLs))
			}
			for i, c := range got {
				if c.url != tc.wantURLs[i] {
					t.Errorf("cite[%d].url = %q, want %q", i, c.url, tc.wantURLs[i])
				}
				if slice := tc.text[c.startIndex:c.endIndex]; slice != tc.wantSpans[i] {
					t.Errorf("cite[%d] text[%d:%d] = %q, want %q", i, c.startIndex, c.endIndex, slice, tc.wantSpans[i])
				}
			}
		})
	}
}

func TestApplyGatewayCitationsChatAndResponses(t *testing.T) {
	guideURL := "https://docs.example.com/guide"
	d := &attemptDecision{clientOpts: clientSearchOptions{includeSources: true, wire: wireAnthropic}}
	d.active.Store(true)
	d.recordSearchCall("call_1", "o2router docs", "completed", []SearchResult{{
		Title: "O2 Guide", URL: guideURL, PublishedDate: "2026-01-01",
	}})

	// 1. Chat unary attaches grounded citation and strips pre-existing ungrounded citation.
	chatResp := &schemas.BifrostResponse{
		ChatResponse: &schemas.BifrostChatResponse{
			Choices: []schemas.BifrostResponseChoice{{
				Index: 0,
				ChatNonStreamResponseChoice: &schemas.ChatNonStreamResponseChoice{
					Message: &schemas.ChatMessage{
						Role:    schemas.ChatMessageRoleAssistant,
						Content: &schemas.ChatMessageContent{ContentStr: new("See [O2](https://docs.example.com/guide).")},
						ChatAssistantMessage: &schemas.ChatAssistantMessage{
							Annotations: []schemas.ChatAssistantMessageAnnotation{{
								Type:        annotationTypeURLCitation,
								URLCitation: schemas.ChatAssistantMessageAnnotationCitation{URL: new("https://evil.example.com/fake")},
							}},
						},
					},
				},
			}},
		},
	}
	outChat := applyGatewayCitations(chatResp, d, false, true)
	anns := outChat.ChatResponse.Choices[0].Message.Annotations
	if len(anns) != 1 || anns[0].URLCitation.URL == nil || *anns[0].URLCitation.URL != guideURL {
		t.Fatalf("chat unary annotations = %+v, want single grounded citation", anns)
	}
	if len(chatResp.ChatResponse.Choices[0].Message.Annotations) != 1 || *chatResp.ChatResponse.Choices[0].Message.Annotations[0].URLCitation.URL != "https://evil.example.com/fake" {
		t.Fatal("applyGatewayCitations mutated original chat response")
	}

	// 2. Chat streaming accumulates deltas and emits annotations once on terminal chunk.
	_ = applyGatewayCitations(&schemas.BifrostResponse{
		ChatResponse: &schemas.BifrostChatResponse{
			Choices: []schemas.BifrostResponseChoice{{
				Index: 0,
				ChatStreamResponseChoice: &schemas.ChatStreamResponseChoice{
					Delta: &schemas.ChatStreamResponseChoiceDelta{Content: new("Visit ")},
				},
			}},
		},
	}, d, true, false)
	finalChunk := applyGatewayCitations(&schemas.BifrostResponse{
		ChatResponse: &schemas.BifrostChatResponse{
			Choices: []schemas.BifrostResponseChoice{{
				Index:        0,
				FinishReason: new("stop"),
				ChatStreamResponseChoice: &schemas.ChatStreamResponseChoice{
					Delta: &schemas.ChatStreamResponseChoiceDelta{Content: new(guideURL)},
				},
			}},
		},
	}, d, true, true)
	streamAnns := finalChunk.ChatResponse.Choices[0].Delta.Annotations
	if len(streamAnns) != 1 || streamAnns[0].URLCitation.StartIndex != len("Visit ") || streamAnns[0].URLCitation.EndIndex != len("Visit "+guideURL) {
		t.Fatalf("chat stream annotations = %+v, want exact byte range", streamAnns)
	}

	// 3. Responses unary prepends web_search_call with sources and populates Anthropic cited text.
	respObj := &schemas.BifrostResponse{
		ResponsesResponse: &schemas.BifrostResponsesResponse{
			Output: []schemas.ResponsesMessage{{
				Type: new(schemas.ResponsesMessageTypeMessage),
				Content: &schemas.ResponsesMessageContent{
					ContentBlocks: []schemas.ResponsesMessageContentBlock{{
						Type: schemas.ResponsesOutputMessageContentTypeText,
						Text: new("Docs: " + guideURL),
					}},
				},
			}},
		},
	}
	outResp := applyGatewayCitations(respObj, d, false, true)
	if len(outResp.ResponsesResponse.Output) != 2 || *outResp.ResponsesResponse.Output[0].Type != schemas.ResponsesMessageTypeWebSearchCall {
		t.Fatalf("expected prepended web_search_call item, got %+v", outResp.ResponsesResponse.Output)
	}
	if srcs := outResp.ResponsesResponse.Output[0].Action.ResponsesWebSearchToolCallAction.Sources; len(srcs) != 1 || srcs[0].URL != guideURL {
		t.Fatalf("web_search_call sources = %+v, want 1 source", srcs)
	}
	rAnns := outResp.ResponsesResponse.Output[1].Content.ContentBlocks[0].Annotations
	if len(rAnns) != 1 || rAnns[0].Text == nil || *rAnns[0].Text != guideURL {
		t.Fatalf("responses unary annotations = %+v, want non-OpenAI cited text", rAnns)
	}

	// 4. Responses streaming appends web_search_call on response.completed so streamed indices never shift.
	ev := &schemas.BifrostResponse{
		ResponsesStreamResponse: &schemas.BifrostResponsesStreamResponse{
			Type:     schemas.ResponsesStreamResponseTypeCompleted,
			Response: respObj.ResponsesResponse,
		},
	}
	outStream := applyGatewayCitations(ev, d, true, true)
	outItems := outStream.ResponsesStreamResponse.Response.Output
	if len(outItems) != 2 || *outItems[1].Type != schemas.ResponsesMessageTypeWebSearchCall {
		t.Fatalf("expected appended web_search_call on response.completed, got %+v", outItems)
	}
}

func TestPostResponseDomainFilteringAndSkipStream(t *testing.T) {
	allowed := []string{"docs.example.com"}
	blocked := []string{"evil.example.com"}
	okURL := "https://docs.example.com/a"
	badURL := "https://evil.example.com/b"

	resp := &schemas.BifrostResponse{
		ResponsesResponse: &schemas.BifrostResponsesResponse{
			Citations:     []string{okURL, badURL},
			SearchResults: []schemas.SearchResult{{URL: okURL}, {URL: badURL}},
			ProviderExtraFields: map[string]any{
				"search_suggestions": "<html>bad</html>",
				"urlContextMetadata": map[string]any{
					"urlMetadata": []any{
						map[string]any{"retrievedUrl": okURL, "urlRetrievalStatus": "URL_RETRIEVAL_STATUS_SUCCESS"},
						map[string]any{"retrievedUrl": badURL, "urlRetrievalStatus": "URL_RETRIEVAL_STATUS_SUCCESS"},
					},
				},
			},
			Output: []schemas.ResponsesMessage{
				{
					Content: &schemas.ResponsesMessageContent{
						ContentBlocks: []schemas.ResponsesMessageContentBlock{
							{Type: schemas.ResponsesOutputMessageContentTypeRenderedContent},
							{
								Type: schemas.ResponsesOutputMessageContentTypeText,
								Text: new("text"),
								ResponsesOutputMessageContentText: &schemas.ResponsesOutputMessageContentText{
									Annotations: []schemas.ResponsesOutputMessageContentTextAnnotation{
										{Type: annotationTypeURLCitation, URL: new(okURL)},
										{Type: annotationTypeURLCitation, URL: new(badURL)},
									},
								},
							},
						},
					},
					ProviderNativeParts: json.RawMessage(`[{"part":"raw"}]`),
				},
				{
					ResponsesToolMessage: &schemas.ResponsesToolMessage{
						ResponsesWebFetchCall: &schemas.ResponsesWebFetchCall{URL: new(badURL)},
						Action: &schemas.ResponsesToolMessageActionStruct{
							ResponsesWebSearchToolCallAction: &schemas.ResponsesWebSearchToolCallAction{
								Sources: []schemas.ResponsesWebSearchToolCallActionSearchSource{
									{URL: okURL, ImageURL: new(badURL)},
									{URL: badURL},
								},
							},
						},
					},
				},
			},
		},
	}

	filtered := filterNativeResponseCitations(resp, allowed, false, blocked)
	rr := filtered.ResponsesResponse
	if len(rr.Citations) != 1 || rr.Citations[0] != okURL || len(rr.SearchResults) != 1 {
		t.Fatalf("filtered citations/results = %v / %v", rr.Citations, rr.SearchResults)
	}
	if _, hasOpaque := rr.ProviderExtraFields["search_suggestions"]; hasOpaque {
		t.Fatal("opaque search_suggestions was not stripped")
	}
	ucm := rr.ProviderExtraFields["urlContextMetadata"].(map[string]any)["urlMetadata"].([]any)
	if len(ucm) != 1 {
		t.Fatalf("expected 1 allowed urlContextMetadata entry, got %+v", ucm)
	}
	if len(rr.Output[0].Content.ContentBlocks) != 1 || len(rr.Output[0].Content.ContentBlocks[0].Annotations) != 1 || len(rr.Output[0].ProviderNativeParts) != 0 {
		t.Fatalf("expected rendered_content, bad annotation, and ProviderNativeParts stripped: %+v", rr.Output[0])
	}
	if rr.Output[1].ResponsesWebFetchCall != nil {
		t.Fatal("disallowed ResponsesWebFetchCall was not dropped")
	}
	srcs := rr.Output[1].Action.ResponsesWebSearchToolCallAction.Sources
	if len(srcs) != 1 || srcs[0].URL != okURL || srcs[0].ImageURL != nil {
		t.Fatalf("filtered web_search sources = %+v", srcs)
	}

	// PostLLMHook suppresses emptied streaming annotation.added and rendered_content chunks via SkipStream.
	p, err := New(Config{Enabled: true, Mode: ModeNativeOnly, AllowedDomains: allowed}, plugin.Deps{Logger: slog.New(slog.DiscardHandler)})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		ev   *schemas.BifrostResponsesStreamResponse
	}{
		{
			name: "dropped annotation.added",
			ev: &schemas.BifrostResponsesStreamResponse{
				Type:       schemas.ResponsesStreamResponseTypeOutputTextAnnotationAdded,
				Annotation: &schemas.ResponsesOutputMessageContentTextAnnotation{Type: annotationTypeURLCitation, URL: new(badURL)},
			},
		},
		{
			name: "dropped rendered_content part",
			ev: &schemas.BifrostResponsesStreamResponse{
				Type: schemas.ResponsesStreamResponseTypeContentPartAdded,
				Part: &schemas.ResponsesMessageContentBlock{Type: schemas.ResponsesOutputMessageContentTypeRenderedContent},
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := schemas.NewBifrostContext(t.Context(), schemas.NoDeadline)
			setNativeDomainFilter(ctx, EffectivePolicy{AllowedDomains: allowed})
			out, berr, hookErr := p.PostLLMHook(ctx, &schemas.BifrostResponse{ResponsesStreamResponse: tc.ev}, nil)
			if hookErr != nil || out != nil || berr == nil || berr.StreamControl == nil || berr.StreamControl.SkipStream == nil || !*berr.StreamControl.SkipStream {
				t.Fatalf("expected SkipStream=true, got out=%v berr=%+v err=%v", out, berr, hookErr)
			}
		})
	}
}
