package pii_test

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/maximhq/bifrost/core/schemas"

	"github.com/ahmedabdou14/o2router/plugins/pii"
)

func TestEncryptedIndexPreservedUnderOutputGuard(t *testing.T) {
	t.Parallel()

	// Opaque base64-like encrypted_index that contains an SSN-like digit run and
	// an IPv4-like run, which must be skipped as metadata when it is an identifier.
	encIdx := "EioIChgC+123-45-6789+203.0.113.42="
	for _, mode := range []pii.OutputMode{pii.OutputBlock, pii.OutputRedact} {
		t.Run(string(mode), func(t *testing.T) {
			t.Parallel()
			p, err := pii.New(pii.Config{
				Enabled:  true,
				Mode:     pii.ModeMaskRestore,
				Entities: []pii.Entity{pii.EntitySSN, pii.EntityIPAddress, pii.EntityEmail},
				Output: pii.OutputConfig{
					Mode:     mode,
					Entities: []pii.Entity{pii.EntitySSN, pii.EntityIPAddress, pii.EntityEmail},
				},
			}, nil, nil)
			if err != nil {
				t.Fatal(err)
			}

			resp := &schemas.BifrostResponse{
				ResponsesResponse: &schemas.BifrostResponsesResponse{
					Output: []schemas.ResponsesMessage{{
						Type: new(schemas.ResponsesMessageTypeMessage),
						Content: &schemas.ResponsesMessageContent{
							ContentBlocks: []schemas.ResponsesMessageContentBlock{{
								Type: schemas.ResponsesOutputMessageContentTypeText,
								Text: new("Safe answer."),
								ResponsesOutputMessageContentText: &schemas.ResponsesOutputMessageContentText{
									Annotations: []schemas.ResponsesOutputMessageContentTextAnnotation{{
										Type:           "url_citation",
										URL:            new("https://docs.example.com"),
										Title:          new("Docs"),
										EncryptedIndex: new(encIdx),
									}},
								},
							}},
						},
					}},
				},
			}

			ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
			if _, sc, err := p.PreLLMHook(ctx, &schemas.BifrostRequest{
				RequestType: schemas.ResponsesRequest,
				ResponsesRequest: &schemas.BifrostResponsesRequest{
					Input: []schemas.ResponsesMessage{{
						Role:    new(schemas.ResponsesInputMessageRoleUser),
						Content: &schemas.ResponsesMessageContent{ContentStr: new("Hello")},
					}},
				},
			}); err != nil || sc != nil {
				t.Fatalf("PreLLMHook err=%v sc=%+v", err, sc)
			}
			out, berr, err := p.PostLLMHook(ctx, resp, nil)
			if err != nil || berr != nil {
				t.Fatalf("mode=%s unexpectedly blocked encrypted_index: berr=%+v err=%v", mode, berr, err)
			}
			gotEnc := out.ResponsesResponse.Output[0].Content.ContentBlocks[0].Annotations[0].EncryptedIndex
			if gotEnc == nil || *gotEnc != encIdx {
				t.Fatalf("mode=%s altered encrypted_index: got=%v want=%q", mode, gotEnc, encIdx)
			}
		})
	}

	t.Run("real_pii_with_spaces_in_encrypted_index_still_caught", func(t *testing.T) {
		t.Parallel()
		p, err := pii.New(pii.Config{
			Enabled: true,
			Mode:    pii.ModeMaskRestore,
			Output: pii.OutputConfig{
				Mode:     pii.OutputBlock,
				Entities: []pii.Entity{pii.EntityEmail},
			},
		}, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		resp := &schemas.BifrostResponse{
			ResponsesResponse: &schemas.BifrostResponsesResponse{
				Output: []schemas.ResponsesMessage{{
					Type: new(schemas.ResponsesMessageTypeMessage),
					Content: &schemas.ResponsesMessageContent{
						ContentBlocks: []schemas.ResponsesMessageContentBlock{{
							Type: schemas.ResponsesOutputMessageContentTypeText,
							Text: new("Safe."),
							ResponsesOutputMessageContentText: &schemas.ResponsesOutputMessageContentText{
								Annotations: []schemas.ResponsesOutputMessageContentTextAnnotation{{
									Type:           "url_citation",
									EncryptedIndex: new("leak alice@example.com here"),
								}},
							},
						}},
					},
				}},
			},
		}
		ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
		if _, sc, err := p.PreLLMHook(ctx, &schemas.BifrostRequest{
			RequestType: schemas.ResponsesRequest,
			ResponsesRequest: &schemas.BifrostResponsesRequest{
				Input: []schemas.ResponsesMessage{{
					Role:    new(schemas.ResponsesInputMessageRoleUser),
					Content: &schemas.ResponsesMessageContent{ContentStr: new("Hello")},
				}},
			},
		}); err != nil || sc != nil {
			t.Fatalf("PreLLMHook err=%v sc=%+v", err, sc)
		}
		_, berr, err := p.PostLLMHook(ctx, resp, nil)
		if err != nil || berr == nil || berr.Type == nil || *berr.Type != "pii_output_blocked" {
			t.Fatalf("expected pii_output_blocked for PII stuffed in encrypted_index, got berr=%+v err=%v", berr, err)
		}
	})

	t.Run("same_opaque_value_in_non_metadata_title_is_blocked", func(t *testing.T) {
		t.Parallel()
		p, err := pii.New(pii.Config{
			Enabled:  true,
			Mode:     pii.ModeMaskRestore,
			Entities: []pii.Entity{pii.EntitySSN, pii.EntityIPAddress},
			Output: pii.OutputConfig{
				Mode:     pii.OutputBlock,
				Entities: []pii.Entity{pii.EntitySSN, pii.EntityIPAddress},
			},
		}, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		resp := &schemas.BifrostResponse{
			ResponsesResponse: &schemas.BifrostResponsesResponse{
				Output: []schemas.ResponsesMessage{{
					Type: new(schemas.ResponsesMessageTypeMessage),
					Content: &schemas.ResponsesMessageContent{
						ContentBlocks: []schemas.ResponsesMessageContentBlock{{
							Type: schemas.ResponsesOutputMessageContentTypeText,
							Text: new("Safe."),
							ResponsesOutputMessageContentText: &schemas.ResponsesOutputMessageContentText{
								Annotations: []schemas.ResponsesOutputMessageContentTextAnnotation{{
									Type:  "url_citation",
									Title: new(encIdx),
								}},
							},
						}},
					},
				}},
			},
		}
		ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
		if _, sc, err := p.PreLLMHook(ctx, &schemas.BifrostRequest{
			RequestType: schemas.ResponsesRequest,
			ResponsesRequest: &schemas.BifrostResponsesRequest{
				Input: []schemas.ResponsesMessage{{
					Role:    new(schemas.ResponsesInputMessageRoleUser),
					Content: &schemas.ResponsesMessageContent{ContentStr: new("Hello")},
				}},
			},
		}); err != nil || sc != nil {
			t.Fatalf("PreLLMHook err=%v sc=%+v", err, sc)
		}
		_, berr, err := p.PostLLMHook(ctx, resp, nil)
		if err != nil || berr == nil || berr.Type == nil || *berr.Type != "pii_output_blocked" {
			t.Fatalf("expected pii_output_blocked when encIdx appears in non-metadata Title, got berr=%+v err=%v", berr, err)
		}
	})
}

func TestOutputRedactRemapsCitationOffsets(t *testing.T) {
	t.Parallel()

	p, err := pii.New(pii.Config{
		Enabled: true,
		Mode:    pii.ModeMaskRestore,
		Output: pii.OutputConfig{
			Mode:     pii.OutputRedact,
			Entities: []pii.Entity{pii.EntityEmail},
		},
	}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}

	t.Run("chat_unary_utf8_multiple_edits", func(t *testing.T) {
		t.Parallel()
		orig := "Café 🚀 email alice@example.com then see [Docs](https://docs.example.com/a) or bob@co.io and [Guide](https://docs.example.com/b)."
		cite1 := "[Docs](https://docs.example.com/a)"
		cite2 := "[Guide](https://docs.example.com/b)"
		s1 := strings.Index(orig, cite1)
		s2 := strings.Index(orig, cite2)

		resp := &schemas.BifrostResponse{
			ChatResponse: &schemas.BifrostChatResponse{
				Choices: []schemas.BifrostResponseChoice{{
					Index: 0,
					ChatNonStreamResponseChoice: &schemas.ChatNonStreamResponseChoice{
						Message: &schemas.ChatMessage{
							Role:    schemas.ChatMessageRoleAssistant,
							Content: &schemas.ChatMessageContent{ContentStr: new(orig)},
							ChatAssistantMessage: &schemas.ChatAssistantMessage{
								Annotations: []schemas.ChatAssistantMessageAnnotation{
									{
										Type: "url_citation",
										URLCitation: schemas.ChatAssistantMessageAnnotationCitation{
											StartIndex: s1,
											EndIndex:   s1 + len(cite1),
											Title:      "Docs",
											URL:        new("https://docs.example.com/a"),
										},
									},
									{
										Type: "url_citation",
										URLCitation: schemas.ChatAssistantMessageAnnotationCitation{
											StartIndex: s2,
											EndIndex:   s2 + len(cite2),
											Title:      "Guide",
											URL:        new("https://docs.example.com/b"),
										},
									},
								},
							},
						},
					},
				}},
			},
		}

		ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
		if _, sc, err := p.PreLLMHook(ctx, &schemas.BifrostRequest{
			RequestType: schemas.ChatCompletionRequest,
			ChatRequest: &schemas.BifrostChatRequest{
				Input: []schemas.ChatMessage{{
					Role:    schemas.ChatMessageRoleUser,
					Content: &schemas.ChatMessageContent{ContentStr: new("Hello")},
				}},
			},
		}); err != nil || sc != nil {
			t.Fatalf("PreLLMHook err=%v sc=%+v", err, sc)
		}
		out, berr, err := p.PostLLMHook(ctx, resp, nil)
		if err != nil || berr != nil {
			t.Fatalf("PostLLMHook err=%v berr=%+v", err, berr)
		}
		gotText := *out.ChatResponse.Choices[0].Message.Content.ContentStr
		if strings.Contains(gotText, "alice@example.com") || strings.Contains(gotText, "bob@co.io") {
			t.Fatalf("expected emails redacted, got %q", gotText)
		}
		anns := out.ChatResponse.Choices[0].Message.Annotations
		if gotText[anns[0].URLCitation.StartIndex:anns[0].URLCitation.EndIndex] != cite1 {
			t.Fatalf("citation[0] remapped slice = %q, want %q", gotText[anns[0].URLCitation.StartIndex:anns[0].URLCitation.EndIndex], cite1)
		}
		if gotText[anns[1].URLCitation.StartIndex:anns[1].URLCitation.EndIndex] != cite2 {
			t.Fatalf("citation[1] remapped slice = %q, want %q", gotText[anns[1].URLCitation.StartIndex:anns[1].URLCitation.EndIndex], cite2)
		}
		// Original response must not be mutated.
		if resp.ChatResponse.Choices[0].Message.Annotations[0].URLCitation.StartIndex != s1 {
			t.Fatal("input response annotation was mutated in place")
		}
	})

	t.Run("responses_unary_and_stream_completed", func(t *testing.T) {
		t.Parallel()
		orig := "Contact jane@example.com — [Spec](https://go.dev/ref/spec)."
		cite := "[Spec](https://go.dev/ref/spec)"
		st := strings.Index(orig, cite)

		rr := &schemas.BifrostResponsesResponse{
			Output: []schemas.ResponsesMessage{{
				Type: new(schemas.ResponsesMessageTypeMessage),
				Content: &schemas.ResponsesMessageContent{
					ContentBlocks: []schemas.ResponsesMessageContentBlock{{
						Type: schemas.ResponsesOutputMessageContentTypeText,
						Text: new(orig),
						ResponsesOutputMessageContentText: &schemas.ResponsesOutputMessageContentText{
							Annotations: []schemas.ResponsesOutputMessageContentTextAnnotation{{
								Type:       "url_citation",
								URL:        new("https://go.dev/ref/spec"),
								Title:      new("Spec"),
								StartIndex: new(st),
								EndIndex:   new(st + len(cite)),
							}},
						},
					}},
				},
			}},
		}

		ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
		if _, sc, err := p.PreLLMHook(ctx, &schemas.BifrostRequest{
			RequestType: schemas.ResponsesRequest,
			ResponsesRequest: &schemas.BifrostResponsesRequest{
				Input: []schemas.ResponsesMessage{{
					Role:    new(schemas.ResponsesInputMessageRoleUser),
					Content: &schemas.ResponsesMessageContent{ContentStr: new("Hello")},
				}},
			},
		}); err != nil || sc != nil {
			t.Fatalf("PreLLMHook err=%v sc=%+v", err, sc)
		}
		out, berr, err := p.PostLLMHook(ctx, &schemas.BifrostResponse{ResponsesResponse: rr}, nil)
		if err != nil || berr != nil {
			t.Fatalf("PostLLMHook err=%v berr=%+v", err, berr)
		}
		blk := out.ResponsesResponse.Output[0].Content.ContentBlocks[0]
		a := blk.Annotations[0]
		if (*blk.Text)[*a.StartIndex:*a.EndIndex] != cite {
			t.Fatalf("responses remapped slice = %q, want %q", (*blk.Text)[*a.StartIndex:*a.EndIndex], cite)
		}
	})
}

func TestMaskRestoreRemapsCitationOffsets(t *testing.T) {
	t.Parallel()

	p, err := pii.New(pii.Config{
		Enabled:  true,
		Mode:     pii.ModeMaskRestore,
		Entities: []pii.Entity{pii.EntityEmail},
	}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}

	t.Run("chat_unary_restore_shortening_and_lengthening", func(t *testing.T) {
		t.Parallel()
		ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
		req := &schemas.BifrostRequest{
			RequestType: schemas.ChatCompletionRequest,
			ChatRequest: &schemas.BifrostChatRequest{
				Input: []schemas.ChatMessage{{
					Role:    schemas.ChatMessageRoleUser,
					Content: &schemas.ChatMessageContent{ContentStr: new("Find info for a@b.co")},
				}},
			},
		}
		maskedReq, sc, err := p.PreLLMHook(ctx, req)
		if err != nil || sc != nil {
			t.Fatalf("PreLLMHook err=%v sc=%+v", err, sc)
		}
		// Masked placeholder is "<EMAIL_ADDRESS_1>" (17 bytes); original "a@b.co" is 6 bytes (delta = -11).
		if !strings.Contains(*maskedReq.ChatRequest.Input[0].Content.ContentStr, "<EMAIL_ADDRESS_1>") {
			t.Fatalf("expected masked placeholder in request, got %q", *maskedReq.ChatRequest.Input[0].Content.ContentStr)
		}

		maskedAns := "Result for <EMAIL_ADDRESS_1>: [Go Docs](https://go.dev/doc)!"
		cite := "[Go Docs](https://go.dev/doc)"
		st := strings.Index(maskedAns, cite)
		resp := &schemas.BifrostResponse{
			ChatResponse: &schemas.BifrostChatResponse{
				Choices: []schemas.BifrostResponseChoice{{
					Index: 0,
					ChatNonStreamResponseChoice: &schemas.ChatNonStreamResponseChoice{
						Message: &schemas.ChatMessage{
							Role:    schemas.ChatMessageRoleAssistant,
							Content: &schemas.ChatMessageContent{ContentStr: new(maskedAns)},
							ChatAssistantMessage: &schemas.ChatAssistantMessage{
								Annotations: []schemas.ChatAssistantMessageAnnotation{{
									Type: "url_citation",
									URLCitation: schemas.ChatAssistantMessageAnnotationCitation{
										StartIndex: st,
										EndIndex:   st + len(cite),
										Title:      "Go Docs",
										URL:        new("https://go.dev/doc"),
									},
								}},
							},
						},
					},
				}},
			},
		}
		out, berr, err := p.PostLLMHook(ctx, resp, nil)
		if err != nil || berr != nil {
			t.Fatalf("PostLLMHook err=%v berr=%+v", err, berr)
		}
		gotText := *out.ChatResponse.Choices[0].Message.Content.ContentStr
		if gotText != "Result for a@b.co: [Go Docs](https://go.dev/doc)!" {
			t.Fatalf("unexpected restored text: %q", gotText)
		}
		a := out.ChatResponse.Choices[0].Message.Annotations[0]
		if gotText[a.URLCitation.StartIndex:a.URLCitation.EndIndex] != cite {
			t.Fatalf("restored slice [%d:%d] = %q, want %q", a.URLCitation.StartIndex, a.URLCitation.EndIndex, gotText[a.URLCitation.StartIndex:a.URLCitation.EndIndex], cite)
		}
	})

	t.Run("chat_stream_restore_split_placeholder_remaps_delta_annotations", func(t *testing.T) {
		t.Parallel()
		ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
		req := &schemas.BifrostRequest{
			RequestType: schemas.ChatCompletionStreamRequest,
			ChatRequest: &schemas.BifrostChatRequest{
				Input: []schemas.ChatMessage{{
					Role:    schemas.ChatMessageRoleUser,
					Content: &schemas.ChatMessageContent{ContentStr: new("Check a@b.co")},
				}},
			},
		}
		_, sc, err := p.PreLLMHook(ctx, req)
		if err != nil || sc != nil {
			t.Fatalf("PreLLMHook err=%v sc=%+v", err, sc)
		}

		// Chunk 1 takes fast-path (no '<'), Chunk 2 splits placeholder, Chunk 3 finishes placeholder + link + annotations.
		fullMasked := "Hello <EMAIL_ADDRESS_1>, see [Doc](https://example.com/1)."
		cite := "[Doc](https://example.com/1)"
		st := strings.Index(fullMasked, cite)

		chunks := []*schemas.BifrostResponse{
			{ChatResponse: &schemas.BifrostChatResponse{Choices: []schemas.BifrostResponseChoice{{
				Index: 0, ChatStreamResponseChoice: &schemas.ChatStreamResponseChoice{Delta: &schemas.ChatStreamResponseChoiceDelta{Content: new("Hello ")}},
			}}}},
			{ChatResponse: &schemas.BifrostChatResponse{Choices: []schemas.BifrostResponseChoice{{
				Index: 0, ChatStreamResponseChoice: &schemas.ChatStreamResponseChoice{Delta: &schemas.ChatStreamResponseChoiceDelta{Content: new("<EMAIL_ADDR")}},
			}}}},
			{ChatResponse: &schemas.BifrostChatResponse{Choices: []schemas.BifrostResponseChoice{{
				Index:        0,
				FinishReason: new("stop"),
				ChatStreamResponseChoice: &schemas.ChatStreamResponseChoice{Delta: &schemas.ChatStreamResponseChoiceDelta{
					Content: new("ESS_1>, see [Doc](https://example.com/1)."),
					Annotations: []schemas.ChatAssistantMessageAnnotation{{
						Type: "url_citation",
						URLCitation: schemas.ChatAssistantMessageAnnotationCitation{
							StartIndex: st,
							EndIndex:   st + len(cite),
							Title:      "Doc",
							URL:        new("https://example.com/1"),
						},
					}},
				}},
			}}}},
		}

		var restoredText strings.Builder
		var finalAnns []schemas.ChatAssistantMessageAnnotation
		for i, ch := range chunks {
			if i == len(chunks)-1 {
				ctx.SetValue(schemas.BifrostContextKeyStreamEndIndicator, true)
			}
			out, berr, err := p.PostLLMHook(ctx, ch, nil)
			if err != nil || berr != nil {
				t.Fatalf("chunk %d err=%v berr=%+v", i, err, berr)
			}
			dl := out.ChatResponse.Choices[0].Delta
			if dl.Content != nil {
				restoredText.WriteString(*dl.Content)
			}
			if len(dl.Annotations) > 0 {
				finalAnns = dl.Annotations
			}
		}

		got := restoredText.String()
		if got != "Hello a@b.co, see [Doc](https://example.com/1)." {
			t.Fatalf("unexpected streamed restored text: %q", got)
		}
		if len(finalAnns) != 1 || got[finalAnns[0].URLCitation.StartIndex:finalAnns[0].URLCitation.EndIndex] != cite {
			b, _ := json.Marshal(finalAnns)
			t.Fatalf("streamed restored annotation mismatch: text=%q anns=%s", got, string(b))
		}
	})

	t.Run("responses_restore_and_output_redact_compose_cleanly", func(t *testing.T) {
		t.Parallel()
		both, err := pii.New(pii.Config{
			Enabled:  true,
			Mode:     pii.ModeMaskRestore,
			Entities: []pii.Entity{pii.EntityEmail},
			Output: pii.OutputConfig{
				Mode:     pii.OutputRedact,
				Entities: []pii.Entity{pii.EntityEmail},
			},
		}, nil, nil)
		if err != nil {
			t.Fatal(err)
		}

		ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
		_, sc, err := both.PreLLMHook(ctx, &schemas.BifrostRequest{
			RequestType: schemas.ResponsesRequest,
			ResponsesRequest: &schemas.BifrostResponsesRequest{
				Input: []schemas.ResponsesMessage{{
					Role:    new(schemas.ResponsesInputMessageRoleUser),
					Content: &schemas.ResponsesMessageContent{ContentStr: new("Lookup a@b.co")},
				}},
			},
		})
		if err != nil || sc != nil {
			t.Fatalf("PreLLMHook err=%v sc=%+v", err, sc)
		}

		// Model echoes caller's placeholder AND leaks a third-party email BEFORE the citation.
		modelText := "For <EMAIL_ADDRESS_1>, contact leak@corp.test per [Guide](https://docs.example.com/g)."
		cite := "[Guide](https://docs.example.com/g)"
		st := strings.Index(modelText, cite)
		resp := &schemas.BifrostResponse{
			ResponsesResponse: &schemas.BifrostResponsesResponse{
				Output: []schemas.ResponsesMessage{{
					Type: new(schemas.ResponsesMessageTypeMessage),
					Role: new(schemas.ResponsesInputMessageRoleAssistant),
					Content: &schemas.ResponsesMessageContent{
						ContentBlocks: []schemas.ResponsesMessageContentBlock{{
							Type: schemas.ResponsesOutputMessageContentTypeText,
							Text: new(modelText),
							ResponsesOutputMessageContentText: &schemas.ResponsesOutputMessageContentText{
								Annotations: []schemas.ResponsesOutputMessageContentTextAnnotation{{
									Type:       "url_citation",
									URL:        new("https://docs.example.com/g"),
									Title:      new("Guide"),
									StartIndex: new(st),
									EndIndex:   new(st + len(cite)),
								}},
							},
						}},
					},
				}},
			},
		}

		out, berr, err := both.PostLLMHook(ctx, resp, nil)
		if err != nil || berr != nil {
			t.Fatalf("PostLLMHook err=%v berr=%+v", err, berr)
		}
		blk := out.ResponsesResponse.Output[0].Content.ContentBlocks[0]
		got := *blk.Text
		want := "For a@b.co, contact [REDACTED_EMAIL_ADDRESS] per [Guide](https://docs.example.com/g)."
		if got != want {
			t.Fatalf("composed text = %q, want %q", got, want)
		}
		a := blk.Annotations[0]
		if got[*a.StartIndex:*a.EndIndex] != cite {
			t.Fatalf("composed slice [%d:%d] = %q, want %q", *a.StartIndex, *a.EndIndex, got[*a.StartIndex:*a.EndIndex], cite)
		}
	})
}

func TestOutputRedactDropsOverlappingCitations(t *testing.T) {
	t.Parallel()

	p, err := pii.New(pii.Config{
		Enabled: true,
		Mode:    pii.ModeMaskRestore,
		Output: pii.OutputConfig{
			Mode:     pii.OutputRedact,
			Entities: []pii.Entity{pii.EntityEmail},
		},
	}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}

	t.Run("chat_unary_drops_overlapping_preserves_other_and_non_url", func(t *testing.T) {
		t.Parallel()
		orig := "Café 🚀 email [alice@example.com](https://docs.example.com/pii) and [Docs](https://docs.example.com/ok)."
		piiCite := "[alice@example.com](https://docs.example.com/pii)"
		okCite := "[Docs](https://docs.example.com/ok)"
		s1 := strings.Index(orig, piiCite)
		s2 := strings.Index(orig, okCite)

		resp := &schemas.BifrostResponse{
			ChatResponse: &schemas.BifrostChatResponse{
				Choices: []schemas.BifrostResponseChoice{{
					Index: 0,
					ChatNonStreamResponseChoice: &schemas.ChatNonStreamResponseChoice{
						Message: &schemas.ChatMessage{
							Role:    schemas.ChatMessageRoleAssistant,
							Content: &schemas.ChatMessageContent{ContentStr: new(orig)},
							ChatAssistantMessage: &schemas.ChatAssistantMessage{
								Annotations: []schemas.ChatAssistantMessageAnnotation{
									{
										Type: "url_citation",
										URLCitation: schemas.ChatAssistantMessageAnnotationCitation{
											StartIndex: s1,
											EndIndex:   s1 + len(piiCite),
											Title:      "Contact",
											URL:        new("https://docs.example.com/pii"),
										},
									},
									{
										Type: "file_citation",
									},
									{
										Type: "url_citation",
										URLCitation: schemas.ChatAssistantMessageAnnotationCitation{
											StartIndex: s2,
											EndIndex:   s2 + len(okCite),
											Title:      "Docs",
											URL:        new("https://docs.example.com/ok"),
										},
									},
								},
							},
						},
					},
				}},
			},
		}

		ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
		if _, sc, err := p.PreLLMHook(ctx, &schemas.BifrostRequest{
			RequestType: schemas.ChatCompletionRequest,
			ChatRequest: &schemas.BifrostChatRequest{
				Input: []schemas.ChatMessage{{
					Role:    schemas.ChatMessageRoleUser,
					Content: &schemas.ChatMessageContent{ContentStr: new("Hello")},
				}},
			},
		}); err != nil || sc != nil {
			t.Fatalf("PreLLMHook err=%v sc=%+v", err, sc)
		}
		out, berr, err := p.PostLLMHook(ctx, resp, nil)
		if err != nil || berr != nil {
			t.Fatalf("PostLLMHook err=%v berr=%+v", err, berr)
		}
		gotText := *out.ChatResponse.Choices[0].Message.Content.ContentStr
		anns := out.ChatResponse.Choices[0].Message.Annotations
		if len(anns) != 2 {
			t.Fatalf("expected overlapping url_citation dropped leaving 2 annotations, got %+v", anns)
		}
		if anns[0].Type != "file_citation" {
			t.Fatalf("expected non-url annotation preserved, got %+v", anns[0])
		}
		if anns[1].Type != "url_citation" || gotText[anns[1].URLCitation.StartIndex:anns[1].URLCitation.EndIndex] != okCite {
			t.Fatalf("downstream citation mismatch: got %q want %q", gotText[anns[1].URLCitation.StartIndex:anns[1].URLCitation.EndIndex], okCite)
		}
		// Original slice must not be mutated.
		if len(resp.ChatResponse.Choices[0].Message.Annotations) != 3 {
			t.Fatal("input response annotations were mutated in place")
		}
	})

	t.Run("responses_unary_drops_overlapping_preserves_other_and_non_url", func(t *testing.T) {
		t.Parallel()
		orig := "See [bob@corp.test](https://docs.example.com/pii) and [Spec](https://go.dev/ref/spec)."
		piiCite := "[bob@corp.test](https://docs.example.com/pii)"
		okCite := "[Spec](https://go.dev/ref/spec)"
		s1 := strings.Index(orig, piiCite)
		s2 := strings.Index(orig, okCite)

		resp := &schemas.BifrostResponse{
			ResponsesResponse: &schemas.BifrostResponsesResponse{
				Output: []schemas.ResponsesMessage{{
					Type: new(schemas.ResponsesMessageTypeMessage),
					Content: &schemas.ResponsesMessageContent{
						ContentBlocks: []schemas.ResponsesMessageContentBlock{{
							Type: schemas.ResponsesOutputMessageContentTypeText,
							Text: new(orig),
							ResponsesOutputMessageContentText: &schemas.ResponsesOutputMessageContentText{
								Annotations: []schemas.ResponsesOutputMessageContentTextAnnotation{
									{
										Type:       "url_citation",
										URL:        new("https://docs.example.com/pii"),
										Title:      new("PII"),
										StartIndex: new(s1),
										EndIndex:   new(s1 + len(piiCite)),
									},
									{
										Type: "file_citation",
									},
									{
										Type:       "url_citation",
										URL:        new("https://go.dev/ref/spec"),
										Title:      new("Spec"),
										StartIndex: new(s2),
										EndIndex:   new(s2 + len(okCite)),
									},
								},
							},
						}},
					},
				}},
			},
		}

		ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
		if _, sc, err := p.PreLLMHook(ctx, &schemas.BifrostRequest{
			RequestType: schemas.ResponsesRequest,
			ResponsesRequest: &schemas.BifrostResponsesRequest{
				Input: []schemas.ResponsesMessage{{
					Role:    new(schemas.ResponsesInputMessageRoleUser),
					Content: &schemas.ResponsesMessageContent{ContentStr: new("Hello")},
				}},
			},
		}); err != nil || sc != nil {
			t.Fatalf("PreLLMHook err=%v sc=%+v", err, sc)
		}
		out, berr, err := p.PostLLMHook(ctx, resp, nil)
		if err != nil || berr != nil {
			t.Fatalf("PostLLMHook err=%v berr=%+v", err, berr)
		}
		blk := out.ResponsesResponse.Output[0].Content.ContentBlocks[0]
		if len(blk.Annotations) != 2 || blk.Annotations[0].Type != "file_citation" {
			t.Fatalf("expected overlapping url_citation dropped and file_citation preserved, got %+v", blk.Annotations)
		}
		a := blk.Annotations[1]
		if (*blk.Text)[*a.StartIndex:*a.EndIndex] != okCite {
			t.Fatalf("downstream responses citation = %q, want %q", (*blk.Text)[*a.StartIndex:*a.EndIndex], okCite)
		}
	})
}

func TestStreamOutputRedactAndRestoreComposesCitationOffsets(t *testing.T) {
	t.Parallel()

	p, err := pii.New(pii.Config{
		Enabled:  true,
		Mode:     pii.ModeMaskRestore,
		Entities: []pii.Entity{pii.EntityEmail},
		Output: pii.OutputConfig{
			Mode:     pii.OutputRedact,
			Entities: []pii.Entity{pii.EntityEmail},
		},
	}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}

	t.Run("chat_stream_split_email_multibyte_and_overlapping_citation", func(t *testing.T) {
		t.Parallel()
		ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
		if _, sc, err := p.PreLLMHook(ctx, &schemas.BifrostRequest{
			RequestType: schemas.ChatCompletionStreamRequest,
			ChatRequest: &schemas.BifrostChatRequest{
				Input: []schemas.ChatMessage{{
					Role:    schemas.ChatMessageRoleUser,
					Content: &schemas.ChatMessageContent{ContentStr: new("Hello")},
				}},
			},
		}); err != nil || sc != nil {
			t.Fatalf("PreLLMHook err=%v sc=%+v", err, sc)
		}

		fullOrig := "Café 🚀 email [alice@example.com](https://docs.example.com/pii) see [Docs](https://docs.example.com/a)."
		piiCite := "[alice@example.com](https://docs.example.com/pii)"
		okCite := "[Docs](https://docs.example.com/a)"
		s1 := strings.Index(fullOrig, piiCite)
		s2 := strings.Index(fullOrig, okCite)

		chunks := []*schemas.BifrostResponse{
			{ChatResponse: &schemas.BifrostChatResponse{Choices: []schemas.BifrostResponseChoice{{
				Index: 0, ChatStreamResponseChoice: &schemas.ChatStreamResponseChoice{Delta: &schemas.ChatStreamResponseChoiceDelta{Content: new("Café 🚀 email [ali")}},
			}}}},
			{ChatResponse: &schemas.BifrostChatResponse{Choices: []schemas.BifrostResponseChoice{{
				Index: 0, ChatStreamResponseChoice: &schemas.ChatStreamResponseChoice{Delta: &schemas.ChatStreamResponseChoiceDelta{Content: new("ce@example.com](https://docs.example.com/pii) ")}},
			}}}},
			{ChatResponse: &schemas.BifrostChatResponse{Choices: []schemas.BifrostResponseChoice{{
				Index:        0,
				FinishReason: new("stop"),
				ChatStreamResponseChoice: &schemas.ChatStreamResponseChoice{Delta: &schemas.ChatStreamResponseChoiceDelta{
					Content: new("see [Docs](https://docs.example.com/a)."),
					Annotations: []schemas.ChatAssistantMessageAnnotation{
						{
							Type: "url_citation",
							URLCitation: schemas.ChatAssistantMessageAnnotationCitation{
								StartIndex: s1,
								EndIndex:   s1 + len(piiCite),
								Title:      "Overlap",
								URL:        new("https://docs.example.com/pii"),
							},
						},
						{
							Type: "url_citation",
							URLCitation: schemas.ChatAssistantMessageAnnotationCitation{
								StartIndex: s2,
								EndIndex:   s2 + len(okCite),
								Title:      "Docs",
								URL:        new("https://docs.example.com/a"),
							},
						},
					},
				}},
			}}}},
		}

		var delivered strings.Builder
		var finalAnns []schemas.ChatAssistantMessageAnnotation
		for i, ch := range chunks {
			if i == len(chunks)-1 {
				ctx.SetValue(schemas.BifrostContextKeyStreamEndIndicator, true)
			}
			out, berr, err := p.PostLLMHook(ctx, ch, nil)
			if err != nil || berr != nil {
				t.Fatalf("chunk %d err=%v berr=%+v", i, err, berr)
			}
			dl := out.ChatResponse.Choices[0].Delta
			if dl.Content != nil {
				delivered.WriteString(*dl.Content)
			}
			if len(dl.Annotations) > 0 {
				finalAnns = dl.Annotations
			}
		}

		got := delivered.String()
		if strings.Contains(got, "alice@example.com") {
			t.Fatalf("expected split email redacted, got %q", got)
		}
		if len(finalAnns) != 1 || got[finalAnns[0].URLCitation.StartIndex:finalAnns[0].URLCitation.EndIndex] != okCite {
			b, _ := json.Marshal(finalAnns)
			t.Fatalf("stream redaction citation mismatch: text=%q anns=%s", got, string(b))
		}
	})

	t.Run("chat_stream_combined_split_placeholder_and_split_email_redact", func(t *testing.T) {
		t.Parallel()
		for _, midStreamAnnotation := range []bool{false, true} {
			name := "on_finish"
			if midStreamAnnotation {
				name = "mid_stream_while_held"
			}
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
				if _, sc, err := p.PreLLMHook(ctx, &schemas.BifrostRequest{
					RequestType: schemas.ChatCompletionStreamRequest,
					ChatRequest: &schemas.BifrostChatRequest{
						Input: []schemas.ChatMessage{{
							Role:    schemas.ChatMessageRoleUser,
							Content: &schemas.ChatMessageContent{ContentStr: new("Lookup a@b.co")},
						}},
					},
				}); err != nil || sc != nil {
					t.Fatalf("PreLLMHook err=%v sc=%+v", err, sc)
				}

				fullModel := "Café 🚀 for <EMAIL_ADDRESS_1>, contact bob@corp.test per [Guide](https://docs.example.com/g)."
				cite := "[Guide](https://docs.example.com/g)"
				st := strings.Index(fullModel, cite)
				ann := schemas.ChatAssistantMessageAnnotation{
					Type: "url_citation",
					URLCitation: schemas.ChatAssistantMessageAnnotationCitation{
						StartIndex: st,
						EndIndex:   st + len(cite),
						Title:      "Guide",
						URL:        new("https://docs.example.com/g"),
					},
				}

				var chunks []*schemas.BifrostResponse
				if midStreamAnnotation {
					chunks = []*schemas.BifrostResponse{
						{ChatResponse: &schemas.BifrostChatResponse{Choices: []schemas.BifrostResponseChoice{{
							Index: 0, ChatStreamResponseChoice: &schemas.ChatStreamResponseChoice{Delta: &schemas.ChatStreamResponseChoiceDelta{Content: new("Café 🚀 for <EMAIL_ADDR")}},
						}}}},
						{ChatResponse: &schemas.BifrostChatResponse{Choices: []schemas.BifrostResponseChoice{{
							Index: 0, ChatStreamResponseChoice: &schemas.ChatStreamResponseChoice{Delta: &schemas.ChatStreamResponseChoiceDelta{Content: new("ESS_1>, contact bob@co")}},
						}}}},
						{ChatResponse: &schemas.BifrostChatResponse{Choices: []schemas.BifrostResponseChoice{{
							Index: 0, ChatStreamResponseChoice: &schemas.ChatStreamResponseChoice{Delta: &schemas.ChatStreamResponseChoiceDelta{
								Content:     new("rp.test per [Guide](https://docs.example.com/g)."),
								Annotations: []schemas.ChatAssistantMessageAnnotation{ann},
							}},
						}}}},
						{ChatResponse: &schemas.BifrostChatResponse{Choices: []schemas.BifrostResponseChoice{{
							Index:                    0,
							FinishReason:             new("stop"),
							ChatStreamResponseChoice: &schemas.ChatStreamResponseChoice{Delta: &schemas.ChatStreamResponseChoiceDelta{}},
						}}}},
					}
				} else {
					chunks = []*schemas.BifrostResponse{
						{ChatResponse: &schemas.BifrostChatResponse{Choices: []schemas.BifrostResponseChoice{{
							Index: 0, ChatStreamResponseChoice: &schemas.ChatStreamResponseChoice{Delta: &schemas.ChatStreamResponseChoiceDelta{Content: new("Café 🚀 for <EMAIL_ADDR")}},
						}}}},
						{ChatResponse: &schemas.BifrostChatResponse{Choices: []schemas.BifrostResponseChoice{{
							Index: 0, ChatStreamResponseChoice: &schemas.ChatStreamResponseChoice{Delta: &schemas.ChatStreamResponseChoiceDelta{Content: new("ESS_1>, contact bob@co")}},
						}}}},
						{ChatResponse: &schemas.BifrostChatResponse{Choices: []schemas.BifrostResponseChoice{{
							Index:        0,
							FinishReason: new("stop"),
							ChatStreamResponseChoice: &schemas.ChatStreamResponseChoice{Delta: &schemas.ChatStreamResponseChoiceDelta{
								Content:     new("rp.test per [Guide](https://docs.example.com/g)."),
								Annotations: []schemas.ChatAssistantMessageAnnotation{ann},
							}},
						}}}},
					}
				}

				var delivered strings.Builder
				var gotAnns []schemas.ChatAssistantMessageAnnotation
				for i, ch := range chunks {
					if i == len(chunks)-1 {
						ctx.SetValue(schemas.BifrostContextKeyStreamEndIndicator, true)
					}
					out, berr, err := p.PostLLMHook(ctx, ch, nil)
					if err != nil || berr != nil {
						t.Fatalf("chunk %d err=%v berr=%+v", i, err, berr)
					}
					dl := out.ChatResponse.Choices[0].Delta
					if dl.Content != nil {
						delivered.WriteString(*dl.Content)
					}
					if len(dl.Annotations) > 0 {
						gotAnns = append(gotAnns, dl.Annotations...)
					}
				}

				got := delivered.String()
				want := "Café 🚀 for a@b.co, contact [REDACTED_EMAIL_ADDRESS] per [Guide](https://docs.example.com/g)."
				if got != want {
					t.Fatalf("delivered = %q, want %q", got, want)
				}
				if len(gotAnns) != 1 || got[gotAnns[0].URLCitation.StartIndex:gotAnns[0].URLCitation.EndIndex] != cite {
					b, _ := json.Marshal(gotAnns)
					t.Fatalf("composed stream annotation mismatch: text=%q anns=%s", got, string(b))
				}
			})
		}
	})

	t.Run("chat_stream_progressive_multi_flush_accumulates_edits", func(t *testing.T) {
		t.Parallel()
		ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
		if _, sc, err := p.PreLLMHook(ctx, &schemas.BifrostRequest{
			RequestType: schemas.ChatCompletionStreamRequest,
			ChatRequest: &schemas.BifrostChatRequest{
				Input: []schemas.ChatMessage{{
					Role:    schemas.ChatMessageRoleUser,
					Content: &schemas.ChatMessageContent{ContentStr: new("User a@b.co")},
				}},
			},
		}); err != nil || sc != nil {
			t.Fatalf("PreLLMHook err=%v sc=%+v", err, sc)
		}

		// >300 bytes between edits forces an early outputWindow release flush before final finish.
		filler := strings.Repeat(" padding words", 25) + " "
		part1 := "First leak1@corp.test for <EMAIL_ADDRESS_1>" + filler
		part2 := "second leak2@corp.test see [Ref](https://docs.example.com/ref)."
		fullModel := part1 + part2
		cite := "[Ref](https://docs.example.com/ref)"
		st := strings.Index(fullModel, cite)

		chunks := []*schemas.BifrostResponse{
			{ChatResponse: &schemas.BifrostChatResponse{Choices: []schemas.BifrostResponseChoice{{
				Index: 0, ChatStreamResponseChoice: &schemas.ChatStreamResponseChoice{Delta: &schemas.ChatStreamResponseChoiceDelta{Content: new(part1)}},
			}}}},
			{ChatResponse: &schemas.BifrostChatResponse{Choices: []schemas.BifrostResponseChoice{{
				Index:        0,
				FinishReason: new("stop"),
				ChatStreamResponseChoice: &schemas.ChatStreamResponseChoice{Delta: &schemas.ChatStreamResponseChoiceDelta{
					Content: new(part2),
					Annotations: []schemas.ChatAssistantMessageAnnotation{{
						Type: "url_citation",
						URLCitation: schemas.ChatAssistantMessageAnnotationCitation{
							StartIndex: st,
							EndIndex:   st + len(cite),
							Title:      "Ref",
							URL:        new("https://docs.example.com/ref"),
						},
					}},
				}},
			}}}},
		}

		var delivered strings.Builder
		var gotAnns []schemas.ChatAssistantMessageAnnotation
		for i, ch := range chunks {
			if i == len(chunks)-1 {
				ctx.SetValue(schemas.BifrostContextKeyStreamEndIndicator, true)
			}
			out, berr, err := p.PostLLMHook(ctx, ch, nil)
			if err != nil || berr != nil {
				t.Fatalf("chunk %d err=%v berr=%+v", i, err, berr)
			}
			dl := out.ChatResponse.Choices[0].Delta
			if dl.Content != nil {
				delivered.WriteString(*dl.Content)
			}
			gotAnns = append(gotAnns, dl.Annotations...)
		}

		got := delivered.String()
		if strings.Contains(got, "leak1@corp.test") || strings.Contains(got, "leak2@corp.test") || !strings.Contains(got, "a@b.co") {
			t.Fatalf("unexpected multi-flush delivered text: %q", got)
		}
		if len(gotAnns) != 1 || got[gotAnns[0].URLCitation.StartIndex:gotAnns[0].URLCitation.EndIndex] != cite {
			b, _ := json.Marshal(gotAnns)
			t.Fatalf("multi-flush citation mismatch: text=%q anns=%s", got, string(b))
		}
	})

	t.Run("responses_stream_restore_remaps_annotation_added_with_and_without_item_id", func(t *testing.T) {
		t.Parallel()
		restoreOnly, err := pii.New(pii.Config{
			Enabled:  true,
			Mode:     pii.ModeMaskRestore,
			Entities: []pii.Entity{pii.EntityEmail},
		}, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
		if _, sc, err := restoreOnly.PreLLMHook(ctx, &schemas.BifrostRequest{
			RequestType: schemas.ResponsesStreamRequest,
			ResponsesRequest: &schemas.BifrostResponsesRequest{
				Input: []schemas.ResponsesMessage{{
					Role:    new(schemas.ResponsesInputMessageRoleUser),
					Content: &schemas.ResponsesMessageContent{ContentStr: new("Lookup a@b.co")},
				}},
			},
		}); err != nil || sc != nil {
			t.Fatalf("PreLLMHook err=%v sc=%+v", err, sc)
		}

		fullMasked := "Café 🚀 <EMAIL_ADDRESS_1> see [Docs](https://docs.example.com/r)."
		cite := "[Docs](https://docs.example.com/r)"
		st := strings.Index(fullMasked, cite)

		events := []*schemas.BifrostResponsesStreamResponse{
			{
				Type:         schemas.ResponsesStreamResponseTypeOutputTextDelta,
				ItemID:       new("msg_1"),
				OutputIndex:  new(0),
				ContentIndex: new(0),
				Delta:        new("Café 🚀 <EMAIL_ADDR"),
			},
			{
				Type:         schemas.ResponsesStreamResponseTypeOutputTextDelta,
				ItemID:       new("msg_1"),
				OutputIndex:  new(0),
				ContentIndex: new(0),
				Delta:        new("ESS_1> see [Docs](https://docs.example.com/r)."),
			},
			{
				Type:         schemas.ResponsesStreamResponseTypeOutputTextDone,
				ItemID:       new("msg_1"),
				OutputIndex:  new(0),
				ContentIndex: new(0),
				Text:         new(fullMasked),
			},
			{
				Type:         schemas.ResponsesStreamResponseTypeOutputTextAnnotationAdded,
				ItemID:       new("msg_1"),
				OutputIndex:  new(0),
				ContentIndex: new(0),
				Annotation: &schemas.ResponsesOutputMessageContentTextAnnotation{
					Type:       "url_citation",
					URL:        new("https://docs.example.com/r"),
					Title:      new("Docs"),
					StartIndex: new(st),
					EndIndex:   new(st + len(cite)),
				},
			},
			{
				Type:         schemas.ResponsesStreamResponseTypeOutputTextAnnotationAdded,
				OutputIndex:  new(0),
				ContentIndex: new(0),
				Annotation: &schemas.ResponsesOutputMessageContentTextAnnotation{
					Type:       "url_citation",
					URL:        new("https://docs.example.com/r"),
					Title:      new("Docs"),
					StartIndex: new(st),
					EndIndex:   new(st + len(cite)),
				},
			},
		}

		var delivered strings.Builder
		var anns []*schemas.ResponsesOutputMessageContentTextAnnotation
		for i, ev := range events {
			if i == len(events)-1 {
				ctx.SetValue(schemas.BifrostContextKeyStreamEndIndicator, true)
			}
			out, berr, err := restoreOnly.PostLLMHook(ctx, &schemas.BifrostResponse{ResponsesStreamResponse: ev}, nil)
			if err != nil || berr != nil {
				t.Fatalf("event %d err=%v berr=%+v", i, err, berr)
			}
			gotEv := out.ResponsesStreamResponse
			if gotEv.Type == schemas.ResponsesStreamResponseTypeOutputTextDelta && gotEv.Delta != nil {
				delivered.WriteString(*gotEv.Delta)
			}
			if gotEv.Type == schemas.ResponsesStreamResponseTypeOutputTextAnnotationAdded && gotEv.Annotation != nil {
				anns = append(anns, gotEv.Annotation)
			}
		}

		got := delivered.String()
		want := "Café 🚀 a@b.co see [Docs](https://docs.example.com/r)."
		if got != want {
			t.Fatalf("delivered = %q, want %q", got, want)
		}
		if len(anns) != 2 {
			t.Fatalf("expected 2 remapped annotation.added events, got %d", len(anns))
		}
		for i, a := range anns {
			if got[*a.StartIndex:*a.EndIndex] != cite {
				t.Fatalf("annotation[%d] [%d:%d] = %q, want %q", i, *a.StartIndex, *a.EndIndex, got[*a.StartIndex:*a.EndIndex], cite)
			}
		}
	})
}

func TestReplaceWithEditsLinearWorstCase(t *testing.T) {
	t.Parallel()
	p, err := pii.New(pii.Config{
		Enabled:  true,
		Mode:     pii.ModeMaskRestore,
		Entities: []pii.Entity{pii.EntityEmail},
	}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
	if _, sc, err := p.PreLLMHook(ctx, &schemas.BifrostRequest{
		RequestType: schemas.ChatCompletionRequest,
		ChatRequest: &schemas.BifrostChatRequest{
			Input: []schemas.ChatMessage{{
				Role:    schemas.ChatMessageRoleUser,
				Content: &schemas.ChatMessageContent{ContentStr: new("Contact alice@example.com")},
			}},
		},
	}); err != nil || sc != nil {
		t.Fatalf("PreLLMHook err=%v sc=%+v", err, sc)
	}

	// 256 KiB of repeated '<' followed by one real placeholder must run in linear time.
	payload := strings.Repeat("<", 256*1024) + "<EMAIL_ADDRESS_1>"
	start := time.Now()
	out, berr, err := p.PostLLMHook(ctx, &schemas.BifrostResponse{
		ChatResponse: &schemas.BifrostChatResponse{
			Choices: []schemas.BifrostResponseChoice{{
				ChatNonStreamResponseChoice: &schemas.ChatNonStreamResponseChoice{
					Message: &schemas.ChatMessage{
						Role:    schemas.ChatMessageRoleAssistant,
						Content: &schemas.ChatMessageContent{ContentStr: new(payload)},
					},
				},
			}},
		},
	}, nil)
	elapsed := time.Since(start)
	if err != nil || berr != nil {
		t.Fatalf("PostLLMHook err=%v berr=%+v", err, berr)
	}
	got := *out.ChatResponse.Choices[0].Message.Content.ContentStr
	if !strings.HasSuffix(got, "alice@example.com") {
		t.Fatalf("placeholder was not restored at end of adversarial input")
	}
	if elapsed > 250*time.Millisecond {
		t.Fatalf("adversarial 256 KiB '<' scan took %v, expected O(n) (<250ms)", elapsed)
	}
}

type testGateTracer struct {
	*schemas.NoOpTracer
	paused bool
	buf    []*schemas.BifrostStreamChunk
}

func (g *testGateTracer) PauseStream(string)         { g.paused = true }
func (g *testGateTracer) ResumeStream(string)        { g.paused = false }
func (g *testGateTracer) IsStreamPaused(string) bool { return g.paused }
func (g *testGateTracer) ClearPausedStreamBuffer(string) error {
	g.buf = nil
	return nil
}

func (g *testGateTracer) TransformPausedStreamBuffer(_ string, fn schemas.PausedStreamBufferTransform) error {
	res, err := fn(g.buf)
	if err != nil {
		return err
	}
	g.buf = res.Chunks[res.ReleaseCount:]
	return nil
}

func TestStreamDroppedAnnotationReturnsSkipStreamAndPreservesAttempt(t *testing.T) {
	t.Parallel()
	p, err := pii.New(pii.Config{
		Enabled:  true,
		Mode:     pii.ModeMaskRestore,
		Entities: []pii.Entity{pii.EntityEmail},
		Output: pii.OutputConfig{
			Mode:     pii.OutputRedact,
			Entities: []pii.Entity{pii.EntityEmail},
		},
	}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	gate := &testGateTracer{NoOpTracer: schemas.DefaultTracer().(*schemas.NoOpTracer)}
	ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
	ctx.SetValue(schemas.BifrostContextKeyTracer, gate)
	ctx.SetValue(schemas.BifrostContextKeyTraceID, "trace-drop-ann")
	req := &schemas.BifrostRequest{
		RequestType: schemas.ResponsesStreamRequest,
		ResponsesRequest: &schemas.BifrostResponsesRequest{
			Input: []schemas.ResponsesMessage{{
				Role:    new(schemas.ResponsesInputMessageRoleUser),
				Content: &schemas.ResponsesMessageContent{ContentStr: new("Check docs")},
			}},
		},
	}
	if _, err := p.HTTPTransportPreHook(ctx, nil); err != nil {
		t.Fatalf("HTTPTransportPreHook: %v", err)
	}
	if err := p.PreRequestHook(ctx, req); err != nil {
		t.Fatalf("PreRequestHook: %v", err)
	}
	if _, sc, err := p.PreLLMHook(ctx, req); err != nil || sc != nil {
		t.Fatalf("PreLLMHook err=%v sc=%+v", err, sc)
	}

	fullText := "Email leak@corp.test and [Docs](https://docs.example.com/ok)."
	okCite := "[Docs](https://docs.example.com/ok)"
	okStart := strings.Index(fullText, okCite)

	// 1. Emit text delta and text.done so output stream state is active.
	for _, ev := range []*schemas.BifrostResponsesStreamResponse{
		{Type: schemas.ResponsesStreamResponseTypeOutputTextDelta, ItemID: new("m1"), OutputIndex: new(0), ContentIndex: new(0), Delta: new(fullText)},
		{Type: schemas.ResponsesStreamResponseTypeOutputTextDone, ItemID: new("m1"), OutputIndex: new(0), ContentIndex: new(0), Text: new(fullText)},
	} {
		out, berr, err := p.PostLLMHook(ctx, &schemas.BifrostResponse{ResponsesStreamResponse: ev}, nil)
		if err != nil || berr != nil {
			t.Fatalf("setup chunk err=%v berr=%+v", err, berr)
		}
		if gate.paused && out != nil && out.ResponsesStreamResponse != nil {
			gate.buf = append(gate.buf, &schemas.BifrostStreamChunk{BifrostResponsesStreamResponse: out.ResponsesStreamResponse})
		}
	}

	// 2. An inner plugin (websearch) passes SkipStream=true; PII must pass it through without discarding outputAttempt.
	innerSkip := &schemas.BifrostError{StreamControl: &schemas.StreamControl{SkipStream: new(true)}}
	outResp, outErr, err := p.PostLLMHook(ctx, nil, innerSkip)
	if err != nil || outResp != nil || outErr == nil || outErr.StreamControl == nil || outErr.StreamControl.SkipStream == nil || !*outErr.StreamControl.SkipStream {
		t.Fatalf("expected inner SkipStream passed through, got resp=%+v err=%+v goErr=%v", outResp, outErr, err)
	}

	// 3. An annotation.added overlapping redacted PII must return SkipStream=true (never an empty annotation event).
	dropEv := &schemas.BifrostResponsesStreamResponse{
		Type:         schemas.ResponsesStreamResponseTypeOutputTextAnnotationAdded,
		ItemID:       new("m1"),
		OutputIndex:  new(0),
		ContentIndex: new(0),
		Annotation: &schemas.ResponsesOutputMessageContentTextAnnotation{
			Type:       "url_citation",
			URL:        new("https://docs.example.com/pii"),
			StartIndex: new(strings.Index(fullText, "leak@corp.test")),
			EndIndex:   new(strings.Index(fullText, "leak@corp.test") + len("leak@corp.test")),
		},
	}
	dropResp, dropErr, err := p.PostLLMHook(ctx, &schemas.BifrostResponse{ResponsesStreamResponse: dropEv}, nil)
	if err != nil || dropResp != nil || dropErr == nil || dropErr.StreamControl == nil || dropErr.StreamControl.SkipStream == nil || !*dropErr.StreamControl.SkipStream {
		t.Fatalf("expected SkipStream=true when sole annotation is dropped, got resp=%+v berr=%+v err=%v", dropResp, dropErr, err)
	}

	// 4. Subsequent non-overlapping annotation.added still remaps cleanly because attempt state survived step 2 & 3.
	ctx.SetValue(schemas.BifrostContextKeyStreamEndIndicator, true)
	keepEv := &schemas.BifrostResponsesStreamResponse{
		Type:         schemas.ResponsesStreamResponseTypeOutputTextAnnotationAdded,
		ItemID:       new("m1"),
		OutputIndex:  new(0),
		ContentIndex: new(0),
		Annotation: &schemas.ResponsesOutputMessageContentTextAnnotation{
			Type:       "url_citation",
			URL:        new("https://docs.example.com/ok"),
			StartIndex: new(okStart),
			EndIndex:   new(okStart + len(okCite)),
		},
	}
	keepResp, keepErr, err := p.PostLLMHook(ctx, &schemas.BifrostResponse{ResponsesStreamResponse: keepEv}, nil)
	if err != nil || keepErr != nil || keepResp == nil || keepResp.ResponsesStreamResponse.Annotation == nil {
		t.Fatalf("expected surviving annotation after SkipStream chunks, got resp=%+v berr=%+v err=%v", keepResp, keepErr, err)
	}
	wantText := "Email [REDACTED_EMAIL_ADDRESS] and [Docs](https://docs.example.com/ok)."
	ann := keepResp.ResponsesStreamResponse.Annotation
	if wantText[*ann.StartIndex:*ann.EndIndex] != okCite {
		t.Fatalf("remapped slice [%d:%d] = %q, want %q", *ann.StartIndex, *ann.EndIndex, wantText[*ann.StartIndex:*ann.EndIndex], okCite)
	}
}
