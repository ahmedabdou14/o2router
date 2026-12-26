package pii_test

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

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
