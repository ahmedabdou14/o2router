package pii

import (
	"log/slog"
	"strings"
	"testing"

	"github.com/maximhq/bifrost/core/schemas"
)

func TestRemapOffsetRange(t *testing.T) {
	// Original: "Email alice@example.com; see docs." (len 34)
	// Edit: [6, 23) -> [6, 22) ("[REDACTED_EMAIL]", len 16, delta -1)
	edits := []textEdit{{origStart: 6, origEnd: 23, newStart: 6, newEnd: 22}}

	tests := []struct {
		name         string
		start, end   int
		dropOverlap  bool
		wantS, wantE int
		wantKeep     bool
	}{
		{"before edit unchanged", 0, 5, true, 0, 5, true},
		{"after edit shifted", 29, 33, true, 28, 32, true},
		{"overlapping edit dropped on redact", 10, 26, true, 0, 0, false},
		{"overlapping edit snapped outward on restore", 10, 26, false, 6, 25, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s, e, keep := remapOffsetRange(tc.start, tc.end, edits, 33, tc.dropOverlap)
			if keep != tc.wantKeep || s != tc.wantS || e != tc.wantE {
				t.Fatalf("remapOffsetRange(%d,%d,drop=%v) = (%d,%d,%v), want (%d,%d,%v)",
					tc.start, tc.end, tc.dropOverlap, s, e, keep, tc.wantS, tc.wantE, tc.wantKeep)
			}
		})
	}
}

func TestPIICitationsUnaryRedactRestoreAndEncryptedIndex(t *testing.T) {
	p, err := New(Config{
		Enabled: true,
		Mode:    ModeMaskRestore,
		Backend: "regex",
		Output:  OutputConfig{Mode: OutputRedact, FailClosed: new(true)},
	}, nil, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}

	// Input contains caller PII so MaskRestore replaces it with a placeholder and restores it later.
	ctx := schemas.NewBifrostContext(t.Context(), schemas.NoDeadline)
	req := &schemas.BifrostRequest{
		RequestType: schemas.ChatCompletionRequest,
		ChatRequest: &schemas.BifrostChatRequest{
			Model: "gpt-4o-mini",
			Input: []schemas.ChatMessage{{
				Role:    schemas.ChatMessageRoleUser,
				Content: &schemas.ChatMessageContent{ContentStr: new("Contact alice@example.com")},
			}},
		},
	}
	maskedReq, sc, err := p.PreLLMHook(ctx, req)
	if err != nil || sc != nil {
		t.Fatalf("PreLLMHook: err=%v sc=%+v", err, sc)
	}
	maskedPrompt := *maskedReq.ChatRequest.Input[0].Content.ContentStr
	placeholder := strings.TrimPrefix(maskedPrompt, "Contact ")

	// Model reply has:
	// 1. Caller placeholder (will be restored -> expands length)
	// 2. Fresh leaked model PII bob@leaked.test (will be redacted)
	// 3. Two citations: one overlapping bob@leaked.test (must drop), one on "docs.example.com" (must remap accurately)
	reply := "User " + placeholder + ", leak bob@leaked.test, ref docs.example.com!"
	leakStart := strings.Index(reply, "bob@leaked.test")
	refStart := strings.Index(reply, "docs.example.com")
	resp := &schemas.BifrostResponse{
		ChatResponse: &schemas.BifrostChatResponse{
			Choices: []schemas.BifrostResponseChoice{{
				Index: 0,
				ChatNonStreamResponseChoice: &schemas.ChatNonStreamResponseChoice{
					Message: &schemas.ChatMessage{
						Role:    schemas.ChatMessageRoleAssistant,
						Content: &schemas.ChatMessageContent{ContentStr: new(reply)},
						ChatAssistantMessage: &schemas.ChatAssistantMessage{
							Annotations: []schemas.ChatAssistantMessageAnnotation{
								{
									Type: urlCitationType,
									URLCitation: schemas.ChatAssistantMessageAnnotationCitation{
										StartIndex: leakStart, EndIndex: leakStart + len("bob@leaked.test"),
										URL: new("https://docs.example.com/leak"),
									},
								},
								{
									Type: urlCitationType,
									URLCitation: schemas.ChatAssistantMessageAnnotationCitation{
										StartIndex: refStart, EndIndex: refStart + len("docs.example.com"),
										URL: new("https://docs.example.com/ref"),
									},
								},
							},
						},
					},
				},
			}},
		},
	}

	out, berr, err := p.PostLLMHook(ctx, resp, nil)
	if err != nil || berr != nil {
		t.Fatalf("PostLLMHook: err=%v berr=%+v", err, berr)
	}
	gotText := *out.ChatResponse.Choices[0].Message.Content.ContentStr
	if !strings.Contains(gotText, "alice@example.com") || strings.Contains(gotText, "bob@leaked.test") {
		t.Fatalf("unexpected redacted/restored text: %q", gotText)
	}
	anns := out.ChatResponse.Choices[0].Message.Annotations
	if len(anns) != 1 || *anns[0].URLCitation.URL != "https://docs.example.com/ref" {
		t.Fatalf("expected overlapping citation dropped and ref citation kept, got %+v", anns)
	}
	if slice := gotText[anns[0].URLCitation.StartIndex:anns[0].URLCitation.EndIndex]; slice != "docs.example.com" {
		t.Fatalf("remapped citation slice = %q (range %d..%d in %q), want %q",
			slice, anns[0].URLCitation.StartIndex, anns[0].URLCitation.EndIndex, gotText, "docs.example.com")
	}

	// Verify encrypted_index is treated as opaque metadata.
	if !metadataKeys["encrypted_index"] {
		t.Fatal("expected encrypted_index in metadataKeys")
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

func TestPIICitationsStreamingSkipAndRemap(t *testing.T) {
	p, err := New(Config{
		Enabled: true,
		Mode:    ModeMaskRestore,
		Backend: "regex",
		Output:  OutputConfig{Mode: OutputRedact, FailClosed: new(true)},
	}, nil, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}

	// 1. Incoming SkipStream error passes through guardOutput untouched.
	ctx := schemas.NewBifrostContext(t.Context(), schemas.NoDeadline)
	skipErr := skipStreamChunk()
	out, gotErr, err := p.PostLLMHook(ctx, nil, skipErr)
	if err != nil || out != nil || !isSkipStreamError(gotErr) {
		t.Fatalf("expected SkipStream passthrough, got out=%v gotErr=%+v err=%v", out, gotErr, err)
	}

	// 2. Streaming Responses: redact leaked email, drop overlapping annotation.added with SkipStream,
	//    and shift non-overlapping annotation.added accurately.
	gate := &testGateTracer{NoOpTracer: schemas.DefaultTracer().(*schemas.NoOpTracer)}
	sCtx := schemas.NewBifrostContext(t.Context(), schemas.NoDeadline)
	sCtx.SetValue(schemas.BifrostContextKeyTracer, gate)
	sCtx.SetValue(schemas.BifrostContextKeyTraceID, "trace-pii-citations")
	sReq := &schemas.BifrostRequest{
		RequestType: schemas.ResponsesStreamRequest,
		ResponsesRequest: &schemas.BifrostResponsesRequest{
			Model: "gpt-4o-mini",
			Input: []schemas.ResponsesMessage{{
				Role:    new(schemas.ResponsesInputMessageRoleUser),
				Content: &schemas.ResponsesMessageContent{ContentStr: new("hello")},
			}},
		},
	}
	if _, err := p.HTTPTransportPreHook(sCtx, nil); err != nil {
		t.Fatalf("HTTPTransportPreHook: %v", err)
	}
	if err := p.PreRequestHook(sCtx, sReq); err != nil {
		t.Fatalf("PreRequestHook: %v", err)
	}
	if _, sc, err := p.PreLLMHook(sCtx, sReq); err != nil || sc != nil {
		t.Fatalf("PreLLMHook stream: err=%v sc=%+v", err, sc)
	}

	itemID := "msg_1"
	outIdx, contentIdx := 0, 0
	deltaText := "See bob@leaked.test and docs.example.com"
	leakPos := strings.Index(deltaText, "bob@leaked.test")
	refPos := strings.Index(deltaText, "docs.example.com")

	// Push delta chunk.
	deltaResp := &schemas.BifrostResponse{
		ResponsesStreamResponse: &schemas.BifrostResponsesStreamResponse{
			Type:         schemas.ResponsesStreamResponseTypeOutputTextDelta,
			ItemID:       &itemID,
			OutputIndex:  &outIdx,
			ContentIndex: &contentIdx,
			Delta:        new(deltaText),
		},
	}
	outDelta, berr, err := p.PostLLMHook(sCtx, deltaResp, nil)
	if err != nil || berr != nil {
		t.Fatalf("delta PostLLMHook: err=%v berr=%+v", err, berr)
	}
	if gate.paused && outDelta != nil && outDelta.ResponsesStreamResponse != nil {
		gate.buf = append(gate.buf, &schemas.BifrostStreamChunk{BifrostResponsesStreamResponse: outDelta.ResponsesStreamResponse})
	}

	// Annotation overlapping leaked email must be skipped via SkipStream=true (not withheld).
	overlapEv := &schemas.BifrostResponse{
		ResponsesStreamResponse: &schemas.BifrostResponsesStreamResponse{
			Type:         schemas.ResponsesStreamResponseTypeOutputTextAnnotationAdded,
			ItemID:       &itemID,
			OutputIndex:  &outIdx,
			ContentIndex: &contentIdx,
			Annotation: &schemas.ResponsesOutputMessageContentTextAnnotation{
				Type:       urlCitationType,
				URL:        new("https://docs.example.com/leak"),
				StartIndex: new(leakPos),
				EndIndex:   new(leakPos + len("bob@leaked.test")),
			},
		},
	}
	outOv, berrOv, err := p.PostLLMHook(sCtx, overlapEv, nil)
	if err != nil || outOv != nil || !isSkipStreamError(berrOv) || berrOv.Error != nil {
		t.Fatalf("expected overlapping streaming annotation skipped, got out=%v berr=%+v err=%v", outOv, berrOv, err)
	}

	// Annotation after leaked email must shift by len("[REDACTED_EMAIL]") - len("bob@leaked.test") = +1.
	refEv := &schemas.BifrostResponse{
		ResponsesStreamResponse: &schemas.BifrostResponsesStreamResponse{
			Type:         schemas.ResponsesStreamResponseTypeOutputTextAnnotationAdded,
			ItemID:       &itemID,
			OutputIndex:  &outIdx,
			ContentIndex: &contentIdx,
			Annotation: &schemas.ResponsesOutputMessageContentTextAnnotation{
				Type:       urlCitationType,
				URL:        new("https://docs.example.com/ref"),
				StartIndex: new(refPos),
				EndIndex:   new(refPos + len("docs.example.com")),
			},
		},
	}
	outRef, berrRef, err := p.PostLLMHook(sCtx, refEv, nil)
	if err != nil || berrRef != nil || outRef == nil || outRef.ResponsesStreamResponse.Annotation == nil {
		t.Fatalf("non-overlapping annotation failed: out=%+v berr=%+v err=%v", outRef, berrRef, err)
	}
	wantDelta := len("[REDACTED_EMAIL_ADDRESS]") - len("bob@leaked.test")
	gotStart := *outRef.ResponsesStreamResponse.Annotation.StartIndex
	gotEnd := *outRef.ResponsesStreamResponse.Annotation.EndIndex
	if gotStart != refPos+wantDelta || gotEnd != refPos+len("docs.example.com")+wantDelta {
		t.Fatalf("shifted annotation range = %d..%d, want %d..%d", gotStart, gotEnd, refPos+wantDelta, refPos+len("docs.example.com")+wantDelta)
	}
}
