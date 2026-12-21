package mockupstream

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

type textCompletion struct {
	ID      string       `json:"id"`
	Object  string       `json:"object"`
	Created int64        `json:"created"`
	Model   string       `json:"model"`
	Choices []textChoice `json:"choices"`
	Usage   *usageStats  `json:"usage,omitempty"`
}

type textChoice struct {
	Index        int     `json:"index"`
	Text         string  `json:"text"`
	FinishReason *string `json:"finish_reason"`
}

func (m *mockServer) handleTextCompletions(w http.ResponseWriter, r *http.Request) {
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBodyBytes))
	if err != nil {
		if _, tooLarge := errors.AsType[*http.MaxBytesError](err); tooLarge {
			writeError(w, http.StatusRequestEntityTooLarge, "request body too large")
		} else {
			writeError(w, http.StatusBadRequest, "failed to read request body")
		}
		return
	}
	var req struct {
		Model  string  `json:"model"`
		Prompt *string `json:"prompt"`
		Suffix string  `json:"suffix"`
		Stream bool    `json:"stream"`
	}
	if err := json.Unmarshal(raw, &req); err != nil || req.Prompt == nil {
		writeError(w, http.StatusBadRequest, "expected a JSON request with a string prompt")
		return
	}
	model := strings.TrimSpace(req.Model)
	if model == "" {
		model = "mock-gpt-4o"
	}

	text := fmt.Sprintf("Mock completion from %s for %q", model, *req.Prompt)
	if req.Suffix != "" {
		text += fmt.Sprintf(" with suffix %q", req.Suffix)
	}
	promptTokens, completionTokens := max(len(*req.Prompt)/4, 1), max(len(text)/4, 1)
	response := textCompletion{
		ID:      fmt.Sprintf("cmpl-mock-%d", m.idSeq.Add(1)),
		Object:  "text_completion",
		Created: time.Now().Unix(),
		Model:   model,
		Choices: []textChoice{{Text: text, FinishReason: new(finishReasonStop)}},
		Usage: &usageStats{
			PromptTokens:     promptTokens,
			CompletionTokens: completionTokens,
			TotalTokens:      promptTokens + completionTokens,
		},
	}
	if req.Stream {
		writeTextStream(w, response)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(response)
}

func writeTextStream(w http.ResponseWriter, response textCompletion) {
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	flusher, canFlush := w.(http.Flusher)

	first, rest, _ := strings.Cut(response.Choices[0].Text, " ")
	usage := response.Usage
	response.Usage = nil
	for _, piece := range [2]string{first, " " + rest} {
		response.Choices[0] = textChoice{Text: piece}
		writeSSEChunk(w, response)
		if canFlush {
			flusher.Flush()
		}
	}
	response.Choices[0] = textChoice{FinishReason: new(finishReasonStop)}
	response.Usage = usage
	writeSSEChunk(w, response)
	_, _ = io.WriteString(w, "data: [DONE]\n\n")
	if canFlush {
		flusher.Flush()
	}
}
