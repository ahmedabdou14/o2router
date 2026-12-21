// Package mockupstream serves the local development mock implementing
// OpenAI/vLLM-compatible model listing, chat and text completions, plus an
// /events CloudEvents/webhook receiver. It also serves fixed Responses,
// Anthropic Messages, token count, embedding and rerank replies for the SDK
// conformance runner.
package mockupstream

import (
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"sync/atomic"
	"time"
)

const (
	maxBodyBytes     = 4 << 20
	finishReasonStop = "stop"
)

type chatRequest struct {
	Model    string        `json:"model"`
	Stream   bool          `json:"stream"`
	Messages []chatMessage `json:"messages"`
}

type chatMessage struct {
	Role    string `json:"role"`
	Content any    `json:"content"`
}

type modelEntry struct {
	ID      string `json:"id"`
	Object  string `json:"object"`
	Created int64  `json:"created"`
	OwnedBy string `json:"owned_by"`
}

type usageStats struct {
	PromptTokens     int `json:"prompt_tokens"`
	CompletionTokens int `json:"completion_tokens"`
	TotalTokens      int `json:"total_tokens"`
}

type completionChoice struct {
	Index        int               `json:"index"`
	Message      map[string]string `json:"message"`
	FinishReason string            `json:"finish_reason"`
}

type completionResponse struct {
	ID      string             `json:"id"`
	Object  string             `json:"object"`
	Created int64              `json:"created"`
	Model   string             `json:"model"`
	Choices []completionChoice `json:"choices"`
	Usage   usageStats         `json:"usage"`
}

type streamChoice struct {
	Index        int            `json:"index"`
	Delta        map[string]any `json:"delta"`
	FinishReason *string        `json:"finish_reason"`
}

type streamChunk struct {
	ID      string         `json:"id"`
	Object  string         `json:"object"`
	Created int64          `json:"created"`
	Model   string         `json:"model"`
	Choices []streamChoice `json:"choices"`
	Usage   *usageStats    `json:"usage,omitempty"`
}

type mockServer struct {
	log   *slog.Logger
	idSeq atomic.Int64
}

// NewHandler returns a fresh instance of the mock's HTTP routes.
func NewHandler(log *slog.Logger) http.Handler {
	m := &mockServer{log: log}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /health", m.handleHealth)
	mux.HandleFunc("GET /v1/models", m.handleModels)
	mux.HandleFunc("POST /v1/chat/completions", m.handleChatCompletions)
	mux.HandleFunc("POST /v1/completions", m.handleTextCompletions)
	mux.HandleFunc("POST /events", m.handleEvents)
	mux.HandleFunc("POST /v1/messages", modelFixture(messageReply, messageStream))
	mux.HandleFunc("POST /v1/responses", modelFixture(responseReply, responseStream))
	mux.HandleFunc("POST /v1/messages/count_tokens", handleCount)
	mux.HandleFunc("POST /v1/responses/input_tokens", handleCount)
	mux.HandleFunc("POST /v1/embeddings", handleEmbedding)
	mux.HandleFunc("POST /v1/rerank", handleRerank)
	return mux
}

func (m *mockServer) handleHealth(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]string{"status": "ok"})
}

func (m *mockServer) handleModels(w http.ResponseWriter, _ *http.Request) {
	now := time.Now().Unix()
	models := []modelEntry{
		{ID: "mock-gpt-4o", Object: "model", Created: now, OwnedBy: "mock-upstream"},
		{ID: "mock-claude-sonnet", Object: "model", Created: now, OwnedBy: "mock-upstream"},
		{ID: "mock-fast", Object: "model", Created: now, OwnedBy: "mock-upstream"},
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"object": "list",
		"data":   models,
	})
}

func (m *mockServer) handleChatCompletions(w http.ResponseWriter, r *http.Request) {
	defer func() { _ = r.Body.Close() }()

	raw, err := io.ReadAll(io.LimitReader(r.Body, maxBodyBytes))
	if err != nil {
		writeError(w, http.StatusBadRequest, "failed to read request body")
		return
	}
	var req chatRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON request body")
		return
	}
	model := strings.TrimSpace(req.Model)
	if model == "" {
		model = "mock-gpt-4o"
	}

	reply := buildReply(model, req.Messages)
	promptTokens := max(len(raw)/4, 1)
	completionTokens := max(len(reply)/4, 1)
	completionID := fmt.Sprintf("chatcmpl-mock-%d", m.idSeq.Add(1))

	if req.Stream {
		m.writeStreamResponse(w, completionID, model, reply, promptTokens, completionTokens)
		return
	}
	m.writeJSONResponse(w, completionID, model, reply, promptTokens, completionTokens)
}

func (m *mockServer) writeJSONResponse(w http.ResponseWriter, id, model, content string, promptTokens, completionTokens int) {
	resp := completionResponse{
		ID:      id,
		Object:  "chat.completion",
		Created: time.Now().Unix(),
		Model:   model,
		Choices: []completionChoice{
			{
				Index: 0,
				Message: map[string]string{
					"role":    "assistant",
					"content": content,
				},
				FinishReason: finishReasonStop,
			},
		},
		Usage: usageStats{
			PromptTokens:     promptTokens,
			CompletionTokens: completionTokens,
			TotalTokens:      promptTokens + completionTokens,
		},
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(resp)
}

func (m *mockServer) writeStreamResponse(w http.ResponseWriter, id, model, content string, promptTokens, completionTokens int) {
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")

	flusher, canFlush := w.(http.Flusher)
	created := time.Now().Unix()

	words := strings.Fields(content)
	for i, word := range words {
		piece := word
		if i > 0 {
			piece = " " + word
		}
		delta := map[string]any{"content": piece}
		if i == 0 {
			delta["role"] = "assistant"
		}
		writeSSEChunk(w, streamChunk{
			ID:      id,
			Object:  "chat.completion.chunk",
			Created: created,
			Model:   model,
			Choices: []streamChoice{{Index: 0, Delta: delta}},
		})
		if canFlush {
			flusher.Flush()
		}
	}

	writeSSEChunk(w, streamChunk{
		ID:      id,
		Object:  "chat.completion.chunk",
		Created: created,
		Model:   model,
		Choices: []streamChoice{{Index: 0, Delta: map[string]any{}, FinishReason: new(finishReasonStop)}},
	})
	writeSSEChunk(w, streamChunk{
		ID:      id,
		Object:  "chat.completion.chunk",
		Created: created,
		Model:   model,
		Choices: []streamChoice{},
		Usage: &usageStats{
			PromptTokens:     promptTokens,
			CompletionTokens: completionTokens,
			TotalTokens:      promptTokens + completionTokens,
		},
	})
	_, _ = io.WriteString(w, "data: [DONE]\n\n")
	if canFlush {
		flusher.Flush()
	}
}

func (m *mockServer) handleEvents(w http.ResponseWriter, r *http.Request) {
	defer func() { _ = r.Body.Close() }()

	body, err := io.ReadAll(io.LimitReader(r.Body, maxBodyBytes))
	if err != nil {
		writeError(w, http.StatusBadRequest, "failed to read event payload")
		return
	}
	count := countEvents(body)
	m.log.Info("received usage events",
		"content_type", r.Header.Get("Content-Type"),
		"idempotency_key", r.Header.Get("Idempotency-Key"),
		"bytes", len(body),
		"event_count", count,
	)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusAccepted)
	_ = json.NewEncoder(w).Encode(map[string]any{"accepted": true, "event_count": count})
}

func buildReply(model string, msgs []chatMessage) string {
	for _, msg := range slices.Backward(msgs) {
		if s, ok := msg.Content.(string); ok && strings.TrimSpace(s) != "" {
			return fmt.Sprintf("Mock response from %s echoing: %s", model, strings.TrimSpace(s))
		}
	}
	return fmt.Sprintf("Mock response from %s.", model)
}

func countEvents(body []byte) int {
	var batch []json.RawMessage
	if err := json.Unmarshal(body, &batch); err == nil {
		return len(batch)
	}
	var envelope struct {
		Events []json.RawMessage `json:"events"`
	}
	if err := json.Unmarshal(body, &envelope); err == nil && len(envelope.Events) > 0 {
		return len(envelope.Events)
	}
	if len(body) > 0 {
		return 1
	}
	return 0
}

func writeSSEChunk(w http.ResponseWriter, payload any) {
	b, err := json.Marshal(payload)
	if err != nil {
		return
	}
	_, _ = fmt.Fprintf(w, "data: %s\n\n", b)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"error": map[string]string{
			"message": msg,
			"type":    "invalid_request_error",
		},
	})
}
