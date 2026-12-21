package conformance_test

import (
	"encoding/json"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/openai/openai-go/v3"
)

func TestConformance_TextCompletionSuffix(t *testing.T) {
	const prompt = "Contact pat@example.com"
	const suffix = " and lee@example.org."
	var calls atomic.Int32
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if handleModelsList(w, r) {
			return
		}
		var req struct {
			Model, Prompt, Suffix string
			Stream                bool
		}
		if r.URL.Path != "/v1/completions" || json.NewDecoder(r.Body).Decode(&req) != nil ||
			req.Model != "gpt-4o-mini" || req.Prompt != "Contact <EMAIL_ADDRESS_1>" || req.Suffix != " and <EMAIL_ADDRESS_2>." {
			t.Error("provider did not receive the unprefixed model, masked prompt and masked FIM suffix")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		calls.Add(1)
		const result = `{"id":"cmpl-1","object":"text_completion","model":"gpt-4o-mini","created":1700000000,"choices":[{"index":0,"text":"<EMAIL_ADDRESS_2>","finish_reason":"stop"}],"usage":{"prompt_tokens":8,"completion_tokens":1,"total_tokens":9}}`
		if req.Stream {
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = io.WriteString(w, "data: "+result+"\n\ndata: [DONE]\n\n")
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, result)
	})
	c := newSDKClients(t, startFullStack(t, upstream, stackConfig{}), "sk-bf-vk-fim")
	p := openai.CompletionNewParams{
		Model:  "openai/gpt-4o-mini",
		Prompt: openai.CompletionNewParamsPromptUnion{OfString: openai.String(prompt)}, Suffix: openai.String(suffix),
	}
	r, err := c.OpenAI.Completions.New(t.Context(), p)
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Choices) != 1 || r.Choices[0].Text != "lee@example.org" || r.Usage.TotalTokens != 9 {
		t.Fatal("completion did not restore the suffix placeholder and preserve usage")
	}
	s := c.OpenAI.Completions.NewStreaming(t.Context(), p)
	defer s.Close()
	var text strings.Builder
	var finish openai.CompletionChoiceFinishReason
	for s.Next() {
		for _, ch := range s.Current().Choices {
			text.WriteString(ch.Text)
			if ch.FinishReason != "" {
				finish = ch.FinishReason
			}
		}
	}
	if err := s.Err(); err != nil {
		t.Fatal(err)
	}
	events := c.streamEvents(t)
	if text.String() != "lee@example.org" || finish != "stop" || len(events) == 0 || events[len(events)-1].Data != "[DONE]" || calls.Load() != 2 {
		t.Fatal("stream lost restored text, finish reason, terminal marker or replayed a request")
	}
}

func TestConformance_OpenAIEmbeddings(t *testing.T) {
	input := []string{"first example", "second example"}
	var calls atomic.Int32
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if handleModelsList(w, r) {
			return
		}
		calls.Add(1)
		var req struct {
			Model          string
			Input          []string
			EncodingFormat string `json:"encoding_format"`
		}
		if r.Method != http.MethodPost || r.URL.Path != "/v1/embeddings" || json.NewDecoder(r.Body).Decode(&req) != nil ||
			req.Model != "gpt-4o-mini" || req.EncodingFormat != "float" || !slices.Equal(req.Input, input) {
			t.Errorf("unexpected provider request: %s %s %+v", r.Method, r.URL.Path, req)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"object":"list","model":"gpt-4o-mini","data":[{"object":"embedding","index":0,"embedding":[0.25,0.5]},{"object":"embedding","index":1,"embedding":[-0.25,0.75]}],"usage":{"prompt_tokens":4,"total_tokens":4}}`)
	})
	c := newSDKClients(t, startFullStack(t, upstream, stackConfig{}), "sk-bf-vk-aux")
	got, err := c.OpenAI.Embeddings.New(t.Context(), openai.EmbeddingNewParams{
		Model:          "openai/gpt-4o-mini",
		Input:          openai.EmbeddingNewParamsInputUnion{OfArrayOfStrings: input},
		EncodingFormat: openai.EmbeddingNewParamsEncodingFormatFloat,
	})
	if err != nil {
		t.Fatal(err)
	}
	if n := calls.Load(); n != 1 {
		t.Errorf("provider received %d requests for one batch, want 1", n)
	}
	if got.Model != "gpt-4o-mini" || len(got.Data) != 2 || got.Usage.PromptTokens != 4 || got.Usage.TotalTokens != 4 {
		t.Fatalf("unexpected embedding response: %+v", got)
	}
	for i, want := range [][]float64{{0.25, 0.5}, {-0.25, 0.75}} {
		if got.Data[i].Index != int64(i) || !slices.Equal(got.Data[i].Embedding, want) {
			t.Errorf("embedding %d: got %+v, want %v", i, got.Data[i], want)
		}
	}
}
