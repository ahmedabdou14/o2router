package mockupstream

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
)

const modelField = "model"

func readFixture(w http.ResponseWriter, r *http.Request, dst any) bool {
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBodyBytes)).Decode(dst); err != nil {
		writeError(w, http.StatusBadRequest, "invalid fixture request")
		return false
	}
	w.Header().Set("Content-Type", "application/json")
	return true
}

func modelFixture(plain, stream string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Model  string
			Stream bool
		}
		if !readFixture(w, r, &req) {
			return
		}
		body := plain
		if req.Stream {
			w.Header().Set("Content-Type", "text/event-stream")
			body = stream
		}
		model, _ := json.Marshal(req.Model)
		_, _ = io.WriteString(w, strings.ReplaceAll(body, `"$model"`, string(model)))
	}
}

const (
	messageReply  = `{"id":"msg_mock","type":"message","role":"assistant","model":"$model","content":[{"type":"text","text":"mock message"}],"usage":{"input_tokens":4,"output_tokens":2},"stop_reason":"end_turn"}`
	messageStream = `event: message_start
data: {"type":"message_start","message":{"id":"msg_mock","type":"message","role":"assistant","model":"$model","content":[],"usage":{"input_tokens":4,"output_tokens":0}}}

event: content_block_start
data: {"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}

event: content_block_delta
data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"mock message"}}

event: content_block_stop
data: {"type":"content_block_stop","index":0}

event: message_delta
data: {"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":2}}

event: message_stop
data: {"type":"message_stop"}

`
)

const (
	responsePart   = `{"type":"output_text","text":"mock message","annotations":[]}`
	responseMsg    = `{"type":"message","id":"msg_mock","role":"assistant","status":"completed","content":[` + responsePart + `]}`
	responseReply  = `{"id":"resp_mock","object":"response","model":"$model","status":"completed","output":[` + responseMsg + `],"usage":{"input_tokens":4,"output_tokens":2,"total_tokens":6}}`
	responseStream = `event: response.created
data: {"type":"response.created","sequence_number":0,"response":{"id":"resp_mock","object":"response","model":"$model","status":"in_progress","output":[]}}

event: response.output_item.added
data: {"type":"response.output_item.added","sequence_number":1,"output_index":0,"item":{"id":"msg_mock","type":"message","role":"assistant","status":"in_progress","content":[]}}

event: response.content_part.added
data: {"type":"response.content_part.added","sequence_number":2,"item_id":"msg_mock","output_index":0,"content_index":0,"part":{"type":"output_text","text":"","annotations":[]}}

event: response.output_text.delta
data: {"type":"response.output_text.delta","sequence_number":3,"item_id":"msg_mock","output_index":0,"content_index":0,"delta":"mock message"}

event: response.output_text.done
data: {"type":"response.output_text.done","sequence_number":4,"item_id":"msg_mock","output_index":0,"content_index":0,"text":"mock message"}

event: response.content_part.done
data: {"type":"response.content_part.done","sequence_number":5,"item_id":"msg_mock","output_index":0,"content_index":0,"part":` + responsePart + `}

event: response.output_item.done
data: {"type":"response.output_item.done","sequence_number":6,"output_index":0,"item":` + responseMsg + `}

event: response.completed
data: {"type":"response.completed","sequence_number":7,"response":` + responseReply + `}

`
)

func handleCount(w http.ResponseWriter, r *http.Request) {
	var req struct{ Model string }
	if !readFixture(w, r, &req) {
		return
	}
	_, _ = io.WriteString(w, `{"object":"response.input_tokens","input_tokens":4}`)
}

func handleEmbedding(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Model string
		Input json.RawMessage
	}
	if !readFixture(w, r, &req) {
		return
	}
	var inputs []string
	if err := json.Unmarshal(req.Input, &inputs); err != nil || len(inputs) == 0 {
		var input string
		if err := json.Unmarshal(req.Input, &input); err != nil || input == "" {
			writeError(w, http.StatusBadRequest, "fixture expects text input")
			return
		}
		inputs = []string{input}
	}
	data := make([]map[string]any, len(inputs))
	for i, input := range inputs {
		data[i] = map[string]any{"object": "embedding", "index": i, "embedding": []float64{float64(len(input)), 1}}
	}
	_ = json.NewEncoder(w).Encode(map[string]any{
		"object": "list", modelField: req.Model, "data": data,
		"usage": map[string]int{"prompt_tokens": len(inputs), "total_tokens": len(inputs)},
	})
}

func handleRerank(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Model     string
		Documents []json.RawMessage
		TopN      *int `json:"top_n"`
	}
	if !readFixture(w, r, &req) {
		return
	}
	n := len(req.Documents)
	if req.TopN != nil {
		n = min(n, *req.TopN)
	}
	if n <= 0 {
		writeError(w, http.StatusBadRequest, "fixture expects at least one result")
		return
	}
	results := make([]map[string]any, n)
	for i := range n {
		results[i] = map[string]any{"index": len(req.Documents) - i - 1, "relevance_score": 1 / float64(i+1)}
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"id": "rr-mock", modelField: req.Model, "results": results})
}
