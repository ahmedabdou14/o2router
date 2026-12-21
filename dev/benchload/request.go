package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"io"
	"mime"
	"net/http"
	"strings"
	"time"

	"github.com/openai/openai-go/v3/packages/ssestream"
)

const (
	requestIDHeader = "X-Bifrost-Request-Id"
	maxResponse     = 64 << 10
	protocolSSE     = "sse"
	outcomeComplete = "complete"
)

type workload struct {
	name, contentType, body string
}

var workloads = [...]workload{
	{"http", "application/json", `{"model":"` + mockModel + `","messages":[{"role":"user","content":"bench-fixture"}]}`},
	{protocolSSE, "text/event-stream", `{"model":"` + mockModel + `","messages":[{"role":"user","content":"bench-fixture"}],"stream":true,"stream_options":{"include_usage":true}}`},
}

type parseOutcome struct {
	Status  int    `json:"http_status"`
	Outcome string `json:"outcome"`
}

type response struct {
	parseOutcome
	requestID, contentHash string
	tokens                 tokenCounts
	ttft, completion       time.Duration
}

type tokenCounts struct {
	Input  int `json:"prompt_tokens"`
	Output int `json:"completion_tokens"`
}

type completion struct {
	Object  string          `json:"object"`
	Error   json.RawMessage `json:"error"`
	Choices []struct {
		Message struct {
			Content string `json:"content"`
		} `json:"message"`
		Delta struct {
			Content string `json:"content"`
		} `json:"delta"`
		Finish string `json:"finish_reason"`
	} `json:"choices"`
	Usage tokenCounts `json:"usage"`
}

func exchange(ctx context.Context, client *http.Client, target string, w workload, id string) (out response) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, strings.NewReader(w.body))
	if err != nil {
		out.Outcome = "request_setup_failed"
		return out
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", w.contentType)
	req.Header.Set("Accept-Encoding", "identity")
	if id != "" {
		req.Header.Set("X-Request-Id", id)
	}

	start := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		out.Outcome = "request_failed"
		return out
	}
	defer func() { _ = resp.Body.Close() }()
	out.Status = resp.StatusCode
	out.requestID = resp.Header.Get(requestIDHeader)
	if resp.StatusCode != http.StatusOK {
		out.Outcome = "unexpected_status"
		return out
	}
	mediaType, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if err != nil || mediaType != w.contentType {
		out.Outcome = "unexpected_content_type"
		return out
	}

	limited := &io.LimitedReader{R: resp.Body, N: maxResponse + 1}
	if w.name == protocolSSE {
		out.parseStream(resp.Header, limited, start)
	} else {
		out.parseJSON(limited, start)
	}
	if limited.N == 0 {
		out.Outcome = "response_too_large"
	}
	return out
}

func (out *response) parseJSON(body io.Reader, start time.Time) {
	raw, err := io.ReadAll(body)
	out.completion = time.Since(start)
	if err != nil {
		out.Outcome = "body_read_failed"
		return
	}
	var result completion
	if !decodeCompletion(raw, "chat.completion", &result) || len(result.Choices) != 1 ||
		result.Choices[0].Message.Content == "" || result.Choices[0].Finish != "stop" {
		out.Outcome = "invalid_completion"
		return
	}
	sum := sha256.Sum256([]byte(result.Choices[0].Message.Content))
	out.contentHash = string(sum[:])
	out.tokens = result.Usage
	out.Outcome = outcomeComplete
}

func (out *response) parseStream(header http.Header, body io.Reader, start time.Time) {
	dec := ssestream.NewDecoder(&http.Response{Header: header, Body: io.NopCloser(body)})
	hash := sha256.New()
	var stopped, done bool
	for dec.Next() {
		ev := dec.Event()
		if done || ev.Type == "error" {
			out.Outcome = "invalid_stream"
			return
		}
		if bytes.Equal(bytes.TrimSpace(ev.Data), []byte("[DONE]")) {
			done = true
			continue
		}
		var chunk completion
		if !decodeCompletion(ev.Data, "chat.completion.chunk", &chunk) {
			out.Outcome = "invalid_stream"
			return
		}
		for _, choice := range chunk.Choices {
			if choice.Delta.Content != "" {
				if out.ttft == 0 {
					out.ttft = time.Since(start)
				}
				_, _ = io.WriteString(hash, choice.Delta.Content)
			}
			stopped = stopped || choice.Finish == "stop"
		}
		if chunk.Usage != (tokenCounts{}) {
			out.tokens = chunk.Usage
		}
	}
	out.completion = time.Since(start)
	switch {
	case dec.Err() != nil:
		out.Outcome = "body_read_failed"
	case !done || !stopped || out.ttft == 0:
		out.Outcome = "incomplete_stream"
	default:
		out.contentHash = string(hash.Sum(nil))
		out.Outcome = outcomeComplete
	}
}

func decodeCompletion(raw []byte, object string, out *completion) bool {
	return json.Unmarshal(raw, out) == nil && out.Object == object &&
		(len(out.Error) == 0 || bytes.Equal(out.Error, []byte("null")))
}
