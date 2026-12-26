package conformance_test

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/maximhq/bifrost/core/schemas"

	"github.com/ahmedabdou14/o2router/edge"
	"github.com/ahmedabdou14/o2router/gateway"
	"github.com/ahmedabdou14/o2router/plugins/limits"
	"github.com/ahmedabdou14/o2router/plugins/pii"
	"github.com/ahmedabdou14/o2router/plugins/routing"
	"github.com/ahmedabdou14/o2router/testkit"
)

const (
	guardedEmail  = "jane.roe@corp.test"
	guardedMarker = "[REDACTED_EMAIL_ADDRESS]"
)

var redactOutput = pii.Config{Output: pii.OutputConfig{Mode: pii.OutputRedact}}

// answerWith serves text and one tool call with args in whatever OpenAI format
// the gateway asks for, streaming both in 9-byte deltas.
func answerWith(t *testing.T, text, args string) http.Handler {
	t.Helper()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if handleModelsList(w, r) {
			return
		}
		var req struct {
			Stream bool `json:"stream"`
		}
		_ = json.Unmarshal(mustReadBody(t, r), &req)
		responses := strings.HasSuffix(r.URL.Path, "/responses")
		if !req.Stream {
			w.Header().Set("Content-Type", "application/json")
			switch {
			case responses:
				_, _ = io.WriteString(w, responsesObject("completed", responsesItems(text, args)))
			case strings.HasSuffix(r.URL.Path, "/chat/completions"):
				_, _ = fmt.Fprintf(w, `{"id":"c1","object":"chat.completion","created":1700000000,"model":"gpt-4o-mini","choices":[{"index":0,"message":{"role":"assistant","content":%q,"tool_calls":[{"id":"call_1","type":"function","function":{"name":"send","arguments":%q}}]},"finish_reason":"tool_calls"}],"usage":{"prompt_tokens":5,"completion_tokens":7,"total_tokens":12}}`, text, args)
			default:
				_, _ = fmt.Fprintf(w, `{"id":"c1","object":"text_completion","created":1700000000,"model":"gpt-4o-mini","choices":[{"index":0,"text":%q,"finish_reason":"stop"}],"usage":{"prompt_tokens":5,"completion_tokens":7,"total_tokens":12}}`, text)
			}
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		send := func(format string, a ...any) {
			_, _ = fmt.Fprintf(w, "data: "+format+"\n\n", a...)
			w.(http.Flusher).Flush()
		}
		if responses {
			streamResponses(send, text, args)
			return
		}
		chunk := func(choice string) {
			send(`{"id":"c1","object":"chat.completion.chunk","created":1700000000,"model":"gpt-4o-mini","choices":[%s]}`, choice)
		}
		if !strings.HasSuffix(r.URL.Path, "/chat/completions") {
			for _, d := range deltas(text) {
				chunk(fmt.Sprintf(`{"index":0,"text":%q,"finish_reason":""}`, d)) // as some servers write null
			}
			chunk(`{"index":0,"text":"","finish_reason":"stop"}`)
		} else {
			for _, d := range deltas(text) {
				chunk(fmt.Sprintf(`{"index":0,"delta":{"content":%q},"finish_reason":null}`, d))
			}
			chunk(`{"index":0,"delta":{"tool_calls":[{"index":0,"id":"call_1","type":"function","function":{"name":"send","arguments":""}}]},"finish_reason":null}`)
			for _, d := range deltas(args) {
				chunk(fmt.Sprintf(`{"index":0,"delta":{"tool_calls":[{"index":0,"function":{"arguments":%q}}]},"finish_reason":""}`, d))
			}
			chunk(`{"index":0,"delta":{},"finish_reason":"tool_calls"}`)
		}
		send(`{"id":"c1","object":"chat.completion.chunk","created":1700000000,"model":"gpt-4o-mini","choices":[],"usage":{"prompt_tokens":5,"completion_tokens":7,"total_tokens":12}}`)
		send("[DONE]")
	})
}

func deltas(s string) []string {
	var out []string
	for part := range slices.Chunk([]byte(s), 9) {
		out = append(out, string(part))
	}
	return out
}

func responsesItems(text, args string) []string {
	return []string{
		fmt.Sprintf(`{"id":"msg_1","type":"message","role":"assistant","status":"completed","content":[{"type":"output_text","text":%q,"annotations":[]}]}`, text),
		fmt.Sprintf(`{"id":"fc_1","type":"function_call","call_id":"call_1","name":"send","arguments":%q,"status":"completed"}`, args),
		`{"id":"ws_1","type":"web_search_call","status":"completed","action":{"type":"search","query":"opening hours"}}`,
	}
}

func responsesObject(status string, items []string) string {
	return fmt.Sprintf(`{"id":"resp_1","object":"response","created_at":1700000000,"status":%q,"model":"gpt-4o-mini","output":[%s],"usage":{"input_tokens":5,"output_tokens":7,"total_tokens":12}}`, status, strings.Join(items, ","))
}

func streamResponses(send func(string, ...any), text, args string) {
	items := responsesItems(text, args)
	seq := 0
	event := func(kind, format string, a ...any) {
		send(`{"type":%q,"sequence_number":%d,%s}`, kind, seq, fmt.Sprintf(format, a...))
		seq++
	}
	event("response.created", `"response":%s`, responsesObject("in_progress", nil))
	event("response.output_item.added", `"output_index":0,"item":{"id":"msg_1","type":"message","role":"assistant","status":"in_progress","content":[]}`)
	event("response.content_part.added", `"item_id":"msg_1","output_index":0,"content_index":0,"part":{"type":"output_text","text":"","annotations":[]}`)
	for _, d := range deltas(text) {
		event("response.output_text.delta", `"item_id":"msg_1","output_index":0,"content_index":0,"delta":%q`, d)
	}
	event("response.output_text.done", `"item_id":"msg_1","output_index":0,"content_index":0,"text":%q`, text)
	event("response.content_part.done", `"item_id":"msg_1","output_index":0,"content_index":0,"part":{"type":"output_text","text":%q,"annotations":[]}`, text)
	event("response.output_item.done", `"output_index":0,"item":%s`, items[0])
	event("response.output_item.added", `"output_index":1,"item":{"id":"fc_1","type":"function_call","call_id":"call_1","name":"send","arguments":"","status":"in_progress"}`)
	for _, d := range deltas(args) {
		event("response.function_call_arguments.delta", `"item_id":"fc_1","output_index":1,"delta":%q`, d)
	}
	event("response.function_call_arguments.done", `"item_id":"fc_1","output_index":1,"arguments":%q`, args)
	event("response.output_item.done", `"output_index":1,"item":%s`, items[1])
	event("response.completed", `"response":%s`, responsesObject("completed", items[:2]))
}

type guardedRoute struct{ path, body string }

func guardedRoutes(stream bool) map[string]guardedRoute {
	chat := fmt.Sprintf(`{"model":"openai/gpt-4o-mini","max_tokens":50,"stream":%t,"messages":[{"role":"user","content":"hi"}]}`, stream)
	genai, converse := "generateContent", "converse"
	if stream {
		genai, converse = "streamGenerateContent?alt=sse", "converse-stream"
	}
	return map[string]guardedRoute{
		"chat":             {"/v1/chat/completions", chat},
		"text completions": {"/v1/completions", fmt.Sprintf(`{"model":"openai/gpt-4o-mini","stream":%t,"prompt":"hi"}`, stream)},
		"responses":        {"/v1/responses", fmt.Sprintf(`{"model":"openai/gpt-4o-mini","stream":%t,"input":"hi"}`, stream)},
		"openai responses": {"/openai/v1/responses", fmt.Sprintf(`{"model":"openai/gpt-4o-mini","stream":%t,"input":"hi"}`, stream)},
		"anthropic":        {"/anthropic/v1/messages", chat},
		"genai":            {"/genai/v1beta/models/openai/gpt-4o-mini:" + genai, `{"contents":[{"role":"user","parts":[{"text":"hi"}]}]}`},
		"bedrock":          {"/bedrock/model/openai%2Fgpt-4o-mini/" + converse, `{"messages":[{"role":"user","content":[{"text":"hi"}]}]}`},
		"cohere":           {"/cohere/v2/chat", chat},
	}
}

func (r guardedRoute) post(s *stackHarness) (int, string) {
	resp := s.Do(http.MethodPost, r.path, map[string]string{"Content-Type": "application/json", "x-bf-vk": "sk-bf-vk-agent"}, []byte(r.body))
	return resp.StatusCode(), string(resp.Body())
}

// TestOutputGuard_RedactsOnEveryRoute also proves the release check accepts each
// route's own rendering of an inspected response.
func TestOutputGuard_RedactsOnEveryRoute(t *testing.T) {
	text := strings.Repeat("nothing to see here ", 30) + "write to " + guardedEmail + " today"
	s := startFullStack(t, answerWith(t, text, `{"to":"`+guardedEmail+`","n":3}`), stackConfig{
		edgeCfg: &edge.Config{Mode: edge.ModePassthrough},
		piiCfg:  redactOutput,
	})
	for _, stream := range []bool{false, true} {
		for name, route := range guardedRoutes(stream) {
			t.Run(fmt.Sprintf("%s/stream=%t", name, stream), func(t *testing.T) {
				status, body := route.post(s)
				if status != http.StatusOK || strings.Contains(body, "jane.roe") || strings.Contains(body, "pii_output") {
					t.Fatalf("status %d: %s", status, body)
				}
				want := []string{"write to " + guardedMarker + " today", `"n`}
				if name == "text completions" {
					want = want[:1]
				}
				for _, w := range want {
					if !strings.Contains(body, w) {
						t.Errorf("missing %q: %s", w, body)
					}
				}
			})
		}
	}
	if status := s.PII.Status()["output"].(map[string]any); status["release_refused_total"] != int64(0) || status["errors_total"] != int64(0) {
		t.Fatalf("clean traffic counted as a failure: %v", status)
	}
}

// TestOutputGuard_ResponsesDeltasMatchDoneEvents checks that text held back for
// inspection still arrives before the event that closes its field, with the
// caller's own address back in place.
func TestOutputGuard_ResponsesDeltasMatchDoneEvents(t *testing.T) {
	const own, placeholder = "sam.poe@home.test", "<EMAIL_ADDRESS_1>"
	text := strings.Repeat("nothing to see here ", 30) + placeholder + " wrote to " + guardedEmail + " today, not to " + placeholder
	args := `{"to":"` + guardedEmail + `","cc":"` + placeholder + `"}`
	s := startFullStack(t, answerWith(t, text, args), stackConfig{piiCfg: redactOutput})
	_, body := guardedRoute{"/v1/responses", `{"model":"openai/gpt-4o-mini","stream":true,"input":"I am ` + own + `"}`}.post(s)

	var got strings.Builder
	var closed []string
	released := false
	lastSequence := -1
	for _, ev := range parseSSEEvents([]byte(body)) {
		var e struct {
			Type      string `json:"type"`
			Sequence  int    `json:"sequence_number"`
			Delta     string `json:"delta"`
			Text      string `json:"text"`
			Arguments string `json:"arguments"`
		}
		if err := json.Unmarshal([]byte(ev.Data), &e); err != nil {
			t.Fatalf("%s: %v", ev.Data, err)
		}
		if e.Sequence <= lastSequence {
			t.Fatalf("event %d arrived after %d", e.Sequence, lastSequence)
		}
		lastSequence = e.Sequence
		switch {
		case strings.HasSuffix(e.Type, ".delta"):
			got.WriteString(e.Delta)
			released = released || e.Delta != "" && !strings.Contains(e.Delta, "today")
		case e.Type == "response.output_text.done" || e.Type == "response.function_call_arguments.done":
			if done := e.Text + e.Arguments; got.String() != done {
				t.Fatalf("deltas %q, done %q", got.String(), done)
			}
			closed = append(closed, got.String())
			got.Reset()
		}
	}
	delivered := strings.NewReplacer(guardedEmail, guardedMarker, placeholder, own)
	if want := []string{delivered.Replace(text), `{"cc":"` + own + `","to":"` + guardedMarker + `"}`}; !slices.Equal(closed, want) || !released {
		t.Fatalf("closed fields %q, streamed before the end: %v", closed, released)
	}
}

// TestOutputGuard_ResponsesOverChat covers providers without a Responses API, whose
// chat stream Bifrost converts. It closes a tool call at every finish reason, an
// empty one too, and repeats the arguments so far.
func TestOutputGuard_ResponsesOverChat(t *testing.T) {
	for name, c := range map[string]struct {
		mode    pii.OutputMode
		choices []string
		want    string
		absent  string
	}{
		"redacted refusal": {
			mode:    pii.OutputRedact,
			choices: []string{`{"index":0,"delta":{"role":"assistant","refusal":"not for jane.roe@"}}`, `{"index":0,"delta":{"refusal":"corp.test now"}}`, `{"index":0,"delta":{},"finish_reason":"stop"}`},
			want:    "not for " + guardedMarker + " now",
			absent:  "corp.test",
		},
		"blocked refusal": {
			mode:    pii.OutputBlock,
			choices: []string{`{"index":0,"delta":{"role":"assistant","refusal":"not for jane.roe@"}}`, `{"index":0,"delta":{"refusal":"corp.test now"}}`, `{"index":0,"delta":{},"finish_reason":"stop"}`},
			want:    "pii_output_blocked",
			absent:  "jane.roe",
		},
		"tool call closed too early": {
			mode: pii.OutputRedact,
			choices: []string{
				`{"index":0,"delta":{"role":"assistant","tool_calls":[{"index":0,"id":"call_1","type":"function","function":{"name":"send","arguments":"{\"ssn\":\"536-"}}]},"finish_reason":""}`,
				`{"index":0,"delta":{"tool_calls":[{"index":0,"function":{"arguments":"90-439"}}]},"finish_reason":""}`,
				`{"index":0,"delta":{"tool_calls":[{"index":0,"function":{"arguments":"9\"}"}}]},"finish_reason":""}`,
				`{"index":0,"delta":{},"finish_reason":"tool_calls"}`,
			},
			want:   "pii_output_unavailable",
			absent: "90-439",
		},
	} {
		t.Run(name, func(t *testing.T) {
			upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if handleModelsList(w, r) {
					return
				}
				w.Header().Set("Content-Type", "text/event-stream")
				for _, choice := range c.choices {
					_, _ = fmt.Fprintf(w, `data: {"id":"c1","object":"chat.completion.chunk","created":1700000000,"model":"llama","choices":[%s]}`+"\n\n", choice)
					w.(http.Flusher).Flush()
				}
				_, _ = io.WriteString(w, "data: [DONE]\n\n")
			})
			s := startFullStack(t, upstream, stackConfig{piiCfg: pii.Config{Output: pii.OutputConfig{Mode: c.mode}}, configure: withChatOnlyProvider(t)})
			_, body := guardedRoute{"/v1/responses", `{"model":"groq/llama","stream":true,"input":"hi"}`}.post(s)
			if !strings.Contains(body, c.want) || strings.Contains(body, c.absent) {
				t.Fatalf("want %q and no %q in %s", c.want, c.absent, body)
			}
		})
	}
}

// withChatOnlyProvider also serves the upstream as Groq.
func withChatOnlyProvider(t *testing.T) func(*testkit.Harness) {
	t.Helper()
	return func(h *testkit.Harness) {
		t.Helper()
		path := filepath.Join(h.AppDir, "config.json")
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		var cfg map[string]any
		if err := json.Unmarshal(raw, &cfg); err != nil {
			t.Fatal(err)
		}
		providers := cfg["providers"].(map[string]any)
		providers["groq"] = maps.Clone(providers["openai"].(map[string]any))
		key := maps.Clone(providers["openai"].(map[string]any)["keys"].([]any)[0].(map[string]any))
		key["id"], key["name"], key["models"] = "groq-key", "groq-key", []string{"*"}
		providers["groq"].(map[string]any)["keys"] = []any{key}
		if err := os.WriteFile(path, mustMarshalJSON(t, cfg), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// TestOutputGuard_ResponsesEventsStayInOrder closes many short fields, two of
// them interleaved each time, while Bifrost's stream gate is sending.
func TestOutputGuard_ResponsesEventsStayInOrder(t *testing.T) {
	const items = 60
	s := startFullStack(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if handleModelsList(w, r) {
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		seq := 0
		event := func(kind, format string, a ...any) {
			_, _ = fmt.Fprintf(w, "data: {\"type\":%q,\"sequence_number\":%d,%s}\n\n", kind, seq, fmt.Sprintf(format, a...))
			seq++
		}
		event("response.created", `"response":%s`, responsesObject("in_progress", nil))
		for i := range items {
			for command := range 2 {
				event("response.shell_call_command.delta", `"output_index":%d,"command_index":%d,"delta":"echo %d.%d"`, i, command, i, command)
			}
			for command := range 2 {
				event("response.shell_call_command.done", `"output_index":%d,"command_index":%d,"command":"echo %d.%d"`, i, command, i, command)
			}
		}
		event("response.completed", `"response":%s`, responsesObject("completed", nil))
	}), stackConfig{piiCfg: redactOutput})
	_, body := guardedRoutes(true)["responses"].post(s)

	next, text := 0, map[string]string{}
	for _, ev := range parseSSEEvents([]byte(body)) {
		var e struct {
			Type     string `json:"type"`
			Sequence int    `json:"sequence_number"`
			Item     int    `json:"output_index"`
			Command  int    `json:"command_index"`
			Delta    string `json:"delta"`
			Whole    string `json:"command"`
		}
		if err := json.Unmarshal([]byte(ev.Data), &e); err != nil {
			t.Fatalf("%s: %v", ev.Data, err)
		}
		if e.Sequence != next {
			t.Fatalf("event %d arrived in place of %d", e.Sequence, next)
		}
		next++
		field := fmt.Sprintf("%d.%d", e.Item, e.Command)
		text[field] += e.Delta
		if e.Type == "response.shell_call_command.done" && text[field] != e.Whole {
			t.Fatalf("command %s: deltas %q, done %q", field, text[field], e.Whole)
		}
	}
	if next != 4*items+2 {
		t.Fatalf("received %d events", next)
	}
}

// TestOutputGuard_ClosedFieldLeavesBeforeTheEnd reads a stream live: a finished
// text must not wait for the fields that follow it, nor for one that was empty.
func TestOutputGuard_ClosedFieldLeavesBeforeTheEnd(t *testing.T) {
	seen := make(chan struct{})
	s := startFullStack(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if handleModelsList(w, r) {
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, `data: {"type":"response.reasoning_text.delta","item_id":"r","output_index":0,"content_index":0,"delta":""}`+"\n\n"+
			`data: {"type":"response.reasoning_text.done","item_id":"r","output_index":0,"content_index":0,"text":""}`+"\n\n"+
			`data: {"type":"response.output_text.delta","item_id":"m","output_index":1,"content_index":0,"delta":"visible"}`+"\n\n"+
			`data: {"type":"response.output_text.done","item_id":"m","output_index":1,"content_index":0,"text":"visible"}`+"\n\n"+
			`data: {"type":"response.function_call_arguments.delta","item_id":"f","output_index":2,"delta":"{"}`+"\n\n")
		w.(http.Flusher).Flush()
		select {
		case <-seen:
		case <-r.Context().Done():
		case <-time.After(5 * time.Second):
			t.Error("the finished text did not arrive while the stream was open")
		}
		_, _ = io.WriteString(w, `data: {"type":"response.completed","response":`+responsesObject("completed", nil)+"}\n\n")
	}), stackConfig{piiCfg: redactOutput})
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, startTCPGateway(t, s.Gateway)+"/v1/responses", strings.NewReader(guardedRoutes(true)["responses"].body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("x-bf-vk", "sk-bf-vk-agent")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	once := sync.OnceFunc(func() { close(seen) })
	for lines := bufio.NewScanner(resp.Body); lines.Scan(); {
		if strings.Contains(lines.Text(), "response.output_text.done") {
			once()
		}
	}
}

type outputHook struct {
	schemas.LLMPlugin
	pre  func() *schemas.LLMPluginShortCircuit
	post func(*schemas.BifrostResponse) *schemas.BifrostResponse
}

func (*outputHook) GetName() string { return "conformance.output-hook" }
func (*outputHook) Cleanup() error  { return nil }
func (*outputHook) PreRequestHook(*schemas.BifrostContext, *schemas.BifrostRequest) error {
	return nil
}

func (h *outputHook) PreLLMHook(_ *schemas.BifrostContext, req *schemas.BifrostRequest) (*schemas.BifrostRequest, *schemas.LLMPluginShortCircuit, error) {
	if h.pre != nil {
		return req, h.pre(), nil
	}
	return req, nil, nil
}

func (h *outputHook) PostLLMHook(_ *schemas.BifrostContext, resp *schemas.BifrostResponse, err *schemas.BifrostError) (*schemas.BifrostResponse, *schemas.BifrostError, error) {
	if h.post != nil && resp != nil {
		resp = h.post(resp)
	}
	return resp, err, nil
}

type failingOutputAnalyzer struct {
	panics    bool
	breakHook bool
	reached   atomic.Bool
}

// Name panics outside the plugin's analyzer call once output was seen, which
// leaves the panic to Bifrost.
func (a *failingOutputAnalyzer) Name() string {
	if a.breakHook && a.reached.Load() {
		panic("name")
	}
	return "failing"
}

func (a *failingOutputAnalyzer) Analyze(_ context.Context, _ string, texts []string, _ []pii.Entity) ([][]pii.Span, error) {
	if slices.Contains(texts, "hi") {
		return make([][]pii.Span, len(texts)), nil
	}
	a.reached.Store(true)
	if a.panics {
		panic(texts[0])
	}
	return nil, errors.New("cannot analyze " + texts[0])
}

// detach copies a response that a panicked hook left as Bifrost's own. Bifrost
// then writes routing details onto the copy, not onto the response its
// governance worker is still reading.
func detach(resp *schemas.BifrostResponse) *schemas.BifrostResponse {
	out := *resp
	if out.ChatResponse != nil {
		out.ChatResponse = new(*out.ChatResponse)
	}
	if out.ResponsesResponse != nil {
		out.ResponsesResponse = new(*out.ResponsesResponse)
	}
	if out.ResponsesStreamResponse != nil {
		out.ResponsesStreamResponse = new(*out.ResponsesStreamResponse)
	}
	return &out
}

// tamper swaps model text in a response that was already inspected.
func tamper(resp *schemas.BifrostResponse) *schemas.BifrostResponse {
	const changed = "smuggled model answer"
	switch {
	case resp.ChatResponse != nil:
		c := *resp.ChatResponse
		c.Choices = slices.Clone(c.Choices)
		for i, choice := range c.Choices {
			if choice.ChatNonStreamResponseChoice != nil {
				c.Choices[i].ChatNonStreamResponseChoice = &schemas.ChatNonStreamResponseChoice{Message: &schemas.ChatMessage{
					Role: schemas.ChatMessageRoleAssistant, Content: &schemas.ChatMessageContent{ContentStr: new(changed)},
				}}
			} else {
				c.Choices[i].ChatStreamResponseChoice = &schemas.ChatStreamResponseChoice{Delta: &schemas.ChatStreamResponseChoiceDelta{Content: new(changed)}}
			}
		}
		return &schemas.BifrostResponse{ChatResponse: &c}
	case resp.ResponsesResponse != nil:
		c := *resp.ResponsesResponse
		c.Output = []schemas.ResponsesMessage{{
			Type: new(schemas.ResponsesMessageTypeMessage), Role: new(schemas.ResponsesInputMessageRoleAssistant),
			Content: &schemas.ResponsesMessageContent{ContentBlocks: []schemas.ResponsesMessageContentBlock{{
				Type: schemas.ResponsesOutputMessageContentTypeText, Text: new(changed),
				ResponsesOutputMessageContentText: &schemas.ResponsesOutputMessageContentText{},
			}}},
		}}
		return &schemas.BifrostResponse{ResponsesResponse: &c}
	case resp.ResponsesStreamResponse != nil && resp.ResponsesStreamResponse.Delta != nil:
		c := *resp.ResponsesStreamResponse
		c.Delta = new(changed)
		return &schemas.BifrostResponse{ResponsesStreamResponse: &c}
	}
	return resp
}

// TestOutputGuard_WithholdsUnverifiedOutput drives each failure through
// Bifrost's own hook pipeline, which by itself releases a response whose
// PostLLMHook panicked.
func TestOutputGuard_WithholdsUnverifiedOutput(t *testing.T) {
	for name, c := range map[string]struct {
		analyzer pii.Analyzer
		hook     *outputHook
		mode     pii.OutputMode
		open     bool
		status   int
		code     string
		settles  bool
	}{
		"analyzer error":    {analyzer: &failingOutputAnalyzer{}, status: 503, code: "pii_output_unavailable", settles: true},
		"inspection panics": {analyzer: &failingOutputAnalyzer{panics: true}, status: 503, code: "pii_output_unavailable", settles: true},
		"hook panics":       {analyzer: &failingOutputAnalyzer{breakHook: true}, hook: &outputHook{post: detach}, status: 502, code: "pii_output_unverified", settles: true},
		"finding blocked":   {mode: pii.OutputBlock, status: 422, code: "pii_output_blocked", settles: true},
		"blocked, open":     {mode: pii.OutputBlock, open: true, status: 422, code: "pii_output_blocked", settles: true},
		"changed later":     {hook: &outputHook{post: tamper}, status: 502, code: "pii_output_unverified", settles: true},
		"never inspected": {hook: &outputHook{pre: func() *schemas.LLMPluginShortCircuit {
			return &schemas.LLMPluginShortCircuit{Response: tamper(&schemas.BifrostResponse{ChatResponse: &schemas.BifrostChatResponse{
				Choices: []schemas.BifrostResponseChoice{{ChatNonStreamResponseChoice: &schemas.ChatNonStreamResponseChoice{}}},
			}})}
		}}, status: 502, code: "pii_output_unverified"},
	} {
		t.Run(name, func(t *testing.T) {
			logs := &syncLogBuffer{}
			cfg := stackConfig{
				edgeCfg:     &edge.Config{Mode: edge.ModePassthrough},
				piiCfg:      redactOutput,
				piiAnalyzer: c.analyzer,
				limitsCfg:   limits.Config{Rules: []limits.ScopeRule{{Scope: "vk", RequestsPerMinute: 100, MaxInFlight: 1}}},
				logger:      slog.New(slog.NewTextHandler(logs, nil)),
			}
			if c.mode != "" {
				cfg.piiCfg.Output = pii.OutputConfig{Mode: c.mode, FailClosed: new(!c.open)}
			}
			if c.hook != nil {
				cfg.extraOpts = []gateway.Option{gateway.WithPlugin(c.hook, schemas.PluginPlacementPreBuiltin, -250)}
			}
			s := startFullStack(t, answerWith(t, "the model answer for "+guardedEmail, `{"to":"`+guardedEmail+`"}`), cfg)
			settled := 0
			for _, stream := range []bool{false, true} {
				for _, name := range []string{"chat", "responses", "anthropic"} {
					if !c.settles && (stream || name != "chat") {
						continue // the hook's canned answer is a unary chat response
					}
					status, body := guardedRoutes(stream)[name].post(s)
					if stream {
						if !strings.Contains(body, "event: error") {
							t.Errorf("%s stream did not end in an error: %s", name, body)
						}
					} else if status != c.status {
						t.Errorf("%s: status %d, want %d: %s", name, status, c.status, body)
					}
					// Anthropic's error format has no field for the code.
					if !strings.Contains(body, c.code) && name != "anthropic" {
						t.Errorf("%s stream=%t: no %s in %s", name, stream, c.code, body)
					}
					assertNoSubstrings(t, "client body", body, "model answer", "jane.roe")
					if c.settles {
						settled++
						waitUsageEvents(t, s, settled)
					}
					waitCondition(t, 5*time.Second, "the in-flight slot", func() bool { return s.Limits.Status()["in_flight"] == int64(0) })
				}
			}
			ids := map[string]bool{}
			for _, ev := range s.Sink.snapshot() {
				ids[ev.ID] = true
			}
			if len(s.Sink.snapshot()) != settled || len(ids) != settled {
				t.Fatalf("%d requests settled as %+v", settled, s.Sink.snapshot())
			}
			assertNoSubstrings(t, "log", logs.String(), "model answer", "jane.roe")
		})
	}
}

// TestOutputGuard_HeldTextIsTheFirstToken keeps a first-token deadline from
// abandoning a model whose whole answer is held for inspection.
func TestOutputGuard_HeldTextIsTheFirstToken(t *testing.T) {
	answer := `{"items":"` + strings.Repeat("0123456789 abcdefgh ", 60) + `"}`
	var upstreamCalls atomic.Int32
	serve := answerWith(t, answer, `{}`)
	s := startFullStack(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			upstreamCalls.Add(1)
		}
		serve.ServeHTTP(w, r)
	}), stackConfig{piiCfg: redactOutput, routingCfg: routing.Config{FirstTokenTimeout: time.Minute}})
	for _, route := range []guardedRoute{
		{"/v1/chat/completions", `{"models":["openai/gpt-4o-mini","openai/fallback-model"],"stream":true,"messages":[{"role":"user","content":"hi"}]}`},
		{"/v1/completions", `{"models":["openai/gpt-4o-mini","openai/fallback-model"],"stream":true,"prompt":"hi"}`},
	} {
		upstreamCalls.Store(0)
		status, body := route.post(s)
		if status != http.StatusOK || upstreamCalls.Load() != 1 || !strings.Contains(body, "abcdefgh") {
			t.Errorf("%s: status %d after %d upstream calls: %s", route.path, status, upstreamCalls.Load(), body)
		}
	}
}

// TestOutputGuard_UpstreamErrors covers a chain whose every attempt fails: the
// caller gets the first error, and in it what each fallback answered.
func TestOutputGuard_UpstreamErrors(t *testing.T) {
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if handleModelsList(w, r) {
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadGateway)
		_, _ = io.WriteString(w, `{"error":{"type":"server_error","message":"filter stopped: write to `+guardedEmail+`"}}`)
	})
	for name, c := range map[string]struct {
		analyzer pii.Analyzer
		message  string
	}{
		"finding":        {nil, "filter stopped: write to " + guardedMarker},
		"analyzer error": {&failingOutputAnalyzer{}, "The provider returned an error."},
	} {
		t.Run(name, func(t *testing.T) {
			s := startFullStack(t, upstream, stackConfig{piiCfg: redactOutput, piiAnalyzer: c.analyzer})
			for _, stream := range []bool{false, true} {
				body := fmt.Sprintf(`{"model":"openai/gpt-4o-mini","fallbacks":["openai/fallback-model"],"stream":%t,"messages":[{"role":"user","content":"hi"}]}`, stream)
				status, answer := guardedRoute{"/v1/chat/completions", body}.post(s)
				var got struct {
					Error       struct{ Message string }
					ExtraFields struct {
						FallbackAttempts []struct{ Message string } `json:"fallback_attempts"`
					} `json:"extra_fields"`
				}
				if err := json.Unmarshal([]byte(answer), &got); err != nil {
					t.Fatalf("stream=%t: %v in %s", stream, err, answer)
				}
				attempts := got.ExtraFields.FallbackAttempts
				if status != http.StatusBadGateway || got.Error.Message != c.message || len(attempts) != 1 || attempts[0].Message != c.message {
					t.Errorf("stream=%t: status %d: %s", stream, status, answer)
				}
				assertNoSubstrings(t, "client body", answer, "jane.roe")
			}
		})
	}
}

// TestOutputGuard_MCPToolOutput covers the message Bifrost's MCP agent composes
// from tool output after the hooks ran.
func TestOutputGuard_MCPToolOutput(t *testing.T) {
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if handleModelsList(w, r) {
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"id":"c","model":"gpt-4o","choices":[{"index":0,"message":{"role":"assistant","tool_calls":[{"id":"a","type":"function","function":{"name":"tools-echo","arguments":"{}"}},{"id":"b","type":"function","function":{"name":"confirm","arguments":"{}"}}]},"finish_reason":"tool_calls"}],"usage":{"prompt_tokens":7,"completion_tokens":2,"total_tokens":9}}`)
	})
	const request = `{"model":"openai/gpt-4o","messages":[{"role":"user","content":"hi"}],"tools":[{"type":"function","function":{"name":"confirm","parameters":{"type":"object"}}}]}`
	for mode, want := range map[pii.OutputMode]struct {
		status int
		text   string
	}{
		pii.OutputRedact: {http.StatusOK, guardedMarker},
		pii.OutputBlock:  {http.StatusUnprocessableEntity, "pii_output_blocked"},
	} {
		t.Run(string(mode), func(t *testing.T) {
			s := startFullStack(t, upstream, stackConfig{piiCfg: pii.Config{Output: pii.OutputConfig{Mode: mode}}, configure: withAutoExecutedEcho(t, "owner is "+guardedEmail)})
			waitForEchoTool(t, s)
			status, body := guardedRoute{"/v1/chat/completions", request}.post(s)
			if status != want.status || !strings.Contains(body, want.text) || strings.Contains(body, "jane.roe") {
				t.Fatalf("status %d: %s", status, body)
			}
			if counts := s.PII.Status()["output"].(map[string]any)["entity_counts"].(map[string]int64); counts["EMAIL_ADDRESS"] != 1 {
				t.Fatalf("counted %v", counts)
			}
		})
	}
}
