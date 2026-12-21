package conformance_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"mime"
	"net/http"
	"sync"
	"testing"

	anthropic "github.com/anthropics/anthropic-sdk-go/v2"
	anthropicoption "github.com/anthropics/anthropic-sdk-go/v2/option"
	"github.com/getkin/kin-openapi/openapi3"
	"github.com/getkin/kin-openapi/openapi3filter"
	"github.com/getkin/kin-openapi/routers"
	"github.com/getkin/kin-openapi/routers/legacy"
	"github.com/openai/openai-go/v3"
	"github.com/openai/openai-go/v3/option"
	"github.com/openai/openai-go/v3/packages/respjson"
)

var publicContract = sync.OnceValues(func() (routers.Router, error) {
	doc, err := openapi3.NewLoader().LoadFromFile("../../openapi/o2router-public.yaml")
	if err != nil {
		return nil, err
	}
	if err := doc.Validate(context.Background()); err != nil {
		return nil, err
	}
	// The only server is "/", the gateway's own origin, which the router cannot
	// match against an absolute request URL, so routes match on path alone.
	doc.Servers = nil
	return legacy.NewRouter(doc)
})

// sdkClients drives the gateway through the official OpenAI and Anthropic SDKs
// over a real listener, as callers do.
type sdkClients struct {
	OpenAI    openai.Client
	Anthropic anthropic.Client

	mu         sync.Mutex
	lastStream *bytes.Buffer
}

func newSDKClients(t *testing.T, s *stackHarness, vk string) *sdkClients {
	t.Helper()
	router, err := publicContract()
	if err != nil {
		t.Fatalf("load openapi/o2router-public.yaml: %v", err)
	}
	base := startTCPGateway(t, s.Gateway)
	c := &sdkClients{}
	mw := func(req *http.Request, next func(*http.Request) (*http.Response, error)) (*http.Response, error) {
		resp, err := next(req)
		if err != nil {
			return resp, err
		}
		if mt, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type")); mt == "text/event-stream" {
			buf := &bytes.Buffer{}
			c.mu.Lock()
			c.lastStream = buf
			c.mu.Unlock()
			resp.Body = struct {
				io.Reader
				io.Closer
			}{io.TeeReader(resp.Body, buf), resp.Body}
			return resp, nil
		}
		body, err := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if err != nil {
			return nil, err
		}
		resp.Body = io.NopCloser(bytes.NewReader(body))
		checkContract(t, router, req, resp, body)
		return resp, nil
	}
	// Retries would replay requests the upstream fixtures count.
	c.OpenAI = openai.NewClient(
		option.WithBaseURL(base+"/v1/"),
		option.WithAPIKey("unused"),
		option.WithHeader("x-bf-vk", vk),
		option.WithMaxRetries(0),
		option.WithMiddleware(mw),
	)
	c.Anthropic = anthropic.NewClient(
		anthropicoption.WithoutEnvironmentDefaults(),
		anthropicoption.WithBaseURL(base+"/anthropic/"),
		anthropicoption.WithAPIKey("unused"),
		anthropicoption.WithHeader("x-bf-vk", vk),
		anthropicoption.WithMaxRetries(0),
		anthropicoption.WithMiddleware(mw),
	)
	return c
}

// checkContract fails the test when a non-streaming response does not match the
// published contract, so openapi/o2router-public.yaml cannot drift from the gateway.
func checkContract(t *testing.T, router routers.Router, req *http.Request, resp *http.Response, body []byte) {
	t.Helper()
	route, params, err := router.FindRoute(req)
	if err != nil {
		t.Errorf("%s %s is not in the public contract: %v", req.Method, req.URL.Path, err)
		return
	}
	in := &openapi3filter.ResponseValidationInput{
		RequestValidationInput: &openapi3filter.RequestValidationInput{Request: req, PathParams: params, Route: route},
		Status:                 resp.StatusCode,
		Header:                 resp.Header,
		Options:                &openapi3filter.Options{IncludeResponseStatus: true, MultiError: true},
	}
	in.SetBodyBytes(body)
	if err := openapi3filter.ValidateResponse(req.Context(), in); err != nil {
		t.Errorf("%s %s %d does not match the public contract: %v\nbody: %s", req.Method, req.URL.Path, resp.StatusCode, err, truncateText(string(body), 400))
	}
}

// streamEvents returns the raw events of the last streamed response, for the
// framing the SDKs consume silently.
func (c *sdkClients) streamEvents(t *testing.T) []sseEvent {
	t.Helper()
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.lastStream == nil {
		t.Fatal("no event stream was received")
	}
	return parseSSEEvents(c.lastStream.Bytes())
}

// streamChat runs a streaming chat completion, checks it ends with data: [DONE]
// as OpenAI clients other than this SDK require, and returns the accumulated
// completion and the chunks.
func (c *sdkClients) streamChat(t *testing.T, params openai.ChatCompletionNewParams) (openai.ChatCompletion, []openai.ChatCompletionChunk) {
	t.Helper()
	params.StreamOptions.IncludeUsage = openai.Bool(true)
	stream := c.OpenAI.Chat.Completions.NewStreaming(t.Context(), params)
	var acc openai.ChatCompletionAccumulator
	var chunks []openai.ChatCompletionChunk
	for stream.Next() {
		chunk := stream.Current()
		if !acc.AddChunk(chunk) {
			t.Fatalf("chat stream chunk rejected by the accumulator: %s", chunk.RawJSON())
		}
		chunks = append(chunks, chunk)
	}
	if err := stream.Err(); err != nil {
		t.Fatalf("chat stream: %v", err)
	}
	if events := c.streamEvents(t); len(events) == 0 || events[len(events)-1].Data != "[DONE]" {
		t.Fatalf("chat stream must end with data: [DONE], got %+v", events)
	}
	return acc.ChatCompletion, chunks
}

// assertNoDone checks a Responses or Messages stream, whose terminal frame is
// a typed event, never sends the chat [DONE] marker.
func (c *sdkClients) assertNoDone(t *testing.T) {
	t.Helper()
	for _, ev := range c.streamEvents(t) {
		if ev.Data == "[DONE]" {
			t.Fatal("this stream must not emit the chat [DONE] marker")
		}
	}
}

// extraText returns the first of keys present as a JSON string among fields the
// SDK does not type, such as the reasoning_content that vLLM-style upstreams send.
func extraText(t *testing.T, fields map[string]respjson.Field, keys ...string) string {
	t.Helper()
	for _, k := range keys {
		raw := fields[k].Raw()
		if raw == "" || raw == respjson.Null {
			continue
		}
		var s string
		if err := json.Unmarshal([]byte(raw), &s); err != nil {
			t.Fatalf("%s is not a JSON string: %s", k, raw)
		}
		return s
	}
	return ""
}
