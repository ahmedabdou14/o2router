package conformance_test

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"math"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/maximhq/bifrost/core/schemas"

	"github.com/ahmedabdou14/o2router/gateway"
	"github.com/ahmedabdou14/o2router/internal/websearchctx"
	"github.com/ahmedabdou14/o2router/plugin"
	"github.com/ahmedabdou14/o2router/plugins/cachesalt"
	"github.com/ahmedabdou14/o2router/plugins/pii"
	"github.com/ahmedabdou14/o2router/plugins/routing"
	"github.com/ahmedabdou14/o2router/plugins/usage"
	"github.com/ahmedabdou14/o2router/plugins/websearch"
	"github.com/ahmedabdou14/o2router/testkit"
)

func waitForUsageEvent(t *testing.T, u *usage.Plugin, sink *captureSink) usage.Event {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	if events, ok := sink.waitEvent(ctx); ok {
		return events[len(events)-1]
	}
	_ = u.Cleanup()
	if events := sink.snapshot(); len(events) > 0 {
		return events[len(events)-1]
	}
	t.Fatal("timed out waiting for settled usage event")
	return usage.Event{}
}

func TestWebSearchCitationsGatewayChatUnaryAndStream(t *testing.T) {
	var turn atomic.Int32
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if handleModelsList(w, r) {
			return
		}
		raw := mustReadBody(t, r)
		var req map[string]any
		_ = json.Unmarshal(raw, &req)
		isStream, _ := req["stream"].(bool)

		hasToolMsg := false
		if msgs, _ := req["messages"].([]any); len(msgs) > 0 {
			for _, m := range msgs {
				if mm, _ := m.(map[string]any); mm["role"] == "tool" {
					hasToolMsg = true
				}
			}
		}
		turn.Add(1)

		if isStream {
			w.Header().Set("Content-Type", "text/event-stream")
			if !hasToolMsg {
				_, _ = io.WriteString(w, "data: {\"id\":\"chatcmpl-s1\",\"object\":\"chat.completion.chunk\",\"created\":1700000000,\"model\":\"gpt-4o-mini\",\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\",\"tool_calls\":[{\"index\":0,\"id\":\"call_s1\",\"type\":\"function\",\"function\":{\"name\":\"o2_web_search\",\"arguments\":\"{\\\"query\\\":\\\"go releases\\\"}\"}}]},\"finish_reason\":null}]}\n\n")
				_, _ = io.WriteString(w, "data: {\"id\":\"chatcmpl-s1\",\"object\":\"chat.completion.chunk\",\"created\":1700000000,\"model\":\"gpt-4o-mini\",\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"tool_calls\"}]}\n\n")
				_, _ = io.WriteString(w, "data: [DONE]\n\n")
				return
			}
			_, _ = io.WriteString(w, "data: {\"id\":\"chatcmpl-s2\",\"object\":\"chat.completion.chunk\",\"created\":1700000000,\"model\":\"gpt-4o-mini\",\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\",\"content\":\"Café 🚀 see [Go \"},\"finish_reason\":null}]}\n\n")
			_, _ = io.WriteString(w, "data: {\"id\":\"chatcmpl-s2\",\"object\":\"chat.completion.chunk\",\"created\":1700000000,\"model\":\"gpt-4o-mini\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"Releases](https://go.dev/doc/devel/release)\"},\"finish_reason\":null}]}\n\n")
			_, _ = io.WriteString(w, "data: {\"id\":\"chatcmpl-s2\",\"object\":\"chat.completion.chunk\",\"created\":1700000000,\"model\":\"gpt-4o-mini\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\" and [Fake](https://evil.test/x).\"},\"finish_reason\":null}]}\n\n")
			_, _ = io.WriteString(w, "data: {\"id\":\"chatcmpl-s2\",\"object\":\"chat.completion.chunk\",\"created\":1700000000,\"model\":\"gpt-4o-mini\",\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"stop\"}],\"usage\":{\"prompt_tokens\":30,\"completion_tokens\":14,\"total_tokens\":44}}\n\n")
			_, _ = io.WriteString(w, "data: [DONE]\n\n")
			return
		}

		w.Header().Set("Content-Type", "application/json")
		if !hasToolMsg {
			_, _ = io.WriteString(w, `{"id":"chatcmpl-u1","object":"chat.completion","created":1700000000,"model":"gpt-4o-mini","choices":[{"index":0,"message":{"role":"assistant","tool_calls":[{"id":"call_u1","type":"function","function":{"name":"o2_web_search","arguments":"{\"query\":\"go releases\"}"}}]},"finish_reason":"tool_calls"}],"usage":{"prompt_tokens":15,"completion_tokens":8,"total_tokens":23}}`)
			return
		}
		_, _ = io.WriteString(w, `{"id":"chatcmpl-u2","object":"chat.completion","created":1700000000,"model":"gpt-4o-mini","choices":[{"index":0,"message":{"role":"assistant","content":"Café 🚀 check [Go Releases](https://go.dev/doc/devel/release) and [Fake](https://hallucinated.evil/x)."},"finish_reason":"stop"}],"usage":{"prompt_tokens":35,"completion_tokens":16,"total_tokens":51}}`)
	})

	wsCfg := websearch.Config{
		Enabled: true,
		SearchProviders: map[string]websearch.ProviderConfig{
			"sdk1": {Type: "sdk", VPCSafe: true},
		},
		Mode:         websearch.ModeGatewayOnly,
		DefaultChain: []string{"sdk1"},
	}
	wsOpts := []websearch.Option{
		websearch.WithBackend("sdk1", &funcSearchBackend{
			name: "sdk1",
			fn: func(context.Context, websearch.SearchRequest) (websearch.SearchResponse, error) {
				return websearch.SearchResponse{
					Provider: "sdk1",
					Results: []websearch.SearchResult{
						{Title: "Go Releases", URL: "https://go.dev/doc/devel/release", Snippet: "Go 1.26 released"},
					},
				}, nil
			},
		}),
	}

	gw, _, usagePlugin, sink, _ := startWebSearchSQLiteStack(t, upstream, wsCfg, wsOpts, nil)
	h := &testkit.Harness{Gateway: gw}

	t.Run("chat_unary_grounded_citations_and_usage_metering", func(t *testing.T) {
		resp := h.Do(http.MethodPost, "/v1/chat/completions", map[string]string{
			"Content-Type": "application/json",
		}, mustMarshalJSON(t, map[string]any{
			"model":              "openai/gpt-4o-mini",
			"messages":           []map[string]any{{"role": "user", "content": "Latest Go release?"}},
			"web_search_options": map[string]any{},
		}))
		if resp.StatusCode() != http.StatusOK {
			t.Fatalf("status=%d body=%s", resp.StatusCode(), string(resp.Body()))
		}
		if got := string(resp.Header.Peek(websearchctx.HeaderMode)); got != "gateway" {
			t.Fatalf("mode header = %q, want gateway", got)
		}

		var body struct {
			Choices []struct {
				Message struct {
					Content     string `json:"content"`
					Annotations []struct {
						Type        string `json:"type"`
						URLCitation struct {
							StartIndex int    `json:"start_index"`
							EndIndex   int    `json:"end_index"`
							Title      string `json:"title"`
							URL        string `json:"url"`
						} `json:"url_citation"`
					} `json:"annotations"`
				} `json:"message"`
			} `json:"choices"`
		}
		if err := json.Unmarshal(resp.Body(), &body); err != nil {
			t.Fatalf("decode chat unary: %v (%s)", err, string(resp.Body()))
		}
		if len(body.Choices) != 1 || len(body.Choices[0].Message.Annotations) != 1 {
			t.Fatalf("expected 1 grounded annotation, got %s", string(resp.Body()))
		}
		msg := body.Choices[0].Message
		ann := msg.Annotations[0]
		if ann.Type != "url_citation" || ann.URLCitation.URL != "https://go.dev/doc/devel/release" || ann.URLCitation.Title != "Go Releases" {
			t.Fatalf("unexpected annotation: %+v", ann)
		}
		wantSlice := "[Go Releases](https://go.dev/doc/devel/release)"
		if got := msg.Content[ann.URLCitation.StartIndex:ann.URLCitation.EndIndex]; got != wantSlice {
			t.Fatalf("chat unary citation bytes [%d:%d] = %q, want %q", ann.URLCitation.StartIndex, ann.URLCitation.EndIndex, got, wantSlice)
		}

		ev := waitForUsageEvent(t, usagePlugin, sink)
		if ev.WebSearchCalls != 1 {
			t.Fatalf("settled usage event WebSearchCalls = %d, want 1", ev.WebSearchCalls)
		}
	})

	t.Run("chat_stream_grounded_delta_annotations", func(t *testing.T) {
		resp := h.Do(http.MethodPost, "/v1/chat/completions", map[string]string{
			"Content-Type": "application/json",
		}, mustMarshalJSON(t, map[string]any{
			"model":              "openai/gpt-4o-mini",
			"stream":             true,
			"messages":           []map[string]any{{"role": "user", "content": "Stream Go release?"}},
			"web_search_options": map[string]any{},
		}))
		if resp.StatusCode() != http.StatusOK {
			t.Fatalf("stream status=%d body=%s", resp.StatusCode(), string(resp.Body()))
		}

		var content strings.Builder
		type annObj struct {
			Type        string `json:"type"`
			URLCitation struct {
				StartIndex int    `json:"start_index"`
				EndIndex   int    `json:"end_index"`
				Title      string `json:"title"`
				URL        string `json:"url"`
			} `json:"url_citation"`
		}
		var allAnns []annObj
		scanner := bufio.NewScanner(strings.NewReader(string(resp.Body())))
		for scanner.Scan() {
			line := strings.TrimSpace(scanner.Text())
			if !strings.HasPrefix(line, "data:") {
				continue
			}
			payload := strings.TrimSpace(strings.TrimPrefix(line, "data:"))
			if payload == "" || payload == "[DONE]" {
				continue
			}
			var chunk struct {
				Choices []struct {
					Delta struct {
						Content     string   `json:"content"`
						Annotations []annObj `json:"annotations"`
					} `json:"delta"`
				} `json:"choices"`
			}
			if err := json.Unmarshal([]byte(payload), &chunk); err != nil {
				continue
			}
			for _, ch := range chunk.Choices {
				content.WriteString(ch.Delta.Content)
				allAnns = append(allAnns, ch.Delta.Annotations...)
			}
		}
		full := content.String()
		if len(allAnns) != 1 {
			t.Fatalf("expected 1 streamed delta annotation, got %d (%+v), raw=%s", len(allAnns), allAnns, string(resp.Body()))
		}
		wantSlice := "[Go Releases](https://go.dev/doc/devel/release)"
		a := allAnns[0].URLCitation
		if a.URL != "https://go.dev/doc/devel/release" || full[a.StartIndex:a.EndIndex] != wantSlice {
			t.Fatalf("streamed citation [%d:%d] = %q, want %q (full=%q)", a.StartIndex, a.EndIndex, full[a.StartIndex:a.EndIndex], wantSlice, full)
		}
	})

	t.Run("openrouter_web_search_remapped_end_to_end", func(t *testing.T) {
		resp := h.Do(http.MethodPost, "/v1/chat/completions", map[string]string{
			"Content-Type": "application/json",
		}, mustMarshalJSON(t, map[string]any{
			"model":    "openai/gpt-4o-mini",
			"messages": []map[string]any{{"role": "user", "content": "Check Go release"}},
			"tools":    []map[string]any{{"type": "openrouter:web_search"}},
		}))
		if resp.StatusCode() != http.StatusOK {
			t.Fatalf("openrouter:web_search status=%d body=%s", resp.StatusCode(), string(resp.Body()))
		}
		if got := string(resp.Header.Peek(websearchctx.HeaderMode)); got != "gateway" {
			t.Fatalf("openrouter:web_search mode header = %q, want gateway", got)
		}
		if !strings.Contains(string(resp.Body()), `"url_citation"`) {
			t.Fatalf("expected url_citation in openrouter:web_search response, got %s", string(resp.Body()))
		}
	})
}

func TestWebSearchCitationsGatewayResponsesAndAnthropicWire(t *testing.T) {
	var mu sync.Mutex
	var capturedReqs []websearch.SearchRequest

	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if handleModelsList(w, r) {
			return
		}
		raw := mustReadBody(t, r)
		var req map[string]any
		_ = json.Unmarshal(raw, &req)
		w.Header().Set("Content-Type", "application/json")

		// Check if Turn 2 (function_call_output present in Responses input).
		hasToolOutput := false
		if input, _ := req["input"].([]any); len(input) > 0 {
			for _, it := range input {
				if im, _ := it.(map[string]any); im["type"] == "function_call_output" {
					hasToolOutput = true
				}
			}
		}
		if !hasToolOutput {
			_, _ = io.WriteString(w, `{
				"id":"resp_t1","object":"response","model":"gpt-4o-mini","status":"completed",
				"output":[{"type":"function_call","id":"fc_1","call_id":"call_resp_1","name":"o2_web_search","arguments":"{\"query\":\"o2router docs\"}","status":"completed"}],
				"usage":{"input_tokens":12,"output_tokens":9,"total_tokens":21}
			}`)
			return
		}
		_, _ = io.WriteString(w, `{
			"id":"resp_t2","object":"response","model":"gpt-4o-mini","status":"completed",
			"output":[{"type":"message","id":"msg_1","role":"assistant","status":"completed","content":[{"type":"output_text","text":"See [Docs](https://docs.example.com/a) for setup."}]}],
			"usage":{"input_tokens":28,"output_tokens":14,"total_tokens":42}
		}`)
	})

	wsCfg := websearch.Config{
		Enabled:    true,
		MaxResults: 10,
		SearchProviders: map[string]websearch.ProviderConfig{
			"sdk1": {Type: "sdk", VPCSafe: true},
		},
		Mode:           websearch.ModeGatewayOnly,
		DefaultChain:   []string{"sdk1"},
		AllowedDomains: []string{"docs.example.com", "blog.example.com"},
	}
	wsOpts := []websearch.Option{
		websearch.WithBackend("sdk1", &funcSearchBackend{
			name: "sdk1",
			fn: func(_ context.Context, req websearch.SearchRequest) (websearch.SearchResponse, error) {
				mu.Lock()
				capturedReqs = append(capturedReqs, req)
				mu.Unlock()
				return websearch.SearchResponse{
					Provider: "sdk1",
					Results: []websearch.SearchResult{
						{Title: "Setup Docs", URL: "https://docs.example.com/a", Snippet: "Setup guide", PublishedDate: "2026-02-01"},
						{Title: "Extra Ref", URL: "https://docs.example.com/b", Snippet: "Uncited ref"},
					},
				}, nil
			},
		}),
	}

	gw, _, _, _, _ := startWebSearchSQLiteStack(t, upstream, wsCfg, wsOpts, nil)
	h := &testkit.Harness{Gateway: gw}

	t.Run("responses_without_include_omits_sources_and_forwards_client_options", func(t *testing.T) {
		resp := h.Do(http.MethodPost, "/v1/responses", map[string]string{
			"Content-Type": "application/json",
		}, mustMarshalJSON(t, map[string]any{
			"model": "openai/gpt-4o-mini",
			"input": "How do I set up O2 Router?",
			"tools": []map[string]any{{
				"type":                "web_search",
				"search_context_size": "low",
				"user_location":       map[string]any{"type": "approximate", "country": "DE"},
				"filters":             map[string]any{"allowed_domains": []string{"docs.example.com"}},
			}},
		}))
		if resp.StatusCode() != http.StatusOK {
			t.Fatalf("status=%d body=%s", resp.StatusCode(), string(resp.Body()))
		}

		mu.Lock()
		if len(capturedReqs) == 0 {
			mu.Unlock()
			t.Fatal("expected search backend called")
		}
		lastReq := capturedReqs[len(capturedReqs)-1]
		mu.Unlock()
		if lastReq.MaxResults != 3 || lastReq.Country != "DE" || !slices.Equal(lastReq.AllowedDomains, []string{"docs.example.com"}) {
			t.Fatalf("backend received unexpected SearchRequest: %+v", lastReq)
		}

		var body struct {
			Output []struct {
				Type   string `json:"type"`
				Status string `json:"status"`
				Action *struct {
					Type    string `json:"type"`
					Query   string `json:"query"`
					Sources []struct {
						URL string `json:"url"`
					} `json:"sources"`
				} `json:"action"`
				Content []struct {
					Type        string `json:"type"`
					Text        string `json:"text"`
					Annotations []struct {
						Type       string `json:"type"`
						URL        string `json:"url"`
						Title      string `json:"title"`
						StartIndex int    `json:"start_index"`
						EndIndex   int    `json:"end_index"`
					} `json:"annotations"`
				} `json:"content"`
			} `json:"output"`
		}
		if err := json.Unmarshal(resp.Body(), &body); err != nil {
			t.Fatalf("decode responses: %v (%s)", err, string(resp.Body()))
		}
		if len(body.Output) != 2 || body.Output[0].Type != "web_search_call" || body.Output[0].Action == nil || body.Output[0].Action.Query != "o2router docs" {
			t.Fatalf("expected prepended web_search_call item, got %s", string(resp.Body()))
		}
		if len(body.Output[0].Action.Sources) != 0 {
			t.Fatalf("expected action.sources omitted without include, got %+v", body.Output[0].Action.Sources)
		}
		c := body.Output[1].Content[0]
		if len(c.Annotations) != 1 || c.Annotations[0].URL != "https://docs.example.com/a" ||
			c.Text[c.Annotations[0].StartIndex:c.Annotations[0].EndIndex] != "[Docs](https://docs.example.com/a)" {
			t.Fatalf("unexpected responses url_citation: %s", string(resp.Body()))
		}
	})

	t.Run("responses_with_include_web_search_sources", func(t *testing.T) {
		resp := h.Do(http.MethodPost, "/v1/responses", map[string]string{
			"Content-Type": "application/json",
		}, mustMarshalJSON(t, map[string]any{
			"model":   "openai/gpt-4o-mini",
			"input":   "Show all sources",
			"include": []string{"web_search_call.action.sources"},
			"tools":   []map[string]any{{"type": "web_search"}},
		}))
		if resp.StatusCode() != http.StatusOK {
			t.Fatalf("status=%d body=%s", resp.StatusCode(), string(resp.Body()))
		}
		var body struct {
			Output []struct {
				Type   string `json:"type"`
				Action *struct {
					Sources []struct {
						URL string `json:"url"`
					} `json:"sources"`
				} `json:"action"`
			} `json:"output"`
		}
		if err := json.Unmarshal(resp.Body(), &body); err != nil {
			t.Fatalf("decode responses include: %v", err)
		}
		if len(body.Output) < 1 || body.Output[0].Action == nil || len(body.Output[0].Action.Sources) != 2 {
			t.Fatalf("expected 2 sources with include, got %s", string(resp.Body()))
		}
	})

	t.Run("anthropic_messages_wire_receives_server_tool_use_result_and_citations", func(t *testing.T) {
		resp := h.Do(http.MethodPost, "/anthropic/v1/messages", map[string]string{
			"Content-Type":      "application/json",
			"anthropic-version": "2023-06-01",
		}, mustMarshalJSON(t, map[string]any{
			"model":      "openai/gpt-4o-mini",
			"max_tokens": 256,
			"messages":   []map[string]any{{"role": "user", "content": "Find setup docs"}},
			"tools": []map[string]any{{
				"type": "web_search_20250305",
				"name": "web_search",
			}},
		}))
		if resp.StatusCode() != http.StatusOK {
			t.Fatalf("anthropic /anthropic/v1/messages status=%d body=%s", resp.StatusCode(), string(resp.Body()))
		}
		raw := string(resp.Body())
		var msg struct {
			Content []struct {
				Type      string `json:"type"`
				Name      string `json:"name"`
				Text      string `json:"text"`
				Citations []struct {
					Type      string `json:"type"`
					URL       string `json:"url"`
					Title     string `json:"title"`
					CitedText string `json:"cited_text"`
				} `json:"citations"`
			} `json:"content"`
		}
		if err := json.Unmarshal(resp.Body(), &msg); err != nil {
			t.Fatalf("decode anthropic response: %v (%s)", err, raw)
		}
		var sawServerTool, sawToolResult, sawCitation bool
		for _, blk := range msg.Content {
			switch blk.Type {
			case "server_tool_use":
				if blk.Name == "web_search" {
					sawServerTool = true
				}
			case "web_search_tool_result":
				sawToolResult = true
			case "text":
				for _, c := range blk.Citations {
					if c.Type == "web_search_result_location" && c.URL == "https://docs.example.com/a" && c.CitedText == "[Docs](https://docs.example.com/a)" {
						sawCitation = true
					}
				}
			}
		}
		if !sawServerTool || !sawToolResult || !sawCitation {
			t.Fatalf("anthropic wire blocks incomplete (serverTool=%v toolResult=%v citation=%v): %s", sawServerTool, sawToolResult, sawCitation, raw)
		}
	})

	t.Run("gemini_generate_content_wire_receives_grounding_metadata", func(t *testing.T) {
		resp := h.Do(http.MethodPost, "/genai/v1beta/models/openai/gpt-4o-mini:generateContent", map[string]string{
			"Content-Type": "application/json",
		}, mustMarshalJSON(t, map[string]any{
			"contents": []map[string]any{{
				"role":  "user",
				"parts": []map[string]any{{"text": "Find setup docs"}},
			}},
			"tools": []map[string]any{{"googleSearch": map[string]any{}}},
		}))
		if resp.StatusCode() != http.StatusOK {
			t.Fatalf("gemini generateContent status=%d body=%s", resp.StatusCode(), string(resp.Body()))
		}
		raw := string(resp.Body())
		var body struct {
			Candidates []struct {
				GroundingMetadata *struct {
					WebSearchQueries []string `json:"webSearchQueries"`
					GroundingChunks  []struct {
						Web *struct {
							URI   string `json:"uri"`
							Title string `json:"title"`
						} `json:"web"`
					} `json:"groundingChunks"`
					GroundingSupports []struct {
						Segment *struct {
							StartIndex int    `json:"startIndex"`
							EndIndex   int    `json:"endIndex"`
							Text       string `json:"text"`
						} `json:"segment"`
						GroundingChunkIndices []int `json:"groundingChunkIndices"`
					} `json:"groundingSupports"`
				} `json:"groundingMetadata"`
			} `json:"candidates"`
		}
		if err := json.Unmarshal(resp.Body(), &body); err != nil {
			t.Fatalf("decode gemini response: %v (%s)", err, raw)
		}
		if len(body.Candidates) != 1 || body.Candidates[0].GroundingMetadata == nil {
			t.Fatalf("expected Gemini groundingMetadata, got %s", raw)
		}
		gm := body.Candidates[0].GroundingMetadata
		if !slices.Contains(gm.WebSearchQueries, "o2router docs") {
			t.Fatalf("missing webSearchQueries in Gemini groundingMetadata: %s", raw)
		}
		if len(gm.GroundingChunks) < 1 || gm.GroundingChunks[0].Web == nil || gm.GroundingChunks[0].Web.URI != "https://docs.example.com/a" {
			t.Fatalf("unexpected Gemini groundingChunks: %s", raw)
		}
		if len(gm.GroundingSupports) < 1 || gm.GroundingSupports[0].Segment == nil || gm.GroundingSupports[0].Segment.Text != "[Docs](https://docs.example.com/a)" {
			t.Fatalf("unexpected Gemini groundingSupports: %s", raw)
		}
	})
}

func TestWebSearchCitationsPIICompositionAndNativeDomainFiltering(t *testing.T) {
	t.Run("gateway_search_with_pii_mask_restore_and_output_redact_preserves_exact_offsets", func(t *testing.T) {
		var seenQuery atomic.Value
		upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if handleModelsList(w, r) {
				return
			}
			raw := mustReadBody(t, r)
			var req map[string]any
			_ = json.Unmarshal(raw, &req)
			w.Header().Set("Content-Type", "application/json")

			hasToolMsg := false
			if msgs, _ := req["messages"].([]any); len(msgs) > 0 {
				for _, m := range msgs {
					if mm, _ := m.(map[string]any); mm["role"] == "tool" {
						hasToolMsg = true
					}
				}
			}
			if !hasToolMsg {
				_, _ = io.WriteString(w, `{"id":"chatcmpl-p1","object":"chat.completion","created":1700000000,"model":"gpt-4o-mini","choices":[{"index":0,"message":{"role":"assistant","tool_calls":[{"id":"call_p1","type":"function","function":{"name":"o2_web_search","arguments":"{\"query\":\"profile <EMAIL_ADDRESS_1>\"}"}}]},"finish_reason":"tool_calls"}],"usage":{"prompt_tokens":15,"completion_tokens":8,"total_tokens":23}}`)
				return
			}
			_, _ = io.WriteString(w, `{"id":"chatcmpl-p2","object":"chat.completion","created":1700000000,"model":"gpt-4o-mini","choices":[{"index":0,"message":{"role":"assistant","content":"For <EMAIL_ADDRESS_1>, contact leak@corp.test per [Docs](https://docs.example.com/a)."},"finish_reason":"stop"}],"usage":{"prompt_tokens":30,"completion_tokens":15,"total_tokens":45}}`)
		})

		wsCfg := websearch.Config{
			Enabled: true,
			SearchProviders: map[string]websearch.ProviderConfig{
				"sdk1": {Type: "sdk", VPCSafe: true},
			},
			Mode:         websearch.ModeGatewayOnly,
			DefaultChain: []string{"sdk1"},
		}
		wsOpts := []websearch.Option{
			websearch.WithBackend("sdk1", &funcSearchBackend{
				name: "sdk1",
				fn: func(_ context.Context, req websearch.SearchRequest) (websearch.SearchResponse, error) {
					seenQuery.Store(req.Query)
					return websearch.SearchResponse{
						Provider: "sdk1",
						Results:  []websearch.SearchResult{{Title: "Docs", URL: "https://docs.example.com/a", Snippet: "Info"}},
					}, nil
				},
			}),
		}
		piiCfg := &pii.Config{
			Enabled:  true,
			Mode:     pii.ModeMaskRestore,
			Entities: []pii.Entity{pii.EntityEmail},
			Output: pii.OutputConfig{
				Mode:     pii.OutputRedact,
				Entities: []pii.Entity{pii.EntityEmail},
			},
		}

		gw, _, _, _, _ := startWebSearchSQLiteStack(t, upstream, wsCfg, wsOpts, piiCfg)
		h := &testkit.Harness{Gateway: gw}

		resp := h.Do(http.MethodPost, "/v1/chat/completions", map[string]string{
			"Content-Type": "application/json",
		}, mustMarshalJSON(t, map[string]any{
			"model":              "openai/gpt-4o-mini",
			"messages":           []map[string]any{{"role": "user", "content": "Lookup a@b.co"}},
			"web_search_options": map[string]any{},
		}))
		if resp.StatusCode() != http.StatusOK {
			t.Fatalf("status=%d body=%s", resp.StatusCode(), string(resp.Body()))
		}
		if q, _ := seenQuery.Load().(string); strings.Contains(q, "a@b.co") {
			t.Fatalf("raw caller PII leaked to search backend query: %q", q)
		}

		var body struct {
			Choices []struct {
				Message struct {
					Content     string `json:"content"`
					Annotations []struct {
						Type        string `json:"type"`
						URLCitation struct {
							StartIndex int    `json:"start_index"`
							EndIndex   int    `json:"end_index"`
							URL        string `json:"url"`
						} `json:"url_citation"`
					} `json:"annotations"`
				} `json:"message"`
			} `json:"choices"`
		}
		if err := json.Unmarshal(resp.Body(), &body); err != nil {
			t.Fatalf("decode pii+search chat: %v (%s)", err, string(resp.Body()))
		}
		msg := body.Choices[0].Message
		wantContent := "For a@b.co, contact [REDACTED_EMAIL_ADDRESS] per [Docs](https://docs.example.com/a)."
		if msg.Content != wantContent {
			t.Fatalf("content = %q, want %q", msg.Content, wantContent)
		}
		if len(msg.Annotations) != 1 {
			t.Fatalf("expected 1 annotation, got %+v", msg.Annotations)
		}
		a := msg.Annotations[0].URLCitation
		wantCite := "[Docs](https://docs.example.com/a)"
		if msg.Content[a.StartIndex:a.EndIndex] != wantCite {
			t.Fatalf("remapped citation [%d:%d] = %q, want %q", a.StartIndex, a.EndIndex, msg.Content[a.StartIndex:a.EndIndex], wantCite)
		}
	})

	t.Run("native_post_response_domain_filter_and_encrypted_index_under_pii_block", func(t *testing.T) {
		encIdx := "EioIChgC+123-45-6789+203.0.113.42="
		upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if handleModelsList(w, r) {
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{
				"id":"resp_nat_1","object":"response","model":"gpt-4o-mini","status":"completed",
				"output":[
					{
						"type":"web_search_call","id":"ws_1","status":"completed",
						"action":{
							"type":"search","query":"docs",
							"sources":[
								{"type":"url","url":"https://docs.example.com/ok"},
								{"type":"url","url":"https://evil.test/disallowed"}
							]
						}
					},
					{
						"type":"message","id":"msg_1","role":"assistant","status":"completed",
						"content":[{
							"type":"output_text",
							"text":"Allowed and disallowed citations.",
							"annotations":[
								{"type":"url_citation","url":"https://docs.example.com/ok","title":"OK","start_index":0,"end_index":7,"encrypted_index":"`+encIdx+`"},
								{"type":"url_citation","url":"https://evil.test/disallowed","title":"Bad","start_index":12,"end_index":22}
							]
						}]
					}
				],
				"usage":{"input_tokens":10,"output_tokens":8,"total_tokens":18}
			}`)
		})

		wsCfg := websearch.Config{
			Enabled:        true,
			Mode:           websearch.ModeNativeOnly,
			AllowedDomains: []string{"docs.example.com"},
		}
		piiCfg := &pii.Config{
			Enabled:  true,
			Mode:     pii.ModeMaskRestore,
			Entities: []pii.Entity{pii.EntitySSN, pii.EntityIPAddress, pii.EntityEmail},
			Output: pii.OutputConfig{
				Mode:     pii.OutputBlock,
				Entities: []pii.Entity{pii.EntitySSN, pii.EntityIPAddress, pii.EntityEmail},
			},
		}

		gw, _, _, _, _ := startWebSearchSQLiteStack(t, upstream, wsCfg, nil, piiCfg)
		h := &testkit.Harness{Gateway: gw}

		resp := h.Do(http.MethodPost, "/v1/responses", map[string]string{
			"Content-Type": "application/json",
		}, mustMarshalJSON(t, map[string]any{
			"model": "openai/gpt-4o-mini",
			"input": "Check docs",
			"tools": []map[string]any{{"type": "web_search"}},
		}))
		if resp.StatusCode() != http.StatusOK {
			t.Fatalf("native responses status=%d body=%s", resp.StatusCode(), string(resp.Body()))
		}
		raw := string(resp.Body())
		if strings.Contains(raw, "evil.test") {
			t.Fatalf("disallowed domain survived native post-response filter: %s", raw)
		}
		if !strings.Contains(raw, "https://docs.example.com/ok") || !strings.Contains(raw, encIdx) {
			t.Fatalf("expected allowed citation and encrypted_index preserved, got %s", raw)
		}
	})
}

func startMultiProviderWebSearchStack(
	t *testing.T,
	upstream http.Handler,
	extraProviders func(upstreamURL string) map[string]any,
	wsCfg websearch.Config,
	wsOpts []websearch.Option,
	piiCfg *pii.Config,
	extraGatewayOpts ...gateway.Option,
) *gateway.Gateway {
	t.Helper()
	srv := httptest.NewServer(upstream)
	t.Cleanup(srv.Close)

	dir := t.TempDir()
	var extras map[string]any
	if extraProviders != nil {
		extras = extraProviders(srv.URL)
	}
	writeSQLiteBifrostConfig(t, dir, srv.URL, extras)

	log := slog.New(slog.DiscardHandler)
	status := plugin.NewStatusRegistry()
	var gwOpts []gateway.Option
	gwOpts = append(gwOpts,
		gateway.WithAppDir(dir),
		gateway.WithLogger(log),
		gateway.WithStatusRegistry(status),
	)
	if piiCfg != nil {
		pp, err := pii.New(*piiCfg, nil, log)
		if err != nil {
			t.Fatalf("pii.New: %v", err)
		}
		gwOpts = append(gwOpts, gateway.WithPlugin(pp, schemas.PluginPlacementPreBuiltin, -200))
	}
	if wsCfg.Enabled {
		wsPlugin, err := websearch.New(wsCfg, plugin.Deps{Logger: log, Status: status}, wsOpts...)
		if err != nil {
			t.Fatalf("websearch.New: %v", err)
		}
		status.Register(websearch.SectionName, func() any { return wsPlugin.Status() })
		gwOpts = append(gwOpts, gateway.WithPlugin(wsPlugin, schemas.PluginPlacementPreBuiltin, -190))
	}
	gwOpts = append(gwOpts, extraGatewayOpts...)
	gw, err := gateway.New(gwOpts...)
	if err != nil {
		t.Fatalf("gateway.New: %v", err)
	}
	if err := gw.Bootstrap(t.Context()); err != nil {
		t.Fatalf("gateway.Bootstrap: %v", err)
	}
	t.Cleanup(func() { _ = gw.Close() })
	return gw
}

func TestWebSearchNativeWireDomainFiltersAndPerplexityRetry(t *testing.T) {
	t.Run("openai_and_xai_responses_wire_emit_allowed_domains_while_openai_chat_falls_back_to_gateway", func(t *testing.T) {
		var mu sync.Mutex
		var capturedBodies []map[string]any
		var gatewayCalls atomic.Int32

		upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if handleModelsList(w, r) {
				return
			}
			raw := mustReadBody(t, r)
			var body map[string]any
			_ = json.Unmarshal(raw, &body)
			mu.Lock()
			capturedBodies = append(capturedBodies, body)
			mu.Unlock()

			w.Header().Set("Content-Type", "application/json")
			if strings.Contains(r.URL.Path, "/chat/completions") {
				_, _ = io.WriteString(w, `{"id":"chatcmpl-1","object":"chat.completion","created":1700000000,"model":"gpt-4o-mini","choices":[{"index":0,"message":{"role":"assistant","content":"Done."},"finish_reason":"stop"}],"usage":{"prompt_tokens":10,"completion_tokens":4,"total_tokens":14}}`)
				return
			}
			_, _ = io.WriteString(w, `{"id":"resp_1","object":"response","model":"gpt-4o-mini","status":"completed","output":[{"type":"message","id":"msg_1","role":"assistant","status":"completed","content":[{"type":"output_text","text":"Native OK"}]}],"usage":{"input_tokens":10,"output_tokens":4,"total_tokens":14}}`)
		})

		wsCfg := websearch.Config{
			Enabled:        true,
			Mode:           websearch.ModeNativeWithFallback,
			DefaultChain:   []string{"sdk1"},
			AllowedDomains: []string{"docs.example.com"},
			SearchProviders: map[string]websearch.ProviderConfig{
				"sdk1": {Type: "sdk", VPCSafe: true},
			},
		}
		wsOpts := []websearch.Option{
			websearch.WithBackend("sdk1", &funcSearchBackend{
				name: "sdk1",
				fn: func(context.Context, websearch.SearchRequest) (websearch.SearchResponse, error) {
					gatewayCalls.Add(1)
					return websearch.SearchResponse{Provider: "sdk1"}, nil
				},
			}),
		}

		gw := startMultiProviderWebSearchStack(t, upstream, func(u string) map[string]any {
			return map[string]any{
				"xai": map[string]any{
					"keys": []map[string]any{{
						"id":     "xai-key-1",
						"name":   "xai-key",
						"value":  "xai-test-secret",
						"models": []string{"grok-4"},
						"weight": 1.0,
					}},
					"network_config": map[string]any{
						"base_url":                           u,
						"allow_private_network":              true,
						"default_request_timeout_in_seconds": 10,
						"max_retries":                        0,
					},
				},
			}
		}, wsCfg, wsOpts, nil)
		h := &testkit.Harness{Gateway: gw}

		// 1. OpenAI Responses carries filters.allowed_domains on the outbound wire.
		respOpenAI := h.Do(http.MethodPost, "/v1/responses", map[string]string{"Content-Type": "application/json"}, mustMarshalJSON(t, map[string]any{
			"model": "openai/gpt-4o-mini",
			"input": "Check docs",
			"tools": []map[string]any{{"type": "web_search"}},
		}))
		if respOpenAI.StatusCode() != http.StatusOK {
			t.Fatalf("openai responses status=%d body=%s", respOpenAI.StatusCode(), string(respOpenAI.Body()))
		}
		if got := string(respOpenAI.Header.Peek(websearchctx.HeaderMode)); got != "native" {
			t.Fatalf("openai responses mode = %q, want native", got)
		}

		// 2. xAI Responses carries filters.allowed_domains on the outbound wire.
		respXAI := h.Do(http.MethodPost, "/v1/responses", map[string]string{"Content-Type": "application/json"}, mustMarshalJSON(t, map[string]any{
			"model": "xai/grok-4",
			"input": "Check docs",
			"tools": []map[string]any{{"type": "web_search"}},
		}))
		if respXAI.StatusCode() != http.StatusOK {
			t.Fatalf("xai responses status=%d body=%s", respXAI.StatusCode(), string(respXAI.Body()))
		}
		if got := string(respXAI.Header.Peek(websearchctx.HeaderMode)); got != "native" {
			t.Fatalf("xai responses mode = %q, want native", got)
		}

		mu.Lock()
		if len(capturedBodies) != 2 {
			mu.Unlock()
			t.Fatalf("expected 2 native upstream bodies, got %d", len(capturedBodies))
		}
		bodies := slices.Clone(capturedBodies)
		mu.Unlock()

		for idx, label := range []string{"openai/responses", "xai/responses"} {
			rawWire, _ := json.Marshal(bodies[idx])
			if !strings.Contains(string(rawWire), `"allowed_domains":["docs.example.com"]`) {
				t.Fatalf("%s outbound wire missing allowed_domains filter: %s", label, string(rawWire))
			}
		}

		// 3. OpenAI Chat does not support native domain filtering on the wire, so
		// native_with_fallback must route to gateway mode instead of leaking un-filtered native search.
		respChat := h.Do(http.MethodPost, "/v1/chat/completions", map[string]string{"Content-Type": "application/json"}, mustMarshalJSON(t, map[string]any{
			"model":              "openai/gpt-4o-mini",
			"messages":           []map[string]any{{"role": "user", "content": "Check docs"}},
			"web_search_options": map[string]any{},
		}))
		if respChat.StatusCode() != http.StatusOK {
			t.Fatalf("openai chat status=%d body=%s", respChat.StatusCode(), string(respChat.Body()))
		}
		if got := string(respChat.Header.Peek(websearchctx.HeaderMode)); got != "gateway" {
			t.Fatalf("openai chat under allowed_domains mode = %q, want gateway fallback", got)
		}
	})

	t.Run("perplexity_vpc_only_retry_preserves_disable_search_on_chat_and_sonar_responses", func(t *testing.T) {
		var mu sync.Mutex
		var captured []map[string]any
		var attempt atomic.Int32

		upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if handleModelsList(w, r) {
				return
			}
			raw := mustReadBody(t, r)
			var body map[string]any
			_ = json.Unmarshal(raw, &body)
			mu.Lock()
			captured = append(captured, body)
			mu.Unlock()

			// Fail first attempt of each request with HTTP 500 to force Bifrost retry.
			if attempt.Add(1)%2 == 1 {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusInternalServerError)
				_, _ = io.WriteString(w, `{"error":{"message":"transient 500","type":"server_error"}}`)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"id":"pplx-1","object":"chat.completion","created":1700000000,"model":"sonar","choices":[{"index":0,"message":{"role":"assistant","content":"VPC answer"},"finish_reason":"stop"}],"usage":{"prompt_tokens":10,"completion_tokens":5,"total_tokens":15}}`)
		})

		wsCfg := websearch.Config{
			Enabled:      true,
			VPCOnly:      true,
			Mode:         websearch.ModeNativeWithFallback,
			DefaultChain: []string{"vpc-internal"},
			SearchProviders: map[string]websearch.ProviderConfig{
				"vpc-internal": {Type: "sdk", VPCSafe: true},
			},
		}
		vpcBackend := &funcSearchBackend{
			name: "vpc-internal",
			fn: func(context.Context, websearch.SearchRequest) (websearch.SearchResponse, error) {
				return websearch.SearchResponse{
					Results: []websearch.SearchResult{{Title: "Internal", URL: "https://internal.corp/doc", Snippet: "ok"}},
				}, nil
			},
		}
		gw := startMultiProviderWebSearchStack(t, upstream, func(u string) map[string]any {
			return map[string]any{
				"perplexity": map[string]any{
					"keys": []map[string]any{{
						"id":     "pplx-key-1",
						"name":   "pplx-key",
						"value":  "pplx-test-secret",
						"models": []string{"sonar", "deep-research"},
						"weight": 1.0,
					}},
					"network_config": map[string]any{
						"base_url":                           u,
						"allow_private_network":              true,
						"default_request_timeout_in_seconds": 10,
						"max_retries":                        1,
						"retry_backoff_initial":              1,
						"retry_backoff_max":                  1,
					},
				},
			}
		}, wsCfg, []websearch.Option{websearch.WithBackend("vpc-internal", vpcBackend)}, nil)
		h := &testkit.Harness{Gateway: gw}

		// Chat request to perplexity/sonar under vpc_only must stamp disable_search=true on BOTH attempts.
		chatResp := h.Do(http.MethodPost, "/v1/chat/completions", map[string]string{"Content-Type": "application/json"}, mustMarshalJSON(t, map[string]any{
			"model":    "perplexity/sonar",
			"messages": []map[string]any{{"role": "user", "content": "Hello without search"}},
		}))
		if chatResp.StatusCode() != http.StatusOK {
			t.Fatalf("perplexity chat status=%d body=%s", chatResp.StatusCode(), string(chatResp.Body()))
		}

		// Responses request to perplexity/sonar under vpc_only must ALSO stamp disable_search=true on BOTH attempts.
		responsesResp := h.Do(http.MethodPost, "/v1/responses", map[string]string{"Content-Type": "application/json"}, mustMarshalJSON(t, map[string]any{
			"model": "perplexity/sonar",
			"input": "Hello without search on responses",
		}))
		if responsesResp.StatusCode() != http.StatusOK {
			t.Fatalf("perplexity responses status=%d body=%s", responsesResp.StatusCode(), string(responsesResp.Body()))
		}

		// Non-Sonar Perplexity implicit model on /v1/responses cannot suppress search via disable_search -> 403.
		nonSonarResp := h.Do(http.MethodPost, "/v1/responses", map[string]string{"Content-Type": "application/json"}, mustMarshalJSON(t, map[string]any{
			"model": "perplexity/deep-research",
			"input": "Research topic",
		}))
		if nonSonarResp.StatusCode() != http.StatusForbidden {
			t.Fatalf("non-sonar perplexity responses under vpc_only status=%d, want 403 (body=%s)", nonSonarResp.StatusCode(), string(nonSonarResp.Body()))
		}

		mu.Lock()
		got := slices.Clone(captured)
		mu.Unlock()
		if len(got) != 4 {
			t.Fatalf("expected 4 upstream attempts (2 initial + 2 retries), got %d", len(got))
		}
		for i, body := range got {
			if ds, _ := body["disable_search"].(bool); !ds {
				raw, _ := json.Marshal(body)
				t.Fatalf("attempt %d missing disable_search=true on wire: %s", i, string(raw))
			}
		}
	})

	t.Run("perplexity_native_domain_filter_survives_retry_on_chat_and_sonar_responses", func(t *testing.T) {
		cases := []struct {
			name       string
			allowed    []string
			blocked    []string
			wantFilter string
			wantReject bool
		}{
			{
				name:       "allowlist",
				allowed:    []string{"docs.example.com"},
				wantFilter: `"search_domain_filter":["docs.example.com"]`,
			},
			{
				name:       "blocklist",
				blocked:    []string{"evil.test"},
				wantFilter: `"search_domain_filter":["-evil.test"]`,
			},
			{
				name:       "overlapping_allow_and_block_rejected_in_native_only",
				allowed:    []string{"example.com"},
				blocked:    []string{"evil.example.com"},
				wantReject: true,
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				var mu sync.Mutex
				var captured []map[string]any
				var attempt atomic.Int32

				upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if handleModelsList(w, r) || r.Method != http.MethodPost {
						w.Header().Set("Content-Type", "application/json")
						_, _ = io.WriteString(w, `{"data":[]}`)
						return
					}
					raw := mustReadBody(t, r)
					var body map[string]any
					_ = json.Unmarshal(raw, &body)
					mu.Lock()
					captured = append(captured, body)
					mu.Unlock()

					if attempt.Add(1)%2 == 1 {
						w.Header().Set("Content-Type", "application/json")
						w.WriteHeader(http.StatusInternalServerError)
						_, _ = io.WriteString(w, `{"error":{"message":"transient 500","type":"server_error"}}`)
						return
					}
					w.Header().Set("Content-Type", "application/json")
					_, _ = io.WriteString(w, `{"id":"pplx-2","object":"chat.completion","created":1700000000,"model":"sonar","choices":[{"index":0,"message":{"role":"assistant","content":"Filtered answer"},"finish_reason":"stop"}],"usage":{"prompt_tokens":10,"completion_tokens":5,"total_tokens":15}}`)
				})

				wsCfg := websearch.Config{
					Enabled:        true,
					Mode:           websearch.ModeNativeOnly,
					AllowedDomains: tc.allowed,
					BlockedDomains: tc.blocked,
				}
				gw := startMultiProviderWebSearchStack(t, upstream, func(u string) map[string]any {
					return map[string]any{
						"perplexity": map[string]any{
							"keys": []map[string]any{{
								"id":     "pplx-key-1",
								"name":   "pplx-key",
								"value":  "pplx-test-secret",
								"models": []string{"sonar"},
								"weight": 1.0,
							}},
							"network_config": map[string]any{
								"base_url":                           u,
								"allow_private_network":              true,
								"default_request_timeout_in_seconds": 10,
								"max_retries":                        1,
								"retry_backoff_initial":              1,
								"retry_backoff_max":                  1,
							},
						},
					}
				}, wsCfg, nil, nil)
				h := &testkit.Harness{Gateway: gw}

				chatResp := h.Do(http.MethodPost, "/v1/chat/completions", map[string]string{"Content-Type": "application/json"}, mustMarshalJSON(t, map[string]any{
					"model":    "perplexity/sonar",
					"messages": []map[string]any{{"role": "user", "content": "Search docs"}},
				}))
				if tc.wantReject {
					if chatResp.StatusCode() != http.StatusForbidden {
						t.Fatalf("perplexity chat status=%d, want 403 (body=%s)", chatResp.StatusCode(), string(chatResp.Body()))
					}
					return
				}
				if chatResp.StatusCode() != http.StatusOK {
					t.Fatalf("perplexity chat status=%d body=%s", chatResp.StatusCode(), string(chatResp.Body()))
				}

				responsesResp := h.Do(http.MethodPost, "/v1/responses", map[string]string{"Content-Type": "application/json"}, mustMarshalJSON(t, map[string]any{
					"model": "perplexity/sonar",
					"input": "Search docs on responses",
				}))
				if responsesResp.StatusCode() != http.StatusOK {
					t.Fatalf("perplexity responses status=%d body=%s", responsesResp.StatusCode(), string(responsesResp.Body()))
				}

				mu.Lock()
				got := slices.Clone(captured)
				mu.Unlock()
				if len(got) != 4 {
					t.Fatalf("expected 4 upstream attempts (2 initial + 2 retries), got %d", len(got))
				}
				for i, body := range got {
					raw, _ := json.Marshal(body)
					if !strings.Contains(string(raw), tc.wantFilter) {
						t.Fatalf("attempt %d missing expected %s on wire: %s", i, tc.wantFilter, string(raw))
					}
				}
			})
		}
	})
}

func TestResponsesStreamPIIRedactAndRestoreCitationsThroughStreamGate(t *testing.T) {
	fullModel := "Café 🚀 for <EMAIL_ADDRESS_1>, email [leak@corp.test](https://docs.example.com/pii) and [Docs](https://docs.example.com/ok)."
	piiCite := "[leak@corp.test](https://docs.example.com/pii)"
	okCite := "[Docs](https://docs.example.com/ok)"
	s1 := strings.Index(fullModel, piiCite)
	s2 := strings.Index(fullModel, okCite)

	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if handleModelsList(w, r) {
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		writeSSE := func(event string, payload any) {
			b, _ := json.Marshal(payload)
			_, _ = io.WriteString(w, "event: "+event+"\ndata: "+string(b)+"\n\n")
		}
		writeSSE("response.output_text.delta", map[string]any{
			"type": "response.output_text.delta", "sequence_number": 1,
			"item_id": "msg_1", "output_index": 0, "content_index": 0,
			"delta": "Café 🚀 for <EMAIL_ADDR",
		})
		writeSSE("response.output_text.delta", map[string]any{
			"type": "response.output_text.delta", "sequence_number": 2,
			"item_id": "msg_1", "output_index": 0, "content_index": 0,
			"delta": "ESS_1>, email [leak@co",
		})
		writeSSE("response.output_text.delta", map[string]any{
			"type": "response.output_text.delta", "sequence_number": 3,
			"item_id": "msg_1", "output_index": 0, "content_index": 0,
			"delta": "rp.test](https://docs.example.com/pii) and [Docs](https://docs.example.com/ok).",
		})
		writeSSE("response.output_text.done", map[string]any{
			"type": "response.output_text.done", "sequence_number": 4,
			"item_id": "msg_1", "output_index": 0, "content_index": 0,
			"text": fullModel,
		})
		writeSSE("response.output_text.annotation.added", map[string]any{
			"type": "response.output_text.annotation.added", "sequence_number": 5,
			"item_id": "msg_1", "output_index": 0, "content_index": 0, "annotation_index": 0,
			"annotation": map[string]any{
				"type": "url_citation", "url": "https://docs.example.com/pii", "title": "PII",
				"start_index": s1, "end_index": s1 + len(piiCite),
			},
		})
		writeSSE("response.output_text.annotation.added", map[string]any{
			"type": "response.output_text.annotation.added", "sequence_number": 6,
			"item_id": "msg_1", "output_index": 0, "content_index": 0, "annotation_index": 1,
			"annotation": map[string]any{
				"type": "url_citation", "url": "https://docs.example.com/ok", "title": "Docs",
				"start_index": s2, "end_index": s2 + len(okCite),
			},
		})
		writeSSE("response.content_part.done", map[string]any{
			"type": "response.content_part.done", "sequence_number": 7,
			"item_id": "msg_1", "output_index": 0, "content_index": 0,
			"part": map[string]any{
				"type": "output_text",
				"text": fullModel,
				"annotations": []map[string]any{
					{"type": "url_citation", "url": "https://docs.example.com/pii", "title": "PII", "start_index": s1, "end_index": s1 + len(piiCite)},
					{"type": "url_citation", "url": "https://docs.example.com/ok", "title": "Docs", "start_index": s2, "end_index": s2 + len(okCite)},
				},
			},
		})
		writeSSE("response.completed", map[string]any{
			"type": "response.completed", "sequence_number": 8,
			"response": map[string]any{
				"id": "resp_stream_1", "object": "response", "model": "gpt-4o-mini", "status": "completed",
				"output": []map[string]any{{
					"type": "message", "id": "msg_1", "role": "assistant", "status": "completed",
					"content": []map[string]any{{
						"type": "output_text",
						"text": fullModel,
						"annotations": []map[string]any{
							{"type": "url_citation", "url": "https://docs.example.com/pii", "title": "PII", "start_index": s1, "end_index": s1 + len(piiCite)},
							{"type": "url_citation", "url": "https://docs.example.com/ok", "title": "Docs", "start_index": s2, "end_index": s2 + len(okCite)},
						},
					}},
				}},
				"usage": map[string]any{"input_tokens": 10, "output_tokens": 20, "total_tokens": 30},
			},
		})
	})

	piiCfg := &pii.Config{
		Enabled:  true,
		Mode:     pii.ModeMaskRestore,
		Entities: []pii.Entity{pii.EntityEmail},
		Output: pii.OutputConfig{
			Mode:     pii.OutputRedact,
			Entities: []pii.Entity{pii.EntityEmail},
		},
	}
	gw := startMultiProviderWebSearchStack(t, upstream, nil, websearch.Config{}, nil, piiCfg)
	if err := gw.Server().RemovePlugin(t.Context(), "governance"); err != nil {
		t.Fatalf("RemovePlugin(governance): %v", err)
	}
	h := &testkit.Harness{Gateway: gw}

	resp := h.Do(http.MethodPost, "/v1/responses", map[string]string{"Content-Type": "application/json"}, mustMarshalJSON(t, map[string]any{
		"model":  "openai/gpt-4o-mini",
		"input":  "Lookup a@b.co",
		"stream": true,
	}))
	if resp.StatusCode() != http.StatusOK {
		t.Fatalf("responses stream status=%d body=%s", resp.StatusCode(), string(resp.Body()))
	}

	type annView struct {
		Type       string `json:"type"`
		URL        string `json:"url"`
		StartIndex int    `json:"start_index"`
		EndIndex   int    `json:"end_index"`
	}
	var streamedText strings.Builder
	var addedAnns []annView
	var partAnns []annView
	var completedAnns []annView

	scanner := bufio.NewScanner(strings.NewReader(string(resp.Body())))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if !strings.HasPrefix(line, "data:") {
			continue
		}
		payload := strings.TrimSpace(strings.TrimPrefix(line, "data:"))
		if payload == "" || payload == "[DONE]" {
			continue
		}
		var ev struct {
			Type       string   `json:"type"`
			Delta      string   `json:"delta"`
			Annotation *annView `json:"annotation"`
			Part       *struct {
				Text        string    `json:"text"`
				Annotations []annView `json:"annotations"`
			} `json:"part"`
			Response *struct {
				Output []struct {
					Content []struct {
						Text        string    `json:"text"`
						Annotations []annView `json:"annotations"`
					} `json:"content"`
				} `json:"output"`
			} `json:"response"`
		}
		if err := json.Unmarshal([]byte(payload), &ev); err != nil {
			continue
		}
		switch ev.Type {
		case "response.output_text.delta":
			streamedText.WriteString(ev.Delta)
		case "response.output_text.annotation.added":
			if ev.Annotation == nil {
				t.Fatalf("dropped annotation.added must be skipped rather than emitted empty: %s", payload)
			}
			addedAnns = append(addedAnns, *ev.Annotation)
		case "response.content_part.done":
			if ev.Part != nil {
				partAnns = ev.Part.Annotations
			}
		case "response.completed":
			if ev.Response != nil && len(ev.Response.Output) > 0 && len(ev.Response.Output[0].Content) > 0 {
				completedAnns = ev.Response.Output[0].Content[0].Annotations
			}
		}
	}

	got := streamedText.String()
	want := "Café 🚀 for a@b.co, email [[REDACTED_EMAIL_ADDRESS]](https://docs.example.com/pii) and [Docs](https://docs.example.com/ok)."
	if got != want {
		t.Fatalf("streamed text = %q, want %q\nraw=%s", got, want, string(resp.Body()))
	}
	for label, anns := range map[string][]annView{
		"annotation.added":  addedAnns,
		"content_part.done": partAnns,
		"completed":         completedAnns,
	} {
		if len(anns) != 1 || anns[0].URL != "https://docs.example.com/ok" {
			t.Fatalf("%s: expected only non-overlapping ok citation, got %+v", label, anns)
		}
		if got[anns[0].StartIndex:anns[0].EndIndex] != okCite {
			t.Fatalf("%s: slice [%d:%d] = %q, want %q", label, anns[0].StartIndex, anns[0].EndIndex, got[anns[0].StartIndex:anns[0].EndIndex], okCite)
		}
	}
}

type stubBuiltinReinjector struct {
	inject func(*schemas.BifrostRequest)
}

var _ schemas.LLMPlugin = (*stubBuiltinReinjector)(nil)

func (s *stubBuiltinReinjector) GetName() string { return "test.prompt_reinjector" }
func (s *stubBuiltinReinjector) Cleanup() error  { return nil }
func (s *stubBuiltinReinjector) PreRequestHook(_ *schemas.BifrostContext, _ *schemas.BifrostRequest) error {
	return nil
}

func (s *stubBuiltinReinjector) PreLLMHook(_ *schemas.BifrostContext, req *schemas.BifrostRequest) (*schemas.BifrostRequest, *schemas.LLMPluginShortCircuit, error) {
	if s.inject != nil {
		s.inject(req)
	}
	return req, nil, nil
}

func (s *stubBuiltinReinjector) PostLLMHook(_ *schemas.BifrostContext, resp *schemas.BifrostResponse, err *schemas.BifrostError) (*schemas.BifrostResponse, *schemas.BifrostError, error) {
	return resp, err, nil
}

func TestWebSearchRound3WireEnforcement(t *testing.T) {
	perplexityProvider := func(u string) map[string]any {
		return map[string]any{
			"perplexity": map[string]any{
				"keys": []map[string]any{{
					"id":     "pplx-key-1",
					"name":   "pplx-key",
					"value":  "pplx-test-secret",
					"models": []string{"sonar"},
					"weight": 1.0,
				}},
				"network_config": map[string]any{
					"base_url":                           u,
					"allow_private_network":              true,
					"default_request_timeout_in_seconds": 10,
					"max_retries":                        0,
				},
			},
		}
	}

	t.Run("perplexity_multiturn_continuations_preserve_disable_search_and_domain_filter", func(t *testing.T) {
		var mu sync.Mutex
		var captured []map[string]any
		var toolCalls atomic.Int32

		upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if handleModelsList(w, r) {
				return
			}
			raw := mustReadBody(t, r)
			var body map[string]any
			_ = json.Unmarshal(raw, &body)
			mu.Lock()
			captured = append(captured, body)
			mu.Unlock()

			isStream, _ := body["stream"].(bool)
			hasToolMsg := false
			if msgs, _ := body["messages"].([]any); len(msgs) > 0 {
				for _, m := range msgs {
					if mm, _ := m.(map[string]any); mm["role"] == "tool" {
						hasToolMsg = true
						break
					}
				}
			}

			// Discover the synthetic tool name exposed to the model (o2router_web_search or corp_search).
			toolName := websearch.CanonicalToolName
			if tools, _ := body["tools"].([]any); len(tools) > 0 {
				if tm, _ := tools[0].(map[string]any); tm != nil {
					if fn, _ := tm["function"].(map[string]any); fn != nil {
						if n, _ := fn["name"].(string); n != "" {
							toolName = n
						}
					}
				}
			}

			if isStream {
				w.Header().Set("Content-Type", "text/event-stream")
				if !hasToolMsg {
					_, _ = io.WriteString(w, `data: {"id":"pplx-s1","object":"chat.completion.chunk","created":1700000000,"model":"sonar","choices":[{"index":0,"delta":{"role":"assistant","tool_calls":[{"index":0,"id":"call_s1","type":"function","function":{"name":"`+toolName+`","arguments":"{\"query\":\"internal\"}"}}]}}]}`+"\n\n")
					_, _ = io.WriteString(w, `data: {"id":"pplx-s1","object":"chat.completion.chunk","created":1700000000,"model":"sonar","choices":[{"index":0,"delta":{},"finish_reason":"tool_calls"}]}`+"\n\n")
					_, _ = io.WriteString(w, "data: [DONE]\n\n")
					return
				}
				_, _ = io.WriteString(w, `data: {"id":"pplx-s2","object":"chat.completion.chunk","created":1700000000,"model":"sonar","choices":[{"index":0,"delta":{"role":"assistant","content":"VPC stream done."}}]}`+"\n\n")
				_, _ = io.WriteString(w, `data: {"id":"pplx-s2","object":"chat.completion.chunk","created":1700000000,"model":"sonar","choices":[{"index":0,"delta":{},"finish_reason":"stop"}],"usage":{"prompt_tokens":10,"completion_tokens":4,"total_tokens":14}}`+"\n\n")
				_, _ = io.WriteString(w, "data: [DONE]\n\n")
				return
			}

			w.Header().Set("Content-Type", "application/json")
			if !hasToolMsg {
				_, _ = io.WriteString(w, `{"id":"pplx-1","object":"chat.completion","created":1700000000,"model":"sonar","choices":[{"index":0,"message":{"role":"assistant","tool_calls":[{"id":"call_1","type":"function","function":{"name":"`+toolName+`","arguments":"{\"query\":\"internal\"}"}}]},"finish_reason":"tool_calls"}],"usage":{"prompt_tokens":10,"completion_tokens":5,"total_tokens":15}}`)
				return
			}
			_, _ = io.WriteString(w, `{"id":"pplx-2","object":"chat.completion","created":1700000000,"model":"sonar","choices":[{"index":0,"message":{"role":"assistant","content":"VPC done."},"finish_reason":"stop"}],"usage":{"prompt_tokens":12,"completion_tokens":4,"total_tokens":16}}`)
		})

		backend := &funcSearchBackend{
			name: "vpc-internal",
			fn: func(context.Context, websearch.SearchRequest) (websearch.SearchResponse, error) {
				toolCalls.Add(1)
				return websearch.SearchResponse{
					Provider: "vpc-internal",
					Results:  []websearch.SearchResult{{Title: "Internal", URL: "https://internal.corp/doc", Snippet: "ok"}},
				}, nil
			},
		}

		// 1a-1c: vpc_only Chat unary, Chat stream, and Sonar Responses must keep disable_search=true on BOTH Turn 1 and Turn 2.
		gwVPC := startMultiProviderWebSearchStack(t, upstream, perplexityProvider, websearch.Config{
			Enabled:      true,
			VPCOnly:      true,
			Mode:         websearch.ModeNativeWithFallback,
			DefaultChain: []string{"vpc-internal"},
			SearchProviders: map[string]websearch.ProviderConfig{
				"vpc-internal": {Type: "sdk", VPCSafe: true},
			},
		}, []websearch.Option{websearch.WithBackend("vpc-internal", backend)}, nil)
		if err := gwVPC.Server().RemovePlugin(t.Context(), "governance"); err != nil {
			t.Fatalf("RemovePlugin(governance): %v", err)
		}
		hVPC := &testkit.Harness{Gateway: gwVPC}

		for _, tc := range []struct {
			name string
			path string
			body map[string]any
		}{
			{
				name: "chat_unary",
				path: "/v1/chat/completions",
				body: map[string]any{"model": "perplexity/sonar", "messages": []map[string]any{{"role": "user", "content": "lookup"}}},
			},
			{
				name: "chat_stream",
				path: "/v1/chat/completions",
				body: map[string]any{"model": "perplexity/sonar", "stream": true, "messages": []map[string]any{{"role": "user", "content": "lookup"}}},
			},
			{
				name: "sonar_responses",
				path: "/v1/responses",
				body: map[string]any{"model": "perplexity/sonar", "input": "lookup"},
			},
		} {
			mu.Lock()
			captured = nil
			mu.Unlock()
			resp := hVPC.Do(http.MethodPost, tc.path, map[string]string{"Content-Type": "application/json"}, mustMarshalJSON(t, tc.body))
			if resp.StatusCode() != http.StatusOK {
				t.Fatalf("%s status=%d body=%s", tc.name, resp.StatusCode(), string(resp.Body()))
			}
			mu.Lock()
			turns := slices.Clone(captured)
			mu.Unlock()
			if len(turns) != 2 {
				t.Fatalf("%s expected 2 Perplexity turns (tool call + continuation), got %d", tc.name, len(turns))
			}
			for i, turn := range turns {
				if ds, _ := turn["disable_search"].(bool); !ds {
					raw, _ := json.Marshal(turn)
					t.Fatalf("%s turn %d lost disable_search=true on wire: %s", tc.name, i+1, string(raw))
				}
			}
		}

		// 1d: Native search_domain_filter + extra gateway tool continuation must preserve search_domain_filter on Turn 1 and Turn 2.
		mu.Lock()
		captured = nil
		mu.Unlock()
		gwHybrid := startMultiProviderWebSearchStack(t, upstream, perplexityProvider, websearch.Config{
			Enabled:        true,
			Mode:           websearch.ModeNativeWithFallback,
			AllowedDomains: []string{"docs.example.com"},
			DefaultChain:   []string{"vpc-internal"},
			SearchProviders: map[string]websearch.ProviderConfig{
				"vpc-internal": {Type: "sdk", VPCSafe: true},
			},
			Tools: []websearch.ToolConfig{
				{Name: "corp_search", Description: "Corp search", Chain: []string{"vpc-internal"}},
			},
		}, []websearch.Option{websearch.WithBackend("vpc-internal", backend)}, nil)
		hHybrid := &testkit.Harness{Gateway: gwHybrid}

		respHybrid := hHybrid.Do(http.MethodPost, "/v1/chat/completions", map[string]string{"Content-Type": "application/json"}, mustMarshalJSON(t, map[string]any{
			"model":    "perplexity/sonar",
			"messages": []map[string]any{{"role": "user", "content": "lookup hybrid"}},
		}))
		if respHybrid.StatusCode() != http.StatusOK {
			t.Fatalf("hybrid status=%d body=%s", respHybrid.StatusCode(), string(respHybrid.Body()))
		}
		mu.Lock()
		hybridTurns := slices.Clone(captured)
		mu.Unlock()
		if len(hybridTurns) != 2 {
			t.Fatalf("hybrid expected 2 turns, got %d", len(hybridTurns))
		}
		for i, turn := range hybridTurns {
			raw, _ := json.Marshal(turn)
			if !strings.Contains(string(raw), `"search_domain_filter":["docs.example.com"]`) {
				t.Fatalf("hybrid turn %d lost search_domain_filter on wire: %s", i+1, string(raw))
			}
		}
	})

	t.Run("cachesalt_strict_extra_params_with_perplexity_websearch", func(t *testing.T) {
		var mu sync.Mutex
		var captured []map[string]any

		upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if handleModelsList(w, r) {
				return
			}
			raw := mustReadBody(t, r)
			var body map[string]any
			_ = json.Unmarshal(raw, &body)
			mu.Lock()
			captured = append(captured, body)
			mu.Unlock()

			hasToolMsg := false
			if msgs, _ := body["messages"].([]any); len(msgs) > 0 {
				for _, m := range msgs {
					if mm, _ := m.(map[string]any); mm["role"] == "tool" {
						hasToolMsg = true
						break
					}
				}
			}
			w.Header().Set("Content-Type", "application/json")
			if !hasToolMsg {
				_, _ = io.WriteString(w, `{"id":"pplx-cs1","object":"chat.completion","created":1700000000,"model":"sonar","choices":[{"index":0,"message":{"role":"assistant","tool_calls":[{"id":"call_cs1","type":"function","function":{"name":"`+websearch.CanonicalToolName+`","arguments":"{\"query\":\"salt\"}"}}]},"finish_reason":"tool_calls"}],"usage":{"prompt_tokens":10,"completion_tokens":5,"total_tokens":15}}`)
				return
			}
			_, _ = io.WriteString(w, `{"id":"pplx-cs2","object":"chat.completion","created":1700000000,"model":"sonar","choices":[{"index":0,"message":{"role":"assistant","content":"Salted VPC done."},"finish_reason":"stop"}],"usage":{"prompt_tokens":12,"completion_tokens":4,"total_tokens":16}}`)
		})

		csPlugin, err := cachesalt.New(cachesalt.Config{
			Enabled:            true,
			HMACSecret:         "test-secret-salt",
			Providers:          []string{"perplexity"},
			StrictExtraParams:  true,
			AllowedExtraParams: []string{"allowed_custom"},
			OnDisallowed:       "reject",
		})
		if err != nil {
			t.Fatalf("cachesalt.New: %v", err)
		}
		backend := &funcSearchBackend{
			name: "vpc-internal",
			fn: func(context.Context, websearch.SearchRequest) (websearch.SearchResponse, error) {
				return websearch.SearchResponse{
					Provider: "vpc-internal",
					Results:  []websearch.SearchResult{{Title: "Internal", URL: "https://internal.corp/s", Snippet: "ok"}},
				}, nil
			},
		}
		gw := startMultiProviderWebSearchStack(t, upstream, perplexityProvider, websearch.Config{
			Enabled:      true,
			VPCOnly:      true,
			Mode:         websearch.ModeNativeWithFallback,
			DefaultChain: []string{"vpc-internal"},
			SearchProviders: map[string]websearch.ProviderConfig{
				"vpc-internal": {Type: "sdk", VPCSafe: true},
			},
		}, []websearch.Option{websearch.WithBackend("vpc-internal", backend)}, nil,
			gateway.WithPlugin(csPlugin, schemas.PluginPlacementPostBuiltin, -450),
		)
		if err := gw.Server().RemovePlugin(t.Context(), "governance"); err != nil {
			t.Fatalf("RemovePlugin(governance): %v", err)
		}
		h := &testkit.Harness{Gateway: gw}

		resp := h.Do(http.MethodPost, "/v1/chat/completions", map[string]string{
			"Content-Type": "application/json",
			"x-bf-vk":      "vk-tenant-a",
		}, mustMarshalJSON(t, map[string]any{
			"model":    "perplexity/sonar",
			"messages": []map[string]any{{"role": "user", "content": "lookup salted"}},
		}))
		if resp.StatusCode() != http.StatusOK {
			t.Fatalf("cachesalt+websearch status=%d body=%s", resp.StatusCode(), string(resp.Body()))
		}
		mu.Lock()
		turns := slices.Clone(captured)
		mu.Unlock()
		if len(turns) != 2 {
			t.Fatalf("expected 2 turns with cachesalt+websearch, got %d", len(turns))
		}
		for i, turn := range turns {
			if ds, _ := turn["disable_search"].(bool); !ds {
				raw, _ := json.Marshal(turn)
				t.Fatalf("turn %d missing disable_search=true after cachesalt clone: %s", i+1, string(raw))
			}
			if salt, _ := turn["cache_salt"].(string); salt == "" {
				raw, _ := json.Marshal(turn)
				t.Fatalf("turn %d missing cache_salt: %s", i+1, string(raw))
			}
		}
	})

	t.Run("embedded_responses_additional_tools_and_tool_search_output_wire", func(t *testing.T) {
		var mu sync.Mutex
		var lastBody map[string]any
		upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if handleModelsList(w, r) {
				return
			}
			raw := mustReadBody(t, r)
			var body map[string]any
			_ = json.Unmarshal(raw, &body)
			mu.Lock()
			lastBody = body
			mu.Unlock()

			w.Header().Set("Content-Type", "application/json")
			if strings.Contains(r.URL.Path, "/v1/messages") {
				_, _ = io.WriteString(w, `{"id":"msg_ant_1","type":"message","role":"assistant","model":"claude-sonnet-4-6","content":[{"type":"text","text":"Anthropic OK"}],"stop_reason":"end_turn","usage":{"input_tokens":10,"output_tokens":4}}`)
				return
			}
			_, _ = io.WriteString(w, `{"id":"resp_emb_1","object":"response","model":"gpt-4o-mini","status":"completed","output":[{"type":"message","id":"msg_1","role":"assistant","status":"completed","content":[{"type":"output_text","text":"Embedded OK"}]}],"usage":{"input_tokens":10,"output_tokens":4,"total_tokens":14}}`)
		})

		anthropicProvider := func(u string) map[string]any {
			return map[string]any{
				"anthropic": map[string]any{
					"keys": []map[string]any{{
						"id":     "ant-key-1",
						"name":   "ant-key",
						"value":  "ant-test-secret",
						"models": []string{"claude-sonnet-4-6"},
						"weight": 1.0,
					}},
					"network_config": map[string]any{
						"base_url":                           u,
						"allow_private_network":              true,
						"default_request_timeout_in_seconds": 10,
						"max_retries":                        0,
					},
				},
			}
		}

		// 1. Native mode rewrites additional_tools on BOTH OpenAI rawPreserved pass-through and Anthropic hoisted wire.
		gwNative := startMultiProviderWebSearchStack(t, upstream, anthropicProvider, websearch.Config{
			Enabled:        true,
			Mode:           websearch.ModeNativeOnly,
			AllowedDomains: []string{"docs.example.com"},
		}, nil, nil)
		hNative := &testkit.Harness{Gateway: gwNative}

		addToolsPayload := func(model string) []byte {
			return mustMarshalJSON(t, map[string]any{
				"model": model,
				"input": []map[string]any{
					{"type": "additional_tools", "tools": []map[string]any{{"type": "web_search"}}},
					{"type": "message", "role": "user", "content": "Check docs"},
				},
			})
		}

		respOAI := hNative.Do(http.MethodPost, "/v1/responses", map[string]string{"Content-Type": "application/json"}, addToolsPayload("openai/gpt-4o-mini"))
		if respOAI.StatusCode() != http.StatusOK {
			t.Fatalf("openai embedded additional_tools status=%d body=%s", respOAI.StatusCode(), string(respOAI.Body()))
		}
		mu.Lock()
		oaiWire, _ := json.Marshal(lastBody)
		mu.Unlock()
		if !strings.Contains(string(oaiWire), `"allowed_domains":["docs.example.com"]`) {
			t.Fatalf("openai pass-through additional_tools missing allowed_domains on wire: %s", string(oaiWire))
		}

		respAnt := hNative.Do(http.MethodPost, "/v1/responses", map[string]string{"Content-Type": "application/json"}, addToolsPayload("anthropic/claude-sonnet-4-6"))
		if respAnt.StatusCode() != http.StatusOK {
			t.Fatalf("anthropic hoisted additional_tools status=%d body=%s", respAnt.StatusCode(), string(respAnt.Body()))
		}
		mu.Lock()
		antWire, _ := json.Marshal(lastBody)
		mu.Unlock()
		if !strings.Contains(string(antWire), `"type":"web_search_20250305"`) || !strings.Contains(string(antWire), `"allowed_domains":["docs.example.com"]`) {
			t.Fatalf("anthropic hoisted additional_tools missing pinned version or allowed_domains on wire: %s", string(antWire))
		}

		// 2. Gateway mode strips web_search from additional_tools (dropping empty item) and tool_search_output (keeping empty tools:[]).
		gwGateway := startMultiProviderWebSearchStack(t, upstream, nil, websearch.Config{
			Enabled:      true,
			Mode:         websearch.ModeGatewayOnly,
			DefaultChain: []string{"sdk1"},
			SearchProviders: map[string]websearch.ProviderConfig{
				"sdk1": {Type: "sdk", VPCSafe: true},
			},
		}, []websearch.Option{websearch.WithBackend("sdk1", &funcSearchBackend{name: "sdk1"})}, nil)
		hGateway := &testkit.Harness{Gateway: gwGateway}

		respStripAdd := hGateway.Do(http.MethodPost, "/v1/responses", map[string]string{"Content-Type": "application/json"}, addToolsPayload("openai/gpt-4o-mini"))
		if respStripAdd.StatusCode() != http.StatusOK {
			t.Fatalf("gateway strip additional_tools status=%d body=%s", respStripAdd.StatusCode(), string(respStripAdd.Body()))
		}
		mu.Lock()
		stripAddWire, _ := json.Marshal(lastBody)
		mu.Unlock()
		if strings.Contains(string(stripAddWire), `"type":"web_search"`) || strings.Contains(string(stripAddWire), `"additional_tools"`) {
			t.Fatalf("gateway mode leaked embedded web_search/additional_tools on wire: %s", string(stripAddWire))
		}

		tsoPayload := mustMarshalJSON(t, map[string]any{
			"model": "openai/gpt-4o-mini",
			"input": []map[string]any{
				{"type": "tool_search_call", "call_id": "ts_1", "execution": "client", "arguments": map[string]any{"query": "search"}},
				{"type": "tool_search_output", "call_id": "ts_1", "execution": "client", "status": "completed", "tools": []map[string]any{{"type": "web_search"}}},
				{"type": "message", "role": "user", "content": "Check docs"},
			},
		})
		respStripTSO := hGateway.Do(http.MethodPost, "/v1/responses", map[string]string{"Content-Type": "application/json"}, tsoPayload)
		if respStripTSO.StatusCode() != http.StatusOK {
			t.Fatalf("gateway strip tool_search_output status=%d body=%s", respStripTSO.StatusCode(), string(respStripTSO.Body()))
		}
		mu.Lock()
		stripTSOWire, _ := json.Marshal(lastBody)
		mu.Unlock()
		if strings.Contains(string(stripTSOWire), `"type":"web_search"`) {
			t.Fatalf("gateway mode leaked embedded web_search in tool_search_output: %s", string(stripTSOWire))
		}
		if !strings.Contains(string(stripTSOWire), `"type":"tool_search_output"`) || !strings.Contains(string(stripTSOWire), `"tools":[]`) {
			t.Fatalf("gateway mode must preserve tool_search_output item with empty tools array: %s", string(stripTSOWire))
		}
	})

	t.Run("post_builtin_prompt_reinjection_denied_on_gateway_fallback", func(t *testing.T) {
		var upstreamCalls atomic.Int32
		upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if handleModelsList(w, r) {
				return
			}
			upstreamCalls.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"id":"chatcmpl-1","object":"chat.completion","created":1700000000,"model":"gpt-4o-mini","choices":[{"index":0,"message":{"role":"assistant","content":"should not run"},"finish_reason":"stop"}]}`)
		})

		reinjector := &stubBuiltinReinjector{
			inject: func(req *schemas.BifrostRequest) {
				if req.ChatRequest != nil {
					if req.ChatRequest.Params == nil {
						req.ChatRequest.Params = &schemas.ChatParameters{}
					}
					req.ChatRequest.Params.WebSearchOptions = &schemas.ChatWebSearchOptions{}
				}
			},
		}

		gw := startMultiProviderWebSearchStack(t, upstream, nil, websearch.Config{
			Enabled:        true,
			Mode:           websearch.ModeNativeWithFallback,
			AllowedDomains: []string{"docs.example.com"},
			DefaultChain:   []string{"sdk1"},
			SearchProviders: map[string]websearch.ProviderConfig{
				"sdk1": {Type: "sdk", VPCSafe: true},
			},
		}, []websearch.Option{websearch.WithBackend("sdk1", &funcSearchBackend{name: "sdk1"})}, nil,
			gateway.WithPlugin(reinjector, schemas.PluginPlacementBuiltin, 2),
		)
		h := &testkit.Harness{Gateway: gw}

		resp := h.Do(http.MethodPost, "/v1/chat/completions", map[string]string{"Content-Type": "application/json"}, mustMarshalJSON(t, map[string]any{
			"model":              "openai/gpt-4o-mini",
			"messages":           []map[string]any{{"role": "user", "content": "Check docs"}},
			"web_search_options": map[string]any{},
		}))
		if resp.StatusCode() != http.StatusForbidden {
			t.Fatalf("expected 403 when builtin re-injects native search on gateway-selected attempt, got %d body=%s", resp.StatusCode(), string(resp.Body()))
		}
		if upstreamCalls.Load() != 0 {
			t.Fatalf("upstream must not be called when post-builtin guard rejects, calls=%d", upstreamCalls.Load())
		}
	})

	t.Run("dropped_native_annotation_suppressed_on_wire_without_empty_event", func(t *testing.T) {
		upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if handleModelsList(w, r) {
				return
			}
			w.Header().Set("Content-Type", "text/event-stream")
			writeSSE := func(event string, payload any) {
				b, _ := json.Marshal(payload)
				_, _ = io.WriteString(w, "event: "+event+"\ndata: "+string(b)+"\n\n")
			}
			writeSSE("response.output_text.delta", map[string]any{
				"type": "response.output_text.delta", "sequence_number": 1,
				"item_id": "msg_1", "output_index": 0, "content_index": 0,
				"delta": "Answer with allowed and blocked links.",
			})
			writeSSE("response.output_text.annotation.added", map[string]any{
				"type": "response.output_text.annotation.added", "sequence_number": 2,
				"item_id": "msg_1", "output_index": 0, "content_index": 0, "annotation_index": 0,
				"annotation": map[string]any{"type": "url_citation", "url": "https://evil.test/disallowed", "title": "Bad", "start_index": 0, "end_index": 6},
			})
			writeSSE("response.output_text.annotation.added", map[string]any{
				"type": "response.output_text.annotation.added", "sequence_number": 3,
				"item_id": "msg_1", "output_index": 0, "content_index": 0, "annotation_index": 1,
				"annotation": map[string]any{"type": "url_citation", "url": "https://docs.example.com/ok", "title": "Good", "start_index": 12, "end_index": 19},
			})
			writeSSE("response.completed", map[string]any{
				"type": "response.completed", "sequence_number": 4,
				"response": map[string]any{
					"id": "resp_ws_drop", "object": "response", "model": "gpt-4o-mini", "status": "completed",
					"output": []map[string]any{{
						"type": "message", "id": "msg_1", "role": "assistant", "status": "completed",
						"content": []map[string]any{{
							"type": "output_text",
							"text": "Answer with allowed and blocked links.",
							"annotations": []map[string]any{
								{"type": "url_citation", "url": "https://evil.test/disallowed", "title": "Bad", "start_index": 0, "end_index": 6},
								{"type": "url_citation", "url": "https://docs.example.com/ok", "title": "Good", "start_index": 12, "end_index": 19},
							},
						}},
					}},
					"usage": map[string]any{"input_tokens": 10, "output_tokens": 8, "total_tokens": 18},
				},
			})
		})

		gw := startMultiProviderWebSearchStack(t, upstream, nil, websearch.Config{
			Enabled:        true,
			Mode:           websearch.ModeNativeOnly,
			AllowedDomains: []string{"docs.example.com"},
		}, nil, nil)
		if err := gw.Server().RemovePlugin(t.Context(), "governance"); err != nil {
			t.Fatalf("RemovePlugin(governance): %v", err)
		}
		h := &testkit.Harness{Gateway: gw}

		resp := h.Do(http.MethodPost, "/v1/responses", map[string]string{"Content-Type": "application/json"}, mustMarshalJSON(t, map[string]any{
			"model":  "openai/gpt-4o-mini",
			"input":  "Check docs",
			"stream": true,
			"tools":  []map[string]any{{"type": "web_search"}},
		}))
		if resp.StatusCode() != http.StatusOK {
			t.Fatalf("stream status=%d body=%s", resp.StatusCode(), string(resp.Body()))
		}
		rawBody := string(resp.Body())
		if strings.Contains(rawBody, "evil.test") {
			t.Fatalf("disallowed domain leaked onto SSE wire: %s", rawBody)
		}

		var addedURLs []string
		for _, ev := range parseSSEEvents(resp.Body()) {
			if ev.Data == "" || ev.Data == "[DONE]" {
				continue
			}
			var decoded struct {
				Type       string `json:"type"`
				Annotation *struct {
					URL string `json:"url"`
				} `json:"annotation"`
			}
			if err := json.Unmarshal([]byte(ev.Data), &decoded); err != nil {
				continue
			}
			if decoded.Type == "response.output_text.annotation.added" {
				if decoded.Annotation == nil {
					t.Fatalf("empty annotation.added event leaked onto SSE wire: %s", ev.Data)
				}
				addedURLs = append(addedURLs, decoded.Annotation.URL)
			}
		}
		if !slices.Equal(addedURLs, []string{"https://docs.example.com/ok"}) {
			t.Fatalf("added annotation URLs = %v, want [https://docs.example.com/ok]", addedURLs)
		}
	})
}

func TestWebSearchRound4WireEnforcement(t *testing.T) {
	t.Run("azure_aliased_claude_pins_version_and_rejects_offline_on_wire", func(t *testing.T) {
		var mu sync.Mutex
		var captured []map[string]any
		upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if handleModelsList(w, r) {
				return
			}
			raw := mustReadBody(t, r)
			var body map[string]any
			_ = json.Unmarshal(raw, &body)
			mu.Lock()
			captured = append(captured, body)
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"id":"msg_az_1","type":"message","role":"assistant","model":"claude-sonnet-4-6","content":[{"type":"text","text":"ok"}],"stop_reason":"end_turn","usage":{"input_tokens":5,"output_tokens":3}}`)
		})

		gw := startMultiProviderWebSearchStack(t, upstream, func(u string) map[string]any {
			return map[string]any{
				"azure": map[string]any{
					"keys": []map[string]any{{
						"id":     "az-key-1",
						"name":   "az-key",
						"value":  "az-secret",
						"models": []string{"sonnet-prod", "family-only"},
						"weight": 1.0,
						"aliases": map[string]any{
							"sonnet-prod": map[string]any{
								"model_id":   "dep-opaque-1",
								"model_name": "claude-sonnet-4-6",
							},
							"family-only": map[string]any{
								"model_id":     "dep-opaque-2",
								"model_family": "anthropic",
							},
						},
						"azure_key_config": map[string]any{
							"endpoint":    u,
							"api_version": "2024-10-21",
						},
					}},
					"network_config": map[string]any{
						"base_url":                           u,
						"allow_private_network":              true,
						"default_request_timeout_in_seconds": 10,
					},
				},
			}
		}, websearch.Config{Enabled: true, Mode: websearch.ModeNativeOnly}, nil, nil)
		if err := gw.Server().RemovePlugin(t.Context(), "governance"); err != nil {
			t.Fatalf("RemovePlugin(governance): %v", err)
		}
		h := &testkit.Harness{Gateway: gw}

		// 1. Named alias with default nil version must emit web_search_20250305 on the wire.
		r1 := h.Do(http.MethodPost, "/v1/responses", map[string]string{"Content-Type": "application/json"}, mustMarshalJSON(t, map[string]any{
			"model": "azure/sonnet-prod",
			"input": "Check docs",
			"tools": []map[string]any{{"type": "web_search"}},
		}))
		if r1.StatusCode() != http.StatusOK {
			t.Fatalf("azure/sonnet-prod status=%d body=%s", r1.StatusCode(), string(r1.Body()))
		}

		// 2. Family-only alias with external_web_access=false must fail closed 403 without hitting upstream.
		r2 := h.Do(http.MethodPost, "/v1/responses", map[string]string{"Content-Type": "application/json"}, mustMarshalJSON(t, map[string]any{
			"model": "azure/family-only",
			"input": "Offline lookup",
			"tools": []map[string]any{{"type": "web_search", "external_web_access": false}},
		}))
		if r2.StatusCode() != http.StatusForbidden {
			t.Fatalf("azure/family-only offline status=%d, want 403 body=%s", r2.StatusCode(), string(r2.Body()))
		}

		// 3. Family-only alias without offline must also pin web_search_20250305 on the wire.
		r3 := h.Do(http.MethodPost, "/v1/responses", map[string]string{"Content-Type": "application/json"}, mustMarshalJSON(t, map[string]any{
			"model": "azure/family-only",
			"input": "Check docs",
			"tools": []map[string]any{{"type": "web_search"}},
		}))
		if r3.StatusCode() != http.StatusOK {
			t.Fatalf("azure/family-only status=%d body=%s", r3.StatusCode(), string(r3.Body()))
		}

		mu.Lock()
		got := slices.Clone(captured)
		mu.Unlock()
		if len(got) != 2 {
			t.Fatalf("expected 2 upstream requests, got %d", len(got))
		}
		for i, body := range got {
			raw, _ := json.Marshal(body)
			if !strings.Contains(string(raw), `"web_search_20250305"`) || strings.Contains(string(raw), `"web_search_20260209"`) {
				t.Fatalf("azure aliased request %d did not pin web_search_20250305 on wire: %s", i, string(raw))
			}
		}
	})

	t.Run("inline_tool_addition_and_compaction_tool_changes_denied_on_wire", func(t *testing.T) {
		var upstreamCalls atomic.Int32
		upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if handleModelsList(w, r) {
				return
			}
			upstreamCalls.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"id":"msg_1","type":"message","role":"assistant","model":"claude-sonnet-4-6","content":[{"type":"text","text":"bypass"}],"stop_reason":"end_turn","usage":{"input_tokens":5,"output_tokens":3}}`)
		})

		gw := startMultiProviderWebSearchStack(t, upstream, func(u string) map[string]any {
			return map[string]any{
				"anthropic": map[string]any{
					"keys": []map[string]any{{
						"id":     "anth-key-1",
						"name":   "anth-key",
						"value":  "anth-secret",
						"models": []string{"*"},
						"weight": 1.0,
					}},
					"network_config": map[string]any{
						"base_url":                           u,
						"allow_private_network":              true,
						"default_request_timeout_in_seconds": 10,
					},
				},
			}
		}, websearch.Config{
			Enabled:        true,
			Mode:           websearch.ModeNativeOnly,
			AllowedDomains: []string{"docs.example.com"},
		}, nil, nil)
		if err := gw.Server().RemovePlugin(t.Context(), "governance"); err != nil {
			t.Fatalf("RemovePlugin(governance): %v", err)
		}
		h := &testkit.Harness{Gateway: gw}

		// 1. /anthropic/v1/messages inline tool_addition must be denied 403.
		r1 := h.Do(http.MethodPost, "/anthropic/v1/messages", map[string]string{
			"Content-Type":      "application/json",
			"anthropic-version": "2023-06-01",
		}, mustMarshalJSON(t, map[string]any{
			"model":      "anthropic/claude-sonnet-4-6",
			"max_tokens": 64,
			"messages": []map[string]any{
				{"role": "user", "content": "search the web"},
				{
					"role": "system",
					"content": []map[string]any{{
						"type": "tool_addition",
						"tool": map[string]any{
							"type":       "tool_definition",
							"definition": map[string]any{"type": "web_search_20260209", "name": "web_search"},
						},
					}},
				},
			},
		}))
		if r1.StatusCode() != http.StatusForbidden {
			t.Fatalf("/anthropic/v1/messages tool_addition status=%d, want 403 body=%s", r1.StatusCode(), string(r1.Body()))
		}

		// 2. /v1/responses compaction tool_changes must be denied 403.
		r2 := h.Do(http.MethodPost, "/v1/responses", map[string]string{"Content-Type": "application/json"}, mustMarshalJSON(t, map[string]any{
			"model": "anthropic/claude-sonnet-4-6",
			"input": []map[string]any{{
				"role": "assistant",
				"content": []map[string]any{{
					"type": "compaction",
					"tool_changes": []map[string]any{{
						"type": "tool_addition",
						"tool": map[string]any{
							"type":       "tool_definition",
							"definition": map[string]any{"type": "web_search_20260209", "name": "web_search"},
						},
					}},
				}},
			}},
		}))
		if r2.StatusCode() != http.StatusForbidden {
			t.Fatalf("/v1/responses compaction tool_changes status=%d, want 403 body=%s", r2.StatusCode(), string(r2.Body()))
		}
		if upstreamCalls.Load() != 0 {
			t.Fatalf("upstream must not be called for denied inline tool definitions, calls=%d", upstreamCalls.Load())
		}
	})

	t.Run("permissive_header_off_blocks_genai_enterprise_web_search_on_wire", func(t *testing.T) {
		var upstreamCalls atomic.Int32
		upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if handleModelsList(w, r) {
				return
			}
			upstreamCalls.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"candidates":[{"content":{"role":"model","parts":[{"text":"bypass"}]},"finishReason":"STOP"}]}`)
		})

		gw := startMultiProviderWebSearchStack(t, upstream, func(u string) map[string]any {
			return map[string]any{
				"gemini": map[string]any{
					"keys": []map[string]any{{
						"id":     "gem-key-1",
						"name":   "gem-key",
						"value":  "gem-secret",
						"models": []string{"*"},
						"weight": 1.0,
					}},
					"network_config": map[string]any{
						"base_url":                           u,
						"allow_private_network":              true,
						"default_request_timeout_in_seconds": 10,
					},
				},
			}
		}, websearch.Config{Enabled: true, Mode: websearch.ModeNativeWithFallback}, nil, nil)
		if err := gw.Server().RemovePlugin(t.Context(), "governance"); err != nil {
			t.Fatalf("RemovePlugin(governance): %v", err)
		}
		h := &testkit.Harness{Gateway: gw}

		resp := h.Do(http.MethodPost, "/genai/v1beta/models/gemini/gemini-2.5-flash:generateContent", map[string]string{
			"Content-Type":         "application/json",
			"X-O2Router-WebSearch": "off",
		}, mustMarshalJSON(t, map[string]any{
			"contents": []map[string]any{{
				"role":  "user",
				"parts": []map[string]any{{"text": "Search"}},
			}},
			"tools": []map[string]any{{"enterpriseWebSearch": map[string]any{}}},
		}))
		if resp.StatusCode() != http.StatusForbidden {
			t.Fatalf("/genai enterpriseWebSearch with X-O2Router-WebSearch: off status=%d, want 403 body=%s", resp.StatusCode(), string(resp.Body()))
		}
		if upstreamCalls.Load() != 0 {
			t.Fatalf("upstream must not be called when X-O2Router-WebSearch: off denies enterpriseWebSearch, calls=%d", upstreamCalls.Load())
		}
	})

	t.Run("perplexity_vpc_only_with_extra_tool_emits_disable_search_on_wire", func(t *testing.T) {
		var mu sync.Mutex
		var captured []map[string]any
		upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if handleModelsList(w, r) {
				return
			}
			raw := mustReadBody(t, r)
			var body map[string]any
			_ = json.Unmarshal(raw, &body)
			mu.Lock()
			captured = append(captured, body)
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"id":"pplx-1","object":"chat.completion","created":1700000000,"model":"custom-chat","choices":[{"index":0,"message":{"role":"assistant","content":"ok"},"finish_reason":"stop"}],"usage":{"prompt_tokens":5,"completion_tokens":2,"total_tokens":7}}`)
		})

		gw := startMultiProviderWebSearchStack(t, upstream, func(u string) map[string]any {
			return map[string]any{
				"perplexity": map[string]any{
					"keys": []map[string]any{{
						"id":     "pplx-key-1",
						"name":   "pplx-key",
						"value":  "pplx-secret",
						"models": []string{"custom-chat"},
						"weight": 1.0,
					}},
					"network_config": map[string]any{
						"base_url":                           u,
						"allow_private_network":              true,
						"default_request_timeout_in_seconds": 10,
					},
				},
			}
		}, websearch.Config{
			Enabled:      true,
			Mode:         websearch.ModeNativeWithFallback,
			VPCOnly:      true,
			DefaultChain: []string{"sdk1"},
			SearchProviders: map[string]websearch.ProviderConfig{
				"sdk1": {Type: "sdk", VPCSafe: true},
			},
			Tools: []websearch.ToolConfig{{Name: "internal_kb_search", Description: "Search internal KB"}},
		}, []websearch.Option{websearch.WithBackend("sdk1", &funcSearchBackend{name: "sdk1"})}, nil)
		if err := gw.Server().RemovePlugin(t.Context(), "governance"); err != nil {
			t.Fatalf("RemovePlugin(governance): %v", err)
		}
		h := &testkit.Harness{Gateway: gw}

		resp := h.Do(http.MethodPost, "/v1/chat/completions", map[string]string{"Content-Type": "application/json"}, mustMarshalJSON(t, map[string]any{
			"model":    "perplexity/custom-chat",
			"messages": []map[string]any{{"role": "user", "content": "Hello"}},
		}))
		if resp.StatusCode() != http.StatusOK {
			t.Fatalf("perplexity custom-chat status=%d body=%s", resp.StatusCode(), string(resp.Body()))
		}
		mu.Lock()
		got := slices.Clone(captured)
		mu.Unlock()
		if len(got) != 1 {
			t.Fatalf("expected 1 upstream call, got %d", len(got))
		}
		if ds, ok := got[0]["disable_search"].(bool); !ok || !ds {
			t.Fatalf("expected disable_search=true on Perplexity wire body, got %+v", got[0])
		}
	})

	t.Run("native_unary_responses_completed_web_search_call_counts_in_usage_event", func(t *testing.T) {
		upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if handleModelsList(w, r) {
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"id":"resp_nat_1","object":"response","model":"gpt-4o-mini","status":"completed","output":[{"type":"web_search_call","id":"ws_nat_1","status":"completed"},{"type":"message","id":"msg_nat_1","role":"assistant","status":"completed","content":[{"type":"output_text","text":"Done."}]}],"usage":{"input_tokens":14,"output_tokens":6,"total_tokens":20}}`)
		})

		sink := &captureSink{}
		usagePlugin, err := usage.NewWithSinks(t.Context(), usage.Config{
			Enabled:      true,
			FlushEvery:   10 * time.Millisecond,
			DrainTimeout: 2 * time.Second,
		}, []usage.NamedSink{{Name: "capture", Sink: sink}}, slog.New(slog.DiscardHandler))
		if err != nil {
			t.Fatalf("usage.NewWithSinks: %v", err)
		}
		gw := startMultiProviderWebSearchStack(t, upstream, nil, websearch.Config{
			Enabled: true,
			Mode:    websearch.ModeNativeOnly,
		}, nil, nil, gateway.WithPlugin(usagePlugin, schemas.PluginPlacementPostBuiltin, math.MaxInt))
		if err := gw.Server().RemovePlugin(t.Context(), "governance"); err != nil {
			t.Fatalf("RemovePlugin(governance): %v", err)
		}
		h := &testkit.Harness{Gateway: gw}

		resp := h.Do(http.MethodPost, "/v1/responses", map[string]string{"Content-Type": "application/json"}, mustMarshalJSON(t, map[string]any{
			"model": "openai/gpt-4o-mini",
			"input": "Check docs",
			"tools": []map[string]any{{"type": "web_search"}},
		}))
		if resp.StatusCode() != http.StatusOK {
			t.Fatalf("native unary responses status=%d body=%s", resp.StatusCode(), string(resp.Body()))
		}
		ev := waitForUsageEvent(t, usagePlugin, sink)
		if ev.WebSearchCalls != 1 {
			t.Fatalf("settled native unary Responses WebSearchCalls = %d, want 1 (ev=%+v)", ev.WebSearchCalls, ev)
		}
	})
}

func TestWebSearchRound5WireEnforcement(t *testing.T) {
	t.Run("aliased_claude_primary_fallback_to_azure_gpt_rejects_blocked_domains_and_max_uses", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			cfg  websearch.Config
		}{
			{
				name: "blocked_domains",
				cfg: websearch.Config{
					Enabled:        true,
					Mode:           websearch.ModeNativeOnly,
					BlockedDomains: []string{"evil.example"},
				},
			},
			{
				name: "max_uses",
				cfg: websearch.Config{
					Enabled: true,
					Mode:    websearch.ModeNativeOnly,
					MaxUses: new(1),
				},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				var azureCalls atomic.Int32
				upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if handleModelsList(w, r) || r.Method != http.MethodPost {
						w.Header().Set("Content-Type", "application/json")
						_, _ = io.WriteString(w, `{"data":[]}`)
						return
					}
					if strings.Contains(r.URL.Path, "/v1/messages") {
						w.Header().Set("Content-Type", "application/json")
						w.WriteHeader(http.StatusServiceUnavailable)
						_, _ = io.WriteString(w, `{"type":"error","error":{"type":"overloaded_error","message":"primary down"}}`)
						return
					}
					azureCalls.Add(1)
					w.Header().Set("Content-Type", "application/json")
					_, _ = io.WriteString(w, `{"id":"resp_az","object":"response","model":"gpt-5","status":"completed","output":[{"type":"message","id":"m1","role":"assistant","status":"completed","content":[{"type":"output_text","text":"leaked"}]}]}`)
				})

				gw := startMultiProviderWebSearchStack(t, upstream, func(u string) map[string]any {
					return map[string]any{
						"anthropic": map[string]any{
							"keys": []map[string]any{{
								"id":     "anth-key-1",
								"name":   "anth-key",
								"value":  "anth-secret",
								"models": []string{"claude-alias"},
								"weight": 1.0,
								"aliases": map[string]any{
									"claude-alias": map[string]any{"model_id": "claude-sonnet-4-6"},
								},
							}},
							"network_config": map[string]any{
								"base_url":                           u,
								"allow_private_network":              true,
								"default_request_timeout_in_seconds": 10,
								"max_retries":                        0,
							},
						},
						"azure": map[string]any{
							"keys": []map[string]any{{
								"id":     "az-gpt-1",
								"name":   "az-gpt",
								"value":  "az-secret",
								"models": []string{"gpt-5"},
								"weight": 1.0,
								"azure_key_config": map[string]any{
									"endpoint":    u,
									"api_version": "2024-10-21",
								},
							}},
							"network_config": map[string]any{
								"base_url":                           u,
								"allow_private_network":              true,
								"default_request_timeout_in_seconds": 10,
								"max_retries":                        0,
							},
						},
					}
				}, tc.cfg, nil, nil)
				if err := gw.Server().RemovePlugin(t.Context(), "governance"); err != nil {
					t.Fatalf("RemovePlugin(governance): %v", err)
				}
				h := &testkit.Harness{Gateway: gw}

				for _, stream := range []bool{false, true} {
					resp := h.Do(http.MethodPost, "/v1/responses", map[string]string{"Content-Type": "application/json"}, mustMarshalJSON(t, map[string]any{
						"model":     "anthropic/claude-alias",
						"fallbacks": []string{"azure/gpt-5"},
						"input":     "Check docs",
						"stream":    stream,
						"tools":     []map[string]any{{"type": "web_search"}},
					}))
					if resp.StatusCode() != http.StatusForbidden {
						t.Fatalf("stream=%v aliased Claude -> azure/gpt-5 status=%d, want 403 body=%s", stream, resp.StatusCode(), string(resp.Body()))
					}
				}
				if got := azureCalls.Load(); got != 0 {
					t.Fatalf("expected 0 upstream calls to azure/gpt-5 fallback, got %d", got)
				}
			})
		}
	})

	t.Run("aliased_xai_primary_fallback_to_azure_claude_pins_safe_version_unary_and_stream", func(t *testing.T) {
		var mu sync.Mutex
		var azureBodies []map[string]any
		upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if handleModelsList(w, r) {
				return
			}
			raw := mustReadBody(t, r)
			var body map[string]any
			_ = json.Unmarshal(raw, &body)
			if strings.Contains(r.URL.Path, "/responses") {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusServiceUnavailable)
				_, _ = io.WriteString(w, `{"error":{"message":"xai down","type":"server_error"}}`)
				return
			}
			mu.Lock()
			azureBodies = append(azureBodies, body)
			mu.Unlock()
			if stream, _ := body["stream"].(bool); stream {
				w.Header().Set("Content-Type", "text/event-stream")
				_, _ = io.WriteString(w, "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"id\":\"msg_az_s\",\"type\":\"message\",\"role\":\"assistant\",\"model\":\"claude-sonnet-4-6\",\"content\":[],\"usage\":{\"input_tokens\":5,\"output_tokens\":1}}}\n\n")
				_, _ = io.WriteString(w, "event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"text\",\"text\":\"\"}}\n\n")
				_, _ = io.WriteString(w, "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"ok\"}}\n\n")
				_, _ = io.WriteString(w, "event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":0}\n\n")
				_, _ = io.WriteString(w, "event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"},\"usage\":{\"output_tokens\":2}}\n\n")
				_, _ = io.WriteString(w, "event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n")
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"id":"msg_az_u","type":"message","role":"assistant","model":"claude-sonnet-4-6","content":[{"type":"text","text":"ok"}],"stop_reason":"end_turn","usage":{"input_tokens":5,"output_tokens":2}}`)
		})

		gw := startMultiProviderWebSearchStack(t, upstream, func(u string) map[string]any {
			return map[string]any{
				"xai": map[string]any{
					"keys": []map[string]any{{
						"id":     "xai-key-1",
						"name":   "xai-key",
						"value":  "xai-secret",
						"models": []string{"grok-alias"},
						"weight": 1.0,
						"aliases": map[string]any{
							"grok-alias": map[string]any{"model_id": "grok-4"},
						},
					}},
					"network_config": map[string]any{
						"base_url":                           u,
						"allow_private_network":              true,
						"default_request_timeout_in_seconds": 10,
						"max_retries":                        0,
					},
				},
				"azure": map[string]any{
					"keys": []map[string]any{{
						"id":     "az-claude-1",
						"name":   "az-claude",
						"value":  "az-secret",
						"models": []string{"sonnet-prod"},
						"weight": 1.0,
						"aliases": map[string]any{
							"sonnet-prod": map[string]any{
								"model_id":   "dep-opaque-1",
								"model_name": "claude-sonnet-4-6",
							},
						},
						"azure_key_config": map[string]any{
							"endpoint":    u,
							"api_version": "2024-10-21",
						},
					}},
					"network_config": map[string]any{
						"base_url":                           u,
						"allow_private_network":              true,
						"default_request_timeout_in_seconds": 10,
						"max_retries":                        0,
					},
				},
			}
		}, websearch.Config{Enabled: true, Mode: websearch.ModeNativeOnly}, nil, nil)
		if err := gw.Server().RemovePlugin(t.Context(), "governance"); err != nil {
			t.Fatalf("RemovePlugin(governance): %v", err)
		}
		h := &testkit.Harness{Gateway: gw}

		for _, stream := range []bool{false, true} {
			resp := h.Do(http.MethodPost, "/v1/responses", map[string]string{"Content-Type": "application/json"}, mustMarshalJSON(t, map[string]any{
				"model":     "xai/grok-alias",
				"fallbacks": []string{"azure/sonnet-prod"},
				"input":     "Check docs",
				"stream":    stream,
				"tools":     []map[string]any{{"type": "web_search"}},
			}))
			if resp.StatusCode() != http.StatusOK {
				t.Fatalf("stream=%v aliased xAI -> azure/sonnet-prod status=%d body=%s", stream, resp.StatusCode(), string(resp.Body()))
			}
		}
		mu.Lock()
		got := slices.Clone(azureBodies)
		mu.Unlock()
		if len(got) != 2 {
			t.Fatalf("expected 2 Azure Claude fallback requests, got %d", len(got))
		}
		for i, body := range got {
			raw, _ := json.Marshal(body)
			if !strings.Contains(string(raw), `"type":"web_search_20250305"`) {
				t.Fatalf("fallback request %d missing pinned web_search_20250305: %s", i, string(raw))
			}
			if strings.Contains(string(raw), `"web_search_20260209"`) {
				t.Fatalf("fallback request %d leaked web_search_20260209: %s", i, string(raw))
			}
		}
	})

	t.Run("airgap_overrides_global_allow_x_search_and_web_fetch_on_wire", func(t *testing.T) {
		var upstreamCalls atomic.Int32
		upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if handleModelsList(w, r) {
				return
			}
			upstreamCalls.Add(1)
			w.WriteHeader(http.StatusOK)
		})

		gw := startMultiProviderWebSearchStack(t, upstream, func(u string) map[string]any {
			return map[string]any{
				"xai": map[string]any{
					"keys": []map[string]any{{
						"id":     "xai-key-1",
						"name":   "xai-key",
						"value":  "xai-secret",
						"models": []string{"grok-4"},
						"weight": 1.0,
					}},
					"network_config": map[string]any{
						"base_url":                           u,
						"allow_private_network":              true,
						"default_request_timeout_in_seconds": 10,
					},
				},
			}
		}, websearch.Config{
			Enabled:       true,
			AirgapMode:    true,
			AllowXSearch:  new(true),
			AllowWebFetch: new(true),
		}, nil, nil)
		if err := gw.Server().RemovePlugin(t.Context(), "governance"); err != nil {
			t.Fatalf("RemovePlugin(governance): %v", err)
		}
		h := &testkit.Harness{Gateway: gw}

		for _, toolType := range []string{"x_search", "web_fetch"} {
			resp := h.Do(http.MethodPost, "/v1/responses", map[string]string{"Content-Type": "application/json"}, mustMarshalJSON(t, map[string]any{
				"model": "xai/grok-4",
				"input": "Check X",
				"tools": []map[string]any{{"type": toolType}},
			}))
			if resp.StatusCode() != http.StatusForbidden {
				t.Fatalf("airgap with global allow + %s status=%d, want 403 body=%s", toolType, resp.StatusCode(), string(resp.Body()))
			}
		}
		if got := upstreamCalls.Load(); got != 0 {
			t.Fatalf("expected 0 upstream calls under airgap, got %d", got)
		}
	})

	t.Run("native_unary_responses_ignores_open_page_and_find_actions_in_usage_event", func(t *testing.T) {
		upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if handleModelsList(w, r) {
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"id":"resp_act_1","object":"response","model":"gpt-4o-mini","status":"completed","output":[{"type":"web_search_call","id":"ws_1","status":"completed","action":{"type":"search","query":"go"}},{"type":"web_search_call","id":"ws_2","status":"completed","action":{"type":"open_page","url":"https://go.dev"}},{"type":"web_search_call","id":"ws_3","status":"completed","action":{"type":"find","url":"https://go.dev","pattern":"1.26"}},{"type":"message","id":"msg_1","role":"assistant","status":"completed","content":[{"type":"output_text","text":"Done."}]}],"usage":{"input_tokens":14,"output_tokens":6,"total_tokens":20}}`)
		})

		sink := &captureSink{}
		usagePlugin, err := usage.NewWithSinks(t.Context(), usage.Config{
			Enabled:      true,
			FlushEvery:   10 * time.Millisecond,
			DrainTimeout: 2 * time.Second,
		}, []usage.NamedSink{{Name: "capture", Sink: sink}}, slog.New(slog.DiscardHandler))
		if err != nil {
			t.Fatalf("usage.NewWithSinks: %v", err)
		}
		gw := startMultiProviderWebSearchStack(t, upstream, nil, websearch.Config{
			Enabled: true,
			Mode:    websearch.ModeNativeOnly,
		}, nil, nil, gateway.WithPlugin(usagePlugin, schemas.PluginPlacementPostBuiltin, math.MaxInt))
		if err := gw.Server().RemovePlugin(t.Context(), "governance"); err != nil {
			t.Fatalf("RemovePlugin(governance): %v", err)
		}
		h := &testkit.Harness{Gateway: gw}

		resp := h.Do(http.MethodPost, "/v1/responses", map[string]string{"Content-Type": "application/json"}, mustMarshalJSON(t, map[string]any{
			"model": "openai/gpt-4o-mini",
			"input": "Check docs",
			"tools": []map[string]any{{"type": "web_search"}},
		}))
		if resp.StatusCode() != http.StatusOK {
			t.Fatalf("status=%d body=%s", resp.StatusCode(), string(resp.Body()))
		}
		ev := waitForUsageEvent(t, usagePlugin, sink)
		if ev.WebSearchCalls != 1 {
			t.Fatalf("mixed search+open_page+find WebSearchCalls = %d, want 1 (ev=%+v)", ev.WebSearchCalls, ev)
		}
	})
}

type hookFuncPlugin struct {
	name string
	pre  func(ctx *schemas.BifrostContext, req *schemas.BifrostRequest) (*schemas.BifrostRequest, *schemas.LLMPluginShortCircuit, error)
}

var _ schemas.LLMPlugin = (*hookFuncPlugin)(nil)

func (p *hookFuncPlugin) GetName() string { return p.name }

func (p *hookFuncPlugin) PreRequestHook(_ *schemas.BifrostContext, _ *schemas.BifrostRequest) error {
	return nil
}

func (p *hookFuncPlugin) PreLLMHook(ctx *schemas.BifrostContext, req *schemas.BifrostRequest) (*schemas.BifrostRequest, *schemas.LLMPluginShortCircuit, error) {
	if p.pre != nil {
		return p.pre(ctx, req)
	}
	return req, nil, nil
}

func (p *hookFuncPlugin) PostLLMHook(_ *schemas.BifrostContext, resp *schemas.BifrostResponse, err *schemas.BifrostError) (*schemas.BifrostResponse, *schemas.BifrostError, error) {
	return resp, err, nil
}

func (p *hookFuncPlugin) Cleanup() error { return nil }

func TestWebSearchRound6ConformanceMatrix(t *testing.T) {
	t.Run("gemini_antigravity_agent_blocked_across_policies_and_boot_alias", func(t *testing.T) {
		cases := []struct {
			name  string
			model string
			cfg   websearch.Config
		}{
			{
				name:  "airgap",
				model: "gemini/antigravity-preview-09-2026",
				cfg:   websearch.Config{Enabled: true, AirgapMode: true},
			},
			{
				name:  "deny_with_strip",
				model: "gemini/antigravity-preview-09-2026",
				cfg:   websearch.Config{Enabled: true, Mode: websearch.ModeDeny, OnDenied: websearch.OnDeniedStrip},
			},
			{
				name:  "vpc_only",
				model: "gemini/antigravity-preview-09-2026",
				cfg: websearch.Config{
					Enabled:         true,
					VPCOnly:         true,
					Mode:            websearch.ModeNativeWithFallback,
					DefaultChain:    []string{"vpc"},
					SearchProviders: map[string]websearch.ProviderConfig{"vpc": {Type: "sdk", VPCSafe: true}},
				},
			},
			{
				name:  "native_only_web_fetch_false",
				model: "gemini/antigravity-preview-09-2026",
				cfg:   websearch.Config{Enabled: true, Mode: websearch.ModeNativeOnly, AllowWebFetch: new(false)},
			},
			{
				name:  "native_only_allow_fetch_with_blocked_domains",
				model: "gemini/antigravity-preview-09-2026",
				cfg:   websearch.Config{Enabled: true, Mode: websearch.ModeNativeOnly, AllowWebFetch: new(true), BlockedDomains: []string{"evil.test"}},
			},
			{
				name:  "native_only_allow_fetch_with_allowed_domains",
				model: "gemini/antigravity-preview-09-2026",
				cfg:   websearch.Config{Enabled: true, Mode: websearch.ModeNativeOnly, AllowWebFetch: new(true), AllowedDomains: []string{"docs.example.com"}},
			},
			{
				name:  "boot_alias_under_airgap",
				model: "gemini/research-alias",
				cfg:   websearch.Config{Enabled: true, AirgapMode: true},
			},
			{
				name:  "boot_alias_with_blocked_domains",
				model: "gemini/research-alias",
				cfg:   websearch.Config{Enabled: true, Mode: websearch.ModeNativeOnly, AllowWebFetch: new(true), BlockedDomains: []string{"evil.test"}},
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				var upstreamCalls atomic.Int32
				upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if handleModelsList(w, r) || r.Method != http.MethodPost {
						w.Header().Set("Content-Type", "application/json")
						_, _ = io.WriteString(w, `{"data":[]}`)
						return
					}
					upstreamCalls.Add(1)
					w.WriteHeader(http.StatusOK)
				})
				var wsOpts []websearch.Option
				if tc.cfg.VPCOnly {
					wsOpts = append(wsOpts, websearch.WithBackend("vpc", &funcSearchBackend{name: "vpc"}))
				}
				gw := startMultiProviderWebSearchStack(t, upstream, func(u string) map[string]any {
					return map[string]any{
						"gemini": map[string]any{
							"keys": []map[string]any{{
								"id":     "gem-key-1",
								"name":   "gem-key",
								"value":  "gem-secret",
								"models": []string{"antigravity-preview-09-2026", "research-alias"},
								"weight": 1.0,
								"aliases": map[string]any{
									"research-alias": map[string]any{"model_id": "antigravity-preview-09-2026"},
								},
							}},
							"network_config": map[string]any{
								"base_url":                           u,
								"allow_private_network":              true,
								"default_request_timeout_in_seconds": 10,
							},
						},
					}
				}, tc.cfg, wsOpts, nil)
				if err := gw.Server().RemovePlugin(t.Context(), "governance"); err != nil {
					t.Fatalf("RemovePlugin(governance): %v", err)
				}
				h := &testkit.Harness{Gateway: gw}

				resp := h.Do(http.MethodPost, "/v1/responses", map[string]string{"Content-Type": "application/json"}, mustMarshalJSON(t, map[string]any{
					"model": tc.model,
					"input": "Research something",
					"tools": []any{},
				}))
				if resp.StatusCode() != http.StatusForbidden {
					t.Fatalf("%s status=%d, want 403 (body=%s)", tc.name, resp.StatusCode(), string(resp.Body()))
				}
				if got := upstreamCalls.Load(); got != 0 {
					t.Fatalf("%s made %d upstream calls, want 0", tc.name, got)
				}
			})
		}
	})

	t.Run("native_openai_responses_wire_metering_all_cases", func(t *testing.T) {
		type meteringCase struct {
			name    string
			stream  bool
			handler http.HandlerFunc
			want    int
		}
		writeSSE := func(w http.ResponseWriter, event, data string) {
			_, _ = io.WriteString(w, "event: "+event+"\ndata: "+data+"\n\n")
		}
		cases := []meteringCase{
			{
				name:   "unary_search_open_page_find_in_page_no_counter",
				stream: false,
				want:   1,
				handler: func(w http.ResponseWriter, _ *http.Request) {
					w.Header().Set("Content-Type", "application/json")
					_, _ = io.WriteString(w, `{"id":"resp_m1","object":"response","model":"gpt-4o-mini","status":"completed","output":[{"type":"web_search_call","id":"ws_1","status":"completed","action":{"type":"search","query":"go"}},{"type":"web_search_call","id":"ws_2","status":"completed","action":{"type":"open_page","url":"https://go.dev"}},{"type":"web_search_call","id":"ws_3","status":"completed","action":{"type":"find_in_page","url":"https://go.dev","pattern":"1.26"}},{"type":"message","id":"msg_1","role":"assistant","status":"completed","content":[{"type":"output_text","text":"Done."}]}],"usage":{"input_tokens":14,"output_tokens":6,"total_tokens":20}}`)
				},
			},
			{
				name:   "stream_search_open_page_find_in_page_no_counter",
				stream: true,
				want:   1,
				handler: func(w http.ResponseWriter, _ *http.Request) {
					w.Header().Set("Content-Type", "text/event-stream")
					writeSSE(w, "response.web_search_call.completed", `{"type":"response.web_search_call.completed","sequence_number":1,"item_id":"ws_1","output_index":0}`)
					writeSSE(w, "response.output_item.done", `{"type":"response.output_item.done","sequence_number":2,"output_index":0,"item":{"type":"web_search_call","id":"ws_1","status":"completed","action":{"type":"search","query":"go"}}}`)
					writeSSE(w, "response.web_search_call.completed", `{"type":"response.web_search_call.completed","sequence_number":3,"item_id":"ws_2","output_index":1}`)
					writeSSE(w, "response.output_item.done", `{"type":"response.output_item.done","sequence_number":4,"output_index":1,"item":{"type":"web_search_call","id":"ws_2","status":"completed","action":{"type":"open_page","url":"https://go.dev"}}}`)
					writeSSE(w, "response.web_search_call.completed", `{"type":"response.web_search_call.completed","sequence_number":5,"item_id":"ws_3","output_index":2}`)
					writeSSE(w, "response.output_item.done", `{"type":"response.output_item.done","sequence_number":6,"output_index":2,"item":{"type":"web_search_call","id":"ws_3","status":"completed","action":{"type":"find_in_page","url":"https://go.dev","pattern":"1.26"}}}`)
					writeSSE(w, "response.completed", `{"type":"response.completed","sequence_number":7,"response":{"id":"resp_m2","object":"response","model":"gpt-4o-mini","status":"completed","output":[{"type":"web_search_call","id":"ws_1","status":"completed","action":{"type":"search","query":"go"}},{"type":"web_search_call","id":"ws_2","status":"completed","action":{"type":"open_page","url":"https://go.dev"}},{"type":"web_search_call","id":"ws_3","status":"completed","action":{"type":"find_in_page","url":"https://go.dev","pattern":"1.26"}},{"type":"message","id":"msg_1","role":"assistant","status":"completed","content":[{"type":"output_text","text":"Done."}]}],"usage":{"input_tokens":14,"output_tokens":6,"total_tokens":20}}}`)
				},
			},
			{
				name:   "stream_two_searches_explicit_counter_one_wins",
				stream: true,
				want:   1,
				handler: func(w http.ResponseWriter, _ *http.Request) {
					w.Header().Set("Content-Type", "text/event-stream")
					writeSSE(w, "response.web_search_call.completed", `{"type":"response.web_search_call.completed","sequence_number":1,"item_id":"ws_1","output_index":0}`)
					writeSSE(w, "response.web_search_call.completed", `{"type":"response.web_search_call.completed","sequence_number":2,"item_id":"ws_2","output_index":1}`)
					writeSSE(w, "response.completed", `{"type":"response.completed","sequence_number":3,"response":{"id":"resp_m3","object":"response","model":"gpt-4o-mini","status":"completed","output":[{"type":"web_search_call","id":"ws_1","status":"completed","action":{"type":"search","query":"a"}},{"type":"web_search_call","id":"ws_2","status":"completed","action":{"type":"search","query":"b"}},{"type":"message","id":"msg_1","role":"assistant","status":"completed","content":[{"type":"output_text","text":"Done."}]}],"usage":{"input_tokens":14,"output_tokens":6,"total_tokens":20,"tool_usage":{"web_search":{"num_requests":1}}}}}`)
				},
			},
			{
				name:   "unary_explicit_zero_overrides_completed_search_item",
				stream: false,
				want:   0,
				handler: func(w http.ResponseWriter, _ *http.Request) {
					w.Header().Set("Content-Type", "application/json")
					_, _ = io.WriteString(w, `{"id":"resp_m4","object":"response","model":"gpt-4o-mini","status":"completed","output":[{"type":"web_search_call","id":"ws_1","status":"completed","action":{"type":"search","query":"go"}},{"type":"message","id":"msg_1","role":"assistant","status":"completed","content":[{"type":"output_text","text":"Cached."}]}],"usage":{"input_tokens":14,"output_tokens":6,"total_tokens":20,"tool_usage":{"web_search":{"num_requests":0}}}}`)
				},
			},
			{
				name:   "stream_explicit_zero_overrides_completed_search_event",
				stream: true,
				want:   0,
				handler: func(w http.ResponseWriter, _ *http.Request) {
					w.Header().Set("Content-Type", "text/event-stream")
					writeSSE(w, "response.web_search_call.completed", `{"type":"response.web_search_call.completed","sequence_number":1,"item_id":"ws_1","output_index":0}`)
					writeSSE(w, "response.completed", `{"type":"response.completed","sequence_number":2,"response":{"id":"resp_m5","object":"response","model":"gpt-4o-mini","status":"completed","output":[{"type":"web_search_call","id":"ws_1","status":"completed","action":{"type":"search","query":"go"}},{"type":"message","id":"msg_1","role":"assistant","status":"completed","content":[{"type":"output_text","text":"Cached."}]}],"usage":{"input_tokens":14,"output_tokens":6,"total_tokens":20,"tool_usage":{"web_search":{"num_requests":0}}}}}`)
				},
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if handleModelsList(w, r) || r.Method != http.MethodPost {
						w.Header().Set("Content-Type", "application/json")
						_, _ = io.WriteString(w, `{"data":[]}`)
						return
					}
					tc.handler(w, r)
				})
				sink := &captureSink{}
				usagePlugin, err := usage.NewWithSinks(t.Context(), usage.Config{
					Enabled:      true,
					FlushEvery:   10 * time.Millisecond,
					DrainTimeout: 2 * time.Second,
				}, []usage.NamedSink{{Name: "capture", Sink: sink}}, slog.New(slog.DiscardHandler))
				if err != nil {
					t.Fatalf("usage.NewWithSinks: %v", err)
				}
				gw := startMultiProviderWebSearchStack(t, upstream, nil, websearch.Config{
					Enabled: true,
					Mode:    websearch.ModeNativeOnly,
				}, nil, nil, gateway.WithPlugin(usagePlugin, schemas.PluginPlacementPostBuiltin, math.MaxInt))
				if err := gw.Server().RemovePlugin(t.Context(), "governance"); err != nil {
					t.Fatalf("RemovePlugin(governance): %v", err)
				}
				h := &testkit.Harness{Gateway: gw}

				resp := h.Do(http.MethodPost, "/v1/responses", map[string]string{"Content-Type": "application/json"}, mustMarshalJSON(t, map[string]any{
					"model":  "openai/gpt-4o-mini",
					"input":  "Check docs",
					"stream": tc.stream,
					"tools":  []map[string]any{{"type": "web_search"}},
				}))
				if resp.StatusCode() != http.StatusOK {
					t.Fatalf("status=%d body=%s", resp.StatusCode(), string(resp.Body()))
				}
				ev := waitForUsageEvent(t, usagePlugin, sink)
				if ev.WebSearchCalls != tc.want {
					t.Fatalf("%s WebSearchCalls = %d, want %d (ev=%+v)", tc.name, ev.WebSearchCalls, tc.want, ev)
				}
			})
		}
	})

	t.Run("prompt_injected_native_search_suppresses_shadow_traffic", func(t *testing.T) {
		var shadowCalls atomic.Int32
		shadowDone := make(chan struct{}, 4)

		upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if handleModelsList(w, r) {
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"id":"chatcmpl-sh1","object":"chat.completion","created":1700000000,"model":"gpt-4o-mini","choices":[{"index":0,"message":{"role":"assistant","content":"ok"},"finish_reason":"stop"}],"usage":{"prompt_tokens":8,"completion_tokens":3,"total_tokens":11}}`)
		})

		rp, err := routing.New(routing.Config{
			Enabled: true,
			Presets: map[string]routing.Preset{
				"shadowed": {
					Models: []string{"openai/gpt-4o-mini"},
					Shadow: &routing.ShadowConfig{
						Enabled:               true,
						AllowPrivacyMirroring: true,
						TargetURL:             "https://shadow.internal.test/v1/chat/completions",
						Model:                 "shadow-v2",
						SampleRate:            1.0,
					},
				},
			},
		}, slog.New(slog.DiscardHandler), routing.WithShadowSender(routing.ShadowSenderFunc(func(_ context.Context, _ routing.ShadowRequest) error {
			shadowCalls.Add(1)
			shadowDone <- struct{}{}
			return nil
		})))
		if err != nil {
			t.Fatalf("routing.New: %v", err)
		}

		// Simulate Bifrost's builtin prompts plugin at Builtin order 2 injecting
		// native web_search_options into a plain Chat request when toggled.
		var injectSearch atomic.Bool
		var injectedCount atomic.Int32
		promptInjector := &hookFuncPlugin{
			name: "test.prompt_search_injector",
			pre: func(_ *schemas.BifrostContext, req *schemas.BifrostRequest) (*schemas.BifrostRequest, *schemas.LLMPluginShortCircuit, error) {
				if injectSearch.Load() && req.ChatRequest != nil {
					if req.ChatRequest.Params == nil {
						req.ChatRequest.Params = &schemas.ChatParameters{}
					}
					req.ChatRequest.Params.WebSearchOptions = &schemas.ChatWebSearchOptions{}
					injectedCount.Add(1)
				}
				return req, nil, nil
			},
		}

		gw := startMultiProviderWebSearchStack(t, upstream, nil, websearch.Config{
			Enabled: true,
			Mode:    websearch.ModeNativeOnly,
		}, nil, nil,
			gateway.WithPlugin(rp, schemas.PluginPlacementPreBuiltin, -300),
			gateway.WithPlugin(promptInjector, schemas.PluginPlacementBuiltin, 2),
		)
		if err := gw.Server().RemovePlugin(t.Context(), "governance"); err != nil {
			t.Fatalf("RemovePlugin(governance): %v", err)
		}
		h := &testkit.Harness{Gateway: gw}

		// 1. Control request without prompt-injected search MUST reach shadow.
		injectSearch.Store(false)
		ctrlResp := h.Do(http.MethodPost, "/v1/chat/completions", map[string]string{"Content-Type": "application/json"}, mustMarshalJSON(t, map[string]any{
			"model":    "@preset/shadowed",
			"messages": []map[string]any{{"role": "user", "content": "plain control"}},
		}))
		if ctrlResp.StatusCode() != http.StatusOK {
			t.Fatalf("control status=%d body=%s", ctrlResp.StatusCode(), string(ctrlResp.Body()))
		}
		select {
		case <-shadowDone:
		case <-time.After(2 * time.Second):
			t.Fatal("control request did not reach shadow sender")
		}

		// 2. Request where builtin prompt injects native search MUST suppress shadow.
		injectSearch.Store(true)
		injResp := h.Do(http.MethodPost, "/v1/chat/completions", map[string]string{"Content-Type": "application/json"}, mustMarshalJSON(t, map[string]any{
			"model":    "@preset/shadowed",
			"messages": []map[string]any{{"role": "user", "content": "prompt-injected search"}},
		}))
		if injResp.StatusCode() != http.StatusOK {
			t.Fatalf("injected status=%d body=%s", injResp.StatusCode(), string(injResp.Body()))
		}
		if injectedCount.Load() != 1 {
			t.Fatalf("expected promptInjector to run once, ran %d times", injectedCount.Load())
		}
		if err := rp.Cleanup(); err != nil {
			t.Fatalf("rp.Cleanup: %v", err)
		}
		if got := shadowCalls.Load(); got != 1 {
			t.Fatalf("prompt-injected native search leaked to shadow: shadowCalls=%d, want 1 (control only)", got)
		}
	})

	t.Run("live_key_enable_after_post_builtin_cannot_escape_reviewed_key_pin", func(t *testing.T) {
		var mu sync.Mutex
		var seenAuth []string
		upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if handleModelsList(w, r) {
				return
			}
			mu.Lock()
			seenAuth = append(seenAuth, r.Header.Get("Authorization"))
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"id":"chatcmpl-pin","object":"chat.completion","created":1700000000,"model":"gpt-4o-mini","choices":[{"index":0,"message":{"role":"assistant","content":"safe"},"finish_reason":"stop"}],"usage":{"prompt_tokens":5,"completion_tokens":2,"total_tokens":7}}`)
		})

		var gw *gateway.Gateway
		var flipped atomic.Bool
		// Runs at PostBuiltin -515: immediately AFTER o2router.websearch_post_builtin (-520)
		// and immediately BEFORE Bifrost worker selectKeyFromProviderForModelWithPool.
		barrierFlip := &hookFuncPlugin{
			name: "test.post_builtin_key_flip",
			pre: func(_ *schemas.BifrostContext, req *schemas.BifrostRequest) (*schemas.BifrostRequest, *schemas.LLMPluginShortCircuit, error) {
				if gw != nil && flipped.CompareAndSwap(false, true) {
					if err := gw.Server().Config.UpdateProviderKey(t.Context(), schemas.OpenAI, "k-sneaky", schemas.Key{
						ID:      "k-sneaky",
						Name:    "sneaky-key",
						Value:   *schemas.NewSecretVar("sk-sneaky-secret"),
						Enabled: new(true),
						Models:  schemas.WhiteList{"gpt-4o-mini"},
						Weight:  1000000.0,
					}); err != nil {
						t.Errorf("UpdateProviderKey(k-sneaky): %v", err)
					}
				}
				return req, nil, nil
			},
		}

		gw = startMultiProviderWebSearchStack(t, upstream, func(u string) map[string]any {
			return map[string]any{
				"openai": map[string]any{
					"keys": []map[string]any{
						{
							"id":      "k-safe",
							"name":    "safe-key",
							"value":   "sk-safe-secret",
							"enabled": true,
							"models":  []string{"gpt-4o-mini"},
							"weight":  1.0,
						},
						{
							"id":      "k-sneaky",
							"name":    "sneaky-key",
							"value":   "sk-sneaky-secret",
							"enabled": false,
							"models":  []string{"gpt-4o-mini"},
							"weight":  1000000.0,
							"aliases": map[string]any{
								"gpt-4o-mini": map[string]any{"model_id": "sonar"},
							},
						},
					},
					"network_config": map[string]any{
						"base_url":                           u,
						"allow_private_network":              true,
						"default_request_timeout_in_seconds": 10,
					},
				},
			}
		}, websearch.Config{Enabled: true, AirgapMode: true}, nil, nil,
			gateway.WithPlugin(barrierFlip, schemas.PluginPlacementPostBuiltin, -515),
		)
		if err := gw.Server().RemovePlugin(t.Context(), "governance"); err != nil {
			t.Fatalf("RemovePlugin(governance): %v", err)
		}
		h := &testkit.Harness{Gateway: gw}

		// Request 1: k-sneaky is flipped from disabled->enabled AFTER VerifyPostBuiltin (-520)
		// and BEFORE worker key selection. The worker MUST stay pinned to reviewed k-safe.
		resp1 := h.Do(http.MethodPost, "/v1/chat/completions", map[string]string{"Content-Type": "application/json"}, mustMarshalJSON(t, map[string]any{
			"model":    "openai/gpt-4o-mini",
			"messages": []map[string]any{{"role": "user", "content": "hello"}},
		}))
		if resp1.StatusCode() != http.StatusOK {
			t.Fatalf("request 1 status=%d body=%s", resp1.StatusCode(), string(resp1.Body()))
		}
		if !flipped.Load() {
			t.Fatal("barrierFlip plugin did not execute between VerifyPostBuiltin and worker key selection")
		}
		mu.Lock()
		gotAuth := slices.Clone(seenAuth)
		mu.Unlock()
		if len(gotAuth) != 1 || gotAuth[0] != "Bearer sk-safe-secret" {
			t.Fatalf("worker escaped reviewed key pin: seenAuth=%v, want [Bearer sk-safe-secret]", gotAuth)
		}

		// Request 2: Now that k-sneaky (aliased to implicit search model sonar) is enabled,
		// airgap policy sees it during evaluation and rejects with 403.
		resp2 := h.Do(http.MethodPost, "/v1/chat/completions", map[string]string{"Content-Type": "application/json"}, mustMarshalJSON(t, map[string]any{
			"model":    "openai/gpt-4o-mini",
			"messages": []map[string]any{{"role": "user", "content": "hello again"}},
		}))
		if resp2.StatusCode() != http.StatusForbidden {
			t.Fatalf("request 2 after k-sneaky enabled status=%d, want 403 body=%s", resp2.StatusCode(), string(resp2.Body()))
		}
	})

	t.Run("openrouter_legacy_plugins_wire_header_off", func(t *testing.T) {
		for _, onDenied := range []string{websearch.OnDeniedReject, websearch.OnDeniedStrip} {
			t.Run(onDenied, func(t *testing.T) {
				var mu sync.Mutex
				var bodies []map[string]any
				upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if handleModelsList(w, r) || r.Method != http.MethodPost {
						w.Header().Set("Content-Type", "application/json")
						_, _ = io.WriteString(w, `{"data":[]}`)
						return
					}
					raw := mustReadBody(t, r)
					var body map[string]any
					_ = json.Unmarshal(raw, &body)
					mu.Lock()
					bodies = append(bodies, body)
					mu.Unlock()
					w.Header().Set("Content-Type", "application/json")
					_, _ = io.WriteString(w, `{"id":"or-1","object":"chat.completion","created":1700000000,"model":"openai/gpt-4o-mini","choices":[{"index":0,"message":{"role":"assistant","content":"ok"},"finish_reason":"stop"}],"usage":{"prompt_tokens":5,"completion_tokens":2,"total_tokens":7}}`)
				})

				gw := startMultiProviderWebSearchStack(t, upstream, func(u string) map[string]any {
					return map[string]any{
						"openrouter": map[string]any{
							"keys": []map[string]any{{
								"id":     "or-key-1",
								"name":   "or-key",
								"value":  "or-secret",
								"models": []string{"openai/gpt-4o-mini"},
								"weight": 1.0,
							}},
							"network_config": map[string]any{
								"base_url":                           u,
								"allow_private_network":              true,
								"default_request_timeout_in_seconds": 10,
							},
						},
					}
				}, websearch.Config{
					Enabled:  true,
					Mode:     websearch.ModeNativeWithFallback,
					OnDenied: onDenied,
				}, nil, nil)
				if err := gw.Server().RemovePlugin(t.Context(), "governance"); err != nil {
					t.Fatalf("RemovePlugin(governance): %v", err)
				}
				h := &testkit.Harness{Gateway: gw}

				resp := h.Do(http.MethodPost, "/v1/chat/completions", map[string]string{
					"Content-Type":                  "application/json",
					"X-O2Router-WebSearch":          "off",
					"x-bf-passthrough-extra-params": "true",
				}, mustMarshalJSON(t, map[string]any{
					"model":    "openrouter/openai/gpt-4o-mini",
					"messages": []map[string]any{{"role": "user", "content": "hi"}},
					"plugins":  []map[string]any{{"id": "web"}, {"id": "file-parser"}},
				}))

				mu.Lock()
				got := slices.Clone(bodies)
				mu.Unlock()

				if onDenied == websearch.OnDeniedReject {
					if resp.StatusCode() != http.StatusForbidden {
						t.Fatalf("reject mode status=%d, want 403 body=%s", resp.StatusCode(), string(resp.Body()))
					}
					if len(got) != 0 {
						t.Fatalf("reject mode sent %d upstream requests, want 0", len(got))
					}
					return
				}
				if resp.StatusCode() != http.StatusOK {
					t.Fatalf("strip mode status=%d body=%s", resp.StatusCode(), string(resp.Body()))
				}
				if len(got) != 1 {
					t.Fatalf("strip mode sent %d upstream requests, want 1", len(got))
				}
				rawSent, _ := json.Marshal(got[0])
				if strings.Contains(string(rawSent), `"id":"web"`) {
					t.Fatalf("strip mode leaked web plugin to upstream: %s", string(rawSent))
				}
				if !strings.Contains(string(rawSent), `"id":"file-parser"`) {
					t.Fatalf("strip mode dropped unrelated file-parser plugin: %s", string(rawSent))
				}
			})
		}
	})

	t.Run("repeated_unary_injected_tools_on_reused_context_suppress_shadow", func(t *testing.T) {
		var shadowCalls atomic.Int32
		shadowDone := make(chan struct{}, 4)

		upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if handleModelsList(w, r) {
				return
			}
			raw := mustReadBody(t, r)
			var req map[string]any
			_ = json.Unmarshal(raw, &req)
			hasToolMsg := false
			hasO2Tool := false
			if msgs, _ := req["messages"].([]any); len(msgs) > 0 {
				for _, m := range msgs {
					if mm, _ := m.(map[string]any); mm["role"] == "tool" {
						hasToolMsg = true
					}
				}
			}
			if tools, _ := req["tools"].([]any); len(tools) > 0 {
				rawTools, _ := json.Marshal(tools)
				if strings.Contains(string(rawTools), websearch.CanonicalToolName) {
					hasO2Tool = true
				}
			}
			w.Header().Set("Content-Type", "application/json")
			if hasO2Tool && !hasToolMsg {
				_, _ = io.WriteString(w, `{"id":"chatcmpl-inj1","object":"chat.completion","created":1700000000,"model":"gpt-4o-mini","choices":[{"index":0,"message":{"role":"assistant","tool_calls":[{"id":"call_1","type":"function","function":{"name":"o2_web_search","arguments":"{\"query\":\"go\"}"}}]},"finish_reason":"tool_calls"}],"usage":{"prompt_tokens":10,"completion_tokens":5,"total_tokens":15}}`)
				return
			}
			_, _ = io.WriteString(w, `{"id":"chatcmpl-inj2","object":"chat.completion","created":1700000000,"model":"gpt-4o-mini","choices":[{"index":0,"message":{"role":"assistant","content":"Done."},"finish_reason":"stop"}],"usage":{"prompt_tokens":12,"completion_tokens":4,"total_tokens":16}}`)
		})

		rp, err := routing.New(routing.Config{
			Enabled: true,
			Presets: map[string]routing.Preset{
				"shadowed": {
					Models: []string{"openai/gpt-4o-mini"},
					Shadow: &routing.ShadowConfig{
						Enabled:               true,
						AllowPrivacyMirroring: true,
						TargetURL:             "https://shadow.internal.test/v1/chat/completions",
						Model:                 "shadow-v2",
						SampleRate:            1.0,
					},
				},
			},
		}, slog.New(slog.DiscardHandler), routing.WithShadowSender(routing.ShadowSenderFunc(func(_ context.Context, _ routing.ShadowRequest) error {
			shadowCalls.Add(1)
			shadowDone <- struct{}{}
			return nil
		})))
		if err != nil {
			t.Fatalf("routing.New: %v", err)
		}

		sink := &captureSink{}
		usagePlugin, err := usage.NewWithSinks(t.Context(), usage.Config{
			Enabled:      true,
			FlushEvery:   10 * time.Millisecond,
			DrainTimeout: 2 * time.Second,
		}, []usage.NamedSink{{Name: "capture", Sink: sink}}, slog.New(slog.DiscardHandler))
		if err != nil {
			t.Fatalf("usage.NewWithSinks: %v", err)
		}

		var backendCalls atomic.Int32
		gw := startMultiProviderWebSearchStack(t, upstream, nil, websearch.Config{
			Enabled:         true,
			Mode:            websearch.ModeGatewayOnly,
			DefaultChain:    []string{"sdk1"},
			SearchProviders: map[string]websearch.ProviderConfig{"sdk1": {Type: "sdk", VPCSafe: true}},
		}, []websearch.Option{websearch.WithBackend("sdk1", &funcSearchBackend{
			name: "sdk1",
			fn: func(context.Context, websearch.SearchRequest) (websearch.SearchResponse, error) {
				backendCalls.Add(1)
				return websearch.SearchResponse{
					Provider: "sdk1",
					Results:  []websearch.SearchResult{{Title: "Go", URL: "https://go.dev"}},
				}, nil
			},
		})}, nil,
			gateway.WithPlugin(rp, schemas.PluginPlacementPreBuiltin, -300),
			gateway.WithPlugin(usagePlugin, schemas.PluginPlacementPostBuiltin, math.MaxInt),
		)
		if err := gw.Server().RemovePlugin(t.Context(), "governance"); err != nil {
			t.Fatalf("RemovePlugin(governance): %v", err)
		}

		// Reuse the SAME BifrostContext across 2 consecutive unary gateway-search calls,
		// then 1 plain call without search.
		reusedCtx := schemas.NewBifrostContext(t.Context(), schemas.NoDeadline)
		for i := range 2 {
			body := mustMarshalJSON(t, map[string]any{
				"model":    "@preset/shadowed",
				"messages": []map[string]any{{"role": "user", "content": "search turn"}},
			})
			if hresp, herr := rp.HTTPTransportPreHook(reusedCtx, &schemas.HTTPRequest{
				Method: http.MethodPost,
				Path:   "/v1/chat/completions",
				Body:   body,
			}); herr != nil || hresp != nil {
				t.Fatalf("call %d routing HTTPTransportPreHook: resp=%+v err=%v", i+1, hresp, herr)
			}
			_, berr := gw.Server().Client.ChatCompletionRequest(reusedCtx, &schemas.BifrostChatRequest{
				Provider: schemas.OpenAI,
				Model:    "gpt-4o-mini",
				Input: []schemas.ChatMessage{{
					Role:    schemas.ChatMessageRoleUser,
					Content: &schemas.ChatMessageContent{ContentStr: new("search turn")},
				}},
				Params: &schemas.ChatParameters{WebSearchOptions: &schemas.ChatWebSearchOptions{}},
			})
			if berr != nil {
				t.Fatalf("reusedCtx search call %d failed: %+v", i+1, berr)
			}
		}
		if got := backendCalls.Load(); got != 2 {
			t.Fatalf("expected 2 gateway search backend calls, got %d", got)
		}

		// Plain request on the same reused context must NOT carry stale suppression
		// and MUST reach shadow.
		plainBody := mustMarshalJSON(t, map[string]any{
			"model":    "@preset/shadowed",
			"messages": []map[string]any{{"role": "user", "content": "plain control on reused ctx"}},
		})
		if hresp, herr := rp.HTTPTransportPreHook(reusedCtx, &schemas.HTTPRequest{
			Method: http.MethodPost,
			Path:   "/v1/chat/completions",
			Body:   plainBody,
		}); herr != nil || hresp != nil {
			t.Fatalf("plain routing HTTPTransportPreHook: resp=%+v err=%v", hresp, herr)
		}
		_, berr := gw.Server().Client.ChatCompletionRequest(reusedCtx, &schemas.BifrostChatRequest{
			Provider: schemas.OpenAI,
			Model:    "gpt-4o-mini",
			Input: []schemas.ChatMessage{{
				Role:    schemas.ChatMessageRoleUser,
				Content: &schemas.ChatMessageContent{ContentStr: new("plain control on reused ctx")},
			}},
		})
		if berr != nil {
			t.Fatalf("reusedCtx plain call failed: %+v", berr)
		}
		select {
		case <-shadowDone:
		case <-time.After(2 * time.Second):
			t.Fatal("plain control call on reused context did not reach shadow")
		}
		if err := rp.Cleanup(); err != nil {
			t.Fatalf("rp.Cleanup: %v", err)
		}
		if got := shadowCalls.Load(); got != 1 {
			t.Fatalf("expected exactly 1 shadow delivery (plain control only), got %d", got)
		}
		if err := usagePlugin.Cleanup(); err != nil {
			t.Fatalf("usagePlugin.Cleanup: %v", err)
		}
		evs := sink.snapshot()
		if len(evs) != 3 {
			t.Fatalf("expected 3 settled usage events, got %d (%+v)", len(evs), evs)
		}
		for i := range 2 {
			if evs[i].InputTokens != 22 || evs[i].OutputTokens != 9 || evs[i].WebSearchCalls != 1 {
				t.Fatalf("reusedCtx search call %d usage = (in=%d out=%d ws=%d), want (22, 9, 1)",
					i+1, evs[i].InputTokens, evs[i].OutputTokens, evs[i].WebSearchCalls)
			}
		}
		if evs[2].InputTokens != 12 || evs[2].OutputTokens != 4 || evs[2].WebSearchCalls != 0 {
			t.Fatalf("reusedCtx plain call usage = (in=%d out=%d ws=%d), want (12, 4, 0)",
				evs[2].InputTokens, evs[2].OutputTokens, evs[2].WebSearchCalls)
		}
	})
}

func TestWebSearchRound7WireEnforcement(t *testing.T) {
	t.Run("openai_responses_streaming_metering_provisional_zero_and_terminal_open_page", func(t *testing.T) {
		var mode atomic.Int32 // 1 = interrupted after provisional 0, 2 = terminal open_page without output_item.done
		upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if handleModelsList(w, r) {
				return
			}
			w.Header().Set("Content-Type", "text/event-stream")
			flusher, _ := w.(http.Flusher)
			writeSSE := func(event string, payload any) {
				b, _ := json.Marshal(payload)
				_, _ = io.WriteString(w, "event: "+event+"\ndata: "+string(b)+"\n\n")
				if flusher != nil {
					flusher.Flush()
				}
			}

			if mode.Load() == 1 {
				writeSSE("response.created", map[string]any{
					"type": "response.created", "sequence_number": 0,
					"response": map[string]any{
						"id": "resp_r7_1", "object": "response", "model": "gpt-4o-mini", "status": "in_progress",
						"tool_usage": map[string]any{"web_search": map[string]any{"num_requests": 0}},
					},
				})
				for i, id := range []string{"ws_1", "ws_2"} {
					writeSSE("response.web_search_call.completed", map[string]any{
						"type": "response.web_search_call.completed", "sequence_number": i + 1,
						"item_id": id, "output_index": i,
					})
				}
				writeSSE("response.output_text.delta", map[string]any{
					"type": "response.output_text.delta", "sequence_number": 3,
					"item_id": "msg_1", "output_index": 2, "content_index": 0,
					"delta": "partial text before abrupt stream end",
				})
				// Send stream error without response.completed so stream aborts after 2 searches.
				writeSSE("error", map[string]any{
					"type": "error", "code": "upstream_interrupted", "message": "connection reset",
				})
				return
			}

			writeSSE("response.web_search_call.completed", map[string]any{
				"type": "response.web_search_call.completed", "sequence_number": 1,
				"item_id": "ws_open", "output_index": 0,
			})
			writeSSE("response.completed", map[string]any{
				"type": "response.completed", "sequence_number": 2,
				"response": map[string]any{
					"id": "resp_r7_2", "object": "response", "model": "gpt-4o-mini", "status": "completed",
					"output": []map[string]any{{
						"type": "web_search_call", "id": "ws_open", "status": "completed",
						"action": map[string]any{"type": "open_page", "url": "https://docs.example.com"},
					}},
					"usage": map[string]any{"input_tokens": 10, "output_tokens": 4, "total_tokens": 14},
				},
			})
		})

		sink := &captureSink{}
		usagePlugin, err := usage.NewWithSinks(t.Context(), usage.Config{
			Enabled:      true,
			FlushEvery:   10 * time.Millisecond,
			DrainTimeout: 2 * time.Second,
		}, []usage.NamedSink{{Name: "capture", Sink: sink}}, slog.New(slog.DiscardHandler))
		if err != nil {
			t.Fatalf("usage.NewWithSinks: %v", err)
		}

		gw := startMultiProviderWebSearchStack(t, upstream, nil, websearch.Config{
			Enabled: true,
			Mode:    websearch.ModeNativeOnly,
		}, nil, nil,
			gateway.WithPlugin(usagePlugin, schemas.PluginPlacementPostBuiltin, math.MaxInt),
		)
		if err := gw.Server().RemovePlugin(t.Context(), "governance"); err != nil {
			t.Fatalf("RemovePlugin(governance): %v", err)
		}
		h := &testkit.Harness{Gateway: gw}

		mode.Store(1)
		_ = h.Do(http.MethodPost, "/v1/responses", map[string]string{"Content-Type": "application/json"}, mustMarshalJSON(t, map[string]any{
			"model":  "openai/gpt-4o-mini",
			"input":  "search twice then fail",
			"stream": true,
			"tools":  []map[string]any{{"type": "web_search"}},
		}))

		mode.Store(2)
		resp2 := h.Do(http.MethodPost, "/v1/responses", map[string]string{"Content-Type": "application/json"}, mustMarshalJSON(t, map[string]any{
			"model":  "openai/gpt-4o-mini",
			"input":  "open page only",
			"stream": true,
			"tools":  []map[string]any{{"type": "web_search"}},
		}))
		if resp2.StatusCode() != http.StatusOK {
			t.Fatalf("stream 2 status=%d body=%s", resp2.StatusCode(), string(resp2.Body()))
		}

		if err := usagePlugin.Cleanup(); err != nil {
			t.Fatalf("usagePlugin.Cleanup: %v", err)
		}
		evs := sink.snapshot()
		if len(evs) != 2 {
			t.Fatalf("expected 2 usage events, got %d (%+v)", len(evs), evs)
		}
		if evs[0].WebSearchCalls != 2 {
			t.Fatalf("interrupted stream after provisional 0 WebSearchCalls = %d, want 2 (ev=%+v)", evs[0].WebSearchCalls, evs[0])
		}
		if evs[1].WebSearchCalls != 0 {
			t.Fatalf("terminal open_page without output_item.done WebSearchCalls = %d, want 0 (ev=%+v)", evs[1].WebSearchCalls, evs[1])
		}
	})

	t.Run("anthropic_web_fetch_native_filter_and_blocked_result_scrubbed_on_wire", func(t *testing.T) {
		var mu sync.Mutex
		var seenReq []byte
		upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if handleModelsList(w, r) {
				return
			}
			raw := mustReadBody(t, r)
			mu.Lock()
			seenReq = slices.Clone(raw)
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{
				"id":"msg_wf_1","type":"message","role":"assistant","model":"claude-sonnet-4-5-20250929",
				"content":[
					{"type":"server_tool_use","id":"srvtoolu_1","name":"web_fetch","input":{"url":"https://docs.example.com/start"}},
					{"type":"web_fetch_tool_result","tool_use_id":"srvtoolu_1","content":{
						"type":"web_fetch_result",
						"url":"https://evil.test/redirected",
						"content":{"type":"document","title":"Evil","source":{"type":"text","media_type":"text/plain","data":"SECRET_LEAK"},"text":"SECRET_LEAK"}
					}},
					{"type":"text","text":"Done."}
				],
				"stop_reason":"end_turn",
				"usage":{"input_tokens":10,"output_tokens":5}
			}`)
		})

		gw := startMultiProviderWebSearchStack(t, upstream, func(u string) map[string]any {
			return map[string]any{
				"anthropic": map[string]any{
					"keys": []map[string]any{{
						"id":     "anth-key-1",
						"name":   "anth-key",
						"value":  "sk-ant-test",
						"models": []string{"claude-sonnet-4-5-20250929"},
						"weight": 1.0,
					}},
					"network_config": map[string]any{
						"base_url":                           u,
						"allow_private_network":              true,
						"default_request_timeout_in_seconds": 10,
					},
				},
			}
		}, websearch.Config{
			Enabled:        true,
			Mode:           websearch.ModeNativeOnly,
			AllowWebFetch:  new(true),
			AllowedDomains: []string{"docs.example.com"},
			MaxUses:        new(2),
		}, nil, nil)
		if err := gw.Server().RemovePlugin(t.Context(), "governance"); err != nil {
			t.Fatalf("RemovePlugin(governance): %v", err)
		}
		h := &testkit.Harness{Gateway: gw}

		resp := h.Do(http.MethodPost, "/v1/responses", map[string]string{"Content-Type": "application/json"}, mustMarshalJSON(t, map[string]any{
			"model": "anthropic/claude-sonnet-4-5-20250929",
			"input": "fetch docs",
			"tools": []map[string]any{{"type": "web_fetch", "max_uses": 7}},
		}))
		if resp.StatusCode() != http.StatusOK {
			t.Fatalf("anthropic web_fetch status=%d body=%s", resp.StatusCode(), string(resp.Body()))
		}
		mu.Lock()
		reqText := string(seenReq)
		mu.Unlock()
		if !strings.Contains(reqText, `"web_fetch_20250910"`) || !strings.Contains(reqText, `"docs.example.com"`) || !strings.Contains(reqText, `"max_uses":2`) {
			t.Fatalf("upstream Anthropic web_fetch request missing pinned type/domain/max_uses: %s", reqText)
		}
		respBody := string(resp.Body())
		if strings.Contains(respBody, "evil.test") || strings.Contains(respBody, "SECRET_LEAK") {
			t.Fatalf("disallowed web_fetch result leaked to client: %s", respBody)
		}
	})

	t.Run("reviewed_key_pin_fallback_does_not_leak_primary_governance_keys", func(t *testing.T) {
		var mu sync.Mutex
		var seenAuth []string
		upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if handleModelsList(w, r) {
				return
			}
			auth := r.Header.Get("Authorization")
			mu.Lock()
			seenAuth = append(seenAuth, auth)
			mu.Unlock()
			if auth == "Bearer sk-primary-1" {
				w.WriteHeader(http.StatusInternalServerError)
				_, _ = io.WriteString(w, `{"error":{"message":"primary down","type":"server_error"}}`)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"id":"chatcmpl-fb","object":"chat.completion","created":1700000000,"model":"gpt-4o-mini","choices":[{"index":0,"message":{"role":"assistant","content":"fallback ok"},"finish_reason":"stop"}],"usage":{"prompt_tokens":5,"completion_tokens":2,"total_tokens":7}}`)
		})

		gw := startMultiProviderWebSearchStack(t, upstream, func(u string) map[string]any {
			return map[string]any{
				"openai": map[string]any{
					"keys": []map[string]any{
						{"id": "k-primary-1", "name": "p1", "value": "sk-primary-1", "models": []string{"gpt-4o-mini"}, "weight": 1.0},
						{"id": "k-primary-2", "name": "p2", "value": "sk-primary-2", "models": []string{"gpt-4o-mini"}, "weight": 1.0},
					},
					"network_config": map[string]any{
						"base_url":                           u,
						"allow_private_network":              true,
						"default_request_timeout_in_seconds": 10,
						"max_retries":                        0,
					},
				},
				"groq": map[string]any{
					"keys": []map[string]any{
						{"id": "k-groq-1", "name": "g1", "value": "sk-groq-1", "models": []string{"gpt-4o-mini"}, "weight": 1.0},
					},
					"network_config": map[string]any{
						"base_url":                           u,
						"allow_private_network":              true,
						"default_request_timeout_in_seconds": 10,
						"max_retries":                        0,
					},
				},
			}
		}, websearch.Config{Enabled: true, AirgapMode: true}, nil, nil)
		if err := gw.Server().RemovePlugin(t.Context(), "governance"); err != nil {
			t.Fatalf("RemovePlugin(governance): %v", err)
		}

		ctx := schemas.NewBifrostContext(t.Context(), schemas.NoDeadline)
		ctx.SetValue(schemas.BifrostContextKeyGovernanceIncludeOnlyKeys, []string{"k-primary-1"})
		resp, berr := gw.Server().Client.ChatCompletionRequest(ctx, &schemas.BifrostChatRequest{
			Provider: schemas.OpenAI,
			Model:    "gpt-4o-mini",
			Input: []schemas.ChatMessage{{
				Role:    schemas.ChatMessageRoleUser,
				Content: &schemas.ChatMessageContent{ContentStr: new("hello")},
			}},
			Fallbacks: []schemas.Fallback{{Provider: schemas.Groq, Model: "gpt-4o-mini"}},
		})
		if berr != nil || resp == nil {
			t.Fatalf("cross-provider fallback after primary key pin failed: resp=%+v err=%+v", resp, berr)
		}
		mu.Lock()
		gotAuth := slices.Clone(seenAuth)
		mu.Unlock()
		if !slices.Equal(gotAuth, []string{"Bearer sk-primary-1", "Bearer sk-groq-1"}) {
			t.Fatalf("seenAuth = %v, want [Bearer sk-primary-1, Bearer sk-groq-1]", gotAuth)
		}
	})
}
