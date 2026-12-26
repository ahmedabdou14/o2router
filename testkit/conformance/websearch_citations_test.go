package conformance_test

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ahmedabdou14/o2router/internal/websearchctx"
	"github.com/ahmedabdou14/o2router/plugins/pii"
	"github.com/ahmedabdou14/o2router/plugins/usage"
	"github.com/ahmedabdou14/o2router/plugins/websearch"
	"github.com/ahmedabdou14/o2router/testkit"
)

func waitForUsageEvent(t *testing.T, u *usage.Plugin, sink *captureSink) usage.Event {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if events := sink.snapshot(); len(events) > 0 {
			return events[len(events)-1]
		}
		time.Sleep(15 * time.Millisecond)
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
