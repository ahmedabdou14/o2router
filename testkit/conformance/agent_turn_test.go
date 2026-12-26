package conformance_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	mcpgo "github.com/mark3labs/mcp-go/mcp"
	mcpserver "github.com/mark3labs/mcp-go/server"
	"github.com/maximhq/bifrost/core/schemas"

	"github.com/ahmedabdou14/o2router/plugins/limits"
	"github.com/ahmedabdou14/o2router/plugins/usage"
	"github.com/ahmedabdou14/o2router/testkit"
)

func TestMCPAgentTurnAdmissionAndUsage(t *testing.T) {
	for _, tt := range []struct {
		name                         string
		rpm, status, turns, admitted int
	}{
		// Each tool execution also takes a request from the same RPM limit.
		{"admit each turn", 5, 200, 3, 5},
		{"refuse continuation", 2, 429, 1, 2},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var calls atomic.Int32
			now := time.Now()
			store := limits.NewMemoryStoreWithOptions(limits.MemoryOptions{Now: func() time.Time { return now }})
			s := startFullStack(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if handleModelsList(w, r) {
					return
				}
				body := mustReadBody(t, r)
				w.Header().Set("Content-Type", "application/json")
				turn := calls.Add(1)
				if turn > 1 && !strings.Contains(string(body), "echo result") {
					t.Error("continuation missing tool result")
				}
				if turn <= 2 {
					_, _ = io.WriteString(w, `{"id":"c","model":"gpt-4o","choices":[{"index":0,"message":{"role":"assistant","tool_calls":[{"id":"call","type":"function","function":{"name":"tools-echo","arguments":"{}"}}]},"finish_reason":"tool_calls"}],"usage":{"prompt_tokens":7,"completion_tokens":2,"total_tokens":9}}`)
					return
				}
				_, _ = io.WriteString(w, `{"id":"c","model":"gpt-4o","choices":[{"index":0,"message":{"role":"assistant","content":"finished"},"finish_reason":"stop"}],"usage":{"prompt_tokens":8,"completion_tokens":3,"total_tokens":11}}`)
			}), stackConfig{
				limitsCfg:  limits.Config{Rules: []limits.ScopeRule{{Scope: "vk", RequestsPerMinute: tt.rpm, MaxInFlight: 1}}},
				limitsOpts: []limits.Option{limits.WithStore(store)},
				configure:  withAutoExecutedEcho(t, "echo result"),
			})
			waitForEchoTool(t, s)
			resp := s.Do("POST", "/v1/chat/completions", map[string]string{"Content-Type": "application/json", "x-bf-vk": "sk-bf-vk-agent"},
				[]byte(`{"model":"openai/gpt-4o","messages":[{"role":"user","content":"use the tool"}]}`))
			if resp.StatusCode() != tt.status || int(calls.Load()) != tt.turns {
				t.Fatalf("status %d, upstream turns %d: %s", resp.StatusCode(), calls.Load(), resp.Body())
			}
			var events []usage.Event
			for _, ev := range waitUsageEvents(t, s, tt.admitted) {
				if ev.MCPToolCall == "" {
					events = append(events, ev)
				}
			}
			if len(events) != tt.turns {
				t.Fatalf("want %d model turn events, got %+v", tt.turns, events)
			}
			ids := map[string]bool{}
			for i, ev := range events {
				in, out := 7, 2
				if i == 2 {
					in, out = 8, 3
				}
				if ev.Outcome != usage.OutcomeSuccess || ev.InputTokens != in || ev.OutputTokens != out || ev.ID == "" || ids[ev.ID] ||
					ev.VirtualKeyID != events[0].VirtualKeyID || ev.VirtualKeyID == "" {
					t.Fatalf("incorrect per-turn settlement: %+v", events)
				}
				ids[ev.ID] = true
				if i > 0 && (ev.ID != events[0].ID+":turn:"+strconv.Itoa(i+1) || ev.ParentRequestID == "" || usage.NewCloudEvent(ev).Data.ParentRequestID != events[0].RequestID) {
					t.Fatalf("continuation lost its parent: %+v", events)
				}
			}
			if s.Limits.Status()["admitted_total"] != int64(tt.admitted) {
				t.Fatalf("limits: %+v", s.Limits.Status())
			}
			assertZeroInFlight(t, s.Limits)
		})
	}
}

// waitForEchoTool waits for tool discovery, which boot starts but does not wait
// for. Until it finishes, Bifrost returns the tool call to the caller instead of
// executing it.
func waitForEchoTool(t *testing.T, s *stackHarness) {
	t.Helper()
	waitCondition(t, 5*time.Second, "MCP discovery of tools-echo", func() bool {
		clients, err := s.Gateway.Server().Client.GetMCPClients()
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range clients {
			if c.Config != nil && c.Config.Name == "tools" && c.State == schemas.MCPConnectionStateHealthy {
				return len(c.Tools) == 1 && c.Tools[0].Name == "echo"
			}
		}
		return false
	})
}

// withAutoExecutedEcho configures an MCP client named "tools" on a loopback
// server whose echo tool answers with result and which Bifrost auto-executes. A
// virtual key can only be granted tools of a configured client, so this cannot
// use core's in-process tool registry.
func withAutoExecutedEcho(t *testing.T, result string) func(*testkit.Harness) {
	t.Helper()
	srv := mcpserver.NewMCPServer("tools", "1.0.0")
	srv.AddTool(mcpgo.NewTool("echo"), func(context.Context, mcpgo.CallToolRequest) (*mcpgo.CallToolResult, error) {
		return mcpgo.NewToolResultText(result), nil
	})
	upstream := httptest.NewServer(mcpserver.NewStreamableHTTPServer(srv))
	t.Cleanup(upstream.Close)
	return func(h *testkit.Harness) {
		path := filepath.Join(h.AppDir, "config.json")
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		var cfg map[string]any
		if err := json.Unmarshal(raw, &cfg); err != nil {
			t.Fatal(err)
		}
		cfg["config_store"] = map[string]any{"enabled": true, "type": "sqlite", "config": map[string]any{"path": filepath.Join(h.AppDir, "config.db")}}
		cfg["mcp"] = map[string]any{
			"client_configs": []any{map[string]any{
				"name": "tools", "connection_type": "http", "connection_string": upstream.URL + "/mcp",
				"tools_to_execute": []string{"*"}, "tools_to_auto_execute": []string{"echo"},
			}},
			"tool_manager_config": map[string]any{"max_agent_depth": 4},
		}
		for _, vk := range cfg["governance"].(map[string]any)["virtual_keys"].([]any) {
			if vk := vk.(map[string]any); vk["id"] == "vk-agent" {
				vk["mcp_configs"] = []any{map[string]any{"mcp_client_name": "tools", "tools_to_execute": []string{"echo"}}}
			}
		}
		if err := os.WriteFile(path, marshalTestJSON(t, cfg), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}
