package conformance_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fasthttp/websocket"
	"github.com/maximhq/bifrost/core/schemas"

	"github.com/ahmedabdou14/o2router/edge"
	"github.com/ahmedabdou14/o2router/gateway"
	"github.com/ahmedabdou14/o2router/plugins/cachesalt"
	"github.com/ahmedabdou14/o2router/plugins/limits"
	"github.com/ahmedabdou14/o2router/plugins/usage"
)

func TestResponsesWebSocketTurns(t *testing.T) {
	const marker = "tester@example.com"
	const completed = `{"type":"response.completed","response":{"id":"r","model":"gpt-4o","status":"completed","output":[],"usage":{"input_tokens":11,"output_tokens":2,"total_tokens":13}}}`
	for _, native := range []bool{false, true} {
		t.Run(map[bool]string{true: "native", false: "HTTP bridge"}[native], func(t *testing.T) {
			var calls atomic.Int32
			const partial = `{"type":"response.output_text.delta","item_id":"i","output_index":0,"content_index":0,"delta":"visible","response":{"id":"r","usage":{"input_tokens":7,"output_tokens":3,"total_tokens":10}}}`
			// A second caller disconnects during its first turn. Keep writing
			// until the relay observes the closed socket on either transport.
			sendPartial := func(write func() error) {
				ticker := time.NewTicker(15 * time.Millisecond)
				defer ticker.Stop()
				for range 200 {
					if write() != nil {
						return
					}
					<-ticker.C
				}
				t.Error("upstream did not see WebSocket disconnect")
			}
			inspect := func(body []byte) {
				calls.Add(1)
				var fields map[string]any
				if err := json.Unmarshal(body, &fields); err != nil {
					t.Error(err)
					return
				}
				masked := !bytes.Contains(body, []byte(marker))
				salt, _ := fields["cache_salt"].(string)
				if !native && (!masked || salt == "") {
					t.Errorf("bridge wire: masked=%v salted=%v", masked, salt != "")
				}
				if native {
					t.Logf("native wire: masked=%v salted=%v", masked, salt != "")
				}
			}
			upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if handleModelsList(w, r) {
					return
				}
				if websocket.IsWebSocketUpgrade(r) {
					if !native {
						http.Error(w, "HTTP only", http.StatusUpgradeRequired)
						return
					}
					up := websocket.Upgrader{}
					c, err := up.Upgrade(w, r, nil)
					if err != nil {
						t.Error(err)
						return
					}
					defer func() { _ = c.Close() }()
					for {
						_, body, err := c.ReadMessage()
						if err != nil {
							return
						}
						inspect(body)
						if bytes.Contains(body, []byte("cut here")) {
							sendPartial(func() error { return c.WriteMessage(websocket.TextMessage, []byte(partial)) })
							return
						}
						if c.WriteMessage(websocket.TextMessage, []byte(completed)) != nil {
							return
						}
					}
				}
				if native {
					t.Error("unexpected HTTP bridge")
					return
				}
				body := mustReadBody(t, r)
				inspect(body)
				w.Header().Set("Content-Type", "text/event-stream")
				if bytes.Contains(body, []byte("cut here")) {
					sendPartial(func() error {
						_, err := fmt.Fprintf(w, "data: %s\n\n", partial)
						if err != nil {
							return err
						}
						return http.NewResponseController(w).Flush()
					})
					return
				}
				_, _ = fmt.Fprintf(w, "event: response.completed\ndata: %s\n\n", completed)
			})
			e := defaultEdgeConfig()
			e.AllowedGroups = append(e.AllowedGroups, edge.GroupRealtime)
			salt, err := cachesalt.New(cachesalt.Config{Scope: "vk", Providers: []string{"openai"}, HMACSecret: "mock-hmac"})
			if err != nil {
				t.Fatal(err)
			}
			now := time.Now()
			store := limits.NewMemoryStoreWithOptions(limits.MemoryOptions{Now: func() time.Time { return now }})
			s := startFullStack(t, upstream, stackConfig{
				edgeCfg:    &e,
				limitsCfg:  limits.Config{Rules: []limits.ScopeRule{{Scope: "vk", RequestsPerMinute: 2, MaxInFlight: 1}}},
				limitsOpts: []limits.Option{limits.WithStore(store)},
				extraOpts:  []gateway.Option{gateway.WithPlugin(salt, schemas.PluginPlacementPostBuiltin, -450)},
			})
			url := "ws" + strings.TrimPrefix(startTCPGateway(t, s.Gateway), "http") + "/v1/responses"
			dial := func(key string) *websocket.Conn {
				t.Helper()
				c, resp, err := websocket.DefaultDialer.DialContext(t.Context(), url, http.Header{"X-Bf-Vk": []string{key}})
				if resp != nil {
					_ = resp.Body.Close()
				}
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = c.Close() })
				return c
			}
			c := dial("sk-bf-test-turns")
			for i := range 3 {
				if err := c.WriteJSON(map[string]any{"type": "response.create", "model": "openai/gpt-4o", "input": marker}); err != nil {
					t.Fatal(err)
				}
				_ = c.SetReadDeadline(time.Now().Add(4 * time.Second))
				_, raw, err := c.ReadMessage()
				if err != nil {
					t.Fatal(err)
				}
				if i < 2 && !bytes.Contains(raw, []byte("response.completed")) || i == 2 && !bytes.Contains(raw, []byte("429")) {
					t.Fatalf("turn %d: %s", i+1, raw)
				}
			}
			events := waitUsageEvents(t, s, 2)
			if events[0].ID == events[1].ID || events[0].VirtualKeyID == "" || events[0].VirtualKeyID != events[1].VirtualKeyID || calls.Load() != 2 {
				t.Fatalf("calls=%d events=%+v", calls.Load(), events)
			}
			for _, ev := range events {
				if ev.Outcome != usage.OutcomeSuccess || ev.InputTokens != 11 || ev.OutputTokens != 2 {
					t.Fatalf("turn settlement: %+v", ev)
				}
			}
			assertZeroInFlight(t, s.Limits)
			other := dial("sk-bf-test-cut")
			if err := other.WriteJSON(map[string]string{"type": "response.create", "model": "openai/gpt-4o", "input": "cut here " + marker}); err != nil {
				t.Fatal(err)
			}
			_ = other.SetReadDeadline(time.Now().Add(4 * time.Second))
			_, first, err := other.ReadMessage()
			if err != nil || !bytes.Contains(first, []byte("visible")) {
				t.Fatalf("missing output before cut: %s (%v)", first, err)
			}
			_ = other.Close()
			ev := waitUsageEvents(t, s, 3)[2]
			if ev.Outcome != usage.OutcomePartial || ev.InputTokens != 7 || ev.OutputTokens != 3 || ev.VirtualKeyID == events[0].VirtualKeyID || calls.Load() != 3 {
				t.Fatalf("disconnect settlement: %+v", ev)
			}
			assertZeroInFlight(t, s.Limits)
		})
	}
}
