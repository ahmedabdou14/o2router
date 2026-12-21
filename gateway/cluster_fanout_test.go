package gateway_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/fasthttp/websocket"
	"github.com/valyala/fasthttp"

	"github.com/ahmedabdou14/o2router/cluster"
	"github.com/ahmedabdou14/o2router/gateway"
	"github.com/ahmedabdou14/o2router/testkit"
)

// dialWS serves h's admin chain on a loopback port and opens /ws on it.
func dialWS(t *testing.T, h *testkit.Harness, headers http.Header) *websocket.Conn {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &fasthttp.Server{Handler: h.Gateway.AdminHandler()}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Shutdown() })
	conn, resp, err := websocket.DefaultDialer.DialContext(t.Context(), "ws://"+ln.Addr().String()+"/ws", headers)
	if resp != nil && resp.Body != nil {
		_ = resp.Body.Close()
	}
	if err != nil {
		t.Fatalf("dial /ws: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

type wsMessage struct {
	Type string          `json:"type"`
	Tags []string        `json:"tags"`
	Data json.RawMessage `json:"data"`
}

// awaitWS reads messages until match accepts one.
func awaitWS(t *testing.T, conn *websocket.Conn, what string, match func(wsMessage) bool) {
	t.Helper()
	_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	for {
		_, raw, err := conn.ReadMessage()
		if err != nil {
			t.Fatalf("waiting for %s: %v", what, err)
		}
		var m wsMessage
		if json.Unmarshal(raw, &m) == nil && match(m) {
			return
		}
	}
}

func TestClusterFanout_PeerChangesReachWSClients(t *testing.T) {
	t.Parallel()
	a, b, _ := clusterPair(t)
	ws := dialWS(t, b, http.Header{"X-Bifrost-Setup-Token": {"setup-token"}})

	createVirtualKey(t, a, "vk-fanout")
	awaitWS(t, ws, "a store_update for virtual keys", func(m wsMessage) bool {
		return m.Type == "store_update" && slices.Contains(m.Tags, "VirtualKeys")
	})

	body := `{"audience":"all","severity":"info","title":"Maintenance","message":"Rolling restart at noon"}`
	if resp := a.DoAdmin("POST", "/api/notifications", setupJSON, []byte(body)); resp.StatusCode() != fasthttp.StatusCreated {
		t.Fatalf("POST /api/notifications: %d %s", resp.StatusCode(), resp.Body())
	}
	awaitWS(t, ws, "the notification published on a", func(m wsMessage) bool {
		return m.Type == "notification" && bytes.Contains(m.Data, []byte("Rolling restart at noon"))
	})

	// The bus carries the notification's ID only.
	raw := a.DoAdmin("GET", "/api/o2router/cluster/events?topic=config", setupJSON, nil).Body()
	if !bytes.Contains(raw, []byte(`"notification.published"`)) || bytes.Contains(raw, []byte("Rolling restart")) {
		t.Fatalf("config events: %s", raw)
	}
}

func TestClusterFanout_AdminCredentialsEndPeerSockets(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name      string
		reconcile time.Duration
	}{
		{"event", 0},
		{"missed event", time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			bus := cluster.NewMemoryBus("", 100)
			writer := &lossyBus{MemoryBus: bus}
			nodes := clusterNodes(t, cluster.Config{ReconcileInterval: tc.reconcile}, writer, bus)
			a, b := nodes[0], nodes[1]
			admin(t, a, "PUT", "/api/config", `{"client_config":{"log_retention_days":7},
				"auth_config":{"is_enabled":true,"admin_username":"admin","admin_password":"First-Test-Password1!"}}`)
			eventually(t, "peer to enable admin auth", b.Gateway.Server().AuthMiddleware.IsDashboardAuthActive)
			login := b.DoAdmin("POST", "/api/session/login", nil, []byte(`{"username":"admin","password":"First-Test-Password1!"}`))
			var cookie fasthttp.Cookie
			cookie.SetKey("token")
			if login.StatusCode() != fasthttp.StatusOK || !login.Header.Cookie(&cookie) {
				t.Fatalf("peer login failed, status %d", login.StatusCode())
			}
			auth := "Bearer " + string(cookie.Value())
			ws := dialWS(t, b, http.Header{"Authorization": {auth}})
			save := func(body string) {
				t.Helper()
				resp := a.DoAdmin("PUT", "/api/config", map[string]string{"Authorization": auth, "Content-Type": "application/json"}, []byte(body))
				if resp.StatusCode() != fasthttp.StatusOK {
					t.Fatalf("save config: %d", resp.StatusCode())
				}
			}

			// The socket must still receive updates after a duplicate auth event.
			ev := cluster.Event{NodeID: "node-a", Type: "auth_config.updated", TargetType: "auth_config", TargetID: "auth_config"}
			if _, err := bus.Publish(t.Context(), cluster.TopicConfig, ev); err != nil {
				t.Fatal(err)
			}
			save(`{"client_config":{"log_retention_days":8}}`)
			awaitWS(t, ws, "an unrelated settings update", func(m wsMessage) bool {
				return m.Type == "store_update" && slices.Contains(m.Tags, "Config")
			})

			writer.armed.Store(tc.reconcile != 0)
			save(`{"client_config":{"log_retention_days":8},
				"auth_config":{"is_enabled":true,"admin_username":"admin","admin_password":"Second-Test-Password2!"}}`)
			_ = ws.SetReadDeadline(time.Now().Add(10 * time.Second))
			for {
				_, _, err := ws.ReadMessage()
				if websocket.IsCloseError(err, websocket.ClosePolicyViolation) {
					break
				}
				if err != nil {
					t.Fatalf("expected a session close after password rotation, got %v", err)
				}
			}
		})
	}
}

type auditFeed struct {
	Scope   string               `json:"scope"`
	NodeID  string               `json:"node_id"`
	Total   int64                `json:"total"`
	Entries []gateway.AuditEntry `json:"entries"`
}

func readAudit(t *testing.T, h *testkit.Harness) auditFeed {
	t.Helper()
	var f auditFeed
	if err := json.Unmarshal(h.DoAdmin("GET", "/api/o2router/audit", setupJSON, nil).Body(), &f); err != nil {
		t.Fatal(err)
	}
	return f
}

func TestClusterAudit_FeedIsClusterWide(t *testing.T) {
	t.Parallel()
	a, b, bus := clusterPair(t)
	vk := createVirtualKey(t, a, "vk-audited")

	f := readAudit(t, b)
	if f.Scope != "cluster" || f.NodeID != "node-b" || len(f.Entries) == 0 {
		t.Fatalf("b audit feed = %+v", f)
	}
	e := f.Entries[0]
	if e.NodeID != "node-a" || e.EventName != "virtual_key.created" || e.TargetID != vk.ID || e.Before != nil || e.After != nil {
		t.Fatalf("b sees a's entry as %+v", e)
	}
	// The node that recorded an entry still shows its snapshot.
	if own := readAudit(t, a).Entries[0]; own.NodeID != "node-a" || own.After == nil {
		t.Fatalf("a's own entry = %+v", own)
	}

	events, _ := bus.Recent(t.Context(), cluster.TopicAudit, 10)
	raw, _ := json.Marshal(events)
	if len(events) == 0 || bytes.Contains(raw, []byte(vk.Value)) || bytes.Contains(raw, []byte(`"after"`)) {
		t.Fatalf("audit events leak a snapshot or key: %s", raw)
	}
	if got := syncCounters(t, a); got["audit_published"] == 0 || got["audit_errors"] != 0 {
		t.Fatalf("a counters = %v", got)
	}
}

// failingRecent is a bus whose history cannot be read.
type failingRecent struct{ *cluster.MemoryBus }

func (failingRecent) Recent(_ context.Context, _ string, _ int) ([]cluster.Event, error) {
	return nil, errors.New("bus down")
}

func TestClusterAudit_FallsBackToLocalRing(t *testing.T) {
	t.Parallel()
	nodes := clusterNodes(t, cluster.Config{}, failingRecent{cluster.NewMemoryBus("", 100)})
	createVirtualKey(t, nodes[0], "vk-local")
	f := readAudit(t, nodes[0])
	if f.Scope != "local" || len(f.Entries) == 0 || f.Entries[0].NodeID != "node-a" {
		t.Fatalf("feed = %+v", f)
	}
}
