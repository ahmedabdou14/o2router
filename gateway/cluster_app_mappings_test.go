package gateway_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"testing"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/framework/logstore"

	"github.com/ahmedabdou14/o2router/cluster"
)

func TestClusterSync_AppMappingRefreshOnPeer(t *testing.T) {
	t.Parallel()
	bus := cluster.NewMemoryBus("", 100)
	nodes := clusterNodesWithLogs(t, cluster.Config{}, filepath.Join(t.TempDir(), "logs.db"), bus, bus)
	a, b := nodes[0], nodes[1]
	const pattern = "o2router-report-probe/"
	const mappings = "/api/logs/user-agent-mappings"

	classifiedOnB := func(phase, want string) {
		t.Helper()
		// Each request gets a distinct log row but matches the same prefix.
		ua := pattern + phase
		r := b.Do("POST", "/v1/chat/completions", map[string]string{"Content-Type": "application/json", "User-Agent": ua},
			[]byte(`{"model":"mock/gpt-4o-mini","messages":[{"role":"user","content":"hi"}]}`))
		if r.StatusCode() != 200 {
			t.Fatalf("chat on B: %d %s", r.StatusCode(), r.Body())
		}
		eventually(t, "B's completed "+phase+" log", func() bool {
			row, err := b.Gateway.Server().Config.LogsStore.FindFirst(t.Context(), map[string]any{"user_agent": ua, "status": "success"}, "app")
			if errors.Is(err, logstore.ErrNotFound) {
				return false
			}
			if err != nil {
				t.Fatal(err)
			}
			if row.App == nil {
				t.Fatalf("B logged %s without an app", phase)
			}
			if *row.App != want {
				t.Fatalf("B classified %s as %q, want %q", phase, *row.App, want)
			}
			return true
		})
	}
	applied := func(count int64) {
		t.Helper()
		eventually(t, "B to apply the mapping event", func() bool { return syncCounters(t, b)["config_applied"] == count })
	}

	var created struct{ ID string }
	body := fmt.Sprintf(`{"app":"Reporter","pattern":%q,"match_type":"starts_with","is_active":true}`, pattern)
	if err := json.Unmarshal(admin(t, a, "POST", mappings, body), &created); err != nil || created.ID == "" {
		t.Fatalf("create mapping: id=%q err=%v", created.ID, err)
	}
	applied(1)
	classifiedOnB("created", "Reporter")

	admin(t, a, "DELETE", mappings+"/"+created.ID, "")
	applied(2)
	classifiedOnB("deleted", schemas.UserAgentAppOther)
}
