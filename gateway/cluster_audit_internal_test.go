package gateway

import (
	"context"
	"errors"
	"log/slog"
	"slices"
	"testing"
	"time"

	"go.opentelemetry.io/otel/metric/noop"

	"github.com/ahmedabdou14/o2router/cluster"
)

func sharedAuditLog(nodeID string, bus cluster.EventBus) *auditLog {
	a := newAuditLog(slog.New(slog.DiscardHandler), nil)
	a.share(nodeID, bus, newSyncStats(noop.NewMeterProvider().Meter("")))
	return a
}

func TestAuditCluster_RestartedNodeKeepsSnapshotsApart(t *testing.T) {
	t.Parallel()
	bus := cluster.NewMemoryBus("", 100)
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

	before := sharedAuditLog("node-a", bus)
	before.add(t.Context(), AuditEntry{Timestamp: t0, EventName: "provider.updated", After: []byte(`{"old":true}`)})

	// Same node ID after a restart: IDs start again at 1.
	after := sharedAuditLog("node-a", bus)
	after.add(t.Context(), AuditEntry{Timestamp: t0.Add(time.Minute), EventName: "provider.updated", After: []byte(`{"new":true}`)})

	got, err := after.listCluster(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].ID != 1 || got[1].ID != 1 {
		t.Fatalf("feed = %+v", got)
	}
	if string(got[0].After) != `{"new":true}` {
		t.Errorf("post-restart entry After = %s", got[0].After)
	}
	if got[1].Before != nil || got[1].After != nil {
		t.Errorf("pre-restart entry took post-restart snapshots: %s", got[1].After)
	}
}

// flakyPublish fails Publish while fail is set; with landed it also writes the
// event first, like a publish that timed out after Valkey accepted it.
type flakyPublish struct {
	*cluster.MemoryBus
	fail, landed bool
}

func (b *flakyPublish) Publish(ctx context.Context, topic string, ev cluster.Event) (string, error) {
	if !b.fail {
		return b.MemoryBus.Publish(ctx, topic, ev)
	}
	if b.landed {
		_, _ = b.MemoryBus.Publish(ctx, topic, ev)
	}
	return "", errors.New("publish timed out")
}

func TestAuditCluster_KeepsEntriesThatFailedToPublish(t *testing.T) {
	t.Parallel()
	bus := &flakyPublish{MemoryBus: cluster.NewMemoryBus("", 100)}
	a := sharedAuditLog("node-a", bus)
	peer := sharedAuditLog("node-b", bus)
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	at := func(m int) time.Time { return t0.Add(time.Duration(m) * time.Minute) }

	a.add(t.Context(), AuditEntry{Timestamp: at(0), EventName: "a.published"})
	bus.fail = true
	a.add(t.Context(), AuditEntry{Timestamp: at(1), EventName: "a.lost", After: []byte(`{"x":1}`)})
	bus.landed = true
	a.add(t.Context(), AuditEntry{Timestamp: at(2), EventName: "a.landed"})
	bus.fail, bus.landed = false, false
	peer.add(t.Context(), AuditEntry{Timestamp: at(3), EventName: "b.published"})

	got, err := a.listCluster(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range got {
		names = append(names, e.EventName)
	}
	if want := []string{"b.published", "a.landed", "a.lost", "a.published"}; !slices.Equal(names, want) {
		t.Fatalf("feed = %v, want %v", names, want)
	}
	if string(got[2].After) != `{"x":1}` {
		t.Errorf("unpublished entry lost its snapshot: %s", got[2].After)
	}

	// The peer never saw the lost entry.
	if got, _ := peer.listCluster(t.Context()); len(got) != 3 {
		t.Errorf("peer feed has %d entries, want 3", len(got))
	}
}

func TestAuditCluster_UnpublishedLeavesWithTheRing(t *testing.T) {
	t.Parallel()
	bus := &flakyPublish{MemoryBus: cluster.NewMemoryBus("", 100), fail: true}
	a := sharedAuditLog("node-a", bus)
	for range auditRingSize + 3 {
		a.add(t.Context(), AuditEntry{EventName: "x"})
	}
	if n := len(a.unpublished); n != auditRingSize {
		t.Fatalf("unpublished tracks %d entries, want %d", n, auditRingSize)
	}
	if got, _ := a.listCluster(t.Context()); len(got) != auditListLimit {
		t.Fatalf("feed has %d entries, want %d", len(got), auditListLimit)
	}
}

func TestStoreTags(t *testing.T) {
	t.Parallel()
	want := map[string][]string{
		"virtual_key":           {"VirtualKeys", "ModelConfigs"},
		"provider":              {"Providers", "VirtualKeys"},
		"datasheet_override":    {"Datasheet", "Models"},
		"mcp_header_credential": {"MCPPerUserHeaderCredentials", "MCPSessions"},
	}
	for target, tags := range want {
		for _, tag := range tags {
			if !slices.Contains(storeTags[target], tag) {
				t.Errorf("storeTags[%q] = %v, missing %q", target, storeTags[target], tag)
			}
		}
	}
	if slices.Contains(storeTags["provider_key"], "VirtualKeys") {
		t.Errorf("provider must not share its slice with provider_key: %v", storeTags["provider_key"])
	}
	for _, tag := range []string{"Notifications", "MCPSessions", "VirtualKeys"} {
		if !slices.Contains(allStoreTags, tag) {
			t.Errorf("allStoreTags misses %q", tag)
		}
	}
}
