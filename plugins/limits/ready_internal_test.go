package limits

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"
)

func TestReady_FailClosedValkeyOnly(t *testing.T) {
	t.Parallel()
	now := time.Now()
	scripter := newControllableScripter(nil)
	store := &ValkeyStore{rdb: scripter, timeout: time.Second, nowFn: func() time.Time { return now }}
	for _, mode := range []FailMode{FailOpen, FailClosed, LocalFallback} {
		p := &Plugin{cfg: Config{FailMode: mode}, valkeyRef: store}
		if err := p.Ready(t.Context()); err != nil {
			t.Fatalf("%s while healthy: %v", mode, err)
		}
	}
	scripter.setErr(errors.New("backend address and secret"))
	now = now.Add(skipFor)

	if err := (&Plugin{cfg: Config{FailMode: FailClosed}, valkeyRef: store}).Ready(t.Context()); err == nil || err.Error() != "valkey_unavailable" {
		t.Fatalf("fail_closed while degraded: %v", err)
	}
	for _, mode := range []FailMode{FailOpen, LocalFallback, ""} {
		if err := (&Plugin{cfg: Config{FailMode: mode}, valkeyRef: store}).Ready(t.Context()); err != nil {
			t.Fatalf("%s while degraded: %v", mode, err)
		}
	}
	if n := len(scripter.calls); n != 2 {
		t.Fatalf("got %d backend probes, want just the two fail-closed checks", n)
	}
	scripter.setErr(nil)
	now = now.Add(skipFor)
	if err := (&Plugin{cfg: Config{FailMode: FailClosed}, valkeyRef: store}).Ready(t.Context()); err != nil {
		t.Fatalf("recovered without receiving traffic: %v", err)
	}
	if err := (&Plugin{cfg: Config{FailMode: FailClosed}}).Ready(t.Context()); err != nil {
		t.Fatalf("memory backend: %v", err)
	}
}

func TestReady_ProbesEveryValkeyPrimary(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"empty", "two primaries"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			first, second := miniredis.RunT(t), miniredis.RunT(t)
			var slots []redis.ClusterSlot
			if name != "empty" {
				slots = []redis.ClusterSlot{
					{Start: 0, End: 8191, Nodes: []redis.ClusterNode{{Addr: first.Addr()}}},
					{Start: 8192, End: 16383, Nodes: []redis.ClusterNode{{Addr: second.Addr()}}},
				}
			}
			client := redis.NewClusterClient(&redis.ClusterOptions{
				Addrs:        []string{first.Addr()},
				ClusterSlots: func(context.Context) ([]redis.ClusterSlot, error) { return slots, nil },
			})
			t.Cleanup(func() { _ = client.Close() })
			now := time.Now()
			store := &ValkeyStore{rdb: client, timeout: time.Second, nowFn: func() time.Time { return now }}
			second.SetError("ERR unavailable")
			if store.ready(t.Context()) {
				t.Fatal("incomplete cluster reported ready")
			}
			second.SetError("")
			now = now.Add(skipFor)
			if ready := store.ready(t.Context()); ready != (len(slots) > 0) {
				t.Fatalf("readiness after recovery: %v", ready)
			}
		})
	}
}
