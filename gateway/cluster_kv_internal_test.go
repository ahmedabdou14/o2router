package gateway

import (
	"context"
	"crypto/fips140"
	"encoding/json"
	"log/slog"
	"os"
	"os/exec"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/maximhq/bifrost/framework/livestore"
	"github.com/maximhq/bifrost/framework/livestore/livestoretest"
	"github.com/maximhq/bifrost/transports/v2/bifrost-http/lib"
	"go.opentelemetry.io/otel/metric/noop"

	"github.com/ahmedabdou14/o2router/cluster"
)

const testTable = "session_state"

func newTestKV(t *testing.T, bus cluster.EventBus, node, secret string) (*livestore.Table[string, string], *clusterSync) {
	t.Helper()
	store, err := livestoretest.New(t).NewTable[string, string](t.Context(), testTable, livestore.WithWriteTimes())
	if err != nil {
		t.Fatal(err)
	}
	tables := map[string]sharedTable{}
	addTable(tables, store)
	stats := newSyncStats(noop.NewMeterProvider().Meter(""))
	kv, err := newKVSync(tables, bus, node, secret, slog.New(slog.DiscardHandler), stats)
	if err != nil {
		t.Fatal(err)
	}
	cursor, err := cluster.StartCursor(t.Context(), bus, cluster.TopicKV)
	if err != nil {
		t.Fatal(err)
	}
	s := &clusterSync{
		bus: bus, nodeID: node, log: slog.New(slog.DiscardHandler), stats: stats, kv: kv,
		cursors: map[string]string{cluster.TopicKV: cursor},
	}
	s.start()
	t.Cleanup(s.stop)
	return store, s
}

func TestKVSyncReplicatesSealedWritesWithoutLoops(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		bus := cluster.NewMemoryBus("", 100)
		a, sa := newTestKV(t, bus, "a", "shared-secret")
		b, sb := newTestKV(t, bus, "b", "shared-secret")

		const key = "realtime:ephemeral-key:ek_bf_0123456789abcdef"
		const value = `{"provider_token":"ek_provider_secret","virtual_key":"sk-bf-vk-secret"}`
		a.PutWithTTL(key, value, time.Minute)
		synctest.Wait()
		if v, ok := b.Get(key); !ok || v != value {
			t.Fatalf("b.Get = %v, %v", v, ok)
		}
		b.Delete("never-set")
		a.Delete(key)
		synctest.Wait()
		if _, ok := b.Get(key); ok {
			t.Fatal("b still holds the key after a's delete")
		}

		// Each write was published once, by the node that made it: applying a
		// peer's write never publishes again.
		events, _ := bus.Recent(t.Context(), cluster.TopicKV, 50)
		if len(events) != 2 || events[0].NodeID != "a" || events[1].NodeID != "a" {
			t.Fatalf("events = %+v", events)
		}
		if sa.stats.kvPublished.n.Load() != 2 || sb.stats.kvPublished.n.Load() != 0 || sb.stats.kvApplied.n.Load() != 2 || sa.stats.kvApplied.n.Load() != 0 {
			t.Fatalf("a = %v, b = %v", sa.stats.snapshot(), sb.stats.snapshot())
		}
		for _, ev := range events {
			raw, _ := json.Marshal(ev)
			for _, secret := range []string{"ek_bf_0123456789abcdef", "ek_provider_secret", "sk-bf-vk-secret", "realtime", testTable} {
				if strings.Contains(string(raw), secret) {
					t.Fatalf("event carries %q in the clear: %s", secret, raw)
				}
			}
			if ev.TargetType != "kv" || len(ev.TargetID) != 24 {
				t.Fatalf("event = %+v", ev)
			}
		}
	})
}

func TestKVSyncRejectsForeignAndTamperedEvents(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		bus := cluster.NewMemoryBus("", 100)
		a, sa := newTestKV(t, bus, "a", "secret-one")
		_, sb := newTestKV(t, bus, "b", "secret-two")
		a.Put("session:v2:x", "y")
		synctest.Wait()
		if n := sb.stats.kvErrors.n.Load(); n != 1 {
			t.Fatalf("b counted %d errors for a write sealed under another key", n)
		}

		ev, err := sa.kv.seal(kvEventSet, kvEntry{Table: testTable, Key: "k", Value: json.RawMessage(`"v"`), At: 1})
		if err != nil {
			t.Fatal(err)
		}
		for name, mutate := range map[string]func(*cluster.Event){
			"as delete":     func(e *cluster.Event) { e.Type = kvEventDelete },
			"as other node": func(e *cluster.Event) { e.NodeID = "c" },
			"other target":  func(e *cluster.Event) { e.TargetID = strings.Repeat("0", 24) },
			"no payload":    func(e *cluster.Event) { e.Payload = nil },
			"other salt":    func(e *cluster.Event) { e.Payload = flipFirstSealedByte(t, e.Payload) },
		} {
			bad := ev
			mutate(&bad)
			if _, err := sa.kv.open(bad); err == nil {
				t.Errorf("%s: opened", name)
			}
		}
		if e, err := sa.kv.open(ev); err != nil || e.Key != "k" {
			t.Fatalf("open = %+v, %v", e, err)
		}
	})
}

// flipFirstSealedByte changes the first salt byte of a sealed payload.
func flipFirstSealedByte(t *testing.T, payload json.RawMessage) json.RawMessage {
	t.Helper()
	var sealed []byte
	if err := json.Unmarshal(payload, &sealed); err != nil {
		t.Fatal(err)
	}
	sealed[0] ^= 1
	out, err := json.Marshal(sealed)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// blockingBus never finishes a publish until released.
type blockingBus struct {
	cluster.NoopBus
	release chan struct{}
}

func (b *blockingBus) Publish(ctx context.Context, _ string, _ cluster.Event) (string, error) {
	select {
	case <-b.release:
	case <-ctx.Done():
	}
	return "", ctx.Err()
}

func TestKVSyncNeverBlocksWrites(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		bus := &blockingBus{release: make(chan struct{})}
		store, s := newTestKV(t, bus, "a", "secret")
		// The bubble's clock moves only while every goroutine waits, so it
		// stands still unless a write waited on the stuck bus.
		start := time.Now()
		for range kvQueueSize + 10 {
			store.Put("k", "v")
		}
		if waited := time.Since(start); waited != 0 {
			t.Fatalf("writes waited %s on the bus", waited)
		}
		if s.stats.kvDropped.n.Load() == 0 {
			t.Fatal("no write was dropped")
		}
		close(bus.release)
		s.stop()
		store.Put("after", "stop")
	})
}

func TestKVSyncKeysComeFromThePassphraseOnly(t *testing.T) {
	t.Parallel()
	// The derivation is stdlib PBKDF2 and HKDF, the same on FIPS and standard
	// builds, so this vector holds on both and pins it across releases.
	seal, fp, err := deriveKVKeys("correct horse battery staple")
	if err != nil {
		t.Fatal(err)
	}
	k := &kvSync{fpKey: fp}
	if got, want := k.fingerprint(testTable, "session:v2:abc"), "5f2df102067e079215617d02"; got != want {
		t.Fatalf("fingerprint = %s, want %s", got, want)
	}
	if string(seal) == string(fp) || len(seal) != 32 {
		t.Fatal("seal and fingerprint keys must be distinct 32 byte keys")
	}
	if _, _, err := deriveKVKeys(""); err == nil {
		t.Fatal("derived keys from an empty passphrase")
	}
}

// TestFIPS140OnlyKVSync reruns the key-value sync tests in a child process
// under GODEBUG=fips140=only, which refuses GCM with a caller-chosen nonce.
func TestFIPS140OnlyKVSync(t *testing.T) {
	t.Parallel()
	if fips140.Enforced() {
		t.Skip("this process already enforces FIPS 140-only mode")
	}
	cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestKVSync", "-test.count=1")
	cmd.Env = append(os.Environ(), "GODEBUG=fips140=only")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("key-value sync under fips140=only: %v\n%s", err, out)
	}
}

func TestKVSyncDeleteBeatsAnOlderSetArrivingLate(t *testing.T) {
	t.Parallel()
	_, sa := newTestKV(t, cluster.NoopBus{}, "a", "shared")
	b, sb := newTestKV(t, cluster.NoopBus{}, "b", "shared")
	const key = "session:v2:late"
	apply := func(typ string, at int64) {
		t.Helper()
		ev, err := sa.kv.seal(typ, kvEntry{Table: testTable, Key: key, Value: json.RawMessage(`"v"`), At: at})
		if err != nil {
			t.Fatal(err)
		}
		if err := sb.kv.apply(t.Context(), ev); err != nil {
			t.Fatal(err)
		}
	}
	present := func() bool { _, ok := b.Get(key); return ok }

	apply(kvEventDelete, 2)
	apply(kvEventSet, 1)
	apply(kvEventSet, 2)
	if present() {
		t.Fatal("a set no newer than a delete resurrected the key")
	}
	apply(kvEventSet, 3)
	if !present() {
		t.Fatal("a set newer than the delete was dropped")
	}
	if n := sb.stats.kvErrors.n.Load(); n != 0 {
		t.Fatalf("kv errors = %d", n)
	}
}

func TestKVSyncTombstonesStayBounded(t *testing.T) {
	t.Parallel()
	k := &kvSync{tombstones: map[string]int64{}}
	now := time.Now().UnixNano()
	k.bury("stale", now-2*int64(kvTombstoneTTL))
	for i := range kvTombstoneCap + 10 {
		k.bury(strconv.Itoa(i), now+int64(i))
	}
	if n := len(k.tombstones); n > kvTombstoneCap {
		t.Fatalf("tombstones = %d", n)
	}
	if _, ok := k.tombstones["stale"]; ok {
		t.Fatal("an expired tombstone survived pruning")
	}
	if !k.buried(strconv.Itoa(kvTombstoneCap+9), now) {
		t.Fatal("the newest tombstone was evicted")
	}
}

// stuckFirstBus holds its first publish until ctx ends, then records the rest.
type stuckFirstBus struct {
	cluster.NoopBus
	started chan struct{}
	mu      sync.Mutex
	calls   int
	sent    int
}

func (b *stuckFirstBus) Publish(ctx context.Context, _ string, _ cluster.Event) (string, error) {
	b.mu.Lock()
	b.calls++
	first := b.calls == 1
	b.mu.Unlock()
	if first {
		close(b.started)
		<-ctx.Done()
		return "", ctx.Err()
	}
	b.mu.Lock()
	b.sent++
	b.mu.Unlock()
	return "1", nil
}

func TestKVSyncStopPublishesQueuedWrites(t *testing.T) {
	t.Parallel()
	bus := &stuckFirstBus{started: make(chan struct{})}
	store, s := newTestKV(t, bus, "a", "secret")
	store.Put("first", "v")
	<-bus.started
	store.Put("second", "v")
	store.Put("third", "v")
	s.stop()
	bus.mu.Lock()
	defer bus.mu.Unlock()
	if bus.sent != 2 {
		t.Fatalf("published %d queued writes on stop, want 2", bus.sent)
	}
}

// TestSharedTablesListsEveryTable fails when Bifrost adds a shared table this
// node would not replicate.
func TestSharedTablesListsEveryTable(t *testing.T) {
	t.Parallel()
	c := &lib.Config{}
	if err := c.AttachLiveStore(livestoretest.New(t)); err != nil {
		t.Fatal(err)
	}
	if got, want := len(sharedTables(c.SharedTables)), reflect.TypeFor[lib.SharedTables]().NumField(); got != want {
		t.Fatalf("replicating %d of %d shared tables", got, want)
	}
}
