package cluster_test

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/redis/go-redis/v9"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"

	"github.com/ahmedabdou14/o2router/cluster"
)

// fakeRedis scripts the stream commands ValkeyBus uses. XRead replies are
// consumed in order; once they run out it calls done and reports a timeout.
type fakeRedis struct {
	redis.UniversalClient

	mu       sync.Mutex
	added    []*redis.XAddArgs
	addErr   error
	info     []infoReply
	reads    []readReply
	cursors  []string
	rev      []redis.XMessage
	revCount int64
	pingErr  error
	done     func()
	// closed, when set, makes XRead block once replies run out until Close.
	closed chan struct{}
}

// replyError is an error reply as go-redis returns it.
type replyError string

func (e replyError) Error() string { return string(e) }
func (replyError) RedisError()     {}

type infoReply struct {
	first, last   string
	added, length int64
	err           error
}

type readReply struct {
	msgs []redis.XMessage
	err  error
}

func (f *fakeRedis) XAdd(_ context.Context, a *redis.XAddArgs) *redis.StringCmd {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.added = append(f.added, a)
	return redis.NewStringResult("1-0", f.addErr)
}

func (f *fakeRedis) XInfoStream(ctx context.Context, key string) *redis.XInfoStreamCmd {
	f.mu.Lock()
	defer f.mu.Unlock()
	cmd := redis.NewXInfoStreamCmd(ctx, key)
	r := f.info[0]
	if len(f.info) > 1 {
		f.info = f.info[1:]
	}
	if r.err != nil {
		cmd.SetErr(r.err)
		return cmd
	}
	cmd.SetVal(&redis.XInfoStream{LastGeneratedID: r.last, FirstEntry: redis.XMessage{ID: r.first}, EntriesAdded: r.added, Length: r.length})
	return cmd
}

func (f *fakeRedis) XRead(ctx context.Context, a *redis.XReadArgs) *redis.XStreamSliceCmd {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.cursors = append(f.cursors, a.Streams[1])
	if len(f.reads) == 0 && f.closed != nil {
		f.mu.Unlock()
		defer f.mu.Lock()
		select {
		case <-ctx.Done():
			return redis.NewXStreamSliceCmdResult(nil, ctx.Err())
		case <-f.closed:
			return redis.NewXStreamSliceCmdResult(nil, redis.ErrClosed)
		}
	}
	if len(f.reads) == 0 {
		f.done()
		return redis.NewXStreamSliceCmdResult(nil, redis.Nil)
	}
	r := f.reads[0]
	f.reads = f.reads[1:]
	if r.err != nil {
		return redis.NewXStreamSliceCmdResult(nil, r.err)
	}
	return redis.NewXStreamSliceCmdResult([]redis.XStream{{Stream: a.Streams[0], Messages: r.msgs}}, nil)
}

func (f *fakeRedis) XRevRangeN(_ context.Context, _, _, _ string, count int64) *redis.XMessageSliceCmd {
	f.revCount = count
	return redis.NewXMessageSliceCmdResult(f.rev, nil)
}

func (f *fakeRedis) Ping(context.Context) *redis.StatusCmd {
	return redis.NewStatusResult("PONG", f.pingErr)
}

func (f *fakeRedis) Close() error {
	if f.closed != nil {
		close(f.closed)
	}
	return nil
}

func msg(id, typ string) redis.XMessage {
	b, _ := json.Marshal(cluster.Event{Type: typ, NodeID: "peer"})
	return redis.XMessage{ID: id, Values: map[string]any{"event": string(b)}}
}

func newBus(t *testing.T, f *fakeRedis) (*cluster.ValkeyBus, *sdkmetric.ManualReader) {
	t.Helper()
	reader := sdkmetric.NewManualReader()
	meter := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader)).Meter("test")
	return cluster.NewValkeyBusFromClient(f, cluster.Config{NodeID: "node-a"}, nil, meter), reader
}

func counter(t *testing.T, r *sdkmetric.ManualReader, name string) int64 {
	t.Helper()
	var rm metricdata.ResourceMetrics
	if err := r.Collect(t.Context(), &rm); err != nil {
		t.Fatal(err)
	}
	var total int64
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			if sum, ok := m.Data.(metricdata.Sum[int64]); ok && m.Name == name {
				for _, dp := range sum.DataPoints {
					total += dp.Value
				}
			}
		}
	}
	return total
}

func TestValkeyBusPublish(t *testing.T) {
	t.Parallel()
	f := &fakeRedis{}
	b, reader := newBus(t, f)
	id, err := b.Publish(t.Context(), cluster.TopicConfig, cluster.Event{Type: "provider.updated"})
	if err != nil || id != "1-0" {
		t.Fatalf("Publish = %q, %v", id, err)
	}
	a := f.added[0]
	if a.Stream != "inland:cluster:config" || a.MaxLen != 10000 || !a.Approx {
		t.Fatalf("XAdd args = %+v", a)
	}
	var ev cluster.Event
	if err := json.Unmarshal(a.Values.([]any)[1].([]byte), &ev); err != nil {
		t.Fatal(err)
	}
	if ev.NodeID != "node-a" || ev.Topic != cluster.TopicConfig || ev.Timestamp.IsZero() || ev.Timestamp.Location() != time.UTC {
		t.Fatalf("stored event = %+v", ev)
	}
	if s := b.Stats(); s.Published != 1 || !s.Connected || s.Backend != "valkey" || s.NodeID != "node-a" {
		t.Fatalf("Stats = %+v", s)
	}
	if n := counter(t, reader, "o2router.cluster.events.published"); n != 1 {
		t.Fatalf("published counter = %d", n)
	}
	if _, err := b.Publish(t.Context(), "bogus", cluster.Event{}); err == nil {
		t.Fatal("Publish accepted an unknown topic")
	}
}

func TestValkeyBusErrorsLeakNoSecrets(t *testing.T) {
	t.Parallel()
	f := &fakeRedis{addErr: errors.New("dial tcp 10.1.2.3:6379: connect refused user:hunter2")}
	b, reader := newBus(t, f)
	_, err := b.Publish(t.Context(), cluster.TopicConfig, cluster.Event{})
	s := b.Stats()
	for _, text := range []string{err.Error(), s.LastError} {
		if strings.Contains(text, "hunter2") || strings.Contains(text, "10.1.2.3") {
			t.Fatalf("leaked secret: %q", text)
		}
	}
	if s.LastError != "connection_error" || s.Errors != 1 || s.Connected {
		t.Fatalf("Stats = %+v", s)
	}
	if n := counter(t, reader, "o2router.cluster.events.errors"); n != 1 {
		t.Fatalf("errors counter = %d", n)
	}

	for _, url := range []string{"rediss://:hunter2@db:6379?skip_verify=true", "http://:hunter2@db"} {
		if _, err := cluster.NewValkeyBus(cluster.Config{ValkeyURL: url}, nil, nil); err == nil || strings.Contains(err.Error(), "hunter2") {
			t.Fatalf("NewValkeyBus(%q) = %v", url, err)
		}
	}
	ok, err := cluster.NewValkeyBus(cluster.Config{ValkeyURL: "redis://:hunter2@127.0.0.1:1/0"}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	_ = ok.Close()
}

func TestValkeyBusRecentAndHealthy(t *testing.T) {
	t.Parallel()
	f := &fakeRedis{rev: []redis.XMessage{msg("2-0", "b"), {ID: "1-5", Values: map[string]any{"event": "{"}}, msg("1-0", "a")}}
	b, reader := newBus(t, f)
	evs, err := b.Recent(t.Context(), cluster.TopicKV, 5000)
	if err != nil || len(evs) != 2 || evs[0].ID != "2-0" || evs[1].Type != "a" || evs[0].Topic != cluster.TopicKV {
		t.Fatalf("Recent = %+v, %v", evs, err)
	}
	if f.revCount != cluster.MaxRecent {
		t.Fatalf("XRevRangeN count = %d, want %d", f.revCount, cluster.MaxRecent)
	}
	if b.Stats().Errors != 1 || counter(t, reader, "o2router.cluster.events.errors") != 1 {
		t.Fatalf("undecodable entry not counted: %+v", b.Stats())
	}
	if !b.Healthy(t.Context()) {
		t.Fatal("Healthy = false")
	}
	f.pingErr = errors.New("i/o timeout")
	if b.Healthy(t.Context()) || b.Stats().Connected {
		t.Fatal("Healthy = true on ping failure")
	}
	// A failed ping is a health state, not an event error on some topic.
	if s := b.Stats(); s.LastError != "connection_error" || s.Errors != 1 || counter(t, reader, "o2router.cluster.events.errors") != 1 {
		t.Fatalf("ping failure: %+v", s)
	}
}

func TestValkeyBusCloseStopsSubscribe(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		f := &fakeRedis{info: []infoReply{{first: "1-0", last: "5-0"}}, closed: make(chan struct{})}
		b, _ := newBus(t, f)
		done := make(chan error, 1)
		go func() {
			done <- b.Subscribe(t.Context(), cluster.TopicConfig, "", func(context.Context, cluster.Event) error { return nil }, nil)
		}()
		synctest.Wait()
		f.mu.Lock()
		reading := len(f.cursors) > 0
		f.mu.Unlock()
		if !reading {
			t.Fatal("Subscribe never read")
		}
		if err := b.Close(); err != nil {
			t.Fatal(err)
		}
		if err := <-done; err == nil {
			t.Fatal("Subscribe returned nil after Close")
		}
		if s := b.Stats(); s.Errors != 0 {
			t.Fatalf("closing counted as an error: %+v", s)
		}
		if err := b.Close(); err != nil {
			t.Fatalf("second Close: %v", err)
		}
	})
}

// subscribe runs Subscribe until the fake runs out of XRead replies.
func subscribe(t *testing.T, f *fakeRedis, cursor string) (events []cluster.Event, gaps []string, b *cluster.ValkeyBus, reader *sdkmetric.ManualReader) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	f.done = cancel
	b, reader = newBus(t, f)
	err := b.Subscribe(ctx, cluster.TopicConfig, cursor, func(_ context.Context, ev cluster.Event) error {
		events = append(events, ev)
		return nil
	}, func(_ context.Context, reason string) { gaps = append(gaps, reason) })
	if err != nil {
		t.Fatalf("Subscribe: %v", err)
	}
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		t.Fatal("Subscribe did not finish")
	}
	return events, gaps, b, reader
}

func TestValkeyBusSubscribeFromTail(t *testing.T) {
	t.Parallel()
	f := &fakeRedis{
		info:  []infoReply{{first: "1-0", last: "5-0"}},
		reads: []readReply{{msgs: []redis.XMessage{msg("6-0", "a"), {ID: "6-1", Values: map[string]any{}}, msg("7-0", "b")}}},
	}
	events, gaps, b, reader := subscribe(t, f, "")
	if len(events) != 2 || events[0].ID != "6-0" || events[1].ID != "7-0" || events[1].Topic != cluster.TopicConfig {
		t.Fatalf("events = %+v", events)
	}
	if len(gaps) != 0 {
		t.Fatalf("gaps = %v", gaps)
	}
	if strings.Join(f.cursors, ",") != "5-0,7-0" {
		t.Fatalf("XRead cursors = %v", f.cursors)
	}
	if s := b.Stats(); s.Received != 2 || s.Errors != 1 {
		t.Fatalf("Stats = %+v", s)
	}
	if n := counter(t, reader, "o2router.cluster.events.received"); n != 2 {
		t.Fatalf("received counter = %d", n)
	}
}

func TestValkeyBusSubscribeStartsAtZeroOnMissingStream(t *testing.T) {
	t.Parallel()
	f := &fakeRedis{info: []infoReply{{err: replyError("ERR no such key")}}}
	_, gaps, _, _ := subscribe(t, f, "")
	if len(gaps) != 0 || f.cursors[0] != "0-0" {
		t.Fatalf("gaps = %v, cursors = %v", gaps, f.cursors)
	}
}

func TestValkeyBusGapDetectionComparesIDsNumerically(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name, cursor string
		info         infoReply
		gap          bool
	}{
		// As strings "100-10" < "100-2", which would hide this gap.
		{"trimmed in same ms", "100-2", infoReply{first: "100-10", last: "200-0"}, true},
		{"retained in same ms", "100-10", infoReply{first: "100-2", last: "200-0"}, false},
		{"trimmed earlier ms", "99-50", infoReply{first: "100-0", last: "200-0"}, true},
		{"at first entry", "100-0", infoReply{first: "100-0", last: "200-0"}, false},
		{"stream deleted", "50-0", infoReply{err: replyError("ERR no such key")}, true},
		{"cursor ahead of stream", "300-0", infoReply{first: "1-0", last: "200-0"}, true},
		{"emptied past cursor", "50-0", infoReply{first: "", last: "100-0"}, true},
		{"emptied at cursor", "100-0", infoReply{first: "", last: "100-0"}, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			f := &fakeRedis{info: []infoReply{c.info}}
			_, gaps, b, reader := subscribe(t, f, c.cursor)
			if got := len(gaps) == 1; got != c.gap {
				t.Fatalf("gap = %v, want %v", got, c.gap)
			}
			want := c.cursor
			if c.gap {
				want = c.info.last
				if want == "" {
					want = "0-0"
				}
				if gaps[0] != cluster.GapTrimmed || b.Stats().Resyncs != 1 || counter(t, reader, "o2router.cluster.resyncs") != 1 {
					t.Fatalf("gap = %v, stats = %+v", gaps, b.Stats())
				}
			}
			if f.cursors[0] != want {
				t.Fatalf("resumed at %s, want %s", f.cursors[0], want)
			}
		})
	}
}

func TestValkeyBusOriginCursorReplaysBootWindow(t *testing.T) {
	t.Parallel()
	// A node booted on an empty stream starts at the origin. Entries published
	// before it subscribes must all be delivered, not reported as a gap.
	boot := []redis.XMessage{msg("5-0", "a"), msg("6-0", "b")}
	cases := []struct {
		name string
		info infoReply
		gap  bool
	}{
		{"untrimmed", infoReply{first: "5-0", last: "6-0", added: 2, length: 2}, false},
		{"still empty", infoReply{last: "0-0"}, false},
		{"missing stream", infoReply{err: replyError("ERR no such key")}, false},
		{"no entries-added, short", infoReply{first: "5-0", last: "6-0", length: 2}, false},
		{"trimmed", infoReply{first: "6-0", last: "6-0", added: 2, length: 1}, true},
		{"no entries-added, at maxlen", infoReply{first: "6-0", last: "6-0", length: 10000}, true},
		{"emptied", infoReply{last: "6-0", added: 2}, true},
		{"no entries-added, emptied", infoReply{last: "6-0"}, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			f := &fakeRedis{info: []infoReply{c.info}}
			if !c.gap {
				f.reads = []readReply{{msgs: boot}}
			}
			events, gaps, _, _ := subscribe(t, f, "0-0")
			if got := len(gaps) == 1; got != c.gap {
				t.Fatalf("gap = %v, want %v", got, c.gap)
			}
			if c.gap {
				if f.cursors[0] != c.info.last {
					t.Fatalf("resumed at %s, want the tail %s", f.cursors[0], c.info.last)
				}
				return
			}
			if f.cursors[0] != "0-0" || len(events) != 2 || events[0].ID != "5-0" || events[1].ID != "6-0" {
				t.Fatalf("cursors = %v, events = %+v", f.cursors, events)
			}
		})
	}
}

func TestValkeyBusReconnectsWithBackoffAndChecksForGap(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		f := &fakeRedis{
			info: []infoReply{{first: "1-0", last: "5-0"}, {first: "9-0", last: "20-0"}},
			reads: []readReply{
				{msgs: []redis.XMessage{msg("6-0", "a")}},
				{err: errors.New("connection reset by peer")},
				{msgs: []redis.XMessage{msg("21-0", "b")}},
			},
		}
		start := time.Now()
		events, gaps, b, _ := subscribe(t, f, "")
		// The first retry waits between half and all of the 100ms base.
		if d := time.Since(start); d < 50*time.Millisecond || d > 100*time.Millisecond {
			t.Fatalf("reconnect backed off for %s", d)
		}
		if len(gaps) != 1 || len(events) != 2 || events[1].ID != "21-0" {
			t.Fatalf("events = %+v, gaps = %v", events, gaps)
		}
		if strings.Join(f.cursors, ",") != "5-0,6-0,20-0,21-0" {
			t.Fatalf("XRead cursors = %v", f.cursors)
		}
		if s := b.Stats(); s.Errors != 1 || s.Resyncs != 1 || !s.Connected || s.LastError != "connection_error" {
			t.Fatalf("Stats = %+v", s)
		}
	})
}

func TestValkeyBusRejectsBadInput(t *testing.T) {
	t.Parallel()
	b, _ := newBus(t, &fakeRedis{})
	if err := b.Subscribe(t.Context(), cluster.TopicConfig, "not-an-id", nil, nil); err == nil {
		t.Fatal("Subscribe accepted an invalid cursor")
	}
	if err := b.Subscribe(t.Context(), "bogus", "", nil, nil); err == nil {
		t.Fatal("Subscribe accepted an unknown topic")
	}
	if err := b.Subscribe(t.Context(), cluster.TopicConfig, "", nil, nil); err == nil {
		t.Fatal("Subscribe accepted a nil onEvent")
	}
	if _, err := b.Recent(t.Context(), "bogus", 1); err == nil {
		t.Fatal("Recent accepted an unknown topic")
	}
}

// TestValkeyBus_Live runs the bus against the real servers named by
// O2ROUTER_TEST_VALKEY_URL and O2ROUTER_TEST_VALKEY_CLUSTER_URL.
func TestValkeyBus_Live(t *testing.T) {
	for _, env := range []string{"O2ROUTER_TEST_VALKEY_URL", "O2ROUTER_TEST_VALKEY_CLUSTER_URL"} {
		t.Run(env, func(t *testing.T) {
			raw := os.Getenv(env)
			if raw == "" {
				t.Skip(env + " is not set")
			}
			cfg := cluster.Config{ValkeyURL: raw, KeyPrefix: "test:" + rand.Text() + ":", ReadBlock: 50 * time.Millisecond}
			b, err := cluster.NewValkeyBus(cfg, nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = b.Close() })

			// The stream does not exist yet, which reads as empty history.
			got := make(chan string, 2)
			ctx, cancel := context.WithCancel(t.Context())
			done := make(chan error, 1)
			go func() {
				done <- b.Subscribe(ctx, cluster.TopicConfig, b.OriginCursor(), func(_ context.Context, ev cluster.Event) error {
					got <- ev.Type
					return nil
				}, nil)
			}()
			for deadline := time.Now().Add(10 * time.Second); !b.Stats().Connected; time.Sleep(10 * time.Millisecond) {
				if time.Now().After(deadline) {
					t.Fatalf("subscriber never read the missing stream: %+v", b.Stats())
				}
			}
			for _, typ := range []string{"a", "b"} {
				if _, err := b.Publish(t.Context(), cluster.TopicConfig, cluster.Event{Type: typ}); err != nil {
					t.Fatal(err)
				}
			}
			if a, bb := <-got, <-got; a != "a" || bb != "b" {
				t.Fatalf("delivered %q, %q", a, bb)
			}
			cancel()
			<-done
			if evs, err := b.Recent(t.Context(), cluster.TopicConfig, 10); err != nil || len(evs) != 2 || b.Stats().Errors != 0 {
				t.Fatalf("Recent = %+v, %v; stats %+v", evs, err, b.Stats())
			}

			u, _ := url.Parse(raw)
			u.User = url.UserPassword("o2router-no-such-user", "x")
			bad, err := cluster.NewValkeyBus(cluster.Config{ValkeyURL: u.String()}, nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer bad.Close()
			if bad.Healthy(t.Context()) || bad.Stats().LastError != "auth_error" {
				t.Fatalf("wrong credentials: %+v", bad.Stats())
			}
		})
	}
}
