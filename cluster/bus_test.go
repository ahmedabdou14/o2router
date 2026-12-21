package cluster_test

import (
	"context"
	"errors"
	"strconv"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/ahmedabdou14/o2router/cluster"
)

func TestIsValidTopic(t *testing.T) {
	t.Parallel()
	for _, topic := range []string{cluster.TopicConfig, cluster.TopicKV, cluster.TopicBudget, cluster.TopicAudit} {
		if !cluster.IsValidTopic(topic) {
			t.Errorf("IsValidTopic(%q) = false", topic)
		}
	}
	for _, topic := range []string{"", "Config", "logs"} {
		if cluster.IsValidTopic(topic) {
			t.Errorf("IsValidTopic(%q) = true", topic)
		}
	}
}

func TestNoopBus(t *testing.T) {
	t.Parallel()
	var b cluster.NoopBus
	if id, err := b.Publish(t.Context(), cluster.TopicConfig, cluster.Event{}); id != "" || err != nil {
		t.Fatalf("Publish = %q, %v", id, err)
	}
	if evs, err := b.Recent(t.Context(), cluster.TopicConfig, 10); len(evs) != 0 || err != nil {
		t.Fatalf("Recent = %v, %v", evs, err)
	}
	if !b.Healthy(t.Context()) || b.Close() != nil {
		t.Fatal("NoopBus must be healthy and close cleanly")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := b.Subscribe(ctx, cluster.TopicConfig, "", nil, nil); err != nil {
		t.Fatalf("Subscribe = %v", err)
	}
}

// collect subscribes from cursor until want events arrived.
func collect(t *testing.T, b cluster.EventBus, cursor string, want int, onGap func(context.Context, string)) []cluster.Event {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	var got []cluster.Event
	err := b.Subscribe(ctx, cluster.TopicConfig, cursor, func(_ context.Context, ev cluster.Event) error {
		got = append(got, ev)
		if len(got) == want {
			cancel()
		}
		return nil
	}, onGap)
	if err != nil {
		t.Fatalf("Subscribe: %v", err)
	}
	if len(got) != want {
		t.Fatalf("got %d events, want %d", len(got), want)
	}
	return got
}

func TestMemoryBusReplayAndRecent(t *testing.T) {
	t.Parallel()
	b := cluster.NewMemoryBus("node-a", 10)
	for i := range 3 {
		if _, err := b.Publish(t.Context(), cluster.TopicConfig, cluster.Event{Type: "t" + strconv.Itoa(i)}); err != nil {
			t.Fatal(err)
		}
	}
	got := collect(t, b, "0", 3, nil)
	for i, ev := range got {
		if ev.ID != strconv.Itoa(i+1) || ev.Type != "t"+strconv.Itoa(i) || ev.NodeID != "node-a" || ev.Topic != cluster.TopicConfig || ev.Timestamp.IsZero() {
			t.Errorf("event %d = %+v", i, ev)
		}
	}
	if got := collect(t, b, "2", 1, nil); got[0].ID != "3" {
		t.Errorf("resume from 2 got %s", got[0].ID)
	}

	recent, err := b.Recent(t.Context(), cluster.TopicConfig, 2)
	if err != nil || len(recent) != 2 || recent[0].ID != "3" || recent[1].ID != "2" {
		t.Fatalf("Recent = %+v, %v", recent, err)
	}
	if _, err := b.Publish(t.Context(), "nope", cluster.Event{}); err == nil {
		t.Error("Publish accepted an unknown topic")
	}
}

func TestMemoryBusGapWhenTrimmedPastCursor(t *testing.T) {
	t.Parallel()
	b := cluster.NewMemoryBus("n", 2)
	for range 5 {
		_, _ = b.Publish(t.Context(), cluster.TopicConfig, cluster.Event{})
	}
	var gaps []string
	got := collect(t, b, "1", 1, func(ctx context.Context, reason string) {
		gaps = append(gaps, reason)
		_, _ = b.Publish(ctx, cluster.TopicConfig, cluster.Event{Type: "after"})
	})
	if len(gaps) != 1 || gaps[0] != cluster.GapTrimmed {
		t.Fatalf("gaps = %v", gaps)
	}
	if got[0].ID != "6" || got[0].Type != "after" {
		t.Fatalf("after gap got %+v, want event 6", got[0])
	}
	// Event 5 is the oldest retained, so a cursor at 4 lost nothing.
	gaps = nil
	collect(t, b, "4", 2, func(context.Context, string) { gaps = append(gaps, "gap") })
	if len(gaps) != 0 {
		t.Fatal("gap reported for a cursor just before the oldest retained event")
	}
}

func TestMemoryBusConcurrentPublishSubscribe(t *testing.T) {
	t.Parallel()
	const publishers, each, subscribers = 4, 50, 3
	b := cluster.NewMemoryBus("n", publishers*each)
	var wg sync.WaitGroup
	results := make([][]cluster.Event, subscribers)
	for i := range subscribers {
		wg.Go(func() { results[i] = collect(t, b, "0", publishers*each, nil) })
	}
	for range publishers {
		wg.Go(func() {
			for range each {
				if _, err := b.Publish(t.Context(), cluster.TopicConfig, cluster.Event{}); err != nil {
					t.Error(err)
				}
			}
		})
	}
	wg.Wait()
	for i, evs := range results {
		for j, ev := range evs {
			if ev.ID != strconv.Itoa(j+1) {
				t.Fatalf("subscriber %d event %d has ID %s", i, j, ev.ID)
			}
		}
	}
}

func TestMemoryBusCloseStopsSubscribers(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		b := cluster.NewMemoryBus("n", 1)
		done := make(chan error, 1)
		go func() {
			done <- b.Subscribe(t.Context(), cluster.TopicKV, "", func(context.Context, cluster.Event) error { return nil }, nil)
		}()
		synctest.Wait()
		_ = b.Close()
		if err := <-done; err == nil {
			t.Fatal("Subscribe returned nil after Close")
		}
		if b.Healthy(t.Context()) {
			t.Fatal("closed bus reports healthy")
		}
		if _, err := b.Publish(t.Context(), cluster.TopicKV, cluster.Event{}); err == nil {
			t.Fatal("Publish succeeded after Close")
		}
	})
}

func TestMemoryBusHandlerErrorStopsSubscribe(t *testing.T) {
	t.Parallel()
	b := cluster.NewMemoryBus("n", 4)
	_, _ = b.Publish(t.Context(), cluster.TopicConfig, cluster.Event{})
	boom := errors.New("boom")
	err := b.Subscribe(t.Context(), cluster.TopicConfig, "0", func(context.Context, cluster.Event) error { return boom }, nil)
	if !errors.Is(err, boom) {
		t.Fatalf("Subscribe = %v, want handler error", err)
	}
}

func TestMemoryBusRejectsNilHandler(t *testing.T) {
	t.Parallel()
	if err := cluster.NewMemoryBus("n", 1).Subscribe(t.Context(), cluster.TopicConfig, "", nil, nil); err == nil {
		t.Fatal("Subscribe accepted a nil onEvent")
	}
}

// unreadableBus fails every Recent.
type unreadableBus struct{ cluster.NoopBus }

func (unreadableBus) Recent(context.Context, string, int) ([]cluster.Event, error) {
	return nil, errors.New("unreachable")
}

func TestStartCursorReplaysLaterEvents(t *testing.T) {
	t.Parallel()
	start := func(bus cluster.EventBus, topic string) string {
		t.Helper()
		c, err := cluster.StartCursor(t.Context(), bus, topic)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	b := cluster.NewMemoryBus("n", 10)
	cursor := start(b, cluster.TopicConfig)
	if cursor != "0" {
		t.Fatalf("empty topic cursor = %q", cursor)
	}
	_, _ = b.Publish(t.Context(), cluster.TopicConfig, cluster.Event{Type: "first"})
	if got := collect(t, b, cursor, 1, nil); got[0].Type != "first" {
		t.Fatalf("got %+v", got)
	}
	if c := start(b, cluster.TopicConfig); c != "1" {
		t.Fatalf("cursor = %q, want the newest event", c)
	}
	if c := start(cluster.NoopBus{}, cluster.TopicConfig); c != "" {
		t.Fatalf("noop cursor = %q", c)
	}
	if _, err := cluster.StartCursor(t.Context(), unreadableBus{}, cluster.TopicConfig); err == nil {
		t.Fatal("StartCursor hid a failed read")
	}
}
