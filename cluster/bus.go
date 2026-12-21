// Package cluster is O2 Router's opt-in horizontal scaling foundation: a pluggable
// event bus that peers use to share control-plane changes, and a readiness
// check that refuses (or warns about) subsystems that only work on one node.
//
// It has no Bifrost, SQLite or cgo dependency, so embedders can supply their
// own EventBus (Postgres LISTEN/NOTIFY, NATS JetStream, Kafka) through
// gateway.WithClusterBus. See docs/adr/0013-pluggable-cluster-sync-and-horizontal-scaling.md.
package cluster

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"sync"
	"time"
)

// Topics a bus carries. Publishers must never put secrets, prompts or raw
// credentials in an event: /api/o2router/cluster/events serves them to admins.
const (
	TopicConfig = "config"
	TopicKV     = "kv"
	TopicBudget = "budget"
	TopicAudit  = "audit"
)

// MaxRecent caps how many events Recent returns.
const MaxRecent = 200

// IsValidTopic reports whether topic is one the bus carries.
func IsValidTopic(topic string) bool {
	switch topic {
	case TopicConfig, TopicKV, TopicBudget, TopicAudit:
		return true
	}
	return false
}

// Event is one control-plane change. ID is the bus-assigned cursor, set on
// delivery; publishers leave it empty.
type Event struct {
	ID         string          `json:"id,omitempty"`
	Topic      string          `json:"topic"`
	NodeID     string          `json:"node_id"`
	Type       string          `json:"type"`
	TargetType string          `json:"target_type,omitempty"`
	TargetID   string          `json:"target_id,omitempty"`
	Payload    json.RawMessage `json:"payload,omitempty"`
	Timestamp  time.Time       `json:"timestamp"`
}

// EventBus is an ordered, replayable stream of events per topic.
//
// Subscribe delivers events after startCursor in order and blocks until ctx is
// done (returning nil) or onEvent fails (returning its error). An empty
// startCursor starts at the current tail. When events between the cursor and
// the retained history were lost, the bus calls onGap with a reason and moves
// on from the tail, so the subscriber must reload its full state.
type EventBus interface {
	Publish(ctx context.Context, topic string, ev Event) (string, error)
	Subscribe(ctx context.Context, topic, startCursor string, onEvent func(context.Context, Event) error, onGap func(context.Context, string)) error
	Recent(ctx context.Context, topic string, limit int) ([]Event, error)
	Healthy(ctx context.Context) bool
	Close() error
}

// GapTrimmed is the onGap reason when history past the cursor was trimmed.
const GapTrimmed = "stream_trimmed_past_cursor"

var errTopic = errors.New("cluster: unknown topic")

func checkSubscribe(topic string, onEvent func(context.Context, Event) error) error {
	if onEvent == nil {
		return errNoHandler
	}
	return checkTopic(topic)
}

func checkTopic(topic string) error {
	if !IsValidTopic(topic) {
		return fmt.Errorf("%w %q", errTopic, topic)
	}
	return nil
}

// OriginBus is an EventBus with a cursor that comes before every event it
// will ever hold. StartCursor returns it for an empty topic, so a subscriber
// that starts there replays even the first event. A bus without one starts an
// empty topic at the tail.
type OriginBus interface {
	OriginCursor() string
}

// StartCursor returns the cursor a subscriber should start from when it loads
// its state right after this call: the newest event on topic, so every event
// published from now on is replayed. On an empty topic it is the bus's origin,
// or "" (the tail) for a bus that has none. An error means the bus could not be
// read, so events published until the caller subscribes may be missed.
func StartCursor(ctx context.Context, bus EventBus, topic string) (string, error) {
	events, err := bus.Recent(ctx, topic, 1)
	switch {
	case err != nil:
		return "", err
	case len(events) > 0:
		return events[0].ID, nil
	}
	if o, ok := bus.(OriginBus); ok {
		return o.OriginCursor(), nil
	}
	return "", nil
}

func clampRecent(limit int) int {
	return max(1, min(limit, MaxRecent))
}

// NoopBus drops every event. It is the default when clustering is off.
type NoopBus struct{}

func (NoopBus) Publish(context.Context, string, Event) (string, error) { return "", nil }

func (NoopBus) Subscribe(ctx context.Context, _, _ string, _ func(context.Context, Event) error, _ func(context.Context, string)) error {
	<-ctx.Done()
	return nil
}

func (NoopBus) Recent(context.Context, string, int) ([]Event, error) { return nil, nil }
func (NoopBus) Healthy(context.Context) bool                         { return true }
func (NoopBus) Close() error                                         { return nil }

// MemoryBus is an in-process bus that keeps the newest events per topic in a
// bounded ring. Its cursors are decimal sequence numbers. It suits tests and
// embedders that run several gateways in one process.
type MemoryBus struct {
	nodeID   string
	capacity int

	mu     sync.Mutex
	topics map[string]*memTopic
	closed bool
}

type memTopic struct {
	events []Event // ring, oldest at head
	head   int
	last   uint64        // sequence of the newest event, 0 when none
	wake   chan struct{} // closed and replaced on every publish
}

// NewMemoryBus returns a MemoryBus that keeps up to capacity events per topic
// (at least 1) and stamps nodeID on events published without one.
func NewMemoryBus(nodeID string, capacity int) *MemoryBus {
	return &MemoryBus{nodeID: nodeID, capacity: max(1, capacity), topics: map[string]*memTopic{}}
}

func (b *MemoryBus) topic(name string) *memTopic {
	t := b.topics[name]
	if t == nil {
		t = &memTopic{wake: make(chan struct{})}
		b.topics[name] = t
	}
	return t
}

// OriginCursor implements OriginBus.
func (*MemoryBus) OriginCursor() string { return "0" }

// oldest returns the sequence of the oldest retained event.
func (t *memTopic) oldest() uint64 { return t.last - uint64(len(t.events)) + 1 }

func (b *MemoryBus) Publish(_ context.Context, topic string, ev Event) (string, error) {
	if err := checkTopic(topic); err != nil {
		return "", err
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return "", errClosed
	}
	t := b.topic(topic)
	t.last++
	stamp(&ev, topic, b.nodeID)
	ev.ID = strconv.FormatUint(t.last, 10)
	if len(t.events) < b.capacity {
		t.events = append(t.events, ev)
	} else {
		t.events[t.head] = ev
		t.head = (t.head + 1) % b.capacity
	}
	close(t.wake)
	t.wake = make(chan struct{})
	return ev.ID, nil
}

var (
	errClosed    = errors.New("cluster: bus closed")
	errNoHandler = errors.New("cluster: Subscribe needs an onEvent handler")
)

func (b *MemoryBus) Subscribe(ctx context.Context, topic, startCursor string, onEvent func(context.Context, Event) error, onGap func(context.Context, string)) error {
	if err := checkSubscribe(topic, onEvent); err != nil {
		return err
	}
	b.mu.Lock()
	t := b.topic(topic)
	cursor := t.last
	b.mu.Unlock()
	if startCursor != "" {
		c, err := strconv.ParseUint(startCursor, 10, 64)
		if err != nil {
			return fmt.Errorf("cluster: invalid cursor %q", startCursor)
		}
		cursor = c
	}
	for {
		batch, gap, wake, err := b.poll(t, &cursor)
		if err != nil {
			return err
		}
		if gap && onGap != nil {
			onGap(ctx, GapTrimmed)
		}
		for _, ev := range batch {
			if err := onEvent(ctx, ev); err != nil {
				return err
			}
			cursor, _ = strconv.ParseUint(ev.ID, 10, 64)
		}
		if len(batch) > 0 {
			continue
		}
		select {
		case <-ctx.Done():
			return nil
		case <-wake:
		}
	}
}

// poll returns the events after cursor and a channel closed on the next
// publish. When history after cursor was trimmed it moves cursor to the tail.
func (b *MemoryBus) poll(t *memTopic, cursor *uint64) ([]Event, bool, <-chan struct{}, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return nil, false, nil, errClosed
	}
	gap := *cursor > t.last || (len(t.events) > 0 && *cursor+1 < t.oldest())
	if gap {
		*cursor = t.last
	}
	return t.after(*cursor), gap, t.wake, nil
}

// after returns retained events newer than cursor, oldest first.
func (t *memTopic) after(cursor uint64) []Event {
	n := len(t.events)
	var out []Event
	for i := range n {
		ev := t.events[(t.head+i)%n]
		if seq := t.oldest() + uint64(i); seq > cursor {
			out = append(out, ev)
		}
	}
	return out
}

func (b *MemoryBus) Recent(_ context.Context, topic string, limit int) ([]Event, error) {
	if err := checkTopic(topic); err != nil {
		return nil, err
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	t := b.topic(topic)
	n := len(t.events)
	limit = min(clampRecent(limit), n)
	out := make([]Event, 0, limit)
	for i := range limit {
		out = append(out, t.events[(t.head+n-1-i)%n])
	}
	return out, nil
}

func (b *MemoryBus) Healthy(context.Context) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return !b.closed
}

// Close stops every subscriber with an error.
func (b *MemoryBus) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.closed {
		b.closed = true
		for _, t := range b.topics {
			close(t.wake)
		}
	}
	return nil
}

func stamp(ev *Event, topic, nodeID string) {
	ev.Topic = topic
	if ev.NodeID == "" {
		ev.NodeID = nodeID
	}
	if ev.Timestamp.IsZero() {
		ev.Timestamp = time.Now().UTC()
	}
}
