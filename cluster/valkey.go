package cluster

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"net"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/redis/go-redis/v9"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/metric/noop"

	"github.com/ahmedabdou14/o2router/internal/valkey"
)

const (
	valkeyTimeout = 2 * time.Second
	readCount     = 100
	backoffBase   = 100 * time.Millisecond
	backoffCap    = 5 * time.Second
	eventField    = "event"
)

// ValkeyBus is an EventBus over Valkey or Redis Streams: one stream per topic,
// XADD with approximate MAXLEN trimming, and XREAD BLOCK subscribers that
// resume from their cursor after a disconnect and report trimmed history
// through onGap.
type ValkeyBus struct {
	rdb       redis.UniversalClient
	log       *slog.Logger
	nodeID    string
	prefix    string
	maxLen    int64
	readBlock time.Duration

	published, received, errs, resyncs atomic.Int64
	connected, closed                  atomic.Bool
	closeCh                            chan struct{}
	lastError                          atomic.Value // string

	mPublished, mReceived, mErrors, mResyncs metric.Int64Counter
}

// Stats is a secret-free snapshot of a bus for /api/o2router/status.
type Stats struct {
	Backend   string `json:"backend"`
	NodeID    string `json:"node_id"`
	Connected bool   `json:"connected"`
	LastError string `json:"last_error,omitempty"`
	Published int64  `json:"published"`
	Received  int64  `json:"received"`
	Errors    int64  `json:"errors"`
	Resyncs   int64  `json:"resyncs"`
}

// NewValkeyBus dials lazily from cfg.ValkeyURL. Errors never echo the URL,
// because it may carry a password.
func NewValkeyBus(cfg Config, log *slog.Logger, meter metric.Meter) (*ValkeyBus, error) {
	rdb, err := valkey.Dial(cfg.ValkeyURL, valkey.Options{Timeout: valkeyTimeout})
	if err != nil {
		return nil, fmt.Errorf("cluster: valkey_url: %w", err)
	}
	return NewValkeyBusFromClient(rdb, cfg, log, meter), nil
}

// NewValkeyBusFromClient builds a bus over an existing client, which the bus
// then owns and closes.
func NewValkeyBusFromClient(client redis.UniversalClient, cfg Config, log *slog.Logger, meter metric.Meter) *ValkeyBus {
	cfg = cfg.WithDefaults()
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	if meter == nil {
		meter = noop.NewMeterProvider().Meter("")
	}
	b := &ValkeyBus{
		rdb:       client,
		log:       log,
		nodeID:    cfg.EffectiveNodeID(),
		prefix:    cfg.KeyPrefix,
		maxLen:    cfg.MaxStreamLen,
		readBlock: cfg.ReadBlock,
		closeCh:   make(chan struct{}),
	}
	b.mPublished, _ = meter.Int64Counter("o2router.cluster.events.published", metric.WithUnit("{event}"))
	b.mReceived, _ = meter.Int64Counter("o2router.cluster.events.received", metric.WithUnit("{event}"))
	b.mErrors, _ = meter.Int64Counter("o2router.cluster.events.errors", metric.WithUnit("{error}"))
	b.mResyncs, _ = meter.Int64Counter("o2router.cluster.resyncs", metric.WithUnit("{resync}"))
	return b
}

func (b *ValkeyBus) key(topic string) string { return b.prefix + topic }

// valkeyOrigin is the stream ID before every entry.
const valkeyOrigin = "0-0"

// OriginCursor implements OriginBus.
func (*ValkeyBus) OriginCursor() string { return valkeyOrigin }

func (b *ValkeyBus) Publish(ctx context.Context, topic string, ev Event) (string, error) {
	if err := checkTopic(topic); err != nil {
		return "", err
	}
	stamp(&ev, topic, b.nodeID)
	ev.ID = ""
	data, err := json.Marshal(ev)
	if err != nil {
		return "", fmt.Errorf("cluster: encode event: %w", err)
	}
	id, err := b.rdb.XAdd(ctx, &redis.XAddArgs{
		Stream: b.key(topic),
		MaxLen: b.maxLen,
		Approx: true,
		Values: []any{eventField, data},
	}).Result()
	if err != nil {
		b.fail(ctx, topic, err)
		return "", fmt.Errorf("cluster: publish: %s", classify(err))
	}
	b.connected.Store(true)
	b.published.Add(1)
	b.mPublished.Add(ctx, 1, topicAttr(topic))
	return id, nil
}

func (b *ValkeyBus) Subscribe(ctx context.Context, topic, startCursor string, onEvent func(context.Context, Event) error, onGap func(context.Context, string)) error {
	if err := checkSubscribe(topic, onEvent); err != nil {
		return err
	}
	if _, ok := parseID(startCursor); startCursor != "" && !ok {
		return fmt.Errorf("cluster: invalid cursor %q", startCursor)
	}
	key := b.key(topic)
	cursor := startCursor
	// A given cursor may predate trimmed history, so it is checked like a reconnect.
	check := cursor != ""
	attempt := 0
	for ctx.Err() == nil && !b.closed.Load() {
		if cursor == "" || check {
			next, err := b.resync(ctx, topic, key, cursor, onGap)
			if err != nil {
				if !b.retry(ctx, topic, err, &attempt) {
					break
				}
				continue
			}
			cursor, check = next, false
		}
		streams, err := b.rdb.XRead(ctx, &redis.XReadArgs{Streams: []string{key, cursor}, Count: readCount, Block: b.readBlock}).Result()
		if err != nil && !errors.Is(err, redis.Nil) {
			check = true
			if !b.retry(ctx, topic, err, &attempt) {
				break
			}
			continue
		}
		attempt = 0
		b.connected.Store(true)
		for _, s := range streams {
			if err := b.deliver(ctx, topic, s.Messages, &cursor, onEvent); err != nil {
				return err
			}
		}
	}
	return b.stopReason(ctx)
}

// stopReason is what Subscribe returns once its loop ends: nil when ctx ended,
// errClosed when Close stopped it.
func (b *ValkeyBus) stopReason(ctx context.Context) error {
	if b.closed.Load() && ctx.Err() == nil {
		return errClosed
	}
	return nil
}

// resync returns the cursor to read from and reports lost history to onGap.
func (b *ValkeyBus) resync(ctx context.Context, topic, key, cursor string, onGap func(context.Context, string)) (string, error) {
	next, gap, err := b.position(ctx, key, cursor)
	if err != nil || !gap {
		return next, err
	}
	b.resyncs.Add(1)
	b.mResyncs.Add(ctx, 1, topicAttr(topic))
	b.log.Warn("cluster: event history was trimmed past this node's cursor; resyncing", "topic", topic)
	if onGap != nil {
		onGap(ctx, GapTrimmed)
	}
	return next, nil
}

// deliver hands msgs to onEvent in order, advancing cursor past each one it
// handled or could not decode.
func (b *ValkeyBus) deliver(ctx context.Context, topic string, msgs []redis.XMessage, cursor *string, onEvent func(context.Context, Event) error) error {
	for _, m := range msgs {
		ev, ok := decode(m, topic)
		if !ok {
			b.decodeFailed(ctx, topic)
			*cursor = m.ID
			continue
		}
		b.received.Add(1)
		b.mReceived.Add(ctx, 1, topicAttr(topic))
		if err := onEvent(ctx, ev); err != nil {
			return err
		}
		*cursor = m.ID
	}
	return nil
}

// position returns where a subscriber at cursor should read from, and whether
// events after cursor were lost. An empty cursor starts at the tail. History
// is lost when the oldest retained entry is newer than cursor (trimmed), when
// the stream is empty but has moved past cursor (XTRIM MAXLEN 0 or XDEL), or
// when cursor is ahead of the stream (it was deleted or the server restarted
// without persistence).
//
// The origin cursor precedes every entry, so the oldest entry is always newer
// than it. There, history is lost only when entries were removed: the stream
// has added more entries than it holds, or it is empty but has generated an
// ID. Servers older than Redis 7 report no entries-added, and approximate
// MAXLEN trimming never leaves fewer than maxLen entries, so a shorter
// non-empty stream there was not trimmed.
func (b *ValkeyBus) position(ctx context.Context, key, cursor string) (string, bool, error) {
	tail, first := valkeyOrigin, ""
	info, err := b.rdb.XInfoStream(ctx, key).Result()
	switch {
	case err == nil:
		tail, first = info.LastGeneratedID, info.FirstEntry.ID
	case !isNoSuchKey(err):
		return "", false, err
	default:
		info = &redis.XInfoStream{}
	}
	if cursor == "" {
		return tail, false, nil
	}
	c, _ := parseID(cursor)
	t, _ := parseID(tail)
	if cursor == valkeyOrigin {
		lost := info.EntriesAdded > info.Length ||
			(info.EntriesAdded == 0 && info.Length >= b.maxLen) ||
			(info.Length == 0 && t.after(c))
		if lost {
			return tail, true, nil
		}
		return valkeyOrigin, false, nil
	}
	if c.after(t) {
		return tail, true, nil
	}
	if f, ok := parseID(first); (ok && f.after(c)) || (first == "" && t.after(c)) {
		return tail, true, nil
	}
	return cursor, false, nil
}

func isNoSuchKey(err error) bool { return redis.HasErrorPrefix(err, "no such key") }

// retry records err and waits with jittered exponential backoff. It returns
// false when ctx ended or the bus was closed.
func (b *ValkeyBus) retry(ctx context.Context, topic string, err error, attempt *int) bool {
	if ctx.Err() != nil || b.closed.Load() {
		return false
	}
	b.fail(ctx, topic, err)
	d := min(backoffCap, backoffBase<<min(*attempt, 6))
	d = d/2 + rand.N(d/2+1) //nolint:gosec // jitter, not a secret
	*attempt++
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-b.closeCh:
		return false
	case <-t.C:
		return true
	}
}

// fail counts a failed operation on topic and marks the bus disconnected.
func (b *ValkeyBus) fail(ctx context.Context, topic string, err error) {
	b.errs.Add(1)
	b.mErrors.Add(ctx, 1, topicAttr(topic))
	b.down(err, "topic", topic)
}

func (b *ValkeyBus) down(err error, logAttrs ...any) {
	reason := classify(err)
	b.lastError.Store(reason)
	if b.connected.Swap(false) {
		b.log.Warn("cluster: event bus unavailable", append(logAttrs, "reason", reason)...)
	}
}

func (b *ValkeyBus) decodeFailed(ctx context.Context, topic string) {
	b.errs.Add(1)
	b.mErrors.Add(ctx, 1, topicAttr(topic))
}

// classify reduces a client error to a fixed reason, so status and logs never
// carry addresses or server text.
func classify(err error) string {
	var netErr net.Error
	var redisErr redis.Error
	switch {
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &netErr) && netErr.Timeout():
		return "timeout"
	case redis.IsAuthError(err), redis.IsPermissionError(err):
		return "auth_error"
	case errors.As(err, &redisErr):
		return "server_error"
	}
	return "connection_error"
}

func (b *ValkeyBus) Recent(ctx context.Context, topic string, limit int) ([]Event, error) {
	if err := checkTopic(topic); err != nil {
		return nil, err
	}
	msgs, err := b.rdb.XRevRangeN(ctx, b.key(topic), "+", "-", int64(clampRecent(limit))).Result()
	if err != nil {
		b.fail(ctx, topic, err)
		return nil, fmt.Errorf("cluster: recent: %s", classify(err))
	}
	out := make([]Event, 0, len(msgs))
	for _, m := range msgs {
		ev, ok := decode(m, topic)
		if !ok {
			b.decodeFailed(ctx, topic)
			continue
		}
		out = append(out, ev)
	}
	return out, nil
}

func (b *ValkeyBus) Healthy(ctx context.Context) bool {
	ctx, cancel := context.WithTimeout(ctx, valkeyTimeout)
	defer cancel()
	if err := b.rdb.Ping(ctx).Err(); err != nil {
		b.down(err)
		return false
	}
	b.connected.Store(true)
	return true
}

// Close stops every subscriber with an error and closes the client.
func (b *ValkeyBus) Close() error {
	if b.closed.Swap(true) {
		return nil
	}
	close(b.closeCh)
	return b.rdb.Close()
}

// Stats returns a secret-free snapshot of the bus.
func (b *ValkeyBus) Stats() Stats {
	last, _ := b.lastError.Load().(string)
	return Stats{
		Backend:   BackendValkey,
		NodeID:    b.nodeID,
		Connected: b.connected.Load(),
		LastError: last,
		Published: b.published.Load(),
		Received:  b.received.Load(),
		Errors:    b.errs.Load(),
		Resyncs:   b.resyncs.Load(),
	}
}

func decode(m redis.XMessage, topic string) (Event, bool) {
	var ev Event
	raw, ok := m.Values[eventField].(string)
	if !ok || json.Unmarshal([]byte(raw), &ev) != nil {
		return Event{}, false
	}
	ev.ID, ev.Topic = m.ID, topic
	return ev, true
}

func topicAttr(topic string) metric.AddOption {
	return metric.WithAttributes(attribute.String("topic", topic))
}

// streamID is a parsed stream entry ID. IDs compare numerically: as strings
// "100-10" sorts before "100-2".
type streamID struct{ ms, seq uint64 }

func parseID(s string) (streamID, bool) {
	msStr, seqStr, found := strings.Cut(s, "-")
	ms, err1 := strconv.ParseUint(msStr, 10, 64)
	seq, err2 := strconv.ParseUint(seqStr, 10, 64)
	if !found || err1 != nil || err2 != nil {
		return streamID{}, false
	}
	return streamID{ms, seq}, true
}

func (a streamID) after(b streamID) bool {
	return a.ms > b.ms || (a.ms == b.ms && a.seq > b.seq)
}
