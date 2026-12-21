// Package queue asynchronously batches, retries, spools to disk on outages, and drains
// settled usage events for one Sink with at-least-once delivery semantics.
package queue

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"math/rand/v2"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"

	"github.com/ahmedabdou14/o2router/plugins/usage/spool"
)

// Sender is the minimal send contract satisfied by usage.Sink via a thin adapter.
type Sender interface {
	SendRaw(ctx context.Context, items []Item) (refused map[string]string, err error)
	Close() error
}

// Item is one opaque serialized usage event tracked by Queue. Sender reports
// refusals by EventID.
type Item struct {
	SpoolID int64
	EventID string
	EndedAt time.Time
	Data    []byte
}

// ErrBatchRefused signals a non-retryable batch rejection (400/413/422).
var ErrBatchRefused = errors.New("usage queue: batch refused")

// Settings tunes one delivery Queue.
type Settings struct {
	FlushEvery      time.Duration
	BatchSize       int
	SendTimeout     time.Duration
	MaxBackoff      time.Duration
	MemoryMaxBytes  int64
	SpoolPath       string
	SpoolMaxBytes   int64
	RefusedMaxBytes int64
	WriteAhead      bool
	DrainTimeout    time.Duration
	Meter           metric.Meter
}

// Snapshot is the secret-free queue telemetry exposed on /api/o2router/status.
type Snapshot struct {
	Name           string `json:"name"`
	Failing        bool   `json:"failing"`
	WriteAhead     bool   `json:"write_ahead"`
	MemoryEvents   int    `json:"memory_events"`
	MemoryBytes    int64  `json:"memory_bytes"`
	SpoolWaiting   int64  `json:"spool_waiting"`
	SpoolRefused   int64  `json:"spool_refused"`
	DeliveredTotal int64  `json:"delivered_total"`
	FailedSends    int64  `json:"failed_sends_total"`
	RefusedTotal   int64  `json:"refused_total"`
	DroppedTotal   int64  `json:"dropped_total"`
}

type queueMetrics struct {
	delivered metric.Int64Counter
	failed    metric.Int64Counter
	refused   metric.Int64Counter
	sinkOpt   metric.AddOption
	dropReg   metric.Registration
	spoolReg  metric.Registration
}

// Queue buffers events in memory, delivers them asynchronously, spills to an optional
// SQLite spool when the receiver fails, and drains cleanly on shutdown.
type Queue struct {
	name    string
	sender  Sender
	set     Settings
	sp      *spool.Spool
	log     *slog.Logger
	metrics queueMetrics

	mu       sync.Mutex
	mem      []Item
	memBytes int64
	stopped  bool
	failing  bool
	backoff  time.Duration
	probeAt  time.Time

	deliveredTotal atomic.Int64
	failedSends    atomic.Int64
	refusedTotal   atomic.Int64
	droppedTotal   atomic.Int64

	cancel context.CancelFunc
	done   chan struct{}
}

// New constructs and starts a Queue for sender. If Settings.SpoolPath is non-empty,
// an on-disk SQLite spool is opened and any leftover events from earlier runs are replayed.
func New(ctx context.Context, name string, sender Sender, s Settings, log *slog.Logger) (*Queue, error) {
	if log == nil {
		log = slog.Default()
	}
	if s.FlushEvery <= 0 {
		s.FlushEvery = 500 * time.Millisecond
	}
	if s.BatchSize <= 0 {
		s.BatchSize = 100
	}
	if s.SendTimeout <= 0 {
		s.SendTimeout = 10 * time.Second
	}
	if s.MaxBackoff <= 0 {
		s.MaxBackoff = 30 * time.Second
	}
	if s.MemoryMaxBytes <= 0 {
		s.MemoryMaxBytes = 16 << 20
	}
	if s.SpoolMaxBytes <= 0 {
		s.SpoolMaxBytes = 64 << 20
	}
	if s.RefusedMaxBytes <= 0 {
		s.RefusedMaxBytes = 16 << 20
	}
	if s.DrainTimeout <= 0 {
		s.DrainTimeout = 10 * time.Second
	}

	if s.WriteAhead && s.SpoolPath == "" {
		return nil, errors.New("usage queue: write_ahead requires a spool path")
	}

	var sp *spool.Spool
	if s.SpoolPath != "" {
		var err error
		sp, err = spool.Open(ctx, s.SpoolPath, spool.Caps{
			Waiting:  s.SpoolMaxBytes,
			Refused:  s.RefusedMaxBytes,
			KeepOpen: s.WriteAhead,
		})
		if err != nil {
			return nil, err
		}
	}

	runCtx, cancel := context.WithCancel(context.Background())
	q := &Queue{
		name:    name,
		sender:  sender,
		set:     s,
		sp:      sp,
		log:     log.With("usage_sink", name),
		backoff: time.Second,
		cancel:  cancel,
		done:    make(chan struct{}),
	}
	q.initMetrics(s.Meter)
	go q.loop(runCtx)
	return q, nil
}

func (q *Queue) initMetrics(m metric.Meter) {
	if m == nil {
		return
	}
	sink := metric.WithAttributes(attribute.String("sink", q.name))
	q.metrics.sinkOpt = sink
	q.metrics.delivered, _ = m.Int64Counter("o2router.usage.queue.delivered", metric.WithUnit("{event}"))
	q.metrics.failed, _ = m.Int64Counter("o2router.usage.queue.failed", metric.WithUnit("{batch}"))
	q.metrics.refused, _ = m.Int64Counter("o2router.usage.queue.refused", metric.WithUnit("{event}"))
	// Bifrost installs the exporter after queue construction. Observe the lifetime
	// count at collection so a quiet queue exports zero even on that first push.
	if dropped, err := m.Int64ObservableCounter("o2router.usage.queue.dropped", metric.WithUnit("{event}")); err == nil {
		q.metrics.dropReg, _ = m.RegisterCallback(func(_ context.Context, o metric.Observer) error {
			o.ObserveInt64(dropped, q.droppedTotal.Load(), sink)
			return nil
		}, dropped)
	}
	if q.sp != nil {
		waiting, err1 := m.Int64ObservableGauge("o2router.usage.spool.waiting", metric.WithUnit("{event}"))
		refused, err2 := m.Int64ObservableGauge("o2router.usage.spool.refused", metric.WithUnit("{event}"))
		if err1 == nil && err2 == nil {
			q.metrics.spoolReg, _ = m.RegisterCallback(func(_ context.Context, o metric.Observer) error {
				st := q.sp.Stats()
				o.ObserveInt64(waiting, st.Waiting, sink)
				o.ObserveInt64(refused, st.Refused, sink)
				return nil
			}, waiting, refused)
		}
	}
}

// Enqueue appends one serialized event non-blockingly on the request path.
func (q *Queue) Enqueue(eventID string, endedAt time.Time, payload any) {
	raw, err := json.Marshal(payload)
	if err != nil {
		q.droppedTotal.Add(1)
		q.log.Error("usage queue: marshal event failed", "event_id", eventID, "error", err)
		return
	}
	item := Item{EventID: eventID, EndedAt: endedAt, Data: raw}
	sz := int64(len(raw)) + 64

	q.mu.Lock()
	if q.stopped {
		q.mu.Unlock()
		q.spill([]Item{item})
		return
	}
	if q.memBytes+sz > q.set.MemoryMaxBytes {
		q.mu.Unlock()
		q.droppedTotal.Add(1)
		q.log.Error("usage queue: memory buffer full, dropping event", "event_id", eventID)
		return
	}
	q.mem = append(q.mem, item)
	q.memBytes += sz
	q.mu.Unlock()
}

// Snapshot returns current queue health and counters.
func (q *Queue) Snapshot() Snapshot {
	q.mu.Lock()
	memLen := len(q.mem)
	memBytes := q.memBytes
	failing := q.failing
	q.mu.Unlock()

	var spStats spool.Stats
	if q.sp != nil {
		spStats = q.sp.Stats()
	}
	return Snapshot{
		Name:           q.name,
		Failing:        failing,
		WriteAhead:     q.set.WriteAhead,
		MemoryEvents:   memLen,
		MemoryBytes:    memBytes,
		SpoolWaiting:   spStats.Waiting,
		SpoolRefused:   spStats.Refused,
		DeliveredTotal: q.deliveredTotal.Load(),
		FailedSends:    q.failedSends.Load(),
		RefusedTotal:   q.refusedTotal.Load(),
		DroppedTotal:   q.droppedTotal.Load(),
	}
}

// Close stops the delivery loop, drains buffered and spooled events up to DrainTimeout,
// persists anything remaining to the spool, and closes the sink and spool.
func (q *Queue) Close() error {
	q.cancel()
	<-q.done
	var errs []error
	if q.metrics.dropReg != nil {
		errs = append(errs, q.metrics.dropReg.Unregister())
		q.metrics.dropReg = nil
	}
	if q.metrics.spoolReg != nil {
		if err := q.metrics.spoolReg.Unregister(); err != nil {
			errs = append(errs, err)
		}
		q.metrics.spoolReg = nil
	}
	if err := q.sender.Close(); err != nil {
		errs = append(errs, err)
	}
	if q.sp != nil {
		if err := q.sp.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func (q *Queue) loop(ctx context.Context) {
	defer close(q.done)
	ticker := time.NewTicker(q.set.FlushEvery)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			q.drain()
			return
		case <-ticker.C:
			q.tick(ctx)
		}
	}
}

func (q *Queue) tick(ctx context.Context) {
	now := time.Now()
	q.mu.Lock()
	failing := q.failing
	canProbe := failing && !now.Before(q.probeAt)
	q.mu.Unlock()

	if failing {
		// Spill live memory to disk while failing so memory stays bounded.
		if q.sp != nil {
			q.spill(q.takeMem())
		}
		if !canProbe {
			return
		}
		q.probe(ctx)
		return
	}

	q.flush(ctx)
}

func (q *Queue) flush(ctx context.Context) {
	items := q.takeMem()
	if q.set.WriteAhead && q.sp != nil {
		if q.sp.Stats().Waiting > 0 {
			// Keep waiting rows ahead of new items; see ADR-0024.
			q.spill(items)
			q.replaySpool(ctx)
			return
		}
		if len(items) > 0 {
			items = q.writeAhead(items)
			q.deliverBatches(ctx, items)
		}
		return
	}
	if len(items) > 0 {
		q.deliverBatches(ctx, items)
	}
	q.replaySpool(ctx)
}

func (q *Queue) writeAhead(items []Item) []Item {
	entries := make([]spool.Entry, len(items))
	for i, it := range items {
		entries[i] = spool.Entry{
			EventID: it.EventID,
			EndedAt: it.EndedAt,
			Data:    it.Data,
		}
	}
	ids, err := q.sp.AppendIDs(context.Background(), entries)
	if err != nil {
		q.log.Error("usage queue: write-ahead spool append failed; sending from memory", "count", len(items), "error", err)
		return items
	}
	for i := range items {
		items[i].SpoolID = ids[i]
	}
	return items
}

func (q *Queue) drain() {
	drainCtx, cancel := context.WithTimeout(context.Background(), q.set.DrainTimeout)
	defer cancel()

	q.mu.Lock()
	q.stopped = true
	q.probeAt = time.Time{}
	failing := q.failing
	q.mu.Unlock()

	// If the sink was marked failing before shutdown, probe once immediately so a
	// recovered receiver can drain both memory and disk spool before exit.
	if failing {
		if q.sp != nil {
			q.spill(q.takeMem())
		}
		q.probe(drainCtx)
		if q.isFailing() {
			if remaining := q.takeMem(); len(remaining) > 0 {
				q.spill(remaining)
			}
			return
		}
	}
	q.flush(drainCtx)
	// Drain anything spilled concurrently by Enqueue after stopped became true.
	if !q.isFailing() && drainCtx.Err() == nil {
		q.replaySpool(drainCtx)
	}

	// Anything still left in memory spills to disk for next startup.
	if remaining := q.takeMem(); len(remaining) > 0 {
		q.spill(remaining)
	}
}

func (q *Queue) probe(ctx context.Context) {
	if q.sp != nil && q.sp.Stats().Waiting > 0 {
		entries, err := q.sp.Next(ctx, 0, q.set.BatchSize)
		if err == nil && len(entries) > 0 {
			q.deliverOne(ctx, entriesToItems(entries))
			return
		}
	}
	if items := q.takeMemUpTo(q.set.BatchSize); len(items) > 0 {
		if q.set.WriteAhead && q.sp != nil {
			items = q.writeAhead(items)
		}
		q.deliverOne(ctx, items)
	}
}

func (q *Queue) replaySpool(ctx context.Context) {
	if q.sp == nil || q.sp.Stats().Waiting == 0 {
		return
	}
	var after int64
	for ctx.Err() == nil && !q.isFailing() {
		entries, err := q.sp.Next(ctx, after, q.set.BatchSize)
		if err != nil || len(entries) == 0 {
			return
		}
		after = entries[len(entries)-1].ID
		q.deliverOne(ctx, entriesToItems(entries))
	}
}

func (q *Queue) deliverBatches(ctx context.Context, items []Item) {
	for batch := range slices.Chunk(items, q.set.BatchSize) {
		if q.isFailing() || ctx.Err() != nil {
			q.spill(batch)
			continue
		}
		q.deliverOne(ctx, batch)
	}
}

func (q *Queue) deliverOne(ctx context.Context, items []Item) {
	pending := [][]Item{items}
	for len(pending) > 0 {
		part := pending[0]
		pending = pending[1:]
		if len(part) == 0 {
			continue
		}
		sendCtx, cancel := context.WithTimeout(ctx, q.set.SendTimeout)
		refused, err := q.sender.SendRaw(sendCtx, part)
		cancel()

		switch {
		case err == nil:
			q.markHealthy()
			q.handleDeliveredAndRefused(part, refused)
		case errors.Is(err, ErrBatchRefused):
			q.markHealthy()
			if len(part) == 1 {
				q.handleRefused(part, map[string]string{part[0].EventID: err.Error()})
			} else {
				half := len(part) / 2
				pending = append([][]Item{part[:half], part[half:]}, pending...)
			}
		default:
			q.failedSends.Add(1)
			if q.metrics.failed != nil {
				q.metrics.failed.Add(context.Background(), 1, q.metrics.sinkOpt)
			}
			q.markFailing(err)
			q.spill(part)
			for _, rest := range pending {
				q.spill(rest)
			}
			return
		}
	}
}

func (q *Queue) handleDeliveredAndRefused(part []Item, refused map[string]string) {
	var deliveredIDs []int64
	var refusedItems []Item
	var delivered int64
	for _, it := range part {
		if _, bad := refused[it.EventID]; bad {
			refusedItems = append(refusedItems, it)
			continue
		}
		delivered++
		if it.SpoolID > 0 {
			deliveredIDs = append(deliveredIDs, it.SpoolID)
		}
	}
	if delivered > 0 {
		q.deliveredTotal.Add(delivered)
		if q.metrics.delivered != nil {
			q.metrics.delivered.Add(context.Background(), delivered, q.metrics.sinkOpt)
		}
	}
	if len(deliveredIDs) > 0 && q.sp != nil {
		if err := q.sp.Remove(context.Background(), deliveredIDs); err != nil {
			q.log.Warn("usage queue: remove delivered spool rows failed", "error", err)
		}
	}
	if len(refusedItems) > 0 {
		q.handleRefused(refusedItems, refused)
	}
}

func (q *Queue) handleRefused(items []Item, reasons map[string]string) {
	n := int64(len(items))
	q.refusedTotal.Add(n)
	if q.metrics.refused != nil {
		q.metrics.refused.Add(context.Background(), n, q.metrics.sinkOpt)
	}
	if q.sp == nil {
		for _, it := range items {
			q.log.Warn("usage queue: sink refused event", "event_id", it.EventID, "reason", reasons[it.EventID])
		}
		return
	}
	refs := make([]spool.Refusal, len(items))
	for i, it := range items {
		refs[i] = spool.Refusal{
			Entry: spool.Entry{
				ID:      it.SpoolID,
				EventID: it.EventID,
				EndedAt: it.EndedAt,
				Data:    it.Data,
			},
			Reason: reasons[it.EventID],
		}
	}
	if err := q.sp.Refuse(context.Background(), refs); err != nil {
		q.log.Warn("usage queue: record refused events in spool failed", "error", err)
	}
}

func (q *Queue) spill(items []Item) {
	var live []spool.Entry
	for _, it := range items {
		// Items already stored on disk stay in the waiting table until delivered.
		if it.SpoolID == 0 {
			live = append(live, spool.Entry{
				EventID: it.EventID,
				EndedAt: it.EndedAt,
				Data:    it.Data,
			})
		}
	}
	if len(live) == 0 {
		return
	}
	if q.sp == nil {
		// No disk spool: keep in memory if not stopped and room permits.
		q.putBackMem(items)
		return
	}
	if err := q.sp.Append(context.Background(), live); err != nil {
		q.droppedTotal.Add(int64(len(live)))
		q.log.Error("usage queue: spool append failed; dropping events", "count", len(live), "error", err)
	}
}

func (q *Queue) takeMem() []Item {
	q.mu.Lock()
	defer q.mu.Unlock()
	out := q.mem
	q.mem = nil
	q.memBytes = 0
	return out
}

func (q *Queue) takeMemUpTo(n int) []Item {
	q.mu.Lock()
	defer q.mu.Unlock()
	n = min(n, len(q.mem))
	if n == 0 {
		return nil
	}
	out := slices.Clone(q.mem[:n])
	q.mem = q.mem[n:]
	for _, it := range out {
		q.memBytes = max(q.memBytes-int64(len(it.Data))-64, 0)
	}
	return out
}

func (q *Queue) putBackMem(items []Item) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.stopped {
		q.droppedTotal.Add(int64(len(items)))
		return
	}
	for _, it := range items {
		if it.SpoolID > 0 {
			continue
		}
		sz := int64(len(it.Data)) + 64
		if q.memBytes+sz > q.set.MemoryMaxBytes {
			q.droppedTotal.Add(1)
			continue
		}
		q.mem = append(q.mem, it)
		q.memBytes += sz
	}
}

func (q *Queue) isFailing() bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.failing
}

func (q *Queue) markFailing(err error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if !q.failing {
		q.log.Warn("usage queue: sink failing; backing off", "error", err)
		q.backoff = time.Second
	} else {
		q.backoff = min(q.backoff*2, q.set.MaxBackoff)
	}
	q.failing = true
	// Jitter spreads the probes of many replicas against a recovering receiver.
	q.probeAt = time.Now().Add(q.backoff/2 + rand.N(q.backoff/2+1)) //nolint:gosec // jitter, not a secret
}

func (q *Queue) markHealthy() {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.failing {
		q.log.Info("usage queue: sink recovered")
		q.failing = false
		q.backoff = time.Second
		q.probeAt = time.Time{}
	}
}

func entriesToItems(entries []spool.Entry) []Item {
	out := make([]Item, len(entries))
	for i, e := range entries {
		out[i] = Item{SpoolID: e.ID, EventID: e.EventID, EndedAt: e.EndedAt, Data: e.Data}
	}
	return out
}
