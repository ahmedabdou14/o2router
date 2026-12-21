package apikeys

import (
	"context"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"go.opentelemetry.io/otel/metric"
)

// replicator keeps the local store in step with a Source: an incremental
// fetch by row_version on every poll and every Watch wake-up, and a full
// reload on a longer period that also drops rows deleted outright. Lookups
// never wait on it; they read whatever the store last committed.
type replicator struct {
	src        Source
	store      *Store
	log        *slog.Logger
	interval   time.Duration
	full       time.Duration
	staleAfter time.Duration
	maxStale   time.Duration

	mu   sync.Mutex // one sync at a time
	wake chan struct{}

	cancel context.CancelFunc
	wg     sync.WaitGroup

	version    atomic.Int64
	keys       atomic.Int64
	lastSync   atomic.Pointer[time.Time] // Keep the monotonic reading across wall clock corrections.
	syncErrors atomic.Int64
	invalid    atomic.Int64

	syncErrMetric metric.Int64Counter
}

// reconcile loads every row from the source and replaces the store with them.
func (r *replicator) reconcile(ctx context.Context) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	rows, high, err := r.src.FetchAll(ctx)
	if err != nil {
		return r.failed(err)
	}
	records, drop := validRows(rows, r.log)
	r.invalid.Add(int64(len(drop)))
	if err := r.store.Replace(ctx, records); err != nil {
		return r.failed(err)
	}
	r.version.Store(high)
	r.synced(ctx)
	return nil
}

// incremental applies the rows changed since the last row_version seen.
func (r *replicator) incremental(ctx context.Context) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	rows, high, err := r.src.FetchSince(ctx, r.version.Load())
	if err != nil {
		return r.failed(err)
	}
	if len(rows) > 0 {
		records, drop := validRows(rows, r.log)
		r.invalid.Add(int64(len(drop)))
		if err := r.store.DeleteIDs(ctx, drop); err != nil {
			return r.failed(err)
		}
		if err := r.store.UpsertBatch(ctx, records); err != nil {
			return r.failed(err)
		}
		r.version.Store(max(r.version.Load(), high))
	}
	r.synced(ctx)
	return nil
}

func (r *replicator) synced(ctx context.Context) {
	if n, err := r.store.Count(ctx); err == nil {
		r.keys.Store(int64(n))
	}
	r.lastSync.Store(new(time.Now()))
}

func (r *replicator) failed(err error) error {
	r.syncErrors.Add(1)
	if r.syncErrMetric != nil {
		r.syncErrMetric.Add(context.Background(), 1)
	}
	return err
}

// start runs the poll loop and the source's Watch until stop.
func (r *replicator) start() {
	ctx, cancel := context.WithCancel(context.Background())
	r.cancel = cancel
	r.wake = make(chan struct{}, 1)
	r.wg.Go(func() {
		notify := func() {
			select {
			case r.wake <- struct{}{}:
			default:
			}
		}
		if pg, ok := r.src.(*postgresSource); ok {
			// A version cursor cannot see deletes or a rewound sequence.
			// LISTEN before the snapshot so later commits still wake us.
			_ = pg.watch(ctx, notify, r.reconcile)
			return
		}
		_ = r.src.Watch(ctx, notify)
	})
	r.wg.Go(func() { r.loop(ctx) })
}

func (r *replicator) loop(ctx context.Context) {
	poll := time.NewTicker(r.interval)
	defer poll.Stop()
	full := time.NewTicker(r.full)
	defer full.Stop()
	for {
		var err error
		select {
		case <-ctx.Done():
			return
		case <-poll.C:
			err = r.incremental(ctx)
		case <-r.wake:
			err = r.incremental(ctx)
		case <-full.C:
			err = r.reconcile(ctx)
		}
		if err != nil && ctx.Err() == nil {
			r.log.Warn("apikeys: sync from postgres failed", "error", err)
		}
	}
}

// stop ends both goroutines and waits for them.
func (r *replicator) stop() {
	if r.cancel != nil {
		r.cancel()
	}
	r.wg.Wait()
}

func (r *replicator) past(limit time.Duration) bool {
	last := r.lastSync.Load()
	return last == nil || time.Since(*last) >= limit
}

func (r *replicator) status(st map[string]any) {
	last := r.lastSync.Load()
	var age time.Duration
	if last != nil {
		age = time.Since(*last)
		st["last_sync_age_ms"] = age.Milliseconds()
	}
	st["keys_cached"] = r.keys.Load()
	st["row_version"] = r.version.Load()
	st["stale"] = last == nil || age >= r.staleAfter
	st["cache_expired"] = last == nil || age >= r.maxStale
	st["sync_errors_total"] = r.syncErrors.Load()
	st["invalid_rows_total"] = r.invalid.Load()
}
