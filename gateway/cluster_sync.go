package gateway

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/framework/configstore"
	bifrostserver "github.com/maximhq/bifrost/transports/v2/bifrost-http/server"
	"github.com/valyala/fasthttp"

	"github.com/ahmedabdou14/o2router/cluster"
	"github.com/ahmedabdou14/o2router/plugin"
)

// resubscribeDelay is the pause before a subscriber whose bus returned an
// error subscribes again from its last cursor.
const resubscribeDelay = time.Second

// clusterSync keeps every node's in-memory Bifrost state in step with the
// shared config store. A management write that succeeds on one node is
// published on the config topic; every other node replays it through the same
// reload and evict methods Bifrost calls on the node that served it. When the
// bus lost events past a node's cursor, that node reloads its full state from
// the config store instead.
//
// It exists only when clustering is on with a bus other than noop, so a
// standalone gateway starts no goroutine and wraps no handler.
type clusterSync struct {
	srv    *bifrostserver.BifrostHTTPServer
	bus    cluster.EventBus
	nodeID string
	log    *slog.Logger
	stats  *syncStats

	config                bool
	mcpWithholdConfig     func(*schemas.MCPClientConfig) (string, bool)
	mcpPolicyAttemptSeq   func(string) uint64
	mcpPolicyBlocked      func(string) bool
	mcpPolicyBlockedSince func(string, uint64) bool
	reconcile             time.Duration
	kv                    *kvSync
	cursors               map[string]string

	// configMu serializes applying peer config events with reload steps.
	configMu sync.Mutex
	// pending holds, under configMu, what an item looked like before a side
	// effect that failed after its refresh had already moved memory on, so
	// the next pass still sees a change and applies it again.
	pending map[string]any

	// events holds plugin events waiting to be published.
	events  chan cluster.Event
	stopped atomic.Bool

	cancel context.CancelFunc
	wg     sync.WaitGroup
}

// pluginEventQueue bounds the plugin events waiting to be published. Plugins
// publish on the request path, so a slow bus drops events instead of stalling
// requests.
const pluginEventQueue = 256

// start runs one subscriber per synced topic, the config reconcile, and the
// key-value publisher.
func (s *clusterSync) start() {
	ctx, cancel := context.WithCancel(context.Background())
	s.cancel = cancel
	s.wg.Go(func() { s.runEvents(ctx) })
	if s.config {
		s.wg.Go(func() { s.subscribe(ctx, cluster.TopicConfig, s.applyConfig, s.resync) })
		s.wg.Go(func() { s.reconcileEvery(ctx, s.reconcile) })
	}
	if s.kv != nil {
		s.kv.observe()
		s.wg.Go(func() { s.kv.run(ctx) })
		s.wg.Go(func() { s.subscribe(ctx, cluster.TopicKV, s.kv.apply, s.kv.gap) })
	}
}

// stop ends every goroutine start began and waits for them.
func (s *clusterSync) stop() {
	s.stopped.Store(true)
	if s.kv != nil {
		s.kv.stopped.Store(true)
	}
	if s.cancel != nil {
		s.cancel()
	}
	s.wg.Wait()
}

// publishEvent queues a plugin's event for the bus without blocking. It is
// the publish function plugin.ClusterPublisher plugins receive, and takes
// only the budget topic: config and kv events make peers reload state.
func (s *clusterSync) publishEvent(ev plugin.Event) {
	if ev.Topic != cluster.TopicBudget || s.stopped.Load() {
		s.stats.budgetDropped.inc(context.Background())
		return
	}
	select {
	case s.events <- cluster.Event{
		Topic: ev.Topic, NodeID: s.nodeID, Type: ev.Type,
		TargetType: ev.TargetType, TargetID: ev.TargetID, Payload: ev.Payload,
		Timestamp: time.Now().UTC(),
	}:
	default:
		s.stats.budgetDropped.inc(context.Background())
	}
}

// runEvents publishes queued plugin events until ctx ends, then what is still
// queued for up to kvDrainTimeout.
func (s *clusterSync) runEvents(ctx context.Context) {
	publish := func(ctx context.Context, ev cluster.Event) {
		pctx, cancel := context.WithTimeout(ctx, clusterBusTimeout)
		_, err := s.bus.Publish(pctx, ev.Topic, ev)
		cancel()
		if err != nil {
			s.stats.budgetErrors.inc(ctx)
			s.log.Warn("o2router: cluster: publish plugin event", "type", ev.Type, "error", err)
			return
		}
		s.stats.budgetPublished.inc(ctx)
	}
	for {
		select {
		case ev := <-s.events:
			publish(ctx, ev)
		case <-ctx.Done():
			dctx, cancel := context.WithTimeout(context.Background(), kvDrainTimeout)
			defer cancel()
			for dctx.Err() == nil {
				select {
				case ev := <-s.events:
					publish(dctx, ev)
				default:
					return
				}
			}
			return
		}
	}
}

// gapNoStartCursor is the onGap reason when this node could not read where a
// topic stood at boot, so events published while it booted may be lost.
const gapNoStartCursor = "start_cursor_unavailable"

// subscribe follows topic until ctx ends. A bus error resubscribes from the
// last delivered event, so the bus can still report a gap. A topic with no
// boot cursor first waits for one, then reports a gap, so the state this node
// loaded at boot is reloaded and everything after the cursor is replayed.
func (s *clusterSync) subscribe(ctx context.Context, topic string, onEvent func(context.Context, cluster.Event) error, onGap func(context.Context, string)) {
	cursor, ok := s.cursors[topic]
	if !ok {
		if cursor, ok = s.startCursor(ctx, topic); !ok {
			return
		}
		onGap(ctx, gapNoStartCursor)
	}
	track := func(ctx context.Context, ev cluster.Event) error {
		err := onEvent(ctx, ev)
		if err == nil && ev.ID != "" {
			cursor = ev.ID
		}
		return err
	}
	for {
		err := s.bus.Subscribe(ctx, topic, cursor, track, onGap)
		if ctx.Err() != nil {
			return
		}
		s.log.Warn("o2router: cluster: subscriber stopped; resubscribing", "topic", topic, "error", err)
		if !sleep(ctx, resubscribeDelay) {
			return
		}
	}
}

// startCursor retries cluster.StartCursor until it succeeds or ctx ends.
func (s *clusterSync) startCursor(ctx context.Context, topic string) (string, bool) {
	for {
		cctx, cancel := context.WithTimeout(ctx, clusterBusTimeout)
		cursor, err := cluster.StartCursor(cctx, s.bus, topic)
		cancel()
		if err == nil {
			return cursor, true
		}
		if !sleep(ctx, resubscribeDelay) {
			return "", false
		}
	}
}

// sleep waits for d and reports false when ctx ended first.
func sleep(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

// wrap publishes the changes a management write made, before the response is
// sent, so a client that reads from another node next sees them. Bifrost
// records a change only once it is committed, sometimes before a later step
// fails the request, so the status is not checked: a request that recorded
// nothing publishes nothing, and peers reload from the store either way. A
// failed publish is logged and counted; the write itself already succeeded,
// and peers pick it up on their next reconcile.
func (s *clusterSync) wrap(next fasthttp.RequestHandler) fasthttp.RequestHandler {
	return func(ctx *fasthttp.RequestCtx) {
		next(ctx)
		if ctx.IsGet() || ctx.IsHead() || ctx.IsOptions() {
			return
		}
		path := string(ctx.Path())
		if !strings.HasPrefix(path, "/api/") || strings.HasPrefix(path, "/api/o2router/") {
			return
		}
		changes, _ := ctx.UserValue(configstore.AuditChangesUserValueKey).([]configstore.AuditChange)
		events := configEvents(changes, path)
		if len(events) == 0 {
			return
		}
		pctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), clusterBusTimeout)
		defer cancel()
		for _, ev := range events {
			ev.NodeID = s.nodeID
			if _, err := s.bus.Publish(pctx, cluster.TopicConfig, ev); err != nil {
				s.stats.configErrors.inc(pctx)
				s.log.Warn("o2router: cluster: publish config change; other nodes keep their old view until they reconcile",
					"type", ev.Type, "target_type", ev.TargetType, "target_id", ev.TargetID, "error", err)
				continue
			}
			s.stats.configPublished.inc(pctx)
		}
	}
}

// newClusterSync sets up sync when clustering is on with a real bus. Config
// sync needs Bifrost's config store, the source every node reloads from.
// Key-value sync needs this gateway's encryption passphrase, so entries never
// cross the bus in the clear.
func (g *Gateway) newClusterSync(passphrase string) error {
	if !g.clusterCfg.Enabled || g.busBackend == cluster.BackendNoop {
		return nil
	}
	c := g.srv.Config
	s := &clusterSync{
		srv: g.srv, bus: g.bus, nodeID: g.nodeID, log: g.log,
		stats:                 newSyncStats(g.opts.meter),
		config:                c != nil && c.ConfigStore != nil,
		mcpWithholdConfig:     g.isBootWithheldConfig,
		mcpPolicyAttemptSeq:   g.mcpPolicyAttemptSeq,
		mcpPolicyBlocked:      g.isMCPPolicyBlocked,
		mcpPolicyBlockedSince: g.isMCPPolicyBlockedSince,
		reconcile:             g.clusterCfg.ReconcileInterval,
		cursors:               g.cursors,
		events:                make(chan cluster.Event, pluginEventQueue),
		pending:               map[string]any{},
	}
	if !s.config {
		g.log.Warn("o2router: cluster: Bifrost has no config store, so management changes are not synced between nodes")
	}
	switch {
	case c == nil || c.SharedTables == nil:
	case passphrase == "":
		g.log.Warn("o2router: cluster: Bifrost's shared tables are not replicated without an encryption key")
	default:
		kv, err := newKVSync(sharedTables(c.SharedTables), g.bus, g.nodeID, passphrase, g.log, s.stats)
		if err != nil {
			return fmt.Errorf("o2router: cluster: key-value sync: %w", err)
		}
		s.kv = kv
	}
	g.sync = s
	return nil
}

func (s *clusterSync) status() map[string]any {
	return map[string]any{
		"config":       s.config,
		"kv":           s.kv != nil,
		"kv_encrypted": s.kv != nil,
		"counters":     s.stats.snapshot(),
	}
}
