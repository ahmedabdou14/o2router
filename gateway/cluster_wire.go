package gateway

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/framework/vectorstore"
	"github.com/maximhq/bifrost/transports/v2/bifrost-http/lib"
	"github.com/tidwall/gjson"
	"github.com/valyala/fasthttp"

	"github.com/ahmedabdou14/o2router/cluster"
	"github.com/ahmedabdou14/o2router/plugin"
)

const (
	clusterEventsDefault = 50
	clusterBusTimeout    = 2 * time.Second
	busCustom            = "custom"
)

// openBus builds the event bus before Bifrost loads its state, and notes
// where each synced topic stands, so events published while this node boots
// are replayed rather than lost. A topic it cannot read is left out of
// g.cursors, and its subscriber resyncs once the bus answers.
func (g *Gateway) openBus(ctx context.Context) error {
	cfg := g.clusterCfg
	g.busBackend = cluster.BackendNoop
	switch {
	case !cfg.Enabled:
		g.bus = cluster.NoopBus{}
		return nil
	case g.opts.clusterBus != nil:
		g.bus, g.busBackend = g.opts.clusterBus, busCustom
	case cfg.Backend == cluster.BackendValkey:
		bus, err := cluster.NewValkeyBus(cfg, g.log, g.opts.meter)
		if err != nil {
			return err
		}
		g.bus, g.busBackend = bus, cluster.BackendValkey
	default:
		g.bus = cluster.NoopBus{}
	}
	g.nodeID = cfg.EffectiveNodeID()
	if g.busBackend != cluster.BackendNoop {
		g.cursors = map[string]string{}
		for _, topic := range []string{cluster.TopicConfig, cluster.TopicKV} {
			cctx, cancel := context.WithTimeout(ctx, clusterBusTimeout)
			cursor, err := cluster.StartCursor(cctx, g.bus, topic)
			cancel()
			if err != nil {
				g.log.Warn("o2router: cluster: event bus unreadable at boot; this node resyncs the topic once it connects", "topic", topic, "error", err)
				continue
			}
			g.cursors[topic] = cursor
		}
	}
	return nil
}

// setupCluster checks which subsystems can run on more than one node, starts
// cluster sync, and registers the cluster status.
func (g *Gateway) setupCluster(ctx context.Context) error {
	cfg := g.clusterCfg
	backend := g.busBackend

	in := readinessInput(g.srv.Config, g.status.Snapshot())
	passphrase := encryptionPassphrase(g.srv.Config)
	in.BusBackend, in.EncryptionKey = backend, passphrase != ""
	if cfg.Enabled {
		hctx, cancel := context.WithTimeout(ctx, clusterBusTimeout)
		in.BusHealthy = g.bus.Healthy(hctx)
		cancel()
	}
	if err := g.newClusterSync(passphrase); err != nil {
		return err
	}
	if cfg.Enabled {
		var stats *syncStats
		var bus cluster.EventBus
		if s := g.sync; s != nil {
			stats, bus = s.stats, g.bus
		}
		g.audit.share(g.nodeID, bus, stats)
	}
	if s := g.sync; s != nil {
		in.ConfigSync, in.MCPCacheSync, in.KVSync = s.config, s.config, s.kv != nil
		in.WSFanout = s.config && g.srv.WebSocketHandler != nil
		in.AuditSync = true
	}
	report := cluster.EvaluateReadiness(cfg, in)
	warnings, err := cluster.ValidateStartup(cfg, report)
	for _, w := range warnings {
		g.log.Warn("o2router: cluster: runs per node", "subsystem", w)
	}
	if err != nil {
		return err
	}

	if cfg.Enabled && backend != cluster.BackendNoop && cfg.OnNonScalable != cluster.OnNonScalableWarn {
		bus := g.bus
		g.status.RegisterReady("cluster", func(rctx context.Context) error {
			if !bus.Healthy(rctx) {
				return plugin.NotReadyError("cluster_bus_unhealthy")
			}
			return nil
		})
	}
	g.registerClusterStatus(in, report)
	return nil
}

func (g *Gateway) registerClusterStatus(in cluster.ReadinessInput, report cluster.ReadinessReport) {
	bus, sync, status := g.bus, g.sync, g.status
	cfg, backend := g.clusterCfg, g.busBackend
	g.status.Register("cluster", func() any {
		out := map[string]any{
			"enabled":                      cfg.Enabled,
			"backend":                      backend,
			"on_non_scalable":              cfg.OnNonScalable,
			"block_single_node_governance": cfg.BlockGovernance(),
			"readiness":                    report,
		}
		if cfg.Enabled {
			out["node_id"] = g.nodeID
		}
		if sync != nil {
			out["sync"] = sync.status()
		}
		live := in
		if m, ok := status.Value("limits").(map[string]any); ok {
			live.LimitsDegraded = limitsDegraded(m)
		}
		if s, ok := bus.(interface{ Stats() cluster.Stats }); ok {
			st := s.Stats()
			out["bus"] = st
			live.BusHealthy = st.Connected
		}
		if cfg.Enabled {
			out["readiness"] = cluster.EvaluateReadiness(cfg, live)
		}
		return out
	})
}

// encryptionPassphrase returns the encryption key this gateway's own
// config.json or environment sets, read the way Bifrost's initEncryption reads
// it, or "". encrypt.IsEnabled and encrypt.Key are process wide: they stay set
// once any gateway in the process has set a key, and encrypt.Key is stretched
// with Argon2id or PBKDF2 depending on FIPS mode.
func encryptionPassphrase(c *lib.Config) string {
	if v := configEncryptionKey(c.ConfigDir()); v != "" {
		return v
	}
	return os.Getenv("BIFROST_ENCRYPTION_KEY")
}

func configEncryptionKey(dir string) string {
	if dir == "" {
		return ""
	}
	raw, err := os.ReadFile(filepath.Join(dir, "config.json")) //nolint:gosec // the config file Bifrost booted from
	if err != nil {
		return ""
	}
	var f struct {
		EncryptionKey *schemas.SecretVar `json:"encryption_key"`
	}
	if json.Unmarshal(raw, &f) != nil || f.EncryptionKey == nil {
		return ""
	}
	return f.EncryptionKey.GetValue()
}

func limitsDegraded(m map[string]any) bool {
	if v, _ := m["valkey_degraded"].(bool); v {
		return true
	}
	v, _ := m["postgres_degraded"].(bool)
	return v
}

// readinessInput reads store kinds from Bifrost's booted config and plugin
// backends from their secret-free status.
func readinessInput(c *lib.Config, modules map[string]any) cluster.ReadinessInput {
	var in cluster.ReadinessInput
	if c != nil {
		if c.ConfigStore != nil {
			in.ConfigStore = storeKind(c.ConfigStoreConfig != nil, func() string { return string(c.ConfigStoreConfig.Type) })
		}
		if c.LogsStore != nil {
			in.LogsStore = storeKind(c.LogsStoreConfig != nil, func() string { return string(c.LogsStoreConfig.Type) })
		}
		in.VectorStore = vectorStoreKind(c.VectorStore)
	}
	if m, ok := modules["limits"].(map[string]any); ok {
		in.LimitsBackend, _ = m["backend"].(string)
		in.LimitsBudgets, _ = m["budgets_configured"].(bool)
		in.LimitsDegraded = limitsDegraded(m)
	}
	if m, ok := modules["apikeys"].(map[string]any); ok {
		in.APIKeysBackend, _ = m["backend"].(string)
	}
	if m, ok := modules["routing"].(map[string]any); ok {
		in.Routing = true
		in.BreakerShared, _ = m["valkey_shared"].(bool)
	}
	return in
}

// storeKind returns a booted store's type, or SQLite, Bifrost's default when
// config.json names none.
func storeKind(configured bool, typ func() string) string {
	if configured {
		if t := typ(); t != "" {
			return t
		}
	}
	return cluster.StoreSQLite
}

func vectorStoreKind(v vectorstore.VectorStore) string {
	switch v.(type) {
	case nil:
		return ""
	case *vectorstore.ChromemStore:
		return cluster.StoreChromem
	case *vectorstore.RedisStore:
		return string(vectorstore.VectorStoreTypeRedis)
	case *vectorstore.QdrantStore:
		return string(vectorstore.VectorStoreTypeQdrant)
	case *vectorstore.WeaviateStore:
		return string(vectorstore.VectorStoreTypeWeaviate)
	case *vectorstore.PineconeStore:
		return string(vectorstore.VectorStoreTypePinecone)
	}
	return "external"
}

// serveClusterEvents serves GET /api/o2router/cluster/events?topic=&limit=.
func (g *Gateway) serveClusterEvents(ctx *fasthttp.RequestCtx) {
	topic := string(ctx.QueryArgs().Peek("topic"))
	if topic == "" {
		topic = cluster.TopicConfig
	}
	if !cluster.IsValidTopic(topic) {
		writeJSONError(ctx, fasthttp.StatusBadRequest, "invalid_topic", "topic must be config, kv, budget or audit")
		return
	}
	limit := clusterEventsDefault
	if raw := ctx.QueryArgs().Peek("limit"); len(raw) > 0 {
		n, err := strconv.Atoi(string(raw))
		if err != nil {
			writeJSONError(ctx, fasthttp.StatusBadRequest, "invalid_limit", "limit must be an integer")
			return
		}
		limit = min(max(n, 1), cluster.MaxRecent)
	}
	rctx, cancel := context.WithTimeout(ctx, clusterBusTimeout)
	defer cancel()
	events, err := g.bus.Recent(rctx, topic, limit)
	if err != nil {
		writeJSONError(ctx, fasthttp.StatusServiceUnavailable, "event_bus_unavailable", "the cluster event bus is unavailable")
		return
	}
	if events == nil {
		events = []cluster.Event{}
	}
	if topic == cluster.TopicKV {
		// Key-value payloads are sealed credentials; admins see metadata only.
		for i := range events {
			events[i].Payload = nil
		}
	}
	out := map[string]any{"topic": topic, "events": events}
	if g.nodeID != "" {
		out["node_id"] = g.nodeID
	}
	b, _ := json.Marshal(out)
	ctx.SetStatusCode(fasthttp.StatusOK)
	ctx.SetContentType("application/json")
	ctx.SetBody(b)
}

// singleNodeGovernanceGuard refuses writes that create or change Bifrost's
// budgets and rate limits, whose counters live in each node's memory.
func singleNodeGovernanceGuard(next fasthttp.RequestHandler) fasthttp.RequestHandler {
	return func(ctx *fasthttp.RequestCtx) {
		switch singleNodeVerdict(ctx) {
		case fasthttp.StatusConflict:
			writeJSONError(ctx, fasthttp.StatusConflict, "single_node_feature_blocked",
				"Bifrost native budgets and rate limits use per-node memory and are blocked in cluster mode. Use plugins/limits with Valkey or Postgres, or set cluster.block_single_node_governance: false to override.")
		case fasthttp.StatusUnsupportedMediaType:
			writeJSONError(ctx, fasthttp.StatusUnsupportedMediaType, "unsupported_content_encoding",
				"Compressed request bodies are not accepted on guarded governance endpoints while cluster single-node governance blocking is active.")
		default:
			next(ctx)
		}
	}
}

// singleNodeVerdict returns the status that refuses ctx, or 0. It refuses
// every write to the budget and rate limit routes and to a virtual key's
// budget override, and virtual key, team, customer, model config and provider
// writes whose JSON body sets a budget or rate limit or resets budget usage.
// Those bodies are refused when encoded, because Bifrost decompresses them
// only after this guard has run. The router matches the raw path, so the
// match avoids segment counts that a %2F inside an ID could shift.
func singleNodeVerdict(ctx *fasthttp.RequestCtx) int {
	if ctx.IsGet() || ctx.IsHead() || ctx.IsOptions() {
		return 0
	}
	rest, ok := strings.CutPrefix(strings.TrimRight(string(ctx.Path()), "/"), "/api/governance/")
	if !ok {
		return 0
	}
	segs := strings.Split(rest, "/")
	switch segs[0] {
	case "budgets", "rate-limits":
		return fasthttp.StatusConflict
	case "virtual-keys":
		if segs[len(segs)-1] == "override" {
			return fasthttp.StatusConflict
		}
	case "teams", "customers", "model-configs", "providers":
	default:
		return 0
	}
	switch {
	case !ctx.IsPost() && !ctx.IsPut():
		return 0
	case encoded(&ctx.Request.Header):
		return fasthttp.StatusUnsupportedMediaType
	case bodySetsLimits(ctx.PostBody()):
		return fasthttp.StatusConflict
	}
	return 0
}

// encoded reports whether any Content-Encoding line lists a coding other
// than identity. fasthttp already refuses transfer codings other than chunked.
func encoded(h *fasthttp.RequestHeader) bool {
	for _, v := range h.PeekAll(fasthttp.HeaderContentEncoding) {
		for coding := range strings.SplitSeq(string(v), ",") {
			if coding = strings.TrimSpace(coding); coding != "" && !strings.EqualFold(coding, "identity") {
				return true
			}
		}
	}
	return false
}

// bodySetsLimits reports whether a governance request body sets a budget or
// rate limit, at the top level, in provider_configs, or in their
// model_budgets. Invalid JSON is left for Bifrost to reject.
func bodySetsLimits(body []byte) bool {
	return gjson.ValidBytes(body) && objectSetsLimits(gjson.ParseBytes(body))
}

// objectSetsLimits visits every member instead of looking keys up, and folds
// key case, because Bifrost decodes with encoding/json: it matches keys case
// insensitively and keeps the last of duplicate keys.
func objectSetsLimits(obj gjson.Result) bool {
	found := false
	obj.ForEach(func(k, v gjson.Result) bool {
		switch key := k.String(); {
		case keyIs(key, "budgets", "budget", "rate_limit"):
			found = setsValue(v)
		case keyIs(key, "reset_budget_usage"):
			found = v.Bool()
		case keyIs(key, "provider_configs", "model_budgets"):
			v.ForEach(func(_, item gjson.Result) bool {
				found = item.IsObject() && objectSetsLimits(item)
				return !found
			})
		}
		return !found
	})
	return found
}

// setsValue reports whether v holds anything. null, [] and {} clear limits
// rather than set them, and Bifrost's dashboard sends them on ordinary saves.
func setsValue(v gjson.Result) bool {
	switch {
	case v.Type == gjson.Null:
		return false
	case v.IsArray(), v.IsObject():
		found := false
		v.ForEach(func(_, item gjson.Result) bool {
			found = setsValue(item)
			return !found
		})
		return found
	}
	return true
}

func keyIs(key string, names ...string) bool {
	for _, n := range names {
		if strings.EqualFold(key, n) {
			return true
		}
	}
	return false
}

func writeJSONError(ctx *fasthttp.RequestCtx, status int, code, msg string) {
	b, _ := json.Marshal(map[string]any{"error": map[string]string{"code": code, "message": msg}})
	ctx.SetStatusCode(status)
	ctx.SetContentType("application/json")
	ctx.SetBody(b)
}

// validateCluster checks cfg before New builds anything.
func validateCluster(cfg cluster.Config, bus cluster.EventBus) error {
	if err := cfg.Validate(); err != nil {
		return fmt.Errorf("o2router: %w", err)
	}
	switch {
	case bus != nil && !cfg.Enabled:
		return errors.New("o2router: WithClusterBus needs cluster.enabled: true")
	case bus != nil && cfg.Backend != "":
		return errors.New("o2router: set cluster.backend or WithClusterBus, not both")
	case cfg.Enabled && cfg.Backend == "" && bus == nil:
		return errors.New("o2router: cluster.backend must be valkey or noop when no bus is supplied through WithClusterBus")
	}
	return nil
}
