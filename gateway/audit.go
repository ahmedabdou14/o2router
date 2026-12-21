package gateway

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/framework/configstore"
	"github.com/maximhq/bifrost/framework/temptoken"
	"github.com/valyala/fasthttp"
	"go.opentelemetry.io/otel/metric"

	"github.com/ahmedabdou14/o2router/cluster"
)

const (
	auditRingSize  = 500
	auditListLimit = 200
	// Actor headers are caller-supplied, so they are capped before logging.
	maxActorLen = 256

	maxActorRoles = 16

	actorSubHeader   = "X-O2Router-Actor-Sub"
	actorEmailHeader = "X-O2Router-Actor-Email"
	actorRolesHeader = "X-O2Router-Actor-Roles"
	// Admin handlers receive fasthttp user values, not an LLM grant.
	adminUserIDKey = schemas.BifrostContextKeyUserID //nolint:staticcheck // Bifrost's pre-grant HTTP identity key.

	// auditPublishTimeout bounds publishing one entry, so a slow bus delays an
	// admin response by at most this much.
	auditPublishTimeout = 500 * time.Millisecond
)

// AuditOwner contains only the parent IDs from a governance snapshot.
type AuditOwner struct {
	CustomerID     string `json:"customer_id,omitempty"`
	TeamID         string `json:"team_id,omitempty"`
	BusinessUnitID string `json:"business_unit_id,omitempty"`
}

// AuditEntry is one gateway admin audit event.
type AuditEntry struct {
	// ID counts entries on the node that recorded them, so in a cluster it is
	// unique only together with NodeID.
	ID        int64     `json:"id"`
	NodeID    string    `json:"node_id,omitempty"`
	Timestamp time.Time `json:"timestamp"`
	// Credential is the kind of Bifrost credential that authorized the request,
	// with a fingerprint for sessions. It is what Bifrost actually checked.
	Credential string `json:"credential"`
	// Principal identifies the upstream account, not the dashboard's claimed actor.
	Principal string `json:"principal,omitempty"`
	// ActorSub, ActorEmail and ActorRoles are claimed by the caller (the UI
	// server sets them from its signed-in user). They are attribution only, never
	// authorization.
	ActorSub   string          `json:"actor_sub,omitempty"`
	ActorEmail string          `json:"actor_email,omitempty"`
	ActorRoles []string        `json:"actor_roles,omitempty"`
	Method     string          `json:"method"`
	Path       string          `json:"path"`
	Status     int             `json:"status"`
	EventName  string          `json:"event_name"`
	TargetType string          `json:"target_type,omitempty"`
	TargetID   string          `json:"target_id,omitempty"`
	TargetName string          `json:"target_name,omitempty"`
	OldOwner   *AuditOwner     `json:"old_owner,omitempty"`
	NewOwner   *AuditOwner     `json:"new_owner,omitempty"`
	Before     json.RawMessage `json:"before,omitempty"`
	After      json.RawMessage `json:"after,omitempty"`
}

type auditSinkTarget struct {
	sink             AuditSink
	includeSnapshots bool
}

type auditMetrics struct {
	events      metric.Int64Counter
	sinkErrors  metric.Int64Counter
	sinkDropped metric.Int64Counter
}

func newAuditMetrics(m metric.Meter) auditMetrics {
	if m == nil {
		return auditMetrics{}
	}
	var am auditMetrics
	am.events, _ = m.Int64Counter("o2router.audit.events", metric.WithUnit("{event}"))
	am.sinkErrors, _ = m.Int64Counter("o2router.audit.sink.errors", metric.WithUnit("{error}"))
	am.sinkDropped, _ = m.Int64Counter("o2router.audit.sink.dropped", metric.WithUnit("{event}"))
	return am
}

// auditLog records the secret-free changes Bifrost's /api handlers leave on the
// request, logs each one, fans out to any attached AuditSinks, and keeps a
// bounded best-effort ring for GET /api/o2router/audit. In a cluster it also
// publishes each entry, without its snapshots, on the audit topic, and serves
// the feed from the bus.
type auditLog struct {
	log *slog.Logger
	// lines writes one line per entry whatever the logger's level, so
	// LOG_LEVEL=warn never leaves the in-memory ring as the only record.
	lines *slog.Logger

	// Set before the admin listener serves, then read only.
	nodeID         string
	bus            cluster.EventBus
	stats          *syncStats
	sinks          []auditSinkTarget
	auditReads     bool
	fileEnabled    bool
	webhookEnabled bool
	metrics        auditMetrics

	mu      sync.RWMutex
	entries []AuditEntry
	nextID  int64
	// unpublished holds the IDs of ring entries whose publish failed, so the
	// cluster feed on this node still lists them.
	unpublished map[int64]struct{}

	sinkErrors  atomic.Int64
	sinkDropped atomic.Int64
}

// share stamps entries with nodeID and, when bus is not nil, publishes them on
// it and serves GET /api/o2router/audit from it.
func (a *auditLog) share(nodeID string, bus cluster.EventBus, stats *syncStats) {
	a.nodeID, a.bus, a.stats = nodeID, bus, stats
}

func newAuditLog(log *slog.Logger, meter metric.Meter) *auditLog {
	return &auditLog{
		log:         log,
		lines:       slog.New(alwaysEnabled{log.Handler()}),
		metrics:     newAuditMetrics(meter),
		entries:     make([]AuditEntry, 0, 64),
		unpublished: map[int64]struct{}{},
	}
}

func (a *auditLog) attachSink(sink AuditSink, includeSnapshots bool) {
	if sink == nil {
		return
	}
	a.sinks = append(a.sinks, auditSinkTarget{sink: sink, includeSnapshots: includeSnapshots})
}

func (a *auditLog) recordSinkError() {
	a.sinkErrors.Add(1)
	if a.metrics.sinkErrors != nil {
		a.metrics.sinkErrors.Add(context.Background(), 1)
	}
}

func (a *auditLog) recordSinkDropped() {
	a.sinkDropped.Add(1)
	if a.metrics.sinkDropped != nil {
		a.metrics.sinkDropped.Add(context.Background(), 1)
	}
}

func (a *auditLog) close() error {
	var errs []error
	for _, t := range a.sinks {
		if err := t.sink.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func (a *auditLog) status() map[string]any {
	a.mu.RLock()
	total := a.nextID
	a.mu.RUnlock()
	return map[string]any{
		"entries_total":      total,
		"sink_count":         len(a.sinks),
		"file_enabled":       a.fileEnabled,
		"webhook_enabled":    a.webhookEnabled,
		"sink_errors_total":  a.sinkErrors.Load(),
		"sink_dropped_total": a.sinkDropped.Load(),
	}
}

// alwaysEnabled passes every record to its handler regardless of level.
type alwaysEnabled struct{ slog.Handler }

func (alwaysEnabled) Enabled(context.Context, slog.Level) bool { return true }

func (h alwaysEnabled) WithAttrs(attrs []slog.Attr) slog.Handler {
	return alwaysEnabled{h.Handler.WithAttrs(attrs)}
}

func (h alwaysEnabled) WithGroup(name string) slog.Handler {
	return alwaysEnabled{h.Handler.WithGroup(name)}
}

// credentialConfigFile marks changes Bifrost applied from config.json while it
// started, which no admin request authorized.
const credentialConfigFile = "config_file"

// recordStartup records the config.json sections Bifrost applied over its
// stored config while it started.
func (a *auditLog) recordStartup(ctx context.Context, changes []configstore.AuditChange) {
	for _, c := range changes {
		a.add(ctx, AuditEntry{
			Timestamp:  time.Now().UTC(),
			Credential: credentialConfigFile,
			EventName:  c.EventName,
			TargetType: c.TargetType,
			TargetID:   c.TargetID,
			TargetName: c.TargetName,
			Before:     c.Before,
			After:      c.After,
		})
	}
}

// wrap runs after Bifrost's auth and management handlers leave their evidence.
func (a *auditLog) wrap(next fasthttp.RequestHandler) fasthttp.RequestHandler {
	return func(ctx *fasthttp.RequestCtx) {
		next(ctx)
		if ctx.IsOptions() || !strings.HasPrefix(string(ctx.Request.URI().PathOriginal()), "/api/") {
			return
		}
		if (ctx.IsGet() || ctx.IsHead()) && !a.auditReads {
			return
		}
		a.record(ctx)
	}
}

func (a *auditLog) record(ctx *fasthttp.RequestCtx) {
	changes, _ := ctx.UserValue(configstore.AuditChangesUserValueKey).([]configstore.AuditChange)
	credential := credentialOf(ctx)
	if credential == credentialNone && len(changes) == 0 {
		return
	}
	if (ctx.IsGet() || ctx.IsHead()) && (credential == "auth_disabled" || credential == credentialNone) {
		return
	}
	base := AuditEntry{
		Timestamp:  time.Now().UTC(),
		Credential: credential,
		Principal:  auditPrincipal(ctx, credential),
		ActorSub:   capActor(ctx.Request.Header.Peek(actorSubHeader)),
		ActorEmail: capActor(ctx.Request.Header.Peek(actorEmailHeader)),
		ActorRoles: actorRoles(ctx.Request.Header.Peek(actorRolesHeader)),
		Method:     string(ctx.Method()),
		Path:       string(ctx.Path()),
		Status:     ctx.Response.StatusCode(),
	}
	if len(changes) == 0 {
		e := base
		e.EventName = "api." + base.Method
		a.add(ctx, e)
		return
	}
	for _, c := range changes {
		e := base
		e.EventName = c.EventName
		e.TargetType = c.TargetType
		e.TargetID = c.TargetID
		e.TargetName = c.TargetName
		e.Before = c.Before
		e.After = c.After
		e.OldOwner, e.NewOwner = changedOwners(c)
		a.add(ctx, e)
	}
}

func changedOwners(c configstore.AuditChange) (*AuditOwner, *AuditOwner) {
	if c.EventName != "team.updated" && c.EventName != "virtual_key.updated" {
		return nil, nil
	}
	var oldOwner, newOwner *AuditOwner
	if json.Unmarshal(c.Before, &oldOwner) != nil || json.Unmarshal(c.After, &newOwner) != nil ||
		oldOwner == nil || newOwner == nil || *oldOwner == *newOwner {
		return nil, nil
	}
	return oldOwner, newOwner
}

// credentialOf names the credential Bifrost's auth middleware accepted, from the
// values it leaves on the request. A session token is only fingerprinted.
func credentialOf(ctx *fasthttp.RequestCtx) string {
	if v, _ := ctx.UserValue(schemas.BifrostContextKeySetupTokenAuthenticated).(bool); v {
		return "setup_token"
	}
	if v, _ := ctx.UserValue(schemas.BifrostContextKeyAuthBypassed).(bool); v {
		return "auth_disabled"
	}
	if tok, _ := ctx.UserValue(schemas.BifrostContextKeySessionToken).(string); tok != "" {
		sum := sha256.Sum256([]byte(tok))
		return "session:" + hex.EncodeToString(sum[:6])
	}
	if v, _ := ctx.UserValue(schemas.IsLocalAdminContextKey).(bool); v {
		return "admin_password"
	}
	if scope, _ := ctx.UserValue(schemas.BifrostContextKeyTempTokenScope).(string); scope == temptoken.OAuth2ConsentScopeName {
		return scope
	}
	return credentialNone
}

const credentialNone = "none"

func auditPrincipal(ctx *fasthttp.RequestCtx, credential string) string {
	if credential == credentialNone || credential == "auth_disabled" {
		return ""
	}
	if id, _ := ctx.UserValue(adminUserIDKey).(string); id != "" {
		return capActor([]byte(id))
	}
	// OSS setup tokens are shared; a password or session checks the one local
	// admin account. None authenticates a named dashboard user.
	if credential == "setup_token" {
		return "setup"
	}
	return "local_admin"
}

func capActor(b []byte) string {
	if len(b) > maxActorLen {
		b = b[:maxActorLen]
	}
	// A direct admin listener caller could send control characters to forge
	// log lines.
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, strings.ToValidUTF8(string(b), ""))
}

func actorRoles(b []byte) []string {
	var roles []string
	for r := range strings.SplitSeq(capActor(b), ",") {
		if r = strings.TrimSpace(r); r != "" && len(roles) < maxActorRoles {
			roles = append(roles, r)
		}
	}
	return roles
}

func (a *auditLog) add(ctx context.Context, e AuditEntry) {
	a.mu.Lock()
	a.nextID++
	e.ID = a.nextID
	e.NodeID = a.nodeID
	if len(a.entries) < auditRingSize {
		a.entries = append(a.entries, e)
	} else {
		delete(a.unpublished, a.entries[0].ID)
		copy(a.entries, a.entries[1:])
		a.entries[len(a.entries)-1] = e
	}
	a.mu.Unlock()

	a.lines.Info("admin audit event",
		"audit_id", e.ID,
		"event_name", e.EventName,
		"credential", e.Credential,
		"principal", e.Principal,
		"actor_sub", e.ActorSub,
		"actor_email", e.ActorEmail,
		"actor_roles", e.ActorRoles,
		"method", e.Method,
		"path", e.Path,
		"status", e.Status,
		"target_type", e.TargetType,
		"target_id", e.TargetID,
		"target_name", e.TargetName,
		"old_owner", e.OldOwner,
		"new_owner", e.NewOwner,
	)
	if a.metrics.events != nil {
		a.metrics.events.Add(context.Background(), 1)
	}
	if len(a.sinks) > 0 {
		a.writeSinks(ctx, e)
	}
	if a.bus != nil {
		a.publish(ctx, e)
	}
}

func (a *auditLog) writeSinks(ctx context.Context, e AuditEntry) {
	base := context.Background()
	if ctx != nil {
		base = context.WithoutCancel(ctx)
	}
	for _, target := range a.sinks {
		entry := e
		if !target.includeSnapshots {
			entry.Before, entry.After = nil, nil
		}
		wctx, cancel := context.WithTimeout(base, auditSinkWriteTimeout)
		err := target.sink.Write(wctx, entry)
		cancel()
		if err == nil {
			continue
		}
		if errors.Is(err, ErrAuditQueueFull) {
			a.recordSinkDropped()
			a.log.Warn("o2router: audit sink queue full; entry dropped", "audit_id", e.ID)
			continue
		}
		a.recordSinkError()
		a.log.Warn("o2router: audit sink write failed", "audit_id", e.ID, "error", err)
	}
}

// publish shares e without its Before and After snapshots: they can be large
// and are kept only in this node's ring. A failed publish is logged and
// counted; the entry is still in the local ring and log.
func (a *auditLog) publish(ctx context.Context, e AuditEntry) {
	e.Before, e.After = nil, nil
	payload, err := json.Marshal(e)
	if err != nil {
		return
	}
	pctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), auditPublishTimeout)
	defer cancel()
	_, err = a.bus.Publish(pctx, cluster.TopicAudit, cluster.Event{
		NodeID: a.nodeID, Type: e.EventName, TargetType: e.TargetType, TargetID: e.TargetID,
		Payload: payload, Timestamp: e.Timestamp,
	})
	if err != nil {
		a.mu.Lock()
		if a.indexOf(e.ID) >= 0 {
			a.unpublished[e.ID] = struct{}{}
		}
		a.mu.Unlock()
		a.stats.auditErrors.inc(pctx)
		a.log.Warn("o2router: cluster: publish audit entry; other nodes will not list it", "audit_id", e.ID, "error", err)
		return
	}
	a.stats.auditPublished.inc(pctx)
}

// list returns up to limit entries, newest first, and the total ever recorded.
func (a *auditLog) list(limit int) ([]AuditEntry, int64) {
	a.mu.RLock()
	defer a.mu.RUnlock()
	n := min(len(a.entries), limit)
	out := make([]AuditEntry, 0, n)
	for i := len(a.entries) - 1; i >= len(a.entries)-n; i-- {
		out = append(out, a.entries[i])
	}
	return out, a.nextID
}

// indexOf returns the ring index of the entry with id, or -1. The caller holds
// a.mu.
func (a *auditLog) indexOf(id int64) int {
	n := len(a.entries)
	if i := n - 1 - int(a.nextID-id); i >= 0 && i < n && a.entries[i].ID == id {
		return i
	}
	return -1
}

// sameEntry reports whether x and y are one entry. IDs restart at 1 when a node
// restarts with the same node ID, so the ID alone is not enough.
func sameEntry(x, y *AuditEntry) bool {
	return x.ID == y.ID && x.EventName == y.EventName && x.Timestamp.Equal(y.Timestamp)
}

// snapshots returns the Before and After of e when this node still holds it.
func (a *auditLog) snapshots(e *AuditEntry) (before, after json.RawMessage) {
	a.mu.RLock()
	defer a.mu.RUnlock()
	if i := a.indexOf(e.ID); i >= 0 && sameEntry(&a.entries[i], e) {
		return a.entries[i].Before, a.entries[i].After
	}
	return nil, nil
}

// listCluster reads the newest entries every node published, newest first.
// Entries this node recorded get their snapshots back from the local ring, and
// its entries that failed to publish are merged in.
func (a *auditLog) listCluster(ctx context.Context) ([]AuditEntry, error) {
	rctx, cancel := context.WithTimeout(ctx, clusterBusTimeout)
	defer cancel()
	events, err := a.bus.Recent(rctx, cluster.TopicAudit, auditListLimit)
	if err != nil {
		return nil, err
	}
	out := make([]AuditEntry, 0, len(events))
	for _, ev := range events {
		var e AuditEntry
		if json.Unmarshal(ev.Payload, &e) != nil {
			continue
		}
		e.Before, e.After = nil, nil
		if e.NodeID == a.nodeID {
			e.Before, e.After = a.snapshots(&e)
		}
		out = append(out, e)
	}
	if missing := a.unpublishedEntries(out); len(missing) > 0 {
		out = append(out, missing...)
		slices.SortStableFunc(out, func(x, y AuditEntry) int { return y.Timestamp.Compare(x.Timestamp) })
		out = out[:min(len(out), auditListLimit)]
	}
	return out, nil
}

// unpublishedEntries returns the ring entries whose publish failed and that
// listed does not already hold, which happens when a timed out publish landed.
func (a *auditLog) unpublishedEntries(listed []AuditEntry) []AuditEntry {
	a.mu.RLock()
	defer a.mu.RUnlock()
	var out []AuditEntry
	for id := range a.unpublished {
		i := a.indexOf(id)
		if i < 0 {
			continue
		}
		e := a.entries[i]
		if !slices.ContainsFunc(listed, func(l AuditEntry) bool { return l.NodeID == e.NodeID && sameEntry(&l, &e) }) {
			out = append(out, e)
		}
	}
	return out
}

func (a *auditLog) serve(ctx *fasthttp.RequestCtx) {
	resp := map[string]any{"best_effort": true, "scope": "local"}
	var entries []AuditEntry
	var total int64
	if a.bus != nil {
		var err error
		if entries, err = a.listCluster(ctx); err == nil {
			resp["scope"], total = "cluster", int64(len(entries))
		} else {
			a.log.Warn("o2router: cluster: read audit feed from the bus; serving this node's entries", "error", err)
		}
	}
	if resp["scope"] == "local" {
		entries, total = a.list(auditListLimit)
	}
	if a.nodeID != "" {
		resp["node_id"] = a.nodeID
	}
	resp["total"], resp["entries"] = total, entries
	b, _ := json.Marshal(resp)
	ctx.SetContentType("application/json")
	ctx.SetBody(b)
}
