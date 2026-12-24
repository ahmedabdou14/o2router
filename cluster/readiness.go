package cluster

import (
	"errors"
	"slices"
	"strings"
)

// Component states in a ReadinessReport.
const (
	// StatusDistributed is shared by every node.
	StatusDistributed = "distributed"
	// StatusStateless needs no shared state.
	StatusStateless = "stateless"
	// StatusSingleNodeOnly keeps its state on each node.
	StatusSingleNodeOnly = "single_node_only"
	// StatusBlocked is refused at runtime in cluster mode.
	StatusBlocked = "blocked"
	// StatusDisabled is not in use.
	StatusDisabled = "disabled"
)

// Store kinds a ReadinessInput reports. Any other non-empty kind is a shared
// external store.
const (
	StoreSQLite  = "sqlite"
	StoreChromem = "chromem"
)

// ReadinessInput describes the gateway as it booted. Empty store kinds mean
// the store is off.
type ReadinessInput struct {
	BusBackend    string
	BusHealthy    bool
	ConfigStore   string
	LogsStore     string
	VectorStore   string
	EncryptionKey bool
	// LimitsBackend is plugins/limits' store ("memory", "valkey", or "postgres"), empty when off.
	LimitsBackend string
	// LimitsBudgets reports that plugins/limits enforces USD budgets.
	LimitsBudgets bool
	// LimitsDegraded reports that plugins/limits cannot reach Valkey or Postgres now.
	LimitsDegraded bool
	// Routing and BreakerShared describe plugins/routing and whether its circuit
	// breaker state is shared through Valkey.
	Routing       bool
	BreakerShared bool
	// ConfigSync, KVSync and MCPCacheSync report that the gateway replays
	// management changes, Bifrost's key-value store and MCP cache evictions
	// from the bus. They count only while the bus is healthy.
	ConfigSync   bool
	KVSync       bool
	MCPCacheSync bool
	// WSFanout and AuditSync report that peers' changes reach this node's /ws
	// clients and that /api/o2router/audit reads the bus. They count only while
	// the bus is healthy.
	WSFanout  bool
	AuditSync bool
	// APIKeysBackend is plugins/apikeys' backend ("static" or "postgres"),
	// empty when off.
	APIKeysBackend string
}

// ComponentStatus is one subsystem's state.
type ComponentStatus struct {
	Status string `json:"status"`
	Detail string `json:"detail"`
}

// ReadinessReport classifies every subsystem. Blocking lists hazards that stop
// startup under on_non_scalable: fail; Warnings lists the rest of what still
// runs per node. Both are empty when clustering is off.
type ReadinessReport struct {
	Ready      bool                       `json:"ready"`
	Components map[string]ComponentStatus `json:"components"`
	Blocking   []string                   `json:"blocking,omitempty"`
	Warnings   []string                   `json:"warnings,omitempty"`
}

// readiness builds a ReadinessReport.
type readiness struct {
	ReadinessReport
	enabled bool
}

func (r *readiness) set(name, status, detail string) {
	r.Components[name] = ComponentStatus{Status: status, Detail: detail}
}

// hazard marks a subsystem that is unsafe across nodes.
func (r *readiness) hazard(name, detail string) {
	r.set(name, StatusSingleNodeOnly, detail)
	if r.enabled {
		r.Blocking = append(r.Blocking, name+": "+detail)
	}
}

// perNode marks a subsystem that runs correctly but keeps per-node state.
func (r *readiness) perNode(name, detail string) {
	r.set(name, StatusSingleNodeOnly, detail)
	if r.enabled {
		r.Warnings = append(r.Warnings, name+": "+detail)
	}
}

// synced marks a subsystem distributed while it syncs over a healthy bus, and
// per node otherwise.
func (r *readiness) synced(ok bool, name, distributed, perNode string) {
	if ok {
		r.set(name, StatusDistributed, distributed)
		return
	}
	r.perNode(name, perNode)
}

func (r *readiness) store(name, kind, what string) {
	switch kind {
	case "":
		r.set(name, StatusDisabled, what+" is off")
	case StoreSQLite:
		r.hazard(name, what+" is SQLite, a file on one node; use Postgres")
	default:
		r.set(name, StatusDistributed, kind)
	}
}

// EvaluateReadiness classifies each subsystem for cfg and the booted gateway.
func EvaluateReadiness(cfg Config, in ReadinessInput) ReadinessReport {
	r := &readiness{enabled: cfg.Enabled}
	r.Components = map[string]ComponentStatus{}
	switch {
	case !cfg.Enabled:
		r.set("event_bus", StatusDisabled, "clustering is off")
	case in.BusBackend == BackendNoop:
		r.perNode("event_bus", "the noop bus shares no events between nodes")
	case !in.BusHealthy:
		r.hazard("event_bus", "the "+in.BusBackend+" event bus is unreachable")
	default:
		r.set("event_bus", StatusDistributed, in.BusBackend)
	}
	r.store("storage_config", in.ConfigStore, "the config store")
	r.store("storage_logs", in.LogsStore, "the logs store")

	switch in.VectorStore {
	case "":
		r.set("vector_store", StatusDisabled, "no vector store")
	case StoreChromem:
		r.hazard("vector_store", "the vector store is chromem, held in one node's memory or local file; use Redis, Qdrant, Weaviate or Pinecone")
	default:
		r.set("vector_store", StatusDistributed, in.VectorStore)
	}
	if in.EncryptionKey {
		r.set("ws_tickets", StatusStateless, "WebSocket tickets are signed with the shared encryption key")
	} else {
		r.hazard("ws_tickets", "no encryption key, so WebSocket tickets live in one node's memory and stored secrets are not encrypted; set the same BIFROST_ENCRYPTION_KEY on every node")
	}
	r.plugins(cfg, in)

	live := cfg.Enabled && in.BusBackend != BackendNoop && in.BusHealthy
	r.synced(live && in.ConfigSync, "config_sync",
		"management API changes are published on the bus and reloaded on every node",
		"management API changes reach other nodes only after they restart")
	r.synced(live && in.KVSync, "kv_sync",
		"Bifrost's key-value store is replicated over the bus, sealed with a key derived from the encryption key",
		"Bifrost's key-value store (session affinity, realtime client secrets, resumable uploads) is in memory on each node")
	r.synced(live && in.MCPCacheSync, "mcp_cache",
		"MCP OAuth token, header credential and tool discovery caches are evicted on every node",
		"MCP OAuth token and tool discovery caches are per node and are not invalidated on other nodes")
	r.synced(live && in.WSFanout, "ws_logs",
		"/ws clients get store updates and notifications for changes made on any node",
		"/ws notifications and store updates reach only clients connected to this node")
	r.synced(live && in.AuditSync, "audit",
		"/api/o2router/audit reads the admin changes every node publishes on the bus",
		"/api/o2router/audit shows only changes made through this node")

	r.Ready = len(r.Blocking) == 0
	return r.ReadinessReport
}

const postgresBackend = "postgres"

func sharedLimits(backend string) bool {
	return backend == BackendValkey || backend == postgresBackend
}

func limitsStoreName(backend string) string {
	if backend == postgresBackend {
		return "Postgres"
	}
	return "Valkey"
}

func (r *readiness) plugins(cfg Config, in ReadinessInput) {
	r.limitStore(in)
	switch {
	case !in.Routing:
		r.set("circuit_breaker", StatusDisabled, "plugins/routing is off")
	case in.BreakerShared:
		r.set("circuit_breaker", StatusDistributed, "open circuits are shared through Valkey")
	default:
		r.perNode("circuit_breaker", "each node trips its own circuit breakers; set circuit_breaker.valkey_url to share them")
	}
	switch in.APIKeysBackend {
	case "":
		r.set("apikeys", StatusDisabled, "plugins/apikeys is off")
	case postgresBackend:
		r.set("apikeys", StatusDistributed, "plugins/apikeys replicates from Postgres into each node's mmap SQLite store")
	default:
		r.perNode("apikeys", "plugins/apikeys uses static config; revocation requires a rollout, use backend: postgres")
	}
	switch {
	case !cfg.BlockGovernance():
		r.perNode("budgets", "Bifrost budget and rate limit counters are per node and overwrite each other in the database")
	case in.LimitsBudgets && sharedLimits(in.LimitsBackend) && in.LimitsDegraded:
		r.hazard("budgets", "plugins/limits cannot reach its shared store, so USD budgets are not shared between nodes; Bifrost single-node governance writes remain blocked")
	case in.LimitsBudgets && sharedLimits(in.LimitsBackend):
		r.set("budgets", StatusDistributed, "distributed USD budgets run in plugins/limits on "+limitsStoreName(in.LimitsBackend)+"; Bifrost single-node governance writes remain blocked")
	case in.LimitsBudgets:
		r.perNode("budgets", "plugins/limits budgets count per node on the memory backend, so each node allows the full budget; Bifrost single-node governance writes remain blocked; use plugins/limits with backend: valkey or backend: postgres")
	default:
		r.set("budgets", StatusBlocked, "management API writes that set Bifrost budgets or rate limits are refused because their counters are per node; set budgets in plugins/limits with Valkey or Postgres")
	}
}

func (r *readiness) limitStore(in ReadinessInput) {
	switch in.LimitsBackend {
	case "":
		r.set("limits", StatusDisabled, "plugins/limits is off")
	case BackendValkey, postgresBackend:
		store := limitsStoreName(in.LimitsBackend)
		if in.LimitsDegraded {
			r.hazard("limits", "plugins/limits cannot reach "+store+", so its fail_mode applies and nothing is counted across nodes")
			return
		}
		r.set("limits", StatusDistributed, "plugins/limits counts in "+store)
	default:
		r.perNode("limits", "plugins/limits counts per node, so each node admits the full limit; use backend: valkey or backend: postgres")
	}
}

// ValidateStartup turns a report into startup warnings, or an error listing
// every hazard when on_non_scalable is fail. It does nothing when clustering
// is off.
func ValidateStartup(cfg Config, report ReadinessReport) ([]string, error) {
	if !cfg.Enabled {
		return nil, nil
	}
	if cfg.WithDefaults().OnNonScalable == OnNonScalableWarn {
		return slices.Concat(report.Blocking, report.Warnings), nil
	}
	if len(report.Blocking) > 0 {
		return report.Warnings, errors.New("cluster: these subsystems keep state on one node and cannot run in cluster mode:\n  - " +
			strings.Join(report.Blocking, "\n  - ") +
			"\nFix them, or set cluster.on_non_scalable: warn to start anyway")
	}
	return report.Warnings, nil
}
