package cluster_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/ahmedabdou14/o2router/cluster"
)

var shared = cluster.ReadinessInput{
	BusBackend:     "valkey",
	BusHealthy:     true,
	ConfigStore:    "postgres",
	LogsStore:      "postgres",
	VectorStore:    "external",
	EncryptionKey:  true,
	LimitsBackend:  "valkey",
	Routing:        true,
	BreakerShared:  true,
	APIKeysBackend: "postgres",
}

var single = cluster.ReadinessInput{
	BusBackend:    "valkey",
	ConfigStore:   "sqlite",
	LogsStore:     "sqlite",
	VectorStore:   "chromem",
	LimitsBackend: "memory",
	Routing:       true,
}

func status(r cluster.ReadinessReport, name string) string { return r.Components[name].Status }

func TestReadinessDisabledNeverBlocks(t *testing.T) {
	t.Parallel()
	r := cluster.EvaluateReadiness(cluster.Config{}, single)
	if !r.Ready || len(r.Blocking) != 0 || len(r.Warnings) != 0 || status(r, "event_bus") != cluster.StatusDisabled {
		t.Fatalf("report = %+v", r)
	}
	if w, err := cluster.ValidateStartup(cluster.Config{}, r); w != nil || err != nil {
		t.Fatalf("ValidateStartup = %v, %v", w, err)
	}
}

func TestReadinessSharedDeployment(t *testing.T) {
	t.Parallel()
	cfg := cluster.Config{Enabled: true}
	r := cluster.EvaluateReadiness(cfg, shared)
	want := map[string]string{
		"event_bus":       cluster.StatusDistributed,
		"storage_config":  cluster.StatusDistributed,
		"storage_logs":    cluster.StatusDistributed,
		"vector_store":    cluster.StatusDistributed,
		"ws_tickets":      cluster.StatusStateless,
		"limits":          cluster.StatusDistributed,
		"circuit_breaker": cluster.StatusDistributed,
		"budgets":         cluster.StatusBlocked,
		"config_sync":     cluster.StatusSingleNodeOnly,
		"kv_sync":         cluster.StatusSingleNodeOnly,
		"mcp_cache":       cluster.StatusSingleNodeOnly,
		"ws_logs":         cluster.StatusSingleNodeOnly,
		"audit":           cluster.StatusSingleNodeOnly,
		"apikeys":         cluster.StatusDistributed,
	}
	for name, s := range want {
		if got := status(r, name); got != s {
			t.Errorf("%s = %q, want %q", name, got, s)
		}
	}
	if len(r.Components) != len(want) {
		t.Errorf("components = %v", r.Components)
	}
	warnings, err := cluster.ValidateStartup(cfg, r)
	if err != nil || !r.Ready {
		t.Fatalf("ValidateStartup = %v", err)
	}
	for _, name := range []string{"config_sync", "kv_sync", "mcp_cache", "ws_logs"} {
		if !slices.ContainsFunc(warnings, func(w string) bool { return strings.HasPrefix(w, name+":") }) {
			t.Errorf("no warning for %s in %v", name, warnings)
		}
	}
}

func TestReadinessSingleNodeHazards(t *testing.T) {
	t.Parallel()
	hazards := []string{"event_bus", "storage_config", "storage_logs", "vector_store", "ws_tickets"}

	fail := cluster.Config{Enabled: true}
	r := cluster.EvaluateReadiness(fail, single)
	if r.Ready || len(r.Blocking) != len(hazards) {
		t.Fatalf("blocking = %v", r.Blocking)
	}
	_, err := cluster.ValidateStartup(fail, r)
	if err == nil {
		t.Fatal("ValidateStartup passed with single-node stores")
	}
	for _, h := range append(hazards, "on_non_scalable: warn") {
		if !strings.Contains(err.Error(), h) {
			t.Errorf("error does not mention %q:\n%v", h, err)
		}
	}
	for _, name := range []string{"limits", "circuit_breaker"} {
		if status(r, name) != cluster.StatusSingleNodeOnly {
			t.Errorf("%s = %q", name, status(r, name))
		}
	}

	warn := cluster.Config{Enabled: true, OnNonScalable: "warn"}
	r = cluster.EvaluateReadiness(warn, single)
	warnings, err := cluster.ValidateStartup(warn, r)
	if err != nil {
		t.Fatalf("warn mode failed startup: %v", err)
	}
	for _, h := range hazards {
		if !slices.ContainsFunc(warnings, func(w string) bool { return strings.HasPrefix(w, h+":") }) {
			t.Errorf("warn mode has no warning for %s", h)
		}
	}
	if status(r, "budgets") != cluster.StatusSingleNodeOnly {
		t.Errorf("budgets = %q under warn", status(r, "budgets"))
	}
}

func TestReadinessNoopBusAndDisabledStores(t *testing.T) {
	t.Parallel()
	r := cluster.EvaluateReadiness(cluster.Config{Enabled: true}, cluster.ReadinessInput{BusBackend: "noop", EncryptionKey: true})
	if !r.Ready {
		t.Fatalf("blocking = %v", r.Blocking)
	}
	for _, name := range []string{"storage_config", "storage_logs", "vector_store", "limits", "circuit_breaker", "apikeys"} {
		if status(r, name) != cluster.StatusDisabled {
			t.Errorf("%s = %q", name, status(r, name))
		}
	}
	if status(r, "event_bus") != cluster.StatusSingleNodeOnly {
		t.Errorf("event_bus = %q", status(r, "event_bus"))
	}
}

func TestReadinessSyncNeedsALiveBus(t *testing.T) {
	t.Parallel()
	syncing := shared
	syncing.ConfigSync, syncing.KVSync, syncing.MCPCacheSync, syncing.WSFanout, syncing.AuditSync = true, true, true, true, true
	names := []string{"config_sync", "kv_sync", "mcp_cache", "ws_logs", "audit"}
	d, p := cluster.StatusDistributed, cluster.StatusSingleNodeOnly
	unhealthy, noop, partial := syncing, syncing, shared
	unhealthy.BusHealthy = false
	noop.BusBackend = cluster.BackendNoop
	partial.ConfigSync = true
	for _, c := range []struct {
		name string
		cfg  cluster.Config
		in   cluster.ReadinessInput
		want []string
	}{
		{"syncing", cluster.Config{Enabled: true}, syncing, []string{d, d, d, d, d}},
		{"unhealthy bus", cluster.Config{Enabled: true}, unhealthy, []string{p, p, p, p, p}},
		{"noop bus", cluster.Config{Enabled: true}, noop, []string{p, p, p, p, p}},
		{"clustering off", cluster.Config{}, syncing, []string{p, p, p, p, p}},
		{"config only", cluster.Config{Enabled: true}, partial, []string{d, p, p, p, p}},
	} {
		r := cluster.EvaluateReadiness(c.cfg, c.in)
		for i, name := range names {
			if got := status(r, name); got != c.want[i] {
				t.Errorf("%s: %s = %q, want %q", c.name, name, got, c.want[i])
			}
			warned := slices.ContainsFunc(r.Warnings, func(w string) bool { return strings.HasPrefix(w, name+":") })
			if warned != (c.cfg.Enabled && c.want[i] != cluster.StatusDistributed) {
				t.Errorf("%s: %s warned = %v in %v", c.name, name, warned, r.Warnings)
			}
		}
	}
}

func TestReadinessBudgets(t *testing.T) {
	t.Parallel()
	off := false
	on := cluster.Config{Enabled: true}
	for _, c := range []struct {
		name     string
		cfg      cluster.Config
		backend  string
		budgets  bool
		degraded bool
		want     string
		limits   string
	}{
		{"valkey budgets", on, "valkey", true, false, cluster.StatusDistributed, cluster.StatusDistributed},
		{"valkey without budgets", on, "valkey", false, false, cluster.StatusBlocked, cluster.StatusDistributed},
		{"memory budgets", on, "memory", true, false, cluster.StatusSingleNodeOnly, cluster.StatusSingleNodeOnly},
		{"limits off", on, "", false, false, cluster.StatusBlocked, cluster.StatusDisabled},
		{"guard off", cluster.Config{Enabled: true, BlockSingleNodeGovernance: &off}, "valkey", true, false, cluster.StatusSingleNodeOnly, cluster.StatusDistributed},
		{"valkey down", on, "valkey", true, true, cluster.StatusSingleNodeOnly, cluster.StatusSingleNodeOnly},
		{"postgres budgets", on, "postgres", true, false, cluster.StatusDistributed, cluster.StatusDistributed},
		{"postgres down", on, "postgres", true, true, cluster.StatusSingleNodeOnly, cluster.StatusSingleNodeOnly},
	} {
		in := shared
		in.LimitsBackend, in.LimitsBudgets, in.LimitsDegraded = c.backend, c.budgets, c.degraded
		r := cluster.EvaluateReadiness(c.cfg, in)
		if got := status(r, "budgets"); got != c.want {
			t.Errorf("%s: budgets = %q, want %q", c.name, got, c.want)
		}
		if got := status(r, "limits"); got != c.limits {
			t.Errorf("%s: limits = %q, want %q", c.name, got, c.limits)
		}
		if r.Ready == c.degraded {
			t.Errorf("%s: ready = %v, blocking %v", c.name, r.Ready, r.Blocking)
		}
	}
}

func TestReadinessAPIKeysBackend(t *testing.T) {
	t.Parallel()
	cfg := cluster.Config{Enabled: true}
	for backend, want := range map[string]string{
		"":         cluster.StatusDisabled,
		"postgres": cluster.StatusDistributed,
		"static":   cluster.StatusSingleNodeOnly,
	} {
		in := shared
		in.APIKeysBackend = backend
		r := cluster.EvaluateReadiness(cfg, in)
		if got := status(r, "apikeys"); got != want {
			t.Errorf("backend %q: apikeys = %q, want %q", backend, got, want)
		}
		warned := slices.ContainsFunc(r.Warnings, func(w string) bool { return strings.HasPrefix(w, "apikeys:") })
		if warned != (want == cluster.StatusSingleNodeOnly) || !r.Ready {
			t.Errorf("backend %q: warned = %v, ready = %v", backend, warned, r.Ready)
		}
	}
}
