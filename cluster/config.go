package cluster

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"sync"
	"time"
)

// Backends and non-scalable modes.
const (
	BackendNoop   = "noop"
	BackendValkey = "valkey"

	OnNonScalableFail = "fail"
	OnNonScalableWarn = "warn"
)

const (
	defaultKeyPrefix    = "inland:cluster:"
	defaultMaxStreamLen = 10000
	defaultReadBlock    = 2 * time.Second
	defaultReconcile    = 5 * time.Minute

	maxStreamLenLimit = 1_000_000
	maxReadBlock      = 30 * time.Second
	minReconcile      = time.Second
	maxReconcile      = 24 * time.Hour
	maxIDLen          = 128
)

// Config is the cluster section of o2router.yaml. With Enabled false the gateway
// runs standalone: no bus connection, no background work and no guards.
type Config struct {
	Enabled bool `json:"enabled,omitempty" yaml:"enabled,omitempty"`
	// Backend is "valkey" or "noop". Leave it empty when gateway.WithClusterBus
	// supplies the bus.
	Backend   string `json:"backend,omitempty" yaml:"backend,omitempty"`
	NodeID    string `json:"node_id,omitempty" yaml:"node_id,omitempty"`
	ValkeyURL string `json:"valkey_url,omitempty" yaml:"valkey_url,omitempty"`
	KeyPrefix string `json:"key_prefix,omitempty" yaml:"key_prefix,omitempty"`
	// MaxStreamLen is the approximate number of events kept per topic.
	MaxStreamLen int64         `json:"max_stream_len,omitempty" yaml:"max_stream_len,omitempty"`
	ReadBlock    time.Duration `json:"read_block,omitempty" yaml:"read_block,omitempty"`
	// ReconcileInterval is how often each node reloads its config from the
	// shared store, so a change whose event never reached the bus still
	// reaches every node.
	ReconcileInterval time.Duration `json:"reconcile_interval,omitempty" yaml:"reconcile_interval,omitempty"`
	// OnNonScalable decides what a single-node subsystem does to startup:
	// "fail" (the default) refuses to boot, "warn" logs and boots.
	OnNonScalable string `json:"on_non_scalable,omitempty" yaml:"on_non_scalable,omitempty"`
	// BlockSingleNodeGovernance refuses writes to Bifrost's per-node budgets and
	// rate limits. It defaults to true under on_non_scalable: fail.
	BlockSingleNodeGovernance *bool `json:"block_single_node_governance,omitempty" yaml:"block_single_node_governance,omitempty"`
}

// WithDefaults returns c with unset fields filled in.
func (c Config) WithDefaults() Config {
	if c.KeyPrefix == "" {
		c.KeyPrefix = defaultKeyPrefix
	}
	if c.MaxStreamLen == 0 {
		c.MaxStreamLen = defaultMaxStreamLen
	}
	if c.ReadBlock == 0 {
		c.ReadBlock = defaultReadBlock
	}
	if c.ReconcileInterval == 0 {
		c.ReconcileInterval = defaultReconcile
	}
	if c.OnNonScalable == "" {
		c.OnNonScalable = OnNonScalableFail
	}
	return c
}

// Validate rejects settings the gateway cannot run with.
func (c Config) Validate() error {
	var errs []error
	switch c.Backend {
	case "", BackendNoop:
	case BackendValkey:
		if c.ValkeyURL == "" {
			errs = append(errs, errors.New("cluster.valkey_url is required when cluster.backend is valkey"))
		}
	default:
		errs = append(errs, fmt.Errorf("cluster.backend %q is unknown (want valkey or noop)", c.Backend))
	}
	switch c.OnNonScalable {
	case "", OnNonScalableFail, OnNonScalableWarn:
	default:
		errs = append(errs, fmt.Errorf("cluster.on_non_scalable %q is unknown (want fail or warn)", c.OnNonScalable))
	}
	if c.MaxStreamLen < 0 || c.MaxStreamLen > maxStreamLenLimit {
		errs = append(errs, fmt.Errorf("cluster.max_stream_len must be between 1 and %d", maxStreamLenLimit))
	}
	// go-redis sends BLOCK in whole milliseconds, so anything under 1ms would
	// become BLOCK 0, which waits forever.
	if c.ReadBlock != 0 && (c.ReadBlock < time.Millisecond || c.ReadBlock > maxReadBlock) {
		errs = append(errs, fmt.Errorf("cluster.read_block must be between 1ms and %s", maxReadBlock))
	}
	if c.ReconcileInterval != 0 && (c.ReconcileInterval < minReconcile || c.ReconcileInterval > maxReconcile) {
		errs = append(errs, fmt.Errorf("cluster.reconcile_interval must be between %s and %s", minReconcile, maxReconcile))
	}
	if len(c.NodeID) > maxIDLen || len(c.KeyPrefix) > maxIDLen {
		errs = append(errs, fmt.Errorf("cluster.node_id and cluster.key_prefix must be at most %d bytes", maxIDLen))
	}
	return errors.Join(errs...)
}

// BlockGovernance reports whether Bifrost's per-node budget and rate limit
// writes are refused.
func (c Config) BlockGovernance() bool {
	if !c.Enabled {
		return false
	}
	if c.BlockSingleNodeGovernance != nil {
		return *c.BlockSingleNodeGovernance
	}
	return c.OnNonScalable != OnNonScalableWarn
}

// EffectiveNodeID returns NodeID, or an ID generated once per process from the
// host name and a random suffix.
func (c Config) EffectiveNodeID() string {
	if c.NodeID != "" {
		return c.NodeID
	}
	return generatedNodeID()
}

var generatedNodeID = sync.OnceValue(NewNodeID)

// NewNodeID returns a fresh node ID from the host name and a random suffix.
func NewNodeID() string {
	b := make([]byte, 4)
	_, _ = rand.Read(b)
	host, err := os.Hostname()
	if err != nil || host == "" || len(host) > maxIDLen-9 {
		host = "node"
	}
	return host + "-" + hex.EncodeToString(b)
}
