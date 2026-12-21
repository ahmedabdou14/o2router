package apikeys

import (
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"strings"
	"time"

	"github.com/ahmedabdou14/o2router/internal/keypolicy"
	"github.com/ahmedabdou14/o2router/internal/netutil"
)

// Modes and backends accepted in Config.
const (
	ModeExclusive = "exclusive"
	ModeHybrid    = "hybrid"

	BackendStatic   = "static"
	BackendPostgres = "postgres"
)

// Config configures the apikeys plugin.
type Config struct {
	Enabled bool `json:"enabled,omitempty"`
	// Backend is "static" (keys listed here) or "postgres".
	Backend string `json:"backend"`
	// Mode is "exclusive" (default: every request needs an sk-inl- key) or
	// "hybrid" (requests without one go to Bifrost auth untouched).
	Mode string `json:"mode,omitempty"`
	// DBPath is the local SQLite replica. Empty uses a private temporary directory.
	DBPath string `json:"db_path,omitempty"`
	// Providers lists the providers a key's model allowlist is materialized for.
	// Empty means every built-in Bifrost provider; list custom providers here.
	Providers []string `json:"providers,omitempty"`
	// Keys are the pre-hashed keys of the static backend.
	Keys []StaticKey `json:"keys,omitempty"`

	// The fields below configure the postgres backend.

	// DSN is the Postgres connection string. It is never logged or reported.
	DSN string `json:"dsn,omitempty"`
	// Table holds the keys (default inland_api_keys).
	Table string `json:"table,omitempty"`
	// ListenChannel is the channel a trigger notifies on every key change, so
	// every node syncs at once instead of at its next poll.
	ListenChannel string `json:"listen_channel,omitempty"`
	// SyncInterval is how often rows with a newer row_version are polled.
	SyncInterval time.Duration `json:"sync_interval,omitempty"`
	// FullReconcileInterval is how often the whole table is reloaded, which
	// also drops rows deleted outright.
	FullReconcileInterval time.Duration `json:"full_reconcile_interval,omitempty"`
	// StaleAfter marks the replica stale in status when no sync has succeeded
	// for this long.
	StaleAfter     time.Duration `json:"stale_after,omitempty"`
	MaxStale       time.Duration `json:"max_stale,omitempty"`
	ConnectTimeout time.Duration `json:"connect_timeout,omitempty"`
}

// Postgres backend defaults and bounds.
const (
	defaultTable          = "inland_api_keys"
	defaultListenChannel  = "inland_api_keys_changed"
	defaultSyncInterval   = 5 * time.Second
	defaultFullReconcile  = 5 * time.Minute
	defaultStaleAfter     = 30 * time.Second
	defaultMaxStale       = 5 * time.Minute
	defaultConnectTimeout = 5 * time.Second
)

// StaticKey is one pre-hashed key in the static backend. Omitted allow lists
// grant nothing.
type StaticKey struct {
	ID               string     `json:"id"`
	Name             string     `json:"name,omitempty"`
	Hash             string     `json:"hash"`
	User             Scope      `json:"user,omitzero"`
	Team             Scope      `json:"team,omitzero"`
	Customer         Scope      `json:"customer,omitzero"`
	CIDRs            []string   `json:"cidrs,omitempty"`
	AllowedModels    []string   `json:"allowed_models,omitempty"`
	AllowedMCPTools  []string   `json:"allowed_mcp_tools,omitempty"`
	DedicatedModels  []string   `json:"dedicated_models,omitempty"`
	DefaultFallbacks []string   `json:"default_fallbacks,omitempty"`
	ExpiresAt        *time.Time `json:"expires_at,omitempty"`
	RevokedAt        *time.Time `json:"revoked_at,omitempty"`
}

// Scope names the user, team or customer a key belongs to and the client
// networks that scope may call from.
type Scope struct {
	ID    string   `json:"id,omitempty"`
	Name  string   `json:"name,omitempty"`
	Email string   `json:"email,omitempty"`
	CIDRs []string `json:"cidrs,omitempty"`
}

var (
	hashPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)
	idPattern   = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)
	// identPattern is a Postgres identifier O2 Router will put in SQL. It is
	// also quoted, but anything else is refused outright.
	identPattern = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_]{0,62}$`)
)

func (c *Config) normalize() error {
	if c.Mode == "" {
		c.Mode = ModeExclusive
	}
	if c.Mode != ModeExclusive && c.Mode != ModeHybrid {
		return fmt.Errorf("apikeys: mode must be %q or %q", ModeExclusive, ModeHybrid)
	}
	switch c.Backend {
	case BackendStatic:
		if f := c.postgresField(); f != "" {
			return fmt.Errorf("apikeys: %s applies only to backend %q", f, BackendPostgres)
		}
	case BackendPostgres:
		return c.normalizePostgres()
	case "":
		return fmt.Errorf("apikeys: backend is required (%q or %q)", BackendStatic, BackendPostgres)
	default:
		return fmt.Errorf("apikeys: unknown backend %q", c.Backend)
	}
	return nil
}

// postgresField names the first postgres-only setting c sets, or "".
func (c *Config) postgresField() string {
	for _, f := range []struct {
		name string
		set  bool
	}{
		{"dsn", c.DSN != ""},
		{"table", c.Table != ""},
		{"listen_channel", c.ListenChannel != ""},
		{"sync_interval", c.SyncInterval != 0},
		{"full_reconcile_interval", c.FullReconcileInterval != 0},
		{"stale_after", c.StaleAfter != 0},
		{"max_stale", c.MaxStale != 0},
		{"connect_timeout", c.ConnectTimeout != 0},
	} {
		if f.set {
			return f.name
		}
	}
	return ""
}

func (c *Config) normalizePostgres() error {
	if len(c.Keys) > 0 {
		return fmt.Errorf("apikeys: keys apply only to backend %q; the postgres backend reads them from its table", BackendStatic)
	}
	if strings.TrimSpace(c.DSN) == "" {
		return errors.New("apikeys: dsn is required for backend \"postgres\"")
	}
	for _, f := range []struct {
		name string
		v    *string
		def  string
	}{{"table", &c.Table, defaultTable}, {"listen_channel", &c.ListenChannel, defaultListenChannel}} {
		if *f.v == "" {
			*f.v = f.def
		}
		if !identPattern.MatchString(*f.v) {
			return fmt.Errorf("apikeys: %s must be a letter or underscore followed by up to 62 letters, digits or underscores", f.name)
		}
	}
	for _, f := range []struct {
		name     string
		v        *time.Duration
		def      time.Duration
		min, max time.Duration
	}{
		{"sync_interval", &c.SyncInterval, defaultSyncInterval, 500 * time.Millisecond, 5 * time.Minute},
		{"full_reconcile_interval", &c.FullReconcileInterval, defaultFullReconcile, 10 * time.Second, 24 * time.Hour},
		{"stale_after", &c.StaleAfter, max(defaultStaleAfter, 3*c.SyncInterval), time.Second, 15 * time.Minute},
		{"max_stale", &c.MaxStale, defaultMaxStale, time.Second, 15 * time.Minute},
		{"connect_timeout", &c.ConnectTimeout, defaultConnectTimeout, 100 * time.Millisecond, time.Minute},
	} {
		if *f.v == 0 {
			*f.v = f.def
		}
		if d := *f.v; d < f.min || d > f.max {
			return fmt.Errorf("apikeys: %s must be between %s and %s", f.name, f.min, f.max)
		}
	}
	if c.StaleAfter <= c.SyncInterval {
		return errors.New("apikeys: stale_after must be longer than sync_interval")
	}
	if c.MaxStale < c.StaleAfter {
		return errors.New("apikeys: max_stale must be at least stale_after")
	}
	return nil
}

// records validates the static keys and converts them to store rows.
func (c *Config) records() ([]Record, error) {
	out := make([]Record, 0, len(c.Keys))
	ids := make(map[string]struct{}, len(c.Keys))
	hashes := make(map[string]struct{}, len(c.Keys))
	for i := range c.Keys {
		r, err := c.Keys[i].record()
		if err != nil {
			return nil, fmt.Errorf("apikeys: keys[%d]: %w", i, err)
		}
		if _, dup := ids[r.ID]; dup {
			return nil, fmt.Errorf("apikeys: keys[%d]: duplicate id %q", i, c.Keys[i].ID)
		}
		if _, dup := hashes[r.Hash]; dup {
			return nil, fmt.Errorf("apikeys: keys[%d]: duplicate hash", i)
		}
		ids[r.ID], hashes[r.Hash] = struct{}{}, struct{}{}
		out = append(out, r)
	}
	return out, nil
}

func (k *StaticKey) record() (Record, error) {
	if !idPattern.MatchString(k.ID) {
		return Record{}, errors.New("id must be 1-64 characters of letters, digits, '.', '_' or '-'")
	}
	hash := strings.ToLower(strings.TrimSpace(k.Hash))
	if !hashPattern.MatchString(hash) {
		return Record{}, errors.New("hash must be the 64 character SHA-256 hex digest of the key")
	}
	r := Record{
		Hash:             hash,
		RowVersion:       1,
		ID:               IDPrefix + k.ID,
		Name:             k.Name,
		UserID:           k.User.ID,
		UserEmail:        k.User.Email,
		TeamID:           k.Team.ID,
		TeamName:         k.Team.Name,
		CustomerID:       k.Customer.ID,
		CustomerName:     k.Customer.Name,
		AllowedModels:    k.AllowedModels,
		AllowedMCPTools:  k.AllowedMCPTools,
		DedicatedModels:  k.DedicatedModels,
		DefaultFallbacks: k.DefaultFallbacks,
	}
	if r.Name == "" {
		r.Name = k.ID
	}
	for _, f := range []struct {
		field   string
		targets []string
	}{{"dedicated_models", k.DedicatedModels}, {"default_fallbacks", k.DefaultFallbacks}} {
		for i, t := range f.targets {
			if _, _, ok := keypolicy.ParseTarget(t); !ok {
				return Record{}, fmt.Errorf("%s[%d] %q must be a provider/model target", f.field, i, t)
			}
		}
	}
	var err error
	for _, f := range []struct {
		scope string
		raw   []string
		dst   *[]netip.Prefix
	}{
		{"customer", k.Customer.CIDRs, &r.CustomerCIDRs},
		{"team", k.Team.CIDRs, &r.TeamCIDRs},
		{"user", k.User.CIDRs, &r.UserCIDRs},
		{"key", k.CIDRs, &r.KeyCIDRs},
	} {
		if *f.dst, err = netutil.ParseClientCIDRs(f.raw, false); err != nil {
			return Record{}, fmt.Errorf("%s cidrs: %w", f.scope, err)
		}
	}
	if k.ExpiresAt != nil {
		r.ExpiresAt = *k.ExpiresAt
	}
	if k.RevokedAt != nil {
		r.RevokedAt = *k.RevokedAt
	}
	return r, nil
}
