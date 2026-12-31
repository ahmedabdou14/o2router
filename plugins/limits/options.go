package limits

import (
	"errors"
	"fmt"
	"math"
	"strings"
	"time"
)

// PostgresConfig is the optional postgres: block under plugins.limits.
// DSN accepts a whole-value env.* reference and is never logged.
type PostgresConfig struct {
	DSN              string        `json:"dsn,omitempty" yaml:"dsn,omitempty"`
	MaxConns         int32         `json:"max_conns,omitempty" yaml:"max_conns,omitempty"`
	MinConns         int32         `json:"min_conns,omitempty" yaml:"min_conns,omitempty"`
	ConnectTimeout   time.Duration `json:"connect_timeout,omitempty" yaml:"connect_timeout,omitempty"`
	StatementTimeout time.Duration `json:"statement_timeout,omitempty" yaml:"statement_timeout,omitempty"`
	Schema           string        `json:"schema,omitempty" yaml:"schema,omitempty"`
	TablePrefix      string        `json:"table_prefix,omitempty" yaml:"table_prefix,omitempty"`
}

// RollingConfig turns per-minute limits into 1 second buckets.
// Window defaults to 61s and BurstWindow to 11s when rolling is enabled.
type RollingConfig struct {
	Enabled     bool          `json:"enabled,omitempty" yaml:"enabled,omitempty"`
	Window      time.Duration `json:"window,omitempty" yaml:"window,omitempty"`
	BurstWindow time.Duration `json:"burst_window,omitempty" yaml:"burst_window,omitempty"`
}

// PriorityConfig reserves a floor for one tier and sheds the others.
// It is off until enabled.
type PriorityConfig struct {
	Enabled              bool         `json:"enabled,omitempty" yaml:"enabled,omitempty"`
	Header               string       `json:"header,omitempty" yaml:"header,omitempty"`
	MetadataKey          string       `json:"metadata_key,omitempty" yaml:"metadata_key,omitempty"`
	ReservedFloorPercent int          `json:"reserved_floor_percent,omitempty" yaml:"reserved_floor_percent,omitempty"`
	ProtectedTier        string       `json:"protected_tier,omitempty" yaml:"protected_tier,omitempty"`
	DefaultTier          string       `json:"default_tier,omitempty" yaml:"default_tier,omitempty"`
	Tiers                []TierConfig `json:"tiers,omitempty" yaml:"tiers,omitempty"`
}

// TierConfig names a priority tier. ShedAbove is the utilization above which
// that tier is refused. Protected tiers do not shed.
type TierConfig struct {
	Name      string  `json:"name" yaml:"name"`
	Protected bool    `json:"protected,omitempty" yaml:"protected,omitempty"`
	ShedAbove float64 `json:"shed_above,omitempty" yaml:"shed_above,omitempty"`
}

// PressureConfig enables AIMD headroom from upstream 429 responses.
// It is off until enabled. Floor and RecoverStep are fractions of full headroom.
type PressureConfig struct {
	Enabled      bool          `json:"enabled,omitempty" yaml:"enabled,omitempty"`
	Floor        float64       `json:"floor,omitempty" yaml:"floor,omitempty"`
	Cooldown     time.Duration `json:"cooldown,omitempty" yaml:"cooldown,omitempty"`
	RecoverEvery time.Duration `json:"recover_every,omitempty" yaml:"recover_every,omitempty"`
	RecoverStep  float64       `json:"recover_step,omitempty" yaml:"recover_step,omitempty"`
}

type priorityPolicy struct {
	enabled      bool
	header       string
	metadataKey  string
	floor        int
	protected    string
	fallback     string
	shed         map[string]float64
	known        map[string]struct{}
	protectedSet map[string]struct{}
}

func prepareConfig(cfg Config, backend string, custom bool) (Config, error) {
	if err := validateConfig(cfg, backend, custom); err != nil {
		return Config{}, err
	}
	if err := validateExtra(cfg, backend); err != nil {
		return Config{}, err
	}
	if cfg.Rolling != nil {
		filled := fillRolling(*cfg.Rolling)
		cfg.Rolling = &filled
	}
	if cfg.Priority != nil {
		filled := fillPriority(*cfg.Priority)
		cfg.Priority = &filled
	}
	if cfg.Pressure != nil {
		filled := fillPressure(*cfg.Pressure)
		cfg.Pressure = &filled
	}
	return cfg, nil
}

func (c Config) postgresCfg() PostgresConfig {
	if c.Postgres == nil {
		return PostgresConfig{}
	}
	return *c.Postgres
}

func (c Config) rollingCfg() RollingConfig {
	if c.Rolling == nil {
		return RollingConfig{}
	}
	return *c.Rolling
}

func (c Config) priorityCfg() PriorityConfig {
	if c.Priority == nil {
		return PriorityConfig{}
	}
	return *c.Priority
}

func (c Config) pressureCfg() PressureConfig {
	if c.Pressure == nil {
		return PressureConfig{}
	}
	return *c.Pressure
}

func validateExtra(cfg Config, backend string) error {
	if err := validateBackend(cfg, backend); err != nil {
		return err
	}
	if backend == backendPostgres || cfg.rollingCfg().Enabled {
		if err := validateRolling(cfg.rollingCfg()); err != nil {
			return err
		}
	}
	if err := validatePriority(cfg.priorityCfg()); err != nil {
		return err
	}
	return validatePressure(cfg.pressureCfg())
}

func validateBackend(cfg Config, backend string) error {
	hasPG := strings.TrimSpace(cfg.postgresCfg().DSN) != ""
	hasVK := strings.TrimSpace(cfg.ValkeyURL) != ""
	if hasPG && hasVK {
		return errors.New("limits: postgres.dsn and valkey_url are mutually exclusive")
	}
	switch backend {
	case "memory":
		if hasPG || hasVK {
			return errors.New("limits: backend memory cannot set postgres.dsn or valkey_url")
		}
	case backendPostgres:
		if hasVK {
			return errors.New("limits: postgres.dsn and valkey_url are mutually exclusive")
		}
	case backendValkey:
		if hasPG {
			return errors.New("limits: postgres.dsn and valkey_url are mutually exclusive")
		}
	}
	return nil
}

func validateRolling(cfg RollingConfig) error {
	if cfg.Window < 0 || cfg.BurstWindow < 0 {
		return errors.New("limits: rolling windows must be non-negative")
	}
	if cfg.Window > 0 && cfg.Window%time.Second != 0 {
		return errors.New("limits: rolling window must be whole seconds")
	}
	if cfg.BurstWindow > 0 && cfg.BurstWindow%time.Second != 0 {
		return errors.New("limits: rolling burst_window must be whole seconds")
	}
	span := cfg.Window
	if span == 0 {
		span = defaultRollingSpan
	}
	burst := cfg.BurstWindow
	if burst == 0 {
		burst = defaultBurstSpan
	}
	if burst >= span {
		return errors.New("limits: burst_window must be shorter than the rolling window")
	}
	if span > 5*time.Minute {
		return errors.New("limits: rolling window must be at most 5m")
	}
	return nil
}

func fillRolling(cfg RollingConfig) RollingConfig {
	if !cfg.Enabled {
		return cfg
	}
	if cfg.Window == 0 {
		cfg.Window = defaultRollingSpan
	}
	if cfg.BurstWindow == 0 {
		cfg.BurstWindow = defaultBurstSpan
	}
	return cfg
}

func validatePriority(cfg PriorityConfig) error {
	if !cfg.Enabled {
		return nil
	}
	pct := cfg.ReservedFloorPercent
	if pct == 0 {
		pct = 30
	}
	if pct < 1 || pct > 90 {
		return errors.New("limits: reserved_floor_percent must be from 1 to 90")
	}
	protected := cfg.ProtectedTier
	if protected == "" {
		protected = "interactive"
	}
	fallback := cfg.DefaultTier
	if fallback == "" {
		fallback = "batch"
	}
	if strings.EqualFold(protected, fallback) {
		return errors.New("limits: default_tier and protected_tier must differ")
	}
	return checkPriorityTiers(cfg.Tiers, protected, fallback)
}

func checkPriorityTiers(tiers []TierConfig, protected, fallback string) error {
	if len(tiers) == 0 {
		return nil
	}
	seen := map[string]bool{}
	found := false
	for _, tier := range tiers {
		name := strings.ToLower(strings.TrimSpace(tier.Name))
		if !safeTier(name) {
			return fmt.Errorf("limits: priority tier %q is not a short lowercase name", tier.Name)
		}
		if seen[name] {
			return fmt.Errorf("limits: duplicate priority tier %q", name)
		}
		seen[name] = true
		if name == strings.ToLower(protected) {
			found = true
		}
		if tier.ShedAbove != 0 && (tier.ShedAbove <= 0 || tier.ShedAbove > 1) {
			return fmt.Errorf("limits: tier %s shed_above must be from 0 to 1", name)
		}
	}
	if !found {
		return fmt.Errorf("limits: protected_tier %q must be listed in tiers", protected)
	}
	if !seen[strings.ToLower(fallback)] {
		return fmt.Errorf("limits: default_tier %q must be listed in tiers", fallback)
	}
	return nil
}

func safeTier(name string) bool {
	if name == "" || len(name) > 32 {
		return false
	}
	for _, r := range name {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '_', r == '-':
		default:
			return false
		}
	}
	return true
}

func fillPriority(cfg PriorityConfig) PriorityConfig {
	if !cfg.Enabled {
		return cfg
	}
	if cfg.Header == "" {
		cfg.Header = "X-O2-Priority"
	}
	if cfg.MetadataKey == "" {
		cfg.MetadataKey = "o2_priority"
	}
	if cfg.ReservedFloorPercent == 0 {
		cfg.ReservedFloorPercent = 30
	}
	if cfg.ProtectedTier == "" {
		cfg.ProtectedTier = "interactive"
	}
	if cfg.DefaultTier == "" {
		cfg.DefaultTier = "batch"
	}
	cfg.ProtectedTier = strings.ToLower(cfg.ProtectedTier)
	cfg.DefaultTier = strings.ToLower(cfg.DefaultTier)
	if len(cfg.Tiers) == 0 {
		cfg.Tiers = []TierConfig{
			{Name: cfg.ProtectedTier, Protected: true},
			{Name: cfg.DefaultTier, ShedAbove: 0.8},
		}
	}
	return cfg
}

func policyFrom(cfg PriorityConfig) priorityPolicy {
	p := priorityPolicy{
		enabled: cfg.Enabled, header: cfg.Header, metadataKey: cfg.MetadataKey,
		floor: cfg.ReservedFloorPercent, protected: strings.ToLower(cfg.ProtectedTier),
		fallback: strings.ToLower(cfg.DefaultTier),
		shed:     map[string]float64{}, known: map[string]struct{}{},
	}
	p.protectedSet = map[string]struct{}{}
	if p.protected != "" {
		p.protectedSet[p.protected] = struct{}{}
	}
	for _, tier := range cfg.Tiers {
		name := strings.ToLower(strings.TrimSpace(tier.Name))
		p.known[name] = struct{}{}
		if tier.Protected || name == p.protected {
			p.protectedSet[name] = struct{}{}
			continue
		}
		p.shed[name] = tier.ShedAbove
	}
	return p
}

func (p priorityPolicy) bind(name string) *callPriority {
	name = strings.ToLower(strings.TrimSpace(name))
	if _, ok := p.known[name]; !ok {
		name = p.fallback
	}
	_, protected := p.protectedSet[name]
	shed := p.shed[name]
	if protected {
		shed = 0
	}
	return &callPriority{Tier: name, Protected: protected, FloorPercent: p.floor, ShedAbove: shed}
}

func validatePressure(cfg PressureConfig) error {
	if !cfg.Enabled {
		return nil
	}
	floor := cfg.Floor
	if floor == 0 {
		floor = 0.25
	}
	step := cfg.RecoverStep
	if step == 0 {
		step = 0.05
	}
	if math.IsNaN(floor) || math.IsNaN(step) || math.IsInf(floor, 0) || math.IsInf(step, 0) {
		return errors.New("limits: pressure floor and recover_step must be finite numbers")
	}
	if milli := int(math.Round(floor * float64(aimdFull))); milli < 1 || milli >= aimdFull {
		return errors.New("limits: pressure floor must be from 0.001 to 0.999")
	}
	if milli := int(math.Round(step * float64(aimdFull))); milli < 1 || milli >= aimdFull {
		return errors.New("limits: pressure recover_step must be from 0.001 to 0.999")
	}
	if cfg.Cooldown < 0 || cfg.RecoverEvery < 0 {
		return errors.New("limits: pressure cooldown and recover_every must be non-negative")
	}
	return nil
}

func fillPressure(cfg PressureConfig) PressureConfig {
	if !cfg.Enabled {
		return cfg
	}
	if cfg.Floor == 0 {
		cfg.Floor = 0.25
	}
	if cfg.RecoverStep == 0 {
		cfg.RecoverStep = 0.05
	}
	if cfg.Cooldown == 0 {
		cfg.Cooldown = 10 * time.Second
	}
	if cfg.RecoverEvery == 0 {
		cfg.RecoverEvery = time.Minute
	}
	return cfg
}

func aimdFrom(cfg PressureConfig) aimdSettings {
	return aimdSettings{
		floor: int(math.Round(cfg.Floor * aimdFull)),
		step:  int(math.Round(cfg.RecoverStep * aimdFull)),
		cool:  cfg.Cooldown,
		every: cfg.RecoverEvery,
	}
}

func postgresOptions(cfg Config) PostgresOptions {
	span := cfg.rollingCfg().Window
	if span <= 0 {
		span = defaultRollingSpan
	}
	burst := cfg.rollingCfg().BurstWindow
	if burst <= 0 {
		burst = defaultBurstSpan
	}
	pg := cfg.postgresCfg()
	return PostgresOptions{
		DSN: pg.DSN, MaxConns: pg.MaxConns, MinConns: pg.MinConns,
		ConnectTimeout: pg.ConnectTimeout, StatementTimeout: pg.StatementTimeout,
		QueryTimeout: cfg.Timeout, Schema: pg.Schema, TablePrefix: pg.TablePrefix,
		Lease: cfg.Lease, MaxHold: cfg.MaxHold, Span: span, Burst: burst, FailMode: cfg.FailMode,
		PriorityOn: cfg.priorityCfg().Enabled, AIMD: aimdFrom(fillPressure(cfg.pressureCfg())),
	}
}

func valkeyOptions(cfg Config, window, lease, maxHold time.Duration) ValkeyOptions {
	return ValkeyOptions{
		Timeout:     cfg.Timeout,
		Lease:       lease,
		Window:      window,
		MaxHold:     maxHold,
		FailMode:    cfg.FailMode,
		Rolling:     cfg.rollingCfg().Enabled,
		RollingSpan: cfg.rollingCfg().Window,
		BurstSpan:   cfg.rollingCfg().BurstWindow,
		PriorityOn:  cfg.priorityCfg().Enabled,
		AIMD:        aimdFrom(fillPressure(cfg.pressureCfg())),
	}
}
