package gateway

import (
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/ahmedabdou14/o2router/cluster"
	"github.com/ahmedabdou14/o2router/edge"
	"github.com/ahmedabdou14/o2router/internal/cfgutil"
	"github.com/ahmedabdou14/o2router/internal/egress"
	"github.com/ahmedabdou14/o2router/plugin"
)

// EgressConfig is the o2router.yaml egress section: CAFile, ProxyURL and
// ProxyBypass, with the meaning they have in plugin.EgressOptions.
type EgressConfig = egress.Config

// FileConfig is the declarative o2router.yaml schema. When no o2router.yaml is
// present, O2 Router runs as stock Bifrost OSS with zero extra plugins enabled.
type FileConfig struct {
	Host          string               `json:"host,omitempty" yaml:"host,omitempty"`
	Port          *int                 `json:"port,omitempty" yaml:"port,omitempty"`
	LogLevel      string               `json:"log_level,omitempty" yaml:"log_level,omitempty"`
	DrainTimeout  time.Duration        `json:"drain_timeout,omitempty" yaml:"drain_timeout,omitempty"`
	Edge          *edge.Config         `json:"edge,omitempty" yaml:"edge,omitempty"`
	AdminAPI      *AdminAPIConfig      `json:"admin_api,omitempty" yaml:"admin_api,omitempty"`
	Egress        *EgressConfig        `json:"egress,omitempty" yaml:"egress,omitempty"`
	ProviderRelay *ProviderRelayConfig `json:"provider_relay,omitempty" yaml:"provider_relay,omitempty"`
	Cluster       *cluster.Config      `json:"cluster,omitempty" yaml:"cluster,omitempty"`
	Plugins       map[string]any       `json:"plugins,omitempty" yaml:"plugins,omitempty"`
}

// LoadedConfig is o2router.yaml after LoadFileConfig.
type LoadedConfig struct {
	File FileConfig
	// Found reports whether the file exists.
	Found bool
	// Egress is the outbound policy from the egress section and TLS_CA_FILE.
	Egress plugin.EgressOptions
}

// LoadFileConfig reads an optional o2router.yaml with env.* references resolved
// and resolves the egress policy. Plugin sections are left as written for their
// factories to resolve. tlsCAFile is TLS_CA_FILE. A missing file or empty path
// gives a zero FileConfig.
func LoadFileConfig(path, tlsCAFile string) (LoadedConfig, error) {
	var data []byte
	var found bool
	if strings.TrimSpace(path) != "" {
		b, err := os.ReadFile(filepath.Clean(path)) //nolint:gosec // operator-configured o2router.yaml path
		switch {
		case err == nil:
			data, found = b, true
		case !errors.Is(err, os.ErrNotExist):
			return LoadedConfig{}, fmt.Errorf("read o2router config %s: %w", path, err)
		}
	}
	wrap := func(err error) error {
		if !found {
			return fmt.Errorf("o2router: %w", err)
		}
		return fmt.Errorf("parse o2router config %s: %w", path, err)
	}
	cfg, err := ParseConfigBytes(data)
	if err != nil {
		return LoadedConfig{}, wrap(err)
	}
	var egCfg EgressConfig
	if cfg.Egress != nil {
		egCfg = *cfg.Egress
	}
	eg, err := egress.Resolve(egCfg, tlsCAFile)
	if err != nil {
		return LoadedConfig{}, wrap(fmt.Errorf("egress: %w", err))
	}
	return LoadedConfig{File: cfg, Found: found, Egress: eg}, nil
}

// ParseConfigBytes parses YAML (or JSON) bytes into FileConfig, resolving
// whole-value env.* references everywhere except plugins. Each plugin section
// keeps its references until its factory decodes it with
// plugin.Deps.DecodeSection, so every value is resolved exactly once.
func ParseConfigBytes(data []byte) (FileConfig, error) {
	raw, err := cfgutil.ParseYAML(data)
	if err != nil {
		return FileConfig{}, fmt.Errorf("decode o2router config: %w", err)
	}
	if err := checkMigrations(raw); err != nil {
		return FileConfig{}, fmt.Errorf("decode o2router config: %w", err)
	}
	var plugins any
	if root, ok := raw.(map[string]any); ok {
		if p, found := root["plugins"]; found {
			plugins = p
			rest := maps.Clone(root)
			delete(rest, "plugins")
			raw = rest
		}
	}
	var cfg FileConfig
	if err := cfgutil.Decode(raw, &cfg); err != nil {
		return FileConfig{}, fmt.Errorf("decode o2router config: %w", err)
	}
	cfg.Plugins, err = cfgutil.LiteralObject(plugins)
	if err != nil {
		return FileConfig{}, fmt.Errorf("decode o2router config: plugins: %w", err)
	}
	// Factories run only for enabled plugins, so a malformed switch must
	// fail here before it can silently turn a policy off.
	for name, raw := range cfg.Plugins {
		section, ok := raw.(map[string]any)
		if !ok {
			return FileConfig{}, fmt.Errorf("decode o2router config: plugins.%s must be an object", name)
		}
		if v, exists := section["enabled"]; exists {
			if _, ok := v.(bool); !ok {
				return FileConfig{}, fmt.Errorf("decode o2router config: plugins.%s.enabled must be a boolean", name)
			}
		}
	}
	return cfg, nil
}

// checkMigrations turns keys from older layouts into errors that name their
// replacement. It runs before strict decoding so FileConfig carries no legacy
// fields.
func checkMigrations(raw any) error {
	if cfgutil.Has(raw, "front") {
		return errors.New("front was renamed to edge; rename it in o2router.yaml")
	}
	if cfgutil.Has(raw, "admin_api", "front") {
		return errors.New("admin_api.front was renamed to admin_api.edge; rename it in o2router.yaml")
	}
	for _, at := range [][]string{{"edge"}, {"admin_api", "edge"}} {
		if err := cfgutil.CheckRenamed(raw, edge.RenamedKeys, at...); err != nil {
			return fmt.Errorf("%w; rename it in o2router.yaml", err)
		}
	}
	if cfgutil.Has(raw, "dashboard") {
		return errors.New("dashboard moved to auth in o2router-ui.yaml, read by cmd/o2router-ui; the gateway no longer serves the dashboard, so remove dashboard from o2router.yaml")
	}
	for _, key := range []string{"branding", "air_gap_ui"} {
		if cfgutil.Has(raw, key) {
			return fmt.Errorf("%s moved to o2router-ui.yaml, read by cmd/o2router-ui; the gateway no longer serves the dashboard, so remove %s from o2router.yaml", key, key)
		}
	}
	return nil
}
