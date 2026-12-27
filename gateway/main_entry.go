package gateway

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"

	"github.com/ahmedabdou14/o2router/edge"
	"github.com/ahmedabdou14/o2router/internal/egress"
	"github.com/ahmedabdou14/o2router/plugin"
)

// Main runs the CLI with the supplied plugin factories.
func Main(ctx context.Context, factories ...plugin.Factory) error {
	gw, err := fromEnv(ctx, os.Args[1:], factories, nil)
	if err != nil {
		return err
	}
	if err := egress.UseFallbackRoots(gw.opts.egressOpts.RootCAs); err != nil {
		return errors.Join(err, gw.Close())
	}
	slog.SetDefault(gw.log)
	if gw.policy != nil {
		stop := watchPolicySignals(ctx, gw)
		defer stop()
	}
	return gw.Run(ctx)
}

// NewFromEnv reads the CLI environment and optional YAML without parsing process
// arguments, installing signal handlers, or changing the process logger.
func NewFromEnv(ctx context.Context, factories []plugin.Factory, opts ...Option) (*Gateway, error) {
	return fromEnv(ctx, nil, factories, opts)
}

func fromEnv(ctx context.Context, args []string, factories []plugin.Factory, extra []Option) (*Gateway, error) {
	o := defaultOptions()
	o.useSetupEnv = true
	fs := flag.NewFlagSet("o2router", flag.ContinueOnError)
	fs.StringVar(&o.appDir, "app-dir", envOr("APP_DIR", "./data"), "Bifrost application data directory")
	fs.StringVar(&o.host, "host", o.host, "HTTP listen host")
	fs.IntVar(&o.port, "port", o.port, "HTTP listen port")
	fs.StringVar(&o.logLevel, "log-level", o.logLevel, "Log level (debug, info, warn, error)")
	cfgPath := fs.String("o2router-config", os.Getenv("O2ROUTER_CONFIG"), "Optional path to o2router.yaml")
	reload := fs.Bool("reload-policy", false, "Reload supported o2router.yaml policy fields on SIGHUP")
	admin := fs.String("admin-listen", os.Getenv("O2ROUTER_ADMIN_LISTEN"), "Enable the admin API listener at this address")
	if err := readFlags(fs, args); err != nil {
		return nil, err
	}
	if _, err := checkPortAndLevel(o.port, o.logLevel); err != nil {
		return nil, err
	}
	loaded, path, err := o.startupConfig(*cfgPath, extra)
	if err != nil {
		return nil, err
	}
	if *reload && !loaded.Found {
		return nil, errors.New("o2router: -reload-policy requires an existing o2router.yaml")
	}
	o.loadDefaults(fs, loaded.File)
	o.egressOpts = loaded.Egress
	if override := adminListenOverride(o.adminCfg, *admin); override != nil {
		o.adminCfg = override
	}
	if *reload {
		WithPolicyProvider(loaded.File, func(context.Context) (FileConfig, error) {
			data, err := os.ReadFile(filepath.Clean(path)) //nolint:gosec // same operator-selected file as startup
			if err != nil {
				return FileConfig{}, err
			}
			return ParseConfigBytes(data)
		})(&o)
	}
	o.apply(extra)
	if err := o.initDependencies(); err != nil {
		return nil, err
	}
	if !loaded.Found {
		return newGateway(o)
	}
	o.logger.Info("loaded o2router configuration", "path", path)
	return o.withFilePlugins(ctx, loaded.File.Plugins, path, factories)
}

func (o options) startupConfig(path string, extra []Option) (LoadedConfig, string, error) {
	explicit := path != ""
	if !explicit {
		if _, set := os.LookupEnv("INLAND_CONFIG"); set {
			return LoadedConfig{}, "", errors.New("o2router: INLAND_CONFIG was renamed to O2ROUTER_CONFIG")
		}
		// WithAppDir also selects the YAML directory. Apply to a copy because
		// explicit options on the real configuration must win over that file.
		o.apply(extra)
		path = filepath.Join(o.appDir, "o2router.yaml")
	}
	cfg, err := LoadFileConfig(path, os.Getenv("TLS_CA_FILE"))
	if err == nil && !cfg.Found {
		if explicit {
			return LoadedConfig{}, "", fmt.Errorf("o2router: %s: %w", path, os.ErrNotExist)
		}
		if _, err := os.Lstat(filepath.Join(o.appDir, "inland.yaml")); !errors.Is(err, os.ErrNotExist) {
			return LoadedConfig{}, "", errors.New("o2router: migrate inland.yaml to o2router.yaml before starting")
		}
	}
	return cfg, path, err
}

func (o options) withFilePlugins(ctx context.Context, sections map[string]any, path string, factories []plugin.Factory) (_ *Gateway, err error) {
	// A failed constructor must release only the plugins it created itself.
	first := len(o.plugins)
	defer func() {
		if err != nil {
			for _, p := range slices.Backward(o.plugins[first:]) {
				err = errors.Join(err, p.plugin.Cleanup())
			}
		}
	}()
	if err = o.loadPlugins(ctx, sections, path, factories); err != nil {
		return nil, err
	}
	return newGateway(o)
}

func readFlags(fs *flag.FlagSet, args []string) error {
	if err := fs.Parse(args); err != nil {
		return err
	}
	env := map[string]string{"host": "APP_HOST", "port": "APP_PORT", "log-level": "LOG_LEVEL"}
	fs.Visit(func(f *flag.Flag) { delete(env, f.Name) })
	for name, key := range env {
		if v := strings.TrimSpace(os.Getenv(key)); v != "" {
			if name == "port" {
				// flag.IntVar treats a leading zero as octal. APP_PORT is decimal.
				port, err := strconv.Atoi(v)
				if err != nil {
					return fmt.Errorf("o2router: APP_PORT=%q is not a whole number", v)
				}
				v = strconv.Itoa(port)
			}
			if err := fs.Set(name, v); err != nil {
				return err
			}
		}
	}
	return nil
}

func (o *options) loadDefaults(fs *flag.FlagSet, f FileConfig) {
	fs.Visit(func(flag *flag.Flag) {
		switch flag.Name {
		case "host":
			f.Host = ""
		case "port":
			f.Port = nil
		case "log-level":
			f.LogLevel = ""
		}
	})
	if f.Host != "" {
		o.host = f.Host
	}
	if f.Port != nil {
		o.port = *f.Port
	}
	if f.LogLevel != "" {
		o.logLevel = f.LogLevel
	}
	if f.DrainTimeout > 0 {
		o.drainTimeout = f.DrainTimeout
	}
	if f.Cluster != nil {
		o.clusterCfg = *f.Cluster
	}
	o.adminCfg = f.AdminAPI
	o.edgeCfg = f.Edge
	if f.ProviderRelay != nil {
		c := cloneProviderRelayConfig(*f.ProviderRelay)
		o.providerRelayCfg = &c
	}
}

func watchPolicySignals(ctx context.Context, g *Gateway) func() {
	hups := make(chan os.Signal, 1)
	signal.Notify(hups, syscall.SIGHUP)
	run, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			select {
			case <-run.Done():
				return
			case <-hups:
				if err := g.ReloadPolicy(run); err != nil {
					// A parse or provider error can contain a configuration value.
					g.log.Warn("policy reload rejected; previous revision remains active")
				} else {
					g.log.Info("policy reload complete", "hash", g.policy.active.Current().Metadata.Hash)
				}
			}
		}
	}()
	return func() {
		signal.Stop(hups)
		cancel()
		<-done
	}
}

const (
	setupTokenEnv        = "O2ROUTER_SETUP_TOKEN" //nolint:gosec // Environment variable name.
	bifrostSetupTokenEnv = "BIFROST_SETUP_TOKEN"
)

// Bifrost reads the process environment during serialized bootstrap. Restore
// the token before another embedded server starts.
func (g *Gateway) bootstrapServer(ctx context.Context) (err error) {
	if g.opts.useSetupEnv {
		if err := bridgeSetupToken(); err != nil {
			return err
		}
		if _, set := os.LookupEnv(bifrostSetupTokenEnv); set {
			defer func() { err = errors.Join(err, os.Unsetenv(bifrostSetupTokenEnv)) }()
		}
	}
	return g.srv.Bootstrap(ctx)
}

// bridgeSetupToken hands O2ROUTER_SETUP_TOKEN to unforked Bifrost, which reads
// BIFROST_SETUP_TOKEN during Bootstrap. Setting the old name directly is refused
// so operators learn the new one.
func bridgeSetupToken() error {
	if _, set := os.LookupEnv(bifrostSetupTokenEnv); set {
		return errors.New("o2router: BIFROST_SETUP_TOKEN was renamed to O2ROUTER_SETUP_TOKEN")
	}
	if token, set := os.LookupEnv(setupTokenEnv); set {
		if err := os.Setenv(bifrostSetupTokenEnv, token); err != nil {
			return fmt.Errorf("o2router: %s: %w", setupTokenEnv, err)
		}
	}
	return nil
}

// adminListenOverride applies -admin-listen / O2ROUTER_ADMIN_LISTEN: a non-empty
// address enables the admin listener there, keeping the rest of admin_api. It
// returns nil when there is nothing to override.
func adminListenOverride(file *AdminAPIConfig, listen string) *AdminAPIConfig {
	if listen == "" {
		return nil
	}
	var admin AdminAPIConfig
	if file != nil {
		admin = *file
	}
	admin.Enabled = true
	admin.Listen = listen
	return &admin
}

func mergePluginFactories(factories, overrides []plugin.Factory) map[string]plugin.Factory {
	byName := make(map[string]plugin.Factory, len(factories)+len(overrides))
	for _, f := range factories {
		byName[f.Name] = f
	}
	for _, f := range overrides {
		if f.Name != "" {
			byName[f.Name] = f
		}
	}
	return byName
}

func (o *options) loadPlugins(ctx context.Context, sections map[string]any, cfgPath string, factories []plugin.Factory) error {
	deps := plugin.Deps{Logger: o.logger, Meter: o.meter, Status: o.status}
	byName := mergePluginFactories(factories, o.factoryOverrides)
	var emitClientIP, emitClientCert bool
	for name, raw := range sections {
		if !sectionEnabled(raw) {
			warnMissingEnabled(deps.Logger, name, raw)
			continue
		}
		f, ok := byName[name]
		if !ok || f.New == nil {
			return fmt.Errorf("o2router: unknown plugin %q in %s", name, cfgPath)
		}
		deps.Egress = o.egressOpts.Clone()
		p, err := f.New(ctx, raw, deps)
		if err != nil {
			return fmt.Errorf("o2router: build plugin %q: %w", name, err)
		}
		if p != nil {
			switch name {
			case "apikeys":
				emitClientIP = true
			case "jwtauth":
				emitClientCert = true
			}
			WithPlugin(p, f.Placement, f.Order)(o)
		}
	}
	// Only apikeys and jwtauth consume and blank these headers before they can
	// reach a provider or an MCP server with wildcard allowed_extra_headers.
	if emitClientIP || emitClientCert {
		var cfg edge.Config
		if o.edgeCfg != nil {
			cfg = *o.edgeCfg
		}
		if emitClientIP {
			cfg.EmitClientIPHeader = true
		}
		if emitClientCert {
			cfg.EmitClientCertHeader = true
		}
		o.edgeCfg = &cfg
	}
	return nil
}

func warnMissingEnabled(log *slog.Logger, name string, raw any) {
	if log == nil {
		return
	}
	if m, ok := raw.(map[string]any); ok {
		if _, exists := m["enabled"]; !exists {
			log.Warn("o2router: skipping plugin without explicit enabled: true", "plugin", name)
		}
	}
}

func sectionEnabled(raw any) bool {
	section, _ := raw.(map[string]any)
	enabled, _ := section["enabled"].(bool)
	return enabled
}

func envOr(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

// checkPortAndLevel stops startup on a typo instead of falling back to a
// default the operator did not choose.
func checkPortAndLevel(port int, logLevel string) (slog.Level, error) {
	if port < 1 || port > 65535 {
		return 0, fmt.Errorf("o2router: port %d is outside 1-65535", port)
	}
	level, err := parseLogLevel(logLevel)
	if err != nil {
		return 0, fmt.Errorf("o2router: %w", err)
	}
	return level, nil
}
