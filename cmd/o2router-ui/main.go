//go:debug x509usefallbackroots=1

// Command o2router-ui serves the O2 Router dashboard in front of a gateway's admin
// listener. It builds without cgo and has no Bifrost dependency.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"go.opentelemetry.io/otel"

	"github.com/ahmedabdou14/o2router/dashboard"
	"github.com/ahmedabdou14/o2router/internal/egress"
	"github.com/ahmedabdou14/o2router/internal/observability"
	"github.com/ahmedabdou14/o2router/internal/version"
)

func main() {
	observability.StartRuntime(otel.GetMeterProvider())
	err := run(os.Args[1:])
	if err == nil || errors.Is(err, flag.ErrHelp) {
		return
	}
	_, _ = fmt.Fprintf(os.Stderr, "o2router-ui: %v\n", err)
	os.Exit(1)
}

func run(args []string) error {
	srv, err := build(args)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return srv.Run(ctx)
}

// build parses flags (each with an environment fallback), loads the optional
// o2router-ui.yaml, and constructs the server. Flags win over the file.
func build(args []string) (*dashboard.Server, error) {
	fset := flag.NewFlagSet("o2router-ui", flag.ContinueOnError)
	listen := fset.String("listen", os.Getenv("O2ROUTER_UI_LISTEN"), "Listen address (default "+dashboard.DefaultListen+")")
	apiURL := fset.String("api-url", os.Getenv("O2ROUTER_API_URL"), "Gateway admin listener URL (default "+dashboard.DefaultAPIURL+")")
	cfgPath := os.Getenv("O2ROUTER_UI_CONFIG")
	fset.Func("config", "Path to o2router-ui.yaml (default O2ROUTER_UI_CONFIG)", func(path string) error {
		if path == "" {
			return errors.New("expected a file path")
		}
		cfgPath = path
		return nil
	})
	uiDir := fset.String("ui-dir", os.Getenv("O2ROUTER_UI_DIR"), "Serve the dashboard bundle from this directory instead of the embedded one")
	logLevel := fset.String("log-level", envOr("LOG_LEVEL", "info"), "Log level (debug, info, warn, error)")
	if err := fset.Parse(args); err != nil {
		return nil, err
	}
	if _, set := os.LookupEnv("INLAND_UI_CONFIG"); set && cfgPath == "" {
		return nil, errors.New("INLAND_UI_CONFIG was renamed to O2ROUTER_UI_CONFIG")
	}

	log := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: parseLevel(*logLevel)}))
	slog.SetDefault(log)

	loaded, err := dashboard.LoadFileConfig(cfgPath, os.Getenv("TLS_CA_FILE"))
	if err != nil {
		return nil, err
	}
	cfg := loaded.File
	if *listen != "" {
		cfg.Listen = *listen
	}
	if *apiURL != "" {
		cfg.APIURL = *apiURL
	}
	if err := egress.UseFallbackRoots(loaded.Egress.RootCAs); err != nil {
		return nil, fmt.Errorf("egress: %w", err)
	}

	ui, err := bundle(*uiDir)
	if err != nil {
		return nil, err
	}
	if _, err := fs.Stat(ui, "index.html"); err != nil {
		log.Warn("o2router-ui: the dashboard bundle has no index.html; build it with node dashboard/web/build.mjs or pass -ui-dir")
	}
	return dashboard.New(cfg, dashboard.Options{
		UI:      ui,
		Egress:  loaded.Egress,
		Logger:  log,
		Meter:   otel.Meter("o2router-ui"),
		Version: version.Version,
	})
}

// bundle opens -ui-dir as an os.Root, so a symlink in it cannot serve a file
// from outside. The root stays open for the life of the process.
func bundle(dir string) (fs.FS, error) {
	if dir != "" {
		root, err := os.OpenRoot(dir)
		if err != nil {
			return nil, fmt.Errorf("ui-dir: %w", err)
		}
		return root.FS(), nil
	}
	return fs.Sub(embeddedUI, "ui")
}

func envOr(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func parseLevel(s string) slog.Level {
	var l slog.Level
	if err := l.UnmarshalText([]byte(s)); err != nil {
		return slog.LevelInfo
	}
	return l
}
