// Command benchload measures local chat completions directly and through O2 Router.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"
)

const (
	maxSamples     = 10_000
	requestTimeout = 5 * time.Second
	chatPath       = "/v1/chat/completions"
	journalName    = "usage.jsonl"
	mockProvider   = "mock-openai"
	mockModel      = "mock-gpt-4o"
)

func main() {
	if isWorker() {
		os.Exit(worker())
	}
	os.Exit(cli())
}

func cli() int {
	samples := flag.Int("samples", 250, "timed requests per arm and protocol (1 to 10000)")
	output := flag.String("out-dir", ".tmp/bench-load", "directory for JSON and Markdown summaries")
	flag.Parse()
	if *samples < 1 || *samples > maxSamples || flag.NArg() != 0 {
		fmt.Fprintln(os.Stderr, "benchload: expected 1 to 10000 samples per arm and protocol and no positional arguments")
		return 2
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ctx, cancel := context.WithTimeout(ctx, 15*time.Minute)
	defer cancel()
	if err := run(ctx, *samples, *output); err != nil {
		fmt.Fprintln(os.Stderr, "benchload:", err)
		return 1
	}
	fmt.Println("benchload: wrote summary.json and summary.md to the output directory")
	return 0
}

func run(ctx context.Context, samples int, output string) (err error) {
	output, err = filepath.Abs(output)
	if err != nil || os.MkdirAll(output, 0o750) != nil {
		return errors.New("create output directory failed")
	}
	state, err := os.MkdirTemp(output, ".state-")
	if err != nil {
		return errors.New("create temporary benchmark state failed")
	}
	defer func() {
		if os.RemoveAll(state) != nil {
			err = errors.Join(err, errors.New("remove temporary benchmark state failed"))
		}
	}()

	res := newReport(samples)
	runErr := runLocal(ctx, state, &res)
	if runErr != nil {
		for i := range res.Cases {
			res.Cases[i].Timings = nil
		}
	}
	if err := writeReports(output, state, res); err != nil {
		return errors.Join(runErr, err)
	}
	return runErr
}

func writeConfig(dir, mockURL, traceURL string, full bool) error {
	catalogPath, err := filepath.Abs(filepath.Join(dir, "catalog.json"))
	if err != nil || os.WriteFile(catalogPath, []byte(`{}`), 0o600) != nil {
		return errors.New("write offline model catalog failed")
	}
	catalog := (&url.URL{Scheme: "file", Path: catalogPath}).String()
	var tracing string
	if traceURL != "" {
		tracing = fmt.Sprintf(`,{"name":"otel","enabled":true,"config":{"collector_url":%q,"service_name":"benchload","protocol":"http","disable_content_logging":true}}`, traceURL)
	}
	config := fmt.Sprintf(`{
  "$schema": "https://www.getbifrost.ai/schema",
  "config_store": {"enabled": %[5]t, "type":"sqlite", "config":{"path":%[6]q}},
  "logs_store": {"enabled": false},
  "plugins": [{"name": "telemetry", "enabled": false}%[4]s],
  "client": {
    "enable_logging": false, "disable_content_logging": true,
    "enforce_auth_on_inference": false, "allow_direct_keys": false
  },
  "framework": {"pricing": {
    "pricing_url": %[1]q, "model_parameters_url": %[1]q,
    "mcp_library_sync_interval": 0, "live_models_sync_interval": 0
  }},
  "providers": {%[2]q: {
    "custom_provider_config": {"base_provider_type": "openai", "is_key_less": true},
    "network_config": {"base_url": %[3]q, "allow_private_network": true, "max_retries": 0}
  }}
}`, catalog, mockProvider, mockURL, tracing, full, filepath.Join(dir, "config.db"))
	if os.WriteFile(filepath.Join(dir, "config.json"), []byte(config), 0o600) != nil {
		return errors.New("write O2 Router configuration failed")
	}
	return nil
}
