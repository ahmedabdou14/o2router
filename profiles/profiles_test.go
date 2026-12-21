// Package profiles_test checks that every profile under profiles/ decodes
// strictly, builds every module it enables, and boots against a mock upstream.
package profiles_test

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/alicebob/miniredis/v2"
	"github.com/jackc/pgx/v5"
	"github.com/maximhq/bifrost/framework/configstore"
	"github.com/maximhq/bifrost/framework/logstore"
	"go.opentelemetry.io/otel/metric/noop"

	"github.com/ahmedabdou14/o2router/dashboard"
	"github.com/ahmedabdou14/o2router/edge"
	"github.com/ahmedabdou14/o2router/gateway"
	"github.com/ahmedabdou14/o2router/plugin"
	"github.com/ahmedabdou14/o2router/plugins/apikeys"
	"github.com/ahmedabdou14/o2router/plugins/cachesalt"
	"github.com/ahmedabdou14/o2router/plugins/jwtauth"
	"github.com/ahmedabdou14/o2router/plugins/limits"
	"github.com/ahmedabdou14/o2router/plugins/mcpguard"
	"github.com/ahmedabdou14/o2router/plugins/pii"
	"github.com/ahmedabdou14/o2router/plugins/routing"
	"github.com/ahmedabdou14/o2router/plugins/scrub"
	"github.com/ahmedabdou14/o2router/plugins/usage"
	"github.com/ahmedabdou14/o2router/profiles/devcopy"
	"github.com/ahmedabdou14/o2router/testkit"
)

var want = []string{"cluster", "enterprise", "hosted-seller", "minimal", "openrouter", "sovereign"}

// profileEnv holds a value for every env.* reference the profiles use, as
// profiles/run.sh does.
var profileEnv = map[string]string{
	"O2ROUTER_ADMIN_PASSWORD":     "test-admin-password",
	"O2ROUTER_DEMO_VK":            "sk-bf-test-demo",
	"O2ROUTER_MOCK_PROVIDER_KEY":  "sk-test-mock",
	"O2ROUTER_VALKEY_URL":         "redis://127.0.0.1:1/0",
	"O2ROUTER_VK_ENGINEERING":     "vk-engineering-test",
	"O2ROUTER_VK_DATA_SCIENCE":    "vk-data-science-test",
	"O2ROUTER_USAGE_TOKEN":        "test-usage-token",
	"O2ROUTER_BILLING_TOKEN":      "test-billing-token",
	"O2ROUTER_WEBHOOK_TOKEN":      "test-webhook-token",
	"O2ROUTER_OIDC_CLIENT_SECRET": "test-client-secret",
	"O2ROUTER_COOKIE_SECRET":      "test-cookie-secret-0123456789",
	"O2ROUTER_ENCRYPTION_KEY":     "test-encryption-key-0123456789",
	"O2ROUTER_PG_HOST":            "127.0.0.1",
	"O2ROUTER_PG_PORT":            "5432",
	"O2ROUTER_PG_USER":            "o2router",
	"O2ROUTER_PG_PASSWORD":        "o2router",
	"O2ROUTER_PG_DB":              "o2router",
	"O2ROUTER_PG_SSLMODE":         "disable",
}

func factories() []plugin.Factory {
	return []plugin.Factory{
		scrub.Factory(), jwtauth.Factory(), apikeys.Factory(), routing.Factory(), pii.Factory(),
		limits.Factory(), cachesalt.Factory(), mcpguard.Factory(), usage.Factory(),
	}
}

func setEnv(t *testing.T) {
	t.Helper()
	for k, v := range profileEnv {
		t.Setenv(k, v)
	}
}

func profiles(t *testing.T) []string {
	t.Helper()
	matches, err := filepath.Glob(filepath.Join("*", "o2router.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, m := range matches {
		names = append(names, filepath.Dir(m))
	}
	slices.Sort(names)
	if !slices.Equal(names, want) {
		t.Fatalf("profiles = %v, want %v", names, want)
	}
	return names
}

// appDir copies a profile into a temporary APP_DIR as profiles/run.sh does:
// /app/data becomes the directory, config.json points at mockURL, and with dev
// set o2router.yaml gets the local-only devcopy changes. It returns the decoded
// copy of o2router.yaml.
func appDir(t *testing.T, name, mockURL string, dev bool) (string, gateway.FileConfig) {
	t.Helper()
	dir := t.TempDir()
	raw, err := os.ReadFile(filepath.Join(name, "o2router.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	raw = []byte(strings.ReplaceAll(string(raw), "/app/data", dir))
	if dev {
		if raw, _, err = devcopy.Gateway(raw); err != nil {
			t.Fatalf("%s: devcopy: %v", name, err)
		}
	}
	cfg, err := gateway.ParseConfigBytes(raw)
	if err != nil {
		t.Fatalf("%s: o2router.yaml: %v", name, err)
	}
	if err := os.WriteFile(filepath.Join(dir, "pricing.json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}

	bifrostCfg, err := os.ReadFile(filepath.Join(name, "config.json"))
	if err != nil {
		t.Fatalf("%s: every profile needs a config.json: %v", name, err)
	}
	port := "1"
	if mockURL != "" {
		u, err := url.Parse(mockURL)
		if err != nil {
			t.Fatal(err)
		}
		port = u.Port()
	}
	rendered := strings.NewReplacer("__APP_DIR__", dir, "__MOCK_PORT__", port).Replace(string(bifrostCfg))
	if !json.Valid([]byte(rendered)) {
		t.Fatalf("%s: config.json is not valid JSON", name)
	}
	if err := os.WriteFile(filepath.Join(dir, "config.json"), []byte(rendered), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir, cfg
}

// options builds what cmd/o2router builds from o2router.yaml.
func options(t *testing.T, name string, cfg gateway.FileConfig) []gateway.Option {
	t.Helper()
	log := slog.New(slog.DiscardHandler)
	deps := plugin.Deps{Logger: log, Meter: noop.NewMeterProvider().Meter("profiles"), Status: plugin.NewStatusRegistry()}
	opts := []gateway.Option{gateway.WithLogger(log), gateway.WithStatusRegistry(deps.Status)}
	if cfg.DrainTimeout > 0 {
		opts = append(opts, gateway.WithDrainTimeout(cfg.DrainTimeout))
	}
	if cfg.Edge != nil {
		if _, err := edge.New(*cfg.Edge, log); err != nil {
			t.Fatalf("%s: edge: %v", name, err)
		}
		opts = append(opts, gateway.WithEdge(*cfg.Edge))
	}
	if cfg.AdminAPI != nil {
		opts = append(opts, gateway.WithAdminAPI(*cfg.AdminAPI))
	}
	if cfg.Cluster != nil {
		if err := cfg.Cluster.WithDefaults().Validate(); err != nil {
			t.Fatalf("%s: cluster: %v", name, err)
		}
		opts = append(opts, gateway.WithCluster(*cfg.Cluster))
	}
	if len(cfg.Plugins) == 0 {
		t.Fatalf("%s: no plugins configured", name)
	}
	byName := map[string]plugin.Factory{}
	for _, f := range factories() {
		byName[f.Name] = f
	}
	for pluginName, section := range cfg.Plugins {
		f, ok := byName[pluginName]
		if !ok {
			t.Fatalf("%s: unknown plugin %q", name, pluginName)
		}
		p, err := f.New(t.Context(), section, deps)
		if err != nil {
			t.Fatalf("%s: plugin %s: %v", name, pluginName, err)
		}
		opts = append(opts, gateway.WithPlugin(p, f.Placement, f.Order))
	}
	return opts
}

func TestProfiles_DecodeAndBuild(t *testing.T) {
	setEnv(t)
	for _, name := range profiles(t) {
		dir, cfg := appDir(t, name, "", false)
		opts := options(t, name, cfg)
		gw, err := gateway.New(append(opts, gateway.WithAppDir(dir))...)
		if err != nil {
			t.Fatalf("%s: gateway.New: %v", name, err)
		}
		_ = gw.Close()
	}
}

func TestProfiles_ClusterTemplate(t *testing.T) {
	setEnv(t)
	_, cfg := appDir(t, "cluster", "", false)
	if c := cfg.Cluster; c == nil || !c.Enabled || c.Backend != "valkey" {
		t.Fatalf("cluster profile must enable the valkey bus: %+v", cfg.Cluster)
	}
	raw, err := os.ReadFile(filepath.Join("cluster", "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	var stores struct {
		EncryptionKey string             `json:"encryption_key"`
		ConfigStore   configstore.Config `json:"config_store"`
		LogsStore     logstore.Config    `json:"logs_store"`
	}
	if err := json.Unmarshal(raw, &stores); err != nil {
		t.Fatalf("cluster config.json: %v", err)
	}
	if stores.EncryptionKey == "" {
		t.Error("cluster config.json needs an encryption_key")
	}
	if !stores.ConfigStore.Enabled || stores.ConfigStore.Type != configstore.ConfigStoreTypePostgres {
		t.Errorf("config_store = %+v, want postgres", stores.ConfigStore)
	}
	if !stores.LogsStore.Enabled || stores.LogsStore.Type != logstore.LogStoreTypePostgres {
		t.Errorf("logs_store = %+v, want postgres", stores.LogsStore)
	}
}

// TestProfiles_ProductionSafe pins what profiles/run.sh may only change in its
// local copies: no committed allowlist admits loopback clients, and a committed
// auth block is on.
func TestProfiles_ProductionSafe(t *testing.T) {
	setEnv(t)
	for _, name := range profiles(t) {
		_, cfg := appDir(t, name, "", false)
		if cfg.Edge != nil && slices.Contains(cfg.Edge.AllowedCIDRs, devcopy.Loopback) {
			t.Errorf("%s: edge.allowed_cidrs admits %s", name, devcopy.Loopback)
		}
		if a := cfg.AdminAPI; a != nil && a.Edge != nil && slices.Contains(a.Edge.AllowedCIDRs, devcopy.Loopback) {
			t.Errorf("%s: admin_api.edge.allowed_cidrs admits %s", name, devcopy.Loopback)
		}
		ui, ok := dashboardConfig(t, name, false)
		if !ok {
			continue
		}
		if ui.Edge != nil && slices.Contains(ui.Edge.AllowedCIDRs, devcopy.Loopback) {
			t.Errorf("%s: o2router-ui.yaml edge.allowed_cidrs admits %s", name, devcopy.Loopback)
		}
		if ui.Auth != nil && !ui.Auth.Enabled {
			t.Errorf("%s: o2router-ui.yaml has an auth block that is off", name)
		}
	}
}

// dashboardConfig decodes a profile's o2router-ui.yaml, or its devcopy local copy
// with dev set. ok is false when the profile has no dashboard.
func dashboardConfig(t *testing.T, name string, dev bool) (cfg dashboard.FileConfig, ok bool) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(name, "o2router-ui.yaml"))
	if os.IsNotExist(err) {
		return cfg, false
	} else if err != nil {
		t.Fatal(err)
	}
	if dev {
		if raw, _, err = devcopy.Dashboard(raw, func(string) bool { return false }); err != nil {
			t.Fatalf("%s: devcopy: %v", name, err)
		}
	}
	cfg, err = dashboard.ParseConfigBytes(raw)
	if err != nil {
		t.Fatalf("%s: o2router-ui.yaml (dev copy %t): %v", name, dev, err)
	}
	return cfg, true
}

// TestProfiles_Dashboards builds every dashboard as committed and as the local
// copy profiles/run.sh boots.
func TestProfiles_Dashboards(t *testing.T) {
	setEnv(t)
	for _, name := range profiles(t) {
		for _, dev := range []bool{false, true} {
			cfg, ok := dashboardConfig(t, name, dev)
			if !ok {
				break
			}
			if !cfg.AirGap() {
				t.Fatalf("%s: air_gap_ui should stay on", name)
			}
			if dev {
				if cfg.Auth != nil && cfg.Auth.Enabled {
					t.Errorf("%s: the local copy keeps OIDC sign-on on", name)
				}
				if cfg.Egress != nil && cfg.Egress.CAFile != "" {
					t.Errorf("%s: the local copy keeps a missing egress.ca_file", name)
				}
				if cfg.Edge != nil && len(cfg.Edge.AllowedCIDRs) > 0 && !slices.Contains(cfg.Edge.AllowedCIDRs, devcopy.Loopback) {
					t.Errorf("%s: the local copy does not admit loopback clients", name)
				}
			}
			srv, err := dashboard.New(cfg, dashboard.Options{UI: fstest.MapFS{}, Logger: slog.New(slog.DiscardHandler)})
			if err != nil {
				t.Fatalf("%s: dashboard.New (dev copy %t): %v", name, dev, err)
			}
			_ = srv.Close()
		}
	}
}

func TestProfiles_Boot(t *testing.T) {
	setEnv(t)
	mock := httptest.NewServer(testkit.DefaultMockUpstream())
	t.Cleanup(mock.Close)
	for _, name := range profiles(t) {
		if name == "cluster" && !clusterServices(t) {
			t.Log("cluster: not booted, set O2ROUTER_TEST_POSTGRES_DSN")
			continue
		}
		dir, cfg := appDir(t, name, mock.URL, true)
		if _, ok := dashboardConfig(t, name, true); ok {
			// profiles/run.sh passes -admin-listen 127.0.0.1:8081 for the dashboard.
			admin := gateway.AdminAPIConfig{}
			if cfg.AdminAPI != nil {
				admin = *cfg.AdminAPI
			}
			admin.Enabled, admin.Listen = true, "127.0.0.1:8081"
			cfg.AdminAPI = &admin
		}
		gw, err := gateway.New(append(options(t, name, cfg), gateway.WithAppDir(dir))...)
		if err != nil {
			t.Fatalf("%s: gateway.New: %v", name, err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		t.Cleanup(cancel)
		err = gw.Bootstrap(ctx)
		if err != nil {
			t.Fatalf("%s: Bootstrap: %v", name, err)
		}
		h := &testkit.Harness{Gateway: gw}
		if resp := h.Do("GET", "/livez", nil, nil); resp.StatusCode() != 200 {
			t.Errorf("%s: /livez = %d", name, resp.StatusCode())
		}
		if name == "sovereign" && gw.Server().Config.LogsStore != nil {
			t.Error("sovereign booted with a request log store")
		}
		if name == "minimal" || name == "cluster" {
			const prompt = "profile-retention-sample"
			body := []byte(`{"model":"openai/mock-gpt-4o","messages":[{"role":"user","content":"` + prompt + `"}]}`)
			headers := map[string]string{"Content-Type": "application/json", "x-bf-vk": profileEnv["O2ROUTER_DEMO_VK"]}
			resp := h.Do("POST", "/v1/chat/completions", headers, body)
			if resp.StatusCode() != 200 {
				t.Errorf("%s: chat completion = %d %s", name, resp.StatusCode(), resp.Body())
			} else if name == "minimal" {
				checkSQLiteRetention(t, gw.Server().Config.LogsStore, dir, prompt, resp)
			}
		}
		if err := gw.Close(); err != nil {
			t.Errorf("%s: Close: %v", name, err)
		}
		cancel()
	}
}

// clusterServices points the cluster profile at the Postgres server named by
// O2ROUTER_TEST_POSTGRES_DSN and an in-process miniredis for Valkey. It reports
// false without a DSN.
func clusterServices(t *testing.T) bool {
	t.Helper()
	dsn := os.Getenv("O2ROUTER_TEST_POSTGRES_DSN")
	if dsn == "" {
		return false
	}
	pg, err := pgx.ParseConfig(dsn)
	if err != nil {
		t.Fatalf("O2ROUTER_TEST_POSTGRES_DSN: %v", err)
	}
	t.Setenv("O2ROUTER_PG_HOST", pg.Host)
	t.Setenv("O2ROUTER_PG_PORT", strconv.Itoa(int(pg.Port)))
	t.Setenv("O2ROUTER_PG_USER", pg.User)
	t.Setenv("O2ROUTER_PG_PASSWORD", pg.Password)
	t.Setenv("O2ROUTER_PG_DB", pg.Database)
	t.Setenv("O2ROUTER_VALKEY_URL", "redis://"+miniredis.RunT(t).Addr()+"/0")
	return true
}
