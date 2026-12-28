package gateway

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/maximhq/bifrost/core/schemas"

	"github.com/ahmedabdou14/o2router/plugin"
)

func TestBridgeSetupToken(t *testing.T) {
	t.Run("renamed", func(t *testing.T) {
		t.Setenv(bifrostSetupTokenEnv, "old")
		err := bridgeSetupToken()
		if err == nil || !strings.Contains(err.Error(), "O2ROUTER_SETUP_TOKEN") {
			t.Fatalf("got %v, want an error naming O2ROUTER_SETUP_TOKEN", err)
		}
	})
	t.Run("bridged", func(t *testing.T) {
		t.Setenv(bifrostSetupTokenEnv, "")
		_ = os.Unsetenv(bifrostSetupTokenEnv)
		t.Setenv(setupTokenEnv, "new-token")
		if err := bridgeSetupToken(); err != nil {
			t.Fatal(err)
		}
		if got := os.Getenv(bifrostSetupTokenEnv); got != "new-token" {
			t.Fatalf("BIFROST_SETUP_TOKEN = %q, want the O2ROUTER_SETUP_TOKEN value", got)
		}
	})
	t.Run("unset", func(t *testing.T) {
		t.Setenv(bifrostSetupTokenEnv, "")
		_ = os.Unsetenv(bifrostSetupTokenEnv)
		t.Setenv(setupTokenEnv, "")
		_ = os.Unsetenv(setupTokenEnv)
		if err := bridgeSetupToken(); err != nil {
			t.Fatal(err)
		}
		if _, set := os.LookupEnv(bifrostSetupTokenEnv); set {
			t.Fatal("BIFROST_SETUP_TOKEN set without O2ROUTER_SETUP_TOKEN")
		}
	})
}

func TestMainRejectsMalformedPortAndLogLevel(t *testing.T) {
	args := os.Args
	t.Cleanup(func() { os.Args = args })
	for name, c := range map[string]struct {
		env  map[string]string
		args []string
		want string
	}{
		"APP_PORT not a number": {env: map[string]string{"APP_PORT": "80a"}, want: `APP_PORT="80a" is not a whole number`},
		"port out of range":     {args: []string{"-port", "70000"}, want: "port 70000 is outside 1-65535"},
		"LOG_LEVEL unknown":     {env: map[string]string{"LOG_LEVEL": "verbose"}, want: `unknown log level "verbose"`},
		"log-level unknown":     {args: []string{"-log-level", "trace"}, want: `unknown log level "trace"`},
	} {
		t.Run(name, func(t *testing.T) {
			// A directory as o2router.yaml fails startup before any server runs,
			// should the validation under test ever let a bad value through.
			t.Setenv("O2ROUTER_CONFIG", t.TempDir())
			for k, v := range c.env {
				t.Setenv(k, v)
			}
			os.Args = append([]string{"o2router"}, c.args...)
			if err := Main(context.Background()); err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("got %v, want an error containing %q", err, c.want)
			}
		})
	}
	if _, err := New(WithLogLevel("verbose")); err == nil {
		t.Fatal("New accepted an unknown log level")
	}
}

type stubPlugin struct{}

func (stubPlugin) GetName() string { return "stub" }
func (stubPlugin) Cleanup() error  { return nil }

func TestLoadPluginsEmitsClientIPOnlyForAPIKeys(t *testing.T) {
	newStub := func(context.Context, any, plugin.Deps) (schemas.BasePlugin, error) { return stubPlugin{}, nil }
	factories := []plugin.Factory{{Name: "apikeys", New: newStub}, {Name: "jwtauth", New: newStub}, {Name: "mcpguard", New: newStub}}
	on := map[string]any{"enabled": true}
	for name, want := range map[string]struct{ ip, cert bool }{
		"apikeys":  {ip: true, cert: false},
		"jwtauth":  {ip: false, cert: true},
		"mcpguard": {ip: false, cert: false},
	} {
		var o options
		if err := o.loadPlugins(t.Context(), map[string]any{name: on}, "o2router.yaml", factories); err != nil {
			t.Fatal(err)
		}
		if got := o.edgeCfg != nil && o.edgeCfg.EmitClientIPHeader; got != want.ip {
			t.Errorf("%s: EmitClientIPHeader = %v, want %v", name, got, want.ip)
		}
		if got := o.edgeCfg != nil && o.edgeCfg.EmitClientCertHeader; got != want.cert {
			t.Errorf("%s: EmitClientCertHeader = %v, want %v", name, got, want.cert)
		}
	}
}

func TestStartupPrecedence(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("APP_DIR", dir)
	for _, key := range []string{"APP_HOST", "APP_PORT", "LOG_LEVEL", "O2ROUTER_CONFIG", "O2ROUTER_ADMIN_LISTEN", "TLS_CA_FILE"} {
		t.Setenv(key, "")
	}
	check := func(host, port, level string, args ...string) {
		t.Helper()
		gw, err := fromEnv(t.Context(), args, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer gw.Close()
		if s := gw.Server(); s.Host != host || s.Port != port || s.LogLevel != level || s.AppDir != dir {
			t.Fatalf("got %s:%s %s in %s, want %s:%s %s in %s", s.Host, s.Port, s.LogLevel, s.AppDir, host, port, level, dir)
		}
	}
	check("0.0.0.0", "8080", "info")
	if err := os.WriteFile(filepath.Join(dir, "o2router.yaml"), []byte("host: localhost\nport: 8123\nlog_level: debug\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	check("localhost", "8123", "debug")
	check("0.0.0.0", "8080", "info", "-host=0.0.0.0", "-port=8080", "-log-level=info")
	t.Setenv("APP_HOST", "127.0.0.1")
	t.Setenv("APP_PORT", "8899")
	t.Setenv("LOG_LEVEL", "warn")
	check("127.0.0.1", "8899", "warn")
	check("localhost", "9000", "error", "-host=localhost", "-port=9000", "-log-level=error")
	t.Setenv("APP_PORT", "01000")
	check("127.0.0.1", "1000", "warn")
	t.Setenv("APP_PORT", "08080")
	check("127.0.0.1", "8080", "warn")
	t.Setenv("APP_PORT", "malformed")
	check("127.0.0.1", "8080", "warn", "-port=8080")
	t.Setenv("APP_PORT", "")
	t.Setenv("O2ROUTER_CONFIG", filepath.Join(dir, "missing.yaml"))
	if _, err := NewFromEnv(t.Context(), nil); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("explicit missing config: %v", err)
	}
}

func TestEmbeddedConfigDirectoryAndMigration(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("APP_DIR", t.TempDir())
	for _, key := range []string{"APP_PORT", "LOG_LEVEL", "O2ROUTER_CONFIG", "TLS_CA_FILE"} {
		t.Setenv(key, "")
	}
	open := func(wantPort string) {
		t.Helper()
		g, err := NewFromEnv(t.Context(), nil, WithAppDir(dir))
		if err != nil {
			t.Fatal(err)
		}
		defer g.Close()
		if g.Server().AppDir != dir || g.Server().Port != wantPort {
			t.Errorf("got %s:%s, want %s:%s", g.Server().AppDir, g.Server().Port, dir, wantPort)
		}
	}
	reject := func(hint string) {
		t.Helper()
		g, err := NewFromEnv(t.Context(), nil, WithAppDir(dir))
		if g != nil {
			_ = g.Close()
		}
		if err == nil || !strings.Contains(err.Error(), hint) || strings.Contains(err.Error(), "private-path") {
			t.Errorf("expected migration hint for %s, got %v", hint, err)
		}
	}
	open("8080")
	if err := os.WriteFile(filepath.Join(dir, "inland.yaml"), []byte("port: 4040\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	reject("inland.yaml")
	current := filepath.Join(dir, "o2router.yaml")
	if err := os.WriteFile(current, []byte("port: 8123\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	open("8123")
	t.Setenv("INLAND_CONFIG", "private-path")
	reject("O2ROUTER_CONFIG")
	t.Setenv("O2ROUTER_CONFIG", current)
	open("8123")
}

type ownedPlugin struct {
	name    string
	cleaned int
}

func (p *ownedPlugin) GetName() string { return p.name }

func (p *ownedPlugin) Cleanup() error {
	p.cleaned++
	return nil
}

func TestConstructorFailureCleansOnlyFilePlugins(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "o2router.yaml")
	if err := os.WriteFile(file, []byte("plugins:\n  stub:\n    enabled: true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"APP_PORT", "LOG_LEVEL", "TLS_CA_FILE"} {
		t.Setenv(key, "")
	}
	t.Setenv("O2ROUTER_CONFIG", file)
	for _, tc := range []struct {
		name   string
		option Option
		want   string
	}{
		{"caller", WithRoute("GET", "/livez", nil), "nil handler"},
		{"file", nil, "duplicate plugin"},
	} {
		owned, supplied := ownedPlugin{name: "file"}, ownedPlugin{name: tc.name}
		factory := plugin.Factory{Name: "stub", New: func(context.Context, any, plugin.Deps) (schemas.BasePlugin, error) {
			return &owned, nil
		}}
		_, err := NewFromEnv(t.Context(), []plugin.Factory{factory}, WithPlugin(&supplied, schemas.PluginPlacementPreBuiltin, 0), tc.option)
		if err == nil || !strings.Contains(err.Error(), tc.want) || owned.cleaned != 1 || supplied.cleaned != 0 {
			t.Fatalf("construction error %v, cleanup calls %d (file), %d (caller)", err, owned.cleaned, supplied.cleaned)
		}
	}
}

func TestFactoriesCannotChangeEachOthersEgress(t *testing.T) {
	o := options{egressOpts: plugin.EgressOptions{DenyCIDRs: []string{"10.0.0.0/8"}}}
	sections := map[string]any{}
	var factories []plugin.Factory
	for _, name := range []string{"one", "two"} {
		sections[name] = map[string]any{"enabled": true}
		factories = append(factories, plugin.Factory{Name: name, New: func(_ context.Context, _ any, deps plugin.Deps) (schemas.BasePlugin, error) {
			if got := deps.Egress.DenyCIDRs[0]; got != "10.0.0.0/8" {
				t.Errorf("factory %s received %s", name, got)
			}
			deps.Egress.DenyCIDRs[0] = "192.0.2.0/24"
			return nil, nil
		}})
	}
	if err := o.loadPlugins(t.Context(), sections, "o2router.yaml", factories); err != nil {
		t.Fatal(err)
	}
}

func TestWithFactoryOverridesDefaultFactory(t *testing.T) {
	var o options
	called := ""
	base := []plugin.Factory{{Name: "custom", New: func(context.Context, any, plugin.Deps) (schemas.BasePlugin, error) {
		called = "base"
		return stubPlugin{}, nil
	}}}
	WithFactory(plugin.Factory{Name: "custom", New: func(context.Context, any, plugin.Deps) (schemas.BasePlugin, error) {
		called = "override"
		return stubPlugin{}, nil
	}})(&o)
	if err := o.loadPlugins(t.Context(), map[string]any{"custom": map[string]any{"enabled": true}}, "o2router.yaml", base); err != nil {
		t.Fatal(err)
	}
	if called != "override" {
		t.Fatalf("called = %q, want override", called)
	}
}
