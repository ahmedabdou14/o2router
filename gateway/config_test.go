package gateway_test

import (
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ahmedabdou14/o2router/gateway"
	"github.com/ahmedabdou14/o2router/plugin"
)

func TestParseConfigBytes_WholeValueEnvAndRegexPreservation(t *testing.T) {
	t.Setenv("TEST_SINK_TOKEN", "s3cr3t$with$dollars")

	raw := []byte(`
drain_timeout: "15s"
edge:
  mode: allowlist
  allowed_groups: ["health", "inference"]
  header_timeout: "10s"
  body_timeout: "30s"
  idle_timeout: "60s"
  send_timeout: "25s"
  harden_headers: true
  strip_upstream_headers: true
admin_api:
  enabled: true
  listen: "127.0.0.1:9091"
  bifrost_mcp: true
  edge:
    allowed_cidrs: ["127.0.0.0/8"]
plugins:
  pii:
    enabled: true
    template: "$1-${1}-literal"
    token: "env.TEST_SINK_TOKEN"
`)

	cfg, err := gateway.ParseConfigBytes(raw)
	if err != nil {
		t.Fatalf("ParseConfigBytes failed: %v", err)
	}
	if cfg.Edge == nil || cfg.Edge.HeaderTimeout != 10*time.Second || cfg.Edge.SendTimeout != 25*time.Second {
		t.Fatalf("unexpected edge durations: %#v", cfg.Edge)
	}
	if !cfg.Edge.StripUpstreamHeaders {
		t.Fatal("expected strip_upstream_headers=true")
	}
	if a := cfg.AdminAPI; a == nil || !a.Enabled || a.Listen != "127.0.0.1:9091" || !a.BifrostMCP || a.Edge == nil || len(a.Edge.AllowedCIDRs) != 1 {
		t.Fatalf("unexpected admin_api config: %#v", cfg.AdminAPI)
	}

	var piiCfg struct {
		Enabled  bool   `json:"enabled"`
		Template string `json:"template"`
		Token    string `json:"token"`
	}
	if err := (plugin.Deps{}).DecodeSection(cfg.Plugins["pii"], &piiCfg); err != nil {
		t.Fatalf("DecodeSection failed: %v", err)
	}
	if piiCfg.Template != "$1-${1}-literal" {
		t.Fatalf("expected regex/dollar template preserved verbatim, got %q", piiCfg.Template)
	}
	if piiCfg.Token != "s3cr3t$with$dollars" {
		t.Fatalf("expected env.* token resolved, got %q", piiCfg.Token)
	}
}

func TestParseConfigBytes_RejectsMalformedPluginSwitches(t *testing.T) {
	for _, section := range []string{"true", "{enabled: \"true\"}", "{enabled: 1}", "{enabled: null}"} {
		_, err := gateway.ParseConfigBytes([]byte("plugins:\n  limits: " + section))
		if err == nil || !strings.Contains(err.Error(), "plugins.limits") {
			t.Errorf("accepted malformed section %q: %v", section, err)
		}
	}
}

func TestParseConfigBytes_MigrationErrors(t *testing.T) {
	cases := []struct{ raw, want string }{
		{"dashboard:\n  enabled: true\n", "auth in o2router-ui.yaml"},
		{"branding:\n  title: Acme\n", "branding moved to o2router-ui.yaml"},
		{"air_gap_ui: false\n", "air_gap_ui moved to o2router-ui.yaml"},
		{"front:\n  mode: passthrough\n", "front was renamed to edge"},
		{"front: ~\n", "front was renamed to edge"},
		{"admin_api:\n  enabled: true\n  front:\n    harden_headers: true\n", "renamed to admin_api.edge"},
		{"admin_api:\n  enabled: false\n  front: {}\n", "renamed to admin_api.edge"},
		{"admin_api:\n  front:\n    harden_headers: true\n", "renamed to admin_api.edge"},
		{"edge:\n  strip_bifrost_headers: true\n", "strip_upstream_headers"},
		{"edge:\n  preserve_bifrost_headers: [x-bf-vk]\n", "preserve_upstream_headers"},
		{"admin_api:\n  edge:\n    strip_bifrost_headers: true\n", "admin_api.edge.strip_bifrost_headers was renamed to strip_upstream_headers"},
		{"admin_api:\n  listen: vault.secret/x\n", "use an env.* reference"},
	}
	for _, c := range cases {
		_, err := gateway.ParseConfigBytes([]byte(c.raw))
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%q: got %v, want an error naming %s", c.raw, err, c.want)
		}
	}
}

// Legacy keys are rejected while parsing YAML, so no exported field may keep
// them: a Go caller setting one must fail to compile, not start with it ignored.
func TestConfigStructsHaveNoLegacyFields(t *testing.T) {
	legacy := []string{"front", "dashboard", "branding", "air_gap_ui"}
	for _, typ := range []reflect.Type{reflect.TypeFor[gateway.FileConfig](), reflect.TypeFor[gateway.AdminAPIConfig]()} {
		for f := range typ.Fields() {
			tag, _, _ := strings.Cut(f.Tag.Get("json"), ",")
			if slices.Contains(legacy, tag) || slices.Contains([]string{"Front", "Dashboard", "Branding", "AirGapUI"}, f.Name) {
				t.Errorf("%s.%s is a legacy field", typ.Name(), f.Name)
			}
		}
	}
}

func TestParseConfigBytes_FailsFastOnMissingEnvVar(t *testing.T) {
	if _, err := gateway.ParseConfigBytes([]byte("admin_api:\n  listen: env.O2ROUTER_DEFINITELY_MISSING_VAR_XYZ\n")); err == nil {
		t.Fatal("expected error for unset env.* reference, got nil")
	}
	// A plugin section is resolved when its factory decodes it.
	cfg, err := gateway.ParseConfigBytes([]byte("plugins:\n  usage:\n    enabled: true\n    token: env.O2ROUTER_DEFINITELY_MISSING_VAR_XYZ\n"))
	if err != nil {
		t.Fatal(err)
	}
	var section struct {
		Enabled bool   `json:"enabled"`
		Token   string `json:"token"`
	}
	if err := (plugin.Deps{}).DecodeSection(cfg.Plugins["usage"], &section); err == nil || !strings.Contains(err.Error(), "O2ROUTER_DEFINITELY_MISSING_VAR_XYZ") {
		t.Fatalf("plugin section with an unset env.* reference: %v", err)
	}
}

func TestParseConfigBytes_Egress(t *testing.T) {
	raw := []byte(`
egress:
  ca_file: /etc/ssl/certs/o2router-ca.pem
  proxy_url: http://proxy.internal:3128
  proxy_bypass: [".internal"]
`)
	cfg, err := gateway.ParseConfigBytes(raw)
	if err != nil {
		t.Fatalf("ParseConfigBytes: %v", err)
	}
	if cfg.Egress == nil || cfg.Egress.CAFile != "/etc/ssl/certs/o2router-ca.pem" || cfg.Egress.ProxyURL != "http://proxy.internal:3128" {
		t.Fatalf("egress config: %#v", cfg.Egress)
	}
	if len(cfg.Egress.ProxyBypass) != 1 || cfg.Egress.ProxyBypass[0] != ".internal" {
		t.Fatalf("proxy bypass: %#v", cfg.Egress.ProxyBypass)
	}
}
