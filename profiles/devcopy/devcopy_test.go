package devcopy_test

import (
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"

	"github.com/ahmedabdou14/o2router/profiles/devcopy"
)

func decode(t *testing.T, b []byte) map[string]any {
	t.Helper()
	var m map[string]any
	if err := yaml.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

func TestGateway(t *testing.T) {
	src := []byte(`
edge:
  allowed_cidrs: [10.0.0.0/8]
admin_api:
  enabled: false
  edge:
    allowed_cidrs: [10.20.0.0/16, 127.0.0.0/8]
plugins:
  usage:
    token: env.O2ROUTER_USAGE_TOKEN
`)
	out, notes, err := devcopy.Gateway(src)
	if err != nil {
		t.Fatal(err)
	}
	got := decode(t, out)
	if cidrs := got["edge"].(map[string]any)["allowed_cidrs"]; len(cidrs.([]any)) != 2 || cidrs.([]any)[1] != devcopy.Loopback {
		t.Errorf("edge.allowed_cidrs = %v", cidrs)
	}
	if cidrs := got["admin_api"].(map[string]any)["edge"].(map[string]any)["allowed_cidrs"]; len(cidrs.([]any)) != 2 {
		t.Errorf("admin_api.edge.allowed_cidrs gained a duplicate: %v", cidrs)
	}
	if !strings.Contains(string(out), "env.O2ROUTER_USAGE_TOKEN") {
		t.Error("secret references must stay unresolved")
	}
	if len(notes) != 1 || !strings.Contains(notes[0], "edge.allowed_cidrs") {
		t.Errorf("notes = %q", notes)
	}
}

func TestGateway_EmptyAllowlistStaysOpen(t *testing.T) {
	out, notes, err := devcopy.Gateway([]byte("edge:\n  mode: passthrough\n"))
	if err != nil || len(notes) != 0 || strings.Contains(string(out), "allowed_cidrs") {
		t.Fatalf("out=%s notes=%q err=%v", out, notes, err)
	}
}

func TestDashboard(t *testing.T) {
	src := []byte(`
api_url: https://o2router-admin.internal:8081
egress:
  ca_file: /missing/ca.pem
  proxy_url: http://proxy.internal:3128
edge:
  allowed_cidrs: [10.0.0.0/8]
auth:
  enabled: true
  issuer: https://idp.example.com
`)
	out, notes, err := devcopy.Dashboard(src, func(string) bool { return false })
	if err != nil {
		t.Fatal(err)
	}
	got := decode(t, out)
	if got["auth"].(map[string]any)["enabled"] != false {
		t.Error("auth stays enabled")
	}
	eg := got["egress"].(map[string]any)
	if _, ok := eg["ca_file"]; ok || eg["proxy_url"] == nil {
		t.Errorf("egress = %v, want only ca_file dropped", eg)
	}
	if len(notes) != 3 {
		t.Errorf("notes = %q, want one per change", notes)
	}

	out, _, err = devcopy.Dashboard(src, func(string) bool { return true })
	if err != nil || !strings.Contains(string(out), "/missing/ca.pem") {
		t.Fatalf("an existing ca_file must stay: %s %v", out, err)
	}
}
