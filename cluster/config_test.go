package cluster_test

import (
	"strings"
	"testing"
	"time"

	"github.com/ahmedabdou14/o2router/cluster"
	"github.com/ahmedabdou14/o2router/internal/cfgutil"
)

func TestConfigValidate(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		cfg  cluster.Config
		err  string
	}{
		{"zero", cluster.Config{}, ""},
		{"valkey", cluster.Config{Enabled: true, Backend: "valkey", ValkeyURL: "redis://x:6379"}, ""},
		{"noop warn", cluster.Config{Enabled: true, Backend: "noop", OnNonScalable: "warn"}, ""},
		{"unknown backend", cluster.Config{Backend: "etcd"}, "cluster.backend"},
		{"valkey without url", cluster.Config{Backend: "valkey"}, "valkey_url is required"},
		{"bad mode", cluster.Config{OnNonScalable: "ignore"}, "on_non_scalable"},
		{"negative stream", cluster.Config{MaxStreamLen: -1}, "max_stream_len"},
		{"huge stream", cluster.Config{MaxStreamLen: 2_000_000}, "max_stream_len"},
		{"long block", cluster.Config{ReadBlock: time.Hour}, "read_block"},
		{"negative block", cluster.Config{ReadBlock: -time.Second}, "read_block"},
		{"sub-millisecond block", cluster.Config{ReadBlock: 999 * time.Microsecond}, "read_block"},
		{"one millisecond block", cluster.Config{ReadBlock: time.Millisecond}, ""},
		{"sub-second reconcile", cluster.Config{ReconcileInterval: 999 * time.Millisecond}, "reconcile_interval"},
		{"daily reconcile", cluster.Config{ReconcileInterval: 24 * time.Hour}, ""},
		{"weekly reconcile", cluster.Config{ReconcileInterval: 7 * 24 * time.Hour}, "reconcile_interval"},
		{"long node id", cluster.Config{NodeID: strings.Repeat("n", 200)}, "node_id"},
	}
	for _, c := range cases {
		err := c.cfg.Validate()
		if (err == nil) != (c.err == "") || (err != nil && !strings.Contains(err.Error(), c.err)) {
			t.Errorf("%s: Validate() = %v, want %q", c.name, err, c.err)
		}
	}
}

func TestConfigDecode(t *testing.T) {
	t.Parallel()
	var c cluster.Config
	if err := cfgutil.DecodeYAML([]byte(`{"enabled":true,"backend":"valkey","valkey_url":"redis://x","read_block":"5s","reconcile_interval":"90s"}`), &c); err != nil {
		t.Fatal(err)
	}
	if c.ReadBlock != 5*time.Second || c.ReconcileInterval != 90*time.Second || !c.Enabled {
		t.Fatalf("decoded %+v", c)
	}
	if err := cfgutil.DecodeYAML([]byte(`{"read_block":1000000}`), &c); err != nil || c.ReadBlock != time.Millisecond {
		t.Fatalf("nanoseconds: %v %v", c.ReadBlock, err)
	}
	if err := cfgutil.DecodeYAML([]byte(`{"bogus":1}`), &c); err == nil {
		t.Fatal("unknown field accepted")
	}
	for _, bad := range []string{`{"read_block":"soon"}`, `{"reconcile_interval":"later"}`} {
		if err := cfgutil.DecodeYAML([]byte(bad), &c); err == nil {
			t.Fatalf("bad duration accepted: %s", bad)
		}
	}
}

func TestConfigDefaultsAndGovernance(t *testing.T) {
	t.Parallel()
	d := cluster.Config{Enabled: true}.WithDefaults()
	if d.KeyPrefix != "inland:cluster:" || d.MaxStreamLen != 10000 || d.ReadBlock != 2*time.Second || d.ReconcileInterval != 5*time.Minute || d.OnNonScalable != "fail" {
		t.Fatalf("defaults = %+v", d)
	}
	off, on := false, true
	cases := []struct {
		cfg  cluster.Config
		want bool
	}{
		{cluster.Config{}, false},
		{cluster.Config{Enabled: true}, true},
		{cluster.Config{Enabled: true, OnNonScalable: "warn"}, false},
		{cluster.Config{Enabled: true, BlockSingleNodeGovernance: &off}, false},
		{cluster.Config{Enabled: true, OnNonScalable: "warn", BlockSingleNodeGovernance: &on}, true},
		{cluster.Config{BlockSingleNodeGovernance: &on}, false},
	}
	for i, c := range cases {
		if got := c.cfg.BlockGovernance(); got != c.want {
			t.Errorf("case %d: BlockGovernance() = %v", i, got)
		}
	}
}

func TestEffectiveNodeID(t *testing.T) {
	t.Parallel()
	if got := (cluster.Config{NodeID: "pod-1"}).EffectiveNodeID(); got != "pod-1" {
		t.Fatalf("configured = %q", got)
	}
	a, b := cluster.Config{}.EffectiveNodeID(), cluster.Config{}.EffectiveNodeID()
	if a == "" || a != b {
		t.Fatalf("generated IDs %q and %q must be non-empty and stable", a, b)
	}
}
