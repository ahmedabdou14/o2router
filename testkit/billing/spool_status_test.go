package billing_test

import (
	"encoding/json"
	"path/filepath"
	"testing"

	"github.com/ahmedabdou14/o2router/plugin"
	"github.com/ahmedabdou14/o2router/plugins/usage"
	"github.com/ahmedabdou14/o2router/plugins/usage/spool"
)

func TestCompanionSpoolDepth(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "pending.db")
	s, err := spool.Open(t.Context(), path, spool.Caps{})
	if err != nil {
		t.Fatal(err)
	}
	entry := func(id string) spool.Entry {
		return spool.Entry{EventID: id, EndedAt: midnight, Data: []byte(`{"id":"` + id + `"}`)}
	}
	if err := s.Append(t.Context(), []spool.Entry{entry("pending-1"), entry("pending-2")}); err != nil {
		t.Fatal(err)
	}
	if err := s.Refuse(t.Context(), []spool.Refusal{{Entry: entry("rejected"), Reason: "fixture"}}); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}

	reg := plugin.NewStatusRegistry()
	raw := map[string]any{"flush_every": "1h", "sinks": []map[string]string{
		{"name": "local", "type": "jsonl", "path": filepath.Join(dir, "local.jsonl"), "spool_path": path},
		{"name": "memory", "type": "jsonl", "path": filepath.Join(dir, "memory.jsonl")},
	}}
	p, err := usage.Factory().New(t.Context(), raw, plugin.Deps{Status: reg})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := p.Cleanup(); err != nil {
			t.Error(err)
		}
	})
	wire, err := json.Marshal(reg.Snapshot())
	if err != nil {
		t.Fatal(err)
	}
	type depth struct {
		Name    string `json:"name"`
		Waiting int    `json:"spool_waiting"`
		Refused int    `json:"spool_refused"`
	}
	var modules struct {
		Usage struct{ Queues []depth } `json:"usage"`
	}
	if err := json.Unmarshal(wire, &modules); err != nil {
		t.Fatal(err)
	}
	got := modules.Usage.Queues
	if len(got) != 2 || got[0] != (depth{"local", 2, 1}) || got[1] != (depth{"memory", 0, 0}) {
		t.Fatalf("unexpected per-sink depths: %s", wire)
	}
}
