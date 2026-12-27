package main

import (
	"bytes"
	"errors"
	"math"
	"os"
	"path/filepath"
	"testing"

	"github.com/maximhq/bifrost/core/schemas"

	"github.com/ahmedabdou14/o2router"
	"github.com/ahmedabdou14/o2router/plugins/apikeys"
)

// TestFactories_PlacementAndOrder pins the hook order documented in AGENTS.md
// (Bifrost invariant 4). Changing a row here is an architectural change.
func TestFactories_PlacementAndOrder(t *testing.T) {
	t.Parallel()

	want := []struct {
		name      string
		placement schemas.PluginPlacement
		order     int
	}{
		{"scrub", schemas.PluginPlacementPreBuiltin, math.MinInt},
		{"jwtauth", schemas.PluginPlacementPreBuiltin, -1000},
		{"apikeys", schemas.PluginPlacementPreBuiltin, -950},
		{"routing", schemas.PluginPlacementPreBuiltin, -300},
		{"pii", schemas.PluginPlacementPreBuiltin, -200},
		{"websearch", schemas.PluginPlacementPreBuiltin, -190},
		{"compaction", schemas.PluginPlacementPostBuiltin, -510},
		{"limits", schemas.PluginPlacementPostBuiltin, -500},
		{"cachesalt", schemas.PluginPlacementPostBuiltin, -450},
		{"mcpguard", schemas.PluginPlacementPostBuiltin, -400},
		{"usage", schemas.PluginPlacementPostBuiltin, math.MaxInt},
	}

	got := o2router.Factories()
	if len(got) != len(want) {
		t.Fatalf("got %d factories, want %d", len(got), len(want))
	}
	for i, w := range want {
		f := got[i]
		if f.Name != w.name || f.Placement != w.placement || f.Order != w.order {
			t.Errorf("factory %d = {%s %s %d}, want {%s %s %d}",
				i, f.Name, f.Placement, f.Order, w.name, w.placement, w.order)
		}
		if f.New == nil {
			t.Errorf("factory %q has nil New", f.Name)
		}
	}
}

func TestGenerateKey(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "caller.key")
	args := []string{"generate", "-out", path}
	var buf bytes.Buffer
	if err := generateKey(args, &buf); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatal("expected an owner-only key file")
	}
	key, err := os.ReadFile(path)
	if err != nil || !apikeys.IsWellFormed(string(key)) || buf.String() != apikeys.HashKey(string(key))+"\n" {
		t.Fatal("expected a valid key on disk and only its digest on stdout")
	}
	buf.Reset()
	if err := generateKey(args, &buf); !errors.Is(err, os.ErrExist) || buf.Len() > 0 {
		t.Fatal("expected refusal to overwrite the original key without any output")
	}
	if original, err := os.ReadFile(path); err != nil || !bytes.Equal(key, original) {
		t.Fatal("original key changed")
	}
	if err := generateKey([]string{"generate"}, &buf); err == nil || buf.Len() > 0 {
		t.Fatal("missing output file should fail without emitting a key")
	}
}

func TestGenerateKeyRejectsDirectoryAndSymlink(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := filepath.Join(dir, "unused")
	link := filepath.Join(dir, "link")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	for _, output := range []string{path + string(os.PathSeparator), link} {
		var buf bytes.Buffer
		if err := generateKey([]string{"generate", "-out", output}, &buf); err == nil || buf.Len() != 0 {
			t.Fatalf("expected refusal without output for %s", output)
		}
		if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("unexpected file at %s", path)
		}
	}
}
