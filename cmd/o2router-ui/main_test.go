package main

import (
	"errors"
	"flag"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestBuild_FlagsWinOverFileAndEnv(t *testing.T) {
	cfg := filepath.Join(t.TempDir(), "o2router-ui.yaml")
	if err := os.WriteFile(cfg, []byte("listen: 127.0.0.1:1111\napi_url: http://127.0.0.1:9\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("O2ROUTER_UI_CONFIG", cfg)

	srv, err := build(nil)
	if err != nil {
		t.Fatal(err)
	}
	if srv.Listen() != "127.0.0.1:1111" {
		t.Fatalf("file listen ignored: %s", srv.Listen())
	}

	t.Setenv("O2ROUTER_UI_LISTEN", "127.0.0.1:2222")
	if srv, err = build(nil); err != nil || srv.Listen() != "127.0.0.1:2222" {
		t.Fatalf("env listen: %v %v", srv, err)
	}
	if srv, err = build([]string{"-listen", "127.0.0.1:3333"}); err != nil || srv.Listen() != "127.0.0.1:3333" {
		t.Fatalf("flag listen: %v %v", srv, err)
	}
}

func TestBuild_RequiresSelectedConfig(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "missing.yaml")
	t.Setenv("O2ROUTER_UI_CONFIG", missing)
	if _, err := build(nil); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing O2ROUTER_UI_CONFIG: %v", err)
	}
	t.Setenv("O2ROUTER_UI_CONFIG", "")
	if _, err := build([]string{"-config", missing}); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing -config file: %v", err)
	}
	if _, err := build([]string{"-config="}); err == nil {
		t.Fatal("empty -config disabled dashboard configuration")
	}
}

func TestBuild_ConfigMigration(t *testing.T) {
	t.Setenv("O2ROUTER_UI_CONFIG", "")
	t.Setenv("INLAND_UI_CONFIG", "private-path")
	if _, err := build(nil); err == nil || !strings.Contains(err.Error(), "O2ROUTER_UI_CONFIG") || strings.Contains(err.Error(), "private-path") {
		t.Fatalf("want a migration hint without the old value, got %v", err)
	}
	cfg := filepath.Join(t.TempDir(), "o2router-ui.yaml")
	if err := os.WriteFile(cfg, []byte("listen: 127.0.0.1:1111\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if srv, err := build([]string{"-config", cfg}); err != nil || srv.Listen() != "127.0.0.1:1111" {
		t.Fatalf("explicit replacement config: %v", err)
	}
}

func TestBuild_RefusesCleartextRemoteUpstream(t *testing.T) {
	t.Setenv("O2ROUTER_UI_CONFIG", "")
	_, err := build([]string{"-api-url", "http://10.0.0.5:8081"})
	if err == nil || !strings.Contains(err.Error(), "allow_insecure_upstream") {
		t.Fatalf("got %v, want a refusal naming allow_insecure_upstream", err)
	}
}

func TestBuild_UIDirAndHelp(t *testing.T) {
	t.Setenv("O2ROUTER_UI_CONFIG", "")
	if _, err := build([]string{"-ui-dir", filepath.Join(t.TempDir(), "missing")}); err == nil {
		t.Fatal("a missing -ui-dir must fail")
	}
	if _, err := build([]string{"-ui-dir", t.TempDir()}); err != nil {
		t.Fatal(err)
	}
	if _, err := build([]string{"-h"}); !errors.Is(err, flag.ErrHelp) {
		t.Fatalf("-h: %v", err)
	}
}

func TestBundle_UIDirSymlinksStayInside(t *testing.T) {
	secret := filepath.Join(t.TempDir(), "secret.txt")
	dir := t.TempDir()
	if err := os.WriteFile(secret, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "index.html"), []byte("<html></html>"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(secret, filepath.Join(dir, "leak.txt")); err != nil {
		t.Fatal(err)
	}
	ui, err := bundle(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fs.ReadFile(ui, "index.html"); err != nil {
		t.Fatal(err)
	}
	if _, err := fs.ReadFile(ui, "leak.txt"); err == nil {
		t.Fatal("a symlink out of -ui-dir was followed")
	}
}

func TestEmbeddedBundleIsRooted(t *testing.T) {
	ui, err := bundle("")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fs.Stat(ui, ".gitkeep"); err != nil {
		t.Fatalf("embedded bundle root should hold the ui/ files: %v", err)
	}
}
