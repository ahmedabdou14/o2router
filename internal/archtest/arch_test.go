// Package archtest enforces O2 Router's package boundaries on the full transitive
// import graph reported by `go list`, so a new plugin or helper is covered
// without editing a list of rules.
package archtest

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	modversion "golang.org/x/mod/module"
)

const module = "github.com/ahmedabdou14/o2router"

const (
	bifrost    = "github.com/maximhq/bifrost/"
	transports = "github.com/maximhq/bifrost/transports/"
	framework  = "github.com/maximhq/bifrost/framework"
	sqlite     = "github.com/mattn/go-sqlite3"
)

type goPackage struct {
	ImportPath   string
	Standard     bool
	CgoFiles     []string
	Deps         []string
	Imports      []string
	TestImports  []string
	XTestImports []string
}

// goList runs `go list -json` with cgo enabled so cgo-only files and their
// imports are part of the graph.
func goList(t *testing.T, args ...string) []goPackage {
	t.Helper()
	return goListCgo(t, "1", args...)
}

func goListCgo(t *testing.T, cgo string, args ...string) []goPackage {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), "go", append([]string{"list", "-json"}, args...)...)
	cmd.Env = append(os.Environ(), "CGO_ENABLED="+cgo)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("go list %v: %v\n%s", args, err, stderr.String())
	}
	var pkgs []goPackage
	dec := json.NewDecoder(bytes.NewReader(out))
	for {
		var p goPackage
		if err := dec.Decode(&p); errors.Is(err, io.EOF) {
			break
		} else if err != nil {
			t.Fatalf("decode go list output: %v", err)
		}
		pkgs = append(pkgs, p)
	}
	return pkgs
}

// basePath drops the " [pkg.test]" suffix go list adds to test variants.
func basePath(p string) string {
	before, _, _ := strings.Cut(p, " ")
	return before
}

// within reports whether pkg is dir or a package below it.
func within(pkg, dir string) bool {
	return pkg == dir || strings.HasPrefix(pkg, dir+"/")
}

// pluginOf returns the plugins/<name> directory pkg belongs to, or "". The
// external test package (name_test) and test main (name.test) count as name.
func pluginOf(pkg string) string {
	rest, ok := strings.CutPrefix(basePath(pkg), module+"/plugins/")
	if !ok {
		return ""
	}
	name, _, _ := strings.Cut(rest, "/")
	name = strings.TrimSuffix(strings.TrimSuffix(name, ".test"), "_test")
	return module + "/plugins/" + name
}

func checkDeps(t *testing.T, pkg string, deps []string, forbidden func(dep string) bool) {
	t.Helper()
	for _, dep := range deps {
		if forbidden(basePath(dep)) {
			t.Errorf("%s depends on %s", pkg, basePath(dep))
		}
	}
}

func TestPluginsAreIsolated(t *testing.T) {
	t.Parallel()

	pkgs := goList(t, module+"/plugins/...")
	plugins := map[string]bool{}
	for _, p := range pkgs {
		plugins[pluginOf(p.ImportPath)] = true
	}
	if len(plugins) == 0 {
		t.Fatal("no packages found under plugins/")
	}

	host := []string{module + "/gateway", module + "/edge", module + "/dashboard"}
	for _, p := range pkgs {
		own := pluginOf(p.ImportPath)
		checkDeps(t, p.ImportPath, p.Deps, func(dep string) bool {
			if strings.HasPrefix(dep, transports) {
				return true
			}
			if other := pluginOf(dep); other != "" && other != own {
				return true
			}
			return dep == module || slices.ContainsFunc(host, func(dir string) bool { return within(dep, dir) })
		})
	}

	// Tests may use the gateway harness, but never a sibling plugin.
	for _, p := range goList(t, "-test", module+"/plugins/...") {
		own := pluginOf(p.ImportPath)
		checkDeps(t, p.ImportPath, p.Deps, func(dep string) bool {
			other := pluginOf(dep)
			return other != "" && other != own
		})
	}
}

func TestLeafPackagesStayOffBifrostRuntime(t *testing.T) {
	t.Parallel()

	noRuntime := func(dep string) bool {
		return strings.HasPrefix(dep, transports) || within(dep, framework) || within(dep, sqlite)
	}
	noBifrost := func(dep string) bool {
		return strings.HasPrefix(dep, bifrost) || within(dep, sqlite)
	}
	rules := map[string]func(string) bool{
		"plugin":                   noRuntime,
		"internal/settle":          noRuntime,
		"internal/websearchbridge": noRuntime,
		"edge":                     noBifrost,
		"dashboard":                noBifrost,
		"cluster":                  noBifrost,
		"internal/cfgutil":         noBifrost,
		"internal/clientcert":      noBifrost,
		"internal/clientip":        noBifrost,
		"internal/version":         noBifrost,
		"internal/oidcutil":        noBifrost,
		"internal/adminrbac":       noBifrost,
		"internal/egress":          noBifrost,
		"internal/netutil":         noBifrost,
		"internal/providerrelay":   noBifrost,
		"internal/routetree":       noBifrost,
		"internal/valkey":          noBifrost,
		"internal/websearchctx":    noBifrost,
		"cmd/o2router-ui":          noBifrost,
	}
	for dir, forbidden := range rules {
		pkgs := goList(t, module+"/"+dir+"/...")
		if len(pkgs) == 0 {
			t.Errorf("no packages found under %s", dir)
		}
		for _, p := range pkgs {
			checkDeps(t, p.ImportPath, p.Deps, forbidden)
		}
	}
}

// TestGatewayIsHeadless keeps the dashboard out of the gateway binary.
func TestGatewayIsHeadless(t *testing.T) {
	t.Parallel()

	for _, p := range goList(t, module, module+"/gateway", module+"/cmd/o2router") {
		checkDeps(t, p.ImportPath, p.Deps, func(dep string) bool {
			return within(dep, module+"/dashboard")
		})
	}
}

// TestDashboardIsPureGo keeps cmd/o2router-ui buildable as a static CGO_ENABLED=0
// binary: no dependency outside the standard library uses cgo, and the cgo-off
// graph never needs runtime/cgo.
func TestDashboardIsPureGo(t *testing.T) {
	t.Parallel()

	roots := []string{"-deps", module + "/dashboard/...", module + "/cmd/o2router-ui"}
	for _, p := range goList(t, roots...) {
		if !p.Standard && len(p.CgoFiles) > 0 {
			t.Errorf("%s uses cgo", p.ImportPath)
		}
	}
	for _, p := range goListCgo(t, "0", roots...) {
		if p.ImportPath == "runtime/cgo" {
			t.Error("the o2router-ui graph needs runtime/cgo")
		}
	}
}

func TestExamplesUsePublicAPIOnly(t *testing.T) {
	t.Parallel()

	for _, p := range goList(t, module+"/examples/...") {
		imports := slices.Concat(p.Imports, p.TestImports, p.XTestImports)
		for _, imp := range imports {
			if within(imp, module+"/internal") {
				t.Errorf("%s imports %s", p.ImportPath, imp)
			}
		}
	}
}

// TestUIUpstreamMatchesGoMod keeps the UI pin on the Bifrost version go.mod
// requires. While O2 Router tracks Bifrost's dev branch (ADR-0030), every Bifrost
// module must also be at the pinned commit.
func TestUIUpstreamMatchesGoMod(t *testing.T) {
	t.Parallel()

	var main struct{ Dir string }
	var bifrostMod struct{ Version string }
	if err := json.Unmarshal(goListModule(t), &main); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(goListModule(t, "github.com/maximhq/bifrost/transports/v2"), &bifrostMod); err != nil {
		t.Fatal(err)
	}

	raw, err := os.ReadFile(filepath.Join(main.Dir, "dashboard", "web", "upstream.json"))
	if err != nil {
		t.Fatal(err)
	}
	var upstream struct {
		Module  string `json:"module"`
		Version string `json:"version"`
		Commit  string `json:"commit"`
	}
	if err := json.Unmarshal(raw, &upstream); err != nil {
		t.Fatalf("decode dashboard/web/upstream.json: %v", err)
	}
	if upstream.Module != "github.com/maximhq/bifrost/transports/v2" {
		t.Errorf("dashboard/web/upstream.json module = %q", upstream.Module)
	}
	if len(upstream.Commit) != 40 || strings.Trim(upstream.Commit, "0123456789abcdef") != "" {
		t.Errorf("dashboard/web/upstream.json commit %q is not a full commit hash", upstream.Commit)
	}
	if upstream.Version != bifrostMod.Version {
		t.Errorf("dashboard/web/upstream.json version %s does not match go.mod %s", upstream.Version, bifrostMod.Version)
	}
	if !modversion.IsPseudoVersion(upstream.Version) {
		return
	}
	rev, err := modversion.PseudoVersionRev(upstream.Version)
	if err != nil || !strings.HasPrefix(upstream.Commit, rev) {
		t.Errorf("dashboard/web/upstream.json commit %s is not the commit of version %s", upstream.Commit, upstream.Version)
	}
	// go.mod lists every module in the pruned graph, so reading it covers all
	// Bifrost modules without the network `go list -m all` may need.
	out, err := exec.CommandContext(t.Context(), "go", "mod", "edit", "-json").Output()
	if err != nil {
		t.Fatal(err)
	}
	var mod struct{ Require []modversion.Version }
	if err := json.Unmarshal(out, &mod); err != nil {
		t.Fatal(err)
	}
	for _, req := range mod.Require {
		if !strings.HasPrefix(req.Path, bifrost) {
			continue
		}
		if r, err := modversion.PseudoVersionRev(req.Version); err != nil || r != rev {
			t.Errorf("%s %s is not at Bifrost commit %s; run task bifrost:dev", req.Path, req.Version, rev)
		}
	}
}

// Keep the root limited to the SDK entry point.
func TestRootSDK(t *testing.T) {
	t.Parallel()

	var main struct{ Dir string }
	if err := json.Unmarshal(goListModule(t), &main); err != nil {
		t.Fatal(err)
	}
	files, err := filepath.Glob(filepath.Join(main.Dir, "*.go"))
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(files, []string{filepath.Join(main.Dir, "o2router.go")}) {
		t.Errorf("expected only o2router.go in the repository root, got %v", files)
	}
}

func goListModule(t *testing.T, mod ...string) []byte {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), "go", append([]string{"list", "-m", "-json"}, mod...)...)
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("go list -m %v: %v", mod, err)
	}
	return out
}
