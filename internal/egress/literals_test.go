package egress

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func TestDetectorIgnoresClientParameters(t *testing.T) {
	t.Parallel()
	src := `package p
import "net/http"
func New(c *http.Client, tr *http.Transport) *http.Client { return c }
`
	hits := findBareHTTPClients("sample.go", "sample.go", src)
	if len(hits) != 0 {
		t.Fatalf("parameter types were flagged: %v", hits)
	}
}

func TestDetectorFlagsCompositeLiteral(t *testing.T) {
	t.Parallel()
	src := `package p
import httpclient "net/http"
func New() *httpclient.Client { return &httpclient.Client{Timeout: 1} }
`
	hits := findBareHTTPClients("sample.go", "sample.go", src)
	if len(hits) != 1 {
		t.Fatalf("got %d hits, want 1: %v", len(hits), hits)
	}
}

func TestRepoHasNoBareHTTPClients(t *testing.T) {
	root := moduleRoot(t)
	var hits []string
	err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			base := d.Name()
			if base == ".git" || base == "vendor" || base == ".tmp" || base == ".claude" || base == "node_modules" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		rel, relErr := filepath.Rel(root, path)
		if relErr != nil {
			return relErr
		}
		rel = filepath.ToSlash(rel)
		if strings.HasPrefix(rel, "internal/egress/") {
			return nil
		}
		text, readErr := os.ReadFile(path)
		if readErr != nil {
			return readErr
		}
		hits = append(hits, findBareHTTPClients(rel, path, string(text))...)
		return nil
	})
	if err != nil {
		t.Fatalf("walk: %v", err)
	}
	if len(hits) != 0 {
		t.Fatalf("bare http.Client composite literals:\n%s", strings.Join(hits, "\n"))
	}
}

func moduleRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("go.mod not found")
		}
		dir = parent
	}
}

func findBareHTTPClients(name, path, src string) []string {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, name, src, parser.SkipObjectResolution)
	if err != nil {
		return []string{path + ": parse error"}
	}
	local, dot := netHTTPNames(file)
	if local == "" && !dot {
		return nil
	}
	var hits []string
	ast.Inspect(file, func(n ast.Node) bool {
		lit, ok := n.(*ast.CompositeLit)
		if !ok || !compositeIsHTTPClient(lit.Type, local, dot) {
			return true
		}
		pos := fset.Position(lit.Pos())
		hits = append(hits, path+":"+strconv.Itoa(pos.Line))
		return true
	})
	return hits
}

func netHTTPNames(file *ast.File) (local string, dot bool) {
	for _, imp := range file.Imports {
		quoted := strings.Trim(imp.Path.Value, `"`)
		if quoted != "net/http" {
			continue
		}
		if imp.Name == nil {
			return "http", false
		}
		if imp.Name.Name == "." {
			return "", true
		}
		if imp.Name.Name == "_" {
			return "", false
		}
		return imp.Name.Name, false
	}
	return "", false
}

func compositeIsHTTPClient(expr ast.Expr, local string, dot bool) bool {
	switch t := expr.(type) {
	case *ast.SelectorExpr:
		id, ok := t.X.(*ast.Ident)
		return ok && local != "" && id.Name == local && t.Sel.Name == "Client"
	case *ast.Ident:
		return dot && t.Name == "Client"
	default:
		return false
	}
}
