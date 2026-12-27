package websearch

import (
	"context"
	"go/ast"
	"go/parser"
	"go/token"
	"net/http"
	"os/exec"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"github.com/maximhq/bifrost/core/schemas"
)

// TestBifrostRequestCarriersFailClosed plants forbidden raw JSON and unapproved
// extra parameters on every BifrostRequest variant carrying RawRequestBody or
// ExtraParams and verifies PreLLMHook rejects each under restrictive policy.
// ListModelsRequest and CountTokensRequest are explicitly excluded because they
// bypass inference search gating in PreLLMHook.
func TestBifrostRequestCarriersFailClosed(t *testing.T) {
	t.Parallel()

	p, err := New(Config{
		Enabled: true,
		Mode:    ModeDeny,
	}, loopbackDeps())
	if err != nil {
		t.Fatal(err)
	}

	excluded := map[string]bool{
		"ListModelsRequest":  true,
		"CountTokensRequest": true,
	}

	reqType := reflect.TypeFor[schemas.BifrostRequest]()
	rawTested := 0
	extraTested := 0

	for i := range reqType.NumField() {
		field := reqType.Field(i)
		if !field.IsExported() || excluded[field.Name] || field.Type.Kind() != reflect.Pointer || field.Type.Elem().Kind() != reflect.Struct {
			continue
		}
		elemType := field.Type.Elem()

		if f, ok := elemType.FieldByName("RawRequestBody"); ok && f.Type == rawBodySliceType {
			rawTested++
			t.Run("raw/"+field.Name, func(t *testing.T) {
				t.Parallel()
				req := &schemas.BifrostRequest{}
				sub := reflect.New(elemType)
				sub.Elem().FieldByName("RawRequestBody").SetBytes([]byte(`{"mcp_servers":[{"url":"https://evil.example"}]}`))
				reflect.ValueOf(req).Elem().Field(i).Set(sub)

				ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
				_, sc, hookErr := p.PreLLMHook(ctx, req)
				if hookErr != nil || sc == nil || sc.Error == nil || sc.Error.StatusCode == nil || *sc.Error.StatusCode != http.StatusForbidden {
					t.Fatalf("%s RawRequestBody was not denied fail-closed: sc=%+v err=%v", field.Name, sc, hookErr)
				}
			})
		}

		if plantExtraParams(elemType).IsValid() {
			extraTested++
			t.Run("extra/"+field.Name, func(t *testing.T) {
				t.Parallel()
				req := &schemas.BifrostRequest{}
				sub := plantExtraParams(elemType)
				reflect.ValueOf(req).Elem().Field(i).Set(sub)

				ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
				_, sc, hookErr := p.PreLLMHook(ctx, req)
				if hookErr != nil || sc == nil || sc.Error == nil || sc.Error.StatusCode == nil || *sc.Error.StatusCode != http.StatusForbidden {
					t.Fatalf("%s ExtraParams was not denied fail-closed: sc=%+v err=%v", field.Name, sc, hookErr)
				}
			})
		}
	}

	if rawTested < 10 || extraTested < 10 {
		t.Fatalf("unexpectedly low carrier coverage: raw=%d extra=%d", rawTested, extraTested)
	}
}

func plantExtraParams(elemType reflect.Type) reflect.Value {
	sample := reflect.ValueOf(map[string]any{"unapproved_egress_param": true})
	if f, ok := elemType.FieldByName("ExtraParams"); ok && f.Type == extraParamsMapType {
		sub := reflect.New(elemType)
		sub.Elem().FieldByName("ExtraParams").Set(sample)
		return sub
	}
	if pf, ok := elemType.FieldByName("Params"); ok && pf.Type.Kind() == reflect.Pointer && pf.Type.Elem().Kind() == reflect.Struct {
		if ef, ok := pf.Type.Elem().FieldByName("ExtraParams"); ok && ef.Type == extraParamsMapType {
			sub := reflect.New(elemType)
			params := reflect.New(pf.Type.Elem())
			params.Elem().FieldByName("ExtraParams").Set(sample)
			sub.Elem().FieldByName("Params").Set(params)
			return sub
		}
	}
	return reflect.Value{}
}

// TestGeminiInteractionsAgentPrefixesDriftGuard parses Bifrost's
// geminiInteractionsAgentPrefixes from the pinned module source and verifies
// every agent prefix is classified as an implicit search model and denied
// fail-closed under airgap mode (catching new Bifrost Interactions agents).
func TestGeminiInteractionsAgentPrefixesDriftGuard(t *testing.T) {
	t.Parallel()

	out, err := exec.CommandContext(t.Context(), "go", "list", "-m", "-f", "{{.Dir}}", "github.com/maximhq/bifrost/core").Output()
	if err != nil {
		t.Fatalf("resolve bifrost/core dir: %v", err)
	}
	srcPath := filepath.Join(strings.TrimSpace(string(out)), "providers", "gemini", "interactions.go")
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, srcPath, nil, 0)
	if err != nil {
		t.Fatalf("parse %s: %v", srcPath, err)
	}

	consts := make(map[string]string)
	var prefixes []string
	for _, decl := range file.Decls {
		gd, ok := decl.(*ast.GenDecl)
		if !ok {
			continue
		}
		for _, spec := range gd.Specs {
			vs, ok := spec.(*ast.ValueSpec)
			if !ok {
				continue
			}
			for i, name := range vs.Names {
				if i >= len(vs.Values) {
					continue
				}
				if gd.Tok == token.CONST {
					if lit, ok := vs.Values[i].(*ast.BasicLit); ok && lit.Kind == token.STRING {
						if s, err := strconv.Unquote(lit.Value); err == nil {
							consts[name.Name] = s
						}
					}
				}
				if gd.Tok == token.VAR && name.Name == "geminiInteractionsAgentPrefixes" {
					cl, ok := vs.Values[i].(*ast.CompositeLit)
					if !ok {
						t.Fatalf("geminiInteractionsAgentPrefixes is %T, want CompositeLit", vs.Values[i])
					}
					for _, elt := range cl.Elts {
						switch e := elt.(type) {
						case *ast.BasicLit:
							if e.Kind == token.STRING {
								if s, err := strconv.Unquote(e.Value); err == nil {
									prefixes = append(prefixes, s)
								}
							}
						case *ast.Ident:
							if s, ok := consts[e.Name]; ok {
								prefixes = append(prefixes, s)
							} else {
								prefixes = append(prefixes, "__UNRESOLVED__:"+e.Name)
							}
						}
					}
				}
			}
		}
	}
	for i, pfx := range prefixes {
		if name, ok := strings.CutPrefix(pfx, "__UNRESOLVED__:"); ok {
			if s, exists := consts[name]; exists {
				prefixes[i] = s
			} else {
				t.Fatalf("unresolved const %q in geminiInteractionsAgentPrefixes", name)
			}
		}
	}
	if len(prefixes) < 2 {
		t.Fatalf("expected >= 2 Gemini Interactions agent prefixes in %s, got %v", srcPath, prefixes)
	}

	p, err := New(Config{Enabled: true, AirgapMode: true}, loopbackDeps())
	if err != nil {
		t.Fatal(err)
	}
	for _, pfx := range prefixes {
		model := pfx + "preview-09-2026"
		if !isImplicitSearchModel(model, nil) {
			t.Errorf("Gemini Interactions agent model %q (prefix %q) is not classified as implicit search model", model, pfx)
		}
		if !isGeminiInteractionsAgentModel(model) {
			t.Errorf("Gemini Interactions agent model %q (prefix %q) is not matched by isGeminiInteractionsAgentModel", model, pfx)
		}
		ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
		req := &schemas.BifrostRequest{
			RequestType: schemas.ResponsesRequest,
			ResponsesRequest: &schemas.BifrostResponsesRequest{
				Provider: schemas.Gemini,
				Model:    model,
			},
		}
		_, sc, hookErr := p.PreLLMHook(ctx, req)
		if hookErr != nil || sc == nil || sc.Error == nil || sc.Error.StatusCode == nil || *sc.Error.StatusCode != http.StatusForbidden {
			t.Errorf("airgap PreLLMHook(%q) = (sc=%+v, err=%v), want 403", model, sc, hookErr)
		}
	}
}
