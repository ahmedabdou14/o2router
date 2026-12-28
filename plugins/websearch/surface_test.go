package websearch

import (
	"context"
	"encoding/json"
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

	"github.com/ahmedabdou14/o2router/internal/websearchbridge"
)

// TestBifrostRequestCarriersFailClosed plants forbidden raw JSON and unapproved
// extra parameters on every BifrostRequest variant carrying RawRequestBody or
// ExtraParams and verifies PreLLMHook rejects each under restrictive policy.
func TestBifrostRequestCarriersFailClosed(t *testing.T) {
	t.Parallel()

	p, err := New(Config{Enabled: true, Mode: ModeDeny}, loopbackDeps())
	if err != nil {
		t.Fatal(err)
	}
	excluded := map[string]bool{"ListModelsRequest": true, "CountTokensRequest": true}
	reqType := reflect.TypeFor[schemas.BifrostRequest]()
	rawTested, extraTested := 0, 0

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
					t.Fatalf("%s RawRequestBody not denied fail-closed: sc=%+v err=%v", field.Name, sc, hookErr)
				}
			})
		}
		if plantExtraParams(elemType).IsValid() {
			extraTested++
			t.Run("extra/"+field.Name, func(t *testing.T) {
				t.Parallel()
				req := &schemas.BifrostRequest{}
				reflect.ValueOf(req).Elem().Field(i).Set(plantExtraParams(elemType))

				ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
				_, sc, hookErr := p.PreLLMHook(ctx, req)
				if hookErr != nil || sc == nil || sc.Error == nil || sc.Error.StatusCode == nil || *sc.Error.StatusCode != http.StatusForbidden {
					t.Fatalf("%s ExtraParams not denied fail-closed: sc=%+v err=%v", field.Name, sc, hookErr)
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
// geminiInteractionsAgentPrefixes and verifies every prefix is detected and
// denied fail-closed under airgap mode.
func TestGeminiInteractionsAgentPrefixesDriftGuard(t *testing.T) {
	t.Parallel()

	prefixes := parseGeminiAgentPrefixes(t)
	if len(prefixes) < 2 {
		t.Fatalf("expected >= 2 Gemini Interactions agent prefixes, got %v", prefixes)
	}
	p, err := New(Config{Enabled: true, AirgapMode: true}, loopbackDeps())
	if err != nil {
		t.Fatal(err)
	}
	for _, pfx := range prefixes {
		model := pfx + "preview-09-2026"
		if !isImplicitSearchModel(model, nil) || !isGeminiInteractionsAgentModel(model) {
			t.Errorf("Gemini Interactions agent %q not classified as implicit fetch agent", model)
		}
		ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
		req := &schemas.BifrostRequest{
			RequestType:      schemas.ResponsesRequest,
			ResponsesRequest: &schemas.BifrostResponsesRequest{Provider: schemas.Gemini, Model: model},
		}
		_, sc, hookErr := p.PreLLMHook(ctx, req)
		if hookErr != nil || sc == nil || sc.Error == nil || sc.Error.StatusCode == nil || *sc.Error.StatusCode != http.StatusForbidden {
			t.Errorf("airgap PreLLMHook(%q) = (sc=%+v, err=%v), want 403", model, sc, hookErr)
		}
	}
}

func parseGeminiAgentPrefixes(t *testing.T) []string {
	t.Helper()
	out, err := exec.CommandContext(t.Context(), "go", "list", "-m", "-f", "{{.Dir}}", "github.com/maximhq/bifrost/core").Output()
	if err != nil {
		t.Fatalf("resolve bifrost/core dir: %v", err)
	}
	srcPath := filepath.Join(strings.TrimSpace(string(out)), "providers", "gemini", "interactions.go")
	file, err := parser.ParseFile(token.NewFileSet(), srcPath, nil, 0)
	if err != nil {
		t.Fatalf("parse %s: %v", srcPath, err)
	}
	consts := make(map[string]string)
	var rawElts []ast.Expr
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
					rawElts = append(rawElts, cl.Elts...)
				}
			}
		}
	}
	var prefixes []string
	for _, elt := range rawElts {
		switch e := elt.(type) {
		case *ast.BasicLit:
			if e.Kind == token.STRING {
				if s, err := strconv.Unquote(e.Value); err == nil {
					prefixes = append(prefixes, s)
				}
			}
		case *ast.Ident:
			s, exists := consts[e.Name]
			if !exists {
				t.Fatalf("unresolved const %q in geminiInteractionsAgentPrefixes", e.Name)
			}
			prefixes = append(prefixes, s)
		}
	}
	return prefixes
}

// TestCloneBifrostRequestPreservesUnexportedAndIsolatesMutations verifies that
// cloneBifrostRequest preserves Bifrost's unexported OrderedMap fields on
// ChatTool and verbatim rawPreserved bytes on ResponsesMessage while isolating
// clone mutations from the caller's original request.
func TestCloneBifrostRequestPreservesUnexportedAndIsolatesMutations(t *testing.T) {
	t.Parallel()

	props := schemas.NewOrderedMapFromPairs(
		schemas.KV("query", map[string]any{"type": "string"}),
		schemas.KV("limit", map[string]any{"type": "integer"}),
	)
	chatOrig := &schemas.BifrostRequest{
		RequestType: schemas.ChatCompletionRequest,
		ChatRequest: &schemas.BifrostChatRequest{
			Provider: schemas.OpenAI,
			Model:    "gpt-4o",
			Params: &schemas.ChatParameters{
				Tools: []schemas.ChatTool{{
					Type: schemas.ChatToolTypeFunction,
					Function: &schemas.ChatToolFunction{
						Name:       "lookup",
						Parameters: &schemas.ToolFunctionParameters{Type: "object", Properties: props},
					},
				}},
				WebSearchOptions: &schemas.ChatWebSearchOptions{
					Filters: &schemas.ChatWebSearchOptionsFilters{AllowedDomains: []string{"docs.example.com"}},
				},
				ExtraParams: map[string]any{"nested": map[string]any{"k": "v"}},
			},
		},
	}

	chatClone := cloneBifrostRequest(chatOrig)
	clonedProps := chatClone.ChatRequest.Params.Tools[0].Function.Parameters.Properties
	if clonedProps == nil || !slicesEqual(clonedProps.Keys(), []string{"query", "limit"}) {
		t.Fatalf("OrderedMap keys lost after clone: %v", clonedProps)
	}
	clonedProps.Set("extra", "mutated")
	if _, leaked := chatOrig.ChatRequest.Params.Tools[0].Function.Parameters.Properties.Get("extra"); leaked {
		t.Fatal("mutating cloned ChatTool OrderedMap leaked into original")
	}
	chatClone.ChatRequest.Params.WebSearchOptions.Filters.AllowedDomains[0] = "evil.example"
	if chatOrig.ChatRequest.Params.WebSearchOptions.Filters.AllowedDomains[0] != "docs.example.com" {
		t.Fatal("mutating cloned WebSearchOptions leaked into original")
	}
	chatClone.ChatRequest.Params.ExtraParams["nested"].(map[string]any)["k"] = "mutated"
	if chatOrig.ChatRequest.Params.ExtraParams["nested"].(map[string]any)["k"] != "v" {
		t.Fatal("mutating cloned ExtraParams leaked into original")
	}

	var verbatim schemas.ResponsesMessage
	rawItem := `{"type":"tool_search_call","id":"tsc_1","execution":"client","arguments":{"query":"docs"}}`
	if err := json.Unmarshal([]byte(rawItem), &verbatim); err != nil {
		t.Fatalf("unmarshal verbatim ResponsesMessage: %v", err)
	}
	if !verbatim.IsVerbatimItem() {
		t.Fatal("expected unmarshaled tool_search_call to set rawPreserved")
	}
	respOrig := &schemas.BifrostRequest{
		RequestType: schemas.ResponsesRequest,
		ResponsesRequest: &schemas.BifrostResponsesRequest{
			Provider: schemas.OpenAI,
			Model:    "gpt-4o",
			Input:    []schemas.ResponsesMessage{verbatim},
			Params: &schemas.ResponsesParameters{
				ExtraParams: map[string]any{"a": []any{"x"}},
			},
		},
	}
	respClone := cloneBifrostRequest(respOrig)
	if !respClone.ResponsesRequest.Input[0].IsVerbatimItem() {
		t.Fatal("clone lost rawPreserved verbatim bytes on ResponsesMessage")
	}
	origBytes, err := json.Marshal(&respOrig.ResponsesRequest.Input[0])
	if err != nil {
		t.Fatal(err)
	}
	cloneBytes, err := json.Marshal(&respClone.ResponsesRequest.Input[0])
	if err != nil {
		t.Fatal(err)
	}
	if string(origBytes) != string(cloneBytes) {
		t.Fatalf("verbatim round-trip mismatch:\norig:  %s\nclone: %s", origBytes, cloneBytes)
	}
	respClone.ResponsesRequest.Params.ExtraParams["a"].([]any)[0] = "mutated"
	if respOrig.ResponsesRequest.Params.ExtraParams["a"].([]any)[0] != "x" {
		t.Fatal("mutating cloned Responses ExtraParams leaked into original")
	}
}

func slicesEqual(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func TestSurfaceScanningAndNativeRewriting(t *testing.T) {
	t.Parallel()

	t.Run("anthropic_pinning_and_safe_extra_params", func(t *testing.T) {
		t.Parallel()
		p, err := New(Config{
			Enabled:        true,
			Mode:           ModeNativeOnly,
			AllowedDomains: []string{"docs.example.com"},
			AllowWebFetch:  new(true),
		}, loopbackDeps())
		if err != nil {
			t.Fatal(err)
		}
		ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
		req := &schemas.BifrostRequest{
			RequestType: schemas.ResponsesRequest,
			ResponsesRequest: &schemas.BifrostResponsesRequest{
				Provider: schemas.Anthropic,
				Model:    "claude-sonnet-4-5",
				Params: &schemas.ResponsesParameters{
					Tools: []schemas.ResponsesTool{
						{Type: schemas.ResponsesToolTypeWebSearch, ResponsesToolWebSearch: &schemas.ResponsesToolWebSearch{Version: new("web_search_20260209")}},
						{Type: schemas.ResponsesToolTypeWebFetch, ResponsesToolWebFetch: &schemas.ResponsesToolWebFetch{Version: new("web_fetch_20260309"), UseCache: new(true)}},
					},
					ExtraParams: map[string]any{
						"cache_control": map[string]any{"type": "ephemeral"},
						"speed":         "fast",
						"inference_geo": "us",
						"task_budget":   1000,
					},
				},
			},
		}
		out, sc, hookErr := p.PreLLMHook(ctx, req)
		if hookErr != nil || sc != nil {
			t.Fatalf("unexpected short-circuit: sc=%+v err=%v", sc, hookErr)
		}
		tools := out.ResponsesRequest.Params.Tools
		if tools[0].ResponsesToolWebSearch.Version == nil || *tools[0].ResponsesToolWebSearch.Version != anthropicSafeWebSearchType ||
			tools[1].ResponsesToolWebFetch.Version == nil || *tools[1].ResponsesToolWebFetch.Version != anthropicSafeWebFetchType {
			t.Fatalf("Anthropic tool versions not pinned: %+v, %+v", tools[0].ResponsesToolWebSearch.Version, tools[1].ResponsesToolWebFetch.Version)
		}
		if tools[1].UseCache != nil {
			t.Fatal("expected Anthropic web_fetch use_cache stripped")
		}
		if tools[0].ResponsesToolWebSearch.Filters == nil || !slicesEqual(tools[0].ResponsesToolWebSearch.Filters.AllowedDomains, []string{"docs.example.com"}) {
			t.Fatalf("allowed domains not injected into Anthropic web_search: %+v", tools[0].ResponsesToolWebSearch.Filters)
		}
	})

	t.Run("surface_deny_matrix", func(t *testing.T) {
		t.Parallel()
		p, err := New(Config{
			Enabled:        true,
			Mode:           ModeNativeOnly,
			AllowedDomains: []string{"docs.example.com"},
		}, loopbackDeps())
		if err != nil {
			t.Fatal(err)
		}
		cases := []struct {
			name       string
			wantStatus int
			ctx        func() *schemas.BifrostContext
			req        *schemas.BifrostRequest
		}{
			{
				name:       "anthropic_beta_mcp_client_header_denied",
				wantStatus: http.StatusForbidden,
				ctx: func() *schemas.BifrostContext {
					c := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
					c.SetValue(schemas.BifrostContextKeyExtraHeaders, map[string][]string{"anthropic-beta": {"mcp-client-2025-04-04"}})
					return c
				},
				req: &schemas.BifrostRequest{
					RequestType: schemas.ChatCompletionRequest,
					ChatRequest: &schemas.BifrostChatRequest{Provider: schemas.Anthropic, Model: "claude-sonnet-4-5"},
				},
			},
			{
				name:       "duplicate_json_key_in_additional_tools_rejected",
				wantStatus: http.StatusBadRequest,
				ctx: func() *schemas.BifrostContext {
					return schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
				},
				req: &schemas.BifrostRequest{
					RequestType: schemas.ResponsesRequest,
					ResponsesRequest: &schemas.BifrostResponsesRequest{
						Provider: schemas.OpenAI,
						Model:    "gpt-4o",
						Input: []schemas.ResponsesMessage{{
							AdditionalTools: json.RawMessage(`[{"type":"function","type":"web_search","name":"f"}]`),
						}},
					},
				},
			},
			{
				name: "x_search_denied_by_default",
				ctx: func() *schemas.BifrostContext {
					return schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
				},
				req: &schemas.BifrostRequest{
					RequestType: schemas.ResponsesRequest,
					ResponsesRequest: &schemas.BifrostResponsesRequest{
						Provider: schemas.XAI,
						Model:    "grok-3",
						Params:   &schemas.ResponsesParameters{Tools: []schemas.ResponsesTool{{Type: schemas.ResponsesToolType("x_search")}}},
					},
				},
			},
			{
				name: "openrouter_plugins_denied",
				ctx: func() *schemas.BifrostContext {
					return schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
				},
				req: &schemas.BifrostRequest{
					RequestType: schemas.ChatCompletionRequest,
					ChatRequest: &schemas.BifrostChatRequest{
						Provider: schemas.OpenRouter,
						Model:    "openai/gpt-4o",
						Params:   &schemas.ChatParameters{ExtraParams: map[string]any{"plugins": []any{map[string]any{"id": "web"}}}},
					},
				},
			},
			{
				name: "code_interpreter_container_replay_denied",
				ctx: func() *schemas.BifrostContext {
					return schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
				},
				req: &schemas.BifrostRequest{
					RequestType: schemas.ResponsesRequest,
					ResponsesRequest: &schemas.BifrostResponsesRequest{
						Provider: schemas.OpenAI,
						Model:    "gpt-4o",
						Params: &schemas.ResponsesParameters{
							Tools: []schemas.ResponsesTool{{
								Type: schemas.ResponsesToolTypeCodeInterpreter,
								ResponsesToolCodeInterpreter: &schemas.ResponsesToolCodeInterpreter{
									Container: "cntr_123",
								},
							}},
						},
					},
				},
			},
			{
				name: "embedded_additional_tools_web_fetch_denied",
				ctx: func() *schemas.BifrostContext {
					return schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
				},
				req: &schemas.BifrostRequest{
					RequestType: schemas.ResponsesRequest,
					ResponsesRequest: &schemas.BifrostResponsesRequest{
						Provider: schemas.Anthropic,
						Model:    "claude-sonnet-4-5",
						Input: []schemas.ResponsesMessage{{
							AdditionalTools: json.RawMessage(`[{"type":"web_fetch_20250910","name":"web_fetch"}]`),
						}},
					},
				},
			},
			{
				name: "bedrock_nova_web_namespace_detected_and_denied_under_domain_filter",
				ctx: func() *schemas.BifrostContext {
					return schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
				},
				req: &schemas.BifrostRequest{
					RequestType: schemas.ResponsesRequest,
					ResponsesRequest: &schemas.BifrostResponsesRequest{
						Provider: schemas.Bedrock,
						Model:    "amazon.nova-2-lite-v1:0",
						Params: &schemas.ResponsesParameters{
							Tools: []schemas.ResponsesTool{{
								Type:                   schemas.ResponsesToolTypeNamespace,
								Name:                   new("web"),
								ResponsesToolNamespace: &schemas.ResponsesToolNamespace{},
							}},
						},
					},
				},
			},
			{
				name: "gemini_deep_research_fetch_agent_denied_without_web_fetch",
				ctx: func() *schemas.BifrostContext {
					return schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
				},
				req: &schemas.BifrostRequest{
					RequestType: schemas.ResponsesRequest,
					ResponsesRequest: &schemas.BifrostResponsesRequest{
						Provider: schemas.Gemini,
						Model:    "deep-research-pro-preview-12-2025",
					},
				},
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				wantStatus := tc.wantStatus
				if wantStatus == 0 {
					wantStatus = http.StatusForbidden
				}
				_, sc, hookErr := p.PreLLMHook(tc.ctx(), tc.req)
				if hookErr != nil || sc == nil || sc.Error == nil || sc.Error.StatusCode == nil || *sc.Error.StatusCode != wantStatus {
					t.Fatalf("expected %d short-circuit, got sc=%+v err=%v", wantStatus, sc, hookErr)
				}
			})
		}
	})

	t.Run("vertex_alias_and_perplexity_rewrites", func(t *testing.T) {
		t.Parallel()
		p, err := New(Config{
			Enabled:        true,
			Mode:           ModeNativeOnly,
			AllowedDomains: []string{"docs.example.com"},
		}, loopbackDeps())
		if err != nil {
			t.Fatal(err)
		}
		p.SetBridge(testBridge{
			aliases: []websearchbridge.BootAlias{{ModelID: "antigravity-preview-01"}},
		})
		ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
		vertexReq := &schemas.BifrostRequest{
			RequestType: schemas.ResponsesRequest,
			ResponsesRequest: &schemas.BifrostResponsesRequest{
				Provider: schemas.Vertex,
				Model:    "my-team-alias",
			},
		}
		if _, sc, hookErr := p.PreLLMHook(ctx, vertexReq); hookErr != nil || sc == nil || sc.Error == nil {
			t.Fatalf("expected Vertex alias pointing to antigravity-* denied without allow_web_fetch, got sc=%+v err=%v", sc, hookErr)
		}

		// Perplexity native_only with domain allowlist injects search_domain_filter and strips disable_search.
		p2, err := New(Config{
			Enabled:        true,
			Mode:           ModeNativeOnly,
			AllowedDomains: []string{"docs.example.com"},
		}, loopbackDeps())
		if err != nil {
			t.Fatal(err)
		}
		pplxCtx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
		pplxReq := &schemas.BifrostRequest{
			RequestType: schemas.ChatCompletionRequest,
			ChatRequest: &schemas.BifrostChatRequest{
				Provider: schemas.Perplexity,
				Model:    "sonar",
				Params: &schemas.ChatParameters{
					ExtraParams: map[string]any{"disable_search": false},
				},
			},
		}
		out, sc, hookErr := p2.PreLLMHook(pplxCtx, pplxReq)
		if hookErr != nil || sc != nil {
			t.Fatalf("Perplexity native_only unexpected short-circuit: sc=%+v err=%v", sc, hookErr)
		}
		gotDomains, _ := out.ChatRequest.Params.ExtraParams[extraParamSearchDomainFilter].([]string)
		if !slicesEqual(gotDomains, []string{"docs.example.com"}) {
			t.Fatalf("Perplexity search_domain_filter = %#v, want [docs.example.com]", out.ChatRequest.Params.ExtraParams[extraParamSearchDomainFilter])
		}
	})
}

type testBridge struct {
	noopBridge
	aliases []websearchbridge.BootAlias
}

func (b testBridge) BootAliases(*schemas.BifrostContext, schemas.ModelProvider, string) []websearchbridge.BootAlias {
	return b.aliases
}

func (b testBridge) PinReviewedBootAliases(*schemas.BifrostContext, schemas.ModelProvider, string) []websearchbridge.BootAlias {
	return b.aliases
}
