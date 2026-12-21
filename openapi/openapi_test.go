// Package openapi_test checks the public OpenAPI contract for route parity,
// schema shape, and public naming rules.
package openapi_test

import (
	_ "embed"
	"io"
	"log/slog"
	"os/exec"
	"slices"
	"strings"
	"testing"

	"github.com/getkin/kin-openapi/openapi3"
	"github.com/valyala/fasthttp"
	"go.yaml.in/yaml/v3"

	"github.com/ahmedabdou14/o2router/edge"
)

//go:embed o2router-public.yaml
var specYAML []byte

// publicRoutes is the only caller-facing surface this contract may document.
var publicRoutes = []string{
	"GET /anthropic/v1/models",
	"GET /health",
	"GET /livez",
	"GET /v1/models",
	"POST /anthropic/v1/messages",
	"POST /anthropic/v1/messages/count_tokens",
	"POST /mcp",
	"POST /v1/audio/speech",
	"POST /v1/audio/transcriptions",
	"POST /v1/chat/completions",
	"POST /v1/completions",
	"POST /v1/embeddings",
	"POST /v1/images/generations",
	"POST /v1/o2router/compact",
	"POST /v1/rerank",
	"POST /v1/responses",
}

var errorStatuses = []string{"400", "401", "403", "404", "413", "429", "503"}

var streamRoutes = map[string]bool{
	"POST /anthropic/v1/messages": true,
	"POST /mcp":                   true,
	"POST /v1/chat/completions":   true,
	"POST /v1/completions":        true,
	"POST /v1/responses":          true,
}

// forbiddenTerms are internal component names and license claims. Matching is a
// case-insensitive substring of the YAML document, so prose must not contain
// these sequences at all.
var forbiddenTerms = []string{
	"bifrost",
	"vllm",
	"sglang",
	"valkey",
	"keycloak",
	"lago",
	"presidio",
	"openobserve",
	"fasthttp",
	"sqlite",
	"apache",
	"open-source",
	"open source",
	"mit",
}

var adminPathMarkers = []string{"/api", "/ws", "/v1/mcp", "/oauth2"}

// TestSpecValid checks the document against OpenAPI 3.1 itself: references
// resolve, schemas are valid JSON Schema 2020-12, and every field is known.
func TestSpecValid(t *testing.T) {
	t.Parallel()

	doc, err := openapi3.NewLoader().LoadFromData(specYAML)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if err := doc.Validate(t.Context()); err != nil {
		t.Fatalf("validate: %v", err)
	}
}

func TestPublicContractShape(t *testing.T) {
	t.Parallel()

	spec := loadSpec(t)
	if got := spec["openapi"]; got != "3.1.0" {
		t.Fatalf("openapi = %#v, want 3.1.0", got)
	}
	info := asMap(t, spec["info"], "info")
	if info["title"] == "" || info["version"] == "" {
		t.Fatalf("info.title and info.version are required, got %#v", info)
	}
	if _, ok := info["license"]; ok {
		t.Fatal("info.license must be omitted")
	}
	if _, ok := spec["paths"].(map[string]any); !ok {
		t.Fatal("paths must be a mapping")
	}
	components := asMap(t, spec["components"], "components")
	for _, key := range []string{"schemas", "responses", "headers", "securitySchemes"} {
		if _, ok := components[key].(map[string]any); !ok {
			t.Fatalf("components.%s must be a mapping", key)
		}
	}
	if _, ok := components["schemas"].(map[string]any)["ErrorResponse"]; !ok {
		t.Fatal("components.schemas.ErrorResponse is required")
	}

	security := asSlice(t, spec["security"], "security")
	if len(security) != 2 {
		t.Fatalf("security = %#v, want bearer or api key", security)
	}
	schemes := asMap(t, components["securitySchemes"], "securitySchemes")
	bearer := asMap(t, schemes["bearerAuth"], "bearerAuth")
	if bearer["type"] != "http" || bearer["scheme"] != "bearer" {
		t.Fatalf("bearerAuth = %#v", bearer)
	}
	apiKey := asMap(t, schemes["apiKeyAuth"], "apiKeyAuth")
	if apiKey["type"] != "apiKey" || apiKey["in"] != "header" || apiKey["name"] != "x-api-key" {
		t.Fatalf("apiKeyAuth = %#v", apiKey)
	}

	headers := asMap(t, components["headers"], "headers")
	for _, name := range []string{"PIIMasked", "GuardrailFlag", "RetryAfter"} {
		if _, ok := headers[name].(map[string]any); !ok {
			t.Fatalf("components.headers.%s is required", name)
		}
	}
	responses := asMap(t, components["responses"], "responses")
	for _, name := range []string{
		"BadRequest", "Unauthorized", "Forbidden", "NotFound",
		"PayloadTooLarge", "TooManyRequests", "ServiceUnavailable",
	} {
		resp := asMap(t, responses[name], "responses."+name)
		content := asMap(t, resp["content"], "responses."+name+".content")
		if _, ok := content["application/json"]; !ok {
			t.Fatalf("responses.%s must use application/json", name)
		}
	}
	tooMany := asMap(t, responses["TooManyRequests"], "TooManyRequests")
	unavailable := asMap(t, responses["ServiceUnavailable"], "ServiceUnavailable")
	for _, resp := range []map[string]any{tooMany, unavailable} {
		hdrs := asMap(t, resp["headers"], "retry headers")
		if _, ok := hdrs["Retry-After"]; !ok {
			t.Fatalf("429 and 503 must document Retry-After, got %#v", hdrs)
		}
	}

	ops := operations(t, spec)
	got := make(map[string]operation, len(ops))
	for _, op := range ops {
		key := op.method + " " + op.path
		if _, dup := got[key]; dup {
			t.Fatalf("duplicate operation %s", key)
		}
		got[key] = op
	}
	want := make(map[string]bool, len(publicRoutes))
	for _, route := range publicRoutes {
		want[route] = true
	}
	var missing, extra []string
	for route := range want {
		if _, ok := got[route]; !ok {
			missing = append(missing, route)
		}
	}
	for route := range got {
		if !want[route] {
			extra = append(extra, route)
		}
	}
	slices.Sort(missing)
	slices.Sort(extra)
	if len(missing) > 0 || len(extra) > 0 {
		t.Fatalf("route set mismatch\nmissing: %v\nextra: %v", missing, extra)
	}

	for _, op := range ops {
		key := op.method + " " + op.path
		resps := asMap(t, op.body["responses"], key+" responses")
		switch key {
		case "GET /livez":
			if _, ok := resps["200"]; !ok || len(resps) != 1 {
				t.Fatalf("%s responses = %#v", key, resps)
			}
			content := asMap(t, asMap(t, resps["200"], "livez 200")["content"], "livez content")
			if _, ok := content["text/plain"]; !ok {
				t.Fatalf("GET /livez must return text/plain, got %#v", content)
			}
		case "GET /health":
			if _, ok := resps["200"]; !ok {
				t.Fatal("GET /health missing 200")
			}
			if _, ok := resps["503"]; !ok {
				t.Fatal("GET /health missing 503")
			}
			content := asMap(t, asMap(t, resps["200"], "health 200")["content"], "health content")
			if _, ok := content["application/json"]; !ok {
				t.Fatalf("GET /health must return application/json, got %#v", content)
			}
		default:
			for _, status := range errorStatuses {
				if _, ok := resps[status]; !ok {
					t.Errorf("%s missing status %s", key, status)
				}
			}
			okResp := asMap(t, resps["200"], key+" 200")
			content := asMap(t, okResp["content"], key+" content")
			if _, ok := content["application/json"]; !ok && key != "POST /v1/audio/speech" {
				t.Errorf("%s missing application/json", key)
			}
			if streamRoutes[key] {
				if _, ok := content["text/event-stream"]; !ok {
					t.Errorf("%s missing text/event-stream", key)
				}
			}
			if key == "POST /v1/audio/speech" {
				if _, ok := content["audio/mpeg"]; !ok {
					t.Errorf("%s missing audio/mpeg", key)
				}
			}
		}
		switch op.path {
		case "/v1/audio/speech", "/v1/audio/transcriptions":
			if op.body["x-o2router-route-group"] != "audio" {
				t.Errorf("%s route group = %#v, want audio", key, op.body["x-o2router-route-group"])
			}
		case "/v1/images/generations":
			if op.body["x-o2router-route-group"] != "images" {
				t.Errorf("%s route group = %#v, want images", key, op.body["x-o2router-route-group"])
			}
		}
	}

	chat := got["POST /v1/chat/completions"]
	chat200 := asMap(t, asMap(t, chat.body["responses"], "chat responses")["200"], "chat 200")
	chatHeaders := asMap(t, chat200["headers"], "chat headers")
	for _, name := range []string{"x-o2router-pii-masked", "x-o2router-guardrail-flag"} {
		if _, ok := chatHeaders[name]; !ok {
			t.Errorf("chat completion missing header %s", name)
		}
	}

	for _, key := range []string{"GET /livez", "GET /health"} {
		sec, ok := got[key].body["security"].([]any)
		if !ok || len(sec) != 0 {
			t.Errorf("%s security = %#v, want an empty list", key, got[key].body["security"])
		}
	}
}

func TestRouteParityWithEdge(t *testing.T) {
	t.Parallel()

	spec := loadSpec(t)
	ops := operations(t, spec)
	// The documented operations stand in for Bifrost's route list, so this checks
	// that edge classifies each one as public in an enabled group. The test in
	// gateway/routes_inventory_test.go checks the real list.
	routes := map[string][]string{}
	for _, op := range ops {
		routes[op.method] = append(routes[op.method], op.path)
	}

	// GroupHealth admits GET /health. GET /livez is served for every mode
	// before the route table runs.
	mw, err := edge.NewForSurface(edge.Config{
		Mode: edge.ModeAllowlist,
		AllowedGroups: []edge.RouteGroup{
			edge.GroupHealth,
			edge.GroupInference,
			edge.GroupAnthropic,
			edge.GroupAudio,
			edge.GroupImages,
			edge.GroupMCP,
		},
	}, edge.Surface{Routes: routes}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatalf("edge.NewForSurface: %v", err)
	}
	handler := mw.Wrap(func(ctx *fasthttp.RequestCtx) {
		ctx.SetStatusCode(fasthttp.StatusOK)
	})

	for _, op := range ops {
		key := op.method + " " + op.path
		var ctx fasthttp.RequestCtx
		ctx.Request.Header.SetMethod(op.method)
		ctx.Request.SetRequestURI(op.path)
		handler(&ctx)
		if ctx.Response.StatusCode() != fasthttp.StatusOK {
			t.Errorf("%s: edge status %d body %s", key, ctx.Response.StatusCode(), ctx.Response.Body())
		}
	}
}

func TestForbiddenNamesAndAdminPaths(t *testing.T) {
	t.Parallel()

	lower := strings.ToLower(string(specYAML))
	for _, term := range forbiddenTerms {
		if i := strings.Index(lower, term); i >= 0 {
			start := max(0, i-40)
			end := min(len(lower), i+len(term)+40)
			t.Errorf("forbidden term %q near %q", term, lower[start:end])
		}
	}
	for _, marker := range adminPathMarkers {
		if i := strings.Index(lower, marker); i >= 0 {
			start := max(0, i-40)
			end := min(len(lower), i+len(marker)+40)
			t.Errorf("admin path %q near %q", marker, lower[start:end])
		}
	}
	if strings.ContainsRune(string(specYAML), '\u2014') || strings.ContainsRune(string(specYAML), '\u2013') {
		t.Error("spec contains an em dash or en dash")
	}

	spec := loadSpec(t)
	for _, op := range operations(t, spec) {
		for _, marker := range adminPathMarkers {
			if op.path == marker || strings.HasPrefix(op.path, marker+"/") {
				t.Errorf("documented admin path %s %s", op.method, op.path)
			}
		}
	}
}

func TestOpenAPIImportsNoBifrost(t *testing.T) {
	t.Parallel()

	cmd := exec.CommandContext(t.Context(), "go", "list", "-f", "{{.ImportPath}}", "-deps", "-test", ".")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("go list: %v\n%s", err, out)
	}
	for line := range strings.SplitSeq(strings.TrimSpace(string(out)), "\n") {
		if line == "github.com/maximhq/bifrost" || strings.HasPrefix(line, "github.com/maximhq/bifrost/") {
			t.Errorf("openapi package graph imports %s", line)
		}
	}
}

type operation struct {
	method string
	path   string
	body   map[string]any
}

func loadSpec(t *testing.T) map[string]any {
	t.Helper()
	var spec map[string]any
	if err := yaml.Unmarshal(specYAML, &spec); err != nil {
		t.Fatalf("parse openapi yaml: %v", err)
	}
	return spec
}

func operations(t *testing.T, spec map[string]any) []operation {
	t.Helper()
	paths := asMap(t, spec["paths"], "paths")
	methods := map[string]bool{
		"get": true, "put": true, "post": true, "delete": true,
		"options": true, "head": true, "patch": true, "trace": true,
	}
	pathFields := map[string]bool{
		"$ref": true, "summary": true, "description": true, "servers": true, "parameters": true,
	}
	var ops []operation
	for path, raw := range paths {
		if strings.Contains(path, "{") {
			t.Fatalf("templated path %s is not a public route", path)
		}
		item := asMap(t, raw, path)
		for key, body := range item {
			switch {
			case methods[key]:
				ops = append(ops, operation{
					method: strings.ToUpper(key),
					path:   path,
					body:   asMap(t, body, path+" "+key),
				})
			case pathFields[key] || strings.HasPrefix(key, "x-"):
			default:
				t.Fatalf("%s has unknown path field %q", path, key)
			}
		}
	}
	slices.SortFunc(ops, func(a, b operation) int {
		return strings.Compare(a.method+" "+a.path, b.method+" "+b.path)
	})
	return ops
}

func asMap(t *testing.T, v any, what string) map[string]any {
	t.Helper()
	m, ok := v.(map[string]any)
	if !ok {
		t.Fatalf("%s: expected mapping, got %T", what, v)
	}
	return m
}

func asSlice(t *testing.T, v any, what string) []any {
	t.Helper()
	s, ok := v.([]any)
	if !ok {
		t.Fatalf("%s: expected sequence, got %T", what, v)
	}
	return s
}
