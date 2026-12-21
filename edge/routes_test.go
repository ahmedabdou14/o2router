package edge_test

import (
	"bufio"
	"log/slog"
	"strings"
	"testing"

	"github.com/valyala/fasthttp"

	"github.com/ahmedabdou14/o2router/edge"
)

// testRoutes is a sample of the templates Bifrost registers, so edge tests stay
// free of Bifrost. gateway/routes_inventory_test.go checks the real list.
var testRoutes = map[string][]string{
	"GET": {
		"/", "/{filepath:*}", "/robots.txt", "/health", "/metrics", "/ws",
		"/api/providers", "/api/o2router/status",
		"/v1/models", "/v1/models/{model:*}", "/v1/responses", "/v1/responses/{response_id}",
		"/v1/files", "/v1/mcp", "/mcp", "/mcp/{slug}",
		"/anthropic/v1/models", "/.well-known/oauth-authorization-server", "/oauth2/authorize",
		"/gateway/claude-code/v1/models", "/openai_passthrough/{path:*}", "/cursor/models",
		"/genai/v1beta/interactions/{interaction_id}",
	},
	"POST": {
		"/api/providers",
		"/v1/chat/completions", "/v1/completions", "/v1/responses", "/v1/responses/compact",
		"/v1/responses/input_tokens", "/v1/embeddings", "/v1/rerank", "/v1/files", "/v1/batches",
		"/v1/audio/speech", "/v1/audio/transcriptions", "/v1/images/generations", "/v1/ocr",
		"/v1/mcp", "/mcp", "/mcp/{slug}",
		"/anthropic/v1/messages", "/anthropic/v1/messages/count_tokens",
		"/anthropic/v1/messages/batches", "/anthropic/v1/messages/{path:*}",
		"/openai/v1/chat/completions", "/openai/v1/files", "/openai/openai/deployments/{deploymentPath:*}",
		"/genai/v1beta/models/{model:*}", "/bedrock/model/{modelId}/converse",
		"/genai/v1beta/interactions", "/genai/v1/projects/{project}/locations/{location}/interactions",
		"/openai_passthrough/{path:*}", "/oauth2/token",
	},
	"DELETE": {"/mcp", "/api/providers"},
}

func newSurface(tb testing.TB, cfg edge.Config, admin bool) *edge.Middleware {
	tb.Helper()
	m, err := edge.NewForSurface(cfg, edge.Surface{Admin: admin, Routes: testRoutes}, slog.Default())
	if err != nil {
		tb.Fatalf("edge.NewForSurface: %v", err)
	}
	return m
}

func statusOf(h fasthttp.RequestHandler, method, uri string) int {
	var ctx fasthttp.RequestCtx
	ctx.Request.Header.SetMethod(method)
	ctx.Request.SetRequestURI(uri)
	h(&ctx)
	return ctx.Response.StatusCode()
}

func ok(ctx *fasthttp.RequestCtx) { ctx.SetStatusCode(fasthttp.StatusOK) }

type route struct{ method, uri string }

func expectStatus(t *testing.T, h fasthttp.RequestHandler, want int, routes ...route) {
	t.Helper()
	for _, r := range routes {
		if got := statusOf(h, r.method, r.uri); got != want {
			t.Errorf("%s %s: got %d, want %d", r.method, r.uri, got, want)
		}
	}
}

func TestSurface_PassthroughServesEveryPublicRoute(t *testing.T) {
	t.Parallel()
	h := newSurface(t, edge.Config{}, false).Wrap(ok)

	expectStatus(t, h, fasthttp.StatusOK,
		route{"GET", "/livez"},
		route{"GET", "/readyz"},
		route{"GET", "/health"},
		route{"POST", "/v1/chat/completions"},
		route{"POST", "/v1/responses"},
		route{"GET", "/v1/responses"},
		route{"GET", "/v1/responses/resp_1"},
		route{"POST", "/v1/files"},
		route{"POST", "/v1/batches"},
		route{"POST", "/v1/audio/speech"},
		route{"POST", "/v1/images/generations"},
		route{"GET", "/v1/models/openai/gpt-4o"},
		route{"POST", "/anthropic/v1/messages"},
		route{"POST", "/anthropic/v1/messages/batches"},
		route{"POST", "/openai/openai/deployments/gpt-4o/chat/completions"},
		route{"POST", "/genai/v1beta/models/imagen-3:predict"},
		route{"POST", "/bedrock/model/arn%3Aaws%3Abedrock%3Aus-east-1%3A1%3Ainference-profile%2Fx/converse"},
		route{"GET", "/openai_passthrough/v1/models"},
		route{"GET", "/mcp"},
		route{"POST", "/mcp"},
		route{"DELETE", "/mcp"},
		route{"POST", "/mcp/server-a"},
		route{"GET", "/.well-known/oauth-authorization-server"},
		route{"GET", "/oauth2/authorize"},
		route{"POST", "/oauth2/token"},
		route{"GET", "/gateway/claude-code/v1/models"},
		route{"GET", "/cursor/models"},
	)

	// Admin, UI, management MCP and unregistered paths are refused whatever the mode.
	expectStatus(t, h, fasthttp.StatusNotFound,
		route{"GET", "/"},
		route{"GET", "/workspace/dashboard"},
		route{"GET", "/robots.txt"},
		route{"GET", "/api/providers"},
		route{"POST", "/api/providers"},
		route{"GET", "/api/o2router/status"},
		route{"GET", "/ws"},
		route{"GET", "/metrics"},
		route{"POST", "/v1/mcp"},
		route{"GET", "/v1/mcp"},
		route{"GET", "/openai/v1/unknown"},
	)
}

func TestSurface_AllowlistGroups(t *testing.T) {
	t.Parallel()
	optIn := []route{
		{"POST", "/v1/files"},
		{"POST", "/v1/batches"},
		{"GET", "/v1/responses/resp_1"},
		{"POST", "/v1/responses/compact"},
		{"GET", "/v1/responses"}, // WebSocket mode
		{"POST", "/v1/ocr"},
		{"POST", "/v1/audio/speech"},
		{"POST", "/v1/images/generations"},
		{"POST", "/openai/v1/files"},
		{"POST", "/anthropic/v1/messages/batches"},
		{"GET", "/openai_passthrough/v1/models"},
		{"POST", "/openai/openai/deployments/dall-e/images/generations"},
		{"POST", "/openai/openai/deployments/x/%69mages/generations"},
		{"POST", "/genai/v1beta/models/imagen-3:predict"},
		{"POST", "/genai/v1beta/models/veo:predictLongRunning"},
		{"POST", "/genai/v1beta/models/imagen:x:predict"},
		{"POST", "/genai/v1beta/interactions"},
		{"GET", "/genai/v1beta/interactions/server-run"},
		{"POST", "/genai/v1/projects/project-id/locations/global/interactions"},
	}
	inference := newSurface(t, edge.Config{Mode: edge.ModeAllowlist, AllowedGroups: []edge.RouteGroup{edge.GroupInference}}, false).Wrap(ok)
	expectStatus(t, inference, fasthttp.StatusNotFound, optIn...)
	expectStatus(t, inference, fasthttp.StatusOK, route{"POST", "/openai/openai/deployments/gpt-4o/chat/completions"})
	if _, got := edge.Classify("POST", "/genai/v1/projects/interactions/locations/global/publishers/google/models/reasoner:generateContent"); got != edge.GroupInference {
		t.Errorf("a project named interactions changed its inference route group: %s", got)
	}

	all := newSurface(t, edge.Config{Mode: edge.ModeAllowlist, AllowedGroups: []edge.RouteGroup{
		edge.GroupInference, edge.GroupStateful, edge.GroupAudio, edge.GroupImages, edge.GroupRealtime, edge.GroupPassthrough,
	}}, false).Wrap(ok)
	expectStatus(t, all, fasthttp.StatusOK, optIn...)
	expectStatus(t, all, fasthttp.StatusNotFound, route{"GET", "/api/providers"}, route{"POST", "/v1/mcp"})
}

func TestSurface_AllowlistModeAndExtraRoutes(t *testing.T) {
	t.Parallel()
	h := newSurface(t, edge.Config{
		Mode:          edge.ModeAllowlist,
		AllowedGroups: []edge.RouteGroup{edge.GroupInference},
		ExtraRoutes:   []string{"GET /v1/files", "POST /mcp/{slug}"},
	}, false).Wrap(ok)

	expectStatus(t, h, fasthttp.StatusOK,
		route{"POST", "/v1/chat/completions"},
		route{"GET", "/v1/files"},
		route{"POST", "/mcp/server-a"},
	)
	expectStatus(t, h, fasthttp.StatusNotFound,
		route{"GET", "/health"},
		route{"POST", "/anthropic/v1/messages"},
		route{"POST", "/v1/files"},
		route{"POST", "/mcp"},
	)

	for _, cfg := range []edge.Config{
		{Mode: edge.ModeAllowlist, ExtraRoutes: []string{"GET /api/o2router/status"}},
		{Mode: edge.ModeAllowlist, ExtraRoutes: []string{"GET /v1/not-registered"}},
		{Mode: edge.ModeAllowlist, ExtraRoutes: []string{"GET /{filepath:*}"}},
		{ExtraRoutes: []string{"GET /v1/files"}},
		{AllowedGroups: []edge.RouteGroup{edge.GroupInference}},
	} {
		if _, err := edge.NewForSurface(cfg, edge.Surface{Routes: testRoutes}, slog.Default()); err == nil {
			t.Errorf("%+v: expected error", cfg)
		}
	}
}

func TestSurface_AdminListener(t *testing.T) {
	t.Parallel()
	h := newSurface(t, edge.Config{}, true).Wrap(ok)
	expectStatus(t, h, fasthttp.StatusOK,
		route{"GET", "/api/providers"},
		route{"POST", "/api/providers"},
		route{"GET", "/api/o2router/status"},
		route{"GET", "/ws"},
		route{"GET", "/metrics"},
		route{"GET", "/health"},
		route{"GET", "/livez"},
		route{"GET", "/readyz"},
	)
	expectStatus(t, h, fasthttp.StatusNotFound,
		route{"POST", "/v1/chat/completions"},
		route{"POST", "/mcp"},
		route{"POST", "/v1/mcp"},
		route{"GET", "/"},
		route{"GET", "/oauth2/authorize"},
	)

	mcp, err := edge.NewForSurface(edge.Config{}, edge.Surface{Admin: true, BifrostMCP: true, Routes: testRoutes}, slog.Default())
	if err != nil {
		t.Fatalf("edge.NewForSurface: %v", err)
	}
	expectStatus(t, mcp.Wrap(ok), fasthttp.StatusOK, route{"POST", "/v1/mcp"})

	for _, cfg := range []edge.Config{
		{Mode: edge.ModeAllowlist},
		{AllowedGroups: []edge.RouteGroup{edge.GroupInference}},
		{ExtraRoutes: []string{"GET /v1/files"}},
	} {
		if _, err := edge.NewForSurface(cfg, edge.Surface{Admin: true, Routes: testRoutes}, slog.Default()); err == nil {
			t.Errorf("admin surface %+v: expected error", cfg)
		}
	}
}

func TestSurface_RawPathBypassesAreRefused(t *testing.T) {
	t.Parallel()
	h := newSurface(t, edge.Config{}, false).Wrap(ok)
	expectStatus(t, h, fasthttp.StatusNotFound,
		route{"GET", "/API/providers"},
		route{"GET", "/%61pi/providers"},
		route{"GET", "/api//providers"},
		route{"POST", "/v1/chat/completions/"},
		route{"POST", "/V1/chat/completions"},
		route{"POST", "/v1/%6dcp"},
		route{"POST", "/bedrock/model//converse"},
		route{"GET", "/mcp//"},
	)
	expectStatus(t, h, fasthttp.StatusBadRequest,
		route{"POST", "/v1%2fmcp"},
		route{"GET", "/v1/models/../../api/providers"},
	)

	var wire fasthttp.RequestCtx
	if err := wire.Request.Header.Read(bufio.NewReader(strings.NewReader("GET //api/providers HTTP/1.1\r\nHost: x\r\n\r\n"))); err != nil {
		t.Fatalf("read wire headers: %v", err)
	}
	h(&wire)
	if wire.Response.StatusCode() != fasthttp.StatusNotFound {
		t.Fatalf("wire GET //api/providers: got %d, want 404", wire.Response.StatusCode())
	}
}

func TestSurface_PreflightMatchesRequestedMethod(t *testing.T) {
	t.Parallel()
	h := newSurface(t, edge.Config{}, false).Wrap(ok)
	preflight := func(uri, method string) int {
		var ctx fasthttp.RequestCtx
		ctx.Request.Header.SetMethod(fasthttp.MethodOptions)
		ctx.Request.SetRequestURI(uri)
		ctx.Request.Header.Set("Access-Control-Request-Method", method)
		h(&ctx)
		return ctx.Response.StatusCode()
	}
	if got := preflight("/v1/chat/completions", "POST"); got != fasthttp.StatusOK {
		t.Errorf("preflight for public route: got %d, want 200", got)
	}
	if got := preflight("/api/providers", "POST"); got != fasthttp.StatusNotFound {
		t.Errorf("preflight for admin route: got %d, want 404", got)
	}
}

func TestSurface_NoTableAllowlistRefusesEverything(t *testing.T) {
	t.Parallel()
	h := newEdge(t, edge.Config{Mode: edge.ModeAllowlist, AllowedGroups: []edge.RouteGroup{edge.GroupInference}}).Wrap(ok)
	expectStatus(t, h, fasthttp.StatusNotFound, route{"POST", "/v1/chat/completions"})
	expectStatus(t, h, fasthttp.StatusOK, route{"GET", "/livez"}, route{"GET", "/readyz"})
}

func TestClassify(t *testing.T) {
	t.Parallel()
	cases := []struct {
		method, path string
		class        edge.Class
		group        edge.RouteGroup
	}{
		{"GET", "/{filepath:*}", edge.ClassNever, ""},
		{"GET", "/api/providers", edge.ClassAdmin, ""},
		{"GET", "/api/o2router/cluster/events", edge.ClassAdmin, ""},
		{"GET", "/health", edge.ClassProbe, edge.GroupHealth},
		{"POST", "/v1/mcp/tool/execute", edge.ClassAdminMCP, ""},
		{"GET", "/robots.txt", edge.ClassNever, ""},
		{"GET", "/ws/x", edge.ClassAdmin, ""},
		{"GET", "/.well-known/jwks.json", edge.ClassPublic, ""},
		{"POST", "/mcp/{slug}", edge.ClassPublic, ""},
		{"POST", "/chatgpt_passthrough/backend-api/codex/responses", edge.ClassPublic, edge.GroupPassthrough},
		{"POST", "/v1/async/responses", edge.ClassPublic, edge.GroupStateful},
		{"GET", "/v1/containers/{container_id}", edge.ClassPublic, edge.GroupStateful},
		{"POST", "/v1/videos", edge.ClassPublic, edge.GroupStateful},
		{"GET", "/v1/realtime", edge.ClassPublic, edge.GroupRealtime},
		{"POST", "/agents/a2a/{name}/rest/{restpath:*}", edge.ClassPublic, edge.GroupAgents},
		{"POST", "/anthropic/v1/complete", edge.ClassPublic, edge.GroupAnthropic},
		{"POST", "/elevenlabs/v1/text-to-speech/{voice_id}", edge.ClassPublic, edge.GroupAudio},
		{"POST", "/v1/decisions", edge.ClassPublic, ""},
		{"GET", "/unknown", edge.ClassPublic, ""},
	}
	for _, c := range cases {
		class, group := edge.Classify(c.method, c.path)
		if class != c.class || group != c.group {
			t.Errorf("Classify(%s %s) = %v %q, want %v %q", c.method, c.path, class, group, c.class, c.group)
		}
	}
}
