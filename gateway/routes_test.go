package gateway_test

import (
	"bufio"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/v2/bifrost-http/lib"
	"github.com/oauth2-proxy/mockoidc"
	"github.com/valyala/fasthttp"

	"github.com/ahmedabdou14/o2router/edge"
	"github.com/ahmedabdou14/o2router/gateway"
	"github.com/ahmedabdou14/o2router/plugins/jwtauth"
	"github.com/ahmedabdou14/o2router/plugins/limits"
	"github.com/ahmedabdou14/o2router/plugins/usage"
	"github.com/ahmedabdou14/o2router/testkit"
)

func TestPublicRoutes(t *testing.T) {
	respond := func(ctx *fasthttp.RequestCtx) { ctx.SetBodyString("custom " + string(ctx.Path())) }
	h := testkit.Start(t, nil, adminOn,
		gateway.WithRoute("GET", "/example", respond),
		gateway.WithRoute("GET", "/hidden", respond),
		gateway.WithRouteOverride("POST", "/v1/chat/completions", respond),
		gateway.WithEdge(edge.Config{
			Mode: edge.ModeAllowlist, AllowedGroups: []edge.RouteGroup{edge.GroupInference},
			ExtraRoutes: []string{"GET /example"}, MaxBody: 4,
		}),
	)
	for method, path := range map[string]string{"GET": "/example", "POST": "/v1/chat/completions"} {
		resp := h.Do(method, path, nil, nil)
		if resp.StatusCode() != 200 || string(resp.Body()) != "custom "+path {
			t.Fatalf("%s %s: %d %s", method, path, resp.StatusCode(), resp.Body())
		}
		if got := h.DoAdmin(method, path, nil, nil).StatusCode(); got != 404 {
			t.Errorf("admin %s %s returned %d", method, path, got)
		}
	}
	if got := h.Do("GET", "/hidden", nil, nil).StatusCode(); got != 404 {
		t.Errorf("unlisted route returned %d", got)
	}
	if got := h.Do("POST", "/v1/chat/completions", nil, []byte("large")).StatusCode(); got != 413 {
		t.Errorf("oversized request returned %d", got)
	}
	if got := h.Do("GET", "/example", map[string]string{"Origin": "https://other.example"}, nil).StatusCode(); got != 403 {
		t.Errorf("foreign origin returned %d", got)
	}
}

type countedLimits struct {
	*limits.Plugin
	posts int
}

func (p *countedLimits) HTTPTransportPostHook(ctx *schemas.BifrostContext, req *schemas.HTTPRequest, resp *schemas.HTTPResponse) error {
	p.posts++
	return p.Plugin.HTTPTransportPostHook(ctx, req, resp)
}

func TestPublicRouteStreamSettlement(t *testing.T) {
	t.Run("completed", func(t *testing.T) { checkStreamSettlement(t, false) })
	t.Run("disconnected", func(t *testing.T) { checkStreamSettlement(t, true) })
}

func checkStreamSettlement(t *testing.T, disconnect bool) {
	t.Helper()
	limiter, err := limits.New(limits.Config{Enabled: true, Rules: []limits.ScopeRule{{Scope: "global", MaxInFlight: 1}}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	meter, err := usage.NewWithSinks(t.Context(), usage.Config{Enabled: true},
		[]usage.NamedSink{{Name: "test", Sink: usage.NewJSONLSink(io.Discard)}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	limit := &countedLimits{Plugin: limiter}
	resume := make(chan struct{})
	done := make(chan struct{})
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			_, _ = io.WriteString(w, `{"data":[{"id":"gpt-4o-mini"}]}`)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, `data: {"model":"gpt-4o-mini","choices":[{"index":0,"delta":{"content":"one"}}]}`+"\n\n")
		w.(http.Flusher).Flush()
		select {
		case <-resume:
		case <-r.Context().Done():
			return
		}
		_, _ = io.WriteString(w, `data: {"model":"gpt-4o-mini","choices":[{"index":0,"delta":{"content":"two"},"finish_reason":"stop"}],"usage":{"total_tokens":3}}`+"\n\ndata: [DONE]\n\n")
	})
	var g *gateway.Gateway
	stream := func(ctx *fasthttp.RequestCtx) {
		req := ctx.UserValue(lib.FastHTTPUserValueBifrostContext).(*schemas.BifrostContext)
		chunks, failure := g.Server().Client.ChatCompletionStreamRequest(req, &schemas.BifrostChatRequest{
			Provider: schemas.OpenAI, Model: "gpt-4o-mini",
			Input: []schemas.ChatMessage{{Role: schemas.ChatMessageRoleUser, Content: &schemas.ChatMessageContent{ContentStr: new("hi")}}},
		})
		if failure != nil {
			t.Fatalf("stream startup: %v", failure)
		}
		if first := <-chunks; first == nil || first.BifrostError != nil {
			t.Fatalf("first chunk: %v", first)
		}
		ctx.SetContentType("text/event-stream")
		ctx.SetBodyStreamWriter(func(w *bufio.Writer) {
			defer close(done)
			for range chunks {
			}
			_, _ = w.WriteString("done")
		})
	}
	lf, uf := limits.Factory(), usage.Factory()
	g = testkit.Start(t, upstream, gateway.WithRoute("POST", "/stream", stream),
		gateway.WithPlugin(limit, lf.Placement, lf.Order), gateway.WithPlugin(meter, uf.Placement, uf.Order)).Gateway
	var ctx fasthttp.RequestCtx
	ctx.Init(&fasthttp.Request{}, nil, nil)
	ctx.Request.Header.SetMethod("POST")
	ctx.Request.SetRequestURI("/stream")
	g.Handler()(&ctx)
	if !ctx.Response.IsBodyStream() {
		close(resume)
		t.Fatalf("expected stream, got %d", ctx.Response.StatusCode())
	}
	if limit.posts != 0 || limit.Status()["in_flight"] != int64(1) || meter.Status()["open_requests"] != 1 {
		t.Errorf("settled during stream: posts=%d, in flight=%v, metered=%v", limit.posts, limit.Status()["in_flight"], meter.Status()["open_requests"])
	}
	if disconnect {
		_ = ctx.Response.CloseBodyStream()
		ctx.Request.Reset()
		close(resume)
	} else {
		close(resume)
		if body := string(ctx.Response.Body()); body != "done" {
			t.Fatalf("body = %q", body)
		}
		ctx.Request.Reset()
	}
	<-done
	if limit.posts != 1 || limit.Status()["in_flight"] != int64(0) || meter.Status()["settled_total"] != int64(1) {
		t.Errorf("after stream: posts=%d, in flight=%v, settled=%v", limit.posts, limit.Status()["in_flight"], meter.Status()["settled_total"])
	}
}

func TestPublicRouteStream(t *testing.T) {
	resume := make(chan struct{})
	var request *schemas.BifrostContext
	h := testkit.Start(t, nil, gateway.WithRouteOverride("POST", "/v1/chat/completions", func(ctx *fasthttp.RequestCtx) {
		request = ctx.UserValue(lib.FastHTTPUserValueBifrostContext).(*schemas.BifrostContext)
		ctx.SetBodyStreamWriter(func(w *bufio.Writer) {
			_, _ = w.WriteString("one")
			_ = w.Flush()
			<-resume
			if request.Err() == nil {
				_, _ = w.WriteString("two")
			}
		})
	}))
	var ctx fasthttp.RequestCtx
	ctx.Init(&fasthttp.Request{}, nil, nil)
	ctx.Request.Header.SetMethod("POST")
	ctx.Request.SetRequestURI("/v1/chat/completions")
	h.Gateway.Handler()(&ctx)
	close(resume)
	if !ctx.Response.IsBodyStream() {
		t.Fatalf("expected stream, got %d", ctx.Response.StatusCode())
	}
	got, err := io.ReadAll(ctx.Response.BodyStream())
	_ = ctx.Response.CloseBodyStream()
	ctx.Request.Reset()
	if err != nil || string(got) != "onetwo" {
		t.Fatalf("stream = %q, %v", got, err)
	}
	if request.Err() == nil {
		t.Fatal("request context survived the end of the stream")
	}
}

func TestPublicRouteAdmission(t *testing.T) {
	calls := 0
	handler := func(ctx *fasthttp.RequestCtx) {
		calls++
		ctx.SetStatusCode(204)
	}
	h := testkit.Prepare(t, nil, gateway.WithRoute("POST", "/echo", handler), gateway.WithRouteOverride("GET", "/v1/models", handler))
	editBifrostConfig(t, h, func(cfg map[string]any) {
		client := cfg["client"].(map[string]any)
		client["enforce_auth_on_inference"] = true
		client["allow_direct_keys"] = true
		client["required_headers"] = []string{"X-Project"}
	})
	if err := h.Gateway.Bootstrap(t.Context()); err != nil {
		t.Fatal(err)
	}
	for method, path := range map[string]string{"POST": "/echo", "GET": "/v1/models"} {
		for _, tc := range []struct {
			headers map[string]string
			want    int
		}{
			{map[string]string{"x-bf-vk": "sk-bf-vk-alpha"}, 400},
			{map[string]string{"X-Project": "test"}, 401},
			{map[string]string{"X-Project": "test", "x-bf-vk": "sk-bf-missing"}, 401},
			{map[string]string{"X-Project": "test", "x-bf-direct-key": "test"}, 401},
			{map[string]string{"X-Project": "test", "x-bf-vk": "sk-bf-vk-alpha"}, 204},
		} {
			if got := h.Do(method, path, tc.headers, nil).StatusCode(); got != tc.want {
				t.Errorf("%s %s returned %d, want %d", method, path, got, tc.want)
			}
		}
	}
	if calls != 2 {
		t.Errorf("handler ran %d times, want two admitted requests", calls)
	}
}

func TestPublicRouteJWT(t *testing.T) {
	idp, err := mockoidc.Run()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = idp.Shutdown() })
	session, err := idp.SessionStore.NewSession("openid", "", mockoidc.DefaultUser(), "", "")
	if err != nil {
		t.Fatal(err)
	}
	token, err := session.IDToken(idp.Config(), idp.Keypair, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	p, err := jwtauth.New(jwtauth.Config{
		RequireAuth: true,
		Issuers:     []jwtauth.IssuerMapping{{Issuer: idp.Issuer(), Audience: idp.ClientID, StaticVK: "sk-bf-vk-alpha"}},
	}, http.DefaultClient, nil)
	if err != nil {
		t.Fatal(err)
	}
	f := jwtauth.Factory()
	h := testkit.Prepare(t, nil, gateway.WithPlugin(p, f.Placement, f.Order),
		gateway.WithRoute("GET", "/example", func(ctx *fasthttp.RequestCtx) { ctx.SetStatusCode(204) }))
	editBifrostConfig(t, h, func(cfg map[string]any) {
		cfg["client"].(map[string]any)["enforce_auth_on_inference"] = true
	})
	if err := h.Gateway.Bootstrap(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := h.Do("GET", "/example", map[string]string{"x-bf-vk": "sk-bf-vk-alpha"}, nil).StatusCode(); got != 401 {
		t.Errorf("virtual key without required JWT returned %d", got)
	}
	if got := h.Do("GET", "/example", map[string]string{"Authorization": "Bearer " + token}, nil).StatusCode(); got != 204 {
		t.Errorf("JWT mapped to a virtual key returned %d", got)
	}
}

func TestPublicRouteValidation(t *testing.T) {
	handler := func(*fasthttp.RequestCtx) {}
	for _, path := range []string{
		"/", "/api/providers", "/ws", "/metrics", "/v1/mcp", "/livez", "/readyz", "/health", "/oauth2/authorize",
		"relative", "/a/../b", "/a//b", "/a%2fb", "/v1/{id}", "/file/*", "/a?b", "/a#b",
	} {
		if _, err := gateway.New(gateway.WithRoute("GET", path, handler)); err == nil {
			t.Errorf("accepted %q", path)
		}
	}
	for _, opts := range [][]gateway.Option{
		{gateway.WithRoute("*", "/example", handler)},
		{gateway.WithRoute("GET", "/example", nil)},
		{gateway.WithRoute("GET", "/example", handler), gateway.WithRouteOverride("GET", "/example", handler)},
	} {
		if _, err := gateway.New(opts...); err == nil {
			t.Error("accepted invalid route options")
		}
	}
	for _, tc := range []struct {
		opt  gateway.Option
		want string
	}{
		{gateway.WithRoute("POST", "/v1/chat/completions", handler), "conflicts"},
		{gateway.WithRoute("GET", "/v1/models/anything", handler), "conflicts"},
		{gateway.WithRouteOverride("GET", "/example", handler), "no literal route"},
		{gateway.WithRouteOverride("POST", "/oauth2/token", handler), "native HTTP inference"},
		{gateway.WithRouteOverride("GET", "/v1/responses", handler), "native HTTP inference"},
	} {
		h := testkit.Prepare(t, nil, tc.opt)
		if err := h.Gateway.Bootstrap(t.Context()); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("bootstrap error %v, want %q", err, tc.want)
		}
	}
}
