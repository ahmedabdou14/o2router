package edge_test

import (
	"bufio"
	"log/slog"
	"net"
	"strings"
	"testing"

	"github.com/valyala/fasthttp"

	"github.com/ahmedabdou14/o2router/edge"
)

func TestEdge_PreservesVirtualKeyAndStripsOtherBifrostHeaders(t *testing.T) {
	t.Parallel()

	m, err := edge.New(edge.Config{
		Mode:                 edge.ModePassthrough,
		HardenHeaders:        true,
		StripUpstreamHeaders: true,
		StripHeaders:         []string{"x-request-id"},
	}, slog.Default())
	if err != nil {
		t.Fatalf("edge.New: %v", err)
	}

	var gotVK, gotExtra, gotReqID string
	h := m.Wrap(func(ctx *fasthttp.RequestCtx) {
		gotVK = string(ctx.Request.Header.Peek("x-bf-vk"))
		gotExtra = string(ctx.Request.Header.Peek("x-bf-routing-hint"))
		gotReqID = string(ctx.Request.Header.Peek("x-request-id"))
		ctx.SetStatusCode(fasthttp.StatusOK)
	})

	var ctx fasthttp.RequestCtx
	ctx.Request.Header.SetMethod(fasthttp.MethodPost)
	ctx.Request.SetRequestURI("/v1/chat/completions")
	ctx.Request.Header.Set("x-bf-vk", "vk-secret-123")
	ctx.Request.Header.Set("x-bf-routing-hint", "evil")
	ctx.Request.Header.Set("x-request-id", "spoofed")
	h(&ctx)

	if ctx.Response.StatusCode() != fasthttp.StatusOK {
		t.Fatalf("expected 200, got %d", ctx.Response.StatusCode())
	}
	if gotVK != "vk-secret-123" {
		t.Fatalf("expected x-bf-vk preserved, got %q", gotVK)
	}
	if gotExtra != "" || gotReqID != "" {
		t.Fatalf("expected x-bf-routing-hint and x-request-id stripped, got %q / %q", gotExtra, gotReqID)
	}
}

func TestEdge_HeaderHardeningAndCORS(t *testing.T) {
	t.Parallel()

	m, err := edge.New(edge.Config{
		Mode:                   edge.ModePassthrough,
		HardenHeaders:          true,
		RejectTransferEncoding: true,
		RestrictCORS:           true,
		AllowedOrigins:         []string{"https://app.example.com"},
	}, slog.Default())
	if err != nil {
		t.Fatalf("edge.New: %v", err)
	}

	h := m.Wrap(func(ctx *fasthttp.RequestCtx) {
		ctx.Response.Header.Set("Access-Control-Allow-Origin", "http://localhost:3000")
		ctx.Response.Header.Set("Access-Control-Allow-Credentials", "true")
		ctx.SetStatusCode(fasthttp.StatusOK)
	})

	// Unlisted localhost origin must have CORS headers completely removed.
	var ctx fasthttp.RequestCtx
	ctx.Request.Header.SetMethod(fasthttp.MethodGet)
	ctx.Request.SetRequestURI("/v1/models")
	ctx.Request.Header.Set("Origin", "http://localhost:3000")
	h(&ctx)
	if got := string(ctx.Response.Header.Peek("Access-Control-Allow-Origin")); got != "" {
		t.Fatalf("expected localhost CORS stripped, got %q", got)
	}

	// Listed origin keeps ACAO but loses ACAC.
	var ctx2 fasthttp.RequestCtx
	ctx2.Request.Header.SetMethod(fasthttp.MethodGet)
	ctx2.Request.SetRequestURI("/v1/models")
	ctx2.Request.Header.Set("Origin", "https://app.example.com")
	h(&ctx2)
	if got := string(ctx2.Response.Header.Peek("Access-Control-Allow-Credentials")); got != "" {
		t.Fatalf("expected Access-Control-Allow-Credentials stripped, got %q", got)
	}
	if got := string(ctx2.Response.Header.Peek("Access-Control-Allow-Origin")); got == "" {
		t.Fatal("expected listed origin Access-Control-Allow-Origin kept")
	}

	// Repeated Cookie header parsed off the wire must be refused.
	var ctx3 fasthttp.RequestCtx
	wire := "GET /v1/models HTTP/1.1\r\nHost: localhost\r\nCookie: a=1\r\nCookie: b=2\r\n\r\n"
	if err := ctx3.Request.Header.Read(bufio.NewReader(strings.NewReader(wire))); err != nil {
		t.Fatalf("read wire headers: %v", err)
	}
	h(&ctx3)
	if ctx3.Response.StatusCode() != fasthttp.StatusBadRequest {
		t.Fatalf("expected 400 for repeated Cookie header, got %d", ctx3.Response.StatusCode())
	}
}

func TestEdge_TrustedProxyRightToLeftCIDR(t *testing.T) {
	t.Parallel()

	m, err := edge.New(edge.Config{
		TrustedProxies: []string{"10.0.0.0/8"},
		AllowedCIDRs:   []string{"203.0.113.0/24"},
	}, slog.Default())
	if err != nil {
		t.Fatalf("edge.New: %v", err)
	}

	h := m.Wrap(func(ctx *fasthttp.RequestCtx) {
		ctx.SetStatusCode(fasthttp.StatusOK)
	})

	// Spoofed leftmost IP is allowed, real rightmost proxy-appended IP is NOT -> must reject.
	var denied fasthttp.RequestCtx
	denied.Init(&fasthttp.Request{}, &net.TCPAddr{IP: net.ParseIP("10.1.2.3"), Port: 12345}, nil)
	denied.Request.Header.SetMethod(fasthttp.MethodGet)
	denied.Request.SetRequestURI("/v1/models")
	denied.Request.Header.Set("X-Forwarded-For", "203.0.113.10, 198.51.100.99")
	h(&denied)
	if denied.Response.StatusCode() != fasthttp.StatusForbidden {
		t.Fatalf("expected 403 for spoofed leftmost XFF, got %d", denied.Response.StatusCode())
	}

	// Real rightmost IP is in AllowedCIDRs -> must pass.
	var okCtx fasthttp.RequestCtx
	okCtx.Init(&fasthttp.Request{}, &net.TCPAddr{IP: net.ParseIP("10.1.2.3"), Port: 12345}, nil)
	okCtx.Request.Header.SetMethod(fasthttp.MethodGet)
	okCtx.Request.SetRequestURI("/v1/models")
	okCtx.Request.Header.Set("X-Forwarded-For", "198.51.100.99, 203.0.113.42")
	h(&okCtx)
	if okCtx.Response.StatusCode() != fasthttp.StatusOK {
		t.Fatalf("expected 200 for allowed rightmost XFF, got %d", okCtx.Response.StatusCode())
	}
}

func TestEdge_MultiHopXFFAndMCPManagementExclusion(t *testing.T) {
	t.Parallel()

	// Trusted proxy range 10.240.0.0/16 is inside allowed_cidrs 10.0.0.0/8, with two proxies appending.
	m := newSurface(t, edge.Config{
		Mode:             edge.ModeAllowlist,
		AllowedGroups:    []edge.RouteGroup{edge.GroupMCP},
		TrustedProxies:   []string{"10.240.0.0/16"},
		TrustedProxyHops: 2,
		AllowedCIDRs:     []string{"10.0.0.0/8"},
	}, false)
	h := m.Wrap(func(ctx *fasthttp.RequestCtx) { ctx.SetStatusCode(fasthttp.StatusOK) })

	// 1. Multi-hop XFF with an external client behind two trusted hops MUST resolve to 203.0.113.7 -> 403.
	var extCtx fasthttp.RequestCtx
	extCtx.Init(&fasthttp.Request{}, &net.TCPAddr{IP: net.IPv4(10, 240, 0, 2), Port: 1234}, nil)
	extCtx.Request.Header.SetMethod(fasthttp.MethodPost)
	extCtx.Request.SetRequestURI("/mcp")
	extCtx.Request.Header.Set("X-Forwarded-For", "203.0.113.7, 10.240.0.1")
	h(&extCtx)
	if extCtx.Response.StatusCode() != fasthttp.StatusForbidden {
		t.Fatalf("expected 403 for external client behind 2 trusted hops, got %d", extCtx.Response.StatusCode())
	}

	// 2. Trusted proxy sending no XFF MUST fail closed (403) instead of matching the proxy's own 10.240.0.2 address.
	var missingCtx fasthttp.RequestCtx
	missingCtx.Init(&fasthttp.Request{}, &net.TCPAddr{IP: net.IPv4(10, 240, 0, 2), Port: 1234}, nil)
	missingCtx.Request.Header.SetMethod(fasthttp.MethodPost)
	missingCtx.Request.SetRequestURI("/mcp")
	h(&missingCtx)
	if missingCtx.Response.StatusCode() != fasthttp.StatusForbidden {
		t.Fatalf("expected 403 when trusted proxy omits XFF, got %d", missingCtx.Response.StatusCode())
	}

	// 3. Valid internal client behind two trusted hops is allowed on /mcp, while /v1/mcp (management MCP) is rejected with 404.
	var okCtx fasthttp.RequestCtx
	okCtx.Init(&fasthttp.Request{}, &net.TCPAddr{IP: net.IPv4(10, 240, 0, 2), Port: 1234}, nil)
	okCtx.Request.Header.SetMethod(fasthttp.MethodPost)
	okCtx.Request.SetRequestURI("/mcp")
	okCtx.Request.Header.Set("X-Forwarded-For", "10.1.2.3, 10.240.0.1")
	h(&okCtx)
	if okCtx.Response.StatusCode() != fasthttp.StatusOK {
		t.Fatalf("expected 200 for allowed internal client on /mcp, got %d", okCtx.Response.StatusCode())
	}

	var mgmtCtx fasthttp.RequestCtx
	mgmtCtx.Init(&fasthttp.Request{}, &net.TCPAddr{IP: net.IPv4(10, 240, 0, 2), Port: 1234}, nil)
	mgmtCtx.Request.Header.SetMethod(fasthttp.MethodPost)
	mgmtCtx.Request.SetRequestURI("/v1/mcp")
	mgmtCtx.Request.Header.Set("X-Forwarded-For", "10.1.2.3, 10.240.0.1")
	h(&mgmtCtx)
	if mgmtCtx.Response.StatusCode() != fasthttp.StatusNotFound {
		t.Fatalf("expected 404 for management /v1/mcp under GroupMCP, got %d", mgmtCtx.Response.StatusCode())
	}
}
