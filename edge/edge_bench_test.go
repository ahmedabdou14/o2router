package edge_test

import (
	"io"
	"log/slog"
	"net"
	"testing"

	"github.com/valyala/fasthttp"

	"github.com/ahmedabdou14/o2router/edge"
)

func BenchmarkEdgeWrap_AllowlistPassthroughPath(b *testing.B) {
	mw, err := edge.NewForSurface(edge.Config{
		Mode:                 edge.ModeAllowlist,
		AllowedGroups:        []edge.RouteGroup{edge.GroupHealth, edge.GroupInference},
		HardenHeaders:        true,
		StripUpstreamHeaders: true,
		RestrictCORS:         true,
		AllowedOrigins:       []string{"https://app.example.com"},
		TrustedProxies:       []string{"10.0.0.0/8"},
		AllowedCIDRs:         []string{"0.0.0.0/0"},
	}, edge.Surface{Routes: testRoutes}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		b.Fatalf("edge.New: %v", err)
	}
	handler := mw.Wrap(func(ctx *fasthttp.RequestCtx) {
		ctx.SetStatusCode(fasthttp.StatusOK)
	})

	peer := &net.TCPAddr{IP: net.IPv4(10, 0, 0, 1), Port: 443}
	var ctx fasthttp.RequestCtx
	ctx.Init(&fasthttp.Request{}, peer, nil)
	ctx.Request.Header.SetMethod(fasthttp.MethodPost)
	ctx.Request.SetRequestURI("/v1/chat/completions")
	ctx.Request.Header.Set("Content-Type", "application/json")
	ctx.Request.Header.Set("X-Forwarded-For", "203.0.113.9")
	ctx.Request.Header.Set("x-bf-vk", "vk-bench")
	ctx.Request.Header.Set("Origin", "https://app.example.com")

	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		ctx.Response.Reset()
		handler(&ctx)
	}
}
