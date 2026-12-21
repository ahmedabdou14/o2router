package edge_test

import (
	"bufio"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/valyala/fasthttp"
	"github.com/valyala/fasthttp/fasthttputil"

	"github.com/ahmedabdou14/o2router/edge"
	"github.com/ahmedabdou14/o2router/internal/clientip"
)

func newEdge(t *testing.T, cfg edge.Config) *edge.Middleware {
	t.Helper()
	m, err := edge.New(cfg, slog.Default())
	if err != nil {
		t.Fatalf("edge.New: %v", err)
	}
	return m
}

func requestFrom(peer, method, uri string, xff ...string) *fasthttp.RequestCtx {
	var ctx fasthttp.RequestCtx
	ctx.Init(&fasthttp.Request{}, &net.TCPAddr{IP: net.ParseIP(peer), Port: 40000}, nil)
	ctx.Request.Header.SetMethod(method)
	ctx.Request.SetRequestURI(uri)
	for _, v := range xff {
		ctx.Request.Header.Add(fasthttp.HeaderXForwardedFor, v)
	}
	return &ctx
}

func TestEdge_FixedHopClientIP(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name   string
		hops   int
		peer   string
		xff    []string
		want   string
		wantOK bool
	}{
		{name: "untrusted peer ignores XFF", peer: "198.51.100.2", xff: []string{"10.20.0.9"}, want: "198.51.100.2", wantOK: true},
		{name: "one hop reads rightmost", peer: "10.0.0.5", xff: []string{"10.20.0.9, 203.0.113.7"}, want: "203.0.113.7", wantOK: true},
		// A client inside the overlapping trusted range is not skipped as a proxy.
		{name: "overlapping client not skipped", peer: "10.0.0.5", xff: []string{"10.20.0.9, 10.99.0.4"}, want: "10.99.0.4", wantOK: true},
		{name: "two hops", hops: 2, peer: "10.0.0.5", xff: []string{"10.20.0.9, 203.0.113.7, 10.0.0.4"}, want: "203.0.113.7", wantOK: true},
		{name: "hops span header lines", hops: 2, peer: "10.0.0.5", xff: []string{"198.51.100.1", "203.0.113.7"}, want: "198.51.100.1", wantOK: true},
		{name: "last line wins for one hop", peer: "10.0.0.5", xff: []string{"198.51.100.1", "203.0.113.7"}, want: "203.0.113.7", wantOK: true},
		{name: "too few entries fail closed", hops: 2, peer: "10.0.0.5", xff: []string{"203.0.113.7"}},
		{name: "missing XFF fails closed", peer: "10.0.0.5"},
		{name: "garbage entry fails closed", peer: "10.0.0.5", xff: []string{"203.0.113.7, not-an-ip"}},
		{name: "address with port", peer: "10.0.0.5", xff: []string{"[2001:db8::1]:443"}, want: "2001:db8::1", wantOK: true},
		{name: "mapped peer and entry unmapped", peer: "::ffff:10.0.0.5", xff: []string{"::ffff:203.0.113.7"}, want: "203.0.113.7", wantOK: true},
		{name: "mapped untrusted peer unmapped", peer: "::ffff:198.51.100.2", want: "198.51.100.2", wantOK: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			m := newEdge(t, edge.Config{TrustedProxies: []string{"10.0.0.0/8"}, TrustedProxyHops: tc.hops})
			got, ok := m.ClientIP(requestFrom(tc.peer, fasthttp.MethodGet, "/v1/models", tc.xff...))
			if ok != tc.wantOK {
				t.Fatalf("ok = %v, want %v (addr %v)", ok, tc.wantOK, got)
			}
			if tc.wantOK && got != netip.MustParseAddr(tc.want) {
				t.Fatalf("ClientIP = %v, want %s", got, tc.want)
			}
			if tc.wantOK && !got.Is6() && !got.Is4() {
				t.Fatalf("ClientIP %v is neither IPv4 nor IPv6", got)
			}
			if tc.wantOK && got.Is4In6() {
				t.Fatalf("ClientIP %v must be unmapped", got)
			}
		})
	}
}

func TestEdge_OverlappingCIDRSpoofRefused(t *testing.T) {
	t.Parallel()

	// A government network reusing the cluster's 10.0.0.0/8 range must not be able to
	// claim an allowed address by writing it leftmost in X-Forwarded-For.
	m := newEdge(t, edge.Config{TrustedProxies: []string{"10.0.0.0/8"}, AllowedCIDRs: []string{"10.20.0.0/16"}})
	h := m.Wrap(func(ctx *fasthttp.RequestCtx) { ctx.SetStatusCode(fasthttp.StatusOK) })

	spoof := requestFrom("10.0.0.5", fasthttp.MethodGet, "/v1/models", "10.20.0.9, 10.99.0.4")
	h(spoof)
	if spoof.Response.StatusCode() != fasthttp.StatusForbidden {
		t.Fatalf("expected 403 for spoofed leftmost XFF from overlapping range, got %d", spoof.Response.StatusCode())
	}

	allowed := requestFrom("10.0.0.5", fasthttp.MethodGet, "/v1/models", "10.99.0.4, 10.20.0.9")
	h(allowed)
	if allowed.Response.StatusCode() != fasthttp.StatusOK {
		t.Fatalf("expected 200 for allowed client, got %d", allowed.Response.StatusCode())
	}
}

func TestEdge_ConfigValidation(t *testing.T) {
	t.Parallel()

	bad := map[string]edge.Config{
		"negative hops":        {TrustedProxies: []string{"10.0.0.0/8"}, TrustedProxyHops: -1},
		"negative header size": {MaxHeaderBytes: -1},
		"hops without proxies": {TrustedProxyHops: 2},
		"catch-all proxy":      {TrustedProxies: []string{"0.0.0.0/0"}},
		"host bits set":        {TrustedProxies: []string{"10.1.2.3/8"}},
		"mapped proxy range":   {TrustedProxies: []string{"::ffff:10.0.0.0/104"}},
		"mapped allowed range": {AllowedCIDRs: []string{"::ffff:10.0.0.0/104"}},
		"unknown group":        {Mode: edge.ModeAllowlist, AllowedGroups: []edge.RouteGroup{"inferense"}},
		"removed admin group":  {Mode: edge.ModeAllowlist, AllowedGroups: []edge.RouteGroup{"admin"}},
		"removed ui group":     {Mode: edge.ModeAllowlist, AllowedGroups: []edge.RouteGroup{"ui"}},
		"bad extra route":      {Mode: edge.ModeAllowlist, ExtraRoutes: []string{"/v1/files"}},
	}
	for name, cfg := range bad {
		if _, err := edge.New(cfg, slog.Default()); err == nil {
			t.Errorf("%s: expected config error", name)
		}
	}
}

func TestEdge_ClientIPSeam(t *testing.T) {
	t.Parallel()

	type seen struct {
		userValue        any
		xff, realIP, hdr string
	}
	run := func(t *testing.T, cfg edge.Config, ctx *fasthttp.RequestCtx) seen {
		t.Helper()
		var got seen
		h := newEdge(t, cfg).Wrap(func(ctx *fasthttp.RequestCtx) {
			got = seen{
				userValue: ctx.UserValue(clientip.Key),
				xff:       string(ctx.Request.Header.Peek(fasthttp.HeaderXForwardedFor)),
				realIP:    string(ctx.Request.Header.Peek("X-Real-IP")),
				hdr:       string(ctx.Request.Header.Peek(clientip.Header)),
			}
		})
		ctx.Request.Header.Set("x-o2router-client-ip", "192.0.2.66")
		ctx.Request.Header.Set("X-Real-IP", "192.0.2.77")
		h(ctx)
		return got
	}
	want := netip.MustParseAddr("203.0.113.7")
	trusted := edge.Config{TrustedProxies: []string{"10.0.0.0/8"}}

	t.Run("consumer disabled never emits", func(t *testing.T) {
		t.Parallel()
		got := run(t, trusted, requestFrom("10.0.0.5", fasthttp.MethodPost, "/openai_passthrough/v1/files", "192.0.2.1, 203.0.113.7"))
		if got.hdr != "" {
			t.Fatalf("X-O2Router-Client-IP must not reach Bifrost without a consumer, got %q", got.hdr)
		}
		if got.userValue != want {
			t.Fatalf("user value = %v, want %v", got.userValue, want)
		}
		if got.xff != "203.0.113.7" || got.realIP != "" {
			t.Fatalf("XFF/X-Real-IP = %q/%q, want single resolved IP and no X-Real-IP", got.xff, got.realIP)
		}
	})

	t.Run("consumer enabled emits resolved IP", func(t *testing.T) {
		t.Parallel()
		cfg := trusted
		cfg.EmitClientIPHeader = true
		got := run(t, cfg, requestFrom("::ffff:10.0.0.5", fasthttp.MethodPost, "/v1/chat/completions", "::ffff:203.0.113.7"))
		if got.hdr != "203.0.113.7" {
			t.Fatalf("X-O2Router-Client-IP = %q, want 203.0.113.7", got.hdr)
		}
	})

	t.Run("unresolved IP strips forwarding headers", func(t *testing.T) {
		t.Parallel()
		cfg := trusted
		cfg.EmitClientIPHeader = true
		got := run(t, cfg, requestFrom("10.0.0.5", fasthttp.MethodPost, "/v1/chat/completions"))
		if got.hdr != "" || got.xff != "" || got.realIP != "" || got.userValue != nil {
			t.Fatalf("unresolved request leaked client IP state: %+v", got)
		}
	})

	t.Run("no trusted proxies leaves XFF but strips inbound header", func(t *testing.T) {
		t.Parallel()
		got := run(t, edge.Config{}, requestFrom("198.51.100.2", fasthttp.MethodPost, "/v1/chat/completions", "192.0.2.1"))
		if got.hdr != "" {
			t.Fatalf("inbound X-O2Router-Client-IP must be stripped, got %q", got.hdr)
		}
		if got.xff != "192.0.2.1" || got.realIP != "192.0.2.77" {
			t.Fatalf("XFF/X-Real-IP changed without trusted proxies: %q/%q", got.xff, got.realIP)
		}
		if got.userValue != netip.MustParseAddr("198.51.100.2") {
			t.Fatalf("user value = %v, want peer", got.userValue)
		}
	})
}

// Bifrost reads x-bf-forwarded-proto, then X-Forwarded-Proto, for HSTS, cookie
// Secure and public URLs, and passthrough forwards the rest to providers.
func TestEdge_ForwardedHeadersOnlyFromTrustedProxies(t *testing.T) {
	t.Parallel()

	forwarded := []string{"X-Forwarded-Proto", "X-Forwarded-Host", "X-Forwarded-Port", "Forwarded", "x-bf-forwarded-proto"}
	seen := func(cfg edge.Config, peer string) map[string]string {
		got := map[string]string{}
		h := newEdge(t, cfg).Wrap(func(ctx *fasthttp.RequestCtx) {
			for _, name := range forwarded {
				got[name] = string(ctx.Request.Header.Peek(name))
			}
		})
		ctx := requestFrom(peer, fasthttp.MethodGet, "/v1/models", "203.0.113.7")
		for _, name := range forwarded {
			ctx.Request.Header.Set(name, "https")
		}
		h(ctx)
		return got
	}
	trusted := edge.Config{TrustedProxies: []string{"10.0.0.0/8"}}
	for name, v := range seen(trusted, "198.51.100.2") {
		if v != "" {
			t.Errorf("untrusted peer: %s reached the handler", name)
		}
	}
	for _, c := range []struct {
		cfg  edge.Config
		peer string
	}{{trusted, "10.0.0.5"}, {edge.Config{}, "198.51.100.2"}} {
		for name, v := range seen(c.cfg, c.peer) {
			if v != "https" {
				t.Errorf("peer %s, trusted_proxies %v: %s was dropped", c.peer, c.cfg.TrustedProxies, name)
			}
		}
	}
}

func TestEdge_PathValidation(t *testing.T) {
	t.Parallel()

	h := newEdge(t, edge.Config{}).Wrap(func(ctx *fasthttp.RequestCtx) { ctx.SetStatusCode(fasthttp.StatusOK) })

	accepted := []string{
		"/v1/models",
		"/v1/chat/completions",
		// Bedrock SDKs send ARN slashes as %2F inside {modelId}.
		"/bedrock/model/arn%3Aaws%3Abedrock%3Aus-east-1%3A123456789012%3Ainference-profile%2Fus.anthropic.claude/converse",
		"/bedrock/model/arn:aws:bedrock:us-east-1::foundation-model%2Fanthropic.claude/invoke",
		"/bedrock/model-invocation-job/arn%3Aaws%3Abedrock%3Aus-east-1%3A1%3Amodel-invocation-job%2Fabc",
		"/%61pi/providers",
		"/workspace/..foo",
	}
	for _, uri := range accepted {
		ctx := requestFrom("198.51.100.2", fasthttp.MethodPost, uri)
		h(ctx)
		if ctx.Response.StatusCode() != fasthttp.StatusOK {
			t.Errorf("POST %s: expected 200, got %d", uri, ctx.Response.StatusCode())
		}
	}

	rejected := []string{
		"/v1%2Fchat/completions",
		"/v1%2fchat/completions",
		"/v1/chat%2Fcompletions",
		"/%2Fv1/models",
		"/api%2Fproviders",
		"/v1/./models",
		"/v1/../api/providers",
		"/v1/%2e%2e/api/providers",
		"/v1/%2E/models",
		"/workspace/../api/providers",
		"/v1/models%5C..",
		"/v1/models%5cx",
		"/v1/models%00",
		"/v1/models%0a",
		"/v1/models%zz",
		// An encoded slash may only separate real names.
		"/openai/openai/deployments/d/files%2F..%2Fimages%2Fgenerations",
		"/bedrock/model/a%2F%2Fb/converse",
		"/bedrock/model/a%2F/converse",
	}
	for _, uri := range rejected {
		ctx := requestFrom("198.51.100.2", fasthttp.MethodPost, uri)
		h(ctx)
		if ctx.Response.StatusCode() != fasthttp.StatusBadRequest {
			t.Errorf("POST %s: expected 400, got %d", uri, ctx.Response.StatusCode())
		}
	}

	// Raw backslash and control bytes parsed off the wire.
	for _, target := range []string{"/v1\\models", "/v1/models\x01"} {
		var ctx fasthttp.RequestCtx
		wire := "GET " + target + " HTTP/1.1\r\nHost: localhost\r\n\r\n"
		if err := ctx.Request.Header.Read(bufio.NewReader(strings.NewReader(wire))); err != nil {
			continue // fasthttp refusing the request line is also a rejection
		}
		h(&ctx)
		if ctx.Response.StatusCode() != fasthttp.StatusBadRequest {
			t.Errorf("wire GET %q: expected 400, got %d", target, ctx.Response.StatusCode())
		}
	}
}

func TestEdge_KeepsTraceHeadersDropsRequestID(t *testing.T) {
	t.Parallel()

	inbound := map[string]string{
		"traceparent":  "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
		"tracestate":   "vendor=caller",
		"baggage":      "tenant=other",
		"x-request-id": "chosen-by-caller",
	}
	got := map[string]string{}
	h := newEdge(t, edge.Config{}).Wrap(func(ctx *fasthttp.RequestCtx) {
		for name := range inbound {
			got[name] = string(ctx.Request.Header.Peek(name))
		}
	})
	ctx := requestFrom("198.51.100.2", fasthttp.MethodPost, "/v1/chat/completions")
	for name, v := range inbound {
		ctx.Request.Header.Set(name, v)
	}
	h(ctx)
	for _, name := range []string{"traceparent", "tracestate", "baggage"} {
		if got[name] != inbound[name] {
			t.Errorf("%s = %q, want %q", name, got[name], inbound[name])
		}
	}
	if got["x-request-id"] != "" {
		t.Errorf("x-request-id must be stripped, got %q", got["x-request-id"])
	}
}

func TestEdge_AudioImagesOptInGroups(t *testing.T) {
	t.Parallel()

	status := func(groups []edge.RouteGroup, method, uri string) int {
		h := newSurface(t, edge.Config{Mode: edge.ModeAllowlist, AllowedGroups: groups}, false).
			Wrap(func(ctx *fasthttp.RequestCtx) { ctx.SetStatusCode(fasthttp.StatusOK) })
		ctx := requestFrom("198.51.100.2", method, uri)
		h(ctx)
		return ctx.Response.StatusCode()
	}

	unmetered := []string{"/v1/audio/speech", "/v1/audio/transcriptions", "/v1/images/generations"}
	for _, uri := range unmetered {
		if got := status([]edge.RouteGroup{edge.GroupInference}, fasthttp.MethodPost, uri); got != fasthttp.StatusNotFound {
			t.Errorf("inference group must not expose %s, got %d", uri, got)
		}
	}
	for _, uri := range unmetered[:2] {
		if got := status([]edge.RouteGroup{edge.GroupAudio}, fasthttp.MethodPost, uri); got != fasthttp.StatusOK {
			t.Errorf("audio group must expose %s, got %d", uri, got)
		}
	}
	if got := status([]edge.RouteGroup{edge.GroupImages}, fasthttp.MethodPost, unmetered[2]); got != fasthttp.StatusOK {
		t.Errorf("images group must expose %s, got %d", unmetered[2], got)
	}
	if got := status([]edge.RouteGroup{edge.GroupAudio}, fasthttp.MethodPost, unmetered[2]); got != fasthttp.StatusNotFound {
		t.Errorf("audio group must not expose images, got %d", got)
	}

	// /v1/mcp and /gateway/* stay off every public group.
	all := []edge.RouteGroup{edge.GroupInference, edge.GroupAudio, edge.GroupImages}
	for _, tc := range []struct{ method, uri string }{
		{fasthttp.MethodPost, "/v1/mcp"},
		{fasthttp.MethodGet, "/v1/mcp"},
		{fasthttp.MethodGet, "/gateway"},
		{fasthttp.MethodGet, "/gateway/v1/models"},
	} {
		if got := status(all, tc.method, tc.uri); got != fasthttp.StatusNotFound {
			t.Errorf("%s %s: expected 404, got %d", tc.method, tc.uri, got)
		}
	}
}

func TestEdge_RefusalClosesConnection(t *testing.T) {
	t.Parallel()

	m := newSurface(t, edge.Config{Mode: edge.ModeAllowlist, AllowedGroups: []edge.RouteGroup{edge.GroupHealth}}, false)
	h := m.Wrap(func(ctx *fasthttp.RequestCtx) { ctx.SetStatusCode(fasthttp.StatusOK) })

	refused := requestFrom("198.51.100.2", fasthttp.MethodPost, "/v1/chat/completions")
	h(refused)
	if refused.Response.StatusCode() != fasthttp.StatusNotFound || !refused.Response.ConnectionClose() {
		t.Fatalf("refusal: status %d, Connection: close %v", refused.Response.StatusCode(), refused.Response.ConnectionClose())
	}

	served := requestFrom("198.51.100.2", fasthttp.MethodGet, "/health")
	h(served)
	if served.Response.ConnectionClose() {
		t.Fatal("served request must keep the connection open")
	}
}

func TestEdge_RefusalDrainsStreamedBodyOverWire(t *testing.T) {
	t.Parallel()

	served := make(chan string, 4)
	s := &fasthttp.Server{Handler: func(ctx *fasthttp.RequestCtx) {
		served <- string(ctx.Path())
		ctx.SetStatusCode(fasthttp.StatusOK)
	}}
	if _, err := edge.Install(s, edge.Config{
		Mode:          edge.ModeAllowlist,
		AllowedGroups: []edge.RouteGroup{edge.GroupInference},
		MaxBody:       1 << 20,
	}, slog.Default()); err != nil {
		t.Fatalf("edge.Install: %v", err)
	}
	ln := fasthttputil.NewInmemoryListener()
	go func() { _ = s.Serve(ln) }()
	t.Cleanup(func() { _ = s.Shutdown() })

	conn, err := ln.Dial()
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

	// A refused route with a body, then a pipelined request smuggled where the body ends.
	body := strings.Repeat("x", 64<<10)
	wire := "POST /v1/hidden HTTP/1.1\r\nHost: gw\r\nContent-Length: " + strconv.Itoa(len(body)) + "\r\n\r\n" + body +
		"POST /v1/chat/completions HTTP/1.1\r\nHost: gw\r\nContent-Length: 2\r\n\r\n{}"
	go func() { _, _ = io.WriteString(conn, wire) }()

	var resp fasthttp.Response
	br := bufio.NewReader(conn)
	if err := resp.Read(br); err != nil {
		t.Fatalf("read response: %v", err)
	}
	if resp.StatusCode() != fasthttp.StatusNotFound || !resp.ConnectionClose() {
		t.Fatalf("refusal over the wire: status %d, Connection: close %v", resp.StatusCode(), resp.ConnectionClose())
	}
	if _, err := br.ReadByte(); err != io.EOF {
		t.Fatalf("expected connection closed after refusal, got %v", err)
	}
	select {
	case path := <-served:
		t.Fatalf("pipelined request after a refusal reached Bifrost: %s", path)
	default:
	}
}
