package dashboard

import (
	"encoding/json"

	"github.com/valyala/fasthttp"

	"github.com/ahmedabdou14/o2router/internal/egress"
)

const maxStatusBytes = 1 << 20

// hopHeaders are connection-scoped and never forwarded (RFC 9110 section 7.6.1).
var hopHeaders = []string{
	fasthttp.HeaderConnection,
	"Keep-Alive",
	"Proxy-Authenticate",
	"Proxy-Authorization",
	"Proxy-Connection",
	fasthttp.HeaderTE,
	fasthttp.HeaderTrailer,
	fasthttp.HeaderUpgrade,
}

// toUpstream points req at api_url, keeping the raw path. The browser's Origin
// was already checked at the edge and is dropped, because the upstream compares
// it with its own host.
func (s *Server) toUpstream(req *fasthttp.Request) {
	req.URI().DisablePathNormalizing = true
	req.URI().SetScheme(s.up.scheme())
	req.URI().SetHost(s.up.hostPort)
	req.Header.SetHost(s.up.hostPort)
	req.Header.Del(fasthttp.HeaderOrigin)
	for _, h := range hopHeaders {
		req.Header.Del(h)
	}
}

// fromUpstream cleans an upstream response; the UI server sets its own CSP.
// With the BFF on, the BFF drops upstream cookies before they reach the browser.
func (s *Server) fromUpstream(h *fasthttp.ResponseHeader) {
	for _, name := range hopHeaders {
		h.Del(name)
	}
	h.Del("Content-Security-Policy")
}

// proxyHTTP streams one /api request to the upstream. Redirects are passed back,
// never followed.
func (s *Server) proxyHTTP(ctx *fasthttp.RequestCtx) {
	s.toUpstream(&ctx.Request)
	if err := s.client.Do(&ctx.Request, &ctx.Response); err != nil {
		s.upstreamError(ctx, err)
		return
	}
	s.fromUpstream(&ctx.Response.Header)
}

func (s *Server) upstreamError(ctx *fasthttp.RequestCtx, err error) {
	s.log.Warn("o2router-ui: upstream request failed", "path", string(ctx.Path()), "error", err)
	ctx.Response.Reset()
	writeJSONError(ctx, fasthttp.StatusBadGateway, "upstream_unavailable", "The gateway admin API is unreachable.")
}

// serveStatus forwards GET /api/o2router/status and merges the UI server's own
// modules into a 200 answer. Any other upstream answer, such as 401, passes
// through untouched so an unauthenticated caller learns nothing from the UI
// server. An unreachable upstream gets a local answer only behind a verified
// BFF session; the BFF refuses unauthenticated /api calls before this runs.
func (s *Server) serveStatus(ctx *fasthttp.RequestCtx) {
	s.toUpstream(&ctx.Request)
	if err := s.client.Do(&ctx.Request, &ctx.Response); err != nil {
		if s.auth == nil {
			s.upstreamError(ctx, err)
			return
		}
		s.log.Warn("o2router-ui: upstream status unavailable", "error", err)
		ctx.Response.Reset()
		writeJSON(ctx, fasthttp.StatusOK, map[string]any{
			"version":       s.version,
			"api_reachable": false,
			"ui_modules":    s.uiModules(),
		})
		return
	}
	s.fromUpstream(&ctx.Response.Header)
	if ctx.Response.StatusCode() != fasthttp.StatusOK {
		return
	}
	body, err := readBody(&ctx.Response)
	var merged map[string]any
	if err == nil {
		err = json.Unmarshal(body, &merged)
	}
	if err != nil || merged == nil {
		s.upstreamError(ctx, err)
		return
	}
	merged["api_reachable"] = true
	merged["ui_modules"] = s.uiModules()
	ctx.Response.ResetBody()
	writeJSON(ctx, fasthttp.StatusOK, merged)
}

func readBody(resp *fasthttp.Response) ([]byte, error) {
	r := resp.BodyStream()
	if r == nil {
		if b := resp.Body(); len(b) <= maxStatusBytes {
			return b, nil
		}
		return nil, egress.ErrResponseTooLarge
	}
	return egress.ReadAllLimit(r, maxStatusBytes)
}

func writeJSON(ctx *fasthttp.RequestCtx, status int, v any) {
	b, _ := json.Marshal(v)
	ctx.SetStatusCode(status)
	ctx.SetContentType("application/json")
	ctx.Response.Header.Set(fasthttp.HeaderCacheControl, "no-store")
	ctx.SetBody(b)
}

func writeJSONError(ctx *fasthttp.RequestCtx, status int, code, message string) {
	writeJSON(ctx, status, map[string]any{"error": map[string]string{"code": code, "message": message}})
}
