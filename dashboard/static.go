package dashboard

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"io/fs"
	"path"
	"strings"
	"time"

	"github.com/valyala/fasthttp"
	"golang.org/x/net/html"
)

// missingAssetBody starts with the text the dashboard shell's pre-boot script
// treats as "a new version is rolling out", so a stale tab reloads itself.
const missingAssetBody = "404 - Static asset not found: "

// assetCacheDuration is how long the asset server keeps a file, and its
// compressed copies, in memory. The bundle does not change while the server
// runs, so this only bounds memory held for files nobody asks for.
const assetCacheDuration = 24 * time.Hour

func newAssetHandler(ui fs.FS) fasthttp.RequestHandler {
	return (&fasthttp.FS{
		FS:             ui,
		Compress:       true,
		CompressBrotli: true,
		CacheDuration:  assetCacheDuration,
		PathNotFound: func(ctx *fasthttp.RequestCtx) {
			ctx.Error(missingAssetBody+string(ctx.Path()), fasthttp.StatusNotFound)
		},
	}).NewRequestHandler()
}

// serveStatic serves the dashboard bundle. Files with an extension other than
// .html come from the compressing asset server. Paths without an extension are
// SPA routes: {path}/index.html when the build has one, else the root
// index.html. HTML is read per request because branding rewrites it and the
// CSP hashes the result.
func (s *Server) serveStatic(ctx *fasthttp.RequestCtx) {
	if !ctx.IsGet() && !ctx.IsHead() {
		writeJSONError(ctx, fasthttp.StatusMethodNotAllowed, "method_not_allowed", "Method not allowed.")
		return
	}
	name := strings.TrimPrefix(path.Clean("/"+string(ctx.Path())), "/")
	if name == "" {
		name = "index.html"
	}
	for seg := range strings.SplitSeq(name, "/") {
		if strings.HasPrefix(seg, ".") {
			ctx.Error("404 - Not found", fasthttp.StatusNotFound)
			return
		}
	}
	if ext := path.Ext(name); ext != "" && ext != ".html" {
		s.assets(ctx)
		if status := ctx.Response.StatusCode(); status == fasthttp.StatusOK || status == fasthttp.StatusNotModified {
			ctx.Response.Header.Set(fasthttp.HeaderCacheControl, assetCacheControl(name))
		}
		return
	}
	data, err := fs.ReadFile(s.ui, name)
	if err != nil {
		if path.Ext(name) != "" {
			ctx.Error(missingAssetBody+"/"+name, fasthttp.StatusNotFound)
			return
		}
		name += "/index.html"
		if data, err = fs.ReadFile(s.ui, name); err != nil {
			name = "index.html"
			if data, err = fs.ReadFile(s.ui, name); err != nil {
				ctx.Error("404 - The dashboard bundle is not built", fasthttp.StatusNotFound)
				return
			}
		}
	}
	ctx.SetContentType("text/html; charset=utf-8")
	ctx.Response.Header.Set(fasthttp.HeaderCacheControl, "no-cache")
	ctx.SetBody(s.brand.RewriteShell(ctx, data))
}

// assetCacheControl lets browsers keep the build's content-hashed assets/
// files for a year and anything else for an hour.
func assetCacheControl(name string) string {
	if strings.HasPrefix(name, "assets/") {
		return "public, max-age=31536000, immutable"
	}
	return "public, max-age=3600"
}

// secure sets security headers on every response. An HTML response gets a CSP
// that allows exactly the inline scripts it carries, hashed after branding has
// rewritten them, so every brand preset and air-gap variant is covered.
func (s *Server) secure(next fasthttp.RequestHandler) fasthttp.RequestHandler {
	return func(ctx *fasthttp.RequestCtx) {
		next(ctx)
		if ctx.Hijacked() {
			return
		}
		h := &ctx.Response.Header
		h.Set("X-Frame-Options", "DENY")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		h.Set("Permissions-Policy", permissionsPolicy)
		if s.httpsOnly() {
			h.Set("Strict-Transport-Security", "max-age=31536000")
		}
		if len(h.Peek("Content-Security-Policy")) > 0 {
			return
		}
		var hashes []string
		if !ctx.Response.IsBodyStream() && strings.HasPrefix(string(h.ContentType()), "text/html") {
			hashes = inlineScriptHashes(ctx.Response.Body())
		}
		h.Set("Content-Security-Policy", contentSecurityPolicy(hashes, string(ctx.Host()), s.cfg.AirGap()))
	}
}

// permissionsPolicy turns off browser features the dashboard never uses.
// There is no Cross-Origin-Opener-Policy: Bifrost's MCP OAuth popup returns to
// /workspace/mcp-registry/oauth-callback and posts to window.opener, and any
// value but unsafe-none cuts that link when the popup comes back from the
// provider.
const permissionsPolicy = "camera=(), microphone=(), geolocation=(), payment=(), usb=()"

// releaseCheckOrigin is the one external origin the stock dashboard calls,
// for its release check. Air-gap mode suppresses that call.
const releaseCheckOrigin = "https://getbifrost.ai"

func contentSecurityPolicy(scriptHashes []string, host string, airGap bool) string {
	script := "script-src 'self'"
	if len(scriptHashes) > 0 {
		script += " '" + strings.Join(scriptHashes, "' '") + "'"
	}
	connect := "connect-src 'self'"
	if validHost(host) {
		connect += " ws://" + host + " wss://" + host
	}
	if !airGap {
		connect += " " + releaseCheckOrigin
	}
	return strings.Join([]string{
		"default-src 'self'",
		script,
		"style-src 'self' 'unsafe-inline'",
		"img-src 'self' data: blob:",
		"font-src 'self' data:",
		connect,
		"worker-src 'self' blob:",
		"frame-ancestors 'none'",
		"object-src 'none'",
		"base-uri 'self'",
		"form-action 'self'",
	}, "; ")
}

// validHost reports whether a Host header is safe to splice into a CSP source.
func validHost(host string) bool {
	if host == "" || len(host) > 255 {
		return false
	}
	for i := range len(host) {
		c := host[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case c == '.', c == '-', c == ':', c == '[', c == ']':
		default:
			return false
		}
	}
	return true
}

// inlineScriptHashes returns the CSP sha256 sources of every inline script. It
// tokenizes the HTML, because text inside a style, title or comment, such as
// operator CSS, may contain "<script" and is still not a script.
func inlineScriptHashes(doc []byte) []string {
	var out []string
	z := html.NewTokenizer(bytes.NewReader(doc))
	for {
		tt := z.Next()
		if tt == html.ErrorToken {
			return out
		}
		if tt != html.StartTagToken && tt != html.SelfClosingTagToken {
			continue
		}
		if name, hasAttr := z.TagName(); string(name) != "script" || (hasAttr && hasSrcAttr(z)) {
			continue
		}
		var body []byte
		if z.Next() == html.TextToken {
			body = z.Text()
		}
		sum := sha256.Sum256(body)
		out = append(out, "sha256-"+base64.StdEncoding.EncodeToString(sum[:]))
	}
}

func hasSrcAttr(z *html.Tokenizer) bool {
	for {
		key, _, more := z.TagAttr()
		if string(key) == "src" {
			return true
		}
		if !more {
			return false
		}
	}
}
