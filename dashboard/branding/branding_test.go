package branding

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/valyala/fasthttp"
)

const sampleBifrostShell = `<!doctype html>
<html lang="en">
	<head>
		<meta charset="UTF-8" />
		<link rel="icon" type="image/x-icon" href="/favicon.ico" />
		<title>Bifrost</title>
		<link rel="dns-prefetch" href="https://getbifrost.ai" />
		<link rel="preconnect" href="https://getbifrost.ai" />
		<script>
			var h = up ? "Bifrost is upgrading" : "Bifrost couldn't load";
			var p = e ? "A new version of Bifrost is being rolled out." : "Bifrost is still upgrading. Reach out to your admin.";
			var html = "<div id=bh><img alt=Bifrost class=l src=/bifrost-logo.webp><img alt=Bifrost class=d src=/bifrost-logo-dark.webp></div>";
		</script>
	</head>
	<body><div id="root"></div></body>
</html>`

func writeTempFile(t *testing.T, dir, name string, content []byte) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, content, 0o600); err != nil {
		t.Fatalf("write temp file %s: %v", name, err)
	}
	return p
}

func runRequest(t *testing.T, h fasthttp.RequestHandler, method, uri string) *fasthttp.RequestCtx {
	t.Helper()
	return runHostRequest(t, h, method, "", uri)
}

func runHostRequest(t *testing.T, h fasthttp.RequestHandler, method, host, uri string) *fasthttp.RequestCtx {
	t.Helper()
	var ctx fasthttp.RequestCtx
	ctx.Request.Header.SetMethod(method)
	if host != "" {
		ctx.Request.Header.SetHost(host)
	}
	ctx.Request.SetRequestURI(uri)
	h(&ctx)
	return &ctx
}

func makeHostCtx(host string) *fasthttp.RequestCtx {
	var ctx fasthttp.RequestCtx
	if host != "" {
		ctx.Request.Header.SetHost(host)
	}
	ctx.Request.SetRequestURI("/")
	return &ctx
}

func TestDefaultO2RouterBrand(t *testing.T) {
	t.Parallel()

	h, err := New(Config{}, false)
	if err != nil {
		t.Fatalf("New default config: %v", err)
	}

	nextCalled := false
	wrapped := h.Wrap(func(ctx *fasthttp.RequestCtx) {
		nextCalled = true
		ctx.SetStatusCode(fasthttp.StatusTeapot)
	})

	assetPaths := []string{
		"/bifrost-logo.webp",
		"/bifrost-logo-dark.webp",
		"/bifrost-icon.webp",
		"/bifrost-icon-dark.webp",
		"/favicon.ico",
	}

	for _, p := range assetPaths {
		ctx := runRequest(t, wrapped, fasthttp.MethodGet, p)
		if nextCalled {
			t.Fatalf("expected %s to be intercepted without calling next", p)
		}
		if ctx.Response.StatusCode() != fasthttp.StatusOK {
			t.Fatalf("GET %s status = %d, want 200", p, ctx.Response.StatusCode())
		}
		if got := string(ctx.Response.Header.ContentType()); got != svgContentType {
			t.Fatalf("GET %s Content-Type = %q, want %q", p, got, svgContentType)
		}
		if got := string(ctx.Response.Header.Peek("Cache-Control")); got != assetCacheControl {
			t.Fatalf("GET %s Cache-Control = %q, want %q", p, got, assetCacheControl)
		}
		if got := string(ctx.Response.Header.Peek("X-Content-Type-Options")); got != "nosniff" {
			t.Fatalf("GET %s X-Content-Type-Options = %q, want nosniff", p, got)
		}
		if got := string(ctx.Response.Header.Peek("Content-Security-Policy")); got != svgCSP {
			t.Fatalf("GET %s CSP = %q, want %q", p, got, svgCSP)
		}
		if !bytes.Contains(ctx.Response.Body(), []byte("<svg")) {
			t.Fatalf("GET %s body does not look like SVG", p)
		}

		headCtx := runRequest(t, wrapped, fasthttp.MethodHead, p)
		if headCtx.Response.StatusCode() != fasthttp.StatusOK {
			t.Fatalf("HEAD %s status = %d, want 200", p, headCtx.Response.StatusCode())
		}
		if len(headCtx.Response.Body()) != 0 {
			t.Fatalf("HEAD %s body len = %d, want 0", p, len(headCtx.Response.Body()))
		}
		if headCtx.Response.Header.ContentLength() != len(ctx.Response.Body()) {
			t.Fatalf("HEAD %s Content-Length = %d, want %d", p, headCtx.Response.Header.ContentLength(), len(ctx.Response.Body()))
		}
	}

	// Non-GET/HEAD requests and unrelated paths must fall through to next.
	postCtx := runRequest(t, wrapped, fasthttp.MethodPost, "/bifrost-logo.webp")
	if !nextCalled || postCtx.Response.StatusCode() != fasthttp.StatusTeapot {
		t.Fatalf("POST /bifrost-logo.webp should pass through to next")
	}
	nextCalled = false
	apiCtx := runRequest(t, wrapped, fasthttp.MethodGet, "/v1/chat/completions")
	if !nextCalled || apiCtx.Response.StatusCode() != fasthttp.StatusTeapot {
		t.Fatalf("GET /v1/chat/completions should pass through to next")
	}

	// Shell rewrite replaces title and pre-hydration strings with O2 Router, injects the
	// default light/dark tokens, and strips upstream preconnect hints.
	out := string(h.RewriteShell(nil, []byte(sampleBifrostShell)))
	for _, want := range []string{
		"<title>O2 Router</title>",
		`"O2 Router is upgrading"`,
		`"O2 Router couldn't load"`,
		`"A new version of O2 Router is being rolled out."`,
		`"O2 Router is still upgrading. Reach out to your admin."`,
		`alt=\'O2 Router\' class=l`,
		`alt=\'O2 Router\' class=d`,
		`<style id="o2router-branding">`,
		"--primary: #155e47",
		"--primary: #75c9a8",
		"--primary-foreground: #ffffff",
		"--primary-foreground: #0e0f10",
		"--control-border: #868c95",
		"--control-border: #6b7179",
		"--font-geist-sans: 'Archivo Variable',",
		"--font-geist-mono: 'Fragment Mono',",
		"src: url(/o2router-fonts/archivo-latin-wdth-normal.woff2) format('woff2-variations')",
		"src: url(/o2router-fonts/fragment-mono-latin-400-normal.woff2) format('woff2')",
		".font-bold, .font-extrabold, .font-black { font-weight: 600; }",
		".from-primary.to-green-600 {",
		"code, pre, kbd, samp { font-weight: 400; font-synthesis: none; font-variant-ligatures: none; }",
		":root {",
		".dark {",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("rewritten shell missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "getbifrost.ai") || strings.Contains(out, "#047857") || strings.Contains(out, "#0d9488") {
		t.Errorf("default shell still has an upstream hint or retired accent:\n%s", out)
	}

	status := h.Status()
	if status["enabled"] != true || status["title"] != "O2 Router" || status["mode"] != "o2router_default" || status["air_gap_ui"] != false {
		t.Fatalf("unexpected default status: %#v", status)
	}
}

func TestUseStockBrand(t *testing.T) {
	t.Parallel()

	h, err := New(Config{
		UseStockBrand: true,
		Title:         "Ignored Title",
	}, false)
	if err != nil {
		t.Fatalf("New stock brand: %v", err)
	}

	nextCalls := 0
	wrapped := h.Wrap(func(ctx *fasthttp.RequestCtx) {
		nextCalls++
		ctx.SetStatusCode(fasthttp.StatusOK)
		ctx.SetBodyString("stock-bifrost")
	})

	ctx := runRequest(t, wrapped, fasthttp.MethodGet, "/bifrost-logo.webp")
	if nextCalls != 1 || string(ctx.Response.Body()) != "stock-bifrost" {
		t.Fatalf("expected stock brand mode to pass /bifrost-logo.webp through to next")
	}

	raw := []byte(sampleBifrostShell)
	rewritten := h.RewriteShell(nil, raw)
	if !bytes.Equal(rewritten, raw) {
		t.Fatalf("expected stock brand mode with airGapUI=false to return shell untouched")
	}

	status := h.Status()
	if status["enabled"] != false || status["mode"] != "stock_bifrost" || status["title"] != "Bifrost" {
		t.Fatalf("unexpected stock status: %#v", status)
	}
}

func TestAirGapUIStripsHints(t *testing.T) {
	t.Parallel()

	t.Run("with stock brand", func(t *testing.T) {
		t.Parallel()
		h, err := New(Config{UseStockBrand: true}, true)
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		out := string(h.RewriteShell(nil, []byte(sampleBifrostShell)))
		if strings.Contains(out, "getbifrost.ai") {
			t.Fatalf("expected getbifrost.ai hints stripped, got:\n%s", out)
		}
		if !strings.Contains(out, `<meta name="o2router-air-gap" content="true" />`) {
			t.Fatalf("expected o2router-air-gap meta tag injected, got:\n%s", out)
		}
		if !strings.Contains(out, "<title>Bifrost</title>") {
			t.Fatalf("expected stock title preserved when UseStockBrand=true")
		}
		if !strings.Contains(out, `href="/favicon.ico"`) {
			t.Fatalf("expected favicon link preserved")
		}
		status := h.Status()
		if status["air_gap_ui"] != true || status["air_gap_rss_blocked"] != true {
			t.Fatalf("expected air_gap_ui and air_gap_rss_blocked true in status, got %#v", status)
		}
	})

	t.Run("with non-self-closing links and o2router brand", func(t *testing.T) {
		t.Parallel()
		h, err := New(Config{}, true)
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		htmlIn := `<head><title>Bifrost</title><link rel="dns-prefetch" href="https://getbifrost.ai"><link href="https://getbifrost.ai" rel="preconnect"></head>`
		out := string(h.RewriteShell(nil, []byte(htmlIn)))
		if strings.Contains(out, "getbifrost.ai") {
			t.Fatalf("expected all getbifrost.ai hints stripped, got: %s", out)
		}
		if !strings.Contains(out, `<meta name="o2router-air-gap" content="true" />`) {
			t.Fatalf("expected o2router-air-gap meta tag injected, got: %s", out)
		}
		if !strings.Contains(out, "<title>O2 Router</title>") {
			t.Fatalf("expected O2 Router title, got: %s", out)
		}
	})
}

func TestCustomAssetsAndHeaders(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	// Minimal valid 1x1 PNG header bytes and ICO/WebP/SVG bytes.
	pngBytes := []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n', 0, 0, 0, 13}
	webpBytes := []byte("RIFF\x18\x00\x00\x00WEBPVP8 \x0c\x00\x00\x00\x00\x00\x00\x00")
	icoBytes := []byte{0x00, 0x00, 0x01, 0x00, 0x01, 0x00}
	svgBytes := []byte(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 10 10"><rect width="10" height="10"/></svg>`)
	jpgBytes := []byte{0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10, 'J', 'F', 'I', 'F', 0x00}

	logoLightPath := writeTempFile(t, dir, "acme-logo.png", pngBytes)
	logoDarkPath := writeTempFile(t, dir, "acme-logo-dark.webp", webpBytes)
	iconLightPath := writeTempFile(t, dir, "acme-icon.svg", svgBytes)
	iconDarkPath := writeTempFile(t, dir, "acme-icon-dark.jpeg", jpgBytes)
	faviconPath := writeTempFile(t, dir, "acme.ico", icoBytes)

	h, err := New(Config{
		Title:     "Acme Gateway",
		LogoLight: logoLightPath,
		LogoDark:  logoDarkPath,
		IconLight: iconLightPath,
		IconDark:  iconDarkPath,
		Favicon:   faviconPath,
	}, false)
	if err != nil {
		t.Fatalf("New custom assets: %v", err)
	}

	wrapped := h.Wrap(func(ctx *fasthttp.RequestCtx) {
		ctx.SetStatusCode(fasthttp.StatusNotFound)
	})

	cases := []struct {
		path    string
		wantCT  string
		wantCSP bool
		wantB   []byte
	}{
		{"/bifrost-logo.webp", "image/png", false, pngBytes},
		{"/bifrost-logo-dark.webp", "image/webp", false, webpBytes},
		{"/bifrost-icon.webp", svgContentType, true, svgBytes},
		{"/bifrost-icon-dark.webp", "image/jpeg", false, jpgBytes},
		{"/favicon.ico", "image/x-icon", false, icoBytes},
	}

	for _, tc := range cases {
		ctx := runRequest(t, wrapped, fasthttp.MethodGet, tc.path)
		if ctx.Response.StatusCode() != fasthttp.StatusOK {
			t.Fatalf("GET %s status = %d, want 200", tc.path, ctx.Response.StatusCode())
		}
		if got := string(ctx.Response.Header.ContentType()); got != tc.wantCT {
			t.Fatalf("GET %s Content-Type = %q, want %q", tc.path, got, tc.wantCT)
		}
		if got := string(ctx.Response.Header.Peek("X-Content-Type-Options")); got != "nosniff" {
			t.Fatalf("GET %s X-Content-Type-Options = %q, want nosniff", tc.path, got)
		}
		gotCSP := string(ctx.Response.Header.Peek("Content-Security-Policy"))
		if tc.wantCSP && gotCSP != svgCSP {
			t.Fatalf("GET %s CSP = %q, want %q", tc.path, gotCSP, svgCSP)
		}
		if !tc.wantCSP && gotCSP != "" {
			t.Fatalf("GET %s unexpected CSP on non-SVG asset: %q", tc.path, gotCSP)
		}
		if !bytes.Equal(ctx.Response.Body(), tc.wantB) {
			t.Fatalf("GET %s body mismatch", tc.path)
		}
	}

	// Verify assets are cached in memory and removing source files does not break serving.
	if err := os.Remove(logoLightPath); err != nil {
		t.Fatalf("remove temp logo: %v", err)
	}
	ctx := runRequest(t, wrapped, fasthttp.MethodGet, "/bifrost-logo.webp")
	if ctx.Response.StatusCode() != fasthttp.StatusOK || !bytes.Equal(ctx.Response.Body(), pngBytes) {
		t.Fatalf("expected cached asset bytes after source file deletion")
	}

	// Verify Status() never leaks host filesystem paths.
	statusJSON, err := json.Marshal(h.Status())
	if err != nil {
		t.Fatalf("marshal status: %v", err)
	}
	statusStr := string(statusJSON)
	for _, secret := range []string{dir, logoLightPath, logoDarkPath, iconLightPath, iconDarkPath, faviconPath, "acme-logo.png"} {
		if strings.Contains(statusStr, secret) {
			t.Fatalf("Status() leaked filesystem path %q in %s", secret, statusStr)
		}
	}
	status := h.Status()
	if status["mode"] != "custom" ||
		status["title"] != "Acme Gateway" ||
		status["custom_logo_light"] != true ||
		status["custom_logo_dark"] != true ||
		status["custom_icon_light"] != true ||
		status["custom_icon_dark"] != true ||
		status["custom_favicon"] != true {
		t.Fatalf("unexpected custom status: %#v", status)
	}
}

func TestAssetValidationErrors(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	missingPath := filepath.Join(dir, "does-not-exist.svg")
	if _, err := New(Config{LogoLight: missingPath}, false); err == nil {
		t.Fatalf("expected error for missing logo_light file")
	}

	if _, err := New(Config{LogoDark: dir}, false); err == nil {
		t.Fatalf("expected error when logo_dark points to a directory")
	}

	emptyPath := writeTempFile(t, dir, "empty.png", nil)
	if _, err := New(Config{IconLight: emptyPath}, false); err == nil {
		t.Fatalf("expected error for empty asset file")
	}

	oversizedAsset := writeTempFile(t, dir, "huge.png", bytes.Repeat([]byte("a"), maxAssetBytes+1))
	if _, err := New(Config{Favicon: oversizedAsset}, false); err == nil {
		t.Fatalf("expected error for asset exceeding 1 MiB")
	}

	oversizedCSS := writeTempFile(t, dir, "huge.css", bytes.Repeat([]byte("a"), maxCustomCSSBytes+1))
	if _, err := New(Config{CustomCSSPath: oversizedCSS}, false); err == nil {
		t.Fatalf("expected error for custom_css exceeding 64 KiB")
	}
}

func TestAccentColorValidation(t *testing.T) {
	t.Parallel()

	lightValid := []string{
		"#155e47",
		"#0b5d59",
		"#2563eb",
		"#111213",
		"rgb(21, 94, 71)",
		"hsl(174, 84%, 24%)",
	}
	for _, c := range lightValid {
		h, err := New(Config{AccentColorLight: c}, false)
		if err != nil {
			t.Errorf("New(AccentColorLight=%q) unexpected error: %v", c, err)
			continue
		}
		out := string(h.RewriteShell(nil, []byte(sampleBifrostShell)))
		if !strings.Contains(out, `<style id="o2router-branding">`) ||
			!strings.Contains(out, "--primary: "+c) ||
			!strings.Contains(out, "--ring: "+c) ||
			!strings.Contains(out, "#bp i { background: "+c) ||
			!strings.Contains(out, "--primary: "+defaultAccentDark) {
			t.Errorf("accent_color_light %q not injected on :root only:\n%s", c, out)
		}
		if c != defaultAccentLight && (h.Status()["accent_color_light"] != c || h.Status()["mode"] != "custom") {
			t.Errorf("unexpected status for accent_color_light %q: %#v", c, h.Status())
		}
	}

	darkValid := []string{"#75c9a8", "#5eead4", "#ecedee", "#ffffff", "rgb(117, 201, 168)"}
	for _, c := range darkValid {
		h, err := New(Config{AccentColorDark: c}, false)
		if err != nil {
			t.Errorf("New(AccentColorDark=%q) unexpected error: %v", c, err)
			continue
		}
		out := string(h.RewriteShell(nil, []byte(sampleBifrostShell)))
		if !strings.Contains(out, "--primary: "+c) || !strings.Contains(out, "--primary-foreground: #0e0f10") {
			t.Errorf("accent_color_dark %q not injected:\n%s", c, out)
		}
	}

	invalid := []string{
		"red",
		"#12",
		"#12345",
		"#1234567",
		"#gggggg",
		"#0d9488; background: red",
		"#0d9488 } body { display: none",
		"#0d9488</style><script>alert(1)</script>",
		`url(https://evil.example/x.svg)`,
		`rgb(1, 2, 3); url(https://evil.example)`,
		`rgb(1, 2, 3) "quote"`,
		`rgb(1, 2, 3) 'quote'`,
		`rgb(1, 2, 3)<script>`,
		`rgb(1, 2, 3)>`,
		`oklch(0.55 0.14 175)`,
		`oklch(   )`,
		`expression(alert(1))`,
		"rgb(14, 110, 106)",
	}
	for _, c := range invalid {
		if _, err := New(Config{AccentColorDark: c}, false); err == nil {
			t.Errorf("New(AccentColorDark=%q) expected error, got nil", c)
		}
	}
	// #767676 clears 4.5:1 on #ffffff but not on the #f8f9fa page.
	for _, c := range []string{"#0d9488", "#0ea5e9", "#09f", "#767676"} {
		_, err := New(Config{AccentColorLight: c}, false)
		if err == nil || !strings.Contains(err.Error(), "WCAG") {
			t.Errorf("AccentColorLight %q error = %v, want WCAG failure", c, err)
		}
	}
	// #808080 clears 4.5:1 on #0e0f10 and #16181a but not on the #1d2023 surface.
	if _, err := New(Config{AccentColorDark: "#808080"}, false); err == nil || !strings.Contains(err.Error(), "#1d2023") {
		t.Errorf("AccentColorDark #808080 error = %v, want WCAG failure on #1d2023", err)
	}
}

func TestCustomCSSStyleCloseNeutralization(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	rawCSS := `body { letter-spacing: 0.01em; }
/* breakout attempts */
</style><script>alert(1)</script>
</STYLE><img src=x onerror=alert(1)>
</StYlE ><svg onload=alert(1)>`
	cssPath := writeTempFile(t, dir, "brand.css", []byte(rawCSS))

	h, err := New(Config{
		AccentColorLight: "#0b5d59",
		CustomCSSPath:    cssPath,
	}, false)
	if err != nil {
		t.Fatalf("New custom css: %v", err)
	}

	out := string(h.RewriteShell(nil, []byte(sampleBifrostShell)))
	start := strings.Index(out, `<style id="o2router-branding">`)
	if start < 0 {
		t.Fatalf("expected injected style block, got:\n%s", out)
	}
	headEnd := strings.Index(out, "</head>")
	if headEnd < 0 || start >= headEnd {
		t.Fatalf("expected style block immediately before </head>")
	}
	block := out[start:headEnd]
	if !strings.HasSuffix(block, "</style>") {
		t.Fatalf("expected style block to end right before </head>, got %q", block)
	}
	inner := strings.TrimSuffix(strings.TrimPrefix(block, `<style id="o2router-branding">`), "</style>")
	if strings.Contains(strings.ToLower(inner), "</style") {
		t.Fatalf("custom CSS was not neutralized; inner style contains </style: %q", inner)
	}
	if !strings.Contains(inner, `body { letter-spacing: 0.01em; }`) {
		t.Fatalf("expected valid CSS rules preserved in %q", inner)
	}

	statusBytes, err := json.Marshal(h.Status())
	if err != nil {
		t.Fatalf("marshal status: %v", err)
	}
	if strings.Contains(string(statusBytes), cssPath) || strings.Contains(string(statusBytes), "brand.css") {
		t.Fatalf("Status() leaked custom_css path: %s", string(statusBytes))
	}
	if h.Status()["has_custom_css"] != true {
		t.Fatalf("expected has_custom_css=true in status")
	}
}

func TestRewriteShellEscapesTitleSafely(t *testing.T) {
	t.Parallel()

	evilTitle := `Acme "Co" <script>alert('x')</script> \n`
	h, err := New(Config{Title: evilTitle}, false)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	out := string(h.RewriteShell(nil, []byte(sampleBifrostShell)))
	if strings.Contains(out, "<script>alert") {
		t.Fatalf("unescaped <script> leaked into rewritten shell:\n%s", out)
	}
	if !strings.Contains(out, `<title>Acme &#34;Co&#34; &lt;script&gt;alert(&#39;x&#39;)&lt;/script&gt; \n</title>`) {
		t.Fatalf("expected HTML-escaped <title>, got:\n%s", out)
	}
	const jsTitle = `Acme \u0026#34;Co\u0026#34; \u0026lt;script\u0026gt;alert(\u0026#39;x\u0026#39;)\u0026lt;/script\u0026gt; \\n`
	if !strings.Contains(out, `alt=\'`+jsTitle+`\'`) {
		t.Fatalf("expected safe quoted alt attribute, got:\n%s", out)
	}
	if !strings.Contains(out, `"`+jsTitle+` is upgrading"`) {
		t.Fatalf("expected JS+HTML escaped pre-hydration string, got:\n%s", out)
	}
}

func TestConfigStrictJSONDecode(t *testing.T) {
	t.Parallel()

	raw := `{
		"title": "Acme AI",
		"use_stock_brand": false,
		"logo_light": "/etc/o2router/logo.svg",
		"logo_dark": "/etc/o2router/logo-dark.svg",
		"icon_light": "/etc/o2router/icon.svg",
		"icon_dark": "/etc/o2router/icon-dark.svg",
		"favicon": "/etc/o2router/favicon.ico",
		"accent_color_light": "#155e47",
		"accent_color_dark": "#75c9a8",
		"docs_url": "/docs",
		"custom_css": "/etc/o2router/brand.css"
	}`
	var cfg Config
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		t.Fatalf("strict decode Config failed: %v", err)
	}
	if cfg.Title != "Acme AI" || cfg.CustomCSSPath != "/etc/o2router/brand.css" || cfg.AccentColorLight != "#155e47" || cfg.AccentColorDark != "#75c9a8" || cfg.DocsURL != "/docs" {
		t.Fatalf("unexpected decoded config: %+v", cfg)
	}

	bad := `{"unknown_field": true}`
	var badCfg Config
	decBad := json.NewDecoder(strings.NewReader(bad))
	decBad.DisallowUnknownFields()
	if err := decBad.Decode(&badCfg); err == nil {
		t.Fatalf("expected strict JSON decode to reject unknown field")
	}
}

func TestNilHandlerSafety(t *testing.T) {
	t.Parallel()

	var h *Handler
	called := false
	wrapped := h.Wrap(func(ctx *fasthttp.RequestCtx) {
		called = true
		ctx.SetStatusCode(fasthttp.StatusOK)
	})
	_ = runRequest(t, wrapped, fasthttp.MethodGet, "/bifrost-logo.webp")
	if !called {
		t.Fatalf("expected nil Handler.Wrap to invoke next")
	}
	in := []byte("<title>Bifrost</title>")
	if !bytes.Equal(h.RewriteShell(nil, in), in) {
		t.Fatalf("expected nil Handler.RewriteShell to return input unchanged")
	}
	if h.Status()["mode"] != modeStockBifrost {
		t.Fatalf("unexpected nil Handler.Status: %#v", h.Status())
	}
}

func TestPartialOverrideAndFallbackContentType(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	// Extensionless file with PNG signature falls back to http.DetectContentType -> image/png.
	pngBytes := []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n', 0, 0, 0, 13}
	noExtPath := writeTempFile(t, dir, "custom-logo-blob", pngBytes)

	h, err := New(Config{LogoLight: noExtPath}, false)
	if err != nil {
		t.Fatalf("New partial override: %v", err)
	}

	wrapped := h.Wrap(func(ctx *fasthttp.RequestCtx) {
		ctx.SetStatusCode(fasthttp.StatusNotFound)
	})

	lightCtx := runRequest(t, wrapped, fasthttp.MethodGet, "/bifrost-logo.webp")
	if got := string(lightCtx.Response.Header.ContentType()); got != "image/png" {
		t.Fatalf("extensionless PNG Content-Type = %q, want image/png", got)
	}
	if got := string(lightCtx.Response.Header.Peek("Content-Security-Policy")); got != "" {
		t.Fatalf("unexpected CSP header on PNG asset: %q", got)
	}

	// Unspecified slots must still serve default embedded O2 Router SVGs.
	darkCtx := runRequest(t, wrapped, fasthttp.MethodGet, "/bifrost-logo-dark.webp")
	if got := string(darkCtx.Response.Header.ContentType()); got != svgContentType {
		t.Fatalf("default dark logo Content-Type = %q, want %q", got, svgContentType)
	}
	if got := string(darkCtx.Response.Header.Peek("Content-Security-Policy")); got != svgCSP {
		t.Fatalf("default dark logo CSP = %q, want %q", got, svgCSP)
	}

	status := h.Status()
	if status["mode"] != modeCustom ||
		status["custom_logo_light"] != true ||
		status["custom_logo_dark"] != false ||
		status["custom_icon_light"] != false ||
		status["custom_icon_dark"] != false ||
		status["custom_favicon"] != false {
		t.Fatalf("unexpected partial override status: %#v", status)
	}

	// Extensionless HTML file must be rejected so non-image content cannot be served unsandboxed.
	htmlPath := writeTempFile(t, dir, "not-an-image", []byte("<html><script>alert(1)</script></html>"))
	if _, err := New(Config{LogoLight: htmlPath}, false); err == nil {
		t.Fatalf("expected non-image extensionless asset to be rejected")
	}
}

func TestAirGapRSSSuppression(t *testing.T) {
	t.Parallel()

	configs := []struct {
		name string
		cfg  Config
	}{
		{name: "default o2router brand", cfg: Config{}},
		{name: "stock bifrost brand", cfg: Config{UseStockBrand: true}},
	}

	for _, tc := range configs {
		t.Run("blocked/"+tc.name, func(t *testing.T) {
			t.Parallel()
			h, err := New(tc.cfg, true)
			if err != nil {
				t.Fatalf("New: %v", err)
			}

			nextCalls := 0
			wrapped := h.Wrap(func(ctx *fasthttp.RequestCtx) {
				nextCalls++
				ctx.SetStatusCode(fasthttp.StatusTeapot)
			})

			checkFeeds := func(t *testing.T, body []byte) {
				t.Helper()
				var got struct {
					Feeds []any `json:"feeds"`
				}
				if err := json.Unmarshal(body, &got); err != nil {
					t.Fatalf("unmarshal feeds: %v", err)
				}
				if got.Feeds == nil || len(got.Feeds) != 0 {
					t.Fatalf("expected empty feeds array, got %s", string(body))
				}
			}
			checkItems := func(t *testing.T, body []byte) {
				t.Helper()
				var got struct {
					Enabled bool  `json:"enabled"`
					Items   []any `json:"items"`
					Errors  []any `json:"errors"`
				}
				if err := json.Unmarshal(body, &got); err != nil {
					t.Fatalf("unmarshal items: %v", err)
				}
				if got.Enabled || got.Items == nil || len(got.Items) != 0 || got.Errors == nil || len(got.Errors) != 0 {
					t.Fatalf("expected disabled empty items response, got %s", string(body))
				}
			}
			checkSettings := func(t *testing.T, body []byte) {
				t.Helper()
				var got struct {
					Enabled bool `json:"enabled"`
				}
				if err := json.Unmarshal(body, &got); err != nil {
					t.Fatalf("unmarshal settings: %v", err)
				}
				if got.Enabled {
					t.Fatalf("expected enabled=false, got %s", string(body))
				}
			}

			readCases := []struct {
				uri       string
				checkBody func(t *testing.T, body []byte)
			}{
				{uri: "/api/rss/feeds", checkBody: checkFeeds},
				{uri: "/api/rss/items?limit=50", checkBody: checkItems},
				{uri: "/api/rss/settings", checkBody: checkSettings},
				{uri: "/prefix/api/rss/items", checkBody: checkItems},
				{uri: "/prefix/api/rss/feeds", checkBody: checkFeeds},
				{uri: "/o2router/api/rss/settings", checkBody: checkSettings},
				{uri: "/%61pi/rss/feeds", checkBody: checkFeeds},
				{uri: "/API/RSS/ITEMS", checkBody: checkItems},
				{uri: "/foo/../api/rss/feeds/", checkBody: checkFeeds},
			}

			for _, ep := range readCases {
				ctx := runRequest(t, wrapped, fasthttp.MethodGet, ep.uri)
				if nextCalls != 0 {
					t.Fatalf("GET %s invoked next in air-gap mode", ep.uri)
				}
				if ctx.Response.StatusCode() != fasthttp.StatusOK {
					t.Fatalf("GET %s status = %d, want 200", ep.uri, ctx.Response.StatusCode())
				}
				if gotCT := string(ctx.Response.Header.ContentType()); gotCT != "application/json" {
					t.Fatalf("GET %s Content-Type = %q, want application/json", ep.uri, gotCT)
				}
				ep.checkBody(t, ctx.Response.Body())

				headCtx := runRequest(t, wrapped, fasthttp.MethodHead, ep.uri)
				if nextCalls != 0 {
					t.Fatalf("HEAD %s invoked next in air-gap mode", ep.uri)
				}
				if headCtx.Response.StatusCode() != fasthttp.StatusOK {
					t.Fatalf("HEAD %s status = %d, want 200", ep.uri, headCtx.Response.StatusCode())
				}
				if len(headCtx.Response.Body()) != 0 {
					t.Fatalf("HEAD %s body len = %d, want 0", ep.uri, len(headCtx.Response.Body()))
				}
				if headCtx.Response.Header.ContentLength() != len(ctx.Response.Body()) {
					t.Fatalf("HEAD %s Content-Length = %d, want %d", ep.uri, headCtx.Response.Header.ContentLength(), len(ctx.Response.Body()))
				}
			}

			// Mutating methods, other /api/rss* subpaths, prefixed paths, encoded paths, and
			// malformed RSS paths must all be blocked with 403 in air-gap mode.
			blockedCases := []struct {
				method string
				uri    string
			}{
				{fasthttp.MethodPost, "/api/rss/feeds"},
				{fasthttp.MethodPut, "/api/rss/feeds/1"},
				{fasthttp.MethodPatch, "/api/rss/settings"},
				{fasthttp.MethodDelete, "/api/rss/feeds/1"},
				{fasthttp.MethodGet, "/api/rss"},
				{fasthttp.MethodGet, "/api/rss/feeds/1"},
				{fasthttp.MethodGet, "/prefix/api/rss"},
				{fasthttp.MethodPost, "/prefix/api/rss/feeds"},
				{fasthttp.MethodPut, "/prefix/api/rss/feeds/1"},
				{fasthttp.MethodDelete, "/prefix/api/rss/feeds/1"},
				{fasthttp.MethodPost, "/%61pi/rss/feeds"},
				{fasthttp.MethodPost, "/api/%72ss/feeds"},
				{fasthttp.MethodGet, "/api/rss/%zz"},
				{fasthttp.MethodGet, "/api/rss/feeds%00"},
				{fasthttp.MethodGet, `/api/rss\feeds`},
				{fasthttp.MethodHead, "/api/rss/feeds/1"},
			}
			for _, bc := range blockedCases {
				ctx := runRequest(t, wrapped, bc.method, bc.uri)
				if nextCalls != 0 {
					t.Fatalf("%s %s invoked next in air-gap mode", bc.method, bc.uri)
				}
				if ctx.Response.StatusCode() != fasthttp.StatusForbidden {
					t.Fatalf("%s %s status = %d, want 403", bc.method, bc.uri, ctx.Response.StatusCode())
				}
				if gotCT := string(ctx.Response.Header.ContentType()); gotCT != "application/json" {
					t.Fatalf("%s %s Content-Type = %q, want application/json", bc.method, bc.uri, gotCT)
				}
				if bc.method == fasthttp.MethodHead {
					if len(ctx.Response.Body()) != 0 {
						t.Fatalf("HEAD %s body len = %d, want 0", bc.uri, len(ctx.Response.Body()))
					}
					if ctx.Response.Header.ContentLength() != len(rssBlockedBody) {
						t.Fatalf("HEAD %s Content-Length = %d, want %d", bc.uri, ctx.Response.Header.ContentLength(), len(rssBlockedBody))
					}
					continue
				}
				if !bytes.Equal(ctx.Response.Body(), rssBlockedBody) {
					t.Fatalf("%s %s body = %q, want %q", bc.method, bc.uri, string(ctx.Response.Body()), string(rssBlockedBody))
				}
			}

			// Unrelated API endpoints must pass through to next.
			for i, pt := range []struct {
				method string
				uri    string
			}{
				{fasthttp.MethodGet, "/api/config"},
				{fasthttp.MethodPost, "/api/config"},
				{fasthttp.MethodGet, "/api/rssfeeds"},
				{fasthttp.MethodGet, "/v1/models/%zz"},
			} {
				otherCtx := runRequest(t, wrapped, pt.method, pt.uri)
				if nextCalls != i+1 || otherCtx.Response.StatusCode() != fasthttp.StatusTeapot {
					t.Fatalf("%s %s should pass through to next (nextCalls=%d status=%d)", pt.method, pt.uri, nextCalls, otherCtx.Response.StatusCode())
				}
			}

			if h.Status()["air_gap_rss_blocked"] != true {
				t.Fatalf("expected air_gap_rss_blocked=true in status")
			}
		})

		t.Run("passthrough/"+tc.name, func(t *testing.T) {
			t.Parallel()
			h, err := New(tc.cfg, false)
			if err != nil {
				t.Fatalf("New: %v", err)
			}

			nextCalls := 0
			wrapped := h.Wrap(func(ctx *fasthttp.RequestCtx) {
				nextCalls++
				ctx.SetStatusCode(fasthttp.StatusTeapot)
			})

			passthroughCases := []struct {
				method string
				uri    string
			}{
				{fasthttp.MethodGet, "/api/rss/feeds"},
				{fasthttp.MethodGet, "/api/rss/items"},
				{fasthttp.MethodGet, "/api/rss/settings"},
				{fasthttp.MethodPost, "/api/rss/feeds"},
				{fasthttp.MethodPut, "/api/rss/feeds/1"},
				{fasthttp.MethodDelete, "/api/rss/feeds/1"},
				{fasthttp.MethodGet, "/prefix/api/rss/items"},
				{fasthttp.MethodPost, "/prefix/api/rss/feeds"},
				{fasthttp.MethodGet, "/%61pi/rss/feeds"},
				{fasthttp.MethodPost, "/%61pi/rss/feeds"},
			}
			for _, pc := range passthroughCases {
				ctx := runRequest(t, wrapped, pc.method, pc.uri)
				if ctx.Response.StatusCode() != fasthttp.StatusTeapot {
					t.Fatalf("%s %s expected passthrough to next when airGapUI=false", pc.method, pc.uri)
				}
			}
			if nextCalls != len(passthroughCases) {
				t.Fatalf("expected %d passthrough calls, got %d", len(passthroughCases), nextCalls)
			}
			if h.Status()["air_gap_rss_blocked"] != false {
				t.Fatalf("expected air_gap_rss_blocked=false in status")
			}
		})
	}
}

func TestHostHeaderMultiBrandPresets(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	acmePNG := []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n', 0, 0, 0, 13, 1, 2, 3}
	betaSVG := []byte(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16"><circle cx="8" cy="8" r="6"/></svg>`)
	acmeLogoPath := writeTempFile(t, dir, "acme-logo.png", acmePNG)
	betaLogoPath := writeTempFile(t, dir, "beta-logo.svg", betaSVG)
	acmeCSSPath := writeTempFile(t, dir, "acme.css", []byte(".acme-banner { color: #2563eb; }"))

	h, err := New(Config{
		Hosts: map[string]Config{
			"Acme.Example.COM": {
				Title:            "Acme AI",
				AccentColorLight: "#2563eb",
				LogoLight:        acmeLogoPath,
				CustomCSSPath:    acmeCSSPath,
			},
			"beta.example.com:8443": {
				Title:     "Beta Cloud",
				LogoLight: betaLogoPath,
			},
			"[::1]:8080": {
				Title: "Local IPv6",
			},
			"stock.example.com": {
				UseStockBrand: true,
			},
		},
	}, true)
	if err != nil {
		t.Fatalf("New multi-brand config: %v", err)
	}

	// Delete source files to verify all host preset assets were preloaded at startup.
	for _, p := range []string{acmeLogoPath, betaLogoPath, acmeCSSPath} {
		if err := os.Remove(p); err != nil {
			t.Fatalf("remove temp file %s: %v", p, err)
		}
	}

	nextCalls := 0
	wrapped := h.Wrap(func(ctx *fasthttp.RequestCtx) {
		nextCalls++
		ctx.SetStatusCode(fasthttp.StatusOK)
		ctx.SetBodyString("stock-bifrost-asset")
	})

	// Unmatched host falls back to base brand ("O2 Router").
	baseLogo := runHostRequest(t, wrapped, fasthttp.MethodGet, "unknown.example.com", "/bifrost-logo.webp")
	if string(baseLogo.Response.Header.ContentType()) != svgContentType || !bytes.Equal(baseLogo.Response.Body(), defaultLogoLightSVG) {
		t.Fatalf("unmatched host did not fall back to base logo")
	}
	baseShell := string(h.RewriteShell(makeHostCtx("unknown.example.com"), []byte(sampleBifrostShell)))
	if !strings.Contains(baseShell, "<title>O2 Router</title>") || !strings.Contains(baseShell, `<meta name="o2router-air-gap" content="true" />`) {
		t.Fatalf("unmatched host shell unexpected:\n%s", baseShell)
	}

	// Acme host with port and mixed case serves Acme title, accent, custom CSS, and PNG logo.
	acmeLogo := runHostRequest(t, wrapped, fasthttp.MethodGet, "ACME.example.com:8443", "/bifrost-logo.webp")
	if string(acmeLogo.Response.Header.ContentType()) != "image/png" || !bytes.Equal(acmeLogo.Response.Body(), acmePNG) {
		t.Fatalf("acme host logo mismatch: ct=%q len=%d", string(acmeLogo.Response.Header.ContentType()), len(acmeLogo.Response.Body()))
	}
	acmeShell := string(h.RewriteShell(makeHostCtx("acme.example.com:8443"), []byte(sampleBifrostShell)))
	for _, want := range []string{
		"<title>Acme AI</title>",
		`"Acme AI is upgrading"`,
		"--primary: #2563eb",
		".acme-banner { color: #2563eb; }",
		`<meta name="o2router-air-gap" content="true" />`,
	} {
		if !strings.Contains(acmeShell, want) {
			t.Errorf("acme shell missing %q:\n%s", want, acmeShell)
		}
	}

	// Beta host serves Beta title and SVG logo.
	betaLogo := runHostRequest(t, wrapped, fasthttp.MethodGet, "beta.example.com", "/bifrost-logo.webp")
	if string(betaLogo.Response.Header.ContentType()) != svgContentType || !bytes.Equal(betaLogo.Response.Body(), betaSVG) {
		t.Fatalf("beta host logo mismatch")
	}
	betaShell := string(h.RewriteShell(makeHostCtx("BETA.example.com"), []byte(sampleBifrostShell)))
	if !strings.Contains(betaShell, "<title>Beta Cloud</title>") {
		t.Fatalf("beta shell missing Beta Cloud title:\n%s", betaShell)
	}

	// IPv6 host with a different port matches the normalized ::1 preset.
	ipv6Shell := string(h.RewriteShell(makeHostCtx("[::1]:9443"), []byte(sampleBifrostShell)))
	if !strings.Contains(ipv6Shell, "<title>Local IPv6</title>") {
		t.Fatalf("IPv6 host shell missing Local IPv6 title:\n%s", ipv6Shell)
	}

	// Host configured with UseStockBrand passes logo through to next and keeps stock title while preserving air-gap tags.
	stockLogo := runHostRequest(t, wrapped, fasthttp.MethodGet, "stock.example.com", "/bifrost-logo.webp")
	if nextCalls != 1 || string(stockLogo.Response.Body()) != "stock-bifrost-asset" {
		t.Fatalf("expected stock host preset to pass logo through to next")
	}
	stockShell := string(h.RewriteShell(makeHostCtx("stock.example.com"), []byte(sampleBifrostShell)))
	if !strings.Contains(stockShell, "<title>Bifrost</title>") || !strings.Contains(stockShell, `<meta name="o2router-air-gap" content="true" />`) {
		t.Fatalf("stock host shell unexpected:\n%s", stockShell)
	}

	// Status reports host_preset_count without leaking filesystem paths or host names.
	status := h.Status()
	if status["host_preset_count"] != 4 {
		t.Fatalf("host_preset_count = %v, want 4", status["host_preset_count"])
	}
	statusBytes, err := json.Marshal(status)
	if err != nil {
		t.Fatalf("marshal status: %v", err)
	}
	statusStr := string(statusBytes)
	for _, secret := range []string{dir, acmeLogoPath, betaLogoPath, acmeCSSPath, "acme-logo.png", "beta-logo.svg", "acme.css", "acme.example.com"} {
		if strings.Contains(statusStr, secret) {
			t.Fatalf("Status() leaked %q in %s", secret, statusStr)
		}
	}
}

func TestStockBaseWithHostPreset(t *testing.T) {
	t.Parallel()

	h, err := New(Config{
		UseStockBrand: true,
		Hosts: map[string]Config{
			"acme.example.com": {Title: "Acme AI"},
		},
	}, false)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	nextCalls := 0
	wrapped := h.Wrap(func(ctx *fasthttp.RequestCtx) {
		nextCalls++
		ctx.SetStatusCode(fasthttp.StatusOK)
		ctx.SetBodyString("stock-base")
	})

	baseLogo := runHostRequest(t, wrapped, fasthttp.MethodGet, "base.example.com", "/bifrost-logo.webp")
	if nextCalls != 1 || string(baseLogo.Response.Body()) != "stock-base" {
		t.Fatalf("expected stock base host to pass through to next")
	}

	acmeLogo := runHostRequest(t, wrapped, fasthttp.MethodGet, "acme.example.com", "/bifrost-logo.webp")
	if nextCalls != 1 || !bytes.Equal(acmeLogo.Response.Body(), defaultLogoLightSVG) {
		t.Fatalf("expected host preset to serve branded logo even when base uses stock brand")
	}

	acmeShell := string(h.RewriteShell(makeHostCtx("acme.example.com"), []byte(sampleBifrostShell)))
	if !strings.Contains(acmeShell, "<title>Acme AI</title>") {
		t.Fatalf("expected host preset title when base uses stock brand")
	}
}

func TestHostPresetValidationErrors(t *testing.T) {
	t.Parallel()

	t.Run("nested hosts rejected", func(t *testing.T) {
		t.Parallel()
		_, err := New(Config{
			Hosts: map[string]Config{
				"acme.example.com": {
					Title: "Acme",
					Hosts: map[string]Config{
						"nested.example.com": {Title: "Nested"},
					},
				},
			},
		}, false)
		if err == nil {
			t.Fatalf("expected error for nested hosts")
		}
	})

	t.Run("nested hosts rejected under stock preset", func(t *testing.T) {
		t.Parallel()
		_, err := New(Config{
			Hosts: map[string]Config{
				"acme.example.com": {
					UseStockBrand: true,
					Hosts: map[string]Config{
						"nested.example.com": {Title: "Nested"},
					},
				},
			},
		}, false)
		if err == nil {
			t.Fatalf("expected error for nested hosts under stock preset")
		}
	})

	t.Run("invalid host keys rejected", func(t *testing.T) {
		t.Parallel()
		badKeys := []string{
			"",
			"   ",
			":8080",
			"https://acme.example.com",
			"acme.example.com/path",
			"*.example.com",
			"acme.example.com:abc",
			"acme.example.com:0",
			"acme.example.com:99999",
			"-bad.example.com",
			"bad-.example.com",
			"acme..example.com",
			"[127.0.0.1]:8080",
			"[::1",
		}
		for _, k := range badKeys {
			if _, err := New(Config{Hosts: map[string]Config{k: {Title: "Test"}}}, false); err == nil {
				t.Errorf("expected error for invalid host key %q", k)
			}
		}
	})

	t.Run("duplicate normalized host keys rejected", func(t *testing.T) {
		t.Parallel()
		_, err := New(Config{
			Hosts: map[string]Config{
				"Acme.Example.com":      {Title: "Acme 1"},
				"acme.example.com:8443": {Title: "Acme 2"},
			},
		}, false)
		if err == nil {
			t.Fatalf("expected error for duplicate normalized host keys")
		}
	})

	t.Run("invalid host preset config rejected", func(t *testing.T) {
		t.Parallel()
		_, err := New(Config{
			Hosts: map[string]Config{
				"acme.example.com": {AccentColorLight: "not-a-color"},
			},
		}, false)
		if err == nil {
			t.Fatalf("expected error for invalid accent color in host preset")
		}
	})
}

func TestConfigHostsStrictJSONDecode(t *testing.T) {
	t.Parallel()

	raw := `{
		"title": "O2 Router",
		"hosts": {
			"acme.example.com": {
				"title": "Acme AI",
				"accent_color_light": "#2563eb"
			}
		}
	}`
	var cfg Config
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		t.Fatalf("strict decode Config with hosts failed: %v", err)
	}
	if len(cfg.Hosts) != 1 || cfg.Hosts["acme.example.com"].Title != "Acme AI" {
		t.Fatalf("unexpected decoded hosts: %+v", cfg.Hosts)
	}
}
