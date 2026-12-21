package branding

import (
	"bytes"
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/valyala/fasthttp"
	"go.yaml.in/yaml/v3"
)

func TestDefaultTokensMeetWCAG(t *testing.T) {
	t.Parallel()

	h, err := New(Config{}, false)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	out := string(h.RewriteShell(nil, []byte(sampleBifrostShell)))
	root := selectorBlock(t, out, ":root")
	dark := selectorBlock(t, out, ".dark")

	lightPrimary := decl(t, root, "--primary")
	lightFg := decl(t, root, "--primary-foreground")
	lightBorder := decl(t, root, "--control-border")
	lightBg := decl(t, root, "--background")
	darkPrimary := decl(t, dark, "--primary")
	darkFg := decl(t, dark, "--primary-foreground")
	darkBorder := decl(t, dark, "--control-border")
	darkBg := decl(t, dark, "--background")
	lightLine := decl(t, root, "--line-strong")
	darkLine := decl(t, dark, "--line-strong")

	if lightPrimary != defaultAccentLight || darkPrimary != defaultAccentDark {
		t.Fatalf("default accents = %s / %s", lightPrimary, darkPrimary)
	}
	if lightFg != "#ffffff" || darkFg != "#0e0f10" {
		t.Fatalf("primary foreground = %s / %s", lightFg, darkFg)
	}

	lightText := contrastRatio(mustParse(t, lightPrimary), mustParse(t, lightFg))
	darkText := contrastRatio(mustParse(t, darkPrimary), mustParse(t, darkFg))
	lightUI := contrastRatio(mustParse(t, lightBorder), mustParse(t, lightBg))
	darkUI := contrastRatio(mustParse(t, darkBorder), mustParse(t, darkBg))
	if lightText < minTextContrast || darkText < minTextContrast {
		t.Fatalf("text contrast light %.2f dark %.2f, want >= %.1f", lightText, darkText, minTextContrast)
	}
	if lightUI < 3 || darkUI < 3 {
		t.Fatalf("control border contrast light %.2f dark %.2f, want >= 3", lightUI, darkUI)
	}
	for _, tc := range []struct{ line, bg string }{
		{lightLine, "#f8f9fa"},
		{lightLine, "#ffffff"},
		{lightLine, "#f1f2f4"},
		{darkLine, "#0e0f10"},
		{darkLine, "#16181a"},
		{darkLine, "#1d2023"},
	} {
		if r := contrastRatio(mustParse(t, tc.line), mustParse(t, tc.bg)); r < 3 {
			t.Fatalf("--line-strong %s on %s = %.2f, want >= 3", tc.line, tc.bg, r)
		}
	}
	if lightText < 7.6 || lightText > 7.8 {
		t.Fatalf("light accent contrast = %.2f, want about 7.71", lightText)
	}
	if darkText < 9.6 || darkText > 9.9 {
		t.Fatalf("dark accent contrast = %.2f, want about 9.75", darkText)
	}
	if lightBorder != "#868c95" || darkBorder != "#6b7179" || lightBg != "#f8f9fa" || darkBg != "#0e0f10" {
		t.Fatalf("control border / background = %s on %s, %s on %s", lightBorder, lightBg, darkBorder, darkBg)
	}
	if h.Status()["mode"] != modeO2RouterDefault {
		t.Fatalf("default tokens should stay o2router_default, got %#v", h.Status())
	}
}

func TestEmbeddedThresholdMarks(t *testing.T) {
	t.Parallel()

	want := map[string]bool{
		"favicon.svg":    false,
		"logo-dark.svg":  false,
		"logo-light.svg": false,
		"mark-dark.svg":  false,
		"mark-light.svg": false,
	}
	entries, err := fs.ReadDir(embeddedSVG, "assets")
	if err != nil {
		t.Fatalf("read embedded assets: %v", err)
	}
	if len(entries) != len(want) {
		t.Fatalf("embedded asset count = %d, want %d", len(entries), len(want))
	}
	for _, entry := range entries {
		name := entry.Name()
		if _, ok := want[name]; !ok {
			t.Fatalf("unexpected embedded asset %s", name)
		}
		want[name] = true
		data, err := embeddedSVG.ReadFile("assets/" + name)
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		if len(data) == 0 || !bytes.Contains(data, []byte("<svg")) || !bytes.Contains(data, []byte("<path")) {
			t.Fatalf("%s is not a path-based svg", name)
		}
		if bytes.Contains(bytes.ToLower(data), []byte("<text")) {
			t.Fatalf("%s contains a <text> element", name)
		}
		if !bytes.Contains(data, []byte(`role="img" aria-label="O2 Router"`)) {
			t.Fatalf("%s is missing its accessible name", name)
		}
		onDisk, err := os.ReadFile(filepath.Join("assets", name))
		if err != nil {
			t.Fatalf("read on-disk %s: %v", name, err)
		}
		if !bytes.Equal(data, onDisk) {
			t.Fatalf("%s embed does not match the file on disk", name)
		}
	}
	for name, seen := range want {
		if !seen {
			t.Fatalf("missing embedded asset %s", name)
		}
	}

	const markPath = `d="M2 2H30V6H6V22H2ZM30 30H2V26H26V10H30ZM14 10H18V22H14Z"`
	read := func(name string) []byte {
		t.Helper()
		data, err := embeddedSVG.ReadFile("assets/" + name)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	light, dark := read("mark-light.svg"), read("mark-dark.svg")
	logoLight, logoDark := read("logo-light.svg"), read("logo-dark.svg")

	for _, tc := range []struct {
		name string
		svg  []byte
		ink  string
	}{
		{"mark-light.svg", light, "#111213"},
		{"mark-dark.svg", dark, "#ECEDEE"},
	} {
		if !bytes.Contains(tc.svg, []byte(`viewBox="0 0 32 32"`)) || !bytes.Contains(tc.svg, []byte(`shape-rendering="crispEdges"`)) {
			t.Fatalf("%s is not a crisp 32px mark:\n%s", tc.name, tc.svg)
		}
		if bytes.Count(tc.svg, []byte("<path")) != 1 || !bytes.Contains(tc.svg, []byte(markPath+` fill="`+tc.ink+`"`)) {
			t.Fatalf("%s mark path or fill:\n%s", tc.name, tc.svg)
		}
		if bytes.Contains(pathDatas(tc.svg), []byte(".")) {
			t.Fatalf("%s path uses fractional coordinates:\n%s", tc.name, tc.svg)
		}
	}

	for _, tc := range []struct {
		name string
		svg  []byte
		ink  string
	}{
		{"logo-light.svg", logoLight, "#111213"},
		{"logo-dark.svg", logoDark, "#ECEDEE"},
	} {
		if !bytes.Contains(tc.svg, []byte(`viewBox="0 0 164 32"`)) || !bytes.Contains(tc.svg, []byte(`fill="`+tc.ink+`"`)) {
			t.Fatalf("%s viewBox or fill:\n%s", tc.name, tc.svg)
		}
		if !bytes.Contains(tc.svg, []byte(markPath)) || bytes.Count(tc.svg, []byte("<path")) != 2 {
			t.Fatalf("%s should hold the mark plus one outlined wordmark path:\n%s", tc.name, tc.svg)
		}
	}

	favicon := read("favicon.svg")
	if !bytes.Contains(favicon, []byte(`viewBox="0 0 32 32"`)) ||
		!bytes.Contains(favicon, []byte(`d="M0 0H32V32H0Z" fill="#111213"`)) ||
		!bytes.Contains(favicon, []byte(`d="M2 2H30V6H6V20H2ZM30 30H2V26H26V12H30ZM14 12H18V20H14Z" fill="#FFFFFF"`)) {
		t.Fatalf("favicon tile or mark:\n%s", favicon)
	}
	if bytes.Contains(favicon, []byte(markPath)) {
		t.Fatalf("favicon should use its own small-size mark, not the 32px master:\n%s", favicon)
	}
	if bytes.Contains(pathDatas(favicon), []byte(".")) {
		t.Fatalf("favicon path uses fractional coordinates:\n%s", favicon)
	}

	if !bytes.Equal(defaultIconLightSVG, light) || !bytes.Equal(defaultIconDarkSVG, dark) ||
		!bytes.Equal(defaultLogoLightSVG, logoLight) || !bytes.Equal(defaultLogoDarkSVG, logoDark) ||
		!bytes.Equal(defaultFaviconSVG, favicon) {
		t.Fatal("init did not load the canonical svg files")
	}
}

func TestNoUpstreamLicenseClaims(t *testing.T) {
	t.Parallel()

	err := filepath.WalkDir(".", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		lower := strings.ToLower(string(data))
		if strings.Contains(lower, "open-source") || strings.Contains(lower, "apache") {
			t.Errorf("%s contains an upstream license claim", path)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestRetiredUseStockBifrostBrand(t *testing.T) {
	t.Parallel()

	samples := []string{
		`{"use_stock_bifrost_brand":true}`,
		`{"use_stock_bifrost_brand":false}`,
		`{"title":"Acme","use_stock_bifrost_brand":false}`,
	}
	for _, raw := range samples {
		var cfg Config
		err := json.Unmarshal([]byte(raw), &cfg)
		if err == nil || !strings.Contains(err.Error(), "use_stock_brand") {
			t.Fatalf("json %s error = %v", raw, err)
		}
	}

	var generic any
	if err := yaml.Unmarshal([]byte("use_stock_bifrost_brand: true\n"), &generic); err != nil {
		t.Fatalf("yaml: %v", err)
	}
	encoded, err := json.Marshal(generic)
	if err != nil {
		t.Fatal(err)
	}
	var cfg Config
	if err := json.Unmarshal(encoded, &cfg); err == nil || !strings.Contains(err.Error(), "use_stock_brand") {
		t.Fatalf("yaml migration error = %v", err)
	}

	var kept Config
	if err := json.Unmarshal([]byte(`{"use_stock_brand":true}`), &kept); err != nil {
		t.Fatalf("use_stock_brand should decode: %v", err)
	}
	if !kept.UseStockBrand {
		t.Fatal("expected use_stock_brand true")
	}
}

func TestRetiredAccentColor(t *testing.T) {
	t.Parallel()

	var cfg Config
	if err := json.Unmarshal([]byte(`{"accent_color":"#0ea5e9"}`), &cfg); err != nil {
		t.Fatalf("legacy accent_color should still decode: %v", err)
	}
	if cfg.AccentColor != "#0ea5e9" {
		t.Fatalf("decoded accent_color = %q", cfg.AccentColor)
	}
	_, err := New(cfg, false)
	if err == nil || !strings.Contains(err.Error(), "accent_color_light") || !strings.Contains(err.Error(), "accent_color_dark") {
		t.Fatalf("New error = %v", err)
	}
}

func TestDocsURLAndPrefetchStripping(t *testing.T) {
	t.Parallel()

	shell := `<head><link rel="prefetch" href="https://getbifrost.ai/latest-release"><link rel="preconnect" href="https://getbifrost.ai"><a href="https://docs.getbifrost.ai/quickstart">Docs</a><a href="http://docs.getbifrost.ai">Home</a></head>`

	unset, err := New(Config{}, false)
	if err != nil {
		t.Fatal(err)
	}
	out := string(unset.RewriteShell(nil, []byte(shell)))
	if strings.Contains(out, "preconnect") || strings.Contains(out, "prefetch") || strings.Contains(out, "https://getbifrost.ai") {
		t.Fatalf("upstream hints not stripped:\n%s", out)
	}
	if !strings.Contains(out, "https://docs.getbifrost.ai/quickstart") {
		t.Fatalf("docs link should stay when docs_url is unset:\n%s", out)
	}

	pointed, err := New(Config{DocsURL: "https://docs.example.com/help"}, false)
	if err != nil {
		t.Fatal(err)
	}
	out = string(pointed.RewriteShell(nil, []byte(shell)))
	if strings.Contains(out, "getbifrost.ai") {
		t.Fatalf("docs origin not rewritten:\n%s", out)
	}
	if !strings.Contains(out, `href="https://docs.example.com/help/quickstart"`) || !strings.Contains(out, `href="https://docs.example.com/help"`) {
		t.Fatalf("rewritten docs links:\n%s", out)
	}
	if pointed.Status()["docs_url"] != "https://docs.example.com/help" || pointed.Status()["mode"] != modeCustom {
		t.Fatalf("status = %#v", pointed.Status())
	}

	relative, err := New(Config{DocsURL: "/docs"}, false)
	if err != nil {
		t.Fatal(err)
	}
	out = string(relative.RewriteShell(nil, []byte(`<a href="https://docs.getbifrost.ai/start">x</a>`)))
	if !strings.Contains(out, `href="/docs/start"`) {
		t.Fatalf("root-relative docs_url:\n%s", out)
	}

	hidden, err := New(Config{DocsURL: "hide"}, false)
	if err != nil {
		t.Fatal(err)
	}
	out = string(hidden.RewriteShell(nil, []byte(shell)))
	if strings.Contains(out, "getbifrost.ai") || !strings.Contains(out, `href="#"`) {
		t.Fatalf("hide docs_url:\n%s", out)
	}

	for _, bad := range []string{"javascript:alert(1)", "https://user:pass@docs.example.com", "docs.example.com", `https://docs.example.com/a"onclick=`} {
		if _, err := New(Config{DocsURL: bad}, false); err == nil {
			t.Errorf("docs_url %q should be rejected", bad)
		}
	}
}

func TestMaximLogoIntercept(t *testing.T) {
	t.Parallel()

	h, err := New(Config{}, false)
	if err != nil {
		t.Fatal(err)
	}
	nextCalled := false
	wrapped := h.Wrap(func(ctx *fasthttp.RequestCtx) {
		nextCalled = true
		ctx.SetStatusCode(fasthttp.StatusTeapot)
	})
	cases := []struct {
		path string
		want []byte
	}{
		{path: "/maxim-logo.webp", want: defaultIconLightSVG},
		{path: "/maxim-logo-dark.webp", want: defaultIconDarkSVG},
		{path: "/ui/maxim-logo-mark.webp", want: defaultIconLightSVG},
	}
	for _, tc := range cases {
		nextCalled = false
		ctx := runRequest(t, wrapped, fasthttp.MethodGet, tc.path)
		if nextCalled || ctx.Response.StatusCode() != fasthttp.StatusOK {
			t.Fatalf("GET %s status %d next %v", tc.path, ctx.Response.StatusCode(), nextCalled)
		}
		if string(ctx.Response.Header.ContentType()) != svgContentType {
			t.Fatalf("GET %s content type %q", tc.path, ctx.Response.Header.ContentType())
		}
		if !bytes.Equal(ctx.Response.Body(), tc.want) {
			t.Fatalf("GET %s did not return the O2 Router mark", tc.path)
		}
		head := runRequest(t, wrapped, fasthttp.MethodHead, tc.path)
		if head.Response.Header.ContentLength() != len(tc.want) || len(head.Response.Body()) != 0 {
			t.Fatalf("HEAD %s length", tc.path)
		}
	}
}

func pathDatas(svg []byte) []byte {
	var out []byte
	rest := svg
	for {
		i := bytes.Index(rest, []byte(`d="`))
		if i < 0 {
			return out
		}
		rest = rest[i+3:]
		j := bytes.IndexByte(rest, '"')
		if j < 0 {
			return append(out, rest...)
		}
		out = append(out, rest[:j]...)
		rest = rest[j+1:]
	}
}

func selectorBlock(t *testing.T, css, selector string) string {
	t.Helper()
	key := selector + " {"
	i := strings.Index(css, key)
	if i < 0 {
		t.Fatalf("missing %s block:\n%s", selector, css)
	}
	rest := css[i+len(key):]
	j := strings.Index(rest, "}")
	if j < 0 {
		t.Fatalf("unclosed %s block", selector)
	}
	return rest[:j]
}

func decl(t *testing.T, block, name string) string {
	t.Helper()
	needle := name + ": "
	i := strings.Index(block, needle)
	if i < 0 {
		t.Fatalf("missing %s in %s", name, block)
	}
	rest := block[i+len(needle):]
	semi := strings.Index(rest, ";")
	if semi < 0 {
		t.Fatalf("missing semicolon after %s", name)
	}
	return strings.TrimSpace(rest[:semi])
}

func mustParse(t *testing.T, color string) rgb {
	t.Helper()
	parsed, err := parseBrandColor(color)
	if err != nil {
		t.Fatalf("parse %s: %v", color, err)
	}
	return parsed
}
