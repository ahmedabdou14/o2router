// Package branding serves O2 Router default or custom whitelabel UI assets
// (including per-host multi-brand presets), rewrites Bifrost's pre-hydration
// HTML shell with brand metadata and WCAG AA light/dark tokens, and enforces
// air-gap UI controls by stripping external hints and suppressing RSS feed endpoints.
// Canonical Threshold marks live in assets/*.svg and are embedded for the running gateway.
package branding

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"text/template"

	"github.com/valyala/fasthttp"
)

const (
	defaultTitle = "O2 Router"
	stockTitle   = "Bifrost"

	modeStockBifrost    = "stock_bifrost"
	modeO2RouterDefault = "o2router_default"
	modeCustom          = "custom"

	maxAssetBytes     = 1 << 20  // 1 MiB
	maxCustomCSSBytes = 64 << 10 // 64 KiB
	maxAccentLen      = 64

	svgContentType    = "image/svg+xml; charset=utf-8"
	assetCacheControl = "public, max-age=300"
	svgCSP            = "default-src 'none'; style-src 'unsafe-inline'; sandbox"

	rssSegment        = "/api/rss"
	rssSegmentSlash   = "/api/rss/"
	rssSuffixFeeds    = "/feeds"
	rssSuffixItems    = "/items"
	rssSuffixSettings = "/settings"
)

var (
	pathLogoLight = []byte("/bifrost-logo.webp")
	pathLogoDark  = []byte("/bifrost-logo-dark.webp")
	pathIconLight = []byte("/bifrost-icon.webp")
	pathIconDark  = []byte("/bifrost-icon-dark.webp")
	pathFavicon   = []byte("/favicon.ico")

	rssFeedsEmptyBody    = []byte(`{"feeds":[]}`)
	rssItemsEmptyBody    = []byte(`{"enabled":false,"items":[],"errors":[]}`)
	rssSettingsEmptyBody = []byte(`{"enabled":false}`)
	rssBlockedBody       = []byte(`{"error":{"type":"air_gap_ui","message":"RSS feeds are disabled in air-gap mode."}}`)

	origTitleTag       = []byte("<title>Bifrost</title>")
	origUpgrading      = []byte("Bifrost is upgrading")
	origCouldntLoad    = []byte("Bifrost couldn't load")
	origNewVersion     = []byte("A new version of Bifrost")
	origStillUpgrading = []byte("Bifrost is still upgrading")
	origAltBifrost     = []byte("alt=Bifrost")
	airGapFlagMeta     = []byte(`<meta name="o2router-air-gap" content="true" />`)

	safeAttrTokenRe = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)
	closeStyleRe    = regexp.MustCompile(`(?i)</style`)
	closeHeadRe     = regexp.MustCompile(`(?i)</head>`)
	externalHintRe  = regexp.MustCompile(`(?i)<link\b[^>]*getbifrost\.ai[^>]*/?>`)
	docsLinkRe      = regexp.MustCompile(`(?i)https?://docs\.getbifrost\.ai[^"'\\\s<>]*`)
)

const (
	docsURLHide = "hide"

	// fontCSS self-hosts the brand typefaces. dashboard/web/build.mjs copies the WOFF2 files
	// into the bundle's o2router-fonts/ directory; a bundle without them falls back
	// to system fonts.
	fontCSS = `@font-face { font-family: 'Archivo Variable'; font-style: normal; font-display: swap; font-weight: 100 900; font-stretch: 62% 125%; src: url(/o2router-fonts/archivo-latin-wdth-normal.woff2) format('woff2-variations'); }
@font-face { font-family: 'Fragment Mono'; font-style: normal; font-display: swap; font-weight: 400; src: url(/o2router-fonts/fragment-mono-latin-400-normal.woff2) format('woff2'); }
`

	// The rules after the token blocks stay unlayered so they win over the upstream
	// UI's Tailwind utilities: headings cap at 600, the gradient page title renders
	// as plain ink, and Fragment Mono ships one weight, so code never synthesizes bold.
	themeCSSTemplate = `:root {
  --font-geist-sans: 'Archivo Variable', ui-sans-serif, system-ui, sans-serif;
  --font-geist-mono: 'Fragment Mono', ui-monospace, 'SF Mono', Menlo, monospace;
  --bg: #f8f9fa;
  --surface: #f1f2f4;
  --raised: #ffffff;
  --ink: #111213;
  --body: #3d4148;
  --soft: #5c626b;
  --line: #dadde1;
  --line-strong: #868c95;
  --accent: {{light}};
  --accent-text: {{lightText}};
  --hl: #e4efea;
  --warn: #8a4b00;
  --bad: #b3261e;
  --primary: {{light}};
  --primary-foreground: #ffffff;
  --ring: {{light}};
  --control-border: #868c95;
  --background: #f8f9fa;
  --foreground: #111213;
  --input: #868c95;
}
.dark {
  --bg: #0e0f10;
  --surface: #1d2023;
  --raised: #16181a;
  --ink: #ecedee;
  --body: #c4c8cd;
  --soft: #9ba1a8;
  --line: #2a2d31;
  --line-strong: #6b7179;
  --accent: {{dark}};
  --accent-text: {{dark}};
  --hl: #14261f;
  --warn: #e8b05c;
  --bad: #f2867d;
  --primary: {{dark}};
  --primary-foreground: #0e0f10;
  --ring: {{dark}};
  --control-border: #6b7179;
  --background: #0e0f10;
  --foreground: #ecedee;
  --input: #6b7179;
}
#bp i { background: {{light}} !important; }
.dark #bp i { background: {{dark}} !important; }
.font-bold, .font-extrabold, .font-black { font-weight: 600; }
.from-primary.to-green-600 {
  background-image: none;
  color: var(--ink);
  -webkit-text-fill-color: currentColor;
}
code, pre, kbd, samp { font-weight: 400; font-synthesis: none; font-variant-ligatures: none; }
`
)

// Config configures O2 Router dashboard whitelabeling and branding overrides.
type Config struct {
	Title            string            `json:"title,omitempty" yaml:"title,omitempty"`
	UseStockBrand    bool              `json:"use_stock_brand,omitempty" yaml:"use_stock_brand,omitempty"`
	LogoLight        string            `json:"logo_light,omitempty" yaml:"logo_light,omitempty"`
	LogoDark         string            `json:"logo_dark,omitempty" yaml:"logo_dark,omitempty"`
	IconLight        string            `json:"icon_light,omitempty" yaml:"icon_light,omitempty"`
	IconDark         string            `json:"icon_dark,omitempty" yaml:"icon_dark,omitempty"`
	Favicon          string            `json:"favicon,omitempty" yaml:"favicon,omitempty"`
	AccentColor      string            `json:"accent_color,omitempty" yaml:"accent_color,omitempty"`
	AccentColorLight string            `json:"accent_color_light,omitempty" yaml:"accent_color_light,omitempty"`
	AccentColorDark  string            `json:"accent_color_dark,omitempty" yaml:"accent_color_dark,omitempty"`
	DocsURL          string            `json:"docs_url,omitempty" yaml:"docs_url,omitempty"`
	CustomCSSPath    string            `json:"custom_css,omitempty" yaml:"custom_css,omitempty"`
	Hosts            map[string]Config `json:"hosts,omitempty" yaml:"hosts,omitempty"`
}

type brandTheme struct {
	light     string
	lightText string
	dark      string
}

type cachedAsset struct {
	data        []byte
	contentType string
	isSVG       bool
}

// Handler serves cached brand assets and rewrites pre-hydration HTML shells.
type Handler struct {
	enabled  bool
	airGapUI bool
	mode     string
	title    string

	logoLight *cachedAsset
	logoDark  *cachedAsset
	iconLight *cachedAsset
	iconDark  *cachedAsset
	favicon   *cachedAsset

	customLogoLight bool
	customLogoDark  bool
	customIconLight bool
	customIconDark  bool
	customFavicon   bool

	accentLight       string
	accentDark        string
	accentTextLight   string
	accentLightCustom bool
	accentDarkCustom  bool
	docsURL           string
	hasCustomCSS      bool

	titleTagBytes       []byte
	upgradingBytes      []byte
	couldntLoadBytes    []byte
	newVersionBytes     []byte
	stillUpgradingBytes []byte
	altAttrBytes        []byte
	styleBlockBytes     []byte

	hosts map[string]*Handler
}

// New validates cfg, preloads any configured local assets and per-host presets
// into memory, and constructs a Handler ready for request-path asset serving
// and shell rewriting.
func New(cfg Config, airGapUI bool) (*Handler, error) {
	return newHandler(cfg, airGapUI, true)
}

func newHandler(cfg Config, airGapUI, allowHosts bool) (*Handler, error) {
	if !allowHosts && len(cfg.Hosts) > 0 {
		return nil, errors.New("branding: nested hosts are not allowed")
	}

	h, err := newBaseHandler(cfg, airGapUI)
	if err != nil {
		return nil, err
	}

	if allowHosts && len(cfg.Hosts) > 0 {
		hosts, err := loadHostPresets(cfg.Hosts, airGapUI)
		if err != nil {
			return nil, err
		}
		h.hosts = hosts
	}
	return h, nil
}

func newBaseHandler(cfg Config, airGapUI bool) (*Handler, error) {
	if err := rejectRetiredAccent(cfg.AccentColor); err != nil {
		return nil, err
	}
	if cfg.UseStockBrand {
		return &Handler{
			enabled:  false,
			airGapUI: airGapUI,
			mode:     modeStockBifrost,
			title:    stockTitle,
		}, nil
	}

	title := strings.TrimSpace(cfg.Title)
	if title == "" {
		title = defaultTitle
	}
	light, dark, lightText, lightCustom, darkCustom, err := resolveAccents(cfg.AccentColorLight, cfg.AccentColorDark)
	if err != nil {
		return nil, err
	}
	docsURL, err := validateDocsURL(cfg.DocsURL)
	if err != nil {
		return nil, err
	}
	customCSS, err := loadCustomCSS(cfg.CustomCSSPath)
	if err != nil {
		return nil, err
	}

	h := &Handler{
		enabled:           true,
		airGapUI:          airGapUI,
		title:             title,
		accentLight:       light,
		accentDark:        dark,
		accentTextLight:   lightText,
		accentLightCustom: lightCustom,
		accentDarkCustom:  darkCustom,
		docsURL:           docsURL,
		hasCustomCSS:      strings.TrimSpace(cfg.CustomCSSPath) != "",
	}
	if err := h.loadAssets(cfg); err != nil {
		return nil, err
	}
	h.mode = modeO2RouterDefault
	if h.hasCustomOverrides() {
		h.mode = modeCustom
	}
	h.precomputeRewrites(customCSS)
	return h, nil
}

func rejectRetiredAccent(color string) error {
	if strings.TrimSpace(color) == "" {
		return nil
	}
	return errors.New("branding: accent_color was removed; set accent_color_light and accent_color_dark")
}

func (h *Handler) hasCustomOverrides() bool {
	return h.title != defaultTitle ||
		h.customLogoLight ||
		h.customLogoDark ||
		h.customIconLight ||
		h.customIconDark ||
		h.customFavicon ||
		h.accentLightCustom ||
		h.accentDarkCustom ||
		h.docsURL != "" ||
		h.hasCustomCSS
}

func loadHostPresets(rawHosts map[string]Config, airGapUI bool) (map[string]*Handler, error) {
	keys := make([]string, 0, len(rawHosts))
	for rawHost := range rawHosts {
		keys = append(keys, rawHost)
	}
	slices.Sort(keys)

	hosts := make(map[string]*Handler, len(rawHosts))
	for _, rawHost := range keys {
		normHost, ok := normalizeHost(rawHost)
		if !ok {
			return nil, fmt.Errorf("branding: invalid host preset key %q", rawHost)
		}
		if _, exists := hosts[normHost]; exists {
			return nil, fmt.Errorf("branding: duplicate host preset %q", normHost)
		}
		child, err := newHandler(rawHosts[rawHost], airGapUI, false)
		if err != nil {
			return nil, fmt.Errorf("branding: host %q: %w", normHost, err)
		}
		hosts[normHost] = child
	}
	return hosts, nil
}

func (h *Handler) loadAssets(cfg Config) error {
	var err error
	if h.logoLight, h.customLogoLight, err = resolveAsset("logo_light", cfg.LogoLight, defaultLogoLightSVG); err != nil {
		return err
	}
	if h.logoDark, h.customLogoDark, err = resolveAsset("logo_dark", cfg.LogoDark, defaultLogoDarkSVG); err != nil {
		return err
	}
	if h.iconLight, h.customIconLight, err = resolveAsset("icon_light", cfg.IconLight, defaultIconLightSVG); err != nil {
		return err
	}
	if h.iconDark, h.customIconDark, err = resolveAsset("icon_dark", cfg.IconDark, defaultIconDarkSVG); err != nil {
		return err
	}
	if h.favicon, h.customFavicon, err = resolveAsset("favicon", cfg.Favicon, defaultFaviconSVG); err != nil {
		return err
	}
	return nil
}

func (h *Handler) precomputeRewrites(customCSS string) {
	escapedHTML := html.EscapeString(h.title)
	escapedJSHTML := template.JSEscapeString(escapedHTML)

	h.titleTagBytes = []byte("<title>" + escapedHTML + "</title>")
	h.upgradingBytes = []byte(escapedJSHTML + " is upgrading")
	h.couldntLoadBytes = []byte(escapedJSHTML + " couldn't load")
	h.newVersionBytes = []byte("A new version of " + escapedJSHTML)
	h.stillUpgradingBytes = []byte(escapedJSHTML + " is still upgrading")

	if safeAttrTokenRe.MatchString(escapedJSHTML) {
		h.altAttrBytes = []byte("alt=" + escapedJSHTML)
	} else {
		h.altAttrBytes = []byte(`alt=\'` + escapedJSHTML + `\'`)
	}

	h.styleBlockBytes = buildStyleBlock(brandTheme{
		light:     h.accentLight,
		lightText: h.accentTextLight,
		dark:      h.accentDark,
	}, customCSS)
}

// Wrap returns a fasthttp.RequestHandler that suppresses Bifrost RSS feed
// endpoints in air-gap mode, serves overridden brand assets on GET and HEAD
// requests (resolving per-host presets when configured), and forwards all
// other traffic to next with minimal overhead.
func (h *Handler) Wrap(next fasthttp.RequestHandler) fasthttp.RequestHandler {
	if h == nil || (!h.enabled && !h.airGapUI && len(h.hosts) == 0) {
		return next
	}
	return func(ctx *fasthttp.RequestCtx) {
		if h.serveIntercepted(ctx) {
			return
		}
		if next != nil {
			next(ctx)
		}
	}
}

func (h *Handler) serveIntercepted(ctx *fasthttp.RequestCtx) bool {
	if h.airGapUI && serveAirGapRSS(ctx) {
		return true
	}
	if !ctx.IsGet() && !ctx.IsHead() {
		return false
	}
	p := ctx.Path()
	if !isBrandAssetPath(p) {
		return false
	}
	target := h.resolveHost(ctx)
	if !target.enabled {
		return false
	}
	asset := target.matchAsset(p)
	if asset == nil {
		return false
	}
	serveAsset(ctx, asset)
	return true
}

func (h *Handler) resolveHost(ctx *fasthttp.RequestCtx) *Handler {
	if h == nil || ctx == nil || len(h.hosts) == 0 {
		return h
	}
	host, ok := normalizeHost(string(ctx.Host()))
	if !ok {
		return h
	}
	if preset, found := h.hosts[host]; found {
		return preset
	}
	return h
}

func serveAirGapRSS(ctx *fasthttp.RequestCtx) bool {
	rawBytes := ctx.Request.URI().PathOriginal()
	if len(rawBytes) == 0 {
		rawBytes = ctx.Path()
	}
	if !mightBeRSSPath(rawBytes) {
		return false
	}
	suffix, matched := matchAirGapRSSPath(string(rawBytes), string(ctx.Path()))
	if !matched {
		return false
	}
	if ctx.IsGet() || ctx.IsHead() {
		if body := emptyRSSBody(suffix); body != nil {
			serveJSON(ctx, fasthttp.StatusOK, body)
			return true
		}
	}
	serveJSON(ctx, fasthttp.StatusForbidden, rssBlockedBody)
	return true
}

func mightBeRSSPath(raw []byte) bool {
	for i := range raw {
		if raw[i] == '%' {
			return true
		}
		if i+2 < len(raw) &&
			(raw[i] == 'r' || raw[i] == 'R') &&
			(raw[i+1] == 's' || raw[i+1] == 'S') &&
			(raw[i+2] == 's' || raw[i+2] == 'S') {
			return true
		}
	}
	return false
}

func matchAirGapRSSPath(rawPath, decodedPath string) (suffix string, matched bool) {
	if strings.ContainsAny(rawPath, "\\\x00") {
		return "", rawContainsAPIRSS(rawPath) || rawContainsAPIRSS(decodedPath)
	}
	unescaped, err := url.PathUnescape(rawPath)
	if err != nil || strings.ContainsAny(unescaped, "\\\x00") || !strings.HasPrefix(unescaped, "/") {
		return "", rawContainsAPIRSS(rawPath) || rawContainsAPIRSS(decodedPath) || (err == nil && rawContainsAPIRSS(unescaped))
	}
	clean := strings.ToLower(path.Clean(unescaped))
	if idx := strings.Index(clean, rssSegmentSlash); idx >= 0 {
		return clean[idx+len(rssSegment):], true
	}
	if clean == rssSegment || strings.HasSuffix(clean, rssSegment) {
		return "", true
	}
	return "", false
}

func rawContainsAPIRSS(s string) bool {
	if s == "" {
		return false
	}
	lower := strings.ToLower(strings.ReplaceAll(s, "\\", "/"))
	return strings.Contains(lower, rssSegment)
}

func emptyRSSBody(suffix string) []byte {
	switch suffix {
	case rssSuffixFeeds:
		return rssFeedsEmptyBody
	case rssSuffixItems:
		return rssItemsEmptyBody
	case rssSuffixSettings:
		return rssSettingsEmptyBody
	default:
		return nil
	}
}

func serveJSON(ctx *fasthttp.RequestCtx, statusCode int, body []byte) {
	ctx.SetStatusCode(statusCode)
	ctx.SetContentType("application/json")
	ctx.Response.Header.Set("Cache-Control", "no-store")
	ctx.Response.Header.Set("X-Content-Type-Options", "nosniff")
	if ctx.IsHead() {
		ctx.Response.Header.SetContentLength(len(body))
		return
	}
	ctx.SetBody(body)
}

func (h *Handler) matchAsset(p []byte) *cachedAsset {
	switch {
	case bytes.Equal(p, pathLogoLight):
		return h.logoLight
	case bytes.Equal(p, pathLogoDark):
		return h.logoDark
	case bytes.Equal(p, pathIconLight):
		return h.iconLight
	case bytes.Equal(p, pathIconDark):
		return h.iconDark
	case bytes.Equal(p, pathFavicon):
		return h.favicon
	default:
		return h.matchMaximLogo(p)
	}
}

func isBrandAssetPath(p []byte) bool {
	if len(p) < 12 || p[0] != '/' {
		return false
	}
	if p[1] == 'b' || p[1] == 'f' || p[1] == 'm' {
		return true
	}
	return bytes.Contains(p, []byte("/maxim-logo"))
}

func (h *Handler) matchMaximLogo(p []byte) *cachedAsset {
	_, rest, ok := strings.CutLast(string(p), "/maxim-logo")
	if !ok || strings.Contains(rest, "/") || !strings.HasSuffix(rest, ".webp") {
		return nil
	}
	if strings.Contains(rest, "dark") {
		return h.iconDark
	}
	return h.iconLight
}

func serveAsset(ctx *fasthttp.RequestCtx, asset *cachedAsset) {
	ctx.SetStatusCode(fasthttp.StatusOK)
	ctx.SetContentType(asset.contentType)
	ctx.Response.Header.Set("Cache-Control", assetCacheControl)
	ctx.Response.Header.Set("X-Content-Type-Options", "nosniff")
	if asset.isSVG {
		ctx.Response.Header.Set("Content-Security-Policy", svgCSP)
	}
	if ctx.IsHead() {
		ctx.Response.Header.SetContentLength(len(asset.data))
		return
	}
	ctx.SetBody(asset.data)
}

// RewriteShell rewrites Bifrost's pre-hydration HTML shell for air-gapping,
// active brand titles/strings (resolved per request host when host presets are
// configured), and optional accent/custom CSS injection.
func (h *Handler) RewriteShell(ctx *fasthttp.RequestCtx, htmlBytes []byte) []byte {
	if h == nil {
		return htmlBytes
	}
	target := h.resolveHost(ctx)
	if !target.airGapUI && !target.enabled {
		return htmlBytes
	}

	out := bytes.Clone(htmlBytes)
	out = stripUpstreamLinkHints(out)
	if target.airGapUI {
		out = injectBeforeHeadClose(out, airGapFlagMeta)
	}
	if !target.enabled {
		return out
	}
	return applyBrandRewrites(out, target)
}

func applyBrandRewrites(out []byte, target *Handler) []byte {
	out = bytes.ReplaceAll(out, origTitleTag, target.titleTagBytes)
	out = bytes.ReplaceAll(out, origUpgrading, target.upgradingBytes)
	out = bytes.ReplaceAll(out, origCouldntLoad, target.couldntLoadBytes)
	out = bytes.ReplaceAll(out, origNewVersion, target.newVersionBytes)
	out = bytes.ReplaceAll(out, origStillUpgrading, target.stillUpgradingBytes)
	out = bytes.ReplaceAll(out, origAltBifrost, target.altAttrBytes)
	out = rewriteDocsLinks(out, target.docsURL)
	if len(target.styleBlockBytes) > 0 {
		out = injectBeforeHeadClose(out, target.styleBlockBytes)
	}
	return out
}

func injectBeforeHeadClose(htmlBytes, snippet []byte) []byte {
	loc := closeHeadRe.FindIndex(htmlBytes)
	if loc == nil {
		return htmlBytes
	}
	at := loc[0]
	injected := make([]byte, 0, len(htmlBytes)+len(snippet))
	injected = append(injected, htmlBytes[:at]...)
	injected = append(injected, snippet...)
	injected = append(injected, htmlBytes[at:]...)
	return injected
}

// Status returns a strictly secret-free and filesystem-path-free branding summary
// for GET /api/o2router/status.
func (h *Handler) Status() map[string]any {
	if h == nil {
		return map[string]any{
			"enabled":             false,
			"title":               stockTitle,
			"mode":                modeStockBifrost,
			"custom_logo_light":   false,
			"custom_logo_dark":    false,
			"custom_icon_light":   false,
			"custom_icon_dark":    false,
			"custom_favicon":      false,
			"accent_color":        "",
			"accent_color_light":  "",
			"accent_color_dark":   "",
			"docs_url":            "",
			"has_custom_css":      false,
			"air_gap_ui":          false,
			"air_gap_rss_blocked": false,
			"host_preset_count":   0,
		}
	}
	return map[string]any{
		"enabled":             h.enabled,
		"title":               h.title,
		"mode":                h.mode,
		"custom_logo_light":   h.customLogoLight,
		"custom_logo_dark":    h.customLogoDark,
		"custom_icon_light":   h.customIconLight,
		"custom_icon_dark":    h.customIconDark,
		"custom_favicon":      h.customFavicon,
		"accent_color":        h.accentLight,
		"accent_color_light":  h.accentLight,
		"accent_color_dark":   h.accentDark,
		"docs_url":            h.docsURL,
		"has_custom_css":      h.hasCustomCSS,
		"air_gap_ui":          h.airGapUI,
		"air_gap_rss_blocked": h.airGapUI,
		"host_preset_count":   len(h.hosts),
	}
}

func normalizeHost(raw string) (string, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", false
	}
	if strings.HasPrefix(s, "[") {
		return normalizeBracketedIPv6(s)
	}
	if strings.Count(s, ":") > 1 {
		return normalizeIPv6(s)
	}
	host := s
	if strings.Contains(s, ":") {
		h, port, err := net.SplitHostPort(s)
		if err != nil || !isValidPort(port) {
			return "", false
		}
		host = h
	}
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if !isValidHostName(host) {
		return "", false
	}
	return host, true
}

func normalizeBracketedIPv6(s string) (string, bool) {
	if h, port, err := net.SplitHostPort(s); err == nil {
		if !isValidPort(port) {
			return "", false
		}
		return normalizeIPv6(h)
	}
	if strings.HasSuffix(s, "]") && strings.Count(s, "[") == 1 && strings.Count(s, "]") == 1 {
		return normalizeIPv6(s[1 : len(s)-1])
	}
	return "", false
}

func normalizeIPv6(raw string) (string, bool) {
	ip := net.ParseIP(raw)
	if ip == nil || ip.To4() != nil {
		return "", false
	}
	return strings.ToLower(ip.String()), true
}

func isValidPort(port string) bool {
	if port == "" || len(port) > 5 {
		return false
	}
	for i := range len(port) {
		if port[i] < '0' || port[i] > '9' {
			return false
		}
	}
	n, err := strconv.Atoi(port)
	return err == nil && n >= 1 && n <= 65535
}

func isValidHostName(host string) bool {
	if host == "" || len(host) > 253 {
		return false
	}
	for label := range strings.SplitSeq(host, ".") {
		if label == "" || len(label) > 63 {
			return false
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := range len(label) {
			c := label[i]
			if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
				return false
			}
		}
	}
	return true
}

func resolveAsset(field, filePath string, defaultSVG []byte) (*cachedAsset, bool, error) {
	trimmed := strings.TrimSpace(filePath)
	if trimmed == "" {
		return &cachedAsset{
			data:        bytes.Clone(defaultSVG),
			contentType: svgContentType,
			isSVG:       true,
		}, false, nil
	}
	data, err := readBoundedFile(field, trimmed, maxAssetBytes, true)
	if err != nil {
		return nil, false, err
	}
	ct, err := detectAssetContentType(field, trimmed, data)
	if err != nil {
		return nil, false, err
	}
	return &cachedAsset{
		data:        data,
		contentType: ct,
		isSVG:       strings.HasPrefix(strings.ToLower(ct), "image/svg+xml"),
	}, true, nil
}

func loadCustomCSS(filePath string) (string, error) {
	trimmed := strings.TrimSpace(filePath)
	if trimmed == "" {
		return "", nil
	}
	data, err := readBoundedFile("custom_css", trimmed, maxCustomCSSBytes, false)
	if err != nil {
		return "", err
	}
	return neutralizeStyleClose(string(data)), nil
}

func readBoundedFile(field, rawPath string, maxBytes int64, rejectEmpty bool) ([]byte, error) {
	cleaned := filepath.Clean(rawPath)
	f, err := os.Open(cleaned)
	if err != nil {
		return nil, fmt.Errorf("branding: open %s: %w", field, err)
	}
	defer func() { _ = f.Close() }()

	info, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("branding: stat %s: %w", field, err)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("branding: %s must be a regular file", field)
	}
	if info.Size() > maxBytes {
		return nil, fmt.Errorf("branding: %s exceeds maximum size of %d bytes", field, maxBytes)
	}

	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, fmt.Errorf("branding: read %s: %w", field, err)
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("branding: %s exceeds maximum size of %d bytes", field, maxBytes)
	}
	if rejectEmpty && len(data) == 0 {
		return nil, fmt.Errorf("branding: %s file is empty", field)
	}
	return data, nil
}

func detectAssetContentType(field, filePath string, data []byte) (string, error) {
	switch strings.ToLower(filepath.Ext(filePath)) {
	case ".svg":
		return svgContentType, nil
	case ".webp":
		return "image/webp", nil
	case ".png":
		return "image/png", nil
	case ".ico":
		return "image/x-icon", nil
	case ".jpg", ".jpeg":
		return "image/jpeg", nil
	default:
		ct := http.DetectContentType(data)
		if !strings.HasPrefix(strings.ToLower(ct), "image/") {
			return "", fmt.Errorf("branding: %s has unsupported content type %q (expected an image file)", field, ct)
		}
		return ct, nil
	}
}

func validateDocsURL(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", nil
	}
	switch strings.ToLower(s) {
	case "hide", "off", "none", "false":
		return docsURLHide, nil
	}
	if strings.HasPrefix(s, "/") && !strings.HasPrefix(s, "//") && !strings.ContainsAny(s, " \t\r\n\"'<>\\") {
		return s, nil
	}
	parsed, err := url.Parse(s)
	if err != nil || parsed.Host == "" || parsed.User != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") {
		return "", fmt.Errorf("branding: invalid docs_url %q (expected an http(s) URL, a root-relative path, or hide)", raw)
	}
	if strings.ContainsAny(s, " \t\r\n\"'<>\\") {
		return "", fmt.Errorf("branding: invalid docs_url %q (expected an http(s) URL, a root-relative path, or hide)", raw)
	}
	return s, nil
}

func neutralizeStyleClose(css string) string {
	for closeStyleRe.MatchString(css) {
		css = closeStyleRe.ReplaceAllStringFunc(css, func(m string) string {
			return `<\/` + m[2:]
		})
	}
	return css
}

func buildStyleBlock(theme brandTheme, customCSS string) []byte {
	css := fontCSS + strings.NewReplacer(
		"{{light}}", theme.light,
		"{{lightText}}", theme.lightText,
		"{{dark}}", theme.dark,
	).Replace(themeCSSTemplate)
	if customCSS != "" {
		css += "\n" + customCSS
	}
	return []byte(`<style id="o2router-branding">` + css + `</style>`)
}

func stripUpstreamLinkHints(data []byte) []byte {
	return externalHintRe.ReplaceAllFunc(data, func(tag []byte) []byte {
		lower := bytes.ToLower(tag)
		if bytes.Contains(lower, []byte("prefetch")) || bytes.Contains(lower, []byte("preconnect")) {
			return nil
		}
		return tag
	})
}

func rewriteDocsLinks(html []byte, docsURL string) []byte {
	if docsURL == "" || !bytes.Contains(bytes.ToLower(html), []byte("docs.getbifrost.ai")) {
		return html
	}
	if docsURL == docsURLHide {
		return docsLinkRe.ReplaceAll(html, []byte("#"))
	}
	base := strings.TrimRight(docsURL, "/")
	return docsLinkRe.ReplaceAllFunc(html, func(match []byte) []byte {
		return append([]byte(base), docsLinkSuffix(match)...)
	})
}

func docsLinkSuffix(match []byte) []byte {
	lower := bytes.ToLower(match)
	for _, origin := range []string{"https://docs.getbifrost.ai", "http://docs.getbifrost.ai"} {
		if bytes.HasPrefix(lower, []byte(origin)) {
			return match[len(origin):]
		}
	}
	return nil
}

// UnmarshalJSON decodes branding config strictly, which encoding/json skips
// for a type with its own UnmarshalJSON, and names the replacement for the
// retired use_stock_bifrost_brand key. accent_color still decodes so New can
// explain its removal.
func (c *Config) UnmarshalJSON(data []byte) error {
	type plain Config
	aux := struct {
		*plain
		Retired json.RawMessage `json:"use_stock_bifrost_brand"`
	}{plain: (*plain)(c)}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&aux); err != nil {
		return err
	}
	if aux.Retired != nil {
		return errors.New("branding: use_stock_bifrost_brand was removed; rename it to use_stock_brand")
	}
	return nil
}
