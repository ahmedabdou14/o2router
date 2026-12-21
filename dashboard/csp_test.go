package dashboard_test

import (
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/fstest"

	"golang.org/x/net/html"
	"golang.org/x/net/html/atom"

	"github.com/ahmedabdou14/o2router/dashboard"
	"github.com/ahmedabdou14/o2router/dashboard/branding"
)

// TestCSP_AllowsEveryInlineScriptForEveryPreset serves the dashboard shell for
// each brand preset with air gap on and off, and checks that every inline
// script in the HTML actually served is allowed by its CSP while nothing else
// is. It uses the real built bundle when present, else a copy of its shell.
func TestCSP_AllowsEveryInlineScriptForEveryPreset(t *testing.T) {
	shells := map[string]string{"testdata": "testdata/index.html"}
	if _, err := os.Stat("../cmd/o2router-ui/ui/index.html"); err == nil {
		shells["built"] = "../cmd/o2router-ui/ui/index.html"
	}
	css := filepath.Join(t.TempDir(), "brand.css")
	if err := os.WriteFile(css, []byte("/* <script> in a comment */ body { color: red }"), 0o600); err != nil {
		t.Fatal(err)
	}
	brand := &branding.Config{
		Title: "Acme Gateway",
		Hosts: map[string]branding.Config{
			"stock.example": {UseStockBrand: true},
			"quote.example": {Title: `O'Brien "AI" </script>`, DocsURL: "hide"},
			"css.example":   {CustomCSSPath: css},
		},
	}
	for name, file := range shells {
		shell, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		for _, airGap := range []bool{true, false} {
			base := startWithUI(t, dashboard.FileConfig{AirGapUI: &airGap, Branding: brand}, fstest.MapFS{"index.html": {Data: shell}})
			for _, host := range []string{"", "stock.example", "quote.example", "css.example"} {
				headers := map[string]string{}
				if host != "" {
					headers["Host"] = host
				}
				resp, body := get(t, nil, base+"/", headers)
				csp := resp.Header.Get("Content-Security-Policy")
				if resp.StatusCode != http.StatusOK || csp == "" {
					t.Fatalf("%s host=%q air_gap=%v: %d csp=%q", name, host, airGap, resp.StatusCode, csp)
				}
				script := directive(csp, "script-src")
				scripts := parsedInlineScripts(t, body)
				for _, js := range scripts {
					sum := sha256.Sum256([]byte(js))
					if src := "'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) + "'"; !strings.Contains(script, src) {
						t.Errorf("%s host=%q air_gap=%v: inline script not allowed by %q", name, host, airGap, script)
					}
				}
				inline := len(scripts)
				if inline == 0 || strings.Count(script, "'sha256-") != inline {
					t.Errorf("%s host=%q air_gap=%v: %d inline scripts, script-src %q", name, host, airGap, inline, script)
				}
				if strings.Contains(script, "unsafe-inline") || strings.Contains(script, "unsafe-eval") {
					t.Errorf("script-src must not allow unsafe sources: %q", script)
				}
				connect := directive(csp, "connect-src")
				if airGap != !strings.Contains(connect, "https://") {
					t.Errorf("air_gap=%v connect-src %q", airGap, connect)
				}
				for _, d := range []string{"frame-ancestors 'none'", "object-src 'none'", "base-uri 'self'", "form-action 'self'", "worker-src 'self' blob:", "style-src 'self' 'unsafe-inline'"} {
					if !strings.Contains(csp, d) {
						t.Errorf("CSP lacks %q: %s", d, csp)
					}
				}
			}
		}
	}
}

// parsedInlineScripts returns the text of every HTML script element without
// a src attribute, as a browser's parser finds them.
func parsedInlineScripts(tb testing.TB, doc string) []string {
	tb.Helper()
	root, err := html.Parse(strings.NewReader(doc))
	if err != nil {
		tb.Fatal(err)
	}
	var out []string
	for n := range root.Descendants() {
		if n.Type != html.ElementNode || n.DataAtom != atom.Script || n.Namespace != "" || slices.ContainsFunc(n.Attr, func(a html.Attribute) bool { return a.Key == "src" }) {
			continue
		}
		var text strings.Builder
		for c := range n.ChildNodes() {
			text.WriteString(c.Data)
		}
		out = append(out, text.String())
	}
	return out
}

func directive(csp, name string) string {
	for d := range strings.SplitSeq(csp, ";") {
		if d = strings.TrimSpace(d); strings.HasPrefix(d, name+" ") {
			return d
		}
	}
	return ""
}

func startWithUI(t *testing.T, cfg dashboard.FileConfig, ui fstest.MapFS) string {
	t.Helper()
	return serveCfg(t, cfg, dashboard.Options{UI: ui})
}
