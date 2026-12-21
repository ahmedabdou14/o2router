package dashboard_test

import (
	"crypto/sha256"
	"encoding/base64"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/valyala/fasthttp"

	"github.com/ahmedabdou14/o2router/dashboard"
)

// FuzzSameOrigin checks that every Origin sameOrigin accepts is one a URL
// parser reads as an http(s) origin naming the request host, and https when
// the dashboard is https-only.
func FuzzSameOrigin(f *testing.F) {
	f.Add("https://dash.example", "dash.example:443", false)
	f.Add("http://dash.example:80", "DASH.example", true)
	f.Add("https://evil.example@dash.example", "dash.example", false)
	f.Add("https://dash.example/x", "dash.example", false)
	f.Add("null", "dash.example", false)
	f.Add("http://\xe4\x7f\x95", "\xff\x7f\x8d", false)
	f.Add("https://\u017ftatic.example", "static.example", false)
	f.Fuzz(func(t *testing.T, origin, host string, httpsOnly bool) {
		if origin == "" {
			return
		}
		var ctx fasthttp.RequestCtx
		ctx.Request.Header.SetHost(host)
		ctx.Request.Header.Set(fasthttp.HeaderOrigin, origin)
		if !dashboard.SameOrigin(&ctx, httpsOnly) {
			return
		}
		stored := string(ctx.Request.Header.Peek(fasthttp.HeaderOrigin))
		if !originOf(stored, string(ctx.Host()), httpsOnly) {
			t.Fatalf("accepted Origin %q for host %q (https only: %v)", stored, ctx.Host(), httpsOnly)
		}
	})
}

// originOf reports whether origin is, ignoring ASCII case only, an allowed
// scheme with the host, the host without a default port, or that plus one.
func originOf(origin, host string, httpsOnly bool) bool {
	schemes := []string{"https"}
	if !httpsOnly {
		schemes = append(schemes, "http")
	}
	bare := strings.TrimSuffix(strings.TrimSuffix(host, ":80"), ":443")
	for _, scheme := range schemes {
		for _, h := range []string{host, bare, bare + ":80", bare + ":443"} {
			if asciiLower(origin) == asciiLower(scheme+"://"+h) {
				return true
			}
		}
	}
	return false
}

func asciiLower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if 'A' <= c && c <= 'Z' {
			b[i] = c + 'a' - 'A'
		}
	}
	return string(b)
}

// FuzzInlineScriptHashes checks the CSP hashes against the inline scripts an
// HTML parser finds, so every script the browser runs is allowed.
func FuzzInlineScriptHashes(f *testing.F) {
	shell, err := os.ReadFile("testdata/index.html")
	if err != nil {
		f.Fatal(err)
	}
	f.Add(string(shell))
	f.Add(`<style>/* <script> */</style><script>a()</script>`)
	f.Add(`<title><script>x</script></title><script src=/a.js></script><script>b()</script >`)
	f.Add("<script data-x='a>b'>c()</script><!-- <script>d()</script> --><script>\r\ne()</script>")
	f.Add("<sCript/>0")
	f.Fuzz(func(t *testing.T, doc string) {
		got := dashboard.InlineScriptHashes([]byte(doc))
		for _, js := range parsedInlineScripts(t, doc) {
			sum := sha256.Sum256([]byte(js))
			if want := "sha256-" + base64.StdEncoding.EncodeToString(sum[:]); !slices.Contains(got, want) {
				t.Fatalf("script %q has no hash in %v", js, got)
			}
		}
	})
}
