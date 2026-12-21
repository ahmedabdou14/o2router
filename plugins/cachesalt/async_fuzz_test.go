package cachesalt

import (
	"strings"
	"testing"

	"github.com/valyala/fasthttp"
)

// FuzzIsAsyncPathCoversFasthttp checks that the ZDR guard, which sees the raw
// path Bifrost's router dispatches on, blocks every request whose raw or
// fasthttp-normalized path falls under /v1/async.
func FuzzIsAsyncPathCoversFasthttp(f *testing.F) {
	for _, seed := range []string{
		"/v1/async/chat/completions",
		"/v1/chat/completions",
		"/v1//async/jobs",
		"/v1/%61sync/jobs",
		"/V1/ASYNC",
		"/x/../v1/async",
		"/v1/async%2fjobs?x=1",
		"http://host/v1/async/jobs",
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		var uri fasthttp.URI
		if err := uri.Parse(nil, []byte(raw)); err != nil {
			return
		}
		original := string(uri.PathOriginal())
		if (underAsync(original) || underAsync(string(uri.Path()))) && !isAsyncPath(original) {
			t.Fatalf("isAsyncPath(%q) = false, but fasthttp normalizes it to %q", original, uri.Path())
		}
	})
}

func underAsync(p string) bool {
	p = strings.ToLower(p)
	return p == asyncPathPrefix || strings.HasPrefix(p, asyncPathPrefix+"/")
}
