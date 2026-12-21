package edge

import (
	"bytes"
	"net/url"
	"path"
	"strings"
	"testing"
)

// FuzzInvalidPath checks invalidPath's contract: a path it accepts decodes to
// a path that cleaning would not change, so whatever classifies the decoded
// path sees the same segments the raw path has. Empty segments are left out
// because the route table refuses "//" before matching.
func FuzzInvalidPath(f *testing.F) {
	for _, s := range []string{
		"/v1/chat/completions",
		"/bedrock/model/arn%3Aaws%3Abedrock%3Aus-east-1%3A1%3Ainference-profile%2Fus.anthropic.claude/converse",
		"/openai/openai/deployments/d/files%2F..%2Fimages%2Fgenerations",
		"/openai/openai/deployments/d/responses%2F/input_tokens",
		"/v1/%2e%2e/api",
		"/workspace/..foo",
		"/health/",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		if invalidPath(raw) || strings.Contains(raw, "//") {
			return
		}
		decoded, err := url.PathUnescape(raw)
		if err != nil {
			t.Fatalf("accepted %q, which does not decode: %v", raw, err)
		}
		if strings.ContainsFunc(decoded, isUnsafePathRune) {
			t.Fatalf("accepted %q, which decodes to unsafe characters", raw)
		}
		cleaned := path.Clean(decoded)
		if strings.HasSuffix(decoded, "/") && cleaned != "/" {
			cleaned += "/"
		}
		if cleaned != decoded {
			t.Fatalf("accepted %q, which decodes to %q and cleans to %q", raw, decoded, cleaned)
		}
	})
}

// FuzzClassifyAcceptedPath checks that Classify gives a path invalidPath
// accepts the same listener class whether it reads the raw or the decoded
// path, once the escapes in the segments Classify decides on are decoded.
// Escapes elsewhere may decode to anything, such as a Bedrock ARN.
func FuzzClassifyAcceptedPath(f *testing.F) {
	for _, s := range []string{"/api/providers", "/v1/mcp", "/v1%2Fmcp", "/health", "/%61pi/x", "/v1/m%63p"} {
		f.Add("GET", s)
	}
	f.Fuzz(func(t *testing.T, method, raw string) {
		if invalidPath(raw) || strings.Contains(raw, "//") {
			return
		}
		decoded, err := url.PathUnescape(raw)
		if err != nil {
			t.Fatalf("accepted %q, which does not decode", raw)
		}
		rawClass, _ := Classify(method, decodeDecidingSegments(raw))
		decodedClass, _ := Classify(method, decoded)
		if rawClass != decodedClass {
			t.Fatalf("%s %q: raw class %d, decoded class %d", method, raw, rawClass, decodedClass)
		}
	})
}

// decodeDecidingSegments decodes the first segment, and the second under /v1,
// and leaves the rest of p as is.
func decodeDecidingSegments(p string) string {
	segs := strings.SplitN(p, "/", 4)
	for i := 1; i < len(segs) && i <= 2; i++ {
		if i == 2 && segs[1] != "v1" {
			break
		}
		if d, err := url.PathUnescape(segs[i]); err == nil {
			segs[i] = d
		}
	}
	return strings.Join(segs, "/")
}

// FuzzForwardedHop compares forwardedHop with a plain split of every
// X-Forwarded-For line, empty lines contributing no entries.
func FuzzForwardedHop(f *testing.F) {
	f.Add("10.20.0.9, 203.0.113.7", uint8(1))
	f.Add("198.51.100.1\n203.0.113.7", uint8(2))
	f.Add("a,,b\n\n[2001:db8::1]:443", uint8(3))
	f.Add("0::\n,", uint8(1))
	f.Fuzz(func(t *testing.T, header string, h uint8) {
		hops := 1 + int(h%8)
		lines := bytes.Split([]byte(header), []byte{'\n'})
		got, gotOK := forwardedHop(lines, hops)

		var entries []string
		for _, l := range lines {
			if len(l) > 0 {
				entries = append(entries, strings.Split(string(l), ",")...)
			}
		}
		var want string
		var wantOK bool
		if hops <= len(entries) {
			addr, ok := parseForwardedAddr(strings.TrimSpace(entries[len(entries)-hops]))
			want, wantOK = addr.String(), ok
		}
		if gotOK != wantOK || (gotOK && got.String() != want) {
			t.Fatalf("forwardedHop(%q, %d) = %v %v, want %s %v", header, hops, got, gotOK, want, wantOK)
		}
	})
}
