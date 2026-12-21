package adminrbac_test

import (
	"bytes"
	"encoding/json/jsontext"
	"errors"
	"io"
	"net/url"
	"path"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/ahmedabdou14/o2router/internal/adminrbac"
)

func TestClassify(t *testing.T) {
	t.Parallel()
	cases := []struct {
		method, path string
		perm         adminrbac.Permission
		scrub        adminrbac.ScrubMode
	}{
		{"GET", "/api/logs", adminrbac.LogsRead, adminrbac.ScrubNone},
		{"DELETE", "/api/logs", adminrbac.LogsWrite, adminrbac.ScrubNone},
		// Static beats parameter: stats is an aggregate, not a log id.
		{"GET", "/api/logs/stats", adminrbac.LogsStats, adminrbac.ScrubNone},
		{"GET", "/api/logs/app-icons", adminrbac.LogsStats, adminrbac.ScrubNone},
		{"GET", "/api/logs/abc-123", adminrbac.LogsRead, adminrbac.ScrubNone},
		{"GET", "/api/logs/histogram/cost/by-provider", adminrbac.LogsStats, adminrbac.ScrubNone},
		{"GET", "/api/agents/history/top-agents", adminrbac.LogsStats, adminrbac.ScrubNone},
		{"GET", "/api/agents/history/run-1", adminrbac.LogsRead, adminrbac.ScrubNone},
		{"GET", "/api/agents/my-agent", adminrbac.AgentsRead, adminrbac.ScrubNone},
		{"POST", "/api/agents/my-agent/inspect", adminrbac.AgentsWrite, adminrbac.ScrubNone},
		{"GET", "/api/governance/virtual-keys", adminrbac.GovernanceRead, adminrbac.ScrubVirtualKeys},
		{"POST", "/api/governance/virtual-keys/vk-1/rotate", adminrbac.GovernanceWrite, adminrbac.ScrubVirtualKeys},
		{"GET", "/api/governance/teams/Team%20One", adminrbac.GovernanceRead, adminrbac.ScrubVirtualKeys},
		{"GET", "/api/governance/routing-rules/r1", adminrbac.RoutingRead, adminrbac.ScrubNone},
		{"PUT", "/api/routing/model-routers/r1/suggestions/s1/status", adminrbac.RoutingWrite, adminrbac.ScrubNone},
		{"GET", "/api/oauth/callback", adminrbac.MCPWrite, adminrbac.ScrubNone},
		{"POST", "/api/mcp/sessions/connect", adminrbac.All, adminrbac.ScrubNone},
		{"POST", "/api/skills/serve/codex/git-upload-pack", adminrbac.SkillsRead, adminrbac.ScrubNone},
		{"GET", "/api/skills/serve/s1/files/a/b/c.md", adminrbac.SkillsRead, adminrbac.ScrubNone},
		{"POST", "/api/session/ws-ticket", adminrbac.WSConnect, adminrbac.ScrubNone},
		{"GET", "/ws", adminrbac.WSConnect, adminrbac.ScrubNone},
		{"POST", "/api/rss/feeds", adminrbac.ConfigWrite, adminrbac.ScrubNone},
		{"GET", "/api/rss/items", adminrbac.StatusRead, adminrbac.ScrubNone},
		{"POST", "/api/session/setup", adminrbac.All, adminrbac.ScrubNone},
		// The UI shell needs /config to boot; Bifrost redacts it.
		{"GET", "/api/config", adminrbac.StatusRead, adminrbac.ScrubNone},
		{"PUT", "/api/config", adminrbac.ConfigWrite, adminrbac.ScrubNone},
		{"GET", "/api/config/metadata", adminrbac.ConfigRead, adminrbac.ScrubNone},
		{"GET", "/api/proxy-config", adminrbac.ConfigRead, adminrbac.ScrubNone},
	}
	for _, c := range cases {
		perm, scrub, known := adminrbac.Classify(c.method, c.path)
		if !known || perm != c.perm || scrub != c.scrub {
			t.Errorf("%s %s = %q %v %v, want %q %v", c.method, c.path, perm, scrub, known, c.perm, c.scrub)
		}
	}
}

func TestHasTemplate(t *testing.T) {
	t.Parallel()
	for tmpl, want := range map[string]bool{
		"/api/agents/{name}": true,
		"/api/skills/serve/{skill-name}/files/{filepath:*}": true,
		"/ws":                       true,
		"/api/agents/new-sensitive": false,
		"/api/agents/{id}":          false,
		"/api/agents":               true,
	} {
		if got := adminrbac.HasTemplate(tmpl); got != want {
			t.Errorf("HasTemplate(%q) = %v, want %v", tmpl, got, want)
		}
	}
}

func TestClassifyUnknownOrAmbiguousPaths(t *testing.T) {
	t.Parallel()
	for _, p := range []string{
		"", "/", "api/logs", "/api/new-feature", "/metrics", "/api/logs/", "/api//logs", "/api/logs/./stats",
		"/api/logs/../config", "/api/logs/%2e%2e", "/api/logs%2Fstats", "/api/logs/a%5cb", "/api/logs/a\\b",
		"/api/logs/a\x00", "/api/logs?x=1", "/api/skills/serve/s1/files",
	} {
		if perm, _, known := adminrbac.Classify("GET", p); known {
			t.Errorf("%q classified as %q", p, perm)
		}
	}
}

func TestBuiltinRoles(t *testing.T) {
	t.Parallel()
	p, err := adminrbac.NewPolicy(nil)
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		role, method, path string
		allowed, redact    bool
	}{
		{"admin", "POST", "/api/new-feature", true, false},
		{"admin", "GET", "/api/governance/virtual-keys", true, false},
		{"operator", "GET", "/api/governance/virtual-keys", true, true},
		{"operator", "POST", "/api/governance/virtual-keys", false, true},
		{"operator", "PUT", "/api/providers/openai", true, false},
		{"operator", "GET", "/api/plugins", false, false},
		{"operator", "GET", "/api/webhooks", false, false},
		{"auditor", "GET", "/api/o2router/audit", true, false},
		{"operator", "GET", "/api/o2router/cluster/events", true, false},
		{"auditor", "GET", "/api/o2router/cluster/events", true, false},
		{"auditor", "GET", "/api/webhooks", true, false},
		{"auditor", "PUT", "/api/providers/openai", false, false},
		{"auditor", "GET", "/api/governance/teams", true, true},
		{"viewer", "GET", "/api/logs/dashboard", true, false},
		{"viewer", "GET", "/api/logs/app-icons", true, false},
		{"viewer", "POST", "/api/agents/my-agent/inspect", false, false},
		{"operator", "POST", "/api/mcp/sessions/connect", false, false},
		{"viewer", "GET", "/api/logs", false, false},
		{"viewer", "GET", "/api/o2router/audit", false, false},
		{"viewer", "GET", "/api/o2router/cluster/events", false, false},
		{"viewer", "GET", "/api/governance/virtual-keys", false, true},
		{"viewer", "GET", "/ws", false, false},
		{"viewer", "POST", "/api/session/ws-ticket", false, false},
		{"viewer", "GET", "/api/warp/config", false, false},
		// Viewers get no MCP inventory, credential or OAuth flow access, self-service included.
		{"viewer", "GET", "/api/mcp/clients", false, false},
		{"viewer", "GET", "/api/mcp/per-user-headers/flows/f1", false, false},
		{"viewer", "PUT", "/api/mcp/per-user-headers/flows/f1", false, false},
		{"viewer", "POST", "/api/mcp/sessions/s1/reauth", false, false},
		{"viewer", "GET", "/api/oauth/per-user/flows/f1/start", false, false},
		{"viewer", "POST", "/api/mcp/sessions/connect", false, false},
	}
	for _, c := range cases {
		d := p.Grants([]string{c.role}).Decide(c.method, c.path)
		if d.Allowed != c.allowed || d.RedactVirtualKeys != c.redact {
			t.Errorf("%s %s %s = %+v, want allowed %v redact %v", c.role, c.method, c.path, d, c.allowed, c.redact)
		}
	}
	if d := p.Grants([]string{"viewer"}).Decide("GET", "/api/new-feature"); d.Required != adminrbac.All || d.Allowed {
		t.Errorf("unknown route: %+v", d)
	}
}

func TestCustomRoles(t *testing.T) {
	t.Parallel()
	p, err := adminrbac.NewPolicy(map[string][]string{
		"key-admin": {"governance:read", "governance:write", "virtual_keys:read_secrets"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := p.Roles(); !slices.Equal(got, []string{"admin", "operator", "auditor", "viewer", "key-admin"}) {
		t.Fatalf("roles = %v", got)
	}
	if got := p.Normalize([]string{"key-admin", "nope", "viewer", "viewer"}); !slices.Equal(got, []string{"viewer", "key-admin"}) {
		t.Fatalf("normalize = %v", got)
	}
	g := p.Grants([]string{"viewer", "key-admin"})
	if d := g.Decide("GET", "/api/governance/virtual-keys"); !d.Allowed || d.RedactVirtualKeys {
		t.Fatalf("key-admin: %+v", d)
	}
	if got := strings.Join(g.List(), ","); !strings.HasPrefix(got, "governance:read,governance:write,logs:stats") {
		t.Fatalf("list = %s", got)
	}

	for name, custom := range map[string]map[string][]string{
		"built-in name":      {"admin": {"status:read"}},
		"unknown permission": {"ops": {"logs:raed"}},
		"empty":              {"ops": {}},
		"bad name":           {"Ops,Admin": {"status:read"}},
	} {
		if _, err := adminrbac.NewPolicy(custom); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
}

func TestRedactVirtualKeys(t *testing.T) {
	t.Parallel()
	in := `{"virtual_keys":[{"id":"vk1","value":"custom-secret","budget":12345678901234567890},
	{"id":"vk2","value":{"value":"resolved","ref":"env.VK","type":"env"}}],
	"team":{"virtual_keys":[{"value":"sk-bf-abc"}]},"virtual_key":{"value":"x"},
	"note":"leaked sk-bf-def","html":"<b>&</b>","value":"top-level stays",
	"by_key":[{"sk-bf-ghi":{"sk\u002dbf-jkl":"\u0073k-bf-mno"}}]}`
	out, err := adminrbac.RedactVirtualKeys([]byte(in))
	if err != nil {
		t.Fatal(err)
	}
	s := string(out)
	for _, leak := range []string{"custom-secret", "resolved", "sk-bf-", `"value":"x"`, "ghi", "jkl", "mno"} {
		if strings.Contains(s, leak) {
			t.Errorf("%q survived: %s", leak, s)
		}
	}
	for _, keep := range []string{`"ref":"env.VK"`, `"type":"env"`, "12345678901234567890", `"html":"<b>&</b>"`, `"value":"top-level stays"`, `"value":"<redacted>"`} {
		if !strings.Contains(s, keep) {
			t.Errorf("%q lost: %s", keep, s)
		}
	}
	// The caller logs the error, so it must not quote a key.
	for _, bad := range []string{"", "not json", `{"a":1} {"b":2}`, `{"a":`, `{"sk-bf-1":tru}`, `{"sk-bf-2":[`} {
		if _, err := adminrbac.RedactVirtualKeys([]byte(bad)); err == nil || strings.Contains(err.Error(), "sk-bf-") {
			t.Errorf("%q: error %v", bad, err)
		}
	}
	// An error answer is only redacted when it may hold a key.
	for body, want := range map[string]bool{`{"error":"sk-bf-1"}`: true, `{"error":"sk\u002dbf-1"}`: true, `{"error":"bad key"}`: false} {
		if got := adminrbac.HasVirtualKey([]byte(body)); got != want {
			t.Errorf("HasVirtualKey(%s) = %v", body, got)
		}
	}
}

func FuzzRedactVirtualKeys(f *testing.F) {
	for _, seed := range []string{
		`{"virtual_keys":[{"id":"vk1","value":"sk-bf-1"},{"value":{"value":"x","ref":"env.VK"}}]}`,
		`{"sk-bf-":{}}`,
		`{"a":[{"b":{"sk-bf-1":[1,2.50,"x"]}}]}`,
		`["sk-bf-2",null,true,-0.0e+1]`,
		`{"virtual_key":{"value":null},"value":"kept"}`,
		"{\"a\":\"\xe2sk-bf-\",\"a\":\"\\ud800\"}",
	} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, in []byte) {
		lenient := []jsontext.Options{jsontext.AllowDuplicateNames(true), jsontext.AllowInvalidUTF8(true)}
		out, err := adminrbac.RedactVirtualKeys(in)
		if err != nil {
			if jsontext.Value(in).IsValid(lenient...) || strings.Contains(err.Error(), "sk-bf-") {
				t.Fatalf("%q: %v", in, err)
			}
			return
		}
		if strings.Contains(string(out), "sk-bf-") {
			t.Fatalf("key text survived in %s", out)
		}
		dec := jsontext.NewDecoder(bytes.NewReader(out), jsontext.AllowDuplicateNames(true))
		if !utf8.Valid(out) {
			t.Fatalf("output %q is not UTF-8", out)
		}
		for {
			tok, err := dec.ReadToken()
			if errors.Is(err, io.EOF) {
				break
			}
			if err != nil {
				t.Fatalf("output %s is not JSON: %v", out, err)
			}
			if tok.Kind() == jsontext.KindString && strings.Contains(tok.String(), "sk-bf-") {
				t.Fatalf("escaped key survived in %s", out)
			}
		}
	})
}

// FuzzClassify checks that a path Classify knows has one reading: cleaning or
// percent-decoding it cannot add segments, dot segments or separators, and the
// method never changes whether it is known or what is scrubbed.
func FuzzClassify(f *testing.F) {
	for _, seed := range []string{
		"/api/logs/stats", "/api/logs/a%2e%2E", "/api/skills/serve/s1/files/a/b.md", "/api/governance/teams/Team%20One",
		"/api/logs//x", "/api/logs/x/", "/ws", "/api/agents/a%5Cb",
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, p string) {
		perm, scrub, known := adminrbac.Classify("GET", p)
		wperm, wscrub, wknown := adminrbac.Classify("POST", p)
		if known != wknown || scrub != wscrub {
			t.Fatalf("%q: GET %v %v, POST %v %v", p, known, scrub, wknown, wscrub)
		}
		if !known {
			return
		}
		if perm == "" || wperm == "" || path.Clean(p) != p {
			t.Fatalf("%q known as %q/%q", p, perm, wperm)
		}
		dec, err := url.PathUnescape(p)
		if err != nil {
			return
		}
		if path.Clean(dec) != dec || strings.Count(dec, "/") != strings.Count(p, "/") || strings.ContainsAny(dec, "\\\x00") {
			t.Fatalf("%q known, but decodes to %q", p, dec)
		}
	})
}
