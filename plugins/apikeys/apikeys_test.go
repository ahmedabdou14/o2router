package apikeys

import (
	"context"
	"encoding/json"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/framework/grant"
	"go.opentelemetry.io/otel/attribute"

	"github.com/ahmedabdou14/o2router/internal/clientip"
	"github.com/ahmedabdou14/o2router/internal/keypolicy"
	"github.com/ahmedabdou14/o2router/internal/metrictest"
	"github.com/ahmedabdou14/o2router/plugin"
)

func TestKeyFormat(t *testing.T) {
	t.Parallel()
	secret, hash, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	if len(secret) != SecretLen || SecretLen != 56 || !strings.HasPrefix(secret, Prefix) {
		t.Fatalf("secret %q has length %d", secret, len(secret))
	}
	if !IsWellFormed(secret) || hash != HashKey(secret) || len(hash) != 64 {
		t.Fatalf("generated key does not validate")
	}
	other, _, _ := GenerateKey()
	for _, bad := range []string{
		"",
		secret[:SecretLen-1],
		secret + "0",
		"sk-bf-" + secret[6:],
		secret[:len(Prefix)] + other[len(Prefix):len(Prefix)+bodyLen] + secret[len(Prefix)+bodyLen:],
		secret[:len(Prefix)+3] + "!" + secret[len(Prefix)+4:],
	} {
		if IsWellFormed(bad) {
			t.Errorf("accepted %q", bad)
		}
	}
}

func newTestPlugin(t *testing.T, mode string, keys ...StaticKey) (*Plugin, map[string]string) {
	t.Helper()
	secrets := map[string]string{}
	for i := range keys {
		secret, hash, err := GenerateKey()
		if err != nil {
			t.Fatal(err)
		}
		keys[i].Hash = hash
		secrets[keys[i].ID] = secret
	}
	p, err := New(t.Context(), Config{
		Backend: BackendStatic, Mode: mode, Keys: keys,
		DBPath:    filepath.Join(t.TempDir(), "keys.db"),
		Providers: []string{"openai", "anthropic"},
	}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = p.Cleanup() })
	return p, secrets
}

func preAuth(t *testing.T, p *Plugin, headers map[string]string) (*schemas.BifrostContext, *schemas.HTTPResponse) {
	t.Helper()
	ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
	resp, err := p.HTTPTransportPreAuthHook(ctx, &schemas.HTTPRequest{Headers: headers})
	if err != nil {
		t.Fatal(err)
	}
	return ctx, resp
}

func TestConfigRejectsBadKeys(t *testing.T) {
	t.Parallel()
	good := StaticKey{ID: "a", Hash: strings.Repeat("a", 64)}
	for name, cfg := range map[string]Config{
		"no backend":       {},
		"postgres":         {Backend: BackendPostgres},
		"unknown mode":     {Backend: BackendStatic, Mode: "open"},
		"bad hash":         {Backend: BackendStatic, Keys: []StaticKey{{ID: "a", Hash: "sk-inl-plaintext"}}},
		"bad id":           {Backend: BackendStatic, Keys: []StaticKey{{ID: "a b", Hash: good.Hash}}},
		"duplicate id":     {Backend: BackendStatic, Keys: []StaticKey{good, {ID: "a", Hash: strings.Repeat("b", 64)}}},
		"duplicate hash":   {Backend: BackendStatic, Keys: []StaticKey{good, {ID: "b", Hash: good.Hash}}},
		"bad network":      {Backend: BackendStatic, Keys: []StaticKey{{ID: "a", Hash: good.Hash, CIDRs: []string{"10.0.0.1"}}}},
		"bad scope subnet": {Backend: BackendStatic, Keys: []StaticKey{{ID: "a", Hash: good.Hash, Team: Scope{CIDRs: []string{"nope"}}}}},
		"host bits":        {Backend: BackendStatic, Keys: []StaticKey{{ID: "a", Hash: good.Hash, User: Scope{CIDRs: []string{"10.0.0.1/8"}}}}},
		"mapped range":     {Backend: BackendStatic, Keys: []StaticKey{{ID: "a", Hash: good.Hash, Customer: Scope{CIDRs: []string{"::ffff:10.0.0.0/104"}}}}},
		"bare dedicated":   {Backend: BackendStatic, Keys: []StaticKey{{ID: "a", Hash: good.Hash, DedicatedModels: []string{"gpt-4o"}}}},
		"bare fallback":    {Backend: BackendStatic, Keys: []StaticKey{{ID: "a", Hash: good.Hash, DefaultFallbacks: []string{"openai/x", "gpt-4o"}}}},
		"no provider":      {Backend: BackendStatic, Keys: []StaticKey{{ID: "a", Hash: good.Hash, DefaultFallbacks: []string{"/gpt-4o"}}}},
		"no model":         {Backend: BackendStatic, Keys: []StaticKey{{ID: "a", Hash: good.Hash, DedicatedModels: []string{"openai/"}}}},
		"padded target":    {Backend: BackendStatic, Keys: []StaticKey{{ID: "a", Hash: good.Hash, DedicatedModels: []string{" openai/gpt-4o"}}}},
		"empty model path": {Backend: BackendStatic, Keys: []StaticKey{{ID: "a", Hash: good.Hash, DedicatedModels: []string{"openai//"}}}},
	} {
		if _, err := New(t.Context(), cfg, Options{}); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestAuthenticationMetrics(t *testing.T) {
	t.Parallel()
	rec := metrictest.New(t)
	secret, hash, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	p, err := New(t.Context(), Config{Backend: BackendStatic, Keys: []StaticKey{{ID: "test", Hash: hash}}}, Options{Meter: rec})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = p.Cleanup() })
	if _, resp := preAuth(t, p, map[string]string{"x-api-key": secret}); resp != nil {
		t.Fatal("configured key refused")
	}
	if _, resp := preAuth(t, p, nil); resp == nil || resp.StatusCode != http.StatusUnauthorized {
		t.Fatal("missing key not refused")
	}
	rec.Sum(t, "o2router.apikeys.requests", "{request}", 1, attribute.String("outcome", "accepted"))
	rec.Sum(t, "o2router.apikeys.requests", "{request}", 1, attribute.String("outcome", "rejected"))
	rec.Sum(t, "o2router.apikeys.rejections", "{request}", 1, attribute.String("code", "missing_api_key"))
}

func TestStoreLookup(t *testing.T) {
	t.Parallel()
	expires := time.UnixMilli(1_900_000_000_000)
	p, secrets := newTestPlugin(t, "", StaticKey{
		ID: "k", Name: "Key", AllowedModels: []string{"gpt-4o"}, ExpiresAt: &expires,
		Customer: Scope{ID: "c", Name: "Cust", CIDRs: []string{"10.0.0.0/8"}},
	})
	key, err := p.store.Lookup(t.Context(), HashKey(secrets["k"]))
	if err != nil || key == nil {
		t.Fatalf("lookup: %v %v", key, err)
	}
	want := netip.MustParsePrefix("10.0.0.0/8")
	if key.ID != "inlk_k" || key.Name != "Key" || key.CustomerName != "Cust" || !key.ExpiresAt.Equal(expires) ||
		!slices.Equal(key.AllowedModels, []string{"gpt-4o"}) || key.AllowedMCPTools == nil ||
		!slices.Equal(key.CustomerCIDRs, []netip.Prefix{want}) || !key.RevokedAt.IsZero() {
		t.Fatalf("key = %+v", key)
	}
	if missing, err := p.store.Lookup(t.Context(), strings.Repeat("0", 64)); missing != nil || err != nil {
		t.Fatalf("unknown hash: %v %v", missing, err)
	}
	if n, err := p.store.Count(t.Context()); n != 1 || err != nil {
		t.Fatalf("count = %d %v", n, err)
	}
	if _, err := p.store.reader.ExecContext(t.Context(), "DELETE FROM inland_api_keys"); err == nil {
		t.Fatal("reader handle accepted a write")
	}

	path := filepath.Join(t.TempDir(), "fresh.db")
	s, err := OpenStore(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("store file mode = %v %v", info.Mode(), err)
	}
}

func TestPreAuthModes(t *testing.T) {
	t.Parallel()
	exclusive, secrets := newTestPlugin(t, "", StaticKey{ID: "k", AllowedModels: []string{"*"}, DedicatedModels: []string{"my-vllm/llama-3/8b"}, DefaultFallbacks: []string{"openai/m"}})
	hybrid, _ := newTestPlugin(t, ModeHybrid)

	headers := map[string]string{"Authorization": "Bearer " + secrets["k"], clientip.Header: "10.0.0.1"}
	ctx, resp := preAuth(t, exclusive, headers)
	if resp != nil {
		t.Fatalf("valid key refused: %s", resp.Body)
	}
	if headers["Authorization"] != "" || headers[clientip.Header] != "" {
		t.Fatalf("secret or client address left on the request: %v", headers)
	}
	cred, _ := ctx.Value(schemas.BifrostContextKeyAuthCredential).(schemas.Credential)
	if cred.Kind != string(CredentialKind) || cred.Value != "inlk_k" {
		t.Fatalf("credential = %+v", cred)
	}
	if pol, ok := keypolicy.From(ctx); !ok || !slices.Equal(pol.DedicatedModels, []string{"my-vllm/llama-3/8b"}) || !slices.Equal(pol.DefaultFallbacks, []string{"openai/m"}) {
		t.Fatalf("policy = %+v", pol)
	}

	bifrostKey := map[string]string{"x-bf-vk": "sk-bf-v1-abc"}
	if _, resp := preAuth(t, exclusive, bifrostKey); resp == nil || resp.StatusCode != http.StatusUnauthorized {
		t.Fatal("exclusive mode let a Bifrost key through")
	}
	ctx, resp = preAuth(t, hybrid, bifrostKey)
	if resp != nil || ctx.Value(resolvedKeyCtx{}) != nil || bifrostKey["x-bf-vk"] != "sk-bf-v1-abc" {
		t.Fatalf("hybrid mode touched a Bifrost key: %v", resp)
	}
	both := map[string]string{"x-api-key": secrets["k"], "x-bf-direct-key": "true"}
	if _, resp := preAuth(t, hybrid, both); resp == nil || resp.StatusCode != http.StatusBadRequest {
		t.Fatal("hybrid mode accepted mixed credentials")
	}
	same := map[string]string{"x-api-key": secrets["k"], "Authorization": "bearer " + secrets["k"]}
	if _, resp := preAuth(t, exclusive, same); resp != nil {
		t.Fatalf("the same key in two headers was refused: %s", resp.Body)
	}

	body, _ := json.Marshal(exclusive.Status())
	if strings.Contains(string(body), secrets["k"]) || strings.Contains(string(body), HashKey(secrets["k"])) {
		t.Fatal("status leaks key material")
	}
}

func TestEnsureGrant(t *testing.T) {
	t.Parallel()
	p, secrets := newTestPlugin(t, "", StaticKey{
		ID: "k", Name: "Key", AllowedModels: []string{"gpt-4o", "anthropic/claude"},
		User: Scope{ID: "u", Email: "u@example.test"}, Team: Scope{ID: "t"}, Customer: Scope{ID: "c"},
	})

	bare := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
	p.ensureGrant(bare)
	if bare.Grant() != nil {
		t.Fatal("a request without a key got a grant")
	}

	ctx, resp := preAuth(t, p, map[string]string{"x-goog-api-key": secrets["k"]})
	if resp != nil {
		t.Fatal(resp.StatusCode)
	}
	p.ensureGrant(ctx)
	g := ctx.Grant()
	first := g.Access()
	p.ensureGrant(ctx)
	if g.Access() != first {
		t.Fatal("ensureGrant rebuilt an installed access")
	}
	id := g.Identity()
	if id.Credential().Kind != string(CredentialKind) || id.VirtualKey().ID != "inlk_k" || id.User().ID != "u" ||
		id.Teams()[0].ID != "t" || id.Customers()[0].ID != "c" {
		t.Fatalf("identity = %+v", id)
	}
	if got, _ := ctx.Value(schemas.BifrostContextKeyGovernanceVirtualKeyID).(string); got != "inlk_k" { //nolint:staticcheck // asserting the fallback key is stamped
		t.Fatalf("fallback virtual key id = %q", got)
	}
	if !slices.Equal(first.GrantedProvidersForModel("gpt-4o"), []string{"openai", "anthropic"}) ||
		!slices.Equal(first.GrantedProvidersForModel("claude"), []string{"anthropic"}) {
		t.Fatal("provider permits not materialized")
	}
}

func TestAccess(t *testing.T) {
	t.Parallel()
	now := time.Now()
	providers := []string{"openai", "together"}
	acc := buildAccess(&Key{
		ID: "inlk_k", AllowedModels: []string{"gpt-4o", "together/meta/llama", "meta/llama-guard"},
		AllowedMCPTools: []string{"github-search", "slack-*"},
	}, providers, now)

	for _, tc := range []struct {
		provider, model string
		want            bool
	}{
		{"openai", "gpt-4o", true},
		{"together", "gpt-4o", true},
		{"openai", "gpt-4o-mini", false},
		{"together", "meta/llama", true},
		{"openai", "meta/llama", false},
		{"openai", "meta/llama-guard", true},
		{"bedrock", "gpt-4o", false},
	} {
		if got := acc.IsModelAllowed(tc.provider, tc.model); got != tc.want {
			t.Errorf("IsModelAllowed(%s, %s) = %v", tc.provider, tc.model, got)
		}
	}

	for tool, want := range map[string]bool{
		"github-search": true, "github-delete": false, "github-*": true,
		"slack-post": true, "slack-*": true, "jira-*": false, "": false,
	} {
		if got := acc.IsMCPToolAllowed(tool); got != want {
			t.Errorf("IsMCPToolAllowed(%q) = %v", tool, got)
		}
	}
	if got := acc.NarrowMCPToolIncludeList([]string{"github-*", "slack-post", "jira-x"}); !slices.Equal(got, []string{"github-search", "slack-post"}) {
		t.Errorf("narrowed = %v", got)
	}
	if got := acc.DeniedPermitsForMCPTool("jira-x"); len(got) != 1 || got[0].ID() != "inlk_k" {
		t.Errorf("denied permits = %v", got)
	}

	none := buildAccess(&Key{ID: "inlk_n", AllowedModels: []string{}, AllowedMCPTools: []string{}}, providers, now)
	if none.IsModelAllowed("openai", "gpt-4o") || none.IsMCPToolAllowed("github-search") || none.MCPToolIncludeList() == nil {
		t.Error("empty allowlists must deny everything")
	}
	all := buildAccess(&Key{ID: "inlk_a", AllowedModels: []string{"*"}, AllowedMCPTools: []string{"*"}}, providers, now)
	if !all.IsModelAllowed("openai", "anything") || !all.IsMCPToolAllowed("any-tool") || all.MCPToolIncludeList() != nil {
		t.Error("wildcards must allow everything")
	}

	// Governance unions a default-allowed agent permit into the bases before
	// checking agents (governance main.go defaultAgentPermit and PreA2AHook).
	agent := grant.NewPermit("agent_default", "agent_default", "default agent access", true, false, nil, nil, grant.WithAgentPermits([]string{"helper"}))
	widened := grant.NewAccess(append(all.Bases(), agent), "", all.Scoping(), grant.CompositionMode(all.Mode()), nil)
	if widened.IsAgentAllowed("helper") {
		t.Error("default agent permit widened the key")
	}

	expired := buildAccess(&Key{ID: "inlk_e", ExpiresAt: now.Add(-time.Second), RevokedAt: now}, providers, now)
	if p := expired.Bases()[0]; !p.IsExpired() || p.IsActive() {
		t.Error("expired and revoked keys must build unusable permits")
	}
}

func TestFactory(t *testing.T) {
	t.Parallel()
	f := Factory()
	if f.Placement != schemas.PluginPlacementPreBuiltin || f.Order != -950 {
		t.Fatalf("placement %s %d", f.Placement, f.Order)
	}
	reg := plugin.NewStatusRegistry()
	p, err := f.New(t.Context(), map[string]any{"enabled": false, "backend": "static"}, plugin.Deps{Status: reg})
	if p != nil || err != nil {
		t.Fatalf("disabled section built %v %v", p, err)
	}
	p, err = f.New(t.Context(), map[string]any{"enabled": true, "backend": "static"}, plugin.Deps{Status: reg})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = p.Cleanup() })
	if _, ok := reg.Snapshot()["apikeys"]; !ok {
		t.Fatal("status not registered")
	}
}

// FuzzIsWellFormed checks that every 32 byte body makes a key that validates,
// and that changing any one byte of it makes one that does not.
func FuzzIsWellFormed(f *testing.F) {
	f.Add(make([]byte, 32), 0, byte('x'))
	f.Add([]byte(strings.Repeat("\xff", 32)), SecretLen-1, byte('0'))
	f.Fuzz(func(t *testing.T, raw []byte, pos int, c byte) {
		var b [32]byte
		copy(b[:], raw)
		body := base62(b[:], bodyLen)
		secret := Prefix + body + checksum(body)
		if !IsWellFormed(secret) {
			t.Fatalf("%q does not validate", secret)
		}
		i := (pos%SecretLen + SecretLen) % SecretLen
		if secret[i] == c {
			return
		}
		if bad := secret[:i] + string([]byte{c}) + secret[i+1:]; IsWellFormed(bad) {
			t.Fatalf("%q validates after changing byte %d", bad, i)
		}
	})
}

// FuzzScan checks that an accepted key leaves no credential header for Bifrost
// to read once its headers are blanked, whatever else the request carried.
func FuzzScan(f *testing.F) {
	secret, _, err := GenerateKey()
	if err != nil {
		f.Fatal(err)
	}
	f.Add("Authorization", "Bearer "+secret, "X-Api-Key", secret, "x-bf-vk", "")
	f.Add("authorization", "bearer  "+secret+" ", "API-KEY", "sk-bf-1", "x-bf-direct-key", "1")
	f.Add("x-goog-api-key", secret, "Authorization", "Basic "+secret, "cookie", secret)
	f.Fuzz(func(t *testing.T, n1, v1, n2, v2, n3, v3 string) {
		headers := map[string]string{n1: v1, n2: v2, n3: v3}
		p := scan(headers)
		if p.secret != "" && (!strings.HasPrefix(p.secret, Prefix) || strings.TrimSpace(p.secret) != p.secret) {
			t.Fatalf("secret %q", p.secret)
		}
		if p.secret == "" || p.ambiguous {
			return
		}
		for _, h := range p.headers {
			headers[h] = ""
		}
		for name, v := range headers {
			switch strings.ToLower(name) {
			case "authorization", "x-api-key", "x-goog-api-key", "api-key", "x-bf-vk", "x-bf-direct-key":
				if strings.TrimSpace(v) != "" {
					t.Fatalf("accepted %q but left %s: %q", p.secret, name, v)
				}
			}
		}
	})
}
