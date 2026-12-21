package conformance_test

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/v2/bifrost-http/lib"

	"github.com/ahmedabdou14/o2router/edge"
	"github.com/ahmedabdou14/o2router/gateway"
	"github.com/ahmedabdou14/o2router/internal/clientip"
	"github.com/ahmedabdou14/o2router/internal/keypolicy"
	"github.com/ahmedabdou14/o2router/plugin"
	"github.com/ahmedabdou14/o2router/plugins/apikeys"
	"github.com/ahmedabdou14/o2router/plugins/routing"
	"github.com/ahmedabdou14/o2router/testkit"
)

// keyUpstream is a mock OpenAI upstream that records the headers and model of
// every inference call it receives.
type keyUpstream struct {
	mu     sync.Mutex
	calls  []http.Header
	models []string
}

func (u *keyUpstream) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	if r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/models") {
		_, _ = io.WriteString(w, `{"object":"list","data":[{"id":"gpt-4o","object":"model"},{"id":"gpt-4o-mini","object":"model"},{"id":"fallback-model","object":"model"}]}`)
		return
	}
	var req map[string]any
	_ = json.NewDecoder(r.Body).Decode(&req)
	model, _ := req["model"].(string)
	u.mu.Lock()
	u.calls = append(u.calls, r.Header.Clone())
	u.models = append(u.models, model)
	u.mu.Unlock()
	_ = json.NewEncoder(w).Encode(map[string]any{
		"id": "chatcmpl-keys", "object": "chat.completion", "created": 1700000000, "model": req["model"],
		"choices": []map[string]any{{"index": 0, "message": map[string]any{"role": "assistant", "content": "ok"}, "finish_reason": "stop"}},
		"usage":   map[string]any{"prompt_tokens": 3, "completion_tokens": 1, "total_tokens": 4},
	})
}

func (u *keyUpstream) snapshot() []http.Header {
	u.mu.Lock()
	defer u.mu.Unlock()
	return slices.Clone(u.calls)
}

// grantProbe records what a post-builtin plugin reads off the request's Grant.
type grantProbe struct {
	mu   sync.Mutex
	seen grantSeen
}

// grantSeen is what the probe last read.
type grantSeen struct {
	vkID      string
	user      string
	teams     []schemas.EntityRef
	policy    keypolicy.Policy
	fallbacks []string
	agentOK   bool
}

func (g *grantProbe) snapshot() grantSeen {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.seen
}

func (g *grantProbe) GetName() string { return "conformance.grant-probe" }
func (g *grantProbe) Cleanup() error  { return nil }
func (g *grantProbe) PreRequestHook(*schemas.BifrostContext, *schemas.BifrostRequest) error {
	return nil
}

func (g *grantProbe) PreLLMHook(ctx *schemas.BifrostContext, req *schemas.BifrostRequest) (*schemas.BifrostRequest, *schemas.LLMPluginShortCircuit, error) {
	var seen grantSeen
	if gr := ctx.Grant(); gr != nil && gr.Identity() != nil {
		id := gr.Identity()
		if vk := id.VirtualKey(); vk != nil {
			seen.vkID = vk.ID
		}
		if u := id.User(); u != nil {
			seen.user = u.ID
		}
		seen.teams = id.Teams()
		if a := gr.Access(); a != nil {
			seen.agentOK = a.IsAgentAllowed("default-agent")
		}
	}
	seen.policy, _ = keypolicy.From(ctx)
	_, _, fallbacks := req.GetRequestFields()
	for _, fb := range fallbacks {
		seen.fallbacks = append(seen.fallbacks, string(fb.Provider)+"/"+fb.Model)
	}
	g.mu.Lock()
	g.seen = seen
	g.mu.Unlock()
	return req, nil, nil
}

func (g *grantProbe) PostLLMHook(_ *schemas.BifrostContext, resp *schemas.BifrostResponse, err *schemas.BifrostError) (*schemas.BifrostResponse, *schemas.BifrostError, error) {
	return resp, err, nil
}

type keysEnv struct {
	h        *testkit.Harness
	upstream *keyUpstream
	probe    *grantProbe
	secrets  map[string]string
	hashes   []string
}

// startKeysGateway boots a gateway with Bifrost governance enforcing
// authentication on inference and the apikeys plugin in front of it.
func startKeysGateway(t *testing.T, keys []apikeys.StaticKey, extra ...gateway.Option) *keysEnv {
	t.Helper()
	return startKeysGatewayWithUpstream(t, nil, keys, extra...)
}

func startKeysGatewayWithUpstream(t *testing.T, handler http.Handler, keys []apikeys.StaticKey, extra ...gateway.Option) *keysEnv {
	t.Helper()
	env := &keysEnv{upstream: &keyUpstream{}, probe: &grantProbe{}, secrets: map[string]string{}}
	for i := range keys {
		secret, hash, err := apikeys.GenerateKey()
		if err != nil {
			t.Fatal(err)
		}
		keys[i].Hash = hash
		env.secrets[keys[i].ID] = secret
		env.hashes = append(env.hashes, hash)
	}

	status := plugin.NewStatusRegistry()
	f := apikeys.Factory()
	plugin, err := f.New(t.Context(), map[string]any{
		"enabled": true,
		"backend": "static",
		"db_path": filepath.Join(t.TempDir(), "keys.db"),
		"keys":    keys,
	}, plugin.Deps{Logger: slog.New(slog.DiscardHandler), Status: status})
	if err != nil {
		t.Fatalf("apikeys: %v", err)
	}

	if handler == nil {
		handler = env.upstream
	}
	upstream := httptest.NewServer(handler)
	t.Cleanup(upstream.Close)
	dir := t.TempDir()
	writeGovernedConfig(t, dir, upstream.URL)
	gw, err := gateway.New(append([]gateway.Option{
		gateway.WithAppDir(dir),
		gateway.WithLogger(slog.New(slog.DiscardHandler)),
		gateway.WithStatusRegistry(status),
		gateway.WithEdge(edge.Config{
			TrustedProxies:     []string{"127.0.0.1/32"},
			EmitClientIPHeader: true,
		}),
		gateway.WithPlugin(plugin, f.Placement, f.Order),
		gateway.WithPlugin(env.probe, schemas.PluginPlacementPostBuiltin, 0),
	}, extra...)...)
	if err != nil {
		t.Fatal(err)
	}
	if err := gw.Bootstrap(context.Background()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = gw.Close() })
	env.h = &testkit.Harness{Gateway: gw, Upstream: upstream, AppDir: dir}
	return env
}

func writeGovernedConfig(t *testing.T, dir, upstreamURL string) {
	t.Helper()
	pricing := filepath.Join(dir, "pricing.json")
	if err := os.WriteFile(pricing, []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := map[string]any{
		"$schema":      "https://www.getbifrost.ai/schema",
		"config_store": map[string]any{"enabled": true, "type": "sqlite", "config": map[string]any{"path": filepath.Join(dir, "config.db")}},
		"logs_store":   map[string]any{"enabled": false},
		"plugins":      []map[string]any{{"name": "telemetry", "enabled": false}},
		"client": map[string]any{
			"enforce_auth_on_inference": true,
			"allow_direct_keys":         false,
			"enable_logging":            false,
			"disable_content_logging":   true,
		},
		"framework": map[string]any{"pricing": map[string]any{
			"pricing_url":               "file://" + pricing,
			"model_parameters_url":      "file://" + pricing,
			"mcp_library_sync_interval": 0,
			"live_models_sync_interval": 0,
		}},
		"providers": map[string]any{"openai": map[string]any{
			"keys": []map[string]any{{
				"id": "mock-key-1", "name": "mock-key", "value": "sk-mock-test-key",
				"models": []string{"gpt-4o", "gpt-4o-mini", "fallback-model"}, "weight": 1.0,
			}},
			"network_config": map[string]any{
				"base_url":                           upstreamURL,
				"allow_private_network":              true,
				"default_request_timeout_in_seconds": 10,
				"max_retries":                        0,
			},
		}},
	}
	b, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "config.json"), b, 0o600); err != nil {
		t.Fatal(err)
	}
}

func (e *keysEnv) chat(t *testing.T, headers map[string]string, model string) (int, string) {
	t.Helper()
	resp := e.h.Do(http.MethodPost, "/v1/chat/completions", headers,
		[]byte(`{"model":"`+model+`","messages":[{"role":"user","content":"hi"}]}`))
	return resp.StatusCode(), string(resp.Body())
}

func TestAPIKeys_PassthroughConsumesClientIP(t *testing.T) {
	env := startKeysGateway(t, []apikeys.StaticKey{{ID: "demo", AllowedModels: []string{"*"}}})
	headers := bearer(env.secrets["demo"])
	headers["X-Forwarded-For"] = "192.0.2.1"
	resp := env.h.Do(http.MethodPost, "/openai_passthrough/v1/chat/completions", headers,
		[]byte(`{"model":"gpt-4o","messages":[{"role":"user","content":"hello"}]}`))
	if resp.StatusCode() != http.StatusOK {
		t.Fatalf("passthrough status %d: %s", resp.StatusCode(), resp.Body())
	}
	calls := env.upstream.snapshot()
	if len(calls) != 1 {
		t.Fatalf("upstream received %d inference requests, want one", len(calls))
	}
	if calls[0].Values(clientip.Header) != nil {
		t.Fatalf("upstream received internal header %s", clientip.Header)
	}
}

func bearer(secret string) map[string]string {
	return map[string]string{"Authorization": "Bearer " + secret, "Content-Type": "application/json"}
}

func errorCode(t *testing.T, body string) string {
	t.Helper()
	var out struct {
		Error struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	_ = json.Unmarshal([]byte(body), &out)
	return out.Error.Code
}

func TestAPIKeys_GovernedInference(t *testing.T) {
	t.Parallel()
	past := time.Now().Add(-time.Hour)
	env := startKeysGateway(t, []apikeys.StaticKey{
		{
			ID: "alpha", Name: "Alpha", AllowedModels: []string{"gpt-4o"},
			User: apikeys.Scope{ID: "u-1", Email: "a@example.test"}, Team: apikeys.Scope{ID: "team-1", Name: "Team"},
			DedicatedModels: []string{"openai/gpt-4o"}, DefaultFallbacks: []string{"openai/fallback-model"},
		},
		{ID: "nothing", AllowedModels: []string{}},
		{ID: "revoked", AllowedModels: []string{"*"}, RevokedAt: &past},
		{ID: "expired", AllowedModels: []string{"*"}, ExpiresAt: &past},
	})
	alpha := env.secrets["alpha"]

	// Allowed bare model reaches upstream without the key.
	{
		code, body := env.chat(t, bearer(alpha), "gpt-4o")
		if code != http.StatusOK {
			t.Fatalf("status %d: %s", code, body)
		}
		calls := env.upstream.snapshot()
		if len(calls) == 0 {
			t.Fatal("upstream not called")
		}
		last := calls[len(calls)-1]
		if got := last.Get("Authorization"); strings.Contains(got, apikeys.Prefix) || got != "Bearer sk-mock-test-key" {
			t.Fatalf("upstream Authorization = %q", got)
		}
		if v := last.Get(clientip.Header); v != "" {
			t.Fatalf("upstream received %s: %q", clientip.Header, v)
		}
		probe := env.probe.snapshot()
		if probe.vkID != "inlk_alpha" || probe.user != "u-1" || len(probe.teams) != 1 || probe.teams[0].ID != "team-1" {
			t.Fatalf("grant identity = vk %q user %q teams %v", probe.vkID, probe.user, probe.teams)
		}
		if probe.agentOK {
			t.Fatal("key access allows an agent it was never granted")
		}
		if !slices.Equal(probe.policy.DefaultFallbacks, []string{"openai/fallback-model"}) {
			t.Fatalf("key policy = %+v", probe.policy)
		}
	}

	// A bare name is refused while routing, because no provider the key may use
	// serves it; a prefixed name reaches the governance funnel. Both are the
	// answers a Bifrost virtual key with the same allowlist gets.
	{
		before := len(env.upstream.snapshot())
		for _, tc := range []struct {
			key, model string
			status     int
			want       string
		}{
			{"alpha", "gpt-4o-mini", http.StatusBadRequest, "could not auto resolve a provider"},
			{"alpha", "openai/gpt-4o-mini", http.StatusForbidden, `"type":"model_blocked"`},
			{"nothing", "gpt-4o", http.StatusBadRequest, "could not auto resolve a provider"},
			{"nothing", "openai/gpt-4o", http.StatusForbidden, `"type":"model_blocked"`},
		} {
			code, body := env.chat(t, bearer(env.secrets[tc.key]), tc.model)
			if code != tc.status || !strings.Contains(body, tc.want) {
				t.Errorf("%s %s: status %d: %s", tc.key, tc.model, code, body)
			}
		}
		if after := len(env.upstream.snapshot()); after != before {
			t.Fatalf("upstream called %d times for refused requests", after-before)
		}
	}

	// Credentials are refused before Bifrost.
	{
		flip := byte('0')
		if alpha[len(alpha)-1] == flip {
			flip = '1'
		}
		badCRC := alpha[:len(alpha)-1] + string(flip)
		for _, tc := range []struct {
			name    string
			headers map[string]string
			status  int
			code    string
		}{
			{"missing", map[string]string{}, http.StatusUnauthorized, "missing_api_key"},
			{"bifrost key only", map[string]string{"x-bf-vk": "sk-bf-v1-abc"}, http.StatusUnauthorized, "missing_api_key"},
			{"bad checksum", bearer(badCRC), http.StatusUnauthorized, "invalid_api_key"},
			{"unknown", bearer(mustGenerate(t)), http.StatusUnauthorized, "invalid_api_key"},
			{"revoked", bearer(env.secrets["revoked"]), http.StatusUnauthorized, "revoked_api_key"},
			{"expired", map[string]string{"x-api-key": env.secrets["expired"]}, http.StatusUnauthorized, "expired_api_key"},
			{"mixed with virtual key", map[string]string{"Authorization": "Bearer " + alpha, "x-bf-vk": "sk-bf-v1-abc"}, http.StatusBadRequest, "ambiguous_credentials"},
			{"mixed with bifrost bearer", map[string]string{"x-api-key": alpha, "Authorization": "Bearer sk-bf-v1-abc"}, http.StatusBadRequest, "ambiguous_credentials"},
		} {
			code, body := env.chat(t, tc.headers, "gpt-4o")
			if code != tc.status || errorCode(t, body) != tc.code {
				t.Errorf("%s: got %d %s, want %d %s", tc.name, code, body, tc.status, tc.code)
			}
		}
	}

	// Model listing shows only allowed models.
	{
		resp := env.h.Do(http.MethodGet, "/v1/models", bearer(alpha), nil)
		if resp.StatusCode() != http.StatusOK {
			t.Fatalf("status %d: %s", resp.StatusCode(), resp.Body())
		}
		var list struct {
			Data []struct {
				ID string `json:"id"`
			} `json:"data"`
		}
		if err := json.Unmarshal(resp.Body(), &list); err != nil {
			t.Fatal(err)
		}
		if len(list.Data) != 1 || list.Data[0].ID != "openai/gpt-4o" {
			t.Fatalf("models = %+v", list.Data)
		}
	}

	// Status is secret free.
	{
		// What /api/o2router/status serves; the route itself sits behind dashboard auth here.
		raw, err := json.Marshal(env.h.Gateway.Status().Snapshot())
		if err != nil {
			t.Fatal(err)
		}
		body := string(raw)
		if !strings.Contains(body, `"keys_cached":4`) {
			t.Fatalf("status lacks apikeys summary: %s", body)
		}
		for _, secret := range env.secrets {
			if strings.Contains(body, secret) {
				t.Fatal("status contains a key secret")
			}
		}
		for _, h := range env.hashes {
			if strings.Contains(body, h) {
				t.Fatal("status contains a key hash")
			}
		}
	}
}

func TestAPIKeys_FourScopeNetworks(t *testing.T) {
	t.Parallel()
	env := startKeysGateway(t, []apikeys.StaticKey{{
		ID: "scoped", AllowedModels: []string{"*"},
		Customer: apikeys.Scope{ID: "c-1", CIDRs: []string{"10.0.0.0/8"}},
		Team:     apikeys.Scope{ID: "t-1", CIDRs: []string{"10.1.0.0/16", "192.0.2.0/24"}},
		User:     apikeys.Scope{ID: "u-1", CIDRs: []string{"10.1.2.0/24"}},
		CIDRs:    []string{"10.1.2.3/32", "10.1.2.4/32", "2001:db8::/32"},
	}})
	secret := env.secrets["scoped"]

	for _, tc := range []struct {
		name string
		xff  string
		want int
	}{
		{"inside every scope", "10.1.2.3", http.StatusOK},
		{"ipv4-mapped client address", "::ffff:10.1.2.4", http.StatusOK},
		{"outside the key scope", "10.1.2.9", http.StatusForbidden},
		{"outside the user scope", "10.1.3.3", http.StatusForbidden},
		{"team allows but customer does not", "192.0.2.10", http.StatusForbidden},
		{"spoofed leftmost entry", "10.1.2.3, 203.0.113.9", http.StatusForbidden},
		{"no forwarded client", "", http.StatusForbidden},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			headers := bearer(secret)
			headers[clientip.Header] = "10.1.2.3"
			if tc.xff != "" {
				headers["X-Forwarded-For"] = tc.xff
			}
			code, body := env.chat(t, headers, "gpt-4o")
			if code != tc.want {
				t.Fatalf("status %d, want %d: %s", code, tc.want, body)
			}
			if tc.want == http.StatusForbidden && errorCode(t, body) != "address_not_allowed" {
				t.Fatalf("body = %s", body)
			}
		})
	}
}

func TestAPIKeys_MCPToolAllowlist(t *testing.T) {
	t.Parallel()
	env := startKeysGateway(t, []apikeys.StaticKey{
		{ID: "no-tools", AllowedModels: []string{"*"}, AllowedMCPTools: []string{}},
		{ID: "all-tools", AllowedModels: []string{"*"}, AllowedMCPTools: []string{"*"}},
		{ID: "one-tool", AllowedModels: []string{"*"}, AllowedMCPTools: []string{"github-search"}},
	})
	cfg := env.h.Gateway.Server().Config

	execute := func(t *testing.T, key, tool string) *schemas.MCPPluginShortCircuit {
		t.Helper()
		ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
		req := &schemas.HTTPRequest{Headers: map[string]string{"Authorization": "Bearer " + env.secrets[key]}}
		for _, p := range cfg.GetLoadedHTTPTransportPlugins() {
			if resp, err := p.HTTPTransportPreAuthHook(ctx, req); resp != nil || err != nil {
				t.Fatalf("%s pre-auth: %v %v", p.GetName(), resp, err)
			}
		}
		lib.SettleIdentity(ctx)

		name := tool
		mcpReq := &schemas.BifrostMCPRequest{
			RequestType:                  schemas.MCPRequestTypeChatToolCall,
			ClientName:                   "github",
			ChatAssistantMessageToolCall: &schemas.ChatAssistantMessageToolCall{Function: schemas.ChatAssistantMessageToolCallFunction{Name: &name}},
		}
		for _, p := range cfg.GetLoadedMCPPlugins() {
			_, sc, err := p.PreMCPHook(ctx, mcpReq)
			if err != nil {
				t.Fatalf("%s: %v", p.GetName(), err)
			}
			if sc != nil {
				return sc
			}
		}
		return nil
	}

	for _, tc := range []struct {
		key, tool string
		allowed   bool
	}{
		{"no-tools", "github-search", false},
		{"all-tools", "github-search", true},
		{"one-tool", "github-search", true},
		{"one-tool", "github-delete_repo", false},
	} {
		sc := execute(t, tc.key, tc.tool)
		if allowed := sc == nil; allowed != tc.allowed {
			t.Errorf("%s %s: allowed = %v, want %v (%+v)", tc.key, tc.tool, allowed, tc.allowed, sc)
		}
	}

	t.Run("connection hook installs the key identity", func(t *testing.T) {
		t.Parallel()
		ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
		req := &schemas.HTTPRequest{Headers: map[string]string{"x-api-key": env.secrets["all-tools"]}}
		for _, p := range cfg.GetLoadedHTTPTransportPlugins() {
			if resp, err := p.HTTPTransportPreAuthHook(ctx, req); resp != nil || err != nil {
				t.Fatalf("%s pre-auth: %v %v", p.GetName(), resp, err)
			}
		}
		for _, p := range cfg.GetLoadedMCPPlugins() {
			if cp, ok := p.(schemas.MCPConnectionPlugin); ok {
				if _, sc, err := cp.PreMCPConnectionHook(ctx, &schemas.BifrostMCPConnectRequest{}); sc != nil || err != nil {
					t.Fatalf("%s: %v %v", p.GetName(), sc, err)
				}
			}
		}
		if vk := ctx.Grant().Identity().VirtualKey(); vk == nil || vk.ID != "inlk_all-tools" {
			t.Fatalf("virtual key = %+v", vk)
		}
	})
}

func mustGenerate(t *testing.T) string {
	t.Helper()
	secret, _, err := apikeys.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	return secret
}

// TestAPIKeys_RoutingAppliesKeyPolicy checks that the policy apikeys records in
// HTTPTransportPreAuthHook reaches routing's PreRequestHook: a request without
// a model takes the key's dedicated model, the key's default fallback joins the
// chain, and routes that take no fallbacks are never given the dedicated
// model. The chain is read where Bifrost would run it rather than forced into a
// real fallback.
func TestAPIKeys_RoutingAppliesKeyPolicy(t *testing.T) {
	t.Parallel()
	rf := routing.Factory()
	rp, err := rf.New(t.Context(), map[string]any{"enabled": true}, plugin.Deps{
		Logger: slog.New(slog.DiscardHandler), Status: plugin.NewStatusRegistry(),
	})
	if err != nil {
		t.Fatal(err)
	}
	env := startKeysGateway(t, []apikeys.StaticKey{{
		ID: "pinned", AllowedModels: []string{"gpt-4o", "gpt-4o-mini", "fallback-model"},
		DedicatedModels: []string{"openai/gpt-4o"}, DefaultFallbacks: []string{"openai/fallback-model"},
	}}, gateway.WithPlugin(rp, rf.Placement, rf.Order))
	secret := env.secrets["pinned"]

	for _, tc := range []struct {
		name, body    string
		wantUpstream  string
		wantFallbacks []string
	}{
		{"no model", `{"messages":[{"role":"user","content":"hi"}]}`, "gpt-4o", []string{"openai/fallback-model"}},
		{"explicit model wins and keeps default fallbacks", `{"model":"openai/gpt-4o-mini","messages":[{"role":"user","content":"hi"}]}`, "gpt-4o-mini", []string{"openai/fallback-model"}},
		{"blank model", `{"model":"   ","messages":[{"role":"user","content":"hi"}]}`, "gpt-4o", []string{"openai/fallback-model"}},
		{"allow_fallbacks false", `{"provider":{"allow_fallbacks":false},"messages":[{"role":"user","content":"hi"}]}`, "gpt-4o", nil},
	} {
		resp := env.h.Do(http.MethodPost, "/v1/chat/completions", bearer(secret), []byte(tc.body))
		if resp.StatusCode() != http.StatusOK {
			t.Errorf("%s: status %d: %s", tc.name, resp.StatusCode(), resp.Body())
			continue
		}
		env.upstream.mu.Lock()
		models := slices.Clone(env.upstream.models)
		env.upstream.mu.Unlock()
		if len(models) == 0 {
			t.Fatalf("%s: upstream not called", tc.name)
		}
		probe := env.probe.snapshot()
		if last := models[len(models)-1]; last != tc.wantUpstream || !slices.Equal(probe.fallbacks, tc.wantFallbacks) {
			t.Errorf("%s: upstream model %q, fallbacks %v", tc.name, last, probe.fallbacks)
		}
	}

	// Routes that take no fallbacks keep their body.
	{
		before := len(env.upstream.snapshot())
		resp := env.h.Do(http.MethodPost, "/v1/embeddings", bearer(secret), []byte(`{"input":"hi"}`))
		if resp.StatusCode() == http.StatusOK {
			t.Fatalf("embeddings without a model succeeded: %s", resp.Body())
		}
		env.upstream.mu.Lock()
		got := slices.Clone(env.upstream.models[before:])
		env.upstream.mu.Unlock()
		if len(got) != 0 {
			t.Fatalf("upstream received models %q for a request without one", got)
		}
	}
}
