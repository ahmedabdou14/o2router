package websearch

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/maximhq/bifrost/core/schemas"

	"github.com/ahmedabdou14/o2router/internal/livepolicy"
	"github.com/ahmedabdou14/o2router/internal/settle"
	"github.com/ahmedabdou14/o2router/internal/websearchbridge"
	"github.com/ahmedabdou14/o2router/internal/websearchctx"
	"github.com/ahmedabdou14/o2router/plugin"
)

type stubIdentity struct {
	user      *schemas.UserRef
	vk        *schemas.EntityRef
	teams     []schemas.EntityRef
	customers []schemas.EntityRef
	bus       []schemas.EntityRef
	project   *schemas.EntityRef
}

func (s stubIdentity) Credential() schemas.Credential     { return schemas.Credential{} }
func (s stubIdentity) Presented() bool                    { return true }
func (s stubIdentity) User() *schemas.UserRef             { return s.user }
func (s stubIdentity) VirtualKey() *schemas.EntityRef     { return s.vk }
func (s stubIdentity) Teams() []schemas.EntityRef         { return s.teams }
func (s stubIdentity) Customers() []schemas.EntityRef     { return s.customers }
func (s stubIdentity) BusinessUnits() []schemas.EntityRef { return s.bus }
func (s stubIdentity) Project() *schemas.EntityRef        { return s.project }

type stubBridge struct {
	liveSnap   *livepolicy.Snapshot
	baseProv   schemas.ModelProvider
	aliases    []websearchbridge.BootAlias
	piiOutput  bool
	sha256Pin  bool
	codeMode   bool
	isolated   bool
	stampCnt   int
	restoreCnt int
	maxDepth   int
}

func (b *stubBridge) CurrentPolicySnapshot() *livepolicy.Snapshot { return b.liveSnap }
func (b *stubBridge) BaseProvider(_ *schemas.BifrostContext, p schemas.ModelProvider) schemas.ModelProvider {
	if b.baseProv != "" {
		return b.baseProv
	}
	return p
}

func (b *stubBridge) BootAliases(_ *schemas.BifrostContext, _ schemas.ModelProvider, _ string) []websearchbridge.BootAlias {
	return b.aliases
}

func (b *stubBridge) PinReviewedBootAliases(_ *schemas.BifrostContext, _ schemas.ModelProvider, _ string) []websearchbridge.BootAlias {
	return b.aliases
}

func (b *stubBridge) RestoreReviewedBootKeys(*schemas.BifrostContext) {}

func (b *stubBridge) ModelCaps(_ *schemas.BifrostContext, _ schemas.ModelProvider, _ string) ModelCapabilities {
	return ModelCapabilities{}
}
func (b *stubBridge) HasPIIOutputGate() bool                               { return b.piiOutput }
func (b *stubBridge) HasExpectedBodySHA256(_ *schemas.BifrostContext) bool { return b.sha256Pin }
func (b *stubBridge) HasCodeModeMCPClients() bool                          { return b.codeMode }
func (b *stubBridge) StampCacheIsolation(_ *schemas.BifrostContext) {
	b.isolated = true
	b.stampCnt++
}

func (b *stubBridge) RestoreCacheIsolation(_ *schemas.BifrostContext) {
	b.isolated = false
	b.restoreCnt++
}
func (b *stubBridge) IsCacheIsolated(_ *schemas.BifrostContext) bool { return b.isolated }
func (b *stubBridge) MaxAgentDepth() int                             { return b.maxDepth }

type funcBackend struct {
	name string
	fn   func(ctx context.Context, req SearchRequest) (SearchResponse, error)
}

func (f funcBackend) Name() string { return f.name }
func (f funcBackend) Search(ctx context.Context, req SearchRequest) (SearchResponse, error) {
	return f.fn(ctx, req)
}

func loopbackDeps() plugin.Deps {
	return plugin.Deps{
		Egress: plugin.EgressOptions{
			AllowLoopback: true,
			Timeout:       5 * time.Second,
		},
	}
}

func TestPolicyRestrictivenessAndPrecedence(t *testing.T) {
	t.Parallel()

	known := map[string]bool{"searx": true, "brave": true}

	// Default native_with_fallback with gateway_max_uses=5 and nil allow_web_fetch/allow_x_search is non-restrictive.
	cp, err := compilePolicy(PolicyConfig{DefaultChain: []string{"searx"}}, known)
	if err != nil {
		t.Fatalf("compile default policy: %v", err)
	}
	eff := cp.Evaluate(nil, "openai")
	if eff.IsRestrictive() {
		t.Fatal("default native_with_fallback policy must not be restrictive")
	}
	if !eff.AllowWebFetchEffective() || !eff.AllowXSearchEffective() {
		t.Fatal("unset allow_web_fetch/allow_x_search must allow when non-restrictive")
	}

	// llm_provider_modes is global-only and never overrides a matching scoped rule;
	// restrictive llm_provider_modes makes gateway policy restrictive.
	cp, err = compilePolicy(PolicyConfig{
		Mode:             ModeNativeWithFallback,
		DefaultChain:     []string{"searx", "brave"},
		LLMProviderModes: map[string]string{"openai": ModeGatewayOnly},
		Rules: []RuleConfig{
			{
				Scope:          "team",
				ID:             "eng",
				Mode:           ModeNativeOnly,
				AllowedDomains: []string{"docs.example.com", "go.dev"},
			},
			{
				Scope:          "team",
				ID:             "sec",
				AllowedDomains: []string{"internal.corp"},
				BlockedDomains: []string{"evil.example"},
			},
		},
	}, known)
	if err != nil {
		t.Fatalf("compile scoped policy: %v", err)
	}
	if !cp.gatewayRestrictive {
		t.Fatal("gateway_only in llm_provider_modes must make gateway policy restrictive")
	}

	// Global evaluation for openai hits llm_provider_modes -> gateway_only.
	engOnly := stubIdentity{teams: []schemas.EntityRef{{ID: "eng"}}}
	effEng := cp.Evaluate(engOnly, "openai")
	if effEng.Mode != ModeNativeOnly {
		t.Fatalf("scoped team rule must override global llm_provider_modes, got %q", effEng.Mode)
	}
	if !effEng.IsRestrictive() || effEng.AllowWebFetchEffective() || effEng.AllowXSearchEffective() {
		t.Fatal("allowed_domains makes policy restrictive and defaults web_fetch/x_search to denied")
	}

	// Multi-team caller with disjoint allowed_domains produces deny-all sentinel.
	bothTeams := stubIdentity{teams: []schemas.EntityRef{{ID: "eng"}, {ID: "sec"}}}
	effBoth := cp.Evaluate(bothTeams, "openai")
	if !effBoth.AllowedDomainsDenyAll || !effBoth.SearchDenied() {
		t.Fatalf("disjoint allowed_domains must set deny-all sentinel, got %+v", effBoth)
	}

	// Unresolved caller with scoped rules fails closed.
	effAnon := cp.Evaluate(nil, "openai")
	if !effAnon.IdentityUnresolved || !effAnon.HasAnyRestrictiveRule {
		t.Fatalf("expected IdentityUnresolved + HasAnyRestrictiveRule, got %+v", effAnon)
	}
}

func TestSensitivityLadderAndValidation(t *testing.T) {
	t.Parallel()

	// Compile-time validation rejects max_sensitivity without default_sensitivity.
	_, err := compilePolicy(PolicyConfig{
		SensitivityLevels: []string{"public", "internal", "restricted"},
		MaxSensitivity:    "internal",
	}, nil)
	if err == nil {
		t.Fatal("expected error when max_sensitivity is set without default_sensitivity")
	}

	cp, err := compilePolicy(PolicyConfig{
		SensitivityLevels:  []string{"public", "internal", "restricted"},
		DefaultSensitivity: "public",
		MaxSensitivity:     "internal",
	}, nil)
	if err != nil {
		t.Fatalf("compile sensitivity policy: %v", err)
	}
	eff := cp.Evaluate(nil, "openai")

	cases := []struct {
		name        string
		jwt         string
		edge        websearchctx.EdgeInput
		wantDenied  bool
		wantUnknown bool
	}{
		{"default_allowed", "", websearchctx.EdgeInput{}, false, false},
		{"jwt_raises_over_ceiling", "restricted", websearchctx.EdgeInput{}, true, false},
		{"client_header_raises_by_default", "", websearchctx.EdgeInput{Sensitivity: "restricted"}, true, false},
		{"client_header_cannot_lower_jwt", "restricted", websearchctx.EdgeInput{Sensitivity: "public"}, true, false},
		{"unknown_label_rejected", "", websearchctx.EdgeInput{Sensitivity: "top_secret"}, true, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			denied, unknown := CheckSensitivity(eff, tc.jwt, tc.edge)
			if denied != tc.wantDenied || unknown != tc.wantUnknown {
				t.Fatalf("CheckSensitivity = (%v, %v), want (%v, %v)", denied, unknown, tc.wantDenied, tc.wantUnknown)
			}
		})
	}

	// Disabling allow_client_raise_sensitivity ignores untrusted client header while still honoring trusted proxy.
	cpNoRaise, err := compilePolicy(PolicyConfig{
		SensitivityLevels:           []string{"public", "internal", "restricted"},
		DefaultSensitivity:          "public",
		MaxSensitivity:              "internal",
		AllowClientRaiseSensitivity: new(false),
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	effNoRaise := cpNoRaise.Evaluate(nil, "openai")
	if denied, _ := CheckSensitivity(effNoRaise, "", websearchctx.EdgeInput{Sensitivity: "restricted"}); denied {
		t.Fatal("untrusted client header should be ignored when allow_client_raise_sensitivity is false")
	}
	if denied, _ := CheckSensitivity(effNoRaise, "", websearchctx.EdgeInput{Sensitivity: "restricted", FromTrustedProxy: true}); !denied {
		t.Fatal("trusted proxy header must still raise sensitivity")
	}
}

func TestSanitizeResultsThreeStages(t *testing.T) {
	t.Parallel()

	resp := SearchResponse{
		Provider: "searx",
		Results: []SearchResult{
			{
				Title:   "Leak <EMAIL_\u202eADDRESS_1> and <OUTER_<INNER_2>_3>",
				URL:     "https://user:pass@docs.example.com/path?q=1",
				Snippet: "Hello\x00\u200bworld\twith\nnewline <SSN_42>",
			},
			{
				Title: "Bad scheme",
				URL:   "javascript:alert(1)",
			},
			{
				Title: "Blocked domain",
				URL:   "https://evil.example.com/phish",
			},
		},
	}
	encoded, kept := sanitizeResultsDetailed(resp, []string{"example.com"}, false, []string{"evil.example.com"}, 5, 4096)
	if len(kept) != 1 {
		t.Fatalf("expected 1 surviving result, got %d (%s)", len(kept), encoded)
	}
	if strings.Contains(encoded, "user:pass") || strings.Contains(encoded, "javascript:") ||
		strings.Contains(encoded, "evil.example.com") || strings.Contains(encoded, "<EMAIL_ADDRESS_1>") ||
		strings.Contains(encoded, "<SSN_42>") || strings.Contains(encoded, "\u202e") ||
		strings.Contains(encoded, "\u200b") {
		t.Fatalf("sanitizer leaked unsafe content: %s", encoded)
	}
	if !strings.Contains(encoded, "[REDACTED_TOKEN]") || !strings.Contains(encoded, `"untrusted_search_results":true`) {
		t.Fatalf("expected untrusted framing and [REDACTED_TOKEN] in %s", encoded)
	}
}

func TestBuiltinHTTPBackendsAndFailoverSDK(t *testing.T) {
	t.Parallel()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/searx/search":
			_, _ = w.Write([]byte(`{"results":[{"title":"SX","url":"https://docs.example.com/sx","content":"sx snip","publishedDate":"2026-01-01"}]}`))
		case "/brave":
			if r.Header.Get("X-Subscription-Token") != "bk" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			_, _ = w.Write([]byte(`{"web":{"results":[{"title":"BR","url":"https://docs.example.com/br","description":"br snip","age":"1d"}]}}`))
		case "/tavily":
			_, _ = w.Write([]byte(`{"results":[{"title":"TV","url":"https://docs.example.com/tv","content":"tv snip","published_date":"2026-02-02"}]}`))
		case "/exa":
			_, _ = w.Write([]byte(`{"results":[{"title":"EX","url":"https://docs.example.com/ex","text":"ex snip","publishedDate":"2026-03-03"}]}`))
		case "/custom":
			if r.Header.Get("Authorization") != "Bearer ck" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			_, _ = w.Write([]byte(`{"data":{"hits":[{"t":"CU","u":"https://docs.example.com/cu","s":"cu snip","d":"2026-04-04"}]}}`))
		case "/rate-limited/search":
			w.WriteHeader(http.StatusTooManyRequests)
		case "/bad-request/search":
			w.WriteHeader(http.StatusBadRequest)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	cfg := Config{
		Enabled: true,
		SearchProviders: map[string]ProviderConfig{
			"searx":  {Type: "searxng", URL: srv.URL + "/searx"},
			"brave":  {Type: "brave", URL: srv.URL + "/brave", APIKey: "bk"},
			"tavily": {Type: "tavily", URL: srv.URL + "/tavily", APIKey: "tk"},
			"exa":    {Type: "exa", URL: srv.URL + "/exa", APIKey: "ek"},
			"custom": {
				Type:        "custom",
				URL:         srv.URL + "/custom",
				Method:      "POST",
				Auth:        "bearer",
				APIKey:      "ck",
				ResultsPath: "data.hits",
				TitlePath:   "t",
				URLPath:     "u",
				SnippetPath: "s",
				DatePath:    "d",
			},
			"rl":    {Type: "searxng", URL: srv.URL + "/rate-limited"},
			"bad":   {Type: "searxng", URL: srv.URL + "/bad-request"},
			"mysdk": {Type: "sdk", VPCSafe: true},
		},
		Mode:         ModeGatewayOnly,
		DefaultChain: []string{"searx"},
	}

	var wrappedCalls atomic.Int32
	sdkCalls := atomic.Int32{}
	p, err := New(cfg, loopbackDeps(),
		WithBackend("mysdk", funcBackend{
			name: "mysdk",
			fn: func(_ context.Context, _ SearchRequest) (SearchResponse, error) {
				sdkCalls.Add(1)
				return SearchResponse{Provider: "mysdk", Results: []SearchResult{{Title: "SDK", URL: "https://internal.example.com/a"}}}, nil
			},
		}),
		WrapBackend("exa", func(next Backend) Backend {
			return funcBackend{
				name: next.Name(),
				fn: func(ctx context.Context, req SearchRequest) (SearchResponse, error) {
					wrappedCalls.Add(1)
					return next.Search(ctx, req)
				},
			}
		}),
	)
	if err != nil {
		t.Fatalf("New websearch plugin: %v", err)
	}

	for _, name := range []string{"searx", "brave", "tavily", "exa", "custom", "mysdk"} {
		resp, err := p.backends[name].backend.Search(context.Background(), SearchRequest{Query: "golang", MaxResults: 3})
		if err != nil {
			t.Fatalf("backend %s failed: %v", name, err)
		}
		if len(resp.Results) != 1 {
			t.Fatalf("backend %s returned %d results, want 1", name, len(resp.Results))
		}
	}
	if wrappedCalls.Load() != 1 || sdkCalls.Load() != 1 {
		t.Fatalf("expected WrapBackend(exa)=1 and SDK=1, got %d, %d", wrappedCalls.Load(), sdkCalls.Load())
	}

	// 429 wraps ErrFallback and fails over to mysdk.
	dispatcher := &chainDispatcher{}
	ctx429 := context.WithValue(context.Background(), chainDispatchKey{}, &chainDispatch{
		backends: []registeredBackend{p.backends["rl"], p.backends["mysdk"]},
	})
	resp, err := dispatcher.Search(ctx429, SearchRequest{Query: "failover"})
	if err != nil || resp.Provider != "mysdk" {
		t.Fatalf("expected 429 failover to mysdk, got resp=%+v err=%v", resp, err)
	}

	// 400 does NOT wrap ErrFallback and stops failover.
	sdkBefore := sdkCalls.Load()
	ctx400 := context.WithValue(context.Background(), chainDispatchKey{}, &chainDispatch{
		backends: []registeredBackend{p.backends["bad"], p.backends["mysdk"]},
	})
	if _, err := dispatcher.Search(ctx400, SearchRequest{Query: "stop"}); err == nil || errors.Is(err, ErrFallback) {
		t.Fatalf("expected non-fallback error on HTTP 400, got %v", err)
	}
	if sdkCalls.Load() != sdkBefore {
		t.Fatal("HTTP 400 must not fail over to next backend")
	}

	// Cancelled context stops before invoking any backend.
	cctx, cancel := context.WithCancel(ctx429)
	cancel()
	if _, err := dispatcher.Search(cctx, SearchRequest{Query: "cancelled"}); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}

	// Missing WithBackend fails startup.
	if _, err := New(Config{
		SearchProviders: map[string]ProviderConfig{"missing": {Type: "sdk"}},
	}, loopbackDeps()); err == nil {
		t.Fatal("expected error when type: sdk lacks WithBackend")
	}
}

func TestSurfaceBypassesAndNova2AndCloning(t *testing.T) {
	t.Parallel()

	p, err := New(Config{
		Enabled: true,
		SearchProviders: map[string]ProviderConfig{
			"sdk1": {Type: "sdk", VPCSafe: true},
		},
		Mode:         ModeDeny,
		OnDenied:     OnDeniedStrip,
		DefaultChain: []string{"sdk1"},
	}, loopbackDeps(), WithBackend("sdk1", funcBackend{
		name: "sdk1",
		fn: func(_ context.Context, _ SearchRequest) (SearchResponse, error) {
			return SearchResponse{Provider: "sdk1"}, nil
		},
	}))
	if err != nil {
		t.Fatal(err)
	}
	br := &stubBridge{baseProv: schemas.Bedrock}
	p.SetBridge(br)

	// 1. Bedrock Nova 2 replayed web_search_call history is unstrippable -> 403 even under on_denied: strip.
	ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
	novaReq := &schemas.BifrostRequest{
		RequestType: schemas.ResponsesRequest,
		ResponsesRequest: &schemas.BifrostResponsesRequest{
			Provider: schemas.Bedrock,
			Model:    "us.amazon.nova-2-lite-v1:0",
			Input: []schemas.ResponsesMessage{
				{Type: new(schemas.ResponsesMessageTypeWebSearchCall)},
			},
		},
	}
	_, sc, err := p.PreLLMHook(ctx, novaReq)
	if err != nil || sc == nil || sc.Error == nil || *sc.Error.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 on Bedrock Nova 2 web_search_call history, got sc=%+v err=%v", sc, err)
	}
	if sc.Error.AllowFallbacks == nil || *sc.Error.AllowFallbacks {
		t.Fatal("denial must set AllowFallbacks=false")
	}

	// 2. rawPreserved duplicate mixed-case JSON keys -> 400 policy_websearch_invalid_raw_item.
	if err := checkJSONDuplicateKeys([]byte(`{"type":"function","Type":"mcp"}`)); err == nil {
		t.Fatal("expected case-folded duplicate key rejection")
	}

	// 3. Unknown Gemini raw tool key -> 403 policy_websearch_unknown_tool_type.
	rawReq := &schemas.BifrostRequest{
		RequestType: schemas.ChatCompletionRequest,
		ChatRequest: &schemas.BifrostChatRequest{
			Provider:       schemas.Gemini,
			Model:          "gemini-2.5-flash",
			Input:          []schemas.ChatMessage{{Role: schemas.ChatMessageRoleUser}},
			RawRequestBody: []byte(`{"tools":[{"exaAiSearch":{}}]}`),
		},
	}
	br.baseProv = schemas.Gemini
	_, sc, _ = p.PreLLMHook(ctx, rawReq)
	if sc == nil || sc.Error == nil || *sc.Error.Error.Code != "policy_websearch_unknown_tool_type" {
		t.Fatalf("expected policy_websearch_unknown_tool_type, got %+v", sc)
	}

	// 4. ContainerID replay alongside code_interpreter -> 403 policy_websearch_egress_tool_denied.
	br.baseProv = schemas.OpenAI
	containerReq := &schemas.BifrostRequest{
		RequestType: schemas.ResponsesRequest,
		ResponsesRequest: &schemas.BifrostResponsesRequest{
			Provider: schemas.OpenAI,
			Model:    "gpt-4o",
			Params: &schemas.ResponsesParameters{
				Tools: []schemas.ResponsesTool{{Type: schemas.ResponsesToolTypeCodeInterpreter}},
			},
			Input: []schemas.ResponsesMessage{
				{
					ResponsesToolMessage: &schemas.ResponsesToolMessage{
						ResponsesCodeInterpreterToolCall: &schemas.ResponsesCodeInterpreterToolCall{
							ContainerID: "cntr_123",
						},
					},
				},
			},
		},
	}
	_, sc, _ = p.PreLLMHook(ctx, containerReq)
	if sc == nil || sc.Error == nil || *sc.Error.Error.Code != "policy_websearch_egress_tool_denied" {
		t.Fatalf("expected container replay denial, got %+v", sc)
	}

	// 5. All 5 realtime/WS/Live request types denied under restrictive policy.
	for _, rt := range []schemas.RequestType{
		schemas.WebSocketResponsesRequest,
		schemas.RealtimeRequest,
		schemas.LiveRequest,
		schemas.LiveContentRequest,
		schemas.LiveSidebandRequest,
	} {
		rtReq := &schemas.BifrostRequest{RequestType: rt}
		_, sc, _ = p.PreLLMHook(ctx, rtReq)
		if sc == nil || sc.Error == nil || *sc.Error.Error.Code != "policy_websearch_realtime_denied" {
			t.Fatalf("expected realtime denial for %s, got %+v", rt, sc)
		}
	}

	// 6. Implicit search models (dated/prefixed/:online/@preset).
	for _, m := range []string{
		"openrouter/perplexity/sonar-pro",
		"groq/compound-beta",
		"gpt-5-search-api-2025-10-14",
		"gpt-4o-mini-search-preview-2025-03-11",
		"openrouter/openai/o3-deep-research",
		"openai/gpt-4o:online:floor",
		"@preset/web-helper",
	} {
		if !isImplicitSearchModel(m, nil) {
			t.Fatalf("expected %q to be detected as implicit search model", m)
		}
	}

	// 7. Copy-on-write strip preserves caller's original request and client function: web_search.
	origReq := &schemas.BifrostRequest{
		RequestType: schemas.ChatCompletionRequest,
		ChatRequest: &schemas.BifrostChatRequest{
			Provider: schemas.OpenAI,
			Model:    "gpt-4o",
			Input:    []schemas.ChatMessage{{Role: schemas.ChatMessageRoleUser}},
			Params: &schemas.ChatParameters{
				WebSearchOptions: &schemas.ChatWebSearchOptions{},
				Tools: []schemas.ChatTool{
					{Type: "function", Function: &schemas.ChatToolFunction{Name: "web_search"}},
				},
			},
		},
	}
	outReq, sc, err := p.PreLLMHook(ctx, origReq)
	if err != nil || sc != nil {
		t.Fatalf("expected strip success, got sc=%+v err=%v", sc, err)
	}
	if origReq.ChatRequest.Params.WebSearchOptions == nil {
		t.Fatal("copy-on-write violated: original request WebSearchOptions was mutated")
	}
	if outReq.ChatRequest.Params.WebSearchOptions != nil {
		t.Fatal("stripped request still has WebSearchOptions")
	}
	if len(outReq.ChatRequest.Params.Tools) != 1 || outReq.ChatRequest.Params.Tools[0].Function.Name != "web_search" {
		t.Fatalf("client function: web_search must be preserved, got %+v", outReq.ChatRequest.Params.Tools)
	}

	// 8. Reserved tool name collision -> 400.
	resReq := &schemas.BifrostRequest{
		RequestType: schemas.ChatCompletionRequest,
		ChatRequest: &schemas.BifrostChatRequest{
			Provider: schemas.OpenAI,
			Model:    "gpt-4o",
			Params: &schemas.ChatParameters{
				Tools: []schemas.ChatTool{
					{Type: "function", Function: &schemas.ChatToolFunction{Name: CanonicalToolName}},
				},
			},
		},
	}
	_, sc, _ = p.PreLLMHook(ctx, resReq)
	if sc == nil || sc.Error == nil || *sc.Error.Error.Code != "policy_websearch_reserved_tool_name" {
		t.Fatalf("expected reserved tool name 400, got %+v", sc)
	}
}

func TestConsumeDiscoveryWindowAndMCPGuards(t *testing.T) {
	t.Parallel()

	blockCh := make(chan struct{})
	defer close(blockCh)

	p, err := New(Config{
		Enabled:               true,
		PerCallTimeout:        50 * time.Millisecond,
		MaxConcurrentSearches: 2,
		SearchProviders: map[string]ProviderConfig{
			"hang":  {Type: "sdk", VPCSafe: true},
			"panic": {Type: "sdk", VPCSafe: true},
		},
		Mode:         ModeGatewayOnly,
		DefaultChain: []string{"hang"},
	}, loopbackDeps(),
		WithBackend("hang", funcBackend{
			name: "hang",
			fn: func(_ context.Context, _ SearchRequest) (SearchResponse, error) {
				<-blockCh // deliberately ignores ctx.Done()
				return SearchResponse{}, nil
			},
		}),
		WithBackend("panic", funcBackend{
			name: "panic",
			fn: func(_ context.Context, _ SearchRequest) (SearchResponse, error) {
				panic("boom")
			},
		}),
	)
	if err != nil {
		t.Fatal(err)
	}

	ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
	settle.ResetRequestLifecycle(ctx, nil)
	req := &schemas.BifrostRequest{
		RequestType: schemas.ChatCompletionRequest,
		ChatRequest: &schemas.BifrostChatRequest{
			Provider: schemas.OpenAI,
			Model:    "gpt-4o",
			Input:    []schemas.ChatMessage{{Role: schemas.ChatMessageRoleUser}},
			Params:   &schemas.ChatParameters{WebSearchOptions: &schemas.ChatWebSearchOptions{}},
		},
	}
	_, sc, err := p.PreLLMHook(ctx, req)
	if err != nil || sc != nil {
		t.Fatalf("PreLLMHook gateway failed: sc=%+v err=%v", sc, err)
	}

	// Before NumberOfRetries is set (Site A), ConsumeDiscovery returns nil.
	if got := p.ConsumeDiscovery(ctx); len(got) != 0 {
		t.Fatalf("Site A must return 0 synthetic tools, got %v", got)
	}
	// Site B retry 0 allows exact N=1 lookup then self-consumes to 0.
	ctx.SetValue(schemas.BifrostContextKeyNumberOfRetries, 0)
	if got := p.ConsumeDiscovery(ctx); len(got) != 1 || got[0] != CanonicalToolName {
		t.Fatalf("Site B retry 0 expected [%s], got %v", CanonicalToolName, got)
	}
	if got := p.ConsumeDiscovery(ctx); len(got) != 0 {
		t.Fatalf("second lookup in retry 0 must be exhausted, got %v", got)
	}
	// Retry 1 opens a fresh N=1 window while uncommitted.
	ctx.SetValue(schemas.BifrostContextKeyNumberOfRetries, 1)
	if got := p.ConsumeDiscovery(ctx); len(got) != 1 {
		t.Fatalf("retry 1 should reopen N=1 discovery window, got %v", got)
	}

	// Direct MCP call without Core vouch -> 403 policy_websearch_direct_call_denied.
	mcpReq := &schemas.BifrostMCPRequest{
		RequestType: schemas.MCPRequestTypeChatToolCall,
		ClientName:  websearchctx.ReservedMCPClientKey,
		ChatAssistantMessageToolCall: &schemas.ChatAssistantMessageToolCall{
			ID: new("call_1"),
			Function: schemas.ChatAssistantMessageToolCallFunction{
				Name:      new(websearchctx.ReservedMCPClientKey + "-" + CanonicalToolName),
				Arguments: `{"query":"test"}`,
			},
		},
	}
	_, mcpSC, err := p.PreMCPHook(ctx, mcpReq)
	if err != nil || mcpSC == nil || mcpSC.Error == nil || *mcpSC.Error.Error.Code != "policy_websearch_direct_call_denied" {
		t.Fatalf("expected direct-call 403 without Core vouch, got %+v err=%v", mcpSC, err)
	}

	// Bounded execution abandons a hung backend promptly and increments abandoned counter.
	rawTool := websearchctx.ReservedMCPClientKey + "-" + CanonicalToolName
	eff := p.currentPolicyStrict().Evaluate(nil, "openai")
	decision := &attemptDecision{
		authorizedTools: map[string]SyntheticToolSpec{CanonicalToolName: p.toolByName[CanonicalToolName]},
		pinnedPolicy:    eff,
		actualProvider:  "openai",
		baseProvider:    "openai",
	}
	decision.active.Store(true)
	hungSC := p.executeBoundedSearch(ctx, mcpReq, decision, rawTool, CanonicalToolName, SearchRequest{Query: "q", MaxResults: 3}, 1)
	if hungSC == nil || hungSC.Response == nil || hungSC.Response.ChatMessage == nil ||
		!strings.Contains(*hungSC.Response.ChatMessage.Content.ContentStr, "timed out") {
		t.Fatalf("expected bounded timeout error result, got %+v", hungSC)
	}
	if p.abandonedCount.Load() != 1 {
		t.Fatalf("expected abandonedCount=1, got %d", p.abandonedCount.Load())
	}

	// Panicking backend is recovered cleanly into a sanitized tool error result.
	panicEff := eff
	panicEff.Chain = []string{"panic"}
	panicDecision := &attemptDecision{
		authorizedTools: map[string]SyntheticToolSpec{CanonicalToolName: p.toolByName[CanonicalToolName]},
		pinnedPolicy:    panicEff,
		actualProvider:  "openai",
		baseProvider:    "openai",
		overrideChain:   []string{"panic"},
	}
	panicDecision.active.Store(true)
	panicSC := p.executeBoundedSearch(ctx, mcpReq, panicDecision, rawTool, CanonicalToolName, SearchRequest{Query: "q", MaxResults: 3}, 1)
	if panicSC == nil || panicSC.Response == nil || panicSC.Response.ChatMessage == nil ||
		panicSC.Response.ChatMessage.ChatToolMessage == nil || !*panicSC.Response.ChatMessage.IsError {
		t.Fatalf("expected panic to be converted into IsError tool result, got %+v", panicSC)
	}
	if b, _ := json.Marshal(p.Status()); !strings.Contains(string(b), `"abandoned_total":1`) {
		t.Fatalf("expected secret-free status with abandoned_total=1, got %s", string(b))
	}
}

func TestChatExtraWebSearchOptionsHandling(t *testing.T) {
	t.Parallel()

	ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
	settle.ResetRequestLifecycle(ctx, nil)

	// 1. gateway_only strips both WebSearchOptions and ExtraParams["web_search_options"],
	// and VerifyPostBuiltin rejects post--190 re-injection.
	gwPlugin, err := New(Config{
		Enabled: true,
		SearchProviders: map[string]ProviderConfig{
			"sdk1": {Type: "sdk", VPCSafe: true},
		},
		Mode:         ModeGatewayOnly,
		DefaultChain: []string{"sdk1"},
	}, loopbackDeps(), WithBackend("sdk1", funcBackend{
		name: "sdk1",
		fn: func(_ context.Context, _ SearchRequest) (SearchResponse, error) {
			return SearchResponse{Provider: "sdk1"}, nil
		},
	}))
	if err != nil {
		t.Fatal(err)
	}
	chatReq := &schemas.BifrostRequest{
		RequestType: schemas.ChatCompletionRequest,
		ChatRequest: &schemas.BifrostChatRequest{
			Provider: schemas.OpenAI,
			Model:    "gpt-4o-mini",
			Input:    []schemas.ChatMessage{{Role: schemas.ChatMessageRoleUser}},
			Params: &schemas.ChatParameters{
				WebSearchOptions: &schemas.ChatWebSearchOptions{},
				ExtraParams:      map[string]any{"web_search_options": map[string]any{}, "top_p": 0.9},
			},
		},
	}
	outReq, sc, err := gwPlugin.PreLLMHook(ctx, chatReq)
	if err != nil || sc != nil {
		t.Fatalf("gateway_only with ExtraParams web_search_options failed: sc=%+v err=%v", sc, err)
	}
	if outReq.ChatRequest.Params.WebSearchOptions != nil {
		t.Fatal("expected WebSearchOptions stripped for gateway_only")
	}
	if _, exists := outReq.ChatRequest.Params.ExtraParams["web_search_options"]; exists {
		t.Fatal("expected ExtraParams[web_search_options] stripped for gateway_only")
	}
	if _, exists := chatReq.ChatRequest.Params.ExtraParams["web_search_options"]; !exists {
		t.Fatal("copy-on-write violated: original ExtraParams was mutated")
	}
	if _, scPost := gwPlugin.VerifyPostBuiltin(ctx, outReq); scPost != nil {
		t.Fatalf("VerifyPostBuiltin should pass after strip, got %+v", scPost)
	}
	// Post--190 re-injection under gateway_only must fail closed in VerifyPostBuiltin.
	outReq.ChatRequest.Params.ExtraParams["web_search_options"] = map[string]any{}
	if _, scPost := gwPlugin.VerifyPostBuiltin(ctx, outReq); scPost == nil || scPost.Error == nil || *scPost.Error.StatusCode != http.StatusForbidden {
		t.Fatalf("VerifyPostBuiltin must reject re-injected web_search_options under gateway_only, got %+v", scPost)
	}

	// 2. airgap_mode with on_denied: strip deletes ExtraParams["web_search_options"].
	stripPlugin, err := New(Config{
		Enabled:    true,
		Mode:       ModeDeny,
		AirgapMode: true,
		OnDenied:   OnDeniedStrip,
	}, loopbackDeps())
	if err != nil {
		t.Fatal(err)
	}
	strippedReq, sc, err := stripPlugin.PreLLMHook(ctx, chatReq)
	if err != nil || sc != nil {
		t.Fatalf("airgap strip failed: sc=%+v err=%v", sc, err)
	}
	if strippedReq.ChatRequest.Params.WebSearchOptions != nil {
		t.Fatal("expected WebSearchOptions stripped under airgap on_denied=strip")
	}
	if _, exists := strippedReq.ChatRequest.Params.ExtraParams["web_search_options"]; exists {
		t.Fatal("expected ExtraParams[web_search_options] stripped under airgap on_denied=strip")
	}

	// 3. native_only with allowed_domains promotes/dedupes ExtraParams["web_search_options"]
	// and rejects non-chat requests smuggling ExtraParams["web_search_options"].
	nativePlugin, err := New(Config{
		Enabled:        true,
		Mode:           ModeNativeOnly,
		AllowedDomains: []string{"docs.example.com"},
	}, loopbackDeps())
	if err != nil {
		t.Fatal(err)
	}
	nativeReq := &schemas.BifrostRequest{
		RequestType: schemas.ChatCompletionRequest,
		ChatRequest: &schemas.BifrostChatRequest{
			Provider: schemas.Perplexity,
			Model:    "gpt-4o-mini",
			Input:    []schemas.ChatMessage{{Role: schemas.ChatMessageRoleUser}},
			Params: &schemas.ChatParameters{
				ExtraParams: map[string]any{"web_search_options": map[string]any{}},
			},
		},
	}
	nativeOut, sc, err := nativePlugin.PreLLMHook(ctx, nativeReq)
	if err != nil || sc != nil {
		t.Fatalf("native_only promotion failed: sc=%+v err=%v", sc, err)
	}
	if _, exists := nativeOut.ChatRequest.Params.ExtraParams["web_search_options"]; exists {
		t.Fatal("duplicate ExtraParams[web_search_options] must be deleted after native filter promotion")
	}
	if nativeOut.ChatRequest.Params.WebSearchOptions == nil || nativeOut.ChatRequest.Params.WebSearchOptions.Filters == nil ||
		len(nativeOut.ChatRequest.Params.WebSearchOptions.Filters.AllowedDomains) != 1 ||
		nativeOut.ChatRequest.Params.WebSearchOptions.Filters.AllowedDomains[0] != "docs.example.com" {
		t.Fatalf("expected promoted WebSearchOptions with policy allowed_domains, got %+v", nativeOut.ChatRequest.Params.WebSearchOptions)
	}

	smuggledRespReq := &schemas.BifrostRequest{
		RequestType: schemas.ResponsesRequest,
		ResponsesRequest: &schemas.BifrostResponsesRequest{
			Provider: schemas.OpenAI,
			Model:    "gpt-4o-mini",
			Params: &schemas.ResponsesParameters{
				ExtraParams: map[string]any{"web_search_options": map[string]any{}},
			},
		},
	}
	if _, sc, _ := nativePlugin.PreLLMHook(ctx, smuggledRespReq); sc == nil || sc.Error == nil || *sc.Error.Error.Code != "policy_websearch_egress_tool_denied" {
		t.Fatalf("non-chat ExtraParams[web_search_options] must be denied under restrictive policy, got %+v", sc)
	}
}
