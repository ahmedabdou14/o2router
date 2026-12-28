package websearch

import (
	"context"
	"net/http"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/maximhq/bifrost/core/schemas"

	"github.com/ahmedabdou14/o2router/internal/livepolicy"
	"github.com/ahmedabdou14/o2router/internal/websearchctx"
)

type spyCacheBridge struct {
	noopBridge
	snap     atomic.Pointer[livepolicy.Snapshot]
	isolated atomic.Bool
}

func (b *spyCacheBridge) CurrentPolicySnapshot() *livepolicy.Snapshot { return b.snap.Load() }
func (b *spyCacheBridge) StampCacheIsolation(*schemas.BifrostContext) { b.isolated.Store(true) }
func (b *spyCacheBridge) RestoreCacheIsolation(*schemas.BifrostContext) {
	b.isolated.Store(false)
}
func (b *spyCacheBridge) IsCacheIsolated(*schemas.BifrostContext) bool { return b.isolated.Load() }

func newOpenAIWebSearchChatReq() *schemas.BifrostRequest {
	return &schemas.BifrostRequest{
		RequestType: schemas.ChatCompletionRequest,
		ChatRequest: &schemas.BifrostChatRequest{
			Provider: schemas.OpenAI,
			Model:    "gpt-4o",
			Params: &schemas.ChatParameters{
				WebSearchOptions: &schemas.ChatWebSearchOptions{},
			},
		},
	}
}

func TestPreLLMHookPolicyModesHeadersAndFallbacks(t *testing.T) {
	t.Parallel()

	stub := stubBackend{
		name: "stub",
		fn: func(_ context.Context, _ SearchRequest) (SearchResponse, error) {
			return SearchResponse{Provider: "stub", Results: []SearchResult{{Title: "Ok", URL: "https://docs.example.com/a", Snippet: "hello"}}}, nil
		},
	}

	cases := []struct {
		name        string
		cfg         Config
		edge        websearchctx.EdgeInput
		req         func() *schemas.BifrostRequest
		wantStatus  int
		wantHeader  string
		wantRemoved bool
	}{
		{
			name:       "deny_reject_blocks_search",
			cfg:        Config{Enabled: true, Mode: ModeDeny, OnDenied: OnDeniedReject},
			req:        newOpenAIWebSearchChatReq,
			wantStatus: http.StatusForbidden,
		},
		{
			name:        "deny_strip_removes_web_search_options",
			cfg:         Config{Enabled: true, Mode: ModeDeny, OnDenied: OnDeniedStrip},
			req:         newOpenAIWebSearchChatReq,
			wantHeader:  outcomeModeStripped,
			wantRemoved: true,
		},
		{
			name:       "airgap_rejects_default_on_denied",
			cfg:        Config{Enabled: true, AirgapMode: true},
			req:        newOpenAIWebSearchChatReq,
			wantStatus: http.StatusForbidden,
		},
		{
			name:        "airgap_strips_when_on_denied_strip",
			cfg:         Config{Enabled: true, AirgapMode: true, OnDenied: OnDeniedStrip},
			req:         newOpenAIWebSearchChatReq,
			wantHeader:  outcomeModeStripped,
			wantRemoved: true,
		},
		{
			name:        "gateway_only_authorizes_synthetic_tool_and_strips_native",
			cfg:         Config{Enabled: true, Mode: ModeGatewayOnly, DefaultChain: []string{"stub"}},
			req:         newOpenAIWebSearchChatReq,
			wantHeader:  outcomeModeGateway,
			wantRemoved: true,
		},
		{
			name:       "native_only_keeps_native_search",
			cfg:        Config{Enabled: true, Mode: ModeNativeOnly},
			req:        newOpenAIWebSearchChatReq,
			wantHeader: outcomeModeNative,
		},
		{
			name:       "native_only_under_vpc_only_rejects_before_the_model_call",
			cfg:        Config{Enabled: true, Mode: ModeNativeOnly, VPCOnly: true, DefaultChain: []string{"stub"}},
			req:        newOpenAIWebSearchChatReq,
			wantStatus: http.StatusForbidden,
		},
		{
			name:        "fallback_mode_under_vpc_only_uses_vpc_safe_backend",
			cfg:         Config{Enabled: true, Mode: ModeNativeWithFallback, VPCOnly: true, DefaultChain: []string{"stub"}},
			req:         newOpenAIWebSearchChatReq,
			wantHeader:  outcomeModeGateway,
			wantRemoved: true,
		},
		{
			name:        "client_override_off_strips_search",
			cfg:         Config{Enabled: true, Mode: ModeNativeOnly, OnDenied: OnDeniedStrip, AllowClientOverride: true},
			edge:        websearchctx.EdgeInput{WebSearch: "off"},
			req:         newOpenAIWebSearchChatReq,
			wantHeader:  outcomeModeStripped,
			wantRemoved: true,
		},
		{
			name: "sensitivity_header_above_max_denies",
			cfg: Config{
				Enabled:                     true,
				Mode:                        ModeNativeOnly,
				SensitivityLevels:           []string{"public", "internal", "restricted"},
				DefaultSensitivity:          "public",
				MaxSensitivity:              "internal",
				AllowClientRaiseSensitivity: new(true),
			},
			edge:       websearchctx.EdgeInput{Sensitivity: "restricted"},
			req:        newOpenAIWebSearchChatReq,
			wantStatus: http.StatusForbidden,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			cfg := tc.cfg
			cfg.SearchProviders = map[string]ProviderConfig{"stub": {Type: "sdk", VPCSafe: true}}
			p, err := New(cfg, loopbackDeps(), WithBackend("stub", stub))
			if err != nil {
				t.Fatal(err)
			}
			parent := context.WithValue(context.Background(), websearchctx.EdgeInputKey{}, tc.edge)
			ctx := schemas.NewBifrostContext(parent, schemas.NoDeadline)
			if _, err := p.HTTPTransportPreHook(ctx, &schemas.HTTPRequest{Path: "/v1/chat/completions"}); err != nil {
				t.Fatal(err)
			}
			out, sc, hookErr := p.PreLLMHook(ctx, tc.req())
			if hookErr != nil {
				t.Fatalf("PreLLMHook err: %v", hookErr)
			}
			if tc.wantStatus != 0 {
				if sc == nil || sc.Error == nil || sc.Error.StatusCode == nil || *sc.Error.StatusCode != tc.wantStatus {
					t.Fatalf("status = %+v, want %d", sc, tc.wantStatus)
				}
			} else if sc != nil {
				t.Fatalf("unexpected short-circuit: %+v", sc)
			}
			if tc.wantRemoved && out.ChatRequest.Params.WebSearchOptions != nil {
				t.Fatal("expected WebSearchOptions stripped")
			}
			meta := &schemas.HTTPResponseMetadata{}
			if err := p.HTTPTransportResponseHeadersHook(ctx, nil, meta); err != nil {
				t.Fatal(err)
			}
			if got := meta.Header(websearchctx.HeaderMode); got != tc.wantHeader {
				t.Fatalf("HeaderMode = %q, want %q", got, tc.wantHeader)
			}
		})
	}
}

func TestPostSearchFallbackAndPostBuiltinGuards(t *testing.T) {
	t.Parallel()

	stub := stubBackend{
		name: "stub",
		fn: func(_ context.Context, _ SearchRequest) (SearchResponse, error) {
			return SearchResponse{Provider: "stub"}, nil
		},
	}
	p, err := New(Config{
		Enabled:         true,
		SearchProviders: map[string]ProviderConfig{"stub": {Type: "sdk"}},
		Mode:            ModeGatewayOnly,
		DefaultChain:    []string{"stub"},
	}, loopbackDeps(), WithBackend("stub", stub))
	if err != nil {
		t.Fatal(err)
	}
	bridge := &spyCacheBridge{}
	p.SetBridge(bridge)

	// Post-search fallback is blocked once websearchctx.MarkExecuted is set.
	ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
	websearchctx.ResetTracker(ctx).MarkExecuted()
	_, bifErr, err := p.PostLLMHook(ctx, nil, &schemas.BifrostError{
		IsBifrostError: true, StatusCode: new(http.StatusBadGateway), AllowFallbacks: new(true),
	})
	if err != nil || bifErr == nil || bifErr.AllowFallbacks == nil || *bifErr.AllowFallbacks {
		t.Fatalf("expected AllowFallbacks=false after search execution, got %+v err=%v", bifErr, err)
	}

	// InspectCacheGuard isolates semantic cache when restrictive or prompt-selected.
	cacheCtx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
	cacheCtx.SetValue(schemas.BifrostContextKeySelectedPromptID, "prompt_1")
	p.InspectCacheGuard(cacheCtx, &schemas.BifrostRequest{
		RequestType: schemas.ChatCompletionRequest,
		ChatRequest: &schemas.BifrostChatRequest{Provider: schemas.OpenAI, Model: "gpt-4o"},
	})
	if !bridge.isolated.Load() {
		t.Fatal("expected InspectCacheGuard to stamp cache isolation for prompt-selected request")
	}

	// VerifyPostBuiltin blocks search tools re-injected after PreLLMHook.
	postCtx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
	pDeny, err := New(Config{Enabled: true, Mode: ModeDeny}, loopbackDeps())
	if err != nil {
		t.Fatal(err)
	}
	_, sc := pDeny.VerifyPostBuiltin(postCtx, newOpenAIWebSearchChatReq())
	if sc == nil || sc.Error == nil || sc.Error.StatusCode == nil || *sc.Error.StatusCode != http.StatusForbidden {
		t.Fatalf("VerifyPostBuiltin failed to block re-injected search: %+v", sc)
	}
}

func TestMCPAuthorizationBudgetLiveReloadAndAbandonment(t *testing.T) {
	t.Parallel()

	t.Run("direct_call_denied_without_bifrost_vouch", func(t *testing.T) {
		t.Parallel()
		p, err := New(Config{
			Enabled:         true,
			SearchProviders: map[string]ProviderConfig{"stub": {Type: "sdk"}},
			Mode:            ModeGatewayOnly,
			DefaultChain:    []string{"stub"},
		}, loopbackDeps(), WithBackend("stub", stubBackend{name: "stub"}))
		if err != nil {
			t.Fatal(err)
		}
		ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
		mcpReq := &schemas.BifrostMCPRequest{
			RequestType: schemas.MCPRequestTypeChatToolCall,
			ClientName:  websearchctx.ReservedMCPClientKey,
			ChatAssistantMessageToolCall: &schemas.ChatAssistantMessageToolCall{
				ID:       new("call_1"),
				Function: schemas.ChatAssistantMessageToolCallFunction{Name: new(websearchctx.ReservedMCPClientKey + "-" + CanonicalToolName), Arguments: `{"query":"hello"}`},
			},
		}
		_, sc, hookErr := p.PreMCPHook(ctx, mcpReq)
		if hookErr != nil || sc == nil || sc.Error == nil || sc.Error.StatusCode == nil || *sc.Error.StatusCode != http.StatusForbidden {
			t.Fatalf("expected 403 direct-call denial, got sc=%+v err=%v", sc, hookErr)
		}
	})

	t.Run("bounded_execution_budget_live_reload_and_abandonment", func(t *testing.T) {
		t.Parallel()
		blockCh := make(chan struct{})
		releaseCh := make(chan struct{})
		var calls atomic.Int32
		stub := stubBackend{
			name: "stub",
			fn: func(ctx context.Context, _ SearchRequest) (SearchResponse, error) {
				n := calls.Add(1)
				if n == 2 {
					panic("backend boom")
				}
				if n == 3 {
					close(blockCh)
					<-releaseCh
					return SearchResponse{}, ctx.Err()
				}
				return SearchResponse{
					Provider: "stub",
					Results:  []SearchResult{{Title: "Doc", URL: "https://docs.example.com/p", Snippet: "<b>ok</b> <EMAIL_1>"}},
				}, nil
			},
		}
		p, err := New(Config{
			Enabled:               true,
			SearchProviders:       map[string]ProviderConfig{"stub": {Type: "sdk"}},
			PerCallTimeout:        150 * time.Millisecond,
			MaxConcurrentSearches: 1,
			Mode:                  ModeGatewayOnly,
			DefaultChain:          []string{"stub"},
			GatewayMaxUses:        3,
			AllowedDomains:        []string{"docs.example.com"},
		}, loopbackDeps(), WithBackend("stub", stub))
		if err != nil {
			t.Fatal(err)
		}
		bridge := &spyCacheBridge{}
		p.SetBridge(bridge)

		ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
		req := newOpenAIWebSearchChatReq()
		if _, err := p.HTTPTransportPreHook(ctx, &schemas.HTTPRequest{Path: "/v1/chat/completions"}); err != nil {
			t.Fatal(err)
		}
		if _, sc, err := p.PreLLMHook(ctx, req); err != nil || sc != nil {
			t.Fatalf("PreLLMHook failed: sc=%+v err=%v", sc, err)
		}
		decision := decisionFromContext(ctx)
		if decision == nil {
			t.Fatal("expected attemptDecision pinned on context")
		}
		mcpReq := &schemas.BifrostMCPRequest{
			RequestType: schemas.MCPRequestTypeChatToolCall,
			ClientName:  websearchctx.ReservedMCPClientKey,
			ChatAssistantMessageToolCall: &schemas.ChatAssistantMessageToolCall{
				ID:       new("call_1"),
				Function: schemas.ChatAssistantMessageToolCallFunction{Name: new(CanonicalToolName), Arguments: `{"query":"hello"}`},
			},
		}

		// 1. Authorized execution returns sanitized envelope and marks executed.
		eff, spec, _, msg := p.tightenMidLoopPolicy(ctx, decision, CanonicalToolName)
		if msg != "" {
			t.Fatalf("tightenMidLoopPolicy denied unexpectedly: %s", msg)
		}
		used, ok := p.consumeSearchBudget(ctx, decision, eff, spec)
		if !ok || used != 1 {
			t.Fatalf("consumeSearchBudget = (%d, %v), want (1, true)", used, ok)
		}
		sreq, err := p.parseSearchToolArgs(mcpReq, decision, eff)
		if err != nil {
			t.Fatalf("parseSearchToolArgs: %v", err)
		}
		sc := p.executeBoundedSearch(ctx, mcpReq, decision, CanonicalToolName, CanonicalToolName, sreq, used)
		if sc == nil || sc.Response == nil || sc.Response.ChatMessage == nil || sc.Response.ChatMessage.Content == nil || sc.Response.ChatMessage.Content.ContentStr == nil {
			t.Fatalf("expected MCP tool response, got %+v", sc)
		}
		body := *sc.Response.ChatMessage.Content.ContentStr
		if !strings.Contains(body, "https://docs.example.com/p") || strings.Contains(body, "<b>") || strings.Contains(body, "<EMAIL_1>") {
			t.Fatalf("unexpected sanitized tool body: %s", body)
		}
		if !websearchctx.Executed(ctx) {
			t.Fatal("expected websearchctx.Executed(ctx) == true after backend call")
		}

		// 2. Backend panic is recovered cleanly and returns error envelope.
		used2, ok := p.consumeSearchBudget(ctx, decision, eff, spec)
		if !ok || used2 != 2 {
			t.Fatalf("consumeSearchBudget 2 = (%d, %v)", used2, ok)
		}
		scPanic := p.executeBoundedSearch(ctx, mcpReq, decision, CanonicalToolName, CanonicalToolName, sreq, used2)
		if scPanic == nil || scPanic.Response == nil || scPanic.Response.ChatMessage == nil || !strings.Contains(*scPanic.Response.ChatMessage.Content.ContentStr, "web search backend error") {
			t.Fatalf("expected recovered panic tool error, got %+v", scPanic)
		}

		// 3. Backend timeout triggers abandonment counter while releasing semaphore once backend exits.
		used3, ok := p.consumeSearchBudget(ctx, decision, eff, spec)
		if !ok || used3 != 3 {
			t.Fatalf("consumeSearchBudget 3 = (%d, %v)", used3, ok)
		}
		scTimeout := p.executeBoundedSearch(ctx, mcpReq, decision, CanonicalToolName, CanonicalToolName, sreq, used3)
		<-blockCh
		close(releaseCh)
		if scTimeout == nil || scTimeout.Response == nil || scTimeout.Response.ChatMessage == nil {
			t.Fatalf("expected timeout tool error, got %+v", scTimeout)
		}
		if p.abandonedCount.Load() < 1 {
			t.Fatalf("expected abandoned_total >= 1, got %d", p.abandonedCount.Load())
		}

		// 4. Budget exhausted on 4th call.
		if _, ok := p.consumeSearchBudget(ctx, decision, eff, spec); ok {
			t.Fatal("expected budget exhausted on 4th call")
		}

		// 5. Live policy reload tightening to deny blocks mid-loop immediately.
		denyCompiled, err := CompilePolicy(PolicyConfig{Mode: ModeDeny}, p.knownProviders)
		if err != nil {
			t.Fatal(err)
		}
		var pub livepolicy.Publisher
		pub.Publish("v2", map[string]any{livepolicy.SectionKey(SectionName): denyCompiled})
		bridge.snap.Store(pub.Current())
		if _, _, _, status, deniedMsg := p.checkLiveExecution(ctx, decision, CanonicalToolName, 1, sreq, ""); status != statusPolicyDenied || deniedMsg == "" {
			t.Fatalf("live reload deny did not block checkLiveExecution: status=%q msg=%q", status, deniedMsg)
		}
	})
}

func TestAnthropicNativeWebSearchPrunesDisjointClientBlocklist(t *testing.T) {
	t.Parallel()
	p, err := New(Config{
		Enabled:        true,
		Mode:           ModeNativeOnly,
		AllowedDomains: []string{"docs.example.com"},
	}, loopbackDeps())
	if err != nil {
		t.Fatal(err)
	}

	// Responses web_search with disjoint client blocklist drops the irrelevant blocklist.
	reqResp := &schemas.BifrostRequest{
		RequestType: schemas.ResponsesRequest,
		ResponsesRequest: &schemas.BifrostResponsesRequest{
			Provider: schemas.Anthropic,
			Model:    "claude-sonnet-4-5-20250929",
			Params: &schemas.ResponsesParameters{
				Tools: []schemas.ResponsesTool{{
					Type: schemas.ResponsesToolTypeWebSearch,
					ResponsesToolWebSearch: &schemas.ResponsesToolWebSearch{
						Filters: &schemas.ResponsesToolWebSearchFilters{BlockedDomains: []string{"other.com"}},
					},
				}},
			},
		},
	}
	out, sc, err := p.PreLLMHook(schemas.NewBifrostContext(context.Background(), schemas.NoDeadline), reqResp)
	if err != nil || sc != nil {
		t.Fatalf("PreLLMHook Responses: err=%v sc=%+v", err, sc)
	}
	f := out.ResponsesRequest.Params.Tools[0].ResponsesToolWebSearch.Filters
	if !slices.Equal(f.AllowedDomains, []string{"docs.example.com"}) || len(f.BlockedDomains) != 0 {
		t.Fatalf("Responses filters = allowed=%v blocked=%v, want allowed=[docs.example.com] blocked=[]", f.AllowedDomains, f.BlockedDomains)
	}

	// Chat web_search with disjoint client blocklist also prunes BlockedDomains.
	reqChat := &schemas.BifrostRequest{
		RequestType: schemas.ChatCompletionRequest,
		ChatRequest: &schemas.BifrostChatRequest{
			Provider: schemas.Anthropic,
			Model:    "claude-sonnet-4-5-20250929",
			Params: &schemas.ChatParameters{
				Tools: []schemas.ChatTool{{
					Type:           schemas.ChatToolType(anthropicSafeWebSearchType),
					BlockedDomains: []string{"other.com"},
				}},
			},
		},
	}
	outChat, scChat, err := p.PreLLMHook(schemas.NewBifrostContext(context.Background(), schemas.NoDeadline), reqChat)
	if err != nil || scChat != nil {
		t.Fatalf("PreLLMHook Chat: err=%v sc=%+v", err, scChat)
	}
	ct := outChat.ChatRequest.Params.Tools[0]
	if !slices.Equal(ct.AllowedDomains, []string{"docs.example.com"}) || len(ct.BlockedDomains) != 0 {
		t.Fatalf("Chat tool filters = allowed=%v blocked=%v, want allowed=[docs.example.com] blocked=[]", ct.AllowedDomains, ct.BlockedDomains)
	}

	// Overlapping subdomain blocklist cannot be expressed natively alongside allowlist on Anthropic.
	reqOverlap := &schemas.BifrostRequest{
		RequestType: schemas.ResponsesRequest,
		ResponsesRequest: &schemas.BifrostResponsesRequest{
			Provider: schemas.Anthropic,
			Model:    "claude-sonnet-4-5-20250929",
			Params: &schemas.ResponsesParameters{
				Tools: []schemas.ResponsesTool{{
					Type: schemas.ResponsesToolTypeWebSearch,
					ResponsesToolWebSearch: &schemas.ResponsesToolWebSearch{
						Filters: &schemas.ResponsesToolWebSearchFilters{BlockedDomains: []string{"sub.docs.example.com"}},
					},
				}},
			},
		},
	}
	if _, scOverlap, err := p.PreLLMHook(schemas.NewBifrostContext(context.Background(), schemas.NoDeadline), reqOverlap); err != nil || scOverlap == nil || scOverlap.Error == nil || scOverlap.Error.StatusCode == nil || *scOverlap.Error.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for Anthropic overlapping allow+block, got sc=%+v err=%v", scOverlap, err)
	}
}
