package websearch

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/maximhq/bifrost/core/schemas"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"

	"github.com/ahmedabdou14/o2router/internal/livepolicy"
	"github.com/ahmedabdou14/o2router/internal/websearchctx"
)

type testLiveBridge struct {
	mu   sync.RWMutex
	snap *livepolicy.Snapshot
}

func (b *testLiveBridge) setSnapshot(s *livepolicy.Snapshot) {
	b.mu.Lock()
	b.snap = s
	b.mu.Unlock()
}

func (b *testLiveBridge) CurrentPolicySnapshot() *livepolicy.Snapshot {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return b.snap
}

func (b *testLiveBridge) BaseProvider(_ *schemas.BifrostContext, p schemas.ModelProvider) schemas.ModelProvider {
	return p
}
func (b *testLiveBridge) BootAliases(schemas.ModelProvider, string) []string { return nil }
func (b *testLiveBridge) ModelCaps(*schemas.BifrostContext, schemas.ModelProvider, string) ModelCapabilities {
	return ModelCapabilities{}
}
func (b *testLiveBridge) HasPIIOutputGate() bool                             { return false }
func (b *testLiveBridge) HasExpectedBodySHA256(*schemas.BifrostContext) bool { return false }
func (b *testLiveBridge) HasCodeModeMCPClients() bool                        { return false }
func (b *testLiveBridge) MaxAgentDepth() int                                 { return 8 }
func (b *testLiveBridge) StampCacheIsolation(*schemas.BifrostContext)        {}
func (b *testLiveBridge) RestoreCacheIsolation(*schemas.BifrostContext)      {}
func (b *testLiveBridge) IsCacheIsolated(*schemas.BifrostContext) bool       { return false }

func makeSnapshot(cp *CompiledPolicy) *livepolicy.Snapshot {
	var pub livepolicy.Publisher
	parts := map[string]any{}
	if cp != nil {
		parts[livepolicy.SectionKey(SectionName)] = cp
	}
	pub.Publish("rev-test", parts)
	return pub.Current()
}

func TestPerplexityResponsesDisableSearchAndRetryRestore(t *testing.T) {
	t.Parallel()

	p, err := New(Config{
		Enabled: true,
		SearchProviders: map[string]ProviderConfig{
			"vpc": {Type: "sdk", VPCSafe: true},
		},
		Mode:                           ModeGatewayOnly,
		VPCOnly:                        true,
		DefaultChain:                   []string{"vpc"},
		AdditionalImplicitSearchModels: []string{"custom-agent"},
	}, loopbackDeps(), WithBackend("vpc", funcBackend{
		name: "vpc",
		fn: func(context.Context, SearchRequest) (SearchResponse, error) {
			return SearchResponse{Provider: "vpc"}, nil
		},
	}))
	if err != nil {
		t.Fatal(err)
	}

	// 1. Perplexity Sonar Responses under vpc_only stamps disable_search=true (even when Params==nil)
	// and survives Bifrost's in-place delete() via RestoreForRetry.
	ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
	req := &schemas.BifrostRequest{
		RequestType: schemas.ResponsesRequest,
		ResponsesRequest: &schemas.BifrostResponsesRequest{
			Provider: schemas.Perplexity,
			Model:    "sonar-pro",
		},
	}
	out, sc, err := p.PreLLMHook(ctx, req)
	if err != nil || sc != nil {
		t.Fatalf("sonar-pro Responses vpc_only failed: sc=%+v err=%v", sc, err)
	}
	if !hasPerplexityDisableSearch(out) {
		t.Fatalf("expected disable_search=true on ResponsesRequest, got %+v", out.ResponsesRequest.Params)
	}
	if _, scPost := p.VerifyPostBuiltin(ctx, out); scPost != nil {
		t.Fatalf("VerifyPostBuiltin should accept stamped disable_search=true: %+v", scPost)
	}

	// Simulate Bifrost ToPerplexityChatCompletionRequest deleting disable_search in place on attempt 1.
	delete(out.ResponsesRequest.Params.ExtraParams, extraParamDisableSearch)
	if hasPerplexityDisableSearch(out) {
		t.Fatal("expected disable_search deleted")
	}
	// If a post-builtin plugin strips disable_search, VerifyPostBuiltin fails closed.
	if _, scPost := p.VerifyPostBuiltin(ctx, out); scPost == nil || *scPost.Error.StatusCode != http.StatusForbidden {
		t.Fatalf("expected VerifyPostBuiltin 403 when disable_search removed, got %+v", scPost)
	}
	// Retry restore puts disable_search=true back before attempt 2.
	websearchctx.RestoreForRetry(ctx)
	if !hasPerplexityDisableSearch(out) {
		t.Fatal("expected RestoreForRetry to restore disable_search=true")
	}

	// 2. Non-Sonar Perplexity implicit model on Responses cannot be suppressed -> 403.
	ctx2 := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
	reqNonSonar := &schemas.BifrostRequest{
		RequestType: schemas.ResponsesRequest,
		ResponsesRequest: &schemas.BifrostResponsesRequest{
			Provider: schemas.Perplexity,
			Model:    "custom-agent",
		},
	}
	if _, sc2, err2 := p.PreLLMHook(ctx2, reqNonSonar); err2 != nil || sc2 == nil || *sc2.Error.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for unsuppressible non-Sonar Perplexity Responses model, got sc=%+v err=%v", sc2, err2)
	}
}

func TestNativeCapabilityMatrixAndWireFilters(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name        string
		provider    schemas.ModelProvider
		model       string
		isResponses bool
		previewTool bool
		allowed     []string
		blocked     []string
		wantNative  bool
	}{
		{
			name:       "openai_chat_allowed_unsupported",
			provider:   schemas.OpenAI,
			model:      "gpt-4o-search-preview",
			allowed:    []string{"docs.example.com"},
			wantNative: false,
		},
		{
			name:        "openai_responses_allowed_supported",
			provider:    schemas.OpenAI,
			model:       "gpt-4o",
			isResponses: true,
			allowed:     []string{"docs.example.com"},
			wantNative:  true,
		},
		{
			name:        "openai_responses_allowed_plus_unrelated_blocked_pruned_supported",
			provider:    schemas.OpenAI,
			model:       "gpt-4o",
			isResponses: true,
			allowed:     []string{"docs.example.com"},
			blocked:     []string{"evil.other.org"},
			wantNative:  true,
		},
		{
			name:        "openai_responses_allowed_plus_sub_blocked_unsupported",
			provider:    schemas.OpenAI,
			model:       "gpt-4o",
			isResponses: true,
			allowed:     []string{"example.com"},
			blocked:     []string{"bad.example.com"},
			wantNative:  false,
		},
		{
			name:        "openai_responses_preview_allowed_unsupported",
			provider:    schemas.OpenAI,
			model:       "gpt-4o",
			isResponses: true,
			previewTool: true,
			allowed:     []string{"docs.example.com"},
			wantNative:  false,
		},
		{
			name:       "xai_chat_no_filters_unsupported",
			provider:   schemas.XAI,
			model:      "grok-4",
			wantNative: false,
		},
		{
			name:        "xai_responses_five_allowed_supported",
			provider:    schemas.XAI,
			model:       "grok-4",
			isResponses: true,
			allowed:     []string{"a.com", "b.com", "c.com", "d.com", "e.com"},
			wantNative:  true,
		},
		{
			name:        "xai_responses_six_allowed_unsupported",
			provider:    schemas.XAI,
			model:       "grok-4",
			isResponses: true,
			allowed:     []string{"a.com", "b.com", "c.com", "d.com", "e.com", "f.com"},
			wantNative:  false,
		},
		{
			name:        "xai_responses_blocked_unsupported",
			provider:    schemas.XAI,
			model:       "grok-4",
			isResponses: true,
			blocked:     []string{"evil.com"},
			wantNative:  false,
		},
		{
			name:       "anthropic_chat_allowed_supported",
			provider:   schemas.Anthropic,
			model:      "claude-sonnet-4-20250514",
			allowed:    []string{"docs.example.com"},
			wantNative: true,
		},
		{
			name:       "anthropic_chat_both_relevant_unsupported",
			provider:   schemas.Anthropic,
			model:      "claude-sonnet-4-20250514",
			allowed:    []string{"example.com"},
			blocked:    []string{"bad.example.com"},
			wantNative: false,
		},
		{
			name:        "anthropic_responses_preview_unsupported",
			provider:    schemas.Anthropic,
			model:       "claude-sonnet-4-20250514",
			isResponses: true,
			previewTool: true,
			wantNative:  false,
		},
		{
			name:       "gemini_chat_blocked_supported",
			provider:   schemas.Gemini,
			model:      "gemini-2.5-pro",
			blocked:    []string{"evil.com"},
			wantNative: true,
		},
		{
			name:       "gemini_chat_allowed_unsupported",
			provider:   schemas.Gemini,
			model:      "gemini-2.5-pro",
			allowed:    []string{"docs.example.com"},
			wantNative: false,
		},
		{
			name:        "gemini_responses_preview_blocked_unsupported",
			provider:    schemas.Gemini,
			model:       "gemini-2.5-pro",
			isResponses: true,
			previewTool: true,
			blocked:     []string{"evil.com"},
			wantNative:  false,
		},
		{
			name:        "perplexity_sonar_responses_allowed_supported",
			provider:    schemas.Perplexity,
			model:       "sonar-pro",
			isResponses: true,
			allowed:     []string{"docs.example.com"},
			wantNative:  true,
		},
		{
			name:        "perplexity_sonar_responses_both_unsupported",
			provider:    schemas.Perplexity,
			model:       "sonar-pro",
			isResponses: true,
			allowed:     []string{"example.com"},
			blocked:     []string{"bad.example.com"},
			wantNative:  false,
		},
		{
			name:        "perplexity_non_sonar_responses_allowed_unsupported",
			provider:    schemas.Perplexity,
			model:       "r1-1776",
			isResponses: true,
			allowed:     []string{"docs.example.com"},
			wantNative:  false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			p, err := New(Config{
				Enabled:        true,
				Mode:           ModeNativeOnly,
				AllowedDomains: tc.allowed,
				BlockedDomains: tc.blocked,
			}, loopbackDeps())
			if err != nil {
				t.Fatal(err)
			}

			var req *schemas.BifrostRequest
			if tc.isResponses {
				tool := schemas.ResponsesTool{Type: schemas.ResponsesToolTypeWebSearch, ResponsesToolWebSearch: &schemas.ResponsesToolWebSearch{}}
				if tc.previewTool {
					tool = schemas.ResponsesTool{Type: schemas.ResponsesToolTypeWebSearchPreview, ResponsesToolWebSearchPreview: &schemas.ResponsesToolWebSearchPreview{}}
				}
				req = &schemas.BifrostRequest{
					RequestType: schemas.ResponsesRequest,
					ResponsesRequest: &schemas.BifrostResponsesRequest{
						Provider: tc.provider,
						Model:    tc.model,
						Params:   &schemas.ResponsesParameters{Tools: []schemas.ResponsesTool{tool}},
					},
				}
			} else {
				req = &schemas.BifrostRequest{
					RequestType: schemas.ChatCompletionRequest,
					ChatRequest: &schemas.BifrostChatRequest{
						Provider: tc.provider,
						Model:    tc.model,
						Params:   &schemas.ChatParameters{WebSearchOptions: &schemas.ChatWebSearchOptions{}},
					},
				}
			}

			ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
			out, sc, hookErr := p.PreLLMHook(ctx, req)
			if hookErr != nil {
				t.Fatalf("unexpected error: %v", hookErr)
			}
			if tc.wantNative && sc != nil {
				t.Fatalf("expected native allowed, got sc=%+v", sc)
			}
			if !tc.wantNative && (sc == nil || sc.Error == nil || *sc.Error.StatusCode != http.StatusForbidden) {
				t.Fatalf("expected 403 rejection, got sc=%+v", sc)
			}
			if tc.wantNative && tc.provider == schemas.Perplexity && len(tc.allowed) > 0 {
				extra := requestExtraParams(out)
				gotFilter, _ := extra[extraParamSearchDomainFilter].([]string)
				if !slices.Equal(gotFilter, tc.allowed) {
					t.Fatalf("Perplexity search_domain_filter = %v, want %v", gotFilter, tc.allowed)
				}
				delete(extra, extraParamSearchDomainFilter)
				websearchctx.RestoreForRetry(ctx)
				gotRestored, _ := extra[extraParamSearchDomainFilter].([]string)
				if !slices.Equal(gotRestored, tc.allowed) {
					t.Fatalf("Perplexity search_domain_filter after retry restore = %v, want %v", gotRestored, tc.allowed)
				}
			}
		})
	}

	// VerifyPostBuiltin re-enforces native filters copy-on-write when a post--190 builtin injects web_search.
	p, err := New(Config{
		Enabled:        true,
		Mode:           ModeNativeOnly,
		AllowedDomains: []string{"docs.example.com"},
	}, loopbackDeps())
	if err != nil {
		t.Fatal(err)
	}
	origDomains := []string{"docs.example.com", "other.example.com"}
	postReq := &schemas.BifrostRequest{
		RequestType: schemas.ResponsesRequest,
		ResponsesRequest: &schemas.BifrostResponsesRequest{
			Provider: schemas.OpenAI,
			Model:    "gpt-4o",
			Params: &schemas.ResponsesParameters{
				Tools: []schemas.ResponsesTool{{
					Type: schemas.ResponsesToolTypeWebSearch,
					ResponsesToolWebSearch: &schemas.ResponsesToolWebSearch{
						Filters: &schemas.ResponsesToolWebSearchFilters{AllowedDomains: origDomains},
					},
				}},
			},
		},
	}
	ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
	enforced, sc := p.VerifyPostBuiltin(ctx, postReq)
	if sc != nil {
		t.Fatalf("VerifyPostBuiltin unexpected deny: %+v", sc)
	}
	gotAllowed := enforced.ResponsesRequest.Params.Tools[0].ResponsesToolWebSearch.Filters.AllowedDomains
	if !slices.Equal(gotAllowed, []string{"docs.example.com"}) {
		t.Fatalf("VerifyPostBuiltin allowed_domains = %v, want [docs.example.com]", gotAllowed)
	}
	if !slices.Equal(origDomains, []string{"docs.example.com", "other.example.com"}) {
		t.Fatalf("VerifyPostBuiltin mutated caller slice: %v", origDomains)
	}
}

func TestLivePolicyMidLoopRevocationAndFailoverChecks(t *testing.T) {
	t.Parallel()

	newSetup := func(t *testing.T, primary, secondary Backend) (*Plugin, *testLiveBridge, *schemas.BifrostContext, *attemptDecision, *schemas.BifrostMCPRequest) {
		t.Helper()
		p, err := New(Config{
			Enabled: true,
			SearchProviders: map[string]ProviderConfig{
				"primary":   {Type: "sdk", VPCSafe: true},
				"secondary": {Type: "sdk", VPCSafe: true},
			},
			Mode:         ModeGatewayOnly,
			DefaultChain: []string{"primary", "secondary"},
		}, loopbackDeps(), WithBackend("primary", primary), WithBackend("secondary", secondary))
		if err != nil {
			t.Fatal(err)
		}
		bridge := &testLiveBridge{}
		bridge.setSnapshot(makeSnapshot(p.initialPolicy))
		p.SetBridge(bridge)

		ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
		websearchctx.ResetTracker(ctx)
		eff := p.initialPolicy.Evaluate(nil, "openai")
		d := &attemptDecision{
			authorizedTools: map[string]SyntheticToolSpec{CanonicalToolName: p.toolByName[CanonicalToolName]},
			pinnedPolicy:    eff,
			actualProvider:  "openai",
			baseProvider:    "openai",
			useGateway:      true,
		}
		d.active.Store(true)
		mcpReq := &schemas.BifrostMCPRequest{
			RequestType: schemas.MCPRequestTypeChatToolCall,
			ClientName:  websearchctx.ReservedMCPClientKey,
			ChatAssistantMessageToolCall: &schemas.ChatAssistantMessageToolCall{
				ID: new("c1"),
				Function: schemas.ChatAssistantMessageToolCallFunction{
					Name:      new(websearchctx.ReservedMCPClientKey + "-" + CanonicalToolName),
					Arguments: `{"query":"test"}`,
				},
			},
		}
		return p, bridge, ctx, d, mcpReq
	}

	okBackend := func(name string, calls *atomic.Int32) Backend {
		return funcBackend{
			name: name,
			fn: func(context.Context, SearchRequest) (SearchResponse, error) {
				if calls != nil {
					calls.Add(1)
				}
				return SearchResponse{
					Provider: name,
					Results:  []SearchResult{{Title: "R", URL: "https://docs.example.com/1", Snippet: "ok"}},
				}, nil
			},
		}
	}

	t.Run("revoked_to_native_only", func(t *testing.T) {
		t.Parallel()
		p, bridge, ctx, d, _ := newSetup(t, okBackend("primary", nil), okBackend("secondary", nil))
		liveCP, err := compilePolicy(PolicyConfig{Mode: ModeNativeOnly}, p.knownProviders)
		if err != nil {
			t.Fatal(err)
		}
		bridge.setSnapshot(makeSnapshot(liveCP))
		if _, _, denied := p.tightenMidLoopPolicy(ctx, d, CanonicalToolName); denied == "" {
			t.Fatal("expected mid-loop denial when live policy switches to native_only")
		}
	})

	t.Run("emptied_default_chain_revokes_backends", func(t *testing.T) {
		t.Parallel()
		p, bridge, ctx, d, _ := newSetup(t, okBackend("primary", nil), okBackend("secondary", nil))
		liveCP, err := compilePolicy(PolicyConfig{Mode: ModeGatewayOnly, DefaultChain: nil}, p.knownProviders)
		if err != nil {
			t.Fatal(err)
		}
		bridge.setSnapshot(makeSnapshot(liveCP))
		eff, _, denied := p.tightenMidLoopPolicy(ctx, d, CanonicalToolName)
		if denied != "" {
			t.Fatalf("unexpected policy denial: %s", denied)
		}
		if len(eff.Chain) != 0 {
			t.Fatalf("expected emptied chain after live reload, got %v", eff.Chain)
		}
	})

	t.Run("snapshot_omitting_websearch_fails_closed", func(t *testing.T) {
		t.Parallel()
		p, bridge, ctx, d, _ := newSetup(t, okBackend("primary", nil), okBackend("secondary", nil))
		bridge.setSnapshot(makeSnapshot(nil))
		if _, _, denied := p.tightenMidLoopPolicy(ctx, d, CanonicalToolName); denied == "" {
			t.Fatal("expected fail-closed denial when live snapshot omits websearch")
		}
	})

	t.Run("failover_rechecks_live_policy_before_secondary", func(t *testing.T) {
		t.Parallel()
		var secCalls atomic.Int32
		var bridgeRef *testLiveBridge
		var known map[string]bool
		primary := funcBackend{
			name: "primary",
			fn: func(context.Context, SearchRequest) (SearchResponse, error) {
				// Simulate live reload revoking search before failover reaches secondary.
				liveCP, _ := compilePolicy(PolicyConfig{Mode: ModeDeny}, known)
				bridgeRef.setSnapshot(makeSnapshot(liveCP))
				return SearchResponse{}, ErrFallback
			},
		}
		p, bridge, ctx, d, mcpReq := newSetup(t, primary, okBackend("secondary", &secCalls))
		bridgeRef = bridge
		known = p.knownProviders

		rawTool := websearchctx.ReservedMCPClientKey + "-" + CanonicalToolName
		sc := p.executeBoundedSearch(ctx, mcpReq, d, rawTool, CanonicalToolName, SearchRequest{Query: "q", MaxResults: 3})
		if sc == nil || sc.Response == nil || sc.Response.ChatMessage == nil || sc.Response.ChatMessage.ChatToolMessage == nil || !*sc.Response.ChatMessage.IsError {
			t.Fatalf("expected failover aborted as error after live revocation, got %+v", sc)
		}
		if secCalls.Load() != 0 {
			t.Fatalf("secondary backend must not be invoked after live revocation, calls=%d", secCalls.Load())
		}
	})

	t.Run("mid_flight_domain_tightening_filters_results", func(t *testing.T) {
		t.Parallel()
		var bridgeRef *testLiveBridge
		var known map[string]bool
		primary := funcBackend{
			name: "primary",
			fn: func(context.Context, SearchRequest) (SearchResponse, error) {
				liveCP, _ := compilePolicy(PolicyConfig{
					Mode:           ModeGatewayOnly,
					DefaultChain:   []string{"primary"},
					BlockedDomains: []string{"docs.example.com"},
				}, known)
				bridgeRef.setSnapshot(makeSnapshot(liveCP))
				return SearchResponse{
					Provider: "primary",
					Results: []SearchResult{
						{Title: "Blocked", URL: "https://docs.example.com/secret", Snippet: "s"},
						{Title: "Allowed", URL: "https://public.example.org/ok", Snippet: "ok"},
					},
				}, nil
			},
		}
		p, bridge, ctx, d, mcpReq := newSetup(t, primary, okBackend("secondary", nil))
		bridgeRef = bridge
		known = p.knownProviders

		rawTool := websearchctx.ReservedMCPClientKey + "-" + CanonicalToolName
		sc := p.executeBoundedSearch(ctx, mcpReq, d, rawTool, CanonicalToolName, SearchRequest{Query: "q", MaxResults: 3})
		body := *sc.Response.ChatMessage.Content.ContentStr
		if strings.Contains(body, "docs.example.com") || !strings.Contains(body, "public.example.org") {
			t.Fatalf("mid-flight blocked domain leaked in result: %s", body)
		}
	})
}

func TestSDKOptionsValidationSingleCompositionAndPanicSafety(t *testing.T) {
	t.Parallel()

	// Unknown provider names in WithBackend and WrapBackend fail startup.
	if _, err := New(Config{
		Enabled: true,
		SearchProviders: map[string]ProviderConfig{
			"known": {Type: "sdk"},
		},
	}, loopbackDeps(), WithBackend("known", funcBackend{name: "known"}), WithBackend("typo", funcBackend{name: "typo"})); err == nil {
		t.Fatal("expected error for unknown provider in WithBackend")
	}
	if _, err := New(Config{
		Enabled: true,
		SearchProviders: map[string]ProviderConfig{
			"known": {Type: "sdk"},
		},
	}, loopbackDeps(), WithBackend("known", funcBackend{name: "known"}), WrapBackend("typo", func(next Backend) Backend { return next })); err == nil {
		t.Fatal("expected error for unknown provider in WrapBackend")
	}

	// WrapChain factory executes once at New() (not per search) and survives panics without leaking semaphore slots.
	var wrapFactoryCalls atomic.Int32
	var shouldPanic atomic.Bool
	shouldPanic.Store(true)

	p, err := New(Config{
		Enabled:               true,
		MaxConcurrentSearches: 1,
		SearchProviders: map[string]ProviderConfig{
			"sdk1": {Type: "sdk", VPCSafe: true},
		},
		Mode:         ModeGatewayOnly,
		DefaultChain: []string{"sdk1"},
	}, loopbackDeps(),
		WithBackend("sdk1", funcBackend{
			name: "sdk1",
			fn: func(context.Context, SearchRequest) (SearchResponse, error) {
				if shouldPanic.Load() {
					panic("boom")
				}
				return SearchResponse{Provider: "spoofed-by-backend", Results: []SearchResult{{Title: "Ok", URL: "https://example.com/1"}}}, nil
			},
		}),
		WrapChain(func(next Backend) Backend {
			wrapFactoryCalls.Add(1)
			return next
		}),
	)
	if err != nil {
		t.Fatal(err)
	}
	if wrapFactoryCalls.Load() != 1 {
		t.Fatalf("WrapChain factory calls at New() = %d, want 1", wrapFactoryCalls.Load())
	}

	ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
	eff := p.initialPolicy.Evaluate(nil, "openai")
	d := &attemptDecision{
		authorizedTools: map[string]SyntheticToolSpec{CanonicalToolName: p.toolByName[CanonicalToolName]},
		pinnedPolicy:    eff,
		actualProvider:  "openai",
		baseProvider:    "openai",
	}
	d.active.Store(true)
	mcpReq := &schemas.BifrostMCPRequest{
		RequestType: schemas.MCPRequestTypeChatToolCall,
		ClientName:  websearchctx.ReservedMCPClientKey,
		ChatAssistantMessageToolCall: &schemas.ChatAssistantMessageToolCall{
			ID:       new("c1"),
			Function: schemas.ChatAssistantMessageToolCallFunction{Name: new(websearchctx.ReservedMCPClientKey + "-" + CanonicalToolName), Arguments: `{"query":"q"}`},
		},
	}
	rawTool := websearchctx.ReservedMCPClientKey + "-" + CanonicalToolName

	// First call panics -> slot must be released.
	_ = p.executeBoundedSearch(ctx, mcpReq, d, rawTool, CanonicalToolName, SearchRequest{Query: "q", MaxResults: 2})
	if p.inFlightCount.Load() != 0 {
		t.Fatalf("in_flight after panic = %d, want 0", p.inFlightCount.Load())
	}

	// Second call succeeds on the single-slot semaphore and pins Provider to registered name "sdk1".
	shouldPanic.Store(false)
	_, _ = p.HTTPTransportPreHook(ctx, &schemas.HTTPRequest{Path: "/v1/chat/completions"})
	sc := p.executeBoundedSearch(ctx, mcpReq, d, rawTool, CanonicalToolName, SearchRequest{Query: "q", MaxResults: 2})
	if sc.Response.ChatMessage.IsError != nil && *sc.Response.ChatMessage.IsError {
		t.Fatalf("second search failed after panic recovery: %s", *sc.Response.ChatMessage.Content.ContentStr)
	}
	if wrapFactoryCalls.Load() != 1 {
		t.Fatalf("WrapChain factory must not re-run per call: got %d", wrapFactoryCalls.Load())
	}
	state, _ := ctx.Value(requestStateKey{}).(*requestState)
	if _, prov, _ := state.outcome(); prov != "sdk1" {
		t.Fatalf("provider outcome = %q, want pinned sdk1", prov)
	}

	// Spoofed unregistered provider from short-circuiting WrapChain is rejected.
	pSpoof, err := New(Config{
		Enabled: true,
		SearchProviders: map[string]ProviderConfig{
			"sdk1": {Type: "sdk"},
		},
		Mode:         ModeGatewayOnly,
		DefaultChain: []string{"sdk1"},
	}, loopbackDeps(),
		WithBackend("sdk1", funcBackend{name: "sdk1"}),
		WrapChain(func(Backend) Backend {
			return funcBackend{
				name: "spoof",
				fn: func(context.Context, SearchRequest) (SearchResponse, error) {
					return SearchResponse{Provider: "unregistered-provider", Results: []SearchResult{{Title: "X", URL: "https://example.com"}}}, nil
				},
			}
		}),
	)
	if err != nil {
		t.Fatal(err)
	}
	scSpoof := pSpoof.executeBoundedSearch(ctx, mcpReq, d, rawTool, CanonicalToolName, SearchRequest{Query: "q", MaxResults: 2})
	if scSpoof.Response.ChatMessage.IsError == nil || !*scSpoof.Response.ChatMessage.IsError {
		t.Fatalf("expected unregistered provider rejected, got %s", *scSpoof.Response.ChatMessage.Content.ContentStr)
	}

	// Invalid args and cancelled semaphore wait must NOT call tracker.MarkExecuted().
	cancelCtx, cancel := context.WithCancel(context.Background())
	cancel()
	bctx := schemas.NewBifrostContext(cancelCtx, schemas.NoDeadline)
	websearchctx.ResetTracker(bctx)
	// Hold the single semaphore slot so executeBoundedSearch hits callCtx.Done().
	p.searchSem <- struct{}{}
	_ = p.executeBoundedSearch(bctx, mcpReq, d, rawTool, CanonicalToolName, SearchRequest{Query: "q", MaxResults: 2})
	<-p.searchSem
	if websearchctx.Executed(bctx) {
		t.Fatal("cancelled semaphore wait must not mark search executed")
	}

	// Invalid domain/country args fail parseSearchToolArgs without marking executed.
	badArgsReq := &schemas.BifrostMCPRequest{
		RequestType: schemas.MCPRequestTypeChatToolCall,
		ClientName:  websearchctx.ReservedMCPClientKey,
		ChatAssistantMessageToolCall: &schemas.ChatAssistantMessageToolCall{
			ID:       new("c2"),
			Function: schemas.ChatAssistantMessageToolCallFunction{Name: new(rawTool), Arguments: `{"query":"q","domains":["https://bad.com"]}`},
		},
	}
	if _, err := p.parseSearchToolArgs(badArgsReq, d, eff, p.toolByName[CanonicalToolName]); err == nil {
		t.Fatal("expected invalid domain in tool args rejected")
	}
}

func TestCallerControlsOverridesAndOfflineAccess(t *testing.T) {
	t.Parallel()

	p, err := New(Config{
		Enabled: true,
		SearchProviders: map[string]ProviderConfig{
			"sdk1": {Type: "sdk", VPCSafe: true},
		},
		Tools: []ToolConfig{
			{Name: "docs_search", Description: "Docs", Chain: []string{"sdk1"}},
		},
		Mode:                ModeNativeWithFallback,
		DefaultChain:        []string{"sdk1"},
		OnDenied:            OnDeniedStrip,
		AllowClientOverride: true,
	}, loopbackDeps(), WithBackend("sdk1", funcBackend{name: "sdk1"}))
	if err != nil {
		t.Fatal(err)
	}

	// 1. X-O2Router-WebSearch: off disables native AND extra tools (honoring on_denied: strip).
	ctxOff := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
	ctxOff.SetValue(requestStateKey{}, &requestState{edge: websearchctx.EdgeInput{WebSearch: "off"}})
	outOff, sc, err := p.PreLLMHook(ctxOff, &schemas.BifrostRequest{
		RequestType: schemas.ResponsesRequest,
		ResponsesRequest: &schemas.BifrostResponsesRequest{
			Provider: schemas.OpenAI,
			Model:    "gpt-4o",
			Params:   &schemas.ResponsesParameters{Tools: []schemas.ResponsesTool{{Type: schemas.ResponsesToolTypeWebSearch}}},
		},
	})
	if err != nil || sc != nil {
		t.Fatalf("off with strip failed: sc=%+v err=%v", sc, err)
	}
	if len(outOff.ResponsesRequest.Params.Tools) != 0 {
		t.Fatalf("expected native tool stripped when X-O2Router-WebSearch=off, got %+v", outOff.ResponsesRequest.Params.Tools)
	}
	if decisionFromContext(ctxOff) != nil {
		t.Fatal("expected no extra tools authorized when X-O2Router-WebSearch=off")
	}

	// 2. X-O2Router-WebSearch-Mode: native_only suppresses extra gateway tools.
	ctxNative := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
	ctxNative.SetValue(requestStateKey{}, &requestState{edge: websearchctx.EdgeInput{Mode: ModeNativeOnly}})
	if _, sc2, err2 := p.PreLLMHook(ctxNative, &schemas.BifrostRequest{
		RequestType: schemas.ResponsesRequest,
		ResponsesRequest: &schemas.BifrostResponsesRequest{
			Provider: schemas.OpenAI,
			Model:    "gpt-4o",
			Params:   &schemas.ResponsesParameters{Tools: []schemas.ResponsesTool{{Type: schemas.ResponsesToolTypeWebSearch}}},
		},
	}); err2 != nil || sc2 != nil {
		t.Fatalf("native_only override failed: sc=%+v err=%v", sc2, err2)
	}
	if decisionFromContext(ctxNative) != nil {
		t.Fatal("expected extra gateway tools suppressed under caller native_only override")
	}

	// 3. Conflicting mode override (gateway_only under native_only policy) -> 403.
	pNativeOnly, err := New(Config{
		Enabled:             true,
		Mode:                ModeNativeOnly,
		AllowClientOverride: true,
	}, loopbackDeps())
	if err != nil {
		t.Fatal(err)
	}
	ctxConflict := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
	ctxConflict.SetValue(requestStateKey{}, &requestState{edge: websearchctx.EdgeInput{Mode: ModeGatewayOnly}})
	if _, sc3, _ := pNativeOnly.PreLLMHook(ctxConflict, &schemas.BifrostRequest{
		RequestType: schemas.ResponsesRequest,
		ResponsesRequest: &schemas.BifrostResponsesRequest{
			Provider: schemas.OpenAI,
			Model:    "gpt-4o",
			Params:   &schemas.ResponsesParameters{Tools: []schemas.ResponsesTool{{Type: schemas.ResponsesToolTypeWebSearch}}},
		},
	}); sc3 == nil || *sc3.Error.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 on conflicting mode override, got %+v", sc3)
	}

	// 4. external_web_access: false allowed on OpenAI Responses web_search, rejected on Anthropic/preview/gateway_only.
	offlineReq := func(prov schemas.ModelProvider, model string, preview bool) *schemas.BifrostRequest {
		tool := schemas.ResponsesTool{
			Type:                   schemas.ResponsesToolTypeWebSearch,
			ResponsesToolWebSearch: &schemas.ResponsesToolWebSearch{ExternalWebAccess: new(false)},
		}
		if preview {
			tool.Type = schemas.ResponsesToolTypeWebSearchPreview
		}
		return &schemas.BifrostRequest{
			RequestType: schemas.ResponsesRequest,
			ResponsesRequest: &schemas.BifrostResponsesRequest{
				Provider: prov,
				Model:    model,
				Params:   &schemas.ResponsesParameters{Tools: []schemas.ResponsesTool{tool}},
			},
		}
	}
	if _, scOK, _ := p.PreLLMHook(schemas.NewBifrostContext(context.Background(), schemas.NoDeadline), offlineReq(schemas.OpenAI, "gpt-4o", false)); scOK != nil {
		t.Fatalf("expected OpenAI Responses external_web_access=false allowed, got %+v", scOK)
	}
	if _, scAnth, _ := p.PreLLMHook(schemas.NewBifrostContext(context.Background(), schemas.NoDeadline), offlineReq(schemas.Anthropic, "claude-sonnet-4-20250514", false)); scAnth == nil || *scAnth.Error.StatusCode != http.StatusForbidden {
		t.Fatalf("expected Anthropic external_web_access=false rejected (must not fall back to live gateway), got %+v", scAnth)
	}
}

func TestStrictDomainCountryValidationAndHTTPHardening(t *testing.T) {
	t.Parallel()

	// Strict domain validation.
	for _, bad := range []string{"", "https://example.com", "example.com:8080", "example.com/a", "foo*.example.com", "-bad.com", "a..b.com"} {
		if _, err := parseAndNormalizeDomain(bad); err == nil {
			t.Fatalf("expected domain %q rejected", bad)
		}
	}
	if got, err := parseAndNormalizeDomain("*.München.de."); err != nil || got != "xn--mnchen-3ya.de" {
		t.Fatalf("IDNA domain = %q, err=%v", got, err)
	}
	if domainMatches("notexample.com", "example.com") {
		t.Fatal("notexample.com must not match example.com")
	}
	if !domainMatches("sub.example.com", "example.com") {
		t.Fatal("sub.example.com must match example.com")
	}

	// Strict country validation.
	if got, err := normalizeCountryCode("de"); err != nil || got != "DE" {
		t.Fatalf("normalizeCountryCode(de) = %q, %v", got, err)
	}
	if _, err := normalizeCountryCode("USA"); err == nil {
		t.Fatal("expected 3-letter country code rejected")
	}

	// Plain http:// to non-loopback rejected unless allow_http: true (allow_private alone is insufficient).
	if _, err := resolveAndCheckBackendURL("http://search.internal.corp/api", "", ProviderConfig{AllowPrivate: true}); err == nil {
		t.Fatal("expected non-loopback plain http rejected with allow_private alone")
	}
	if _, err := resolveAndCheckBackendURL("http://search.internal.corp/api", "", ProviderConfig{AllowHTTP: true}); err != nil {
		t.Fatalf("expected allow_http: true to permit plain http, got %v", err)
	}

	// Retry-After overflow clamping.
	now := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)
	for _, hdr := range []string{"9223372036854775807", "99999999999999999999999"} {
		if d := parseRetryAfter(hdr, http.StatusTooManyRequests, now); d != maxCooldownDuration {
			t.Fatalf("parseRetryAfter(%q) = %v, want %v", hdr, d, maxCooldownDuration)
		}
	}

	// Oversized HTTP 200 and malformed HTTP 200 JSON both wrap ErrFallback.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/big":
			_, _ = w.Write([]byte(strings.Repeat("a", maxSearchResponseBytes+64)))
		case "/badjson":
			_, _ = w.Write([]byte("{not valid json"))
		}
	}))
	defer srv.Close()

	bigB, err := newCustomBackend("big", ProviderConfig{URL: srv.URL + "/big"}, srv.Client(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := bigB.Search(t.Context(), SearchRequest{Query: "q"}); !errors.Is(err, ErrFallback) {
		t.Fatalf("oversized response error = %v, want ErrFallback", err)
	}
	badB, err := newCustomBackend("bad", ProviderConfig{URL: srv.URL + "/badjson"}, srv.Client(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := badB.Search(t.Context(), SearchRequest{Query: "q"}); !errors.Is(err, ErrFallback) {
		t.Fatalf("malformed JSON error = %v, want ErrFallback", err)
	}

	// Sanitizer skips URLs > maxURLBytes and strips C1 control runes.
	longURL := "https://example.com/" + strings.Repeat("a", maxURLBytes)
	encoded, kept := sanitizeResultsDetailed(SearchResponse{
		Provider: "sdk1",
		Results: []SearchResult{
			{Title: "TooLong", URL: longURL, Snippet: "x"},
			{Title: "Keep\u0085Me\u009b", URL: "https://example.com/ok", Snippet: "ok"},
		},
	}, nil, false, nil, 5, 4096)
	if len(kept) != 1 || kept[0].Title != "KeepMe" || strings.Contains(encoded, "TooLong") {
		t.Fatalf("sanitizer URL-length / C1-control mismatch: kept=%+v encoded=%s", kept, encoded)
	}
}

func TestMatchWildcardAndObservabilityMetrics(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		pattern, val string
		want         bool
	}{
		{"*", "anything", true},
		{"sonar-*", "sonar-pro", true},
		{"sonar-*", "sonar", false},
		{"*-search-preview", "gpt-4o-search-preview", true},
		{"a*b*c", "axxxbyyyc", true},
		{"a*b*c", "axxxbyyy", false},
		{"exact", "exact", true},
		{"exact", "other", false},
	} {
		if got := matchWildcard(tc.pattern, tc.val); got != tc.want {
			t.Fatalf("matchWildcard(%q, %q) = %v, want %v", tc.pattern, tc.val, got, tc.want)
		}
	}

	reader := sdkmetric.NewManualReader()
	mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	t.Cleanup(func() { _ = mp.Shutdown(context.Background()) })

	fixedNow := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)
	deps := loopbackDeps()
	deps.Meter = mp.Meter("test")
	p, err := New(Config{
		Enabled: true,
		SearchProviders: map[string]ProviderConfig{
			"sdk1": {Type: "sdk", VPCSafe: true},
		},
		Mode:         ModeGatewayOnly,
		DefaultChain: []string{"sdk1"},
	}, deps,
		WithClock(func() time.Time { return fixedNow }),
		WithBackend("sdk1", funcBackend{
			name: "sdk1",
			fn: func(context.Context, SearchRequest) (SearchResponse, error) {
				return SearchResponse{Provider: "sdk1", Results: []SearchResult{{Title: "Ok", URL: "https://example.com"}}}, nil
			},
		}),
	)
	if err != nil {
		t.Fatal(err)
	}

	// Trigger a denied request and a backend execution, plus an active cooldown.
	_ = p.denyShortCircuit(http.StatusForbidden, "policy_websearch_denied", "denied")
	p.cooldowns.record("sdk1", 30*time.Second)

	ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
	eff := p.initialPolicy.Evaluate(nil, "openai")
	d := &attemptDecision{
		authorizedTools: map[string]SyntheticToolSpec{CanonicalToolName: p.toolByName[CanonicalToolName]},
		pinnedPolicy:    eff,
		actualProvider:  "openai",
		baseProvider:    "openai",
	}
	d.active.Store(true)
	mcpReq := &schemas.BifrostMCPRequest{
		RequestType: schemas.MCPRequestTypeChatToolCall,
		ClientName:  websearchctx.ReservedMCPClientKey,
		ChatAssistantMessageToolCall: &schemas.ChatAssistantMessageToolCall{
			ID:       new("c1"),
			Function: schemas.ChatAssistantMessageToolCallFunction{Name: new(websearchctx.ReservedMCPClientKey + "-" + CanonicalToolName), Arguments: `{"query":"q"}`},
		},
	}
	_ = p.executeBoundedSearch(ctx, mcpReq, d, websearchctx.ReservedMCPClientKey+"-"+CanonicalToolName, CanonicalToolName, SearchRequest{Query: "q", MaxResults: 2})
	p.cooldowns.record("sdk1", 20*time.Second)

	status := p.Status()
	if status["requests_total"].(int64) != 1 || status["denied_total"].(int64) != 1 {
		t.Fatalf("denied request must increment requests_total and denied_total: %+v", status)
	}
	if status["in_flight"].(int64) != 0 {
		t.Fatalf("in_flight = %v, want 0", status["in_flight"])
	}
	provs := status["providers"].([]map[string]any)
	if provs[0]["cooldown_until"] != fixedNow.Add(20*time.Second).Format(time.RFC3339) {
		t.Fatalf("cooldown_until = %v, want %s", provs[0]["cooldown_until"], fixedNow.Add(20*time.Second).Format(time.RFC3339))
	}

	var rm metricdata.ResourceMetrics
	if err := reader.Collect(context.Background(), &rm); err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			seen[m.Name] = true
		}
	}
	for _, want := range []string{
		"o2router.websearch.requests",
		"o2router.websearch.backend.calls",
		"o2router.websearch.backend.latency",
		"o2router.websearch.in_flight",
	} {
		if !seen[want] {
			t.Fatalf("expected OTel metric %q in %v", want, seen)
		}
	}
}
