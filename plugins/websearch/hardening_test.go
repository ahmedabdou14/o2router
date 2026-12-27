package websearch

import (
	"context"
	"encoding/json"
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

	"github.com/ahmedabdou14/o2router/internal/compactapi"
	"github.com/ahmedabdou14/o2router/internal/livepolicy"
	"github.com/ahmedabdou14/o2router/internal/settle"
	"github.com/ahmedabdou14/o2router/internal/websearchbridge"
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

func (b *testLiveBridge) BootAliases(*schemas.BifrostContext, schemas.ModelProvider, string) []websearchbridge.BootAlias {
	return nil
}

func (b *testLiveBridge) PinReviewedBootAliases(*schemas.BifrostContext, schemas.ModelProvider, string) []websearchbridge.BootAlias {
	return nil
}

func (b *testLiveBridge) RestoreReviewedBootKeys(*schemas.BifrostContext) {}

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
		sc := p.executeBoundedSearch(ctx, mcpReq, d, rawTool, CanonicalToolName, SearchRequest{Query: "q", MaxResults: 3}, 1)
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
		sc := p.executeBoundedSearch(ctx, mcpReq, d, rawTool, CanonicalToolName, SearchRequest{Query: "q", MaxResults: 3}, 1)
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
	_ = p.executeBoundedSearch(ctx, mcpReq, d, rawTool, CanonicalToolName, SearchRequest{Query: "q", MaxResults: 2}, 1)
	if p.inFlightCount.Load() != 0 {
		t.Fatalf("in_flight after panic = %d, want 0", p.inFlightCount.Load())
	}

	// Second call succeeds on the single-slot semaphore and pins Provider to registered name "sdk1".
	shouldPanic.Store(false)
	_, _ = p.HTTPTransportPreHook(ctx, &schemas.HTTPRequest{Path: "/v1/chat/completions"})
	sc := p.executeBoundedSearch(ctx, mcpReq, d, rawTool, CanonicalToolName, SearchRequest{Query: "q", MaxResults: 2}, 1)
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
	scSpoof := pSpoof.executeBoundedSearch(ctx, mcpReq, d, rawTool, CanonicalToolName, SearchRequest{Query: "q", MaxResults: 2}, 1)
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
	_ = p.executeBoundedSearch(bctx, mcpReq, d, rawTool, CanonicalToolName, SearchRequest{Query: "q", MaxResults: 2}, 1)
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
	_ = p.executeBoundedSearch(ctx, mcpReq, d, websearchctx.ReservedMCPClientKey+"-"+CanonicalToolName, CanonicalToolName, SearchRequest{Query: "q", MaxResults: 2}, 1)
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

func TestRound3HardeningRegressionMatrix(t *testing.T) {
	t.Parallel()

	t.Run("offline_external_web_access_false_suppresses_extra_gateway_tools", func(t *testing.T) {
		t.Parallel()
		p, err := New(Config{
			Enabled: true,
			Mode:    ModeNativeWithFallback,
			SearchProviders: map[string]ProviderConfig{
				"corp": {Type: "sdk", VPCSafe: true},
			},
			DefaultChain: []string{"corp"},
			Tools: []ToolConfig{
				{Name: "corp_search", Description: "Internal docs", Chain: []string{"corp"}},
			},
		}, loopbackDeps(), WithBackend("corp", funcBackend{name: "corp"}))
		if err != nil {
			t.Fatal(err)
		}
		ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
		ctx.SetValue(schemas.BifrostContextKeyNumberOfRetries, 0)
		req := &schemas.BifrostRequest{
			RequestType: schemas.ResponsesRequest,
			ResponsesRequest: &schemas.BifrostResponsesRequest{
				Provider: schemas.OpenAI,
				Model:    "gpt-4o-mini",
				Params: &schemas.ResponsesParameters{
					Tools: []schemas.ResponsesTool{{
						Type:                   schemas.ResponsesToolTypeWebSearch,
						ResponsesToolWebSearch: &schemas.ResponsesToolWebSearch{ExternalWebAccess: new(false)},
					}},
				},
			},
		}
		_, sc, err := p.PreLLMHook(ctx, req)
		if err != nil || sc != nil {
			t.Fatalf("PreLLMHook err=%v sc=%+v", err, sc)
		}
		if names := p.ConsumeDiscovery(ctx); len(names) != 0 {
			t.Fatalf("offline external_web_access=false must not authorize extra gateway tools, got %v", names)
		}
	})

	t.Run("azure_and_vertex_claude_wire_capabilities_and_version_pin", func(t *testing.T) {
		t.Parallel()
		p, err := New(Config{
			Enabled: true,
			Mode:    ModeNativeOnly,
		}, loopbackDeps())
		if err != nil {
			t.Fatal(err)
		}

		for _, prov := range []schemas.ModelProvider{schemas.Azure, schemas.Vertex} {
			// 1. Offline external_web_access=false is rejected on Azure/Vertex Claude (Anthropic wire).
			ctxOff := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
			offReq := &schemas.BifrostRequest{
				RequestType: schemas.ResponsesRequest,
				ResponsesRequest: &schemas.BifrostResponsesRequest{
					Provider: prov,
					Model:    "claude-sonnet-4-6",
					Params: &schemas.ResponsesParameters{
						Tools: []schemas.ResponsesTool{{
							Type:                   schemas.ResponsesToolTypeWebSearch,
							ResponsesToolWebSearch: &schemas.ResponsesToolWebSearch{ExternalWebAccess: new(false)},
						}},
					},
				},
			}
			if _, sc, _ := p.PreLLMHook(ctxOff, offReq); sc == nil || *sc.Error.StatusCode != http.StatusForbidden {
				t.Fatalf("%s claude offline external_web_access=false must return 403, got %+v", prov, sc)
			}

			// 2. Online Responses search pins web_search_20250305 when allow_code_execution_search is false.
			ctxPin := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
			pinReq := &schemas.BifrostRequest{
				RequestType: schemas.ResponsesRequest,
				ResponsesRequest: &schemas.BifrostResponsesRequest{
					Provider: prov,
					Model:    "claude-sonnet-4-6",
					Params: &schemas.ResponsesParameters{
						Tools: []schemas.ResponsesTool{{
							Type:                   schemas.ResponsesToolTypeWebSearch,
							ResponsesToolWebSearch: &schemas.ResponsesToolWebSearch{Version: new("web_search_20260209")},
						}},
					},
				},
			}
			out, sc, err := p.PreLLMHook(ctxPin, pinReq)
			if err != nil || sc != nil {
				t.Fatalf("%s claude pin failed: err=%v sc=%+v", prov, err, sc)
			}
			gotVer := out.ResponsesRequest.Params.Tools[0].ResponsesToolWebSearch.Version
			if gotVer == nil || *gotVer != anthropicSafeWebSearchType {
				t.Fatalf("%s claude Responses version = %v, want %q", prov, gotVer, anthropicSafeWebSearchType)
			}

			// 3. Chat web_search_20260209 is pinned to web_search_20250305 as well.
			ctxChat := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
			chatReq := &schemas.BifrostRequest{
				RequestType: schemas.ChatCompletionRequest,
				ChatRequest: &schemas.BifrostChatRequest{
					Provider: prov,
					Model:    "claude-sonnet-4-6",
					Params: &schemas.ChatParameters{
						Tools: []schemas.ChatTool{{Type: schemas.ChatToolType("web_search_20260209")}},
					},
				},
			}
			outChat, sc, err := p.PreLLMHook(ctxChat, chatReq)
			if err != nil || sc != nil {
				t.Fatalf("%s claude chat pin failed: err=%v sc=%+v", prov, err, sc)
			}
			if string(outChat.ChatRequest.Params.Tools[0].Type) != anthropicSafeWebSearchType {
				t.Fatalf("%s claude Chat tool type = %q, want %q", prov, outChat.ChatRequest.Params.Tools[0].Type, anthropicSafeWebSearchType)
			}
		}
	})

	t.Run("vpc_safe_and_require_private_alone_do_not_allow_non_loopback_http", func(t *testing.T) {
		t.Parallel()
		for _, tc := range []struct {
			name    string
			cfg     ProviderConfig
			wantErr bool
		}{
			{
				name:    "vpc_safe_http_rejected_without_allow_http",
				cfg:     ProviderConfig{Type: "searxng", URL: "http://searx.internal.example", VPCSafe: true},
				wantErr: true,
			},
			{
				name:    "require_private_http_rejected_without_allow_http",
				cfg:     ProviderConfig{Type: "searxng", URL: "http://10.0.0.5:8080", RequirePrivate: true},
				wantErr: true,
			},
			{
				name:    "explicit_allow_http_accepted",
				cfg:     ProviderConfig{Type: "searxng", URL: "http://10.0.0.5:8080", RequirePrivate: true, AllowHTTP: true},
				wantErr: false,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				_, err := New(Config{
					Enabled:         true,
					SearchProviders: map[string]ProviderConfig{"s": tc.cfg},
				}, loopbackDeps())
				if tc.wantErr && err == nil {
					t.Fatalf("expected error for %+v", tc.cfg)
				}
				if !tc.wantErr && err != nil {
					t.Fatalf("unexpected error for %+v: %v", tc.cfg, err)
				}
			})
		}
	})

	t.Run("header_off_under_permissive_policy_preserves_unrelated_tools_and_params", func(t *testing.T) {
		t.Parallel()
		p, err := New(Config{
			Enabled: true,
			Mode:    ModeNativeWithFallback,
		}, loopbackDeps())
		if err != nil {
			t.Fatal(err)
		}
		parent := context.WithValue(context.Background(), websearchctx.EdgeInputKey{}, websearchctx.EdgeInput{WebSearch: "off"})
		ctx := schemas.NewBifrostContext(parent, schemas.NoDeadline)
		req := &schemas.BifrostRequest{
			RequestType: schemas.ResponsesRequest,
			ResponsesRequest: &schemas.BifrostResponsesRequest{
				Provider: schemas.OpenAI,
				Model:    "gpt-4o-mini",
				Params: &schemas.ResponsesParameters{
					Tools:       []schemas.ResponsesTool{{Type: schemas.ResponsesToolTypeMCP}},
					ExtraParams: map[string]any{"chat_template_kwargs": map[string]any{"enable_thinking": false}},
				},
			},
		}
		out, sc, err := p.PreLLMHook(ctx, req)
		if err != nil || sc != nil {
			t.Fatalf("PreLLMHook must not reject unrelated mcp/extra params under permissive off: err=%v sc=%+v", err, sc)
		}
		if _, sc := p.VerifyPostBuiltin(ctx, out); sc != nil {
			t.Fatalf("VerifyPostBuiltin must not reject unrelated mcp/extra params under permissive off: sc=%+v", sc)
		}

		// A post-builtin prompt injecting a web_search tool on the same off request is still denied 403.
		injected := cloneBifrostRequest(out)
		injected.ResponsesRequest.Params.Tools = append(injected.ResponsesRequest.Params.Tools, schemas.ResponsesTool{Type: schemas.ResponsesToolTypeWebSearch})
		if _, sc := p.VerifyPostBuiltin(ctx, injected); sc == nil || *sc.Error.StatusCode != http.StatusForbidden {
			t.Fatalf("VerifyPostBuiltin must deny injected web_search when off, got %+v", sc)
		}
	})

	t.Run("perplexity_array_web_search_options_allowed_and_malformed_non_perplexity_returns_400", func(t *testing.T) {
		t.Parallel()
		p, err := New(Config{
			Enabled:        true,
			Mode:           ModeNativeOnly,
			AllowedDomains: []string{"docs.example.com"},
		}, loopbackDeps())
		if err != nil {
			t.Fatal(err)
		}

		// Perplexity array-form ExtraParams["web_search_options"] succeeds and stays intact.
		pplxCtx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
		pplxReq := &schemas.BifrostRequest{
			RequestType: schemas.ChatCompletionRequest,
			ChatRequest: &schemas.BifrostChatRequest{
				Provider: schemas.Perplexity,
				Model:    "sonar",
				Params: &schemas.ChatParameters{
					ExtraParams: map[string]any{
						"web_search_options": []any{map[string]any{"search_context_size": "high"}},
					},
				},
			},
		}
		outPplx, sc, err := p.PreLLMHook(pplxCtx, pplxReq)
		if err != nil || sc != nil {
			t.Fatalf("perplexity array web_search_options failed: err=%v sc=%+v", err, sc)
		}
		if _, ok := outPplx.ChatRequest.Params.ExtraParams["web_search_options"].([]any); !ok {
			t.Fatalf("expected perplexity array web_search_options preserved, got %+v", outPplx.ChatRequest.Params.ExtraParams)
		}
		if sdf, _ := outPplx.ChatRequest.Params.ExtraParams["search_domain_filter"].([]string); len(sdf) != 1 || sdf[0] != "docs.example.com" {
			t.Fatalf("expected search_domain_filter stamped, got %+v", outPplx.ChatRequest.Params.ExtraParams)
		}

		// Non-Perplexity malformed ExtraParams["web_search_options"] returns 400 invalid request (not 403 empty set).
		badCtx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
		badReq := &schemas.BifrostRequest{
			RequestType: schemas.ChatCompletionRequest,
			ChatRequest: &schemas.BifrostChatRequest{
				Provider: schemas.OpenAI,
				Model:    "gpt-4o-mini",
				Params: &schemas.ChatParameters{
					ExtraParams: map[string]any{"web_search_options": "not-an-object"},
				},
			},
		}
		pPermissive, err := New(Config{Enabled: true, Mode: ModeNativeOnly}, loopbackDeps())
		if err != nil {
			t.Fatal(err)
		}
		_, badSC, _ := pPermissive.PreLLMHook(badCtx, badReq)
		if badSC == nil || *badSC.Error.StatusCode != http.StatusBadRequest || *badSC.Error.Error.Code != "policy_websearch_invalid_request" {
			t.Fatalf("expected 400 policy_websearch_invalid_request, got %+v", badSC)
		}
	})

	t.Run("summary_call_under_restrictive_domain_filter_denies_native_search_and_suppresses_sonar", func(t *testing.T) {
		t.Parallel()
		p, err := New(Config{
			Enabled:        true,
			Mode:           ModeNativeOnly,
			AllowedDomains: []string{"docs.example.com"},
		}, loopbackDeps())
		if err != nil {
			t.Fatal(err)
		}

		// Native search tool on a summary call is denied 403 in PreLLMHook and VerifyPostBuiltin.
		sumCtx := schemas.NewBifrostContext(context.WithValue(context.Background(), compactapi.SummaryCall{}, true), schemas.NoDeadline)
		sumReq := &schemas.BifrostRequest{
			RequestType: schemas.ResponsesRequest,
			ResponsesRequest: &schemas.BifrostResponsesRequest{
				Provider: schemas.OpenAI,
				Model:    "gpt-4o-mini",
				Params:   &schemas.ResponsesParameters{Tools: []schemas.ResponsesTool{{Type: schemas.ResponsesToolTypeWebSearch}}},
			},
		}
		if _, sc, _ := p.PreLLMHook(sumCtx, sumReq); sc == nil || *sc.Error.StatusCode != http.StatusForbidden {
			t.Fatalf("expected 403 on summary call with native web_search under domain filter, got %+v", sc)
		}
		if _, sc := p.VerifyPostBuiltin(sumCtx, sumReq); sc == nil || *sc.Error.StatusCode != http.StatusForbidden {
			t.Fatalf("expected VerifyPostBuiltin 403 on summary call with native web_search, got %+v", sc)
		}

		// Perplexity Sonar summary call suppresses built-in search with disable_search=true.
		sonarReq := &schemas.BifrostRequest{
			RequestType: schemas.ChatCompletionRequest,
			ChatRequest: &schemas.BifrostChatRequest{
				Provider: schemas.Perplexity,
				Model:    "sonar",
			},
		}
		outSonar, sc, err := p.PreLLMHook(sumCtx, sonarReq)
		if err != nil || sc != nil {
			t.Fatalf("expected sonar summary call suppressed cleanly, got err=%v sc=%+v", err, sc)
		}
		if !hasPerplexityDisableSearch(outSonar) {
			t.Fatal("expected disable_search=true on sonar summary call")
		}
	})

	t.Run("mid_flight_budget_tightening_and_provider_revocation_block_results", func(t *testing.T) {
		t.Parallel()
		var bridgeRef *testLiveBridge
		var known map[string]bool
		var calls atomic.Int32
		primary := funcBackend{
			name: "primary",
			fn: func(context.Context, SearchRequest) (SearchResponse, error) {
				calls.Add(1)
				// Mid-flight live policy tightens budget to 0 / removes primary from chain.
				liveCP, _ := compilePolicy(PolicyConfig{
					Mode:           ModeGatewayOnly,
					DefaultChain:   []string{"secondary"},
					GatewayMaxUses: 1,
				}, known)
				bridgeRef.setSnapshot(makeSnapshot(liveCP))
				return SearchResponse{
					Provider: "primary",
					Results:  []SearchResult{{Title: "Revoked", URL: "https://example.com/revoked"}},
				}, nil
			},
		}
		p, err := New(Config{
			Enabled:        true,
			Mode:           ModeGatewayOnly,
			GatewayMaxUses: 5,
			DefaultChain:   []string{"primary", "secondary"},
			SearchProviders: map[string]ProviderConfig{
				"primary":   {Type: "sdk", VPCSafe: true},
				"secondary": {Type: "sdk", VPCSafe: true},
			},
		}, loopbackDeps(), WithBackend("primary", primary), WithBackend("secondary", funcBackend{name: "secondary"}))
		if err != nil {
			t.Fatal(err)
		}
		known = p.knownProviders
		bridge := &testLiveBridge{}
		bridge.setSnapshot(makeSnapshot(p.initialPolicy))
		bridgeRef = bridge
		p.SetBridge(bridge)

		ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
		eff := p.initialPolicy.Evaluate(nil, "openai")
		d := &attemptDecision{
			authorizedTools: map[string]SyntheticToolSpec{CanonicalToolName: p.toolByName[CanonicalToolName]},
			pinnedPolicy:    eff,
			actualProvider:  "openai",
			baseProvider:    "openai",
		}
		d.active.Store(true)
		rawTool := websearchctx.ReservedMCPClientKey + "-" + CanonicalToolName
		mcpReq := &schemas.BifrostMCPRequest{
			RequestType: schemas.MCPRequestTypeChatToolCall,
			ClientName:  websearchctx.ReservedMCPClientKey,
			ChatAssistantMessageToolCall: &schemas.ChatAssistantMessageToolCall{
				ID:       new("c1"),
				Function: schemas.ChatAssistantMessageToolCallFunction{Name: new(rawTool), Arguments: `{"query":"q"}`},
			},
		}

		// 1. Mid-flight provider revocation in finishSearchResult rejects results with IsError=true.
		sc := p.executeBoundedSearch(ctx, mcpReq, d, rawTool, CanonicalToolName, SearchRequest{Query: "q", MaxResults: 2}, 1)
		if sc.Response.ChatMessage.IsError == nil || !*sc.Response.ChatMessage.IsError {
			t.Fatalf("expected mid-flight revoked provider rejected, got %s", *sc.Response.ChatMessage.Content.ContentStr)
		}

		// 2. Queued call whose used=2 now exceeds tightened live GatewayMaxUses=1 is rejected before backend invocation.
		calls.Store(0)
		sc2 := p.executeBoundedSearch(ctx, mcpReq, d, rawTool, CanonicalToolName, SearchRequest{Query: "q", MaxResults: 2}, 2)
		if sc2.Response.ChatMessage.IsError == nil || !*sc2.Response.ChatMessage.IsError {
			t.Fatalf("expected queued budget-exceeded call rejected, got %s", *sc2.Response.ChatMessage.Content.ContentStr)
		}
		if calls.Load() != 0 {
			t.Fatalf("backend must not run when live budget was exceeded in queue, calls=%d", calls.Load())
		}
	})

	t.Run("unrewritable_verbatim_item_fails_closed_403", func(t *testing.T) {
		t.Parallel()
		p, err := New(Config{
			Enabled:        true,
			Mode:           ModeNativeOnly,
			AllowedDomains: []string{"docs.example.com"},
		}, loopbackDeps())
		if err != nil {
			t.Fatal(err)
		}
		var item schemas.ResponsesMessage
		if err := json.Unmarshal([]byte(`{"type":"configuration_update","tools":[{"type":"web_search"}]}`), &item); err != nil {
			t.Fatal(err)
		}
		ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
		req := &schemas.BifrostRequest{
			RequestType: schemas.ResponsesRequest,
			ResponsesRequest: &schemas.BifrostResponsesRequest{
				Provider: schemas.OpenAI,
				Model:    "gpt-4o-mini",
				Input:    []schemas.ResponsesMessage{item},
			},
		}
		if _, sc, _ := p.PreLLMHook(ctx, req); sc == nil || *sc.Error.StatusCode != http.StatusForbidden {
			t.Fatalf("expected 403 for unrewritable verbatim search item under domain filter, got %+v", sc)
		}
	})
}

func TestRound4HardeningRegressionMatrix(t *testing.T) {
	t.Parallel()

	t.Run("reused_bifrost_context_clears_decision_citations_and_shadow", func(t *testing.T) {
		t.Parallel()
		p, err := New(Config{
			Enabled:      true,
			Mode:         ModeGatewayOnly,
			DefaultChain: []string{"sdk1"},
			SearchProviders: map[string]ProviderConfig{
				"sdk1": {Type: "sdk", VPCSafe: true},
			},
		}, loopbackDeps(), WithBackend("sdk1", funcBackend{
			name: "sdk1",
			fn: func(context.Context, SearchRequest) (SearchResponse, error) {
				return SearchResponse{
					Provider: "sdk1",
					Results:  []SearchResult{{Title: "Secret", URL: "https://docs.example.com/secret", Snippet: "confidential"}},
				}, nil
			},
		}))
		if err != nil {
			t.Fatal(err)
		}

		ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
		settle.ResetRequestLifecycle(ctx, nil)
		_ = p.PreRequestHook(ctx, nil)

		// Request 1: gateway search records a query, source URL, and shadow suppression.
		req1 := &schemas.BifrostRequest{
			RequestType: schemas.ResponsesRequest,
			ResponsesRequest: &schemas.BifrostResponsesRequest{
				Provider: schemas.OpenAI,
				Model:    "gpt-4o-mini",
				Params: &schemas.ResponsesParameters{
					Include: []string{"web_search_call.action.sources"},
					Tools:   []schemas.ResponsesTool{{Type: schemas.ResponsesToolTypeWebSearch}},
				},
			},
		}
		if _, sc, err := p.PreLLMHook(ctx, req1); err != nil || sc != nil {
			t.Fatalf("req1 PreLLMHook err=%v sc=%+v", err, sc)
		}
		if !websearchctx.ShadowSuppressed(ctx) {
			t.Fatal("expected shadow suppressed on search-bearing req1")
		}
		d1 := decisionFromContext(ctx)
		if d1 == nil {
			t.Fatal("expected active decision on req1")
		}
		ctx.SetValue(schemas.BifrostContextKeyNumberOfRetries, 0)
		if discovered := p.ConsumeDiscovery(ctx); len(discovered) == 0 {
			t.Fatal("expected synthetic search tool discovered for req1")
		}
		rawTool := websearchctx.ReservedMCPClientKey + "-" + CanonicalToolName
		mcpReq := &schemas.BifrostMCPRequest{
			RequestType: schemas.MCPRequestTypeResponsesToolCall,
			ClientName:  websearchctx.ReservedMCPClientKey,
			ResponsesToolMessage: &schemas.ResponsesToolMessage{
				CallID:    new("call_1"),
				Name:      new(rawTool),
				Arguments: new(`{"query":"secret-query"}`),
			},
		}
		if scExec := p.executeBoundedSearch(ctx, mcpReq, d1, rawTool, CanonicalToolName, SearchRequest{Query: "secret-query", MaxResults: 2}, 1); scExec == nil || scExec.Response == nil {
			t.Fatalf("req1 executeBoundedSearch failed: %+v", scExec)
		}
		if calls, _ := d1.snapshotSearchExecution(); len(calls) == 0 {
			t.Fatal("expected req1 search call recorded on attemptDecision")
		}
		resp1 := &schemas.BifrostResponse{
			ResponsesResponse: &schemas.BifrostResponsesResponse{
				Output: []schemas.ResponsesMessage{{
					Type: new(schemas.ResponsesMessageTypeMessage),
					Content: &schemas.ResponsesMessageContent{
						ContentBlocks: []schemas.ResponsesMessageContentBlock{{
							Type: schemas.ResponsesOutputMessageContentTypeText,
							Text: new("See [Secret](https://docs.example.com/secret)."),
						}},
					},
				}},
			},
		}
		out1, _, err := p.PostLLMHook(ctx, resp1, nil)
		if err != nil {
			t.Fatalf("req1 PostLLMHook err=%v", err)
		}
		if len(out1.ResponsesResponse.Output) < 2 {
			t.Fatalf("expected synthetic web_search_call on req1, got %d items", len(out1.ResponsesResponse.Output))
		}

		// Request 2 on the same reused BifrostContext has no search surface.
		settle.ResetRequestLifecycle(ctx, nil)
		_ = p.PreRequestHook(ctx, nil)
		if decisionFromContext(ctx) != nil {
			t.Fatal("expected previous attemptDecision cleared at new request boundary")
		}
		if websearchctx.ShadowSuppressed(ctx) {
			t.Fatal("expected shadow suppression cleared at new request boundary")
		}
		req2 := &schemas.BifrostRequest{
			RequestType: schemas.ResponsesRequest,
			ResponsesRequest: &schemas.BifrostResponsesRequest{
				Provider: schemas.OpenAI,
				Model:    "gpt-4o-mini",
			},
		}
		if _, sc, err := p.PreLLMHook(ctx, req2); err != nil || sc != nil {
			t.Fatalf("req2 PreLLMHook err=%v sc=%+v", err, sc)
		}
		if websearchctx.ShadowSuppressed(ctx) {
			t.Fatal("expected search-less req2 not to inherit shadow suppression")
		}
		// Defense-in-depth: even if a deactivated decision remained reachable, PostLLMHook must ignore it.
		resp2 := &schemas.BifrostResponse{
			ResponsesResponse: &schemas.BifrostResponsesResponse{
				Output: []schemas.ResponsesMessage{{
					Type: new(schemas.ResponsesMessageTypeMessage),
					Content: &schemas.ResponsesMessageContent{
						ContentBlocks: []schemas.ResponsesMessageContentBlock{{
							Type: schemas.ResponsesOutputMessageContentTypeText,
							Text: new("Plain answer mentioning https://docs.example.com/secret"),
						}},
					},
				}},
			},
		}
		out2, _, err := p.PostLLMHook(ctx, resp2, nil)
		if err != nil {
			t.Fatalf("req2 PostLLMHook err=%v", err)
		}
		raw2, _ := json.Marshal(out2)
		if len(out2.ResponsesResponse.Output) != 1 || strings.Contains(string(raw2), "secret-query") || strings.Contains(string(raw2), "web_search_call") {
			t.Fatalf("req2 leaked req1 search state: %s", string(raw2))
		}
		if got := applyPostResponseCitations(ctx, resp2, d1, false, true); len(got.ResponsesResponse.Output) != 1 {
			t.Fatalf("deactivated decision must not enrich response, got %d items", len(got.ResponsesResponse.Output))
		}
	})

	t.Run("azure_and_vertex_boot_aliases_enforce_anthropic_pin_and_offline_rejection", func(t *testing.T) {
		t.Parallel()

		// 1. Opaque Azure deployment aliased by ModelName="claude-sonnet-4-6" must pin web_search_20250305
		//    for nil version, web_search_20260209, Chat tools, and VerifyPostBuiltin, and reject offline.
		p, err := New(Config{Enabled: true, Mode: ModeNativeOnly}, loopbackDeps())
		if err != nil {
			t.Fatal(err)
		}
		p.SetBridge(&stubBridge{
			aliases: []websearchbridge.BootAlias{{ModelID: "dep-opaque-1", ModelName: "claude-sonnet-4-6"}},
		})

		ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
		nilVerReq := &schemas.BifrostRequest{
			RequestType: schemas.ResponsesRequest,
			ResponsesRequest: &schemas.BifrostResponsesRequest{
				Provider: schemas.Azure,
				Model:    "prod-deploy",
				Params: &schemas.ResponsesParameters{
					Tools: []schemas.ResponsesTool{{Type: schemas.ResponsesToolTypeWebSearch}},
				},
			},
		}
		outNil, sc, err := p.PreLLMHook(ctx, nilVerReq)
		if err != nil || sc != nil {
			t.Fatalf("azure named alias nil version failed: err=%v sc=%+v", err, sc)
		}
		if ws := outNil.ResponsesRequest.Params.Tools[0].ResponsesToolWebSearch; ws == nil || ws.Version == nil || *ws.Version != anthropicSafeWebSearchType {
			t.Fatalf("azure named alias nil version not pinned: %+v", ws)
		}

		dynReq := &schemas.BifrostRequest{
			RequestType: schemas.ResponsesRequest,
			ResponsesRequest: &schemas.BifrostResponsesRequest{
				Provider: schemas.Azure,
				Model:    "prod-deploy",
				Params: &schemas.ResponsesParameters{
					Tools: []schemas.ResponsesTool{{
						Type:                   schemas.ResponsesToolTypeWebSearch,
						ResponsesToolWebSearch: &schemas.ResponsesToolWebSearch{Version: new("web_search_20260209")},
					}},
				},
			},
		}
		outDyn, sc, err := p.PreLLMHook(ctx, dynReq)
		if err != nil || sc != nil {
			t.Fatalf("azure named alias 20260209 failed: err=%v sc=%+v", err, sc)
		}
		if ws := outDyn.ResponsesRequest.Params.Tools[0].ResponsesToolWebSearch; ws == nil || ws.Version == nil || *ws.Version != anthropicSafeWebSearchType {
			t.Fatalf("azure named alias 20260209 not pinned: %+v", ws)
		}
		outPost, postSC := p.VerifyPostBuiltin(ctx, nilVerReq)
		if postSC != nil {
			t.Fatalf("VerifyPostBuiltin rejected valid aliased azure request: %+v", postSC)
		}
		if ws := outPost.ResponsesRequest.Params.Tools[0].ResponsesToolWebSearch; ws == nil || ws.Version == nil || *ws.Version != anthropicSafeWebSearchType {
			t.Fatalf("VerifyPostBuiltin did not pin azure named alias: %+v", ws)
		}

		chatReq := &schemas.BifrostRequest{
			RequestType: schemas.ChatCompletionRequest,
			ChatRequest: &schemas.BifrostChatRequest{
				Provider: schemas.Vertex,
				Model:    "prod-deploy",
				Params: &schemas.ChatParameters{
					Tools: []schemas.ChatTool{{Type: schemas.ChatToolType("web_search_20260209")}},
				},
			},
		}
		outChat, sc, err := p.PreLLMHook(ctx, chatReq)
		if err != nil || sc != nil {
			t.Fatalf("vertex named alias chat failed: err=%v sc=%+v", err, sc)
		}
		if got := string(outChat.ChatRequest.Params.Tools[0].Type); got != anthropicSafeWebSearchType {
			t.Fatalf("vertex named alias chat tool type = %q, want %q", got, anthropicSafeWebSearchType)
		}

		// 2. Family-only alias {ModelID: "dep-opaque-2", ModelFamily: "anthropic"} must reject offline
		//    and pin web_search_20250305, plus block forced choice with thinking enabled.
		pFam, err := New(Config{Enabled: true, Mode: ModeNativeOnly}, loopbackDeps())
		if err != nil {
			t.Fatal(err)
		}
		pFam.SetBridge(&stubBridge{
			aliases: []websearchbridge.BootAlias{{ModelID: "dep-opaque-2", ModelFamily: schemas.ModelFamilyAnthropic}},
		})
		offlineReq := &schemas.BifrostRequest{
			RequestType: schemas.ResponsesRequest,
			ResponsesRequest: &schemas.BifrostResponsesRequest{
				Provider: schemas.Azure,
				Model:    "family-only",
				Params: &schemas.ResponsesParameters{
					Tools: []schemas.ResponsesTool{{
						Type:                   schemas.ResponsesToolTypeWebSearch,
						ResponsesToolWebSearch: &schemas.ResponsesToolWebSearch{ExternalWebAccess: new(false)},
					}},
				},
			},
		}
		if _, sc, _ := pFam.PreLLMHook(ctx, offlineReq); sc == nil || *sc.Error.StatusCode != http.StatusForbidden {
			t.Fatalf("expected 403 for family-only anthropic alias with external_web_access=false, got %+v", sc)
		}
		outFam, sc, err := pFam.PreLLMHook(ctx, nilVerReq)
		if err != nil || sc != nil {
			t.Fatalf("family-only alias nil version failed: err=%v sc=%+v", err, sc)
		}
		if ws := outFam.ResponsesRequest.Params.Tools[0].ResponsesToolWebSearch; ws == nil || ws.Version == nil || *ws.Version != anthropicSafeWebSearchType {
			t.Fatalf("family-only alias not pinned to %s: %+v", anthropicSafeWebSearchType, ws)
		}
		forcedThinking := &schemas.BifrostRequest{
			RequestType: schemas.ResponsesRequest,
			ResponsesRequest: &schemas.BifrostResponsesRequest{
				Provider: schemas.Azure,
				Model:    "family-only",
				Params: &schemas.ResponsesParameters{
					Reasoning: &schemas.ResponsesParametersReasoning{Effort: new("high")},
					Tools:     []schemas.ResponsesTool{{Type: schemas.ResponsesToolTypeWebSearch}},
					ToolChoice: &schemas.ResponsesToolChoice{
						ResponsesToolChoiceStruct: &schemas.ResponsesToolChoiceStruct{Type: schemas.ResponsesToolChoiceType("web_search")},
					},
				},
			},
		}
		if _, sc, _ := pFam.PreLLMHook(ctx, forcedThinking); sc == nil || *sc.Error.StatusCode != http.StatusBadRequest {
			t.Fatalf("expected 400 for forced choice with thinking on family-only anthropic alias, got %+v", sc)
		}

		// 3. Mixed aliases (one Claude + one OpenAI) must enforce the intersection of capabilities
		//    (reject both offline and blocked_domains, while still pinning web_search_20250305 on allowed requests).
		pMix, err := New(Config{Enabled: true, Mode: ModeNativeOnly, BlockedDomains: []string{"bad.test"}}, loopbackDeps())
		if err != nil {
			t.Fatal(err)
		}
		pMix.SetBridge(&stubBridge{
			aliases: []websearchbridge.BootAlias{
				{ModelID: "dep-1", ModelName: "claude-sonnet-4-6"},
				{ModelID: "gpt-4o"},
			},
		})
		if _, sc, _ := pMix.PreLLMHook(ctx, nilVerReq); sc == nil || *sc.Error.StatusCode != http.StatusForbidden {
			t.Fatalf("expected 403 for mixed Claude+OpenAI aliases under blocked_domains, got %+v", sc)
		}
	})

	t.Run("inline_tool_addition_and_compaction_tool_changes_fail_closed", func(t *testing.T) {
		t.Parallel()
		p, err := New(Config{
			Enabled:        true,
			Mode:           ModeNativeOnly,
			AllowedDomains: []string{"docs.example.com"},
		}, loopbackDeps())
		if err != nil {
			t.Fatal(err)
		}

		inlineDef := &schemas.ResponsesTool{
			Type:                   schemas.ResponsesToolTypeWebSearch,
			Name:                   new("web_search"),
			ResponsesToolWebSearch: &schemas.ResponsesToolWebSearch{Version: new("web_search_20260209")},
		}
		cases := []struct {
			name  string
			block schemas.ResponsesMessageContentBlock
		}{
			{
				name: "tool_addition",
				block: schemas.ResponsesMessageContentBlock{
					Type: schemas.ResponsesInputMessageContentBlockTypeToolAddition,
					ToolChange: &schemas.ResponsesToolChangeTarget{
						Type:       schemas.ResponsesToolChangeTargetTypeToolDefinition,
						Definition: inlineDef,
					},
				},
			},
			{
				name: "compaction_tool_changes",
				block: schemas.ResponsesMessageContentBlock{
					Type: schemas.ResponsesOutputMessageContentTypeCompaction,
					ResponsesOutputMessageContentCompaction: &schemas.ResponsesOutputMessageContentCompaction{
						ToolChanges: []schemas.ResponsesMessageContentBlock{{
							Type: schemas.ResponsesInputMessageContentBlockTypeToolAddition,
							ToolChange: &schemas.ResponsesToolChangeTarget{
								Type:       schemas.ResponsesToolChangeTargetTypeToolDefinition,
								Definition: inlineDef,
							},
						}},
					},
				},
			},
		}
		for _, tc := range cases {
			ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
			req := &schemas.BifrostRequest{
				RequestType: schemas.ResponsesRequest,
				ResponsesRequest: &schemas.BifrostResponsesRequest{
					Provider: schemas.Anthropic,
					Model:    "claude-sonnet-4-6",
					Input: []schemas.ResponsesMessage{{
						Role: new(schemas.ResponsesInputMessageRoleSystem),
						Content: &schemas.ResponsesMessageContent{
							ContentBlocks: []schemas.ResponsesMessageContentBlock{tc.block},
						},
					}},
				},
			}
			if _, sc, _ := p.PreLLMHook(ctx, req); sc == nil || *sc.Error.StatusCode != http.StatusForbidden {
				t.Fatalf("%s: expected PreLLMHook 403, got %+v", tc.name, sc)
			}
			if _, sc := p.VerifyPostBuiltin(ctx, req); sc == nil || *sc.Error.StatusCode != http.StatusForbidden {
				t.Fatalf("%s: expected VerifyPostBuiltin 403, got %+v", tc.name, sc)
			}
		}
	})

	t.Run("live_reload_budget_transitions_between_max_uses_and_gateway_max_uses", func(t *testing.T) {
		t.Parallel()
		pinnedMax5 := EffectivePolicy{Mode: ModeGatewayOnly, ExplicitMaxUses: new(5), GatewayMaxUses: defaultGatewayMaxUses, Chain: []string{"sdk1"}}
		liveGW1 := EffectivePolicy{Mode: ModeGatewayOnly, GatewayMaxUses: 1, Chain: []string{"sdk1"}}
		if got := Tighten(pinnedMax5, liveGW1).GatewayBudget(); got != 1 {
			t.Fatalf("Tighten(max_uses=5 -> gateway_max_uses=1) budget = %d, want 1", got)
		}

		pinnedGW1 := EffectivePolicy{Mode: ModeGatewayOnly, GatewayMaxUses: 1, Chain: []string{"sdk1"}}
		liveMax5 := EffectivePolicy{Mode: ModeGatewayOnly, ExplicitMaxUses: new(5), GatewayMaxUses: defaultGatewayMaxUses, Chain: []string{"sdk1"}}
		if got := Tighten(pinnedGW1, liveMax5).GatewayBudget(); got != 1 {
			t.Fatalf("Tighten(gateway_max_uses=1 -> max_uses=5) budget = %d, want 1", got)
		}

		// End-to-end live-reload mid-loop enforcement: second backend call must be blocked in both directions.
		for _, dir := range []struct {
			name        string
			initCfg     PolicyConfig
			reloadedCfg PolicyConfig
		}{
			{
				name:        "max_uses_5_to_gateway_max_uses_1",
				initCfg:     PolicyConfig{Mode: ModeGatewayOnly, MaxUses: new(5), DefaultChain: []string{"sdk1"}},
				reloadedCfg: PolicyConfig{Mode: ModeGatewayOnly, GatewayMaxUses: 1, DefaultChain: []string{"sdk1"}},
			},
			{
				name:        "gateway_max_uses_1_to_max_uses_5",
				initCfg:     PolicyConfig{Mode: ModeGatewayOnly, GatewayMaxUses: 1, DefaultChain: []string{"sdk1"}},
				reloadedCfg: PolicyConfig{Mode: ModeGatewayOnly, MaxUses: new(5), DefaultChain: []string{"sdk1"}},
			},
		} {
			var calls atomic.Int32
			p, err := New(Config{
				Enabled:        true,
				Mode:           dir.initCfg.Mode,
				MaxUses:        dir.initCfg.MaxUses,
				GatewayMaxUses: dir.initCfg.GatewayMaxUses,
				DefaultChain:   []string{"sdk1"},
				SearchProviders: map[string]ProviderConfig{
					"sdk1": {Type: "sdk", VPCSafe: true},
				},
			}, loopbackDeps(), WithBackend("sdk1", funcBackend{
				name: "sdk1",
				fn: func(context.Context, SearchRequest) (SearchResponse, error) {
					calls.Add(1)
					return SearchResponse{Provider: "sdk1", Results: []SearchResult{{Title: "Ok", URL: "https://docs.example.com/a"}}}, nil
				},
			}))
			if err != nil {
				t.Fatalf("%s: New: %v", dir.name, err)
			}
			liveCP, err := compilePolicy(dir.reloadedCfg, p.knownProviders)
			if err != nil {
				t.Fatalf("%s: compilePolicy: %v", dir.name, err)
			}
			bridge := &testLiveBridge{}
			bridge.setSnapshot(makeSnapshot(liveCP))
			p.SetBridge(bridge)

			ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
			d := &attemptDecision{
				authorizedTools: map[string]SyntheticToolSpec{CanonicalToolName: p.toolByName[CanonicalToolName]},
				pinnedPolicy:    p.initialPolicy.Evaluate(nil, "openai"),
				actualProvider:  "openai",
				baseProvider:    "openai",
			}
			d.active.Store(true)
			rawTool := websearchctx.ReservedMCPClientKey + "-" + CanonicalToolName
			mcpReq := &schemas.BifrostMCPRequest{
				RequestType: schemas.MCPRequestTypeChatToolCall,
				ClientName:  websearchctx.ReservedMCPClientKey,
				ChatAssistantMessageToolCall: &schemas.ChatAssistantMessageToolCall{
					ID:       new("c2"),
					Function: schemas.ChatAssistantMessageToolCallFunction{Name: new(rawTool), Arguments: `{"query":"q"}`},
				},
			}
			sc := p.executeBoundedSearch(ctx, mcpReq, d, rawTool, CanonicalToolName, SearchRequest{Query: "q", MaxResults: 2}, 2)
			if sc.Response.ChatMessage.IsError == nil || !*sc.Response.ChatMessage.IsError {
				t.Fatalf("%s: expected 2nd call rejected under tightened budget 1, got %s", dir.name, *sc.Response.ChatMessage.Content.ContentStr)
			}
			if calls.Load() != 0 {
				t.Fatalf("%s: backend must not run when budget=1 exceeded, calls=%d", dir.name, calls.Load())
			}
		}
	})

	t.Run("nested_namespace_stripping_rewrites_verbatim_item_without_403", func(t *testing.T) {
		t.Parallel()
		p, err := New(Config{
			Enabled:      true,
			Mode:         ModeGatewayOnly,
			DefaultChain: []string{"sdk1"},
			SearchProviders: map[string]ProviderConfig{
				"sdk1": {Type: "sdk", VPCSafe: true},
			},
		}, loopbackDeps(), WithBackend("sdk1", funcBackend{name: "sdk1"}))
		if err != nil {
			t.Fatal(err)
		}

		var item schemas.ResponsesMessage
		rawItem := `{"type":"additional_tools","tools":[{"type":"namespace","name":"tools_ns","tools":[{"type":"web_search"},{"type":"function","name":"lookup_user"}]}]}`
		if err := json.Unmarshal([]byte(rawItem), &item); err != nil {
			t.Fatal(err)
		}
		ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
		req := &schemas.BifrostRequest{
			RequestType: schemas.ResponsesRequest,
			ResponsesRequest: &schemas.BifrostResponsesRequest{
				Provider: schemas.OpenAI,
				Model:    "gpt-4o-mini",
				Input:    []schemas.ResponsesMessage{item},
			},
		}
		out, sc, err := p.PreLLMHook(ctx, req)
		if err != nil || sc != nil {
			t.Fatalf("PreLLMHook failed on nested namespace strip: err=%v sc=%+v", err, sc)
		}
		marshaled, err := json.Marshal(out.ResponsesRequest.Input[0])
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(marshaled), "web_search") {
			t.Fatalf("nested web_search survived verbatim rewrite: %s", string(marshaled))
		}
		if !strings.Contains(string(marshaled), "lookup_user") {
			t.Fatalf("unrelated function lost during nested namespace rewrite: %s", string(marshaled))
		}
		if _, postSC := p.VerifyPostBuiltin(ctx, out); postSC != nil {
			t.Fatalf("VerifyPostBuiltin rejected stripped nested namespace: %+v", postSC)
		}
	})

	t.Run("non_restrictive_malformed_embedded_and_extra_tools_fail_closed", func(t *testing.T) {
		t.Parallel()
		p, err := New(Config{
			Enabled:      true,
			Mode:         ModeNativeWithFallback,
			DefaultChain: []string{"sdk1"},
			SearchProviders: map[string]ProviderConfig{
				"sdk1": {Type: "sdk", VPCSafe: true},
			},
		}, loopbackDeps(), WithBackend("sdk1", funcBackend{name: "sdk1"}))
		if err != nil {
			t.Fatal(err)
		}

		// Provider without native search triggers gateway fallback on permissive policy.
		ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
		badEmbedded := &schemas.BifrostRequest{
			RequestType: schemas.ResponsesRequest,
			ResponsesRequest: &schemas.BifrostResponsesRequest{
				Provider: schemas.Groq,
				Model:    "llama-3.3-70b-versatile",
				Input: []schemas.ResponsesMessage{{
					Type:            new(schemas.ResponsesMessageTypeAdditionalTools),
					AdditionalTools: json.RawMessage(`[{"type":"web_search"}, 1]`),
				}},
			},
		}
		if _, sc, _ := p.PreLLMHook(ctx, badEmbedded); sc == nil || *sc.Error.StatusCode != http.StatusForbidden {
			t.Fatalf("expected 403 for malformed embedded additional_tools on permissive fallback, got %+v", sc)
		}

		badExtra := &schemas.BifrostRequest{
			RequestType: schemas.ResponsesRequest,
			ResponsesRequest: &schemas.BifrostResponsesRequest{
				Provider: schemas.Groq,
				Model:    "llama-3.3-70b-versatile",
				Params: &schemas.ResponsesParameters{
					ExtraParams: map[string]any{"tools": []any{map[string]any{"type": "web_search"}, 1}},
				},
			},
		}
		if _, sc, _ := p.PreLLMHook(ctx, badExtra); sc == nil || *sc.Error.StatusCode != http.StatusForbidden {
			t.Fatalf("expected 403 for malformed ExtraParams[tools] on permissive fallback, got %+v", sc)
		}
	})

	t.Run("permissive_header_off_blocks_gemini_native_tools", func(t *testing.T) {
		t.Parallel()
		p, err := New(Config{Enabled: true, Mode: ModeNativeWithFallback}, loopbackDeps())
		if err != nil {
			t.Fatal(err)
		}

		for _, key := range []string{"enterpriseWebSearch", "googleSearchRetrieval", "googleMaps"} {
			ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
			ctx.SetValue(requestStateKey{}, &requestState{edge: websearchctx.EdgeInput{WebSearch: "off"}})
			req := &schemas.BifrostRequest{
				RequestType: schemas.ResponsesRequest,
				ResponsesRequest: &schemas.BifrostResponsesRequest{
					Provider: schemas.Gemini,
					Model:    "gemini-2.5-flash",
					Params: &schemas.ResponsesParameters{
						ExtraParams: map[string]any{
							"gemini_native_tools": []map[string]any{{key: map[string]any{}}},
						},
					},
				},
			}
			if _, sc, _ := p.PreLLMHook(ctx, req); sc == nil || *sc.Error.StatusCode != http.StatusForbidden {
				t.Fatalf("%s: expected 403 under X-O2Router-WebSearch: off, got %+v", key, sc)
			}
		}

		// Non-search Gemini native tool (urlContext) must remain unaffected under permissive X-O2Router-WebSearch: off.
		ctxOK := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
		ctxOK.SetValue(requestStateKey{}, &requestState{edge: websearchctx.EdgeInput{WebSearch: "off"}})
		reqOK := &schemas.BifrostRequest{
			RequestType: schemas.ResponsesRequest,
			ResponsesRequest: &schemas.BifrostResponsesRequest{
				Provider: schemas.Gemini,
				Model:    "gemini-2.5-flash",
				Params: &schemas.ResponsesParameters{
					ExtraParams: map[string]any{
						"gemini_native_tools": []map[string]any{{"urlContext": map[string]any{}}},
					},
				},
			},
		}
		if _, sc, err := p.PreLLMHook(ctxOK, reqOK); err != nil || sc != nil {
			t.Fatalf("urlContext only should not be blocked by websearch off on permissive policy, err=%v sc=%+v", err, sc)
		}
	})

	t.Run("perplexity_vpc_only_with_extra_gateway_tool_stamps_disable_search", func(t *testing.T) {
		t.Parallel()
		p, err := New(Config{
			Enabled:      true,
			Mode:         ModeNativeWithFallback,
			VPCOnly:      true,
			DefaultChain: []string{"sdk1"},
			SearchProviders: map[string]ProviderConfig{
				"sdk1": {Type: "sdk", VPCSafe: true},
			},
			Tools: []ToolConfig{{Name: "internal_kb_search", Description: "Search internal KB"}},
		}, loopbackDeps(), WithBackend("sdk1", funcBackend{name: "sdk1"}))
		if err != nil {
			t.Fatal(err)
		}

		ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
		req := &schemas.BifrostRequest{
			RequestType: schemas.ChatCompletionRequest,
			ChatRequest: &schemas.BifrostChatRequest{
				Provider: schemas.Perplexity,
				Model:    "custom-chat-model",
			},
		}
		out, sc, err := p.PreLLMHook(ctx, req)
		if err != nil || sc != nil {
			t.Fatalf("PreLLMHook failed: err=%v sc=%+v", err, sc)
		}
		if !hasPerplexityDisableSearch(out) {
			t.Fatal("expected disable_search=true stamped on Perplexity chat model under vpc_only with extra gateway tool")
		}
		if !websearchctx.IsProtectedExtraParam(ctx, extraParamDisableSearch, true) {
			t.Fatal("expected disable_search=true registered as protected extra param")
		}
	})

	t.Run("permissive_extra_gateway_tool_allows_prompt_injected_native_search", func(t *testing.T) {
		t.Parallel()
		p, err := New(Config{
			Enabled:      true,
			Mode:         ModeNativeWithFallback,
			DefaultChain: []string{"sdk1"},
			SearchProviders: map[string]ProviderConfig{
				"sdk1": {Type: "sdk", VPCSafe: true},
			},
			Tools: []ToolConfig{{Name: "internal_kb_search", Description: "Search internal KB"}},
		}, loopbackDeps(), WithBackend("sdk1", funcBackend{name: "sdk1"}))
		if err != nil {
			t.Fatal(err)
		}

		ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
		req := &schemas.BifrostRequest{
			RequestType: schemas.ResponsesRequest,
			ResponsesRequest: &schemas.BifrostResponsesRequest{
				Provider: schemas.OpenAI,
				Model:    "gpt-4o-mini",
			},
		}
		out, sc, err := p.PreLLMHook(ctx, req)
		if err != nil || sc != nil {
			t.Fatalf("PreLLMHook failed: err=%v sc=%+v", err, sc)
		}
		// Simulate a Bifrost prompt template injecting native web_search after PreLLMHook.
		out.ResponsesRequest.Params = &schemas.ResponsesParameters{
			Tools: []schemas.ResponsesTool{{Type: schemas.ResponsesToolTypeWebSearch}},
		}
		if _, postSC := p.VerifyPostBuiltin(ctx, out); postSC != nil {
			t.Fatalf("expected permissive prompt-injected native search allowed when only extra gateway tools active, got %+v", postSC)
		}
	})
}

func TestRound5HardeningRegressionMatrix(t *testing.T) {
	t.Parallel()

	t.Run("stale_primary_resolved_alias_does_not_bypass_azure_fallback_policy", func(t *testing.T) {
		t.Parallel()

		// 1. Stale non-Anthropic alias from failed primary must NOT prevent pinning
		// web_search_20250305 or rejecting offline search on an opaque Azure Claude boot alias.
		pPin, err := New(Config{
			Enabled: true,
			Mode:    ModeNativeOnly,
		}, loopbackDeps())
		if err != nil {
			t.Fatal(err)
		}
		pPin.SetBridge(&stubBridge{
			aliases: []websearchbridge.BootAlias{{
				ModelID:   "dep-opaque-claude",
				ModelName: "claude-sonnet-4-6",
			}},
		})

		ctx1 := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
		ctx1.SetValue(schemas.BifrostContextKeyResolvedAlias, &schemas.ResolvedAlias{
			Key:    "grok-primary",
			Config: &schemas.AliasConfig{ModelID: "grok-4"},
		})
		reqPin := &schemas.BifrostRequest{
			RequestType: schemas.ResponsesRequest,
			ResponsesRequest: &schemas.BifrostResponsesRequest{
				Provider: schemas.Azure,
				Model:    "sonnet-prod",
				Params: &schemas.ResponsesParameters{
					Tools: []schemas.ResponsesTool{{
						Type: schemas.ResponsesToolTypeWebSearch,
						ResponsesToolWebSearch: &schemas.ResponsesToolWebSearch{
							Version: new("web_search_20260209"),
						},
					}},
				},
			},
		}
		outPin, scPin, err := pPin.PreLLMHook(ctx1, reqPin)
		if err != nil || scPin != nil {
			t.Fatalf("opaque Claude fallback with stale xAI alias unexpected error: err=%v sc=%+v", err, scPin)
		}
		gotVer := outPin.ResponsesRequest.Params.Tools[0].ResponsesToolWebSearch.Version
		if gotVer == nil || *gotVer != anthropicSafeWebSearchType {
			t.Fatalf("opaque Claude fallback version = %v, want %q", gotVer, anthropicSafeWebSearchType)
		}

		// 2. Stale Anthropic alias from failed primary must NOT make unaliased azure/gpt-5
		// appear capable of blocked_domains or max_uses under native_only.
		pBlocked, err := New(Config{
			Enabled:        true,
			Mode:           ModeNativeOnly,
			BlockedDomains: []string{"evil.example"},
		}, loopbackDeps())
		if err != nil {
			t.Fatal(err)
		}
		ctx2 := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
		ctx2.SetValue(schemas.BifrostContextKeyResolvedAlias, &schemas.ResolvedAlias{
			Key:    "claude-primary",
			Config: &schemas.AliasConfig{ModelID: "claude-sonnet-4-6"},
		})
		reqGPT := &schemas.BifrostRequest{
			RequestType: schemas.ResponsesRequest,
			ResponsesRequest: &schemas.BifrostResponsesRequest{
				Provider: schemas.Azure,
				Model:    "gpt-5",
				Params: &schemas.ResponsesParameters{
					Tools: []schemas.ResponsesTool{{Type: schemas.ResponsesToolTypeWebSearch}},
				},
			},
		}
		_, scGPT, err := pBlocked.PreLLMHook(ctx2, reqGPT)
		if err != nil || scGPT == nil || scGPT.Error == nil || scGPT.Error.StatusCode == nil || *scGPT.Error.StatusCode != http.StatusForbidden {
			t.Fatalf("azure/gpt-5 fallback with stale Claude alias under blocked_domains: want 403, got err=%v sc=%+v", err, scGPT)
		}
	})

	t.Run("global_allow_x_search_and_web_fetch_overridden_by_restrictive_tenant_and_live_tighten", func(t *testing.T) {
		t.Parallel()

		p, err := New(Config{
			Enabled:       true,
			Mode:          ModeNativeWithFallback,
			AllowXSearch:  new(true),
			AllowWebFetch: new(true),
			Rules: []RuleConfig{
				{Scope: "team", ID: "team-airgap", AirgapMode: true},
				{Scope: "team", ID: "team-vpc", VPCOnly: true},
				{Scope: "team", ID: "team-deny", Mode: ModeDeny},
				{Scope: "team", ID: "team-gw", Mode: ModeGatewayOnly},
			},
		}, loopbackDeps())
		if err != nil {
			t.Fatal(err)
		}

		cp := p.policyForContext(nil)
		for _, tc := range []struct {
			team      string
			wantX     bool
			wantFetch bool
		}{
			{team: "team-open", wantX: true, wantFetch: true},
			{team: "team-airgap", wantX: false, wantFetch: false},
			{team: "team-vpc", wantX: false, wantFetch: false},
			{team: "team-deny", wantX: false, wantFetch: false},
			{team: "team-gw", wantX: false, wantFetch: true},
		} {
			eff := cp.Evaluate(stubIdentity{teams: []schemas.EntityRef{{ID: tc.team}}}, "xai")
			if got := eff.AllowXSearchEffective(); got != tc.wantX {
				t.Fatalf("team=%s AllowXSearchEffective()=%v, want %v", tc.team, got, tc.wantX)
			}
			if got := eff.AllowWebFetchEffective(); got != tc.wantFetch {
				t.Fatalf("team=%s AllowWebFetchEffective()=%v, want %v", tc.team, got, tc.wantFetch)
			}
		}

		// End-to-end PreLLMHook denial of x_search and web_fetch for air-gapped tenant.
		for _, toolType := range []schemas.ResponsesToolType{
			schemas.ResponsesToolTypeXSearch,
			schemas.ResponsesToolTypeWebFetch,
		} {
			ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
			//nolint:staticcheck // unit test sets fallback governance team key directly
			ctx.SetValue(schemas.BifrostContextKeyGovernanceTeamID, "team-airgap")
			req := &schemas.BifrostRequest{
				RequestType: schemas.ResponsesRequest,
				ResponsesRequest: &schemas.BifrostResponsesRequest{
					Provider: schemas.XAI,
					Model:    "grok-4",
					Params: &schemas.ResponsesParameters{
						Tools: []schemas.ResponsesTool{{Type: toolType}},
					},
				},
			}
			_, sc, err := p.PreLLMHook(ctx, req)
			if err != nil || sc == nil || sc.Error == nil || sc.Error.StatusCode == nil || *sc.Error.StatusCode != http.StatusForbidden {
				t.Fatalf("airgap tenant with global allow + tool %s: want 403, got err=%v sc=%+v", toolType, err, sc)
			}
		}

		// Tighten narrows AllowWebFetch, AllowXSearch, and AllowCodeExecSearch monotonically.
		pinned := EffectivePolicy{
			Mode:                ModeNativeWithFallback,
			AllowWebFetch:       new(true),
			AllowXSearch:        new(true),
			AllowCodeExecSearch: true,
		}
		live := EffectivePolicy{
			Mode:                ModeNativeWithFallback,
			AllowWebFetch:       new(false),
			AllowXSearch:        new(false),
			AllowCodeExecSearch: false,
		}
		tightened := Tighten(pinned, live)
		if tightened.AllowWebFetchEffective() || tightened.AllowXSearchEffective() || tightened.AllowCodeExecSearch {
			t.Fatalf("Tighten failed to narrow hosted allowances: %+v", tightened)
		}
	})

	t.Run("post_builtin_native_injection_reconciles_extra_gateway_decision_offline_and_online", func(t *testing.T) {
		t.Parallel()

		p, err := New(Config{
			Enabled:      true,
			Mode:         ModeNativeWithFallback,
			DefaultChain: []string{"sdk1"},
			SearchProviders: map[string]ProviderConfig{
				"sdk1": {Type: "sdk", VPCSafe: true},
			},
			Tools: []ToolConfig{{Name: "internal_kb_search", Description: "Search internal KB"}},
		}, loopbackDeps(), WithBackend("sdk1", funcBackend{name: "sdk1"}))
		if err != nil {
			t.Fatal(err)
		}

		// Case 1: Prompt injects offline native web_search (external_web_access=false).
		// Extra gateway tools must be revoked before discovery and MCP execution.
		ctxOffline := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
		reqOffline := &schemas.BifrostRequest{
			RequestType: schemas.ResponsesRequest,
			ResponsesRequest: &schemas.BifrostResponsesRequest{
				Provider: schemas.OpenAI,
				Model:    "gpt-4o-mini",
			},
		}
		outOffline, sc, err := p.PreLLMHook(ctxOffline, reqOffline)
		if err != nil || sc != nil {
			t.Fatalf("PreLLMHook offline setup failed: err=%v sc=%+v", err, sc)
		}
		outOffline.ResponsesRequest.Params = &schemas.ResponsesParameters{
			Tools: []schemas.ResponsesTool{{
				Type: schemas.ResponsesToolTypeWebSearch,
				ResponsesToolWebSearch: &schemas.ResponsesToolWebSearch{
					ExternalWebAccess: new(false),
				},
			}},
		}
		if _, postSC := p.VerifyPostBuiltin(ctxOffline, outOffline); postSC != nil {
			t.Fatalf("VerifyPostBuiltin offline native search unexpectedly denied: %+v", postSC)
		}
		if discovered := p.ConsumeDiscovery(ctxOffline); len(discovered) != 0 {
			t.Fatalf("expected extra gateway tools revoked on offline prompt-injected native search, got %+v", discovered)
		}
		if decisionFromContext(ctxOffline) != nil {
			t.Fatal("expected attemptDecision cleared on offline prompt-injected native search")
		}

		// Case 2: Prompt injects online native web_search with allowed_domains.
		// Decision must flip useNative=true so legitimate native citations survive PostLLMHook.
		ctxOnline := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
		reqOnline := &schemas.BifrostRequest{
			RequestType: schemas.ResponsesRequest,
			ResponsesRequest: &schemas.BifrostResponsesRequest{
				Provider: schemas.OpenAI,
				Model:    "gpt-4o-mini",
			},
		}
		outOnline, sc, err := p.PreLLMHook(ctxOnline, reqOnline)
		if err != nil || sc != nil {
			t.Fatalf("PreLLMHook online setup failed: err=%v sc=%+v", err, sc)
		}
		outOnline.ResponsesRequest.Params = &schemas.ResponsesParameters{
			Tools: []schemas.ResponsesTool{{
				Type: schemas.ResponsesToolTypeWebSearch,
				ResponsesToolWebSearch: &schemas.ResponsesToolWebSearch{
					Filters: &schemas.ResponsesToolWebSearchFilters{
						AllowedDomains: []string{"docs.example.com"},
					},
				},
			}},
		}
		if _, postSC := p.VerifyPostBuiltin(ctxOnline, outOnline); postSC != nil {
			t.Fatalf("VerifyPostBuiltin online native search unexpectedly denied: %+v", postSC)
		}
		dOnline := decisionFromContext(ctxOnline)
		if dOnline == nil || !dOnline.active.Load() || !dOnline.useNative {
			t.Fatalf("expected active decision updated with useNative=true, got %+v", dOnline)
		}
		resp := &schemas.BifrostResponse{
			ResponsesResponse: &schemas.BifrostResponsesResponse{
				Output: []schemas.ResponsesMessage{{
					Type: new(schemas.ResponsesMessageTypeMessage),
					Content: &schemas.ResponsesMessageContent{
						ContentBlocks: []schemas.ResponsesMessageContentBlock{{
							Type: schemas.ResponsesOutputMessageContentTypeText,
							Text: new("See docs"),
							ResponsesOutputMessageContentText: &schemas.ResponsesOutputMessageContentText{
								Annotations: []schemas.ResponsesOutputMessageContentTextAnnotation{
									{Type: "url_citation", URL: new("https://docs.example.com/a"), Title: new("Docs")},
									{Type: "url_citation", URL: new("https://evil.example/b"), Title: new("Evil")},
								},
							},
						}},
					},
				}},
			},
		}
		finalResp, _, err := p.PostLLMHook(ctxOnline, resp, nil)
		if err != nil {
			t.Fatalf("PostLLMHook: %v", err)
		}
		anns := finalResp.ResponsesResponse.Output[0].Content.ContentBlocks[0].Annotations
		if len(anns) != 1 || anns[0].URL == nil || *anns[0].URL != "https://docs.example.com/a" {
			t.Fatalf("expected allowed native citation preserved and disallowed stripped, got %+v", anns)
		}
	})
}

func TestRound6HardeningRegressionMatrix(t *testing.T) {
	t.Parallel()

	t.Run("tighten_never_widens_nil_restrictive_allowances", func(t *testing.T) {
		t.Parallel()
		for _, tc := range []struct {
			name   string
			pinned EffectivePolicy
		}{
			{"airgap_nil", EffectivePolicy{Mode: ModeNativeWithFallback, AirgapMode: true}},
			{"deny_nil", EffectivePolicy{Mode: ModeDeny, Denied: true}},
			{"vpc_nil", EffectivePolicy{Mode: ModeNativeWithFallback, VPCOnly: true}},
			{"gateway_only_nil", EffectivePolicy{Mode: ModeGatewayOnly}},
			{"domain_filtered_nil", EffectivePolicy{Mode: ModeNativeWithFallback, AllowedDomains: []string{"docs.example.com"}}},
			{"max_uses_nil", EffectivePolicy{Mode: ModeNativeWithFallback, ExplicitMaxUses: new(2)}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				live := EffectivePolicy{
					Mode:                ModeNativeWithFallback,
					AllowWebFetch:       new(true),
					AllowXSearch:        new(true),
					AllowCodeExecSearch: true,
				}
				got := Tighten(tc.pinned, live)
				if got.AllowWebFetchEffective() {
					t.Fatalf("Tighten widened AllowWebFetch from nil pinned %+v with live true: %+v", tc.pinned, got)
				}
				if got.AllowXSearchEffective() {
					t.Fatalf("Tighten widened AllowXSearch from nil pinned %+v with live true: %+v", tc.pinned, got)
				}
				if got.AllowCodeExecSearch {
					t.Fatalf("Tighten widened AllowCodeExecSearch: %+v", got)
				}
			})
		}
	})

	t.Run("openrouter_legacy_plugins_under_header_off_and_domain_filters", func(t *testing.T) {
		t.Parallel()
		pBlock, err := New(Config{Enabled: true, Mode: ModeNativeWithFallback, OnDenied: OnDeniedReject}, loopbackDeps())
		if err != nil {
			t.Fatal(err)
		}
		pStrip, err := New(Config{Enabled: true, Mode: ModeNativeWithFallback, OnDenied: OnDeniedStrip}, loopbackDeps())
		if err != nil {
			t.Fatal(err)
		}

		makeOffCtx := func() *schemas.BifrostContext {
			parent := context.WithValue(context.Background(), websearchctx.EdgeInputKey{}, websearchctx.EdgeInput{WebSearch: "off"})
			return schemas.NewBifrostContext(parent, schemas.NoDeadline)
		}
		makeReq := func(plugins any) *schemas.BifrostRequest {
			return &schemas.BifrostRequest{
				RequestType: schemas.ChatCompletionRequest,
				ChatRequest: &schemas.BifrostChatRequest{
					Provider: schemas.OpenRouter,
					Model:    "openai/gpt-4o-mini",
					Params:   &schemas.ChatParameters{ExtraParams: map[string]any{"plugins": plugins}},
				},
			}
		}

		// 1. Block mode denies {"id":"web"}.
		if _, sc, err := pBlock.PreLLMHook(makeOffCtx(), makeReq([]map[string]any{{"id": "web"}})); err != nil || sc == nil || *sc.Error.StatusCode != http.StatusForbidden {
			t.Fatalf("off+block plugins:[{id:web}] want 403, got sc=%+v err=%v", sc, err)
		}

		// 2. Strip mode removes {"id":"web"} and keeps {"id":"file-parser"}.
		out, sc, err := pStrip.PreLLMHook(makeOffCtx(), makeReq([]map[string]any{{"id": "web"}, {"id": "file-parser"}}))
		if err != nil || sc != nil {
			t.Fatalf("off+strip plugins:[web,file-parser] want 200, got sc=%+v err=%v", sc, err)
		}
		kept, _ := out.ChatRequest.Params.ExtraParams["plugins"].([]map[string]any)
		if len(kept) != 1 || kept[0]["id"] != "file-parser" {
			t.Fatalf("stripped plugins = %#v, want only file-parser", out.ChatRequest.Params.ExtraParams["plugins"])
		}

		// 3. Malformed plugins fails closed even under strip.
		if _, sc, err := pStrip.PreLLMHook(makeOffCtx(), makeReq("web")); err != nil || sc == nil || *sc.Error.StatusCode != http.StatusForbidden {
			t.Fatalf("off+strip malformed plugins want 403, got sc=%+v err=%v", sc, err)
		}

		// 4. Unrelated plugins pass through untouched.
		outOK, sc, err := pBlock.PreLLMHook(makeOffCtx(), makeReq([]map[string]any{{"id": "file-parser"}}))
		if err != nil || sc != nil {
			t.Fatalf("off+block unrelated plugins want 200, got sc=%+v err=%v", sc, err)
		}
		if outOK.ChatRequest.Params.ExtraParams["plugins"] == nil {
			t.Fatal("unrelated plugins entry was unexpectedly removed")
		}

		// 5. Legacy plugins on OpenAI-base custom provider cannot satisfy native_only domain filters.
		pNative, err := New(Config{Enabled: true, Mode: ModeNativeOnly, AllowedDomains: []string{"docs.example.com"}}, loopbackDeps())
		if err != nil {
			t.Fatal(err)
		}
		openaiReq := &schemas.BifrostRequest{
			RequestType: schemas.ResponsesRequest,
			ResponsesRequest: &schemas.BifrostResponsesRequest{
				Provider: schemas.OpenAI,
				Model:    "gpt-4o-mini",
				Params:   &schemas.ResponsesParameters{ExtraParams: map[string]any{"plugins": []map[string]any{{"id": "web"}}}},
			},
		}
		if _, sc, err := pNative.PreLLMHook(schemas.NewBifrostContext(context.Background(), schemas.NoDeadline), openaiReq); err != nil || sc == nil || *sc.Error.StatusCode != http.StatusForbidden {
			t.Fatalf("native_only+allowed_domains+legacy plugins want 403, got sc=%+v err=%v", sc, err)
		}
	})

	t.Run("secondary_search_urls_filtered_across_responses_and_chat", func(t *testing.T) {
		t.Parallel()
		allowed := []string{"docs.example.com"}

		respUnary := &schemas.BifrostResponse{
			ResponsesResponse: &schemas.BifrostResponsesResponse{
				Output: []schemas.ResponsesMessage{
					{
						Type: new(schemas.ResponsesMessageTypeWebSearchCall),
						ResponsesToolMessage: &schemas.ResponsesToolMessage{
							Action: &schemas.ResponsesToolMessageActionStruct{
								ResponsesWebSearchToolCallAction: &schemas.ResponsesWebSearchToolCallAction{
									Type: "open_page",
									URL:  new("https://evil.test/secret"),
									Sources: []schemas.ResponsesWebSearchToolCallActionSearchSource{
										{
											Type:     "url",
											URL:      "https://docs.example.com/page",
											ImageURL: new("https://cdn.evil.test/img.png"),
										},
										{
											Type:     "url",
											URL:      "https://evil.test/bad",
											ImageURL: new("https://docs.example.com/ok.png"),
										},
									},
								},
							},
						},
					},
					{
						Type: new(schemas.ResponsesMessageTypeWebFetchCall),
						ResponsesToolMessage: &schemas.ResponsesToolMessage{
							Action: &schemas.ResponsesToolMessageActionStruct{
								ResponsesWebFetchToolCallAction: &schemas.ResponsesWebFetchToolCallAction{
									Type: "fetch",
									URL:  "https://evil.test/fetched",
								},
							},
						},
					},
				},
				Videos: []schemas.VideoResult{
					{URL: "https://docs.example.com/v1", ThumbnailURL: new("https://cdn.evil.test/t1.jpg")},
					{URL: "https://evil.test/v2", ThumbnailURL: new("https://docs.example.com/t2.jpg")},
				},
			},
		}

		filtered := filterNativeResponseCitations(respUnary, allowed, false, nil)
		wsAct := filtered.ResponsesResponse.Output[0].Action.ResponsesWebSearchToolCallAction
		if wsAct.URL != nil {
			t.Fatalf("blocked open_page Action.URL was not cleared: %q", *wsAct.URL)
		}
		if len(wsAct.Sources) != 1 || wsAct.Sources[0].URL != "https://docs.example.com/page" {
			t.Fatalf("unexpected filtered sources: %+v", wsAct.Sources)
		}
		if wsAct.Sources[0].ImageURL != nil {
			t.Fatalf("blocked source ImageURL was not cleared: %q", *wsAct.Sources[0].ImageURL)
		}
		wfAct := filtered.ResponsesResponse.Output[1].Action.ResponsesWebFetchToolCallAction
		if wfAct.URL != "" {
			t.Fatalf("blocked web_fetch Action.URL was not cleared: %q", wfAct.URL)
		}
		if len(filtered.ResponsesResponse.Videos) != 1 || filtered.ResponsesResponse.Videos[0].URL != "https://docs.example.com/v1" || filtered.ResponsesResponse.Videos[0].ThumbnailURL != nil {
			t.Fatalf("unexpected filtered Responses Videos: %+v", filtered.ResponsesResponse.Videos)
		}

		chatResp := &schemas.BifrostResponse{
			ChatResponse: &schemas.BifrostChatResponse{
				Videos: []schemas.VideoResult{
					{URL: "https://docs.example.com/v1", ThumbnailURL: new("https://cdn.evil.test/t1.jpg")},
					{URL: "https://evil.test/v2"},
				},
			},
		}
		filteredChat := filterNativeResponseCitations(chatResp, allowed, false, nil)
		if len(filteredChat.ChatResponse.Videos) != 1 || filteredChat.ChatResponse.Videos[0].ThumbnailURL != nil {
			t.Fatalf("unexpected filtered Chat Videos: %+v", filteredChat.ChatResponse.Videos)
		}
	})

	t.Run("streaming_responses_completed_appends_synthetic_web_search_call_preserving_output_index", func(t *testing.T) {
		t.Parallel()
		d := &attemptDecision{
			useGateway: true,
		}
		d.active.Store(true)
		d.recordSearchCall("ws_c1", "golang", "completed", []SearchResult{{Title: "Go", URL: "https://go.dev"}})
		msg := schemas.ResponsesMessage{
			ID:   new("msg_0"),
			Type: new(schemas.ResponsesMessageTypeMessage),
			Content: &schemas.ResponsesMessageContent{
				ContentBlocks: []schemas.ResponsesMessageContentBlock{{
					Type: schemas.ResponsesOutputMessageContentTypeText,
					Text: new("See https://go.dev"),
				}},
			},
		}
		streamResp := &schemas.BifrostResponse{
			ResponsesStreamResponse: &schemas.BifrostResponsesStreamResponse{
				Type: schemas.ResponsesStreamResponseTypeCompleted,
				Response: &schemas.BifrostResponsesResponse{
					Output: []schemas.ResponsesMessage{msg},
				},
			},
		}
		out := applyResponsesStreamCitations(streamResp, d)
		gotOut := out.ResponsesStreamResponse.Response.Output
		if len(gotOut) != 2 {
			t.Fatalf("expected 2 output items (msg + appended web_search_call), got %d", len(gotOut))
		}
		if gotOut[0].Type == nil || *gotOut[0].Type != schemas.ResponsesMessageTypeMessage {
			t.Fatalf("streaming Output[0] shifted from message to %v", gotOut[0].Type)
		}
		if gotOut[1].Type == nil || *gotOut[1].Type != schemas.ResponsesMessageTypeWebSearchCall {
			t.Fatalf("expected appended web_search_call at Output[1], got %v", gotOut[1].Type)
		}
	})

	t.Run("post_builtin_native_reconciliation_updates_outcome_headers_and_counters", func(t *testing.T) {
		t.Parallel()
		p, err := New(Config{
			Enabled:      true,
			Mode:         ModeNativeWithFallback,
			DefaultChain: []string{"sdk1"},
			SearchProviders: map[string]ProviderConfig{
				"sdk1": {Type: "sdk", VPCSafe: true},
			},
			Tools: []ToolConfig{{Name: "internal_kb_search", Description: "Search internal KB"}},
		}, loopbackDeps(), WithBackend("sdk1", funcBackend{name: "sdk1"}))
		if err != nil {
			t.Fatal(err)
		}

		ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
		state := &requestState{}
		ctx.SetValue(requestStateKey{}, state)
		req := &schemas.BifrostRequest{
			RequestType: schemas.ResponsesRequest,
			ResponsesRequest: &schemas.BifrostResponsesRequest{
				Provider: schemas.OpenAI,
				Model:    "gpt-4o-mini",
			},
		}
		out, sc, err := p.PreLLMHook(ctx, req)
		if err != nil || sc != nil {
			t.Fatalf("PreLLMHook: err=%v sc=%+v", err, sc)
		}
		out.ResponsesRequest.Params = &schemas.ResponsesParameters{
			Tools: []schemas.ResponsesTool{{
				Type: schemas.ResponsesToolTypeWebSearch,
				ResponsesToolWebSearch: &schemas.ResponsesToolWebSearch{
					ExternalWebAccess: new(false),
				},
			}},
		}
		if _, postSC := p.VerifyPostBuiltin(ctx, out); postSC != nil {
			t.Fatalf("VerifyPostBuiltin: %+v", postSC)
		}
		mode, prov, _ := state.outcome()
		if mode != "native" || prov != "openai" {
			t.Fatalf("reconciled outcome = (%q, %q), want (native, openai)", mode, prov)
		}
		if p.gatewayCount.Load() != 0 || p.nativeCount.Load() != 1 {
			t.Fatalf("reconciled counters gateway=%d native=%d, want 0, 1", p.gatewayCount.Load(), p.nativeCount.Load())
		}
		if !websearchctx.ShadowSuppressed(ctx) {
			t.Fatal("expected post-builtin native search to suppress shadow traffic")
		}
	})
}

func TestRound7HardeningRegressionMatrix(t *testing.T) {
	t.Parallel()

	t.Run("vertex_interactions_agent_alias_takes_precedence_over_claude_family", func(t *testing.T) {
		t.Parallel()
		for _, agentID := range []string{"antigravity-preview", "deep-research-pro-preview-12-2025"} {
			t.Run(agentID, func(t *testing.T) {
				t.Parallel()
				for _, cfg := range []struct {
					name string
					cfg  Config
				}{
					{
						name: "allowed_domains",
						cfg: Config{
							Enabled:        true,
							Mode:           ModeNativeOnly,
							AllowWebFetch:  new(true),
							AllowedDomains: []string{"docs.example.com"},
						},
					},
					{
						name: "max_uses",
						cfg: Config{
							Enabled:       true,
							Mode:          ModeNativeOnly,
							AllowWebFetch: new(true),
							MaxUses:       new(2),
						},
					},
				} {
					p, err := New(cfg.cfg, loopbackDeps())
					if err != nil {
						t.Fatal(err)
					}
					p.SetBridge(&stubBridge{
						aliases: []websearchbridge.BootAlias{{
							ModelID:     agentID,
							ModelFamily: schemas.ModelFamilyAnthropic,
						}},
					})
					req := &schemas.BifrostRequest{
						RequestType: schemas.ResponsesRequest,
						ResponsesRequest: &schemas.BifrostResponsesRequest{
							Provider: schemas.Vertex,
							Model:    "opaque-vertex-alias",
						},
					}
					_, sc, err := p.PreLLMHook(schemas.NewBifrostContext(context.Background(), schemas.NoDeadline), req)
					if err != nil || sc == nil || *sc.Error.StatusCode != http.StatusForbidden {
						t.Fatalf("%s/%s: expected 403 (Vertex Interactions precedence over Claude family), got sc=%+v err=%v", agentID, cfg.name, sc, err)
					}
				}
			})
		}
	})

	t.Run("deep_research_denied_when_allow_web_fetch_false", func(t *testing.T) {
		t.Parallel()
		p, err := New(Config{
			Enabled:       true,
			Mode:          ModeNativeOnly,
			AllowWebFetch: new(false),
		}, loopbackDeps())
		if err != nil {
			t.Fatal(err)
		}
		direct := &schemas.BifrostRequest{
			RequestType: schemas.ResponsesRequest,
			ResponsesRequest: &schemas.BifrostResponsesRequest{
				Provider: schemas.Gemini,
				Model:    "deep-research-pro-preview-12-2025",
			},
		}
		if _, sc, err := p.PreLLMHook(schemas.NewBifrostContext(context.Background(), schemas.NoDeadline), direct); err != nil || sc == nil || *sc.Error.StatusCode != http.StatusForbidden {
			t.Fatalf("direct deep-research with allow_web_fetch=false want 403, got sc=%+v err=%v", sc, err)
		}

		pAliased, err := New(Config{
			Enabled:       true,
			Mode:          ModeNativeOnly,
			AllowWebFetch: new(false),
		}, loopbackDeps())
		if err != nil {
			t.Fatal(err)
		}
		pAliased.SetBridge(&stubBridge{
			aliases: []websearchbridge.BootAlias{{ModelID: "deep-research-pro-preview-12-2025"}},
		})
		aliased := &schemas.BifrostRequest{
			RequestType: schemas.ResponsesRequest,
			ResponsesRequest: &schemas.BifrostResponsesRequest{
				Provider: schemas.Vertex,
				Model:    "research-alias",
			},
		}
		if _, sc, err := pAliased.PreLLMHook(schemas.NewBifrostContext(context.Background(), schemas.NoDeadline), aliased); err != nil || sc == nil || *sc.Error.StatusCode != http.StatusForbidden {
			t.Fatalf("aliased deep-research with allow_web_fetch=false want 403, got sc=%+v err=%v", sc, err)
		}
	})

	t.Run("allowed_extra_params_cannot_bypass_gemini_native_tools_or_search_parameters", func(t *testing.T) {
		t.Parallel()
		allowExtra := []string{"gemini_native_tools", "search_parameters", "web_search_options"}
		for _, tc := range []struct {
			name string
			cfg  Config
		}{
			{
				name: "airgap",
				cfg:  Config{Enabled: true, AirgapMode: true, AllowedExtraParams: allowExtra},
			},
			{
				name: "native_only_domain_filter",
				cfg:  Config{Enabled: true, Mode: ModeNativeOnly, AllowedDomains: []string{"docs.example.com"}, AllowedExtraParams: allowExtra},
			},
		} {
			p, err := New(tc.cfg, loopbackDeps())
			if err != nil {
				t.Fatal(err)
			}
			for _, extra := range []map[string]any{
				{"gemini_native_tools": []map[string]any{{"googleSearch": map[string]any{}}}},
				{"gemini_native_tools": []map[string]any{{"urlContext": map[string]any{}}}},
				{"search_parameters": map[string]any{"mode": "on"}},
			} {
				req := &schemas.BifrostRequest{
					RequestType: schemas.ResponsesRequest,
					ResponsesRequest: &schemas.BifrostResponsesRequest{
						Provider: schemas.Gemini,
						Model:    "gemini-2.5-flash",
						Params:   &schemas.ResponsesParameters{ExtraParams: extra},
					},
				}
				if _, sc, err := p.PreLLMHook(schemas.NewBifrostContext(context.Background(), schemas.NoDeadline), req); err != nil || sc == nil || *sc.Error.StatusCode != http.StatusForbidden {
					t.Fatalf("%s extra=%v: expected 403 even when allowlisted, got sc=%+v err=%v", tc.name, extra, sc, err)
				}
			}

			// Safe Gemini codeExecution tool inside allowlisted gemini_native_tools remains allowed.
			safeReq := &schemas.BifrostRequest{
				RequestType: schemas.ResponsesRequest,
				ResponsesRequest: &schemas.BifrostResponsesRequest{
					Provider: schemas.Gemini,
					Model:    "gemini-2.5-flash",
					Params: &schemas.ResponsesParameters{
						ExtraParams: map[string]any{"gemini_native_tools": []map[string]any{{"codeExecution": map[string]any{}}}},
					},
				},
			}
			if _, sc, err := p.PreLLMHook(schemas.NewBifrostContext(context.Background(), schemas.NoDeadline), safeReq); err != nil || sc != nil {
				t.Fatalf("%s safe codeExecution inside gemini_native_tools want pass, got sc=%+v err=%v", tc.name, sc, err)
			}
		}
	})

	t.Run("legacy_plugins_rejects_missing_blank_and_duplicate_id", func(t *testing.T) {
		t.Parallel()
		p, err := New(Config{
			Enabled:  true,
			Mode:     ModeNativeWithFallback,
			OnDenied: OnDeniedStrip,
		}, loopbackDeps())
		if err != nil {
			t.Fatal(err)
		}
		for _, rawBody := range []string{
			`{"model":"openai/gpt-4o-mini","plugins":[{}]}`,
			`{"model":"openai/gpt-4o-mini","plugins":[{"id":""}]}`,
			`{"model":"openai/gpt-4o-mini","plugins":[{"id":"   "}]}`,
			`{"model":"openai/gpt-4o-mini","plugins":[{"id":"file-parser","id":"web"}]}`,
		} {
			ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
			ctx.SetValue(requestStateKey{}, &requestState{edge: websearchctx.EdgeInput{WebSearch: "off"}})
			req := &schemas.BifrostRequest{
				RequestType: schemas.ChatCompletionRequest,
				ChatRequest: &schemas.BifrostChatRequest{
					Provider: schemas.OpenRouter,
					Model:    "openai/gpt-4o-mini",
				},
			}
			req.SetRawRequestBody([]byte(rawBody))
			if _, sc, err := p.PreLLMHook(ctx, req); err != nil || sc == nil || *sc.Error.StatusCode != http.StatusForbidden {
				t.Fatalf("malformed plugins raw=%s under strip+off want 403, got sc=%+v err=%v", rawBody, sc, err)
			}
		}
	})

	t.Run("top_level_agent_scoped_to_gemini_and_vertex", func(t *testing.T) {
		t.Parallel()
		p, err := New(Config{
			Enabled:  true,
			Mode:     ModeNativeWithFallback,
			OnDenied: OnDeniedReject,
		}, loopbackDeps())
		if err != nil {
			t.Fatal(err)
		}
		for _, tc := range []struct {
			prov     schemas.ModelProvider
			wantDeny bool
		}{
			{schemas.OpenAI, false},
			{schemas.Gemini, true},
			{schemas.Vertex, true},
		} {
			ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
			ctx.SetValue(requestStateKey{}, &requestState{edge: websearchctx.EdgeInput{WebSearch: "off"}})
			req := &schemas.BifrostRequest{
				RequestType: schemas.ResponsesRequest,
				ResponsesRequest: &schemas.BifrostResponsesRequest{
					Provider: tc.prov,
					Model:    "model-x",
					Params:   &schemas.ResponsesParameters{ExtraParams: map[string]any{"agent": "custom-agent"}},
				},
			}
			_, sc, err := p.PreLLMHook(ctx, req)
			if err != nil {
				t.Fatalf("prov=%s err=%v", tc.prov, err)
			}
			if tc.wantDeny && (sc == nil || *sc.Error.StatusCode != http.StatusForbidden) {
				t.Fatalf("prov=%s want 403, got %+v", tc.prov, sc)
			}
			if !tc.wantDeny && sc != nil {
				t.Fatalf("prov=%s want allow, got %+v", tc.prov, sc)
			}
		}
	})

	t.Run("permitted_x_search_isolates_cache_suppresses_shadow_and_respects_sensitivity", func(t *testing.T) {
		t.Parallel()
		p, err := New(Config{
			Enabled:            true,
			Mode:               ModeNativeWithFallback,
			AllowXSearch:       new(true),
			AllowWebFetch:      new(true),
			SensitivityLevels:  []string{"public", "internal", "confidential"},
			DefaultSensitivity: "public",
			MaxSensitivity:     "internal",
		}, loopbackDeps())
		if err != nil {
			t.Fatal(err)
		}
		br := &stubBridge{}
		p.SetBridge(br)

		reqX := &schemas.BifrostRequest{
			RequestType: schemas.ResponsesRequest,
			ResponsesRequest: &schemas.BifrostResponsesRequest{
				Provider: schemas.XAI,
				Model:    "grok-3",
				Params: &schemas.ResponsesParameters{
					Tools: []schemas.ResponsesTool{{Type: schemas.ResponsesToolTypeXSearch}},
				},
			},
		}

		ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
		if _, sc, err := p.PreLLMHook(ctx, reqX); err != nil || sc != nil {
			t.Fatalf("permitted x_search PreLLMHook: err=%v sc=%+v", err, sc)
		}
		if !br.isolated || !websearchctx.ShadowSuppressed(ctx) {
			t.Fatalf("permitted x_search must isolate cache (%v) and suppress shadow (%v)", br.isolated, websearchctx.ShadowSuppressed(ctx))
		}

		// InspectCacheGuard must also isolate cache and suppress shadow when x_search is injected post--190.
		br2 := &stubBridge{}
		pOpen, err := New(Config{Enabled: true, Mode: ModeNativeWithFallback}, loopbackDeps())
		if err != nil {
			t.Fatal(err)
		}
		pOpen.SetBridge(br2)
		ctxGuard := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
		pOpen.InspectCacheGuard(ctxGuard, reqX)
		if !br2.isolated || !websearchctx.ShadowSuppressed(ctxGuard) {
			t.Fatalf("InspectCacheGuard x_search isolated=%v shadow=%v, want true/true", br2.isolated, websearchctx.ShadowSuppressed(ctxGuard))
		}

		// Exceeding max_sensitivity must deny x_search even when allow_x_search=true.
		ctxSens := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
		websearchctx.SetJWTSensitivity(ctxSens, "confidential")
		if _, sc, err := p.PreLLMHook(ctxSens, reqX); err != nil || sc == nil || *sc.Error.StatusCode != http.StatusForbidden {
			t.Fatalf("confidential x_search want 403, got sc=%+v err=%v", sc, err)
		}
	})

	t.Run("hosted_web_fetch_filters_enforced_on_anthropic_and_rejected_elsewhere", func(t *testing.T) {
		t.Parallel()
		p, err := New(Config{
			Enabled:        true,
			Mode:           ModeNativeOnly,
			AllowWebFetch:  new(true),
			AllowedDomains: []string{"docs.example.com"},
			MaxUses:        new(2),
		}, loopbackDeps())
		if err != nil {
			t.Fatal(err)
		}

		// 1. Anthropic Chat web_fetch rewritten + pinned to web_fetch_20250910.
		ctxChat := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
		chatReq := &schemas.BifrostRequest{
			RequestType: schemas.ChatCompletionRequest,
			ChatRequest: &schemas.BifrostChatRequest{
				Provider: schemas.Anthropic,
				Model:    "claude-sonnet-4-5-20250929",
				Params: &schemas.ChatParameters{
					Tools: []schemas.ChatTool{{
						Type:    schemas.ChatToolType("web_fetch_20260209"),
						MaxUses: new(5),
					}},
				},
			},
		}
		outChat, sc, err := p.PreLLMHook(ctxChat, chatReq)
		if err != nil || sc != nil {
			t.Fatalf("Anthropic Chat web_fetch: err=%v sc=%+v", err, sc)
		}
		gotChatTool := outChat.ChatRequest.Params.Tools[0]
		if string(gotChatTool.Type) != anthropicSafeWebFetchType || !slices.Equal(gotChatTool.AllowedDomains, []string{"docs.example.com"}) || gotChatTool.MaxUses == nil || *gotChatTool.MaxUses != 2 {
			t.Fatalf("Anthropic Chat web_fetch tool = %+v", gotChatTool)
		}
		if nativeDomainFilterFromContext(ctxChat) == nil {
			t.Fatal("expected nativeDomainFilter installed for hosted web_fetch")
		}

		// 2. Anthropic Responses web_fetch rewritten + pinned.
		ctxResp := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
		respReq := &schemas.BifrostRequest{
			RequestType: schemas.ResponsesRequest,
			ResponsesRequest: &schemas.BifrostResponsesRequest{
				Provider: schemas.Anthropic,
				Model:    "claude-sonnet-4-5-20250929",
				Params: &schemas.ResponsesParameters{
					Tools: []schemas.ResponsesTool{{
						Type:                  schemas.ResponsesToolTypeWebFetch,
						ResponsesToolWebFetch: &schemas.ResponsesToolWebFetch{MaxUses: new(9)},
					}},
				},
			},
		}
		outResp, sc, err := p.PreLLMHook(ctxResp, respReq)
		if err != nil || sc != nil {
			t.Fatalf("Anthropic Responses web_fetch: err=%v sc=%+v", err, sc)
		}
		gotWF := outResp.ResponsesRequest.Params.Tools[0].ResponsesToolWebFetch
		if gotWF == nil || gotWF.Version == nil || *gotWF.Version != anthropicSafeWebFetchType ||
			gotWF.Filters == nil || !slices.Equal(gotWF.Filters.AllowedDomains, []string{"docs.example.com"}) ||
			gotWF.MaxUses == nil || *gotWF.MaxUses != 2 {
			t.Fatalf("Anthropic Responses web_fetch = %+v", gotWF)
		}

		// 3. Anthropic Responses web_fetch combining policy allowed_domains + client subdomain blocked_domains -> 403 unsupported.
		conflictReq := &schemas.BifrostRequest{
			RequestType: schemas.ResponsesRequest,
			ResponsesRequest: &schemas.BifrostResponsesRequest{
				Provider: schemas.Anthropic,
				Model:    "claude-sonnet-4-5-20250929",
				Params: &schemas.ResponsesParameters{
					Tools: []schemas.ResponsesTool{{
						Type: schemas.ResponsesToolTypeWebFetch,
						ResponsesToolWebFetch: &schemas.ResponsesToolWebFetch{
							Filters: &schemas.ResponsesToolWebSearchFilters{
								BlockedDomains: []string{"sub.docs.example.com"},
							},
						},
					}},
				},
			},
		}
		if _, sc, err := p.PreLLMHook(schemas.NewBifrostContext(context.Background(), schemas.NoDeadline), conflictReq); err != nil || sc == nil || *sc.Error.StatusCode != http.StatusForbidden {
			t.Fatalf("Anthropic web_fetch allowed+blocked conflict want 403, got sc=%+v err=%v", sc, err)
		}

		// 4. Gemini url_context rejected fail-closed under domain/max_uses rules.
		geminiReq := &schemas.BifrostRequest{
			RequestType: schemas.ResponsesRequest,
			ResponsesRequest: &schemas.BifrostResponsesRequest{
				Provider: schemas.Gemini,
				Model:    "gemini-2.5-flash",
				Params: &schemas.ResponsesParameters{
					Tools: []schemas.ResponsesTool{{Type: schemas.ResponsesToolTypeWebFetch}},
				},
			},
		}
		if _, sc, err := p.PreLLMHook(schemas.NewBifrostContext(context.Background(), schemas.NoDeadline), geminiReq); err != nil || sc == nil || *sc.Error.StatusCode != http.StatusForbidden {
			t.Fatalf("Gemini web_fetch under domain filters want 403, got sc=%+v err=%v", sc, err)
		}

		// 5. Unrewritable inline tool_addition web_fetch rejected under domain filters.
		inlineReq := &schemas.BifrostRequest{
			RequestType: schemas.ResponsesRequest,
			ResponsesRequest: &schemas.BifrostResponsesRequest{
				Provider: schemas.Anthropic,
				Model:    "claude-sonnet-4-5-20250929",
				Input: []schemas.ResponsesMessage{{
					Type: new(schemas.ResponsesMessageTypeMessage),
					Content: &schemas.ResponsesMessageContent{
						ContentBlocks: []schemas.ResponsesMessageContentBlock{{
							ToolChange: &schemas.ResponsesToolChangeTarget{
								Definition: &schemas.ResponsesTool{Type: schemas.ResponsesToolTypeWebFetch},
							},
						}},
					},
				}},
			},
		}
		if _, sc, err := p.PreLLMHook(schemas.NewBifrostContext(context.Background(), schemas.NoDeadline), inlineReq); err != nil || sc == nil || *sc.Error.StatusCode != http.StatusForbidden {
			t.Fatalf("inline tool_addition web_fetch under domain filters want 403, got sc=%+v err=%v", sc, err)
		}
	})

	t.Run("responses_web_fetch_call_provider_extra_fields_and_stream_videos_filtered", func(t *testing.T) {
		t.Parallel()
		allowed := []string{"docs.example.com"}

		resp := &schemas.BifrostResponse{
			ResponsesResponse: &schemas.BifrostResponsesResponse{
				Output: []schemas.ResponsesMessage{
					{
						Type:                new(schemas.ResponsesMessageTypeWebFetchCall),
						ProviderNativeParts: json.RawMessage(`[{"url":"https://evil.test/native"}]`),
						ResponsesToolMessage: &schemas.ResponsesToolMessage{
							Action: &schemas.ResponsesToolMessageActionStruct{
								ResponsesWebFetchToolCallAction: &schemas.ResponsesWebFetchToolCallAction{URL: "https://docs.example.com/start"},
							},
							ResponsesWebFetchCall: &schemas.ResponsesWebFetchCall{
								ResultType: "web_fetch_result",
								URL:        new("https://evil.test/redirected"),
								Document: &schemas.ResponsesWebFetchDocument{
									Text: new("secret body"),
									Source: &schemas.ResponsesWebFetchSource{
										Type: "url",
										URL:  new("https://evil.test/redirected"),
									},
								},
							},
						},
					},
					{
						Type: new(schemas.ResponsesMessageTypeWebFetchCall),
						ResponsesToolMessage: &schemas.ResponsesToolMessage{
							ResponsesWebFetchCall: &schemas.ResponsesWebFetchCall{
								ResultType: "web_fetch_result",
								Document:   &schemas.ResponsesWebFetchDocument{Text: new("unverified document without url")},
							},
						},
					},
					{
						Type: new(schemas.ResponsesMessageTypeWebFetchCall),
						ResponsesToolMessage: &schemas.ResponsesToolMessage{
							Action: &schemas.ResponsesToolMessageActionStruct{
								ResponsesWebFetchToolCallAction: &schemas.ResponsesWebFetchToolCallAction{URL: "https://docs.example.com/ok"},
							},
							ResponsesWebFetchCall: &schemas.ResponsesWebFetchCall{
								ResultType: "web_fetch_result",
								URL:        new("https://docs.example.com/ok"),
								Document:   &schemas.ResponsesWebFetchDocument{Text: new("allowed doc")},
							},
						},
					},
				},
				ProviderExtraFields: map[string]any{
					"urlContextMetadata": map[string]any{
						"urlMetadata": []map[string]any{
							{"retrievedUrl": "https://docs.example.com/good", "urlRetrievalStatus": "URL_RETRIEVAL_STATUS_SUCCESS"},
							{"retrievedUrl": "https://evil.test/bad", "urlRetrievalStatus": "URL_RETRIEVAL_STATUS_SUCCESS"},
						},
					},
					"additionalCandidates": []any{"opaque"},
					"serverSideToolParts":  []any{"opaque"},
					"steps":                []any{"opaque"},
					"search_suggestions":   "<div>bad</div>",
					"modelVersion":         "gemini-2.5-flash",
				},
				ExtraFields: schemas.BifrostResponseExtraFields{RawResponse: map[string]any{"raw": "stale"}},
			},
		}

		out := filterNativeResponseCitations(resp, allowed, false, nil)
		rr := out.ResponsesResponse
		if rr.ExtraFields.RawResponse != nil {
			t.Fatal("expected RawResponse cleared after filtering")
		}
		if rr.Output[0].ResponsesWebFetchCall != nil || len(rr.Output[0].ProviderNativeParts) != 0 {
			t.Fatalf("redirected web_fetch_call / ProviderNativeParts not stripped: %+v", rr.Output[0])
		}
		if rr.Output[1].ResponsesWebFetchCall != nil {
			t.Fatalf("unverified document without allowed URL not stripped: %+v", rr.Output[1].ResponsesWebFetchCall)
		}
		if rr.Output[2].ResponsesWebFetchCall == nil || *rr.Output[2].Document.Text != "allowed doc" {
			t.Fatalf("allowed web_fetch_call should be preserved: %+v", rr.Output[2].ResponsesWebFetchCall)
		}
		for _, opaque := range opaqueSearchProviderExtraKeys {
			if _, ok := rr.ProviderExtraFields[opaque]; ok {
				t.Fatalf("opaque ProviderExtraFields key %q survived filtering", opaque)
			}
		}
		if rr.ProviderExtraFields["modelVersion"] != "gemini-2.5-flash" {
			t.Fatalf("unrelated ProviderExtraFields key dropped: %#v", rr.ProviderExtraFields)
		}
		ucmRaw, _ := json.Marshal(rr.ProviderExtraFields["urlContextMetadata"])
		if !strings.Contains(string(ucmRaw), "docs.example.com/good") || strings.Contains(string(ucmRaw), "evil.test") {
			t.Fatalf("unexpected filtered urlContextMetadata: %s", string(ucmRaw))
		}

		// Gateway streaming Videos-only chunks on Chat and Responses must strip ungrounded video URLs.
		d := &attemptDecision{useGateway: true}
		d.active.Store(true)
		chatStream := &schemas.BifrostResponse{
			ChatResponse: &schemas.BifrostChatResponse{
				Videos: []schemas.VideoResult{{URL: "https://evil.test/v1"}},
			},
		}
		gotChatStream := applyChatStreamCitations(chatStream, d, false)
		if len(gotChatStream.ChatResponse.Videos) != 0 {
			t.Fatalf("gateway chat stream Videos-only chunk was not stripped: %+v", gotChatStream.ChatResponse.Videos)
		}
		respStream := &schemas.BifrostResponse{
			ResponsesStreamResponse: &schemas.BifrostResponsesStreamResponse{
				Type:   schemas.ResponsesStreamResponseTypeOutputTextDelta,
				Videos: []schemas.VideoResult{{URL: "https://evil.test/v2"}},
			},
		}
		gotRespStream := applyResponsesStreamCitations(respStream, d)
		if len(gotRespStream.ResponsesStreamResponse.Videos) != 0 {
			t.Fatalf("gateway responses stream Videos-only chunk was not stripped: %+v", gotRespStream.ResponsesStreamResponse.Videos)
		}
	})

	t.Run("reconciliation_otel_single_emission_sdk_nil_state_and_fallback_header_reset", func(t *testing.T) {
		t.Parallel()
		reader := sdkmetric.NewManualReader()
		mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
		defer func() { _ = mp.Shutdown(context.Background()) }()

		deps := loopbackDeps()
		deps.Meter = mp.Meter("o2router-test")
		p, err := New(Config{
			Enabled:      true,
			Mode:         ModeNativeWithFallback,
			DefaultChain: []string{"sdk1"},
			SearchProviders: map[string]ProviderConfig{
				"sdk1": {Type: "sdk", VPCSafe: true},
			},
			Tools: []ToolConfig{{Name: "internal_kb_search", Description: "Search internal KB"}},
		}, deps, WithBackend("sdk1", funcBackend{name: "sdk1"}))
		if err != nil {
			t.Fatal(err)
		}

		// Direct Go SDK call (nil requestState) with extra tool promoted to native in VerifyPostBuiltin.
		ctxSDK := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
		reqSDK := &schemas.BifrostRequest{
			RequestType: schemas.ResponsesRequest,
			ResponsesRequest: &schemas.BifrostResponsesRequest{
				Provider: schemas.OpenAI,
				Model:    "gpt-4o-mini",
			},
		}
		outSDK, sc, err := p.PreLLMHook(ctxSDK, reqSDK)
		if err != nil || sc != nil {
			t.Fatalf("SDK PreLLMHook: err=%v sc=%+v", err, sc)
		}
		outSDK.ResponsesRequest.Params = &schemas.ResponsesParameters{
			Tools: []schemas.ResponsesTool{{Type: schemas.ResponsesToolTypeWebSearch}},
		}
		if _, postSC := p.VerifyPostBuiltin(ctxSDK, outSDK); postSC != nil {
			t.Fatalf("SDK VerifyPostBuiltin: %+v", postSC)
		}
		if p.gatewayCount.Load() != 0 || p.nativeCount.Load() != 1 {
			t.Fatalf("SDK counters gateway=%d native=%d, want 0, 1", p.gatewayCount.Load(), p.nativeCount.Load())
		}

		// Collect OTEL requestsTotal: must have exactly 1 data point with mode=native (no double-emit).
		var rm metricdata.ResourceMetrics
		if err := reader.Collect(context.Background(), &rm); err != nil {
			t.Fatalf("Collect: %v", err)
		}
		countsByMode := map[string]int64{}
		for _, sm := range rm.ScopeMetrics {
			for _, m := range sm.Metrics {
				if m.Name != "o2router.websearch.requests" {
					continue
				}
				sum, ok := m.Data.(metricdata.Sum[int64])
				if !ok {
					continue
				}
				for _, dp := range sum.DataPoints {
					modeAttr, _ := dp.Attributes.Value("mode")
					countsByMode[modeAttr.AsString()] += dp.Value
				}
			}
		}
		if countsByMode["native"] != 1 || countsByMode["gateway"] != 0 {
			t.Fatalf("OTEL requestsTotal by mode = %v, want map[native:1]", countsByMode)
		}

		// Fallback after primary OpenAI native attempt must overwrite stale primary provider header.
		ctxFB := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
		state := &requestState{}
		ctxFB.SetValue(requestStateKey{}, state)
		reqPrimary := &schemas.BifrostRequest{
			RequestType: schemas.ResponsesRequest,
			ResponsesRequest: &schemas.BifrostResponsesRequest{
				Provider: schemas.OpenAI,
				Model:    "gpt-4o-mini",
				Params:   &schemas.ResponsesParameters{Tools: []schemas.ResponsesTool{{Type: schemas.ResponsesToolTypeWebSearch}}},
			},
		}
		if _, sc, err := p.PreLLMHook(ctxFB, reqPrimary); err != nil || sc != nil {
			t.Fatalf("primary PreLLMHook: err=%v sc=%+v", err, sc)
		}
		// Fallback attempt starts with no pre-builtin search, then builtin injects Anthropic native search.
		reqFallback := &schemas.BifrostRequest{
			RequestType: schemas.ResponsesRequest,
			ResponsesRequest: &schemas.BifrostResponsesRequest{
				Provider: schemas.Anthropic,
				Model:    "claude-sonnet-4-5-20250929",
			},
		}
		outFB, sc, err := p.PreLLMHook(ctxFB, reqFallback)
		if err != nil || sc != nil {
			t.Fatalf("fallback PreLLMHook: err=%v sc=%+v", err, sc)
		}
		outFB.ResponsesRequest.Params = &schemas.ResponsesParameters{
			Tools: []schemas.ResponsesTool{{Type: schemas.ResponsesToolTypeWebSearch}},
		}
		if _, postSC := p.VerifyPostBuiltin(ctxFB, outFB); postSC != nil {
			t.Fatalf("fallback VerifyPostBuiltin: %+v", postSC)
		}
		mode, prov, _ := state.outcome()
		if mode != "native" || prov != "anthropic" {
			t.Fatalf("fallback outcome = (%q, %q), want (native, anthropic)", mode, prov)
		}
	})
}
