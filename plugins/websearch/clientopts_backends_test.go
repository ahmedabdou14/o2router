package websearch

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/maximhq/bifrost/core/schemas"
)

func TestOpenRouterWebSearchAndClientOptionForwarding(t *testing.T) {
	t.Parallel()

	t.Run("openrouter_web_search_denied_in_deny_mode", func(t *testing.T) {
		t.Parallel()
		p, err := New(Config{
			Enabled: true,
			Mode:    ModeDeny,
		}, loopbackDeps())
		if err != nil {
			t.Fatal(err)
		}
		ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
		_, sc, err := p.PreLLMHook(ctx, &schemas.BifrostRequest{
			RequestType: schemas.ChatCompletionRequest,
			ChatRequest: &schemas.BifrostChatRequest{
				Provider: schemas.OpenAI,
				Model:    "gpt-4o",
				Params: &schemas.ChatParameters{
					Tools: []schemas.ChatTool{{Type: schemas.ChatToolType("openrouter:web_search")}},
				},
			},
		})
		if err != nil || sc == nil || sc.Error == nil || sc.Error.StatusCode == nil || *sc.Error.StatusCode != http.StatusForbidden {
			t.Fatalf("expected 403 deny for openrouter:web_search, got sc=%+v err=%v", sc, err)
		}
	})

	t.Run("openrouter_web_search_remapped_in_gateway_only", func(t *testing.T) {
		t.Parallel()
		p, err := New(Config{
			Enabled: true,
			SearchProviders: map[string]ProviderConfig{
				"sdk1": {Type: "sdk", VPCSafe: true},
			},
			Mode:         ModeGatewayOnly,
			DefaultChain: []string{"sdk1"},
		}, loopbackDeps(), WithBackend("sdk1", funcBackend{
			name: "sdk1",
			fn:   func(context.Context, SearchRequest) (SearchResponse, error) { return SearchResponse{}, nil },
		}))
		if err != nil {
			t.Fatal(err)
		}
		ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
		outReq, sc, err := p.PreLLMHook(ctx, &schemas.BifrostRequest{
			RequestType: schemas.ChatCompletionRequest,
			ChatRequest: &schemas.BifrostChatRequest{
				Provider: schemas.OpenAI,
				Model:    "gpt-4o",
				Params: &schemas.ChatParameters{
					Tools: []schemas.ChatTool{{Type: schemas.ChatToolType("openrouter:web_search")}},
				},
			},
		})
		if err != nil || sc != nil {
			t.Fatalf("unexpected err=%v sc=%+v", err, sc)
		}
		if len(outReq.ChatRequest.Params.Tools) != 0 {
			t.Fatalf("expected openrouter:web_search stripped before gateway tool injection, got %+v", outReq.ChatRequest.Params.Tools)
		}
		if d := decisionFromContext(ctx); d == nil || len(d.authorizedNames) == 0 {
			t.Fatal("expected gateway search attempt authorized")
		}
	})

	t.Run("client_options_preserved_and_intersected_in_gateway_mode", func(t *testing.T) {
		t.Parallel()
		var captured SearchRequest
		p, err := New(Config{
			Enabled:    true,
			MaxResults: 10,
			SearchProviders: map[string]ProviderConfig{
				"sdk1": {Type: "sdk", VPCSafe: true},
			},
			Mode:           ModeGatewayOnly,
			DefaultChain:   []string{"sdk1"},
			GatewayMaxUses: 4,
			AllowedDomains: []string{"docs.example.com", "blog.example.com"},
			BlockedDomains: []string{"private.docs.example.com"},
		}, loopbackDeps(), WithBackend("sdk1", funcBackend{
			name: "sdk1",
			fn: func(_ context.Context, req SearchRequest) (SearchResponse, error) {
				captured = req
				return SearchResponse{
					Provider: "sdk1",
					Results:  []SearchResult{{Title: "Doc", URL: "https://docs.example.com/a", Snippet: "ok"}},
				}, nil
			},
		}))
		if err != nil {
			t.Fatal(err)
		}

		now := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)
		p.now = func() time.Time { return now }
		ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
		_, _ = p.HTTPTransportPreHook(ctx, &schemas.HTTPRequest{Path: "/v1/responses"})
		_, sc, err := p.PreLLMHook(ctx, &schemas.BifrostRequest{
			RequestType: schemas.ResponsesRequest,
			ResponsesRequest: &schemas.BifrostResponsesRequest{
				Provider: schemas.OpenAI,
				Model:    "gpt-4o",
				Params: &schemas.ResponsesParameters{
					Include: []string{"web_search_call.action.sources"},
					Tools: []schemas.ResponsesTool{{
						Type: schemas.ResponsesToolTypeWebSearch,
						ResponsesToolWebSearch: &schemas.ResponsesToolWebSearch{
							SearchContextSize: new("low"),
							MaxUses:           new(1),
							UserLocation:      &schemas.ResponsesToolWebSearchUserLocation{Country: new("de")},
							Filters: &schemas.ResponsesToolWebSearchFilters{
								AllowedDomains: []string{"docs.example.com", "other.test"},
								BlockedDomains: []string{"old.docs.example.com"},
								TimeRangeFilter: &schemas.Interval{
									StartTime: now.Add(-48 * time.Hour),
									EndTime:   now,
								},
							},
						},
					}},
				},
			},
		})
		if err != nil || sc != nil {
			t.Fatalf("PreLLMHook err=%v sc=%+v", err, sc)
		}
		d := decisionFromContext(ctx)
		if d == nil {
			t.Fatal("missing attempt decision")
		}
		if !d.clientOpts.includeSources || d.clientOpts.maxUses == nil || *d.clientOpts.maxUses != 1 || d.clientOpts.country != "DE" || d.clientOpts.timeRange != "week" {
			t.Fatalf("unexpected extracted clientOpts: %+v", d.clientOpts)
		}
		if !slices.Equal(d.pinnedPolicy.AllowedDomains, []string{"docs.example.com"}) {
			t.Fatalf("expected intersected allowed_domains=[docs.example.com], got %v", d.pinnedPolicy.AllowedDomains)
		}
		if !slices.Contains(d.pinnedPolicy.BlockedDomains, "private.docs.example.com") || !slices.Contains(d.pinnedPolicy.BlockedDomains, "old.docs.example.com") {
			t.Fatalf("expected unioned blocked_domains, got %v", d.pinnedPolicy.BlockedDomains)
		}

		// Verify budget clamping and argument parsing with the pinned client options.
		mcpReq := &schemas.BifrostMCPRequest{
			RequestType: schemas.MCPRequestTypeResponsesToolCall,
			ClientName:  "bifrostInternal",
			ResponsesToolMessage: &schemas.ResponsesToolMessage{
				CallID:    new("call_1"),
				Name:      new("bifrostInternal-" + CanonicalToolName),
				Arguments: new(`{"query":"o2router"}`),
			},
		}
		toolSpec := d.authorizedTools[CanonicalToolName]
		used, ok := p.consumeSearchBudget(ctx, d, d.pinnedPolicy, toolSpec)
		if !ok {
			t.Fatal("expected first search call within client max_uses=1 budget")
		}
		searchReq, err := p.parseSearchToolArgs(mcpReq, d, d.pinnedPolicy, toolSpec)
		if err != nil {
			t.Fatalf("parseSearchToolArgs: %v", err)
		}
		scExec := p.executeBoundedSearch(ctx, mcpReq, d, "bifrostInternal-"+CanonicalToolName, CanonicalToolName, searchReq, used)
		if scExec == nil || scExec.Response == nil {
			t.Fatalf("executeBoundedSearch failed: %+v", scExec)
		}
		if captured.MaxResults != 3 || captured.Country != "DE" || captured.TimeRange != "week" || !slices.Equal(captured.AllowedDomains, []string{"docs.example.com"}) {
			t.Fatalf("backend received unexpected SearchRequest: %+v", captured)
		}

		// Second call must respect client max_uses=1 budget clamp.
		if _, ok := p.consumeSearchBudget(ctx, d, d.pinnedPolicy, toolSpec); ok {
			t.Fatal("expected second search call blocked by client max_uses=1")
		}
	})

	t.Run("empty_client_policy_domain_intersection_denies_403", func(t *testing.T) {
		t.Parallel()
		p, err := New(Config{
			Enabled: true,
			SearchProviders: map[string]ProviderConfig{
				"sdk1": {Type: "sdk", VPCSafe: true},
			},
			Mode:           ModeGatewayOnly,
			DefaultChain:   []string{"sdk1"},
			AllowedDomains: []string{"docs.example.com"},
		}, loopbackDeps(), WithBackend("sdk1", funcBackend{
			name: "sdk1",
			fn:   func(context.Context, SearchRequest) (SearchResponse, error) { return SearchResponse{}, nil },
		}))
		if err != nil {
			t.Fatal(err)
		}
		ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
		_, sc, err := p.PreLLMHook(ctx, &schemas.BifrostRequest{
			RequestType: schemas.ResponsesRequest,
			ResponsesRequest: &schemas.BifrostResponsesRequest{
				Provider: schemas.OpenAI,
				Model:    "gpt-4o",
				Params: &schemas.ResponsesParameters{
					Tools: []schemas.ResponsesTool{{
						Type: schemas.ResponsesToolTypeWebSearch,
						ResponsesToolWebSearch: &schemas.ResponsesToolWebSearch{
							Filters: &schemas.ResponsesToolWebSearchFilters{
								AllowedDomains: []string{"disjoint.other.org"},
							},
						},
					}},
				},
			},
		})
		if err != nil || sc == nil || sc.Error == nil || sc.Error.StatusCode == nil || *sc.Error.StatusCode != http.StatusForbidden || *sc.Error.Error.Code != "policy_websearch_denied" {
			t.Fatalf("expected 403 policy_websearch_denied, got sc=%+v err=%v", sc, err)
		}
	})
}

func TestBackendParityParameters(t *testing.T) {
	t.Parallel()

	t.Run("exa_startPublishedDate", func(t *testing.T) {
		t.Parallel()
		var got map[string]any
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_ = json.NewDecoder(r.Body).Decode(&got)
			_, _ = w.Write([]byte(`{"results":[]}`))
		}))
		defer srv.Close()

		fixed := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)
		b := &exaBackend{
			name:    "exa",
			baseURL: srv.URL,
			apiKey:  "k",
			client:  srv.Client(),
			now:     func() time.Time { return fixed },
		}
		if _, err := b.Search(t.Context(), SearchRequest{Query: "news", TimeRange: "week"}); err != nil {
			t.Fatal(err)
		}
		if got["startPublishedDate"] != "2026-06-08T12:00:00Z" {
			t.Fatalf("exa startPublishedDate = %v, want 2026-06-08T12:00:00Z", got["startPublishedDate"])
		}
	})

	t.Run("tavily_country_mapping_and_unknown_omitted", func(t *testing.T) {
		t.Parallel()
		var payloads []map[string]any
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var m map[string]any
			_ = json.NewDecoder(r.Body).Decode(&m)
			payloads = append(payloads, m)
			_, _ = w.Write([]byte(`{"results":[]}`))
		}))
		defer srv.Close()

		b, err := newTavilyBackend("tavily", ProviderConfig{URL: srv.URL, APIKey: "k"}, srv.Client(), nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := b.Search(t.Context(), SearchRequest{Query: "q", Country: "us"}); err != nil {
			t.Fatal(err)
		}
		if _, err := b.Search(t.Context(), SearchRequest{Query: "q", Country: "ZZ"}); err != nil {
			t.Fatal(err)
		}
		if _, hasKey := payloads[0]["api_key"]; hasKey {
			t.Fatalf("tavily must authenticate via Authorization header only, not body api_key: %v", payloads[0])
		}
		if payloads[0]["country"] != "united states" {
			t.Fatalf("tavily country for us = %v, want 'united states'", payloads[0]["country"])
		}
		if _, exists := payloads[1]["country"]; exists {
			t.Fatalf("expected unknown ISO-2 country omitted, got %v", payloads[1]["country"])
		}
	})

	t.Run("brave_and_searxng_site_filter_query_hint", func(t *testing.T) {
		t.Parallel()
		var braveQ, searxQ string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/brave" {
				braveQ = r.URL.Query().Get("q")
				_, _ = w.Write([]byte(`{"web":{"results":[]}}`))
				return
			}
			searxQ = r.URL.Query().Get("q")
			_, _ = w.Write([]byte(`{"results":[]}`))
		}))
		defer srv.Close()

		bb, _ := newBraveBackend("brave", ProviderConfig{URL: srv.URL + "/brave", APIKey: "k"}, srv.Client(), nil)
		sb, _ := newSearXNGBackend("searxng", ProviderConfig{URL: srv.URL}, srv.Client(), nil)

		req := SearchRequest{Query: "golang", AllowedDomains: []string{"go.dev", "*.pkg.go.dev"}}
		if _, err := bb.Search(t.Context(), req); err != nil {
			t.Fatal(err)
		}
		if _, err := sb.Search(t.Context(), req); err != nil {
			t.Fatal(err)
		}
		want := "golang (site:go.dev OR site:pkg.go.dev)"
		if braveQ != want || searxQ != want {
			t.Fatalf("site hint mismatch: brave=%q searxng=%q want=%q", braveQ, searxQ, want)
		}
		// Already containing site: or >5 domains leaves query untouched.
		if got := appendSiteFilterQuery("golang site:go.dev", []string{"example.com"}); got != "golang site:go.dev" {
			t.Fatalf("unexpected double site hint: %q", got)
		}
		if got := appendSiteFilterQuery("golang", []string{"a.com", "b.com", "c.com", "d.com", "e.com", "f.com"}); got != "golang" {
			t.Fatalf("expected >5 domains to skip site hint, got %q", got)
		}
	})

	t.Run("custom_get_and_post_filter_params", func(t *testing.T) {
		t.Parallel()
		var getQuery map[string]string
		var postBody map[string]any
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodGet {
				getQuery = map[string]string{
					"q":               r.URL.Query().Get("q"),
					"max_results":     r.URL.Query().Get("max_results"),
					"time_range":      r.URL.Query().Get("time_range"),
					"country":         r.URL.Query().Get("country"),
					"allowed_domains": r.URL.Query().Get("allowed_domains"),
					"blocked_domains": r.URL.Query().Get("blocked_domains"),
				}
			} else {
				_ = json.NewDecoder(r.Body).Decode(&postBody)
			}
			_, _ = w.Write([]byte(`{"results":[]}`))
		}))
		defer srv.Close()

		req := SearchRequest{
			Query:          "test",
			MaxResults:     4,
			TimeRange:      "month",
			Country:        "GB",
			AllowedDomains: []string{"a.com", "b.com"},
			BlockedDomains: []string{"c.com"},
		}
		getB, _ := newCustomBackend("cget", ProviderConfig{URL: srv.URL, Method: "GET"}, srv.Client(), nil)
		if _, err := getB.Search(t.Context(), req); err != nil {
			t.Fatal(err)
		}
		if getQuery["max_results"] != "4" || getQuery["time_range"] != "month" || getQuery["country"] != "GB" ||
			getQuery["allowed_domains"] != "a.com,b.com" || getQuery["blocked_domains"] != "c.com" {
			t.Fatalf("custom GET params mismatch: %+v", getQuery)
		}

		postB, _ := newCustomBackend("cpost", ProviderConfig{URL: srv.URL, Method: "POST"}, srv.Client(), nil)
		if _, err := postB.Search(t.Context(), req); err != nil {
			t.Fatal(err)
		}
		if postBody["country"] != "GB" || postBody["time_range"] != "month" {
			t.Fatalf("custom POST body mismatch: %+v", postBody)
		}
	})
}

func TestBackendRetryAfterCooldownFailover(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)
	cooldowns := newBackendCooldowns(func() time.Time { return now })

	var primaryHits, secondaryHits atomic.Int32
	var primaryRateLimited atomic.Bool
	primaryRateLimited.Store(true)

	primarySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		primaryHits.Add(1)
		if primaryRateLimited.Load() {
			w.Header().Set("Retry-After", "30")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		_, _ = w.Write([]byte(`{"results":[{"title":"Primary","url":"https://primary.example/1","snippet":"ok"}]}`))
	}))
	defer primarySrv.Close()

	secondarySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		secondaryHits.Add(1)
		_, _ = w.Write([]byte(`{"results":[{"title":"Secondary","url":"https://secondary.example/1","snippet":"ok"}]}`))
	}))
	defer secondarySrv.Close()

	nowFn := func() time.Time { return now }
	pB, _ := newCustomBackend("primary", ProviderConfig{URL: primarySrv.URL}, primarySrv.Client(), nowFn)
	sB, _ := newCustomBackend("secondary", ProviderConfig{URL: secondarySrv.URL}, secondarySrv.Client(), nowFn)

	chain := &chainDispatcher{cooldowns: cooldowns, now: nowFn}
	dispatchCtx := context.WithValue(t.Context(), chainDispatchKey{}, &chainDispatch{
		backends: []registeredBackend{
			{name: "primary", backend: pB},
			{name: "secondary", backend: sB},
		},
	})

	// Call 1: primary returns 429 + Retry-After: 30 -> fails over to secondary.
	resp1, err := chain.Search(dispatchCtx, SearchRequest{Query: "q1"})
	if err != nil || resp1.Provider != "secondary" {
		t.Fatalf("call 1: resp=%+v err=%v", resp1, err)
	}
	if primaryHits.Load() != 1 || secondaryHits.Load() != 1 {
		t.Fatalf("call 1 hits = (%d, %d), want (1, 1)", primaryHits.Load(), secondaryHits.Load())
	}

	// Call 2 (10s later, inside 30s cooldown): skips primary completely!
	now = now.Add(10 * time.Second)
	resp2, err := chain.Search(dispatchCtx, SearchRequest{Query: "q2"})
	if err != nil || resp2.Provider != "secondary" {
		t.Fatalf("call 2: resp=%+v err=%v", resp2, err)
	}
	if primaryHits.Load() != 1 || secondaryHits.Load() != 2 {
		t.Fatalf("call 2 hits = (%d, %d), want (1, 2) (primary skipped)", primaryHits.Load(), secondaryHits.Load())
	}

	// Call 3 (after 30s cooldown expires): primary resumes and succeeds.
	primaryRateLimited.Store(false)
	now = now.Add(25 * time.Second)
	resp3, err := chain.Search(dispatchCtx, SearchRequest{Query: "q3"})
	if err != nil || resp3.Provider != "primary" {
		t.Fatalf("call 3: resp=%+v err=%v", resp3, err)
	}
	if primaryHits.Load() != 2 || secondaryHits.Load() != 2 {
		t.Fatalf("call 3 hits = (%d, %d), want (2, 2)", primaryHits.Load(), secondaryHits.Load())
	}

	// If every backend is in cooldown, original order is preserved rather than returning empty.
	cooldowns.record("primary", 20*time.Second)
	cooldowns.record("secondary", 20*time.Second)
	resp4, err := chain.Search(dispatchCtx, SearchRequest{Query: "q4"})
	if err != nil || resp4.Provider != "primary" {
		t.Fatalf("all-cooled fallback: resp=%+v err=%v", resp4, err)
	}

	// Verify parseRetryAfter edge cases (missing header on 429 vs 503, clamping at 60s, HTTP-date).
	if d := parseRetryAfter("", http.StatusTooManyRequests, now); d != defaultCooldown429 {
		t.Fatalf("429 without header = %v, want %v", d, defaultCooldown429)
	}
	if d := parseRetryAfter("", http.StatusServiceUnavailable, now); d != 0 {
		t.Fatalf("503 without header = %v, want 0", d)
	}
	if d := parseRetryAfter("999", http.StatusServiceUnavailable, now); d != maxCooldownDuration {
		t.Fatalf("503 clamped = %v, want %v", d, maxCooldownDuration)
	}
	httpDate := now.Add(15 * time.Second).UTC().Format(http.TimeFormat)
	if d := parseRetryAfter(httpDate, http.StatusTooManyRequests, now); d != 15*time.Second {
		t.Fatalf("HTTP-date Retry-After = %v, want 15s", d)
	}
	if !errors.Is(&retryAfterError{status: 429, retryAfter: 5 * time.Second}, ErrFallback) {
		t.Fatal("retryAfterError must unwrap to ErrFallback")
	}
}
