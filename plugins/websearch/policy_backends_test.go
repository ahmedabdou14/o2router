package websearch

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/maximhq/bifrost/core/schemas"

	"github.com/ahmedabdou14/o2router/internal/egress"
	"github.com/ahmedabdou14/o2router/internal/websearchctx"
	"github.com/ahmedabdou14/o2router/plugin"
)

func loopbackDeps() plugin.Deps {
	return plugin.Deps{
		Egress: egress.Options{AllowPrivate: true, Timeout: 5 * time.Second},
	}
}

type stubIdentity struct {
	schemas.Identity
	user      *schemas.UserRef
	vk        *schemas.EntityRef
	teams     []schemas.EntityRef
	customers []schemas.EntityRef
}

func (s stubIdentity) User() *schemas.UserRef         { return s.user }
func (s stubIdentity) VirtualKey() *schemas.EntityRef { return s.vk }
func (s stubIdentity) Teams() []schemas.EntityRef     { return s.teams }
func (s stubIdentity) Customers() []schemas.EntityRef { return s.customers }

type stubBackend struct {
	name string
	fn   func(ctx context.Context, req SearchRequest) (SearchResponse, error)
}

func (s stubBackend) Name() string { return s.name }
func (s stubBackend) Search(ctx context.Context, req SearchRequest) (SearchResponse, error) {
	return s.fn(ctx, req)
}

func TestCompilePolicyValidation(t *testing.T) {
	t.Parallel()

	known := map[string]bool{"tavily": true, "searx": true}
	longLabel := strings.Repeat("a", 64) + ".example.com"

	cases := []struct {
		name    string
		pc      PolicyConfig
		wantErr string
	}{
		{name: "invalid mode", pc: PolicyConfig{Mode: "bogus"}, wantErr: "invalid mode"},
		{name: "invalid on_denied", pc: PolicyConfig{OnDenied: "drop"}, wantErr: "invalid on_denied"},
		{name: "unknown chain provider", pc: PolicyConfig{DefaultChain: []string{"missing"}}, wantErr: "unknown search provider"},
		{name: "negative max_uses", pc: PolicyConfig{MaxUses: new(-1)}, wantErr: "max_uses"},
		{name: "empty domain", pc: PolicyConfig{AllowedDomains: []string{"  "}}, wantErr: "cannot be empty"},
		{name: "scheme in domain", pc: PolicyConfig{AllowedDomains: []string{"https://example.com"}}, wantErr: "bare hostname"},
		{name: "port in domain", pc: PolicyConfig{AllowedDomains: []string{"example.com:443"}}, wantErr: "bare hostname"},
		{name: "leading hyphen label", pc: PolicyConfig{AllowedDomains: []string{"-bad.example.com"}}, wantErr: "invalid domain"},
		{name: "trailing hyphen label", pc: PolicyConfig{AllowedDomains: []string{"bad-.example.com"}}, wantErr: "invalid domain"},
		{name: "underscore label", pc: PolicyConfig{AllowedDomains: []string{"a_b.example.com"}}, wantErr: "invalid domain"},
		{name: "empty label", pc: PolicyConfig{AllowedDomains: []string{"a..example.com"}}, wantErr: "invalid domain"},
		{name: "nested wildcard", pc: PolicyConfig{AllowedDomains: []string{"a.*.example.com"}}, wantErr: "invalid domain"},
		{name: "label over 63 chars", pc: PolicyConfig{AllowedDomains: []string{longLabel}}, wantErr: "invalid domain"},
		{name: "duplicate sensitivity", pc: PolicyConfig{SensitivityLevels: []string{"public", "PUBLIC"}}, wantErr: "duplicate sensitivity"},
		{name: "max_sensitivity without default", pc: PolicyConfig{SensitivityLevels: []string{"public", "secret"}, MaxSensitivity: "public"}, wantErr: "requires default_sensitivity"},
		{name: "unknown sensitivity level", pc: PolicyConfig{SensitivityLevels: []string{"public"}, DefaultSensitivity: "secret"}, wantErr: "not in sensitivity_levels"},
		{name: "invalid rule scope", pc: PolicyConfig{Rules: []RuleConfig{{Scope: "org", ID: "1"}}}, wantErr: "invalid scope"},
		{name: "empty rule id", pc: PolicyConfig{Rules: []RuleConfig{{Scope: "team"}}}, wantErr: "id is required"},
		{name: "empty provider mode key", pc: PolicyConfig{LLMProviderModes: map[string]string{" ": ModeDeny}}, wantErr: "empty provider key"},
		{
			name: "valid unicode IDNA and wildcard normalization",
			pc: PolicyConfig{
				Mode:               ModeNativeWithFallback,
				DefaultChain:       []string{"tavily", "searx"},
				AllowedDomains:     []string{"*.Bücher.Example.", "docs.example.com"},
				BlockedDomains:     []string{"evil.example.com"},
				SensitivityLevels:  []string{"public", "internal", "confidential"},
				DefaultSensitivity: "public",
				MaxSensitivity:     "internal",
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			cp, err := CompilePolicy(tc.pc, known)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("CompilePolicy() err = %v, want substring %q", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("CompilePolicy() unexpected error: %v", err)
			}
			eff := cp.Evaluate(nil, "openai")
			if !slices.Equal(eff.AllowedDomains, []string{"xn--bcher-kva.example", "docs.example.com"}) {
				t.Fatalf("AllowedDomains = %v", eff.AllowedDomains)
			}
			if !cp.IsGatewayRestrictive() || !cp.AllowsGatewayExecution() {
				t.Fatalf("flags restrictive=%v allowsGW=%v, want both true", cp.IsGatewayRestrictive(), cp.AllowsGatewayExecution())
			}
		})
	}
}

func TestPolicyEvaluatePrecedenceMonotonicityAndTighten(t *testing.T) {
	t.Parallel()

	known := map[string]bool{"tavily": true, "brave": true, "searx": true}
	cp, err := CompilePolicy(PolicyConfig{
		Mode:               ModeNativeWithFallback,
		DefaultChain:       []string{"tavily", "brave", "searx"},
		LLMProviderModes:   map[string]string{"anthropic": ModeNativeOnly},
		AllowedDomains:     []string{"example.com", "docs.org"},
		BlockedDomains:     []string{"ads.example.com"},
		SensitivityLevels:  []string{"public", "internal", "secret"},
		DefaultSensitivity: "public",
		MaxSensitivity:     "secret",
		Rules: []RuleConfig{
			{
				Scope: "customer", ID: "c1",
				Mode: ModeGatewayOnly, OnDenied: OnDeniedStrip,
				Chain: []string{"tavily", "searx"}, MaxUses: new(4),
				AllowedDomains: []string{"sub.example.com", "docs.org"},
				AllowWebFetch:  new(true),
			},
			{
				Scope: "team", ID: "t1",
				Mode: ModeNativeOnly, OnDenied: OnDeniedReject,
				AllowUpstreamState: new(true),
				Chain:              []string{"tavily", "brave"},
				MaxUses:            new(2),
				MaxSensitivity:     "internal",
				BlockedDomains:     []string{"docs.org"},
			},
			{
				Scope: "team", ID: "t2",
				Mode: ModeGatewayOnly, OnDenied: OnDeniedStrip,
				AllowUpstreamState: new(false),
				Chain:              []string{"brave", "searx"},
			},
		},
	}, known)
	if err != nil {
		t.Fatal(err)
	}

	// Unresolved identity flagged when scoped rules exist.
	if unresolved := cp.Evaluate(nil, "anthropic"); !unresolved.IdentityUnresolved || unresolved.Mode != ModeNativeOnly {
		t.Fatalf("unresolved = %+v", unresolved)
	}

	id := stubIdentity{
		customers: []schemas.EntityRef{{ID: "c1"}},
		teams:     []schemas.EntityRef{{ID: "t1"}, {ID: "t2"}},
	}
	eff := cp.Evaluate(id, "openai")
	if eff.Mode != ModeGatewayOnly || eff.OnDenied != OnDeniedReject || eff.AllowUpstreamState {
		t.Fatalf("same-scope tie-break mismatch: mode=%q onDenied=%q upstream=%v", eff.Mode, eff.OnDenied, eff.AllowUpstreamState)
	}
	if !slices.Equal(eff.Chain, []string{"brave"}) {
		t.Fatalf("same-scope chain intersection = %v, want [brave]", eff.Chain)
	}
	if eff.GatewayBudget() != 2 || eff.MaxSensitivity != "internal" {
		t.Fatalf("budget=%d maxSens=%q, want 2/internal", eff.GatewayBudget(), eff.MaxSensitivity)
	}
	if !slices.Equal(eff.AllowedDomains, []string{"sub.example.com", "docs.org"}) {
		t.Fatalf("AllowedDomains = %v", eff.AllowedDomains)
	}

	// Live reload tightening narrows budget, VPC-only, domains (pruning shadowed docs.org), and disables web_fetch.
	liveCP, err := CompilePolicy(PolicyConfig{
		Mode:           ModeNativeWithFallback,
		DefaultChain:   []string{"brave", "searx"},
		VPCOnly:        true,
		MaxUses:        new(1),
		BlockedDomains: []string{"sub.example.com"},
	}, known)
	if err != nil {
		t.Fatal(err)
	}
	tight := Tighten(eff, liveCP.Evaluate(id, "openai"))
	if !tight.VPCOnly || !tight.AllowedDomainsDenyAll || !tight.SearchDenied() || tight.AllowWebFetchEffective() || tight.AllowXSearchEffective() {
		t.Fatalf("Tighten failed to narrow shadowed domains/VPC: %+v", tight)
	}
	if tight.GatewayBudget() != 1 || !slices.Equal(tight.Chain, []string{"brave"}) {
		t.Fatalf("Tighten budget=%d chain=%v, want 1/[brave]", tight.GatewayBudget(), tight.Chain)
	}
}

func TestCheckSensitivityLadder(t *testing.T) {
	t.Parallel()

	cp, err := CompilePolicy(PolicyConfig{
		SensitivityLevels:           []string{"public", "internal", "restricted"},
		DefaultSensitivity:          "public",
		MaxSensitivity:              "internal",
		AllowClientRaiseSensitivity: new(false),
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	eff := cp.Evaluate(nil, "openai")

	cases := []struct {
		name        string
		allowClient bool
		jwt         string
		edge        websearchctx.EdgeInput
		wantDenied  bool
		wantUnknown bool
	}{
		{name: "default allowed"},
		{name: "untrusted header ignored when client raise disabled", edge: websearchctx.EdgeInput{Sensitivity: "restricted"}},
		{name: "trusted proxy header denies", edge: websearchctx.EdgeInput{Sensitivity: "restricted", FromTrustedProxy: true}, wantDenied: true},
		{name: "client raise enabled allows raising to deny", allowClient: true, edge: websearchctx.EdgeInput{Sensitivity: "restricted"}, wantDenied: true},
		{name: "jwt claim denies", jwt: "restricted", wantDenied: true},
		{name: "unknown header fails closed", edge: websearchctx.EdgeInput{Sensitivity: "top-secret"}, wantDenied: true, wantUnknown: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			e := eff
			e.AllowClientRaise = tc.allowClient
			denied, unknown := CheckSensitivity(e, tc.jwt, tc.edge)
			if denied != tc.wantDenied || unknown != tc.wantUnknown {
				t.Fatalf("CheckSensitivity() = (%v, %v), want (%v, %v)", denied, unknown, tc.wantDenied, tc.wantUnknown)
			}
		})
	}
}

func TestSanitizeResultsSecurityAndBounds(t *testing.T) {
	t.Parallel()

	resp := SearchResponse{
		Provider: "<b>tavily</b><EMAIL_1>",
		Results: []SearchResult{
			{
				Title:         "<script>alert(1)</script>Hello \u202e<PERSON_1> &lt;SSN_2&gt; <<EMAIL_3>EMAIL_3>",
				URL:           "https://user:secret@Bücher.Example:8443/path?q=<API_KEY_1>",
				Snippet:       "Line1\n\tLine2\x00<b>bold</b> &lt;PHONE_9&gt;",
				PublishedDate: "2026-01-01<TOKEN_4>",
			},
			{
				Title: "Blocked scheme",
				URL:   "javascript:alert(1)",
			},
			{
				Title: "Blocked domain",
				URL:   "https://evil.xn--bcher-kva.example/x",
			},
			{
				Title: "   ",
				URL:   "https://docs.xn--bcher-kva.example/guide",
			},
		},
	}

	encoded, kept := SanitizeResults(resp, []string{"xn--bcher-kva.example"}, false, []string{"evil.xn--bcher-kva.example"}, 5, 4096)
	if len(kept) != 2 {
		t.Fatalf("kept = %d results (%+v), want 2", len(kept), kept)
	}
	if strings.Contains(encoded, "<script>") || strings.Contains(encoded, "<PERSON_1>") ||
		strings.Contains(encoded, "<SSN_2>") || strings.Contains(encoded, "<EMAIL_3>") ||
		strings.Contains(encoded, "<PHONE_9>") || strings.Contains(encoded, "<EMAIL_1>") ||
		strings.Contains(encoded, "user:secret") || strings.Contains(encoded, "\u202e") || strings.Contains(encoded, "\x00") {
		t.Fatalf("unsafe content survived sanitization: %s", encoded)
	}
	if kept[0].URL != "https://xn--bcher-kva.example:8443/path?q=[REDACTED_TOKEN]" {
		t.Fatalf("normalized URL = %q", kept[0].URL)
	}
	if !strings.Contains(kept[0].Snippet, "Line1\n\tLine2bold [REDACTED_TOKEN]") {
		t.Fatalf("sanitized snippet = %q", kept[0].Snippet)
	}
	if kept[1].Title != "docs.xn--bcher-kva.example" {
		t.Fatalf("empty title fallback = %q, want host", kept[1].Title)
	}

	// Tight byte cap falls back cleanly to minimal empty envelope.
	tiny, tinyKept := SanitizeResults(resp, nil, false, nil, 5, 64)
	if tiny != minimalEmptyEnvelope || len(tinyKept) != 0 {
		t.Fatalf("tiny cap = (%q, %d), want minimal empty envelope", tiny, len(tinyKept))
	}
}

func TestBuiltinHTTPBackends(t *testing.T) {
	t.Parallel()

	fixedNow := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)

	t.Run("tavily", func(t *testing.T) {
		t.Parallel()
		var gotAuth string
		var gotBody map[string]any
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gotAuth = r.Header.Get("Authorization")
			_ = json.NewDecoder(r.Body).Decode(&gotBody)
			_, _ = w.Write([]byte(`{"results":[{"title":"Go","url":"https://go.dev","content":"lang","published_date":"2026-01-01"}]}`))
		}))
		defer srv.Close()

		reg, err := NewBackendRegistry(map[string]ProviderConfig{
			"tav": {Type: "tavily", URL: srv.URL, APIKey: "tv-key", AllowHTTP: true},
		}, loopbackDeps(), WithClock(func() time.Time { return fixedNow }))
		if err != nil {
			t.Fatal(err)
		}
		resp, err := reg.Execute(t.Context(), []string{"tav"}, false, SearchRequest{
			Query: "golang", MaxResults: 3, AllowedDomains: []string{"go.dev"}, Country: "UK", TimeRange: "week",
		}, nil, nil)
		if err != nil || len(resp.Results) != 1 || resp.Results[0].Snippet != "lang" {
			t.Fatalf("tavily Execute = (%+v, %v)", resp, err)
		}
		if gotAuth != "Bearer tv-key" || gotBody["country"] != "united kingdom" || gotBody["time_range"] != "week" {
			t.Fatalf("tavily request mismatch: auth=%q body=%+v", gotAuth, gotBody)
		}
	})

	t.Run("brave", func(t *testing.T) {
		t.Parallel()
		var gotQuery, gotFresh, gotToken string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gotToken = r.Header.Get("X-Subscription-Token")
			gotQuery = r.URL.Query().Get("q")
			gotFresh = r.URL.Query().Get("freshness")
			_, _ = w.Write([]byte(`{"web":{"results":[{"title":"B","url":"https://a.example","description":"desc","age":"1d"}]}}`))
		}))
		defer srv.Close()

		reg, err := NewBackendRegistry(map[string]ProviderConfig{
			"br": {Type: "brave", URL: srv.URL, APIKey: "br-key", AllowHTTP: true},
		}, loopbackDeps())
		if err != nil {
			t.Fatal(err)
		}
		resp, err := reg.Execute(t.Context(), []string{"br"}, false, SearchRequest{
			Query: "news", AllowedDomains: []string{"a.example", "b.example"}, TimeRange: "day",
		}, nil, nil)
		if err != nil || len(resp.Results) != 1 || resp.Results[0].PublishedDate != "1d" {
			t.Fatalf("brave Execute = (%+v, %v)", resp, err)
		}
		if gotToken != "br-key" || gotFresh != "pd" || gotQuery != "news (site:a.example OR site:b.example)" {
			t.Fatalf("brave query=%q fresh=%q token=%q", gotQuery, gotFresh, gotToken)
		}
	})

	t.Run("exa", func(t *testing.T) {
		t.Parallel()
		var gotBody map[string]any
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_ = json.NewDecoder(r.Body).Decode(&gotBody)
			_, _ = w.Write([]byte(`{"results":[{"title":"E","url":"https://exa.ai","highlights":["h1","h2"],"publishedDate":"2026-06-14"}]}`))
		}))
		defer srv.Close()

		reg, err := NewBackendRegistry(map[string]ProviderConfig{
			"ex": {Type: "exa", URL: srv.URL, APIKey: "ex-key", AllowHTTP: true},
		}, loopbackDeps(), WithClock(func() time.Time { return fixedNow }))
		if err != nil {
			t.Fatal(err)
		}
		resp, err := reg.Execute(t.Context(), []string{"ex"}, false, SearchRequest{Query: "ai", TimeRange: "day"}, nil, nil)
		if err != nil || len(resp.Results) != 1 || resp.Results[0].Snippet != "h1 h2" {
			t.Fatalf("exa Execute = (%+v, %v)", resp, err)
		}
		if gotBody["startPublishedDate"] != "2026-06-14T12:00:00Z" {
			t.Fatalf("exa startPublishedDate = %v", gotBody["startPublishedDate"])
		}
	})

	t.Run("searxng_and_custom", func(t *testing.T) {
		t.Parallel()
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/search":
				_, _ = w.Write([]byte(`{"results":[{"title":"SX","url":"https://sx.local","content":"hit"}]}`))
			case "/custom":
				if r.Method != http.MethodPost || r.Header.Get("X-API-Key") != "ck" {
					w.WriteHeader(http.StatusUnauthorized)
					return
				}
				_, _ = w.Write([]byte(`{"data":{"items":[{"headline":"C","link":"https://c.local","body":"ok","ts":"2026"}]}}`))
			}
		}))
		defer srv.Close()

		reg, err := NewBackendRegistry(map[string]ProviderConfig{
			"sx":      {Type: "searxng", URL: srv.URL + "/", AllowHTTP: true, AllowPrivate: true},
			"sx_vpc":  {Type: "searxng", URL: srv.URL + "/", AllowHTTP: true, VPCSafe: true},
			"sdk_vpc": {Type: "sdk", VPCSafe: true},
			"cu": {
				Type: "custom", URL: srv.URL + "/custom", Method: "POST", Auth: "header", APIKey: "ck",
				AllowHTTP: true, ResultsPath: "data.items", TitlePath: "headline", URLPath: "link", SnippetPath: "body", DatePath: "ts",
			},
		}, loopbackDeps(), WithBackend("sdk_vpc", stubBackend{
			name: "sdk_vpc",
			fn: func(context.Context, SearchRequest) (SearchResponse, error) {
				return SearchResponse{Results: []SearchResult{{Title: "VPC", URL: "https://internal.example"}}}, nil
			},
		}))
		if err != nil {
			t.Fatal(err)
		}
		sxResp, err := reg.Execute(t.Context(), []string{"sx"}, false, SearchRequest{Query: "q"}, nil, nil)
		if err != nil || sxResp.Provider != "sx" || len(sxResp.Results) != 1 {
			t.Fatalf("searxng Execute = (%+v, %v)", sxResp, err)
		}
		// VPCSafe enforces RequirePrivate, which blocks loopback SSRF targets (127.0.0.1).
		if _, err := reg.Execute(t.Context(), []string{"sx_vpc"}, true, SearchRequest{Query: "q"}, nil, nil); err == nil || !strings.Contains(err.Error(), "address blocked") {
			t.Fatalf("expected VPCSafe loopback rejection, got err=%v", err)
		}
		// vpcOnly skips non-VPCSafe backends (sx, cu) and runs sdk_vpc.
		vpcResp, err := reg.Execute(t.Context(), []string{"sx", "cu", "sdk_vpc"}, true, SearchRequest{Query: "q"}, nil, nil)
		if err != nil || vpcResp.Provider != "sdk_vpc" {
			t.Fatalf("vpcOnly Execute = (%+v, %v)", vpcResp, err)
		}
		cuResp, err := reg.Execute(t.Context(), []string{"cu"}, false, SearchRequest{Query: "q"}, nil, nil)
		if err != nil || len(cuResp.Results) != 1 || cuResp.Results[0].Title != "C" || cuResp.Results[0].PublishedDate != "2026" {
			t.Fatalf("custom Execute = (%+v, %v)", cuResp, err)
		}
	})
}

func TestBackendRejectedCredentialsFailOver(t *testing.T) {
	t.Parallel()

	tests := []struct {
		status       int
		wantFailover bool
	}{
		{status: http.StatusUnauthorized, wantFailover: true},
		{status: http.StatusForbidden, wantFailover: true},
		{status: http.StatusBadRequest},
	}
	for _, tt := range tests {
		t.Run(http.StatusText(tt.status), func(t *testing.T) {
			t.Parallel()
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(tt.status)
			}))
			defer srv.Close()

			nextCalled := false
			reg, err := NewBackendRegistry(
				map[string]ProviderConfig{
					"first": {Type: "searxng", URL: srv.URL, AllowHTTP: true},
					"next":  {Type: "sdk"},
				},
				loopbackDeps(),
				WithBackend("next", stubBackend{name: "next", fn: func(context.Context, SearchRequest) (SearchResponse, error) {
					nextCalled = true
					return SearchResponse{Results: []SearchResult{{Title: "OK", URL: "https://ok.example"}}}, nil
				}}),
			)
			if err != nil {
				t.Fatal(err)
			}
			_, err = reg.Execute(t.Context(), []string{"first", "next"}, false, SearchRequest{Query: "q"}, nil, nil)
			if nextCalled != tt.wantFailover || (err == nil) != tt.wantFailover {
				t.Fatalf("HTTP %d: next backend called = %t, err = %v, want failover %t", tt.status, nextCalled, err, tt.wantFailover)
			}
		})
	}
}

func TestBackendFailoverCooldownsMiddlewareAndOptions(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }

	var primaryCalls atomic.Int32
	primarySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		primaryCalls.Add(1)
		w.Header().Set("Retry-After", "30")
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	defer primarySrv.Close()

	var mwOrder []string
	reg, err := NewBackendRegistry(
		map[string]ProviderConfig{
			"p1": {Type: "searxng", URL: primarySrv.URL, AllowHTTP: true},
			"p2": {Type: "sdk"},
		},
		loopbackDeps(),
		WithClock(clock),
		WithBackend("p2", stubBackend{
			name: "p2",
			fn: func(_ context.Context, req SearchRequest) (SearchResponse, error) {
				mwOrder = append(mwOrder, "p2:"+req.Query)
				return SearchResponse{Results: []SearchResult{{Title: "OK", URL: "https://ok.example"}}}, nil
			},
		}),
		WrapBackend("p2", func(next Backend) Backend {
			return stubBackend{name: next.Name(), fn: func(ctx context.Context, req SearchRequest) (SearchResponse, error) {
				mwOrder = append(mwOrder, "backend-mw")
				return next.Search(ctx, req)
			}}
		}),
		WrapChain(func(next Backend) Backend {
			return stubBackend{name: next.Name(), fn: func(ctx context.Context, req SearchRequest) (SearchResponse, error) {
				mwOrder = append(mwOrder, "chain-mw")
				return next.Search(ctx, req)
			}}
		}),
	)
	if err != nil {
		t.Fatal(err)
	}

	// First call hits p1 (429 Retry-After: 30), records cooldown, and fails over to p2.
	resp, err := reg.Execute(t.Context(), []string{"p1", "p2"}, false, SearchRequest{Query: "hi"}, nil, nil)
	if err != nil || resp.Provider != "p2" {
		t.Fatalf("first Execute = (%+v, %v)", resp, err)
	}
	if !slices.Equal(mwOrder, []string{"chain-mw", "backend-mw", "p2:hi"}) {
		t.Fatalf("middleware order = %v", mwOrder)
	}
	if primaryCalls.Load() != 1 {
		t.Fatalf("primaryCalls = %d, want 1", primaryCalls.Load())
	}

	// Status exposes cooldown_until without secrets.
	foundCooldown := false
	for _, entry := range reg.StatusEntries() {
		if entry["name"] == "p1" && entry["cooldown_until"] == "2026-06-15T12:00:30Z" {
			foundCooldown = true
		}
		if _, hasKey := entry["api_key"]; hasKey {
			t.Fatalf("api_key leaked in StatusEntries: %+v", entry)
		}
	}
	if !foundCooldown {
		t.Fatalf("expected p1 cooldown_until in %+v", reg.StatusEntries())
	}

	// Second call while p1 is cooling down skips p1 directly.
	if _, err := reg.Execute(t.Context(), []string{"p1", "p2"}, false, SearchRequest{Query: "hi2"}, nil, nil); err != nil {
		t.Fatalf("second Execute err = %v", err)
	}
	if primaryCalls.Load() != 1 {
		t.Fatalf("expected p1 skipped during cooldown, calls = %d", primaryCalls.Load())
	}

	// Non-fallback error (400 / custom non-ErrFallback) stops failover immediately.
	stopReg, err := NewBackendRegistry(
		map[string]ProviderConfig{"a": {Type: "sdk"}, "b": {Type: "sdk"}},
		loopbackDeps(),
		WithBackend("a", stubBackend{name: "a", fn: func(context.Context, SearchRequest) (SearchResponse, error) {
			return SearchResponse{}, errors.New("bad request")
		}}),
		WithBackend("b", stubBackend{name: "b", fn: func(context.Context, SearchRequest) (SearchResponse, error) {
			t.Error("fallback b should not have been called")
			return SearchResponse{}, nil
		}}),
	)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := stopReg.Execute(t.Context(), []string{"a", "b"}, false, SearchRequest{Query: "q"}, nil, nil); err == nil {
		t.Fatal("expected non-fallback error")
	}

	// Unknown provider in WithBackend/WrapBackend fails fast.
	if _, err := NewBackendRegistry(map[string]ProviderConfig{}, loopbackDeps(), WithBackend("ghost", stubBackend{name: "ghost"})); err == nil {
		t.Fatal("expected unknown provider error for WithBackend")
	}
	if _, err := NewBackendRegistry(map[string]ProviderConfig{}, loopbackDeps(), WrapBackend("ghost", func(b Backend) Backend { return b })); err == nil {
		t.Fatal("expected unknown provider error for WrapBackend")
	}

	// Missing Brave API key returns a real wrapped error (not %!w(<nil>)).
	_, err = NewBackendRegistry(map[string]ProviderConfig{"b": {Type: "brave"}}, loopbackDeps())
	if err == nil || !strings.Contains(err.Error(), "brave requires api_key") || strings.Contains(err.Error(), "<nil>") {
		t.Fatalf("missing brave api_key error = %v, want brave requires api_key", err)
	}
}
