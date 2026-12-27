package cachesalt_test

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/maximhq/bifrost/core/schemas"
	"go.opentelemetry.io/otel/attribute"

	"github.com/ahmedabdou14/o2router/gateway"
	"github.com/ahmedabdou14/o2router/internal/metrictest"
	"github.com/ahmedabdou14/o2router/internal/websearchctx"
	"github.com/ahmedabdou14/o2router/plugin"
	"github.com/ahmedabdou14/o2router/plugins/cachesalt"
	"github.com/ahmedabdou14/o2router/testkit"
)

func discardLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func expectedHMACSalt(secret, scope, tenantID string) string {
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write([]byte(scope + ":" + tenantID))
	return hex.EncodeToString(mac.Sum(nil)[:16])
}

func ctxWithIdentity(customer, team, vkID, userID string) *schemas.BifrostContext {
	bctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
	if customer != "" {
		bctx.SetValue(schemas.BifrostContextKeyGovernanceCustomerID, customer) //nolint:staticcheck // unit test identity fixture
	}
	if team != "" {
		bctx.SetValue(schemas.BifrostContextKeyGovernanceTeamID, team) //nolint:staticcheck // unit test identity fixture
	}
	if vkID != "" {
		bctx.SetValue(schemas.BifrostContextKeyGovernanceVirtualKeyID, vkID) //nolint:staticcheck // unit test identity fixture
	}
	if userID != "" {
		bctx.SetValue(schemas.BifrostContextKeyUserID, userID) //nolint:staticcheck // unit test identity fixture
	}
	return bctx
}

func isValidHexSalt(s string) bool {
	if len(s) != 32 {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil && s == strings.ToLower(s)
}

func TestFactoryAndConfigValidation(t *testing.T) {
	t.Parallel()

	f := cachesalt.Factory()
	if f.Name != "cachesalt" {
		t.Fatalf("expected factory name cachesalt, got %q", f.Name)
	}
	if f.Placement != schemas.PluginPlacementPostBuiltin {
		t.Fatalf("expected PostBuiltin placement, got %v", f.Placement)
	}
	if f.Order != -450 {
		t.Fatalf("expected order -450, got %d", f.Order)
	}

	statusReg := plugin.NewStatusRegistry()
	secret := "super-secret-cluster-hmac-key"
	raw := map[string]any{
		"enabled":             true,
		"hmac_secret":         secret,
		"strict_extra_params": true,
		"block_async":         true,
	}
	bp, err := f.New(context.Background(), raw, plugin.Deps{
		Logger: discardLogger(),
		Status: statusReg,
	})
	if err != nil {
		t.Fatalf("factory.New failed: %v", err)
	}
	if bp.GetName() != cachesalt.PluginName {
		t.Fatalf("expected plugin name %q, got %q", cachesalt.PluginName, bp.GetName())
	}
	if err := bp.Cleanup(); err != nil {
		t.Fatalf("Cleanup failed: %v", err)
	}

	snap := statusReg.Snapshot()
	csStatus, ok := snap["cachesalt"].(map[string]any)
	if !ok {
		t.Fatalf("expected cachesalt status map, got %T", snap["cachesalt"])
	}
	serialized, err := json.Marshal(csStatus)
	if err != nil {
		t.Fatalf("marshal status: %v", err)
	}
	if strings.Contains(string(serialized), secret) {
		t.Fatalf("HMAC secret leaked into status snapshot: %s", string(serialized))
	}
	for _, key := range []string{
		"enabled",
		"scope",
		"salt_param",
		"block_async",
		"strict_extra_params",
		"salted_total",
		"extra_params_rejected",
		"extra_params_stripped",
		"async_blocked",
	} {
		if _, exists := csStatus[key]; !exists {
			t.Errorf("status snapshot missing key %q", key)
		}
	}
	if csStatus["scope"] != "auto" || csStatus["salt_param"] != "cache_salt" {
		t.Fatalf("unexpected status defaults: %+v", csStatus)
	}

	// Strict decoding rejects unknown config fields.
	if _, err := f.New(context.Background(), map[string]any{"enabled": true, "unknown_field": true}, plugin.Deps{Logger: discardLogger()}); err == nil {
		t.Fatal("expected error on unknown config field")
	}

	// Invalid enum values fail validation.
	for name, cfg := range map[string]cachesalt.Config{
		"invalid scope":            {Scope: "org"},
		"invalid anonymous_policy": {AnonymousPolicy: "allow"},
		"invalid on_disallowed":    {OnDisallowed: "warn"},
	} {
		if _, err := cachesalt.New(cfg); err == nil {
			t.Errorf("expected error for %s", name)
		}
	}
}

func TestDeterministicSaltsAcrossTenantsAndScopes(t *testing.T) {
	t.Parallel()

	const secret = "cluster-hmac-secret-v1"
	p, err := cachesalt.New(cachesalt.Config{
		Enabled:    true,
		HMACSecret: secret,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	run := func(bctx *schemas.BifrostContext) string {
		t.Helper()
		req := &schemas.BifrostRequest{
			RequestType: schemas.ChatCompletionRequest,
			ChatRequest: &schemas.BifrostChatRequest{Provider: schemas.OpenAI, Model: "gpt-4o-mini"},
		}
		_, sc, err := p.PreLLMHook(bctx, req)
		if err != nil || sc != nil {
			t.Fatalf("unexpected failure: err=%v sc=%+v", err, sc)
		}
		salt, ok := req.ChatRequest.Params.ExtraParams["cache_salt"].(string)
		if !ok {
			t.Fatalf("expected string cache_salt, got %T", req.ChatRequest.Params.ExtraParams["cache_salt"])
		}
		if !isValidHexSalt(salt) {
			t.Fatalf("expected 32-char lowercase hex salt, got %q", salt)
		}
		return salt
	}

	// Auto scope prefers customer -> team -> vk -> user.
	custA1 := run(ctxWithIdentity("cust-alpha", "team-1", "vk-1", "user-1"))
	custA2 := run(ctxWithIdentity("cust-alpha", "team-2", "vk-2", "user-2"))
	custB := run(ctxWithIdentity("cust-beta", "team-1", "vk-1", "user-1"))
	team1 := run(ctxWithIdentity("", "team-1", "vk-1", "user-1"))
	team2 := run(ctxWithIdentity("", "team-2", "vk-1", "user-1"))
	vk1 := run(ctxWithIdentity("", "", "vk-1", "user-1"))
	vk2 := run(ctxWithIdentity("", "", "vk-2", "user-1"))
	user1 := run(ctxWithIdentity("", "", "", "user-1"))

	if custA1 != custA2 {
		t.Fatalf("same customer must produce identical salt: %q != %q", custA1, custA2)
	}
	if custA1 != expectedHMACSalt(secret, "customer", "cust-alpha") {
		t.Fatalf("unexpected customer salt: got %q want %q", custA1, expectedHMACSalt(secret, "customer", "cust-alpha"))
	}
	if team1 != expectedHMACSalt(secret, "team", "team-1") {
		t.Fatalf("unexpected team salt: got %q want %q", team1, expectedHMACSalt(secret, "team", "team-1"))
	}
	if vk1 != expectedHMACSalt(secret, "vk", "vk-1") {
		t.Fatalf("unexpected vk salt: got %q want %q", vk1, expectedHMACSalt(secret, "vk", "vk-1"))
	}
	if user1 != expectedHMACSalt(secret, "user", "user-1") {
		t.Fatalf("unexpected user salt: got %q want %q", user1, expectedHMACSalt(secret, "user", "user-1"))
	}

	distinct := map[string]string{
		"custA": custA1,
		"custB": custB,
		"team1": team1,
		"team2": team2,
		"vk1":   vk1,
		"vk2":   vk2,
		"user1": user1,
	}
	seen := map[string]string{}
	for label, s := range distinct {
		if prev, dup := seen[s]; dup {
			t.Fatalf("salt collision between %s and %s: %q", prev, label, s)
		}
		seen[s] = label
		if strings.Contains(s, "cust") || strings.Contains(s, "team") || strings.Contains(s, "vk") || strings.Contains(s, "user") {
			t.Fatalf("salt %q for %s leaked raw tenant identifier", s, label)
		}
	}

	// Explicit scope uses only that scope and treats missing scope as anonymous.
	pTeam, err := cachesalt.New(cachesalt.Config{
		Enabled:         true,
		Scope:           "team",
		HMACSecret:      secret,
		AnonymousPolicy: "reject",
	})
	if err != nil {
		t.Fatalf("New team scope: %v", err)
	}
	reqWithTeam := &schemas.BifrostRequest{ChatRequest: &schemas.BifrostChatRequest{}}
	_, sc, _ := pTeam.PreLLMHook(ctxWithIdentity("cust-alpha", "team-1", "vk-1", ""), reqWithTeam)
	if sc != nil {
		t.Fatalf("expected team-scoped request to succeed, got %+v", sc)
	}
	if got := reqWithTeam.ChatRequest.Params.ExtraParams["cache_salt"]; got != team1 {
		t.Fatalf("expected team salt %q, got %v", team1, got)
	}
	reqNoTeam := &schemas.BifrostRequest{ChatRequest: &schemas.BifrostChatRequest{}}
	_, sc, _ = pTeam.PreLLMHook(ctxWithIdentity("cust-alpha", "", "vk-1", ""), reqNoTeam)
	if sc == nil || sc.Error == nil || *sc.Error.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 when configured team scope is absent, got %+v", sc)
	}

	// Ephemeral process key when HMACSecret is empty is deterministic per plugin instance.
	pEphemeral, err := cachesalt.New(cachesalt.Config{Enabled: true})
	if err != nil {
		t.Fatalf("New ephemeral: %v", err)
	}
	req1 := &schemas.BifrostRequest{ChatRequest: &schemas.BifrostChatRequest{}}
	req2 := &schemas.BifrostRequest{ChatRequest: &schemas.BifrostChatRequest{}}
	_, _, _ = pEphemeral.PreLLMHook(ctxWithIdentity("cust-alpha", "", "", ""), req1)
	_, _, _ = pEphemeral.PreLLMHook(ctxWithIdentity("cust-alpha", "", "", ""), req2)
	s1 := req1.ChatRequest.Params.ExtraParams["cache_salt"].(string)
	s2 := req2.ChatRequest.Params.ExtraParams["cache_salt"].(string)
	if !isValidHexSalt(s1) || s1 != s2 {
		t.Fatalf("ephemeral key should still be deterministic within instance: %q vs %q", s1, s2)
	}
}

func TestCallerSuppliedCacheSaltAlwaysOverwritten(t *testing.T) {
	t.Parallel()

	const secret = "overwrite-test-secret"
	p, err := cachesalt.New(cachesalt.Config{
		Enabled:    true,
		HMACSecret: secret,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	req := &schemas.BifrostRequest{
		RequestType: schemas.ChatCompletionRequest,
		ChatRequest: &schemas.BifrostChatRequest{
			Params: &schemas.ChatParameters{
				ExtraParams: map[string]any{
					"cache_salt": "attacker-spoofed-salt",
					"Cache_Salt": "attacker-mixed-case",
					"top_k":      40,
				},
			},
		},
	}
	_, sc, err := p.PreLLMHook(ctxWithIdentity("cust-victim", "", "", ""), req)
	if err != nil || sc != nil {
		t.Fatalf("unexpected error/short-circuit: err=%v sc=%+v", err, sc)
	}
	want := expectedHMACSalt(secret, "customer", "cust-victim")
	if got := req.ChatRequest.Params.ExtraParams["cache_salt"]; got != want {
		t.Fatalf("expected caller cache_salt overwritten with %q, got %v", want, got)
	}
	if _, exists := req.ChatRequest.Params.ExtraParams["Cache_Salt"]; exists {
		t.Fatal("expected mixed-case Cache_Salt duplicate removed")
	}
	if got := req.ChatRequest.Params.ExtraParams["top_k"]; got != 40 {
		t.Fatalf("expected non-salt extra param preserved, got %v", got)
	}
}

func TestAnonymousPolicies(t *testing.T) {
	t.Parallel()

	t.Run("random_default", func(t *testing.T) {
		t.Parallel()
		rec := metrictest.New(t)
		p, err := cachesalt.New(cachesalt.Config{Enabled: true}, cachesalt.WithMeter(rec))
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		bctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
		req1 := &schemas.BifrostRequest{ChatRequest: &schemas.BifrostChatRequest{}}
		req2 := &schemas.BifrostRequest{ChatRequest: &schemas.BifrostChatRequest{}}
		_, sc1, err1 := p.PreLLMHook(bctx, req1)
		_, sc2, err2 := p.PreLLMHook(bctx, req2)
		if err1 != nil || sc1 != nil || err2 != nil || sc2 != nil {
			t.Fatalf("unexpected errors: (%v, %+v), (%v, %+v)", err1, sc1, err2, sc2)
		}
		s1 := req1.ChatRequest.Params.ExtraParams["cache_salt"].(string)
		s2 := req2.ChatRequest.Params.ExtraParams["cache_salt"].(string)
		if !isValidHexSalt(s1) || !isValidHexSalt(s2) {
			t.Fatalf("expected 32-char hex random salts, got %q and %q", s1, s2)
		}
		if s1 == s2 {
			t.Fatalf("anonymous random salts must be unique per request, both were %q", s1)
		}
		rec.Sum(t, "o2router.cachesalt.stamped", "{request}", 2)
	})

	t.Run("reject", func(t *testing.T) {
		t.Parallel()
		rec := metrictest.New(t)
		p, err := cachesalt.New(cachesalt.Config{
			Enabled:         true,
			AnonymousPolicy: "reject",
		}, cachesalt.WithMeter(rec))
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		bctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
		req := &schemas.BifrostRequest{ChatRequest: &schemas.BifrostChatRequest{}}
		_, sc, err := p.PreLLMHook(bctx, req)
		if err != nil {
			t.Fatalf("unexpected hook error: %v", err)
		}
		if sc == nil || sc.Error == nil || sc.Error.StatusCode == nil || *sc.Error.StatusCode != http.StatusForbidden {
			t.Fatalf("expected 403 short-circuit, got %+v", sc)
		}
		if sc.Error.Error == nil || sc.Error.Error.Code == nil || *sc.Error.Error.Code != "missing_tenant_identity" {
			t.Fatalf("expected missing_tenant_identity code, got %+v", sc.Error)
		}
		if sc.Error.AllowFallbacks == nil || *sc.Error.AllowFallbacks {
			t.Fatalf("expected AllowFallbacks=false, got %+v", sc.Error.AllowFallbacks)
		}
		rec.Sum(t, "o2router.cachesalt.refusals", "{request}", 1, attribute.String("reason", "missing_tenant_identity"))
	})

	t.Run("skip", func(t *testing.T) {
		t.Parallel()
		p, err := cachesalt.New(cachesalt.Config{
			Enabled:         true,
			AnonymousPolicy: "skip",
		})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		bctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
		bctx.SetValue(schemas.BifrostContextKeyUseRawRequestBody, true)
		req := &schemas.BifrostRequest{ChatRequest: &schemas.BifrostChatRequest{}}
		_, sc, err := p.PreLLMHook(bctx, req)
		if err != nil || sc != nil {
			t.Fatalf("unexpected failure: err=%v sc=%+v", err, sc)
		}
		if req.ChatRequest.Params != nil {
			t.Fatalf("expected Params to remain nil under skip policy, got %+v", req.ChatRequest.Params)
		}
		if useRaw, _ := bctx.Value(schemas.BifrostContextKeyUseRawRequestBody).(bool); !useRaw {
			t.Fatal("expected UseRawRequestBody untouched when no mutation occurred")
		}
	})
}

func TestAllSupportedRequestTypesAndRawBodyPassthrough(t *testing.T) {
	t.Parallel()

	const secret = "all-types-secret"
	p, err := cachesalt.New(cachesalt.Config{
		Enabled:    true,
		HMACSecret: secret,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	wantSalt := expectedHMACSalt(secret, "customer", "cust-1")

	cases := []struct {
		name     string
		buildReq func() *schemas.BifrostRequest
		readSalt func(*schemas.BifrostRequest) any
	}{
		{
			name: "ChatRequest",
			buildReq: func() *schemas.BifrostRequest {
				return &schemas.BifrostRequest{
					RequestType: schemas.ChatCompletionRequest,
					ChatRequest: &schemas.BifrostChatRequest{Provider: schemas.OpenAI, Model: "gpt-4o-mini"},
				}
			},
			readSalt: func(r *schemas.BifrostRequest) any { return r.ChatRequest.Params.ExtraParams["cache_salt"] },
		},
		{
			name: "TextCompletionRequest",
			buildReq: func() *schemas.BifrostRequest {
				return &schemas.BifrostRequest{
					RequestType:           schemas.TextCompletionRequest,
					TextCompletionRequest: &schemas.BifrostTextCompletionRequest{Provider: schemas.OpenAI, Model: "gpt-3.5-turbo-instruct"},
				}
			},
			readSalt: func(r *schemas.BifrostRequest) any {
				return r.TextCompletionRequest.Params.ExtraParams["cache_salt"]
			},
		},
		{
			name: "ResponsesRequest",
			buildReq: func() *schemas.BifrostRequest {
				return &schemas.BifrostRequest{
					RequestType:      schemas.ResponsesRequest,
					ResponsesRequest: &schemas.BifrostResponsesRequest{Provider: schemas.OpenAI, Model: "gpt-4o-mini"},
				}
			},
			readSalt: func(r *schemas.BifrostRequest) any {
				return r.ResponsesRequest.Params.ExtraParams["cache_salt"]
			},
		},
		{
			name: "EmbeddingRequest",
			buildReq: func() *schemas.BifrostRequest {
				return &schemas.BifrostRequest{
					RequestType:      schemas.EmbeddingRequest,
					EmbeddingRequest: &schemas.BifrostEmbeddingRequest{Provider: schemas.OpenAI, Model: "text-embedding-3-small"},
				}
			},
			readSalt: func(r *schemas.BifrostRequest) any {
				return r.EmbeddingRequest.Params.ExtraParams["cache_salt"]
			},
		},
		{
			name: "RerankRequest",
			buildReq: func() *schemas.BifrostRequest {
				return &schemas.BifrostRequest{
					RequestType:   schemas.RerankRequest,
					RerankRequest: &schemas.BifrostRerankRequest{Provider: schemas.Cohere, Model: "rerank-v3"},
				}
			},
			readSalt: func(r *schemas.BifrostRequest) any { return r.RerankRequest.Params.ExtraParams["cache_salt"] },
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			bctx := ctxWithIdentity("cust-1", "", "", "")
			bctx.SetValue(schemas.BifrostContextKeyUseRawRequestBody, true)
			bctx.SetValue(schemas.BifrostContextKeyPassthroughOverridesPresent, true)
			bctx.SetValue(schemas.BifrostContextKeyRawRequestBodyTextRewriter, schemas.RawRequestBodyTextRewriter(func(raw []byte, _ map[string]string) ([]byte, error) {
				return raw, nil
			}))

			req := tc.buildReq()
			_, sc, err := p.PreLLMHook(bctx, req)
			if err != nil || sc != nil {
				t.Fatalf("PreLLMHook failed: err=%v sc=%+v", err, sc)
			}
			if got := tc.readSalt(req); got != wantSalt {
				t.Fatalf("expected cache_salt %q, got %v", wantSalt, got)
			}
			if useRaw, _ := bctx.Value(schemas.BifrostContextKeyUseRawRequestBody).(bool); useRaw {
				t.Fatal("expected BifrostContextKeyUseRawRequestBody disabled")
			}
			if overrides, _ := bctx.Value(schemas.BifrostContextKeyPassthroughOverridesPresent).(bool); overrides {
				t.Fatal("expected BifrostContextKeyPassthroughOverridesPresent disabled")
			}
			if rewriter := bctx.Value(schemas.BifrostContextKeyRawRequestBodyTextRewriter); rewriter != nil {
				t.Fatalf("expected BifrostContextKeyRawRequestBodyTextRewriter cleared, got %v", rewriter)
			}
		})
	}

	// Unsupported request types pass through without error.
	bctx := ctxWithIdentity("cust-1", "", "", "")
	bctx.SetValue(schemas.BifrostContextKeyUseRawRequestBody, true)
	listReq := &schemas.BifrostRequest{ListModelsRequest: &schemas.BifrostListModelsRequest{}}
	if _, sc, err := p.PreLLMHook(bctx, listReq); err != nil || sc != nil {
		t.Fatalf("expected ListModelsRequest passthrough, got err=%v sc=%+v", err, sc)
	}
	if useRaw, _ := bctx.Value(schemas.BifrostContextKeyUseRawRequestBody).(bool); !useRaw {
		t.Fatal("expected UseRawRequestBody untouched for unsupported request type")
	}
}

func TestProviderFilter(t *testing.T) {
	t.Parallel()

	p, err := cachesalt.New(cachesalt.Config{
		Enabled:    true,
		HMACSecret: "prov-secret",
		Providers:  []string{"vllm", "openai"},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	bctx := ctxWithIdentity("cust-1", "", "", "")
	bctx.SetValue(schemas.BifrostContextKeyUseRawRequestBody, true)
	anthReq := &schemas.BifrostRequest{
		ChatRequest: &schemas.BifrostChatRequest{Provider: schemas.Anthropic, Model: "claude-sonnet"},
	}
	if _, sc, err := p.PreLLMHook(bctx, anthReq); err != nil || sc != nil {
		t.Fatalf("unexpected error on filtered-out provider: err=%v sc=%+v", err, sc)
	}
	if anthReq.ChatRequest.Params != nil {
		t.Fatalf("expected filtered-out provider untouched, got params %+v", anthReq.ChatRequest.Params)
	}
	if useRaw, _ := bctx.Value(schemas.BifrostContextKeyUseRawRequestBody).(bool); !useRaw {
		t.Fatal("expected UseRawRequestBody untouched for filtered-out provider")
	}

	openaiReq := &schemas.BifrostRequest{
		ChatRequest: &schemas.BifrostChatRequest{Provider: schemas.OpenAI, Model: "gpt-4o-mini"},
	}
	if _, sc, err := p.PreLLMHook(bctx, openaiReq); err != nil || sc != nil {
		t.Fatalf("unexpected error on matched provider: err=%v sc=%+v", err, sc)
	}
	if got := openaiReq.ChatRequest.Params.ExtraParams["cache_salt"]; got == nil {
		t.Fatal("expected matched provider to receive cache_salt")
	}
}

func TestProviderFallbackIsolation(t *testing.T) {
	t.Parallel()

	p, err := cachesalt.New(cachesalt.Config{
		HMACSecret:         "fallback-secret",
		Providers:          []string{"vllm", "sgl"},
		BlockedExtraParams: []string{"priority"},
		OnDisallowed:       "strip",
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx := ctxWithIdentity("cust-1", "", "", "")
	caller := map[string]any{"top_k": 20, "priority": 1, "Cache_Salt": "caller"}
	listed := map[string]any{"top_k": 20, "cache_salt": expectedHMACSalt("fallback-secret", "customer", "cust-1")}
	req := &schemas.BifrostRequest{
		RequestType: schemas.ChatCompletionRequest,
		ChatRequest: &schemas.BifrostChatRequest{
			Provider:  "vllm",
			Params:    &schemas.ChatParameters{ExtraParams: maps.Clone(caller)},
			Fallbacks: []schemas.Fallback{{Provider: schemas.OpenAI}, {Provider: "sgl"}},
		},
	}
	check := func(attempt *schemas.BifrostRequest, want map[string]any) {
		t.Helper()
		got, sc, err := p.PreLLMHook(ctx, attempt)
		if err != nil || sc != nil {
			t.Fatalf("PreLLMHook: err=%v sc=%+v", err, sc)
		}
		if extra := got.ChatRequest.Params.ExtraParams; !maps.Equal(extra, want) {
			t.Fatalf("%s got %v, want %v", got.ChatRequest.Provider, extra, want)
		}
	}
	check(req, listed)
	// Bifrost shallow-copies the primary after its hooks have run.
	for i, fallback := range req.ChatRequest.Fallbacks {
		chat := *req.ChatRequest
		chat.Provider = fallback.Provider
		ctx.SetValue(schemas.BifrostContextKeyFallbackIndex, i+1)
		check(&schemas.BifrostRequest{RequestType: schemas.ChatCompletionRequest, ChatRequest: &chat}, []map[string]any{caller, listed}[i])
	}
}

func TestExtraParamsGuard_StrictAllowedBlocked(t *testing.T) {
	t.Parallel()

	strictKeys := []string{
		"priority",
		"kv_transfer_params",
		"chat_template",
		"chat_template_kwargs",
		"mm_processor_kwargs",
		"guided_decoding_backend",
		"cache_salt",
	}

	t.Run("strict_reject_and_fallback_retry", func(t *testing.T) {
		t.Parallel()
		p, err := cachesalt.New(cachesalt.Config{
			Enabled:           true,
			HMACSecret:        "strict-secret",
			StrictExtraParams: true,
			OnDisallowed:      "reject",
		})
		if err != nil {
			t.Fatalf("New: %v", err)
		}

		for _, key := range strictKeys {
			req := &schemas.BifrostRequest{
				ChatRequest: &schemas.BifrostChatRequest{
					Params: &schemas.ChatParameters{
						ExtraParams: map[string]any{key: "bad"},
					},
				},
			}
			_, sc, err := p.PreLLMHook(ctxWithIdentity("cust-1", "", "", ""), req)
			if err != nil {
				t.Fatalf("key %q: unexpected error %v", key, err)
			}
			if sc == nil || sc.Error == nil || *sc.Error.StatusCode != http.StatusBadRequest || *sc.Error.Error.Code != "disallowed_extra_param" {
				t.Fatalf("key %q: expected 400 disallowed_extra_param, got %+v", key, sc)
			}
		}

		if got := p.Status()["extra_params_rejected"].(int64); got != int64(len(strictKeys)) {
			t.Fatalf("expected extra_params_rejected=%d, got %d", len(strictKeys), got)
		}

		// Clean request succeeds and fallback retry on same ctx does not self-reject stamped cache_salt.
		bctx := ctxWithIdentity("cust-1", "", "", "")
		cleanReq := &schemas.BifrostRequest{
			ChatRequest: &schemas.BifrostChatRequest{
				Params: &schemas.ChatParameters{ExtraParams: map[string]any{"top_k": 20}},
			},
		}
		if _, sc, err := p.PreLLMHook(bctx, cleanReq); err != nil || sc != nil {
			t.Fatalf("attempt 0 failed: err=%v sc=%+v", err, sc)
		}
		if _, sc, err := p.PreLLMHook(bctx, cleanReq); err != nil || sc != nil {
			t.Fatalf("fallback retry self-rejected: err=%v sc=%+v", err, sc)
		}
	})

	t.Run("strict_strip", func(t *testing.T) {
		t.Parallel()
		p, err := cachesalt.New(cachesalt.Config{
			Enabled:           true,
			HMACSecret:        "strict-strip-secret",
			StrictExtraParams: true,
			OnDisallowed:      "strip",
		})
		if err != nil {
			t.Fatalf("New: %v", err)
		}

		extra := map[string]any{"safe_param": true}
		for _, k := range strictKeys {
			extra[k] = "dangerous"
		}
		req := &schemas.BifrostRequest{
			ChatRequest: &schemas.BifrostChatRequest{
				Params: &schemas.ChatParameters{ExtraParams: extra},
			},
		}
		_, sc, err := p.PreLLMHook(ctxWithIdentity("cust-1", "", "", ""), req)
		if err != nil || sc != nil {
			t.Fatalf("unexpected error/short-circuit: err=%v sc=%+v", err, sc)
		}
		for _, k := range strictKeys {
			if k == "cache_salt" {
				want := expectedHMACSalt("strict-strip-secret", "customer", "cust-1")
				if req.ChatRequest.Params.ExtraParams[k] != want {
					t.Fatalf("expected fresh cache_salt %q after strip, got %v", want, req.ChatRequest.Params.ExtraParams[k])
				}
				continue
			}
			if _, exists := req.ChatRequest.Params.ExtraParams[k]; exists {
				t.Errorf("expected disallowed key %q stripped", k)
			}
		}
		if req.ChatRequest.Params.ExtraParams["safe_param"] != true {
			t.Fatal("expected safe_param preserved")
		}
		if got := p.Status()["extra_params_stripped"].(int64); got != int64(len(strictKeys)) {
			t.Fatalf("expected extra_params_stripped=%d, got %d", len(strictKeys), got)
		}
	})

	t.Run("allowed_reject_and_strip", func(t *testing.T) {
		t.Parallel()
		pReject, err := cachesalt.New(cachesalt.Config{
			Enabled:            true,
			HMACSecret:         "allow-secret",
			AllowedExtraParams: []string{"top_k", "repetition_penalty"},
			OnDisallowed:       "reject",
		})
		if err != nil {
			t.Fatalf("New reject: %v", err)
		}

		// Allowed keys plus caller cache_salt (which gets overwritten) pass.
		okReq := &schemas.BifrostRequest{
			ResponsesRequest: &schemas.BifrostResponsesRequest{
				Params: &schemas.ResponsesParameters{
					ExtraParams: map[string]any{
						"top_k":      10,
						"cache_salt": "caller-value",
					},
				},
			},
		}
		if _, sc, err := pReject.PreLLMHook(ctxWithIdentity("cust-1", "", "", ""), okReq); err != nil || sc != nil {
			t.Fatalf("expected allowed keys to pass, got err=%v sc=%+v", err, sc)
		}
		want := expectedHMACSalt("allow-secret", "customer", "cust-1")
		if okReq.ResponsesRequest.Params.ExtraParams["cache_salt"] != want {
			t.Fatalf("expected cache_salt overwritten with %q, got %v", want, okReq.ResponsesRequest.Params.ExtraParams["cache_salt"])
		}

		// Disallowed key fails with 400.
		badReq := &schemas.BifrostRequest{
			ResponsesRequest: &schemas.BifrostResponsesRequest{
				Params: &schemas.ResponsesParameters{
					ExtraParams: map[string]any{"top_k": 10, "unknown_engine_knob": 1},
				},
			},
		}
		if _, sc, _ := pReject.PreLLMHook(ctxWithIdentity("cust-1", "", "", ""), badReq); sc == nil || *sc.Error.StatusCode != http.StatusBadRequest || *sc.Error.Error.Code != "disallowed_extra_param" {
			t.Fatalf("expected 400 disallowed_extra_param, got %+v", sc)
		} else if strings.Contains(sc.Error.Error.Message, "unknown_engine_knob") {
			t.Fatal("refusal must not copy a caller-supplied field name into diagnostics")
		}

		// Strip mode removes unlisted keys and disables raw body even under AnonymousPolicy skip.
		pStrip, err := cachesalt.New(cachesalt.Config{
			Enabled:            true,
			AllowedExtraParams: []string{"top_k"},
			OnDisallowed:       "strip",
			AnonymousPolicy:    "skip",
		})
		if err != nil {
			t.Fatalf("New strip: %v", err)
		}
		bctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
		bctx.SetValue(schemas.BifrostContextKeyUseRawRequestBody, true)
		stripReq := &schemas.BifrostRequest{
			EmbeddingRequest: &schemas.BifrostEmbeddingRequest{
				Params: &schemas.EmbeddingParameters{
					ExtraParams: map[string]any{"top_k": 5, "drop_me": "yes"},
				},
			},
		}
		if _, sc, err := pStrip.PreLLMHook(bctx, stripReq); err != nil || sc != nil {
			t.Fatalf("strip failed: err=%v sc=%+v", err, sc)
		}
		if _, exists := stripReq.EmbeddingRequest.Params.ExtraParams["drop_me"]; exists {
			t.Fatal("expected drop_me stripped")
		}
		if stripReq.EmbeddingRequest.Params.ExtraParams["top_k"] != 5 {
			t.Fatal("expected top_k preserved")
		}
		if useRaw, _ := bctx.Value(schemas.BifrostContextKeyUseRawRequestBody).(bool); useRaw {
			t.Fatal("expected UseRawRequestBody disabled after stripping ExtraParams")
		}
	})

	t.Run("blocked_reject_and_strip", func(t *testing.T) {
		t.Parallel()
		pReject, err := cachesalt.New(cachesalt.Config{
			Enabled:            true,
			BlockedExtraParams: []string{"custom_danger"},
			OnDisallowed:       "reject",
		})
		if err != nil {
			t.Fatalf("New reject: %v", err)
		}
		req := &schemas.BifrostRequest{
			RerankRequest: &schemas.BifrostRerankRequest{
				Params: &schemas.RerankParameters{
					ExtraParams: map[string]any{"CUSTOM_DANGER": 1},
				},
			},
		}
		if _, sc, _ := pReject.PreLLMHook(ctxWithIdentity("cust-1", "", "", ""), req); sc == nil || *sc.Error.StatusCode != http.StatusBadRequest || *sc.Error.Error.Code != "disallowed_extra_param" {
			t.Fatalf("expected 400 disallowed_extra_param on blocked key, got %+v", sc)
		}

		pStrip, err := cachesalt.New(cachesalt.Config{
			Enabled:            true,
			BlockedExtraParams: []string{"custom_danger"},
			OnDisallowed:       "strip",
		})
		if err != nil {
			t.Fatalf("New strip: %v", err)
		}
		reqStrip := &schemas.BifrostRequest{
			TextCompletionRequest: &schemas.BifrostTextCompletionRequest{
				Params: &schemas.TextCompletionParameters{
					ExtraParams: map[string]any{"custom_danger": 1, "keep_me": "ok"},
				},
			},
		}
		if _, sc, err := pStrip.PreLLMHook(ctxWithIdentity("cust-1", "", "", ""), reqStrip); err != nil || sc != nil {
			t.Fatalf("strip failed: err=%v sc=%+v", err, sc)
		}
		if _, exists := reqStrip.TextCompletionRequest.Params.ExtraParams["custom_danger"]; exists {
			t.Fatal("expected custom_danger stripped")
		}
		if reqStrip.TextCompletionRequest.Params.ExtraParams["keep_me"] != "ok" {
			t.Fatal("expected keep_me preserved")
		}
	})
}

func TestBlockAsync_ResponsesBackground(t *testing.T) {
	t.Parallel()

	p, err := cachesalt.New(cachesalt.Config{Enabled: true, BlockAsync: true, Providers: []string{"openai"}})
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		name       string
		background *bool
	}{
		{name: "explicit background", background: new(true)},
		{name: "foreground", background: new(false)},
		{name: "omitted"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			req := &schemas.BifrostRequest{
				RequestType: schemas.ResponsesRequest,
				ResponsesRequest: &schemas.BifrostResponsesRequest{
					Provider: schemas.Gemini,
					Params:   &schemas.ResponsesParameters{Background: tt.background},
				},
			}
			_, sc, err := p.PreLLMHook(ctxWithIdentity("cust-1", "", "", ""), req)
			if err != nil {
				t.Fatal(err)
			}
			if tt.background != nil && *tt.background {
				if sc == nil || sc.Error == nil || *sc.Error.StatusCode != http.StatusForbidden ||
					sc.Error.Error == nil || sc.Error.Error.Code == nil || *sc.Error.Error.Code != "zdr_async_blocked" {
					t.Fatalf("want 403 zdr_async_blocked, got %+v", sc)
				}
			} else if sc != nil {
				t.Fatalf("foreground request refused: %+v", sc)
			}
		})
	}
}

func TestBlockAsync_ZDRGuard(t *testing.T) {
	t.Parallel()

	p, err := cachesalt.New(cachesalt.Config{
		Enabled:    true,
		BlockAsync: true,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	blockedCases := []struct {
		name string
		req  *schemas.HTTPRequest
	}{
		{name: "exact_async", req: &schemas.HTTPRequest{Path: "/v1/async"}},
		{name: "trailing_slash", req: &schemas.HTTPRequest{Path: "/v1/async/"}},
		{name: "async_chat", req: &schemas.HTTPRequest{Path: "/v1/async/chat/completions"}},
		{name: "uppercase_async", req: &schemas.HTTPRequest{Path: "/V1/ASYNC/foo"}},
		{name: "percent_encoded_v", req: &schemas.HTTPRequest{Path: "/%761/async/bar"}},
		{name: "dot_segment_traversal", req: &schemas.HTTPRequest{Path: "/v1/../v1/async/foo"}},
		{name: "double_slash", req: &schemas.HTTPRequest{Path: "//v1//async/foo"}},
		{name: "async_with_query", req: &schemas.HTTPRequest{Path: "/v1/async?id=job-1"}},
		{name: "bad_percent_escape", req: &schemas.HTTPRequest{Path: "/v1/%ZZbad/chat/completions"}},
		{name: "raw_backslash", req: &schemas.HTTPRequest{Path: `/v1\async/foo`}},
		{name: "encoded_backslash", req: &schemas.HTTPRequest{Path: "/v1/%5casync/foo"}},
		{name: "encoded_nul", req: &schemas.HTTPRequest{Path: "/v1/chat%00/completions"}},
		{name: "header_true", req: &schemas.HTTPRequest{Path: "/v1/chat/completions", Headers: map[string]string{"X-Bf-Async": "true"}}},
		{name: "header_true_lower", req: &schemas.HTTPRequest{Path: "/v1/chat/completions", Headers: map[string]string{"x-bf-async": "true"}}},
		{name: "header_false", req: &schemas.HTTPRequest{Path: "/v1/chat/completions", Headers: map[string]string{"X-Bf-Async": "false"}}},
		{name: "header_false_upper", req: &schemas.HTTPRequest{Path: "/v1/chat/completions", Headers: map[string]string{"x-bf-async": "FALSE"}}},
		{name: "header_zero", req: &schemas.HTTPRequest{Path: "/v1/chat/completions", Headers: map[string]string{"X-Bf-Async": "0"}}},
		{name: "header_one", req: &schemas.HTTPRequest{Path: "/v1/chat/completions", Headers: map[string]string{"x-bf-async": "1"}}},
		{name: "header_arbitrary_non_false", req: &schemas.HTTPRequest{Path: "/v1/chat/completions", Headers: map[string]string{"X-BF-ASYNC": "yes"}}},
		{name: "header_mixed_casing_conflict", req: &schemas.HTTPRequest{Path: "/v1/chat/completions", Headers: map[string]string{"x-bf-async": "false", "X-Bf-Async": "true"}}},
		{name: "header_async_id", req: &schemas.HTTPRequest{Path: "/v1/chat/completions", Headers: map[string]string{"X-Bf-Async-Id": "job-123"}}},
		{name: "header_async_id_lower", req: &schemas.HTTPRequest{Path: "/v1/chat/completions", Headers: map[string]string{"x-bf-async-id": "job-456"}}},
		{name: "header_async_id_upper_false", req: &schemas.HTTPRequest{Path: "/v1/chat/completions", Headers: map[string]string{"X-BF-ASYNC-ID": "false"}}},
		{name: "header_empty_async_with_id", req: &schemas.HTTPRequest{Path: "/v1/chat/completions", Headers: map[string]string{"x-bf-async": "", "X-Bf-Async-Id": "job-789"}}},
		{name: "header_empty_key_presence", req: &schemas.HTTPRequest{Path: "/v1/chat/completions", Headers: map[string]string{"X-Bf-Async": ""}}},
		{name: "header_whitespace_key_presence", req: &schemas.HTTPRequest{Path: "/v1/chat/completions", Headers: map[string]string{"x-bf-async": "  "}}},
		{name: "header_nbsp_key_presence", req: &schemas.HTTPRequest{Path: "/v1/chat/completions", Headers: map[string]string{"X-Bf-Async": "\u00a0"}}},
		{name: "header_async_id_empty_key_presence", req: &schemas.HTTPRequest{Path: "/v1/chat/completions", Headers: map[string]string{"X-Bf-Async-Id": ""}}},
		{name: "header_async_id_whitespace", req: &schemas.HTTPRequest{Path: "/v1/chat/completions", Headers: map[string]string{"x-bf-async-id": "  "}}},
		{name: "trailer_announcing_async", req: &schemas.HTTPRequest{Path: "/v1/chat/completions", Headers: map[string]string{"Trailer": "X-Bf-Async"}}},
		{name: "trailer_announcing_async_id_list", req: &schemas.HTTPRequest{Path: "/v1/chat/completions", Headers: map[string]string{"trailer": "Content-MD5, x-bf-async-id"}}},
	}

	t.Cleanup(func() {
		if got := p.Status()["async_blocked"].(int64); got != int64(len(blockedCases)) {
			t.Errorf("expected async_blocked=%d, got %d", len(blockedCases), got)
		}
	})

	for _, tc := range blockedCases {
		t.Run("block_"+tc.name, func(t *testing.T) {
			t.Parallel()
			resp, err := p.HTTPTransportPreHook(nil, tc.req)
			if err != nil {
				t.Fatalf("unexpected hook error: %v", err)
			}
			if resp == nil || resp.StatusCode != http.StatusForbidden {
				t.Fatalf("expected 403 response, got %+v", resp)
			}
			var payload struct {
				Error struct {
					Code string `json:"code"`
				} `json:"error"`
			}
			if err := json.Unmarshal(resp.Body, &payload); err != nil {
				t.Fatalf("unmarshal error body: %v", err)
			}
			if payload.Error.Code != "zdr_async_blocked" {
				t.Fatalf("expected error code zdr_async_blocked, got %q", payload.Error.Code)
			}
		})
	}

	allowedCases := []struct {
		name string
		req  *schemas.HTTPRequest
	}{
		{name: "normal_chat", req: &schemas.HTTPRequest{Path: "/v1/chat/completions"}},
		{name: "prefix_non_segment", req: &schemas.HTTPRequest{Path: "/v1/async_other"}},
		{name: "unrelated_trailer", req: &schemas.HTTPRequest{Path: "/v1/chat/completions", Headers: map[string]string{"Trailer": "X-Custom-Checksum"}}},
	}

	for _, tc := range allowedCases {
		t.Run("allow_"+tc.name, func(t *testing.T) {
			t.Parallel()
			resp, err := p.HTTPTransportPreHook(nil, tc.req)
			if err != nil || resp != nil {
				t.Fatalf("expected request allowed, got resp=%+v err=%v", resp, err)
			}
		})
	}

	t.Run("disabled_passthrough", func(t *testing.T) {
		t.Parallel()
		pOff, err := cachesalt.New(cachesalt.Config{Enabled: true, BlockAsync: false})
		if err != nil {
			t.Fatalf("New off: %v", err)
		}
		if resp, err := pOff.HTTPTransportPreHook(nil, &schemas.HTTPRequest{
			Path:    "/v1/async/chat/completions",
			Headers: map[string]string{"X-Bf-Async": "true"},
		}); err != nil || resp != nil {
			t.Fatalf("expected passthrough when BlockAsync=false, got resp=%+v err=%v", resp, err)
		}
	})
}

func TestCacheSalt_EndToEndInBifrost(t *testing.T) {
	t.Parallel()

	var mu sync.Mutex
	var captured []map[string]any

	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/chat/completions" {
			bodyBytes, _ := io.ReadAll(r.Body)
			var parsed map[string]any
			if err := json.Unmarshal(bodyBytes, &parsed); err == nil {
				mu.Lock()
				captured = append(captured, parsed)
				mu.Unlock()
			}
			r.Body = io.NopCloser(strings.NewReader(string(bodyBytes)))
		}
		testkit.DefaultMockUpstream().ServeHTTP(w, r)
	})

	p, err := cachesalt.New(cachesalt.Config{
		Enabled:            true,
		HMACSecret:         "e2e-cluster-secret",
		BlockedExtraParams: []string{"priority"},
		OnDisallowed:       "reject",
		BlockAsync:         true,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	h := testkit.Start(t, upstream,
		gateway.WithPlugin(p, schemas.PluginPlacementPostBuiltin, -450),
	)

	send := func(headers map[string]string, body string) int {
		t.Helper()
		hdrs := map[string]string{"Content-Type": "application/json"}
		maps.Copy(hdrs, headers)
		resp := h.Do("POST", "/v1/chat/completions", hdrs, []byte(body))
		return resp.StatusCode()
	}

	// Tenant alpha sends a spoofed cache_salt; upstream must receive deterministic alpha salt.
	if code := send(map[string]string{"x-bf-vk": "sk-bf-vk-alpha"}, `{"model":"openai/gpt-4o-mini","messages":[{"role":"user","content":"hi"}],"cache_salt":"spoofed"}`); code != 200 {
		t.Fatalf("alpha request 1 failed with %d", code)
	}
	if code := send(map[string]string{"x-bf-vk": "sk-bf-vk-alpha"}, `{"model":"openai/gpt-4o-mini","messages":[{"role":"user","content":"hi"}]}`); code != 200 {
		t.Fatalf("alpha request 2 failed with %d", code)
	}
	if code := send(map[string]string{"x-bf-vk": "sk-bf-vk-beta"}, `{"model":"openai/gpt-4o-mini","messages":[{"role":"user","content":"hi"}]}`); code != 200 {
		t.Fatalf("beta request failed with %d", code)
	}

	// Disallowed ExtraParam rejected with 400.
	if code := send(map[string]string{"x-bf-vk": "sk-bf-vk-alpha"}, `{"model":"openai/gpt-4o-mini","messages":[{"role":"user","content":"hi"}],"priority":99}`); code != 400 {
		t.Fatalf("expected 400 for blocked extra param, got %d", code)
	}

	// Async headers (including false/0 values and x-bf-async-id) blocked with 403.
	for _, hdr := range []struct {
		name string
		val  string
	}{
		{"x-bf-async", "true"},
		{"X-Bf-Async", "false"},
		{"X-Bf-Async", "0"},
		{"X-Bf-Async-Id", "job-123"},
	} {
		if code := send(map[string]string{"x-bf-vk": "sk-bf-vk-alpha", hdr.name: hdr.val}, `{"model":"openai/gpt-4o-mini","messages":[{"role":"user","content":"hi"}]}`); code != 403 {
			t.Fatalf("expected 403 for %s: %s, got %d", hdr.name, hdr.val, code)
		}
	}

	mu.Lock()
	defer mu.Unlock()
	if len(captured) != 3 {
		t.Fatalf("expected 3 upstream requests, got %d", len(captured))
	}
	saltAlpha1, _ := captured[0]["cache_salt"].(string)
	saltAlpha2, _ := captured[1]["cache_salt"].(string)
	saltBeta, _ := captured[2]["cache_salt"].(string)
	if !isValidHexSalt(saltAlpha1) || saltAlpha1 != saltAlpha2 {
		t.Fatalf("expected identical valid hex salt for alpha, got %q and %q", saltAlpha1, saltAlpha2)
	}
	if !isValidHexSalt(saltBeta) || saltBeta == saltAlpha1 {
		t.Fatalf("expected distinct valid hex salt for beta, got %q (alpha=%q)", saltBeta, saltAlpha1)
	}
}

func TestProtectedWebSearchExtraParams(t *testing.T) {
	t.Parallel()

	pReject, err := cachesalt.New(cachesalt.Config{
		Enabled:            true,
		HMACSecret:         "test-secret-key",
		Providers:          []string{"perplexity"},
		StrictExtraParams:  true,
		AllowedExtraParams: []string{"safe_key"},
		OnDisallowed:       "reject",
	})
	if err != nil {
		t.Fatalf("New reject: %v", err)
	}

	// Protected disable_search=true and search_domain_filter survive strict mode
	// AND rebind to the cloned ExtraParams map when cachesalt stamps cache_salt.
	ctx := ctxWithIdentity("cust-1", "", "", "")
	origExtra := map[string]any{
		"disable_search":       true,
		"search_domain_filter": []string{"docs.example.com"},
	}
	websearchctx.SetProtectedExtraParam(ctx, origExtra, "disable_search", true)
	websearchctx.SetProtectedExtraParam(ctx, origExtra, "search_domain_filter", []string{"docs.example.com"})
	req := &schemas.BifrostRequest{
		RequestType: schemas.ChatCompletionRequest,
		ChatRequest: &schemas.BifrostChatRequest{
			Provider: schemas.Perplexity,
			Model:    "sonar",
			Params:   &schemas.ChatParameters{ExtraParams: origExtra},
		},
	}
	outReq, sc, err := pReject.PreLLMHook(ctx, req)
	if err != nil || sc != nil {
		t.Fatalf("expected protected websearch extra params exempted, got sc=%+v err=%v", sc, err)
	}
	outExtra := outReq.ChatRequest.Params.ExtraParams
	if _, hasSalt := outExtra["cache_salt"]; !hasSalt {
		t.Fatalf("expected cache_salt stamped on cloned ExtraParams: %+v", outExtra)
	}
	// Simulate Bifrost Perplexity converter deleting the protected keys from the detached map.
	delete(outExtra, "disable_search")
	delete(outExtra, "search_domain_filter")
	websearchctx.RestoreForRetry(ctx)
	if ds, _ := outExtra["disable_search"].(bool); !ds {
		t.Fatalf("RestoreForRetry did not restore disable_search into detached map: %+v", outExtra)
	}
	if sdf, _ := outExtra["search_domain_filter"].([]string); len(sdf) != 1 || sdf[0] != "docs.example.com" {
		t.Fatalf("RestoreForRetry did not restore search_domain_filter into detached map: %+v", outExtra)
	}

	// Client-spoofed disable_search=false is NOT protected and must still be rejected.
	spoofCtx := ctxWithIdentity("cust-1", "", "", "")
	spoofReq := &schemas.BifrostRequest{
		RequestType: schemas.ChatCompletionRequest,
		ChatRequest: &schemas.BifrostChatRequest{
			Provider: schemas.Perplexity,
			Model:    "sonar",
			Params:   &schemas.ChatParameters{ExtraParams: map[string]any{"disable_search": false}},
		},
	}
	if _, sc, _ := pReject.PreLLMHook(spoofCtx, spoofReq); sc == nil || *sc.Error.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for client-spoofed disable_search=false, got %+v", sc)
	}

	// Under on_disallowed=strip, protected params survive while disallowed keys are stripped.
	pStrip, err := cachesalt.New(cachesalt.Config{
		Enabled:            true,
		HMACSecret:         "test-secret-key",
		Providers:          []string{"perplexity"},
		StrictExtraParams:  true,
		AllowedExtraParams: []string{"safe_key"},
		OnDisallowed:       "strip",
	})
	if err != nil {
		t.Fatalf("New strip: %v", err)
	}
	stripCtx := ctxWithIdentity("cust-1", "", "", "")
	stripExtra := map[string]any{"disable_search": true, "rogue_key": 123}
	websearchctx.SetProtectedExtraParam(stripCtx, stripExtra, "disable_search", true)
	stripReq := &schemas.BifrostRequest{
		RequestType: schemas.ChatCompletionRequest,
		ChatRequest: &schemas.BifrostChatRequest{
			Provider: schemas.Perplexity,
			Model:    "sonar",
			Params:   &schemas.ChatParameters{ExtraParams: stripExtra},
		},
	}
	outStrip, sc, err := pStrip.PreLLMHook(stripCtx, stripReq)
	if err != nil || sc != nil {
		t.Fatalf("strip mode failed: sc=%+v err=%v", sc, err)
	}
	if _, hasRogue := outStrip.ChatRequest.Params.ExtraParams["rogue_key"]; hasRogue {
		t.Fatal("expected rogue_key stripped")
	}
	if ds, _ := outStrip.ChatRequest.Params.ExtraParams["disable_search"].(bool); !ds {
		t.Fatal("expected protected disable_search preserved under strip mode")
	}
}
