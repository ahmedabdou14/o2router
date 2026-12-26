package jwtauth_test

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/maximhq/bifrost/core/schemas"
	"go.opentelemetry.io/otel/attribute"

	"github.com/ahmedabdou14/o2router/gateway"
	"github.com/ahmedabdou14/o2router/internal/budgetsubject"
	"github.com/ahmedabdou14/o2router/internal/identity"
	"github.com/ahmedabdou14/o2router/internal/metrictest"
	"github.com/ahmedabdou14/o2router/internal/websearchctx"
	"github.com/ahmedabdou14/o2router/plugin"
	"github.com/ahmedabdou14/o2router/plugins/jwtauth"
	"github.com/ahmedabdou14/o2router/testkit"
)

type mockOIDC struct {
	srv      *httptest.Server
	key      *rsa.PrivateKey
	signer   jose.Signer
	jwksHits atomic.Int64
}

// newMockOIDC serves on loopback, so one client reaches several IdPs.
func newMockOIDC(t *testing.T) *mockOIDC {
	t.Helper()
	m := mockOIDCServer(t)
	m.srv.Start()
	return m
}

// mockOIDCServer serves on the in-memory network synctest needs, unless started.
func mockOIDCServer(t *testing.T) *mockOIDC {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa key: %v", err)
	}
	signer, err := jose.NewSigner(
		jose.SigningKey{Algorithm: jose.RS256, Key: jose.JSONWebKey{Key: key, KeyID: "k1", Algorithm: string(jose.RS256)}},
		(&jose.SignerOptions{}).WithType("JWT"),
	)
	if err != nil {
		t.Fatalf("signer: %v", err)
	}
	m := &mockOIDC{key: key, signer: signer}
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer":                 m.srv.URL,
			"jwks_uri":               m.srv.URL + "/jwks",
			"authorization_endpoint": m.srv.URL + "/auth",
			"token_endpoint":         m.srv.URL + "/token",
		})
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, _ *http.Request) {
		m.jwksHits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(m.jwks())
	})
	m.srv = httptest.NewTestServer(t, mux)
	return m
}

func (m *mockOIDC) jwks() jose.JSONWebKeySet {
	return jose.JSONWebKeySet{
		Keys: []jose.JSONWebKey{{Key: &m.key.PublicKey, KeyID: "k1", Algorithm: string(jose.RS256), Use: "sig"}},
	}
}

// sign fills iss, exp, and iat when absent; a nil value omits that claim.
func (m *mockOIDC) sign(t *testing.T, claims map[string]any) string {
	t.Helper()
	if _, ok := claims["iss"]; !ok {
		claims["iss"] = m.srv.URL
	}
	if _, ok := claims["exp"]; !ok {
		claims["exp"] = time.Now().Add(time.Hour).Unix()
	}
	if _, ok := claims["iat"]; !ok {
		claims["iat"] = time.Now().Unix()
	}
	for k, v := range claims {
		if v == nil {
			delete(claims, k)
		}
	}
	raw, _ := json.Marshal(claims)
	jws, err := m.signer.Sign(raw)
	if err != nil {
		t.Fatalf("sign jwt: %v", err)
	}
	out, err := jws.CompactSerialize()
	if err != nil {
		t.Fatalf("serialize jwt: %v", err)
	}
	return out
}

type captureIdentityPlugin struct {
	mu      sync.Mutex
	seen    []identity.Info
	budgets []string
}

var _ schemas.LLMPlugin = (*captureIdentityPlugin)(nil)

func (c *captureIdentityPlugin) GetName() string { return "capture-identity" }
func (c *captureIdentityPlugin) Cleanup() error  { return nil }
func (c *captureIdentityPlugin) PreRequestHook(_ *schemas.BifrostContext, _ *schemas.BifrostRequest) error {
	return nil
}

func (c *captureIdentityPlugin) PreLLMHook(ctx *schemas.BifrostContext, req *schemas.BifrostRequest) (*schemas.BifrostRequest, *schemas.LLMPluginShortCircuit, error) {
	c.mu.Lock()
	c.seen = append(c.seen, identity.FromContext(ctx))
	c.budgets = append(c.budgets, budgetsubject.From(ctx))
	c.mu.Unlock()
	return req, nil, nil
}

func (c *captureIdentityPlugin) PostLLMHook(_ *schemas.BifrostContext, resp *schemas.BifrostResponse, err *schemas.BifrostError) (*schemas.BifrostResponse, *schemas.BifrostError, error) {
	return resp, err, nil
}

func TestJWTAuth_MultiIssuerAndClaimMapping(t *testing.T) {
	t.Parallel()
	rec := metrictest.New(t)
	idpA := newMockOIDC(t)
	idpB := newMockOIDC(t)

	p, err := jwtauth.New(jwtauth.Config{
		Enabled:           true,
		RequireAuth:       false,
		PassthroughNonJWT: true,
		Issuers: []jwtauth.IssuerMapping{
			{
				Issuer:         idpA.srv.URL,
				UserIDPrefix:   "a:",
				Audience:       "o2router-api",
				ClaimToVKClaim: "groups",
				ClaimToVK:      map[string]string{"ml-team": "sk-bf-vk-ml-team"},
				StaticVK:       "sk-bf-vk-fallback",
			},
			{
				Issuer:          idpB.srv.URL,
				UserIDPrefix:    "b:",
				SkipClientCheck: true,
				VKClaim:         "virtual_key",
			},
		},
	}, idpA.srv.Client(), slog.New(slog.NewTextHandler(io.Discard, nil)), jwtauth.WithMeter(rec))
	if err != nil {
		t.Fatalf("jwtauth.New: %v", err)
	}

	capPlugin := &captureIdentityPlugin{}
	h := testkit.Start(t, nil,
		gateway.WithPlugin(p, schemas.PluginPlacementPreBuiltin, -1000),
		gateway.WithPlugin(capPlugin, schemas.PluginPlacementPostBuiltin, 0),
	)

	chatBody := []byte(`{"model":"openai/gpt-4o-mini","messages":[{"role":"user","content":"hi"}]}`)

	// 1. Valid JWT from IdP A maps group claim to x-bf-vk and populates user identity.
	tokA := idpA.sign(t, map[string]any{
		"sub":    "user-alice",
		"email":  "alice@example.com",
		"aud":    "o2router-api",
		"groups": []string{"devs", "ml-team"},
	})
	resp := h.Do("POST", "/v1/chat/completions", map[string]string{
		"Content-Type":  "application/json",
		"Authorization": "Bearer " + tokA,
	}, chatBody)
	if resp.StatusCode() != 200 {
		t.Fatalf("expected 200 for valid IdP A JWT, got %d: %s", resp.StatusCode(), string(resp.Body()))
	}

	// 2. Valid JWT from IdP B maps vk_claim directly.
	tokB := idpB.sign(t, map[string]any{
		"sub":         "user-bob",
		"virtual_key": "sk-bf-vk-direct-bob",
	})
	resp = h.Do("POST", "/v1/chat/completions", map[string]string{
		"Content-Type":  "application/json",
		"Authorization": "Bearer " + tokB,
	}, chatBody)
	if resp.StatusCode() != 200 {
		t.Fatalf("expected 200 for valid IdP B JWT, got %d: %s", resp.StatusCode(), string(resp.Body()))
	}

	// 3. Invalid signature / tampered JWT is rejected with 401.
	badResp := h.Do("POST", "/v1/chat/completions", map[string]string{
		"Content-Type":  "application/json",
		"Authorization": "Bearer " + tokA + "tampered",
	}, chatBody)
	if badResp.StatusCode() != 401 {
		t.Fatalf("expected 401 for tampered JWT, got %d", badResp.StatusCode())
	}

	// 4. Non-JWT bearer passes through when PassthroughNonJWT is true.
	passResp := h.Do("POST", "/v1/chat/completions", map[string]string{
		"Content-Type":  "application/json",
		"Authorization": "Bearer vk-plain-token",
	}, chatBody)
	if passResp.StatusCode() != 200 {
		t.Fatalf("expected 200 for non-JWT passthrough, got %d", passResp.StatusCode())
	}

	// 5. Caller-supplied X-Bf-Vk or X-Api-Key: sk-bf-... must not override JWT-bound VK.
	overrideResp := h.Do("POST", "/v1/chat/completions", map[string]string{
		"Content-Type":  "application/json",
		"Authorization": "Bearer " + tokA,
		"X-Bf-Vk":       "sk-bf-attacker-vk",
		"X-Api-Key":     "sk-bf-other-tenant",
	}, chatBody)
	if overrideResp.StatusCode() != 200 {
		t.Fatalf("expected 200 for JWT with spoofed VK headers, got %d: %s", overrideResp.StatusCode(), string(overrideResp.Body()))
	}

	capPlugin.mu.Lock()
	defer capPlugin.mu.Unlock()
	if len(capPlugin.seen) < 4 {
		t.Fatalf("expected at least 4 captured identities, got %d", len(capPlugin.seen))
	}
	if capPlugin.seen[0].VirtualKeyRaw != "sk-bf-vk-ml-team" || capPlugin.seen[0].UserID != "a:user-alice" || capPlugin.seen[0].UserEmail != "alice@example.com" {
		t.Fatalf("unexpected IdP A identity: %+v", capPlugin.seen[0])
	}
	if capPlugin.seen[1].VirtualKeyRaw != "sk-bf-vk-direct-bob" || capPlugin.seen[1].UserID != "b:user-bob" {
		t.Fatalf("unexpected IdP B identity: %+v", capPlugin.seen[1])
	}
	if got := capPlugin.seen[len(capPlugin.seen)-1].VirtualKeyRaw; got != "sk-bf-vk-ml-team" {
		t.Fatalf("caller VK header overrode JWT-bound VK: got %q, want vk-ml-team", got)
	}
	rec.Sum(t, "o2router.jwtauth.requests", "{request}", 3, attribute.String("outcome", "verified"))
	rec.Sum(t, "o2router.jwtauth.requests", "{request}", 1, attribute.String("outcome", "rejected"))
	rec.Sum(t, "o2router.jwtauth.rejections", "{request}", 1, attribute.String("reason", "invalid_token"))
}

type subjectStoreFunc func(context.Context, string, string) (string, bool, error)

func (f subjectStoreFunc) Lookup(ctx context.Context, issuer, claimValue string) (string, bool, error) {
	return f(ctx, issuer, claimValue)
}

func TestJWTAuth_SubjectClaimBudgetsTheLookedUpID(t *testing.T) {
	t.Parallel()
	idp := newMockOIDC(t)
	p, err := jwtauth.New(jwtauth.Config{
		Enabled:           true,
		PassthroughNonJWT: true,
		Issuers: []jwtauth.IssuerMapping{{
			Issuer:              idp.srv.URL,
			Audience:            "o2router-api",
			SubjectClaim:        "azp",
			Subjects:            map[string]string{"client-acme": "acme"},
			AdmitUsersWithoutVK: true,
		}},
	}, idp.srv.Client(), slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	capPlugin := &captureIdentityPlugin{}
	h := testkit.Start(t, nil,
		gateway.WithPlugin(p, schemas.PluginPlacementPreBuiltin, -1000),
		gateway.WithPlugin(capPlugin, schemas.PluginPlacementPostBuiltin, 0),
	)
	body := []byte(`{"model":"openai/gpt-4o-mini","messages":[{"role":"user","content":"hi"}]}`)
	tok := idp.sign(t, map[string]any{"aud": "o2router-api", "azp": "client-acme", "sub": "user-a"})
	resp := h.Do("POST", "/v1/chat/completions", map[string]string{
		"Content-Type": "application/json", "Authorization": "Bearer " + tok,
	}, body)
	if resp.StatusCode() != http.StatusOK {
		t.Fatalf("valid mapping status %d", resp.StatusCode())
	}
	unknown := idp.sign(t, map[string]any{"aud": "o2router-api", "azp": "app-new", "sub": "user-b"})
	resp = h.Do("POST", "/v1/chat/completions", map[string]string{
		"Content-Type": "application/json", "Authorization": "Bearer " + unknown,
	}, body)
	if resp.StatusCode() != http.StatusUnauthorized {
		t.Fatalf("unknown subject status %d", resp.StatusCode())
	}
	capPlugin.mu.Lock()
	defer capPlugin.mu.Unlock()
	seen := capPlugin.seen
	if len(seen) != 1 || capPlugin.budgets[0] != "acme" {
		t.Fatal("expected exactly one request with the mapped budget ID")
	}
	if id := seen[0]; id.CustomerID != "" || id.VirtualKeyRaw != "" || id.PrimaryTenant() != "user-a" {
		t.Fatal("budget subject changed caller identity")
	}
}

func TestJWTAuth_SubjectClaimRejectsInvalidMappings(t *testing.T) {
	t.Parallel()
	idp := newMockOIDC(t)
	const claimValue = "synthetic-client-value"
	const storeError = "synthetic-store-error-detail"
	exactID := strings.Repeat("é", 128)
	cases := []struct {
		name        string
		value       any
		subject     string
		found       bool
		storeErr    error
		wantLookup  bool
		wantSubject string
	}{
		{name: "absent"},
		{name: "empty", value: ""},
		{name: "whitespace", value: " \t"},
		{name: "padded", value: " client "},
		{name: "control", value: "client\x7f"},
		{name: "number", value: 42},
		{name: "array", value: []string{"client"}},
		{name: "object", value: map[string]string{"id": "client"}},
		{name: "unknown", value: claimValue, wantLookup: true},
		{name: "empty ID", value: claimValue, found: true, wantLookup: true},
		{name: "oversized ID", value: claimValue, subject: exactID + "x", found: true, wantLookup: true},
		{name: "control in ID", value: claimValue, subject: "budget\x00id", found: true, wantLookup: true},
		{name: "padded ID", value: claimValue, subject: " budget ", found: true, wantLookup: true},
		{name: "invalid UTF-8 ID", value: claimValue, subject: "budget\xff", found: true, wantLookup: true},
		{name: "store error", value: claimValue, storeErr: errors.New(storeError), wantLookup: true},
		{name: "exact ID", value: claimValue, subject: exactID, found: true, wantLookup: true, wantSubject: exactID},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			lookups := 0
			store := subjectStoreFunc(func(_ context.Context, issuer, value string) (string, bool, error) {
				lookups++
				if issuer != idp.srv.URL || value != claimValue {
					t.Fatal("lookup did not receive the exact verified issuer and claim")
				}
				return tc.subject, tc.found, tc.storeErr
			})
			var logs strings.Builder
			p, err := jwtauth.New(jwtauth.Config{Issuers: []jwtauth.IssuerMapping{{
				Issuer: idp.srv.URL, Audience: "o2router-api", SubjectClaim: "azp",
				Subjects: map[string]string{claimValue: "not-a-store-fallback"},
			}}}, idp.srv.Client(), slog.New(slog.NewTextHandler(&logs, nil)), jwtauth.WithSubjectStore(store))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = p.Cleanup() })
			tok := idp.sign(t, map[string]any{"aud": "o2router-api", "sub": "user-a", "azp": tc.value})
			ctx := schemas.NewBifrostContext(t.Context(), schemas.NoDeadline)
			resp, err := p.HTTPTransportPreAuthHook(ctx, &schemas.HTTPRequest{Headers: map[string]string{"Authorization": "Bearer " + tok}})
			if err != nil {
				t.Fatal("unexpected hook error")
			}
			wantLookups := 0
			if tc.wantLookup {
				wantLookups = 1
			}
			if lookups != wantLookups || budgetsubject.From(ctx) != tc.wantSubject || identity.FromContext(ctx).CustomerID != "" {
				t.Fatalf("lookups = %d, want %d; unexpected budget ID or changed customer identity", lookups, wantLookups)
			}
			if tc.wantSubject != "" {
				if resp != nil {
					t.Fatalf("valid mapping refused with %d", resp.StatusCode)
				}
			} else if resp == nil || resp.StatusCode != http.StatusUnauthorized ||
				!strings.Contains(string(resp.Body), `"code":"subject_lookup_failed"`) ||
				strings.Contains(string(resp.Body), claimValue) ||
				strings.Contains(string(resp.Body), storeError) || strings.Contains(string(resp.Body), tok) {
				t.Fatal("failed mapping did not return a generic authentication error")
			}
			if strings.Contains(logs.String(), storeError) || strings.Contains(logs.String(), tok) ||
				strings.Contains(logs.String(), claimValue) || strings.Contains(logs.String(), "not-a-store-fallback") {
				t.Fatal("lookup details leaked to logs")
			}
		})
	}
}

func TestJWTAuth_UserAndBudgetAreIssuerScoped(t *testing.T) {
	t.Parallel()
	a, b, off := newMockOIDC(t), newMockOIDC(t), newMockOIDC(t)
	const sharedClient = "shared-client-\uFFFD"
	subjects := map[string]string{a.srv.URL: "budget-a", b.srv.URL: "budget-b"}
	store := subjectStoreFunc(func(_ context.Context, issuer, value string) (string, bool, error) {
		id, ok := subjects[issuer]
		if !ok || value != sharedClient {
			t.Fatal("unexpected budget lookup")
		}
		return id, true, nil
	})
	p, err := jwtauth.New(jwtauth.Config{Issuers: []jwtauth.IssuerMapping{
		{Issuer: a.srv.URL, Audience: "o2router-api", UserIDPrefix: "a:", SubjectClaim: "azp", AdmitUsersWithoutVK: true},
		{Issuer: b.srv.URL, Audience: "o2router-api", UserIDPrefix: "b:", SubjectClaim: "azp", AdmitUsersWithoutVK: true},
		{Issuer: off.srv.URL, Audience: "o2router-api", UserIDPrefix: "other:", StaticVK: "vk-legacy", Subjects: map[string]string{sharedClient: "unused"}},
	}}, a.srv.Client(), slog.New(slog.DiscardHandler), jwtauth.WithSubjectStore(store))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = p.Cleanup() })
	for _, tc := range []struct {
		idp    *mockOIDC
		sub    string
		userID string
		budget string
		vk     string
	}{
		{a, "123", "a:123", "budget-a", ""},
		{b, "123", "b:123", "budget-b", ""},
		{a, "", "", "budget-a", ""},
		{off, "123", "other:123", "", "vk-legacy"},
	} {
		claims := map[string]any{"aud": "o2router-api", "sub": tc.sub}
		if tc.budget != "" {
			claims["azp"] = sharedClient
		}
		tok := tc.idp.sign(t, claims)
		ctx := schemas.NewBifrostContext(t.Context(), schemas.NoDeadline)
		req := &schemas.HTTPRequest{Headers: map[string]string{"Authorization": "Bearer " + tok}}
		if resp, err := p.HTTPTransportPreAuthHook(ctx, req); resp != nil || err != nil {
			t.Fatal("expected issuer to authenticate")
		}
		if id := identity.FromContext(ctx); budgetsubject.From(ctx) != tc.budget || id.CustomerID != "" || id.UserID != tc.userID {
			t.Fatal("unexpected identity after verified issuer lookup")
		}
		if ctx.MCPIdentity(ctx.MCPAuthMode()) != tc.userID {
			t.Fatal("MCP credentials use the wrong user ID")
		}
		if admit, _ := ctx.Value(schemas.BifrostContextKeyAdmitUngrantedUser).(bool); admit != (tc.idp != off && tc.userID != "") {
			t.Fatal("keyless admission requires a user claim and issuer opt-in")
		}
		if req.CaseInsensitiveHeaderLookup("x-bf-vk") != tc.vk || req.CaseInsensitiveHeaderLookup("Authorization") != "" {
			t.Fatal("legacy virtual key mapping or bearer stripping changed")
		}
	}
}

func TestJWTAuth_RejectsAmbiguousUserIDPrefixes(t *testing.T) {
	t.Parallel()
	for _, pair := range [][2]string{
		{"", ""}, {"a:", ""}, {"a:", "a:"}, {"a", "ab"}, {"ab", "a"}, {" a:", "b:"}, {"a:", "b\n:"},
	} {
		p, err := jwtauth.New(jwtauth.Config{Issuers: []jwtauth.IssuerMapping{
			{Issuer: "https://a.example", Audience: "api", UserIDPrefix: pair[0]},
			{Issuer: "https://b.example", Audience: "api", UserIDPrefix: pair[1]},
		}}, nil, quiet)
		if err == nil {
			_ = p.Cleanup()
			t.Errorf("accepted user_id_prefix values %q", pair)
		} else if !strings.Contains(err.Error(), "user_id_prefix") {
			t.Errorf("prefixes %q: %v", pair, err)
		}
	}
}

func TestJWTAuth_RequiresAudienceOrClientIDUnlessExplicitlySkipped(t *testing.T) {
	t.Parallel()
	_, err := jwtauth.New(jwtauth.Config{
		Enabled: true,
		Issuers: []jwtauth.IssuerMapping{
			{Issuer: "https://accounts.google.com", StaticVK: "vk-test"},
		},
	}, nil, slog.New(slog.DiscardHandler))
	if err == nil {
		t.Fatal("expected jwtauth.New to reject issuer without audience/client_id when skip_client_check is false")
	}
}

var quiet = slog.New(slog.DiscardHandler)

func newPlugin(t *testing.T, client *http.Client, issuers ...jwtauth.IssuerMapping) *jwtauth.Plugin {
	t.Helper()
	p, err := jwtauth.New(jwtauth.Config{Enabled: true, RequireAuth: true, Issuers: issuers}, client, quiet)
	if err != nil {
		t.Fatalf("jwtauth.New: %v", err)
	}
	t.Cleanup(func() { _ = p.Cleanup() })
	return p
}

// authenticate runs the pre-auth hook and returns the rejection code, or "" when accepted.
func authenticate(t *testing.T, p *jwtauth.Plugin, token string) string {
	t.Helper()
	ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
	resp, err := p.HTTPTransportPreAuthHook(ctx, &schemas.HTTPRequest{Headers: map[string]string{"Authorization": "Bearer " + token}})
	if err != nil {
		t.Fatalf("pre-auth hook: %v", err)
	}
	if resp == nil {
		return ""
	}
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("rejection status = %d, want 401", resp.StatusCode)
	}
	var body struct {
		Error struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	if err := json.Unmarshal(resp.Body, &body); err != nil {
		t.Fatalf("decode rejection: %v", err)
	}
	return body.Error.Code
}

func TestJWTAuth_RejectedAudienceStaysOutOfLogs(t *testing.T) {
	t.Parallel()
	idp := newMockOIDC(t)
	var logs strings.Builder
	p, err := jwtauth.New(jwtauth.Config{Issuers: []jwtauth.IssuerMapping{{
		Issuer: idp.srv.URL, Audience: "o2router-api",
	}}}, idp.srv.Client(), slog.New(slog.NewTextHandler(&logs, nil)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = p.Cleanup() })
	const audience = "private-audience"
	token := idp.sign(t, map[string]any{"aud": audience})
	if code := authenticate(t, p, token); code != "invalid_token" {
		t.Fatalf("rejection code = %q", code)
	}
	if strings.Contains(logs.String(), audience) || strings.Contains(logs.String(), token) {
		t.Fatal("rejected token details leaked to logs")
	}
}

func TestJWTAuth_MaxTokenLifetime(t *testing.T) {
	t.Parallel()
	idp := newMockOIDC(t)
	p := newPlugin(t, idp.srv.Client(), jwtauth.IssuerMapping{
		Issuer:           idp.srv.URL,
		SkipClientCheck:  true,
		StaticVK:         "vk-test",
		MaxTokenLifetime: 15 * time.Minute,
	})
	now := time.Now()
	if code := authenticate(t, p, idp.sign(t, map[string]any{"exp": now.Add(10 * time.Minute).Unix()})); code != "" {
		t.Fatalf("short-lived token rejected: %s", code)
	}
	for name, claims := range map[string]map[string]any{
		"too long":    {"exp": now.Add(24 * time.Hour).Unix()},
		"missing iat": {"iat": nil},
		"exp <= iat":  {"iat": now.Add(2 * time.Hour).Unix()},
	} {
		if code := authenticate(t, p, idp.sign(t, claims)); code != "token_lifetime_exceeded" {
			t.Errorf("%s: code = %q, want token_lifetime_exceeded", name, code)
		}
	}
}

func TestJWTAuth_StaticJWKSSurvivesIdPOutage(t *testing.T) {
	t.Parallel()
	idp := newMockOIDC(t)
	path := filepath.Join(t.TempDir(), "jwks.json")
	data, _ := json.Marshal(idp.jwks())
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	tok := idp.sign(t, map[string]any{"sub": "alice"})
	idp.srv.Close()

	p := newPlugin(t, idp.srv.Client(), jwtauth.IssuerMapping{
		Issuer: idp.srv.URL, SkipClientCheck: true, StaticVK: "vk-test", StaticJWKSPath: path,
	})
	if code := authenticate(t, p, tok); code != "" {
		t.Fatalf("static JWKS token rejected: %s", code)
	}
}

func TestJWTAuth_CachedJWKSSurvivesIdPOutage(t *testing.T) {
	t.Parallel()
	idp := newMockOIDC(t)
	im := jwtauth.IssuerMapping{
		Issuer: idp.srv.URL, SkipClientCheck: true, StaticVK: "vk-test",
		JWKSCachePath: filepath.Join(t.TempDir(), "jwks-cache.json"),
	}
	tok := idp.sign(t, map[string]any{"sub": "alice"})
	first := newPlugin(t, idp.srv.Client(), im)
	if code := authenticate(t, first, tok); code != "" {
		t.Fatalf("online token rejected: %s", code)
	}
	_ = first.Cleanup()

	idp.srv.Close()
	second := newPlugin(t, idp.srv.Client(), im)
	if code := authenticate(t, second, tok); code != "" {
		t.Fatalf("cached JWKS token rejected during outage: %s", code)
	}
}

func TestJWTAuth_CleanupStopsJWKSRefresh(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		idp := mockOIDCServer(t)
		client := idp.srv.Client()
		p := newPlugin(t, client, jwtauth.IssuerMapping{
			Issuer: idp.srv.URL, SkipClientCheck: true, StaticVK: "vk-test",
			JWKSRefreshInterval: time.Minute,
		})
		if code := authenticate(t, p, idp.sign(t, map[string]any{})); code != "" {
			t.Fatalf("token rejected: %s", code)
		}
		time.Sleep(2 * time.Minute)
		synctest.Wait()
		if got := idp.jwksHits.Load(); got != 3 {
			t.Fatalf("JWKS fetches = %d, want 3", got)
		}
		if err := p.Cleanup(); err != nil {
			t.Fatal(err)
		}
		time.Sleep(time.Hour)
		synctest.Wait()
		if got := idp.jwksHits.Load(); got != 3 {
			t.Fatalf("JWKS fetched %d times after Cleanup", got-3)
		}
	})
}

func TestJWTAuth_DecodesHardeningConfig(t *testing.T) {
	t.Parallel()
	var cfg jwtauth.Config
	err := (plugin.Deps{}).DecodeSection(map[string]any{
		"issuers": []any{map[string]any{
			"issuer":                "https://idp.example.com",
			"audience":              "api",
			"jwks_refresh_interval": "5m",
			"unknown_kid_cooldown":  "45s",
			"static_jwks_path":      "/etc/o2router/jwks.json",
			"max_token_lifetime":    "1h",
		}},
	}, &cfg)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	im := cfg.Issuers[0]
	if im.JWKSRefreshInterval != 5*time.Minute || im.UnknownKIDCooldown != 45*time.Second ||
		im.StaticJWKSPath != "/etc/o2router/jwks.json" || im.MaxTokenLifetime != time.Hour {
		t.Fatalf("decoded issuer = %+v", im)
	}
	err = (plugin.Deps{}).DecodeSection(map[string]any{"issuers": []any{map[string]any{"issuer": "https://x", "jwks_refresh": "5m"}}}, &cfg)
	if err == nil || !strings.Contains(err.Error(), "jwks_refresh") {
		t.Fatalf("unknown key error = %v", err)
	}
}

func TestJWTAuth_SensitivityClaim(t *testing.T) {
	t.Parallel()
	idp := newMockOIDC(t)
	p := newPlugin(t, idp.srv.Client(), jwtauth.IssuerMapping{
		Issuer:           idp.srv.URL,
		SkipClientCheck:  true,
		StaticVK:         "vk-test",
		SensitivityClaim: "data_classification",
	})

	tok := idp.sign(t, map[string]any{
		"sub":                 "alice",
		"data_classification": "confidential",
	})
	ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
	req := &schemas.HTTPRequest{Headers: map[string]string{"Authorization": "Bearer " + tok}}
	resp, err := p.HTTPTransportPreAuthHook(ctx, req)
	if err != nil || resp != nil {
		t.Fatalf("pre-auth failed: resp=%v err=%v", resp, err)
	}
	if got, ok := websearchctx.JWTSensitivity(ctx); !ok || got != "confidential" {
		t.Fatalf("JWTSensitivity = (%q, %v), want (%q, true)", got, ok, "confidential")
	}

	tokMissing := idp.sign(t, map[string]any{"sub": "bob"})
	ctx2 := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
	req2 := &schemas.HTTPRequest{Headers: map[string]string{"Authorization": "Bearer " + tokMissing}}
	resp, err = p.HTTPTransportPreAuthHook(ctx2, req2)
	if err != nil || resp != nil {
		t.Fatalf("pre-auth missing claim failed: resp=%v err=%v", resp, err)
	}
	if got, ok := websearchctx.JWTSensitivity(ctx2); ok || got != "" {
		t.Fatalf("JWTSensitivity(missing) = (%q, %v), want empty/false", got, ok)
	}
}
