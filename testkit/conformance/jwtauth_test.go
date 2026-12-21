package conformance_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	"github.com/ahmedabdou14/o2router/gateway"
	"github.com/ahmedabdou14/o2router/plugins/jwtauth"
	"github.com/ahmedabdou14/o2router/testkit"
)

// TestJWTAuth_EnforcedAuthHoldsVerifiedUsers checks that a verified token is
// no credential by itself when Bifrost enforces auth on inference: a user no
// virtual key covers is refused unless admit_users_without_vk is on, and a key
// the request carries, mapped or its own, is held to what that key resolves
// to either way.
func TestJWTAuth_EnforcedAuthHoldsVerifiedUsers(t *testing.T) {
	t.Parallel()
	const issuer = "https://idp.conformance.test"
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	jwksPath := filepath.Join(t.TempDir(), "jwks.json")
	set := jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &key.PublicKey, KeyID: "k1", Algorithm: string(jose.ES256), Use: "sig"}}}
	if err := os.WriteFile(jwksPath, mustMarshalJSON(t, set), 0o600); err != nil {
		t.Fatal(err)
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: jose.JSONWebKey{Key: key, KeyID: "k1"}}, (&jose.SignerOptions{}).WithType("JWT"))
	if err != nil {
		t.Fatal(err)
	}
	token := func(groups ...string) string {
		now := time.Now()
		tok, err := jwt.Signed(signer).Claims(map[string]any{
			"iss": issuer, "aud": "o2router-api", "sub": "user-1", "groups": groups,
			"iat": now.Unix(), "exp": now.Add(time.Hour).Unix(),
		}).Serialize()
		if err != nil {
			t.Fatal(err)
		}
		return tok
	}

	for _, admit := range []bool{false, true} {
		t.Run(fmt.Sprintf("admit_users_without_vk=%v", admit), func(t *testing.T) {
			t.Parallel()
			p, err := jwtauth.New(jwtauth.Config{
				Enabled: true,
				Issuers: []jwtauth.IssuerMapping{{
					Issuer: issuer, Audience: "o2router-api", StaticJWKSPath: jwksPath, AllowedAlgs: []string{"ES256"},
					ClaimToVKClaim: "groups", ClaimToVK: map[string]string{"ghost": "sk-bf-vk-never-declared"},
					UserClaim: "sub", AdmitUsersWithoutVK: admit,
				}},
			}, http.DefaultClient, slog.New(slog.DiscardHandler))
			if err != nil {
				t.Fatal(err)
			}
			f := jwtauth.Factory()
			h := testkit.Prepare(t, nil, gateway.WithPlugin(p, f.Placement, f.Order))
			path := filepath.Join(h.AppDir, "config.json")
			raw, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			var cfg map[string]any
			if err := json.Unmarshal(raw, &cfg); err != nil {
				t.Fatal(err)
			}
			cfg["client"].(map[string]any)["enforce_auth_on_inference"] = true
			gov := cfg["governance"].(map[string]any)
			gov["virtual_keys"] = append(gov["virtual_keys"].([]any), map[string]any{
				"id": "jwt-inactive", "name": "jwt-inactive", "value": "sk-bf-jwt-inactive", "is_active": false, "allow_all_providers": true,
			})
			if err := os.WriteFile(path, marshalTestJSON(t, cfg), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := h.Gateway.Bootstrap(t.Context()); err != nil {
				t.Fatal(err)
			}

			unmapped, unmappedRefusal := http.StatusUnauthorized, "access_not_found"
			if admit {
				unmapped, unmappedRefusal = http.StatusOK, ""
			}
			for _, tc := range []struct {
				name    string
				groups  []string
				ownVK   string
				want    int
				refusal string
			}{
				{name: "unmapped user", groups: []string{"nobody"}, want: unmapped, refusal: unmappedRefusal},
				{name: "mapped to an unknown key", groups: []string{"ghost"}, want: http.StatusUnauthorized, refusal: "access_not_found"},
				{name: "own inactive key", groups: []string{"nobody"}, ownVK: "sk-bf-jwt-inactive", want: http.StatusForbidden, refusal: "access_blocked"},
				{name: "own active key", groups: []string{"nobody"}, ownVK: "sk-bf-vk-alpha", want: http.StatusOK},
			} {
				t.Run(tc.name, func(t *testing.T) {
					t.Parallel()
					headers := map[string]string{"Content-Type": "application/json", "Authorization": "Bearer " + token(tc.groups...)}
					if tc.ownVK != "" {
						headers["x-bf-vk"] = tc.ownVK
					}
					resp := h.Do(http.MethodPost, "/v1/chat/completions", headers,
						[]byte(`{"model":"openai/gpt-4o-mini","messages":[{"role":"user","content":"hi"}]}`))
					var body struct {
						Type string `json:"type"`
					}
					_ = json.Unmarshal(resp.Body(), &body)
					if resp.StatusCode() != tc.want || body.Type != tc.refusal {
						t.Fatalf("status %d, want %d %q: %s", resp.StatusCode(), tc.want, tc.refusal, resp.Body())
					}
				})
			}
		})
	}
}
