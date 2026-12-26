package jwtauth_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/maximhq/bifrost/core/schemas"

	"github.com/ahmedabdou14/o2router/internal/clientcert"
	"github.com/ahmedabdou14/o2router/internal/identity"
	"github.com/ahmedabdou14/o2router/plugins/jwtauth"
)

func testThumbprint(label string) string {
	sum := sha256.Sum256([]byte(label))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func TestJWTAuthMTLSBindingConfigValidation(t *testing.T) {
	t.Parallel()
	idp := newMockOIDC(t)

	if _, err := jwtauth.New(jwtauth.Config{
		MTLSBinding: "strict",
		Issuers:     []jwtauth.IssuerMapping{{Issuer: idp.srv.URL, Audience: "aud"}},
	}, idp.srv.Client(), slog.New(slog.DiscardHandler)); err == nil {
		t.Fatal("expected error for invalid global mtls_binding")
	}

	if _, err := jwtauth.New(jwtauth.Config{
		Issuers: []jwtauth.IssuerMapping{{Issuer: idp.srv.URL, Audience: "aud", MTLSBinding: "invalid"}},
	}, idp.srv.Client(), slog.New(slog.DiscardHandler)); err == nil {
		t.Fatal("expected error for invalid per-issuer mtls_binding")
	}
}

func TestJWTAuthMTLSBindingModes(t *testing.T) {
	t.Parallel()
	idp := newMockOIDC(t)
	thumbA := testThumbprint("client-cert-a")
	thumbB := testThumbprint("client-cert-b")

	baseClaims := func(extra map[string]any) map[string]any {
		m := map[string]any{
			"aud": "o2router-api",
			"sub": "alice",
		}
		maps.Copy(m, extra)
		return m
	}

	cases := []struct {
		name       string
		mode       string
		claims     map[string]any
		peerHeader string
		ctxThumb   string
		wantCode   string
	}{
		{
			name:     "off_allows_bound_token_without_cert",
			mode:     jwtauth.MTLSBindingOff,
			claims:   baseClaims(map[string]any{"cnf": map[string]any{"x5t#S256": thumbA}}),
			wantCode: "",
		},
		{
			name:     "optional_allows_unbound_token_without_cert",
			mode:     jwtauth.MTLSBindingOptional,
			claims:   baseClaims(nil),
			wantCode: "",
		},
		{
			name:     "optional_allows_non_x5t_cnf_e_g_dpop",
			mode:     jwtauth.MTLSBindingOptional,
			claims:   baseClaims(map[string]any{"cnf": map[string]any{"jkt": "dpop-jwk-thumbprint"}}),
			wantCode: "",
		},
		{
			name:       "optional_enforces_matching_x5t",
			mode:       jwtauth.MTLSBindingOptional,
			claims:     baseClaims(map[string]any{"cnf": map[string]any{"x5t#S256": thumbA}}),
			peerHeader: thumbA,
			wantCode:   "",
		},
		{
			name:     "optional_rejects_bound_token_without_cert",
			mode:     jwtauth.MTLSBindingOptional,
			claims:   baseClaims(map[string]any{"cnf": map[string]any{"x5t#S256": thumbA}}),
			wantCode: "mtls_binding_failed",
		},
		{
			name:       "optional_rejects_mismatched_cert",
			mode:       jwtauth.MTLSBindingOptional,
			claims:     baseClaims(map[string]any{"cnf": map[string]any{"x5t#S256": thumbA}}),
			peerHeader: thumbB,
			wantCode:   "mtls_binding_failed",
		},
		{
			name:     "optional_rejects_malformed_non_object_cnf",
			mode:     jwtauth.MTLSBindingOptional,
			claims:   baseClaims(map[string]any{"cnf": "not-an-object"}),
			wantCode: "mtls_binding_failed",
		},
		{
			name:       "optional_rejects_malformed_x5t_format",
			mode:       jwtauth.MTLSBindingOptional,
			claims:     baseClaims(map[string]any{"cnf": map[string]any{"x5t#S256": thumbA + "="}}),
			peerHeader: thumbA,
			wantCode:   "mtls_binding_failed",
		},
		{
			name:       "required_allows_matching_cert_from_header",
			mode:       jwtauth.MTLSBindingRequired,
			claims:     baseClaims(map[string]any{"cnf": map[string]any{"x5t#S256": thumbA}}),
			peerHeader: thumbA,
			wantCode:   "",
		},
		{
			name:     "required_allows_matching_cert_from_ctx",
			mode:     jwtauth.MTLSBindingRequired,
			claims:   baseClaims(map[string]any{"cnf": map[string]any{"x5t#S256": thumbA}}),
			ctxThumb: thumbA,
			wantCode: "",
		},
		{
			name:       "required_rejects_missing_cnf",
			mode:       jwtauth.MTLSBindingRequired,
			claims:     baseClaims(nil),
			peerHeader: thumbA,
			wantCode:   "mtls_binding_failed",
		},
		{
			name:       "required_rejects_cnf_without_x5t",
			mode:       jwtauth.MTLSBindingRequired,
			claims:     baseClaims(map[string]any{"cnf": map[string]any{"jkt": "dpop"}}),
			peerHeader: thumbA,
			wantCode:   "mtls_binding_failed",
		},
		{
			name:     "required_rejects_missing_cert",
			mode:     jwtauth.MTLSBindingRequired,
			claims:   baseClaims(map[string]any{"cnf": map[string]any{"x5t#S256": thumbA}}),
			wantCode: "mtls_binding_failed",
		},
		{
			name:       "required_rejects_mismatched_cert",
			mode:       jwtauth.MTLSBindingRequired,
			claims:     baseClaims(map[string]any{"cnf": map[string]any{"x5t#S256": thumbA}}),
			peerHeader: thumbB,
			wantCode:   "mtls_binding_failed",
		},
		{
			name:       "required_rejects_conflicting_ctx_and_header",
			mode:       jwtauth.MTLSBindingRequired,
			claims:     baseClaims(map[string]any{"cnf": map[string]any{"x5t#S256": thumbA}}),
			peerHeader: thumbB,
			ctxThumb:   thumbA,
			wantCode:   "mtls_binding_failed",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var logBuf bytes.Buffer
			p, err := jwtauth.New(jwtauth.Config{
				MTLSBinding: tc.mode,
				Issuers: []jwtauth.IssuerMapping{{
					Issuer:   idp.srv.URL,
					Audience: "o2router-api",
					StaticVK: "sk-bf-vk-test",
				}},
			}, idp.srv.Client(), slog.New(slog.NewTextHandler(&logBuf, nil)))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = p.Cleanup() })

			tok := idp.sign(t, tc.claims)
			ctx := schemas.NewBifrostContext(t.Context(), schemas.NoDeadline)
			if tc.ctxThumb != "" {
				ctx.SetValue(clientcert.Key, tc.ctxThumb)
			}
			req := &schemas.HTTPRequest{
				Headers: map[string]string{
					"Authorization": "Bearer " + tok,
				},
			}
			if tc.peerHeader != "" {
				req.Headers[clientcert.Header] = tc.peerHeader
			}

			resp, err := p.HTTPTransportPreAuthHook(ctx, req)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}

			// The internal client-cert header must always be blanked before leaving jwtauth.
			if v := req.Headers[clientcert.Header]; v != "" {
				t.Fatalf("clientcert.Header was not blanked: %q", v)
			}

			if tc.wantCode == "" {
				if resp != nil {
					t.Fatalf("expected allow, got %d %s", resp.StatusCode, string(resp.Body))
				}
				if tc.peerHeader != "" {
					if got, ok := identity.ClientCertThumbprint(ctx); !ok || got != tc.peerHeader {
						t.Fatalf("identity.ClientCertThumbprint() = (%q, %v), want (%q, true)", got, ok, tc.peerHeader)
					}
				}
				return
			}

			if resp == nil {
				t.Fatalf("expected rejection %q, got allow", tc.wantCode)
			}
			if resp.StatusCode != http.StatusUnauthorized {
				t.Fatalf("status = %d, want 401", resp.StatusCode)
			}
			var body struct {
				Error struct {
					Code    string `json:"code"`
					Message string `json:"message"`
				} `json:"error"`
			}
			if err := json.Unmarshal(resp.Body, &body); err != nil {
				t.Fatalf("decode error body: %v", err)
			}
			if body.Error.Code != tc.wantCode {
				t.Fatalf("error code = %q, want %q", body.Error.Code, tc.wantCode)
			}
			// Neither response nor logs may echo thumbprints or raw JWTs.
			for _, secret := range []string{thumbA, thumbB, tok} {
				if strings.Contains(string(resp.Body), secret) {
					t.Fatalf("response body leaked secret/thumbprint")
				}
				if strings.Contains(logBuf.String(), secret) {
					t.Fatalf("logs leaked secret/thumbprint: %s", logBuf.String())
				}
			}
		})
	}
}

func TestJWTAuthMTLSBindingRejectsDuplicateCNFKeysAndBlanksOnPassthrough(t *testing.T) {
	t.Parallel()
	idp := newMockOIDC(t)
	thumbA := testThumbprint("cert-a")
	thumbB := testThumbprint("cert-b")

	p, err := jwtauth.New(jwtauth.Config{
		PassthroughNonJWT: true,
		MTLSBinding:       jwtauth.MTLSBindingRequired,
		Issuers: []jwtauth.IssuerMapping{{
			Issuer:   idp.srv.URL,
			Audience: "o2router-api",
			StaticVK: "sk-bf-vk-test",
		}},
	}, idp.srv.Client(), slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = p.Cleanup() })

	// Sign a payload containing duplicate x5t#S256 keys inside cnf.
	now := time.Now()
	rawPayload := fmt.Sprintf(
		`{"iss":%q,"aud":"o2router-api","sub":"alice","iat":%d,"exp":%d,"cnf":{"x5t#S256":%q,"x5t#S256":%q}}`,
		idp.srv.URL, now.Unix(), now.Add(time.Hour).Unix(), thumbB, thumbA,
	)
	jws, err := idp.signer.Sign([]byte(rawPayload))
	if err != nil {
		t.Fatal(err)
	}
	dupTok, err := jws.CompactSerialize()
	if err != nil {
		t.Fatal(err)
	}

	ctx := schemas.NewBifrostContext(t.Context(), schemas.NoDeadline)
	req := &schemas.HTTPRequest{
		Headers: map[string]string{
			"Authorization":   "Bearer " + dupTok,
			clientcert.Header: thumbA,
		},
	}
	resp, err := p.HTTPTransportPreAuthHook(ctx, req)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if resp == nil || resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for duplicate x5t#S256 claim, got %#v", resp)
	}
	if req.Headers[clientcert.Header] != "" {
		t.Fatal("clientcert.Header must be blanked on rejection")
	}

	// Non-JWT passthrough request must still blank clientcert.Header.
	ptReq := &schemas.HTTPRequest{
		Headers: map[string]string{
			"Authorization":   "Bearer sk-bf-not-a-jwt",
			clientcert.Header: thumbA,
		},
	}
	ptResp, err := p.HTTPTransportPreAuthHook(schemas.NewBifrostContext(t.Context(), schemas.NoDeadline), ptReq)
	if err != nil || ptResp != nil {
		t.Fatalf("passthrough non-JWT failed: resp=%v err=%v", ptResp, err)
	}
	if ptReq.Headers[clientcert.Header] != "" {
		t.Fatal("clientcert.Header must be blanked on non-JWT passthrough")
	}

	// Conflicting header casings fail closed.
	conflictReq := &schemas.HTTPRequest{
		Headers: map[string]string{
			"Authorization":                    "Bearer " + idp.sign(t, map[string]any{"aud": "o2router-api", "sub": "alice", "cnf": map[string]any{"x5t#S256": thumbA}}),
			clientcert.Header:                  thumbA,
			strings.ToLower(clientcert.Header): thumbB,
		},
	}
	conflictResp, err := p.HTTPTransportPreAuthHook(schemas.NewBifrostContext(t.Context(), schemas.NoDeadline), conflictReq)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if conflictResp == nil || conflictResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 on conflicting clientcert header casings, got %#v", conflictResp)
	}
	if conflictReq.Headers[clientcert.Header] != "" || conflictReq.Headers[strings.ToLower(clientcert.Header)] != "" {
		t.Fatal("all casings of clientcert.Header must be blanked")
	}
}
