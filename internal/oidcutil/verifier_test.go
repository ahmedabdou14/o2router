package oidcutil

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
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
)

func TestDecodeStrictClaims(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name    string
		payload string
		want    string
	}{
		{`valid Unicode`, `{"app":{"id":"crème"}}`, "crème"},
		{`literal replacement character`, `{"app":{"id":"�"}}`, "\uFFFD"},
		{`escaped replacement character`, `{"app":{"id":"\uFFFD"}}`, "\uFFFD"},
		{`valid surrogate pair`, `{"app":{"id":"\uD83D\uDE00"}}`, "😀"},
		{`invalid UTF-8`, "{\"app\":{\"id\":\"\xff\"}}", ""},
		{`unpaired surrogate`, `{"app":{"id":"\uD800"}}`, ""},
		{`duplicate name`, `{"app":{"id":"first","id":"second"}}`, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			raw, err := decodeStrictClaims([]byte(tc.payload))
			if tc.want == "" {
				if !errors.Is(err, ErrInvalidClaimEncoding) || raw != nil {
					t.Fatal("wanted a generic rejection without a decoded claim")
				}
				return
			}
			if err != nil || (Claims{Raw: raw}).StringClaim("app.id") != tc.want {
				t.Fatal("wanted valid Unicode preserved exactly")
			}
		})
	}
}

type testIDP struct {
	srv      *httptest.Server
	jwksHits atomic.Int64

	mu         sync.Mutex
	keys       map[string]*ecdsa.PrivateKey
	published  []string
	failJWKS   bool
	endSession string
}

func newTestIDP(t *testing.T) *testIDP {
	t.Helper()
	idp := &testIDP{keys: map[string]*ecdsa.PrivateKey{}}
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		idp.mu.Lock()
		doc := map[string]any{
			"issuer":                                idp.srv.URL,
			"jwks_uri":                              idp.srv.URL + "/jwks",
			"authorization_endpoint":                idp.srv.URL + "/auth",
			"token_endpoint":                        idp.srv.URL + "/token",
			"id_token_signing_alg_values_supported": []string{"ES256"},
		}
		if idp.endSession != "" {
			doc["end_session_endpoint"] = idp.endSession
		}
		idp.mu.Unlock()
		_ = json.NewEncoder(w).Encode(doc)
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, _ *http.Request) {
		idp.jwksHits.Add(1)
		idp.mu.Lock()
		defer idp.mu.Unlock()
		if idp.failJWKS {
			http.Error(w, "down", http.StatusServiceUnavailable)
			return
		}
		_ = json.NewEncoder(w).Encode(idp.jwksLocked())
	})
	idp.srv = httptest.NewTestServer(t, mux)
	idp.srv.Client() // sets srv.URL
	return idp
}

func (i *testIDP) keyLocked(kid string) *ecdsa.PrivateKey {
	k, ok := i.keys[kid]
	if !ok {
		var err error
		k, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			panic(err)
		}
		i.keys[kid] = k
	}
	return k
}

func (i *testIDP) jwksLocked() jose.JSONWebKeySet {
	var set jose.JSONWebKeySet
	for _, kid := range i.published {
		set.Keys = append(set.Keys, jose.JSONWebKey{Key: &i.keyLocked(kid).PublicKey, KeyID: kid, Algorithm: "ES256", Use: "sig"})
	}
	return set
}

func (i *testIDP) publish(kids ...string) {
	i.mu.Lock()
	defer i.mu.Unlock()
	i.published = kids
}

func (i *testIDP) setFail(fail bool) {
	i.mu.Lock()
	defer i.mu.Unlock()
	i.failJWKS = fail
}

func (i *testIDP) writeJWKS(t *testing.T, path string) {
	t.Helper()
	i.mu.Lock()
	data, err := json.Marshal(i.jwksLocked())
	i.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func (i *testIDP) sign(t *testing.T, kid string, iat, exp time.Time) string {
	t.Helper()
	i.mu.Lock()
	key := i.keyLocked(kid)
	i.mu.Unlock()
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: jose.JSONWebKey{Key: key, KeyID: kid}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	claims := map[string]any{"iss": i.srv.URL, "aud": "api", "sub": "user-1"}
	if !iat.IsZero() {
		claims["iat"] = iat.Unix()
	}
	if !exp.IsZero() {
		claims["exp"] = exp.Unix()
	}
	payload, _ := json.Marshal(claims)
	jws, err := signer.Sign(payload)
	if err != nil {
		t.Fatal(err)
	}
	out, err := jws.CompactSerialize()
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func (i *testIDP) token(t *testing.T, kid string) string {
	t.Helper()
	return i.sign(t, kid, time.Now(), time.Now().Add(time.Hour))
}

func newTestVerifier(t *testing.T, cfg IssuerConfig, client *http.Client, opts ...Option) *Verifier {
	t.Helper()
	if cfg.Audience == "" {
		cfg.Audience = "api"
	}
	v, err := NewVerifier(cfg, client, append([]Option{WithLogger(slog.New(slog.DiscardHandler))}, opts...)...)
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}
	t.Cleanup(func() { _ = v.Close() })
	return v
}

func mustVerify(t *testing.T, v *Verifier, tok string) Claims {
	t.Helper()
	c, err := v.Verify(t.Context(), tok)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	return c
}

func mustReject(t *testing.T, v *Verifier, tok string) error {
	t.Helper()
	_, err := v.Verify(t.Context(), tok)
	if err == nil {
		t.Fatal("Verify accepted a token it should reject")
	}
	return err
}

// refreshed lets the refresh loop run for d of fake time and settle.
func refreshed(d time.Duration) {
	time.Sleep(d)
	synctest.Wait()
}

func TestPeriodicRefreshEvictsRemovedKeysAndCloseStopsIt(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		idp := newTestIDP(t)
		idp.publish("a")
		v := newTestVerifier(t, IssuerConfig{Issuer: idp.srv.URL, JWKSRefreshInterval: time.Minute}, idp.srv.Client())

		tokA := idp.token(t, "a")
		c := mustVerify(t, v, tokA)
		if c.IssuedAt.IsZero() || c.Expiry.IsZero() {
			t.Fatalf("claims missing iat/exp: %+v", c)
		}

		idp.publish("b")
		refreshed(time.Minute)
		mustReject(t, v, tokA)
		mustVerify(t, v, idp.token(t, "b"))

		if err := v.Close(); err != nil {
			t.Fatal(err)
		}
		hits := idp.jwksHits.Load()
		refreshed(time.Hour)
		if got := idp.jwksHits.Load(); got != hits {
			t.Fatalf("JWKS fetched %d times after Close", got-hits)
		}
		mustVerify(t, v, idp.token(t, "b"))
	})
}

func TestUnknownKIDReloadIsRateLimitedAndCoalesced(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		idp := newTestIDP(t)
		idp.publish("a")
		v := newTestVerifier(t, IssuerConfig{Issuer: idp.srv.URL, JWKSRefreshInterval: time.Hour}, idp.srv.Client())

		mustVerify(t, v, idp.token(t, "a"))
		if got := idp.jwksHits.Load(); got != 1 {
			t.Fatalf("initial JWKS fetches = %d, want 1", got)
		}

		burst := func() {
			var wg sync.WaitGroup
			for i := range 20 {
				tok := idp.token(t, "attacker-"+string(rune('a'+i)))
				wg.Go(func() {
					if _, err := v.Verify(context.Background(), tok); err == nil {
						t.Error("unknown kid verified")
					}
				})
			}
			wg.Wait()
		}
		burst()
		if got := idp.jwksHits.Load(); got != 2 {
			t.Fatalf("JWKS fetches after unknown kid burst = %d, want 2", got)
		}
		burst()
		if got := idp.jwksHits.Load(); got != 2 {
			t.Fatalf("JWKS fetches during cooldown = %d, want 2", got)
		}

		idp.publish("a", "c")
		tokC := idp.token(t, "c")
		mustReject(t, v, tokC)
		time.Sleep(DefaultUnknownKIDCooldown)
		mustVerify(t, v, tokC)
		if got := idp.jwksHits.Load(); got != 3 {
			t.Fatalf("JWKS fetches after cooldown = %d, want 3", got)
		}
	})
}

func TestFailedRefreshKeepsLastKnownGoodKeys(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		idp := newTestIDP(t)
		idp.publish("a")
		v := newTestVerifier(t, IssuerConfig{Issuer: idp.srv.URL, JWKSRefreshInterval: time.Minute}, idp.srv.Client())
		tokA := idp.token(t, "a")
		mustVerify(t, v, tokA)

		idp.setFail(true)
		refreshed(3 * time.Minute)
		if got := idp.jwksHits.Load(); got != 4 {
			t.Fatalf("JWKS fetches = %d, want 4", got)
		}
		mustVerify(t, v, tokA)

		idp.setFail(false)
		idp.publish()
		refreshed(3 * time.Minute)
		mustVerify(t, v, tokA)
	})
}

// go-oidc parses the JWS JSON serialization too, but a JWT is compact only.
func TestRejectsJSONSerializedJWT(t *testing.T) {
	t.Parallel()
	idp := newTestIDP(t)
	idp.publish("a")
	v := newTestVerifier(t, IssuerConfig{Issuer: idp.srv.URL}, idp.srv.Client())
	tok := idp.token(t, "a")
	mustVerify(t, v, tok)
	p := strings.Split(tok, ".")
	mustReject(t, v, `{"protected":"`+p[0]+`","payload":"`+p[1]+`","signature":"`+p[2]+`"}`)
}

func TestStaticJWKSVerifiesWithoutIdP(t *testing.T) {
	t.Parallel()
	idp := newTestIDP(t)
	idp.publish("a")
	path := filepath.Join(t.TempDir(), "jwks.json")
	idp.writeJWKS(t, path)

	var calls atomic.Int64
	offline := offlineClient(&calls)
	v := newTestVerifier(t, IssuerConfig{Issuer: idp.srv.URL, StaticJWKSPath: path, AllowedAlgs: []string{"ES256"}}, offline)

	mustVerify(t, v, idp.token(t, "a"))
	if err := mustReject(t, v, idp.token(t, "unknown")); !strings.Contains(err.Error(), errUnknownKID.Error()) {
		t.Fatalf("unknown kid error = %v", err)
	}
	if calls.Load() != 0 {
		t.Fatalf("static JWKS made %d network calls", calls.Load())
	}

	if _, err := NewVerifier(IssuerConfig{Issuer: idp.srv.URL, Audience: "api", StaticJWKSPath: filepath.Join(t.TempDir(), "missing.json")}, offline); err == nil {
		t.Fatal("missing static JWKS accepted")
	}
}

func TestJWKSCacheSurvivesIdPOutageAcrossRestarts(t *testing.T) {
	t.Parallel()
	idp := newTestIDP(t)
	idp.publish("a")
	idp.endSession = idp.srv.URL + "/logout"
	path := filepath.Join(t.TempDir(), "jwks-cache.json")
	cfg := IssuerConfig{Issuer: idp.srv.URL, JWKSCachePath: path}

	v1 := newTestVerifier(t, cfg, idp.srv.Client())
	tokA := idp.token(t, "a")
	unknown := idp.token(t, "unknown")
	mustVerify(t, v1, tokA)
	_ = v1.Close()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("cache not written: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("cache mode = %o, want 600", perm)
	}

	offline := offlineClient(nil)
	v2 := newTestVerifier(t, cfg, offline)
	mustVerify(t, v2, tokA)
	mustReject(t, v2, unknown)
	end, err := v2.EndSessionEndpoint(t.Context())
	if err != nil || end != idp.srv.URL+"/logout" {
		t.Fatalf("EndSessionEndpoint from cache = %q, %v", end, err)
	}

	other := newTestVerifier(t, IssuerConfig{Issuer: "https://other.example.com", JWKSCachePath: path}, offline)
	if _, err := other.Verify(t.Context(), tokA); err == nil {
		t.Fatal("cache for another issuer was used")
	}
}

func TestURLScheme(t *testing.T) {
	t.Parallel()
	for _, iss := range []string{"ftp://idp.example.com", "idp.example.com"} {
		if _, err := NewVerifier(IssuerConfig{Issuer: iss, Audience: "api"}, http.DefaultClient); err == nil {
			t.Errorf("issuer %q accepted", iss)
		}
	}
	for _, iss := range []string{"http://idp.internal:8080", "https://idp.example.com"} {
		newTestVerifier(t, IssuerConfig{Issuer: iss}, http.DefaultClient)
	}
}

func TestEndSessionEndpoint(t *testing.T) {
	t.Parallel()
	idp := newTestIDP(t)

	v := newTestVerifier(t, IssuerConfig{Issuer: idp.srv.URL}, idp.srv.Client())
	if end, err := v.EndSessionEndpoint(t.Context()); err != nil || end != "" {
		t.Fatalf("absent end_session_endpoint = %q, %v", end, err)
	}

	idp.endSession = "https://idp.example.com/logout"
	v = newTestVerifier(t, IssuerConfig{Issuer: idp.srv.URL}, idp.srv.Client())
	if end, err := v.EndSessionEndpoint(t.Context()); err != nil || end != "https://idp.example.com/logout" {
		t.Fatalf("https end_session_endpoint = %q, %v", end, err)
	}

	idp.endSession = "ftp://idp.example.com/logout"
	v = newTestVerifier(t, IssuerConfig{Issuer: idp.srv.URL}, idp.srv.Client())
	if _, err := v.EndSessionEndpoint(t.Context()); err == nil {
		t.Fatal("ftp end_session_endpoint accepted")
	}
}

func TestMaxTokenLifetime(t *testing.T) {
	t.Parallel()
	idp := newTestIDP(t)
	idp.publish("a")
	v := newTestVerifier(t, IssuerConfig{Issuer: idp.srv.URL, MaxTokenLifetime: 15 * time.Minute}, idp.srv.Client())
	now := time.Now()

	mustVerify(t, v, idp.sign(t, "a", now, now.Add(10*time.Minute)))
	for name, tok := range map[string]string{
		"too long":    idp.sign(t, "a", now, now.Add(time.Hour)),
		"missing iat": idp.sign(t, "a", time.Time{}, now.Add(time.Minute)),
		"exp <= iat":  idp.sign(t, "a", now.Add(2*time.Hour), now.Add(time.Hour)),
	} {
		if err := mustReject(t, v, tok); !errors.Is(err, ErrTokenLifetime) {
			t.Errorf("%s: error = %v, want ErrTokenLifetime", name, err)
		}
	}
}

func TestNewVerifierRejectsConflictingOptions(t *testing.T) {
	t.Parallel()
	for name, cfg := range map[string]IssuerConfig{
		"static and cache": {Issuer: "https://idp.example.com", Audience: "api", StaticJWKSPath: "a", JWKSCachePath: "b"},
		"negative":         {Issuer: "https://idp.example.com", Audience: "api", UnknownKIDCooldown: -time.Second},
	} {
		if _, err := NewVerifier(cfg, http.DefaultClient); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// offlineClient fails every request, counting them in calls when it is not nil.
func offlineClient(calls *atomic.Int64) *http.Client {
	return &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		if calls != nil {
			calls.Add(1)
		}
		return nil, errors.New("offline")
	})}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
