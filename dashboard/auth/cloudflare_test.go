package auth_test

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/valyala/fasthttp"

	"github.com/ahmedabdou14/o2router/dashboard/auth"
)

const cfAudience = "4714c1358e65fe4b408ad6d432a5f878f08194bdb4752441fd56faefa9b2b6f2"

// cloudflareAccess serves an Access team's signing keys at /cdn-cgi/access/certs.
type cloudflareAccess struct {
	srv *httptest.Server
	key *rsa.PrivateKey
}

func newCloudflareAccess(t *testing.T) *cloudflareAccess {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	cf := &cloudflareAccess{key: key}
	cf.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/cdn-cgi/access/certs" {
			http.NotFound(w, r)
			return
		}
		jwk := jose.JSONWebKey{Key: &key.PublicKey, KeyID: "cf-kid", Algorithm: string(jose.RS256), Use: "sig"}
		_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{jwk}})
	}))
	t.Cleanup(cf.srv.Close)
	return cf
}

func (cf *cloudflareAccess) sign(t *testing.T, key *rsa.PrivateKey, claims map[string]any) string {
	t.Helper()
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: key}, (&jose.SignerOptions{}).WithHeader("kid", "cf-kid"))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	all := map[string]any{
		"iss": cf.srv.URL, "aud": []string{cfAudience}, "sub": "7335d417-61da-459d-899c-0a01c76a2f94",
		"email": "admin@corp.example", "type": "app", "iat": now.Unix(), "exp": now.Add(time.Hour).Unix(),
	}
	maps.Copy(all, claims)
	tok, err := jwt.Signed(signer).Claims(all).Serialize()
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

func cloudflareConfig(teamDomain string) auth.Config {
	return auth.Config{
		Enabled:  true,
		AuthMode: auth.AuthModeTrustedHeaders,
		TrustedHeaders: &auth.TrustedHeadersConfig{
			Preset:               "cloudflare_access",
			TrustedProxies:       []string{"173.245.48.0/20"},
			CloudflareTeamDomain: teamDomain,
			CloudflareAudience:   cfAudience,
		},
		AllowedEmails: []string{"admin@corp.example"},
		SetupToken:    "bff-held-setup-token",
	}
}

func TestCloudflareAccess_ConfigNeedsTeamDomainAndAudience(t *testing.T) {
	t.Parallel()
	for name, mutate := range map[string]func(*auth.TrustedHeadersConfig){
		"no team domain": func(c *auth.TrustedHeadersConfig) { c.CloudflareTeamDomain = "" },
		"no audience":    func(c *auth.TrustedHeadersConfig) { c.CloudflareAudience = "" },
		"http domain":    func(c *auth.TrustedHeadersConfig) { c.CloudflareTeamDomain = "http://corp.cloudflareaccess.com" },
		"domain path": func(c *auth.TrustedHeadersConfig) {
			c.CloudflareTeamDomain = "https://corp.cloudflareaccess.com/cdn-cgi"
		},
		"identity header": func(c *auth.TrustedHeadersConfig) { c.SubjectHeader = "Cf-Access-Authenticated-User-Email" },
	} {
		cfg := cloudflareConfig("https://corp.cloudflareaccess.com")
		mutate(cfg.TrustedHeaders)
		if _, err := auth.New(cfg, nil, slog.New(slog.DiscardHandler)); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
	cfg := cloudflareConfig("https://corp.cloudflareaccess.com")
	cfg.RoleBindings = []auth.RoleBinding{{Roles: []string{"viewer"}, Groups: []string{"staff"}}}
	if _, err := auth.New(cfg, nil, slog.New(slog.DiscardHandler)); err == nil {
		t.Error("groups binding without a groups header: expected an error")
	}
}

func TestCloudflareAccess_VerifiesTheSignedAssertion(t *testing.T) {
	t.Parallel()
	cf := newCloudflareAccess(t)
	m, err := auth.New(cloudflareConfig(cf.srv.URL+"/"), cf.srv.Client(), slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })
	var seen fasthttp.RequestHeader
	reached := 0
	h := m.Wrap(func(ctx *fasthttp.RequestCtx) {
		reached++
		ctx.Request.Header.CopyTo(&seen)
	})
	const peer = "173.245.48.10"
	forged := map[string]string{"Cf-Access-Authenticated-User-Email": "admin@corp.example"}

	// A forged email header from a Cloudflare address proves nothing.
	for _, p := range []string{"/api/plugins", "/workspace/dashboard"} {
		if c := fromPeer(h, peer, "GET", p, forged); c.Response.StatusCode() != 401 {
			t.Fatalf("forged email on %s: %d %s", p, c.Response.StatusCode(), c.Response.Body())
		}
	}
	other, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	for name, tok := range map[string]string{
		"garbage":       "not-a-jwt",
		"wrong key":     cf.sign(t, other, nil),
		"wrong aud":     cf.sign(t, cf.key, map[string]any{"aud": []string{"another-app"}}),
		"wrong issuer":  cf.sign(t, cf.key, map[string]any{"iss": "https://evil.cloudflareaccess.com"}),
		"expired":       cf.sign(t, cf.key, map[string]any{"exp": time.Now().Add(-time.Hour).Unix()}),
		"service token": cf.sign(t, cf.key, map[string]any{"sub": "", "email": ""}),
	} {
		hdr := map[string]string{"Cf-Access-Jwt-Assertion": tok, "Cf-Access-Authenticated-User-Email": "admin@corp.example"}
		if c := fromPeer(h, peer, "GET", "/api/plugins", hdr); c.Response.StatusCode() != 401 {
			t.Errorf("%s: %d %s", name, c.Response.StatusCode(), c.Response.Body())
		}
	}
	if reached != 0 {
		t.Fatalf("refused requests reached the upstream %d times", reached)
	}

	// A valid assertion names the user from its claims, whatever the email
	// header says, and neither header goes upstream.
	hdr := map[string]string{
		"Cf-Access-Jwt-Assertion":            cf.sign(t, cf.key, nil),
		"Cf-Access-Authenticated-User-Email": "someone-else@corp.example",
	}
	c := fromPeer(h, peer, "GET", "/api/plugins", hdr)
	if c.Response.StatusCode() != 200 || string(seen.Peek(auth.ActorEmailHeader)) != "admin@corp.example" || string(seen.Peek(auth.ActorRolesHeader)) != "admin" {
		t.Fatalf("valid assertion: %d %s actor %q", c.Response.StatusCode(), c.Response.Body(), seen.Peek(auth.ActorEmailHeader))
	}
	for _, name := range []string{"Cf-Access-Jwt-Assertion", "Cf-Access-Authenticated-User-Email"} {
		if v := seen.Peek(name); len(v) > 0 {
			t.Errorf("%s reached the upstream", name)
		}
	}

	// The trusted proxy check still applies.
	if c := fromPeer(h, "192.0.2.1", "GET", "/api/plugins", hdr); c.Response.StatusCode() != 403 || errCode(c) != "untrusted_proxy" {
		t.Fatalf("untrusted peer: %d", c.Response.StatusCode())
	}
}
