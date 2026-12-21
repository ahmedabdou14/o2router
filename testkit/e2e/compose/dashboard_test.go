//go:build live_compose

package compose_test

import (
	"bytes"
	"encoding/json"
	"net"
	"net/http"
	"net/http/cookiejar"
	"testing"

	"github.com/oauth2-proxy/mockoidc"
	"github.com/stretchr/testify/require"
)

// mockoidc advertises Listener.Addr as the issuer. Use the same Compose DNS
// name for discovery, the browser redirect, and the signed issuer claim.
type (
	issuerListener struct{ net.Listener }
	issuerAddr     struct{ net.Addr }
)

func (l issuerListener) Addr() net.Addr { return issuerAddr{l.Listener.Addr()} }
func (issuerAddr) String() string       { return "fixture:9010" }

func TestDashboard(t *testing.T) {
	idp, err := mockoidc.NewServer(nil)
	require.NoError(t, err)
	idp.ClientID, idp.ClientSecret = "compose-test", "compose-test"
	idp.CodeChallengeMethodsSupported = []string{"S256"}
	require.NoError(t, idp.Start(issuerListener{listen(t, ":9010")}, nil))
	t.Cleanup(func() { _ = idp.Shutdown() })

	front := serve(t, "127.0.0.1:8443", proxy("ui:8082"), true)
	client := front.Client()
	client.Jar, err = cookiejar.New(nil)
	require.NoError(t, err)
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	login, _ := request(t, client, "GET", front.URL+"/login?goto=/workspace/dashboard", "", nil, 302)
	checkCookie(t, login.cookies, "__Host-o2router_oidc_flow")
	auth := login.location
	require.Equal(t, "S256", auth.Query().Get("code_challenge_method"))
	require.NotEmpty(t, auth.Query().Get("code_challenge"))
	grant, _ := request(t, client, "GET", auth.String(), "", nil, 302)
	callback, _ := request(t, client, "GET", grant.location.String(), "", nil, 302)
	checkCookie(t, callback.cookies, "__Host-o2router_session")
	require.Equal(t, "/workspace/dashboard", callback.location.Path)
	_, page := request(t, client, "GET", callback.location.String(), "", nil, 200)
	require.True(t, bytes.Contains(page, []byte("<title>O2 Router Compose</title>")), "dashboard did not serve its branded shell")
	_, me := request(t, client, "GET", front.URL+"/api/o2router/me", "", nil, 200)
	var identity struct{ Email, Role string }
	require.NoError(t, json.Unmarshal(me, &identity))
	require.Equal(t, "jane.doe@example.com", identity.Email)
	require.Equal(t, "admin", identity.Role)
	ticket := front.URL + "/api/session/ws-ticket"
	_, denied := request(t, client, "POST", ticket, "", map[string]string{"Sec-Fetch-Site": "cross-site"}, 403)
	require.Contains(t, string(denied), `"csrf_rejected"`)
	_, issued := request(t, client, "POST", ticket, "", map[string]string{"Sec-Fetch-Site": "same-origin"}, 200)
	var ws struct{ Ticket string }
	require.NoError(t, json.Unmarshal(issued, &ws))
	require.NotEmpty(t, ws.Ticket)
}

func checkCookie(t *testing.T, cookies []*http.Cookie, name string) {
	t.Helper()
	for _, c := range cookies {
		if c.Name == name {
			require.True(t, c.Value != "" && c.HttpOnly && c.Secure && c.Path == "/" && c.Domain == "" && c.SameSite == http.SameSiteLaxMode,
				"%s lacks the host-only Secure, HttpOnly, SameSite=Lax contract", name)
			return
		}
	}
	t.Fatalf("no %s cookie", name)
}

func TestProxy(t *testing.T) {
	serve(t, ":8091", proxy("mock:8090"), false)
	front := serve(t, "127.0.0.1:0", proxy("api:8080"), false)
	target := front.URL + "/v1/models"
	for _, tc := range []struct{ origin, allow string }{
		{"http://localhost:3000", "http://localhost:3000"}, {"http://localhost:3001", ""},
	} {
		r, _ := request(t, front.Client(), "GET", target, "", map[string]string{
			"Authorization": "Bearer sk-bf-e2e-test", "Origin": tc.origin,
		}, 200)
		require.Equal(t, tc.allow, r.Header.Get("Access-Control-Allow-Origin"))
		require.Empty(t, r.Header.Get("Access-Control-Allow-Credentials"))
	}
	dialer := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.IPv4(127, 0, 0, 2)}}
	tr := &http.Transport{DialContext: dialer.DialContext}
	t.Cleanup(tr.CloseIdleConnections)
	_, denied := request(t, &http.Client{Transport: tr}, "GET", target, "", map[string]string{"X-Forwarded-For": "127.0.0.1"}, 403)
	require.Contains(t, string(denied), `"address_not_allowed"`)
	_, absent := request(t, front.Client(), "GET", front.URL+"/api/providers", "", nil, 404)
	require.Contains(t, string(absent), `"route_not_found"`)
}
