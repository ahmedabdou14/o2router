package auth

import (
	"slices"
	"testing"
	"time"

	"github.com/valyala/fasthttp"

	"github.com/ahmedabdou14/o2router/internal/adminrbac"
)

func TestReadSession_DropsRemovedRoles(t *testing.T) {
	t.Parallel()
	cc, err := newCookieCipher(testSecret)
	if err != nil {
		t.Fatal(err)
	}
	policy, err := adminrbac.NewPolicy(nil)
	if err != nil {
		t.Fatal(err)
	}
	m := &Middleware{cipher: cc, policy: policy}
	for _, tc := range []struct {
		roles, want []string
	}{
		{[]string{"viewer", "removed", "auditor"}, []string{"auditor", "viewer"}},
		{[]string{"removed"}, nil},
	} {
		sealed, err := cc.sealSession(sessionPayload{Subject: "u1", Roles: tc.roles, ExpiresAt: time.Now().Add(time.Hour)})
		if err != nil {
			t.Fatal(err)
		}
		var ctx fasthttp.RequestCtx
		ctx.Request.Header.SetCookie(httpCookieName, sealed)
		p, ok := m.readSession(&ctx)
		if !ok || !slices.Equal(p.Roles, tc.want) {
			t.Errorf("%v: got %v %v, want %v", tc.roles, p.Roles, ok, tc.want)
		}
	}
}

func TestCookieCipher_RejectsOtherPurposes(t *testing.T) {
	t.Parallel()
	cc, err := newCookieCipher(testSecret)
	if err != nil {
		t.Fatal(err)
	}
	oldCookie := func(purpose string, payload any) string {
		t.Helper()
		key, err := cookieAEAD(purpose, testSecret)
		if err != nil {
			t.Fatal(err)
		}
		token, err := sealWith(key, payload)
		if err != nil {
			t.Fatal(err)
		}
		return token
	}
	exp := time.Now().Add(time.Hour)
	session := oldCookie("inland:bff:session:", map[string]any{
		"sub": "u1", "role": "admin", "roles": []string{"admin"}, "exp": exp,
	})
	if cc.openSession(session, &sessionPayload{}) == nil {
		t.Fatal("opened a pre-rename session with the same cookie_secret")
	}
	flow := oldCookie("inland:bff:flow:", oidcFlowPayload{State: "s1", ExpiresAt: exp})
	if cc.openFlow(flow, &oidcFlowPayload{}) == nil {
		t.Fatal("resumed a pre-rename sign-in with the same cookie_secret")
	}
	current, err := cc.sealSession(sessionPayload{Subject: "u1", Roles: []string{"admin"}, ExpiresAt: exp})
	if err != nil {
		t.Fatal(err)
	}
	if cc.openFlow(current, &oidcFlowPayload{}) == nil {
		t.Fatal("session cookie opened as a flow cookie")
	}
}
