package dashboard_test

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/ahmedabdou14/o2router/dashboard"
	"github.com/ahmedabdou14/o2router/internal/egress"
)

func TestAuthorizeProxiesOnlyTheOptedInGET(t *testing.T) {
	t.Parallel()
	const location = "https://dashboard.example/oauth/consent?flow=mock#t=example"
	rec := &upstreamRecorder{fn: func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Set-Cookie", "upstream=mock")
		w.Header().Set("Location", location)
		w.WriteHeader(http.StatusFound)
	}}
	admin := httptest.NewServer(rec)
	defer admin.Close()
	cfg := dashboard.FileConfig{APIURL: admin.URL}
	off := start(t, cfg, egress.Options{})
	get(t, nil, off+"/oauth2/authorize", nil)
	cfg.MCPOAuthConsent = true
	on := start(t, cfg, egress.Options{})
	get(t, nil, on+"/oauth2/other", nil)
	send(t, nil, "POST", on+"/oauth2/authorize", nil)
	if rec.count() != 0 {
		t.Fatal("unexpected dashboard request forwarded")
	}
	const path = "/oauth2/authorize?state=a%2Bb%26c&client_id=registered"
	headers := map[string]string{
		"Authorization": "Bearer mock", "Cookie": "token=mock", "X-Bifrost-Setup-Token": "mock",
		"X-Bifrost-Temp-Token": "mock", "X-O2Router-Actor-Sub": "example", "X-Forwarded-Host": "example",
	}
	resp, _ := get(t, nil, on+path, headers)
	req := rec.last(t)
	if rec.count() != 1 || req.RequestURI != path || req.Method != http.MethodGet || resp.StatusCode != http.StatusFound ||
		resp.Header.Get("Location") != location || resp.Header.Get("Set-Cookie") != "" || resp.Header.Get("Cache-Control") != "no-store" {
		t.Fatal("authorize did not pass the native redirect and query unchanged")
	}
	for h := range headers {
		if req.Header.Get(h) != "" {
			t.Errorf("authorization endpoint received browser header %s", h)
		}
	}
}
