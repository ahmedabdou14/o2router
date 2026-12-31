package conformance_test

import (
	"crypto/sha256"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/framework/grant"

	"github.com/ahmedabdou14/o2router/gateway"
)

type transportFunc func(*http.Request) (*http.Response, error)

func (f transportFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func relayedProvider(keyID string, network map[string]any) map[string]any {
	return map[string]any{
		"keys":                   []map[string]any{{"id": keyID, "name": keyID, "value": "placeholder", "models": []string{"*"}, "weight": 1.0}},
		"network_config":         network,
		"custom_provider_config": map[string]any{"base_provider_type": "openai", "allowed_requests": map[string]any{"chat_completion": true}},
	}
}

// An embedder sends to an endpoint no provider lists, through Bifrost and directly.
func TestProviderRelayAttemptOptions(t *testing.T) {
	t.Parallel()
	var uri, auth string
	var body []byte
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		uri, auth, body = r.RequestURI, r.Header.Get("Authorization"), mustReadBody(t, r)
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Units", "3")
		_, _ = w.Write(openAIChatResponse("routed"))
	}))
	t.Cleanup(upstream.Close)
	gw := startCustomRelayGateway(t, map[string]any{
		"pool":    relayedProvider("pool", map[string]any{"base_url": "https://unrouted.invalid"}),
		"private": relayedProvider("private", map[string]any{"base_url": strings.Replace(upstream.URL, "http://", "https://", 1), "allow_private_network": true}),
		"public":  relayedProvider("public", map[string]any{"base_url": strings.Replace(upstream.URL, "http://", "https://", 1)}),
	}, gateway.WithProviderRelay(gateway.ProviderRelayConfig{Enabled: true, RequireAttempt: true}))

	text := "hi"
	ask := func(provider schemas.ModelProvider, opts gateway.RelayAttemptOptions) (*schemas.BifrostChatResponse, *schemas.BifrostError) {
		ctx := schemas.NewBifrostContext(t.Context(), schemas.NoDeadline)
		defer ctx.Cancel()
		ctx.SetGrant(grant.New())
		gateway.SetRelayAttemptOptions(ctx, opts)
		return gw.Server().Client.ChatCompletionRequest(ctx, &schemas.BifrostChatRequest{Provider: provider, Model: "m", Input: []schemas.ChatMessage{
			{Role: schemas.ChatMessageRoleUser, Content: &schemas.ChatMessageContent{ContentStr: &text}},
		}})
	}

	var digest [sha256.Size]byte
	var units string
	routed := gateway.RelayAttemptOptions{
		UpstreamURL: upstream.URL + "/deployments/a/chat?api-version=1", AllowPrivate: true, AllowHTTP: true,
		WrapTransport: func(next http.RoundTripper) http.RoundTripper {
			return transportFunc(func(r *http.Request) (*http.Response, error) {
				digest, _ = gateway.RelayBodyDigest(r.Context())
				r.Header.Set("Authorization", "Bearer real")
				resp, err := next.RoundTrip(r)
				if err == nil {
					units = resp.Header.Get("X-Units")
				}
				return resp, err
			})
		},
	}
	if response, failure := ask("pool", routed); failure != nil || response == nil {
		t.Fatalf("routed call: %+v", failure)
	}
	if uri != "/deployments/a/chat?api-version=1" || auth != "Bearer real" || units != "3" || digest != sha256.Sum256(body) {
		t.Fatalf("upstream saw %q auth %q, wrapper saw units %q digest %x", uri, auth, units, digest)
	}

	uri = ""
	for name, tc := range map[string]struct {
		opts   gateway.RelayAttemptOptions
		status int
	}{
		"without AllowPrivate": {gateway.RelayAttemptOptions{UpstreamURL: upstream.URL, AllowHTTP: true}, http.StatusForbidden},
		"invalid options":      {gateway.RelayAttemptOptions{MaxResponseBytes: -1}, http.StatusBadRequest},
	} {
		if _, failure := ask("pool", tc.opts); failure == nil || failure.StatusCode == nil || *failure.StatusCode != tc.status || uri != "" {
			t.Fatalf("%s: failure %+v, upstream saw %q", name, failure, uri)
		}
	}

	// The plain HTTP upstream fails the TLS handshake with 502, which proves the
	// address passed the egress policy that answers 403 for the other provider.
	for provider, status := range map[schemas.ModelProvider]int{"private": http.StatusBadGateway, "public": http.StatusForbidden} {
		if _, failure := ask(provider, gateway.RelayAttemptOptions{}); failure == nil || failure.StatusCode == nil || *failure.StatusCode != status {
			t.Fatalf("%s: failure %+v, want %d", provider, failure, status)
		}
	}

	client := &http.Client{Transport: gw.RelayRoundTripper("", gateway.RelayAttemptOptions{AllowPrivate: true, AllowHTTP: true})}
	resp, err := client.Post(upstream.URL+"/v1/classify", "application/json", strings.NewReader("{}"))
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	if uri != "/v1/classify" || string(body) != "{}" {
		t.Fatalf("direct call: upstream saw %q %q", uri, body)
	}

	off, err := gateway.New()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = off.Close() })
	client.Transport = off.RelayRoundTripper("", gateway.RelayAttemptOptions{AllowPrivate: true, AllowHTTP: true})
	if resp, err := client.Get(upstream.URL); err == nil {
		_ = resp.Body.Close()
		t.Fatal("a gateway without provider_relay sent a request")
	}
}
