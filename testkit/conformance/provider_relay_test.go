package conformance_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"io"
	"log/slog"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/maximhq/bifrost/core/network"
	"github.com/maximhq/bifrost/core/schemas"
	configstoreTables "github.com/maximhq/bifrost/framework/configstore/tables"
	"github.com/maximhq/bifrost/framework/grant"
	"github.com/maximhq/bifrost/framework/livestore"
	"github.com/valyala/fasthttp"

	"github.com/ahmedabdou14/o2router/gateway"
	"github.com/ahmedabdou14/o2router/internal/egress"
	"github.com/ahmedabdou14/o2router/internal/providerrelay"
	"github.com/ahmedabdou14/o2router/plugins/limits"
	"github.com/ahmedabdou14/o2router/plugins/usage"
	"github.com/ahmedabdou14/o2router/testkit"
)

var (
	_ schemas.LLMPlugin = (*relayTokenCapturePlugin)(nil)
	_ schemas.LLMPlugin = (*digestSetterPlugin)(nil)
)

type relayTokenCapturePlugin struct {
	tokens chan string
}

func (p *relayTokenCapturePlugin) GetName() string { return "test.relay_token_capture" }

func (p *relayTokenCapturePlugin) PreRequestHook(_ *schemas.BifrostContext, _ *schemas.BifrostRequest) error {
	return nil
}

func (p *relayTokenCapturePlugin) PreLLMHook(
	ctx *schemas.BifrostContext,
	req *schemas.BifrostRequest,
) (*schemas.BifrostRequest, *schemas.LLMPluginShortCircuit, error) {
	if extra, ok := ctx.Value(schemas.BifrostContextKeyExtraHeaders).(map[string][]string); ok {
		if vals := extra[providerrelay.HeaderToken]; len(vals) > 0 {
			select {
			case p.tokens <- vals[0]:
			default:
			}
		}
	}
	return req, nil, nil
}

func (p *relayTokenCapturePlugin) PostLLMHook(
	_ *schemas.BifrostContext,
	res *schemas.BifrostResponse,
	err *schemas.BifrostError,
) (*schemas.BifrostResponse, *schemas.BifrostError, error) {
	return res, err, nil
}

func (p *relayTokenCapturePlugin) Cleanup() error { return nil }

type digestSetterPlugin struct {
	mu     sync.Mutex
	digest string
}

func (p *digestSetterPlugin) set(d string) {
	p.mu.Lock()
	p.digest = d
	p.mu.Unlock()
}

func (p *digestSetterPlugin) GetName() string { return "test.digest_setter" }

func (p *digestSetterPlugin) PreRequestHook(_ *schemas.BifrostContext, _ *schemas.BifrostRequest) error {
	return nil
}

func (p *digestSetterPlugin) PreLLMHook(
	ctx *schemas.BifrostContext,
	req *schemas.BifrostRequest,
) (*schemas.BifrostRequest, *schemas.LLMPluginShortCircuit, error) {
	p.mu.Lock()
	d := p.digest
	p.mu.Unlock()
	if d != "" {
		gateway.SetExpectedBodySHA256(ctx, d)
	}
	return req, nil, nil
}

func (p *digestSetterPlugin) PostLLMHook(
	_ *schemas.BifrostContext,
	res *schemas.BifrostResponse,
	err *schemas.BifrostError,
) (*schemas.BifrostResponse, *schemas.BifrostError, error) {
	return res, err, nil
}

func (p *digestSetterPlugin) Cleanup() error { return nil }

func openAIChatResponse(content string) []byte {
	b, _ := json.Marshal(map[string]any{
		"id":      "chatcmpl-relay-test",
		"object":  "chat.completion",
		"created": 1700000000,
		"model":   "gpt-4o-mini",
		"choices": []map[string]any{
			{
				"index":         0,
				"message":       map[string]any{"role": "assistant", "content": content},
				"finish_reason": "stop",
			},
		},
		"usage": map[string]any{
			"prompt_tokens":     8,
			"completion_tokens": 4,
			"total_tokens":      12,
		},
	})
	return b
}

func openAISSEChunk(delta, finishReason string) string {
	choice := map[string]any{
		"index": 0,
		"delta": map[string]any{},
	}
	if delta != "" {
		choice["delta"] = map[string]any{"role": "assistant", "content": delta}
	}
	if finishReason != "" {
		choice["finish_reason"] = finishReason
	}
	b, _ := json.Marshal(map[string]any{
		"id":      "chatcmpl-stream-test",
		"object":  "chat.completion.chunk",
		"created": 1700000000,
		"model":   "gpt-4o-mini",
		"choices": []map[string]any{choice},
	})
	return "data: " + string(b) + "\n\n"
}

func startStockRelayGateway(t *testing.T, upstream http.Handler, opts ...gateway.Option) *gateway.Gateway {
	t.Helper()
	srv := httptest.NewServer(upstream)
	t.Cleanup(srv.Close)

	dir := t.TempDir()
	pricingPath := filepath.Join(dir, "pricing.json")
	if err := os.WriteFile(pricingPath, []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := map[string]any{
		"$schema":      "https://www.getbifrost.ai/schema",
		"config_store": map[string]any{"enabled": false},
		"logs_store":   map[string]any{"enabled": false},
		"plugins": []map[string]any{
			{"name": "telemetry", "enabled": false},
		},
		"client": map[string]any{
			"enable_logging":            false,
			"disable_content_logging":   true,
			"initial_pool_size":         8,
			"max_request_body_size_mb":  10,
			"enforce_governance_header": false,
			"enforce_auth_on_inference": false,
		},
		"framework": map[string]any{
			"pricing": map[string]any{
				"pricing_url":               "file://" + pricingPath,
				"model_parameters_url":      "file://" + pricingPath,
				"mcp_library_sync_interval": 0,
				"live_models_sync_interval": 0,
			},
		},
		"providers": map[string]any{
			"openai": map[string]any{
				"keys": []map[string]any{
					{"id": "k1", "name": "k1", "value": "sk-mock-test-key", "models": []string{"gpt-4o-mini"}, "weight": 1.0},
				},
				"network_config": map[string]any{
					"base_url":                           srv.URL,
					"allow_private_network":              true,
					"default_request_timeout_in_seconds": 10,
					"max_retries":                        0,
				},
			},
		},
	}
	if err := os.WriteFile(filepath.Join(dir, "config.json"), mustMarshalJSON(t, cfg), 0o600); err != nil {
		t.Fatal(err)
	}

	allOpts := append([]gateway.Option{
		gateway.WithAppDir(dir),
		gateway.WithLogger(slog.New(slog.DiscardHandler)),
	}, opts...)
	gw, err := gateway.New(allOpts...)
	if err != nil {
		t.Fatalf("gateway.New: %v", err)
	}
	t.Cleanup(func() { _ = gw.Close() })
	if err := gw.Bootstrap(t.Context()); err != nil {
		t.Fatalf("Bootstrap: %v", err)
	}
	// Unload Bifrost's built-in governance plugin in streaming tests: the pinned
	// upstream Bifrost dev revision spawns GovernancePlugin.postHookWorker before
	// core writes ExtraFields.RoutingInfo in streaming post-hooks.
	if err := gw.Server().RemovePlugin(t.Context(), "governance"); err != nil {
		t.Fatalf("RemovePlugin(governance): %v", err)
	}
	return gw
}

func doGatewayRequest(gw *gateway.Gateway, method, path string, headers map[string]string, body []byte) *fasthttp.Response {
	var ctx fasthttp.RequestCtx
	ctx.Init(&fasthttp.Request{}, &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 54321}, nil)
	ctx.Request.Header.SetMethod(method)
	ctx.Request.Header.SetHost("localhost:8080")
	ctx.Request.SetRequestURI(path)
	for k, v := range headers {
		ctx.Request.Header.Set(k, v)
	}
	if len(body) > 0 {
		ctx.Request.SetBody(bytes.Clone(body))
	}
	gw.Handler()(&ctx)
	var out fasthttp.Response
	ctx.Response.Header.CopyTo(&out.Header)
	out.SetBodyRaw(bytes.Clone(ctx.Response.Body()))
	return &out
}

func relayStatus(t *testing.T, gw *gateway.Gateway) providerrelay.Status {
	t.Helper()
	snap := gw.Status().Snapshot()
	raw, ok := snap["provider_relay"]
	if !ok {
		t.Fatalf("missing provider_relay in status snapshot: %v", snap)
	}
	b, err := json.Marshal(raw)
	if err != nil {
		t.Fatalf("marshal provider_relay status: %v", err)
	}
	var st providerrelay.Status
	if err := json.Unmarshal(b, &st); err != nil {
		t.Fatalf("unmarshal provider_relay status: %v", err)
	}
	return st
}

func TestProviderRelayDisabledLeavesStockBifrostUnchanged(t *testing.T) {
	t.Parallel()

	var seenAuth, seenRelayHeader atomic.Value
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if handleModelsList(w, r) {
			return
		}
		_, _ = io.Copy(io.Discard, r.Body)
		seenAuth.Store(r.Header.Get("Authorization"))
		seenRelayHeader.Store(r.Header.Get(providerrelay.HeaderToken))
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(openAIChatResponse("stock-ok"))
	})

	h := testkit.Start(t, upstream)

	if _, exists := h.Gateway.Status().Snapshot()["provider_relay"]; exists {
		t.Fatal("disabled mode must not register provider_relay status")
	}
	rec, ok := h.Gateway.Server().Config.LiveStore.Collections.Providers.Get("openai")
	if !ok || rec.Config.NetworkConfig == nil || rec.Config.NetworkConfig.BaseURL != h.Upstream.URL {
		t.Fatalf("stock provider BaseURL changed unexpectedly: %+v", rec)
	}

	resp := h.Do(fasthttp.MethodPost, "/v1/chat/completions", map[string]string{
		"Content-Type":                              "application/json",
		providerrelay.HeaderToken:                   "smuggled-token",
		"x-bf-eh-" + providerrelay.HeaderToken:      "smuggled-eh-token",
		"x-bf-eh-X-O2Router-Relay-Arbitrary-Header": "smuggled-extra",
	}, []byte(`{"model":"openai/gpt-4o-mini","messages":[{"role":"user","content":"hi"}]}`))
	if resp.StatusCode() != http.StatusOK || !strings.Contains(string(resp.Body()), "stock-ok") {
		t.Fatalf("stock response = (%d, %s), want 200 stock-ok", resp.StatusCode(), resp.Body())
	}
	if seenAuth.Load() != "Bearer sk-mock-test-key" {
		t.Fatalf("Authorization = %q, want Bearer sk-mock-test-key", seenAuth.Load())
	}
	if seenRelayHeader.Load() != "" {
		t.Fatalf("smuggled relay header reached upstream: %q", seenRelayHeader.Load())
	}
}

func TestProviderRelayUnaryCredentialInjectionAndZeroSecretLeakage(t *testing.T) {
	t.Parallel()

	const realSecret = "sk-send-boundary-real-secret-999"

	var chatHits atomic.Int32
	var seenAuth, seenRelayToken, seenProviderToken, seenDummy atomic.Value
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if handleModelsList(w, r) {
			return
		}
		chatHits.Add(1)
		_, _ = io.Copy(io.Discard, r.Body)
		seenAuth.Store(r.Header.Get("Authorization"))
		seenRelayToken.Store(r.Header.Get(providerrelay.HeaderToken))
		seenProviderToken.Store(r.Header.Get(providerrelay.HeaderProviderToken))
		seenDummy.Store(r.Header.Get("X-Dummy-Cred"))
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(openAIChatResponse("relayed-ok"))
	})
	srv := httptest.NewServer(upstream)
	t.Cleanup(srv.Close)

	logBuf := &syncLogBuffer{}
	log := slog.New(slog.NewJSONHandler(logBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))

	h := testkit.Start(t, upstream,
		gateway.WithLogger(log),
		gateway.WithProviderRelay(gateway.ProviderRelayConfig{
			Enabled:      true,
			AllowHTTP:    true,
			AllowPrivate: true,
			Providers: map[string]gateway.ProviderRelayTargetConfig{
				"openai": {
					UpstreamURL: srv.URL,
					Credential: &gateway.ProviderRelayCredentialConfig{
						Value:        realSecret,
						StripHeaders: []string{"X-Dummy-Cred"},
					},
				},
			},
		}),
	)

	resp := h.Do(fasthttp.MethodPost, "/v1/chat/completions", map[string]string{
		"Content-Type":                         "application/json",
		providerrelay.HeaderToken:              "forged-direct-token",
		"x-bf-eh-" + providerrelay.HeaderToken: "forged-eh-token",
		"x-bf-eh-X-Dummy-Cred":                 "dummy-value",
	}, []byte(`{"model":"openai/gpt-4o-mini","messages":[{"role":"user","content":"hello"}]}`))
	if resp.StatusCode() != http.StatusOK || !strings.Contains(string(resp.Body()), "relayed-ok") {
		t.Fatalf("relayed response = (%d, %s), want 200 relayed-ok", resp.StatusCode(), resp.Body())
	}

	if chatHits.Load() != 1 {
		t.Fatalf("chatHits = %d, want 1", chatHits.Load())
	}
	if seenAuth.Load() != "Bearer "+realSecret {
		t.Fatalf("upstream Authorization = %q, want Bearer <injected>", seenAuth.Load())
	}
	if seenRelayToken.Load() != "" || seenProviderToken.Load() != "" || seenDummy.Load() != "" {
		t.Fatalf("headers leaked upstream: relayToken=%q providerToken=%q dummy=%q",
			seenRelayToken.Load(), seenProviderToken.Load(), seenDummy.Load())
	}

	st := relayStatus(t, h.Gateway)
	if !st.Enabled || !st.Active || st.RequestsSent < 1 || st.DuplicatesBlocked != 0 || st.AuthRejected != 0 {
		t.Fatalf("unexpected provider_relay status: %+v", st)
	}
	statusBytes := mustMarshalJSON(t, h.Gateway.Status().Snapshot())
	assertNoSubstrings(t, "status JSON", string(statusBytes), realSecret, "sk-mock-test-key", "forged-direct-token")
	assertNoSubstrings(t, "gateway logs", logBuf.String(), realSecret, "sk-mock-test-key")
}

func TestProviderRelayBlocksDuplicateFastHTTPPOSTRetry(t *testing.T) {
	t.Parallel()

	var upstreamHits atomic.Int32
	var capturedAuth atomic.Value
	var capturedWireBody atomic.Value
	inFlight := make(chan struct{})
	releaseUpstream := make(chan struct{})

	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if handleModelsList(w, r) {
			return
		}
		b, _ := io.ReadAll(r.Body)
		if upstreamHits.Add(1) == 1 {
			capturedAuth.Store(r.Header.Get("Authorization"))
			capturedWireBody.Store(append([]byte(nil), b...))
			close(inFlight)
			<-releaseUpstream
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(openAIChatResponse("sent-once"))
	})

	capture := &relayTokenCapturePlugin{tokens: make(chan string, 4)}
	h := testkit.Start(t, upstream,
		gateway.WithProviderRelay(gateway.ProviderRelayConfig{
			Enabled:      true,
			AllowHTTP:    true,
			AllowPrivate: true,
		}),
		// Runs after o2router.provider_relay (math.MaxInt-1) to observe the minted attempt token.
		gateway.WithPlugin(capture, schemas.PluginPlacementPostBuiltin, math.MaxInt),
	)

	rec, ok := h.Gateway.Server().Config.LiveStore.Collections.Providers.Get("openai")
	if !ok || rec.Config.NetworkConfig == nil {
		t.Fatal("missing openai provider in LiveStore")
	}
	relayBaseURL := rec.Config.NetworkConfig.BaseURL

	respCh := make(chan *fasthttp.Response, 1)
	go func() {
		respCh <- h.Do(fasthttp.MethodPost, "/v1/chat/completions", map[string]string{
			"Content-Type": "application/json",
		}, []byte(`{"model":"openai/gpt-4o-mini","messages":[{"role":"user","content":"once"}]}`))
	}()

	var attemptToken string
	select {
	case attemptToken = <-capture.tokens:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for relay attempt token")
	}
	select {
	case <-inFlight:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for first request to reach upstream")
	}

	// Simulate a fasthttp dead-connection POST resend carrying the exact wire
	// payload, auth header, and attempt token.
	fc := &fasthttp.Client{}
	dupReq := fasthttp.AcquireRequest()
	dupResp := fasthttp.AcquireResponse()
	defer fasthttp.ReleaseRequest(dupReq)
	defer fasthttp.ReleaseResponse(dupResp)

	dupReq.Header.SetMethod(fasthttp.MethodPost)
	dupReq.SetRequestURI(relayBaseURL + "/v1/chat/completions")
	dupReq.Header.Set(providerrelay.HeaderToken, attemptToken)
	if auth, _ := capturedAuth.Load().(string); auth != "" {
		dupReq.Header.Set("Authorization", auth)
	}
	dupReq.Header.SetContentType("application/json")
	wireBody, _ := capturedWireBody.Load().([]byte)
	dupReq.SetBody(wireBody)

	if err := fc.Do(dupReq, dupResp); err != nil {
		t.Fatalf("duplicate fasthttp.Do: %v", err)
	}
	if dupResp.StatusCode() != http.StatusConflict || !strings.Contains(string(dupResp.Body()), "duplicate_attempt") {
		t.Fatalf("duplicate retry response = (%d, %s), want 409 duplicate_attempt", dupResp.StatusCode(), dupResp.Body())
	}
	if !strings.EqualFold(string(dupResp.Header.Peek("Connection")), "close") {
		t.Fatalf("duplicate Connection header = %q, want close", dupResp.Header.Peek("Connection"))
	}

	close(releaseUpstream)
	resp := <-respCh
	if resp.StatusCode() != http.StatusOK || !strings.Contains(string(resp.Body()), "sent-once") {
		t.Fatalf("primary response = (%d, %s), want 200 sent-once", resp.StatusCode(), resp.Body())
	}
	if got := upstreamHits.Load(); got != 1 {
		t.Fatalf("upstream received %d POSTs, want at most 1", got)
	}
	st := relayStatus(t, h.Gateway)
	if st.DuplicatesBlocked != 1 || st.AuthRejected != 0 {
		t.Fatalf("unexpected relay counters: %+v", st)
	}
}

func TestProviderRelaySSRFAndRedirectProtection(t *testing.T) {
	t.Parallel()

	t.Run("blocks loopback target by default", func(t *testing.T) {
		t.Parallel()
		var upstreamHits atomic.Int32
		upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if handleModelsList(w, r) {
				return
			}
			upstreamHits.Add(1)
			w.WriteHeader(http.StatusOK)
		})
		h := testkit.Start(t, upstream,
			gateway.WithProviderRelay(gateway.ProviderRelayConfig{Enabled: true}),
		)
		resp := h.Do(fasthttp.MethodPost, "/v1/chat/completions", map[string]string{
			"Content-Type": "application/json",
		}, []byte(`{"model":"openai/gpt-4o-mini","messages":[{"role":"user","content":"hi"}]}`))
		if resp.StatusCode() == http.StatusOK {
			t.Fatalf("expected SSRF block, got 200: %s", resp.Body())
		}
		if upstreamHits.Load() != 0 {
			t.Fatalf("upstream hit %d times, want 0", upstreamHits.Load())
		}
		if st := relayStatus(t, h.Gateway); st.SSRFBlocked < 1 {
			t.Fatalf("SSRFBlocked = %d, want >= 1", st.SSRFBlocked)
		}
	})

	t.Run("blocks cloud metadata even when allow_private is true", func(t *testing.T) {
		t.Parallel()
		const secret = "sk-never-sent-to-imds"
		logBuf := &syncLogBuffer{}
		h := testkit.Start(t, nil,
			gateway.WithLogger(slog.New(slog.NewJSONHandler(logBuf, nil))),
			gateway.WithProviderRelay(gateway.ProviderRelayConfig{
				Enabled:      true,
				AllowHTTP:    true,
				AllowPrivate: true,
				Providers: map[string]gateway.ProviderRelayTargetConfig{
					"openai": {
						UpstreamURL: "http://169.254.169.254",
						Credential:  &gateway.ProviderRelayCredentialConfig{Value: secret},
					},
				},
			}),
		)
		resp := h.Do(fasthttp.MethodPost, "/v1/chat/completions", map[string]string{
			"Content-Type": "application/json",
		}, []byte(`{"model":"openai/gpt-4o-mini","messages":[{"role":"user","content":"hi"}]}`))
		if resp.StatusCode() == http.StatusOK {
			t.Fatalf("expected IMDS SSRF block, got 200: %s", resp.Body())
		}
		if st := relayStatus(t, h.Gateway); st.SSRFBlocked < 1 {
			t.Fatalf("SSRFBlocked = %d, want >= 1", st.SSRFBlocked)
		}
		assertNoSubstrings(t, "IMDS response", string(resp.Body()), secret)
		assertNoSubstrings(t, "IMDS logs", logBuf.String(), secret)
	})

	t.Run("blocks disallowed 3xx redirect", func(t *testing.T) {
		t.Parallel()
		var destHits atomic.Int32
		dest := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			destHits.Add(1)
			w.WriteHeader(http.StatusOK)
		}))
		t.Cleanup(dest.Close)

		redirector := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if handleModelsList(w, r) {
				return
			}
			http.Redirect(w, r, dest.URL+"/v1/chat/completions", http.StatusTemporaryRedirect)
		})

		h := testkit.Start(t, redirector,
			gateway.WithProviderRelay(gateway.ProviderRelayConfig{
				Enabled:      true,
				AllowHTTP:    true,
				AllowPrivate: true,
				MaxRedirects: 0,
			}),
		)
		resp := h.Do(fasthttp.MethodPost, "/v1/chat/completions", map[string]string{
			"Content-Type": "application/json",
		}, []byte(`{"model":"openai/gpt-4o-mini","messages":[{"role":"user","content":"hi"}]}`))
		if resp.StatusCode() == http.StatusOK {
			t.Fatalf("expected redirect block, got 200: %s", resp.Body())
		}
		if destHits.Load() != 0 {
			t.Fatalf("redirect destination hit %d times, want 0", destHits.Load())
		}
		if st := relayStatus(t, h.Gateway); st.RedirectsBlocked != 1 {
			t.Fatalf("RedirectsBlocked = %d, want 1", st.RedirectsBlocked)
		}
	})

	t.Run("blocks absolute request_path_overrides SSRF bypass", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		pricingPath := filepath.Join(dir, "pricing.json")
		if err := os.WriteFile(pricingPath, []byte(`{}`), 0o600); err != nil {
			t.Fatal(err)
		}
		goodUpstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if handleModelsList(w, r) {
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(openAIChatResponse("good"))
		}))
		t.Cleanup(goodUpstream.Close)

		cfg := map[string]any{
			"$schema":      "https://www.getbifrost.ai/schema",
			"config_store": map[string]any{"enabled": false},
			"logs_store":   map[string]any{"enabled": false},
			"plugins": []map[string]any{
				{"name": "telemetry", "enabled": false},
			},
			"client": map[string]any{
				"enable_logging":            false,
				"disable_content_logging":   true,
				"initial_pool_size":         8,
				"max_request_body_size_mb":  10,
				"enforce_governance_header": false,
				"enforce_auth_on_inference": false,
			},
			"framework": map[string]any{
				"pricing": map[string]any{
					"pricing_url":               "file://" + pricingPath,
					"model_parameters_url":      "file://" + pricingPath,
					"mcp_library_sync_interval": 0,
					"live_models_sync_interval": 0,
				},
			},
			"providers": map[string]any{
				"custom-imds": map[string]any{
					"keys": []map[string]any{
						{"id": "k1", "name": "k1", "value": "sk-dummy", "models": []string{"gpt-4o-mini"}, "weight": 1.0},
					},
					"network_config": map[string]any{
						"base_url":                           goodUpstream.URL,
						"allow_private_network":              true,
						"default_request_timeout_in_seconds": 10,
					},
					"custom_provider_config": map[string]any{
						"base_provider_type": "openai",
						"request_path_overrides": map[string]string{
							"chat_completion": "http://169.254.169.254/latest/meta-data/",
						},
					},
				},
			},
		}
		if err := os.WriteFile(filepath.Join(dir, "config.json"), mustMarshalJSON(t, cfg), 0o600); err != nil {
			t.Fatal(err)
		}

		logs := &syncLogBuffer{}
		gw, err := gateway.New(
			gateway.WithAppDir(dir),
			gateway.WithLogger(slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug}))),
			gateway.WithProviderRelay(gateway.ProviderRelayConfig{
				Enabled:      true,
				AllowHTTP:    true,
				AllowPrivate: true,
			}),
		)
		if err != nil {
			t.Fatalf("gateway.New: %v", err)
		}
		t.Cleanup(func() { _ = gw.Close() })
		if err := gw.Bootstrap(t.Context()); err != nil {
			t.Fatalf("Bootstrap: %v", err)
		}

		resp := doGatewayRequest(gw, fasthttp.MethodPost, "/v1/chat/completions", map[string]string{
			"Content-Type": "application/json",
		}, []byte(`{"model":"custom-imds/gpt-4o-mini","messages":[{"role":"user","content":"hi"}]}`))

		if resp.StatusCode() == http.StatusOK {
			t.Fatalf("expected RequestPathOverrides SSRF block, got 200: %s", resp.Body())
		}
		if st := relayStatus(t, gw); st.SSRFBlocked < 1 {
			t.Fatalf("SSRFBlocked = %d, want >= 1 (resp=%d %s, logs=%s)", st.SSRFBlocked, resp.StatusCode(), resp.Body(), logs.String())
		}
	})
}

func TestProviderRelayExpectedBodySHA256(t *testing.T) {
	t.Parallel()

	var upstreamHits atomic.Int32
	var capturedBody atomic.Value
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if handleModelsList(w, r) {
			return
		}
		upstreamHits.Add(1)
		b := mustReadBody(t, r)
		capturedBody.Store(append([]byte(nil), b...))
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(openAIChatResponse("verified"))
	})

	setter := &digestSetterPlugin{}
	h := testkit.Start(t, upstream,
		gateway.WithProviderRelay(gateway.ProviderRelayConfig{
			Enabled:      true,
			AllowHTTP:    true,
			AllowPrivate: true,
		}),
		gateway.WithPlugin(setter, schemas.PluginPlacementPostBuiltin, -100),
	)

	reqBody := []byte(`{"model":"openai/gpt-4o-mini","messages":[{"role":"user","content":"verify-me"}]}`)

	// Mismatched digest is rejected before dialing upstream.
	setter.set(strings.Repeat("0", 64))
	badResp := h.Do(fasthttp.MethodPost, "/v1/chat/completions", map[string]string{
		"Content-Type": "application/json",
	}, reqBody)
	if badResp.StatusCode() == http.StatusOK {
		t.Fatalf("expected body digest mismatch error, got 200: %s", badResp.Body())
	}
	if upstreamHits.Load() != 0 {
		t.Fatalf("upstream hit %d times on digest mismatch, want 0", upstreamHits.Load())
	}
	if st := relayStatus(t, h.Gateway); st.DigestMismatches != 1 {
		t.Fatalf("DigestMismatches = %d, want 1", st.DigestMismatches)
	}

	// Warm-up without digest to obtain the exact Bifrost-serialized provider body.
	setter.set("")
	warmResp := h.Do(fasthttp.MethodPost, "/v1/chat/completions", map[string]string{
		"Content-Type": "application/json",
	}, reqBody)
	if warmResp.StatusCode() != http.StatusOK {
		t.Fatalf("warm-up failed: %d %s", warmResp.StatusCode(), warmResp.Body())
	}
	wireBody, _ := capturedBody.Load().([]byte)
	sum := sha256.Sum256(wireBody)

	// Matching digest succeeds.
	setter.set(hex.EncodeToString(sum[:]))
	okResp := h.Do(fasthttp.MethodPost, "/v1/chat/completions", map[string]string{
		"Content-Type": "application/json",
	}, reqBody)
	if okResp.StatusCode() != http.StatusOK || !strings.Contains(string(okResp.Body()), "verified") {
		t.Fatalf("matching digest response = (%d, %s), want 200 verified", okResp.StatusCode(), okResp.Body())
	}
	if upstreamHits.Load() != 2 {
		t.Fatalf("upstreamHits = %d, want 2", upstreamHits.Load())
	}
}

func TestProviderRelaySSEStreamingAndClientDisconnect(t *testing.T) {
	t.Run("incremental SSE chunks arrive before chunk 2 is emitted", func(t *testing.T) {
		releaseChunk2 := make(chan struct{})
		upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if handleModelsList(w, r) {
				return
			}
			_, _ = io.Copy(io.Discard, r.Body)
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			rc := http.NewResponseController(w)
			_, _ = io.WriteString(w, openAISSEChunk("hello", ""))
			_ = rc.Flush()
			<-releaseChunk2
			_, _ = io.WriteString(w, openAISSEChunk(" world", "stop"))
			_, _ = io.WriteString(w, "data: [DONE]\n\n")
			_ = rc.Flush()
		})

		gw := startStockRelayGateway(t, upstream,
			gateway.WithProviderRelay(gateway.ProviderRelayConfig{
				Enabled:      true,
				AllowHTTP:    true,
				AllowPrivate: true,
			}),
		)
		baseURL := startTCPGateway(t, gw)

		req, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, baseURL+"/v1/chat/completions",
			strings.NewReader(`{"model":"openai/gpt-4o-mini","stream":true,"messages":[{"role":"user","content":"hi"}]}`))
		req.Header.Set("Content-Type", "application/json")
		resp, err := (&http.Client{}).Do(req)
		if err != nil {
			t.Fatalf("Do stream: %v", err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			b, _ := io.ReadAll(resp.Body)
			t.Fatalf("stream status = %d (%s), want 200", resp.StatusCode, b)
		}

		reader := bufio.NewReader(resp.Body)
		gotFirst := make(chan string, 1)
		go func() {
			for {
				line, readErr := reader.ReadString('\n')
				if strings.Contains(line, "hello") {
					gotFirst <- line
					return
				}
				if readErr != nil {
					gotFirst <- ""
					return
				}
			}
		}()

		select {
		case line := <-gotFirst:
			if !strings.Contains(line, "hello") {
				t.Fatalf("did not receive first chunk incrementally, got %q", line)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("timed out waiting for incremental SSE chunk 1 before chunk 2")
		}

		close(releaseChunk2)
		rest, err := io.ReadAll(reader)
		if err != nil {
			t.Fatalf("ReadAll rest: %v", err)
		}
		if !strings.Contains(string(rest), "world") || !strings.Contains(string(rest), "[DONE]") {
			t.Fatalf("incomplete SSE stream tail: %s", rest)
		}
	})

	t.Run("client disconnect cancels upstream stream", func(t *testing.T) {
		upstreamStarted := make(chan struct{})
		upstreamCanceled := make(chan struct{})
		upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if handleModelsList(w, r) {
				return
			}
			_, _ = io.Copy(io.Discard, r.Body)
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			rc := http.NewResponseController(w)
			_, _ = io.WriteString(w, openAISSEChunk("first", ""))
			_ = rc.Flush()
			close(upstreamStarted)
			<-r.Context().Done()
			close(upstreamCanceled)
		})

		gw := startStockRelayGateway(t, upstream,
			gateway.WithProviderRelay(gateway.ProviderRelayConfig{
				Enabled:      true,
				AllowHTTP:    true,
				AllowPrivate: true,
			}),
		)
		baseURL := startTCPGateway(t, gw)

		ctx, cancel := context.WithCancel(t.Context())
		req, _ := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+"/v1/chat/completions",
			strings.NewReader(`{"model":"openai/gpt-4o-mini","stream":true,"messages":[{"role":"user","content":"cancel"}]}`))
		req.Header.Set("Content-Type", "application/json")
		resp, err := (&http.Client{}).Do(req)
		if err != nil {
			cancel()
			t.Fatalf("Do stream: %v", err)
		}
		if resp.StatusCode != http.StatusOK {
			b, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			cancel()
			t.Fatalf("stream status = %d (%s), want 200", resp.StatusCode, b)
		}
		select {
		case <-upstreamStarted:
		case <-time.After(3 * time.Second):
			_ = resp.Body.Close()
			cancel()
			t.Fatal("timed out waiting for upstream stream to start")
		}

		// Read until first chunk reaches client, then disconnect.
		reader := bufio.NewReader(resp.Body)
		for {
			line, readErr := reader.ReadString('\n')
			if strings.Contains(line, "first") || readErr != nil {
				break
			}
		}
		cancel()
		_ = resp.Body.Close()

		select {
		case <-upstreamCanceled:
		case <-time.After(3 * time.Second):
			t.Fatal("upstream stream was not canceled after client disconnect")
		}
	})
}

func TestProviderRelayFallbackChainAndSettlement(t *testing.T) {
	var primaryHits, backupHits atomic.Int32
	primary := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if handleModelsList(w, r) {
			return
		}
		_, _ = io.Copy(io.Discard, r.Body)
		primaryHits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = io.WriteString(w, `{"error":{"message":"primary down","type":"server_error"}}`)
	}))
	t.Cleanup(primary.Close)

	backup := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if handleModelsList(w, r) {
			return
		}
		_, _ = io.Copy(io.Discard, r.Body)
		backupHits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(openAIChatResponse("served-by-backup"))
	}))
	t.Cleanup(backup.Close)

	dir := t.TempDir()
	pricingPath := filepath.Join(dir, "pricing.json")
	if err := os.WriteFile(pricingPath, []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := map[string]any{
		"$schema":      "https://www.getbifrost.ai/schema",
		"config_store": map[string]any{"enabled": false},
		"logs_store":   map[string]any{"enabled": false},
		"plugins": []map[string]any{
			{"name": "telemetry", "enabled": false},
		},
		"client": map[string]any{
			"enable_logging":            false,
			"disable_content_logging":   true,
			"initial_pool_size":         8,
			"max_request_body_size_mb":  10,
			"enforce_governance_header": false,
			"enforce_auth_on_inference": false,
		},
		"framework": map[string]any{
			"pricing": map[string]any{
				"pricing_url":               "file://" + pricingPath,
				"model_parameters_url":      "file://" + pricingPath,
				"mcp_library_sync_interval": 0,
				"live_models_sync_interval": 0,
			},
		},
		"providers": map[string]any{
			"openai": map[string]any{
				"keys": []map[string]any{
					{"id": "k-primary", "name": "k-primary", "value": "sk-dummy-1", "models": []string{"gpt-4o-mini"}, "weight": 1.0},
				},
				"network_config": map[string]any{
					"base_url":                           primary.URL,
					"allow_private_network":              true,
					"default_request_timeout_in_seconds": 10,
				},
			},
			"backup": map[string]any{
				"keys": []map[string]any{
					{"id": "k-backup", "name": "k-backup", "value": "sk-dummy-2", "models": []string{"gpt-4o-mini"}, "weight": 1.0},
				},
				"network_config": map[string]any{
					"base_url":                           backup.URL,
					"allow_private_network":              true,
					"default_request_timeout_in_seconds": 10,
				},
				"custom_provider_config": map[string]any{
					"base_provider_type": "openai",
				},
			},
		},
	}
	if err := os.WriteFile(filepath.Join(dir, "config.json"), mustMarshalJSON(t, cfg), 0o600); err != nil {
		t.Fatal(err)
	}

	lim, err := limits.New(limits.Config{
		Enabled: true,
		Backend: "memory",
		Rules:   []limits.ScopeRule{{Scope: "global", MaxInFlight: 1}},
	}, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatalf("limits.New: %v", err)
	}
	sink := &captureSink{}
	usg, err := usage.NewWithSinks(t.Context(), usage.Config{
		Enabled:      true,
		FlushEvery:   10 * time.Millisecond,
		DrainTimeout: 2 * time.Second,
	}, []usage.NamedSink{{Name: "capture", Sink: sink}}, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatalf("usage.NewWithSinks: %v", err)
	}

	logs := &syncLogBuffer{}
	gw, err := gateway.New(
		gateway.WithAppDir(dir),
		gateway.WithLogger(slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug}))),
		gateway.WithPlugin(lim, schemas.PluginPlacementPostBuiltin, -500),
		gateway.WithPlugin(usg, schemas.PluginPlacementPostBuiltin, math.MaxInt),
		gateway.WithProviderRelay(gateway.ProviderRelayConfig{
			Enabled:      true,
			AllowHTTP:    true,
			AllowPrivate: true,
		}),
	)
	if err != nil {
		t.Fatalf("gateway.New: %v", err)
	}
	if err := gw.Bootstrap(t.Context()); err != nil {
		_ = gw.Close()
		t.Fatalf("Bootstrap: %v", err)
	}
	// Unload Bifrost's built-in governance plugin in fallback tests: the pinned
	// upstream Bifrost dev revision spawns GovernancePlugin.postHookWorker before
	// core calls SetFallbackRoutingInfo on the same response pointer.
	if err := gw.Server().RemovePlugin(t.Context(), "governance"); err != nil {
		_ = gw.Close()
		t.Fatalf("RemovePlugin(governance): %v", err)
	}

	resp := doGatewayRequest(gw, fasthttp.MethodPost, "/v1/chat/completions", map[string]string{
		"Content-Type": "application/json",
	}, bytes.TrimSpace([]byte(`{
		"model":"openai/gpt-4o-mini",
		"fallbacks":["backup/gpt-4o-mini"],
		"messages":[{"role":"user","content":"fallback"}]
	}`)))

	if resp.StatusCode() != http.StatusOK || !strings.Contains(string(resp.Body()), "served-by-backup") {
		_ = gw.Close()
		t.Fatalf("fallback response = (%d, %s), want 200 served-by-backup (logs=%s)", resp.StatusCode(), resp.Body(), logs.String())
	}
	if primaryHits.Load() != 1 || backupHits.Load() != 1 {
		_ = gw.Close()
		t.Fatalf("hits primary=%d backup=%d, want 1/1", primaryHits.Load(), backupHits.Load())
	}
	st := relayStatus(t, gw)
	if st.RequestsSent < 2 || st.DuplicatesBlocked != 0 || st.AuthRejected != 0 || st.ActiveAttempts != 0 {
		_ = gw.Close()
		t.Fatalf("unexpected relay status after fallback: %+v", st)
	}
	if lstat := lim.Status(); lstat["admitted_total"] != int64(1) || lstat["in_flight"] != int64(0) {
		_ = gw.Close()
		t.Fatalf("limits status after fallback = %+v, want admitted_total=1 in_flight=0", lstat)
	}

	if err := gw.Close(); err != nil {
		t.Fatalf("gw.Close: %v", err)
	}
	if after := relayStatus(t, gw); after.Active {
		t.Fatalf("relay still active after gw.Close: %+v", after)
	}
	events := sink.snapshot()
	if len(events) != 1 || events[0].Outcome != usage.OutcomeSuccess || events[0].InputTokens != 8 || events[0].OutputTokens != 4 {
		t.Fatalf("usage events after fallback = %+v, want 1 success event (8/4 tokens)", events)
	}
}

func startCustomRelayGateway(t *testing.T, providers map[string]any, opts ...gateway.Option) *gateway.Gateway {
	t.Helper()
	dir := t.TempDir()
	pricingPath := filepath.Join(dir, "pricing.json")
	if err := os.WriteFile(pricingPath, []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := map[string]any{
		"$schema":      "https://www.getbifrost.ai/schema",
		"config_store": map[string]any{"enabled": false},
		"logs_store":   map[string]any{"enabled": false},
		"plugins":      []map[string]any{{"name": "telemetry", "enabled": false}},
		"client": map[string]any{
			"enable_logging":            false,
			"disable_content_logging":   true,
			"initial_pool_size":         8,
			"max_request_body_size_mb":  10,
			"enforce_governance_header": false,
			"enforce_auth_on_inference": false,
		},
		"framework": map[string]any{
			"pricing": map[string]any{
				"pricing_url":               "file://" + pricingPath,
				"model_parameters_url":      "file://" + pricingPath,
				"mcp_library_sync_interval": 0,
				"live_models_sync_interval": 0,
			},
		},
		"providers": providers,
	}
	if err := os.WriteFile(filepath.Join(dir, "config.json"), mustMarshalJSON(t, cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	allOpts := append([]gateway.Option{
		gateway.WithAppDir(dir),
		gateway.WithLogger(slog.New(slog.DiscardHandler)),
	}, opts...)
	gw, err := gateway.New(allOpts...)
	if err != nil {
		t.Fatalf("gateway.New: %v", err)
	}
	t.Cleanup(func() { _ = gw.Close() })
	if err := gw.Bootstrap(t.Context()); err != nil {
		t.Fatalf("Bootstrap: %v", err)
	}
	return gw
}

func TestProviderRelayKeyFailoverWithinSingleAttempt(t *testing.T) {
	t.Parallel()

	var chatPosts atomic.Int32
	var seenAuths []string
	var mu sync.Mutex
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if handleModelsList(w, r) {
			return
		}
		_, _ = io.Copy(io.Discard, r.Body)
		chatPosts.Add(1)
		auth := r.Header.Get("Authorization")
		mu.Lock()
		seenAuths = append(seenAuths, auth)
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		if auth == "Bearer sk-revoked-key" {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = io.WriteString(w, `{"error":{"message":"invalid api key","type":"invalid_request_error","code":"invalid_api_key"}}`)
			return
		}
		_, _ = w.Write(openAIChatResponse("failover-ok"))
	}))
	t.Cleanup(upstream.Close)

	gw := startCustomRelayGateway(t, map[string]any{
		"openai": map[string]any{
			"keys": []map[string]any{
				{"id": "k-dead", "name": "k-dead", "value": "sk-revoked-key", "models": []string{"gpt-4o-mini"}, "weight": 100.0},
				{"id": "k-good", "name": "k-good", "value": "sk-good-key", "models": []string{"gpt-4o-mini"}, "weight": 1.0},
			},
			"network_config": map[string]any{
				"base_url":                           upstream.URL,
				"allow_private_network":              true,
				"default_request_timeout_in_seconds": 10,
				"max_retries":                        0,
			},
		},
	}, gateway.WithProviderRelay(gateway.ProviderRelayConfig{
		Enabled:      true,
		AllowHTTP:    true,
		AllowPrivate: true,
	}))

	// Run a few times so weighted selection exercises the revoked key -> good key failover path.
	sawFailover := false
	for range 5 {
		before := chatPosts.Load()
		resp := doGatewayRequest(gw, fasthttp.MethodPost, "/v1/chat/completions", map[string]string{
			"Content-Type": "application/json",
		}, []byte(`{"model":"openai/gpt-4o-mini","messages":[{"role":"user","content":"hi"}]}`))
		if resp.StatusCode() != http.StatusOK || !strings.Contains(string(resp.Body()), "failover-ok") {
			t.Fatalf("key failover response = (%d, %s), want 200 failover-ok", resp.StatusCode(), resp.Body())
		}
		if chatPosts.Load()-before >= 2 {
			sawFailover = true
			break
		}
	}
	if !sawFailover {
		t.Fatalf("expected at least one request to fail over from revoked key to good key, seenAuths=%v", seenAuths)
	}
	st := relayStatus(t, gw)
	if st.DuplicatesBlocked != 0 || st.AuthRejected != 0 {
		t.Fatalf("unexpected relay counters after key failover: %+v", st)
	}
}

func TestProviderRelayModelDiscoveryAndMultiKeyListModels(t *testing.T) {
	t.Parallel()

	var discoveryHits atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/models") {
			discoveryHits.Add(1)
			modelID := "model-key-a"
			if r.Header.Get("Authorization") == "Bearer sk-key-b" {
				modelID = "model-key-b"
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"object":"list","data":[{"id":"`+modelID+`","object":"model"}]}`)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	t.Cleanup(upstream.Close)

	gw := startCustomRelayGateway(t, map[string]any{
		"openai": map[string]any{
			"keys": []map[string]any{
				{"id": "ka", "name": "ka", "value": "sk-key-a", "models": []string{"*"}, "weight": 1.0},
				{"id": "kb", "name": "kb", "value": "sk-key-b", "models": []string{"*"}, "weight": 1.0},
			},
			"network_config": map[string]any{
				"base_url":                           upstream.URL,
				"allow_private_network":              true,
				"default_request_timeout_in_seconds": 10,
			},
		},
	}, gateway.WithProviderRelay(gateway.ProviderRelayConfig{
		Enabled:      true,
		AllowHTTP:    true,
		AllowPrivate: true,
	}))

	// Explicit GET /v1/models queries both keys in one attempt.
	resp := doGatewayRequest(gw, fasthttp.MethodGet, "/v1/models", nil, nil)
	if resp.StatusCode() != http.StatusOK {
		t.Fatalf("GET /v1/models = (%d, %s), want 200", resp.StatusCode(), resp.Body())
	}
	body := string(resp.Body())
	if !strings.Contains(body, "model-key-a") || !strings.Contains(body, "model-key-b") {
		t.Fatalf("expected models from both keys in GET /v1/models response, got: %s", body)
	}
	if discoveryHits.Load() < 2 {
		t.Fatalf("discoveryHits = %d, want >= 2", discoveryHits.Load())
	}
	st := relayStatus(t, gw)
	if st.AuthRejected != 0 || st.DuplicatesBlocked != 0 {
		t.Fatalf("unexpected relay counters after discovery/models: %+v", st)
	}
}

func TestProviderRelayInlineBatchMultiStepCreate(t *testing.T) {
	t.Parallel()

	var filesHits, batchesHits atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if handleModelsList(w, r) {
			return
		}
		_, _ = io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/files":
			filesHits.Add(1)
			_, _ = io.WriteString(w, `{"id":"file-inline-1","object":"file","bytes":42,"created_at":1700000000,"filename":"batch_requests.jsonl","purpose":"batch","status":"processed"}`)
		case "/v1/batches":
			batchesHits.Add(1)
			_, _ = io.WriteString(w, `{"id":"batch-1","object":"batch","endpoint":"/v1/chat/completions","input_file_id":"file-inline-1","completion_window":"24h","status":"validating","created_at":1700000000}`)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(upstream.Close)

	gw := startCustomRelayGateway(t, map[string]any{
		"openai": map[string]any{
			"keys": []map[string]any{
				{"id": "k1", "name": "k1", "value": "sk-batch-key", "models": []string{"gpt-4o-mini"}, "weight": 1.0, "use_for_batch_api": true},
			},
			"network_config": map[string]any{
				"base_url":                           upstream.URL,
				"allow_private_network":              true,
				"default_request_timeout_in_seconds": 10,
			},
		},
	}, gateway.WithProviderRelay(gateway.ProviderRelayConfig{
		Enabled:      true,
		AllowHTTP:    true,
		AllowPrivate: true,
	}))

	bctx := schemas.NewBifrostContext(t.Context(), schemas.NoDeadline)
	bctx.SetGrant(grant.New())
	batchResp, bifrostErr := gw.Server().Client.BatchCreateRequest(bctx, &schemas.BifrostBatchCreateRequest{
		Provider:         schemas.OpenAI,
		Endpoint:         schemas.BatchEndpointChatCompletions,
		CompletionWindow: "24h",
		Requests: []schemas.BatchRequestItem{
			{
				CustomID: "req-1",
				Body: map[string]any{
					"model":    "gpt-4o-mini",
					"messages": []map[string]any{{"role": "user", "content": "batch hello"}},
				},
			},
		},
	})
	if bifrostErr != nil {
		t.Fatalf("BatchCreateRequest error: %+v", bifrostErr.Error)
	}
	if batchResp == nil || batchResp.ID != "batch-1" {
		t.Fatalf("unexpected batch response: %+v", batchResp)
	}
	if filesHits.Load() != 1 || batchesHits.Load() != 1 {
		t.Fatalf("filesHits=%d batchesHits=%d, want 1/1", filesHits.Load(), batchesHits.Load())
	}
	st := relayStatus(t, gw)
	if st.DuplicatesBlocked != 0 || st.AuthRejected != 0 {
		t.Fatalf("unexpected relay counters after inline batch: %+v", st)
	}
}

func TestProviderRelayGeminiUploadPathPreservation(t *testing.T) {
	t.Parallel()

	var uploadPath atomic.Value
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/models") {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"models":[{"name":"models/gemini-2.5-flash"}]}`)
			return
		}
		_, _ = io.Copy(io.Discard, r.Body)
		uploadPath.Store(r.URL.Path)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"file":{"name":"files/upload-1","displayName":"sample.txt","sizeBytes":"5","state":"ACTIVE"}}`)
	}))
	t.Cleanup(upstream.Close)

	gw := startCustomRelayGateway(t, map[string]any{
		"gemini": map[string]any{
			"keys": []map[string]any{
				{"id": "gk1", "name": "gk1", "value": "sk-gemini-key", "models": []string{"gemini-2.5-flash"}, "weight": 1.0, "use_for_batch_api": true},
			},
			"network_config": map[string]any{
				"base_url":                           upstream.URL + "/v1beta",
				"allow_private_network":              true,
				"default_request_timeout_in_seconds": 10,
			},
		},
	}, gateway.WithProviderRelay(gateway.ProviderRelayConfig{
		Enabled:      true,
		AllowHTTP:    true,
		AllowPrivate: true,
	}))

	rec, ok := gw.Server().Config.LiveStore.Collections.Providers.Get("gemini")
	if !ok || rec.Config.NetworkConfig == nil || !strings.HasSuffix(rec.Config.NetworkConfig.BaseURL, "/r/gemini/v1beta") {
		t.Fatalf("expected gemini relay BaseURL to preserve /v1beta, got %+v", rec)
	}

	bctx := schemas.NewBifrostContext(t.Context(), schemas.NoDeadline)
	bctx.SetGrant(grant.New())
	uploadResp, bifrostErr := gw.Server().Client.FileUploadRequest(bctx, &schemas.BifrostFileUploadRequest{
		Provider: schemas.Gemini,
		File:     []byte("hello"),
		Filename: "sample.txt",
		Purpose:  schemas.FilePurposeBatch,
	})
	if bifrostErr != nil {
		t.Fatalf("Gemini FileUploadRequest error: %+v", bifrostErr.Error)
	}
	if uploadResp == nil || uploadResp.ID != "files/upload-1" {
		t.Fatalf("unexpected uploadResp: %+v", uploadResp)
	}
	if got := uploadPath.Load(); got != "/upload/v1beta/files" {
		t.Fatalf("upstream upload path = %q, want /upload/v1beta/files", got)
	}
	if st := relayStatus(t, gw); st.AuthRejected != 0 {
		t.Fatalf("AuthRejected = %d, want 0", st.AuthRejected)
	}
}

func TestProviderRelayPerProviderCACertPEM(t *testing.T) {
	t.Parallel()

	tlsUpstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if handleModelsList(w, r) {
			return
		}
		_, _ = io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(openAIChatResponse("tls-ca-ok"))
	}))
	t.Cleanup(tlsUpstream.Close)

	certPEM := string(pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE",
		Bytes: tlsUpstream.Certificate().Raw,
	}))

	gw := startCustomRelayGateway(t, map[string]any{
		"openai": map[string]any{
			"keys": []map[string]any{
				{"id": "k1", "name": "k1", "value": "sk-tls-key", "models": []string{"gpt-4o-mini"}, "weight": 1.0},
			},
			"network_config": map[string]any{
				"base_url":                           tlsUpstream.URL,
				"allow_private_network":              true,
				"default_request_timeout_in_seconds": 10,
				"ca_cert_pem":                        certPEM,
			},
		},
	}, gateway.WithProviderRelay(gateway.ProviderRelayConfig{
		Enabled:      true,
		AllowHTTP:    false, // real HTTPS upstream validated by provider ca_cert_pem
		AllowPrivate: true,
	}))

	resp := doGatewayRequest(gw, fasthttp.MethodPost, "/v1/chat/completions", map[string]string{
		"Content-Type": "application/json",
	}, []byte(`{"model":"openai/gpt-4o-mini","messages":[{"role":"user","content":"tls"}]}`))
	if resp.StatusCode() != http.StatusOK || !strings.Contains(string(resp.Body()), "tls-ca-ok") {
		t.Fatalf("HTTPS provider CA response = (%d, %s), want 200 tls-ca-ok", resp.StatusCode(), resp.Body())
	}
	if st := relayStatus(t, gw); st.AuthRejected != 0 {
		t.Fatalf("AuthRejected = %d, want 0", st.AuthRejected)
	}
}

type nxdomainResolver struct{}

func (nxdomainResolver) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
}

func TestProviderRelayDNSFailureReturnsNon403AndZeroSSRFBlocked(t *testing.T) {
	t.Parallel()

	gw := startCustomRelayGateway(t, map[string]any{
		"openai": map[string]any{
			"keys": []map[string]any{
				{"id": "k1", "name": "k1", "value": "sk-dns-key", "models": []string{"gpt-4o-mini"}, "weight": 1.0},
			},
			"network_config": map[string]any{
				"base_url":                           "https://nonexistent.invalid",
				"default_request_timeout_in_seconds": 10,
			},
		},
	},
		gateway.WithEgress(egress.Options{Resolver: nxdomainResolver{}}),
		gateway.WithProviderRelay(gateway.ProviderRelayConfig{
			Enabled: true,
		}),
	)

	resp := doGatewayRequest(gw, fasthttp.MethodPost, "/v1/chat/completions", map[string]string{
		"Content-Type": "application/json",
	}, []byte(`{"model":"openai/gpt-4o-mini","messages":[{"role":"user","content":"dns"}]}`))
	if resp.StatusCode() == http.StatusOK || resp.StatusCode() == http.StatusForbidden {
		t.Fatalf("DNS failure response = (%d, %s), want non-200 non-403", resp.StatusCode(), resp.Body())
	}
	st := relayStatus(t, gw)
	if st.SSRFBlocked != 0 || st.AuthRejected != 0 {
		t.Fatalf("DNS failure should not trip SSRFBlocked or AuthRejected: %+v", st)
	}
}

func TestProviderRelaySQLiteRefreshAndKeylessProviderTokenStability(t *testing.T) {
	t.Parallel()

	var modelsHits, chatHits atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/models") {
			modelsHits.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"object":"list","data":[{"id":"gpt-4o-mini","object":"model"}]}`)
			return
		}
		_, _ = io.Copy(io.Discard, r.Body)
		chatHits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(openAIChatResponse("sqlite-refresh-ok"))
	}))
	t.Cleanup(upstream.Close)

	dir := t.TempDir()
	pricingPath := filepath.Join(dir, "pricing.json")
	if err := os.WriteFile(pricingPath, []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := map[string]any{
		"$schema":      "https://www.getbifrost.ai/schema",
		"config_store": map[string]any{"enabled": true, "type": "sqlite", "config": map[string]any{"path": filepath.Join(dir, "config.db")}},
		"logs_store":   map[string]any{"enabled": false},
		"plugins":      []map[string]any{{"name": "telemetry", "enabled": false}},
		"client": map[string]any{
			"enable_logging":            false,
			"disable_content_logging":   true,
			"initial_pool_size":         8,
			"max_request_body_size_mb":  10,
			"enforce_governance_header": false,
			"enforce_auth_on_inference": false,
		},
		"framework": map[string]any{
			"pricing": map[string]any{
				"pricing_url":               "file://" + pricingPath,
				"model_parameters_url":      "file://" + pricingPath,
				"mcp_library_sync_interval": 0,
				"live_models_sync_interval": 0,
			},
		},
		"providers": map[string]any{
			"openai": map[string]any{
				"keys": []map[string]any{
					{"id": "k1", "name": "k1", "value": "sk-sqlite-1", "models": []string{"gpt-4o-mini"}, "weight": 1.0},
				},
				"network_config": map[string]any{
					"base_url":                           upstream.URL,
					"allow_private_network":              true,
					"default_request_timeout_in_seconds": 10,
				},
			},
			"keyless-custom": map[string]any{
				"keys": []map[string]any{},
				"network_config": map[string]any{
					"base_url":                           upstream.URL,
					"allow_private_network":              true,
					"default_request_timeout_in_seconds": 10,
				},
				"custom_provider_config": map[string]any{
					"base_provider_type": "openai",
					"is_key_less":        true,
				},
			},
		},
	}
	if err := os.WriteFile(filepath.Join(dir, "config.json"), mustMarshalJSON(t, cfg), 0o600); err != nil {
		t.Fatal(err)
	}

	gw, err := gateway.New(
		gateway.WithAppDir(dir),
		gateway.WithLogger(slog.New(slog.DiscardHandler)),
		gateway.WithProviderRelay(gateway.ProviderRelayConfig{
			Enabled:      true,
			AllowHTTP:    true,
			AllowPrivate: true,
		}),
	)
	if err != nil {
		t.Fatalf("gateway.New: %v", err)
	}
	t.Cleanup(func() { _ = gw.Close() })
	if err := gw.Bootstrap(t.Context()); err != nil {
		t.Fatalf("Bootstrap: %v", err)
	}

	// Simulate a dashboard edit + livestore provider refresh (which previously
	// rotated the provider token while leaving the core client on the old one).
	provCfg, err := gw.Server().Config.ConfigStore.GetProviderConfig(t.Context(), schemas.OpenAI)
	if err != nil || provCfg == nil {
		t.Fatalf("GetProviderConfig(openai): %v", err)
	}
	provCfg.NetworkConfig.DefaultRequestTimeoutInSeconds = 12
	if err := gw.Server().Config.UpdateProviderConfig(t.Context(), schemas.OpenAI, *provCfg); err != nil {
		t.Fatalf("UpdateProviderConfig: %v", err)
	}
	if _, err := gw.Server().ReloadProvider(t.Context(), schemas.OpenAI, false); err != nil {
		t.Fatalf("ReloadProvider(openai): %v", err)
	}

	// Internal pipeline-skipping calls on both edited openai and keyless-custom
	// must keep authenticating with zero AuthRejected.
	for _, prov := range []schemas.ModelProvider{schemas.OpenAI, "keyless-custom"} {
		bctx := schemas.NewBifrostContext(t.Context(), schemas.NoDeadline)
		bctx.SetValue(schemas.BifrostContextKeySkipPluginPipeline, true)
		bctx.SetGrant(grant.New())
		if _, bErr := gw.Server().Client.ListModelsRequest(bctx, &schemas.BifrostListModelsRequest{Provider: prov}); bErr != nil {
			t.Fatalf("internal ListModelsRequest(%s) error: %+v", prov, bErr.Error)
		}
	}

	resp := doGatewayRequest(gw, fasthttp.MethodPost, "/v1/chat/completions", map[string]string{
		"Content-Type": "application/json",
	}, []byte(`{"model":"openai/gpt-4o-mini","messages":[{"role":"user","content":"after refresh"}]}`))
	if resp.StatusCode() != http.StatusOK || !strings.Contains(string(resp.Body()), "sqlite-refresh-ok") {
		t.Fatalf("chat after refresh = (%d, %s), want 200", resp.StatusCode(), resp.Body())
	}

	st := relayStatus(t, gw)
	if st.AuthRejected != 0 {
		t.Fatalf("AuthRejected = %d, want 0 (status=%+v)", st.AuthRejected, st)
	}
	if modelsHits.Load() < 2 || chatHits.Load() != 1 {
		t.Fatalf("modelsHits=%d chatHits=%d, want >=2 and 1", modelsHits.Load(), chatHits.Load())
	}
}

func TestProviderRelayRejectsGeminiVideoDownloadWithoutTokenLeak(t *testing.T) {
	t.Parallel()

	var secondHostHits atomic.Int32
	secondHost := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		secondHostHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(secondHost.Close)

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/models") {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"models":[{"name":"models/veo-3.0-generate-preview"}]}`)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"name":"operations/vid-1","done":true,"response":{"generateVideoResponse":{"generatedSamples":[{"video":{"uri":"`+secondHost.URL+`/video.mp4"}}]}}}`)
	}))
	t.Cleanup(upstream.Close)

	gw := startCustomRelayGateway(t, map[string]any{
		"gemini": map[string]any{
			"keys": []map[string]any{
				{"id": "gk1", "name": "gk1", "value": "sk-gemini-video-key", "models": []string{"veo-3.0-generate-preview"}, "weight": 1.0},
			},
			"network_config": map[string]any{
				"base_url":                           upstream.URL + "/v1beta",
				"allow_private_network":              true,
				"default_request_timeout_in_seconds": 10,
			},
		},
	}, gateway.WithProviderRelay(gateway.ProviderRelayConfig{
		Enabled:      true,
		AllowHTTP:    true,
		AllowPrivate: true,
	}))

	bctx := schemas.NewBifrostContext(t.Context(), schemas.NoDeadline)
	bctx.SetGrant(grant.New())
	_, bErr := gw.Server().Client.VideoDownloadRequest(bctx, &schemas.BifrostVideoDownloadRequest{
		Provider: schemas.Gemini,
		ID:       "operations/vid-1",
	})
	if bErr == nil || bErr.StatusCode == nil || *bErr.StatusCode != http.StatusNotImplemented {
		t.Fatalf("Gemini VideoDownloadRequest = %+v, want 501 video_download_unsupported", bErr)
	}
	if secondHostHits.Load() != 0 {
		t.Fatalf("secondHostHits = %d, want 0 (must not leak relay tokens to response-supplied video URL)", secondHostHits.Load())
	}
}

func startSQLiteRelayGateway(
	t *testing.T,
	providers map[string]any,
	relayCfg gateway.ProviderRelayConfig,
) *gateway.Gateway {
	t.Helper()
	dir := t.TempDir()
	pricingPath := filepath.Join(dir, "pricing.json")
	if err := os.WriteFile(pricingPath, []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := map[string]any{
		"$schema":    "https://www.getbifrost.ai/schema",
		"logs_store": map[string]any{"enabled": false},
		"config_store": map[string]any{
			"enabled": true,
			"type":    "sqlite",
			"config":  map[string]any{"path": filepath.Join(dir, "config.db")},
		},
		"plugins": []map[string]any{{"name": "telemetry", "enabled": false}},
		"client": map[string]any{
			"enable_logging":            false,
			"disable_content_logging":   true,
			"initial_pool_size":         4,
			"enforce_governance_header": false,
			"enforce_auth_on_inference": false,
		},
		"framework": map[string]any{
			"pricing": map[string]any{
				"pricing_url":               "file://" + pricingPath,
				"model_parameters_url":      "file://" + pricingPath,
				"mcp_library_sync_interval": 0,
				"live_models_sync_interval": 0,
			},
		},
		"providers": providers,
	}
	if err := os.WriteFile(filepath.Join(dir, "config.json"), mustMarshalJSON(t, cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	gw, err := gateway.New(
		gateway.WithAppDir(dir),
		gateway.WithLogger(slog.New(slog.DiscardHandler)),
		gateway.WithProviderRelay(relayCfg),
	)
	if err != nil {
		t.Fatalf("gateway.New: %v", err)
	}
	t.Cleanup(func() { _ = gw.Close() })
	if err := gw.Bootstrap(t.Context()); err != nil {
		t.Fatalf("Bootstrap: %v", err)
	}
	return gw
}

func TestProviderRelaySQLiteLiveStoreRefreshPreservesState(t *testing.T) {
	t.Parallel()

	tlsUpstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/models") {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"object":"list","data":[{"id":"gpt-4o-mini","object":"model"}]}`)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"id":"cmpl-tls","object":"chat.completion","model":"gpt-4o-mini","choices":[{"index":0,"message":{"role":"assistant","content":"tls-ok"},"finish_reason":"stop"}],"usage":{"prompt_tokens":1,"completion_tokens":1,"total_tokens":2}}`)
	}))
	t.Cleanup(tlsUpstream.Close)
	caPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: tlsUpstream.Certificate().Raw}))

	var gwPathHits, overrideHits atomic.Int32
	httpUpstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/models") {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"object":"list","data":[{"id":"gpt-4o-mini","object":"model"}]}`)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/gw/") {
			gwPathHits.Add(1)
		}
		if r.URL.Path == "/special/chat" {
			overrideHits.Add(1)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"id":"cmpl-http","object":"chat.completion","model":"gpt-4o-mini","choices":[{"index":0,"message":{"role":"assistant","content":"http-ok"},"finish_reason":"stop"}],"usage":{"prompt_tokens":1,"completion_tokens":1,"total_tokens":2}}`)
	}))
	t.Cleanup(httpUpstream.Close)

	t.Run("relay-all refreshes preserve CA, path edits, overrides, skipped state, and WIF", func(t *testing.T) {
		t.Parallel()

		gw := startSQLiteRelayGateway(t, map[string]any{
			"tls-prov": map[string]any{
				"keys": []map[string]any{{"id": "k-tls", "name": "k-tls", "value": "sk-tls", "models": []string{"gpt-4o-mini"}, "weight": 1.0}},
				"network_config": map[string]any{
					"base_url":                           tlsUpstream.URL,
					"ca_cert_pem":                        caPEM,
					"allow_private_network":              true,
					"default_request_timeout_in_seconds": 10,
				},
				"custom_provider_config": map[string]any{"base_provider_type": "openai"},
			},
			"edit-prov": map[string]any{
				"keys": []map[string]any{{"id": "k-edit", "name": "k-edit", "value": "sk-edit", "models": []string{"gpt-4o-mini"}, "weight": 1.0}},
				"network_config": map[string]any{
					"base_url":                           httpUpstream.URL,
					"allow_private_network":              true,
					"default_request_timeout_in_seconds": 10,
				},
				"custom_provider_config": map[string]any{"base_provider_type": "openai"},
			},
			"wif-skipped": map[string]any{
				"keys": []map[string]any{{
					"id": "k-wif", "name": "k-wif", "value": "", "models": []string{"claude-sonnet-4-5"}, "weight": 1.0,
					"anthropic_key_config": map[string]any{
						"workload_identity": map[string]any{
							"federation_rule_id": "rule-1",
							"organization_id":    "org-1",
							"service_account_id": "sa-1",
							"identity_source":    map[string]any{"type": "env", "env_name": "TEST_OIDC_TOKEN"},
						},
					},
				}},
				"network_config": map[string]any{
					"base_url":                           httpUpstream.URL,
					"insecure_skip_verify":               true,
					"allow_private_network":              true,
					"default_request_timeout_in_seconds": 10,
				},
				"custom_provider_config": map[string]any{"base_provider_type": "anthropic"},
			},
		}, gateway.ProviderRelayConfig{
			Enabled:      true,
			AllowHTTP:    true,
			AllowPrivate: true,
		})

		// 1. No-op LiveStore.Refresh on tls-prov must preserve ca_cert_pem (not drop to 502).
		if err := gw.Server().Config.LiveStore.Refresh(t.Context(), []livestore.Ref{{Kind: livestore.KindProvider, ID: "tls-prov"}}); err != nil {
			t.Fatalf("no-op Refresh(tls-prov): %v", err)
		}
		resp := doGatewayRequest(gw, fasthttp.MethodPost, "/v1/chat/completions", map[string]string{
			"Content-Type": "application/json",
		}, []byte(`{"model":"tls-prov/gpt-4o-mini","messages":[{"role":"user","content":"tls"}]}`))
		if resp.StatusCode() != http.StatusOK || !strings.Contains(string(resp.Body()), "tls-ok") {
			t.Fatalf("tls-prov after no-op refresh = (%d, %s), want 200 tls-ok", resp.StatusCode(), resp.Body())
		}

		// 2. BaseURL path change (X -> X/gw) through UpdateProviderConfig + ReloadProvider.
		editCfg, err := gw.Server().Config.ConfigStore.GetProviderConfig(t.Context(), "edit-prov")
		if err != nil || editCfg == nil {
			t.Fatalf("GetProviderConfig(edit-prov): %v", err)
		}
		editCfg.NetworkConfig.BaseURL = httpUpstream.URL + "/gw"
		if err := gw.Server().Config.UpdateProviderConfig(t.Context(), "edit-prov", *editCfg); err != nil {
			t.Fatalf("UpdateProviderConfig(path change): %v", err)
		}
		if _, err := gw.Server().ReloadProvider(t.Context(), "edit-prov", false); err != nil {
			t.Fatalf("ReloadProvider(path change): %v", err)
		}
		resp = doGatewayRequest(gw, fasthttp.MethodPost, "/v1/chat/completions", map[string]string{
			"Content-Type": "application/json",
		}, []byte(`{"model":"edit-prov/gpt-4o-mini","messages":[{"role":"user","content":"gw"}]}`))
		if resp.StatusCode() != http.StatusOK || gwPathHits.Load() < 1 {
			t.Fatalf("edit-prov after path change = (%d, %s) gwPathHits=%d, want 200 and >=1", resp.StatusCode(), resp.Body(), gwPathHits.Load())
		}

		// 3. Adding an absolute RequestPathOverrides entry at runtime must work (not 404).
		editCfg.CustomProviderConfig.RequestPathOverrides = map[schemas.RequestType]string{
			schemas.ChatCompletionRequest: httpUpstream.URL + "/special/chat",
		}
		if err := gw.Server().Config.UpdateProviderConfig(t.Context(), "edit-prov", *editCfg); err != nil {
			t.Fatalf("UpdateProviderConfig(override): %v", err)
		}
		if _, err := gw.Server().ReloadProvider(t.Context(), "edit-prov", false); err != nil {
			t.Fatalf("ReloadProvider(override): %v", err)
		}
		resp = doGatewayRequest(gw, fasthttp.MethodPost, "/v1/chat/completions", map[string]string{
			"Content-Type": "application/json",
		}, []byte(`{"model":"edit-prov/gpt-4o-mini","messages":[{"role":"user","content":"override"}]}`))
		if resp.StatusCode() != http.StatusOK || overrideHits.Load() < 1 {
			t.Fatalf("edit-prov after override = (%d, %s) overrideHits=%d, want 200 and >=1", resp.StatusCode(), resp.Body(), overrideHits.Load())
		}

		// 4. Compatible -> incompatible -> compatible in relay-all mode keeps status accurate.
		editCfg.ProxyConfig = &schemas.ProxyConfig{Type: schemas.HTTPProxy, URL: schemas.NewSecretVar("http://127.0.0.1:1")}
		if err := gw.Server().Config.UpdateProviderConfig(t.Context(), "edit-prov", *editCfg); err != nil {
			t.Fatalf("UpdateProviderConfig(incompatible): %v", err)
		}
		if _, err := gw.Server().ReloadProvider(t.Context(), "edit-prov", false); err != nil {
			t.Fatalf("ReloadProvider(incompatible): %v", err)
		}
		st := relayStatus(t, gw)
		if slices.Contains(st.Providers, "edit-prov") || !slices.Contains(st.SkippedProviders, "edit-prov") {
			t.Fatalf("status after becoming incompatible = %+v, want edit-prov only in SkippedProviders", st)
		}

		editCfg.ProxyConfig = &schemas.ProxyConfig{Type: schemas.NoProxy}
		if err := gw.Server().Config.UpdateProviderConfig(t.Context(), "edit-prov", *editCfg); err != nil {
			t.Fatalf("UpdateProviderConfig(re-compatible): %v", err)
		}
		if _, err := gw.Server().ReloadProvider(t.Context(), "edit-prov", false); err != nil {
			t.Fatalf("ReloadProvider(re-compatible): %v", err)
		}
		st = relayStatus(t, gw)
		if !slices.Contains(st.Providers, "edit-prov") || slices.Contains(st.SkippedProviders, "edit-prov") {
			t.Fatalf("status after becoming compatible = %+v, want edit-prov only in Providers", st)
		}
		resp = doGatewayRequest(gw, fasthttp.MethodPost, "/v1/chat/completions", map[string]string{
			"Content-Type": "application/json",
		}, []byte(`{"model":"edit-prov/gpt-4o-mini","messages":[{"role":"user","content":"back"}]}`))
		if resp.StatusCode() != http.StatusOK {
			t.Fatalf("edit-prov after becoming compatible = (%d, %s), want 200", resp.StatusCode(), resp.Body())
		}

		// 5. Boot-skipped provider carrying Anthropic WIF key becomes compatible:
		// Providers.Subscribe must refresh wifProviders so PreLLMHook returns 501.
		wifCfg, err := gw.Server().Config.ConfigStore.GetProviderConfig(t.Context(), "wif-skipped")
		if err != nil || wifCfg == nil {
			t.Fatalf("GetProviderConfig(wif-skipped): %v", err)
		}
		wifCfg.NetworkConfig.InsecureSkipVerify = false
		if err := gw.Server().Config.UpdateProviderConfig(t.Context(), "wif-skipped", *wifCfg); err != nil {
			t.Fatalf("UpdateProviderConfig(wif-skipped): %v", err)
		}
		if _, err := gw.Server().ReloadProvider(t.Context(), "wif-skipped", false); err != nil {
			t.Fatalf("ReloadProvider(wif-skipped): %v", err)
		}
		resp = doGatewayRequest(gw, fasthttp.MethodPost, "/v1/chat/completions", map[string]string{
			"Content-Type": "application/json",
		}, []byte(`{"model":"wif-skipped/claude-sonnet-4-5","messages":[{"role":"user","content":"wif"}]}`))
		if resp.StatusCode() != http.StatusNotImplemented || !strings.Contains(string(resp.Body()), "workload_identity_unsupported") {
			t.Fatalf("wif-skipped after becoming compatible = (%d, %s), want 501 workload_identity_unsupported", resp.StatusCode(), resp.Body())
		}
	})

	t.Run("explicit provider gaining insecure_skip_verify fails closed after refresh", func(t *testing.T) {
		t.Parallel()

		gw := startSQLiteRelayGateway(t, map[string]any{
			"openai": map[string]any{
				"keys": []map[string]any{{"id": "k1", "name": "k1", "value": "sk-1", "models": []string{"gpt-4o-mini"}, "weight": 1.0}},
				"network_config": map[string]any{
					"base_url":                           httpUpstream.URL,
					"allow_private_network":              true,
					"default_request_timeout_in_seconds": 10,
				},
			},
		}, gateway.ProviderRelayConfig{
			Enabled:      true,
			AllowHTTP:    true,
			AllowPrivate: true,
			Providers: map[string]gateway.ProviderRelayTargetConfig{
				"openai": {UpstreamURL: httpUpstream.URL},
			},
		})

		provCfg, err := gw.Server().Config.ConfigStore.GetProviderConfig(t.Context(), schemas.OpenAI)
		if err != nil || provCfg == nil {
			t.Fatalf("GetProviderConfig(openai): %v", err)
		}
		provCfg.NetworkConfig.InsecureSkipVerify = true
		if err := gw.Server().Config.UpdateProviderConfig(t.Context(), schemas.OpenAI, *provCfg); err != nil {
			t.Fatalf("UpdateProviderConfig(insecure_skip_verify): %v", err)
		}
		if _, err := gw.Server().ReloadProvider(t.Context(), schemas.OpenAI, false); err != nil {
			t.Fatalf("ReloadProvider(insecure_skip_verify): %v", err)
		}
		if slices.Contains(relayStatus(t, gw).Providers, "openai") {
			t.Fatal("openai must be removed from relay after gaining insecure_skip_verify")
		}
		resp := doGatewayRequest(gw, fasthttp.MethodPost, "/v1/chat/completions", map[string]string{
			"Content-Type": "application/json",
		}, []byte(`{"model":"openai/gpt-4o-mini","messages":[{"role":"user","content":"blocked"}]}`))
		if resp.StatusCode() == http.StatusOK {
			t.Fatalf("explicit provider with insecure_skip_verify returned 200, must fail closed: %s", resp.Body())
		}
	})
}

func TestProviderRelayRuntimeGlobalProxyBlocksRelayedWithoutBypassingNonRelayed(t *testing.T) {
	t.Parallel()

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/models") {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"object":"list","data":[{"id":"gpt-4o-mini","object":"model"}]}`)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"id":"cmpl-gp","object":"chat.completion","model":"gpt-4o-mini","choices":[{"index":0,"message":{"role":"assistant","content":"gp-ok"},"finish_reason":"stop"}],"usage":{"prompt_tokens":1,"completion_tokens":1,"total_tokens":2}}`)
	}))
	t.Cleanup(upstream.Close)

	var proxyHits atomic.Int32
	var proxySawRelayToken atomic.Bool
	httpProxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proxyHits.Add(1)
		for k := range r.Header {
			if providerrelay.HasRelayHeaderPrefix(k) {
				proxySawRelayToken.Store(true)
			}
		}
		w.WriteHeader(http.StatusBadGateway)
		_, _ = io.WriteString(w, `{"error":{"message":"proxy-reached"}}`)
	}))
	t.Cleanup(httpProxy.Close)

	gw := startSQLiteRelayGateway(t, map[string]any{
		"openai": map[string]any{
			"keys": []map[string]any{{"id": "k1", "name": "k1", "value": "sk-relayed", "models": []string{"gpt-4o-mini"}, "weight": 1.0}},
			"network_config": map[string]any{
				"base_url":                           upstream.URL,
				"allow_private_network":              true,
				"default_request_timeout_in_seconds": 10,
			},
		},
		"nonrelayed": map[string]any{
			"keys": []map[string]any{{"id": "k2", "name": "k2", "value": "sk-direct", "models": []string{"m1"}, "weight": 1.0}},
			"network_config": map[string]any{
				"base_url":                           "http://nonrelayed.example.invalid",
				"allow_private_network":              true,
				"default_request_timeout_in_seconds": 5,
			},
			"custom_provider_config": map[string]any{"base_provider_type": "openai"},
		},
	}, gateway.ProviderRelayConfig{
		Enabled:      true,
		AllowHTTP:    true,
		AllowPrivate: true,
		Providers: map[string]gateway.ProviderRelayTargetConfig{
			"openai": {},
		},
	})

	// Enable global inference proxy at runtime via ConfigStore + LiveStore refresh.
	if err := gw.Server().Config.ConfigStore.UpdateProxyConfig(t.Context(), &configstoreTables.GlobalProxyConfig{
		Enabled:            true,
		Type:               network.GlobalProxyTypeHTTP,
		URL:                httpProxy.URL,
		EnableForInference: true,
	}); err != nil {
		t.Fatalf("UpdateProxyConfig: %v", err)
	}
	if err := gw.Server().Config.RefreshGlobalProxySettings(t.Context()); err != nil {
		t.Fatalf("RefreshGlobalProxySettings: %v", err)
	}
	if err := gw.Server().Config.RebuildProxyInheritingProviders(); err != nil {
		t.Fatalf("RebuildProxyInheritingProviders: %v", err)
	}

	// 1. Relayed provider user call MUST fail closed with 503 (never cleared by livestore release).
	resp := doGatewayRequest(gw, fasthttp.MethodPost, "/v1/chat/completions", map[string]string{
		"Content-Type": "application/json",
	}, []byte(`{"model":"openai/gpt-4o-mini","messages":[{"role":"user","content":"blocked"}]}`))
	if resp.StatusCode() != http.StatusServiceUnavailable {
		t.Fatalf("relayed openai with global inference proxy = (%d, %s), want 503", resp.StatusCode(), resp.Body())
	}

	// 2. Relayed provider internal pipeline-skipping call must bypass proxy via 127.0.0.1 NoProxy.
	bctx := schemas.NewBifrostContext(t.Context(), schemas.NoDeadline)
	bctx.SetValue(schemas.BifrostContextKeySkipPluginPipeline, true)
	bctx.SetGrant(grant.New())
	if _, bErr := gw.Server().Client.ListModelsRequest(bctx, &schemas.BifrostListModelsRequest{Provider: schemas.OpenAI}); bErr != nil {
		t.Fatalf("internal ListModelsRequest(openai) with global proxy error: %+v", bErr.Error)
	}
	if proxyHits.Load() != 0 || proxySawRelayToken.Load() {
		t.Fatalf("relayed traffic must not touch global proxy: hits=%d sawToken=%v", proxyHits.Load(), proxySawRelayToken.Load())
	}

	// 3. Non-relayed provider MUST still traverse the global inference proxy.
	respNonRelayed := doGatewayRequest(gw, fasthttp.MethodPost, "/v1/chat/completions", map[string]string{
		"Content-Type": "application/json",
	}, []byte(`{"model":"nonrelayed/m1","messages":[{"role":"user","content":"via proxy"}]}`))
	if proxyHits.Load() < 1 {
		t.Fatalf("non-relayed provider bypassed global inference proxy: hits=%d resp=(%d, %s)", proxyHits.Load(), respNonRelayed.StatusCode(), respNonRelayed.Body())
	}
	if proxySawRelayToken.Load() {
		t.Fatal("global proxy saw relay token header")
	}

	// 4. Removing the global proxy row via livestore clears the 503 gate and restores 200.
	if err := gw.Server().Config.LiveStore.Refresh(t.Context(), []livestore.Ref{{Kind: livestore.KindProxySettings, ID: livestore.SettingsID, Remove: true}}); err != nil {
		t.Fatalf("LiveStore.Refresh(remove proxy): %v", err)
	}
	resp = doGatewayRequest(gw, fasthttp.MethodPost, "/v1/chat/completions", map[string]string{
		"Content-Type": "application/json",
	}, []byte(`{"model":"openai/gpt-4o-mini","messages":[{"role":"user","content":"restored"}]}`))
	if resp.StatusCode() != http.StatusOK || !strings.Contains(string(resp.Body()), "gp-ok") {
		t.Fatalf("relayed openai after proxy removal = (%d, %s), want 200 gp-ok", resp.StatusCode(), resp.Body())
	}
}

func TestProviderRelayAdminProviderCRUDAndAuditSanitization(t *testing.T) {
	t.Parallel()

	var seenOperatorHeader atomic.Value
	var sawRelayHeader atomic.Bool
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/models") {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"object":"list","data":[{"id":"gpt-4o-mini","object":"model"}]}`)
			return
		}
		seenOperatorHeader.Store(r.Header.Get("X-Operator-Secret"))
		for k := range r.Header {
			if providerrelay.HasRelayHeaderPrefix(k) {
				sawRelayHeader.Store(true)
			}
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"id":"cmpl-admin","object":"chat.completion","model":"gpt-4o-mini","choices":[{"index":0,"message":{"role":"assistant","content":"admin-ok"},"finish_reason":"stop"}],"usage":{"prompt_tokens":1,"completion_tokens":1,"total_tokens":2}}`)
	}))
	t.Cleanup(upstream.Close)

	dir := t.TempDir()
	pricingPath := filepath.Join(dir, "pricing.json")
	if err := os.WriteFile(pricingPath, []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}
	const setupToken = "relay-admin-setup-token-123"
	cfg := map[string]any{
		"$schema":     "https://www.getbifrost.ai/schema",
		"setup_token": setupToken,
		"logs_store":  map[string]any{"enabled": false},
		"config_store": map[string]any{
			"enabled": true,
			"type":    "sqlite",
			"config":  map[string]any{"path": filepath.Join(dir, "config.db")},
		},
		"plugins": []map[string]any{{"name": "telemetry", "enabled": false}},
		"client": map[string]any{
			"enable_logging":            false,
			"disable_content_logging":   true,
			"initial_pool_size":         4,
			"enforce_governance_header": false,
			"enforce_auth_on_inference": false,
		},
		"framework": map[string]any{
			"pricing": map[string]any{
				"pricing_url":               "file://" + pricingPath,
				"model_parameters_url":      "file://" + pricingPath,
				"mcp_library_sync_interval": 0,
				"live_models_sync_interval": 0,
			},
		},
		"providers": map[string]any{
			"openai": map[string]any{
				"keys": []map[string]any{
					{"id": "k1", "name": "k1", "value": "sk-1", "models": []string{"gpt-4o-mini"}, "weight": 1.0},
				},
				"network_config": map[string]any{
					"base_url":                           upstream.URL,
					"max_retries":                        3,
					"allow_private_network":              true,
					"default_request_timeout_in_seconds": 10,
					"extra_headers": map[string]any{
						"X-Operator-Secret": "super-secret-val",
					},
				},
			},
		},
	}
	if err := os.WriteFile(filepath.Join(dir, "config.json"), mustMarshalJSON(t, cfg), 0o600); err != nil {
		t.Fatal(err)
	}

	// Serve AdminHandler over a real TCP fasthttp.Server with StreamRequestBody
	// enabled, matching Bifrost's production server configuration.
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen admin tcp: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	var auditMu sync.Mutex
	var auditEntries []gateway.AuditEntry
	gw, err := gateway.New(
		gateway.WithAppDir(dir),
		gateway.WithLogger(slog.New(slog.DiscardHandler)),
		gateway.WithAdminAPI(gateway.AdminAPIConfig{Enabled: true, Listen: ln.Addr().String()}),
		gateway.WithAuditSink(gateway.AuditSinkFunc(func(_ context.Context, entry gateway.AuditEntry) error {
			auditMu.Lock()
			auditEntries = append(auditEntries, entry)
			auditMu.Unlock()
			return nil
		})),
		gateway.WithProviderRelay(gateway.ProviderRelayConfig{
			Enabled:      true,
			AllowHTTP:    true,
			AllowPrivate: true,
		}),
	)
	if err != nil {
		t.Fatalf("gateway.New: %v", err)
	}
	t.Cleanup(func() { _ = gw.Close() })
	if err := gw.Bootstrap(t.Context()); err != nil {
		t.Fatalf("Bootstrap: %v", err)
	}

	adminSrv := &fasthttp.Server{
		Handler:           gw.AdminHandler(),
		StreamRequestBody: true,
	}
	go func() { _ = adminSrv.Serve(ln) }()
	t.Cleanup(func() { _ = adminSrv.Shutdown() })
	adminBase := "http://" + ln.Addr().String()
	httpClient := &http.Client{Timeout: 5 * time.Second}

	doAdmin := func(method, path string, authed bool, body []byte) (int, []byte) {
		t.Helper()
		var rdr io.Reader
		if body != nil {
			rdr = bytes.NewReader(body)
		}
		req, err := http.NewRequestWithContext(t.Context(), method, adminBase+path, rdr)
		if err != nil {
			t.Fatalf("NewRequest(%s %s): %v", method, path, err)
		}
		req.Header.Set("Content-Type", "application/json")
		if authed {
			req.Header.Set("X-Bifrost-Setup-Token", setupToken)
		}
		resp, err := httpClient.Do(req)
		if err != nil {
			t.Fatalf("Do(%s %s): %v", method, path, err)
		}
		defer func() { _ = resp.Body.Close() }()
		raw, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatalf("ReadAll(%s %s): %v", method, path, err)
		}
		return resp.StatusCode, raw
	}

	liveOpenAI, ok := gw.Server().Config.LiveStore.Collections.Providers.Get("openai")
	if !ok || liveOpenAI.Config.NetworkConfig == nil {
		t.Fatal("expected openai in LiveStore")
	}
	liveRelayURL := liveOpenAI.Config.NetworkConfig.BaseURL
	if !strings.Contains(liveRelayURL, "/r/openai") {
		t.Fatalf("live BaseURL = %q, expected loopback relay URL", liveRelayURL)
	}
	relayHostPrefix, _, _ := strings.Cut(liveRelayURL, "/r/")

	assertNoRelayLeak := func(label string, raw []byte) {
		t.Helper()
		s := string(raw)
		if strings.Contains(s, relayHostPrefix) {
			t.Fatalf("%s leaked relay loopback URL %q: %s", label, relayHostPrefix, s)
		}
		if strings.Contains(strings.ToLower(s), "x-o2router-relay-") {
			t.Fatalf("%s leaked X-O2Router-Relay-* header: %s", label, s)
		}
	}

	// 1. GET /api/providers/openai returns the clean stored config.
	status, getBody := doAdmin(http.MethodGet, "/api/providers/openai", true, nil)
	if status != http.StatusOK {
		t.Fatalf("GET /api/providers/openai = %d (%s), want 200", status, getBody)
	}
	assertNoRelayLeak("GET /api/providers/openai", getBody)

	// 2. First PUT /api/providers/openai changing max_retries 3 -> 2 returns a
	// clean response (matching GET) and records a clean audit After snapshot.
	var putPayload map[string]any
	if err := json.Unmarshal(getBody, &putPayload); err != nil {
		t.Fatalf("unmarshal GET: %v", err)
	}
	putPayload["network_config"].(map[string]any)["max_retries"] = 2
	status, put1Body := doAdmin(http.MethodPut, "/api/providers/openai", true, mustMarshalJSON(t, putPayload))
	if status != http.StatusOK {
		t.Fatalf("PUT #1 /api/providers/openai = %d (%s), want 200", status, put1Body)
	}
	assertNoRelayLeak("PUT #1 /api/providers/openai", put1Body)
	var put1Doc map[string]any
	if err := json.Unmarshal(put1Body, &put1Doc); err != nil {
		t.Fatalf("unmarshal PUT #1: %v", err)
	}
	nc1 := put1Doc["network_config"].(map[string]any)
	if nc1["base_url"] != upstream.URL || nc1["max_retries"] != float64(2) {
		t.Fatalf("PUT #1 network_config = %+v, want base_url=%q max_retries=2", nc1, upstream.URL)
	}
	if put1Doc["proxy_config"] != nil {
		t.Fatalf("PUT #1 proxy_config = %+v, want nil", put1Doc["proxy_config"])
	}

	// 3. Second PUT sending back the EXACT PUT #1 response body (dashboard
	// providerSlice.ts flow) must succeed and preserve SQLite secrets & base_url.
	status, put2Body := doAdmin(http.MethodPut, "/api/providers/openai", true, put1Body)
	if status != http.StatusOK {
		t.Fatalf("PUT #2 /api/providers/openai = %d (%s), want 200", status, put2Body)
	}
	assertNoRelayLeak("PUT #2 /api/providers/openai", put2Body)

	stored, err := gw.Server().Config.ConfigStore.GetProviderConfig(t.Context(), schemas.OpenAI)
	if err != nil || stored == nil || stored.NetworkConfig == nil {
		t.Fatalf("GetProviderConfig(openai) after PUT #2: (%+v, %v)", stored, err)
	}
	if stored.NetworkConfig.BaseURL != upstream.URL || stored.NetworkConfig.MaxRetries != 2 {
		t.Fatalf("stored openai = (%q, max_retries=%d), want (%q, 2)", stored.NetworkConfig.BaseURL, stored.NetworkConfig.MaxRetries, upstream.URL)
	}
	sv := stored.NetworkConfig.ExtraHeaders["X-Operator-Secret"]
	if got := sv.GetValue(); got != "super-secret-val" {
		t.Fatalf("stored X-Operator-Secret = %q, want super-secret-val", got)
	}
	for k := range stored.NetworkConfig.ExtraHeaders {
		if providerrelay.HasRelayHeaderPrefix(k) {
			t.Fatalf("relay header %q leaked into ConfigStore", k)
		}
	}

	// Live inference after save-twice still flows through the relay and delivers
	// the restored operator secret header without leaking relay headers.
	infResp := doGatewayRequest(gw, fasthttp.MethodPost, "/v1/chat/completions", map[string]string{
		"Content-Type": "application/json",
	}, []byte(`{"model":"openai/gpt-4o-mini","messages":[{"role":"user","content":"after-admin-edit"}]}`))
	if infResp.StatusCode() != http.StatusOK || !strings.Contains(string(infResp.Body()), "admin-ok") {
		t.Fatalf("inference after admin save-twice = (%d, %s), want 200 admin-ok", infResp.StatusCode(), infResp.Body())
	}
	if got, _ := seenOperatorHeader.Load().(string); got != "super-secret-val" {
		t.Fatalf("upstream X-Operator-Secret = %q, want super-secret-val", got)
	}
	if sawRelayHeader.Load() {
		t.Fatal("upstream saw X-O2Router-Relay-* header after admin edit")
	}

	// 4. POST /api/providers (with absolute request_path_overrides) + DELETE
	// both sanitize their responses and audit snapshots.
	overrideURL := upstream.URL + "/v1/chat/completions"
	createBody := mustMarshalJSON(t, map[string]any{
		"provider": "custom-admin",
		"network_config": map[string]any{
			"base_url":                           upstream.URL,
			"max_retries":                        4,
			"allow_private_network":              true,
			"default_request_timeout_in_seconds": 10,
		},
		"concurrency_and_buffer_size": map[string]any{
			"concurrency": 10,
			"buffer_size": 100,
		},
		"custom_provider_config": map[string]any{
			"base_provider_type": "openai",
			"request_path_overrides": map[string]any{
				"chat_completion": overrideURL,
			},
		},
	})
	status, postBody := doAdmin(http.MethodPost, "/api/providers", true, createBody)
	if status != http.StatusOK {
		t.Fatalf("POST /api/providers = %d (%s), want 200", status, postBody)
	}
	assertNoRelayLeak("POST /api/providers", postBody)
	if !strings.Contains(string(postBody), overrideURL) {
		t.Fatalf("POST /api/providers missing original override URL %q: %s", overrideURL, postBody)
	}

	status, delBody := doAdmin(http.MethodDelete, "/api/providers/custom-admin", true, nil)
	if status != http.StatusOK {
		t.Fatalf("DELETE /api/providers/custom-admin = %d (%s), want 200", status, delBody)
	}

	// Verify audit snapshots for created, updated, and deleted contain zero relay values.
	auditMu.Lock()
	entries := slices.Clone(auditEntries)
	auditMu.Unlock()
	var sawUpdated, sawCreated, sawDeleted bool
	for _, e := range entries {
		switch e.EventName {
		case "provider.updated":
			if e.TargetID == "openai" {
				sawUpdated = true
				assertNoRelayLeak("audit provider.updated before", e.Before)
				assertNoRelayLeak("audit provider.updated after", e.After)
			}
		case "provider.created":
			if e.TargetID == "custom-admin" {
				sawCreated = true
				assertNoRelayLeak("audit provider.created after", e.After)
				if !strings.Contains(string(e.After), overrideURL) {
					t.Fatalf("audit provider.created after missing original override URL: %s", e.After)
				}
			}
		case "provider.deleted":
			if e.TargetID == "custom-admin" {
				sawDeleted = true
				assertNoRelayLeak("audit provider.deleted before", e.Before)
				if !strings.Contains(string(e.Before), overrideURL) {
					t.Fatalf("audit provider.deleted before missing original override URL: %s", e.Before)
				}
			}
		}
	}
	if !sawUpdated || !sawCreated || !sawDeleted {
		t.Fatalf("missing expected audit events: updated=%v created=%v deleted=%v", sawUpdated, sawCreated, sawDeleted)
	}

	// 5. Write guard: unauthenticated forbidden payload MUST return 401 (no
	// loopback port oracle); authenticated forbidden payloads MUST return 400
	// without modifying SQLite.
	badBaseURLPayload := mustMarshalJSON(t, map[string]any{
		"network_config": map[string]any{
			"base_url":              liveRelayURL,
			"allow_private_network": true,
		},
		"concurrency_and_buffer_size": map[string]any{"concurrency": 10, "buffer_size": 100},
	})
	status, unauthBody := doAdmin(http.MethodPut, "/api/providers/openai", false, badBaseURLPayload)
	if status != http.StatusUnauthorized {
		t.Fatalf("unauthenticated forbidden PUT = %d (%s), want 401 (must not expose port oracle)", status, unauthBody)
	}

	status, bad1Body := doAdmin(http.MethodPut, "/api/providers/openai", true, badBaseURLPayload)
	if status != http.StatusBadRequest {
		t.Fatalf("authenticated relay base_url PUT = %d (%s), want 400", status, bad1Body)
	}

	badHeaderPayload := mustMarshalJSON(t, map[string]any{
		"network_config": map[string]any{
			"base_url":              upstream.URL,
			"allow_private_network": true,
			"extra_headers": map[string]any{
				providerrelay.HeaderProviderToken: "forged",
			},
		},
		"concurrency_and_buffer_size": map[string]any{"concurrency": 10, "buffer_size": 100},
	})
	status, bad2Body := doAdmin(http.MethodPut, "/api/providers/openai", true, badHeaderPayload)
	if status != http.StatusBadRequest {
		t.Fatalf("authenticated relay header PUT = %d (%s), want 400", status, bad2Body)
	}

	badOverridePayload := mustMarshalJSON(t, map[string]any{
		"provider": "bad-override",
		"network_config": map[string]any{
			"base_url":              upstream.URL,
			"allow_private_network": true,
		},
		"concurrency_and_buffer_size": map[string]any{"concurrency": 10, "buffer_size": 100},
		"custom_provider_config": map[string]any{
			"base_provider_type": "openai",
			"request_path_overrides": map[string]any{
				"chat_completion": liveRelayURL,
			},
		},
	})
	status, bad3Body := doAdmin(http.MethodPost, "/api/providers", true, badOverridePayload)
	if status != http.StatusBadRequest {
		t.Fatalf("authenticated relay override POST = %d (%s), want 400", status, bad3Body)
	}

	// Raw control byte inside JSON string cannot slip a relay URL past gjson into sonic.
	rawCtrlPayload := []byte("{\"x\":\"a\x01b\",\"network_config\":{\"base_url\":\"" + liveRelayURL + "\",\"allow_private_network\":true},\"concurrency_and_buffer_size\":{\"concurrency\":10,\"buffer_size\":100}}")
	status, badCtrlBody := doAdmin(http.MethodPut, "/api/providers/openai", true, rawCtrlPayload)
	if status != http.StatusBadRequest {
		t.Fatalf("authenticated control-byte smuggling PUT = %d (%s), want 400", status, badCtrlBody)
	}

	// SQLite row for openai remains unchanged after all rejected writes.
	afterBad, err := gw.Server().Config.ConfigStore.GetProviderConfig(t.Context(), schemas.OpenAI)
	if err != nil || afterBad == nil || afterBad.NetworkConfig == nil || afterBad.NetworkConfig.BaseURL != upstream.URL {
		t.Fatalf("stored openai corrupted after rejected writes: (%+v, %v)", afterBad, err)
	}

	// 6. Overlapping POST, PUT, and DELETE mutations on one provider name must
	// never leak relay URLs or headers into responses or audit snapshots.
	concurrentCreate := mustMarshalJSON(t, map[string]any{
		"provider": "race-prov",
		"network_config": map[string]any{
			"base_url":                           upstream.URL,
			"max_retries":                        2,
			"allow_private_network":              true,
			"default_request_timeout_in_seconds": 10,
		},
		"concurrency_and_buffer_size": map[string]any{"concurrency": 10, "buffer_size": 100},
		"custom_provider_config":      map[string]any{"base_provider_type": "openai"},
	})
	concurrentUpdate := mustMarshalJSON(t, map[string]any{
		"network_config": map[string]any{
			"base_url":                           upstream.URL,
			"max_retries":                        3,
			"allow_private_network":              true,
			"default_request_timeout_in_seconds": 10,
		},
		"concurrency_and_buffer_size": map[string]any{"concurrency": 10, "buffer_size": 100},
		"custom_provider_config":      map[string]any{"base_provider_type": "openai"},
	})
	var wg sync.WaitGroup
	var raceErrMu sync.Mutex
	var raceErr string
	recordRaceErr := func(msg string) {
		raceErrMu.Lock()
		if raceErr == "" {
			raceErr = msg
		}
		raceErrMu.Unlock()
	}
	for _, fn := range []func(){
		func() {
			for range 6 {
				if code, body := doAdmin(http.MethodPost, "/api/providers", true, concurrentCreate); code >= 200 && code < 300 {
					if strings.Contains(string(body), relayHostPrefix) || strings.Contains(strings.ToLower(string(body)), "x-o2router-relay-") {
						recordRaceErr("concurrent POST leaked relay values: " + string(body))
					}
				}
			}
		},
		func() {
			for range 6 {
				if code, body := doAdmin(http.MethodPut, "/api/providers/race-prov", true, concurrentUpdate); code >= 200 && code < 300 {
					if strings.Contains(string(body), relayHostPrefix) || strings.Contains(strings.ToLower(string(body)), "x-o2router-relay-") {
						recordRaceErr("concurrent PUT leaked relay values: " + string(body))
					}
				}
			}
		},
		func() {
			for range 6 {
				_, _ = doAdmin(http.MethodDelete, "/api/providers/race-prov", true, nil)
			}
		},
	} {
		wg.Add(1)
		go func(run func()) {
			defer wg.Done()
			run()
		}(fn)
	}
	wg.Wait()
	if raceErr != "" {
		t.Fatal(raceErr)
	}
	auditMu.Lock()
	allAudit := slices.Clone(auditEntries)
	auditMu.Unlock()
	for _, e := range allAudit {
		if e.TargetID == "race-prov" {
			assertNoRelayLeak("concurrent audit "+e.EventName+" before", e.Before)
			assertNoRelayLeak("concurrent audit "+e.EventName+" after", e.After)
		}
	}
}
