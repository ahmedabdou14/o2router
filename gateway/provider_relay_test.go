package gateway

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/maximhq/bifrost/core/network"
	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/framework/configstore"
	configstoreTables "github.com/maximhq/bifrost/framework/configstore/tables"
	"github.com/maximhq/bifrost/framework/livestore/registry"
	"github.com/valyala/fasthttp"

	"github.com/ahmedabdou14/o2router/internal/egress"
	"github.com/ahmedabdou14/o2router/internal/providerrelay"
)

func TestParseAndValidateProviderRelayConfig(t *testing.T) {
	t.Setenv("TEST_OPENAI_RELAY_KEY", "sk-env-secret-value")
	raw := []byte(`
provider_relay:
  enabled: true
  allow_http: false
  allow_private: false
  allowed_hosts:
    - api.openai.com
    - "*.anthropic.com"
  deny_cidrs:
    - 10.0.0.0/8
  max_redirects: 0
  max_body_bytes: 1048576
  attempt_ttl: 5m
  providers:
    openai:
      upstream_url: https://api.openai.com
      credential:
        header: Authorization
        prefix: "Bearer "
        value: env.TEST_OPENAI_RELAY_KEY
        strip_headers:
          - X-Dummy-Auth
`)
	cfg, err := ParseConfigBytes(raw)
	if err != nil {
		t.Fatalf("ParseConfigBytes: %v", err)
	}
	if cfg.ProviderRelay == nil || !cfg.ProviderRelay.Enabled {
		t.Fatalf("expected provider_relay enabled, got %+v", cfg.ProviderRelay)
	}
	oa := cfg.ProviderRelay.Providers["openai"]
	if oa.Credential == nil || oa.Credential.Value != "sk-env-secret-value" {
		t.Fatalf("expected env-resolved credential, got %+v", oa.Credential)
	}
	if err := validateProviderRelay(cfg.ProviderRelay, egress.Options{}); err != nil {
		t.Fatalf("validateProviderRelay: %v", err)
	}
}

func TestValidateProviderRelayRejections(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name    string
		cfg     *ProviderRelayConfig
		eg      egress.Options
		wantErr string
	}{
		{
			name: "disabled ignores invalid fields",
			cfg: &ProviderRelayConfig{
				Enabled:      false,
				MaxRedirects: 99,
			},
		},
		{
			name: "unsupported cloud SDK provider",
			cfg: &ProviderRelayConfig{
				Enabled: true,
				Providers: map[string]ProviderRelayTargetConfig{
					"bedrock": {},
				},
			},
			wantErr: "cannot be relayed",
		},
		{
			name: "unsupported per-key vllm provider",
			cfg: &ProviderRelayConfig{
				Enabled: true,
				Providers: map[string]ProviderRelayTargetConfig{
					"vllm": {},
				},
			},
			wantErr: "cannot be relayed",
		},
		{
			name: "unsupported out-of-band replicate provider",
			cfg: &ProviderRelayConfig{
				Enabled: true,
				Providers: map[string]ProviderRelayTargetConfig{
					"replicate": {},
				},
			},
			wantErr: "cannot be relayed",
		},
		{
			name: "unsupported out-of-band huggingface provider",
			cfg: &ProviderRelayConfig{
				Enabled: true,
				Providers: map[string]ProviderRelayTargetConfig{
					"huggingface": {},
				},
			},
			wantErr: "cannot be relayed",
		},
		{
			name: "unsupported derived-host soniox provider",
			cfg: &ProviderRelayConfig{
				Enabled: true,
				Providers: map[string]ProviderRelayTargetConfig{
					"soniox": {},
				},
			},
			wantErr: "cannot be relayed",
		},
		{
			name: "unsupported per-alias deployment_url baseten provider",
			cfg: &ProviderRelayConfig{
				Enabled: true,
				Providers: map[string]ProviderRelayTargetConfig{
					"baseten": {},
				},
			},
			wantErr: "cannot be relayed",
		},
		{
			name: "credential requires explicit upstream_url",
			cfg: &ProviderRelayConfig{
				Enabled: true,
				Providers: map[string]ProviderRelayTargetConfig{
					"openai": {
						Credential: &ProviderRelayCredentialConfig{Value: "sk-secret"},
					},
				},
			},
			wantErr: "upstream_url: required",
		},
		{
			name: "forward egress proxy_url rejected",
			cfg: &ProviderRelayConfig{
				Enabled: true,
			},
			eg:      egress.Options{ProxyURL: "http://proxy.internal:3128"},
			wantErr: "proxy_url",
		},
		{
			name: "broad allow_cidrs rejected",
			cfg: &ProviderRelayConfig{
				Enabled:    true,
				AllowCIDRs: []string{"0.0.0.0/0"},
			},
			wantErr: "allow_cidrs",
		},
		{
			name: "negative max redirects",
			cfg: &ProviderRelayConfig{
				Enabled:      true,
				MaxRedirects: -1,
			},
			wantErr: "max_redirects",
		},
		{
			name: "empty credential value",
			cfg: &ProviderRelayConfig{
				Enabled: true,
				Providers: map[string]ProviderRelayTargetConfig{
					"openai": {
						UpstreamURL: "https://api.openai.com",
						Credential:  &ProviderRelayCredentialConfig{Header: "Authorization"},
					},
				},
			},
			wantErr: "credential value",
		},
		{
			name: "invalid upstream url",
			cfg: &ProviderRelayConfig{
				Enabled: true,
				Providers: map[string]ProviderRelayTargetConfig{
					"openai": {UpstreamURL: "://bad"},
				},
			},
			wantErr: "invalid URL",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			err := validateProviderRelay(tc.cfg, tc.eg)
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("err = %v, want substring %q", err, tc.wantErr)
			}
		})
	}
}

func TestWithRelayHeaderStrip(t *testing.T) {
	t.Parallel()

	var seen map[string]string
	handler := withRelayHeaderStrip(func(ctx *fasthttp.RequestCtx) {
		seen = make(map[string]string)
		for k, v := range ctx.Request.Header.All() {
			seen[string(k)] = string(v)
		}
		ctx.SetStatusCode(fasthttp.StatusOK)
	})

	var ctx fasthttp.RequestCtx
	ctx.Request.Header.Set("X-O2Router-Relay-Token", "smuggled")
	ctx.Request.Header.Set("X-O2Router-Relay-Provider-Token", "smuggled-provider")
	ctx.Request.Header.Set("x-o2router-relay-extra", "smuggled-2")
	ctx.Request.Header.Set("x-bf-eh-X-O2Router-Relay-Token", "smuggled-eh")
	ctx.Request.Header.Set("X-BF-EH-x-o2router-relay-provider-token", "smuggled-eh-2")
	ctx.Request.Header.Set("X-Custom-Safe", "keep-me")
	handler(&ctx)

	for k := range seen {
		if strings.Contains(strings.ToLower(k), "o2router-relay") {
			t.Fatalf("relay header was not stripped: %q", k)
		}
	}
	if seen["X-Custom-Safe"] != "keep-me" {
		t.Fatalf("non-relay header lost: %v", seen)
	}
}

func TestRewriteProviderReinternAndFailClosed(t *testing.T) {
	t.Parallel()

	rt, _, err := newProviderRelayRuntime(ProviderRelayConfig{
		Enabled:      true,
		AllowHTTP:    true,
		AllowPrivate: true,
		Providers: map[string]ProviderRelayTargetConfig{
			"custom": {},
		},
	}, egress.Options{}, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatalf("newProviderRelayRuntime: %v", err)
	}
	t.Cleanup(func() { _ = rt.close() })

	// First intern registers upstream and stamps HeaderProviderToken.
	rec := &registry.Provider{
		Name: "custom",
		Config: configstore.ProviderConfig{
			NetworkConfig: &schemas.NetworkConfig{
				BaseURL: "https://api.example.com/v1beta",
			},
			CustomProviderConfig: &schemas.CustomProviderConfig{
				BaseProviderType: schemas.Gemini,
			},
		},
	}
	rt.rewriteProvider(rec)
	if !strings.HasSuffix(rec.Config.NetworkConfig.BaseURL, "/r/custom/v1beta") {
		t.Fatalf("BaseURL = %q, want suffix /r/custom/v1beta", rec.Config.NetworkConfig.BaseURL)
	}
	sv := rec.Config.NetworkConfig.ExtraHeaders[providerrelay.HeaderProviderToken]
	if sv.GetValue() == "" {
		t.Fatal("expected provider process token in ExtraHeaders")
	}

	// Fresh record with BaseURL copied from the previous rewritten record plus
	// a newly added absolute RequestPathOverrides entry must still rewrite the override.
	rec2 := &registry.Provider{
		Name: "custom",
		Config: configstore.ProviderConfig{
			NetworkConfig: &schemas.NetworkConfig{
				BaseURL: rec.Config.NetworkConfig.BaseURL,
			},
			CustomProviderConfig: &schemas.CustomProviderConfig{
				BaseProviderType: schemas.Gemini,
				RequestPathOverrides: map[schemas.RequestType]string{
					schemas.ChatCompletionRequest: "https://api.example.com/special/chat",
				},
			},
		},
	}
	rt.rewriteProvider(rec2)
	// Simulating livestore's release(old) on rec MUST be a no-op so it never
	// mutates the published record or overwrites rec2's relay state.
	rt.rewriteProvider(rec)
	gotOverride := rec2.Config.CustomProviderConfig.RequestPathOverrides[schemas.ChatCompletionRequest]
	if !strings.HasPrefix(gotOverride, rt.relay.OverrideRoutePrefix()) {
		t.Fatalf("override not rewritten on refresh: %q", gotOverride)
	}
	if up, ok := rt.relay.UpstreamURL("custom"); !ok || up != "https://api.example.com/v1beta" {
		t.Fatalf("registered UpstreamURL = (%q, %v), want https://api.example.com/v1beta", up, ok)
	}
	if upOvr, ok := rt.relay.OverrideUpstreamURL("custom", string(schemas.ChatCompletionRequest)); !ok || upOvr != "https://api.example.com/special/chat" {
		t.Fatalf("registered OverrideUpstreamURL = (%q, %v), want https://api.example.com/special/chat", upOvr, ok)
	}

	// Runtime update introducing InsecureSkipVerify on an explicit provider fails closed,
	// and releasing rec2 afterward must not re-register the provider.
	rec3 := &registry.Provider{
		Name: "custom",
		Config: configstore.ProviderConfig{
			NetworkConfig: &schemas.NetworkConfig{
				BaseURL:            "https://api.example.com/v1beta",
				InsecureSkipVerify: true,
			},
			CustomProviderConfig: &schemas.CustomProviderConfig{
				BaseProviderType: schemas.Gemini,
			},
		},
	}
	rt.rewriteProvider(rec3)
	rt.rewriteProvider(rec2) // release(rec2)
	if rt.relay.HasProvider("custom") {
		t.Fatal("explicit provider with InsecureSkipVerify must be removed to fail closed")
	}
	if rec3.Config.NetworkConfig.InsecureSkipVerify {
		t.Fatal("InsecureSkipVerify must be cleared on fail-closed rewrite")
	}
	if !strings.HasPrefix(rec3.Config.NetworkConfig.BaseURL, rt.relay.RoutePrefix()) {
		t.Fatalf("BaseURL = %q, want relay loopback so traffic fails closed", rec3.Config.NetworkConfig.BaseURL)
	}
}

func TestBootstrapFailsClosedOnMisconfiguredExplicitRelayProviders(t *testing.T) {
	t.Parallel()

	writeMinimalAppDir := func(t *testing.T, providers map[string]any) string {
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
		raw, err := json.Marshal(cfg)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "config.json"), raw, 0o600); err != nil {
			t.Fatal(err)
		}
		return dir
	}

	t.Run("misspelled explicit provider fails Bootstrap", func(t *testing.T) {
		t.Parallel()
		dir := writeMinimalAppDir(t, map[string]any{
			"openai": map[string]any{
				"keys": []map[string]any{{"id": "k1", "value": "sk-dummy", "models": []string{"gpt-4o-mini"}, "weight": 1.0}},
			},
		})
		gw, err := New(
			WithAppDir(dir),
			WithLogger(slog.New(slog.DiscardHandler)),
			WithProviderRelay(ProviderRelayConfig{
				Enabled: true,
				Providers: map[string]ProviderRelayTargetConfig{
					"openaai": {},
				},
			}),
		)
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		defer func() { _ = gw.Close() }()
		err = gw.Bootstrap(t.Context())
		if err == nil || !strings.Contains(err.Error(), "openaai") || !strings.Contains(err.Error(), "not configured") {
			t.Fatalf("Bootstrap err = %v, want missing provider error for openaai", err)
		}
	})

	t.Run("explicit provider with proxy_config fails Bootstrap", func(t *testing.T) {
		t.Parallel()
		dir := writeMinimalAppDir(t, map[string]any{
			"openai": map[string]any{
				"keys":         []map[string]any{{"id": "k1", "value": "sk-dummy", "models": []string{"gpt-4o-mini"}, "weight": 1.0}},
				"proxy_config": map[string]any{"type": "http", "url": "http://proxy.internal:8080"},
			},
		})
		gw, err := New(
			WithAppDir(dir),
			WithLogger(slog.New(slog.DiscardHandler)),
			WithProviderRelay(ProviderRelayConfig{
				Enabled: true,
				Providers: map[string]ProviderRelayTargetConfig{
					"openai": {},
				},
			}),
		)
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		defer func() { _ = gw.Close() }()
		err = gw.Bootstrap(t.Context())
		if err == nil || !strings.Contains(err.Error(), "proxy_config") {
			t.Fatalf("Bootstrap err = %v, want proxy_config error", err)
		}
	})

	t.Run("relay-all mode skips incompatible provider and reports it in status", func(t *testing.T) {
		t.Parallel()
		dir := writeMinimalAppDir(t, map[string]any{
			"openai": map[string]any{
				"keys": []map[string]any{{"id": "k1", "value": "sk-dummy", "models": []string{"gpt-4o-mini"}, "weight": 1.0}},
			},
			"proxied-custom": map[string]any{
				"keys":                   []map[string]any{{"id": "k2", "value": "sk-dummy", "models": []string{"m1"}, "weight": 1.0}},
				"network_config":         map[string]any{"base_url": "https://api.example.com"},
				"proxy_config":           map[string]any{"type": "http", "url": "http://proxy.internal:8080"},
				"custom_provider_config": map[string]any{"base_provider_type": "openai"},
			},
		})
		gw, err := New(
			WithAppDir(dir),
			WithLogger(slog.New(slog.DiscardHandler)),
			WithProviderRelay(ProviderRelayConfig{Enabled: true}),
		)
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		defer func() { _ = gw.Close() }()
		if err := gw.Bootstrap(t.Context()); err != nil {
			t.Fatalf("Bootstrap: %v", err)
		}
		st := gw.providerRelay.relay.Status()
		if !slices.Contains(st.Providers, "openai") {
			t.Fatalf("expected openai in Providers, got %v", st.Providers)
		}
		if !slices.Contains(st.SkippedProviders, "proxied-custom") {
			t.Fatalf("expected proxied-custom in SkippedProviders, got %v", st.SkippedProviders)
		}
	})

	t.Run("global inference proxy fails Bootstrap closed", func(t *testing.T) {
		t.Parallel()
		dir := writeMinimalAppDir(t, map[string]any{
			"openai": map[string]any{
				"keys": []map[string]any{{"id": "k1", "value": "sk-dummy", "models": []string{"gpt-4o-mini"}, "weight": 1.0}},
			},
		})
		// Inject global inference proxy into config.json.
		cfgPath := filepath.Join(dir, "config.json")
		raw, err := os.ReadFile(cfgPath)
		if err != nil {
			t.Fatal(err)
		}
		var doc map[string]any
		if err := json.Unmarshal(raw, &doc); err != nil {
			t.Fatal(err)
		}
		doc["proxy_config"] = map[string]any{
			"enabled":              true,
			"type":                 "http",
			"url":                  "http://127.0.0.1:3128",
			"enable_for_inference": true,
		}
		updated, err := json.Marshal(doc)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(cfgPath, updated, 0o600); err != nil {
			t.Fatal(err)
		}

		gw, err := New(
			WithAppDir(dir),
			WithLogger(slog.New(slog.DiscardHandler)),
			WithProviderRelay(ProviderRelayConfig{Enabled: true}),
		)
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		defer func() { _ = gw.Close() }()
		err = gw.Bootstrap(t.Context())
		if err == nil || !strings.Contains(err.Error(), "enable_for_inference") {
			t.Fatalf("Bootstrap err = %v, want global inference proxy error", err)
		}
	})

	t.Run("anthropic workload identity key fails Bootstrap closed", func(t *testing.T) {
		t.Parallel()
		dir := writeMinimalAppDir(t, map[string]any{
			"anthropic": map[string]any{
				"keys": []map[string]any{
					{
						"id":     "wif-1",
						"name":   "wif-1",
						"value":  "",
						"models": []string{"claude-sonnet-4-5"},
						"weight": 1.0,
						"anthropic_key_config": map[string]any{
							"workload_identity": map[string]any{
								"federation_rule_id": "rule-1",
								"organization_id":    "org-1",
								"service_account_id": "sa-1",
								"identity_source": map[string]any{
									"type":     "env",
									"env_name": "TEST_OIDC_TOKEN",
								},
							},
						},
					},
				},
			},
		})
		gw, err := New(
			WithAppDir(dir),
			WithLogger(slog.New(slog.DiscardHandler)),
			WithProviderRelay(ProviderRelayConfig{Enabled: true}),
		)
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		defer func() { _ = gw.Close() }()
		err = gw.Bootstrap(t.Context())
		if err == nil || !strings.Contains(err.Error(), "workload identity") {
			t.Fatalf("Bootstrap err = %v, want workload identity error", err)
		}
	})
}

func TestRelayAllRuntimeIncompatibilityRemovesProviderAndStripsToken(t *testing.T) {
	t.Parallel()

	rt, _, err := newProviderRelayRuntime(ProviderRelayConfig{
		Enabled:      true,
		AllowHTTP:    true,
		AllowPrivate: true,
	}, egress.Options{}, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatalf("newProviderRelayRuntime: %v", err)
	}
	t.Cleanup(func() { _ = rt.close() })

	rec := &registry.Provider{
		Name: schemas.OpenAI,
		Config: configstore.ProviderConfig{
			NetworkConfig: &schemas.NetworkConfig{
				BaseURL: "https://api.openai.com",
			},
		},
	}
	rt.rewriteProvider(rec)
	if !rt.relay.HasProvider("openai") {
		t.Fatal("expected openai to be registered initially")
	}

	// Runtime update adds a provider proxy in relay-all mode: must unregister
	// from relay, keep openai in skipped_providers even after release(old), and
	// strip any relay header from ExtraHeaders.
	rec2 := &registry.Provider{
		Name: schemas.OpenAI,
		Config: configstore.ProviderConfig{
			NetworkConfig: &schemas.NetworkConfig{
				BaseURL: "https://api.openai.com",
				ExtraHeaders: map[string]schemas.SecretVar{
					providerrelay.HeaderProviderToken: *schemas.NewSecretVar("stale-token"),
				},
			},
			ProxyConfig: &schemas.ProxyConfig{
				Type: schemas.HTTPProxy,
				URL:  schemas.NewSecretVar("http://proxy.internal:8080"),
			},
		},
	}
	rt.rewriteProvider(rec2)
	rt.rewriteProvider(rec) // livestore release(old)
	if rt.relay.HasProvider("openai") {
		t.Fatal("incompatible runtime provider must be removed from relay in relay-all mode")
	}
	st := rt.relay.Status()
	if slices.Contains(st.Providers, "openai") {
		t.Fatalf("openai must not remain in Status.Providers: %v", st.Providers)
	}
	if !slices.Contains(st.SkippedProviders, "openai") {
		t.Fatalf("expected openai in Status.SkippedProviders: %v", st.SkippedProviders)
	}
	if _, leaked := rec2.Config.NetworkConfig.ExtraHeaders[providerrelay.HeaderProviderToken]; leaked {
		t.Fatal("HeaderProviderToken must be stripped when skipping a previously relayed provider")
	}
}

func TestProviderRelayPluginRejectsUnsupportedPathsAndRuntimeGlobalProxy(t *testing.T) {
	t.Parallel()

	rt, _, err := newProviderRelayRuntime(ProviderRelayConfig{
		Enabled:      true,
		AllowHTTP:    true,
		AllowPrivate: true,
	}, egress.Options{}, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatalf("newProviderRelayRuntime: %v", err)
	}
	t.Cleanup(func() { _ = rt.close() })

	for _, rec := range []*registry.Provider{
		{
			Name:   schemas.OpenAI,
			Config: configstore.ProviderConfig{NetworkConfig: &schemas.NetworkConfig{BaseURL: "https://api.openai.com"}},
		},
		{
			Name:   schemas.Gemini,
			Config: configstore.ProviderConfig{NetworkConfig: &schemas.NetworkConfig{BaseURL: "https://generativelanguage.googleapis.com/v1beta"}},
		},
		{
			Name: "custom-gemini",
			Config: configstore.ProviderConfig{
				NetworkConfig:        &schemas.NetworkConfig{BaseURL: "https://gemini-proxy.example.com/v1beta"},
				CustomProviderConfig: &schemas.CustomProviderConfig{BaseProviderType: schemas.Gemini},
			},
		},
	} {
		rt.rewriteProvider(rec)
	}
	p := rt.plugin

	// Realtime WebSocket request short-circuits with 501.
	ctxWS := schemas.NewBifrostContext(t.Context(), schemas.NoDeadline)
	_, scWS, err := p.PreLLMHook(ctxWS, &schemas.BifrostRequest{
		RequestType: schemas.RealtimeRequest,
		ChatRequest: &schemas.BifrostChatRequest{Provider: schemas.OpenAI},
	})
	if err != nil || scWS == nil || scWS.Error == nil || scWS.Error.StatusCode == nil || *scWS.Error.StatusCode != http.StatusNotImplemented {
		t.Fatalf("realtime short-circuit = (%+v, %v), want 501", scWS, err)
	}

	// VideoDownload on Gemini and custom-gemini short-circuits with 501 (no attempt token).
	for _, prov := range []schemas.ModelProvider{schemas.Gemini, "custom-gemini"} {
		ctxVD := schemas.NewBifrostContext(t.Context(), schemas.NoDeadline)
		_, scVD, err := p.PreLLMHook(ctxVD, &schemas.BifrostRequest{
			RequestType:          schemas.VideoDownloadRequest,
			VideoDownloadRequest: &schemas.BifrostVideoDownloadRequest{Provider: prov, ID: "vid-1"},
		})
		if err != nil || scVD == nil || scVD.Error == nil || scVD.Error.StatusCode == nil || *scVD.Error.StatusCode != http.StatusNotImplemented {
			t.Fatalf("VideoDownload(%s) short-circuit = (%+v, %v), want 501", prov, scVD, err)
		}
		if hdrs, _ := ctxVD.Value(schemas.BifrostContextKeyExtraHeaders).(map[string][]string); len(hdrs[providerrelay.HeaderToken]) > 0 {
			t.Fatalf("VideoDownload(%s) must not mint relay attempt token", prov)
		}
	}

	// VideoDownload on OpenAI uses BaseURL and remains allowed.
	ctxOpenAIVD := schemas.NewBifrostContext(t.Context(), schemas.NoDeadline)
	_, scOpenAIVD, err := p.PreLLMHook(ctxOpenAIVD, &schemas.BifrostRequest{
		RequestType:          schemas.VideoDownloadRequest,
		VideoDownloadRequest: &schemas.BifrostVideoDownloadRequest{Provider: schemas.OpenAI, ID: "vid-1"},
	})
	if err != nil || scOpenAIVD != nil {
		t.Fatalf("VideoDownload(openai) = (%+v, %v), want allowed", scOpenAIVD, err)
	}
	releaseContextAttempt(ctxOpenAIVD)

	// Passthrough with UpstreamURL short-circuits with 403.
	ctxPT := schemas.NewBifrostContext(t.Context(), schemas.NoDeadline)
	_, scPT, err := p.PreLLMHook(ctxPT, &schemas.BifrostRequest{
		RequestType: schemas.PassthroughRequest,
		PassthroughRequest: &schemas.BifrostPassthroughRequest{
			Provider:    schemas.OpenAI,
			UpstreamURL: "https://chatgpt.com/backend-api",
		},
	})
	if err != nil || scPT == nil || scPT.Error == nil || scPT.Error.StatusCode == nil || *scPT.Error.StatusCode != http.StatusForbidden {
		t.Fatalf("passthrough UpstreamURL short-circuit = (%+v, %v), want 403", scPT, err)
	}

	// Runtime global inference proxy keeps EnableForInference intact (so
	// non-relayed providers keep honoring the proxy), adds 127.0.0.1 to NoProxy
	// (so loopback relay traffic never traverses the proxy), stays active after
	// livestore's release callback, and fails PreLLMHook closed with 503.
	prevProxy := &configstoreTables.GlobalProxyConfig{Enabled: false}
	rt.internProxySettings(prevProxy)
	proxyCfg := &configstoreTables.GlobalProxyConfig{
		Enabled:            true,
		Type:               network.GlobalProxyTypeHTTP,
		URL:                "http://127.0.0.1:3128",
		NoProxy:            ".corp.internal",
		EnableForInference: true,
	}
	rt.internProxySettings(proxyCfg)
	rt.internProxySettings(prevProxy) // livestore release(old) must not clear globalProxyActive
	if !proxyCfg.EnableForInference {
		t.Fatal("internProxySettings must preserve EnableForInference for non-relayed providers")
	}
	if !network.MatchesNoProxy("127.0.0.1", proxyCfg.NoProxy) || !strings.Contains(proxyCfg.NoProxy, ".corp.internal") {
		t.Fatalf("NoProxy = %q, want both .corp.internal and 127.0.0.1", proxyCfg.NoProxy)
	}
	ctxGP := schemas.NewBifrostContext(t.Context(), schemas.NoDeadline)
	_, scGP, err := p.PreLLMHook(ctxGP, &schemas.BifrostRequest{
		RequestType: schemas.ChatCompletionRequest,
		ChatRequest: &schemas.BifrostChatRequest{Provider: schemas.OpenAI},
	})
	if err != nil || scGP == nil || scGP.Error == nil || scGP.Error.StatusCode == nil || *scGP.Error.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("global inference proxy short-circuit = (%+v, %v), want 503", scGP, err)
	}
}

func TestPolicyReloadTreatsProviderRelayAsRestartOnly(t *testing.T) {
	t.Parallel()

	initial := FileConfig{
		ProviderRelay: &ProviderRelayConfig{Enabled: false},
	}
	next := FileConfig{
		ProviderRelay: &ProviderRelayConfig{Enabled: true},
	}
	gw, err := New(
		WithAppDir(t.TempDir()),
		WithPolicyProvider(initial, func(context.Context) (FileConfig, error) {
			return next, nil
		}),
	)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(func() { _ = gw.Close() })

	err = gw.ReloadPolicy(t.Context())
	if err == nil || !strings.Contains(err.Error(), "restart-only") {
		t.Fatalf("ReloadPolicy err = %v, want restart-only error", err)
	}
}

func TestFindForbiddenRelayWrite(t *testing.T) {
	t.Parallel()

	relay, err := providerrelay.New(providerrelay.Config{
		AllowHTTP:    true,
		AllowPrivate: true,
	})
	if err != nil {
		t.Fatalf("providerrelay.New: %v", err)
	}
	t.Cleanup(func() { _ = relay.Close() })

	_, port, _ := strings.Cut(relay.Addr(), ":")

	cases := []struct {
		name    string
		body    string
		blocked bool
	}{
		{
			name:    "clean provider payload",
			body:    `{"network_config":{"base_url":"https://api.openai.com","extra_headers":{"X-Custom":"val"}}}`,
			blocked: false,
		},
		{
			name:    "direct relay RoutePrefix base_url",
			body:    `{"network_config":{"base_url":"` + relay.RoutePrefix() + `openai"}}`,
			blocked: true,
		},
		{
			name:    "localhost with relay port and uppercase key",
			body:    `{"NETWORK_CONFIG":{"BASE_URL":"http://localhost:` + port + `/r/openai"}}`,
			blocked: true,
		},
		{
			name:    "ipv4-mapped ipv6 with leading-zero relay port",
			body:    `{"network_config":{"base_url":"http://[::ffff:127.0.0.1]:0` + port + `"}}`,
			blocked: true,
		},
		{
			name:    "duplicate network_config key hides relay URL in first copy",
			body:    `{"network_config":{"base_url":"http://` + relay.Addr() + `/r/openai"},"network_config":{"base_url":"https://api.openai.com"}}`,
			blocked: true,
		},
		{
			name:    "reserved relay header with whitespace",
			body:    `{"network_config":{"extra_headers":{" x-o2router-relay-provider-token ":"<REDACTED>"}}}`,
			blocked: true,
		},
		{
			name:    "request_path_overrides pointing at relay",
			body:    `{"custom_provider_config":{"request_path_overrides":{"chat_completion":"` + relay.OverrideRoutePrefix() + `openai/chat_completion"}}}`,
			blocked: true,
		},
		{
			name:    "invalid json rejected fail-closed",
			body:    `{"network_config":`,
			blocked: true,
		},
		{
			name:    "raw control byte smuggling relay URL rejected",
			body:    "{\"x\":\"a\x01b\",\"network_config\":{\"base_url\":\"" + relay.RoutePrefix() + "openai\"}}",
			blocked: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			reason := findForbiddenRelayWrite([]byte(tc.body), relay)
			if (reason != "") != tc.blocked {
				t.Fatalf("findForbiddenRelayWrite(%s) = %q, want blocked=%v", tc.body, reason, tc.blocked)
			}
		})
	}
}

func TestRelayAttemptOptionsShareOneContextKey(t *testing.T) {
	t.Parallel()
	digest := strings.Repeat("a", 64)
	ctx := WithExpectedBodySHA256(WithRelayAttemptOptions(t.Context(), RelayAttemptOptions{MaxResponseBytes: 5}), digest)
	bctx := schemas.NewBifrostContext(ctx, schemas.NoDeadline)
	ws := &webSearchRuntime{}
	if got := relayAttemptOptions(bctx); got.MaxResponseBytes != 5 || got.ExpectedBodySHA256 != digest || !ws.HasExpectedBodySHA256(bctx) {
		t.Fatalf("options = %+v, websearch sees a digest %v", got, ws.HasExpectedBodySHA256(bctx))
	}
	SetRelayAttemptOptions(bctx, RelayAttemptOptions{MaxResponseBytes: 5})
	if ws.HasExpectedBodySHA256(bctx) {
		t.Fatal("websearch still sees a digest after the options were replaced")
	}
	SetExpectedBodySHA256(bctx, digest)
	if got := relayAttemptOptions(bctx); got.MaxResponseBytes != 5 || !ws.HasExpectedBodySHA256(bctx) {
		t.Fatalf("SetExpectedBodySHA256 left %+v", got)
	}

	var none context.Context
	SetRelayAttemptOptions(nil, RelayAttemptOptions{MaxResponseBytes: 5})
	SetExpectedBodySHA256(nil, digest)
	if got := relayAttemptOptions(none); got.MaxResponseBytes != 0 {
		t.Fatalf("nil context carries %+v", got)
	}
}
