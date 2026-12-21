// Package testkit provides a lightweight, in-process test harness that boots
// a real unforked Bifrost HTTP server backed by an httptest mock upstream so
// plugin authors and O2 Router tests can verify end-to-end behavior in milliseconds
// without Docker or external services.
package testkit

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/valyala/fasthttp"

	"github.com/ahmedabdou14/o2router/gateway"
)

// Harness runs an in-process O2 Router gateway wired to an OpenAI-compatible test upstream.
type Harness struct {
	Gateway  *gateway.Gateway
	Upstream *httptest.Server
	AppDir   string
}

// Start boots a real Bifrost instance with the provided options against upstreamHandler.
// If upstreamHandler is nil, a default mock OpenAI chat completions handler is used.
func Start(t *testing.T, upstreamHandler http.Handler, opts ...gateway.Option) *Harness {
	t.Helper()
	h := Prepare(t, upstreamHandler, opts...)
	if err := h.Gateway.Bootstrap(context.Background()); err != nil {
		t.Fatalf("testkit: gw.Bootstrap: %v", err)
	}
	return h
}

// Prepare is Start without Bootstrap, for tests that change the Gateway first.
func Prepare(t *testing.T, upstreamHandler http.Handler, opts ...gateway.Option) *Harness {
	t.Helper()
	if upstreamHandler == nil {
		upstreamHandler = DefaultMockUpstream()
	}
	upstream := httptest.NewServer(upstreamHandler)
	t.Cleanup(upstream.Close)
	h := PrepareEngine(t, upstream.URL, []string{"gpt-4o-mini", "gpt-4o", "fallback-model"}, opts...)
	h.Upstream = upstream
	return h
}

// PrepareEngine wires an isolated gateway to an existing OpenAI-compatible test engine.
// The caller owns the engine; Upstream is nil.
func PrepareEngine(t *testing.T, engineURL string, models []string, opts ...gateway.Option) *Harness {
	t.Helper()
	dir := t.TempDir()
	pricingPath := filepath.Join(dir, "pricing.json")
	if err := os.WriteFile(pricingPath, []byte(`{}`), 0o600); err != nil {
		t.Fatalf("testkit: write pricing.json: %v", err)
	}
	cfg := map[string]any{
		"$schema":      "https://www.getbifrost.ai/schema",
		"config_store": map[string]any{"enabled": false},
		"logs_store":   map[string]any{"enabled": false},
		"plugins": []map[string]any{
			{"name": "telemetry", "enabled": false},
		},
		"client": map[string]any{
			"drop_excess_requests":      false,
			"enable_logging":            false,
			"disable_content_logging":   true,
			"initial_pool_size":         8,
			"max_request_body_size_mb":  10,
			"enforce_governance_header": false,
			"enforce_auth_on_inference": false,
			"allow_direct_keys":         false,
			"prometheus_labels":         []string{},
			"allowed_origins":           []string{},
			"required_headers":          []string{},
		},
		"governance": map[string]any{"virtual_keys": testVirtualKeys()},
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
					{
						"id":     "mock-key-1",
						"name":   "mock-key",
						"value":  "sk-mock-test-key",
						"models": models,
						"weight": 1.0,
					},
				},
				"network_config": map[string]any{
					"base_url":                           engineURL,
					"allow_private_network":              true,
					"default_request_timeout_in_seconds": 10,
					"max_retries":                        0,
				},
			},
		},
	}
	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatalf("testkit: marshal config.json: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "config.json"), raw, 0o600); err != nil {
		t.Fatalf("testkit: write config.json: %v", err)
	}

	allOpts := append([]gateway.Option{
		gateway.WithAppDir(dir),
		gateway.WithLogger(slog.New(slog.DiscardHandler)),
	}, opts...)

	gw, err := gateway.New(allOpts...)
	if err != nil {
		t.Fatalf("testkit: gateway.New: %v", err)
	}
	t.Cleanup(func() { _ = gw.Close() })

	return &Harness{
		Gateway: gw,
		AppDir:  dir,
	}
}

// Do invokes the gateway's root fasthttp handler directly in-process, as a
// request on the public listener.
func (h *Harness) Do(method, path string, headers map[string]string, body []byte) *fasthttp.Response {
	return do(h.Gateway.Handler(), method, path, headers, body)
}

// DoAdmin invokes the admin listener's handler chain directly in-process. The
// gateway must be started with the admin listener enabled.
func (h *Harness) DoAdmin(method, path string, headers map[string]string, body []byte) *fasthttp.Response {
	return do(h.Gateway.AdminHandler(), method, path, headers, body)
}

func do(handler fasthttp.RequestHandler, method, path string, headers map[string]string, body []byte) *fasthttp.Response {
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
	handler(&ctx)
	var out fasthttp.Response
	ctx.Response.Header.CopyTo(&out.Header)
	if ctx.Response.IsBodyStream() {
		var buf bytes.Buffer
		_ = ctx.Response.BodyWriteTo(&buf)
		out.SetBodyRaw(buf.Bytes())
	} else {
		out.SetBodyRaw(bytes.Clone(ctx.Response.Body()))
	}
	return &out
}

// DefaultMockUpstream returns a minimal OpenAI-compatible chat completions handler
// supporting both non-streaming JSON and SSE streaming responses.
func DefaultMockUpstream() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req map[string]any
		_ = json.NewDecoder(r.Body).Decode(&req)
		model, _ := req["model"].(string)
		if model == "" {
			model = "gpt-4o-mini"
		}
		stream, _ := req["stream"].(bool)
		if stream {
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			flusher, _ := w.(http.Flusher)
			chunks := []string{
				`data: {"id":"chatcmpl-mock","object":"chat.completion.chunk","created":1700000000,"model":"` + model + `","choices":[{"index":0,"delta":{"role":"assistant","content":"hello "},"finish_reason":null}]}` + "\n\n",
				`data: {"id":"chatcmpl-mock","object":"chat.completion.chunk","created":1700000000,"model":"` + model + `","choices":[{"index":0,"delta":{"content":"o2router"},"finish_reason":"stop"}],"usage":{"prompt_tokens":10,"completion_tokens":4,"total_tokens":14}}` + "\n\n",
				"data: [DONE]\n\n",
			}
			for _, c := range chunks {
				_, _ = io.WriteString(w, c)
				if flusher != nil {
					flusher.Flush()
				}
			}
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id":      "chatcmpl-mock",
			"object":  "chat.completion",
			"created": 1700000000,
			"model":   model,
			"choices": []map[string]any{
				{
					"index": 0,
					"message": map[string]any{
						"role":    "assistant",
						"content": "hello from o2router mock",
					},
					"finish_reason": "stop",
				},
			},
			"usage": map[string]any{
				"prompt_tokens":     12,
				"completion_tokens": 5,
				"total_tokens":      17,
			},
		})
	})
}
