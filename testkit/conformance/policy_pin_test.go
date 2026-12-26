package conformance_test

import (
	"context"
	"fmt"
	"io"
	"math"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fasthttp/websocket"
	"github.com/maximhq/bifrost/core/schemas"

	"github.com/ahmedabdou14/o2router/edge"
	"github.com/ahmedabdou14/o2router/gateway"
	"github.com/ahmedabdou14/o2router/plugin"
	"github.com/ahmedabdou14/o2router/plugins/limits"
	"github.com/ahmedabdou14/o2router/testkit"
)

// hookWitness is an external plugin that records the policy each hook reads.
type hookWitness struct {
	mu       sync.Mutex
	seen     map[string][]string
	admitted func()
}

func (w *hookWitness) note(hook string, ctx *schemas.BifrostContext) {
	policy := plugin.PolicyFrom(ctx, w, "startup fallback")
	w.mu.Lock()
	defer w.mu.Unlock()
	if !slices.Contains(w.seen[hook], policy) {
		w.seen[hook] = append(w.seen[hook], policy)
	}
}

func (*hookWitness) GetName() string        { return "acme.witness" }
func (*hookWitness) Cleanup() error         { return nil }
func (*hookWitness) PolicySection() string  { return "witness" }
func (*hookWitness) PolicyFields() []string { return []string{"revision"} }

func (*hookWitness) CompilePolicy(_ context.Context, raw any) (any, error) {
	var cfg struct {
		Revision string `json:"revision"`
	}
	err := plugin.Deps{}.DecodeSection(raw, &cfg)
	return cfg.Revision, err
}

func (w *hookWitness) HTTPTransportPreAuthHook(ctx *schemas.BifrostContext, _ *schemas.HTTPRequest) (*schemas.HTTPResponse, error) {
	w.note("pre auth", ctx)
	w.admitted()
	return nil, nil
}

func (w *hookWitness) HTTPTransportPreHook(ctx *schemas.BifrostContext, _ *schemas.HTTPRequest) (*schemas.HTTPResponse, error) {
	w.note("transport pre", ctx)
	return nil, nil
}

func (w *hookWitness) HTTPTransportPostHook(ctx *schemas.BifrostContext, _ *schemas.HTTPRequest, _ *schemas.HTTPResponse) error {
	w.note("transport post", ctx)
	return nil
}

func (w *hookWitness) HTTPTransportResponseHeadersHook(ctx *schemas.BifrostContext, _ *schemas.HTTPRequest, _ *schemas.HTTPResponseMetadata) error {
	w.note("response headers", ctx)
	return nil
}

func (w *hookWitness) HTTPTransportStreamChunkHook(ctx *schemas.BifrostContext, _ *schemas.HTTPRequest, chunk *schemas.BifrostStreamChunk) (*schemas.BifrostStreamChunk, error) {
	w.note("stream chunk", ctx)
	return chunk, nil
}

func (w *hookWitness) PreRequestHook(ctx *schemas.BifrostContext, _ *schemas.BifrostRequest) error {
	w.note("pre request", ctx)
	return nil
}

func (w *hookWitness) PreLLMHook(ctx *schemas.BifrostContext, req *schemas.BifrostRequest) (*schemas.BifrostRequest, *schemas.LLMPluginShortCircuit, error) {
	w.note("pre llm", ctx)
	return req, nil, nil
}

func (w *hookWitness) PostLLMHook(ctx *schemas.BifrostContext, resp *schemas.BifrostResponse, err *schemas.BifrostError) (*schemas.BifrostResponse, *schemas.BifrostError, error) {
	w.note("post llm", ctx)
	return resp, err, nil
}

func TestEveryHookReadsTheAdmittedPolicy(t *testing.T) {
	hooks := []string{"pre auth", "transport pre", "pre request", "pre llm", "post llm", "response headers", "transport post"}
	t.Run("response", func(t *testing.T) { checkHookPolicies(t, false, hooks) })
	t.Run("interrupted stream", func(t *testing.T) { checkHookPolicies(t, true, append(hooks, "stream chunk")) })
}

// checkHookPolicies reloads twice: before a request, so its policy differs from
// the startup policy, and inside its first hook, so it differs from the active one.
func checkHookPolicies(t *testing.T, stream bool, hooks []string) {
	t.Helper()
	mock := testkit.DefaultMockUpstream()
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if handleModelsList(w, r) {
			return
		}
		if !stream {
			mock.ServeHTTP(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, `data: {"id":"a","object":"chat.completion.chunk","model":"gpt-4o","choices":[{"index":0,"delta":{"content":"partial"}}]}`+"\n\n")
		w.(http.Flusher).Flush()
		panic(http.ErrAbortHandler)
	})
	revision := func(name string) gateway.FileConfig {
		return gateway.FileConfig{Plugins: map[string]any{"witness": map[string]any{"enabled": true, "revision": name}}}
	}
	next := revision("startup")
	w := &hookWitness{seen: map[string][]string{}}
	// The earliest possible position still sees the pin.
	h := testkit.Start(t, upstream, gateway.WithPlugin(w, schemas.PluginPlacementPreBuiltin, math.MinInt),
		gateway.WithPolicyProvider(next, func(context.Context) (gateway.FileConfig, error) { return next, nil }))
	reload := func(name string) {
		next = revision(name)
		if err := h.Gateway.ReloadPolicy(t.Context()); err != nil {
			t.Error(err)
		}
	}
	reload("admitted")
	w.admitted = func() { reload("later") }
	h.Do(http.MethodPost, "/v1/chat/completions", map[string]string{"Content-Type": "application/json"},
		fmt.Appendf(nil, `{"model":"openai/gpt-4o","stream":%t,"messages":[{"role":"user","content":"hi"}]}`, stream))

	w.mu.Lock()
	defer w.mu.Unlock()
	for _, hook := range hooks {
		if !slices.Equal(w.seen[hook], []string{"admitted"}) {
			t.Errorf("%s hook read %q, want only the admitted policy", hook, w.seen[hook])
		}
	}
}

// Bifrost starts each WebSocket turn without the upgrade request's values, and a
// socket can outlive many reloads.
func TestReloadedPolicyReachesOpenWebSocket(t *testing.T) {
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if handleModelsList(w, r) {
			return
		}
		if websocket.IsWebSocketUpgrade(r) {
			http.Error(w, "HTTP only", http.StatusUpgradeRequired)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = io.WriteString(w, `{"error":{"message":"reached the upstream","type":"invalid_request_error"}}`)
	})
	e := defaultEdgeConfig()
	e.AllowedGroups = append(e.AllowedGroups, edge.GroupRealtime)
	revision := func(rpm int) gateway.FileConfig {
		return gateway.FileConfig{Edge: &e, Plugins: map[string]any{
			"limits": limits.Config{Enabled: true, Rules: []limits.ScopeRule{{Scope: "vk", RequestsPerMinute: rpm}}},
		}}
	}
	next := revision(100)
	s := startFullStack(t, upstream, stackConfig{
		edgeCfg:   &e,
		limitsCfg: next.Plugins["limits"].(limits.Config),
		extraOpts: []gateway.Option{gateway.WithPolicyProvider(next, func(context.Context) (gateway.FileConfig, error) { return next, nil })},
	})
	url := "ws" + strings.TrimPrefix(startTCPGateway(t, s.Gateway), "http") + "/v1/responses"
	c, resp, err := websocket.DefaultDialer.DialContext(t.Context(), url, http.Header{"X-Bf-Vk": []string{"sk-bf-test-turns"}})
	if resp != nil {
		_ = resp.Body.Close()
	}
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	turn := func(want string) {
		t.Helper()
		if err := c.WriteJSON(map[string]string{"type": "response.create", "model": "openai/gpt-4o", "input": "hi"}); err != nil {
			t.Fatal(err)
		}
		_ = c.SetReadDeadline(time.Now().Add(4 * time.Second))
		if _, raw, err := c.ReadMessage(); err != nil || !strings.Contains(string(raw), want) {
			t.Fatalf("got %s (%v), want %s", raw, err, want)
		}
	}
	turn("reached the upstream")
	next = revision(1)
	if err := s.Gateway.ReloadPolicy(t.Context()); err != nil {
		t.Fatal(err)
	}
	turn("429")
}
