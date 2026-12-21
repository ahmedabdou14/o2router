package gateway_test

import (
	"context"
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/valyala/fasthttp"

	"github.com/ahmedabdou14/o2router/cluster"
	"github.com/ahmedabdou14/o2router/edge"
	"github.com/ahmedabdou14/o2router/gateway"
	"github.com/ahmedabdou14/o2router/testkit"
)

type startupGate struct {
	cluster.NoopBus
	entered, resume chan struct{}
}

func (b startupGate) Recent(ctx context.Context, topic string, _ int) ([]cluster.Event, error) {
	if topic == cluster.TopicConfig {
		close(b.entered)
		select {
		case <-b.resume:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	return nil, nil
}

func TestConcurrentRunLeavesOwnerInControl(t *testing.T) {
	// Stop the first Run after the gate, before it can listen or relay signals.
	file := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	gate := startupGate{entered: make(chan struct{}), resume: make(chan struct{})}
	g, err := gateway.New(quiet, gateway.WithAppDir(filepath.Join(file, "data")),
		gateway.WithCluster(cluster.Config{Enabled: true}), gateway.WithClusterBus(gate))
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- g.Run(t.Context()) }()
	select {
	case <-gate.entered:
	case err := <-done:
		t.Fatalf("first Run returned before startup: %v", err)
	}
	err = g.Run(t.Context())
	close(gate.resume)
	if err == nil || !strings.Contains(err.Error(), "already running") {
		t.Errorf("second Run = %v", err)
	}
	if err := <-done; err == nil || !strings.Contains(err.Error(), "bootstrap bifrost") {
		t.Fatalf("first Run lost ownership of startup: %v", err)
	}
}

type countedPlugin struct {
	name  string
	calls int
}

func (p *countedPlugin) GetName() string { return p.name }
func (p *countedPlugin) Cleanup() error {
	p.calls++
	return nil
}

func TestEmbeddedShutdown(t *testing.T) {
	for _, fail := range []bool{false, true} {
		llm := &tracePlugin{name: "llm"}
		base := &countedPlugin{name: "base"}
		opts := []gateway.Option{
			adminOn,
			gateway.WithPlugin(llm, schemas.PluginPlacementPreBuiltin, 0),
			gateway.WithPlugin(base, schemas.PluginPlacementPostBuiltin, 0),
		}
		if fail {
			opts = append(opts, gateway.WithRoute("POST", "/v1/chat/completions", func(*fasthttp.RequestCtx) {}))
		}
		g := testkit.Prepare(t, nil, opts...).Gateway
		if err := g.Bootstrap(t.Context()); (err != nil) != fail {
			t.Fatalf("Bootstrap = %v, expected failure = %v", err, fail)
		}
		if !fail {
			if err := g.Close(); err != nil {
				t.Fatal(err)
			}
		}
		if g.Handler() != nil || g.AdminHandler() != nil {
			t.Error("an inactive gateway published a handler")
		}
		if g.Server().Ctx.Err() == nil {
			t.Error("Bifrost server context survived shutdown")
		}
		if err := g.Close(); err != nil {
			t.Fatal(err)
		}
		if llm.calls != 1 || base.calls != 1 {
			t.Errorf("cleanup calls = %d (LLM), %d (base), want one each", llm.calls, base.calls)
		}
	}
}

type tracePlugin struct {
	name        string
	shortCutPre bool
	calls       int

	mu     sync.Mutex
	events []string
}

var _ schemas.LLMPlugin = (*tracePlugin)(nil)

func (p *tracePlugin) GetName() string { return p.name }
func (p *tracePlugin) Cleanup() error {
	p.calls++
	return nil
}

func (p *tracePlugin) PreRequestHook(_ *schemas.BifrostContext, _ *schemas.BifrostRequest) error {
	return nil
}

func (p *tracePlugin) PreLLMHook(_ *schemas.BifrostContext, req *schemas.BifrostRequest) (*schemas.BifrostRequest, *schemas.LLMPluginShortCircuit, error) {
	p.mu.Lock()
	p.events = append(p.events, "pre:"+p.name)
	p.mu.Unlock()
	if p.shortCutPre {
		return req, &schemas.LLMPluginShortCircuit{
			Error: &schemas.BifrostError{
				StatusCode: new(429),
				Error:      &schemas.ErrorField{Message: "short-circuited by " + p.name},
			},
		}, nil
	}
	return req, nil, nil
}

func (p *tracePlugin) PostLLMHook(_ *schemas.BifrostContext, resp *schemas.BifrostResponse, bifrostErr *schemas.BifrostError) (*schemas.BifrostResponse, *schemas.BifrostError, error) {
	p.mu.Lock()
	p.events = append(p.events, "post:"+p.name)
	p.mu.Unlock()
	return resp, bifrostErr, nil
}

func (p *tracePlugin) Events() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]string(nil), p.events...)
}

// TestBifrostSeam_LLMPostIffPreAndOrdering pins the Bifrost contract O2 Router
// relies on: PreLLM runs in placement/order sequence, PostLLM unwinds in reverse
// onion order, and a plugin's PostLLM runs only if its PreLLM ran.
func TestBifrostSeam_LLMPostIffPreAndOrdering(t *testing.T) {
	outer := &tracePlugin{name: "outer"}
	blocker := &tracePlugin{name: "blocker", shortCutPre: true}
	inner := &tracePlugin{name: "inner"}

	h := testkit.Start(t, nil,
		gateway.WithPlugin(outer, schemas.PluginPlacementPreBuiltin, math.MinInt),
		gateway.WithPlugin(blocker, schemas.PluginPlacementPreBuiltin, 10),
		gateway.WithPlugin(inner, schemas.PluginPlacementPostBuiltin, math.MaxInt),
	)

	body := []byte(`{"model":"openai/gpt-4o-mini","messages":[{"role":"user","content":"hi"}]}`)
	resp := h.Do("POST", "/v1/chat/completions", map[string]string{"Content-Type": "application/json"}, body)
	if resp.StatusCode() != 429 {
		t.Fatalf("expected 429 from blocker, got %d: %s", resp.StatusCode(), string(resp.Body()))
	}

	if got := strings.Join(outer.Events(), ","); got != "pre:outer,post:outer" {
		t.Fatalf("outer plugin did not observe symmetric Pre+Post onion: %q", got)
	}
	if got := strings.Join(inner.Events(), ","); got != "" {
		t.Fatalf("inner plugin after short-circuit should not run Pre or Post, got %q", got)
	}
}

// TestBifrostSeam_EndToEndChatAndLivez verifies zero-config O2 Router serves stock
// OpenAI chat completions and /livez cleanly in-process.
func TestBifrostSeam_EndToEndChatAndLivez(t *testing.T) {
	h := testkit.Start(t, nil,
		gateway.WithEdge(edge.Config{
			Mode:                 edge.ModeAllowlist,
			AllowedGroups:        []edge.RouteGroup{edge.GroupHealth, edge.GroupInference},
			HardenHeaders:        true,
			StripUpstreamHeaders: true,
		}),
	)

	livez := h.Do("GET", "/livez", nil, nil)
	if livez.StatusCode() != 200 {
		t.Fatalf("expected /livez 200, got %d", livez.StatusCode())
	}

	// The public listener never serves the admin API.
	admin := h.Do("GET", "/api/providers", nil, nil)
	if admin.StatusCode() != 404 {
		t.Fatalf("expected /api/providers 404 in allowlist mode, got %d", admin.StatusCode())
	}

	body := []byte(`{"model":"openai/gpt-4o-mini","messages":[{"role":"user","content":"ping"}]}`)
	resp := h.Do("POST", "/v1/chat/completions", map[string]string{"Content-Type": "application/json"}, body)
	if resp.StatusCode() != 200 {
		t.Fatalf("expected 200 chat completion, got %d: %s", resp.StatusCode(), string(resp.Body()))
	}
	var parsed map[string]any
	if err := json.Unmarshal(resp.Body(), &parsed); err != nil {
		t.Fatalf("invalid chat completion JSON: %v", err)
	}

	// x-bf-vk survives StripUpstreamHeaders: Bifrost refuses a key it does not know.
	resp = h.Do("POST", "/v1/chat/completions", map[string]string{
		"Content-Type": "application/json",
		"x-bf-vk":      "vk-preserved",
	}, body)
	if resp.StatusCode() != 401 || !strings.Contains(string(resp.Body()), "access_not_found") {
		t.Fatalf("expected Bifrost to refuse the unknown key, got %d: %s", resp.StatusCode(), resp.Body())
	}
}
