package conformance_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ahmedabdou14/o2router/gateway"
	"github.com/ahmedabdou14/o2router/plugins/apikeys"
	"github.com/ahmedabdou14/o2router/plugins/limits"
	"github.com/ahmedabdou14/o2router/plugins/pii"
	"github.com/ahmedabdou14/o2router/plugins/routing"
	"github.com/ahmedabdou14/o2router/plugins/usage"
)

func TestPolicyPromotionAndRollbackDuringStream(t *testing.T) {
	firstChunk, release := make(chan struct{}), make(chan struct{})
	unblock := sync.OnceFunc(func() { close(release) })
	defer unblock()
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if handleModelsList(w, r) {
			return
		}
		var req struct {
			Model  string `json:"model"`
			Stream bool   `json:"stream"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Error(err)
			return
		}
		if req.Stream {
			w.Header().Set("Content-Type", "text/event-stream")
			fmt.Fprintf(w, "data: {\"id\":\"a\",\"object\":\"chat.completion.chunk\",\"model\":%q,\"choices\":[{\"index\":0,\"delta\":{\"content\":\"Started \"}}]}\n\n", req.Model)
			w.(http.Flusher).Flush()
			close(firstChunk)
			select {
			case <-release:
			case <-r.Context().Done():
				return
			}
			fmt.Fprintf(w, "data: {\"id\":\"a\",\"object\":\"chat.completion.chunk\",\"model\":%q,\"choices\":[{\"index\":0,\"delta\":{\"content\":\"<EMAIL_ADDRESS_1>\"}}]}\n\n", req.Model)
			fmt.Fprintf(w, "data: {\"id\":\"a\",\"object\":\"chat.completion.chunk\",\"model\":%q,\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"stop\"}],\"usage\":{\"prompt_tokens\":3,\"completion_tokens\":1,\"total_tokens\":4}}\n\ndata: [DONE]\n\n", req.Model)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"id":"b","object":"chat.completion","model":%q,"choices":[{"index":0,"message":{"role":"assistant","content":"ok"},"finish_reason":"stop"}],"usage":{"prompt_tokens":3,"completion_tokens":1,"total_tokens":4}}`, req.Model)
	})
	edgeCfg := defaultEdgeConfig()
	edgeCfg.AllowedCIDRs = []string{"127.0.0.0/8"}
	doc := func(model, mode string, slots int) gateway.FileConfig {
		cfg := edgeCfg
		return gateway.FileConfig{Edge: &cfg, Plugins: map[string]any{
			"routing": routing.Config{Enabled: true, Presets: map[string]routing.Preset{"stable": {Models: []string{"openai/" + model}, FirstTokenTimeout: 3 * time.Second}}},
			"pii":     pii.Config{Enabled: true, Mode: pii.Mode(mode), Timeout: 1500 * time.Millisecond},
			"limits": limits.Config{
				Enabled: true, Rules: []limits.ScopeRule{{Scope: "global"}},
				Overrides: map[string]limits.ScopeRule{"global:global": {MaxInFlight: slots}},
			},
		}}
	}
	initial := doc("gpt-4o", "mask_restore", 1)
	next := initial
	s := startFullStack(t, upstream, stackConfig{
		edgeCfg:    &edgeCfg,
		routingCfg: initial.Plugins["routing"].(routing.Config),
		piiCfg:     initial.Plugins["pii"].(pii.Config),
		limitsCfg:  initial.Plugins["limits"].(limits.Config),
		extraOpts: []gateway.Option{gateway.WithPolicyProvider(initial, func(context.Context) (gateway.FileConfig, error) {
			return next, nil
		})},
	})
	headers := map[string]string{"Content-Type": "application/json"}
	request := func(stream bool, text string) (int, string) {
		resp := s.Do(http.MethodPost, "/v1/chat/completions", headers, fmt.Appendf(nil,
			`{"model":"@preset/stable","stream":%t,"messages":[{"role":"user","content":%q}]}`, stream, text))
		return resp.StatusCode(), string(resp.Body())
	}
	old := make(chan string, 1)
	go func() {
		status, body := request(true, "Write to alice@example.org")
		old <- fmt.Sprintf("%d %s", status, body)
	}()
	select {
	case <-firstChunk:
	case result := <-old:
		t.Fatalf("stream ended before first chunk: %s", result)
	case <-time.After(5 * time.Second):
		t.Fatal("upstream did not produce first chunk")
	}
	key := s.Gateway.Status().Value("policy")
	next = doc("gpt-4o-mini", "invalid-mode", 2)
	if err := s.Gateway.ReloadPolicy(t.Context()); err == nil || key != s.Gateway.Status().Value("policy") {
		t.Fatal("invalid revision published")
	}
	if status, _ := request(false, "held slot"); status != http.StatusTooManyRequests {
		t.Fatalf("old revision must still hold the global slot, got %d", status)
	}
	next = doc("gpt-4o-mini", "block", 2)
	next.Edge.AllowedCIDRs = []string{"198.51.100.0/24"}
	if err := s.Gateway.ReloadPolicy(t.Context()); err != nil {
		t.Fatal(err)
	}
	if status, body := request(false, "clean"); status != http.StatusForbidden || !strings.Contains(body, "address_not_allowed") {
		t.Fatalf("reloaded edge CIDRs did not deny this caller: %d %s", status, body)
	}
	next = doc("gpt-4o-mini", "block", 2)
	if err := s.Gateway.ReloadPolicy(t.Context()); err != nil {
		t.Fatal(err)
	}
	if status, body := request(false, "alice@example.org"); status != http.StatusBadRequest || !strings.Contains(body, "pii_detected") {
		t.Fatalf("promoted PII policy: %d %s", status, body)
	}
	if status, body := request(false, "clean"); status != http.StatusOK || !strings.Contains(body, "gpt-4o-mini") {
		t.Fatalf("promoted target or limit: %d %s", status, body)
	}
	unblock()
	select {
	case body := <-old:
		if !strings.HasPrefix(body, "200 ") || !strings.Contains(body, "[DONE]") || !strings.Contains(body, "alice@example.org") {
			t.Fatalf("original stream did not finish and restore under its pinned policy: %s", body)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("original stream did not finish")
	}
	next = initial
	if err := s.Gateway.ReloadPolicy(t.Context()); err != nil {
		t.Fatal(err)
	}
	if status, body := request(false, "alice@example.org"); status != http.StatusOK || !strings.Contains(body, `"gpt-4o"`) {
		t.Fatalf("rollback: %d %s", status, body)
	}
	// Denied requests do not reach the usage plugin. The three served calls
	// must settle once each at the revision that answered.
	counts := map[string]int{}
	for _, ev := range waitUsageEvents(t, s, 3) {
		if ev.Outcome != usage.OutcomeSuccess || ev.InputTokens != 3 || ev.OutputTokens != 1 {
			t.Fatalf("wrong usage: %+v", ev)
		}
		counts[ev.Model]++
	}
	if counts["gpt-4o"] != 2 || counts["gpt-4o-mini"] != 1 {
		t.Fatalf("served revision counts: %v", counts)
	}
	assertZeroInFlight(t, s.Limits)
}

func TestReloadPolicyTenantPIIFloor(t *testing.T) {
	cfg := pii.Config{Enabled: true, Mode: pii.ModeMaskRestore, Entities: []pii.Entity{pii.EntityIPAddress}}
	p, err := pii.New(cfg, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	doc := func(cfg pii.Config) gateway.FileConfig {
		return gateway.FileConfig{Plugins: map[string]any{"pii": cfg}}
	}
	active := doc(cfg)
	env := startKeysGateway(t, []apikeys.StaticKey{
		{ID: "weak", Customer: apikeys.Scope{ID: "a"}, AllowedModels: []string{"*"}},
		{ID: "inherit", Customer: apikeys.Scope{ID: "a"}, AllowedModels: []string{"*"}},
		{ID: "other", Customer: apikeys.Scope{ID: "b"}, AllowedModels: []string{"*"}},
	}, gateway.WithPlugin(p, pii.Factory().Placement, pii.Factory().Order),
		gateway.WithPolicyProvider(active, func(context.Context) (gateway.FileConfig, error) { return active, nil }))
	call := func(key, text string, want int) {
		t.Helper()
		resp := env.h.Do(http.MethodPost, "/v1/chat/completions",
			map[string]string{"Content-Type": "application/json", "Authorization": "Bearer " + env.secrets[key]},
			fmt.Appendf(nil, `{"model":"openai/gpt-4o","messages":[{"role":"user","content":%q}]}`, text))
		if resp.StatusCode() != want || (want == http.StatusBadRequest && !strings.Contains(string(resp.Body()), "pii_detected")) {
			t.Fatalf("key %q got %d: %s", key, resp.StatusCode(), resp.Body())
		}
	}
	const email = "alice@example.org"
	call("weak", email, http.StatusOK)
	cfg.Overrides = map[string]pii.ScopePolicy{
		"customer:a":      {Mode: pii.ModeBlock, Entities: []pii.Entity{pii.EntityEmail}},
		"key:inlk_weak":   {Mode: pii.ModeMaskRestore, Entities: []pii.Entity{pii.EntityCreditCard}},
		"vk:inlk_inherit": {},
	}
	active = doc(cfg)
	if err := env.h.Gateway.ReloadPolicy(t.Context()); err != nil {
		t.Fatal(err)
	}
	call("weak", email, http.StatusBadRequest)
	call("inherit", email, http.StatusBadRequest)
	call("weak", "test card 4111 1111 1111 1111", http.StatusBadRequest)
	call("other", email, http.StatusOK)
	if got := len(env.upstream.snapshot()); got != 2 {
		t.Fatalf("expected only two admitted requests at the provider, got %d", got)
	}
}
