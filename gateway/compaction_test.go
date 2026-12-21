package gateway_test

import (
	"net/http"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/framework/configstore"
	"github.com/maximhq/bifrost/framework/configstore/tables"
	"github.com/maximhq/bifrost/plugins/routing/complexity"
	"github.com/stretchr/testify/require"

	"github.com/ahmedabdou14/o2router/gateway"
	"github.com/ahmedabdou14/o2router/internal/compactapi"
	"github.com/ahmedabdou14/o2router/plugins/compaction"
	"github.com/ahmedabdou14/o2router/testkit"
)

const fittingHistory = `{"model":"openai/gpt-4o","messages":[{"role":"user","content":"hello"}]}`

func oversizedHistory() string {
	return `{"model":"openai/gpt-4o","messages":[{"role":"user","content":"` + strings.Repeat("old ", 600) + `"},{"role":"assistant","content":"ok"},{"role":"user","content":"now"}]}`
}

func compactPreflightHarness(t *testing.T, rules ...tables.TableRoutingRule) (*testkit.Harness, func(string, int, string, int32)) {
	t.Helper()
	p, err := compaction.New(compaction.Config{
		InputBudgets: map[string]int{"openai/gpt-4o": 1000}, KeepRecentTurns: 1,
		SummarizerModel: "openai/gpt-4o-mini", SummarizerInputBytes: 16000,
	})
	require.NoError(t, err)
	f := compaction.Factory()
	var calls atomic.Int32
	mock := testkit.DefaultMockUpstream()
	h := testkit.Prepare(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			calls.Add(1)
		}
		mock.ServeHTTP(w, r)
	}), gateway.WithPlugin(p, f.Placement, f.Order))
	editBifrostConfig(t, h, func(cfg map[string]any) {
		cfg["config_store"] = map[string]any{"enabled": true, "type": "sqlite", "config": map[string]any{"path": filepath.Join(h.AppDir, "config.db")}}
		cfg["mcp"] = map[string]any{"tool_manager_config": map[string]any{"disable_auto_tool_inject": true}}
		cfg["governance"].(map[string]any)["routing_rules"] = rules
	})
	require.NoError(t, h.Gateway.Bootstrap(t.Context()))
	return h, func(path string, status int, body string, wantCalls int32) {
		t.Helper()
		resp := h.Do(http.MethodPost, path, map[string]string{"Content-Type": "application/json"}, []byte(body))
		require.Equal(t, wantCalls, calls.Swap(0), "provider calls")
		require.Equal(t, status, resp.StatusCode(), "status for %s", path)
	}
}

func TestCompactPreflightInjectedTools(t *testing.T) {
	h, post := compactPreflightHarness(t)
	srv := h.Gateway.Server()
	tool := schemas.ChatTool{Type: schemas.ChatToolTypeFunction, Function: &schemas.ChatToolFunction{
		Name: "echo", Parameters: &schemas.ToolFunctionParameters{Type: "object"},
	}}
	require.NoError(t, srv.Client.RegisterMCPTool("echo", "echo", func(any) (string, error) { return "done", nil }, tool))
	record, ok := srv.Config.LiveStore.Collections.Providers.Get("openai")
	require.True(t, ok)
	provider := record.Config
	provider.InjectedTools = []schemas.InjectedTool{{Name: "echo", MCPClientName: "bifrostInternal", ToolName: "echo"}}
	require.NoError(t, srv.Config.UpdateProviderConfig(t.Context(), "openai", provider))

	post(compactapi.Path, 200, fittingHistory, 0)
	post(compactapi.Path, 400, oversizedHistory(), 0)
	post("/v1/chat/completions", 200, fittingHistory, 1)
	require.NoError(t, srv.Config.UpdateProviderConfig(t.Context(), "openai", record.Config))
	require.NoError(t, srv.Config.AddProvider(t.Context(), "vllm", configstore.ProviderConfig{InjectedTools: provider.InjectedTools}))
	post(compactapi.Path, 200, oversizedHistory(), 1)
}

func TestCompactPreflightRouting(t *testing.T) {
	rule := tables.TableRoutingRule{
		ID: "tier", Name: "tier", Scope: "global", CelExpression: `complexity_tier == "SIMPLE"`,
		Targets: []tables.TableRoutingTarget{{Model: new("gpt-4o"), Weight: 1}},
	}
	h, post := compactPreflightHarness(t, rule)
	ctx := t.Context()
	srv := h.Gateway.Server()
	store := srv.Config.ConfigStore
	cfg := complexity.DefaultAnalyzerConfig()
	cfg.LLM = &configstore.ComplexityLLMConfig{Provider: "openai", Model: "fallback-model"}
	require.NoError(t, store.UpdateComplexityAnalyzerConfig(ctx, &cfg))
	require.NoError(t, srv.ReloadComplexityAnalyzerConfig(ctx))
	post(compactapi.Path, 200, fittingHistory, 0)

	cfg.Classifier = "llm"
	require.NoError(t, store.UpdateComplexityAnalyzerConfig(ctx, &cfg))
	require.NoError(t, srv.ReloadComplexityAnalyzerConfig(ctx))
	post("/v1/chat/completions", 200, fittingHistory, 2)
	post(compactapi.Path, 503, fittingHistory, 0)
	post(compactapi.Path, 503, oversizedHistory(), 0)

	rule.CelExpression = `model == "complexity_tier"`
	require.NoError(t, store.UpdateRoutingRule(ctx, &rule))
	require.NoError(t, srv.ReloadRoutingRule(ctx, rule.ID))
	post(compactapi.Path, 200, fittingHistory, 0)

	router := &configstore.ModelRouter{ID: "choice", Name: "choice", ComplexityAnalyzerConfig: cfg}
	require.NoError(t, store.CreateModelRouter(ctx, router))
	require.NoError(t, srv.ReloadModelRouter(ctx, router.ID))
	post(compactapi.Path, 200, fittingHistory, 0)
	require.NoError(t, store.SetModelRouterRouting(ctx, router.ID, configstore.ModelRouterRouting{Enabled: true, Scope: "global"}))
	require.NoError(t, srv.ReloadModelRouterRouting(ctx, router.ID))
	post("/v1/chat/completions", 200, fittingHistory, 2)
	post(compactapi.Path, 503, fittingHistory, 0)
	require.NoError(t, store.DeleteModelRouter(ctx, router.ID))
	require.NoError(t, srv.RemoveModelRouter(ctx, router.ID))
	post(compactapi.Path, 200, fittingHistory, 0)
}
