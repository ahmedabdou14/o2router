package conformance_test

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"math"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/framework/configstore/tables"
	"github.com/maximhq/bifrost/framework/modelcatalog"
	"github.com/maximhq/bifrost/framework/modelcatalog/datasheet"

	"github.com/ahmedabdou14/o2router/cluster"
	"github.com/ahmedabdou14/o2router/gateway"
	"github.com/ahmedabdou14/o2router/plugin"
	"github.com/ahmedabdou14/o2router/plugins/limits"
	"github.com/ahmedabdou14/o2router/testkit"
)

// TestBudgets_EndToEnd prices real responses with Bifrost's model catalog,
// refuses the request after the budget with 402, and publishes each budget
// alert once on the cluster bus without the caller's key.
func TestBudgets_EndToEnd(t *testing.T) {
	t.Parallel()
	const secret = "sk-bf-e2e-budget-secret"
	status := plugin.NewStatusRegistry()
	f := limits.Factory()
	plugin, err := f.New(t.Context(), map[string]any{
		"enabled": true,
		"rules": []any{map[string]any{
			"scope":   "vk",
			"budgets": []any{map[string]any{"window": "monthly", "limit_usd": 0.05, "alert_thresholds": []any{0.5}}},
		}},
	}, plugin.Deps{Logger: slog.New(slog.NewTextHandler(io.Discard, nil)), Status: status})
	if err != nil {
		t.Fatal(err)
	}
	block := true
	bus := cluster.NewMemoryBus("node-b", 50)
	h := testkit.Prepare(t, nil,
		gateway.WithAdminAPI(gateway.AdminAPIConfig{Enabled: true}),
		gateway.WithStatusRegistry(status),
		gateway.WithCluster(cluster.Config{Enabled: true, NodeID: "node-b", OnNonScalable: "warn", BlockSingleNodeGovernance: &block}),
		gateway.WithClusterBus(bus),
		gateway.WithPlugin(plugin, f.Placement, f.Order))
	// $0.001 per token: the mock bills 17 tokens per response and 14 per stream.
	pricing := `{"gpt-4o-mini":{"provider":"openai","mode":"chat","input_cost_per_token":0.001,"output_cost_per_token":0.001}}`
	if err := os.WriteFile(filepath.Join(h.AppDir, "pricing.json"), []byte(pricing), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := h.Gateway.Bootstrap(t.Context()); err != nil {
		t.Fatal(err)
	}

	headers := map[string]string{"Content-Type": "application/json", "x-bf-vk": secret}
	plain := []byte(`{"model":"openai/gpt-4o-mini","messages":[{"role":"user","content":"hi"}]}`)
	stream := []byte(`{"model":"openai/gpt-4o-mini","stream":true,"messages":[{"role":"user","content":"hi"}]}`)
	// Spend after each: $0.017, $0.031 (past half), $0.048, $0.062 (past the limit).
	for i, body := range [][]byte{plain, stream, plain, stream} {
		if resp := h.Do("POST", "/v1/chat/completions", headers, body); resp.StatusCode() != http.StatusOK {
			t.Fatalf("request %d: %d %s", i, resp.StatusCode(), resp.Body())
		}
	}
	resp := h.Do("POST", "/v1/chat/completions", headers, plain)
	if resp.StatusCode() != http.StatusPaymentRequired || !strings.Contains(string(resp.Body()), "budget_exceeded") {
		t.Fatalf("after the budget: %d %s", resp.StatusCode(), resp.Body())
	}
	now := time.Now().UTC()
	untilNextMonth := time.Date(now.Year(), now.Month()+1, 1, 0, 0, 0, 0, time.UTC).Sub(now)
	if got := string(resp.Header.Peek("Retry-After")); got == "" || got == "1" && untilNextMonth > 2*time.Second {
		t.Fatalf("Retry-After = %q, want the seconds until next month", got)
	}

	st := status.Snapshot()["limits"].(map[string]any)
	if st["cost_micro_usd_settled_total"] != int64(62_000) || st["budget_alerts_total"] != int64(2) || st["budget_refused_total"] != int64(1) {
		t.Fatalf("limits status = %v", st)
	}

	var events struct {
		NodeID string          `json:"node_id"`
		Events []cluster.Event `json:"events"`
	}
	deadline := time.Now().Add(5 * time.Second)
	var raw []byte
	for time.Now().Before(deadline) {
		r := h.DoAdmin("GET", "/api/o2router/cluster/events?topic=budget", nil, nil)
		raw = r.Body()
		if err := json.Unmarshal(raw, &events); err != nil {
			t.Fatalf("events: %d %s", r.StatusCode(), raw)
		}
		if len(events.Events) >= 2 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if len(events.Events) != 2 {
		t.Fatalf("budget events = %s", raw)
	}
	types := map[string]bool{}
	for _, ev := range events.Events {
		types[ev.Type] = true
		if ev.NodeID != "node-b" || ev.Topic != cluster.TopicBudget || ev.TargetType != "vk" || ev.TargetID != "e2e-budget-secret" {
			t.Fatalf("event = %+v", ev)
		}
	}
	if !types["budget.threshold"] || !types["budget.exceeded"] {
		t.Fatalf("event types = %v", types)
	}
	snapshot, _ := json.Marshal(status.Snapshot())
	for _, leak := range [][]byte{raw, snapshot} {
		if strings.Contains(string(leak), secret) {
			t.Fatalf("raw virtual key leaked: %s", leak)
		}
	}
}

// TestBudgets_ReadinessDistributedOnValkey reports budgets distributed only
// when plugins/limits runs them on a reachable Valkey, and follows Valkey
// going down and coming back without a restart.
func TestBudgets_ReadinessDistributedOnValkey(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		backend string
		budgets bool
		want    string
	}{
		{"valkey", true, cluster.StatusDistributed},
		{"valkey", false, cluster.StatusBlocked},
		{"memory", true, cluster.StatusSingleNodeOnly},
	} {
		status := plugin.NewStatusRegistry()
		var degraded atomic.Bool
		status.Register("limits", func() any {
			return map[string]any{"backend": c.backend, "budgets_configured": c.budgets, "valkey_degraded": degraded.Load()}
		})
		block := true
		h := testkit.Start(t, nil,
			gateway.WithStatusRegistry(status),
			gateway.WithCluster(cluster.Config{Enabled: true, NodeID: "n", OnNonScalable: "warn", BlockSingleNodeGovernance: &block}),
			gateway.WithClusterBus(cluster.NewMemoryBus("n", 10)))
		readiness := func() cluster.ReadinessReport {
			return status.Snapshot()["cluster"].(map[string]any)["readiness"].(cluster.ReadinessReport)
		}
		if got := readiness().Components["budgets"].Status; got != c.want {
			t.Errorf("%s budgets=%v: budgets = %q, want %q", c.backend, c.budgets, got, c.want)
		}
		if c.backend == "valkey" && c.budgets {
			blocks := func(r cluster.ReadinessReport) bool {
				return slices.ContainsFunc(r.Blocking, func(b string) bool { return strings.HasPrefix(b, "budgets: ") })
			}
			degraded.Store(true)
			r := readiness()
			if r.Components["limits"].Status != cluster.StatusSingleNodeOnly || r.Components["budgets"].Status != cluster.StatusSingleNodeOnly || !blocks(r) {
				t.Errorf("with Valkey down: %+v", r)
			}
			degraded.Store(false)
			if r := readiness(); r.Components["budgets"].Status != cluster.StatusDistributed || blocks(r) {
				t.Errorf("after Valkey recovered: %+v", r)
			}
		}
		_ = h.Gateway.Close()
	}
}

// TestBudgets_OnlyStreamsBifrostEndsChargeBilledUsage runs two streams that
// report usage and then fail. Bifrost bills nothing for the one the upstream
// cuts off before its terminal marker, and attaches BilledUsage to the one the
// client disconnects from. Both must release their admission slot.
func TestBudgets_OnlyStreamsBifrostEndsChargeBilledUsage(t *testing.T) {
	t.Parallel()
	const usageChunk = `data: {"id":"c","object":"chat.completion.chunk","created":1700000000,"model":"gpt-4o-mini","choices":[{"index":0,"delta":{"role":"assistant","content":"chunk-1"},"finish_reason":null}],"usage":{"prompt_tokens":10,"completion_tokens":2,"total_tokens":12}}` + "\n\n"
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if handleModelsList(w, r) {
			return
		}
		cancelled := strings.Contains(string(mustReadBody(t, r)), "disconnect")
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		fl, _ := w.(http.Flusher)
		_, _ = io.WriteString(w, usageChunk)
		fl.Flush()
		if !cancelled {
			return
		}
		for {
			select {
			case <-r.Context().Done():
				return
			case <-time.After(20 * time.Millisecond):
				if _, err := io.WriteString(w, `data: {"id":"c","object":"chat.completion.chunk","created":1700000000,"model":"gpt-4o-mini","choices":[{"index":0,"delta":{"content":" more"},"finish_reason":null}]}`+"\n\n"); err != nil {
					return
				}
				fl.Flush()
			}
		}
	})
	status := plugin.NewStatusRegistry()
	f := limits.Factory()
	plugin, err := f.New(t.Context(), map[string]any{
		"enabled": true,
		"rules":   []any{map[string]any{"scope": "vk", "max_in_flight": 4, "budgets": []any{map[string]any{"window": "monthly", "limit_usd": 10}}}},
	}, plugin.Deps{Logger: slog.New(slog.DiscardHandler), Status: status})
	if err != nil {
		t.Fatal(err)
	}
	h := testkit.Prepare(t, upstream, gateway.WithStatusRegistry(status), gateway.WithPlugin(plugin, f.Placement, f.Order))
	pricing := `{"gpt-4o-mini":{"provider":"openai","mode":"chat","input_cost_per_token":0.001,"output_cost_per_token":0.001}}`
	if err := os.WriteFile(filepath.Join(h.AppDir, "pricing.json"), []byte(pricing), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := h.Gateway.Bootstrap(t.Context()); err != nil {
		t.Fatal(err)
	}
	limitsStatus := func() map[string]any { return status.Snapshot()["limits"].(map[string]any) }
	settled := func(want int64) {
		t.Helper()
		waitCondition(t, 5*time.Second, "settled cost", func() bool {
			st := limitsStatus()
			return st["cost_micro_usd_settled_total"] == want && st["in_flight"] == int64(0)
		})
	}

	headers := map[string]string{"Content-Type": "application/json", "x-bf-vk": "sk-bf-billed"}
	resp := h.Do("POST", "/v1/chat/completions", headers, []byte(`{"model":"openai/gpt-4o-mini","stream":true,"messages":[{"role":"user","content":"truncate"}]}`))
	if !strings.Contains(string(resp.Body()), "chunk-1") {
		t.Fatalf("truncated stream: %s", resp.Body())
	}
	settled(0)

	baseURL := startTCPGateway(t, h.Gateway)
	client := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}, Timeout: 5 * time.Second}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+"/v1/chat/completions",
		strings.NewReader(`{"model":"openai/gpt-4o-mini","stream":true,"messages":[{"role":"user","content":"disconnect"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	httpResp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	line, _ := bufio.NewReader(httpResp.Body).ReadString('\n')
	cancel()
	_ = httpResp.Body.Close()
	if !strings.Contains(line, "chunk-1") {
		t.Fatalf("first line = %q", line)
	}
	settled(12_000)
}

// TestBudgets_BilledUsagePricedLikeBifrost charges a failed request's
// BilledUsage exactly what Bifrost's model catalog prices it at through
// CalculateCostForUsage, the path Bifrost's own plugins bill it with.
func TestBudgets_BilledUsagePricedLikeBifrost(t *testing.T) {
	t.Parallel()
	price := func(model, mode string, in, out float64) tables.TableModelPricing {
		return tables.TableModelPricing{Model: model, Provider: "anthropic", Mode: mode, InputCostPerToken: &in, OutputCostPerToken: &out}
	}
	speech, transcription := price("primary", "audio_speech", 0.001, 0.002), price("primary", "audio_transcription", 0.001, 0.002)
	speech.OutputCostPerSecond, transcription.InputCostPerSecond = new(0.03), new(0.04)
	ds, err := datasheet.NewTestStore(nil)
	if err != nil {
		t.Fatal(err)
	}
	ds.SetPricingRowsForTest([]tables.TableModelPricing{
		price("primary", "chat", 0.001, 0.002), price("primary", "responses", 0.001, 0.002),
		price("served", "chat", 0.01, 0.02), price("advisor", "responses", 0.05, 0.1),
		speech, transcription,
	})
	catalog, err := modelcatalog.NewTestCatalogWithDatasheet(ds)
	if err != nil {
		t.Fatal(err)
	}
	primary := schemas.RoutingInfo{Provider: schemas.Anthropic, Model: "primary"}
	usage := func() *schemas.BifrostLLMUsage {
		return &schemas.BifrostLLMUsage{PromptTokens: 100, CompletionTokens: 20}
	}

	for _, c := range []struct {
		name  string
		rt    schemas.RequestType
		extra schemas.BifrostErrorExtraFields
		usage *schemas.BifrostLLMUsage
	}{
		{
			"server-side fallback model", schemas.ChatCompletionStreamRequest,
			schemas.BifrostErrorExtraFields{RoutingInfo: primary},
			func() *schemas.BifrostLLMUsage { u := usage(); u.ServerSideFallbackModel = new("served"); return u }(),
		},
		{
			"responses advisor iterations", schemas.ResponsesStreamRequest,
			schemas.BifrostErrorExtraFields{RoutingInfo: primary},
			func() *schemas.BifrostLLMUsage {
				u := usage()
				u.Iterations = []schemas.ResponsesResponseUsage{{Type: new("advisor_message"), Model: new("advisor"), InputTokens: 40, OutputTokens: 10}}
				return u
			}(),
		},
		{
			"speech stream duration", schemas.SpeechStreamRequest,
			schemas.BifrostErrorExtraFields{RoutingInfo: primary},
			&schemas.BifrostLLMUsage{PromptTokens: 100, AudioSeconds: new(12.5)},
		},
		{
			"transcription duration", schemas.TranscriptionRequest,
			schemas.BifrostErrorExtraFields{RoutingInfo: primary},
			&schemas.BifrostLLMUsage{CompletionTokens: 20, AudioSeconds: new(30.5)},
		},
		{
			"legacy routing fields", schemas.ChatCompletionRequest,
			schemas.BifrostErrorExtraFields{Provider: schemas.Anthropic, OriginalModelRequested: "primary", ResolvedModelUsed: "primary"}, //nolint:staticcheck // the deprecated fields Bifrost still reads
			usage(),
		},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			want := catalog.CalculateCostForUsage(c.usage, schemas.Anthropic, "primary", c.rt, nil)
			plain := catalog.CalculateCostForUsage(usage(), schemas.Anthropic, "primary", c.rt, nil)
			if want <= 0 || (c.name != "legacy routing fields" && want == plain) {
				t.Fatalf("case prices %v against plain %v; it must exercise the field", want, plain)
			}
			p, err := limits.New(limits.Config{Rules: []limits.ScopeRule{
				{Scope: "vk", Budgets: []limits.BudgetRule{{Window: "monthly", LimitUSD: 1000}}},
			}}, slog.New(slog.DiscardHandler))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = p.Cleanup() })
			bc := schemas.NewBifrostContext(t.Context(), schemas.NoDeadline)
			bc.SetValue(schemas.BifrostContextKeyModelCatalog, catalog)
			bc.SetValue(schemas.BifrostContextKeyFallbackIndex, 0)
			_, _ = p.HTTPTransportPreHook(bc, &schemas.HTTPRequest{Headers: map[string]string{"x-bf-vk": "sk-bf-vk-priced"}})
			if _, sc, _ := p.PreLLMHook(bc, &schemas.BifrostRequest{RequestType: c.rt}); sc != nil {
				t.Fatal(sc)
			}
			bErr := &schemas.BifrostError{Error: &schemas.ErrorField{Message: "cut off"}, ExtraFields: c.extra}
			bErr.ExtraFields.RequestType = c.rt
			bErr.ExtraFields.BilledUsage = c.usage
			bc.SetValue(schemas.BifrostContextKeyStreamEndIndicator, true)
			_, _, _ = p.PostLLMHook(bc, nil, bErr)
			if got := p.Status()["cost_micro_usd_settled_total"]; got != int64(math.Round(want*1e6)) {
				t.Fatalf("settled %v micro-USD, want %v", got, int64(math.Round(want*1e6)))
			}
		})
	}
}
