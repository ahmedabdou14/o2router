package gateway

import (
	"encoding/json"
	"log/slog"
	"reflect"
	"strings"
	"testing"

	"github.com/maximhq/bifrost/transports/v2/bifrost-http/handlers"
	"github.com/valyala/fasthttp"
	"go.opentelemetry.io/otel/metric/noop"

	"github.com/ahmedabdou14/o2router/cluster"
	"github.com/ahmedabdou14/o2router/plugin"
)

func TestSingleNodeGovernanceGuard(t *testing.T) {
	t.Parallel()
	h := singleNodeGovernanceGuard(func(ctx *fasthttp.RequestCtx) { ctx.SetStatusCode(fasthttp.StatusTeapot) })
	const budget = `{"budgets":[{"max_limit":10,"reset_duration":"1d"}]}`
	cases := []struct {
		method, path, body string
		blocked            bool
	}{
		{"POST", "/api/governance/budgets", ``, true},
		{"DELETE", "/api/governance/budgets/b-1", ``, true},
		{"PATCH", "/api/governance/rate-limits", ``, true},
		{"PUT", "/api/governance/rate-limits/r-1", ``, true},
		{"POST", "/api/governance/rate-limits/", ``, true},
		{"POST", "/api/governance/%62udgets", ``, true},
		{"POST", "/api//governance/budgets", ``, true},
		{"PUT", "/api/governance/virtual-keys/vk/budgets/b/override", ``, true},
		{"DELETE", "/api/governance/virtual-keys/v%2Fk/budgets/b/override/", ``, true},
		{"GET", "/api/governance/budgets", ``, false},
		{"HEAD", "/api/governance/rate-limits", ``, false},
		{"OPTIONS", "/api/governance/budgets", ``, false},
		{"POST", "/api/governance/budgetsx", ``, false},
		{"POST", "/api/providers", budget, false},
		{"POST", "/api/governance/pricing-overrides", budget, false},

		{"POST", "/api/governance/virtual-keys", budget, true},
		{"POST", "/api/governance/virtual-keys/", budget, true},
		{"PUT", "/api/governance/virtual-keys/v%2Fk", budget, true},
		{"PUT", "/api/governance/teams/t-1", `{"rate_limit":{"request_max_limit":5}}`, true},
		{"POST", "/api/governance/customers", `{"budget":{"max_limit":1}}`, true},
		{"PUT", "/api/governance/model-configs/m-1", `{"reset_budget_usage":true}`, true},
		{"PUT", "/api/governance/providers/openai", budget, true},
		{"PUT", "/api/governance/virtual-keys/vk", `{"provider_configs":[{"provider":"a"},{"provider":"b","rate_limit":{"token_max_limit":1}}]}`, true},
		{"PUT", "/api/governance/virtual-keys/vk", `{"provider_configs":[{"model_budgets":[{"model":"m","budgets":[{"max_limit":1}]}]}]}`, true},
		{"PUT", "/api/governance/virtual-keys/vk", `{"budgets":[],"budgets":[{"max_limit":1}]}`, true},
		{"PUT", "/api/governance/virtual-keys/vk", `{"BUDGETS":[{"max_limit":1}]}`, true},
		{"PUT", "/api/governance/virtual-keys/vk", `{"rate_lim\u0069t":{"request_max_limit":1}}`, true},

		{"PUT", "/api/governance/virtual-keys/vk", ``, false},
		{"DELETE", "/api/governance/virtual-keys/vk", budget, false},
		{"PUT", "/api/governance/virtual-keys/vk", `{"name":"x","provider_configs":[{"provider":"openai"}]}`, false},
		{"PUT", "/api/governance/virtual-keys/vk", `{"budgets":[],"rate_limit":{},"budget":null,"reset_budget_usage":false,"provider_configs":[{"budgets":[],"rate_limit":null,"model_budgets":[{"model":"m","budgets":[]}]}]}`, false},
		{"PUT", "/api/governance/virtual-keys/vk", `{"provider_configs":"openai"}`, false},
		{"PUT", "/api/governance/teams/t-1", `{"budgets":[{"max_limit":1}`, false},
		{"POST", "/api/governance/virtual-keys/rotate", `{"ids":["vk"]}`, false},
	}
	for _, c := range cases {
		var ctx fasthttp.RequestCtx
		ctx.Request.Header.SetMethod(c.method)
		ctx.Request.SetRequestURI(c.path)
		ctx.Request.SetBodyString(c.body)
		h(&ctx)
		if got := ctx.Response.StatusCode() == fasthttp.StatusConflict; got != c.blocked {
			t.Errorf("%s %s %s: status %d", c.method, c.path, c.body, ctx.Response.StatusCode())
		}
	}
	const gz, id = "Content-Encoding: gzip", "Content-Encoding: identity"
	encodings := []struct {
		method, path, body string
		headers            []string
		status             int
	}{
		{"POST", "/api/governance/virtual-keys", budget, []string{gz}, fasthttp.StatusUnsupportedMediaType},
		{"POST", "/api/governance/virtual-keys", `{"name":"x"}`, []string{gz}, fasthttp.StatusUnsupportedMediaType},
		{"PUT", "/api/governance/teams/t-1", budget, []string{"Content-Encoding:  BR "}, fasthttp.StatusUnsupportedMediaType},
		{"PUT", "/api/governance/customers/c-1", budget, []string{"Content-Encoding: identity, zstd"}, fasthttp.StatusUnsupportedMediaType},
		{"POST", "/api/governance/model-configs", budget, []string{id, "Content-Encoding: deflate"}, fasthttp.StatusUnsupportedMediaType},
		{"PUT", "/api/governance/providers/openai", budget, []string{"Content-Encoding: ,", "Content-Encoding: x-gzip"}, fasthttp.StatusUnsupportedMediaType},
		{"POST", "/api/governance/budgets", budget, []string{gz}, fasthttp.StatusConflict},
		{"POST", "/api/governance/virtual-keys", budget, []string{"Content-Encoding: Identity"}, fasthttp.StatusConflict},
		{"POST", "/api/governance/virtual-keys", `{"name":"x"}`, []string{id}, fasthttp.StatusTeapot},
		{"DELETE", "/api/governance/virtual-keys/vk", budget, []string{gz}, fasthttp.StatusTeapot},
		{"PATCH", "/api/governance/teams/t-1", budget, []string{gz}, fasthttp.StatusTeapot},
		{"POST", "/api/providers", budget, []string{gz}, fasthttp.StatusTeapot},
	}
	for _, c := range encodings {
		var ctx fasthttp.RequestCtx
		ctx.Request.Header.SetMethod(c.method)
		ctx.Request.SetRequestURI(c.path)
		for _, kv := range c.headers {
			k, v, _ := strings.Cut(kv, ":")
			ctx.Request.Header.Add(k, v)
		}
		ctx.Request.SetBodyString(c.body)
		h(&ctx)
		if got := ctx.Response.StatusCode(); got != c.status {
			t.Errorf("%s %s %v: status %d, want %d", c.method, c.path, c.headers, got, c.status)
		}
	}
	var ctx fasthttp.RequestCtx
	ctx.Request.Header.SetMethod("POST")
	ctx.Request.SetRequestURI("/api/governance/budgets")
	h(&ctx)
	const want = `{"error":{"code":"single_node_feature_blocked","message":"Bifrost native budgets and rate limits use per-node memory and are blocked in cluster mode. Use plugins/limits with Valkey or Postgres, or set cluster.block_single_node_governance: false to override."}}`
	if string(ctx.Response.Body()) != want {
		t.Fatalf("body = %s", ctx.Response.Body())
	}
	ctx.Request.Header.Set("Content-Encoding", "gzip")
	ctx.Request.SetRequestURI("/api/governance/teams")
	h(&ctx)
	const want415 = `{"error":{"code":"unsupported_content_encoding","message":"Compressed request bodies are not accepted on guarded governance endpoints while cluster single-node governance blocking is active."}}`
	if string(ctx.Response.Body()) != want415 {
		t.Fatalf("body = %s", ctx.Response.Body())
	}
}

// FuzzBodySetsLimits checks the guard against Bifrost's own decoding: any
// body that encoding/json decodes into a governance request carrying a budget
// or rate limit with a value, or reset_budget_usage: true, must be refused.
func FuzzBodySetsLimits(f *testing.F) {
	for _, seed := range []string{
		`{"name":"x","budgets":[{"max_limit":10,"reset_duration":"1d"}]}`,
		`{"budgets":[],"rate_limit":{},"budget":null,"reset_budget_usage":false}`,
		`{"budget":{"max_limit":1,"reset_duration":"1M"}}`,
		`{"rate_limit":{"token_max_limit":1,"token_reset_duration":"1m"}}`,
		`{"reset_budget_usage":true}`,
		`{"provider_configs":[{"provider":"a"},{"provider":"b","rate_limit":{"request_max_limit":1}}]}`,
		`{"provider_configs":[{"provider":"a","model_budgets":[{"model_name":"m","budgets":[{"max_limit":1}]}]}]}`,
		`{"budgets":[],"budgets":[{"max_limit":1}]}`,
		`{"BUDGETS":[{"max_limit":1}],"Rate_Limit":{"request_max_limit":2}}`,
		`{"rate_lim\u0069t":{"request_max_limit":1}}`,
		`{"budgets":[{"reset_config":{}}]}`,
		`{"model_name":"m","scope":"virtual_key","scope_id":"vk","rate_limit":{"request_max_limit":1}}`,
	} {
		f.Add([]byte(seed))
	}
	requests := []func() any{
		func() any { return new(handlers.CreateVirtualKeyRequest) },
		func() any { return new(handlers.UpdateVirtualKeyRequest) },
		func() any { return new(handlers.CreateTeamRequest) },
		func() any { return new(handlers.UpdateTeamRequest) },
		func() any { return new(handlers.CreateCustomerRequest) },
		func() any { return new(handlers.UpdateCustomerRequest) },
		func() any { return new(handlers.CreateModelConfigRequest) },
		func() any { return new(handlers.UpdateModelConfigRequest) },
		func() any { return new(handlers.UpdateProviderGovernanceRequest) },
	}
	f.Fuzz(func(t *testing.T, body []byte) {
		if bodySetsLimits(body) {
			return
		}
		for _, newReq := range requests {
			req := newReq()
			if json.Unmarshal(body, req) == nil && setsLimit(reflect.ValueOf(req)) {
				t.Fatalf("%T sets a limit from %q, which the guard lets through", req, body)
			}
		}
	})
}

var limitTypes = map[reflect.Type]bool{
	reflect.TypeFor[handlers.CreateBudgetRequest]():    true,
	reflect.TypeFor[handlers.UpdateBudgetRequest]():    true,
	reflect.TypeFor[handlers.CreateRateLimitRequest](): true,
	reflect.TypeFor[handlers.UpdateRateLimitRequest](): true,
}

// setsLimit reports whether v holds, anywhere inside it, a budget or rate
// limit with any field set, or a true ResetBudgetUsage.
func setsLimit(v reflect.Value) bool {
	switch v.Kind() {
	case reflect.Pointer, reflect.Interface:
		return !v.IsNil() && setsLimit(v.Elem())
	case reflect.Slice, reflect.Array:
		for i := range v.Len() {
			if setsLimit(v.Index(i)) {
				return true
			}
		}
	case reflect.Map:
		for it := v.MapRange(); it.Next(); {
			if setsLimit(it.Value()) {
				return true
			}
		}
	case reflect.Struct:
		if limitTypes[v.Type()] {
			return hasValue(v)
		}
		for field, fv := range v.Fields() {
			switch {
			case !field.IsExported():
			case field.Name == "ResetBudgetUsage":
				if fv.Kind() == reflect.Pointer && !fv.IsNil() && fv.Elem().Bool() {
					return true
				}
			case setsLimit(fv):
				return true
			}
		}
	default:
	}
	return false
}

// hasValue reports whether any leaf inside v is not its zero value.
func hasValue(v reflect.Value) bool {
	switch v.Kind() {
	case reflect.Pointer, reflect.Interface:
		return !v.IsNil() && hasValue(v.Elem())
	case reflect.Struct:
		for _, fv := range v.Fields() {
			if hasValue(fv) {
				return true
			}
		}
		return false
	case reflect.Slice, reflect.Array, reflect.Map:
		return v.Len() > 0
	default:
		return !v.IsZero()
	}
}

func TestReadinessInputReadsLimitsBudgets(t *testing.T) {
	t.Parallel()
	in := readinessInput(nil, map[string]any{"limits": map[string]any{"backend": "valkey", "budgets_configured": true}})
	if in.LimitsBackend != "valkey" || !in.LimitsBudgets {
		t.Fatalf("readinessInput = %+v", in)
	}
	if in := readinessInput(nil, map[string]any{"limits": map[string]any{"backend": "valkey"}}); in.LimitsBudgets {
		t.Fatal("budgets reported without budgets_configured")
	}
	if in := readinessInput(nil, map[string]any{"limits": map[string]any{"backend": "valkey", "valkey_degraded": true}}); !in.LimitsDegraded {
		t.Fatal("valkey_degraded not read")
	}
	if in := readinessInput(nil, map[string]any{"limits": map[string]any{"backend": "postgres", "postgres_degraded": true}}); !in.LimitsDegraded {
		t.Fatal("postgres_degraded not read")
	}
}

func TestPublishEventTakesOnlyBudgetEvents(t *testing.T) {
	t.Parallel()
	bus := cluster.NewMemoryBus("n", 10)
	s := &clusterSync{bus: bus, nodeID: "n", log: slog.New(slog.DiscardHandler), stats: newSyncStats(noop.NewMeterProvider().Meter("t")), events: make(chan cluster.Event, 1)}
	s.publishEvent(plugin.Event{Topic: cluster.TopicConfig, Type: "provider.deleted"})
	s.publishEvent(plugin.Event{Topic: cluster.TopicBudget, Type: "budget.exceeded", TargetID: "t1"})
	s.publishEvent(plugin.Event{Topic: cluster.TopicBudget, Type: "budget.exceeded", TargetID: "full"})
	s.start()
	s.stop()
	if got, _ := bus.Recent(t.Context(), cluster.TopicConfig, 10); len(got) != 0 {
		t.Fatalf("config events = %+v", got)
	}
	got, _ := bus.Recent(t.Context(), cluster.TopicBudget, 10)
	if len(got) != 1 || got[0].TargetID != "t1" || got[0].NodeID != "n" {
		t.Fatalf("budget events = %+v", got)
	}
	if c := s.stats.snapshot(); c["budget_dropped"] != 2 || c["budget_published"] != 1 {
		t.Fatalf("counters = %v", c)
	}
}

func TestReadinessInputReadsPluginBackends(t *testing.T) {
	t.Parallel()
	in := readinessInput(nil, map[string]any{
		"limits":  map[string]any{"backend": "valkey"},
		"routing": map[string]any{"valkey_shared": true},
		"apikeys": map[string]any{"backend": "postgres"},
	})
	if in.LimitsBackend != "valkey" || !in.Routing || !in.BreakerShared || in.APIKeysBackend != "postgres" {
		t.Fatalf("input = %+v", in)
	}
	if in := readinessInput(nil, nil); in.APIKeysBackend != "" || in.Routing {
		t.Fatalf("no modules: %+v", in)
	}
}
