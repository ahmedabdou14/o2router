package conformance_test

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	sdkmetric "go.opentelemetry.io/otel/sdk/metric"

	"github.com/ahmedabdou14/o2router/edge"
	"github.com/ahmedabdou14/o2router/plugin"
	"github.com/ahmedabdou14/o2router/plugins/apikeys"
	"github.com/ahmedabdou14/o2router/plugins/limits"
	"github.com/ahmedabdou14/o2router/plugins/mcpguard"
	"github.com/ahmedabdou14/o2router/plugins/pii"
	"github.com/ahmedabdou14/o2router/plugins/routing"
	"github.com/ahmedabdou14/o2router/plugins/usage/queue"
)

type discardQueueSender struct{}

func (discardQueueSender) SendRaw(context.Context, []queue.Item) (map[string]string, error) {
	return nil, nil
}
func (discardQueueSender) Close() error { return nil }

// Inspect SDK registrations rather than source strings or a second inventory.
// In particular, a synchronous counter need not have emitted its first event.
func TestGatewayOperatorMetricParity(t *testing.T) {
	kinds := map[string]sdkmetric.InstrumentKind{}
	mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(sdkmetric.NewManualReader()), sdkmetric.WithView(func(i sdkmetric.Instrument) (sdkmetric.Stream, bool) {
		kinds[strings.ReplaceAll(i.Name, ".", "_")] = i.Kind
		return sdkmetric.Stream{}, false
	}))
	t.Cleanup(func() { _ = mp.Shutdown(context.Background()) })
	deps := plugin.Deps{Meter: mp.Meter("o2router"), Status: plugin.NewStatusRegistry()}
	if _, err := edge.New(edge.Config{}, nil, edge.WithMeter(deps.Meter)); err != nil {
		t.Fatal(err)
	}
	for _, factory := range []plugin.Factory{limits.Factory(), pii.Factory(), routing.Factory(), mcpguard.Factory(), apikeys.Factory()} {
		raw := map[string]any{"enabled": true}
		if factory.Name == "apikeys" {
			raw["backend"] = "static"
		}
		p, err := factory.New(t.Context(), raw, deps)
		if err != nil {
			t.Fatalf("%s: %v", factory.Name, err)
		}
		t.Cleanup(func() { _ = p.Cleanup() })
	}
	q, err := queue.New(t.Context(), "ledger", discardQueueSender{}, queue.Settings{
		SpoolPath: filepath.Join(t.TempDir(), "usage.sqlite"), Meter: deps.Meter,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = q.Close() })

	load := func(file string, v any) {
		t.Helper()
		b, err := os.ReadFile(filepath.Join("../../dev/openobserve/gateway", file))
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(b, v); err != nil {
			t.Fatal(err)
		}
	}
	var rules struct {
		Groups []struct {
			Rules []struct{ Alert, Expr string }
		}
	}
	var board struct {
		Tabs []struct {
			Panels []struct {
				Title   string
				Queries []struct {
					Query  string
					Fields struct{ Stream string }
				}
			}
		}
	}
	load("rules.json", &rules)
	load("dashboard.json", &board)
	selector := regexp.MustCompile(`(increase|rate|last_over_time|max_over_time)\(\s*(\w+)(?:\{[^}]*\})?\[`)
	check := func(title, query string) {
		t.Helper()
		matches := selector.FindAllStringSubmatch(query, -1)
		if len(matches) == 0 || len(matches) != strings.Count(query, "[") || len(matches) != strings.Count(query, "o2router_") {
			t.Fatalf("%s: expected one typed selector per metric reference: %s", title, query)
		}
		for _, m := range matches {
			kind, ok := kinds[m[2]]
			switch {
			case !ok:
				t.Errorf("%s: no registered instrument for %s", title, m[2])
			case strings.HasSuffix(m[1], "_over_time") && kind != sdkmetric.InstrumentKindObservableGauge:
				t.Errorf("%s: %s is not an observable gauge", title, m[2])
			case !strings.HasSuffix(m[1], "_over_time") && kind != sdkmetric.InstrumentKindCounter && kind != sdkmetric.InstrumentKindObservableCounter:
				t.Errorf("%s: %s is not a counter", title, m[2])
			}
		}
	}
	if len(rules.Groups) == 0 || len(board.Tabs) == 0 {
		t.Fatal("empty operator pack")
	}
	for _, g := range rules.Groups {
		for _, r := range g.Rules {
			check(r.Alert, r.Expr)
		}
	}
	alerts, err := filepath.Glob("../../dev/openobserve/alerts/o2router-*.json")
	if err != nil || len(alerts) == 0 {
		t.Fatalf("alert rules: %v", err)
	}
	for _, file := range alerts {
		var alert struct {
			StreamName     string                  `json:"stream_name"`
			QueryCondition struct{ PromQL string } `json:"query_condition"`
		}
		b, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(b, &alert); err != nil {
			t.Fatal(err)
		}
		check(file, alert.QueryCondition.PromQL)
		if _, ok := kinds[alert.StreamName]; !ok {
			t.Errorf("%s: unknown stream %q", file, alert.StreamName)
		}
	}
	for _, tab := range board.Tabs {
		for _, p := range tab.Panels {
			for _, q := range p.Queries {
				check(p.Title, q.Query)
				if _, ok := kinds[q.Fields.Stream]; !ok {
					t.Errorf("%s: unknown dashboard stream %q", p.Title, q.Fields.Stream)
				}
			}
		}
	}
}
