package observability_test

import (
	"context"
	"testing"

	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"

	"github.com/ahmedabdou14/o2router/internal/observability"
)

func TestRuntimeMetrics(t *testing.T) {
	t.Parallel()
	reader := sdkmetric.NewManualReader()
	provider := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	t.Cleanup(func() { _ = provider.Shutdown(context.Background()) })
	observability.StartRuntime(provider)
	var rm metricdata.ResourceMetrics
	if err := reader.Collect(t.Context(), &rm); err != nil {
		t.Fatal(err)
	}
	for _, scope := range rm.ScopeMetrics {
		for _, m := range scope.Metrics {
			if m.Name == "go.goroutine.count" {
				sum, ok := m.Data.(metricdata.Sum[int64])
				if !ok || m.Unit != "{goroutine}" || len(sum.DataPoints) != 1 || sum.DataPoints[0].Value < 1 {
					t.Fatalf("unexpected runtime observation: %+v", m)
				}
				return
			}
		}
	}
	t.Fatal("no runtime goroutine measurement")
}
