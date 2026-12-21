// Package metrictest collects one test's OTel instruments without installing a global provider.
package metrictest

import (
	"context"
	"testing"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
)

type Recorder struct {
	metric.Meter
	reader *sdkmetric.ManualReader
}

func New(t *testing.T) Recorder {
	t.Helper()
	r := sdkmetric.NewManualReader()
	// Views see the registrations even for instruments that have no samples yet.
	checkUnit := func(i sdkmetric.Instrument) (sdkmetric.Stream, bool) {
		if i.Unit == "" {
			t.Errorf("%s registered without a unit", i.Name)
		}
		return sdkmetric.Stream{}, false
	}
	provider := sdkmetric.NewMeterProvider(sdkmetric.WithReader(r), sdkmetric.WithView(checkUnit))
	t.Cleanup(func() {
		if err := provider.Shutdown(context.Background()); err != nil {
			t.Error(err)
		}
	})
	return Recorder{provider.Meter("test"), r}
}

// Sum checks the unit, cumulative monotonic counter value and complete attribute set.
func (r Recorder) Sum(t *testing.T, name, unit string, value int64, attrs ...attribute.KeyValue) {
	t.Helper()
	var rm metricdata.ResourceMetrics
	if err := r.reader.Collect(t.Context(), &rm); err != nil {
		t.Fatal(err)
	}
	set := attribute.NewSet(attrs...)
	for _, scope := range rm.ScopeMetrics {
		for _, m := range scope.Metrics {
			if m.Name != name {
				continue
			}
			sum, ok := m.Data.(metricdata.Sum[int64])
			if m.Unit != unit || !ok || !sum.IsMonotonic || sum.Temporality != metricdata.CumulativeTemporality {
				t.Fatalf("%s: got %T, unit %q, want cumulative counter in %q", name, m.Data, m.Unit, unit)
			}
			for _, point := range sum.DataPoints {
				if point.Attributes.Equals(&set) && point.Value == value {
					return
				}
			}
			t.Fatalf("%s: got %v, want %d with %v", name, sum.DataPoints, value, set.ToSlice())
		}
	}
	t.Fatalf("no measurements for %s", name)
}
