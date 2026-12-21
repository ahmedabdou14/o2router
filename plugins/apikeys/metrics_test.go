package apikeys

import (
	"errors"
	"path/filepath"
	"slices"
	"testing"
	"testing/synctest"

	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
)

func assertStalenessGauge(t *testing.T, reader *sdkmetric.ManualReader, want ...int64) {
	t.Helper()
	var data metricdata.ResourceMetrics
	if err := reader.Collect(t.Context(), &data); err != nil {
		t.Fatal(err)
	}
	var got []int64
	for _, scope := range data.ScopeMetrics {
		for _, m := range scope.Metrics {
			if m.Name == "o2router.apikeys.cache.stale" {
				gauge, ok := m.Data.(metricdata.Gauge[int64])
				if !ok {
					t.Fatalf("staleness metric has type %T", m.Data)
				}
				if len(gauge.DataPoints) == 0 {
					t.Fatal("staleness gauge was published without observations")
				}
				for _, pt := range gauge.DataPoints {
					got = append(got, pt.Value)
				}
			}
		}
	}
	if !slices.Equal(got, want) {
		t.Errorf("staleness gauge observations = %v, want %v", got, want)
	}
}

func TestStalenessGaugeLifecycle(t *testing.T) {
	t.Parallel()
	reader := sdkmetric.NewManualReader()
	provider := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	opts := Options{Meter: provider.Meter("test")}
	root := t.TempDir()
	cfg := Config{Backend: BackendStatic, DBPath: filepath.Join(root, "missing", "keys.db")}

	if p, err := New(t.Context(), cfg, opts); err == nil {
		_ = p.Cleanup()
		t.Fatal("New opened a replica in a nonexistent directory")
	}
	assertStalenessGauge(t, reader)

	cfg.DBPath = filepath.Join(root, "keys.db")
	p, err := New(t.Context(), cfg, opts)
	if err != nil {
		t.Fatal(err)
	}
	assertStalenessGauge(t, reader, 0)
	if err := p.Cleanup(); err != nil {
		t.Fatal(err)
	}
	assertStalenessGauge(t, reader)
}

func TestStalenessGaugePostgres(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		reader := sdkmetric.NewManualReader()
		provider := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
		cfg := pgConfig(t)
		offline := errors.New("source offline")
		src := newMemSource()
		src.setErr(offline)
		opts := Options{Meter: provider.Meter("test"), Source: src}
		if p, err := New(t.Context(), cfg, opts); err == nil {
			_ = p.Cleanup()
			t.Fatal("New succeeded with the source offline")
		} else if !errors.Is(err, offline) {
			t.Fatal(err)
		}
		assertStalenessGauge(t, reader)

		src = newMemSource()
		opts.Source = src
		p, err := New(t.Context(), cfg, opts)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = p.Cleanup() })
		synctest.Wait()
		assertStalenessGauge(t, reader, 0)

		src.setErr(offline)
		synctest.Sleep(cfg.StaleAfter + cfg.SyncInterval)
		assertStalenessGauge(t, reader, 1)
		src.setErr(nil)
		synctest.Sleep(cfg.SyncInterval)
		assertStalenessGauge(t, reader, 0)
	})
}
