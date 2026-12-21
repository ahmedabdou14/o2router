package edge_test

import (
	"context"
	"log/slog"
	"testing"

	"github.com/valyala/fasthttp"
	"go.opentelemetry.io/otel/attribute"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"

	"github.com/ahmedabdou14/o2router/edge"
)

func TestReadyz_ReportsChecksAndSkipsTheRouteTable(t *testing.T) {
	t.Parallel()
	reader := sdkmetric.NewManualReader()
	meter := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader)).Meter("test")
	m, err := edge.New(edge.Config{Mode: edge.ModeAllowlist}, slog.New(slog.DiscardHandler),
		edge.WithMeter(meter),
		edge.WithListenerName("public"),
		edge.WithReadyCheck(func(context.Context) (bool, map[string]string) {
			return false, map[string]string{"limits": "valkey_unavailable"}
		}),
	)
	if err != nil {
		t.Fatal(err)
	}
	h := m.Wrap(func(ctx *fasthttp.RequestCtx) { ctx.SetStatusCode(fasthttp.StatusOK) })

	var ready fasthttp.RequestCtx
	ready.Request.Header.SetMethod(fasthttp.MethodGet)
	ready.Request.SetRequestURI("/readyz")
	h(&ready)
	if ready.Response.StatusCode() != fasthttp.StatusServiceUnavailable {
		t.Fatalf("status %d", ready.Response.StatusCode())
	}
	if got := string(ready.Response.Body()); got != `{"not_ready":{"limits":"valkey_unavailable"},"ready":false}` && got != `{"ready":false,"not_ready":{"limits":"valkey_unavailable"}}` {
		t.Fatalf("body %s", got)
	}
	if ready.Response.Header.Peek("Cache-Control") == nil || string(ready.Response.Header.Peek("Cache-Control")) != "no-store" {
		t.Fatalf("cache-control %q", ready.Response.Header.Peek("Cache-Control"))
	}

	var live fasthttp.RequestCtx
	live.Request.Header.SetMethod(fasthttp.MethodGet)
	live.Request.SetRequestURI("/livez")
	h(&live)
	if live.Response.StatusCode() != fasthttp.StatusOK || string(live.Response.Body()) != "ok" {
		t.Fatalf("livez %d %s", live.Response.StatusCode(), live.Response.Body())
	}

	var missed fasthttp.RequestCtx
	missed.Request.Header.SetMethod(fasthttp.MethodPost)
	missed.Request.SetRequestURI("/v1/chat/completions")
	h(&missed)
	if missed.Response.StatusCode() != fasthttp.StatusNotFound {
		t.Fatalf("allowlist miss %d", missed.Response.StatusCode())
	}

	if n := counterSum(t, reader, "o2router.edge.requests"); n != 1 {
		t.Fatalf("requests = %d, want 1 (probes stay off the counter)", n)
	}
	if n := counterSum(t, reader, "o2router.edge.refusals"); n != 1 {
		t.Fatalf("refusals = %d, want 1", n)
	}
	mh := instrument(t, reader, "o2router.edge.handler.duration", "s")
	hist, ok := mh.Data.(metricdata.Histogram[float64])
	if !ok || len(hist.DataPoints) != 1 || hist.DataPoints[0].Count != 1 {
		t.Fatalf("handler duration included a probe or missed the refusal: %+v", mh.Data)
	}
	want := attribute.NewSet(attribute.String("listener", "public"), attribute.String("status_class", "4xx"))
	if !hist.DataPoints[0].Attributes.Equals(&want) {
		t.Fatalf("handler duration attributes: %v", hist.DataPoints[0].Attributes.ToSlice())
	}
}

func TestReadyz_ReadyWhenNoCheckIsSet(t *testing.T) {
	t.Parallel()
	m, err := edge.New(edge.Config{}, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	h := m.Wrap(func(*fasthttp.RequestCtx) { t.Fatal("readyz must not reach the next handler") })
	var ctx fasthttp.RequestCtx
	ctx.Request.Header.SetMethod(fasthttp.MethodGet)
	ctx.Request.SetRequestURI("/readyz")
	h(&ctx)
	if ctx.Response.StatusCode() != fasthttp.StatusOK || string(ctx.Response.Body()) != `{"ready":true}` {
		t.Fatalf("readyz %d %s", ctx.Response.StatusCode(), ctx.Response.Body())
	}
}

func counterSum(t *testing.T, r *sdkmetric.ManualReader, name string) int64 {
	t.Helper()
	m := instrument(t, r, name, "{request}")
	sum, ok := m.Data.(metricdata.Sum[int64])
	if !ok {
		t.Fatalf("%s: got %T, want sum", name, m.Data)
	}
	var total int64
	for _, dp := range sum.DataPoints {
		total += dp.Value
	}
	return total
}

func instrument(t *testing.T, r *sdkmetric.ManualReader, name, unit string) metricdata.Metrics {
	t.Helper()
	var rm metricdata.ResourceMetrics
	if err := r.Collect(t.Context(), &rm); err != nil {
		t.Fatal(err)
	}
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			if m.Name == name {
				if m.Unit != unit {
					t.Fatalf("%s: unit %q, want %q", name, m.Unit, unit)
				}
				return m
			}
		}
	}
	t.Fatalf("missing %s", name)
	return metricdata.Metrics{}
}
