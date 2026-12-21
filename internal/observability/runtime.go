// Package observability wires process-wide instrumentation for the O2 Router commands.
package observability

import (
	"log/slog"

	otelruntime "go.opentelemetry.io/contrib/instrumentation/runtime"
	"go.opentelemetry.io/otel/metric"
)

// StartRuntime belongs in main: the collector retains callbacks for the
// provider's lifetime and must not be registered for each embedded gateway.
func StartRuntime(provider metric.MeterProvider) {
	if err := otelruntime.Start(otelruntime.WithMeterProvider(provider)); err != nil {
		slog.Warn("runtime metrics unavailable", "error", err)
	}
}
