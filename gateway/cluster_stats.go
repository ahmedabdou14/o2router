package gateway

import (
	"context"
	"sync/atomic"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
)

// syncCounter is one sync counter, kept for /api/o2router/status and recorded
// on the OpenTelemetry meter with its topic.
type syncCounter struct {
	n   atomic.Int64
	m   metric.Int64Counter
	opt metric.AddOption
}

func (c *syncCounter) inc(ctx context.Context) {
	c.n.Add(1)
	if c.m != nil {
		c.m.Add(ctx, 1, c.opt)
	}
}

// syncStats counts what cluster sync published and applied. It holds no
// event contents.
type syncStats struct {
	configPublished, configApplied, configErrors, configGaps, configResyncs, configReconciles, configIgnored syncCounter
	kvPublished, kvApplied, kvErrors, kvGaps, kvDropped                                                      syncCounter
	budgetPublished, budgetErrors, budgetDropped                                                             syncCounter
	auditPublished, auditErrors                                                                              syncCounter
}

func newSyncStats(meter metric.Meter) *syncStats {
	s := &syncStats{}
	counter := func(name string) metric.Int64Counter {
		c, _ := meter.Int64Counter("o2router.cluster.sync."+name, metric.WithUnit("{event}"))
		return c
	}
	published, applied, errs := counter("published"), counter("applied"), counter("errors")
	gaps, resyncs, reconciles := counter("gaps"), counter("resyncs"), counter("reconciles")
	ignored, dropped := counter("ignored"), counter("dropped")
	config := metric.WithAttributes(attribute.String("topic", "config"))
	kv := metric.WithAttributes(attribute.String("topic", "kv"))
	budget := metric.WithAttributes(attribute.String("topic", "budget"))
	for c, m := range map[*syncCounter]metric.Int64Counter{
		&s.configPublished: published, &s.configApplied: applied, &s.configErrors: errs,
		&s.configGaps: gaps, &s.configResyncs: resyncs, &s.configReconciles: reconciles, &s.configIgnored: ignored,
	} {
		c.m, c.opt = m, config
	}
	for c, m := range map[*syncCounter]metric.Int64Counter{
		&s.kvPublished: published, &s.kvApplied: applied, &s.kvErrors: errs, &s.kvGaps: gaps, &s.kvDropped: dropped,
	} {
		c.m, c.opt = m, kv
	}
	for c, m := range map[*syncCounter]metric.Int64Counter{
		&s.budgetPublished: published, &s.budgetErrors: errs, &s.budgetDropped: dropped,
	} {
		c.m, c.opt = m, budget
	}
	audit := metric.WithAttributes(attribute.String("topic", "audit"))
	s.auditPublished.m, s.auditPublished.opt = published, audit
	s.auditErrors.m, s.auditErrors.opt = errs, audit
	return s
}

func (s *syncStats) snapshot() map[string]int64 {
	return map[string]int64{
		"config_published":  s.configPublished.n.Load(),
		"config_applied":    s.configApplied.n.Load(),
		"config_errors":     s.configErrors.n.Load(),
		"config_gaps":       s.configGaps.n.Load(),
		"config_resyncs":    s.configResyncs.n.Load(),
		"config_reconciles": s.configReconciles.n.Load(),
		"config_ignored":    s.configIgnored.n.Load(),
		"kv_published":      s.kvPublished.n.Load(),
		"kv_applied":        s.kvApplied.n.Load(),
		"kv_errors":         s.kvErrors.n.Load(),
		"kv_gaps":           s.kvGaps.n.Load(),
		"kv_dropped":        s.kvDropped.n.Load(),
		"budget_published":  s.budgetPublished.n.Load(),
		"budget_errors":     s.budgetErrors.n.Load(),
		"budget_dropped":    s.budgetDropped.n.Load(),
		"audit_published":   s.auditPublished.n.Load(),
		"audit_errors":      s.auditErrors.n.Load(),
	}
}
