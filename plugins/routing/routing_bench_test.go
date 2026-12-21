package routing_test

import (
	"testing"
	"time"

	"github.com/maximhq/bifrost/core/schemas"

	"github.com/ahmedabdou14/o2router/plugins/routing"
)

func BenchmarkTracker_AllowAndRecordOutcome(b *testing.B) {
	tr := routing.NewTracker(routing.BreakerConfig{
		FailureThreshold: 5,
		EWMAAlpha:        0.25,
	})
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		ok, probe := tr.Allow(schemas.OpenAI, "gpt-4o-mini")
		if !ok {
			b.Fatal("expected closed circuit to allow")
		}
		tr.RecordOutcome(schemas.OpenAI, "gpt-4o-mini", 42*time.Millisecond, "", probe)
	}
}
