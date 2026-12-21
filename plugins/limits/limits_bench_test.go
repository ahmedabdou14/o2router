package limits_test

import (
	"context"
	"math"
	"testing"
	"time"

	"github.com/ahmedabdou14/o2router/plugins/limits"
)

func BenchmarkMemoryStore_AdmitFinish(b *testing.B) {
	st := limits.NewMemoryStore(time.Minute, 30*time.Second)
	defer st.Close()

	// Limits no run length can reach, so the loop measures admission rather than refusal.
	scopes := []limits.ScopeLimit{{
		Scope:             "vk",
		ID:                "vk-bench",
		RequestsPerMinute: math.MaxInt32,
		TokensPerMinute:   math.MaxInt / 2,
		MaxInFlight:       1024,
	}}
	ctx := context.Background()

	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		held, ref := st.Admit(ctx, "tenant-a", "req-bench", scopes, 250)
		if ref != nil {
			b.Fatalf("unexpected refusal: %+v", ref)
		}
		st.Finish(ctx, "tenant-a", "req-bench", scopes, 300, 0, held)
	}
}
