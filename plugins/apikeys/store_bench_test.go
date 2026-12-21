package apikeys

import (
	"path/filepath"
	"runtime"
	"strconv"
	"testing"
)

func BenchmarkStoreLookup(b *testing.B) {
	for _, n := range []int{1_000, 100_000} {
		b.Run("keys="+strconv.Itoa(n), func(b *testing.B) {
			ctx := b.Context()
			s, err := OpenStore(ctx, filepath.Join(b.TempDir(), "keys.db"))
			if err != nil {
				b.Fatal(err)
			}
			b.Cleanup(func() { _ = s.Close() })
			hash, id := seedLookupBenchmark(b, s, n)
			runtime.GC()
			b.ReportAllocs()
			for b.Loop() {
				key, err := s.Lookup(ctx, hash)
				if err != nil || key == nil || key.ID != id {
					b.Fatalf("lookup of %s failed: %v", id, err)
				}
			}

			// Drop sync.Pool victims before sampling the live Go heap. SQLite
			// allocations and mapped database pages are outside this measurement.
			runtime.GC()
			runtime.GC()
			var stats runtime.MemStats
			runtime.ReadMemStats(&stats)
			b.ReportMetric(float64(stats.HeapAlloc), "live-heap-B")
		})
	}
}

func seedLookupBenchmark(b *testing.B, s *Store, n int) (hash, id string) {
	b.Helper()
	rows := make([]Record, n)
	for i := range rows {
		name := strconv.Itoa(i)
		rows[i] = Record{Hash: HashKey(name), ID: IDPrefix + name, AllowedModels: []string{"*"}}
	}
	if err := s.Replace(b.Context(), rows); err != nil {
		b.Fatal(err)
	}
	// Touch every key so a cache filled lazily would also show up.
	for i := range rows {
		key, err := s.Lookup(b.Context(), rows[i].Hash)
		if err != nil || key == nil || key.ID != rows[i].ID {
			b.Fatalf("lookup of row %d failed: %v", i, err)
		}
	}
	return rows[n-1].Hash, rows[n-1].ID
}
