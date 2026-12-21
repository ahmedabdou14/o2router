package routing

import (
	"crypto/rand"
	"fmt"
	"os"
	"slices"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/maximhq/bifrost/core/schemas"
	"github.com/redis/go-redis/v9"
)

func TestValkeyBreakerStore_IndexTracksOpenBreakers(t *testing.T) {
	t.Parallel()
	mr := miniredis.RunT(t)
	s := NewValkeyBreakerStoreFromClient(redis.NewClient(&redis.Options{Addr: mr.Addr()}), "cb:", true)
	t.Cleanup(func() { _ = s.Close() })
	ctx := t.Context()

	for _, e := range []OpenBreakerEntry{
		{schemas.OpenAI, "gpt-4o", 10 * time.Second},
		{schemas.OpenAI, "gpt-4o-mini", 2 * time.Second},
		{schemas.OpenRouter, "meta/llama", 10 * time.Second},
	} {
		if err := s.SetOpen(ctx, e.Provider, e.Model, e.Remaining); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.SetClosed(ctx, schemas.OpenAI, "gpt-4o"); err != nil {
		t.Fatal(err)
	}
	mr.FastForward(3 * time.Second)

	entries, truncated, err := s.ListOpen(ctx)
	if err != nil || truncated || len(entries) != 1 {
		t.Fatalf("ListOpen = %+v, %v, %v", entries, truncated, err)
	}
	if e := entries[0]; e.Provider != schemas.OpenRouter || e.Model != "meta/llama" || e.Remaining <= 0 || e.Remaining > 7*time.Second {
		t.Fatalf("entry = %+v", e)
	}
	if got, _ := mr.SMembers("cb:{open}"); !slices.Equal(got, []string{"openrouter/meta/llama"}) {
		t.Fatalf("index = %v; closed and expired breakers must leave it", got)
	}

	// prune keeps a member whose breaker was opened again.
	_ = s.SetOpen(ctx, schemas.OpenAI, "gpt-4o", time.Second)
	s.prune(ctx, []string{"openai/gpt-4o"})
	if ok, _ := mr.SIsMember("cb:{open}", "openai/gpt-4o"); !ok {
		t.Fatal("prune dropped a live breaker")
	}

	s.maxKeys = 1
	if entries, truncated, err := s.ListOpen(ctx); err != nil || !truncated || len(entries) != 1 {
		t.Fatalf("over the cap: %+v, %v, %v", entries, truncated, err)
	}
}

// TestValkeyBreakerStore_Live runs the store against the real servers named
// by O2ROUTER_TEST_VALKEY_URL and O2ROUTER_TEST_VALKEY_CLUSTER_URL.
func TestValkeyBreakerStore_Live(t *testing.T) {
	for _, env := range []string{"O2ROUTER_TEST_VALKEY_URL", "O2ROUTER_TEST_VALKEY_CLUSTER_URL"} {
		t.Run(env, func(t *testing.T) {
			url := os.Getenv(env)
			if url == "" {
				t.Skip(env + " is not set")
			}
			s, err := NewValkeyBreakerStore(url, "test:"+rand.Text()+":cb:", time.Second)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = s.Close() })
			ctx := t.Context()
			for i := range 24 {
				if err := s.SetOpen(ctx, schemas.OpenAI, fmt.Sprint("m", i), time.Minute); err != nil {
					t.Fatal(err)
				}
			}
			if err := s.SetClosed(ctx, schemas.OpenAI, "m0"); err != nil {
				t.Fatal(err)
			}
			entries, truncated, err := s.ListOpen(ctx)
			if err != nil || truncated || len(entries) != 23 {
				t.Fatalf("ListOpen = %d entries, %v, %v", len(entries), truncated, err)
			}
			for _, e := range entries {
				if e.Model == "m0" || e.Remaining <= 0 || e.Remaining > time.Minute {
					t.Fatalf("entry = %+v", e)
				}
				_ = s.SetClosed(ctx, e.Provider, e.Model)
			}
		})
	}
}
