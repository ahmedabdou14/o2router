package limits

import (
	"crypto/rand"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"
)

// NewTestValkeyClient loads scripts at startup, outside the first admission's deadline.
func NewTestValkeyClient(t *testing.T, mr *miniredis.Miniredis) *redis.Client {
	t.Helper()
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr(), MaxRetries: -1, DialerRetries: 1})
	if err := loadScripts(t.Context(), rdb); err != nil {
		_ = rdb.Close()
		t.Fatalf("load limits scripts: %v", err)
	}
	return rdb
}

// TestNewChecksValkeyAtStartup covers the three answers New can get while it
// loads the scripts.
func TestNewChecksValkeyAtStartup(t *testing.T) {
	t.Parallel()
	log := slog.New(slog.DiscardHandler)
	mr := miniredis.RunT(t)

	p, err := New(Config{ValkeyURL: "redis://" + mr.Addr()}, log)
	if err != nil {
		t.Fatalf("reachable Valkey: %v", err)
	}
	_ = p.Cleanup()

	mr.SetError("ERR Could not find scripting engine 'lua'")
	if _, err := New(Config{ValkeyURL: "redis://" + mr.Addr()}, log); err == nil || !strings.Contains(err.Error(), "scripting engine") {
		t.Fatalf("Valkey without Lua: %v", err)
	}

	p, err = New(Config{ValkeyURL: "redis://127.0.0.1:1"}, log)
	if err != nil {
		t.Fatalf("unreachable Valkey must leave requests to fail_mode: %v", err)
	}
	_ = p.Cleanup()
}

// TestInitUnderFIPSOnly loads this package under GODEBUG=fips140=only, where
// hashing with SHA-1 panics.
func TestInitUnderFIPSOnly(t *testing.T) {
	t.Parallel()
	cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^$")
	cmd.Env = append(os.Environ(), "GODEBUG=fips140=only")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
}

// TestValkeyStore_Live runs the store against the real servers named by
// O2ROUTER_TEST_VALKEY_URL and O2ROUTER_TEST_VALKEY_CLUSTER_URL. Every scope has
// its own hash tag, so on a cluster most of them live on another shard.
func TestValkeyStore_Live(t *testing.T) {
	for _, env := range []string{"O2ROUTER_TEST_VALKEY_URL", "O2ROUTER_TEST_VALKEY_CLUSTER_URL"} {
		t.Run(env, func(t *testing.T) {
			url := os.Getenv(env)
			if url == "" {
				t.Skip(env + " is not set")
			}
			log := slog.New(slog.DiscardHandler)
			p, err := New(Config{ValkeyURL: url}, log)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = p.Cleanup() })
			st := p.valkeyRef

			run := rand.Text()
			scopes := make([]ScopeLimit, 16)
			for i := range scopes {
				scopes[i] = ScopeLimit{
					Scope: "team", ID: fmt.Sprintf("%s-%d", run, i), RequestsPerMinute: 1,
					Windows: []WindowLimit{{Window: WindowDay, MaxRequests: 5, LimitMicroUSD: 1000}},
				}
			}
			held, ref := st.Admit(t.Context(), "tenant", "r1", scopes, 10)
			if ref != nil {
				t.Fatalf("first request refused: %+v", ref)
			}
			if _, ok := st.Finish(t.Context(), "tenant", "r1", scopes, 5, 100, held); !ok {
				t.Fatal("finish not settled")
			}
			for _, s := range scopes {
				if _, ref := st.Admit(t.Context(), "tenant", "r2", []ScopeLimit{s}, 10); ref == nil || ref.Kind != KindRequests {
					t.Fatalf("%s was not counted: %+v", s.ID, ref)
				}
			}
			if n := st.ErrorsTotal(); n != 0 || st.IsDegraded() {
				t.Fatalf("Valkey errors = %d, degraded = %v", n, st.IsDegraded())
			}

			if strings.Contains(url, "cluster=true") {
				standalone := strings.Replace(url, "cluster=true", "cluster=false", 1)
				if _, err := New(Config{ValkeyURL: standalone}, log); !errors.Is(err, errClusterNode) {
					t.Fatalf("standalone client on a cluster node: %v", err)
				}
			}
		})
	}
}
