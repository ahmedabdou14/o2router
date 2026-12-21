package conformance_test

import (
	"crypto/rand"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"

	"github.com/ahmedabdou14/o2router/gateway"
	"github.com/ahmedabdou14/o2router/plugins/apikeys"
	"github.com/ahmedabdou14/o2router/plugins/limits"
)

func TestReplicaAdmission(t *testing.T) {
	checkReplicaAdmission(t, "redis://"+miniredis.RunT(t).Addr())
}

func TestReplicaAdmission_Live(t *testing.T) {
	for _, env := range []string{"O2ROUTER_TEST_VALKEY_URL", "O2ROUTER_TEST_VALKEY_CLUSTER_URL"} {
		t.Run(env, func(t *testing.T) {
			url := os.Getenv(env)
			if url == "" {
				t.Skip(env + " is not set")
			}
			checkReplicaAdmission(t, url)
		})
	}
}

func checkReplicaAdmission(t *testing.T, url string) {
	t.Helper()
	team := rand.Text()
	cfg := limits.Config{
		Backend: "valkey", ValkeyURL: url, FailMode: limits.FailClosed, Window: 24 * time.Hour,
		Rules: []limits.ScopeRule{{Scope: "team", MaxInFlight: 1}},
		Overrides: map[string]limits.ScopeRule{
			"team:" + team + "-rpm": {RequestsPerMinute: 1},
			"team:" + team + "-tpm": {TokensPerMinute: 1},
		},
	}
	release := make(chan struct{})
	unblock := sync.OnceFunc(func() { close(release) })
	var callers sync.WaitGroup
	defer func() {
		unblock()
		callers.Wait()
	}()
	var attempts atomic.Int64
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if handleModelsList(w, r) {
			return
		}
		attempts.Add(1)
		var req struct{ Model string }
		_ = json.NewDecoder(r.Body).Decode(&req)
		if req.Model == "gpt-4o" {
			select {
			case <-r.Context().Done():
				return
			case <-release:
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = io.WriteString(w, `{"error":{"message":"provider unavailable","type":"server_error"}}`)
			return
		}
		replyMockChat(w, req.Model, "ok")
	})
	var pods [2]*keysEnv
	var meters [2]*limits.Plugin
	for i := range pods {
		var keys []apikeys.StaticKey
		for _, scope := range []string{"slot", "rpm", "tpm"} {
			keys = append(keys, apikeys.StaticKey{ID: scope, Team: apikeys.Scope{ID: team + "-" + scope}, AllowedModels: []string{"*"}})
		}
		m, err := limits.New(cfg, slog.New(slog.DiscardHandler))
		if err != nil {
			t.Fatal(err)
		}
		meters[i] = m
		f := limits.Factory()
		pods[i] = startKeysGatewayWithUpstream(t, upstream, keys, gateway.WithPlugin(m, f.Placement, f.Order))
	}
	for _, c := range []struct{ key, model, reason string }{
		{"slot", "gpt-4o", "in_flight"}, {"rpm", "gpt-4o-mini", "requests"}, {"tpm", "gpt-4o-mini", "tokens"},
	} {
		start := make(chan struct{})
		type result struct {
			status int
			body   string
		}
		results := make(chan result, len(pods))
		for _, pod := range pods {
			callers.Go(func() {
				<-start
				code, body := pod.chat(t, bearer(pod.secrets[c.key]), c.model)
				results <- result{code, body}
			})
		}
		close(start)
		var refused, admitted int
		for range pods {
			select {
			case r := <-results:
				switch {
				case r.status == 429 && errorCode(t, r.body) == c.reason:
					refused++
					if c.key == "slot" {
						unblock()
					}
				case c.key == "slot" && r.status == 503, c.key != "slot" && r.status == 200:
					admitted++
				default:
					t.Errorf("%s unexpected response: status=%d reason=%s", c.key, r.status, errorCode(t, r.body))
				}
			case <-time.After(5 * time.Second):
				t.Fatalf("%s: timed out waiting for shared admission decision", c.key)
			}
		}
		if admitted != 1 || refused != 1 {
			t.Fatalf("%s: admitted=%d refused=%d", c.key, admitted, refused)
		}
	}
	// The admitted pod's 503 must free the shared slot, so both pods, its peer included, can reuse it.
	for i, pod := range pods {
		if code, _ := pod.chat(t, bearer(pod.secrets["slot"]), "gpt-4o-mini"); code != 200 {
			t.Fatalf("pod %d could not reuse the slot after a 503: %d", i, code)
		}
	}
	var admits, refuses int64
	for _, m := range meters {
		st := m.Status()
		admits += st["admitted_total"].(int64)
		refuses += st["refused_total"].(int64)
		if st["in_flight"] != int64(0) || st["valkey_errors_total"] != int64(0) {
			t.Fatalf("unsettled lease or backend error: %v", st)
		}
	}
	if admits != 5 || refuses != 3 || attempts.Load() != 5 {
		t.Fatalf("logical admits=%d refusals=%d provider attempts=%d", admits, refuses, attempts.Load())
	}
}
