package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/maximhq/bifrost/core/schemas"

	"github.com/ahmedabdou14/o2router"
	"github.com/ahmedabdou14/o2router/gateway"
	"github.com/ahmedabdou14/o2router/plugin"
	"github.com/ahmedabdou14/o2router/plugins/pii"
	"github.com/ahmedabdou14/o2router/testkit"
)

func TestPluginHTTPClientFollowsGatewayEgress(t *testing.T) {
	for _, key := range []string{"O2ROUTER_CONFIG", "O2ROUTER_ADMIN_LISTEN", "TLS_CA_FILE"} {
		t.Setenv(key, "")
	}
	var hits atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.URL.Path == "/moved" {
			http.Redirect(w, r, "/", http.StatusFound)
		}
	}))
	defer server.Close()
	loopback := []string{"127.0.0.0/8"}
	// WithEgress must replace this proxy, or no allowed request reaches the server.
	const config = `{egress: {proxy_url: "http://127.0.0.1:1"}, plugins: {notifier: {enabled: true}}}`

	for _, tc := range []struct {
		name string
		opts []gateway.Option
		path string
		want error
		hits int32
	}{
		{"private addresses are refused by default", nil, "/", plugin.ErrEgressBlocked, 0},
		{"the embedder allows a range", []gateway.Option{o2router.WithEgress(o2router.EgressOptions{AllowCIDRs: loopback})}, "/", nil, 1},
		{"a denied range wins", []gateway.Option{o2router.WithEgress(o2router.EgressOptions{AllowCIDRs: loopback, DenyCIDRs: loopback})}, "/", plugin.ErrEgressBlocked, 0},
		{"redirects are refused", []gateway.Option{o2router.WithEgress(o2router.EgressOptions{AllowCIDRs: loopback})}, "/moved", plugin.ErrRedirectRefused, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hits.Store(0)
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, "o2router.yaml"), []byte(config), 0o600); err != nil {
				t.Fatal(err)
			}
			var client *http.Client
			notifier := plugin.Factory{Name: "notifier", New: func(_ context.Context, _ any, deps plugin.Deps) (_ schemas.BasePlugin, err error) {
				client, err = deps.NewHTTPClient()
				return nil, err
			}}
			gw, err := gateway.NewFromEnv(t.Context(), []plugin.Factory{notifier}, append(tc.opts, gateway.WithAppDir(dir))...)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = gw.Close() }()

			resp, err := client.Get(server.URL + tc.path)
			if err == nil {
				_ = resp.Body.Close()
			}
			if !errors.Is(err, tc.want) || hits.Load() != tc.hits {
				t.Fatalf("got error %v after %d requests, want %v after %d", err, hits.Load(), tc.want, tc.hits)
			}
		})
	}
}

// environments records the environment attribute of every tagger log line.
type environments struct {
	slog.Handler
	mu   sync.Mutex
	seen []string
}

func (e *environments) Enabled(context.Context, slog.Level) bool { return true }

func (e *environments) Handle(_ context.Context, r slog.Record) error {
	r.Attrs(func(a slog.Attr) bool {
		if a.Key == "environment" {
			e.mu.Lock()
			e.seen = append(e.seen, a.Value.String())
			e.mu.Unlock()
		}
		return true
	})
	return nil
}

func (e *environments) take() []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := e.seen
	e.seen = nil
	return out
}

func TestTaggerJoinsPolicyReload(t *testing.T) {
	t.Run("held response", func(t *testing.T) { checkPolicyReload(t, false) })
	t.Run("interrupted stream", func(t *testing.T) { checkPolicyReload(t, true) })
}

// checkPolicyReload holds one request at the upstream while other requests cross
// rejected and accepted reloads.
func checkPolicyReload(t *testing.T, stream bool) {
	t.Helper()
	arrived, release := make(chan struct{}), make(chan struct{})
	unblock := sync.OnceFunc(func() { close(release) })
	defer unblock()
	mock := testkit.DefaultMockUpstream()
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if bytes.Contains(body, []byte("hold")) {
			if stream {
				w.Header().Set("Content-Type", "text/event-stream")
				_, _ = io.WriteString(w, `data: {"id":"a","object":"chat.completion.chunk","model":"gpt-4o","choices":[{"index":0,"delta":{"content":"partial"}}]}`+"\n\n")
				w.(http.Flusher).Flush()
			}
			close(arrived)
			<-release
			if stream {
				panic(http.ErrAbortHandler)
			}
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
		mock.ServeHTTP(w, r)
	})

	revision := func(environment any, mode string) gateway.FileConfig {
		return gateway.FileConfig{Plugins: map[string]any{
			"custom_tagger": map[string]any{"enabled": true, "environment": environment},
			"pii":           map[string]any{"enabled": true, "mode": mode},
		}}
	}
	initial := revision("staging", "mask_restore")
	next := initial
	opts := []gateway.Option{gateway.WithPolicyProvider(initial, func(context.Context) (gateway.FileConfig, error) { return next, nil })}
	logged := &environments{}
	for _, f := range []plugin.Factory{taggerFactory(), pii.Factory()} {
		p, err := f.New(t.Context(), initial.Plugins[f.Name], plugin.Deps{Logger: slog.New(logged), Status: plugin.NewStatusRegistry()})
		if err != nil {
			t.Fatal(err)
		}
		opts = append(opts, gateway.WithPlugin(p, f.Placement, f.Order))
	}
	h := testkit.Start(t, upstream, opts...)
	send := func(stream bool, text string) (int, string) {
		resp := h.Do(http.MethodPost, "/v1/chat/completions", map[string]string{"Content-Type": "application/json"},
			fmt.Appendf(nil, `{"model":"openai/gpt-4o","stream":%t,"messages":[{"role":"user","content":%q}]}`, stream, text))
		return resp.StatusCode(), string(resp.Body())
	}
	expect := func(environment string, emailStatus int) {
		t.Helper()
		if status, body := send(false, "mail alice@example.org"); status != emailStatus {
			t.Fatalf("built-in policy: got %d, want %d: %s", status, emailStatus, body)
		}
		logged.take()
		if status, body := send(false, "hello"); status != http.StatusOK {
			t.Fatalf("clean request: %d %s", status, body)
		}
		if got := logged.take(); !slices.Equal(got, []string{environment, environment}) {
			t.Fatalf("external policy: request and response hooks saw %v, want %s", got, environment)
		}
	}

	expect("staging", http.StatusOK)
	held := make(chan string, 1)
	go func() {
		status, body := send(stream, "hold")
		held <- fmt.Sprintf("%d %s", status, body)
	}()
	select {
	case <-arrived:
	case result := <-held:
		t.Fatalf("request ended before reaching the upstream: %s", result)
	case <-time.After(5 * time.Second):
		t.Fatal("request did not reach the upstream")
	}

	active := h.Gateway.Status().Value("policy")
	restartOnly := revision("canary", "block")
	restartOnly.Plugins["custom_tagger"].(map[string]any)["enabled"] = false
	for name, rejected := range map[string]gateway.FileConfig{
		"invalid external section":     revision(5, "block"),
		"invalid built-in section":     revision("canary", "no-such-mode"),
		"restart-only external change": restartOnly,
	} {
		next = rejected
		if err := h.Gateway.ReloadPolicy(t.Context()); err == nil || h.Gateway.Status().Value("policy") != active {
			t.Fatalf("%s: published (error %v)", name, err)
		}
		expect("staging", http.StatusOK)
	}

	next = revision("canary", "block")
	if err := h.Gateway.ReloadPolicy(t.Context()); err != nil {
		t.Fatal(err)
	}
	expect("canary", http.StatusBadRequest)

	unblock()
	select {
	case result := <-held:
		if !strings.HasPrefix(result, "200 ") {
			t.Fatalf("held request: %s", result)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("held request did not finish")
	}
	if got := slices.Compact(logged.take()); !slices.Equal(got, []string{"staging"}) {
		t.Fatalf("response hook of the held request saw %v, want its admitted staging policy", got)
	}
}
