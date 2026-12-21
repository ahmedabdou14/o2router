package conformance_test

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"
	"github.com/valyala/fasthttp"

	"github.com/ahmedabdou14/o2router/edge"
	"github.com/ahmedabdou14/o2router/plugin"
	"github.com/ahmedabdou14/o2router/plugins/limits"
)

func TestReadyzFailClosedDependencyWithoutTraffic(t *testing.T) {
	t.Parallel()
	server := miniredis.RunT(t)
	client := redis.NewClient(&redis.Options{Addr: server.Addr(), MaxRetries: -1})
	var seconds atomic.Int64
	log := slog.New(slog.DiscardHandler)
	store := limits.NewValkeyStore(client, client.Close, limits.ValkeyOptions{
		FailMode: limits.FailClosed, Now: func() time.Time { return time.Unix(seconds.Load(), 0) },
	}, log)
	reg := plugin.NewStatusRegistry()
	plugin, err := limits.Factory(limits.WithStore(store)).New(t.Context(), map[string]any{
		"fail_mode": "fail_closed",
	}, plugin.Deps{Logger: log, Status: reg})
	if err != nil {
		_ = store.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = plugin.Cleanup() })
	m, err := edge.New(edge.Config{}, log, edge.WithReadyCheck(reg.Readiness))
	if err != nil {
		t.Fatal(err)
	}
	h := m.Wrap(func(*fasthttp.RequestCtx) { t.Fatal("probe reached application") })
	check := func(status int, body string) {
		t.Helper()
		var ctx fasthttp.RequestCtx
		ctx.Request.Header.SetMethod(http.MethodGet)
		ctx.Request.SetRequestURI("/readyz")
		h(&ctx)
		if ctx.Response.StatusCode() != status || string(ctx.Response.Body()) != body {
			t.Fatalf("readyz: %d %s", ctx.Response.StatusCode(), ctx.Response.Body())
		}
		seconds.Add(2)
	}
	server.SetError("ERR private backend credentials")
	check(http.StatusServiceUnavailable, `{"not_ready":{"limits":"valkey_unavailable"},"ready":false}`)
	server.SetError("")
	reg.RegisterReady("custom", func(context.Context) error { return errors.New("backend credentials") })
	check(http.StatusServiceUnavailable, `{"not_ready":{"custom":"unavailable"},"ready":false}`)
	reg.RegisterReady("custom", nil)
	check(http.StatusOK, `{"ready":true}`)
}
