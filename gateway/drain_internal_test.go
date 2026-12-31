package gateway

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/ahmedabdou14/o2router/plugin"
)

type drainerFunc func(context.Context) (int, error)

func (f drainerFunc) EndRequests(ctx context.Context) (int, error) { return f(ctx) }

func TestEndAfterDrain(t *testing.T) {
	log := slog.New(slog.DiscardHandler)
	const drain = 10 * time.Second

	t.Run("a slow drainer does not starve the others", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			stopping := make(chan struct{})
			fast := make(chan error, 1)
			cut := make(chan struct{})
			stop := endAfterDrain(stopping, []plugin.Drainer{
				drainerFunc(func(ctx context.Context) (int, error) { <-ctx.Done(); return 1, ctx.Err() }),
				drainerFunc(func(ctx context.Context) (int, error) {
					select {
					case <-cut:
					default:
						t.Error("drainer ran before the connection cut")
					}
					fast <- ctx.Err()
					return 0, nil
				}),
			}, drain, log, func() { close(cut) })
			defer stop()

			synctest.Sleep(time.Hour)
			close(stopping)
			synctest.Sleep(drain - 1)
			select {
			case <-fast:
				t.Fatal("drained before drain_timeout")
			default:
			}
			synctest.Sleep(1)
			select {
			case err := <-fast:
				if err != nil {
					t.Fatalf("fast drainer got an expired context: %v", err)
				}
			default:
				t.Fatal("fast drainer not called at drain_timeout")
			}
		})
	})

	t.Run("stop ends the wait without draining", func(t *testing.T) {
		for name, stopAfter := range map[string]time.Duration{"before the stop signal": 0, "during the drain wait": drain / 2} {
			t.Run(name, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					stopping := make(chan struct{})
					stop := endAfterDrain(stopping, []plugin.Drainer{drainerFunc(func(context.Context) (int, error) {
						t.Error("drainer called")
						return 0, nil
					})}, drain, log, func() { t.Error("connections cut") })
					if stopAfter > 0 {
						close(stopping)
						synctest.Sleep(stopAfter)
					}
					stop()
				})
			})
		}
	})
}

func TestStartAndRelayStop(t *testing.T) {
	log := slog.New(slog.DiscardHandler)

	t.Run("relays an early stop once the server is ready", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			stop, cancel := context.WithCancel(context.Background())
			cancel()
			began := time.Now()
			served := make(chan struct{})
			var relayedAt time.Time
			err := startAndRelayStop(stop,
				func() error { <-served; return nil },
				func(context.Context) bool { return time.Since(began) >= time.Second },
				func() error { relayedAt = time.Now(); close(served); return nil },
				log)
			if err != nil || relayedAt.Sub(began) < time.Second {
				t.Fatalf("err=%v relayed after %v, want after readiness at 1s", err, relayedAt.Sub(began))
			}
		})
	})

	t.Run("a server that exits by itself is not signalled", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			boom := errors.New("listen failed")
			err := startAndRelayStop(context.Background(),
				func() error { time.Sleep(time.Second); return boom },
				func(context.Context) bool { return false },
				func() error { t.Error("terminate called"); return nil },
				log)
			if !errors.Is(err, boom) {
				t.Fatalf("got %v, want the server's error", err)
			}
		})
	})
}

func TestGatewayDrain(t *testing.T) {
	t.Parallel()

	t.Run("settles every drainer and joins their errors", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			settled := false
			gw := &Gateway{log: slog.New(slog.DiscardHandler), drainers: []plugin.Drainer{
				drainerFunc(func(ctx context.Context) (int, error) { <-ctx.Done(); return 2, ctx.Err() }),
				drainerFunc(func(ctx context.Context) (int, error) { settled = ctx.Err() == nil; return 1, nil }),
			}}
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			if err := gw.Drain(ctx); !errors.Is(err, context.DeadlineExceeded) || !settled || !gw.draining.Load() {
				t.Fatalf("Drain = %v, second drainer settled in time %v, not ready %v", err, settled, gw.draining.Load())
			}
		})
	})

	t.Run("Close waits for settlement and ends draining", func(t *testing.T) {
		t.Parallel()
		entered, release := make(chan struct{}), make(chan struct{})
		var settled, cleaned atomic.Bool
		gw := &Gateway{
			log: slog.New(slog.DiscardHandler),
			drainers: []plugin.Drainer{drainerFunc(func(context.Context) (int, error) {
				if cleaned.Load() {
					t.Error("drainer called after its cleanup")
					return 0, nil
				}
				close(entered)
				<-release
				settled.Store(true)
				return 1, nil
			})},
			opts: options{plugins: []pluginEntry{{plugin: cleanupPlugin(func() {
				if !settled.Load() {
					t.Error("plugin torn down during settlement")
				}
				cleaned.Store(true)
			})}}},
		}
		var wg sync.WaitGroup
		wg.Go(func() { _ = gw.Drain(t.Context()) })
		<-entered
		wg.Go(func() { _ = gw.Close() })
		time.Sleep(20 * time.Millisecond)
		close(release)
		wg.Wait()
		if err := gw.Drain(t.Context()); err != nil || !cleaned.Load() {
			t.Fatalf("Drain after Close = %v, cleaned up %v", err, cleaned.Load())
		}
	})
}

type cleanupPlugin func()

func (cleanupPlugin) GetName() string  { return "test.cleanup" }
func (p cleanupPlugin) Cleanup() error { p(); return nil }
