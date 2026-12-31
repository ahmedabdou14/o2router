package gateway

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/valyala/fasthttp"

	"github.com/ahmedabdou14/o2router/internal/egress"
	"github.com/ahmedabdou14/o2router/plugin"
)

const (
	probeInterval = 50 * time.Millisecond
	settleTimeout = 5 * time.Second
)

// Run's listeners are TCP. Track raw sockets, not fasthttp's pooled request
// objects. Closing before cancelling inference prevents a truncated chunked
// response from acquiring a valid end-of-stream marker.
func trackActiveTCP(s *fasthttp.Server) func() {
	var mu sync.Mutex
	active := make(map[*net.TCPConn]struct{})
	cutting := false
	prev := s.ConnState
	s.ConnState = func(conn net.Conn, state fasthttp.ConnState) {
		if prev != nil {
			prev(conn, state)
		}
		c, ok := conn.(*net.TCPConn)
		if !ok {
			return
		}
		mu.Lock()
		if state == fasthttp.StateActive && !cutting {
			active[c] = struct{}{}
		} else {
			delete(active, c)
		}
		cut := state == fasthttp.StateActive && cutting
		mu.Unlock()
		if cut {
			_ = c.Close()
		}
	}
	return func() {
		mu.Lock()
		cutting = true
		open := active
		active = make(map[*net.TCPConn]struct{})
		mu.Unlock()
		for c := range open {
			_ = c.Close()
		}
	}
}

func endAfterDrain(stopping <-chan struct{}, drainers []plugin.Drainer, drain time.Duration, log *slog.Logger, cut func()) (stop func()) {
	if len(drainers) == 0 || drain <= 0 {
		return func() {}
	}
	quit, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		select {
		case <-stopping:
		case <-quit:
			return
		}
		log.Info("draining open requests", "drain_timeout", drain.Seconds())
		timer := time.NewTimer(drain)
		defer timer.Stop()
		select {
		case <-timer.C:
		case <-quit:
			return
		}
		cut()
		ctx, cancel := context.WithTimeout(context.Background(), settleTimeout)
		defer cancel()
		_ = settleAll(ctx, drainers, log)
	}()
	return func() {
		close(quit)
		<-done
	}
}

// settleAll ends open requests in parallel, so one slow plugin cannot use up the
// others' settle time.
func settleAll(ctx context.Context, drainers []plugin.Drainer, log *slog.Logger) error {
	errs := make([]error, len(drainers))
	var wg sync.WaitGroup
	for i, d := range drainers {
		wg.Go(func() {
			n, err := d.EndRequests(ctx)
			if err != nil {
				log.Warn("drain ended with unsettled requests", "requests", n, "error", err)
			} else if n > 0 {
				log.Info("drain settled open requests", "requests", n)
			}
			errs[i] = err
		})
	}
	wg.Wait()
	return errors.Join(errs...)
}

// Drain fails the readiness check for good and has every Drainer plugin settle
// its open requests before ctx ends. Embedders call it once their own server has
// stopped and before Close. Run drains by itself.
func (g *Gateway) Drain(ctx context.Context) error {
	g.draining.Store(true)
	g.stopMu.Lock()
	defer g.stopMu.Unlock()
	g.bootMu.Lock()
	drainers, closed := g.drainers, g.closed
	g.bootMu.Unlock()
	if closed {
		return nil
	}
	return settleAll(ctx, drainers, g.log)
}

func startAndRelayStop(
	stop context.Context,
	start func() error,
	ready func(context.Context) bool,
	terminate func() error,
	log *slog.Logger,
) error {
	probe, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	wg.Go(func() {
		for !ready(probe) {
			select {
			case <-probe.Done():
				return
			case <-time.After(probeInterval):
			}
		}
		select {
		case <-stop.Done():
			if err := terminate(); err != nil {
				log.Error("failed to relay stop signal to server", "error", err)
			}
		case <-probe.Done():
		}
	})
	err := start()
	cancel()
	wg.Wait()
	return err
}

func liveProbe(host string, port int) func(context.Context) bool {
	if ip := net.ParseIP(host); host == "" || (ip != nil && ip.IsUnspecified()) {
		host = "127.0.0.1"
	}
	target := "http://" + net.JoinHostPort(host, strconv.Itoa(port)) + "/livez"
	client, err := egress.NewClient(egress.ApplyOperator(egress.Options{}, time.Second))
	if err != nil {
		return func(context.Context) bool { return false }
	}
	return func(ctx context.Context) bool {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, http.NoBody)
		if err != nil {
			return false
		}
		resp, err := client.Do(req)
		if err != nil {
			return false
		}
		_ = resp.Body.Close()
		return true
	}
}
