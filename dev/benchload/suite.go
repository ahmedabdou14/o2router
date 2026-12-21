package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"

	collectorpb "go.opentelemetry.io/proto/otlp/collector/trace/v1"
	"google.golang.org/protobuf/proto"

	"github.com/ahmedabdou14/o2router/dev/mock-upstream/mockupstream"
	"github.com/ahmedabdou14/o2router/internal/egress"
	"github.com/ahmedabdou14/o2router/plugins/apikeys"
)

const (
	zeroProfile = "zero-config"
	fullProfile = "full-plugin"
)

type gate struct{ entered, release chan struct{} }

type fixtures struct {
	mock      *httptest.Server
	pause     atomic.Pointer[gate]
	key, hash string
}

func runLocal(ctx context.Context, state string, res *report) error {
	key, hash, err := apikeys.GenerateKey()
	if err != nil {
		return errors.New("generate fixture key failed")
	}
	f := &fixtures{key: key, hash: hash}
	mock := mockupstream.NewHandler(slog.New(slog.DiscardHandler))
	f.mock = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for _, values := range r.Header {
			for _, value := range values {
				if strings.Contains(value, key) {
					w.WriteHeader(http.StatusForbidden)
					return
				}
			}
		}
		if r.URL.Path == chatPath {
			if hold := f.pause.Swap(nil); hold != nil {
				close(hold.entered)
				select {
				case <-hold.release:
				case <-r.Context().Done():
					return
				}
			}
		}
		mock.ServeHTTP(w, r)
	}))
	defer f.mock.Close()
	res.Stage = "matrix"
	for _, profile := range []string{zeroProfile, fullProfile} {
		for _, trace := range []bool{false, true} {
			c := cell{Profile: profile, Tracing: trace, Stage: "setup", Accounting: "not_verified"}
			err := f.runCell(ctx, state, res.Samples, &c)
			res.Cases = append(res.Cases, c)
			if err != nil {
				return fmt.Errorf("%s tracing=%t %s: %w", profile, trace, c.Stage, err)
			}
		}
	}
	res.Stage = "recovery"
	res.Recovery = &recovery{}
	if err := f.probeRecovery(ctx, state, res.Recovery); err != nil {
		return err
	}
	res.Stage = outcomeComplete
	return nil
}

type scopedTransport struct {
	base http.RoundTripper
	endpoints
	key string
}

func (t scopedTransport) CloseIdleConnections() {
	if c, ok := t.base.(interface{ CloseIdleConnections() }); ok {
		c.CloseIdleConnections()
	}
}

func (t scopedTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	target := req.URL.String()
	if (target != t.direct && target != t.o2router) || req.Method != http.MethodPost {
		return nil, errors.New("unexpected benchmark destination")
	}
	if target == t.o2router && t.key != "" {
		req = req.Clone(req.Context())
		req.Header.Set("Authorization", "Bearer "+t.key)
	}
	return t.base.RoundTrip(req)
}

func (t endpoints) client(key string) (*http.Client, error) {
	if err := t.validate(); err != nil {
		return nil, err
	}
	base, err := egress.NewClient(egress.Options{
		AllowCIDRs: []string{"127.0.0.0/8", "::1/128"}, Timeout: requestTimeout,
	})
	if err != nil {
		return nil, errors.New("prepare loopback client failed")
	}
	base.Transport = scopedTransport{base: base.Transport, endpoints: t, key: key}
	return base, nil
}

func (f *fixtures) runCell(ctx context.Context, state string, samples int, c *cell) error {
	var exports atomic.Int64
	collector := httptest.NewServer(traceReceiver(&exports))
	defer collector.Close()
	traceURL, hash, key := "", "", ""
	if c.Tracing {
		traceURL = collector.URL + "/v1/traces"
	}
	if c.Profile == fullProfile {
		hash, key = f.hash, f.key
	}
	p, err := reserve(ctx, state, f.mock.URL, traceURL, hash)
	if err != nil {
		return err
	}
	defer p.close()
	client, err := p.targets.client(key)
	if err != nil {
		return err
	}
	defer client.CloseIdleConnections()
	if err := p.configureMeter(hash, ""); err != nil {
		return errors.New("prepare preflight meter failed")
	}
	if err := p.start(ctx); err != nil {
		return err
	}
	if err := checkPreflight(ctx, c, client, p.targets, p.dir); err != nil {
		return err
	}
	if err := p.warm(ctx, client, c.Profile); err != nil {
		return err
	}
	before := exports.Load()
	if err := collectTimings(ctx, c, client, p.targets, samples); err != nil {
		return err
	}
	c.Stage = "verify"
	client.CloseIdleConnections()
	if c.Tracing && !until(ctx, func() bool { return exports.Load() > before }) {
		return errors.New("tracing enabled but no timed-worker export observed")
	}
	c.PeakRSSBytes, err = p.stop(false)
	c.TraceExports = exports.Load() - before
	if err != nil {
		return err
	}
	if !c.Tracing && c.TraceExports != 0 {
		return errors.New("unexpected export with tracing disabled")
	}
	c.Stage = outcomeComplete
	return nil
}

func (p *replica) warm(ctx context.Context, client *http.Client, profile string) error {
	if profile == zeroProfile {
		// Keep the verified socket and Bifrost config, remove the audit-only
		// plugin, then warm both protocols on the actual unmetered worker.
		client.CloseIdleConnections()
		if _, err := p.stop(false); err != nil {
			return err
		}
		if err := os.Remove(filepath.Join(p.dir, "o2router.yaml")); err != nil {
			return errors.New("remove preflight meter failed")
		}
		if err := p.start(ctx); err != nil {
			return err
		}
	}
	for _, w := range workloads {
		d := exchange(ctx, client, p.targets.direct, w, "")
		g := exchange(ctx, client, p.targets.o2router, w, "")
		if d.Outcome != outcomeComplete || g.Outcome != outcomeComplete || d.contentHash != g.contentHash || g.requestID == "" {
			return errors.New("timed worker warmup did not match the direct fixture")
		}
	}
	return nil
}

func traceReceiver(exports *atomic.Int64) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 4<<20))
		var payload collectorpb.ExportTraceServiceRequest
		if err == nil && r.Method == http.MethodPost && r.URL.Path == "/v1/traces" && proto.Unmarshal(body, &payload) == nil {
			for _, rs := range payload.ResourceSpans {
				for _, ss := range rs.ScopeSpans {
					if len(ss.Spans) != 0 {
						exports.Add(1)
						w.Header().Set("Content-Type", "application/x-protobuf")
						return
					}
				}
			}
		}
		w.WriteHeader(http.StatusBadRequest)
	}
}

func until(ctx context.Context, ok func() bool) bool {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	t := time.NewTicker(10 * time.Millisecond)
	defer t.Stop()
	for !ok() {
		select {
		case <-ctx.Done():
			return false
		case <-t.C:
		}
	}
	return true
}
