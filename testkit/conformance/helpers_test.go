package conformance_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"math"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/maximhq/bifrost/core/schemas"

	"github.com/ahmedabdou14/o2router/edge"
	"github.com/ahmedabdou14/o2router/gateway"
	"github.com/ahmedabdou14/o2router/plugins/limits"
	"github.com/ahmedabdou14/o2router/plugins/pii"
	"github.com/ahmedabdou14/o2router/plugins/routing"
	"github.com/ahmedabdou14/o2router/plugins/scrub"
	"github.com/ahmedabdou14/o2router/plugins/usage"
	"github.com/ahmedabdou14/o2router/testkit"
)

type captureSink struct {
	mu     sync.Mutex
	events []usage.Event
	notify chan struct{}
}

func (s *captureSink) ensureNotifyLocked() {
	if s.notify == nil {
		s.notify = make(chan struct{}, 1)
	}
}

func (s *captureSink) Send(_ context.Context, events []usage.Event) (map[string]string, error) {
	s.mu.Lock()
	s.events = append(s.events, events...)
	s.ensureNotifyLocked()
	select {
	case s.notify <- struct{}{}:
	default:
	}
	s.mu.Unlock()
	return nil, nil
}

func (s *captureSink) Close() error { return nil }

func (s *captureSink) waitEvent(ctx context.Context) ([]usage.Event, bool) {
	s.mu.Lock()
	s.ensureNotifyLocked()
	if len(s.events) > 0 {
		out := append([]usage.Event(nil), s.events...)
		s.mu.Unlock()
		return out, true
	}
	ch := s.notify
	s.mu.Unlock()

	for {
		select {
		case <-ch:
			if events := s.snapshot(); len(events) > 0 {
				return events, true
			}
		case <-ctx.Done():
			events := s.snapshot()
			return events, len(events) > 0
		}
	}
}

func (s *captureSink) snapshot() []usage.Event {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]usage.Event(nil), s.events...)
}

type failingSink struct {
	err error
}

func (s *failingSink) Send(_ context.Context, _ []usage.Event) (map[string]string, error) {
	return nil, s.err
}

func (s *failingSink) Close() error { return nil }

type syncLogBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncLogBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncLogBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

type sseEvent struct {
	Event string
	Data  string
}

func parseSSEEvents(body []byte) []sseEvent {
	var events []sseEvent
	var curEvent string
	var dataLines []string

	flush := func() {
		if curEvent == "" && len(dataLines) == 0 {
			return
		}
		events = append(events, sseEvent{
			Event: curEvent,
			Data:  strings.Join(dataLines, "\n"),
		})
		curEvent = ""
		dataLines = nil
	}

	sc := bufio.NewScanner(bytes.NewReader(body))
	sc.Buffer(make([]byte, 0, 64<<10), 2<<20)
	for sc.Scan() {
		line := strings.TrimSuffix(sc.Text(), "\r")
		if line == "" {
			flush()
			continue
		}
		if strings.HasPrefix(line, ":") {
			continue
		}
		if v, ok := strings.CutPrefix(line, "event:"); ok {
			curEvent = strings.TrimSpace(v)
		} else if v, ok := strings.CutPrefix(line, "data:"); ok {
			dataLines = append(dataLines, strings.TrimSpace(v))
		}
	}
	flush()
	return events
}

type stackConfig struct {
	edgeCfg    *edge.Config
	scrubCfg   scrub.Config
	routingCfg routing.Config
	piiCfg     pii.Config
	// piiAnalyzer replaces the backend piiCfg names.
	piiAnalyzer pii.Analyzer
	limitsCfg   limits.Config
	limitsOpts  []limits.Option
	usageCfg    usage.Config
	extraSinks  []usage.NamedSink
	logger      *slog.Logger
	extraOpts   []gateway.Option
	configure   func(*testkit.Harness)
}

type stackHarness struct {
	*testkit.Harness
	Scrub   *scrub.Plugin
	Routing *routing.Plugin
	PII     *pii.Plugin
	Limits  *limits.Plugin
	Usage   *usage.Plugin
	Sink    *captureSink
}

func defaultEdgeConfig() edge.Config {
	return edge.Config{
		Mode:                 edge.ModeAllowlist,
		AllowedGroups:        []edge.RouteGroup{edge.GroupHealth, edge.GroupInference, edge.GroupAnthropic},
		HardenHeaders:        true,
		StripUpstreamHeaders: true,
	}
}

func startFullStack(t *testing.T, upstream http.Handler, cfg stackConfig) *stackHarness {
	t.Helper()

	log := cfg.logger
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}

	edgeCfg := defaultEdgeConfig()
	if cfg.edgeCfg != nil {
		edgeCfg = *cfg.edgeCfg
	}

	scrubCfg := cfg.scrubCfg
	scrubCfg.Enabled = true
	scrubPlugin := scrub.New(scrubCfg, log)

	routingCfg := cfg.routingCfg
	routingCfg.Enabled = true
	routingPlugin, err := routing.New(routingCfg, log)
	if err != nil {
		t.Fatalf("routing.New: %v", err)
	}

	piiCfg := cfg.piiCfg
	piiCfg.Enabled = true
	if piiCfg.Mode == "" {
		piiCfg.Mode = pii.ModeMaskRestore
	}
	if piiCfg.Backend == "" {
		piiCfg.Backend = "regex"
	}
	newPII := func() (*pii.Plugin, error) { return pii.New(piiCfg, nil, log) }
	if cfg.piiAnalyzer != nil {
		newPII = func() (*pii.Plugin, error) { return pii.NewWithAnalyzer(piiCfg, cfg.piiAnalyzer, log) }
	}
	piiPlugin, err := newPII()
	if err != nil {
		t.Fatalf("pii.New: %v", err)
	}

	limitsCfg := cfg.limitsCfg
	limitsCfg.Enabled = true
	if limitsCfg.Backend == "" {
		limitsCfg.Backend = "memory"
	}
	if len(limitsCfg.Rules) == 0 {
		limitsCfg.Rules = []limits.ScopeRule{
			{Scope: "vk", RequestsPerMinute: 1000, MaxInFlight: 8},
		}
	}
	limitsPlugin, err := limits.New(limitsCfg, log, cfg.limitsOpts...)
	if err != nil {
		t.Fatalf("limits.New: %v", err)
	}

	sink := &captureSink{}
	usageCfg := cfg.usageCfg
	usageCfg.Enabled = true
	if usageCfg.FlushEvery == 0 {
		usageCfg.FlushEvery = 10 * time.Millisecond
	}
	if usageCfg.DrainTimeout == 0 {
		usageCfg.DrainTimeout = 2 * time.Second
	}
	namedSinks := append([]usage.NamedSink{{Name: "capture", Sink: sink}}, cfg.extraSinks...)
	usagePlugin, err := usage.NewWithSinks(t.Context(), usageCfg, namedSinks, log)
	if err != nil {
		t.Fatalf("usage.NewWithSinks: %v", err)
	}

	opts := []gateway.Option{
		gateway.WithLogger(log),
		gateway.WithEdge(edgeCfg),
		gateway.WithPlugin(scrubPlugin, schemas.PluginPlacementPreBuiltin, math.MinInt),
		gateway.WithPlugin(routingPlugin, schemas.PluginPlacementPreBuiltin, -300),
		gateway.WithPlugin(piiPlugin, schemas.PluginPlacementPreBuiltin, -200),
		gateway.WithPlugin(limitsPlugin, schemas.PluginPlacementPostBuiltin, -500),
		gateway.WithPlugin(usagePlugin, schemas.PluginPlacementPostBuiltin, math.MaxInt),
	}
	opts = append(opts, cfg.extraOpts...)

	h := testkit.Prepare(t, upstream, opts...)
	if cfg.configure != nil {
		cfg.configure(h)
	}
	if err := h.Gateway.Bootstrap(t.Context()); err != nil {
		t.Fatal(err)
	}
	return &stackHarness{
		Harness: h,
		Scrub:   scrubPlugin,
		Routing: routingPlugin,
		PII:     piiPlugin,
		Limits:  limitsPlugin,
		Usage:   usagePlugin,
		Sink:    sink,
	}
}

func startTCPGateway(t *testing.T, gw *gateway.Gateway) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp: %v", err)
	}
	srv := gw.Server().Server
	done := make(chan error, 1)
	go func() {
		done <- srv.Serve(ln)
	}()
	t.Cleanup(func() {
		_ = srv.Shutdown()
		_ = ln.Close()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
		}
	})
	return "http://" + ln.Addr().String()
}

func waitCondition(t *testing.T, timeout time.Duration, desc string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	if !cond() {
		t.Fatalf("timed out waiting for %s", desc)
	}
}

func waitUsageEvents(t *testing.T, s *stackHarness, wantCount int) []usage.Event {
	t.Helper()
	want64 := int64(wantCount)
	waitCondition(t, 3*time.Second, "usage settlement and delivery", func() bool {
		st := s.Usage.Status()
		return st["settled_total"] == want64 &&
			st["open_requests"] == 0 &&
			len(s.Sink.snapshot()) >= wantCount
	})
	events := s.Sink.snapshot()
	if len(events) != wantCount {
		t.Fatalf("expected exactly %d usage events, got %d: %+v", wantCount, len(events), events)
	}
	return events
}

func assertZeroInFlight(t *testing.T, lp *limits.Plugin) {
	t.Helper()
	waitCondition(t, 2*time.Second, "limits in_flight == 0", func() bool {
		return lp.Status()["in_flight"] == int64(0)
	})
}

func assertNoSubstrings(t *testing.T, label, content string, forbidden ...string) {
	t.Helper()
	for _, needle := range forbidden {
		if strings.Contains(content, needle) {
			t.Fatalf("%s leaked forbidden substring %q (excerpt=%q)", label, needle, truncateText(content, 400))
		}
	}
}

func truncateText(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen] + "..."
}

func mustReadBody(t *testing.T, r *http.Request) []byte {
	t.Helper()
	b, err := io.ReadAll(r.Body)
	if err != nil {
		t.Fatalf("read upstream body: %v", err)
	}
	return b
}

func mustMarshalJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	return b
}

// handleModelsList answers Bifrost's startup GET /v1/models probe so mock upstreams
// only record and dispatch real inference requests.
func handleModelsList(w http.ResponseWriter, r *http.Request) bool {
	if r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/models") {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"object":"list","data":[]}`)
		return true
	}
	return false
}

var errSimulatedSinkOutage = errors.New("simulated metering sink outage")
