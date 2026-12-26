// Package usage provides reliable single-settlement request metering as a standard
// Bifrost plugin running innermost (PluginPlacementPostBuiltin, math.MaxInt) so it
// sees resolved model aliases and provider token usage.
//
// It settles each logical request exactly once across streaming chunks, fallback
// chains, retries, client cancellations, and shutdown drains (implementing plugin.Drainer),
// and delivers events asynchronously with optional SQLite disk spooling to CloudEvents 1.0
// (OpenMeter / Kong compatible), JSONL / stdout, or Webhook sinks.
package usage

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"math/bits"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"uuid"

	bifrost "github.com/maximhq/bifrost/core"
	providerUtils "github.com/maximhq/bifrost/core/providers/utils"
	"github.com/maximhq/bifrost/core/schemas"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"

	"github.com/ahmedabdou14/o2router/internal/egress"
	"github.com/ahmedabdou14/o2router/internal/identity"
	"github.com/ahmedabdou14/o2router/internal/settle"
	"github.com/ahmedabdou14/o2router/internal/usagemeta"
	"github.com/ahmedabdou14/o2router/internal/websearchctx"
	"github.com/ahmedabdou14/o2router/plugin"
	"github.com/ahmedabdou14/o2router/plugins/usage/queue"
)

// PluginName is the Bifrost plugin name for usage.
const PluginName = usagemeta.PluginName

var executionID = sync.OnceValue(func() string { return uuid.NewV7().String() })

// SinkConfig configures one named sink in o2router.yaml.
type SinkConfig struct {
	Fields      LabelFields       `json:"fields,omitzero" yaml:"fields,omitempty"`
	Name        string            `json:"name" yaml:"name"`
	Type        string            `json:"type" yaml:"type"` // "cloudevents", "jsonl", "webhook"
	URL         string            `json:"url,omitempty" yaml:"url,omitempty"`
	Token       string            `json:"token,omitempty" yaml:"token,omitempty"`
	Path        string            `json:"path,omitempty" yaml:"path,omitempty"` // for jsonl file; empty = stdout
	SingleEvent bool              `json:"single_event,omitempty" yaml:"single_event,omitempty"`
	AllowHTTP   bool              `json:"allow_http,omitempty" yaml:"allow_http,omitempty"`
	Headers     map[string]string `json:"headers,omitempty" yaml:"headers,omitempty"`
	SpoolPath   string            `json:"spool_path,omitempty" yaml:"spool_path,omitempty"`
	OnlyTokens  bool              `json:"only_tokens,omitempty" yaml:"only_tokens,omitempty"`
}

// Config configures the usage metering plugin.
type Config struct {
	Enabled      bool          `json:"enabled,omitempty" yaml:"enabled,omitempty"`
	SpoolDir     string        `json:"spool_dir,omitempty" yaml:"spool_dir,omitempty"`
	WriteAhead   bool          `json:"write_ahead,omitempty" yaml:"write_ahead,omitempty"`
	FlushEvery   time.Duration `json:"flush_every,omitempty" yaml:"flush_every,omitempty"`
	BatchSize    int           `json:"batch_size,omitempty" yaml:"batch_size,omitempty"`
	SendTimeout  time.Duration `json:"send_timeout,omitempty" yaml:"send_timeout,omitempty"`
	DrainTimeout time.Duration `json:"drain_timeout,omitempty" yaml:"drain_timeout,omitempty"`
	// PerAttempt emits one event per provider attempt. The default emits one
	// event for the attempt the caller received and rolls the others into wasted_*.
	PerAttempt      bool                  `json:"per_attempt,omitempty" yaml:"per_attempt,omitempty"`
	CancelTokenizer CancelTokenizerConfig `json:"cancel_tokenizer,omitzero" yaml:"cancel_tokenizer,omitempty"`
	Sinks           []SinkConfig          `json:"sinks" yaml:"sinks"`
}

// NamedSink attaches a custom Sink implementation via Go SDK.
type NamedSink struct {
	Name       string
	Sink       Sink
	SpoolPath  string
	OnlyTokens bool
}

type sinkPipeline struct {
	name       string
	onlyTokens bool
	q          *queue.Queue
}

type usageRecKey struct{}

const (
	stateNew int32 = iota
	stateWaiting
	stateStreaming
	stateEnded
)

type usageRecord struct {
	tool        string
	headerVK    string
	callSiteID  string
	eventID     string
	requestID   string
	id          identity.Info
	requestType schemas.RequestType
	startedAt   time.Time
	root        *schemas.BifrostContext
	done        chan struct{}

	mu                           sync.Mutex
	provider                     schemas.ModelProvider
	model                        string
	prompt                       json.RawMessage
	textBuf                      bytes.Buffer
	textSeen                     int
	textCapped                   bool
	textWiped                    bool
	imagesDone                   atomic.Int64
	attempts                     int
	attemptReported              bool
	wastedIn                     int
	wastedOut                    int
	wastedCost                   int64
	foldedAttemptSeq             uint64
	observedFinalImageAttemptSeq uint64
	finalImageObserved           bool
	chunkAttemptSeq              uint64
	chunkSeq                     uint64
	pendingErrAttemptSeq         uint64
	pendingErrSnap               *settle.AccountingSnapshot
	pendingRespAttemptSeq        uint64
	pendingRespSnap              *settle.AccountingSnapshot

	state                  atomic.Int32
	attemptActive          atomic.Bool
	committed              atomic.Bool
	sawOutputBeforeHandoff atomic.Bool
	observedAttemptSeq     atomic.Uint64
	lifecycle              atomic.Pointer[settle.Lifecycle]
	fallbacks              settle.Fallbacks
	reported               settle.Reported
	abandon                settle.Abandon

	firstEventID string
	parentID     string
	turn         int
}

func (r *usageRecord) appendStreamText(s string, maxBytes int) {
	if s == "" || maxBytes <= 0 {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.textWiped {
		return
	}
	r.textSeen += len(s)
	if r.textCapped {
		return
	}
	rem := maxBytes - r.textBuf.Len()
	if rem <= 0 {
		r.textCapped = true
		return
	}
	if len(s) > rem {
		s = truncateUTF8Bytes(s, rem)
		r.textCapped = true
	}
	if s != "" {
		_, _ = r.textBuf.WriteString(s)
	}
	if r.textBuf.Len() >= maxBytes {
		r.textCapped = true
	}
}

func (r *usageRecord) takeTokenInputs() (json.RawMessage, []byte, int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.textWiped = true
	prompt, text := r.prompt, r.textBuf.Bytes()
	r.prompt, r.textBuf = nil, bytes.Buffer{}
	return prompt, text, r.textSeen
}

func (r *usageRecord) wipeText() {
	prompt, text, _ := r.takeTokenInputs()
	clear(prompt)
	clear(text)
}

func (r *usageRecord) setRoute(p schemas.ModelProvider, m string, prompt json.RawMessage) {
	r.mu.Lock()
	clear(r.prompt)
	if r.textWiped {
		clear(prompt)
	} else {
		r.prompt = prompt
	}
	r.provider = p
	r.model = m
	r.attemptReported = false
	r.mu.Unlock()
}

func (r *usageRecord) shouldYieldHTTPPostHook(endedSSE bool) bool {
	if endedSSE {
		return false
	}
	if r.attemptActive.Load() {
		return true
	}
	return r.lifecycle.Load() != nil && r.root != nil && r.root.Err() != nil
}

func (r *usageRecord) isCommitted(ctx *schemas.BifrostContext) bool {
	return r.committed.Load() || (r.sawOutputBeforeHandoff.Load() && settle.IsStreamHandedOff(ctx))
}

func (r *usageRecord) clearPendingLocked() {
	r.pendingErrAttemptSeq = 0
	r.pendingErrSnap = nil
	r.pendingRespAttemptSeq = 0
	r.pendingRespSnap = nil
}

func (r *usageRecord) resetAttemptOutputLocked() {
	r.reported.Reset()
	r.sawOutputBeforeHandoff.Store(false)
}

func (r *usageRecord) transitionToEndedLocked() (int32, bool) {
	for {
		cur := r.state.Load()
		if cur != stateWaiting && cur != stateStreaming {
			return cur, false
		}
		if r.state.CompareAndSwap(cur, stateEnded) {
			if r.done != nil {
				close(r.done)
			}
			return cur, true
		}
	}
}

func (r *usageRecord) claimAttemptLocked() (attemptIdx int, eventID string, provider schemas.ModelProvider, model string, ok bool) {
	if r.attemptReported {
		return 0, "", "", "", false
	}
	r.attemptReported = true
	r.attempts++
	eventID = r.eventID
	if r.attempts > 1 {
		eventID = uuid.NewV7().String()
	}
	return r.attempts, eventID, r.provider, r.model, true
}

func (r *usageRecord) claimPendingAttemptLocked() (attemptIdx int, eventID string, provider schemas.ModelProvider, model string, ok bool) {
	r.attempts++
	eventID = r.eventID
	if r.attempts > 1 {
		eventID = uuid.NewV7().String()
	}
	return r.attempts, eventID, r.provider, r.model, true
}

func (r *usageRecord) observeFinalImageLocked(attemptSeq uint64, resp *schemas.BifrostResponse) {
	if !isCompletedImageStreamEvent(resp) {
		return
	}
	if attemptSeq == 0 {
		if r.finalImageObserved {
			return
		}
		r.finalImageObserved = true
		r.imagesDone.Add(1)
		return
	}
	if r.observedFinalImageAttemptSeq == attemptSeq {
		return
	}
	r.observedFinalImageAttemptSeq = attemptSeq
	r.imagesDone.Add(1)
}

type openTracker struct {
	mu           sync.Mutex
	roots        map[*usageRecord]*schemas.BifrostContext
	inFlightEmit int
	closing      bool
	emitWG       sync.WaitGroup
	ending       bool
	empty        chan struct{}
	closed       bool
}

func newOpenTracker() *openTracker {
	return &openTracker{
		roots: map[*usageRecord]*schemas.BifrostContext{},
		empty: make(chan struct{}),
	}
}

func (o *openTracker) add(r *usageRecord, root *schemas.BifrostContext) {
	o.mu.Lock()
	ending := o.ending
	if !ending {
		o.roots[r] = root
	}
	o.mu.Unlock()
	if ending && root != nil {
		root.Cancel()
	}
}

func (o *openTracker) remove(r *usageRecord) {
	o.mu.Lock()
	delete(o.roots, r)
	if o.ending && len(o.roots) == 0 && o.inFlightEmit == 0 && !o.closed {
		close(o.empty)
		o.closed = true
	}
	o.mu.Unlock()
}

func (o *openTracker) beginEmit() bool {
	o.mu.Lock()
	if o.closing {
		o.mu.Unlock()
		return false
	}
	o.inFlightEmit++
	o.emitWG.Add(1)
	o.mu.Unlock()
	return true
}

func (o *openTracker) endEmit() {
	o.mu.Lock()
	o.inFlightEmit--
	if o.ending && len(o.roots) == 0 && o.inFlightEmit == 0 && !o.closed {
		close(o.empty)
		o.closed = true
	}
	o.mu.Unlock()
	o.emitWG.Done()
}

func (o *openTracker) closeEmits() {
	o.mu.Lock()
	o.closing = true
	o.mu.Unlock()
	o.emitWG.Wait()
}

func (o *openTracker) snapshot() []*usageRecord {
	o.mu.Lock()
	defer o.mu.Unlock()
	out := make([]*usageRecord, 0, len(o.roots))
	for r := range o.roots {
		out = append(out, r)
	}
	return out
}

func (o *openTracker) count() int {
	o.mu.Lock()
	defer o.mu.Unlock()
	return len(o.roots)
}

func (o *openTracker) end() int {
	o.mu.Lock()
	o.ending = true
	roots := make([]*schemas.BifrostContext, 0, len(o.roots))
	for _, root := range o.roots {
		roots = append(roots, root)
	}
	if len(o.roots) == 0 && o.inFlightEmit == 0 && !o.closed {
		close(o.empty)
		o.closed = true
	}
	o.mu.Unlock()
	for _, root := range roots {
		if root != nil {
			root.Cancel()
		}
	}
	return len(roots)
}

type tokenCounterHolder struct {
	tc TokenCounter
}

// Option customizes a usage Plugin.
type Option func(*usageOptions)

type usageOptions struct {
	meter metric.Meter
}

func resolveOptions(opts []Option) usageOptions {
	var options usageOptions
	for _, opt := range opts {
		opt(&options)
	}
	return options
}

// WithMeter records settlement and per-sink delivery metrics on m.
func WithMeter(m metric.Meter) Option {
	return func(o *usageOptions) { o.meter = m }
}

type usageMetrics struct {
	settled      metric.Int64Counter
	tokens       metric.Int64Counter
	outcomeOpts  map[string]metric.AddOption
	outcomeOther metric.AddOption
	tokInput     metric.AddOption
	tokCached    metric.AddOption
	tokOutput    metric.AddOption
}

func newUsageMetrics(m metric.Meter) usageMetrics {
	if m == nil {
		return usageMetrics{}
	}
	um := usageMetrics{
		outcomeOpts: map[string]metric.AddOption{
			OutcomeSuccess:   metric.WithAttributes(attribute.String("outcome", OutcomeSuccess)),
			OutcomePartial:   metric.WithAttributes(attribute.String("outcome", OutcomePartial)),
			OutcomeCancelled: metric.WithAttributes(attribute.String("outcome", OutcomeCancelled)),
			OutcomeFailed:    metric.WithAttributes(attribute.String("outcome", OutcomeFailed)),
			OutcomeUnknown:   metric.WithAttributes(attribute.String("outcome", OutcomeUnknown)),
		},
		outcomeOther: metric.WithAttributes(attribute.String("outcome", OutcomeUnknown)),
		tokInput:     metric.WithAttributes(attribute.String("kind", "input")),
		tokCached:    metric.WithAttributes(attribute.String("kind", "cached_input")),
		tokOutput:    metric.WithAttributes(attribute.String("kind", "output")),
	}
	um.settled, _ = m.Int64Counter("o2router.usage.settled", metric.WithUnit("{event}"))
	um.tokens, _ = m.Int64Counter("o2router.usage.tokens", metric.WithUnit("{token}"))
	return um
}

// Plugin meters billed Bifrost requests and delivers settled usage events via queues.
type Plugin struct {
	pipelines       []*sinkPipeline
	open            *openTracker
	log             *slog.Logger
	metrics         usageMetrics
	tokenizeTimeout time.Duration
	maxTextBytes    int
	tokenCounter    atomic.Pointer[tokenCounterHolder]

	perAttempt bool

	settledTotal    atomic.Int64
	tokenizeCalls   atomic.Int64
	tokenizeErrors  atomic.Int64
	estimateWarning sync.Once
	cleanupOnce     sync.Once
	cleanupErr      error
}

var (
	_ schemas.LLMPlugin           = (*Plugin)(nil)
	_ schemas.HTTPTransportPlugin = (*Plugin)(nil)
	_ plugin.Drainer              = (*Plugin)(nil)
)

type sinkSenderAdapter struct {
	sink Sink
}

func (a sinkSenderAdapter) SendRaw(ctx context.Context, items []queue.Item) (map[string]string, error) {
	events := make([]Event, len(items))
	for i, it := range items {
		if err := json.Unmarshal(it.Data, &events[i]); err != nil {
			return nil, fmt.Errorf("usage: decode queued event: %w", err)
		}
	}
	refused, err := a.sink.Send(ctx, events)
	if errors.Is(err, ErrBatchRefused) && !errors.Is(err, queue.ErrBatchRefused) {
		return refused, fmt.Errorf("%w: %w", queue.ErrBatchRefused, err)
	}
	return refused, err
}

func (a sinkSenderAdapter) Close() error { return a.sink.Close() }

type singleEventSink interface {
	singleEvent() bool
}

type sinkSpec struct {
	named       NamedSink
	singleEvent bool
}

// New builds a usage Plugin from declarative Config.
func New(ctx context.Context, cfg Config, client *http.Client, log *slog.Logger, opts ...Option) (*Plugin, error) {
	if len(cfg.Sinks) == 0 {
		return nil, errors.New("usage: at least one sink must be configured")
	}
	if client == nil {
		var err error
		client, err = egress.NewClient(egress.ApplyOperator(egress.Options{}, 15*time.Second))
		if err != nil {
			return nil, err
		}
	}
	specs := make([]sinkSpec, 0, len(cfg.Sinks))
	for i, sc := range cfg.Sinks {
		name := strings.TrimSpace(sc.Name)
		if name == "" {
			name = fmt.Sprintf("%s-%d", sc.Type, i+1)
		}
		var sink Sink
		var err error
		sinkType := strings.ToLower(strings.TrimSpace(sc.Type))
		if sc.Fields != nil && sinkType != "cloudevents" {
			closeSinkSpecs(specs)
			return nil, errors.New("usage: fields applies only to cloudevents sinks")
		}
		switch sinkType {
		case "cloudevents":
			sink, err = NewCloudEventsSink(CloudEventsSinkConfig{
				Fields:      sc.Fields,
				URL:         sc.URL,
				Token:       sc.Token,
				SingleEvent: sc.SingleEvent,
				AllowHTTP:   sc.AllowHTTP,
				Headers:     sc.Headers,
			}, client)
		case "webhook":
			sink, err = NewWebhookSink(WebhookSinkConfig{
				URL:       sc.URL,
				Token:     sc.Token,
				AllowHTTP: sc.AllowHTTP,
				Headers:   sc.Headers,
			}, client)
		case "jsonl":
			if strings.TrimSpace(sc.Path) != "" {
				sink, err = NewJSONLFileSink(sc.Path)
			} else {
				sink = NewJSONLSink(nil)
			}
		default:
			return nil, fmt.Errorf("usage: unknown sink type %q (want cloudevents, jsonl, or webhook)", sc.Type)
		}
		if err != nil {
			closeSinkSpecs(specs)
			return nil, fmt.Errorf("usage: init sink %q: %w", name, err)
		}
		spoolPath := strings.TrimSpace(sc.SpoolPath)
		if spoolPath == "" && strings.TrimSpace(cfg.SpoolDir) != "" {
			spoolPath = filepath.Join(cfg.SpoolDir, name+".spool.db")
		}
		specs = append(specs, sinkSpec{
			named: NamedSink{
				Name:       name,
				Sink:       sink,
				SpoolPath:  spoolPath,
				OnlyTokens: sc.OnlyTokens,
			},
			singleEvent: sc.SingleEvent,
		})
	}
	return newWithSpecs(ctx, cfg, specs, client, log, opts...)
}

// NewWithSinks builds a usage Plugin with explicit Sink instances (for Go SDK & tests).
func NewWithSinks(ctx context.Context, cfg Config, sinks []NamedSink, log *slog.Logger) (*Plugin, error) {
	specs := make([]sinkSpec, len(sinks))
	for i, ns := range sinks {
		se, ok := ns.Sink.(singleEventSink)
		specs[i] = sinkSpec{
			named:       ns,
			singleEvent: ok && se.singleEvent(),
		}
	}
	return newWithSpecs(ctx, cfg, specs, nil, log)
}

func newWithSpecs(ctx context.Context, cfg Config, specs []sinkSpec, client *http.Client, log *slog.Logger, opts ...Option) (*Plugin, error) {
	if log == nil {
		log = slog.Default()
	}
	if len(specs) == 0 {
		return nil, errors.New("usage: at least one sink is required")
	}
	if cfg.WriteAhead {
		for _, spec := range specs {
			if strings.TrimSpace(spec.named.SpoolPath) == "" {
				closeSinkSpecs(specs)
				return nil, fmt.Errorf("usage: write_ahead requires spool_dir or spool_path on sink %q", spec.named.Name)
			}
		}
	}
	var tc TokenCounter
	if cfg.CancelTokenizer.Enabled {
		var err error
		tc, err = NewHTTPTokenCounter(cfg.CancelTokenizer, client)
		if err != nil {
			closeSinkSpecs(specs)
			return nil, err
		}
	}
	tokenizeTimeout := cfg.CancelTokenizer.Timeout
	if tokenizeTimeout <= 0 {
		tokenizeTimeout = defaultTokenizeTimeout
	}
	maxTextBytes := cfg.CancelTokenizer.MaxTextBytes
	if maxTextBytes <= 0 {
		maxTextBytes = defaultMaxTextBytes
	}

	options := resolveOptions(opts)
	pipelines := make([]*sinkPipeline, 0, len(specs))
	for i, spec := range specs {
		qCfg := queue.Settings{
			Meter:        options.meter,
			FlushEvery:   cfg.FlushEvery,
			BatchSize:    cfg.BatchSize,
			SendTimeout:  cfg.SendTimeout,
			SpoolPath:    spec.named.SpoolPath,
			WriteAhead:   cfg.WriteAhead,
			DrainTimeout: cfg.DrainTimeout,
		}
		if spec.singleEvent {
			qCfg.BatchSize = 1
		}
		q, err := queue.New(ctx, spec.named.Name, sinkSenderAdapter{sink: spec.named.Sink}, qCfg, log)
		if err != nil {
			for _, pl := range pipelines {
				_ = pl.q.Close()
			}
			closeSinkSpecs(specs[i:])
			return nil, fmt.Errorf("usage: start queue %q: %w", spec.named.Name, err)
		}
		pipelines = append(pipelines, &sinkPipeline{
			name:       spec.named.Name,
			onlyTokens: spec.named.OnlyTokens,
			q:          q,
		})
	}
	p := &Plugin{
		pipelines:       pipelines,
		open:            newOpenTracker(),
		log:             log,
		metrics:         newUsageMetrics(options.meter),
		tokenizeTimeout: tokenizeTimeout,
		maxTextBytes:    maxTextBytes,
		perAttempt:      cfg.PerAttempt,
	}
	if tc != nil {
		p.SetTokenCounter(tc)
	}
	return p, nil
}

// Factory returns the plugin.Factory registering usage innermost (PostBuiltin, math.MaxInt)
// so it observes resolved aliases and final provider usage.
func Factory() plugin.Factory {
	return plugin.Factory{
		Name:      "usage",
		Placement: schemas.PluginPlacementPostBuiltin,
		Order:     math.MaxInt,
		New: func(ctx context.Context, raw any, deps plugin.Deps) (schemas.BasePlugin, error) {
			var cfg Config
			if err := deps.DecodeSection(raw, &cfg); err != nil {
				return nil, fmt.Errorf("usage config: %w", err)
			}
			client, err := egress.NewClient(egress.ApplyOperator(deps.Egress, 15*time.Second))
			if err != nil {
				return nil, err
			}
			p, err := New(ctx, cfg, client, deps.Logger, WithMeter(deps.Meter))
			if err != nil {
				return nil, err
			}
			deps.Status.Register("usage", func() any { return p.Status() })
			return p, nil
		},
	}
}

func (p *Plugin) GetName() string { return PluginName }

// SetTokenCounter installs or clears a custom TokenCounter used to count exact
// output tokens when a streaming request is cancelled mid-stream.
func (p *Plugin) SetTokenCounter(tc TokenCounter) {
	if tc == nil {
		p.tokenCounter.Store(nil)
		return
	}
	p.tokenCounter.Store(&tokenCounterHolder{tc: tc})
}

func (p *Plugin) getTokenCounter() TokenCounter {
	if h := p.tokenCounter.Load(); h != nil {
		return h.tc
	}
	return nil
}

// EndRequests implements plugin.Drainer: cancels every open metered request and waits
// for all of them to settle into their queues before shutdown proceeds.
func (p *Plugin) EndRequests(ctx context.Context) (int, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	n := p.open.end()
	select {
	case <-p.open.empty:
		return n, nil
	case <-ctx.Done():
		for _, rec := range p.open.snapshot() {
			rec.lifecycle.Load().ForceAbandon()
			if rec.tool != "" {
				p.forceSettleMCP(rec)
			} else {
				p.forceSettleLLM(rec)
			}
		}
		return n, ctx.Err()
	}
}

// Cleanup drains and closes every sink queue once.
func (p *Plugin) Cleanup() error {
	p.cleanupOnce.Do(func() { p.cleanupErr = p.close() })
	return p.cleanupErr
}

func (p *Plugin) close() error {
	p.open.closeEmits()
	var errs []error
	for _, pl := range p.pipelines {
		if err := pl.q.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// Status returns a secret-free runtime summary for /api/o2router/status.
func (p *Plugin) Status() map[string]any {
	qs := make([]queue.Snapshot, len(p.pipelines))
	for i, pl := range p.pipelines {
		qs[i] = pl.q.Snapshot()
	}
	return map[string]any{
		"enabled":                  true,
		"settled_total":            p.settledTotal.Load(),
		"open_requests":            p.open.count(),
		"cancel_tokenizer_enabled": p.getTokenCounter() != nil,
		"tokenize_calls":           p.tokenizeCalls.Load(),
		"tokenize_errors":          p.tokenizeErrors.Load(),
		"queues":                   qs,
	}
}

func (p *Plugin) HTTPTransportPreAuthHook(_ *schemas.BifrostContext, _ *schemas.HTTPRequest) (*schemas.HTTPResponse, error) {
	return nil, nil
}

// HTTPTransportPreHook stashes a shared usageRecord pointer so HTTPTransportPostHook can
// act as a backstop if Bifrost exits without invoking PostLLMHook.
func (p *Plugin) HTTPTransportPreHook(ctx *schemas.BifrostContext, req *schemas.HTTPRequest) (*schemas.HTTPResponse, error) {
	if labels, ok := ctx.Value(usagemeta.LabelsKey{}).(usagemeta.Labels); ok {
		ctx.SetValueForRealtimeTurns(usagemeta.LabelsKey{}, labels)
	}
	var hdrVK, callSite string
	if req != nil {
		hdrVK = strings.TrimSpace(req.CaseInsensitiveHeaderLookup("x-bf-vk"))
		callSite = callSiteID(req.CaseInsensitiveHeaderLookup(callSiteHeader))
	}
	ctx.SetValue(usageRecKey{}, &usageRecord{headerVK: hdrVK, callSiteID: callSite})
	return nil, nil
}

// HTTPTransportPostHook settles requests left open after transport completion.
func (p *Plugin) HTTPTransportPostHook(ctx *schemas.BifrostContext, _ *schemas.HTTPRequest, resp *schemas.HTTPResponse) error {
	rec, ok := ctx.Value(usageRecKey{}).(*usageRecord)
	if !ok || rec == nil {
		return nil
	}
	state := rec.state.Load()
	if state != stateWaiting && state != stateStreaming {
		return nil
	}
	endedSSE := settle.EndedSSE(rec.requestType, resp)
	if rec.shouldYieldHTTPPostHook(endedSSE) {
		return nil
	}
	effCtx := ctx
	if endedSSE && rec.root != nil {
		effCtx = rec.root
	}
	won := p.claimTerminal(effCtx, rec, true, 0, nil, nil, func(was int32, willEmit bool) terminalPlan {
		return p.resolveExternalPlanLocked(effCtx, rec, was, willEmit, false)
	})
	if won && endedSSE {
		p.log.Warn("usage: stream ended without a terminal LLM hook", "event_id", rec.eventID)
	}
	return nil
}

func (p *Plugin) HTTPTransportResponseHeadersHook(_ *schemas.BifrostContext, _ *schemas.HTTPRequest, _ *schemas.HTTPResponseMetadata) error {
	return nil
}

func (p *Plugin) HTTPTransportStreamChunkHook(_ *schemas.BifrostContext, _ *schemas.HTTPRequest, chunk *schemas.BifrostStreamChunk) (*schemas.BifrostStreamChunk, error) {
	return chunk, nil
}

func (p *Plugin) PreRequestHook(_ *schemas.BifrostContext, _ *schemas.BifrostRequest) error {
	return nil
}

// PreLLMHook begins tracking a metered request once across fallback attempts and updates
// the active provider/model on each subsequent fallback attempt.
func (p *Plugin) PreLLMHook(ctx *schemas.BifrostContext, req *schemas.BifrostRequest) (*schemas.BifrostRequest, *schemas.LLMPluginShortCircuit, error) {
	if req == nil || !isBilledRequestType(req.RequestType) {
		return req, nil, nil
	}
	tc := p.getTokenCounter()
	if tc != nil {
		var sc *schemas.LLMPluginShortCircuit
		req, sc = exactStreamRequest(ctx, req)
		if sc != nil {
			return req, sc, nil
		}
	}
	lc := settle.LifecycleFromContext(ctx)
	rec := p.recordForTurn(ctx, req.RequestType, lc)
	rec.attemptActive.Store(true)
	rec.fallbacks.Observe(req)

	provider, model, _ := req.GetRequestFields()
	rec.setRoute(provider, model, p.encodeTokenizerPrompt(ctx, tc, req, model))

	switch rec.state.Load() {
	case stateNew:
		p.initUsageRecord(ctx, req, rec, lc)
	case stateEnded:
		rec.attemptActive.Store(false)
		return req, &schemas.LLMPluginShortCircuit{
			Error: &schemas.BifrostError{
				StatusCode:     new(http.StatusConflict),
				AllowFallbacks: new(false),
				Error:          &schemas.ErrorField{Message: "Request has already been settled."},
			},
		}, nil
	}
	return req, nil, nil
}

func (p *Plugin) recordForTurn(ctx *schemas.BifrostContext, rt schemas.RequestType, lc *settle.Lifecycle) *usageRecord {
	rec := p.getOrCreateRecord(ctx)
	if rec.state.Load() != stateEnded {
		return rec
	}
	if settle.AgentTurn(ctx, rt) {
		rec = &usageRecord{
			headerVK: rec.headerVK, callSiteID: rec.callSiteID, turn: rec.turn + 1,
			firstEventID: rec.firstEventID, parentID: rec.parentID,
		}
		ctx.Root().SetValue(usageRecKey{}, rec)
		return rec
	}
	if lc != nil && rec.lifecycle.Load() != lc {
		rec = &usageRecord{headerVK: rec.headerVK, callSiteID: rec.callSiteID}
		ctx.Root().SetValue(usageRecKey{}, rec)
	}
	return rec
}

func (p *Plugin) encodeTokenizerPrompt(ctx *schemas.BifrostContext, tc TokenCounter, req *schemas.BifrostRequest, model string) []byte {
	if _, ok := tc.(PromptTokenCounter); !ok {
		return nil
	}
	prompt, err := tokenizerPrompt(ctx, req, billedModel(ctx, model))
	if err != nil {
		p.tokenizeErrors.Add(1)
		p.log.Warn("usage: unable to encode prompt for cancelled stream tokenization")
		return nil
	}
	return prompt
}

func (p *Plugin) initUsageRecord(ctx *schemas.BifrostContext, req *schemas.BifrostRequest, rec *usageRecord, lc *settle.Lifecycle) {
	id := identity.FromContext(ctx)
	if id.VirtualKeyRaw == "" && rec.headerVK != "" {
		id.VirtualKeyRaw = rec.headerVK
	}
	// The event ID is minted here, never taken from the request: callers
	// choose the request ID, and receivers deduplicate on the event ID.
	if rec.turn == 0 {
		rec.turn = 1
		rec.eventID = uuid.NewV7().String()
		rec.firstEventID, rec.parentID = rec.eventID, id.RequestID
	} else {
		rec.eventID = fmt.Sprintf("%s:turn:%d", rec.firstEventID, rec.turn)
	}
	rec.requestID = id.RequestID
	rec.id = id
	rec.requestType = req.RequestType
	rec.startedAt = time.Now().UTC()
	root := ctx.Root()
	rec.root = root
	if lc != nil {
		rec.lifecycle.Store(lc)
	}
	watchAbandon := bifrost.IsStreamRequestType(req.RequestType) || lc != nil
	if watchAbandon {
		rec.done = make(chan struct{})
	}
	rec.state.Store(stateWaiting)

	p.open.add(rec, root)
	if watchAbandon {
		rec.abandon.Watch(root, func() { p.abandon(root, rec) })
	}
	if lc != nil {
		lc.RegisterBackstop(p.lifecycleBackstop(rec))
	}
}

// PostLLMHook settles the request exactly once when its final response, final stream chunk,
// or terminal error arrives. Intermediate fallback failures do not settle.
func (p *Plugin) PostLLMHook(ctx *schemas.BifrostContext, resp *schemas.BifrostResponse, bifrostErr *schemas.BifrostError) (*schemas.BifrostResponse, *schemas.BifrostError, error) {
	rec, ok := ctx.Value(usageRecKey{}).(*usageRecord)
	if !ok || rec == nil {
		return resp, bifrostErr, nil
	}

	streamEnd, _ := ctx.Value(schemas.BifrostContextKeyStreamEndIndicator).(bool)
	if bifrostErr == nil && !streamEnd && bifrost.IsStreamRequestType(rec.requestType) {
		p.observeStreamChunk(ctx, rec, resp)
		return resp, bifrostErr, nil
	}

	keepAttemptActive := false
	defer func() {
		if !keepAttemptActive {
			rec.attemptActive.Store(false)
		}
	}()

	attemptSeq := settle.CurrentAttemptSeq(ctx)
	releasePub := beginAccountingPublish(ctx, rec, resp, bifrostErr)
	defer releasePub()

	if p.maybeDeferStartup(ctx, rec, attemptSeq, resp, bifrostErr) {
		keepAttemptActive = true
		releasePub()
		return resp, bifrostErr, nil
	}

	if bifrostErr != nil && rec.fallbacks.Continue(ctx, rec.isCommitted(ctx), bifrostErr) {
		p.noteFailedAttempt(ctx, rec, attemptSeq, bifrostErr, releasePub)
		return resp, bifrostErr, nil
	}

	if attemptSeq != 0 {
		rec.observedAttemptSeq.Store(attemptSeq)
	}
	liveSnap := captureLiveSnapshot(ctx, resp, bifrostErr)
	p.claimTerminal(ctx, rec, false, 0, releasePub, nil, func(was int32, willEmit bool) terminalPlan {
		return p.resolvePostHookTerminalPlanLocked(ctx, rec, attemptSeq, was, willEmit, liveSnap)
	})
	return resp, bifrostErr, nil
}

func (p *Plugin) observeStreamChunk(ctx *schemas.BifrostContext, rec *usageRecord, resp *schemas.BifrostResponse) {
	attemptSeq := settle.CurrentAttemptSeq(ctx)
	rec.mu.Lock()
	if attemptSeq != rec.chunkAttemptSeq {
		rec.chunkAttemptSeq = attemptSeq
		rec.chunkSeq = 0
	}
	rec.chunkSeq++
	rec.mu.Unlock()

	p.recordStreamChunkBody(ctx, rec, resp)
}

func (p *Plugin) recordStreamChunkBody(ctx *schemas.BifrostContext, rec *usageRecord, resp *schemas.BifrostResponse) {
	rec.observeCompletedImage(resp)
	if p.getTokenCounter() != nil {
		appendStreamDeltas(rec, resp, p.maxTextBytes)
	}
	pendingTTFT := settle.StreamFirstTokenPending(ctx)
	if settle.HasOutput(resp) {
		rec.reported.Observe(ctx, resp, true)
		if pendingTTFT {
			rec.sawOutputBeforeHandoff.Store(true)
		} else {
			rec.committed.Store(true)
			rec.state.CompareAndSwap(stateWaiting, stateStreaming)
		}
	}
	if !pendingTTFT {
		// Clear attemptActive once streaming chunks commit so HTTPTransportPostHook can
		// backstop an abandoned stream that never delivers a final streamEnd chunk.
		rec.attemptActive.Store(false)
	}
}

func beginAccountingPublish(ctx *schemas.BifrostContext, rec *usageRecord, resp *schemas.BifrostResponse, bifrostErr *schemas.BifrostError) func() {
	lc := rec.lifecycle.Load()
	if lc == nil || !lc.EnteredWorker() {
		return func() {}
	}
	donePub := lc.BeginAccountingPublish()
	settle.ObservePrePII(ctx, resp, bifrostErr)
	return func() {
		if donePub != nil {
			fn := donePub
			donePub = nil
			fn()
		}
	}
}

func captureLiveSnapshot(ctx *schemas.BifrostContext, resp *schemas.BifrostResponse, bifrostErr *schemas.BifrostError) settle.AccountingSnapshot {
	cost, costOK := settle.CalculateCostWithFlag(ctx, resp, bifrostErr)
	return settle.AccountingSnapshot{
		Resp:           resp,
		Err:            bifrostErr,
		CostMicroUSD:   cost,
		CostComputed:   costOK,
		TotalTokens:    settle.TotalTokens(resp, bifrostErr),
		HadBilledUsage: bifrostErr != nil && bifrostErr.ExtraFields.BilledUsage != nil,
		ErrCancelled:   settle.Cancelled(bifrostErr),
	}
}

func (p *Plugin) maybeDeferStartup(ctx *schemas.BifrostContext, rec *usageRecord, attemptSeq uint64, resp *schemas.BifrostResponse, bifrostErr *schemas.BifrostError) bool {
	if isStreamStartupErrorCandidate(ctx, rec, bifrostErr) {
		rec.storePendingSnapshot(attemptSeq, settle.CaptureAccounting(ctx, nil, bifrostErr), false)
		return settle.ShouldDeferStreamStartupError(ctx, rec.isCommitted(ctx), bifrostErr)
	}
	if resp != nil && bifrostErr == nil && bifrost.IsFinalChunk(ctx) &&
		ctx.Value(schemas.BifrostContextKeyStreamAttemptAbort) != nil {
		rec.storePendingSnapshot(attemptSeq, settle.CaptureAccounting(ctx, resp, nil), true)
		return settle.ShouldDeferStreamStartupSuccess(ctx, resp, bifrostErr)
	}
	return false
}

func isStreamStartupErrorCandidate(ctx *schemas.BifrostContext, rec *usageRecord, bifrostErr *schemas.BifrostError) bool {
	return bifrostErr != nil && bifrost.IsStreamRequestType(bifrostErr.ExtraFields.RequestType) &&
		bifrostErr.ExtraFields.BilledUsage != nil && !bifrostErr.IsBifrostError &&
		!settle.Cancelled(bifrostErr) && ctx.Err() == nil && !rec.isCommitted(ctx)
}

func (r *usageRecord) storePendingSnapshot(attemptSeq uint64, snap settle.AccountingSnapshot, isResp bool) {
	r.mu.Lock()
	if cur := r.state.Load(); (cur == stateWaiting || cur == stateStreaming) &&
		(attemptSeq == 0 || r.foldedAttemptSeq != attemptSeq) {
		cp := snap
		if isResp {
			r.pendingRespAttemptSeq = attemptSeq
			r.pendingRespSnap = &cp
			r.observeFinalImageLocked(attemptSeq, snap.Resp)
		} else {
			r.pendingErrAttemptSeq = attemptSeq
			r.pendingErrSnap = &cp
		}
	}
	r.mu.Unlock()
	if attemptSeq != 0 {
		r.observedAttemptSeq.Store(attemptSeq)
	}
}

func isCompletedImageStreamEvent(resp *schemas.BifrostResponse) bool {
	if resp == nil || resp.ImageGenerationStreamResponse == nil {
		return false
	}
	kind := resp.ImageGenerationStreamResponse.Type
	return kind == schemas.ImageGenerationEventTypeCompleted || kind == schemas.ImageEditEventTypeCompleted
}

func (r *usageRecord) observeCompletedImage(resp *schemas.BifrostResponse) {
	if isCompletedImageStreamEvent(resp) {
		r.imagesDone.Add(1)
	}
}

// resolveOutcome classifies how a request ended. The usage to bill comes
// from finishRecord.
func resolveOutcome(ctx *schemas.BifrostContext, rec *usageRecord, was int32, resp *schemas.BifrostResponse, bifrostErr *schemas.BifrostError) string {
	if bifrostErr == nil {
		if u := settle.LLMUsage(resp); u != nil {
			return OutcomeSuccess
		}
		return OutcomeUnknown
	}
	if bifrost.IsStreamRequestType(rec.requestType) {
		// The provider panic recovery path carries a gateway 500. Read errors
		// can also set IsBifrostError, so that flag alone is not sufficient.
		if bifrostErr.IsBifrostError && bifrostErr.StatusCode != nil && *bifrostErr.StatusCode == http.StatusInternalServerError {
			return OutcomeFailed
		}
		// A provider failure bills nothing even after output, as in Bifrost
		// (maximhq/bifrost#10823). Only a stream the gateway ended is partial.
		if was == stateStreaming && gatewayEnded(ctx, bifrostErr) {
			return OutcomePartial
		}
		if isStreamCancel(ctx, bifrostErr) {
			return OutcomeCancelled
		}
		return OutcomeFailed
	}
	switch {
	case !settle.Cancelled(bifrostErr) && (ctx == nil || ctx.Err() == nil):
		return OutcomeFailed
	case bifrostErr.ExtraFields.BilledUsage != nil:
		return OutcomePartial
	default:
		return OutcomeCancelled
	}
}

func isStreamCancel(ctx *schemas.BifrostContext, err *schemas.BifrostError) bool {
	if err.Error != nil && err.Error.Type != nil && *err.Error.Type == schemas.RequestTimedOut {
		return false
	}
	return settle.Cancelled(err) || (err.StatusCode != nil && *err.StatusCode == 499) ||
		(ctx != nil && errors.Is(ctx.Err(), context.Canceled))
}

// gatewayEnded reports whether the caller, the drain, Bifrost's request
// deadline or its stream idle timeout ended the stream, not the provider.
func gatewayEnded(ctx *schemas.BifrostContext, err *schemas.BifrostError) bool {
	if isStreamCancel(ctx, err) || (ctx != nil && ctx.Err() != nil) {
		return true
	}
	return err.Error != nil && (err.Error.Type != nil && *err.Error.Type == schemas.RequestTimedOut ||
		errors.Is(err.Error.Error, providerUtils.ErrStreamIdleTimeout))
}

func (p *Plugin) abandon(ctx *schemas.BifrostContext, rec *usageRecord) {
	if rec.tool != "" {
		outcome := OutcomeCancelled
		if ctx != nil && errors.Is(ctx.Err(), context.DeadlineExceeded) {
			outcome = OutcomeFailed
		}
		p.claimMCPTerminal(ctx, rec, outcome)
		return
	}
	p.claimTerminal(ctx, rec, true, settle.Grace, nil, nil, func(was int32, willEmit bool) terminalPlan {
		return p.resolveExternalPlanLocked(ctx, rec, was, willEmit, true)
	})
}

func (p *Plugin) forceSettleMCP(rec *usageRecord) {
	p.claimMCPTerminal(rec.root, rec, OutcomeCancelled)
}

func (p *Plugin) forceSettleLLM(rec *usageRecord) {
	p.claimTerminal(rec.root, rec, true, 0, nil, nil, func(was int32, willEmit bool) terminalPlan {
		return p.resolveExternalPlanLocked(rec.root, rec, was, willEmit, true)
	})
}

func (p *Plugin) claimMCPTerminal(ctx *schemas.BifrostContext, rec *usageRecord, outcome string) {
	rec.mu.Lock()
	cur := rec.state.Load()
	if cur != stateWaiting && cur != stateStreaming {
		rec.mu.Unlock()
		return
	}
	tracked := p.open.beginEmit()
	_, settled := rec.transitionToEndedLocked()
	if !settled {
		rec.mu.Unlock()
		if tracked {
			p.open.endEmit()
		}
		return
	}
	provider, model := rec.provider, rec.model
	rec.mu.Unlock()

	if tracked {
		defer p.open.endEmit()
	}
	defer p.release(rec)
	p.emit(p.buildEventWithRoute(ctx, rec, provider, model, outcome, nil))
}

func (p *Plugin) maybeTokenizeCancelled(ctx *schemas.BifrostContext, rec *usageRecord, ev *Event, u *schemas.BifrostLLMUsage) {
	tc := p.getTokenCounter()
	if ev.Outcome != OutcomePartial || !bifrost.IsStreamRequestType(rec.requestType) {
		return
	}
	ev.CachedInputUnknown = ev.InputTokens > 0 && (u == nil || u.PromptTokensDetails == nil)
	if tc == nil {
		return
	}
	est := p.cancelEstimation(u)
	prompt, text, seen := rec.takeTokenInputs()
	defer clear(prompt)
	defer clear(text)
	baseCtx := context.Background()
	if ctx != nil {
		baseCtx = context.WithoutCancel(ctx)
	}
	tokCtx, cancel := context.WithTimeout(baseCtx, p.tokenizeTimeout)
	defer cancel()

	counted := p.recountPrompt(tokCtx, tc, ev, u, prompt, est.Prompt)
	if counted {
		est.Prompt = false
	}
	if needsOutputCount(u, est) && p.recountOutput(tokCtx, tc, ev, text, seen) {
		est.Completion, counted = seen > len(text), true
	}
	if est.Prompt || est.Completion {
		ev.TokenSource = TokenSourceEstimate
	} else if counted {
		ev.TokenSource = TokenSourceEngineTokenize
	}
}

func (p *Plugin) cancelEstimation(u *schemas.BifrostLLMUsage) schemas.TokenUsageEstimation {
	if u == nil || u.Estimation == nil {
		return schemas.TokenUsageEstimation{}
	}
	est := *u.Estimation
	if est.Prompt || est.Completion {
		p.estimateWarning.Do(func() {
			p.log.Warn("usage: cancel_tokenizer is replacing Bifrost estimated usage; disable the logging estimator to avoid duplicate work")
		})
	}
	return est
}

func needsOutputCount(u *schemas.BifrostLLMUsage, est schemas.TokenUsageEstimation) bool {
	return u == nil || est.Completion || (u.CompletionTokens <= 0 && !u.CompletionTokensExplicitZero)
}

func (p *Plugin) recountOutput(ctx context.Context, tc TokenCounter, ev *Event, text []byte, seen int) bool {
	if len(text) == 0 {
		if seen > 0 {
			p.tokenizeErrors.Add(1)
			p.log.Warn("usage: cancel_tokenizer max_text_bytes cannot hold the first output character", "event_id", ev.ID)
		}
		return false
	}
	count, err := tc.CountTokens(ctx, TokenCountRequest{Provider: ev.Provider, Model: ev.tokenizerModel(), Text: string(text)})
	if !p.validTokenCount(ev, count, err) {
		return false
	}
	ev.OutputTokens = scaledTokenCount(count, len(text), seen)
	return true
}

func (p *Plugin) recountPrompt(ctx context.Context, tc TokenCounter, ev *Event, u *schemas.BifrostLLMUsage, prompt []byte, estimated bool) bool {
	pc, ok := tc.(PromptTokenCounter)
	if !ok || len(prompt) == 0 || (u != nil && !estimated && (u.PromptTokens > 0 || u.PromptTokensExplicitZero)) {
		return false
	}
	count, err := countServedPrompt(ctx, pc, ev, prompt)
	if !p.validTokenCount(ev, count, err) {
		return false
	}
	cached := 0
	// Bifrost's normalized detail uses int, so a zero alongside a
	// reconstructed prompt is indistinguishable from an absent cached count.
	ev.CachedInputUnknown = u == nil || u.PromptTokensDetails == nil || u.PromptTokensDetails.CachedReadTokens <= 0
	if !ev.CachedInputUnknown {
		cached = min(max(u.PromptTokensDetails.CachedReadTokens, 0), count)
	}
	ev.InputTokens, ev.CachedInputTokens = count-cached, cached
	return true
}

func (p *Plugin) validTokenCount(ev *Event, count int, err error) bool {
	p.tokenizeCalls.Add(1)
	if err == nil && count >= 0 {
		return true
	}
	p.tokenizeErrors.Add(1)
	// A custom counter's error may contain the payload.
	p.log.Warn("usage: cancelled stream tokenization failed", "event_id", ev.ID)
	return false
}

func scaledTokenCount(count, sampled, seen int) int {
	if count <= 0 || sampled <= 0 || seen <= 0 {
		return 0
	}
	if sampled >= seen {
		return count
	}
	hi, lo := bits.Mul64(uint64(count), uint64(seen))
	if hi >= uint64(sampled) {
		return math.MaxInt
	}
	scaled, _ := bits.Div64(hi, lo, uint64(sampled))
	return int(min(scaled, math.MaxInt))
}

func (p *Plugin) release(rec *usageRecord) {
	rec.wipeText()
	rec.abandon.Stop()
	p.open.remove(rec)
}

const callSiteHeader = "X-O2Router-Call-Site"

func callSiteID(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	raw = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, raw)
	return truncateUTF8Bytes(raw, 256)
}

type terminalPlan struct {
	willEmitTerminal     bool
	willEmitOlderPending bool
	provider             schemas.ModelProvider
	model                string
	attemptIdx           int
	eventID              string
	outcome              string
	snap                 settle.AccountingSnapshot
	reportedUsage        *schemas.BifrostLLMUsage
	reportedCost         int64
	wastedIn             int
	wastedOut            int
	wastedCost           int64
	termImgs             int

	olderProvider   schemas.ModelProvider
	olderModel      string
	olderAttemptIdx int
	olderEventID    string
	olderSnap       settle.AccountingSnapshot
	olderImgs       int
}

func (p *Plugin) claimTerminal(
	ctx *schemas.BifrostContext,
	rec *usageRecord,
	isExternalBackstop bool,
	workerGrace time.Duration,
	afterUnlock func(),
	hasOlderPendingLocked func() bool,
	resolveLocked func(was int32, willEmit bool) terminalPlan,
) bool {
	var plan terminalPlan
	var tracked, won bool
	if isExternalBackstop {
		plan, tracked, won = p.claimExternalTerminal(rec, workerGrace, resolveLocked)
	} else {
		plan, tracked, won = p.claimDirectTerminal(rec, hasOlderPendingLocked, resolveLocked)
	}
	if afterUnlock != nil {
		afterUnlock()
	}
	if !won {
		return false
	}
	if tracked {
		defer p.open.endEmit()
	}
	defer p.release(rec)

	if plan.willEmitOlderPending {
		p.emitOlderPending(ctx, rec, plan)
	}
	if plan.willEmitTerminal {
		p.finishRecordSnap(ctx, rec, plan)
	}
	return true
}

func (p *Plugin) claimExternalTerminal(
	rec *usageRecord,
	workerGrace time.Duration,
	resolveLocked func(was int32, willEmit bool) terminalPlan,
) (terminalPlan, bool, bool) {
	for {
		if !rec.isOpenState() {
			return terminalPlan{}, false, false
		}
		lc := rec.lifecycle.Load()
		ignoreDeferred := false
		if workerGrace > 0 {
			ignoreDeferred = lc.WaitWorkerExitAndGrace(rec.done, workerGrace)
		}
		lc.WaitAccountingPublish()

		plan, tracked, retry, won := p.tryClaimExternalOnce(rec, lc, workerGrace, ignoreDeferred, resolveLocked)
		if retry {
			continue
		}
		if !won {
			return terminalPlan{}, false, false
		}
		rec.attemptActive.Store(false)
		lc.RunCleanups()
		return plan, tracked, true
	}
}

func (p *Plugin) tryClaimExternalOnce(
	rec *usageRecord,
	lc *settle.Lifecycle,
	workerGrace time.Duration,
	ignoreDeferred bool,
	resolveLocked func(was int32, willEmit bool) terminalPlan,
) (terminalPlan, bool, bool, bool) {
	rec.mu.Lock()
	if !rec.isOpenState() {
		rec.mu.Unlock()
		return terminalPlan{}, false, false, false
	}
	willEmitTerminal := !p.perAttempt || !rec.attemptReported
	tracked := willEmitTerminal && p.open.beginEmit()
	var was int32
	var settled bool
	busy := lc.RunIfIdle(workerGrace, ignoreDeferred, func() {
		was, settled = rec.transitionToEndedLocked()
	})
	if busy {
		rec.mu.Unlock()
		if tracked {
			p.open.endEmit()
		}
		return terminalPlan{}, false, true, false
	}
	if !settled {
		rec.mu.Unlock()
		if tracked {
			p.open.endEmit()
		}
		return terminalPlan{}, false, false, false
	}
	plan := resolveLocked(was, willEmitTerminal)
	rec.mu.Unlock()
	return plan, tracked, false, true
}

func (p *Plugin) claimDirectTerminal(
	rec *usageRecord,
	hasOlderPendingLocked func() bool,
	resolveLocked func(was int32, willEmit bool) terminalPlan,
) (terminalPlan, bool, bool) {
	rec.mu.Lock()
	if !rec.isOpenState() {
		rec.mu.Unlock()
		return terminalPlan{}, false, false
	}
	willEmitTerminal := !p.perAttempt || !rec.attemptReported
	willEmitOlder := p.perAttempt && hasOlderPendingLocked != nil && hasOlderPendingLocked()
	tracked := (willEmitTerminal || willEmitOlder) && p.open.beginEmit()
	was, settled := rec.transitionToEndedLocked()
	if !settled {
		rec.mu.Unlock()
		if tracked {
			p.open.endEmit()
		}
		return terminalPlan{}, false, false
	}
	plan := resolveLocked(was, willEmitTerminal)
	rec.mu.Unlock()
	rec.attemptActive.Store(false)
	return plan, tracked, true
}

func (r *usageRecord) isOpenState() bool {
	cur := r.state.Load()
	return cur == stateWaiting || cur == stateStreaming
}

func (p *Plugin) emitOlderPending(ctx *schemas.BifrostContext, rec *usageRecord, plan terminalPlan) {
	olderU := usageOf(plan.olderSnap.Resp, plan.olderSnap.Err)
	ev := p.buildEventWithRoute(ctx, rec, plan.olderProvider, plan.olderModel, OutcomeFailed, olderU)
	ev.AttemptIndex = plan.olderAttemptIdx
	ev.ID = plan.olderEventID
	ev.CostMicroUSD = plan.olderSnap.CostMicroUSD
	ev.ImageCount = plan.olderImgs
	ev.servedRoute(ctx, plan.olderSnap.Resp, plan.olderSnap.Err)
	p.emit(ev)
}

func (p *Plugin) resolveExternalPlanLocked(ctx *schemas.BifrostContext, rec *usageRecord, was int32, willEmit, isAbandon bool) terminalPlan {
	snap, finalSeq := takeExternalSnapshotLocked(rec)
	rec.clearPendingLocked()
	outcome := externalOutcome(ctx, rec, was, snap, isAbandon)
	return p.finalizePlanLocked(rec, finalSeq, willEmit, outcome, snap, false, terminalPlan{})
}

func takeExternalSnapshotLocked(rec *usageRecord) (settle.AccountingSnapshot, uint64) {
	switch {
	case rec.pendingRespSnap != nil:
		return *rec.pendingRespSnap, rec.pendingRespAttemptSeq
	case rec.pendingErrSnap != nil:
		return *rec.pendingErrSnap, rec.pendingErrAttemptSeq
	default:
		if lc := rec.lifecycle.Load(); lc != nil {
			if captured := lc.LatestCapturedAccounting(); captured != nil && captured.AttemptSeq != 0 && captured.AttemptSeq != rec.foldedAttemptSeq {
				return captured.Snap, captured.AttemptSeq
			}
		}
		return settle.AccountingSnapshot{}, 0
	}
}

func externalOutcome(ctx *schemas.BifrostContext, rec *usageRecord, was int32, snap settle.AccountingSnapshot, isAbandon bool) string {
	if snap.Resp != nil || snap.Err != nil {
		return resolveOutcome(ctx, rec, was, snap.Resp, snap.Err)
	}
	if isAbandon {
		if rec.isCommitted(ctx) {
			return OutcomePartial
		}
		if ctx != nil && errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return OutcomeFailed
		}
		return OutcomeCancelled
	}
	if ctx == nil || ctx.Err() == nil {
		return OutcomeFailed
	}
	if rec.isCommitted(ctx) {
		return OutcomePartial
	}
	return OutcomeCancelled
}

func (p *Plugin) resolvePostHookTerminalPlanLocked(ctx *schemas.BifrostContext, rec *usageRecord, attemptSeq uint64, was int32, willEmit bool, liveSnap settle.AccountingSnapshot) terminalPlan {
	snap, outcome := reconcilePostHookSnapLocked(ctx, rec, attemptSeq, was, liveSnap)
	rec.clearPendingLocked()
	return p.finalizePlanLocked(rec, attemptSeq, willEmit, outcome, snap, false, terminalPlan{})
}

func reconcilePostHookSnapLocked(
	ctx *schemas.BifrostContext,
	rec *usageRecord,
	attemptSeq uint64,
	was int32,
	liveSnap settle.AccountingSnapshot,
) (settle.AccountingSnapshot, string) {
	if rec.foldedAttemptSeq != 0 && rec.foldedAttemptSeq == attemptSeq && liveSnap.Err != nil {
		outcome := resolveOutcome(ctx, rec, was, nil, liveSnap.Err)
		return settle.AccountingSnapshot{
			Err:            liveSnap.Err,
			CostMicroUSD:   0,
			CostComputed:   true,
			HadBilledUsage: liveSnap.HadBilledUsage,
			ErrCancelled:   liveSnap.ErrCancelled,
		}, outcome
	}
	if snap, ok := recoverUnbilledErrSnapLocked(rec, attemptSeq, liveSnap); ok {
		return snap, resolveOutcome(ctx, rec, was, snap.Resp, snap.Err)
	}
	return liveSnap, resolveOutcome(ctx, rec, was, liveSnap.Resp, liveSnap.Err)
}

func recoverUnbilledErrSnapLocked(rec *usageRecord, attemptSeq uint64, liveSnap settle.AccountingSnapshot) (settle.AccountingSnapshot, bool) {
	if attemptSeq == 0 || liveSnap.Resp != nil || liveSnap.Err == nil || liveSnap.HasBilledUsage() {
		return settle.AccountingSnapshot{}, false
	}
	switch {
	case rec.pendingRespAttemptSeq == attemptSeq && rec.pendingRespSnap != nil:
		snap := *rec.pendingRespSnap
		snap.Err = liveSnap.Err
		snap.ErrCancelled = liveSnap.ErrCancelled
		return snap, true
	case rec.pendingErrAttemptSeq == attemptSeq && rec.pendingErrSnap != nil:
		snap := *rec.pendingErrSnap
		snap.Resp = nil
		snap.Err = liveSnap.Err
		snap.ErrCancelled = liveSnap.ErrCancelled
		return snap, true
	case rec.lifecycle.Load() != nil:
		if captured := rec.lifecycle.Load().LatestCapturedAccounting(); captured != nil && captured.AttemptSeq == attemptSeq && captured.Snap.HasBilledUsage() {
			snap := captured.Snap
			snap.Err = liveSnap.Err
			snap.ErrCancelled = liveSnap.ErrCancelled
			return snap, true
		}
	}
	return settle.AccountingSnapshot{}, false
}

func (p *Plugin) finalizePlanLocked(
	rec *usageRecord,
	finalAttemptSeq uint64,
	willEmit bool,
	outcome string,
	snap settle.AccountingSnapshot,
	hasOlder bool,
	older terminalPlan,
) terminalPlan {
	plan := older
	plan.willEmitOlderPending = hasOlder
	plan.outcome = outcome
	plan.snap = snap
	plan.reportedUsage, plan.reportedCost = rec.reported.Last()
	if !willEmit {
		rec.wastedIn, rec.wastedOut, rec.wastedCost = 0, 0, 0
		return plan
	}
	rec.observeFinalImageLocked(finalAttemptSeq, snap.Resp)
	plan.termImgs = int(rec.imagesDone.Load())
	if p.perAttempt {
		if idx, evID, prov, mod, ok := rec.claimAttemptLocked(); ok {
			plan.willEmitTerminal = true
			plan.attemptIdx = idx
			plan.eventID = evID
			plan.provider = prov
			plan.model = mod
		}
		return plan
	}
	plan.willEmitTerminal = true
	plan.provider = rec.provider
	plan.model = rec.model
	plan.wastedIn, plan.wastedOut, plan.wastedCost = rec.wastedIn, rec.wastedOut, rec.wastedCost
	rec.wastedIn, rec.wastedOut, rec.wastedCost = 0, 0, 0
	return plan
}

func (p *Plugin) noteFailedAttempt(ctx *schemas.BifrostContext, rec *usageRecord, attemptSeq uint64, bifrostErr *schemas.BifrostError, releasePub func()) {
	cost, costOK := settle.CalculateCostWithFlag(ctx, nil, bifrostErr)
	lc := rec.lifecycle.Load()

	rec.mu.Lock()
	if !rec.isOpenState() || (attemptSeq != 0 && rec.foldedAttemptSeq == attemptSeq) {
		rec.mu.Unlock()
		releasePub()
		return
	}

	effResp, effU, effCost, consumedHeld := resolveFailedAttemptBillingLocked(rec, attemptSeq, bifrostErr, cost, costOK, lc)
	if !p.perAttempt {
		in, out := tokenCounts(effU)
		rec.wastedIn += in
		rec.wastedOut += out
		rec.wastedCost += effCost
		if consumedHeld || effU != nil || effCost > 0 {
			rec.resetAttemptOutputLocked()
		}
		rec.mu.Unlock()
		releasePub()
		if attemptSeq != 0 {
			rec.observedAttemptSeq.Store(attemptSeq)
		}
		return
	}
	p.emitFailedAttemptFromLock(ctx, rec, attemptSeq, effResp, bifrostErr, effU, effCost, consumedHeld, releasePub)
}

func resolveFailedAttemptBillingLocked(
	rec *usageRecord,
	attemptSeq uint64,
	bifrostErr *schemas.BifrostError,
	cost int64,
	costOK bool,
	lc *settle.Lifecycle,
) (*schemas.BifrostResponse, *schemas.BifrostLLMUsage, int64, bool) {
	if attemptSeq != 0 && bifrostErr != nil && bifrostErr.ExtraFields.BilledUsage == nil {
		if resp, u, c, ok := consumeHeldFailedAttemptLocked(rec, attemptSeq, lc); ok {
			return resp, u, c, true
		}
	}
	var effU *schemas.BifrostLLMUsage
	if bifrostErr != nil {
		effU = bifrostErr.ExtraFields.BilledUsage
	}
	var effCost int64
	if costOK {
		effCost = cost
	}
	if attemptSeq != 0 && rec.pendingErrAttemptSeq == attemptSeq {
		rec.pendingErrAttemptSeq = 0
		rec.pendingErrSnap = nil
	}
	if attemptSeq != 0 {
		rec.foldedAttemptSeq = attemptSeq
	}
	return nil, effU, effCost, false
}

func consumeHeldFailedAttemptLocked(rec *usageRecord, attemptSeq uint64, lc *settle.Lifecycle) (*schemas.BifrostResponse, *schemas.BifrostLLMUsage, int64, bool) {
	switch {
	case rec.pendingRespAttemptSeq == attemptSeq && rec.pendingRespSnap != nil:
		resp := rec.pendingRespSnap.Resp
		u := usageOf(resp, rec.pendingRespSnap.Err)
		cost := rec.pendingRespSnap.CostMicroUSD
		rec.observeFinalImageLocked(attemptSeq, resp)
		rec.clearPendingLocked()
		rec.foldedAttemptSeq = attemptSeq
		return resp, u, cost, true
	case rec.pendingErrAttemptSeq == attemptSeq && rec.pendingErrSnap != nil:
		u := usageOf(rec.pendingErrSnap.Resp, rec.pendingErrSnap.Err)
		cost := rec.pendingErrSnap.CostMicroUSD
		rec.clearPendingLocked()
		rec.foldedAttemptSeq = attemptSeq
		return nil, u, cost, true
	case lc != nil:
		if captured := lc.LatestCapturedAccounting(); captured != nil && captured.AttemptSeq == attemptSeq && captured.Snap.HasBilledUsage() {
			resp := captured.Snap.Resp
			u := usageOf(resp, captured.Snap.Err)
			cost := captured.Snap.CostMicroUSD
			rec.clearPendingLocked()
			rec.foldedAttemptSeq = attemptSeq
			return resp, u, cost, true
		}
	}
	return nil, nil, 0, false
}

func (p *Plugin) emitFailedAttemptFromLock(
	ctx *schemas.BifrostContext,
	rec *usageRecord,
	attemptSeq uint64,
	effResp *schemas.BifrostResponse,
	bifrostErr *schemas.BifrostError,
	effU *schemas.BifrostLLMUsage,
	effCost int64,
	consumedHeld bool,
	releasePub func(),
) {
	resetOut := consumedHeld || effU != nil || effCost > 0
	if rec.attemptReported {
		if resetOut {
			rec.resetAttemptOutputLocked()
		}
		rec.mu.Unlock()
		releasePub()
		if attemptSeq != 0 {
			rec.observedAttemptSeq.Store(attemptSeq)
		}
		return
	}
	tracked := p.open.beginEmit()
	idx, evID, prov, mod, ok := rec.claimAttemptLocked()
	imgs := int(rec.imagesDone.Swap(0))
	if resetOut {
		rec.resetAttemptOutputLocked()
	}
	rec.mu.Unlock()
	if tracked {
		defer p.open.endEmit()
	}
	releasePub()
	if attemptSeq != 0 {
		rec.observedAttemptSeq.Store(attemptSeq)
	}
	if !ok {
		return
	}
	ev := p.buildEventWithRoute(ctx, rec, prov, mod, OutcomeFailed, effU)
	ev.AttemptIndex = idx
	ev.ID = evID
	ev.CostMicroUSD = effCost
	ev.ImageCount = imgs
	ev.servedRoute(ctx, effResp, bifrostErr)
	p.emit(ev)
}

func (p *Plugin) finishRecordSnap(ctx *schemas.BifrostContext, rec *usageRecord, plan terminalPlan) {
	snap := plan.snap
	u := usageOf(snap.Resp, snap.Err)
	var cost int64
	if snap.CostComputed {
		cost = snap.CostMicroUSD
	}
	if u == nil && plan.outcome == OutcomePartial {
		u = plan.reportedUsage
		if !snap.CostComputed {
			cost = plan.reportedCost
		}
	}
	isStreamFailedOrCancelled := bifrost.IsStreamRequestType(rec.requestType) &&
		(plan.outcome == OutcomeCancelled || plan.outcome == OutcomeFailed)
	if isStreamFailedOrCancelled {
		// Delivered tokens and provider spend are separate: the catalog still
		// prices a billed error even when no output is billable to the caller.
		u = nil
	}
	ev := p.buildEventWithRoute(ctx, rec, plan.provider, plan.model, plan.outcome, u)
	ev.CostMicroUSD = cost
	if p.perAttempt {
		ev.AttemptIndex = plan.attemptIdx
		ev.ID = plan.eventID
	} else {
		ev.WastedInputTokens, ev.WastedOutputTokens, ev.WastedCostMicroUSD = plan.wastedIn, plan.wastedOut, plan.wastedCost
	}
	ev.servedRoute(ctx, snap.Resp, snap.Err)
	p.maybeTokenizeCancelled(ctx, rec, &ev, u)
	ev.ImageCount = plan.termImgs
	if !isStreamFailedOrCancelled {
		ev.recordResponseUnits(snap.Resp, snap.Err)
	}
	p.emit(ev)
}

func (p *Plugin) lifecycleBackstop(rec *usageRecord) settle.Backstop {
	return settle.Backstop{
		OnStreamChunk: func(ctx *schemas.BifrostContext, attemptSeq, chunkSeq uint64, resp *schemas.BifrostResponse) {
			p.observeSkippedStreamChunk(ctx, rec, attemptSeq, chunkSeq, resp)
		},
		OnStreamHandoff: func(*schemas.BifrostContext) {
			if rec.sawOutputBeforeHandoff.Load() {
				rec.committed.Store(true)
				rec.state.CompareAndSwap(stateWaiting, stateStreaming)
			}
			rec.mu.Lock()
			hasPending := rec.pendingErrSnap != nil || rec.pendingRespSnap != nil
			rec.mu.Unlock()
			if !hasPending {
				rec.attemptActive.Store(false)
			}
		},
		OnDeferStreamStartupError: func(_ *schemas.BifrostContext, attemptSeq uint64, snap settle.AccountingSnapshot) {
			p.observeSkippedDeferred(rec, attemptSeq, snap, false)
		},
		OnDeferStreamStartupSuccess: func(_ *schemas.BifrostContext, attemptSeq uint64, snap settle.AccountingSnapshot) {
			p.observeSkippedDeferred(rec, attemptSeq, snap, true)
		},
		OnFlushPendingAsIntermediate: func(ctx *schemas.BifrostContext, prevAttemptSeq uint64, sameAttemptRetry bool, prevRoute settle.RetryRoute) {
			p.onFlushPendingAsIntermediate(ctx, rec, prevAttemptSeq, sameAttemptRetry, prevRoute)
		},
		OnIntermediateFailure: func(ctx *schemas.BifrostContext, attemptSeq uint64, snap settle.AccountingSnapshot) {
			p.observeSkippedIntermediateFailure(ctx, rec, attemptSeq, snap)
		},
		OnTerminal: func(ctx *schemas.BifrostContext, attemptSeq uint64, snap settle.AccountingSnapshot) {
			p.onTerminalBackstop(ctx, rec, attemptSeq, snap)
		},
	}
}

func (p *Plugin) observeSkippedStreamChunk(ctx *schemas.BifrostContext, rec *usageRecord, attemptSeq, chunkSeq uint64, resp *schemas.BifrostResponse) {
	if resp == nil {
		return
	}
	rec.mu.Lock()
	if attemptSeq != rec.chunkAttemptSeq {
		rec.chunkAttemptSeq = attemptSeq
		rec.chunkSeq = 0
	}
	if rec.chunkSeq >= chunkSeq {
		rec.mu.Unlock()
		return
	}
	rec.chunkSeq = chunkSeq
	rec.mu.Unlock()

	p.recordStreamChunkBody(ctx, rec, resp)
}

func (p *Plugin) observeSkippedDeferred(rec *usageRecord, attemptSeq uint64, snap settle.AccountingSnapshot, isResp bool) {
	if attemptSeq == 0 || rec.observedAttemptSeq.Load() == attemptSeq {
		return
	}
	rec.storePendingSnapshot(attemptSeq, snap, isResp)
}

func (p *Plugin) onFlushPendingAsIntermediate(ctx *schemas.BifrostContext, rec *usageRecord, prevAttemptSeq uint64, sameAttemptRetry bool, prevRoute settle.RetryRoute) {
	rec.mu.Lock()
	if rec.state.Load() == stateEnded {
		rec.mu.Unlock()
		return
	}
	if pending, pendingSeq, isResp := takeHeldPendingLocked(rec); pending != nil {
		p.flushHeldPendingFromLock(ctx, rec, pending, pendingSeq, isResp, sameAttemptRetry)
		return
	}
	p.flushNoPendingRetryFromLock(ctx, rec, prevAttemptSeq, sameAttemptRetry, prevRoute)
}

func takeHeldPendingLocked(rec *usageRecord) (*settle.AccountingSnapshot, uint64, bool) {
	if rec.pendingRespSnap != nil {
		return rec.pendingRespSnap, rec.pendingRespAttemptSeq, true
	}
	if rec.pendingErrSnap != nil {
		return rec.pendingErrSnap, rec.pendingErrAttemptSeq, false
	}
	return nil, 0, false
}

func (p *Plugin) flushHeldPendingFromLock(
	ctx *schemas.BifrostContext,
	rec *usageRecord,
	pending *settle.AccountingSnapshot,
	pendingSeq uint64,
	isResp bool,
	sameAttemptRetry bool,
) {
	if !p.perAttempt {
		foldPendingIntoWastedLocked(rec, *pending)
		finishPendingClearLocked(rec, pendingSeq)
		rec.mu.Unlock()
		return
	}
	if !sameAttemptRetry && rec.attemptReported {
		finishPendingClearLocked(rec, pendingSeq)
		rec.mu.Unlock()
		return
	}
	tracked := p.open.beginEmit()
	idx, evID, prov, mod, ok := claimRetryAttemptLocked(rec, sameAttemptRetry)
	if isResp {
		rec.observeFinalImageLocked(pendingSeq, pending.Resp)
	}
	imgs := int(rec.imagesDone.Swap(0))
	finishPendingClearLocked(rec, pendingSeq)
	rec.mu.Unlock()
	if tracked {
		defer p.open.endEmit()
	}
	if !ok {
		return
	}
	u := usageOf(pending.Resp, pending.Err)
	ev := p.buildEventWithRoute(ctx, rec, prov, mod, OutcomeFailed, u)
	ev.AttemptIndex = idx
	ev.ID = evID
	if pending.CostComputed {
		ev.CostMicroUSD = pending.CostMicroUSD
	}
	ev.ImageCount = imgs
	ev.servedRoute(ctx, pending.Resp, pending.Err)
	p.emit(ev)
}

func foldPendingIntoWastedLocked(rec *usageRecord, snap settle.AccountingSnapshot) {
	in, out := tokenCounts(usageOf(snap.Resp, snap.Err))
	rec.wastedIn += in
	rec.wastedOut += out
	if snap.CostComputed {
		rec.wastedCost += snap.CostMicroUSD
	}
}

func finishPendingClearLocked(rec *usageRecord, pendingSeq uint64) {
	if pendingSeq != 0 {
		rec.foldedAttemptSeq = pendingSeq
	}
	rec.clearPendingLocked()
	rec.resetAttemptOutputLocked()
}

func claimRetryAttemptLocked(rec *usageRecord, sameAttemptRetry bool) (int, string, schemas.ModelProvider, string, bool) {
	if sameAttemptRetry {
		return rec.claimPendingAttemptLocked()
	}
	return rec.claimAttemptLocked()
}

func (p *Plugin) flushNoPendingRetryFromLock(
	ctx *schemas.BifrostContext,
	rec *usageRecord,
	prevAttemptSeq uint64,
	sameAttemptRetry bool,
	prevRoute settle.RetryRoute,
) {
	if !sameAttemptRetry || prevAttemptSeq == 0 || rec.foldedAttemptSeq == prevAttemptSeq {
		rec.mu.Unlock()
		return
	}
	if !p.perAttempt {
		rec.resetAttemptOutputLocked()
		rec.mu.Unlock()
		return
	}
	tracked := p.open.beginEmit()
	idx, evID, prov, mod, _ := rec.claimPendingAttemptLocked()
	rec.foldedAttemptSeq = prevAttemptSeq
	imgs := int(rec.imagesDone.Swap(0))
	rec.resetAttemptOutputLocked()
	rec.mu.Unlock()

	if tracked {
		defer p.open.endEmit()
	}
	effProv := prevRoute.Provider
	if effProv == "" {
		effProv = prov
	}
	effMod := prevRoute.Model
	if effMod == "" {
		effMod = mod
	}
	ri := schemas.BuildRoutingInfo(ctx, effProv, effMod, schemas.Key{Name: prevRoute.KeyName})
	ev := p.buildEventWithRoute(ctx, rec, effProv, effMod, OutcomeFailed, nil)
	ev.AttemptIndex = idx
	ev.ID = evID
	ev.CostMicroUSD = 0
	ev.ImageCount = imgs
	ev.servedRoute(ctx, nil, &schemas.BifrostError{
		ExtraFields: schemas.BifrostErrorExtraFields{RoutingInfo: ri},
	})
	p.emit(ev)
}

func (p *Plugin) observeSkippedIntermediateFailure(ctx *schemas.BifrostContext, rec *usageRecord, attemptSeq uint64, snap settle.AccountingSnapshot) {
	rec.mu.Lock()
	if !rec.isOpenState() || (attemptSeq != 0 && rec.foldedAttemptSeq == attemptSeq) {
		rec.mu.Unlock()
		return
	}

	effSnap, pendingResp, fromPending, ok := takeSkippedFailureSnapLocked(rec, attemptSeq, snap)
	if !ok {
		rec.mu.Unlock()
		return
	}
	resetOut := fromPending || effSnap.CostComputed || effSnap.TotalTokens > 0 || effSnap.HasBilledUsage()
	if !p.perAttempt {
		foldPendingIntoWastedLocked(rec, effSnap)
		if resetOut {
			rec.resetAttemptOutputLocked()
		}
		rec.mu.Unlock()
		if !fromPending {
			rec.observedAttemptSeq.Store(attemptSeq)
		}
		return
	}
	p.emitSkippedFailureFromLock(ctx, rec, attemptSeq, effSnap, pendingResp, snap.Err, fromPending, resetOut)
}

func takeSkippedFailureSnapLocked(
	rec *usageRecord,
	attemptSeq uint64,
	snap settle.AccountingSnapshot,
) (settle.AccountingSnapshot, *schemas.BifrostResponse, bool, bool) {
	switch {
	case attemptSeq != 0 && rec.pendingRespAttemptSeq == attemptSeq && rec.pendingRespSnap != nil:
		eff := *rec.pendingRespSnap
		rec.observeFinalImageLocked(attemptSeq, eff.Resp)
		rec.clearPendingLocked()
		rec.foldedAttemptSeq = attemptSeq
		return eff, eff.Resp, true, true
	case attemptSeq != 0 && rec.pendingErrAttemptSeq == attemptSeq && rec.pendingErrSnap != nil:
		eff := *rec.pendingErrSnap
		rec.clearPendingLocked()
		rec.foldedAttemptSeq = attemptSeq
		return eff, nil, true, true
	case attemptSeq == 0 || rec.observedAttemptSeq.Load() == attemptSeq:
		return settle.AccountingSnapshot{}, nil, false, false
	default:
		rec.foldedAttemptSeq = attemptSeq
		return snap, nil, false, true
	}
}

func (p *Plugin) emitSkippedFailureFromLock(
	ctx *schemas.BifrostContext,
	rec *usageRecord,
	attemptSeq uint64,
	effSnap settle.AccountingSnapshot,
	pendingResp *schemas.BifrostResponse,
	snapErr *schemas.BifrostError,
	fromPending bool,
	resetOut bool,
) {
	if rec.attemptReported {
		if resetOut {
			rec.resetAttemptOutputLocked()
		}
		rec.mu.Unlock()
		if !fromPending {
			rec.observedAttemptSeq.Store(attemptSeq)
		}
		return
	}
	tracked := p.open.beginEmit()
	idx, evID, prov, mod, ok := rec.claimAttemptLocked()
	imgs := int(rec.imagesDone.Swap(0))
	if resetOut {
		rec.resetAttemptOutputLocked()
	}
	rec.mu.Unlock()
	if tracked {
		defer p.open.endEmit()
	}
	if !fromPending {
		rec.observedAttemptSeq.Store(attemptSeq)
	}
	if !ok {
		return
	}
	u := usageOf(effSnap.Resp, effSnap.Err)
	ev := p.buildEventWithRoute(ctx, rec, prov, mod, OutcomeFailed, u)
	ev.AttemptIndex = idx
	ev.ID = evID
	if effSnap.CostComputed {
		ev.CostMicroUSD = effSnap.CostMicroUSD
	}
	ev.ImageCount = imgs
	if fromPending {
		ev.servedRoute(ctx, pendingResp, snapErr)
	} else {
		ev.servedRoute(ctx, effSnap.Resp, effSnap.Err)
	}
	p.emit(ev)
}

func (p *Plugin) onTerminalBackstop(ctx *schemas.BifrostContext, rec *usageRecord, attemptSeq uint64, snap settle.AccountingSnapshot) {
	hasOlder := func() bool {
		return hasOlderPendingLocked(rec, attemptSeq)
	}
	p.claimTerminal(ctx, rec, false, 0, nil, hasOlder, func(was int32, willEmit bool) terminalPlan {
		if plan, ok := p.resolveSameAttemptPendingLocked(ctx, rec, attemptSeq, was, willEmit, snap); ok {
			return plan
		}
		olderPlan, hasOlderEmit := p.consumeOlderPendingLocked(rec, attemptSeq)
		return p.resolveBackstopTerminalLocked(ctx, rec, attemptSeq, was, willEmit, snap, hasOlderEmit, olderPlan)
	})
}

func hasOlderPendingLocked(rec *usageRecord, attemptSeq uint64) bool {
	return (rec.pendingRespAttemptSeq != 0 && rec.pendingRespAttemptSeq != attemptSeq && rec.pendingRespSnap != nil) ||
		(rec.pendingErrAttemptSeq != 0 && rec.pendingErrAttemptSeq != attemptSeq && rec.pendingErrSnap != nil)
}

func (p *Plugin) resolveSameAttemptPendingLocked(
	ctx *schemas.BifrostContext,
	rec *usageRecord,
	attemptSeq uint64,
	was int32,
	willEmit bool,
	snap settle.AccountingSnapshot,
) (terminalPlan, bool) {
	// Case 1b: held pending 1-chunk final response on attemptSeq.
	if rec.pendingRespAttemptSeq != 0 && rec.pendingRespAttemptSeq == attemptSeq && rec.pendingRespSnap != nil {
		eff := *rec.pendingRespSnap
		eff.Err = snap.Err
		eff.ErrCancelled = snap.ErrCancelled
		eff.ErrFailureClass = snap.ErrFailureClass
		rec.clearPendingLocked()
		outcome := resolveOutcome(ctx, rec, was, eff.Resp, eff.Err)
		return p.finalizePlanLocked(rec, attemptSeq, willEmit, outcome, eff, false, terminalPlan{}), true
	}
	// Case 1: held pending error on attemptSeq.
	if rec.pendingErrAttemptSeq != 0 && rec.pendingErrAttemptSeq == attemptSeq && rec.pendingErrSnap != nil && snap.Resp == nil {
		eff := *rec.pendingErrSnap
		if snap.Err != nil {
			eff.Err = snap.Err
			eff.ErrCancelled = snap.ErrCancelled
			eff.ErrFailureClass = snap.ErrFailureClass
		}
		rec.clearPendingLocked()
		outcome := resolveOutcome(ctx, rec, was, nil, eff.Err)
		return p.finalizePlanLocked(rec, attemptSeq, willEmit, outcome, eff, false, terminalPlan{}), true
	}
	return terminalPlan{}, false
}

func (p *Plugin) consumeOlderPendingLocked(rec *usageRecord, attemptSeq uint64) (terminalPlan, bool) {
	if !hasOlderPendingLocked(rec, attemptSeq) {
		return terminalPlan{}, false
	}
	olderSnap, olderSeq, isOlderResp := takeOlderPendingLocked(rec, attemptSeq)
	var olderPlan terminalPlan
	hasOlderEmit := false
	if p.perAttempt {
		idx, evID, prov, mod, _ := rec.claimPendingAttemptLocked()
		if isOlderResp {
			rec.observeFinalImageLocked(olderSeq, olderSnap.Resp)
		}
		olderPlan = terminalPlan{
			olderProvider:   prov,
			olderModel:      mod,
			olderAttemptIdx: idx,
			olderEventID:    evID,
			olderSnap:       olderSnap,
			olderImgs:       int(rec.imagesDone.Swap(0)),
		}
		hasOlderEmit = true
	} else {
		foldPendingIntoWastedLocked(rec, olderSnap)
	}
	rec.clearPendingLocked()
	rec.resetAttemptOutputLocked()
	return olderPlan, hasOlderEmit
}

func takeOlderPendingLocked(rec *usageRecord, attemptSeq uint64) (settle.AccountingSnapshot, uint64, bool) {
	if rec.pendingRespAttemptSeq != 0 && rec.pendingRespAttemptSeq != attemptSeq && rec.pendingRespSnap != nil {
		return *rec.pendingRespSnap, rec.pendingRespAttemptSeq, true
	}
	return *rec.pendingErrSnap, rec.pendingErrAttemptSeq, false
}

func (p *Plugin) resolveBackstopTerminalLocked(
	ctx *schemas.BifrostContext,
	rec *usageRecord,
	attemptSeq uint64,
	was int32,
	willEmit bool,
	snap settle.AccountingSnapshot,
	hasOlderEmit bool,
	olderPlan terminalPlan,
) terminalPlan {
	eff := snap
	if rec.foldedAttemptSeq != 0 && rec.foldedAttemptSeq == attemptSeq && eff.Err != nil {
		outcome := resolveOutcome(ctx, rec, was, nil, eff.Err)
		zeroSnap := settle.AccountingSnapshot{
			Err:            eff.Err,
			CostMicroUSD:   0,
			CostComputed:   true,
			HadBilledUsage: eff.HadBilledUsage,
			ErrCancelled:   eff.ErrCancelled,
		}
		return p.finalizePlanLocked(rec, attemptSeq, willEmit, outcome, zeroSnap, hasOlderEmit, olderPlan)
	}
	if eff.Resp == nil && eff.Err == nil && !eff.CostComputed {
		if lc := rec.lifecycle.Load(); lc != nil {
			if captured := lc.LatestCapturedAccounting(); captured != nil && captured.AttemptSeq == attemptSeq && captured.Snap.HasBilledUsage() && rec.foldedAttemptSeq != attemptSeq {
				eff = captured.Snap
			}
		}
	}
	outcome := externalOutcome(ctx, rec, was, eff, false)
	return p.finalizePlanLocked(rec, attemptSeq, willEmit, outcome, eff, hasOlderEmit, olderPlan)
}

func usageOf(resp *schemas.BifrostResponse, bifrostErr *schemas.BifrostError) *schemas.BifrostLLMUsage {
	if bifrostErr != nil && bifrostErr.ExtraFields.BilledUsage != nil {
		return bifrostErr.ExtraFields.BilledUsage
	}
	return settle.LLMUsage(resp)
}

func tokenCounts(u *schemas.BifrostLLMUsage) (in, out int) {
	if u == nil {
		return 0, 0
	}
	prompt := max(u.PromptTokens, 0)
	cached := 0
	if u.PromptTokensDetails != nil {
		cached = min(max(u.PromptTokensDetails.CachedReadTokens, 0), prompt)
	}
	return prompt - cached, max(u.CompletionTokens, 0)
}

func (p *Plugin) emit(e Event) {
	p.settledTotal.Add(1)
	p.recordMetrics(e)
	for _, pl := range p.pipelines {
		if pl.onlyTokens && !e.HasTokens() {
			continue
		}
		pl.q.Enqueue(e.ID, e.EndedAt, e)
	}
}

func (p *Plugin) recordMetrics(e Event) {
	m := p.metrics
	ctx := context.Background()
	if m.settled != nil {
		opt := m.outcomeOpts[e.Outcome]
		if opt == nil {
			opt = m.outcomeOther
		}
		m.settled.Add(ctx, 1, opt)
	}
	if m.tokens != nil {
		m.tokens.Add(ctx, int64(e.InputTokens), m.tokInput)
		m.tokens.Add(ctx, int64(e.CachedInputTokens), m.tokCached)
		m.tokens.Add(ctx, int64(e.OutputTokens), m.tokOutput)
	}
}

func (p *Plugin) buildEventWithRoute(ctx *schemas.BifrostContext, rec *usageRecord, provider schemas.ModelProvider, model, outcome string, u *schemas.BifrostLLMUsage) Event {
	ended := time.Now().UTC()
	ev := Event{
		ExecutionID:  executionID(),
		ID:           rec.eventID,
		RequestID:    rec.requestID,
		VirtualKeyID: rec.id.EffectiveVirtualKey(),
		TeamID:       rec.id.TeamID,
		CustomerID:   rec.id.CustomerID,
		UserID:       rec.id.UserID,
		CallSiteID:   rec.callSiteID,
		MCPToolCall:  rec.tool,
		Provider:     string(provider),
		Model:        billedModel(ctx, model),
		RequestType:  string(rec.requestType),
		Outcome:      outcome,
		StartedAt:    rec.startedAt,
		EndedAt:      ended,
		LatencyMs:    max(ended.Sub(rec.startedAt).Milliseconds(), 0),
	}
	if rec.turn > 1 {
		ev.ParentRequestID = rec.parentID
	}
	if u != nil {
		prompt := max(u.PromptTokens, 0)
		cached := 0
		if u.PromptTokensDetails != nil {
			cached = max(u.PromptTokensDetails.CachedReadTokens, 0)
		}
		cached = min(cached, prompt)
		ev.InputTokens = prompt - cached
		ev.CachedInputTokens = cached
		ev.OutputTokens = max(u.CompletionTokens, 0)
		if e := u.Estimation; e != nil && (e.Prompt || e.Completion) {
			ev.TokenSource = TokenSourceEstimate
		}
	}
	if ctx != nil {
		labels, _ := ctx.Value(usagemeta.LabelsKey{}).(usagemeta.Labels)
		ev.SessionID, ev.Tags = labels.Session, labels.Tags
		if rec.tool == "" {
			ev.PIIEntities, _ = ctx.Value(usagemeta.MaskCountKey{}).(int)
			ev.WebSearchCalls = websearchctx.Count(ctx)
		}
	}
	return ev
}

func (p *Plugin) getOrCreateRecord(ctx *schemas.BifrostContext) *usageRecord {
	if rec, ok := ctx.Value(usageRecKey{}).(*usageRecord); ok && rec != nil {
		return rec
	}
	rec := &usageRecord{}
	ctx.Root().SetValue(usageRecKey{}, rec)
	return rec
}

func billedModel(ctx *schemas.BifrostContext, requested string) string {
	alias := schemas.GetResolvedAlias(ctx)
	if alias == nil || alias.Config == nil || alias.Key != requested {
		return requested
	}
	if alias.Config.ModelName != nil && *alias.Config.ModelName != "" {
		return *alias.Config.ModelName
	}
	return alias.Config.ModelID
}

// Count-only requests are metered separately from priced inference.
func isBilledRequestType(rt schemas.RequestType) bool {
	switch rt {
	case schemas.ChatCompletionRequest, schemas.ChatCompletionStreamRequest,
		schemas.TextCompletionRequest, schemas.TextCompletionStreamRequest,
		schemas.ResponsesRequest, schemas.ResponsesStreamRequest, schemas.WebSocketResponsesRequest,
		schemas.RealtimeRequest, schemas.CompactionRequest,
		schemas.BatchResultsRequest,
		schemas.EmbeddingRequest, schemas.RerankRequest, schemas.DecisionRequest, schemas.CountTokensRequest,
		schemas.SpeechRequest, schemas.SpeechStreamRequest,
		schemas.TranscriptionRequest, schemas.TranscriptionStreamRequest,
		schemas.ImageGenerationRequest, schemas.ImageGenerationStreamRequest,
		schemas.ImageEditRequest, schemas.ImageEditStreamRequest, schemas.ImageVariationRequest,
		schemas.VideoGenerationRequest, schemas.VideoRemixRequest, schemas.VideoEditRequest,
		schemas.OCRRequest, schemas.ContainerCreateRequest, schemas.LiveRequest:
		return true
	default:
		return false
	}
}

func closeSinkSpecs(specs []sinkSpec) {
	for _, s := range specs {
		_ = s.named.Sink.Close()
	}
}
