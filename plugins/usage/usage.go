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

	mu              sync.Mutex
	provider        schemas.ModelProvider
	model           string
	prompt          json.RawMessage
	textBuf         bytes.Buffer
	textSeen        int
	textCapped      bool
	textWiped       bool
	imagesDone      atomic.Int64
	attempts        int
	attemptReported bool
	wastedIn        int
	wastedOut       int
	wastedCost      int64

	state         atomic.Int32
	attemptActive atomic.Bool
	committed     atomic.Bool
	fallbacks     settle.Fallbacks
	reported      settle.Reported
	abandon       settle.Abandon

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

func (r *usageRecord) getRoute() (schemas.ModelProvider, string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.provider, r.model
}

func (r *usageRecord) transitionToEnded() (int32, bool) {
	for {
		cur := r.state.Load()
		if cur != stateWaiting && cur != stateStreaming {
			return cur, false
		}
		if r.state.CompareAndSwap(cur, stateEnded) {
			return cur, true
		}
	}
}

type openTracker struct {
	mu     sync.Mutex
	roots  map[*usageRecord]*schemas.BifrostContext
	ending bool
	empty  chan struct{}
	closed bool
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
	if o.ending && len(o.roots) == 0 && !o.closed {
		close(o.empty)
		o.closed = true
	}
	o.mu.Unlock()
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
	if len(o.roots) == 0 && !o.closed {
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
		return n, ctx.Err()
	}
}

// Cleanup drains and closes every sink queue once.
func (p *Plugin) Cleanup() error {
	p.cleanupOnce.Do(func() { p.cleanupErr = p.close() })
	return p.cleanupErr
}

func (p *Plugin) close() error {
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
	if rec.attemptActive.Load() && !endedSSE {
		return nil
	}
	if _, settled := rec.transitionToEnded(); !settled {
		return nil
	}
	defer p.release(rec)
	if endedSSE {
		p.log.Warn("usage: stream ended without a terminal LLM hook", "event_id", rec.eventID)
		ctx = rec.root
	}
	// A stream that ended on its own without a terminal hook was cut by the
	// provider, so it bills nothing even after output.
	outcome := OutcomeFailed
	if ctx.Err() != nil {
		outcome = OutcomeCancelled
		if rec.committed.Load() {
			outcome = OutcomePartial
		}
	}
	p.finishRecord(ctx, rec, outcome, nil, nil)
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
	rec := p.getOrCreateRecord(ctx)
	if rec.state.Load() == stateEnded && settle.AgentTurn(ctx, req.RequestType) {
		rec = &usageRecord{
			headerVK: rec.headerVK, callSiteID: rec.callSiteID, turn: rec.turn + 1,
			firstEventID: rec.firstEventID, parentID: rec.parentID,
		}
		ctx.Root().SetValue(usageRecKey{}, rec)
	}
	rec.attemptActive.Store(true)
	rec.fallbacks.Observe(req)

	provider, model, _ := req.GetRequestFields()
	var prompt []byte
	if _, ok := tc.(PromptTokenCounter); ok {
		var err error
		prompt, err = tokenizerPrompt(ctx, req, billedModel(ctx, model))
		if err != nil {
			p.tokenizeErrors.Add(1)
			p.log.Warn("usage: unable to encode prompt for cancelled stream tokenization")
		}
	}
	rec.setRoute(provider, model, prompt)

	switch rec.state.Load() {
	case stateNew:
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
		rec.state.Store(stateWaiting)

		p.open.add(rec, root)
		if bifrost.IsStreamRequestType(req.RequestType) {
			rec.abandon.Watch(root, func() { p.abandon(root, rec) })
		}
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

// PostLLMHook settles the request exactly once when its final response, final stream chunk,
// or terminal error arrives. Intermediate fallback failures do not settle.
func (p *Plugin) PostLLMHook(ctx *schemas.BifrostContext, resp *schemas.BifrostResponse, bifrostErr *schemas.BifrostError) (*schemas.BifrostResponse, *schemas.BifrostError, error) {
	rec, ok := ctx.Value(usageRecKey{}).(*usageRecord)
	if !ok || rec == nil {
		return resp, bifrostErr, nil
	}

	streamEnd, _ := ctx.Value(schemas.BifrostContextKeyStreamEndIndicator).(bool)
	if bifrostErr == nil {
		rec.observeCompletedImage(resp)
	}
	if bifrostErr == nil && !streamEnd && bifrost.IsStreamRequestType(rec.requestType) {
		if p.getTokenCounter() != nil {
			appendStreamDeltas(rec, resp, p.maxTextBytes)
		}
		// Clear attemptActive once streaming chunks begin arriving so HTTPTransportPostHook can
		// backstop an abandoned stream that never delivers a final streamEnd chunk.
		if settle.HasOutput(resp) {
			rec.reported.Observe(ctx, resp, true)
			rec.committed.Store(true)
			rec.state.CompareAndSwap(stateWaiting, stateStreaming)
		} else {
			rec.reported.ObserveWebSearch(resp)
		}
		rec.attemptActive.Store(false)
		return resp, bifrostErr, nil
	}

	defer rec.attemptActive.Store(false)

	if bifrostErr != nil && rec.fallbacks.Continue(ctx, rec.committed.Load(), bifrostErr) {
		p.noteFailedAttempt(ctx, rec, bifrostErr)
		return resp, bifrostErr, nil
	}
	was, settled := rec.transitionToEnded()
	if !settled {
		return resp, bifrostErr, nil
	}
	defer p.release(rec)

	if bifrostErr == nil {
		rec.reported.ObserveWebSearch(resp)
	}
	outcome := resolveOutcome(ctx, rec, was, resp, bifrostErr)
	p.finishRecord(ctx, rec, outcome, resp, bifrostErr)
	return resp, bifrostErr, nil
}

func (r *usageRecord) observeCompletedImage(resp *schemas.BifrostResponse) {
	if resp == nil || resp.ImageGenerationStreamResponse == nil {
		return
	}
	kind := resp.ImageGenerationStreamResponse.Type
	if kind == schemas.ImageGenerationEventTypeCompleted || kind == schemas.ImageEditEventTypeCompleted {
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
	if _, settled := rec.transitionToEnded(); !settled {
		return
	}
	defer p.release(rec)
	outcome := OutcomeCancelled
	if rec.committed.Load() {
		outcome = OutcomePartial
	} else if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		outcome = OutcomeFailed
	}
	p.finishRecord(ctx, rec, outcome, nil, nil)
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

func (p *Plugin) noteFailedAttempt(ctx *schemas.BifrostContext, rec *usageRecord, bifrostErr *schemas.BifrostError) {
	snapWS, _ := rec.reported.LastWebSearchCallsWithExplicit()
	rec.reported.Reset()
	var u *schemas.BifrostLLMUsage
	if bifrostErr != nil {
		u = bifrostErr.ExtraFields.BilledUsage
	}
	in, out := tokenCounts(u)
	cost := catalogCost(ctx, nil, bifrostErr)
	if p.perAttempt {
		ev := p.buildEvent(ctx, rec, OutcomeFailed, u)
		ev.servedRoute(ctx, nil, bifrostErr)
		if !rec.claimAttempt(&ev) {
			return
		}
		ev.CostMicroUSD = cost
		ev.WebSearchCalls = websearchctx.ClaimUnbilled(ctx) + failedAttemptWebSearchCalls(bifrostErr, snapWS)
		p.emit(ev)
		return
	}
	rec.addWasted(in, out, cost)
}

func failedAttemptWebSearchCalls(failure *schemas.BifrostError, snapWS int) int {
	if n, explicit := settle.BilledWebSearchCalls(failure); explicit {
		return n
	}
	return max(snapWS, 0)
}

func (p *Plugin) finishRecord(ctx *schemas.BifrostContext, rec *usageRecord, outcome string, resp *schemas.BifrostResponse, bifrostErr *schemas.BifrostError) {
	u := usageOf(resp, bifrostErr)
	cost := catalogCost(ctx, resp, bifrostErr)
	if u == nil && outcome == OutcomePartial {
		u, cost = rec.reported.Last()
	}
	if bifrost.IsStreamRequestType(rec.requestType) && (outcome == OutcomeCancelled || outcome == OutcomeFailed) {
		// Delivered tokens and provider spend are separate: the catalog still
		// prices a billed error even when no output is billable to the caller.
		u = nil
	}
	ev := p.buildEvent(ctx, rec, outcome, u)
	ev.CostMicroUSD = cost
	if p.perAttempt {
		if !rec.claimAttempt(&ev) {
			return
		}
	} else {
		ev.WastedInputTokens, ev.WastedOutputTokens, ev.WastedCostMicroUSD = rec.takeWasted()
	}
	ev.servedRoute(ctx, resp, bifrostErr)
	p.maybeTokenizeCancelled(ctx, rec, &ev, u)
	var snapWS int
	var snapWSKnown bool
	if bifrostErr == nil || outcome == OutcomePartial {
		snapWS, snapWSKnown = rec.reported.LastWebSearchCallsWithExplicit()
	}
	ev.ImageCount = int(rec.imagesDone.Load())
	ev.WebSearchCalls = websearchctx.ClaimUnbilled(ctx)
	ev.recordResponseUnits(resp, bifrostErr, snapWS, snapWSKnown)
	p.emit(ev)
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

func catalogCost(ctx *schemas.BifrostContext, resp *schemas.BifrostResponse, bifrostErr *schemas.BifrostError) int64 {
	if ctx == nil {
		return 0
	}
	return settle.MicroUSD(ctx.CalculateCost(settle.CostedResponse(resp, bifrostErr)))
}

func (r *usageRecord) addWasted(in, out int, cost int64) {
	r.mu.Lock()
	r.wastedIn += in
	r.wastedOut += out
	r.wastedCost += cost
	r.mu.Unlock()
}

func (r *usageRecord) takeWasted() (int, int, int64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	in, out, cost := r.wastedIn, r.wastedOut, r.wastedCost
	r.wastedIn, r.wastedOut, r.wastedCost = 0, 0, 0
	return in, out, cost
}

// Bifrost can skip every remaining fallback before PreLLMHook. The transport
// still closes the request, but the last admitted attempt already has an event.
func (r *usageRecord) claimAttempt(ev *Event) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.attemptReported {
		return false
	}
	r.attemptReported = true
	r.attempts++
	ev.AttemptIndex = r.attempts
	if r.attempts > 1 {
		ev.ID = uuid.NewV7().String()
	}
	return true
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

func (p *Plugin) buildEvent(ctx *schemas.BifrostContext, rec *usageRecord, outcome string, u *schemas.BifrostLLMUsage) Event {
	provider, model := rec.getRoute()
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
