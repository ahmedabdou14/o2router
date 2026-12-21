package routing

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"math"
	"math/rand/v2"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/maximhq/bifrost/core/schemas"
	"go.opentelemetry.io/otel/metric"

	"github.com/ahmedabdou14/o2router/internal/egress"
)

const (
	defaultShadowTimeout       = 5 * time.Second
	defaultShadowMaxConcurrent = 32
	maxShadowRespBytes         = 64 << 10
)

// ShadowConfig configures opt-in, fire-and-forget mirroring of non-streaming
// inference requests to a shadow endpoint.
type ShadowConfig struct {
	Enabled               bool              `json:"enabled,omitempty" yaml:"enabled,omitempty"`
	AllowPrivacyMirroring bool              `json:"allow_privacy_mirroring,omitempty" yaml:"allow_privacy_mirroring,omitempty"`
	TargetURL             string            `json:"target_url,omitempty" yaml:"target_url,omitempty"`
	Model                 string            `json:"model,omitempty" yaml:"model,omitempty"`
	SampleRate            float64           `json:"sample_rate,omitempty" yaml:"sample_rate,omitempty"`
	Timeout               time.Duration     `json:"timeout,omitempty" yaml:"timeout,omitempty"`
	MaxConcurrent         int               `json:"max_concurrent,omitempty" yaml:"max_concurrent,omitempty"`
	AllowHTTP             bool              `json:"allow_http,omitempty" yaml:"allow_http,omitempty"`
	Headers               map[string]string `json:"headers,omitempty" yaml:"headers,omitempty"`
}

// ShadowRequest is the cloned non-streaming JSON request delivered to a ShadowSender.
type ShadowRequest struct {
	TargetURL string
	Headers   map[string]string
	Body      []byte
}

// ShadowSender delivers a mirrored request asynchronously to a shadow target.
type ShadowSender interface {
	Send(ctx context.Context, req ShadowRequest) error
}

// ShadowSenderFunc adapts a function to the ShadowSender interface.
type ShadowSenderFunc func(ctx context.Context, req ShadowRequest) error

func (f ShadowSenderFunc) Send(ctx context.Context, req ShadowRequest) error {
	return f(ctx, req)
}

type httpShadowSender struct {
	client *http.Client
}

func newHTTPShadowSender(client *http.Client) ShadowSender {
	if client == nil {
		var err error
		client, err = egress.NewClient(egress.ApplyOperator(egress.Options{}, 30*time.Second))
		if err != nil {
			return ShadowSenderFunc(func(context.Context, ShadowRequest) error { return err })
		}
	}
	return &httpShadowSender{client: client}
}

func (s *httpShadowSender) Send(ctx context.Context, req ShadowRequest) error {
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, req.TargetURL, bytes.NewReader(req.Body))
	if err != nil {
		return fmt.Errorf("routing: shadow build request: %w", err)
	}
	httpReq.Header.Set("Content-Type", "application/json")
	for k, v := range req.Headers {
		httpReq.Header.Set(k, v)
	}
	resp, err := s.client.Do(httpReq)
	if err != nil {
		if ue, ok := errors.AsType[*url.Error](err); ok {
			err = ue.Err
		}
		return fmt.Errorf("routing: shadow post failed: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxShadowRespBytes))
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return fmt.Errorf("routing: shadow target answered %d", resp.StatusCode)
	}
	return nil
}

type shadowTarget struct {
	url        string
	model      string
	sampleRate float64
	timeout    time.Duration
	headers    map[string]string
	sem        chan struct{}
}

func newShadowTarget(cfg *ShadowConfig) *shadowTarget {
	if cfg == nil || !cfg.Enabled {
		return nil
	}
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = defaultShadowTimeout
	}
	maxConc := cfg.MaxConcurrent
	if maxConc <= 0 {
		maxConc = defaultShadowMaxConcurrent
	}
	return &shadowTarget{
		url:        strings.TrimSpace(cfg.TargetURL),
		model:      strings.TrimSpace(cfg.Model),
		sampleRate: cfg.SampleRate,
		timeout:    timeout,
		headers:    maps.Clone(cfg.Headers),
		sem:        make(chan struct{}, maxConc),
	}
}

func validateShadowConfig(scope string, cfg *ShadowConfig) error {
	if cfg == nil || !cfg.Enabled {
		return nil
	}
	if !cfg.AllowPrivacyMirroring {
		return fmt.Errorf("routing: %s shadow mirroring requires allow_privacy_mirroring: true", scope)
	}
	if err := egress.CheckEndpointURL(strings.TrimSpace(cfg.TargetURL), cfg.AllowHTTP); err != nil {
		return fmt.Errorf("routing: %s shadow target_url: %w", scope, err)
	}
	if math.IsNaN(cfg.SampleRate) || math.IsInf(cfg.SampleRate, 0) || cfg.SampleRate < 0 || cfg.SampleRate > 1 {
		return fmt.Errorf("routing: %s shadow sample_rate must be between 0 and 1", scope)
	}
	if cfg.Timeout < 0 {
		return fmt.Errorf("routing: %s shadow timeout must be non-negative", scope)
	}
	if cfg.MaxConcurrent < 0 {
		return fmt.Errorf("routing: %s shadow max_concurrent must be non-negative", scope)
	}
	for k, v := range cfg.Headers {
		if strings.TrimSpace(k) == "" || strings.ContainsAny(k, "\r\n") || strings.ContainsAny(v, "\r\n") {
			return fmt.Errorf("routing: %s shadow headers must have non-empty names without CR/LF", scope)
		}
	}
	return nil
}

type shadowDispatcher struct {
	log *slog.Logger

	senderMu sync.RWMutex
	sender   ShadowSender

	// Close cancels ctx. DispatchRequest checks ctx and calls wg.Go under mu,
	// and Close cancels under mu, so no worker starts after Close's wg.Wait.
	ctx    context.Context //nolint:containedctx // the dispatcher's lifetime, not a request's
	cancel context.CancelFunc
	mu     sync.Mutex
	wg     sync.WaitGroup

	sent    atomic.Int64
	dropped atomic.Int64
	errors  atomic.Int64

	droppedMetric metric.Int64Counter
}

func (d *shadowDispatcher) recordDropped() {
	d.dropped.Add(1)
	if d.droppedMetric != nil {
		d.droppedMetric.Add(context.Background(), 1)
	}
}

func newShadowDispatcher(sender ShadowSender, client *http.Client, log *slog.Logger) *shadowDispatcher {
	if sender == nil {
		sender = newHTTPShadowSender(client)
	}
	if log == nil {
		log = slog.Default()
	}
	ctx, cancel := context.WithCancel(context.Background())
	return &shadowDispatcher{
		log:    log,
		sender: sender,
		ctx:    ctx,
		cancel: cancel,
	}
}

func (d *shadowDispatcher) SetSender(sender ShadowSender) {
	if sender == nil {
		sender = newHTTPShadowSender(nil)
	}
	d.senderMu.Lock()
	d.sender = sender
	d.senderMu.Unlock()
}

func (d *shadowDispatcher) SetHTTPClient(client *http.Client) {
	d.SetSender(newHTTPShadowSender(client))
}

type shadowChatPayload struct {
	Model    string                `json:"model"`
	Messages []schemas.ChatMessage `json:"messages,omitempty"`
	Stream   bool                  `json:"stream"`
	*schemas.ChatParameters
}

type shadowResponsesPayload struct {
	Model  string                     `json:"model"`
	Input  []schemas.ResponsesMessage `json:"input,omitempty"`
	Stream bool                       `json:"stream"`
	*schemas.ResponsesParameters
}

func isShadowEligibleRequest(req *schemas.BifrostRequest) bool {
	if req == nil {
		return false
	}
	switch req.RequestType {
	case schemas.ChatCompletionRequest:
		return req.ChatRequest != nil
	case schemas.ResponsesRequest:
		return req.ResponsesRequest != nil
	default:
		return false
	}
}

func marshalShadowRequest(req *schemas.BifrostRequest, overrideModel string) ([]byte, error) {
	if req == nil {
		return nil, nil
	}
	switch req.RequestType {
	case schemas.ChatCompletionRequest:
		return marshalShadowChat(req.ChatRequest, overrideModel)
	case schemas.ResponsesRequest:
		return marshalShadowResponses(req.ResponsesRequest, overrideModel)
	default:
		return nil, nil
	}
}

func marshalShadowChat(cr *schemas.BifrostChatRequest, overrideModel string) ([]byte, error) {
	if cr == nil {
		return nil, nil
	}
	model := cr.Model
	if overrideModel != "" {
		model = overrideModel
	}
	var params *schemas.ChatParameters
	if cr.Params != nil {
		cp := *cr.Params
		cp.StreamOptions = nil
		params = &cp
	}
	return encodeShadowJSON(shadowChatPayload{
		Model:          model,
		Messages:       cr.Input,
		Stream:         false,
		ChatParameters: params,
	})
}

func marshalShadowResponses(rr *schemas.BifrostResponsesRequest, overrideModel string) ([]byte, error) {
	if rr == nil {
		return nil, nil
	}
	model := rr.Model
	if overrideModel != "" {
		model = overrideModel
	}
	var params *schemas.ResponsesParameters
	if rr.Params != nil {
		cp := *rr.Params
		cp.StreamOptions = nil
		params = &cp
	}
	return encodeShadowJSON(shadowResponsesPayload{
		Model:               model,
		Input:               rr.Input,
		Stream:              false,
		ResponsesParameters: params,
	})
}

func encodeShadowJSON(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

func (d *shadowDispatcher) DispatchRequest(target *shadowTarget, req *schemas.BifrostRequest) {
	if target == nil || !isShadowEligibleRequest(req) {
		return
	}
	if target.sampleRate <= 0 {
		return
	}
	if target.sampleRate < 1 && rand.Float64() >= target.sampleRate { //nolint:gosec // shadow sampling does not require cryptographic randomness
		return
	}

	select {
	case target.sem <- struct{}{}:
	default:
		d.recordDropped()
		return
	}

	// Marshal synchronously before PostLLMHook returns so the background worker
	// owns an independent payload and cannot race with Bifrost reusing req.
	body, err := marshalShadowRequest(req, target.model)
	if err != nil || len(body) == 0 {
		<-target.sem
		if err != nil {
			d.errors.Add(1)
		}
		return
	}

	d.mu.Lock()
	defer d.mu.Unlock()
	if d.ctx.Err() != nil {
		<-target.sem
		d.recordDropped()
		return
	}
	d.wg.Go(func() {
		defer func() { <-target.sem }()
		d.send(target, body)
	})
}

func (d *shadowDispatcher) send(target *shadowTarget, body []byte) {
	ctx, cancel := context.WithTimeout(d.ctx, target.timeout)
	defer cancel()

	d.senderMu.RLock()
	sender := d.sender
	d.senderMu.RUnlock()

	err := sender.Send(ctx, ShadowRequest{
		TargetURL: target.url,
		Headers:   maps.Clone(target.headers),
		Body:      body,
	})
	if err != nil {
		if d.ctx.Err() == nil {
			d.errors.Add(1)
			d.log.Debug("routing: shadow request failed", "error", err)
		}
		return
	}
	d.sent.Add(1)
}

func (d *shadowDispatcher) Close() {
	d.mu.Lock()
	d.cancel()
	d.mu.Unlock()
	d.wg.Wait()
}
