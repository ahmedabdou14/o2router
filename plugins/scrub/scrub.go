// Package scrub provides an outermost Bifrost plugin that scrubs internal Go
// network and host error text from upstream errors while preserving clean HTTP
// status and error types, and strips internal x-bifrost-* response headers
// (keeping x-bifrost-request-id by default).
package scrub

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net"
	"net/url"
	"strings"
	"sync/atomic"

	"github.com/maximhq/bifrost/core/schemas"
	"go.opentelemetry.io/otel/metric"

	"github.com/ahmedabdou14/o2router/internal/identity"
	"github.com/ahmedabdou14/o2router/plugin"
)

// PluginName is the Bifrost plugin name for scrub.
const PluginName = "o2router.scrub"

const defaultFailureMessage = "The gateway could not complete this request."

// Config configures the scrub plugin.
type Config struct {
	Enabled              bool     `json:"enabled,omitempty" yaml:"enabled,omitempty"`
	ScrubErrors          *bool    `json:"scrub_errors,omitempty" yaml:"scrub_errors,omitempty"`
	FailureMessage       string   `json:"failure_message,omitempty" yaml:"failure_message,omitempty"`
	StripResponseHeaders *bool    `json:"strip_response_headers,omitempty" yaml:"strip_response_headers,omitempty"`
	StripPrefixes        []string `json:"strip_prefixes,omitempty" yaml:"strip_prefixes,omitempty"`
	PreserveHeaders      []string `json:"preserve_headers,omitempty" yaml:"preserve_headers,omitempty"`
}

// Option configures a scrub Plugin.
type Option func(*Plugin)

// WithMeter records scrubbed errors and stripped response headers on m.
func WithMeter(m metric.Meter) Option {
	return func(p *Plugin) {
		if m == nil {
			return
		}
		p.errCounter, _ = m.Int64Counter("o2router.scrub.errors", metric.WithUnit("{error}"))
		p.hdrCounter, _ = m.Int64Counter("o2router.scrub.headers_stripped", metric.WithUnit("{header}"))
	}
}

// Plugin implements outermost error scrubbing and internal response header stripping.
type Plugin struct {
	scrubErrors    bool
	failureMessage string
	stripHeaders   bool
	stripPrefixes  []string
	preserve       map[string]struct{}
	log            *slog.Logger

	scrubbedTotal atomic.Int64
	strippedTotal atomic.Int64
	errCounter    metric.Int64Counter
	hdrCounter    metric.Int64Counter
}

var (
	_ schemas.LLMPlugin           = (*Plugin)(nil)
	_ schemas.HTTPTransportPlugin = (*Plugin)(nil)
)

// fixedMessages are Bifrost-owned error sentences safe to log without leaking upstream payloads.
var fixedMessages = map[string]bool{
	schemas.ErrProviderDoRequest:          true,
	schemas.ErrProviderNetworkError:       true,
	schemas.ErrProviderRequestTimedOut:    true,
	schemas.ErrProviderResponseDecode:     true,
	schemas.ErrProviderResponseUnmarshal:  true,
	schemas.ErrProviderResponseHTML:       true,
	schemas.ErrProviderResponseDecompress: true,
	schemas.ErrRequestBodyConversion:      true,
	schemas.ErrProviderRequestMarshal:     true,
	schemas.ErrProviderStreamTruncated:    true,
}

// New constructs a scrub Plugin from cfg.
func New(cfg Config, log *slog.Logger, opts ...Option) *Plugin {
	if log == nil {
		log = slog.Default()
	}
	scrubErr := true
	if cfg.ScrubErrors != nil {
		scrubErr = *cfg.ScrubErrors
	}
	stripHdr := true
	if cfg.StripResponseHeaders != nil {
		stripHdr = *cfg.StripResponseHeaders
	}
	msg := cfg.FailureMessage
	if strings.TrimSpace(msg) == "" {
		msg = defaultFailureMessage
	}
	prefixes := cfg.StripPrefixes
	if len(prefixes) == 0 {
		prefixes = []string{"x-bifrost-"}
	}
	lowerPrefixes := make([]string, 0, len(prefixes))
	for _, p := range prefixes {
		if lp := strings.ToLower(strings.TrimSpace(p)); lp != "" {
			lowerPrefixes = append(lowerPrefixes, lp)
		}
	}
	preserveList := cfg.PreserveHeaders
	if len(preserveList) == 0 {
		preserveList = []string{"x-bifrost-request-id"}
	}
	preserve := make(map[string]struct{}, len(preserveList))
	for _, h := range preserveList {
		if lh := strings.ToLower(strings.TrimSpace(h)); lh != "" {
			preserve[lh] = struct{}{}
		}
	}
	p := &Plugin{
		scrubErrors:    scrubErr,
		failureMessage: msg,
		stripHeaders:   stripHdr,
		stripPrefixes:  lowerPrefixes,
		preserve:       preserve,
		log:            log,
	}
	for _, fn := range opts {
		if fn != nil {
			fn(p)
		}
	}
	return p
}

// Factory returns the plugin.Factory that wires scrub at earliest PreBuiltin placement
// so PostLLMHook executes outermost in the Bifrost onion.
func Factory() plugin.Factory {
	return plugin.Factory{
		Name:      "scrub",
		Placement: schemas.PluginPlacementPreBuiltin,
		Order:     math.MinInt,
		New: func(_ context.Context, raw any, deps plugin.Deps) (schemas.BasePlugin, error) {
			var cfg Config
			if err := deps.DecodeSection(raw, &cfg); err != nil {
				return nil, fmt.Errorf("scrub config: %w", err)
			}
			p := New(cfg, deps.Logger, WithMeter(deps.Meter))
			deps.Status.Register("scrub", func() any { return p.Status() })
			return p, nil
		},
	}
}

func (p *Plugin) GetName() string { return PluginName }
func (p *Plugin) Cleanup() error  { return nil }

// Status returns a secret-free runtime summary for /api/o2router/status.
func (p *Plugin) Status() map[string]any {
	return map[string]any{
		"enabled":                true,
		"scrub_errors":           p.scrubErrors,
		"strip_response_headers": p.stripHeaders,
		"scrubbed_errors_total":  p.scrubbedTotal.Load(),
		"stripped_headers_total": p.strippedTotal.Load(),
	}
}

func (p *Plugin) PreRequestHook(_ *schemas.BifrostContext, _ *schemas.BifrostRequest) error {
	return nil
}

func (p *Plugin) PreLLMHook(_ *schemas.BifrostContext, req *schemas.BifrostRequest) (*schemas.BifrostRequest, *schemas.LLMPluginShortCircuit, error) {
	return req, nil, nil
}

// PostLLMHook strips internal Go error details (such as dial addresses and hostnames)
// from upstream failures while preserving clean HTTP status codes and error types.
func (p *Plugin) PostLLMHook(ctx *schemas.BifrostContext, resp *schemas.BifrostResponse, bifrostErr *schemas.BifrostError) (*schemas.BifrostResponse, *schemas.BifrostError, error) {
	if !p.scrubErrors || bifrostErr == nil || bifrostErr.Error == nil || bifrostErr.Error.Error == nil {
		return resp, bifrostErr, nil
	}
	if !isClientCancelled(bifrostErr) {
		attrs := []any{
			"request_id", identity.FromContext(ctx).RequestID,
			"status", bifrostErr.EffectiveHTTPStatus(),
		}
		if fixedMessages[bifrostErr.Error.Message] {
			attrs = append(attrs, "message", bifrostErr.Error.Message)
		}
		goErr := bifrostErr.Error.Error
		// A *url.Error's text includes the request URL, which can carry
		// credentials such as Vertex's ?key= API keys.
		if ue, ok := errors.AsType[*url.Error](goErr); ok {
			attrs = append(attrs, "op", ue.Op)
			for ok {
				goErr = ue.Err
				ue, ok = errors.AsType[*url.Error](goErr)
			}
		}
		if netErr, ok := errors.AsType[net.Error](goErr); ok {
			attrs = append(attrs, "network_error", netErr.Error())
		} else {
			attrs = append(attrs, "error_type", fmt.Sprintf("%T", goErr))
		}
		p.log.Warn("scrubbed internal gateway error from response", attrs...)
	}

	p.scrubbedTotal.Add(1)
	if p.errCounter != nil {
		p.errCounter.Add(context.Background(), 1)
	}
	// Copy before mutating because Bifrost may retain the original error for traces/logs.
	scrubbed := *bifrostErr
	field := *bifrostErr.Error
	field.Message = p.failureMessage
	field.Error = nil
	scrubbed.Error = &field
	return resp, &scrubbed, nil
}

func (p *Plugin) HTTPTransportPreAuthHook(_ *schemas.BifrostContext, _ *schemas.HTTPRequest) (*schemas.HTTPResponse, error) {
	return nil, nil
}

func (p *Plugin) HTTPTransportPreHook(_ *schemas.BifrostContext, _ *schemas.HTTPRequest) (*schemas.HTTPResponse, error) {
	return nil, nil
}

func (p *Plugin) HTTPTransportPostHook(_ *schemas.BifrostContext, _ *schemas.HTTPRequest, _ *schemas.HTTPResponse) error {
	return nil
}

func (p *Plugin) HTTPTransportStreamChunkHook(_ *schemas.BifrostContext, _ *schemas.HTTPRequest, chunk *schemas.BifrostStreamChunk) (*schemas.BifrostStreamChunk, error) {
	return chunk, nil
}

// HTTPTransportResponseHeadersHook strips configured internal response header prefixes
// while preserving allowlisted headers such as x-bifrost-request-id.
func (p *Plugin) HTTPTransportResponseHeadersHook(_ *schemas.BifrostContext, _ *schemas.HTTPRequest, resp *schemas.HTTPResponseMetadata) error {
	if !p.stripHeaders || resp == nil || len(resp.Headers) == 0 {
		return nil
	}
	var stripped int64
	for name := range resp.Headers {
		lower := strings.ToLower(name)
		if _, keep := p.preserve[lower]; keep {
			continue
		}
		if p.matchesStripPrefix(lower) {
			delete(resp.Headers, name)
			stripped++
		}
	}
	if stripped > 0 {
		p.strippedTotal.Add(stripped)
		if p.hdrCounter != nil {
			p.hdrCounter.Add(context.Background(), stripped)
		}
	}
	return nil
}

func (p *Plugin) matchesStripPrefix(lower string) bool {
	for _, prefix := range p.stripPrefixes {
		if strings.HasPrefix(lower, prefix) {
			return true
		}
	}
	return false
}

func isClientCancelled(err *schemas.BifrostError) bool {
	return err != nil && err.Error != nil && err.Error.Type != nil && *err.Error.Type == schemas.RequestCancelled
}
