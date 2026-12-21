package usage

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/ahmedabdou14/o2router/internal/egress"
	"github.com/ahmedabdou14/o2router/plugins/usage/queue"
)

const maxSinkAnswerBytes = 64 << 10

// LabelFields distinguishes the default CloudEvents label set (nil) from
// an explicit empty allowlist, including when a configuration is serialized.
type LabelFields []string

func (f LabelFields) IsZero() bool { return f == nil }

// CloudEventsSinkConfig configures an HTTP CloudEvents 1.0 sink (OpenMeter / Kong compatible).
type CloudEventsSinkConfig struct {
	Fields      LabelFields       `json:"fields,omitzero" yaml:"fields,omitempty"`
	URL         string            `json:"url" yaml:"url"`
	Token       string            `json:"token,omitempty" yaml:"token,omitempty"`
	SingleEvent bool              `json:"single_event,omitempty" yaml:"single_event,omitempty"`
	AllowHTTP   bool              `json:"allow_http,omitempty" yaml:"allow_http,omitempty"`
	Headers     map[string]string `json:"headers,omitempty" yaml:"headers,omitempty"`
}

type cloudEventsSink struct {
	fields      map[string]bool
	client      *http.Client
	url         string
	token       string
	single      bool
	contentType string
	headers     map[string]string
}

// NewCloudEventsSink validates cfg and builds a CloudEvents 1.0 HTTP Sink.
func NewCloudEventsSink(cfg CloudEventsSinkConfig, client *http.Client) (Sink, error) {
	fields, err := cloudEventFields(cfg.Fields)
	if err != nil {
		return nil, err
	}
	if err := validateHTTPURL("cloudevents", cfg.URL, cfg.Token, cfg.AllowHTTP); err != nil {
		return nil, err
	}
	if client == nil {
		var err error
		client, err = egress.NewClient(egress.ApplyOperator(egress.Options{}, 15*time.Second))
		if err != nil {
			return nil, err
		}
	}
	ct := CloudEventBatchMediaType
	if cfg.SingleEvent {
		ct = CloudEventMediaType
	}
	return &cloudEventsSink{
		fields:      fields,
		client:      client,
		url:         cfg.URL,
		token:       cfg.Token,
		single:      cfg.SingleEvent,
		contentType: ct,
		headers:     maps.Clone(cfg.Headers),
	}, nil
}

func (s *cloudEventsSink) Send(ctx context.Context, events []Event) (map[string]string, error) {
	if len(events) == 0 {
		return nil, nil
	}
	var payload any
	if s.single {
		if len(events) > 1 {
			return nil, fmt.Errorf("%w: %w: cloudevents single_event sink accepts 1 event, got %d", queue.ErrBatchRefused, ErrBatchRefused, len(events))
		}
		payload = s.cloudEvent(events[0])
	} else {
		batch := make([]CloudEvent, len(events))
		for i, e := range events {
			batch[i] = s.cloudEvent(e)
		}
		payload = batch
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("cloudevents: marshal: %w", err)
	}
	return postUsageHTTP(ctx, s.client, "cloudevents", s.url, s.contentType, s.token, s.headers, idempotencyKey(events), body)
}

func (s *cloudEventsSink) singleEvent() bool { return s.single }

func cloudEventFields(names []string) (map[string]bool, error) {
	// Preserve existing receivers when fields is absent. New caller-supplied
	// labels are opt-in. An explicit empty list suppresses every label.
	if names == nil {
		names = []string{"request_id", "virtual_key_id", "team_id", "customer_id", "user_id", "call_site_id"}
	}
	fields := make(map[string]bool, len(names))
	for _, name := range names {
		switch name {
		case "request_id", "virtual_key_id", "team_id", "customer_id", "user_id", "call_site_id", "session_id", "tags", "mcp_tool_call", "served_key", "execution_id":
			fields[name] = true
		default:
			return nil, fmt.Errorf("usage: unknown cloudevents label field %q", name)
		}
	}
	return fields, nil
}

func (s *cloudEventsSink) cloudEvent(e Event) CloudEvent {
	for field, dst := range map[string]*string{
		"served_key": &e.ServedKey, "execution_id": &e.ExecutionID,
		"request_id": &e.RequestID, "virtual_key_id": &e.VirtualKeyID, "team_id": &e.TeamID, "customer_id": &e.CustomerID,
		"user_id": &e.UserID, "call_site_id": &e.CallSiteID, "mcp_tool_call": &e.MCPToolCall, "session_id": &e.SessionID,
	} {
		if !s.fields[field] {
			*dst = ""
		}
	}
	if !s.fields["tags"] {
		e.Tags = nil
	}
	// Compute subject after masking or it would re-expose a removed ID.
	return NewCloudEvent(e)
}

func (s *cloudEventsSink) Close() error { return nil }

// WebhookSinkConfig configures a generic JSON HTTP webhook sink.
type WebhookSinkConfig struct {
	URL       string            `json:"url" yaml:"url"`
	Token     string            `json:"token,omitempty" yaml:"token,omitempty"`
	AllowHTTP bool              `json:"allow_http,omitempty" yaml:"allow_http,omitempty"`
	Headers   map[string]string `json:"headers,omitempty" yaml:"headers,omitempty"`
}

type webhookSink struct {
	client  *http.Client
	url     string
	token   string
	headers map[string]string
}

// NewWebhookSink validates cfg and builds a generic JSON HTTP Webhook Sink.
func NewWebhookSink(cfg WebhookSinkConfig, client *http.Client) (Sink, error) {
	if err := validateHTTPURL("webhook", cfg.URL, cfg.Token, cfg.AllowHTTP); err != nil {
		return nil, err
	}
	if client == nil {
		var err error
		client, err = egress.NewClient(egress.ApplyOperator(egress.Options{}, 15*time.Second))
		if err != nil {
			return nil, err
		}
	}
	return &webhookSink{
		client:  client,
		url:     cfg.URL,
		token:   cfg.Token,
		headers: maps.Clone(cfg.Headers),
	}, nil
}

func (s *webhookSink) Send(ctx context.Context, events []Event) (map[string]string, error) {
	if len(events) == 0 {
		return nil, nil
	}
	body, err := json.Marshal(map[string]any{"events": events})
	if err != nil {
		return nil, fmt.Errorf("webhook: marshal: %w", err)
	}
	return postUsageHTTP(ctx, s.client, "webhook", s.url, "application/json", s.token, s.headers, idempotencyKey(events), body)
}

func (s *webhookSink) Close() error { return nil }

// JSONLSink writes one JSON object per line to an io.Writer (such as os.Stdout or a file).
type JSONLSink struct {
	mu     sync.Mutex
	w      io.Writer
	closer io.Closer
}

// NewJSONLSink creates a JSONL sink writing to w. If w is nil, os.Stdout is used.
func NewJSONLSink(w io.Writer) *JSONLSink {
	if w == nil {
		w = os.Stdout
	}
	return &JSONLSink{w: w}
}

// NewJSONLFileSink opens or creates a file at path (mode 0600) in append mode.
func NewJSONLFileSink(path string) (*JSONLSink, error) {
	clean := filepath.Clean(path)
	if err := os.MkdirAll(filepath.Dir(clean), 0o750); err != nil {
		return nil, fmt.Errorf("jsonl: create directory: %w", err)
	}
	f, err := os.OpenFile(clean, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return nil, fmt.Errorf("jsonl: open %s: %w", clean, err)
	}
	return &JSONLSink{w: f, closer: f}, nil
}

func (s *JSONLSink) Send(_ context.Context, events []Event) (map[string]string, error) {
	if len(events) == 0 {
		return nil, nil
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	for _, e := range events {
		if err := enc.Encode(e); err != nil {
			return nil, fmt.Errorf("jsonl: encode event: %w", err)
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.w.Write(buf.Bytes()); err != nil {
		return nil, fmt.Errorf("jsonl: write: %w", err)
	}
	return nil, nil
}

func (s *JSONLSink) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closer != nil {
		err := s.closer.Close()
		s.closer = nil
		return err
	}
	return nil
}

// idempotencyKey names a batch by every event in it, so a retry of the same
// batch repeats the key and a different batch never shares it.
func idempotencyKey(events []Event) string {
	if len(events) == 1 {
		return events[0].ID
	}
	h := sha256.New()
	for _, e := range events {
		_, _ = h.Write(append([]byte(e.ID), 0))
	}
	return hex.EncodeToString(h.Sum(nil))
}

func postUsageHTTP(ctx context.Context, client *http.Client, kind, targetURL, contentType, token string, extraHeaders map[string]string, idempKey string, body []byte) (map[string]string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, targetURL, bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("%s: build request failed", kind)
	}
	req.Header.Set("Content-Type", contentType)
	req.Header.Set("Idempotency-Key", idempKey)
	for k, v := range extraHeaders {
		req.Header.Set(k, v)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := client.Do(req)
	if err != nil {
		if ue, ok := errors.AsType[*url.Error](err); ok {
			err = ue.Err
		}
		return nil, fmt.Errorf("%s: post failed: %w", kind, err)
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxSinkAnswerBytes))

	switch code := resp.StatusCode; {
	case code >= 200 && code < 300:
		return nil, nil
	case code == http.StatusBadRequest, code == http.StatusRequestEntityTooLarge, code == http.StatusUnprocessableEntity:
		return nil, fmt.Errorf("%s: receiver answered %d: %w", kind, code, ErrBatchRefused)
	default:
		return nil, fmt.Errorf("%s: receiver answered %d", kind, code)
	}
}

func validateHTTPURL(kind, rawURL, token string, allowHTTP bool) error {
	if err := egress.CheckEndpointURL(rawURL, allowHTTP); err != nil {
		return fmt.Errorf("%s: %w", kind, err)
	}
	if strings.ContainsFunc(token, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) {
		return fmt.Errorf("%s: token must not contain whitespace or control characters", kind)
	}
	return nil
}
