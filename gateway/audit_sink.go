package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ahmedabdou14/o2router/internal/egress"
)

const (
	defaultAuditWebhookTimeout      = 5 * time.Second
	defaultAuditWebhookQueueSize    = 512
	defaultAuditWebhookDrainTimeout = 5 * time.Second
	defaultAuditSpoolMaxBytes       = 32 << 20
	maxAuditWebhookRespBytes        = 4 << 10
	auditSinkWriteTimeout           = 500 * time.Millisecond
	auditSpoolRetry                 = 200 * time.Millisecond
)

// ErrAuditQueueFull is returned by WebhookAuditSink.Write when its bounded
// async queue is full so admin writes never block on a slow SIEM receiver.
var ErrAuditQueueFull = errors.New("audit: webhook queue full")

// AuditSink receives every admin audit entry recorded by the gateway.
// Custom sinks (SIEM forwarders, databases, object storage) implement this
// two-method interface and attach via WithAuditSink.
type AuditSink interface {
	Write(ctx context.Context, entry AuditEntry) error
	Close() error
}

// AuditSinkFunc adapts a function to AuditSink with a no-op Close.
type AuditSinkFunc func(ctx context.Context, entry AuditEntry) error

func (f AuditSinkFunc) Write(ctx context.Context, entry AuditEntry) error { return f(ctx, entry) }
func (f AuditSinkFunc) Close() error                                      { return nil }

// AuditConfig configures built-in durable sinks for the gateway admin audit log.
type AuditConfig struct {
	// AuditReads also records authenticated GET and HEAD requests on the admin API.
	AuditReads bool `json:"audit_reads,omitempty" yaml:"audit_reads,omitempty"`
	// FilePath appends one JSON line per audit entry to a local 0600 file.
	FilePath string `json:"file_path,omitempty" yaml:"file_path,omitempty"`
	// WebhookURL forwards audit entries asynchronously via HTTP POST to a SIEM receiver.
	WebhookURL string `json:"webhook_url,omitempty" yaml:"webhook_url,omitempty"`
	// WebhookToken sets the optional Authorization: Bearer header for WebhookURL.
	WebhookToken string `json:"webhook_token,omitempty" yaml:"webhook_token,omitempty"`
	// AllowHTTP permits an http:// WebhookURL (for example local dev or in-cluster collectors).
	AllowHTTP bool `json:"allow_http,omitempty" yaml:"allow_http,omitempty"`
	// WebhookTimeout bounds each webhook HTTP request (default 5s).
	WebhookTimeout time.Duration `json:"webhook_timeout,omitempty" yaml:"webhook_timeout,omitempty"`
	// IncludeSnapshots retains Before and After JSON payloads in file/webhook sinks.
	// Off by default to keep SIEM records compact.
	IncludeSnapshots bool `json:"include_snapshots,omitempty" yaml:"include_snapshots,omitempty"`
	// WebhookSpoolPath is the SQLite file that holds webhook entries the memory
	// queue cannot accept or the receiver did not take. Empty uses a temp file
	// that does not survive a restart.
	WebhookSpoolPath string `json:"webhook_spool_path,omitempty" yaml:"webhook_spool_path,omitempty"`
}

// JSONLAuditSink appends AuditEntry records as compact JSON lines to a local file.
type JSONLAuditSink struct {
	mu   sync.Mutex
	file *os.File
}

// NewJSONLAuditSink opens or creates path (mode 0600, refusing symlinks) for
// append-only JSONL audit output.
func NewJSONLAuditSink(path string) (*JSONLAuditSink, error) {
	trimmed := strings.TrimSpace(path)
	if trimmed == "" {
		return nil, errors.New("audit: file_path must not be empty")
	}
	clean := filepath.Clean(trimmed)
	if fi, err := os.Lstat(clean); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("audit: file_path %q must not be a symlink", clean)
		}
		if fi.IsDir() {
			return nil, fmt.Errorf("audit: file_path %q is a directory", clean)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("audit: stat %s: %w", clean, err)
	}
	if err := os.MkdirAll(filepath.Dir(clean), 0o700); err != nil {
		return nil, fmt.Errorf("audit: create directory: %w", err)
	}
	f, err := os.OpenFile(clean, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return nil, fmt.Errorf("audit: open %s: %w", clean, err)
	}
	fi, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("audit: stat open file %s: %w", clean, err)
	}
	if !fi.Mode().IsRegular() {
		_ = f.Close()
		return nil, fmt.Errorf("audit: file_path %q must be a regular file", clean)
	}
	return &JSONLAuditSink{file: f}, nil
}

// Write encodes entry as one JSON line and appends it to the file.
func (s *JSONLAuditSink) Write(_ context.Context, entry AuditEntry) error {
	raw, err := json.Marshal(entry)
	if err != nil {
		return fmt.Errorf("audit jsonl: marshal: %w", err)
	}
	raw = append(raw, '\n')
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.file == nil {
		return errors.New("audit jsonl: sink closed")
	}
	if _, err := s.file.Write(raw); err != nil {
		return fmt.Errorf("audit jsonl: write: %w", err)
	}
	return nil
}

// Close closes the underlying file.
func (s *JSONLAuditSink) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.file == nil {
		return nil
	}
	err := s.file.Close()
	s.file = nil
	return err
}

// WebhookAuditConfig configures a WebhookAuditSink.
type WebhookAuditConfig struct {
	URL           string
	Token         string
	AllowHTTP     bool
	Timeout       time.Duration
	QueueSize     int
	SpoolPath     string
	SpoolMaxBytes int64
}

// WebhookAuditSink delivers audit entries asynchronously over HTTP POST from a
// bounded FIFO queue so SIEM receiver latency never stalls admin writes.
type WebhookAuditSink struct {
	url     string
	token   string
	timeout time.Duration
	client  *http.Client
	log     *slog.Logger
	onError func()
	spool   *auditSpool

	mu      sync.RWMutex
	closed  bool
	closing atomic.Bool
	ch      chan AuditEntry
	wake    chan struct{}
	done    chan struct{}
}

// NewWebhookAuditSink validates cfg and starts an async webhook delivery worker.
// When client is nil, an egress-hardened client with cfg.Timeout is built.
func NewWebhookAuditSink(cfg WebhookAuditConfig, client *http.Client, log *slog.Logger) (*WebhookAuditSink, error) {
	targetURL := strings.TrimSpace(cfg.URL)
	if err := egress.CheckEndpointURL(targetURL, cfg.AllowHTTP); err != nil {
		return nil, fmt.Errorf("audit: webhook_url: %w", err)
	}
	if cfg.Timeout < 0 {
		return nil, errors.New("audit: webhook_timeout must be non-negative")
	}
	timeout := cfg.Timeout
	if timeout == 0 {
		timeout = defaultAuditWebhookTimeout
	}
	qSize := cfg.QueueSize
	if qSize <= 0 {
		qSize = defaultAuditWebhookQueueSize
	}
	if log == nil {
		log = slog.Default()
	}
	if client == nil {
		var err error
		client, err = egress.NewClient(egress.ApplyOperator(egress.Options{}, timeout))
		if err != nil {
			return nil, fmt.Errorf("audit: webhook client: %w", err)
		}
	}
	spoolPath := strings.TrimSpace(cfg.SpoolPath)
	if spoolPath == "" {
		f, err := os.CreateTemp("", "o2router-audit-webhook-*.sqlite")
		if err != nil {
			return nil, fmt.Errorf("audit: webhook spool: %w", err)
		}
		spoolPath = f.Name()
		if err := f.Close(); err != nil {
			return nil, fmt.Errorf("audit: webhook spool: %w", err)
		}
		log.Warn("o2router: audit webhook spool is in the temp directory; set admin_api.audit.webhook_spool_path to keep entries across restarts", "path", spoolPath)
	}
	capBytes := cfg.SpoolMaxBytes
	if capBytes <= 0 {
		capBytes = defaultAuditSpoolMaxBytes
	}
	sp, err := openAuditSpool(spoolPath, capBytes)
	if err != nil {
		return nil, fmt.Errorf("audit: webhook spool: %w", err)
	}
	s := &WebhookAuditSink{
		url:     targetURL,
		token:   strings.TrimSpace(cfg.Token),
		timeout: timeout,
		client:  client,
		log:     log,
		spool:   sp,
		ch:      make(chan AuditEntry, qSize),
		wake:    make(chan struct{}, 1),
		done:    make(chan struct{}),
	}
	go s.run()
	return s, nil
}

// Write enqueues entry without blocking. When the memory queue is full the
// entry is appended to the SQLite spool. ErrAuditQueueFull means the spool
// could not take it either, or the sink is closed.
func (s *WebhookAuditSink) Write(ctx context.Context, entry AuditEntry) error {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.closed {
		return ErrAuditQueueFull
	}
	select {
	case s.ch <- entry:
		return nil
	default:
		return s.spill(ctx, entry)
	}
}

func (s *WebhookAuditSink) spill(ctx context.Context, entry AuditEntry) error {
	raw, err := json.Marshal(entry)
	if err != nil {
		return fmt.Errorf("audit webhook: marshal: %w", err)
	}
	if ctx == nil {
		ctx = context.Background()
	}
	wctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), auditSinkWriteTimeout)
	defer cancel()
	err = s.spool.append(wctx, raw)
	if errors.Is(err, errAuditSpoolFull) {
		return ErrAuditQueueFull
	}
	if err != nil {
		return fmt.Errorf("audit webhook: spool: %w", err)
	}
	select {
	case s.wake <- struct{}{}:
	default:
	}
	return nil
}

// Close stops accepting new entries and waits for queued deliveries up to a
// bounded drain window.
func (s *WebhookAuditSink) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	s.closing.Store(true)
	close(s.ch)
	s.mu.Unlock()
	<-s.done
	err := s.spool.Close()
	return err
}

func (s *WebhookAuditSink) run() {
	defer close(s.done)
	tick := time.NewTicker(auditSpoolRetry)
	defer tick.Stop()
	for {
		select {
		case entry, ok := <-s.ch:
			if !ok {
				s.drainSpool()
				return
			}
			s.deliverOrSpill(entry, s.timeout)
		case <-tick.C:
			s.deliverOneSpool(s.timeout)
		case <-s.wake:
			s.deliverOneSpool(s.timeout)
		}
	}
}

func (s *WebhookAuditSink) deliverOrSpill(entry AuditEntry, timeout time.Duration) {
	if err := s.deliver(entry, timeout); err != nil {
		if spillErr := s.spill(context.Background(), entry); spillErr != nil {
			s.noteFailure(entry, spillErr)
			return
		}
		s.noteFailure(entry, err)
	}
}

func (s *WebhookAuditSink) drainSpool() {
	deadline := time.Now().Add(defaultAuditWebhookDrainTimeout)
	for time.Now().Before(deadline) {
		if !s.deliverOneSpool(min(s.timeout, time.Until(deadline))) {
			return
		}
	}
}

// deliverOneSpool posts the oldest spooled entry. It reports whether a row
// was delivered and removed.
func (s *WebhookAuditSink) deliverOneSpool(timeout time.Duration) bool {
	if timeout <= 0 || s.spool == nil {
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	rowID, raw, ok, err := s.spool.next(ctx)
	if err != nil || !ok {
		return false
	}
	var entry AuditEntry
	if err := json.Unmarshal(raw, &entry); err != nil {
		_ = s.spool.remove(context.Background(), rowID)
		s.log.Warn("o2router: audit webhook spool row dropped", "error", err)
		return true
	}
	if err := s.deliver(entry, timeout); err != nil {
		s.noteFailure(entry, err)
		return false
	}
	if err := s.spool.remove(context.Background(), rowID); err != nil {
		s.log.Warn("o2router: audit webhook spool remove failed", "audit_id", entry.ID, "error", err)
	}
	return true
}

func (s *WebhookAuditSink) noteFailure(entry AuditEntry, err error) {
	if s.onError != nil {
		s.onError()
	}
	s.log.Warn("o2router: audit webhook delivery failed", "audit_id", entry.ID, "error", err)
}

func (s *WebhookAuditSink) deliver(entry AuditEntry, timeout time.Duration) error {
	payload, err := json.Marshal(entry)
	if err != nil {
		return fmt.Errorf("marshal: %w", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.url, bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if s.token != "" {
		req.Header.Set("Authorization", "Bearer "+s.token)
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxAuditWebhookRespBytes))
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return fmt.Errorf("status %d", resp.StatusCode)
	}
	return nil
}

func validateAuditConfig(cfg *AuditConfig) error {
	if cfg == nil {
		return nil
	}
	if cfg.WebhookTimeout < 0 {
		return errors.New("o2router: admin_api.audit.webhook_timeout must be non-negative")
	}
	if strings.TrimSpace(cfg.WebhookURL) != "" {
		if err := egress.CheckEndpointURL(strings.TrimSpace(cfg.WebhookURL), cfg.AllowHTTP); err != nil {
			return fmt.Errorf("o2router: admin_api.audit.webhook_url: %w", err)
		}
	}
	return nil
}
