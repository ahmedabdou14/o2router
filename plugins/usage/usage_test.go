package usage_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/maximhq/bifrost/core/schemas"
	"go.opentelemetry.io/otel/attribute"

	"github.com/ahmedabdou14/o2router/gateway"
	"github.com/ahmedabdou14/o2router/internal/metrictest"
	"github.com/ahmedabdou14/o2router/plugins/usage"
	"github.com/ahmedabdou14/o2router/plugins/usage/queue"
	"github.com/ahmedabdou14/o2router/testkit"
)

func TestUsagePlugin_JSONLAndWebhookSinks(t *testing.T) {
	t.Parallel()
	var buf bytes.Buffer
	jsonlSink := usage.NewJSONLSink(&buf)

	var webhookHits atomic.Int32
	whSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Idempotency-Key") == "" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		webhookHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer whSrv.Close()

	whSink, err := usage.NewWebhookSink(usage.WebhookSinkConfig{
		URL:       whSrv.URL,
		AllowHTTP: true,
	}, whSrv.Client())
	if err != nil {
		t.Fatalf("NewWebhookSink: %v", err)
	}

	up, err := usage.NewWithSinks(context.Background(), usage.Config{
		FlushEvery:   30 * time.Millisecond,
		DrainTimeout: time.Second,
	}, []usage.NamedSink{
		{Name: "stdout-jsonl", Sink: jsonlSink},
		{Name: "webhook", Sink: whSink, SpoolPath: filepath.Join(t.TempDir(), "wh.db")},
	}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatalf("NewWithSinks: %v", err)
	}

	h := testkit.Start(t, nil, gateway.WithPlugin(up, schemas.PluginPlacementPostBuiltin, math.MaxInt))
	body := []byte(`{"model":"openai/gpt-4o-mini","messages":[{"role":"user","content":"ping"}]}`)
	resp := h.Do("POST", "/v1/chat/completions", map[string]string{"Content-Type": "application/json"}, body)
	if resp.StatusCode() != 200 {
		t.Fatalf("expected 200, got %d", resp.StatusCode())
	}

	if n, err := up.EndRequests(context.Background()); err != nil || n != 0 {
		t.Fatalf("EndRequests on idle gateway: n=%d err=%v", n, err)
	}
	if err := h.Gateway.Close(); err != nil {
		t.Fatalf("Gateway.Close: %v", err)
	}

	if webhookHits.Load() < 1 {
		t.Fatal("expected webhook sink to receive at least 1 delivery")
	}
	var ev usage.Event
	if err := json.Unmarshal(bytes.TrimSpace(buf.Bytes()), &ev); err != nil {
		t.Fatalf("invalid JSONL output %q: %v", buf.String(), err)
	}
	if ev.Model != "gpt-4o-mini" || ev.Outcome != usage.OutcomeSuccess {
		t.Fatalf("unexpected JSONL event: %+v", ev)
	}
}

type captureSink struct {
	mu     sync.Mutex
	events []usage.Event
}

func (s *captureSink) Send(_ context.Context, events []usage.Event) (map[string]string, error) {
	s.mu.Lock()
	s.events = append(s.events, events...)
	s.mu.Unlock()
	return nil, nil
}

func (s *captureSink) Close() error { return nil }

func (s *captureSink) snapshot() []usage.Event {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]usage.Event(nil), s.events...)
}

type failingCloseSink struct {
	captureSink
	closes atomic.Int32
}

func (s *failingCloseSink) Close() error {
	s.closes.Add(1)
	return io.ErrClosedPipe
}

func TestCleanupClosesSinkOnce(t *testing.T) {
	t.Parallel()
	sink := &failingCloseSink{}
	p, err := usage.NewWithSinks(t.Context(), usage.Config{}, []usage.NamedSink{{Name: "test", Sink: sink}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for range 2 {
		wg.Go(func() {
			if err := p.Cleanup(); !errors.Is(err, io.ErrClosedPipe) {
				t.Errorf("Cleanup() = %v, want sink close error", err)
			}
		})
	}
	wg.Wait()
	if got := sink.closes.Load(); got != 1 {
		t.Fatalf("sink closed %d times, want 1", got)
	}
}

func newUsageStreamReq(model string) *schemas.BifrostRequest {
	return &schemas.BifrostRequest{
		RequestType: schemas.ChatCompletionStreamRequest,
		ChatRequest: &schemas.BifrostChatRequest{
			Provider: schemas.OpenAI,
			Model:    model,
		},
	}
}

func newChatOutputChunk(content string) *schemas.BifrostResponse {
	return &schemas.BifrostResponse{
		ChatResponse: &schemas.BifrostChatResponse{
			Choices: []schemas.BifrostResponseChoice{
				{
					ChatStreamResponseChoice: &schemas.ChatStreamResponseChoice{
						Delta: &schemas.ChatStreamResponseChoiceDelta{
							Content: new(content),
						},
					},
				},
			},
		},
	}
}

func waitSettled(t *testing.T, p *usage.Plugin, want int64) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if p.Status()["settled_total"] == want && p.Status()["open_requests"] == 0 {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for settled_total=%d open_requests=0, got status=%+v", want, p.Status())
}

func waitQueueCounts(t *testing.T, p *usage.Plugin, waiting, delivered int64) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		qs, ok := p.Status()["queues"].([]queue.Snapshot)
		if !ok || len(qs) != 1 {
			t.Fatalf("unexpected queues snapshot: %+v", qs)
		}
		if qs[0].SpoolWaiting == waiting && qs[0].DeliveredTotal == delivered {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("waiting for %d spooled and %d acknowledged events, got %+v", waiting, delivered, qs[0])
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// cancelStream does what Bifrost does when a streaming client disconnects:
// it cancels the request context, then runs PostLLMHook with the cancellation.
func cancelStream(t *testing.T, p *usage.Plugin, bc *schemas.BifrostContext) {
	t.Helper()
	bc.Cancel()
	bc.SetValue(schemas.BifrostContextKeyStreamEndIndicator, true)
	_, _, _ = p.PostLLMHook(bc, nil, &schemas.BifrostError{Error: &schemas.ErrorField{
		Type: new(schemas.RequestCancelled), Message: "request cancelled by caller",
	}})
	waitSettled(t, p, 1)
}

func TestUsagePlugin_MidStreamAbandonmentSettlesOnce(t *testing.T) {
	t.Parallel()
	discard := slog.New(slog.NewTextHandler(io.Discard, nil))

	t.Run("root_cancel_after_output_emits_partial_once", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			p, sink := newCapturePlugin(t)

			bc := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
			hreq := &schemas.HTTPRequest{Headers: map[string]string{"x-bf-vk": "vk-u1"}}
			_, _ = p.HTTPTransportPreHook(bc, hreq)
			if _, sc, err := p.PreLLMHook(bc, newUsageStreamReq("gpt-4o-mini")); err != nil || sc != nil {
				t.Fatalf("PreLLMHook: sc=%+v err=%v", sc, err)
			}

			// Deliver first output chunk (committed=true, state=stateStreaming, attemptActive=false).
			chunkResp := newChatOutputChunk("hello")
			if _, _, err := p.PostLLMHook(bc, chunkResp, nil); err != nil {
				t.Fatalf("chunk 1 PostLLMHook: %v", err)
			}

			// Cancel root mid-stream.
			bc.Cancel()
			waitSettled(t, p, 1)

			// Subsequent transport and stream-end hooks must not double-emit.
			_ = p.HTTPTransportPostHook(bc, hreq, nil)
			bc.SetValue(schemas.BifrostContextKeyStreamEndIndicator, true)
			_, _, _ = p.PostLLMHook(bc, chunkResp, nil)

			if err := p.Cleanup(); err != nil {
				t.Fatalf("Cleanup: %v", err)
			}
			events := sink.snapshot()
			if len(events) != 1 {
				t.Fatalf("expected exactly 1 usage event, got %d: %+v", len(events), events)
			}
			if events[0].Outcome != usage.OutcomePartial {
				t.Fatalf("expected outcome %q after mid-stream cancel, got %q", usage.OutcomePartial, events[0].Outcome)
			}
		})
	})

	t.Run("root_cancel_before_output_emits_cancelled_once", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			p, sink := newCapturePlugin(t)

			bc := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
			hreq := &schemas.HTTPRequest{Headers: map[string]string{"x-bf-vk": "vk-u2"}}
			_, _ = p.HTTPTransportPreHook(bc, hreq)
			if _, sc, err := p.PreLLMHook(bc, newUsageStreamReq("gpt-4o-mini")); err != nil || sc != nil {
				t.Fatalf("PreLLMHook: sc=%+v err=%v", sc, err)
			}

			// Cancel root before any chunk arrives.
			bc.Cancel()
			waitSettled(t, p, 1)

			if err := p.Cleanup(); err != nil {
				t.Fatalf("Cleanup: %v", err)
			}
			events := sink.snapshot()
			if len(events) != 1 {
				t.Fatalf("expected exactly 1 usage event, got %d: %+v", len(events), events)
			}
			if events[0].Outcome != usage.OutcomeCancelled {
				t.Fatalf("expected outcome %q before output, got %q", usage.OutcomeCancelled, events[0].Outcome)
			}
		})
	})

	t.Run("transport_post_hook_backstop_after_output_emits_failed_once", func(t *testing.T) {
		t.Parallel()
		sink := &captureSink{}
		p, err := usage.NewWithSinks(context.Background(), usage.Config{
			FlushEvery:   10 * time.Millisecond,
			DrainTimeout: time.Second,
		}, []usage.NamedSink{{Name: "capture", Sink: sink}}, discard)
		if err != nil {
			t.Fatalf("NewWithSinks: %v", err)
		}

		bc := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
		hreq := &schemas.HTTPRequest{Headers: map[string]string{"x-bf-vk": "vk-u3"}}
		_, _ = p.HTTPTransportPreHook(bc, hreq)
		if _, sc, err := p.PreLLMHook(bc, newUsageStreamReq("gpt-4o-mini")); err != nil || sc != nil {
			t.Fatalf("PreLLMHook: sc=%+v err=%v", sc, err)
		}
		chunkResp := newChatOutputChunk("hello")
		_, _, _ = p.PostLLMHook(bc, chunkResp, nil)

		// Stream exits without streamEnd; HTTPTransportPostHook backstop must settle once.
		if err := p.HTTPTransportPostHook(bc, hreq, nil); err != nil {
			t.Fatalf("HTTPTransportPostHook: %v", err)
		}
		bc.Cancel()

		if err := p.Cleanup(); err != nil {
			t.Fatalf("Cleanup: %v", err)
		}
		events := sink.snapshot()
		if len(events) != 1 {
			t.Fatalf("expected exactly 1 usage event from backstop, got %d: %+v", len(events), events)
		}
		if events[0].Outcome != usage.OutcomeFailed || events[0].HasTokens() {
			t.Fatalf("expected a failed event with no tokens from mid-stream backstop, got %+v", events[0])
		}
	})

	t.Run("attempt_active_guards_pre_chunk_transport_post_hook", func(t *testing.T) {
		t.Parallel()
		sink := &captureSink{}
		p, err := usage.NewWithSinks(context.Background(), usage.Config{
			FlushEvery:   10 * time.Millisecond,
			DrainTimeout: time.Second,
		}, []usage.NamedSink{{Name: "capture", Sink: sink}}, discard)
		if err != nil {
			t.Fatalf("NewWithSinks: %v", err)
		}

		bc := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
		hreq := &schemas.HTTPRequest{Headers: map[string]string{"x-bf-vk": "vk-u4"}}
		_, _ = p.HTTPTransportPreHook(bc, hreq)
		_, _, _ = p.PreLLMHook(bc, newUsageStreamReq("gpt-4o-mini"))

		// While attemptActive is true (no chunk yet), HTTPTransportPostHook must not settle prematurely.
		_ = p.HTTPTransportPostHook(bc, hreq, nil)
		if p.Status()["settled_total"] != int64(0) || p.Status()["open_requests"] != 1 {
			t.Fatalf("expected active pre-chunk attempt not settled, status=%+v", p.Status())
		}

		bc.SetValue(schemas.BifrostContextKeyStreamEndIndicator, true)
		finalResp := &schemas.BifrostResponse{
			ChatResponse: &schemas.BifrostChatResponse{
				Usage: &schemas.BifrostLLMUsage{PromptTokens: 7, CompletionTokens: 3},
			},
		}
		_, _, _ = p.PostLLMHook(bc, finalResp, nil)

		if err := p.Cleanup(); err != nil {
			t.Fatalf("Cleanup: %v", err)
		}
		events := sink.snapshot()
		if len(events) != 1 || events[0].Outcome != usage.OutcomeSuccess {
			t.Fatalf("expected 1 success event, got %+v", events)
		}
	})

	t.Run("end_requests_drains_mid_stream", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			p, sink := newCapturePlugin(t)

			bc := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
			hreq := &schemas.HTTPRequest{Headers: map[string]string{"x-bf-vk": "vk-u5"}}
			_, _ = p.HTTPTransportPreHook(bc, hreq)
			_, _, _ = p.PreLLMHook(bc, newUsageStreamReq("gpt-4o-mini"))
			_, _, _ = p.PostLLMHook(bc, newChatOutputChunk("hello"), nil)

			drainCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			n, err := p.EndRequests(drainCtx)
			if err != nil || n != 1 {
				t.Fatalf("EndRequests on mid-stream request: got n=%d err=%v, want n=1 err=nil", n, err)
			}
			if err := p.Cleanup(); err != nil {
				t.Fatalf("Cleanup: %v", err)
			}
			events := sink.snapshot()
			if len(events) != 1 || events[0].Outcome != usage.OutcomePartial {
				t.Fatalf("expected 1 partial event from mid-stream drain, got %+v", events)
			}
		})
	})

	t.Run("concurrent_settlement_race", func(t *testing.T) {
		t.Parallel()
		sink := &captureSink{}
		p, err := usage.NewWithSinks(context.Background(), usage.Config{
			FlushEvery:   10 * time.Millisecond,
			DrainTimeout: time.Second,
		}, []usage.NamedSink{{Name: "capture", Sink: sink}}, discard)
		if err != nil {
			t.Fatalf("NewWithSinks: %v", err)
		}

		const iterations = 50
		chunkResp := newChatOutputChunk("hello")
		for range iterations {
			bc := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
			hreq := &schemas.HTTPRequest{Headers: map[string]string{"x-bf-vk": "vk-race"}}
			_, _ = p.HTTPTransportPreHook(bc, hreq)
			_, _, _ = p.PreLLMHook(bc, newUsageStreamReq("gpt-4o-mini"))
			_, _, _ = p.PostLLMHook(bc, chunkResp, nil)

			var wg sync.WaitGroup
			wg.Go(func() { bc.Cancel() })
			wg.Go(func() { _ = p.HTTPTransportPostHook(bc, hreq, nil) })
			wg.Go(func() {
				endCtx := schemas.NewBifrostContext(bc, schemas.NoDeadline)
				endCtx.SetValue(schemas.BifrostContextKeyStreamEndIndicator, true)
				_, _, _ = p.PostLLMHook(endCtx, chunkResp, nil)
			})
			wg.Wait()
		}

		waitSettled(t, p, iterations)
		if err := p.Cleanup(); err != nil {
			t.Fatalf("Cleanup: %v", err)
		}
		events := sink.snapshot()
		if len(events) != iterations {
			t.Fatalf("expected exactly %d settled events, got %d", iterations, len(events))
		}
		seen := make(map[string]struct{}, iterations)
		for _, ev := range events {
			if _, dup := seen[ev.ID]; dup {
				t.Fatalf("duplicate event %q", ev.ID)
			}
			seen[ev.ID] = struct{}{}
		}
	})
}

type rawCloudEventAdapter struct {
	sink usage.Sink
}

func (a rawCloudEventAdapter) SendRaw(ctx context.Context, items []queue.Item) (map[string]string, error) {
	events := make([]usage.Event, len(items))
	for i, it := range items {
		if err := json.Unmarshal(it.Data, &events[i]); err != nil {
			return nil, err
		}
	}
	return a.sink.Send(ctx, events)
}

func (a rawCloudEventAdapter) Close() error { return a.sink.Close() }

func TestUsagePlugin_SingleEventCloudEventsDeliveryAndBisection(t *testing.T) {
	t.Parallel()
	discard := slog.New(slog.NewTextHandler(io.Discard, nil))

	t.Run("usage_new_forces_batch_size_one_including_spool_replay", func(t *testing.T) {
		t.Parallel()
		var fail atomic.Bool
		fail.Store(true)

		var mu sync.Mutex
		var got []usage.CloudEvent
		var badRequests atomic.Int32

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if fail.Load() {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			body, _ := io.ReadAll(r.Body)
			if r.Header.Get("Content-Type") != usage.CloudEventMediaType || bytes.HasPrefix(bytes.TrimSpace(body), []byte("[")) {
				badRequests.Add(1)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			var ce usage.CloudEvent
			if err := json.Unmarshal(body, &ce); err != nil {
				badRequests.Add(1)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			mu.Lock()
			got = append(got, ce)
			mu.Unlock()
			w.WriteHeader(http.StatusAccepted)
		}))
		defer srv.Close()

		p, err := usage.New(context.Background(), usage.Config{
			Enabled:      true,
			SpoolDir:     t.TempDir(),
			BatchSize:    10,
			FlushEvery:   20 * time.Millisecond,
			DrainTimeout: 2 * time.Second,
			Sinks: []usage.SinkConfig{{
				Name:        "single-ce",
				Type:        "cloudevents",
				URL:         srv.URL,
				SingleEvent: true,
				AllowHTTP:   true,
			}},
		}, srv.Client(), discard)
		if err != nil {
			t.Fatalf("usage.New: %v", err)
		}
		closePlugin := sync.OnceFunc(func() {
			if err := p.Cleanup(); err != nil {
				t.Errorf("Cleanup: %v", err)
			}
		})
		defer closePlugin()

		// Settle 5 requests while receiver is down so all 5 accumulate in the SQLite spool.
		req := &schemas.BifrostRequest{
			RequestType: schemas.ChatCompletionRequest,
			ChatRequest: &schemas.BifrostChatRequest{Provider: schemas.OpenAI, Model: "gpt-4o-mini"},
		}
		resp := &schemas.BifrostResponse{
			ChatResponse: &schemas.BifrostChatResponse{
				Usage: &schemas.BifrostLLMUsage{PromptTokens: 10, CompletionTokens: 5},
			},
		}
		for i := range 5 {
			bc := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
			hreq := &schemas.HTTPRequest{Headers: map[string]string{"x-bf-vk": fmt.Sprintf("vk-se-%d", i)}}
			_, _ = p.HTTPTransportPreHook(bc, hreq)
			_, _, _ = p.PreLLMHook(bc, req)
			_, _, _ = p.PostLLMHook(bc, resp, nil)
		}

		waitQueueCounts(t, p, 5, 0)
		fail.Store(false)
		// Cleanup cancels an in-flight send. Wait for acknowledgment so a
		// legitimate retry cannot be mistaken for an extra settlement.
		waitQueueCounts(t, p, 0, 5)
		closePlugin()

		mu.Lock()
		delivered := append([]usage.CloudEvent(nil), got...)
		mu.Unlock()

		if badRequests.Load() != 0 {
			t.Fatalf("expected 0 malformed/batched HTTP requests, got %d", badRequests.Load())
		}
		if len(delivered) != 5 {
			t.Fatalf("expected all 5 single CloudEvents delivered, got %d", len(delivered))
		}
		qs, ok := p.Status()["queues"].([]queue.Snapshot)
		if !ok || len(qs) != 1 {
			t.Fatalf("unexpected queues snapshot: %+v", p.Status()["queues"])
		}
		if qs[0].RefusedTotal != 0 || qs[0].SpoolWaiting != 0 || qs[0].DeliveredTotal != 5 {
			t.Fatalf("unexpected queue snapshot: %+v", qs[0])
		}
	})

	t.Run("direct_multi_event_send_wraps_err_batch_refused_and_queue_bisects", func(t *testing.T) {
		t.Parallel()
		var mu sync.Mutex
		var got []usage.CloudEvent
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var ce usage.CloudEvent
			if err := json.NewDecoder(r.Body).Decode(&ce); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			mu.Lock()
			got = append(got, ce)
			mu.Unlock()
			w.WriteHeader(http.StatusAccepted)
		}))
		defer srv.Close()

		sink, err := usage.NewCloudEventsSink(usage.CloudEventsSinkConfig{
			URL:         srv.URL,
			SingleEvent: true,
			AllowHTTP:   true,
		}, srv.Client())
		if err != nil {
			t.Fatalf("NewCloudEventsSink: %v", err)
		}

		now := time.Now().UTC()
		events := []usage.Event{
			{ID: "e-1", Model: "gpt-4o-mini", Outcome: usage.OutcomeSuccess, StartedAt: now, EndedAt: now},
			{ID: "e-2", Model: "gpt-4o-mini", Outcome: usage.OutcomeSuccess, StartedAt: now, EndedAt: now},
			{ID: "e-3", Model: "gpt-4o-mini", Outcome: usage.OutcomeSuccess, StartedAt: now, EndedAt: now},
			{ID: "e-4", Model: "gpt-4o-mini", Outcome: usage.OutcomeSuccess, StartedAt: now, EndedAt: now},
		}

		// Direct multi-event Send must wrap queue.ErrBatchRefused and usage.ErrBatchRefused.
		_, sendErr := sink.Send(context.Background(), events[:2])
		if !errors.Is(sendErr, queue.ErrBatchRefused) || !errors.Is(sendErr, usage.ErrBatchRefused) {
			t.Fatalf("expected queue.ErrBatchRefused & usage.ErrBatchRefused, got %v", sendErr)
		}

		// Feeding a multi-event batch (BatchSize=4) into queue.Queue must bisect cleanly down to 4 single events.
		q, err := queue.New(context.Background(), "bisect-ce", rawCloudEventAdapter{sink: sink}, queue.Settings{
			BatchSize:    4,
			FlushEvery:   20 * time.Millisecond,
			DrainTimeout: 2 * time.Second,
		}, discard)
		if err != nil {
			t.Fatalf("queue.New: %v", err)
		}
		for _, ev := range events {
			q.Enqueue(ev.ID, ev.EndedAt, ev)
		}
		if err := q.Close(); err != nil {
			t.Fatalf("queue.Close: %v", err)
		}

		snap := q.Snapshot()
		if snap.DeliveredTotal != 4 || snap.RefusedTotal != 0 || snap.FailedSends != 0 {
			t.Fatalf("expected clean bisection of 4 events, got snapshot=%+v", snap)
		}
		mu.Lock()
		nGot := len(got)
		mu.Unlock()
		if nGot != 4 {
			t.Fatalf("expected 4 single CloudEvents received via bisection, got %d", nGot)
		}
	})
}

func TestUsagePlugin_StreamPreambleVsCommittedFallback(t *testing.T) {
	t.Parallel()
	discard := slog.New(slog.NewTextHandler(io.Discard, nil))

	newPlugin := func(t *testing.T) (*usage.Plugin, *captureSink) {
		t.Helper()
		sink := &captureSink{}
		p, err := usage.NewWithSinks(context.Background(), usage.Config{
			FlushEvery:   10 * time.Millisecond,
			DrainTimeout: time.Second,
		}, []usage.NamedSink{{Name: "capture", Sink: sink}}, discard)
		if err != nil {
			t.Fatalf("NewWithSinks: %v", err)
		}
		return p, sink
	}

	retryableErr := func() *schemas.BifrostError {
		return &schemas.BifrostError{
			StatusCode:     new(http.StatusServiceUnavailable),
			AllowFallbacks: new(true),
			Error:          &schemas.ErrorField{Message: "upstream overloaded"},
		}
	}

	fallbacks := []schemas.Fallback{{Provider: schemas.OpenAI, Model: "fallback"}}
	newResponsesStreamReq := func(model string) *schemas.BifrostRequest {
		return &schemas.BifrostRequest{
			RequestType: schemas.ResponsesStreamRequest,
			ResponsesRequest: &schemas.BifrostResponsesRequest{
				Provider:  schemas.OpenAI,
				Model:     model,
				Fallbacks: fallbacks,
			},
		}
	}
	newChatStreamReq := func(model string) *schemas.BifrostRequest {
		req := newUsageStreamReq(model)
		req.ChatRequest.Fallbacks = fallbacks
		return req
	}

	t.Run("responses_startup_frames_allow_fallback_without_409", func(t *testing.T) {
		t.Parallel()
		p, sink := newPlugin(t)

		bc := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
		bc.SetValue(schemas.BifrostContextKeyFallbackIndex, 0)
		hreq := &schemas.HTTPRequest{Headers: map[string]string{"x-bf-vk": "vk-resp-preamble"}}
		_, _ = p.HTTPTransportPreHook(bc, hreq)
		if _, sc, err := p.PreLLMHook(bc, newResponsesStreamReq("gpt-4o")); err != nil || sc != nil {
			t.Fatalf("attempt 1 PreLLMHook: sc=%+v err=%v", sc, err)
		}

		preambles := []*schemas.BifrostResponse{
			{ResponsesStreamResponse: &schemas.BifrostResponsesStreamResponse{
				Type:     schemas.ResponsesStreamResponseTypeCreated,
				Response: &schemas.BifrostResponsesResponse{Status: new("in_progress")},
			}},
			{ResponsesStreamResponse: &schemas.BifrostResponsesStreamResponse{
				Type:     schemas.ResponsesStreamResponseTypeInProgress,
				Response: &schemas.BifrostResponsesResponse{Status: new("in_progress")},
			}},
			{ResponsesStreamResponse: &schemas.BifrostResponsesStreamResponse{
				Type:     schemas.ResponsesStreamResponseTypeQueued,
				Response: &schemas.BifrostResponsesResponse{Status: new("queued")},
			}},
			{ResponsesStreamResponse: &schemas.BifrostResponsesStreamResponse{
				Type: schemas.ResponsesStreamResponseTypePing,
			}},
			{ResponsesStreamResponse: &schemas.BifrostResponsesStreamResponse{
				Type: schemas.ResponsesStreamResponseTypeSafeguardsUpdate,
			}},
			{ResponsesStreamResponse: &schemas.BifrostResponsesStreamResponse{
				Type: schemas.ResponsesStreamResponseTypeOutputItemAdded,
				Item: &schemas.ResponsesMessage{
					Type:    new(schemas.ResponsesMessageTypeMessage),
					Role:    new(schemas.ResponsesInputMessageRoleAssistant),
					Status:  new("in_progress"),
					Content: &schemas.ResponsesMessageContent{ContentBlocks: []schemas.ResponsesMessageContentBlock{}},
				},
			}},
			{ResponsesStreamResponse: &schemas.BifrostResponsesStreamResponse{
				Type: schemas.ResponsesStreamResponseTypeOutputItemAdded,
			}},
			{ResponsesStreamResponse: &schemas.BifrostResponsesStreamResponse{
				Type: schemas.ResponsesStreamResponseTypeContentPartAdded,
				Part: &schemas.ResponsesMessageContentBlock{
					Type: schemas.ResponsesOutputMessageContentTypeText,
					Text: new(""),
				},
			}},
			{ResponsesStreamResponse: &schemas.BifrostResponsesStreamResponse{
				Type: schemas.ResponsesStreamResponseTypeContentPartAdded,
			}},
		}
		for i, frame := range preambles {
			if _, _, err := p.PostLLMHook(bc, frame, nil); err != nil {
				t.Fatalf("preamble %d PostLLMHook: %v", i, err)
			}
		}

		// Primary fails before real output: must remain open for fallback.
		_, _, _ = p.PostLLMHook(bc, nil, retryableErr())
		if p.Status()["settled_total"] != int64(0) || p.Status()["open_requests"] != 1 {
			t.Fatalf("expected request open after preamble failure, status=%+v", p.Status())
		}

		// Fallback attempt succeeds without HTTP 409 and updates billed model.
		bc.SetValue(schemas.BifrostContextKeyFallbackIndex, 1)
		if _, sc, err := p.PreLLMHook(bc, newResponsesStreamReq("fallback-model")); err != nil || sc != nil {
			t.Fatalf("fallback PreLLMHook rejected: sc=%+v err=%v", sc, err)
		}

		_, _, _ = p.PostLLMHook(bc, &schemas.BifrostResponse{
			ResponsesStreamResponse: &schemas.BifrostResponsesStreamResponse{
				Type:  schemas.ResponsesStreamResponseTypeOutputTextDelta,
				Delta: new("ok"),
			},
		}, nil)

		endCtx := schemas.NewBifrostContext(bc, schemas.NoDeadline)
		endCtx.SetValue(schemas.BifrostContextKeyStreamEndIndicator, true)
		_, _, _ = p.PostLLMHook(endCtx, &schemas.BifrostResponse{
			ResponsesStreamResponse: &schemas.BifrostResponsesStreamResponse{
				Type: schemas.ResponsesStreamResponseTypeCompleted,
				Response: &schemas.BifrostResponsesResponse{
					Usage: &schemas.ResponsesResponseUsage{InputTokens: 9, OutputTokens: 4, TotalTokens: 13},
				},
			},
		}, nil)

		if err := p.Cleanup(); err != nil {
			t.Fatalf("Cleanup: %v", err)
		}
		events := sink.snapshot()
		if len(events) != 1 || events[0].Model != "fallback-model" || events[0].Outcome != usage.OutcomeSuccess || events[0].InputTokens != 9 || events[0].OutputTokens != 4 {
			t.Fatalf("expected 1 settled success event on fallback-model, got %+v", events)
		}
	})

	t.Run("chat_empty_choices_and_role_only_frames_allow_fallback_without_409", func(t *testing.T) {
		t.Parallel()
		p, sink := newPlugin(t)

		bc := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
		bc.SetValue(schemas.BifrostContextKeyFallbackIndex, 0)
		hreq := &schemas.HTTPRequest{Headers: map[string]string{"x-bf-vk": "vk-chat-preamble"}}
		_, _ = p.HTTPTransportPreHook(bc, hreq)
		if _, sc, err := p.PreLLMHook(bc, newChatStreamReq("gpt-4o")); err != nil || sc != nil {
			t.Fatalf("attempt 1 PreLLMHook: sc=%+v err=%v", sc, err)
		}

		chatPreambles := []*schemas.BifrostResponse{
			{ChatResponse: &schemas.BifrostChatResponse{}},
			{ChatResponse: &schemas.BifrostChatResponse{Choices: []schemas.BifrostResponseChoice{}}},
			{ChatResponse: &schemas.BifrostChatResponse{
				Choices: []schemas.BifrostResponseChoice{{
					ChatStreamResponseChoice: &schemas.ChatStreamResponseChoice{
						Delta: &schemas.ChatStreamResponseChoiceDelta{
							Role:    new(string(schemas.ChatMessageRoleAssistant)),
							Content: new(""),
						},
					},
				}},
			}},
		}
		for i, frame := range chatPreambles {
			if _, _, err := p.PostLLMHook(bc, frame, nil); err != nil {
				t.Fatalf("chat preamble %d PostLLMHook: %v", i, err)
			}
		}

		_, _, _ = p.PostLLMHook(bc, nil, retryableErr())
		if p.Status()["settled_total"] != int64(0) || p.Status()["open_requests"] != 1 {
			t.Fatalf("expected request open after chat preamble failure, status=%+v", p.Status())
		}

		bc.SetValue(schemas.BifrostContextKeyFallbackIndex, 1)
		if _, sc, err := p.PreLLMHook(bc, newUsageStreamReq("fallback-chat")); err != nil || sc != nil {
			t.Fatalf("fallback PreLLMHook rejected: sc=%+v err=%v", sc, err)
		}

		_, _, _ = p.PostLLMHook(bc, newChatOutputChunk("hello"), nil)
		endCtx := schemas.NewBifrostContext(bc, schemas.NoDeadline)
		endCtx.SetValue(schemas.BifrostContextKeyStreamEndIndicator, true)
		_, _, _ = p.PostLLMHook(endCtx, &schemas.BifrostResponse{
			ChatResponse: &schemas.BifrostChatResponse{
				Usage: &schemas.BifrostLLMUsage{PromptTokens: 6, CompletionTokens: 3},
			},
		}, nil)

		if err := p.Cleanup(); err != nil {
			t.Fatalf("Cleanup: %v", err)
		}
		events := sink.snapshot()
		if len(events) != 1 || events[0].Model != "fallback-chat" || events[0].Outcome != usage.OutcomeSuccess {
			t.Fatalf("expected 1 settled success event on fallback-chat, got %+v", events)
		}
	})

	t.Run("cancel_after_preamble_only_emits_cancelled_not_partial", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			p, sink := newCapturePlugin(t)

			bc := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
			hreq := &schemas.HTTPRequest{Headers: map[string]string{"x-bf-vk": "vk-preamble-cancel"}}
			_, _ = p.HTTPTransportPreHook(bc, hreq)
			_, _, _ = p.PreLLMHook(bc, newUsageStreamReq("gpt-4o-mini"))
			_, _, _ = p.PostLLMHook(bc, &schemas.BifrostResponse{ChatResponse: &schemas.BifrostChatResponse{}}, nil)

			bc.Cancel()
			waitSettled(t, p, 1)
			if err := p.Cleanup(); err != nil {
				t.Fatalf("Cleanup: %v", err)
			}
			events := sink.snapshot()
			if len(events) != 1 || events[0].Outcome != usage.OutcomeCancelled {
				t.Fatalf("expected outcome %q after cancel on empty preamble, got %+v", usage.OutcomeCancelled, events)
			}
		})
	})

	t.Run("committed_output_frames_settle_and_block_fallback_with_409", func(t *testing.T) {
		t.Parallel()
		cases := []struct {
			name  string
			req   *schemas.BifrostRequest
			chunk *schemas.BifrostResponse
		}{
			{
				name: "responses_output_text_delta",
				req:  newResponsesStreamReq("gpt-4o"),
				chunk: &schemas.BifrostResponse{
					ResponsesStreamResponse: &schemas.BifrostResponsesStreamResponse{
						Type:  schemas.ResponsesStreamResponseTypeOutputTextDelta,
						Delta: new("hello"),
					},
				},
			},
			{
				name: "responses_function_call_item_added",
				req:  newResponsesStreamReq("gpt-4o"),
				chunk: &schemas.BifrostResponse{
					ResponsesStreamResponse: &schemas.BifrostResponsesStreamResponse{
						Type: schemas.ResponsesStreamResponseTypeOutputItemAdded,
						Item: &schemas.ResponsesMessage{
							Type: new(schemas.ResponsesMessageTypeFunctionCall),
							ResponsesToolMessage: &schemas.ResponsesToolMessage{
								CallID: new("call_1"),
								Name:   new("lookup"),
							},
						},
					},
				},
			},
			{
				name: "responses_content_part_non_empty_text",
				req:  newResponsesStreamReq("gpt-4o"),
				chunk: &schemas.BifrostResponse{
					ResponsesStreamResponse: &schemas.BifrostResponsesStreamResponse{
						Type: schemas.ResponsesStreamResponseTypeContentPartAdded,
						Part: &schemas.ResponsesMessageContentBlock{
							Type: schemas.ResponsesOutputMessageContentTypeText,
							Text: new(" "),
						},
					},
				},
			},
			{
				name:  "chat_content_delta",
				req:   newChatStreamReq("gpt-4o"),
				chunk: newChatOutputChunk("hello"),
			},
			{
				name: "chat_usage_chunk",
				req:  newChatStreamReq("gpt-4o"),
				chunk: &schemas.BifrostResponse{
					ChatResponse: &schemas.BifrostChatResponse{
						Usage: &schemas.BifrostLLMUsage{PromptTokens: 5, CompletionTokens: 2, TotalTokens: 7},
					},
				},
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				p, sink := newPlugin(t)

				bc := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
				bc.SetValue(schemas.BifrostContextKeyFallbackIndex, 0)
				hreq := &schemas.HTTPRequest{Headers: map[string]string{"x-bf-vk": "vk-commit-" + tc.name}}
				_, _ = p.HTTPTransportPreHook(bc, hreq)
				if _, sc, err := p.PreLLMHook(bc, tc.req); err != nil || sc != nil {
					t.Fatalf("PreLLMHook: sc=%+v err=%v", sc, err)
				}
				if _, _, err := p.PostLLMHook(bc, tc.chunk, nil); err != nil {
					t.Fatalf("output PostLLMHook: %v", err)
				}

				_, _, _ = p.PostLLMHook(bc, nil, retryableErr())
				if p.Status()["settled_total"] != int64(1) || p.Status()["open_requests"] != 0 {
					t.Fatalf("expected committed stream error to settle immediately, status=%+v", p.Status())
				}

				bc.SetValue(schemas.BifrostContextKeyFallbackIndex, 1)
				_, sc, err := p.PreLLMHook(bc, tc.req)
				if err != nil || sc == nil || sc.Error == nil || sc.Error.StatusCode == nil || *sc.Error.StatusCode != http.StatusConflict {
					t.Fatalf("expected HTTP 409 on retry after committed output, got sc=%+v err=%v", sc, err)
				}

				if err := p.Cleanup(); err != nil {
					t.Fatalf("Cleanup: %v", err)
				}
				if got := len(sink.snapshot()); got != 1 {
					t.Fatalf("expected exactly 1 settled event, got %d", got)
				}
			})
		}
	})
}

func TestUsagePlugin_EndRequestsNilContext(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		p, sink := newCapturePlugin(t)

		bc := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
		hreq := &schemas.HTTPRequest{Headers: map[string]string{"x-bf-vk": "vk-nil-ctx"}}
		_, _ = p.HTTPTransportPreHook(bc, hreq)
		_, _, _ = p.PreLLMHook(bc, newUsageStreamReq("gpt-4o-mini"))
		_, _, _ = p.PostLLMHook(bc, newChatOutputChunk("hello"), nil)

		var nilCtx context.Context
		n, err := p.EndRequests(nilCtx)
		if err != nil || n != 1 {
			t.Fatalf("EndRequests(nil): got n=%d err=%v, want n=1 err=nil", n, err)
		}
		if err := p.Cleanup(); err != nil {
			t.Fatalf("Cleanup: %v", err)
		}
		events := sink.snapshot()
		if len(events) != 1 || events[0].Outcome != usage.OutcomePartial {
			t.Fatalf("expected 1 partial event after EndRequests(nil), got %+v", events)
		}
	})
}

func TestUsagePlugin_WriteAheadConfigAndDelivery(t *testing.T) {
	t.Parallel()
	rec := metrictest.New(t)
	discard := slog.New(slog.NewTextHandler(io.Discard, nil))

	if _, err := usage.New(context.Background(), usage.Config{
		Enabled:    true,
		WriteAhead: true,
		Sinks:      []usage.SinkConfig{{Name: "out", Type: "jsonl"}},
	}, nil, discard); err == nil {
		t.Fatal("usage.New with write_ahead and no spool succeeded, want error")
	}

	if _, err := usage.NewWithSinks(context.Background(), usage.Config{
		WriteAhead: true,
	}, []usage.NamedSink{
		{Name: "has-spool", Sink: &captureSink{}, SpoolPath: filepath.Join(t.TempDir(), "a.db")},
		{Name: "missing-spool", Sink: &captureSink{}},
	}, discard); err == nil {
		t.Fatal("usage.NewWithSinks with write_ahead and a sink lacking SpoolPath succeeded, want error")
	}

	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	spoolDir := t.TempDir()
	p, err := usage.New(context.Background(), usage.Config{
		Enabled:      true,
		SpoolDir:     spoolDir,
		WriteAhead:   true,
		FlushEvery:   20 * time.Millisecond,
		DrainTimeout: 2 * time.Second,
		Sinks: []usage.SinkConfig{{
			Name:      "wh",
			Type:      "webhook",
			URL:       srv.URL,
			AllowHTTP: true,
		}},
	}, srv.Client(), discard, usage.WithMeter(rec))
	if err != nil {
		t.Fatalf("usage.New(WriteAhead): %v", err)
	}

	bc := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
	hreq := &schemas.HTTPRequest{Headers: map[string]string{"x-bf-vk": "vk-wal"}}
	_, _ = p.HTTPTransportPreHook(bc, hreq)
	_, _, _ = p.PreLLMHook(bc, &schemas.BifrostRequest{
		RequestType: schemas.ChatCompletionRequest,
		ChatRequest: &schemas.BifrostChatRequest{Provider: schemas.OpenAI, Model: "gpt-4o-mini"},
	})
	_, _, _ = p.PostLLMHook(bc, &schemas.BifrostResponse{
		ChatResponse: &schemas.BifrostChatResponse{
			Usage: &schemas.BifrostLLMUsage{PromptTokens: 12, CompletionTokens: 8},
		},
	}, nil)

	rec.Sum(t, "o2router.usage.settled", "{event}", 1, attribute.String("outcome", "success"))
	rec.Sum(t, "o2router.usage.tokens", "{token}", 12, attribute.String("kind", "input"))
	rec.Sum(t, "o2router.usage.tokens", "{token}", 8, attribute.String("kind", "output"))
	if err := p.Cleanup(); err != nil {
		t.Fatalf("Cleanup: %v", err)
	}
	if hits.Load() != 1 {
		t.Fatalf("webhook hits = %d, want 1", hits.Load())
	}
	qs, ok := p.Status()["queues"].([]queue.Snapshot)
	if !ok || len(qs) != 1 || !qs[0].WriteAhead || qs[0].DeliveredTotal != 1 || qs[0].SpoolWaiting != 0 {
		t.Fatalf("unexpected queue status: %+v", p.Status()["queues"])
	}
	if _, err := os.Stat(filepath.Join(spoolDir, "wh.spool.db")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected empty write-ahead spool file deleted on Cleanup, got %v", err)
	}
}

// TestUsagePlugin_DropCountExportsBeforeFirstDrop covers the alert input: an
// increase() rule only sees a drop if the sink's counter was exported at zero
// before it.
func TestUsagePlugin_DropCountExportsBeforeFirstDrop(t *testing.T) {
	t.Parallel()
	rec := metrictest.New(t)
	p, err := usage.New(t.Context(), usage.Config{
		Enabled: true,
		Sinks:   []usage.SinkConfig{{Name: "local", Type: "jsonl", Path: filepath.Join(t.TempDir(), "usage.jsonl")}},
	}, nil, slog.New(slog.DiscardHandler), usage.WithMeter(rec))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = p.Cleanup() })
	sink := attribute.String("sink", "local")
	rec.Sum(t, "o2router.usage.queue.dropped", "{event}", 0, sink)

	// An event larger than the memory queue is dropped on enqueue.
	bc := schemas.NewBifrostContext(t.Context(), schemas.NoDeadline)
	_, _, _ = p.PreLLMHook(bc, &schemas.BifrostRequest{
		RequestType: schemas.ChatCompletionRequest,
		ChatRequest: &schemas.BifrostChatRequest{Provider: schemas.OpenAI, Model: strings.Repeat("x", 16<<20)},
	})
	_, _, _ = p.PostLLMHook(bc, &schemas.BifrostResponse{}, nil)
	rec.Sum(t, "o2router.usage.queue.dropped", "{event}", 1, sink)
}
