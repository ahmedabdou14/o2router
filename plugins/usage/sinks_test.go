package usage_test

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/maximhq/bifrost/core/schemas"

	"github.com/ahmedabdou14/o2router/plugins/usage"
	"github.com/ahmedabdou14/o2router/plugins/usage/queue"
)

// TestHTTPSinks_IdempotencyKeyCoversEveryEvent sends two batches that share
// their first event: a receiver that deduplicates on the key must not take
// the second for a retry of the first.
func TestHTTPSinks_IdempotencyKeyCoversEveryEvent(t *testing.T) {
	t.Parallel()
	var keys []string
	srv := httptest.NewTestServer(t, http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		keys = append(keys, r.Header.Get("Idempotency-Key"))
	}))
	webhook, err := usage.NewWebhookSink(usage.WebhookSinkConfig{URL: srv.URL, AllowHTTP: true}, srv.Client())
	if err != nil {
		t.Fatal(err)
	}
	ce, err := usage.NewCloudEventsSink(usage.CloudEventsSinkConfig{URL: srv.URL, AllowHTTP: true}, srv.Client())
	if err != nil {
		t.Fatal(err)
	}
	a, b, c := usage.Event{ID: "a"}, usage.Event{ID: "b"}, usage.Event{ID: "c"}
	for _, sink := range []usage.Sink{webhook, ce} {
		keys = nil
		for _, batch := range [][]usage.Event{{a, b}, {a, c}, {a, b}} {
			if _, err := sink.Send(t.Context(), batch); err != nil {
				t.Fatal(err)
			}
		}
		if keys[0] == "" || keys[0] == keys[1] || keys[0] != keys[2] {
			t.Fatalf("keys = %q, want one stable key per distinct batch", keys)
		}
	}
}

func TestCloudEventsReceiver_RebatchedSpoolReplay(t *testing.T) {
	t.Parallel()
	var mu sync.Mutex
	receipts := map[string]int{}
	var firstKey string
	srv := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var batch []struct {
			ID, Source, Type string
			Data             struct {
				RequestID string `json:"request_id"`
			}
		}
		if err := json.NewDecoder(r.Body).Decode(&batch); err != nil {
			t.Errorf("decode batch: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/cloudevents-batch+json" {
			t.Errorf("unexpected request: %s %s", r.Method, r.Header.Get("Content-Type"))
		}
		mu.Lock()
		defer mu.Unlock()
		for _, ev := range batch {
			if ev.ID == "" || ev.ID == "shared" || ev.Source != "o2router/gateway" || ev.Type != "o2router.usage.v1" || ev.Data.RequestID != "shared" {
				t.Errorf("unexpected envelope: %+v", ev)
			}
			receipts[ev.ID]++
		}
		key := r.Header.Get("Idempotency-Key")
		switch len(batch) {
		case 2:
			firstKey = key
			w.WriteHeader(http.StatusConflict) // Recorded, but the queue has no acknowledgement.
		case 1:
			if firstKey == "" || key == firstKey || key != batch[0].ID {
				t.Errorf("replay key %q, original %q, event %q", key, firstKey, batch[0].ID)
			}
			w.WriteHeader(http.StatusMultiStatus)
			_, _ = io.WriteString(w, `{"error":"per-event status is ignored"}`)
		default:
			t.Errorf("unexpected batch size: %d", len(batch))
		}
	}))
	client := srv.Client()
	cfg := usage.Config{
		SpoolDir: t.TempDir(), WriteAhead: true, FlushEvery: time.Hour, BatchSize: 2,
		Sinks: []usage.SinkConfig{{Name: "billing", Type: "cloudevents", URL: srv.URL, AllowHTTP: true}},
	}
	start := func() *usage.Plugin {
		t.Helper()
		p, err := usage.New(t.Context(), cfg, client, nil)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	drain := func(p *usage.Plugin) queue.Snapshot {
		t.Helper()
		if err := p.Cleanup(); err != nil {
			t.Fatal(err)
		}
		return p.Status()["queues"].([]queue.Snapshot)[0]
	}
	p := start()
	for range 2 {
		bc := requestCtx(t.Context())
		bc.SetValue(schemas.BifrostContextKeyRequestID, "shared")
		_, _, _ = p.PreLLMHook(bc, chatReq("mini"))
		_, _, _ = p.PostLLMHook(bc, chatResp(3, 1), nil)
	}
	if s := drain(p); s.SpoolWaiting != 2 || s.FailedSends != 1 || s.DeliveredTotal != 0 {
		t.Fatalf("after 409: %+v", s)
	}
	cfg.BatchSize = 1
	if s := drain(start()); s.SpoolWaiting != 0 || s.DeliveredTotal != 2 {
		t.Fatalf("after replay: %+v", s)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(receipts) != 2 {
		t.Fatalf("want two distinct IDs for the shared request ID: %v", receipts)
	}
	for id, n := range receipts {
		if n != 2 {
			t.Errorf("event %q received %d times, want original and replay", id, n)
		}
	}
}
