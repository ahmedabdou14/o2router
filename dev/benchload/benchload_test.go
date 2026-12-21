package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/maximhq/bifrost/core/schemas"

	"github.com/ahmedabdou14/o2router/dev/mock-upstream/mockupstream"
	"github.com/ahmedabdou14/o2router/plugins/usage"
)

func TestMain(m *testing.M) {
	if isWorker() {
		os.Exit(worker())
	}
	os.Exit(m.Run())
}

func otherHost(t *testing.T, h http.Handler) *httptest.Server {
	t.Helper()
	s := httptest.NewUnstartedServer(h)
	_ = s.Listener.Close()
	ln, err := listenGateway(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	s.Listener = ln
	s.Start()
	return s
}

func TestLocalReports(t *testing.T) {
	dir := t.TempDir()
	// Workers keep stderr out of timings. Preserve race diagnostics separately
	// so a failing child reports its stacks, not just its exit status.
	raceLog := filepath.Join(t.TempDir(), "worker-race")
	t.Setenv("GORACE", strings.TrimSpace(os.Getenv("GORACE")+" log_path="+raceLog))
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	if err := run(ctx, 3, dir); err != nil {
		files, _ := filepath.Glob(raceLog + ".*")
		for _, file := range files {
			if stack, readErr := os.ReadFile(file); readErr == nil {
				t.Logf("worker race detector:\n%s", stack)
			}
		}
		raw, _ := os.ReadFile(filepath.Join(dir, "summary.json"))
		t.Fatalf("run: %v\n%s", err, raw)
	}
	raw, err := os.ReadFile(filepath.Join(dir, "summary.json"))
	if err != nil {
		t.Fatal(err)
	}
	var r report
	if err := json.Unmarshal(raw, &r); err != nil {
		t.Fatal(err)
	}
	if r.Stage != "complete" || len(r.Cases) != 4 || r.Recovery == nil || r.Recovery.Stage != "complete" ||
		r.Recovery.Backlog != 2 || r.Recovery.Replayed != 2 || r.Recovery.Refused != 1 || r.Recovery.SurvivorCompletions != 1 {
		t.Fatalf("incomplete report: %s", raw)
	}
	for i, c := range r.Cases {
		if c.Profile != []string{zeroProfile, fullProfile}[i/2] || c.Tracing != (i%2 == 1) ||
			c.PeakRSSBytes <= 0 || (c.TraceExports > 0) != c.Tracing || c.Accounting != "verified" ||
			c.Stage != "complete" || len(c.Preflight) != 2 || len(c.Timings) != 4 {
			t.Fatalf("incomplete cell: %+v", c)
		}
		for _, row := range c.Timings {
			if row.Count != 3 || (row.TTFTUS != nil) != (row.Protocol == protocolSSE) || row.CompletionUS.P50 <= 0 ||
				row.CompletionUS.P99 != nil || (row.TTFTUS != nil && row.TTFTUS.P50 > row.CompletionUS.P50) {
				t.Errorf("unexpected timing: %+v", row)
			}
		}
	}
	md, err := os.ReadFile(filepath.Join(dir, "summary.md"))
	if err != nil || string(md) != r.markdown() {
		t.Fatal("markdown disagrees with JSON")
	}
	for _, secret := range []string{"127.0.0.1", "::1", "sk-inl-", "bench-fixture", "chatcmpl-mock", "request_id", "authorization", "mock-gpt-4o"} {
		if strings.Contains(string(raw), secret) || strings.Contains(string(md), secret) {
			t.Errorf("report contains %q", secret)
		}
	}
	files, err := os.ReadDir(dir)
	if err != nil || len(files) != 2 {
		t.Fatalf("unexpected benchmark artifacts: %v: %v", files, err)
	}
}

func TestPreflightParsesBothArmsAndSkipsTiming(t *testing.T) {
	var calls atomic.Int32
	const secret = "scoped-fixture-only"
	direct := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" {
			t.Error("scoped key sent to direct mock")
		}
		calls.Add(1)
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer direct.Close()
	o2router := otherHost(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+secret {
			t.Error("missing scoped gateway key")
		}
		calls.Add(1)
		w.Header().Set("Content-Type", r.Header.Get("Accept"))
		_, _ = io.WriteString(w, "unparseable data that should not be reported")
	}))
	defer o2router.Close()
	var r cell
	targets := endpoints{direct.URL + chatPath, o2router.URL + chatPath}
	client, err := targets.client(secret)
	if err != nil {
		t.Fatal(err)
	}
	defer client.CloseIdleConnections()
	err = checkPreflight(t.Context(), &r, client, targets, "")
	if err == nil || calls.Load() != 4 || len(r.Timings) != 0 || len(r.Preflight) != 2 || r.Accounting == "verified" {
		t.Fatalf("expected preflight-only failure: %v, calls %d, report %+v", err, calls.Load(), r)
	}
	if r.Preflight[0].Direct.Outcome != "unexpected_status" || r.Preflight[0].O2Router.Outcome != "invalid_completion" ||
		r.Preflight[1].O2Router.Outcome != "incomplete_stream" {
		t.Fatalf("missing parser outcomes: %+v", r.Preflight)
	}
	data, _ := json.Marshal(r)
	md := report{Cases: []cell{r}}
	for _, private := range []string{secret, "unparseable data", direct.URL, o2router.URL} {
		if strings.Contains(string(data), private) || strings.Contains(md.markdown(), private) {
			t.Fatal("partial failure leaked fixture data")
		}
	}
	r = cell{}
	err = checkPreflight(t.Context(), &r, client, endpoints{direct.URL + chatPath, "http://127.0.0.1:42" + chatPath}, "")
	if err == nil || calls.Load() != 4 {
		t.Fatalf("duplicate listener was not rejected before dispatch: %v, calls %d", err, calls.Load())
	}
}

func TestPreflightAccountingFailureSkipsTiming(t *testing.T) {
	var calls atomic.Int32
	mock := mockupstream.NewHandler(slog.New(slog.DiscardHandler))
	direct := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		mock.ServeHTTP(w, r)
	}))
	defer direct.Close()
	o2router := otherHost(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.Header().Set(requestIDHeader, "no-matching-event")
		mock.ServeHTTP(w, r)
	}))
	defer o2router.Close()
	state := t.TempDir()
	if err := os.WriteFile(filepath.Join(state, journalName), []byte("{\"request_id\":\"wrong-1\"}\n{\"request_id\":\"wrong-2\"}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var r cell
	client := direct.Client()
	err := checkPreflight(t.Context(), &r, client, endpoints{direct.URL + chatPath, o2router.URL + chatPath}, state)
	if err == nil || calls.Load() != 4 || len(r.Timings) != 0 || r.Accounting != "failed" {
		t.Fatalf("expected accounting failure without timing: %v, calls %d, report %+v", err, calls.Load(), r)
	}
	for _, row := range r.Preflight {
		if !row.ContentMatched || !row.Correlated {
			t.Fatalf("parser failure hid the accounting check: %+v", row)
		}
	}
}

func TestMatchedTimedRequests(t *testing.T) {
	mock := mockupstream.NewHandler(slog.New(slog.DiscardHandler))
	type call struct{ arm, body string }
	calls := make(chan call, 16)
	hash := sha256.Sum256([]byte("Mock response from mock-gpt-4o echoing: bench-fixture"))
	hashes := [len(workloads)]string{string(hash[:]), string(hash[:])}
	server := func(arm string) *httptest.Server {
		return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			raw, err := io.ReadAll(r.Body)
			if err != nil {
				t.Error(err)
			}
			if r.Method != http.MethodPost || r.URL.Path != chatPath || r.Header.Get("Authorization") != "" ||
				r.Header.Get("Content-Type") != "application/json" || r.Header.Get("Accept-Encoding") != "identity" {
				t.Error("unexpected timed request")
			}
			r.Body = io.NopCloser(strings.NewReader(string(raw)))
			calls <- call{arm, string(raw)}
			mock.ServeHTTP(w, r)
		}))
	}
	direct, o2router := server("direct"), server("o2router")
	defer direct.Close()
	defer o2router.Close()
	targets := endpoints{direct.URL + chatPath, o2router.URL + chatPath}
	r := cell{hashes: hashes}
	if err := collectTimings(t.Context(), &r, direct.Client(), targets, 2); err != nil {
		t.Fatal(err)
	}
	if got := len(calls); got != 8 {
		t.Fatalf("got %d timed requests, want 8", got)
	}
	for _, w := range workloads {
		for _, arm := range []string{"direct", "o2router", "o2router", "direct"} {
			if <-calls != (call{arm, w.body}) {
				t.Fatal("arms did not alternate the same workload")
			}
		}
	}

	hashes[1] = "different preflight output"
	r = cell{hashes: hashes}
	err := collectTimings(t.Context(), &r, direct.Client(), targets, 2)
	if err == nil || len(r.Timings) != 0 || r.TimingFailure == nil || r.TimingFailure.Outcome != "content_mismatch" {
		t.Fatalf("published timings for different output: %+v", r)
	}
}

func TestReconcileRequiresExactBilledRequests(t *testing.T) {
	token := tokenCounts{Input: 42, Output: 7}
	expected := [...]billable{{"o2router-http", token}, {"o2router-sse", token}}
	httpEvent := usage.Event{
		ID: "receipt-http", RequestID: "o2router-http", RequestType: string(schemas.ChatCompletionRequest),
		Provider: mockProvider, Model: mockModel, Outcome: usage.OutcomeSuccess, InputTokens: 42, OutputTokens: 7,
	}
	sseEvent := httpEvent
	sseEvent.ID, sseEvent.RequestID, sseEvent.RequestType = "receipt-sse", "o2router-sse", string(schemas.ChatCompletionStreamRequest)
	directEvent := sseEvent
	directEvent.RequestID = "direct-sse"
	wrongUsage := sseEvent
	wrongUsage.InputTokens--
	for _, tc := range []struct {
		name   string
		events []usage.Event
		valid  bool
	}{
		{"verified", []usage.Event{httpEvent, sseEvent}, true},
		{"direct emitted", []usage.Event{httpEvent, directEvent, sseEvent}, false},
		{"request id mismatch", []usage.Event{httpEvent, directEvent}, false},
		{"usage mismatch", []usage.Event{httpEvent, wrongUsage}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var data strings.Builder
			enc := json.NewEncoder(&data)
			for _, e := range tc.events {
				if err := enc.Encode(e); err != nil {
					t.Fatal(err)
				}
			}
			state := t.TempDir()
			if err := os.WriteFile(filepath.Join(state, journalName), []byte(data.String()), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := reconcile(t.Context(), state, expected); (err == nil) != tc.valid {
				t.Fatalf("reconcile = %v, valid = %t", err, tc.valid)
			}
		})
	}
}

func TestSSERequiresVisibleOutputStopAndDone(t *testing.T) {
	role := "data: {\"object\":\"chat.completion.chunk\",\"choices\":[{\"delta\":{\"role\":\"assistant\"}}]}\r\n\r\n"
	text := "data: {\"object\":\"chat.completion.chunk\",\r\ndata: \"choices\":[{\"delta\":{\"content\":\"ok\"}}]}\r\n\r\n"
	stop := "data: {\"object\":\"chat.completion.chunk\",\"choices\":[{\"finish_reason\":\"stop\"}]}\n\n"
	done := "data: [DONE]\n\n"
	for _, tc := range []struct{ name, stream, outcome string }{
		{"complete", ": comment\r\n\r\n" + role + text + stop + done, outcomeComplete},
		{"no visible output", role + stop + done, "incomplete_stream"},
		{"no stop", text + done, "incomplete_stream"},
		{"no done", text + stop, "incomplete_stream"},
		{"truncated done", text + stop + "data: [DONE]", "incomplete_stream"},
		{"trailing event", text + stop + done + text, "invalid_stream"},
		{"in-band error", text + "data: {\"error\":{\"message\":\"never echo me\"}}\n\n" + done, "invalid_stream"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out response
			out.parseStream(nil, strings.NewReader(tc.stream), time.Now())
			if out.Outcome != tc.outcome {
				t.Fatalf("outcome = %q, want %q", out.Outcome, tc.outcome)
			}
		})
	}
}

func TestPercentileCutoff(t *testing.T) {
	samples := make([]time.Duration, 2001)
	for i := range samples {
		samples[i] = time.Duration(len(samples)-i) * time.Microsecond
	}
	if p := summarize(samples[:2000]); p.P50 != 1001 || p.P95 != 1901 || p.P99 != nil {
		t.Fatalf("wrong percentiles for 2000 samples: %+v", p)
	}
	if p := summarize(samples); p.P99 == nil || *p.P99 != 1981 {
		t.Fatalf("wrong p99 for 2001 samples: %+v", p)
	}
}
