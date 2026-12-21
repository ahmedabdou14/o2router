package queue_test

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"go.opentelemetry.io/otel/attribute"

	"github.com/ahmedabdou14/o2router/internal/metrictest"
	"github.com/ahmedabdou14/o2router/plugins/usage/queue"
)

// httpSender posts a batch's event IDs, one per line, and fails on any
// status but 200.
type httpSender struct {
	client *http.Client
	url    string
}

func (s httpSender) SendRaw(ctx context.Context, items []queue.Item) (map[string]string, error) {
	var body bytes.Buffer
	for _, it := range items {
		body.WriteString(it.EventID + "\n")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.url, &body)
	if err != nil {
		return nil, err
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return nil, err
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("receiver answered %d", resp.StatusCode)
	}
	return nil, nil
}

func (httpSender) Close() error { return nil }

// hangFor is how long a hung receiver takes to answer, longer than any send
// timeout the tests set.
const hangFor = 5 * time.Second

// receiver records when each path was called and the events it took.
type receiver struct {
	mu        sync.Mutex
	down      bool
	hang      bool
	attempts  map[string][]time.Time
	delivered map[string]int
}

func (r *receiver) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	r.mu.Lock()
	r.attempts[req.URL.Path] = append(r.attempts[req.URL.Path], time.Now())
	down, hang := r.down, r.hang
	r.mu.Unlock()
	if hang {
		time.Sleep(hangFor)
		return
	}
	if down {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	body, _ := io.ReadAll(req.Body)
	r.mu.Lock()
	for id := range strings.Lines(string(body)) {
		r.delivered[strings.TrimSpace(id)]++
	}
	r.mu.Unlock()
}

func (r *receiver) set(down, hang bool) {
	r.mu.Lock()
	r.down, r.hang = down, hang
	r.mu.Unlock()
}

func newReceiver(t *testing.T) (*receiver, *httptest.Server) {
	t.Helper()
	r := &receiver{attempts: map[string][]time.Time{}, delivered: map[string]int{}}
	return r, httptest.NewTestServer(t, r)
}

func newQueue(t *testing.T, srv *httptest.Server, name string, s queue.Settings) *queue.Queue {
	t.Helper()
	q, err := queue.New(t.Context(), name, httpSender{client: srv.Client(), url: srv.URL + "/" + name}, s, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = q.Close() })
	return q
}

// TestQueue_BacksOffWithJitterAndRecovers keeps a receiver down while
// several queues retry it: each waits between half and all of its doubling
// backoff, the queues do not retry in lockstep, and every event arrives once
// the receiver is back.
func TestQueue_BacksOffWithJitterAndRecovers(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		const flush, maxBackoff = 100 * time.Millisecond, 4 * time.Second
		rcv, srv := newReceiver(t)
		rcv.set(true, false)
		var queues []*queue.Queue
		for i := range 8 {
			q := newQueue(t, srv, "q"+strconv.Itoa(i), queue.Settings{FlushEvery: flush, MaxBackoff: maxBackoff})
			q.Enqueue("e"+strconv.Itoa(i), time.Now(), i)
			queues = append(queues, q)
		}
		time.Sleep(20 * time.Second)
		rcv.set(false, false)
		time.Sleep(2 * maxBackoff)

		rcv.mu.Lock()
		defer rcv.mu.Unlock()
		firstRetry := map[time.Duration]bool{}
		for name, times := range rcv.attempts {
			backoff := time.Second
			for i := 1; i < len(times); i++ {
				gap := times[i].Sub(times[i-1])
				if gap < backoff/2 || gap > backoff+flush {
					t.Fatalf("%s: retry %d came %v after the last, want within [%v, %v]", name, i, gap, backoff/2, backoff+flush)
				}
				backoff = min(2*backoff, maxBackoff)
			}
			firstRetry[times[1].Sub(times[0])] = true
		}
		if len(firstRetry) < 2 {
			t.Fatal("every queue retried after the same delay")
		}
		if len(rcv.delivered) != len(queues) || slices.ContainsFunc(slices.Collect(maps.Values(rcv.delivered)), func(n int) bool { return n != 1 }) {
			t.Fatalf("delivered = %v, want each event once", rcv.delivered)
		}
		for _, q := range queues {
			if s := q.Snapshot(); s.Failing || s.MemoryEvents != 0 || s.DeliveredTotal != 1 {
				t.Fatalf("snapshot = %+v", s)
			}
		}
	})
}

// TestQueue_HungReceiverTimesOut checks that a receiver that never answers
// costs one send timeout, not a stuck queue.
func TestQueue_HungReceiverTimesOut(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		rcv, srv := newReceiver(t)
		rcv.set(false, true)
		rec := metrictest.New(t)
		q := newQueue(t, srv, "hung", queue.Settings{FlushEvery: 100 * time.Millisecond, SendTimeout: 2 * time.Second, Meter: rec})
		q.Enqueue("e1", time.Now(), 1)
		time.Sleep(2200 * time.Millisecond)
		if s := q.Snapshot(); !s.Failing || s.FailedSends != 1 || s.MemoryEvents != 1 {
			t.Fatalf("snapshot = %+v, want one timed out send and the event kept", s)
		}
		rcv.set(false, false)
		time.Sleep(hangFor)
		if err := q.Close(); err != nil {
			t.Fatal(err)
		}
		if s := q.Snapshot(); s.DeliveredTotal != 1 || s.Failing {
			t.Fatalf("snapshot = %+v, want the event delivered after recovery", s)
		}
		rec.Sum(t, "o2router.usage.queue.failed", "{batch}", 1, attribute.String("sink", "hung"))
		rec.Sum(t, "o2router.usage.queue.delivered", "{event}", 1, attribute.String("sink", "hung"))
	})
}

// TestQueue_SpoolCarriesEventsAcrossRestart closes a queue while its
// receiver is down and checks that the next queue on the same spool delivers
// what the first could not.
func TestQueue_SpoolCarriesEventsAcrossRestart(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		rcv, srv := newReceiver(t)
		rcv.set(true, false)
		path := filepath.Join(t.TempDir(), "sink.spool.db")
		s := queue.Settings{FlushEvery: 100 * time.Millisecond, SpoolPath: path, DrainTimeout: time.Second}
		q := newQueue(t, srv, "spooled", s)
		for i := range 5 {
			q.Enqueue("e"+strconv.Itoa(i), time.Now(), i)
		}
		time.Sleep(time.Second)
		if err := q.Close(); err != nil {
			t.Fatal(err)
		}
		if snap := q.Snapshot(); snap.SpoolWaiting != 5 || snap.DeliveredTotal != 0 {
			t.Fatalf("snapshot after an outage = %+v, want 5 events spooled", snap)
		}

		rcv.set(false, false)
		q = newQueue(t, srv, "spooled", s)
		time.Sleep(time.Second)
		if err := q.Close(); err != nil {
			t.Fatal(err)
		}
		if snap := q.Snapshot(); snap.DeliveredTotal != 5 || snap.SpoolWaiting != 0 || len(rcv.delivered) != 5 {
			t.Fatalf("snapshot after restart = %+v, delivered %v", snap, rcv.delivered)
		}
		if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("empty spool file left behind: %v", err)
		}
	})
}

// refusingSender refuses any batch holding a bad event: as a whole with
// ErrBatchRefused when wholeBatch is set, as receivers that reject a batch
// atomically do, else by naming the bad events.
type refusingSender struct {
	bad        map[string]bool
	wholeBatch bool
	delivered  map[string]int
}

func (s *refusingSender) SendRaw(_ context.Context, items []queue.Item) (map[string]string, error) {
	named := map[string]string{}
	for _, it := range items {
		if s.bad[it.EventID] {
			named[it.EventID] = "bad"
		}
	}
	if len(named) > 0 && s.wholeBatch {
		return nil, queue.ErrBatchRefused
	}
	for _, it := range items {
		if _, bad := named[it.EventID]; !bad {
			s.delivered[it.EventID]++
		}
	}
	return named, nil
}

func (*refusingSender) Close() error { return nil }

// FuzzQueue_BisectionSettlesEachEventOnce feeds batches with refused events
// in arbitrary places: every good event is delivered once, and every bad one
// is refused once and never delivered.
func FuzzQueue_BisectionSettlesEachEventOnce(f *testing.F) {
	f.Add(uint8(4), true, []byte{0b0101})
	f.Add(uint8(100), true, []byte{0xff, 0, 0x80})
	f.Add(uint8(3), false, []byte{0, 0, 1})
	f.Fuzz(func(t *testing.T, batch uint8, wholeBatch bool, pattern []byte) {
		if len(pattern) > 64 {
			pattern = pattern[:64]
		}
		s := &refusingSender{bad: map[string]bool{}, wholeBatch: wholeBatch, delivered: map[string]int{}}
		q, err := queue.New(t.Context(), "fuzz", s, queue.Settings{BatchSize: int(batch%16) + 1, FlushEvery: time.Hour}, slog.New(slog.DiscardHandler))
		if err != nil {
			t.Fatal(err)
		}
		n := len(pattern) * 8
		for i := range n {
			id := strconv.Itoa(i)
			s.bad[id] = pattern[i/8]&(1<<(i%8)) != 0
			q.Enqueue(id, time.Time{}, i)
		}
		if err := q.Close(); err != nil {
			t.Fatal(err)
		}
		bad := 0
		for id, isBad := range s.bad {
			if isBad {
				bad++
				if s.delivered[id] != 0 {
					t.Fatalf("refused event %s was delivered", id)
				}
			} else if s.delivered[id] != 1 {
				t.Fatalf("event %s delivered %d times", id, s.delivered[id])
			}
		}
		if snap := q.Snapshot(); snap.DeliveredTotal != int64(n-bad) || snap.RefusedTotal != int64(bad) {
			t.Fatalf("snapshot = %+v, want %d delivered and %d refused", snap, n-bad, bad)
		}
	})
}

func TestQueue_WriteAheadRequiresSpoolPath(t *testing.T) {
	t.Parallel()
	_, err := queue.New(t.Context(), "no-spool", &refusingSender{}, queue.Settings{WriteAhead: true}, slog.New(slog.DiscardHandler))
	if err == nil {
		t.Fatal("queue.New(WriteAhead: true) without SpoolPath succeeded, want error")
	}
}

const walKillChildEnv = "O2ROUTER_QUEUE_WAL_KILL_CHILD"

type blockingWALSender struct{}

func (blockingWALSender) SendRaw(ctx context.Context, _ []queue.Item) (map[string]string, error) {
	fmt.Println("in_flight")
	<-ctx.Done()
	return nil, ctx.Err()
}

func (blockingWALSender) Close() error { return nil }

// TestQueue_WriteAheadSurvivesKill kills a process while its first write-ahead
// batch is mid-flight inside SendRaw (without calling Close) and checks that a
// fresh Queue opened on the same spool delivers every event from both the
// in-flight batch and the subsequent batch flushed on that tick.
func TestQueue_WriteAheadSurvivesKill(t *testing.T) {
	if path := os.Getenv(walKillChildEnv); path != "" {
		q, err := queue.New(context.Background(), "wal-child", blockingWALSender{}, queue.Settings{
			FlushEvery:  20 * time.Millisecond,
			BatchSize:   4,
			SendTimeout: 30 * time.Second,
			SpoolPath:   path,
			WriteAhead:  true,
		}, slog.New(slog.DiscardHandler))
		if err != nil {
			fmt.Println("error:", err)
			os.Exit(1)
		}
		for i := range 6 {
			q.Enqueue("wa-"+strconv.Itoa(i), time.Now().UTC(), map[string]int{"i": i})
		}
		select {}
	}
	t.Parallel()

	path := filepath.Join(t.TempDir(), "wal.spool.db")
	cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestQueue_WriteAheadSurvivesKill$")
	cmd.Env = append(os.Environ(), walKillChildEnv+"="+path)
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}

	sawInFlight := false
	lines := bufio.NewScanner(out)
	for lines.Scan() {
		if lines.Text() == "in_flight" {
			sawInFlight = true
			break
		}
	}
	if !sawInFlight {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		t.Fatal("child never reached SendRaw")
	}
	if err := cmd.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	_ = cmd.Wait()

	rcv, srv := newReceiver(t)
	q, err := queue.New(t.Context(), "wal-replay", httpSender{client: srv.Client(), url: srv.URL + "/wal"}, queue.Settings{
		FlushEvery:   20 * time.Millisecond,
		BatchSize:    4,
		SpoolPath:    path,
		WriteAhead:   true,
		DrainTimeout: 2 * time.Second,
	}, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatalf("reopen queue after kill: %v", err)
	}
	if err := q.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	snap := q.Snapshot()
	if !snap.WriteAhead || snap.DeliveredTotal != 6 || snap.SpoolWaiting != 0 || snap.DroppedTotal != 0 {
		t.Fatalf("snapshot after replay = %+v, want 6 delivered, 0 waiting, write_ahead=true", snap)
	}
	rcv.mu.Lock()
	defer rcv.mu.Unlock()
	for i := range 6 {
		id := "wa-" + strconv.Itoa(i)
		if rcv.delivered[id] != 1 {
			t.Fatalf("event %s delivered %d times, want 1", id, rcv.delivered[id])
		}
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("empty write-ahead spool left behind after Close: %v", err)
	}
}

type orderedRefusingSender struct {
	mu         sync.Mutex
	bad        map[string]bool
	wholeBatch bool
	order      []string
}

func (s *orderedRefusingSender) SendRaw(_ context.Context, items []queue.Item) (map[string]string, error) {
	named := map[string]string{}
	for _, it := range items {
		if s.bad[it.EventID] {
			named[it.EventID] = "bad"
		}
	}
	if len(named) > 0 && s.wholeBatch {
		return nil, queue.ErrBatchRefused
	}
	s.mu.Lock()
	for _, it := range items {
		if _, bad := named[it.EventID]; !bad {
			s.order = append(s.order, it.EventID)
		}
	}
	s.mu.Unlock()
	return named, nil
}

func (*orderedRefusingSender) Close() error { return nil }

func TestQueue_WriteAheadBisectionAndFIFO(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "fifo.spool.db")

	// Pre-populate spool with 2 waiting rows while the sink is down.
	rcv, srv := newReceiver(t)
	rcv.set(true, false)
	seed, err := queue.New(t.Context(), "seed", httpSender{client: srv.Client(), url: srv.URL + "/seed"}, queue.Settings{
		FlushEvery:   time.Hour,
		SpoolPath:    path,
		WriteAhead:   true,
		DrainTimeout: time.Second,
	}, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	seed.Enqueue("old-0", time.Now().UTC(), 0)
	seed.Enqueue("old-1", time.Now().UTC(), 1)
	if err := seed.Close(); err != nil {
		t.Fatal(err)
	}
	if snap := seed.Snapshot(); snap.SpoolWaiting != 2 {
		t.Fatalf("seed snapshot = %+v, want 2 waiting", snap)
	}

	// Reopen in write-ahead mode, enqueue new events including one bad event,
	// and verify FIFO ordering plus clean bisection of pre-spooled rows.
	sender := &orderedRefusingSender{bad: map[string]bool{"new-1": true}, wholeBatch: true}
	q, err := queue.New(t.Context(), "wal-fifo", sender, queue.Settings{
		FlushEvery:   time.Hour,
		BatchSize:    4,
		SpoolPath:    path,
		WriteAhead:   true,
		DrainTimeout: 2 * time.Second,
	}, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	q.Enqueue("new-0", time.Now().UTC(), 2)
	q.Enqueue("new-1", time.Now().UTC(), 3)
	q.Enqueue("new-2", time.Now().UTC(), 4)
	if err := q.Close(); err != nil {
		t.Fatal(err)
	}

	snap := q.Snapshot()
	if snap.DeliveredTotal != 4 || snap.RefusedTotal != 1 || snap.SpoolWaiting != 0 || snap.SpoolRefused != 1 {
		t.Fatalf("snapshot = %+v, want 4 delivered, 1 refused, 0 waiting, 1 spool_refused", snap)
	}
	wantOrder := []string{"old-0", "old-1", "new-0", "new-2"}
	if !slices.Equal(sender.order, wantOrder) {
		t.Fatalf("delivery order = %v, want %v", sender.order, wantOrder)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("spool holding refused row was removed on Close: %v", err)
	}
}

func TestQueue_WriteAheadSpoolFullStillDeliversWhenHealthy(t *testing.T) {
	t.Parallel()
	rcv, srv := newReceiver(t)
	path := filepath.Join(t.TempDir(), "tiny.spool.db")
	q, err := queue.New(t.Context(), "tiny", httpSender{client: srv.Client(), url: srv.URL + "/tiny"}, queue.Settings{
		FlushEvery:    time.Hour,
		SpoolPath:     path,
		SpoolMaxBytes: 4, // smaller than any serialized event
		WriteAhead:    true,
		DrainTimeout:  2 * time.Second,
	}, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	q.Enqueue("e-0", time.Now().UTC(), map[string]string{"payload": "exceeds-4-bytes"})
	q.Enqueue("e-1", time.Now().UTC(), map[string]string{"payload": "exceeds-4-bytes"})
	if err := q.Close(); err != nil {
		t.Fatal(err)
	}
	snap := q.Snapshot()
	if snap.DeliveredTotal != 2 || snap.DroppedTotal != 0 || len(rcv.delivered) != 2 {
		t.Fatalf("snapshot = %+v, delivered = %v, want 2 delivered and 0 dropped", snap, rcv.delivered)
	}
}
