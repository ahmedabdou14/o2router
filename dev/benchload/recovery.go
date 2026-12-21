package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ahmedabdou14/o2router/plugins/usage"
)

type recovery struct {
	Stage               string `json:"stage"`
	Contenders          int    `json:"admission_contenders"`
	Refused             int    `json:"admission_refusals"`
	LostAttempts        int    `json:"lost_replica_attempts"`
	SurvivorCompletions int    `json:"survivor_completions"`
	FailoverUS          int64  `json:"client_failover_us,omitempty"`
	Backlog             int    `json:"spooled_before_restart"`
	Replayed            int    `json:"replayed_requests"`
	CatchupUS           int64  `json:"spool_catchup_us,omitempty"`
}

type outage struct {
	online   atomic.Bool
	failed   atomic.Int64
	mu       sync.Mutex
	receipts map[string]string
}

func (s *outage) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !s.online.Load() {
		s.failed.Add(1)
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	var batch struct{ Events []usage.Event }
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&batch) != nil || len(batch.Events) == 0 {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, ev := range batch.Events {
		if ev.ID != "" && ev.RequestID != "" && ev.Outcome == usage.OutcomeSuccess {
			s.receipts[ev.RequestID] = ev.ID
		}
	}
}

func (f *fixtures) faultReplica(ctx context.Context, state, receiver string) (*replica, *http.Client, error) {
	p, err := reserve(ctx, state, f.mock.URL, "", f.hash)
	if err != nil {
		return nil, nil, err
	}
	client, err := p.targets.client(f.key)
	if err == nil {
		err = p.configureMeter(f.hash, receiver)
	}
	if err == nil {
		err = p.start(ctx)
	}
	if err != nil {
		p.close()
		return nil, nil, errors.New("prepare recovery worker failed")
	}
	return p, client, nil
}

func (f *fixtures) probeRecovery(ctx context.Context, state string, result *recovery) error {
	result.Stage = "setup"
	sink := &outage{receipts: make(map[string]string)}
	webhook := httptest.NewServer(sink)
	defer webhook.Close()
	a, ac, err := f.faultReplica(ctx, state, webhook.URL)
	if err != nil {
		return err
	}
	defer a.close()
	defer ac.CloseIdleConnections()
	b, bc, err := f.faultReplica(ctx, state, "")
	if err != nil {
		return err
	}
	defer b.close()
	defer bc.CloseIdleConnections()
	result.Stage = "admission"
	if err := f.probeAdmission(ctx, bc, b.targets.o2router, result); err != nil {
		return err
	}
	result.Stage = "outage"
	var expected []string
	for _, w := range workloads {
		r := exchange(ctx, ac, a.targets.o2router, w, "")
		if r.Outcome != outcomeComplete || r.requestID == "" {
			return errors.New("replica failed during receiver outage")
		}
		expected = append(expected, r.requestID)
	}
	spool := filepath.Join(a.dir, "recovery.db")
	if !until(ctx, func() bool {
		n, ok := spoolRows(ctx, spool)
		return sink.failed.Load() > 0 && ok && n == len(expected)
	}) {
		return errors.New("failed receiver did not produce the expected disk backlog")
	}
	result.Backlog = len(expected)
	result.Stage = "replica-loss"
	start := time.Now()
	if _, err := a.stop(true); err != nil {
		return err
	}
	_ = a.listener.Close()
	if lost := exchange(ctx, ac, a.targets.o2router, workloads[1], ""); lost.Outcome != "request_failed" {
		return errors.New("lost replica remained reachable")
	}
	result.LostAttempts++
	if retry := exchange(ctx, bc, b.targets.o2router, workloads[1], ""); retry.Outcome != outcomeComplete {
		return errors.New("surviving replica did not complete the retry")
	}
	result.SurvivorCompletions++
	result.FailoverUS = time.Since(start).Microseconds()
	bc.CloseIdleConnections()
	if _, err := b.stop(false); err != nil {
		return err
	}
	return sink.checkReplay(ctx, a.dir, f.mock.URL, expected, result)
}

func (s *outage) checkReplay(ctx context.Context, dir, mockURL string, expected []string, result *recovery) error {
	result.Stage = "spool-replay"
	replacement, err := reserveSocket(ctx, dir, mockURL)
	if err != nil {
		return err
	}
	defer replacement.close()
	// Restore the receiver after the replacement is serving. Backoff and
	// spool drain, not bootstrap time, are included in the catch-up interval.
	if err := replacement.start(ctx); err != nil {
		return err
	}
	start := time.Now()
	s.online.Store(true)
	if !until(ctx, func() bool {
		s.mu.Lock()
		defer s.mu.Unlock()
		if len(s.receipts) != len(expected) {
			return false
		}
		ids := make(map[string]bool)
		for _, id := range expected {
			receipt := s.receipts[id]
			if receipt == "" || ids[receipt] {
				return false
			}
			ids[receipt] = true
		}
		n, ok := spoolRows(ctx, filepath.Join(dir, "recovery.db"))
		return ok && n == 0
	}) {
		return errors.New("replacement did not deliver the expected backlog and empty its spool")
	}
	result.Replayed = len(expected)
	result.CatchupUS = time.Since(start).Microseconds()
	if _, err := replacement.stop(false); err != nil {
		return err
	}
	result.Stage = outcomeComplete
	return nil
}

func spoolRows(ctx context.Context, path string) (int, bool) {
	if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
		return 0, true // the queue removes an empty spool
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return 0, false
	}
	u := url.URL{Scheme: "file", Path: abs, RawQuery: "mode=ro"}
	db, err := sql.Open("sqlite3", u.String())
	if err != nil {
		return 0, false
	}
	defer func() { _ = db.Close() }()
	var n int
	err = db.QueryRowContext(ctx, "SELECT count(*) FROM waiting").Scan(&n)
	return n, err == nil
}

func (f *fixtures) probeAdmission(ctx context.Context, c *http.Client, target string, result *recovery) error {
	hold := &gate{make(chan struct{}), make(chan struct{})}
	f.pause.Store(hold)
	var release sync.Once
	unblock := func() { release.Do(func() { close(hold.release) }) }
	defer unblock()
	first := make(chan response, 1)
	go func() { first <- exchange(ctx, c, target, workloads[0], "") }()
	select {
	case <-hold.entered:
	case <-first:
		return errors.New("first admission probe did not reach the mock")
	case <-ctx.Done():
		return errors.New("admission probe cancelled")
	}
	result.Contenders++
	second := exchange(ctx, c, target, workloads[0], "")
	unblock()
	if second.Status != http.StatusTooManyRequests || (<-first).Outcome != outcomeComplete {
		return errors.New("held request and contender did not produce one completion and one refusal")
	}
	result.Refused++
	return nil
}
