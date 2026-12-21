package main

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"time"

	"github.com/maximhq/bifrost/core/schemas"

	"github.com/ahmedabdou14/o2router/plugins/usage"
)

type endpoints struct{ direct, o2router string }

func (e endpoints) validate() error {
	var seen netip.Addr
	for _, target := range []string{e.direct, e.o2router} {
		u, err := url.Parse(target)
		if err != nil || u.Scheme != "http" || u.EscapedPath() != chatPath || u.RawQuery != "" ||
			u.ForceQuery || u.Fragment != "" || u.User != nil {
			return errors.New("expected local loopback chat listeners")
		}
		addr, err := netip.ParseAddrPort(u.Host)
		if err != nil || addr.Port() == 0 || !addr.Addr().Unmap().IsLoopback() {
			return errors.New("expected local loopback chat listeners")
		}
		host := addr.Addr().Unmap()
		if host == seen || host.Zone() != "" {
			return errors.New("direct and O2 Router loopback hosts must be distinct and unzoned")
		}
		seen = host
	}
	return nil
}

func checkPreflight(ctx context.Context, res *cell, client *http.Client, targets endpoints, state string) error {
	if err := targets.validate(); err != nil {
		return err
	}
	res.Stage = "preflight"
	var expected [len(workloads)]billable
	ok := true
	for i, w := range workloads {
		directID := rand.Text()
		direct := exchange(ctx, client, targets.direct, w, directID)
		o2router := exchange(ctx, client, targets.o2router, w, "")
		matched := direct.Outcome == outcomeComplete && o2router.Outcome == outcomeComplete && direct.contentHash == o2router.contentHash
		correlated := direct.requestID == "" && o2router.requestID != "" && o2router.requestID != directID
		res.Preflight = append(res.Preflight, preflight{
			Protocol: w.name, Direct: direct.parseOutcome, O2Router: o2router.parseOutcome, ContentMatched: matched, Correlated: correlated,
		})
		ok = ok && matched && correlated
		expected[i] = billable{requestID: o2router.requestID, tokens: o2router.tokens}
		res.hashes[i] = direct.contentHash
	}
	if !ok {
		return errors.New("preflight response or request-ID mismatch; no timed samples taken")
	}

	res.Accounting = "failed"
	if err := reconcile(ctx, state, expected); err != nil {
		return err
	}
	res.Accounting = "verified"
	return nil
}

func collectTimings(ctx context.Context, res *cell, client *http.Client, targets endpoints, count int) error {
	res.Stage = "timing"
	urls := [...]string{targets.direct, targets.o2router}
	var results []timing
	for protocol, w := range workloads {
		t := [2]timings{newTimings(count, w.name == protocolSSE), newTimings(count, w.name == protocolSSE)}
		for i := range count {
			for j := range t {
				// Alternating which arm goes first avoids a fixed ordering bias.
				arm := (i + j) % len(t)
				out := exchange(ctx, client, urls[arm], w, "")
				if out.Outcome == outcomeComplete && out.contentHash != res.hashes[protocol] {
					out.Outcome = "content_mismatch"
				}
				if out.Outcome != outcomeComplete {
					res.TimingFailure = &timingFailure{w.name, armNames[arm], out.parseOutcome}
					return errors.New("timed request failed; no latency summaries published")
				}
				t[arm].add(out)
			}
		}
		for i, samples := range t {
			results = append(results, samples.summary(w.name, armNames[i]))
		}
	}
	res.Timings = results
	return nil
}

type billable struct {
	requestID string
	tokens    tokenCounts
}

func reconcile(ctx context.Context, state string, expected [len(workloads)]billable) error {
	ctx, cancel := context.WithTimeout(ctx, requestTimeout)
	defer cancel()
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for {
		events, err := readJournal(state)
		if err != nil {
			return errors.New("preflight usage journal could not be read; no timed samples taken")
		}
		if len(events) >= len(expected) {
			breakdown := [len(workloads)]schemas.RequestType{schemas.ChatCompletionRequest, schemas.ChatCompletionStreamRequest}
			if len(events) != len(expected) {
				return errors.New("preflight usage journal has extra events; no timed samples taken")
			}
			return matchEvents(events, expected, breakdown)
		}
		select {
		case <-ctx.Done():
			return errors.New("preflight usage journal did not receive both events; no timed samples taken")
		case <-ticker.C:
		}
	}
}

func matchEvents(events []usage.Event, expected [len(workloads)]billable, types [len(workloads)]schemas.RequestType) error {
	for i, bill := range expected {
		failure := "request ID not found"
		for _, e := range events {
			if e.RequestID != bill.requestID {
				continue
			}
			switch {
			case e.ID == "" || e.Outcome != usage.OutcomeSuccess:
				failure = "event did not settle successfully"
			case e.Provider != mockProvider || e.Model != mockModel || e.RequestType != string(types[i]):
				failure = "provider, model or request type mismatch"
			case e.InputTokens <= 0 || e.OutputTokens <= 0 || e.InputTokens != bill.tokens.Input || e.OutputTokens != bill.tokens.Output:
				failure = fmt.Sprintf("token mismatch (event %d/%d, wire %d/%d)", e.InputTokens, e.OutputTokens, bill.tokens.Input, bill.tokens.Output)
			default:
				failure = ""
			}
			break
		}
		if failure != "" {
			return fmt.Errorf("preflight %s usage: %s; no timed samples taken", workloads[i].name, failure)
		}
	}
	return nil
}

func readJournal(state string) ([]usage.Event, error) {
	f, err := os.OpenInRoot(state, journalName)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	dec := json.NewDecoder(io.LimitReader(f, maxResponse))
	var events []usage.Event
	for len(events) <= len(workloads) {
		var event usage.Event
		err := dec.Decode(&event)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, err
		}
		events = append(events, event)
	}
	return events, nil
}
