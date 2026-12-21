package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"slices"
	"strings"
	"time"
)

var armNames = [...]string{"direct", "o2router"}

type report struct {
	Revision string    `json:"revision"`
	Dirty    bool      `json:"dirty"`
	Hardware hardware  `json:"hardware"`
	Samples  int       `json:"samples_per_arm_and_protocol"`
	Stage    string    `json:"stage"`
	Cases    []cell    `json:"cases,omitempty"`
	Recovery *recovery `json:"recovery,omitempty"`
}

type cell struct {
	hashes        [len(workloads)]string
	Profile       string         `json:"profile"`
	Tracing       bool           `json:"tracing"`
	TraceExports  int64          `json:"otlp_trace_exports"`
	PeakRSSBytes  int64          `json:"gateway_peak_rss_bytes,omitempty"`
	Stage         string         `json:"stage"`
	Accounting    string         `json:"preflight_accounting"`
	Preflight     []preflight    `json:"preflight,omitempty"`
	TimingFailure *timingFailure `json:"timing_failure,omitempty"`
	Timings       []timing       `json:"timings,omitempty"`
}

type hardware struct {
	OS          string `json:"os"`
	Arch        string `json:"arch"`
	LogicalCPUs int    `json:"logical_cpus"`
	GOMAXPROCS  int    `json:"gomaxprocs"`
	GoVersion   string `json:"go_version"`
}

type preflight struct {
	Protocol       string       `json:"protocol"`
	Direct         parseOutcome `json:"direct"`
	O2Router       parseOutcome `json:"o2router"`
	ContentMatched bool         `json:"content_matched"`
	Correlated     bool         `json:"correlation_verified"`
}

type timingFailure struct {
	Protocol string `json:"protocol"`
	Arm      string `json:"arm"`
	parseOutcome
}

type timing struct {
	Protocol     string       `json:"protocol"`
	Arm          string       `json:"arm"`
	Count        int          `json:"sample_count"`
	CompletionUS percentiles  `json:"completion_us"`
	TTFTUS       *percentiles `json:"ttft_us,omitempty"`
}

type percentiles struct {
	P50 float64  `json:"p50"`
	P95 float64  `json:"p95"`
	P99 *float64 `json:"p99,omitempty"`
}

func newReport(samples int) report {
	r := report{
		Revision: "unknown",
		Hardware: hardware{runtime.GOOS, runtime.GOARCH, runtime.NumCPU(), runtime.GOMAXPROCS(0), runtime.Version()},
		Samples:  samples,
		Stage:    "setup",
	}
	if info, ok := debug.ReadBuildInfo(); ok {
		for _, setting := range info.Settings {
			switch setting.Key {
			case "vcs.revision":
				r.Revision = setting.Value
			case "vcs.modified":
				r.Dirty = setting.Value == "true"
			}
		}
	}
	return r
}

type timings struct {
	completion, ttft []time.Duration
}

func newTimings(count int, stream bool) timings {
	t := timings{completion: make([]time.Duration, 0, count)}
	if stream {
		t.ttft = make([]time.Duration, 0, count)
	}
	return t
}

func (t *timings) add(r response) {
	t.completion = append(t.completion, r.completion)
	if t.ttft != nil {
		t.ttft = append(t.ttft, r.ttft)
	}
}

func (t timings) summary(protocol, arm string) timing {
	row := timing{Protocol: protocol, Arm: arm, Count: len(t.completion), CompletionUS: summarize(t.completion)}
	if len(t.ttft) != 0 {
		p := summarize(t.ttft)
		row.TTFTUS = &p
	}
	return row
}

func summarize(samples []time.Duration) percentiles {
	slices.Sort(samples)
	at := func(pct int) float64 {
		rank := (len(samples)*pct + 99) / 100
		return float64(samples[rank-1]) / float64(time.Microsecond)
	}
	p := percentiles{P50: at(50), P95: at(95)}
	if len(samples) > 2000 {
		p99 := at(99)
		p.P99 = &p99
	}
	return p
}

func (r report) markdown() string {
	var b strings.Builder
	fmt.Fprintf(&b, "# Local O2 Router HTTP and SSE benchmark\n\n"+
		"Revision: `%s` (dirty: %t)  \n"+
		"Environment: %s/%s, %d logical CPUs, GOMAXPROCS=%d, %s  \n"+
		"Requested samples per arm and protocol: %d  \n"+
		"Stage: %s\n\nUncalibrated local fixture measurements, not production capacity.\n", r.Revision, r.Dirty, r.Hardware.OS, r.Hardware.Arch,
		r.Hardware.LogicalCPUs, r.Hardware.GOMAXPROCS, r.Hardware.GoVersion, r.Samples, r.Stage)
	for _, row := range r.Cases {
		row.writeMarkdown(&b)
	}
	if f := r.Recovery; f != nil {
		fmt.Fprintf(&b, "\n## Local fault probes\n\nStage: %s. Admission refusals: %d of %d contenders. "+
			"Lost replica attempts: %d. Survivor completions: %d. Time from kill to successful retry: %d µs. "+
			"Spool rows before restart: %d. Replayed requests: %d. Catch-up from receiver restore: %d µs.\n",
			f.Stage, f.Refused, f.Contenders, f.LostAttempts, f.SurvivorCompletions, f.FailoverUS, f.Backlog, f.Replayed, f.CatchupUS)
	}
	return b.String()
}

func (r cell) writeMarkdown(b *strings.Builder) {
	fmt.Fprintf(b, "\n## %s, tracing %t\n\nStage: %s. Preflight accounting: %s. "+
		"Gateway lifetime peak RSS: %d bytes. OTLP trace exports: %d.\n", r.Profile, r.Tracing, r.Stage, r.Accounting, r.PeakRSSBytes, r.TraceExports)
	if len(r.Preflight) != 0 {
		b.WriteString("\n| Protocol | Direct parse | O2 Router parse | Output matched | Correlation verified |\n" +
			"| --- | --- | --- | --- | --- |\n")
		for _, p := range r.Preflight {
			fmt.Fprintf(b, "| %s | %s (%d) | %s (%d) | %t | %t |\n", p.Protocol,
				p.Direct.Outcome, p.Direct.Status, p.O2Router.Outcome, p.O2Router.Status, p.ContentMatched, p.Correlated)
		}
	}
	if r.TimingFailure != nil {
		f := r.TimingFailure
		fmt.Fprintf(b, "\nTimed %s request to %s failed: %s (%d).\n", f.Protocol, f.Arm, f.Outcome, f.Status)
	}
	if len(r.Timings) != 0 {
		b.WriteString("\nLatencies in microseconds (nearest-rank percentiles).\n\n" +
			"| Protocol | Arm | Samples | Completion p50 / p95 / p99 | TTFT p50 / p95 / p99 |\n" +
			"| --- | --- | ---: | --- | --- |\n")
		for _, t := range r.Timings {
			fmt.Fprintf(b, "| %s | %s | %d | %s | %s |\n",
				t.Protocol, t.Arm, t.Count, (&t.CompletionUS).format(), t.TTFTUS.format())
		}
	}
}

func (p *percentiles) format() string {
	if p == nil {
		return "n/a"
	}
	p99 := "n/a"
	if p.P99 != nil {
		p99 = fmt.Sprintf("%.3f", *p.P99)
	}
	return fmt.Sprintf("%.3f / %.3f / %s", p.P50, p.P95, p99)
}

func writeReports(output, state string, r report) error {
	raw, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return errors.New("encode benchmark summary failed")
	}
	for _, file := range []struct {
		name string
		data []byte
	}{
		{"summary.json", append(raw, '\n')},
		{"summary.md", []byte(r.markdown())},
	} {
		tmp := filepath.Join(state, file.name)
		if os.WriteFile(tmp, file.data, 0o600) != nil || os.Rename(tmp, filepath.Join(output, file.name)) != nil {
			return errors.New("write benchmark summaries failed")
		}
	}
	return nil
}
