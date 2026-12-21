//go:build live_compose

package compose_test

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestTraceCanary(t *testing.T) {
	serve(t, ":8091", proxy("mock:8090"), false)
	marker := "probe-" + rand.Text()
	id := chat(t, marker)
	require.NoError(t, os.WriteFile("/tmp/marker", []byte(marker), 0o600))
	require.NoError(t, os.WriteFile("/tmp/trace-request", []byte(id), 0o600))
	checkDBs(t, marker)
}

func read(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	require.NotEmpty(t, data, path)
	return data
}

func checkDBs(t *testing.T, marker string) {
	t.Helper()
	for _, name := range []string{"config.db", "logs.db"} {
		path := filepath.Join("/gateway-data", name)
		require.False(t, retained(read(t, path), marker), "canary in %s", name)
		for _, suffix := range []string{"-wal", "-shm"} {
			data, err := os.ReadFile(path + suffix)
			if os.IsNotExist(err) {
				continue
			}
			require.NoError(t, err)
			require.False(t, retained(data, marker), "canary in %s%s", name, suffix)
		}
	}
}

func TestRetainedData(t *testing.T) {
	marker := string(read(t, "/tmp/marker"))
	logs, err := io.ReadAll(os.Stdin)
	require.NoError(t, err)
	require.NotEmpty(t, logs, "capture API and UI container logs")
	require.False(t, retained(logs, marker), "canary in container logs")
	checkDBs(t, marker)

	usage := read(t, "/gateway-data/usage.jsonl")
	require.False(t, retained(usage, marker), "canary in usage JSONL")
	drainedID := string(read(t, "/tmp/drain-id"))
	var settled int
	for line := range bytes.Lines(usage) {
		var event struct {
			RequestID string `json:"request_id"`
			Outcome   string `json:"outcome"`
			Tokens    int    `json:"output_tokens"`
		}
		require.NoError(t, json.Unmarshal(line, &event))
		if event.RequestID == drainedID {
			require.Equal(t, "success", event.Outcome)
			require.Positive(t, event.Tokens)
			settled++
		}
	}
	require.Equal(t, 1, settled, "in-flight request must settle once before exit")
	checkTraces(t, string(read(t, "/tmp/trace-request")), marker)
}

func observe(t *testing.T, method, path, body string, out any) int {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), method, "http://openobserve:5080/api/default/"+path, strings.NewReader(body))
	require.NoError(t, err)
	req.SetBasicAuth("dev@o2router.local", "O2Router-dev-only-1")
	req.Header.Set("Content-Type", "application/json")
	r, err := (&http.Client{Timeout: 10 * time.Second}).Do(req)
	require.NoError(t, err)
	defer r.Body.Close()
	if r.StatusCode == http.StatusOK {
		require.NoError(t, json.NewDecoder(r.Body).Decode(out))
	}
	return r.StatusCode
}

func checkTraces(t *testing.T, id, marker string) {
	t.Helper()
	info, err := os.Stat("/tmp/marker")
	require.NoError(t, err)
	start := info.ModTime().Add(-time.Minute).UnixMicro()
	deadline := time.Now().Add(90 * time.Second)
	last := "stream not visible"
	for time.Now().Before(deadline) {
		var stream struct {
			Schema []struct{ Name string }
		}
		status := observe(t, "GET", "streams/default/schema?type=traces", "", &stream)
		switch status {
		case 400, 404:
			last = fmt.Sprintf("schema HTTP %d", status)
		case 200:
			var fields []string
			for _, f := range stream.Schema {
				fields = append(fields, f.Name)
			}
			last = traceEvidence(t, fields, start, id, marker)
			if last == "" {
				return
			}
		default:
			t.Fatalf("unexpected schema HTTP status %d", status)
		}
		time.Sleep(time.Second)
	}
	t.Fatalf("no trace evidence for request %s: %s", id, last)
}

func traceEvidence(t *testing.T, fields []string, start int64, id, marker string) string {
	t.Helper()
	for _, field := range []string{"trace_id", "span_id", "reference_parent_span_id", "bifrost_request_id"} {
		if !slices.Contains(fields, field) {
			return "schema missing " + field
		}
	}
	var cols []string
	for _, field := range fields {
		cols = append(cols, `"`+strings.ReplaceAll(field, `"`, `""`)+`"`)
	}
	query, err := json.Marshal(map[string]any{"query": map[string]any{
		"sql": `SELECT ` + strings.Join(cols, ",") + ` FROM "default"`, "size": 1000,
		"start_time": start, "end_time": time.Now().Add(time.Minute).UnixMicro(),
	}})
	require.NoError(t, err)
	var page struct {
		Hits    []json.RawMessage
		Partial bool `json:"is_partial"`
		Total   int
	}
	require.Equal(t, 200, observe(t, "POST", "_search?type=traces", string(query), &page))
	require.False(t, page.Partial)
	require.Less(t, len(page.Hits), 1000, "fresh fixture trace stream exceeded page limit")
	require.LessOrEqual(t, page.Total, len(page.Hits), "incomplete trace page")
	for _, row := range page.Hits {
		require.False(t, retained(row, marker), "canary in OpenObserve trace stream")
	}
	if !linked(t, page.Hits, id) {
		return fmt.Sprintf("%d rows, missing request root or linked child", len(page.Hits))
	}
	return ""
}
