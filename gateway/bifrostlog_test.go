package gateway

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"strings"
	"testing"
)

func TestBifrostLoggerDropsUnsafeArgs(t *testing.T) {
	const canary = "SENSITIVE_CANARY_PROMPT"
	for msg, r := range bifrostRedactions {
		var buf bytes.Buffer
		l := newBifrostLogger(slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug})), slog.LevelDebug)
		args := make([]any, r.keep+1)
		for i := range r.keep {
			args[i] = "safe"
		}
		args[r.keep] = canary
		l.Error(msg, args...)
		if strings.Contains(buf.String(), canary) {
			t.Errorf("template %q leaked its argument: %s", msg, buf.String())
		}
	}
}

func TestBifrostAccessLogKeepsPathOnly(t *testing.T) {
	const path = "/api/logs"
	for _, target := range []string{path, path + "?fixture_name=fixture_value", "https://gateway.example" + path + "?fixture_name=fixture_value#fixture_fragment"} {
		var buf bytes.Buffer
		l := newBifrostLogger(slog.New(slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug})), slog.LevelDebug)
		l.LogHTTPRequest("debug", "request completed").Str("http.target", target).
			Str("http.error", "fixture_error_body").Int("http.status_code", 400).Send()
		var record map[string]any
		if err := json.Unmarshal(buf.Bytes(), &record); err != nil {
			t.Fatal(err)
		}
		if record["url.path"] != path || record["http.response.status_code"] != float64(400) {
			t.Fatalf("missing access fields: %v", record)
		}
		if _, ok := record["url.query"]; ok || strings.Contains(buf.String(), "fixture_") {
			t.Fatal("access log retained query, fragment or response body data")
		}
	}
}
