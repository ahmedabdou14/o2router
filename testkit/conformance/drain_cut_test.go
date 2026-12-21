package conformance_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"math"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/maximhq/bifrost/core/schemas"

	"github.com/ahmedabdou14/o2router/gateway"
	"github.com/ahmedabdou14/o2router/plugins/limits"
	"github.com/ahmedabdou14/o2router/plugins/usage"
	"github.com/ahmedabdou14/o2router/testkit"
)

func TestDrainCutOnSIGTERM(t *testing.T) {
	const dirKey = "O2ROUTER_TEST_DRAIN_APP_DIR"
	const portKey = "O2ROUTER_TEST_DRAIN_PORT"
	if dir := os.Getenv(dirKey); dir != "" {
		port, err := strconv.Atoi(os.Getenv(portKey))
		if err != nil {
			t.Fatal(err)
		}
		log := slog.New(slog.DiscardHandler)
		up, err := usage.New(t.Context(), usage.Config{Sinks: []usage.SinkConfig{{Type: "jsonl", Path: filepath.Join(dir, "events")}}}, nil, log)
		if err != nil {
			t.Fatal(err)
		}
		lp, err := limits.New(limits.Config{Rules: []limits.ScopeRule{{Scope: "global", MaxInFlight: 1}}}, log)
		if err != nil {
			t.Fatal(err)
		}
		g, err := gateway.New(gateway.WithLogger(log), gateway.WithAppDir(dir), gateway.WithListen("127.0.0.1", port), gateway.WithDrainTimeout(250*time.Millisecond),
			gateway.WithPlugin(lp, schemas.PluginPlacementPostBuiltin, -500), gateway.WithPlugin(up, schemas.PluginPlacementPostBuiltin, math.MaxInt))
		if err != nil {
			t.Fatal(err)
		}
		if err := g.Run(t.Context()); err != nil {
			t.Fatal(err)
		}
		if st := lp.Status(); st["in_flight"] != int64(0) || st["admitted_total"] != int64(1) {
			t.Fatalf("limits: %+v", st)
		}
		return
	}
	h := testkit.Prepare(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if handleModelsList(w, r) {
			return
		}
		_ = mustReadBody(t, r)
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, `data: {"id":"c","model":"gpt-4o","choices":[{"index":0,"delta":{"content":"visible"}}],"usage":{"prompt_tokens":12,"completion_tokens":3,"total_tokens":15}}`+"\n\n")
		w.(http.Flusher).Flush()
		select {
		case <-r.Context().Done():
		case <-time.After(9 * time.Second):
			t.Error("upstream left running after drain")
		}
	}))
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	port := ln.Addr().(*net.TCPAddr).Port
	if err := ln.Close(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestDrainCutOnSIGTERM$", "-test.count=1")
	cmd.Env = append(os.Environ(), dirKey+"="+h.AppDir, portKey+"="+strconv.Itoa(port))
	var output bytes.Buffer
	cmd.Stdout, cmd.Stderr = &output, &output
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if cmd.ProcessState == nil {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
	}()
	base := "http://" + addr
	waitCondition(t, 6*time.Second, "drain test gateway", func() bool {
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, base+"/livez", nil)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			return false
		}
		_ = resp.Body.Close()
		return resp.StatusCode == http.StatusOK
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/v1/chat/completions", strings.NewReader(streamChat))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	reader := bufio.NewReader(resp.Body)
	line, err := reader.ReadString('\n')
	if err != nil || resp.StatusCode != http.StatusOK || !strings.Contains(line, "visible") {
		t.Fatalf("first chunk: %s (%v)", line, err)
	}
	if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	rest, err := io.ReadAll(reader)
	if !errors.Is(err, io.ErrUnexpectedEOF) || bytes.Contains(rest, []byte("[DONE]")) {
		t.Fatalf("drain end: %q, err=%v", rest, err)
	}
	if err := cmd.Wait(); err != nil {
		t.Fatalf("gateway: %v: %s", err, output.String())
	}
	raw, err := os.ReadFile(filepath.Join(h.AppDir, "events"))
	if err != nil {
		t.Fatal(err)
	}
	var event usage.Event
	// Unmarshal rejects trailing rows, including a second copy of this event.
	if err := json.Unmarshal(raw, &event); err != nil {
		t.Fatal(err)
	}
	if event.Outcome != usage.OutcomePartial || event.InputTokens != 12 || event.OutputTokens != 3 {
		t.Fatalf("drain settlement: %+v", event)
	}
}
