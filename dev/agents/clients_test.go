//go:build agentsmoke && (linux || darwin)

package agents_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"log/slog"
	"math"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/maximhq/bifrost/core/schemas"

	"github.com/ahmedabdou14/o2router/gateway"
	"github.com/ahmedabdou14/o2router/internal/settle"
	"github.com/ahmedabdou14/o2router/plugins/usage"
	"github.com/ahmedabdou14/o2router/testkit"
)

type observedUsage struct {
	*usage.Plugin
	output chan struct{}
	once   sync.Once
}

func (p *observedUsage) PostLLMHook(ctx *schemas.BifrostContext, resp *schemas.BifrostResponse, e *schemas.BifrostError) (*schemas.BifrostResponse, *schemas.BifrostError, error) {
	resp, e, err := p.Plugin.PostLLMHook(ctx, resp, e)
	if e == nil && settle.HasOutput(resp) {
		p.once.Do(func() { close(p.output) })
	}
	return resp, e, err
}

func TestClients(t *testing.T) {
	for _, client := range []string{"claude", "codex", "opencode"} {
		for _, mode := range []string{"read", "interrupt"} {
			t.Run(client+"/"+mode, func(t *testing.T) { checkClient(t, client, mode) })
		}
	}
}

func checkClient(t *testing.T, client, mode string) {
	t.Helper()
	engine, model := os.Getenv("AGENT_ENGINE_URL"), os.Getenv("AGENT_MODEL")
	if engine == "" || model == "" {
		t.Fatal("run via npm test in dev/agents")
	}
	var rows bytes.Buffer
	p, err := usage.NewWithSinks(t.Context(), usage.Config{Enabled: true, FlushEvery: 10 * time.Millisecond},
		[]usage.NamedSink{{Name: "smoke", Sink: usage.NewJSONLSink(&rows)}}, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	probe := &observedUsage{Plugin: p, output: make(chan struct{})}
	h := testkit.PrepareEngine(t, engine, []string{model}, gateway.WithPlugin(probe, schemas.PluginPlacementPostBuiltin, math.MaxInt))
	if err := h.Gateway.Bootstrap(t.Context()); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := h.Gateway.Server().Server
	go func() { _ = server.Serve(ln) }()
	t.Cleanup(func() { _ = server.Shutdown(); _ = ln.Close() })

	work, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	home := t.TempDir()
	marker := make([]byte, 12)
	if _, err := rand.Read(marker); err != nil {
		t.Fatal(err)
	}
	token := fmt.Sprintf("O2ROUTER_MARKER_%x", marker)
	file := filepath.Join(work, "marker.txt")
	if err := os.WriteFile(file, []byte(token+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	instruction := fmt.Sprintf("Use the read tool once to read the file at %q.", file)
	if client == "codex" {
		instruction = `Use exec_command once with only the cmd argument set to "cat marker.txt".`
	}
	prompt := fmt.Sprintf("O2 Router %s read check. %s Then reply with the file contents.", client, instruction)
	if mode == "interrupt" {
		prompt = "O2 Router interrupt check. Write a long story in at least 500 words. Use no tools."
	}
	launcher, err := filepath.Abs("client.mjs")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 25*time.Minute)
	defer cancel()
	node := os.Getenv("AGENT_NODE")
	cmd := exec.CommandContext(ctx, node, launcher, client, "http://"+ln.Addr().String(), "openai/"+model, prompt)
	cmd.Dir = work
	cmd.Env = []string{"HOME=" + home, "PATH=" + filepath.Dir(node) + ":/usr/bin:/bin", "TERM=dumb"}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	cmd.WaitDelay = 5 * time.Second
	var output bytes.Buffer
	cmd.Stdout = &output
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	want, outcome := 2, usage.OutcomeSuccess
	if mode == "interrupt" {
		want, outcome = 1, usage.OutcomePartial
		select {
		case <-probe.output:
		case err := <-done:
			t.Fatalf("client exited before stream output: %v", err)
		}
		if err := syscall.Kill(-cmd.Process.Pid, syscall.SIGINT); err != nil {
			t.Fatal(err)
		}
		select {
		case <-done:
		case <-time.After(40 * time.Second):
			cancel()
			<-done
			t.Fatal("client did not exit after SIGINT")
		}
	} else if err := <-done; err != nil {
		t.Fatalf("client read failed: %v", err)
	} else if !answerContains(client, output.Bytes(), token) {
		t.Fatal("client answer did not contain the marker from the file")
	}

	// Settlement must precede server shutdown, or a drain could masquerade as
	// cancellation by the client. Count every delivered event after flushing.
	deadline := time.Now().Add(10 * time.Second)
	for {
		st := p.Status()
		if st["open_requests"] == 0 && st["settled_total"] == int64(want) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("want %d settlements before teardown: %v", want, st)
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err := server.Shutdown(); err != nil {
		t.Fatal(err)
	}
	if err := h.Gateway.Close(); err != nil {
		t.Fatal(err)
	}
	events := bytes.FieldsFunc(bytes.TrimSpace(rows.Bytes()), func(r rune) bool { return r == '\n' })
	if len(events) != want {
		t.Fatalf("want %d usage events, got %d: %s", want, len(events), rows.Bytes())
	}
	requestType := string(schemas.ResponsesStreamRequest)
	if client == "opencode" {
		requestType = string(schemas.ChatCompletionStreamRequest)
	}
	seen := make(map[string]bool)
	for _, data := range events {
		var event usage.Event
		if err := json.Unmarshal(data, &event); err != nil {
			t.Fatal(err)
		}
		if event.ID == "" || seen[event.ID] {
			t.Fatalf("missing or duplicate usage event ID: %q", event.ID)
		}
		seen[event.ID] = true
		if event.Outcome != outcome || event.Model != model || event.Provider != "openai" || event.RequestType != requestType {
			t.Fatalf("unexpected %s usage: %+v", mode, event)
		}
		if mode == "read" && (event.InputTokens+event.CachedInputTokens == 0 || event.OutputTokens == 0) {
			t.Fatalf("missing completed token counts: %+v", event)
		}
		t.Logf("%s: %s (%d input, %d output)", event.RequestType, event.Outcome, event.InputTokens, event.OutputTokens)
	}
}

// Codex and Claude emit only the final answer on stdout; OpenCode interleaves
// text and tool events. The marker in a tool result alone is not an answer.
func answerContains(client string, stdout []byte, marker string) bool {
	if client != "opencode" {
		return bytes.Contains(stdout, []byte(marker))
	}
	for line := range bytes.Lines(stdout) {
		var event struct {
			Type string `json:"type"`
			Part struct {
				Text string `json:"text"`
			} `json:"part"`
		}
		if json.Unmarshal(line, &event) == nil && event.Type == "text" && strings.Contains(event.Part.Text, marker) {
			return true
		}
	}
	return false
}
