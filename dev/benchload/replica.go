package main

import (
	"context"
	_ "embed"
	"errors"
	"fmt"
	"io"
	"log"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"syscall"
	"time"

	"go.opentelemetry.io/otel"

	"github.com/ahmedabdou14/o2router/edge"
	"github.com/ahmedabdou14/o2router/gateway"
	"github.com/ahmedabdou14/o2router/plugin"
	"github.com/ahmedabdou14/o2router/plugins/apikeys"
	"github.com/ahmedabdou14/o2router/plugins/cachesalt"
	"github.com/ahmedabdou14/o2router/plugins/compaction"
	"github.com/ahmedabdou14/o2router/plugins/jwtauth"
	"github.com/ahmedabdou14/o2router/plugins/limits"
	"github.com/ahmedabdou14/o2router/plugins/mcpguard"
	"github.com/ahmedabdou14/o2router/plugins/pii"
	"github.com/ahmedabdou14/o2router/plugins/routing"
	"github.com/ahmedabdou14/o2router/plugins/scrub"
	"github.com/ahmedabdou14/o2router/plugins/usage"
)

//go:embed full-plugin.yaml.tmpl
var fullPlugin string

var factories = [...]plugin.Factory{
	scrub.Factory(), jwtauth.Factory(), apikeys.Factory(), routing.Factory(), pii.Factory(),
	compaction.Factory(), limits.Factory(), cachesalt.Factory(), mcpguard.Factory(), usage.Factory(),
}

func isWorker() bool { return len(os.Args) == 2 && os.Args[1] == "--gateway-worker" }

// fd 3 is the reserved listener, fd 4 signals bootstrap, and stdin EOF
// releases the worker even if the driver itself dies.
func worker() int {
	listenerFile := os.NewFile(3, "gateway")
	ln, err := net.FileListener(listenerFile)
	_ = listenerFile.Close()
	if err != nil {
		return 1
	}
	defer func() { _ = ln.Close() }()
	ready := os.NewFile(4, "ready")
	defer func() { _ = ready.Close() }()
	logger := slog.New(slog.DiscardHandler)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _, _ = io.Copy(io.Discard, os.Stdin); cancel() }()
	loaded, err := gateway.LoadFileConfig("o2router.yaml", "")
	if err != nil {
		return 2
	}
	deps := plugin.Deps{Logger: logger, Meter: otel.Meter("o2router"), Status: plugin.NewStatusRegistry()}
	opts := []gateway.Option{gateway.WithAppDir("."), gateway.WithLogger(logger), gateway.WithMeter(deps.Meter), gateway.WithStatusRegistry(deps.Status)}
	for i, f := range factories {
		raw, ok := loaded.File.Plugins[f.Name]
		if !ok {
			continue
		}
		p, err := f.New(ctx, raw, deps)
		if err != nil || p == nil {
			return 10 + i
		}
		opts = append(opts, gateway.WithPlugin(p, f.Placement, f.Order))
		if f.Name == "apikeys" {
			opts = append(opts, gateway.WithEdge(edge.Config{EmitClientIPHeader: true}))
		}
	}
	gw, err := gateway.New(opts...)
	if err != nil || gw.Bootstrap(ctx) != nil {
		return 4
	}
	if err := errors.Join(serveWorker(ctx, gw, ln, ready), gw.Close()); err != nil {
		return 5
	}
	return 0
}

func serveWorker(ctx context.Context, gw *gateway.Gateway, ln net.Listener, ready io.Writer) error {
	server := gw.Server().Server
	// fasthttp otherwise writes its streamed request body warning on every sample.
	server.Logger = log.New(io.Discard, "", 0)
	done := make(chan error, 1)
	go func() { done <- server.Serve(ln) }()
	if _, err := ready.Write([]byte{1}); err != nil {
		return err
	}
	select {
	case <-ctx.Done():
	case err := <-done:
		return errors.Join(err, errors.New("gateway listener stopped unexpectedly"))
	}
	stop, release := context.WithTimeout(context.Background(), requestTimeout)
	defer release()
	shutdownErr := server.ShutdownWithContext(stop)
	_ = ln.Close()
	serveErr := <-done
	if !errors.Is(serveErr, net.ErrClosed) {
		return errors.Join(shutdownErr, serveErr)
	}
	return shutdownErr
}

type replica struct {
	dir      string
	listener *net.TCPListener
	targets  endpoints
	cmd      *exec.Cmd
	input    io.WriteCloser
}

func reserve(ctx context.Context, state, mockURL, traceURL, keyHash string) (*replica, error) {
	dir, err := os.MkdirTemp(state, "replica-")
	if err != nil || writeConfig(dir, mockURL, traceURL, keyHash != "") != nil {
		return nil, errors.New("prepare local gateway configuration failed")
	}
	return reserveSocket(ctx, dir, mockURL)
}

func reserveSocket(ctx context.Context, dir, mockURL string) (*replica, error) {
	ln, err := listenGateway(ctx)
	if err != nil {
		return nil, err
	}
	t := endpoints{mockURL + chatPath, "http://" + ln.Addr().String() + chatPath}
	tcp, ok := ln.(*net.TCPListener)
	if !ok || t.validate() != nil {
		_ = ln.Close()
		return nil, errors.New("invalid loopback endpoints")
	}
	return &replica{dir: dir, listener: tcp, targets: t}, nil
}

func listenGateway(ctx context.Context) (net.Listener, error) {
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp6", "[::1]:0")
	if err != nil {
		// Network-isolated Linux containers may disable IPv6 but still
		// route the entire IPv4 loopback block without an interface alias.
		ln, err = lc.Listen(ctx, "tcp4", "127.0.0.2:0")
	}
	if err != nil {
		return nil, errors.New("a second distinct loopback host is required")
	}
	return ln, nil
}

func (p *replica) configureMeter(hash, receiver string) error {
	profile := "plugins:\n"
	if hash != "" {
		profile = fmt.Sprintf(fullPlugin, filepath.Join(p.dir, "keys.db"), hash)
	}
	profile += `
  usage:
    enabled: true
    flush_every: 20ms
    sinks:
      - {type: jsonl, path: usage.jsonl}
`
	if receiver != "" {
		profile += fmt.Sprintf("      - {type: webhook, url: %q, allow_http: true, spool_path: %q}\n", receiver, filepath.Join(p.dir, "recovery.db"))
	}
	return os.WriteFile(filepath.Join(p.dir, "o2router.yaml"), []byte(profile), 0o600)
}

func (p *replica) start(ctx context.Context) error {
	exe, err := os.Executable()
	if err != nil {
		return errors.New("locate gateway worker failed")
	}
	listener, err := p.listener.File()
	if err != nil {
		return errors.New("pass reserved listener failed")
	}
	defer func() { _ = listener.Close() }()
	reader, writer, err := os.Pipe()
	if err != nil {
		return errors.New("prepare readiness pipe failed")
	}
	defer func() { _ = reader.Close() }()
	cmd := exec.CommandContext(ctx, exe, "--gateway-worker") //nolint:gosec // re-exec only this binary
	cmd.Dir = p.dir
	cmd.Env = []string{"HOME=" + p.dir, "GOMAXPROCS=" + strconv.Itoa(runtime.GOMAXPROCS(0))}
	// Honor the caller's race diagnostics (not arbitrary gateway or proxy
	// settings). A race must fail the run just as it would in the driver.
	cmd.Env = append(cmd.Env, "GORACE=atexit_sleep_ms=0 "+os.Getenv("GORACE"))
	cmd.ExtraFiles = []*os.File{listener, writer}
	input, err := cmd.StdinPipe()
	if err == nil {
		err = cmd.Start()
	}
	_ = writer.Close()
	if err != nil {
		return errors.New("launch gateway worker failed")
	}
	p.cmd, p.input = cmd, input
	_ = reader.SetReadDeadline(time.Now().Add(30 * time.Second))
	var ack [1]byte
	if _, err := io.ReadFull(reader, ack[:]); err != nil || ack[0] != 1 {
		_, _ = p.stop(true)
		code := cmd.ProcessState.ExitCode()
		if code >= 10 && code < 10+len(factories) {
			return fmt.Errorf("prepare %s fixture failed", factories[code-10].Name)
		}
		return fmt.Errorf("gateway bootstrap failed (worker exit %d)", code)
	}
	return nil
}

func (p *replica) stop(kill bool) (int64, error) {
	cmd := p.cmd
	if cmd == nil {
		return 0, nil
	}
	p.cmd = nil
	if kill {
		_ = cmd.Process.Kill()
	}
	_ = p.input.Close()
	// Bound shutdown even when the child is stuck below the gateway drain.
	timer := time.AfterFunc(10*time.Second, func() { _ = cmd.Process.Kill() })
	defer timer.Stop()
	err := cmd.Wait()
	if kill {
		status, ok := cmd.ProcessState.Sys().(syscall.WaitStatus)
		if !ok || !status.Signaled() || status.Signal() != syscall.SIGKILL {
			return 0, errors.New("worker exited before the injected replica loss")
		}
	} else if err != nil {
		return 0, fmt.Errorf("gateway worker did not drain cleanly (exit %d)", cmd.ProcessState.ExitCode())
	}
	r, ok := cmd.ProcessState.SysUsage().(*syscall.Rusage)
	if !ok || r.Maxrss <= 0 {
		return 0, errors.New("gateway peak RSS unavailable")
	}
	n := r.Maxrss
	if runtime.GOOS != "darwin" {
		n *= 1024
	}
	return n, nil
}

func (p *replica) close() {
	_, _ = p.stop(true)
	_ = p.listener.Close()
}
