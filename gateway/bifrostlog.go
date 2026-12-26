package gateway

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/maximhq/bifrost/core/mcp"
	"github.com/maximhq/bifrost/core/schemas"
)

// bifrostLogger adapts slog.Logger to Bifrost's schemas.Logger while redacting
// log templates that may include raw request prompts, model output chunks, or
// upstream error payloads. Its backing slog.Logger is swapped atomically so a
// single instance can be installed into Bifrost's package-level loggers once
// without racing across concurrent Gateway instances in tests.
type bifrostLogger struct {
	log   atomic.Pointer[slog.Logger]
	level atomic.Int64

	wsToolsMu                sync.RWMutex
	suppressedWebSearchTools map[string]bool
}

func (l *bifrostLogger) addSuppressedWebSearchTools(names []string) {
	if len(names) == 0 {
		return
	}
	l.wsToolsMu.Lock()
	if l.suppressedWebSearchTools == nil {
		l.suppressedWebSearchTools = make(map[string]bool, len(names))
	}
	for _, name := range names {
		if name != "" {
			l.suppressedWebSearchTools[name] = true
		}
	}
	l.wsToolsMu.Unlock()
}

func (l *bifrostLogger) isSuppressedWebSearchTool(name string) bool {
	l.wsToolsMu.RLock()
	ok := l.suppressedWebSearchTools[name]
	l.wsToolsMu.RUnlock()
	return ok
}

func newBifrostLogger(l *slog.Logger, lv slog.Level) *bifrostLogger {
	bl := &bifrostLogger{}
	bl.set(l, lv)
	return bl
}

func (l *bifrostLogger) set(sl *slog.Logger, lv slog.Level) {
	if sl == nil {
		sl = slog.Default()
	}
	l.log.Store(sl)
	l.level.Store(int64(lv))
}

func (l *bifrostLogger) current() *slog.Logger {
	if sl := l.log.Load(); sl != nil {
		return sl
	}
	return slog.Default()
}

type logRedaction struct {
	msg  string
	keep int
}

var bifrostRedactions = map[string]logRedaction{
	"[oauth] upstream callback error: error=%s description=%s": {"[oauth] upstream authorization declined or failed", 0},
	"Failed to parse stream response: %v":                      {"Failed to parse stream response", 0},
	"Failed to parse stream event: %v":                         {"Failed to parse stream event", 0},
	"Failed to parse stream event data: %v":                    {"Failed to parse stream event data", 0},
	"Failed to parse minimax stream chunk: %v":                 {"Failed to parse minimax stream chunk", 0},
	"Failed to parse message_start event: %v":                  {"Failed to parse message_start event", 0},
	"failed to parse speech stream response: %v":               {"failed to parse speech stream response", 0},
	"failed to parse byteplus image stream event: %v":          {"failed to parse byteplus image stream event", 0},
	"failed to parse batch result line: %v":                    {"failed to parse batch result line", 0},
	"error while executing stream request: %s":                 {"error while executing stream request", 0},
	"error while executing stream request: %+v":                {"error while executing stream request", 0},
	"Failed to parse JSON from event buffer: %v, data: %s": {
		"Failed to parse JSON from event buffer", 0,
	},
	"Failed to extract extra params: %v":                   {"Failed to extract extra params", 0},
	"Tool execution failed: %v":                            {"Tool execution failed", 0},
	"%s Failed to parse tool arguments: %v":                {"%s Failed to parse tool arguments", 1},
	"%s Tool execution failed for %s via client %s: %v":    {"%s Tool execution failed for %s via client %s", 3},
	"primary provider %s with model %s returned error: %s": {"primary provider %s with model %s returned an error", 2},
	"Fallback provider %s failed: %s":                      {"Fallback provider %s failed", 1},
}

var accessFieldMap = map[string]string{
	"http.method":        "http.request.method",
	"http.status_code":   "http.response.status_code",
	"http.user_agent":    "user_agent.original",
	"http.forwarded_for": "client.address",
	"trace_id":           "trace_id",
	"request_id":         "request_id",
}

const injectedToolUnavailableTemplate = "injected tool %s (%s/%s) unavailable, sending request without it: %v"

func (l *bifrostLogger) logf(level slog.Level, msg string, args []any) {
	if level == slog.LevelWarn && msg == injectedToolUnavailableTemplate && len(args) >= 3 &&
		fmt.Sprint(args[1]) == mcp.BifrostMCPClientKey && l.isSuppressedWebSearchTool(fmt.Sprint(args[2])) {
		return
	}
	ctx := context.Background()
	sl := l.current()
	if !sl.Enabled(ctx, level) {
		return
	}
	if r, ok := bifrostRedactions[msg]; ok {
		msg = r.msg
		args = args[:min(r.keep, len(args))]
	}
	if len(args) > 0 && strings.Contains(msg, "%") {
		msg = fmt.Sprintf(msg, args...)
	}
	sl.Log(ctx, level, msg)
}

func (l *bifrostLogger) Debug(msg string, args ...any) { l.logf(slog.LevelDebug, msg, args) }
func (l *bifrostLogger) Info(msg string, args ...any)  { l.logf(slog.LevelInfo, msg, args) }
func (l *bifrostLogger) Warn(msg string, args ...any)  { l.logf(slog.LevelWarn, msg, args) }
func (l *bifrostLogger) Error(msg string, args ...any) { l.logf(slog.LevelError, msg, args) }
func (l *bifrostLogger) Fatal(msg string, args ...any) {
	l.logf(slog.LevelError, msg, args)
	os.Exit(1)
}

func (l *bifrostLogger) SetLevel(lv schemas.LogLevel) {
	level, _ := parseLogLevel(string(lv))
	l.level.Store(int64(level))
}
func (l *bifrostLogger) SetOutputType(schemas.LoggerOutputType) {}

func (l *bifrostLogger) LogHTTPRequest(level schemas.LogLevel, msg string) schemas.LogEventBuilder {
	lv, _ := parseLogLevel(string(level))
	sl := l.current()
	if !sl.Enabled(context.Background(), lv) {
		return schemas.NoopLogEvent
	}
	a, ok := accessLinePool.Get().(*accessLine)
	if !ok {
		a = new(accessLine)
	}
	a.log, a.level, a.msg, a.attrs = sl, lv, msg, a.buf[:0]
	return a
}

var accessLinePool sync.Pool

type accessLine struct {
	log   *slog.Logger
	level slog.Level
	msg   string
	attrs []slog.Attr
	buf   [12]slog.Attr
}

func (a *accessLine) Str(key, val string) schemas.LogEventBuilder {
	switch key {
	case "http.target":
		if p := accessPath(val); p != "" {
			a.attrs = append(a.attrs, slog.String("url.path", p))
		}
	case "http.remote_addr":
		host, portText, err := net.SplitHostPort(val)
		port, portErr := strconv.Atoi(portText)
		if err != nil || portErr != nil {
			a.attrs = append(a.attrs, slog.String("network.peer.address", val))
			break
		}
		a.attrs = append(a.attrs, slog.String("network.peer.address", host), slog.Int("network.peer.port", port))
	default:
		if mapped, ok := accessFieldMap[key]; ok {
			a.attrs = append(a.attrs, slog.String(mapped, val))
		}
	}
	return a
}

func (a *accessLine) Int(key string, val int) schemas.LogEventBuilder {
	return a.Int64(key, int64(val))
}

func (a *accessLine) Int64(key string, val int64) schemas.LogEventBuilder {
	if key == "http.request_duration_ms" {
		a.attrs = append(a.attrs, slog.Float64("duration", float64(val)/1000))
	} else if mapped, ok := accessFieldMap[key]; ok {
		a.attrs = append(a.attrs, slog.Int64(mapped, val))
	}
	return a
}

func (a *accessLine) Send() {
	a.log.LogAttrs(context.Background(), a.level, a.msg, a.attrs...)
	clear(a.buf[:])
	a.log, a.attrs = nil, nil
	accessLinePool.Put(a)
}

// Query names as well as values can contain caller data.
func accessPath(target string) string {
	if i := strings.IndexAny(target, "?#"); i >= 0 {
		target = target[:i]
	}
	if strings.HasPrefix(target, "/") {
		return target
	}
	u, err := url.Parse(target)
	if err != nil {
		return ""
	}
	return u.EscapedPath()
}

// parseLogLevel reads the levels Bifrost accepts, plus "warning". An unknown
// level is info with an error.
func parseLogLevel(raw string) (slog.Level, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "debug":
		return slog.LevelDebug, nil
	case "info":
		return slog.LevelInfo, nil
	case "warn", "warning":
		return slog.LevelWarn, nil
	case "error":
		return slog.LevelError, nil
	}
	return slog.LevelInfo, fmt.Errorf("unknown log level %q (want debug, info, warn or error)", raw)
}
