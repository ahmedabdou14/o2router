// Package dashboard serves the O2 Router dashboard as its own process, in front of
// a gateway's admin listener. It has no Bifrost dependency and builds without cgo.
//
// Each request passes edge hardening, security headers and an Origin check
// for /api and /ws, the optional OIDC BFF, and branding. Then /api is reverse
// proxied to api_url, /ws is proxied as a raw WebSocket, GET /api/o2router/status
// gets the UI server's own modules merged in, and everything else is the static
// dashboard bundle with its HTML shell rewritten by branding.
package dashboard

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/valyala/fasthttp"
	"go.opentelemetry.io/otel/metric"

	"github.com/ahmedabdou14/o2router/dashboard/auth"
	"github.com/ahmedabdou14/o2router/dashboard/branding"
	"github.com/ahmedabdou14/o2router/edge"
	"github.com/ahmedabdou14/o2router/internal/egress"
)

const (
	wsPath     = "/ws"
	statusPath = "/api/o2router/status"

	upstreamDialTimeout  = 10 * time.Second
	upstreamReadTimeout  = 2 * time.Minute
	upstreamWriteTimeout = 30 * time.Second
	defaultReadTimeout   = 30 * time.Second
	defaultIdleTimeout   = 2 * time.Minute
	// defaultMaxHeaderBytes matches the gateway's own read buffer, so a header
	// block the dashboard accepts also fits the admin listener.
	defaultMaxHeaderBytes = 64 << 10
	// defaultMaxBodyBytes fits Bifrost's 50 MiB skill file upload plus its
	// multipart framing.
	defaultMaxBodyBytes = 64 << 20
)

// Options are the inputs that do not come from o2router-ui.yaml.
type Options struct {
	// UI is the dashboard bundle, with index.html at its root.
	UI fs.FS
	// Egress holds the resolved CA roots used to verify an https api_url and the
	// identity provider.
	Egress  egress.Options
	Logger  *slog.Logger
	Meter   metric.Meter
	Version string
}

// Server is one dashboard server.
type Server struct {
	cfg      FileConfig
	edgeCfg  edge.Config
	up       upstream
	tlsCfg   *tls.Config
	client   *fasthttp.HostClient
	edgeMW   *edge.Middleware
	auth     *auth.Middleware
	brand    *branding.Handler
	ui       fs.FS
	assets   fasthttp.RequestHandler
	log      *slog.Logger
	version  string
	handler  fasthttp.RequestHandler
	draining atomic.Bool

	wsMu    sync.Mutex
	wsConns map[net.Conn]struct{}
	closed  bool
}

// New validates cfg, applies defaults and builds the handler chain.
func New(cfg FileConfig, opts Options) (*Server, error) {
	if opts.UI == nil {
		return nil, errors.New("dashboard: no UI bundle")
	}
	log := opts.Logger
	if log == nil {
		log = slog.Default()
	}
	cfg.applyDefaults()
	up, err := parseUpstream(cfg.APIURL, cfg.AllowInsecureUpstream)
	if err != nil {
		return nil, fmt.Errorf("dashboard: %w", err)
	}

	s := &Server{
		cfg:     cfg,
		up:      up,
		ui:      opts.UI,
		assets:  newAssetHandler(opts.UI),
		log:     log,
		version: opts.Version,
		wsConns: map[net.Conn]struct{}{},
	}
	if s.version == "" {
		s.version = "dev"
	}
	if cfg.Edge != nil {
		s.edgeCfg = *cfg.Edge
	}
	if s.edgeMW, err = edge.New(
		s.edgeCfg,
		log,
		edge.WithMeter(opts.Meter),
		edge.WithListenerName("dashboard"),
		edge.WithReadyCheck(s.readyCheck),
	); err != nil {
		return nil, fmt.Errorf("dashboard: edge: %w", err)
	}
	if err := s.buildModules(opts.Egress, opts.Meter); err != nil {
		return nil, err
	}
	s.tlsCfg = &tls.Config{
		MinVersion: tls.VersionTLS12,
		RootCAs:    opts.Egress.RootCAs,
		ServerName: up.host,
	}
	s.client = &fasthttp.HostClient{
		Addr:                          up.addr,
		IsTLS:                         up.tls,
		TLSConfig:                     s.tlsCfg,
		StreamResponseBody:            true,
		DisablePathNormalizing:        true,
		DisableHeaderNamesNormalizing: true,
		NoDefaultUserAgentHeader:      true,
		ReadTimeout:                   upstreamReadTimeout,
		WriteTimeout:                  upstreamWriteTimeout,
		MaxConnWaitTimeout:            upstreamDialTimeout,
		Dial: func(addr string) (net.Conn, error) {
			return (&net.Dialer{Timeout: upstreamDialTimeout}).Dial("tcp", addr)
		},
	}
	s.handler = s.buildHandler()
	return s, nil
}

// buildModules builds branding and, when enabled, the BFF.
func (s *Server) buildModules(eg egress.Options, meter metric.Meter) error {
	var brandCfg branding.Config
	if s.cfg.Branding != nil {
		brandCfg = *s.cfg.Branding
	}
	var err error
	if s.brand, err = branding.New(brandCfg, s.cfg.AirGap()); err != nil {
		return fmt.Errorf("dashboard: %w", err)
	}
	if s.cfg.Auth == nil || !s.cfg.Auth.Enabled {
		return nil
	}
	idp, err := egress.NewClient(egress.ApplyOperator(eg, 10*time.Second))
	if err != nil {
		return fmt.Errorf("dashboard: identity provider client: %w", err)
	}
	if s.auth, err = auth.New(*s.cfg.Auth, idp, s.log, auth.WithMeter(meter), auth.WithScopedMCPConsent(s.cfg.MCPOAuthConsent)); err != nil {
		return fmt.Errorf("dashboard: auth: %w", err)
	}
	return nil
}

func (s *Server) readyCheck(context.Context) (bool, map[string]string) {
	if s.draining.Load() {
		return false, map[string]string{"dashboard": "draining"}
	}
	return true, nil
}

func (s *Server) buildHandler() fasthttp.RequestHandler {
	h := s.brand.Wrap(s.route)
	if s.auth != nil {
		h = s.auth.Wrap(h)
	}
	h = s.edge(h)
	h = s.edgeMW.Wrap(h)
	return s.secure(h)
}

// Handler returns the full request handler.
func (s *Server) Handler() fasthttp.RequestHandler { return s.handler }

// Listen returns the configured listen address.
func (s *Server) Listen() string { return s.cfg.Listen }

// Run listens on the configured address and serves until ctx is cancelled.
func (s *Server) Run(ctx context.Context) error {
	ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", s.cfg.Listen)
	if err != nil {
		return fmt.Errorf("dashboard: listen: %w", err)
	}
	return s.Serve(ctx, ln)
}

// Serve serves on ln until ctx is cancelled, then closes proxied WebSockets,
// drains open requests for up to drain_timeout, and calls Close.
func (s *Server) Serve(ctx context.Context, ln net.Listener) (err error) {
	defer func() { err = errors.Join(err, s.Close()) }()
	srv := &fasthttp.Server{
		Handler:               s.handler,
		NoDefaultServerHeader: true,
		ReadTimeout:           defaultReadTimeout,
		IdleTimeout:           defaultIdleTimeout,
		ReadBufferSize:        defaultMaxHeaderBytes,
		MaxRequestBodySize:    defaultMaxBodyBytes,
		Logger:                slogPrinter{s.log},
		// Without this, Close on a hijacked connection is a no-op, so a WebSocket
		// closed by the gateway or by shutdown would stay open to the browser.
		KeepHijackedConns: true,
	}
	edge.ApplyServerLimits(srv, s.edgeCfg, s.log)
	s.log.Info("o2router-ui: listening", "listen", ln.Addr().String(), "api_url", s.apiURL(), "dashboard_sso", s.auth != nil, "air_gap_ui", s.cfg.AirGap())

	errCh := make(chan error, 1)
	go func() { errCh <- srv.Serve(ln) }()
	select {
	case err := <-errCh:
		return err
	case <-ctx.Done():
	}
	s.draining.Store(true)
	s.closeWebSockets()
	drain, cancel := context.WithTimeout(context.Background(), s.cfg.DrainTimeout)
	defer cancel()
	err = srv.ShutdownWithContext(drain)
	if serveErr := <-errCh; err == nil {
		err = serveErr
	}
	return err
}

// Close stops the BFF's background IdP key refresh. Callers that use Handler
// without Serve call it on shutdown.
func (s *Server) Close() error {
	s.draining.Store(true)
	if s.auth == nil {
		return nil
	}
	return s.auth.Close()
}

// edge drops inbound actor headers everywhere and refuses cross-origin browser
// requests to /api and /ws, which also blocks cross-site WebSocket hijacking.
func (s *Server) edge(next fasthttp.RequestHandler) fasthttp.RequestHandler {
	return func(ctx *fasthttp.RequestCtx) {
		auth.StripActorHeaders(&ctx.Request.Header)
		raw := string(ctx.Request.URI().PathOriginal())
		if (raw == wsPath || isAPIPath(raw)) && !sameOrigin(ctx, s.httpsOnly()) {
			writeJSONError(ctx, fasthttp.StatusForbidden, "cross_origin", "Cross-origin requests are not allowed.")
			return
		}
		next(ctx)
	}
}

func (s *Server) route(ctx *fasthttp.RequestCtx) {
	raw := string(ctx.Request.URI().PathOriginal())
	switch {
	case s.cfg.MCPOAuthConsent && raw == "/oauth2/authorize" && ctx.IsGet():
		// Issuance takes only query parameters, never browser or BFF credentials.
		var req fasthttp.Request
		req.URI().SetPath("/oauth2/authorize")
		req.URI().SetQueryStringBytes(ctx.URI().QueryString())
		s.toUpstream(&req)
		if err := s.client.Do(&req, &ctx.Response); err != nil {
			s.upstreamError(ctx, err)
			return
		}
		s.fromUpstream(&ctx.Response.Header)
		ctx.Response.Header.Del("Set-Cookie")
		ctx.Response.Header.Set("Cache-Control", "no-store")
	case s.cfg.MCPOAuthConsent && raw == "/api/oauth/callback" && ctx.IsGet():
		s.proxyHTTP(ctx)
		// Bifrost resolves its workspace landing against the private api_url.
		// Send the browser to the same page on the dashboard origin instead.
		if landing, ok := strings.CutPrefix(string(ctx.Response.Header.Peek("Location")), s.apiURL()+"/workspace/"); ok {
			ctx.Response.Header.Set("Location", "/workspace/"+landing)
		}
	case raw == wsPath:
		s.proxyWebSocket(ctx)
	case raw == statusPath && ctx.IsGet():
		s.serveStatus(ctx)
	case isAPIPath(raw):
		s.proxyHTTP(ctx)
	default:
		s.serveStatic(ctx)
	}
}

func (s *Server) apiURL() string { return s.up.scheme() + "://" + s.up.hostPort }

func (s *Server) uiModules() map[string]any {
	dash := map[string]any{"enabled": false}
	if s.auth != nil {
		dash = s.auth.Status()
	}
	return map[string]any{
		"branding": s.brand.Status(),
		"auth":     dash,
		"ui_server": map[string]any{
			"version":    s.version,
			"api_url":    s.apiURL(),
			"air_gap_ui": s.cfg.AirGap(),
			"edge":       s.edgeMW.Status(),
		},
	}
}

func (s *Server) trackWebSocket(c net.Conn) bool {
	s.wsMu.Lock()
	defer s.wsMu.Unlock()
	if s.closed {
		return false
	}
	s.wsConns[c] = struct{}{}
	return true
}

func (s *Server) untrackWebSocket(c net.Conn) {
	s.wsMu.Lock()
	delete(s.wsConns, c)
	s.wsMu.Unlock()
}

func (s *Server) closeWebSockets() {
	s.wsMu.Lock()
	defer s.wsMu.Unlock()
	s.closed = true
	for c := range s.wsConns {
		_ = c.Close()
	}
}

func isAPIPath(path string) bool {
	return path == "/api" || strings.HasPrefix(path, "/api/")
}

// httpsOnly reports whether the dashboard is known to be served over https: the
// BFF issues Secure session cookies.
func (s *Server) httpsOnly() bool { return s.auth != nil && s.auth.SecureCookies() }

// sameOrigin reports whether a browser's Origin names the host it sent the
// request to. Requests without an Origin are not browser cross-origin requests.
// Default ports are dropped on both sides because a TLS-terminating proxy in
// front of the UI server changes the scheme it sees, so the scheme is checked
// only when the dashboard is known to be https-only.
func sameOrigin(ctx *fasthttp.RequestCtx, httpsOnly bool) bool {
	origin := string(ctx.Request.Header.Peek(fasthttp.HeaderOrigin))
	if origin == "" {
		return true
	}
	scheme, host, ok := strings.Cut(origin, "://")
	if !ok || host == "" || strings.ContainsAny(host, "/?#@") {
		return false
	}
	switch strings.ToLower(scheme) {
	case "https":
	case "http":
		if httpsOnly {
			return false
		}
	default:
		return false
	}
	return asciiEqualFold(dropDefaultPort(host), dropDefaultPort(string(ctx.Host())))
}

// asciiEqualFold compares hosts ignoring ASCII case only. strings.EqualFold
// would also match Unicode folds, such as U+017F with "s", and any two
// invalid UTF-8 bytes.
func asciiEqualFold(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range len(a) {
		if lowerASCII(a[i]) != lowerASCII(b[i]) {
			return false
		}
	}
	return true
}

func lowerASCII(c byte) byte {
	if 'A' <= c && c <= 'Z' {
		return c + 'a' - 'A'
	}
	return c
}

func dropDefaultPort(hostport string) string {
	for _, p := range []string{":80", ":443"} {
		if h, ok := strings.CutSuffix(hostport, p); ok {
			return h
		}
	}
	return hostport
}

type slogPrinter struct{ log *slog.Logger }

func (p slogPrinter) Printf(format string, args ...any) {
	p.log.Debug("o2router-ui: " + fmt.Sprintf(format, args...))
}
