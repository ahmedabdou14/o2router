// Package edge hardens Bifrost's fasthttp server edge with per-listener route
// tables, path validation, body memory budgets, connection/slow-reader timeouts,
// header/cookie/trailer DoS guards, fixed-hop trusted-proxy client IP resolution, CIDR
// allowlists, CORS cleanup, and inbound header stripping.
//
// On a gateway listener (NewForSurface) edge serves only the routes its Surface
// classifies for that listener, whatever the mode: the public listener never serves
// the admin API or the UI. It always exposes /livez and /readyz, refuses ambiguous paths, drops
// caller-chosen request ids, and applies any configured bounds.
package edge

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/valyala/fasthttp"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
	"golang.org/x/sync/semaphore"

	"github.com/ahmedabdou14/o2router/internal/clientcert"
	"github.com/ahmedabdou14/o2router/internal/clientip"
	"github.com/ahmedabdou14/o2router/internal/livepolicy"
	"github.com/ahmedabdou14/o2router/internal/netutil"
)

// Mode selects how edge handles HTTP routes.
type Mode string

const (
	// ModePassthrough serves every public route. Without a Surface it forwards
	// every valid route.
	ModePassthrough Mode = "passthrough"
	// ModeAllowlist serves only AllowedGroups and ExtraRoutes. Without a Surface it
	// serves nothing but /livez and /readyz.
	ModeAllowlist Mode = "allowlist"
)

// Config configures edge hardening. Zero fields use safe stock-compatible defaults.
type Config struct {
	// Mode selects "passthrough" (default) or "allowlist".
	Mode Mode `json:"mode,omitempty" yaml:"mode,omitempty"`
	// AllowedGroups lists the public route groups allowlist mode serves.
	AllowedGroups []RouteGroup `json:"allowed_groups,omitempty" yaml:"allowed_groups,omitempty"`
	// ExtraRoutes adds single public routes to allowlist mode as "METHOD /template",
	// exactly as the router registers them (for example "GET /v1/files/{file_id}").
	ExtraRoutes []string `json:"extra_routes,omitempty" yaml:"extra_routes,omitempty"`

	// MaxBody caps request bodies in bytes when > 0.
	MaxBody int `json:"max_body_bytes,omitempty" yaml:"max_body_bytes,omitempty"`
	// BodyBudget caps total concurrent in-flight body bytes being read across all
	// connections when > 0 (must be >= MaxBody when both are set).
	BodyBudget int `json:"body_budget_bytes,omitempty" yaml:"body_budget_bytes,omitempty"`
	// HeaderTimeout bounds header reading when > 0.
	HeaderTimeout time.Duration `json:"header_timeout,omitempty" yaml:"header_timeout,omitempty"`
	// BodyTimeout bounds reading the request body once headers arrive when > 0.
	BodyTimeout time.Duration `json:"body_timeout,omitempty" yaml:"body_timeout,omitempty"`
	// IdleTimeout bounds keep-alive idle connections when > 0.
	IdleTimeout time.Duration `json:"idle_timeout,omitempty" yaml:"idle_timeout,omitempty"`
	// SendTimeout configures Linux TCP_USER_TIMEOUT for slow readers when > 0.
	SendTimeout time.Duration `json:"send_timeout,omitempty" yaml:"send_timeout,omitempty"`
	// MaxConnections caps concurrent connections on fasthttp when > 0.
	MaxConnections int `json:"max_connections,omitempty" yaml:"max_connections,omitempty"`
	// MaxHeaders caps request header lines (default 100 when HardenHeaders is true).
	MaxHeaders int `json:"max_headers,omitempty" yaml:"max_headers,omitempty"`
	// MaxHeaderBytes caps the request line plus headers when > 0; larger requests
	// get 431. It sizes fasthttp's per-connection read buffer, so it is server-wide.
	MaxHeaderBytes int `json:"max_header_bytes,omitempty" yaml:"max_header_bytes,omitempty"`

	// HardenHeaders enables fasthttp DoS guards (header count cap, repeated Cookie
	// header rejection, trailer rejection, optional chunked rejection).
	HardenHeaders bool `json:"harden_headers,omitempty" yaml:"harden_headers,omitempty"`
	// RejectTransferEncoding rejects Transfer-Encoding requests (requiring Content-Length)
	// to eliminate chunked trailer quadratic parsing costs on strict public edges.
	RejectTransferEncoding bool `json:"reject_transfer_encoding,omitempty" yaml:"reject_transfer_encoding,omitempty"`

	// StripHeaders names exact inbound headers removed before Bifrost sees the request.
	// Empty by default so virtual-key headers (including x-bf-vk) work untouched.
	StripHeaders []string `json:"strip_headers,omitempty" yaml:"strip_headers,omitempty"`
	// StripUpstreamHeaders removes x-bf-* inbound headers except those in
	// PreserveUpstreamHeaders (x-bf-vk is always preserved unless listed in StripHeaders).
	StripUpstreamHeaders    bool     `json:"strip_upstream_headers,omitempty" yaml:"strip_upstream_headers,omitempty"`
	PreserveUpstreamHeaders []string `json:"preserve_upstream_headers,omitempty" yaml:"preserve_upstream_headers,omitempty"`

	// TrustedProxies lists the CIDRs of the proxies directly in front of the gateway.
	// Only a peer inside them may name the client in X-Forwarded-For, and the ranges
	// must hold nothing but those proxies.
	TrustedProxies []string `json:"trusted_proxies,omitempty" yaml:"trusted_proxies,omitempty"`
	// TrustedProxyHops is how many proxies append to X-Forwarded-For in front of the
	// gateway (default 1). The client is the entry that many places from the right.
	// A fixed count is used instead of skipping every trusted address, because a
	// client inside an overlapping private range would otherwise be skipped as a
	// proxy and a spoofed entry further left believed.
	TrustedProxyHops int `json:"trusted_proxy_hops,omitempty" yaml:"trusted_proxy_hops,omitempty"`
	// AllowedCIDRs, when non-empty, restricts client IPs (resolved via TrustedProxies)
	// to the listed CIDR ranges.
	AllowedCIDRs []string `json:"allowed_cidrs,omitempty" yaml:"allowed_cidrs,omitempty"`

	// EmitClientIPHeader stamps clientip.Header with the resolved client IP.
	// Only code that enables a consumer which blanks the header in its pre-auth hook
	// may set it; otherwise passthrough routes would send the client IP upstream.
	EmitClientIPHeader bool `json:"-" yaml:"-"`

	// EmitClientCertHeader makes Wrap stamp the verified peer certificate
	// thumbprint into clientcert.Header for an in-process pre-auth consumer
	// (jwtauth) after stripping inbound headers. Only the gateway sets this when
	// jwtauth is installed; otherwise MCP clients with wildcard AllowedExtraHeaders
	// could forward the header upstream.
	EmitClientCertHeader bool `json:"-" yaml:"-"`

	// ClientCert enables opt-in RFC 8705 peer TLS client certificate thumbprint
	// extraction from direct mTLS connections or a trusted-proxy header.
	ClientCert ClientCertConfig `json:"client_cert,omitzero" yaml:"client_cert,omitempty"`

	// RestrictCORS, when true, strips Access-Control-Allow-Credentials and any CORS
	// response headers for origins not listed in AllowedOrigins (closing Bifrost's
	// permissive localhost CORS default).
	RestrictCORS   bool     `json:"restrict_cors,omitempty" yaml:"restrict_cors,omitempty"`
	AllowedOrigins []string `json:"allowed_origins,omitempty" yaml:"allowed_origins,omitempty"`
}

// RenamedKeys maps retired edge keys to their replacements. Config loaders
// reject them on the parsed tree before strict decoding.
var RenamedKeys = map[string]string{
	"strip_bifrost_headers":    "strip_upstream_headers",
	"preserve_bifrost_headers": "preserve_upstream_headers",
}

const readyCheckTimeout = 2 * time.Second

// ReadyFunc reports whether the service behind edge is ready to take traffic.
// A false return also carries secret-free reasons keyed by subsystem name.
type ReadyFunc func(ctx context.Context) (ready bool, notReady map[string]string)

// Option customizes an edge Middleware built by New or NewForSurface.
type Option func(*middlewareOpts)

type middlewareOpts struct {
	meter    metric.Meter
	ready    ReadyFunc
	listener string
}

// WithMeter records edge request, refusal, and body-budget metrics on m.
func WithMeter(m metric.Meter) Option {
	return func(o *middlewareOpts) { o.meter = m }
}

// WithReadyCheck wires the readiness callback served by GET /readyz.
func WithReadyCheck(fn ReadyFunc) Option {
	return func(o *middlewareOpts) { o.ready = fn }
}

// WithListenerName sets the bounded listener attribute ("public", "admin",
// "dashboard") attached to edge OpenTelemetry metrics.
func WithListenerName(name string) Option {
	return func(o *middlewareOpts) { o.listener = name }
}

type edgeMetrics struct {
	requests    metric.Int64Counter
	refusals    metric.Int64Counter
	budgetInUse metric.Int64UpDownCounter
	duration    metric.Float64Histogram

	listenerOpt  metric.AddOption
	status2xx    metric.MeasurementOption
	status3xx    metric.MeasurementOption
	status4xx    metric.MeasurementOption
	status5xx    metric.MeasurementOption
	statusOther  metric.MeasurementOption
	refusalOpts  map[string]metric.AddOption
	refusalOther metric.AddOption
}

var knownRefusalCodes = []string{
	"invalid_path",
	"too_many_headers",
	"repeated_cookie",
	"content_length_required",
	"trailer_fields",
	"address_not_allowed",
	"route_not_found",
	"body_too_large",
	"gateway_busy",
	"body_not_read",
}

func newEdgeMetrics(m metric.Meter, listener string) edgeMetrics {
	if m == nil {
		return edgeMetrics{}
	}
	if listener == "" {
		listener = "public"
	}
	em := edgeMetrics{
		listenerOpt: metric.WithAttributes(attribute.String("listener", listener)),
		status2xx:   metric.WithAttributes(attribute.String("listener", listener), attribute.String("status_class", "2xx")),
		status3xx:   metric.WithAttributes(attribute.String("listener", listener), attribute.String("status_class", "3xx")),
		status4xx:   metric.WithAttributes(attribute.String("listener", listener), attribute.String("status_class", "4xx")),
		status5xx:   metric.WithAttributes(attribute.String("listener", listener), attribute.String("status_class", "5xx")),
		statusOther: metric.WithAttributes(attribute.String("listener", listener), attribute.String("status_class", "other")),
		refusalOpts: make(map[string]metric.AddOption, len(knownRefusalCodes)),
		refusalOther: metric.WithAttributes(
			attribute.String("listener", listener),
			attribute.String("reason", "other"),
		),
	}
	em.requests, _ = m.Int64Counter("o2router.edge.requests", metric.WithUnit("{request}"))
	em.refusals, _ = m.Int64Counter("o2router.edge.refusals", metric.WithUnit("{request}"))
	em.budgetInUse, _ = m.Int64UpDownCounter("o2router.edge.body_budget.in_use", metric.WithUnit("By"))
	em.duration, _ = m.Float64Histogram("o2router.edge.handler.duration", metric.WithUnit("s"),
		metric.WithDescription("Time until the edge handler returns, excluding streamed response delivery."),
		metric.WithExplicitBucketBoundaries(0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30, 60))
	for _, code := range knownRefusalCodes {
		em.refusalOpts[code] = metric.WithAttributes(
			attribute.String("listener", listener),
			attribute.String("reason", code),
		)
	}
	return em
}

// Middleware wraps a fasthttp.RequestHandler with edge protections.
type Middleware struct {
	cfg              Config
	routes           *routeTable
	budget           *semaphore.Weighted
	trusted          []netip.Prefix
	hops             int
	allowedCIDRs     []netip.Prefix
	origins          map[string]struct{}
	stripExact       []string
	preserveBF       map[string]struct{}
	clientCertHeader string
	clientCertFormat ClientCertHeaderFormat
	clientCertHops   int
	maxHeaders       int
	log              *slog.Logger
	readyCheck       ReadyFunc
	metrics          edgeMetrics
	refusedCount     atomic.Int64
}

var corsResponseHeaders = []string{
	"Access-Control-Allow-Origin",
	"Access-Control-Allow-Credentials",
	"Access-Control-Allow-Methods",
	"Access-Control-Allow-Headers",
	"Access-Control-Expose-Headers",
	"Access-Control-Max-Age",
	"Access-Control-Allow-Private-Network",
}

// New validates cfg and constructs an edge Middleware with no route table: it
// forwards every valid route in passthrough mode and refuses all but /livez and
// /readyz in allowlist mode. Gateway listeners use NewForSurface.
func New(cfg Config, log *slog.Logger, opts ...Option) (*Middleware, error) {
	return newMiddleware(cfg, nil, log, opts...)
}

// NewForSurface constructs an edge Middleware that serves only the routes s
// classifies for its listener.
func NewForSurface(cfg Config, s Surface, log *slog.Logger, opts ...Option) (*Middleware, error) {
	return newMiddleware(cfg, &s, log, opts...)
}

func newMiddleware(cfg Config, s *Surface, log *slog.Logger, opts ...Option) (*Middleware, error) {
	if log == nil {
		log = slog.Default()
	}
	var o middlewareOpts
	if s != nil && s.Admin {
		o.listener = "admin"
	} else {
		o.listener = "public"
	}
	for _, fn := range opts {
		if fn != nil {
			fn(&o)
		}
	}
	if err := validateEdgeConfig(&cfg); err != nil {
		return nil, err
	}
	trusted, err := parsePrefixes("trusted_proxies", cfg.TrustedProxies, true)
	if err != nil {
		return nil, err
	}
	allowedCIDRs, err := parsePrefixes("allowed_cidrs", cfg.AllowedCIDRs, false)
	if err != nil {
		return nil, err
	}
	m := buildMiddleware(cfg, trusted, allowedCIDRs, log)
	m.readyCheck = o.ready
	m.metrics = newEdgeMetrics(o.meter, o.listener)
	switch {
	case s != nil:
		if m.routes, err = newRouteTable(cfg, *s); err != nil {
			return nil, err
		}
	case cfg.Mode == ModeAllowlist:
		m.routes = &routeTable{}
	}
	return m, nil
}

func validateEdgeConfig(cfg *Config) error {
	if cfg.Mode == "" {
		cfg.Mode = ModePassthrough
	}
	if cfg.Mode != ModePassthrough && cfg.Mode != ModeAllowlist {
		return fmt.Errorf("edge: unknown mode %q (want %q or %q)", cfg.Mode, ModePassthrough, ModeAllowlist)
	}
	if cfg.MaxBody < 0 || cfg.BodyBudget < 0 || cfg.MaxConnections < 0 || cfg.MaxHeaderBytes < 0 {
		return errors.New("edge: max_body_bytes, body_budget_bytes, max_connections and max_header_bytes must be non-negative")
	}
	if cfg.BodyBudget > 0 && cfg.MaxBody > 0 && cfg.BodyBudget < cfg.MaxBody {
		return errors.New("edge: body_budget_bytes must be at least max_body_bytes")
	}
	if cfg.TrustedProxyHops < 0 {
		return errors.New("edge: trusted_proxy_hops must be non-negative")
	}
	if cfg.TrustedProxyHops > 0 && len(cfg.TrustedProxies) == 0 {
		return errors.New("edge: trusted_proxy_hops requires trusted_proxies")
	}
	if err := validateClientCertConfig(cfg); err != nil {
		return err
	}
	return validateRouteConfig(cfg)
}

func validateRouteConfig(cfg *Config) error {
	for _, g := range cfg.AllowedGroups {
		if why, ok := removedGroups[g]; ok {
			return fmt.Errorf("edge: route group %q was removed: %s", g, why)
		}
		if !g.known() {
			return fmt.Errorf("edge: unknown route group %q in allowed_groups", g)
		}
	}
	for _, r := range cfg.ExtraRoutes {
		method, path, ok := strings.Cut(strings.TrimSpace(r), " ")
		if !ok || method == "" || !strings.HasPrefix(path, "/") {
			return fmt.Errorf("edge: extra route %q must be \"METHOD /template\"", r)
		}
	}
	if cfg.Mode != ModeAllowlist && (len(cfg.AllowedGroups) > 0 || len(cfg.ExtraRoutes) > 0) {
		return errors.New("edge: allowed_groups and extra_routes need mode: allowlist; passthrough serves every public route")
	}
	return nil
}

func buildMiddleware(cfg Config, trusted, allowedCIDRs []netip.Prefix, log *slog.Logger) *Middleware {
	m := &Middleware{
		cfg:              cfg,
		trusted:          trusted,
		hops:             max(cfg.TrustedProxyHops, 1),
		allowedCIDRs:     allowedCIDRs,
		origins:          make(map[string]struct{}, len(cfg.AllowedOrigins)),
		stripExact:       append([]string(nil), cfg.StripHeaders...),
		preserveBF:       map[string]struct{}{"x-bf-vk": {}},
		clientCertHeader: cfg.ClientCert.Header,
		clientCertFormat: cfg.ClientCert.HeaderFormat,
		clientCertHops:   cfg.ClientCert.HeaderHops,
		maxHeaders:       cfg.MaxHeaders,
		log:              log,
	}
	if m.maxHeaders <= 0 {
		m.maxHeaders = 100
	}
	if cfg.BodyBudget > 0 {
		m.budget = semaphore.NewWeighted(int64(cfg.BodyBudget))
	}
	for _, o := range cfg.AllowedOrigins {
		m.origins[o] = struct{}{}
	}
	for _, h := range cfg.PreserveUpstreamHeaders {
		m.preserveBF[strings.ToLower(strings.TrimSpace(h))] = struct{}{}
	}
	return m
}

// Install applies server-level bounds to s and wraps s.Handler with an edge middleware that
// has no route table, for a server with a single listener.
func Install(s *fasthttp.Server, cfg Config, log *slog.Logger) (*Middleware, error) {
	m, err := New(cfg, log)
	if err != nil {
		return nil, err
	}
	s.Handler = m.Wrap(s.Handler)
	ApplyServerLimits(s, cfg, log)
	return m, nil
}

// ApplyServerLimits sets cfg's server-wide bounds on s: header and idle timeouts,
// the header size and connection caps, request body streaming for body caps, and
// the slow-reader send timeout. They cover every listener s serves.
func ApplyServerLimits(s *fasthttp.Server, cfg Config, log *slog.Logger) {
	if log == nil {
		log = slog.Default()
	}
	if cfg.HeaderTimeout > 0 {
		s.ReadTimeout = cfg.HeaderTimeout
	}
	if cfg.IdleTimeout > 0 {
		s.IdleTimeout = cfg.IdleTimeout
	}
	if cfg.MaxConnections > 0 {
		s.Concurrency = cfg.MaxConnections
	}
	if cfg.MaxHeaderBytes > 0 {
		s.ReadBufferSize = cfg.MaxHeaderBytes
	}
	if cfg.MaxBody > 0 || cfg.BodyBudget > 0 {
		s.StreamRequestBody = true
		s.MaxRequestBodySize = 1
		s.DisablePreParseMultipartForm = true
	}
	if cfg.SendTimeout > 0 {
		var warned atomic.Bool
		prev := s.ConnState
		s.ConnState = func(conn net.Conn, state fasthttp.ConnState) {
			if prev != nil {
				prev(conn, state)
			}
			if state == fasthttp.StateNew {
				if err := setSendTimeout(conn, cfg.SendTimeout); err != nil && !warned.Swap(true) {
					log.Warn("edge: cannot set TCP_USER_TIMEOUT on connections", "error", err)
				}
			}
		}
	}
}

// Wrap returns a fasthttp.RequestHandler enforcing the configured rules before next.
func (m *Middleware) Wrap(next fasthttp.RequestHandler) fasthttp.RequestHandler {
	return func(ctx *fasthttp.RequestCtx) {
		rawPath := string(ctx.Request.URI().PathOriginal())
		method := string(ctx.Method())

		// Always expose lightweight liveness and readiness probes without hitting Bifrost or auth.
		if method == fasthttp.MethodGet {
			switch rawPath {
			case "/livez":
				ctx.SetStatusCode(fasthttp.StatusOK)
				ctx.SetBodyString("ok")
				return
			case "/readyz":
				m.serveReady(ctx)
				return
			}
		}

		ctx.Request.Header.Del(clientip.Header)
		ctx.Request.Header.Del(clientcert.Header)

		var start time.Time
		if m.metrics.duration != nil {
			start = time.Now()
		}
		client, clientOK, thumbprint, certOK, admitted := m.admit(ctx, method, rawPath)
		if !admitted {
			m.recordRequest(ctx.Response.StatusCode(), start)
			return
		}

		m.stripInboundHeaders(ctx)
		m.forwardClientIP(ctx, client, clientOK)
		m.forwardClientCert(ctx, thumbprint, certOK)

		originAllowed := m.isAllowedOrigin(ctx)
		next(ctx)

		if m.cfg.RestrictCORS {
			cleanCORS(&ctx.Response.Header, originAllowed)
		}
		m.recordRequest(ctx.Response.StatusCode(), start)
	}
}

func (m *Middleware) serveReady(ctx *fasthttp.RequestCtx) {
	ctx.SetContentType("application/json")
	ctx.Response.Header.Set("Cache-Control", "no-store")
	if m.readyCheck == nil {
		ctx.SetStatusCode(fasthttp.StatusOK)
		ctx.SetBodyString(`{"ready":true}`)
		return
	}
	rctx, cancel := context.WithTimeout(context.Background(), readyCheckTimeout)
	defer cancel()
	ready, reasons := m.readyCheck(rctx)
	if ready {
		ctx.SetStatusCode(fasthttp.StatusOK)
		ctx.SetBodyString(`{"ready":true}`)
		return
	}
	ctx.SetStatusCode(fasthttp.StatusServiceUnavailable)
	payload, _ := json.Marshal(map[string]any{
		"ready":     false,
		"not_ready": reasons,
	})
	ctx.SetBody(payload)
}

func (m *Middleware) recordRequest(status int, start time.Time) {
	if m.metrics.requests == nil && m.metrics.duration == nil {
		return
	}
	var opt metric.MeasurementOption
	switch status / 100 {
	case 2:
		opt = m.metrics.status2xx
	case 3:
		opt = m.metrics.status3xx
	case 4:
		opt = m.metrics.status4xx
	case 5:
		opt = m.metrics.status5xx
	default:
		opt = m.metrics.statusOther
	}
	if m.metrics.requests != nil {
		m.metrics.requests.Add(context.Background(), 1, opt)
	}
	if m.metrics.duration != nil {
		m.metrics.duration.Record(context.Background(), time.Since(start).Seconds(), opt)
	}
}

// admit runs every refusal check in order, reading the body last, and returns the
// resolved client address and optional peer certificate thumbprint. A false
// admitted means the request was already refused.
func (m *Middleware) admit(ctx *fasthttp.RequestCtx, method, rawPath string) (client netip.Addr, clientOK bool, thumbprint string, certOK, admitted bool) {
	if invalidPath(rawPath) {
		m.refuse(ctx, fasthttp.StatusBadRequest, "invalid_path", "The request path is not valid.")
		return client, false, "", false, false
	}

	if m.cfg.HardenHeaders && !m.checkHeaders(ctx) {
		return client, false, "", false, false
	}

	client, clientOK = m.ClientIP(ctx)
	if clientOK {
		ctx.SetUserValue(clientip.Key, client)
	}
	if m.cfg.ClientCert.Enabled {
		thumbprint, certOK = m.ClientCertThumbprint(ctx)
		if certOK {
			ctx.SetUserValue(clientcert.Key, thumbprint)
		}
	}
	nets := livepolicy.Part(livepolicy.From(ctx), "edge", m.allowedCIDRs)
	if len(nets) > 0 && !m.checkClientCIDR(ctx, nets, client, clientOK) {
		return client, clientOK, thumbprint, certOK, false
	}

	takesBody := true
	if m.routes != nil {
		allowed, tb := m.routes.match(method, string(ctx.Request.Header.Peek("Access-Control-Request-Method")), rawPath)
		takesBody = tb
		if !allowed {
			m.refuse(ctx, fasthttp.StatusNotFound, "route_not_found", "This route is not exposed.")
			return client, clientOK, thumbprint, certOK, false
		}
	}

	if (m.cfg.MaxBody > 0 || m.budget != nil) && !m.readBody(ctx, takesBody) {
		return client, clientOK, thumbprint, certOK, false
	}
	return client, clientOK, thumbprint, certOK, true
}

// Status returns a secret-free summary of edge configuration and counters.
func (m *Middleware) Status() map[string]any {
	return map[string]any{
		"mode":                string(m.cfg.Mode),
		"allowed_groups":      m.cfg.AllowedGroups,
		"harden_headers":      m.cfg.HardenHeaders,
		"restrict_cors":       m.cfg.RestrictCORS,
		"max_body_bytes":      m.cfg.MaxBody,
		"client_cert_enabled": m.cfg.ClientCert.Enabled,
		"refused_total":       m.refusedCount.Load(),
	}
}

// ClientIP resolves the client address. It is the connection's peer unless the peer
// is a trusted proxy; then it is the X-Forwarded-For entry TrustedProxyHops places
// from the right, counted across every X-Forwarded-For line. IPv4-mapped IPv6
// addresses are unmapped. When a trusted peer sends too few or unparseable entries,
// ok is false so CIDR allowlists fail closed instead of matching the proxy's address.
func (m *Middleware) ClientIP(ctx *fasthttp.RequestCtx) (netip.Addr, bool) {
	peer := peerAddr(ctx.RemoteAddr())
	if !peer.IsValid() || peer.IsUnspecified() {
		return netip.Addr{}, false
	}
	if !m.trustsPeer(peer) {
		return peer, true
	}
	return forwardedHop(ctx.Request.Header.PeekAll(fasthttp.HeaderXForwardedFor), m.hops)
}

func (m *Middleware) checkHeaders(ctx *fasthttp.RequestCtx) bool {
	raw := ctx.Request.Header.RawHeaders()
	if bytes.Count(raw, []byte{'\n'}) > m.maxHeaders+1 {
		m.refuse(ctx, fasthttp.StatusRequestHeaderFieldsTooLarge, "too_many_headers", "Too many request headers.")
		return false
	}
	// Check repeated Cookie headers before Header.Len(), which merges Cookie lines quadratically.
	if len(ctx.Request.Header.PeekAll("Cookie")) > 1 {
		m.refuse(ctx, fasthttp.StatusBadRequest, "repeated_cookie", "Send cookies in a single Cookie header.")
		return false
	}
	if ctx.Request.Header.Len() > m.maxHeaders {
		m.refuse(ctx, fasthttp.StatusRequestHeaderFieldsTooLarge, "too_many_headers", "Too many request headers.")
		return false
	}
	if m.cfg.RejectTransferEncoding && namesTransferEncoding(raw) {
		m.refuse(ctx, fasthttp.StatusLengthRequired, "content_length_required", "Send the request body with Content-Length.")
		return false
	}
	if len(ctx.Request.Header.PeekTrailerKeys()) > 0 {
		m.refuse(ctx, fasthttp.StatusBadRequest, "trailer_fields", "Trailer fields are not accepted.")
		return false
	}
	return true
}

func (m *Middleware) checkClientCIDR(ctx *fasthttp.RequestCtx, nets []netip.Prefix, addr netip.Addr, ok bool) bool {
	if !ok {
		m.refuse(ctx, fasthttp.StatusForbidden, "address_not_allowed", "Client network address could not be determined.")
		return false
	}
	for _, p := range nets {
		if p.Contains(addr) {
			return true
		}
	}
	m.refuse(ctx, fasthttp.StatusForbidden, "address_not_allowed", "Requests from this network address are not allowed.")
	return false
}

func (m *Middleware) readBody(ctx *fasthttp.RequestCtx, takesBody bool) bool {
	limit := m.cfg.MaxBody
	if !takesBody {
		limit = 0
	}
	stream := ctx.RequestBodyStream()
	if stream == nil {
		if limit >= 0 && m.cfg.MaxBody > 0 && len(ctx.Request.Body()) > limit {
			m.refuseBodyTooLarge(ctx, limit)
			return false
		}
		return true
	}
	if m.cfg.BodyTimeout > 0 {
		_ = ctx.SetReadDeadline(time.Now().Add(m.cfg.BodyTimeout))
	}
	size := ctx.Request.Header.ContentLength()
	if m.cfg.MaxBody > 0 && size > limit {
		m.refuseBodyTooLarge(ctx, limit)
		return false
	}
	body, ok := m.drainStreamBody(ctx, stream, size, limit)
	if !ok {
		return false
	}
	ctx.Request.SetBodyRaw(body)
	return true
}

func (m *Middleware) drainStreamBody(ctx *fasthttp.RequestCtx, stream io.Reader, size, limit int) ([]byte, bool) {
	reader := stream
	if m.cfg.MaxBody > 0 {
		reader = io.LimitReader(stream, int64(limit)+1)
	}
	if m.budget != nil {
		charged := &budgetReader{
			r:      reader,
			budget: m.budget,
			inUse:  m.metrics.budgetInUse,
			opt:    m.metrics.listenerOpt,
		}
		reader = charged
		defer func() {
			if charged.held > 0 {
				m.budget.Release(charged.held)
				if m.metrics.budgetInUse != nil {
					m.metrics.budgetInUse.Add(context.Background(), -charged.held, m.metrics.listenerOpt)
				}
			}
		}()
	}
	var buf bytes.Buffer
	const presize = 64 << 10
	if size > 0 {
		buf.Grow(min(size, presize) + bytes.MinRead)
	}
	_, err := buf.ReadFrom(reader)
	if errors.Is(err, errOverBudget) {
		ctx.Response.Header.Set("Retry-After", "1")
		m.refuse(ctx, fasthttp.StatusServiceUnavailable, "gateway_busy", "Gateway body buffer budget exceeded; retry shortly.")
		return nil, false
	}
	if err == nil && size >= 0 && buf.Len() < size {
		err = io.ErrUnexpectedEOF
	}
	if err != nil {
		m.refuse(ctx, fasthttp.StatusRequestTimeout, "body_not_read", "Request body could not be read in time.")
		return nil, false
	}
	if m.cfg.MaxBody > 0 && buf.Len() > limit {
		m.refuseBodyTooLarge(ctx, limit)
		return nil, false
	}
	return buf.Bytes(), true
}

func (m *Middleware) stripInboundHeaders(ctx *fasthttp.RequestCtx) {
	// Bifrost takes x-request-id as the request id, so a caller could reuse one to
	// collide log, trace, and usage records.
	ctx.Request.Header.Del("x-request-id")
	if m.clientCertHeader != "" {
		ctx.Request.Header.Del(m.clientCertHeader)
	}
	for _, h := range m.stripExact {
		ctx.Request.Header.Del(h)
	}
	if !m.cfg.StripUpstreamHeaders {
		return
	}
	var toDel [][]byte
	for name := range ctx.Request.Header.All() {
		if len(name) >= 5 && bytes.EqualFold(name[:5], []byte("x-bf-")) {
			if _, keep := m.preserveBF[strings.ToLower(string(name))]; keep {
				continue
			}
			toDel = append(toDel, bytes.Clone(name))
		}
	}
	for _, name := range toDel {
		ctx.Request.Header.DelBytes(name)
	}
}

// forwardClientIP makes Bifrost's leftmost X-Forwarded-For (else X-Real-IP) client IP
// match the edge decision when proxies are trusted, drops the forwarding headers a
// peer outside them sent, and stamps clientip.Header only for an enabled consumer.
func (m *Middleware) forwardClientIP(ctx *fasthttp.RequestCtx, addr netip.Addr, ok bool) {
	if len(m.trusted) > 0 {
		if !m.trustsPeer(peerAddr(ctx.RemoteAddr())) {
			dropForwardedHeaders(&ctx.Request.Header)
		}
		ctx.Request.Header.Del("X-Real-IP")
		if ok {
			ctx.Request.Header.Set(fasthttp.HeaderXForwardedFor, addr.String())
		} else {
			ctx.Request.Header.Del(fasthttp.HeaderXForwardedFor)
		}
	}
	if m.cfg.EmitClientIPHeader && ok {
		ctx.Request.Header.Set(clientip.Header, addr.String())
	}
}

// dropForwardedHeaders removes X-Forwarded-*, Forwarded and x-bf-forwarded-proto:
// the client, scheme and host claims only a trusted proxy may make.
func dropForwardedHeaders(h *fasthttp.RequestHeader) {
	var names [][]byte
	for name := range h.All() {
		if (len(name) > 12 && bytes.EqualFold(name[:12], []byte("x-forwarded-"))) ||
			bytes.EqualFold(name, []byte("forwarded")) || bytes.EqualFold(name, []byte("x-bf-forwarded-proto")) {
			names = append(names, bytes.Clone(name))
		}
	}
	for _, name := range names {
		h.DelBytes(name)
	}
}

func (m *Middleware) isAllowedOrigin(ctx *fasthttp.RequestCtx) bool {
	if len(m.origins) == 0 {
		return false
	}
	_, ok := m.origins[string(ctx.Request.Header.Peek("Origin"))]
	return ok
}

func cleanCORS(h *fasthttp.ResponseHeader, allowed bool) {
	if allowed {
		h.Del("Access-Control-Allow-Credentials")
		return
	}
	for _, name := range corsResponseHeaders {
		h.Del(name)
	}
}

func (m *Middleware) refuseBodyTooLarge(ctx *fasthttp.RequestCtx, limit int) {
	msg := "Request body is not allowed on this route."
	if limit > 0 {
		msg = "Request body exceeds maximum size of " + strconv.Itoa(limit) + " bytes."
	}
	m.refuse(ctx, fasthttp.StatusRequestEntityTooLarge, "body_too_large", msg)
}

// refuse answers with a JSON error and closes the connection, so body bytes a refused
// request leaves unread are never parsed as the next request on a keep-alive connection.
func (m *Middleware) refuse(ctx *fasthttp.RequestCtx, status int, code, message string) {
	m.refusedCount.Add(1)
	if m.metrics.refusals != nil {
		opt, ok := m.metrics.refusalOpts[code]
		if !ok {
			opt = m.metrics.refusalOther
		}
		m.metrics.refusals.Add(context.Background(), 1, opt)
	}
	m.drainRefused(ctx)
	ctx.SetConnectionClose()
	ctx.SetStatusCode(status)
	ctx.SetContentType("application/json")
	payload, _ := json.Marshal(map[string]any{
		"error": map[string]any{
			"code":    code,
			"message": message,
			"type":    code,
		},
	})
	ctx.SetBody(payload)
}

// defaultDrainBytes bounds how much of a refused body is read when max_body_bytes is unset.
const defaultDrainBytes = 1 << 20

// drainRefused reads and drops what is left of a streamed refused body, up to the body
// cap, before the connection closes, under the read deadline the request already has. Closing with bytes unread resets the connection,
// so a proxy still sending the body loses the answer and may eject the gateway. A
// chunked body is not read (its trailer parsing is quadratic), nor is a body declared
// over the cap, since the close resets it whatever is read first.
func (m *Middleware) drainRefused(ctx *fasthttp.RequestCtx) {
	stream := ctx.RequestBodyStream()
	if stream == nil {
		return
	}
	limit := m.cfg.MaxBody
	if limit <= 0 {
		limit = defaultDrainBytes
	}
	if size := ctx.Request.Header.ContentLength(); size < 0 || size > limit {
		return
	}
	_, _ = io.CopyN(io.Discard, stream, int64(limit)+1)
}

func (m *Middleware) trustsPeer(peer netip.Addr) bool {
	for _, p := range m.trusted {
		if p.Contains(peer) {
			return true
		}
	}
	return false
}

var errOverBudget = errors.New("edge: body budget exceeded")

type budgetReader struct {
	r      io.Reader
	budget *semaphore.Weighted
	held   int64
	inUse  metric.Int64UpDownCounter
	opt    metric.AddOption
}

func (b *budgetReader) Read(p []byte) (int, error) {
	n, err := b.r.Read(p)
	if n > 0 {
		if !b.budget.TryAcquire(int64(n)) {
			return 0, errOverBudget
		}
		b.held += int64(n)
		if b.inUse != nil {
			b.inUse.Add(context.Background(), int64(n), b.opt)
		}
	}
	return n, err
}

func parsePrefixes(field string, raw []string, forbidCatchAll bool) ([]netip.Prefix, error) {
	out, err := netutil.ParseClientCIDRs(raw, forbidCatchAll)
	if err != nil {
		return nil, fmt.Errorf("edge: %s: %w", field, err)
	}
	return out, nil
}

func peerAddr(a net.Addr) netip.Addr {
	if t, ok := a.(*net.TCPAddr); ok {
		return t.AddrPort().Addr().Unmap().WithZone("")
	}
	return netip.Addr{}
}

// forwardedHop returns the X-Forwarded-For entry hops places from the right, reading
// lines from last to first. Every comma-separated entry counts, empty ones included,
// and an empty line has none. Entries further left are never parsed.
func forwardedHop(lines [][]byte, hops int) (netip.Addr, bool) {
	for _, rest := range slices.Backward(lines) {
		if len(rest) == 0 {
			continue
		}
		for {
			comma := bytes.LastIndexByte(rest, ',')
			if hops--; hops == 0 {
				return parseForwardedAddr(strings.TrimSpace(string(rest[comma+1:])))
			}
			if comma < 0 {
				break
			}
			rest = rest[:comma]
		}
	}
	return netip.Addr{}, false
}

func parseForwardedAddr(item string) (netip.Addr, bool) {
	if item == "" {
		return netip.Addr{}, false
	}
	addr, err := netip.ParseAddr(item)
	if err != nil {
		ap, err := netip.ParseAddrPort(item)
		if err != nil {
			return netip.Addr{}, false
		}
		addr = ap.Addr()
	}
	return addr.Unmap().WithZone(""), true
}

func namesTransferEncoding(raw []byte) bool {
	const name = "transfer-encoding:"
	for len(raw) > 0 {
		var line []byte
		line, raw, _ = bytes.Cut(raw, []byte{'\n'})
		if len(line) >= len(name) && bytes.EqualFold(line[:len(name)], []byte(name)) {
			return true
		}
	}
	return false
}
