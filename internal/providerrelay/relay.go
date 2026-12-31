package providerrelay

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ahmedabdou14/o2router/internal/egress"
)

type targetSpec struct {
	parsed   *url.URL
	parseErr error
}

type providerTarget struct {
	rawBaseURL                string
	rawOverrides              map[string]string
	base                      targetSpec
	basePath                  string
	overrides                 map[string]targetSpec
	credential                *CredentialConfig
	providerTokenHash         [sha256.Size]byte
	hasProviderToken          bool
	transport                 *http.Transport
	disableDuplicatePOSTCheck bool
	allowPrivate              bool
}

type attemptEntry struct {
	hash               [sha256.Size]byte
	provider           string
	expiresAt          time.Time
	expectedBodySHA256 [sha256.Size]byte
	hasExpectedDigest  bool
	sendOptions

	mu        sync.Mutex
	seenSends map[[sha256.Size]byte]struct{}
}

func (e *attemptEntry) claimSend(key [sha256.Size]byte) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.seenSends == nil {
		e.seenSends = make(map[[sha256.Size]byte]struct{}, 2)
	}
	if _, dup := e.seenSends[key]; dup {
		return false
	}
	if len(e.seenSends) >= maxSeenSendsPerAttempt {
		return false
	}
	e.seenSends[key] = struct{}{}
	return true
}

// Attempt is a capability bound to one provider inference attempt.
type Attempt struct {
	relay     *Relay
	hash      [sha256.Size]byte
	token     string
	closeOnce sync.Once
}

// Token returns the capability token to stamp in HeaderToken.
func (a *Attempt) Token() string {
	if a == nil {
		return ""
	}
	return a.token
}

// Release removes the attempt from the relay's active table. It is idempotent.
func (a *Attempt) Release() {
	if a == nil || a.relay == nil {
		return
	}
	a.closeOnce.Do(func() {
		a.relay.releaseAttempt(a.hash)
	})
}

// Relay is a loopback send-boundary HTTP relay for upstream LLM provider calls.
type Relay struct {
	cfg            Config
	resolver       egress.Resolver
	policy         *egress.Policy
	privatePolicy  *egress.Policy
	transport      *http.Transport
	ln             net.Listener
	addr           string
	listenAddrPort netip.AddrPort
	processSecret  [32]byte
	srv            *http.Server
	done           chan struct{}
	active         atomic.Bool
	closeOnce      sync.Once

	mu               sync.RWMutex
	closed           bool
	targets          map[string]*providerTarget
	skippedProviders []string
	attempts         map[[sha256.Size]byte]*attemptEntry
	nextSweep        time.Time

	requestsSent      atomic.Int64
	duplicatesBlocked atomic.Int64
	ssrfBlocked       atomic.Int64
	redirectsBlocked  atomic.Int64
	digestMismatches  atomic.Int64
	authRejected      atomic.Int64
	responsesTooLarge atomic.Uint64
}

// New starts a loopback provider send-boundary relay on 127.0.0.1:0.
func New(cfg Config) (*Relay, error) {
	norm, err := ValidateConfig(cfg)
	if err != nil {
		return nil, err
	}
	resolver := newPinnedResolver(norm.Egress.Resolver)
	egOpts := buildEgressOptions(norm, resolver)
	pol, err := egress.NewPolicy(egOpts)
	if err != nil {
		return nil, fmt.Errorf("providerrelay: egress policy: %w", err)
	}
	egOpts.AllowPrivate = true
	privatePol, err := egress.NewPolicy(egOpts)
	if err != nil {
		return nil, fmt.Errorf("providerrelay: private egress policy: %w", err)
	}
	tr, err := buildRelayTransport(norm, resolver, "", 0)
	if err != nil {
		return nil, fmt.Errorf("providerrelay: egress transport: %w", err)
	}

	var processSecret [32]byte
	if _, err := rand.Read(processSecret[:]); err != nil {
		return nil, fmt.Errorf("providerrelay: generate process secret: %w", err)
	}

	lc := net.ListenConfig{}
	ln, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("providerrelay: listen loopback: %w", err)
	}

	r := &Relay{
		cfg:            norm,
		resolver:       resolver,
		policy:         pol,
		privatePolicy:  privatePol,
		transport:      tr,
		ln:             ln,
		addr:           ln.Addr().String(),
		listenAddrPort: listenerAddrPort(ln.Addr()),
		processSecret:  processSecret,
		done:           make(chan struct{}),
		targets:        make(map[string]*providerTarget),
		attempts:       make(map[[sha256.Size]byte]*attemptEntry),
		nextSweep:      norm.Now().Add(norm.AttemptTTL),
	}
	r.srv = &http.Server{
		Handler:           r,
		ReadHeaderTimeout: 10 * time.Second,
	}
	// Disable server-side keep-alive so fasthttp never pools loopback relay sockets.
	r.srv.SetKeepAlivesEnabled(false)
	r.active.Store(true)

	go func() {
		defer close(r.done)
		defer r.active.Store(false)
		if serveErr := r.srv.Serve(ln); serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			r.cfg.Logger.Warn("providerrelay: loopback listener exited unexpectedly", "error", serveErr)
		}
	}()

	return r, nil
}

func buildRelayTransport(
	cfg Config,
	resolver egress.Resolver,
	caCertPEM string,
	respHeaderTimeout time.Duration,
) (*http.Transport, error) {
	egOpts := buildEgressOptions(cfg, resolver)
	if respHeaderTimeout > 0 {
		egOpts.ResponseHeaderTimeout = respHeaderTimeout
	}
	if strings.TrimSpace(caCertPEM) != "" {
		pool, err := buildProviderRootCAs(cfg.Egress, caCertPEM)
		if err != nil {
			return nil, err
		}
		egOpts.RootCAs = pool
		egOpts.CAFile = ""
	}
	tr, err := egress.NewTransport(egOpts)
	if err != nil {
		return nil, err
	}
	// Force one fresh HTTP/1.1 connection per upstream send so neither pooled
	// keep-alives nor HTTP/2 GOAWAY retries can replay a non-idempotent POST.
	tr.DisableKeepAlives = true
	tr.DisableCompression = true
	tr.ForceAttemptHTTP2 = false
	tr.TLSNextProto = make(map[string]func(authority string, c *tls.Conn) http.RoundTripper)
	tr.MaxIdleConns = 0
	tr.MaxIdleConnsPerHost = -1

	tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		h := hopFromContext(ctx)
		if h == nil {
			return nil, fmt.Errorf("%w: dial outside a checked relay hop", egress.ErrBlocked)
		}
		if !h.dialed.CompareAndSwap(false, true) {
			return nil, ErrDuplicateDial
		}
		return h.policy.DialContext(ctx, network, addr)
	}
	return tr, nil
}

func buildProviderRootCAs(eg egress.Options, caCertPEM string) (*x509.CertPool, error) {
	if len(caCertPEM) > maxCABundleBytes {
		return nil, errors.New("providerrelay: provider ca_cert_pem exceeds 1 MiB limit")
	}
	var pool *x509.CertPool
	switch {
	case eg.RootCAs != nil:
		pool = eg.RootCAs.Clone()
	case strings.TrimSpace(eg.CAFile) != "":
		loaded, err := egress.LoadCAFile(strings.TrimSpace(eg.CAFile))
		if err != nil {
			return nil, fmt.Errorf("providerrelay: load egress ca_file: %w", err)
		}
		pool = loaded
	default:
		sysPool, err := x509.SystemCertPool()
		if err != nil || sysPool == nil {
			pool = x509.NewCertPool()
		} else {
			pool = sysPool
		}
	}
	if !pool.AppendCertsFromPEM([]byte(caCertPEM)) {
		return nil, errors.New("providerrelay: invalid provider ca_cert_pem")
	}
	return pool, nil
}

func listenerAddrPort(addr net.Addr) netip.AddrPort {
	tcpAddr, ok := addr.(*net.TCPAddr)
	if !ok {
		return netip.AddrPort{}
	}
	ap := tcpAddr.AddrPort()
	if !ap.IsValid() {
		return netip.AddrPort{}
	}
	return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
}

func deriveProviderToken(secret []byte, provider string) (string, [sha256.Size]byte) {
	mac := hmac.New(sha256.New, secret)
	_, _ = io.WriteString(mac, "provider-token:")
	_, _ = io.WriteString(mac, provider)
	token := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	return token, sha256.Sum256([]byte(token))
}

func generateToken() (string, [sha256.Size]byte, error) {
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", [sha256.Size]byte{}, err
	}
	token := base64.RawURLEncoding.EncodeToString(raw[:])
	return token, sha256.Sum256([]byte(token)), nil
}

// Addr returns the ephemeral loopback host:port the relay listens on.
func (r *Relay) Addr() string {
	if r == nil {
		return ""
	}
	return r.addr
}

// RoutePrefix returns the base loopback URL prefix ("http://127.0.0.1:<port>/r/").
func (r *Relay) RoutePrefix() string {
	if r == nil {
		return ""
	}
	return "http://" + r.addr + routePrefix
}

// OverrideRoutePrefix returns the loopback URL prefix for override routes ("http://127.0.0.1:<port>/o/").
func (r *Relay) OverrideRoutePrefix() string {
	if r == nil {
		return ""
	}
	return "http://" + r.addr + overrideRoutePrefix
}

// RouteURL returns the loopback base URL assigned to provider, preserving its
// upstream base path when registered.
func (r *Relay) RouteURL(provider string) string {
	if r == nil {
		return ""
	}
	r.mu.RLock()
	pt := r.targets[provider]
	var basePath string
	if pt != nil {
		basePath = pt.basePath
	}
	r.mu.RUnlock()
	return r.RoutePrefix() + url.PathEscape(provider) + basePath
}

// OverrideRouteURL returns the loopback URL for an absolute RequestPathOverrides entry.
func (r *Relay) OverrideRouteURL(provider, key string) string {
	if r == nil {
		return ""
	}
	return r.OverrideRoutePrefix() + url.PathEscape(provider) + "/" + url.PathEscape(key)
}

// Active reports whether the loopback listener is running.
func (r *Relay) Active() bool { return r != nil && r.active.Load() }

// SetProvider registers or replaces a provider's upstream target, optional
// credential, optional absolute RequestPathOverrides targets, and per-provider
// transport options. Invalid raw URLs are recorded so requests to that provider
// fail closed at the relay rather than bypassing it.
func (r *Relay) SetProvider(
	provider, rawURL string,
	cred *CredentialConfig,
	overrides map[string]string,
	opts ProviderOptions,
) (ProviderRegistration, error) {
	if r == nil {
		return ProviderRegistration{}, ErrClosed
	}
	pt, providerToken, err := r.buildProviderTarget(provider, rawURL, cred, overrides, opts)
	if err != nil {
		return ProviderRegistration{}, err
	}

	var prevTransport *http.Transport
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		if pt.transport != nil {
			pt.transport.CloseIdleConnections()
		}
		return ProviderRegistration{}, ErrClosed
	}
	if prev := r.targets[provider]; prev != nil {
		prevTransport = prev.transport
	}
	r.targets[provider] = pt
	r.mu.Unlock()

	if prevTransport != nil {
		prevTransport.CloseIdleConnections()
	}

	return ProviderRegistration{
		RouteURL:      r.RoutePrefix() + url.PathEscape(provider) + pt.basePath,
		ProviderToken: providerToken,
	}, nil
}

func (r *Relay) buildProviderTarget(
	provider, rawURL string,
	cred *CredentialConfig,
	overrides map[string]string,
	opts ProviderOptions,
) (*providerTarget, string, error) {
	if strings.TrimSpace(provider) == "" {
		return nil, "", errors.New("providerrelay: provider name is required")
	}
	if opts.ResponseHeaderTimeout < 0 {
		return nil, "", errors.New("providerrelay: provider response_header_timeout must not be negative")
	}
	normCred, err := ValidateCredential(cred)
	if err != nil {
		return nil, "", err
	}

	customTransport, err := r.buildProviderTransport(opts)
	if err != nil {
		return nil, "", err
	}
	// Derive the per-provider process token deterministically from this relay's
	// random secret so livestore refreshes that do not rebuild the core client
	// keep authenticating cleanly without churning ExtraHeaders on no-op reloads.
	providerToken, providerTokenHash := deriveProviderToken(r.processSecret[:], provider)

	baseSpec, basePath := parseBaseTargetSpec(rawURL)
	pt := &providerTarget{
		rawBaseURL:                strings.TrimSpace(rawURL),
		base:                      baseSpec,
		basePath:                  basePath,
		credential:                normCred,
		providerTokenHash:         providerTokenHash,
		hasProviderToken:          true,
		transport:                 customTransport,
		disableDuplicatePOSTCheck: opts.DisableDuplicatePOSTCheck,
		allowPrivate:              opts.AllowPrivate,
	}
	if len(overrides) > 0 {
		pt.overrides = make(map[string]targetSpec, len(overrides))
		pt.rawOverrides = make(map[string]string, len(overrides))
		for k, v := range overrides {
			pt.rawOverrides[k] = v
			pt.overrides[k] = parseTargetSpec(v)
		}
	}
	return pt, providerToken, nil
}

func (r *Relay) buildProviderTransport(opts ProviderOptions) (*http.Transport, error) {
	needCustom := strings.TrimSpace(opts.CACertPEM) != "" ||
		(opts.ResponseHeaderTimeout > 0 && opts.ResponseHeaderTimeout != r.cfg.ResponseHeaderTimeout)
	if !needCustom {
		return nil, nil
	}
	return buildRelayTransport(r.cfg, r.resolver, opts.CACertPEM, opts.ResponseHeaderTimeout)
}

// RemoveProvider unregisters a provider from the relay.
func (r *Relay) RemoveProvider(provider string) {
	if r == nil {
		return
	}
	var prevTransport *http.Transport
	r.mu.Lock()
	if prev := r.targets[provider]; prev != nil {
		prevTransport = prev.transport
		delete(r.targets, provider)
	}
	r.mu.Unlock()
	if prevTransport != nil {
		prevTransport.CloseIdleConnections()
	}
}

// HasProvider reports whether provider is currently registered with the relay.
func (r *Relay) HasProvider(provider string) bool {
	if r == nil {
		return false
	}
	r.mu.RLock()
	_, ok := r.targets[provider]
	r.mu.RUnlock()
	return ok
}

// UpstreamURL returns the registered upstream base URL for provider.
func (r *Relay) UpstreamURL(provider string) (string, bool) {
	if r == nil {
		return "", false
	}
	r.mu.RLock()
	pt, ok := r.targets[provider]
	r.mu.RUnlock()
	if !ok || pt == nil || pt.rawBaseURL == "" {
		return "", false
	}
	return pt.rawBaseURL, true
}

// OverrideUpstreamURL returns the registered upstream URL for an override key.
func (r *Relay) OverrideUpstreamURL(provider, key string) (string, bool) {
	if r == nil {
		return "", false
	}
	r.mu.RLock()
	pt, ok := r.targets[provider]
	var raw string
	var exists bool
	if ok && pt != nil {
		raw, exists = pt.rawOverrides[key]
	}
	r.mu.RUnlock()
	return raw, exists
}

// SetSkippedProviders records providers skipped in relay-all mode for status visibility.
func (r *Relay) SetSkippedProviders(names []string) {
	if r == nil {
		return
	}
	cp := append([]string(nil), names...)
	slices.Sort(cp)
	cp = slices.Compact(cp)
	r.mu.Lock()
	r.skippedProviders = cp
	r.mu.Unlock()
}

// BeginAttempt mints a capability token bound to provider and opts.
func (r *Relay) BeginAttempt(provider string, opts AttemptOptions) (*Attempt, error) {
	if r == nil {
		return nil, ErrClosed
	}
	entry, err := newAttempt(provider, opts)
	if err != nil {
		return nil, err
	}
	entry.allowHTTP = entry.allowHTTP && entry.upstream != nil

	token, hash, err := generateToken()
	if err != nil {
		return nil, fmt.Errorf("providerrelay: generate attempt token: %w", err)
	}
	now := r.cfg.Now()

	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed || !r.active.Load() {
		return nil, ErrClosed
	}
	if now.After(r.nextSweep) || len(r.attempts) >= r.cfg.MaxActiveAttempts {
		r.sweepExpiredLocked(now)
	}
	if len(r.attempts) >= r.cfg.MaxActiveAttempts {
		return nil, ErrTooManyAttempts
	}
	entry.hash = hash
	entry.expiresAt = now.Add(r.cfg.AttemptTTL)
	r.attempts[hash] = entry
	return &Attempt{
		relay: r,
		hash:  hash,
		token: token,
	}, nil
}

func (r *Relay) releaseAttempt(hash [sha256.Size]byte) {
	r.mu.Lock()
	delete(r.attempts, hash)
	r.mu.Unlock()
}

func (r *Relay) sweepExpiredLocked(now time.Time) {
	for k, entry := range r.attempts {
		if !now.Before(entry.expiresAt) {
			delete(r.attempts, k)
		}
	}
	r.nextSweep = now.Add(r.cfg.AttemptTTL / 2)
}

// Status returns a secret-free status snapshot.
func (r *Relay) Status() Status {
	if r == nil {
		return Status{}
	}
	r.mu.RLock()
	providers := slices.Sorted(maps.Keys(r.targets))
	skipped := append([]string(nil), r.skippedProviders...)
	activeAttempts := len(r.attempts)
	r.mu.RUnlock()
	if providers == nil {
		providers = []string{}
	}
	return Status{
		Enabled:           true,
		Active:            r.active.Load(),
		Providers:         providers,
		SkippedProviders:  skipped,
		ActiveAttempts:    activeAttempts,
		RequestsSent:      r.requestsSent.Load(),
		DuplicatesBlocked: r.duplicatesBlocked.Load(),
		SSRFBlocked:       r.ssrfBlocked.Load(),
		RedirectsBlocked:  r.redirectsBlocked.Load(),
		DigestMismatches:  r.digestMismatches.Load(),
		AuthRejected:      r.authRejected.Load(),
		ResponsesTooLarge: r.responsesTooLarge.Load(),
	}
}

// Close shuts down the loopback relay cleanly and releases all state.
func (r *Relay) Close() error {
	if r == nil {
		return nil
	}
	var closeErr error
	r.closeOnce.Do(func() {
		var customTransports []*http.Transport
		r.mu.Lock()
		r.closed = true
		r.active.Store(false)
		for _, pt := range r.targets {
			if pt != nil && pt.transport != nil {
				customTransports = append(customTransports, pt.transport)
			}
		}
		clear(r.attempts)
		clear(r.targets)
		r.skippedProviders = nil
		r.mu.Unlock()

		ctx, cancel := context.WithTimeout(context.Background(), defaultShutdownTimeout)
		defer cancel()
		if err := r.srv.Shutdown(ctx); err != nil {
			closeErr = r.srv.Close()
		}
		<-r.done
		r.transport.CloseIdleConnections()
		for _, tr := range customTransports {
			tr.CloseIdleConnections()
		}
	})
	return closeErr
}

// ServeHTTP enforces host binding, WebSocket rejection, path safety, token
// authentication, origin-pinned credentials, optional body SHA-256 checking,
// duplicate POST suppression, egress validation, and streaming copy.
func (r *Relay) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	w.Header().Set("Connection", "close")
	if req.Host != r.addr {
		r.writeError(w, http.StatusMisdirectedRequest, "misdirected_request", "misdirected request")
		return
	}
	if strings.TrimSpace(req.Header.Get("Upgrade")) != "" {
		r.writeError(w, http.StatusNotImplemented, "websocket_unsupported", "websocket upgrades are not supported by provider relay")
		return
	}

	route, statusCode, errCode, errMsg := parseRelayRoute(req.URL)
	if statusCode != 0 {
		r.writeError(w, statusCode, errCode, errMsg)
		return
	}

	target, spec, found := r.lookupTarget(route)
	attempt, authed := r.authenticateRequest(req, route.provider, target)
	if !authed {
		r.authRejected.Add(1)
		r.writeError(w, http.StatusForbidden, "invalid_relay_token", "invalid or expired relay attempt token")
		return
	}
	if !found {
		r.writeError(w, http.StatusNotFound, "unknown_provider", "provider route not found")
		return
	}

	var opts sendOptions
	if attempt != nil {
		opts = attempt.sendOptions
	}
	upstreamURL := opts.upstream
	if upstreamURL == nil {
		var err error
		upstreamURL, err = buildUpstreamURL(spec, route.rawSubpath, route.decodedSubpath, req.URL.RawQuery)
		if err != nil {
			r.handleUpstreamError(req.Context(), w, req, route.provider, "", err)
			return
		}
	}

	checkDup := attempt != nil && !isIdempotentMethod(req.Method) && !target.disableDuplicatePOSTCheck
	prep, bodyErr := r.prepareBody(w, req, attempt, checkDup)
	if bodyErr != nil {
		r.writeBodyError(w, route.provider, bodyErr)
		return
	}

	if checkDup {
		sendKey := computeSendFingerprint(req.Method, upstreamURL.String(), authHeaderFingerprint(req.Header, target.credential), prep.bodyDigest)
		if !attempt.claimSend(sendKey) {
			closeBodyQuiet(prep.body)
			r.duplicatesBlocked.Add(1)
			r.cfg.Logger.Warn("providerrelay: blocked duplicate upstream send", "provider", route.provider)
			r.writeError(w, http.StatusConflict, "duplicate_attempt", "provider attempt already dispatched")
			return
		}
	}

	resp, hopCtx, err := r.forward(req, route.provider, target, opts, upstreamURL, prep)
	if err != nil {
		r.handleUpstreamError(hopCtx, w, req, route.provider, upstreamURL.Hostname(), err)
		return
	}
	defer func() { _ = resp.Body.Close() }()

	r.streamResponse(w, req, resp)
}

func closeBodyQuiet(rc io.ReadCloser) {
	if rc != nil && rc != http.NoBody {
		_ = rc.Close()
	}
}

func (r *Relay) authenticateRequest(req *http.Request, provider string, target *providerTarget) (*attemptEntry, bool) {
	// If an attempt token header is present, it MUST authenticate as an active
	// attempt for provider; never fall back to the provider process token.
	if len(req.Header.Values(HeaderToken)) > 0 {
		return r.authenticateAttempt(req, provider)
	}
	if r.cfg.RequireAttempt || target == nil || !target.hasProviderToken {
		return nil, false
	}
	vals := req.Header.Values(HeaderProviderToken)
	if len(vals) != 1 || vals[0] == "" {
		return nil, false
	}
	gotHash := sha256.Sum256([]byte(vals[0]))
	if subtle.ConstantTimeCompare(gotHash[:], target.providerTokenHash[:]) != 1 {
		return nil, false
	}
	return nil, true
}

func (r *Relay) authenticateAttempt(req *http.Request, provider string) (*attemptEntry, bool) {
	vals := req.Header.Values(HeaderToken)
	if len(vals) != 1 || vals[0] == "" {
		return nil, false
	}
	hash := sha256.Sum256([]byte(vals[0]))
	now := r.cfg.Now()

	r.mu.RLock()
	entry, ok := r.attempts[hash]
	r.mu.RUnlock()
	if !ok {
		return nil, false
	}
	if !now.Before(entry.expiresAt) {
		r.releaseAttempt(hash)
		return nil, false
	}
	if entry.provider != provider {
		return nil, false
	}
	return entry, true
}

func (r *Relay) lookupTarget(route parsedRoute) (*providerTarget, targetSpec, bool) {
	r.mu.RLock()
	pt, ok := r.targets[route.provider]
	r.mu.RUnlock()
	if !ok || pt == nil {
		return nil, targetSpec{}, false
	}
	if route.isOverride {
		spec, exists := pt.overrides[route.overrideKey]
		if !exists {
			return pt, targetSpec{}, false
		}
		return pt, spec, true
	}
	return pt, pt.base, true
}

type bodyCheckError struct {
	status  int
	code    string
	message string
	digest  bool
}

func (e *bodyCheckError) Error() string { return e.message }

var errBodyTooLarge = &bodyCheckError{
	status:  http.StatusRequestEntityTooLarge,
	code:    "request_body_too_large",
	message: "request body exceeds relay size limit",
}

type preparedBody struct {
	body          io.ReadCloser
	contentLength int64
	// bodyDigest covers only a prefix of the body unless hasFullBodyDigest.
	bodyDigest        [sha256.Size]byte
	hasFullBodyDigest bool
}

func emptyBody() preparedBody {
	return preparedBody{body: http.NoBody, bodyDigest: sha256.Sum256(nil), hasFullBodyDigest: true}
}

func (r *Relay) prepareBody(
	w http.ResponseWriter,
	req *http.Request,
	attempt *attemptEntry,
	needDedupDigest bool,
) (preparedBody, error) {
	if attempt != nil && attempt.hasExpectedDigest && !isIdempotentMethod(req.Method) {
		return r.readAndVerifyBody(req, attempt.expectedBodySHA256)
	}
	if req.ContentLength > r.cfg.MaxBodyBytes {
		return preparedBody{}, errBodyTooLarge
	}
	if req.Body == nil || req.Body == http.NoBody {
		return emptyBody(), nil
	}
	limited := http.MaxBytesReader(w, req.Body, r.cfg.MaxBodyBytes)
	if !needDedupDigest {
		return streamPreparedBody(limited, req.ContentLength), nil
	}
	return r.readBodyForDedup(limited, req.ContentLength)
}

func streamPreparedBody(rc io.ReadCloser, contentLength int64) preparedBody {
	if contentLength > 0 {
		return preparedBody{
			body:          &eofBody{ReadCloser: rc, rem: contentLength},
			contentLength: contentLength,
		}
	}
	return preparedBody{
		body:          rc,
		contentLength: contentLength,
	}
}

func (r *Relay) readBodyForDedup(limited io.ReadCloser, contentLength int64) (preparedBody, error) {
	prefixLimit := min(r.cfg.MaxBodyBytes, int64(maxDedupBodyBytes))
	buf, err := io.ReadAll(io.LimitReader(limited, prefixLimit+1))
	if err != nil {
		if _, ok := errors.AsType[*http.MaxBytesError](err); ok {
			return preparedBody{}, errBodyTooLarge
		}
		return preparedBody{}, &bodyCheckError{
			status:  http.StatusBadRequest,
			code:    "body_read_error",
			message: "failed to read request body",
		}
	}
	if int64(len(buf)) <= prefixLimit {
		return preparedBody{
			body:              io.NopCloser(bytes.NewReader(buf)),
			contentLength:     int64(len(buf)),
			bodyDigest:        sha256.Sum256(buf),
			hasFullBodyDigest: true,
		}, nil
	}
	// Body exceeds the 4 MiB dedup buffer; stitch the prefix back onto the
	// bounded stream so large uploads stream in O(1) memory while still hashing
	// prefix + content-length for duplicate detection.
	combined := &multiReadCloser{
		Reader: io.MultiReader(bytes.NewReader(buf), limited),
		Closer: limited,
	}
	out := streamPreparedBody(combined, contentLength)
	out.bodyDigest = hashPrefixAndLength(buf, contentLength)
	return out, nil
}

type multiReadCloser struct {
	io.Reader
	io.Closer
}

// eofBody triggers net/http's request-body onHitEOF callback as soon as the
// declared Content-Length has been read, because Transport's io.CopyN stops
// without issuing a trailing EOF read. Without that read, http.Server would
// not start background disconnect detection during slow TTFT or SSE streams.
type eofBody struct {
	io.ReadCloser
	rem int64
}

func (e *eofBody) Read(p []byte) (int, error) {
	n, err := e.ReadCloser.Read(p)
	e.rem -= int64(n)
	if err == nil && e.rem <= 0 {
		var probe [1]byte
		if pn, perr := e.ReadCloser.Read(probe[:]); pn == 0 && perr != nil {
			return n, perr
		}
	}
	return n, err
}

func (r *Relay) readAndVerifyBody(
	req *http.Request,
	expected [sha256.Size]byte,
) (preparedBody, error) {
	var data []byte
	if req.Body != nil && req.Body != http.NoBody {
		var err error
		data, err = egress.ReadAllLimit(req.Body, r.cfg.MaxBodyBytes)
		_ = req.Body.Close()
		if err != nil {
			if errors.Is(err, egress.ErrResponseTooLarge) {
				return preparedBody{}, errBodyTooLarge
			}
			return preparedBody{}, &bodyCheckError{
				status:  http.StatusBadRequest,
				code:    "body_read_error",
				message: "failed to read request body",
			}
		}
	}
	actual := sha256.Sum256(data)
	if subtle.ConstantTimeCompare(actual[:], expected[:]) != 1 {
		r.digestMismatches.Add(1)
		return preparedBody{}, &bodyCheckError{
			status:  http.StatusBadRequest,
			code:    "body_digest_mismatch",
			message: "request body sha256 digest mismatch",
			digest:  true,
		}
	}
	return preparedBody{
		body:              io.NopCloser(bytes.NewReader(data)),
		contentLength:     int64(len(data)),
		bodyDigest:        actual,
		hasFullBodyDigest: true,
	}, nil
}

func (r *Relay) writeBodyError(w http.ResponseWriter, provider string, err error) {
	if bErr, ok := errors.AsType[*bodyCheckError](err); ok {
		if bErr.digest {
			r.cfg.Logger.Warn("providerrelay: blocked request with body digest mismatch", "provider", provider)
		}
		r.writeError(w, bErr.status, bErr.code, bErr.message)
		return
	}
	r.writeError(w, http.StatusBadRequest, "body_error", "invalid request body")
}

// validateTargetURL checks u under the policy of the hop in ctx.
func (r *Relay) validateTargetURL(ctx context.Context, u *url.URL) ([]netip.Addr, error) {
	h := hopFromContext(ctx)
	if u == nil {
		return nil, fmt.Errorf("%w: missing URL", egress.ErrBlocked)
	}
	scheme := strings.ToLower(u.Scheme)
	switch scheme {
	case "https":
	case "http":
		if !r.cfg.AllowHTTP && !h.allowHTTP {
			return nil, fmt.Errorf("%w: plain http requires allow_http", egress.ErrBlocked)
		}
	default:
		return nil, fmt.Errorf("%w: unsupported scheme", egress.ErrBlocked)
	}
	if u.User != nil {
		return nil, fmt.Errorf("%w: url userinfo is not allowed", egress.ErrBlocked)
	}
	port, portOK := effectivePort(scheme, u.Port())
	if !portOK {
		return nil, fmt.Errorf("%w: invalid target port", egress.ErrBlocked)
	}
	host := canonicalLookupHost(u.Hostname())
	if host == "" {
		return nil, fmt.Errorf("%w: missing host", egress.ErrBlocked)
	}
	addrs, err := h.policy.Resolve(ctx, host)
	if err != nil {
		return nil, err
	}
	if scheme == "http" && !r.cfg.AllowHTTP &&
		slices.ContainsFunc(addrs, func(a netip.Addr) bool { return !egress.IsPrivate(a) }) {
		return nil, fmt.Errorf("%w: plain http to a public address requires allow_http", egress.ErrBlocked)
	}
	if r.isSelfLoop(port, addrs) {
		return nil, fmt.Errorf("%w: target resolves to relay listener", egress.ErrBlocked)
	}
	return addrs, nil
}

// IsSelfURL reports whether raw targets the relay's own loopback listener
// (matching either its route prefixes or a loopback host on its numeric port).
func (r *Relay) IsSelfURL(raw string) bool {
	if r == nil {
		return false
	}
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return false
	}
	if strings.HasPrefix(trimmed, r.RoutePrefix()) || strings.HasPrefix(trimmed, r.OverrideRoutePrefix()) {
		return true
	}
	u, err := url.Parse(trimmed)
	if err != nil || u.Host == "" {
		return false
	}
	port, ok := effectivePort(strings.ToLower(u.Scheme), u.Port())
	if !ok || !r.listenAddrPort.IsValid() || port != r.listenAddrPort.Port() {
		return false
	}
	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	if host == "localhost" {
		return r.listenAddrPort.Addr().IsLoopback()
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	return addr.Unmap() == r.listenAddrPort.Addr()
}

func (r *Relay) isSelfLoop(port uint16, addrs []netip.Addr) bool {
	if !r.listenAddrPort.IsValid() || port != r.listenAddrPort.Port() {
		return false
	}
	for _, a := range addrs {
		if a.Unmap() == r.listenAddrPort.Addr() {
			return true
		}
	}
	return false
}

func (r *Relay) executeWithRedirects(
	send *upstreamSend,
	first *http.Request,
	firstAddrs []netip.Addr,
) (*http.Response, context.Context, error) {
	curr := first
	currAddrs := firstAddrs
	for hops := 0; ; hops++ {
		h := hopFromContext(curr.Context())
		tr, out := http.RoundTripper(h), curr
		if send.wrapTransport != nil {
			// The clone keeps headers a wrapper adds off the next, possibly cross-origin, hop.
			tr, out = send.wrapTransport(h), curr.Clone(curr.Context())
		}
		resp, err := tr.RoundTrip(out)
		if err != nil {
			return nil, curr.Context(), err
		}
		loc := ""
		if isRedirectStatus(resp.StatusCode) {
			loc = strings.TrimSpace(resp.Header.Get("Location"))
		}
		// Pass through Location-less 3xx responses (for example Gemini's
		// 308 Resume Incomplete during resumable file uploads).
		if loc == "" {
			if h.tooLarge.Load() {
				_ = resp.Body.Close()
				send.onTooLarge()
				return nil, curr.Context(), egress.ErrResponseTooLarge
			}
			return resp, curr.Context(), nil
		}
		status := resp.StatusCode
		_ = resp.Body.Close()

		nextReq, nextCtx, nextAddrs, err := r.nextRedirectRequest(send, curr, loc, status, hops, currAddrs)
		if err != nil {
			return nil, nextCtx, err
		}
		curr = nextReq
		currAddrs = nextAddrs
	}
}

func (r *Relay) nextRedirectRequest(
	send *upstreamSend,
	curr *http.Request,
	loc string,
	status, hops int,
	currAddrs []netip.Addr,
) (*http.Request, context.Context, []netip.Addr, error) {
	if r.cfg.MaxRedirects <= 0 {
		return nil, curr.Context(), nil, fmt.Errorf("%w: redirects are disabled", ErrRedirectBlocked)
	}
	if hops >= r.cfg.MaxRedirects {
		return nil, curr.Context(), nil, fmt.Errorf("%w: exceeded max_redirects", ErrRedirectBlocked)
	}
	nextURL, err := curr.URL.Parse(loc)
	if err != nil {
		return nil, curr.Context(), nil, fmt.Errorf("%w: invalid redirect location", ErrRedirectBlocked)
	}
	hopCtx := send.withHop(curr.Context(), nextURL, emptyBody())
	nextAddrs, err := r.validateTargetURL(hopCtx, nextURL)
	if err != nil {
		return nil, hopCtx, nil, err
	}
	if sameOrigin(curr.URL, nextURL) && !isSubsetOfAddrs(nextAddrs, currAddrs) {
		return nil, hopCtx, nil, fmt.Errorf("%w: same-origin redirect DNS changed outside current-hop pinned addresses", ErrRedirectBlocked)
	}
	nextReq, err := buildRedirectRequest(hopCtx, curr, nextURL, status, send.credential)
	return nextReq, hopCtx, nextAddrs, err
}

func (r *Relay) handleUpstreamError(
	hopCtx context.Context,
	w http.ResponseWriter,
	req *http.Request,
	provider, host string,
	err error,
) {
	if req.Context().Err() != nil && errors.Is(err, context.Canceled) {
		return
	}
	status, code, message := r.recordUpstreamError(hopCtx, provider, host, err)
	r.writeError(w, status, code, message)
}

// recordUpstreamError counts and logs a failed send and maps it to the relay's
// HTTP error.
func (r *Relay) recordUpstreamError(hopCtx context.Context, provider, host string, err error) (status int, code, message string) {
	if _, ok := errors.AsType[*http.MaxBytesError](err); ok {
		return errBodyTooLarge.status, errBodyTooLarge.code, errBodyTooLarge.message
	}
	if dnsCache := pinnedDNSFromContext(hopCtx); dnsCache != nil && dnsCache.lookupErr() != nil {
		r.cfg.Logger.Warn("providerrelay: upstream DNS lookup failed", "provider", provider, "target_host", host)
		return http.StatusBadGateway, "upstream_dns_error", "upstream provider DNS lookup failed"
	}
	if errors.Is(err, egress.ErrResponseTooLarge) {
		return http.StatusBadGateway, "response_too_large", "provider response exceeds relay size limit"
	}
	if errors.Is(err, errCredentialOrigin) {
		r.ssrfBlocked.Add(1)
		r.cfg.Logger.Warn("providerrelay: blocked credential injection to off-origin target", "provider", provider, "target_host", host)
		return http.StatusForbidden, "credential_origin_mismatch", "provider credential cannot be injected for an off-origin URL"
	}
	if errors.Is(err, egress.ErrBlocked) {
		r.ssrfBlocked.Add(1)
		r.cfg.Logger.Warn("providerrelay: blocked provider egress target", "provider", provider, "target_host", host)
		return http.StatusForbidden, "ssrf_blocked", "provider target blocked by egress policy"
	}
	if errors.Is(err, ErrRedirectBlocked) {
		r.redirectsBlocked.Add(1)
		r.cfg.Logger.Warn("providerrelay: blocked provider redirect", "provider", provider, "target_host", host)
		return http.StatusForbidden, "redirect_blocked", "provider redirect blocked by policy"
	}
	if errors.Is(err, ErrDuplicateDial) {
		r.duplicatesBlocked.Add(1)
		r.cfg.Logger.Warn("providerrelay: blocked duplicate upstream dial", "provider", provider, "target_host", host)
		return http.StatusConflict, "duplicate_attempt", "duplicate upstream dial blocked"
	}
	var netErr net.Error
	if errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &netErr) && netErr.Timeout()) {
		r.cfg.Logger.Warn("providerrelay: upstream provider timed out", "provider", provider, "target_host", host)
		return http.StatusGatewayTimeout, "upstream_timeout", "upstream provider timed out"
	}
	r.cfg.Logger.Warn("providerrelay: upstream provider request failed", "provider", provider, "target_host", host)
	return http.StatusBadGateway, "upstream_error", "upstream provider connection failed"
}

func (r *Relay) streamResponse(w http.ResponseWriter, req *http.Request, resp *http.Response) {
	copyResponseHeaders(w.Header(), resp.Header)
	w.Header().Set("Connection", "close")
	w.WriteHeader(resp.StatusCode)

	rc := http.NewResponseController(w)
	if err := rc.Flush(); err != nil {
		return
	}

	buf := make([]byte, streamCopyChunkSize)
	for {
		n, readErr := resp.Body.Read(buf)
		if n > 0 {
			if _, writeErr := w.Write(buf[:n]); writeErr != nil {
				return
			}
			if err := rc.Flush(); err != nil {
				return
			}
		}
		if readErr != nil {
			if errors.Is(readErr, io.EOF) {
				return
			}
			if req.Context().Err() != nil {
				return
			}
			// Abort downstream framing so fasthttp observes a stream truncation
			// error instead of a clean chunked EOF.
			panic(http.ErrAbortHandler)
		}
	}
}

func (r *Relay) writeError(w http.ResponseWriter, status int, code, message string) {
	w.Header().Set("Connection", "close")
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"error": map[string]any{
			"type":    code,
			"code":    code,
			"message": message,
		},
	})
}
