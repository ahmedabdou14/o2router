package providerrelay

import (
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/ahmedabdou14/o2router/internal/egress"
)

// sendAttempt posts body through the loopback listener under one attempt.
func sendAttempt(t *testing.T, r *Relay, provider string, opts AttemptOptions, body string) (status int, reply string, readErr error) {
	t.Helper()
	a, err := r.BeginAttempt(provider, opts)
	if err != nil {
		t.Fatalf("BeginAttempt: %v", err)
	}
	defer a.Release()
	req, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, r.RouteURL(provider), strings.NewReader(body))
	req.Header.Set(HeaderToken, a.Token())
	resp, err := (&http.Client{}).Do(req)
	if err != nil {
		t.Fatalf("send: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, readErr := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b), readErr
}

func newUpstream(t *testing.T, h http.HandlerFunc) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return srv
}

func wrapWith(f func(next http.RoundTripper, req *http.Request) (*http.Response, error)) func(http.RoundTripper) http.RoundTripper {
	return func(next http.RoundTripper) http.RoundTripper {
		return roundTripperFunc(func(req *http.Request) (*http.Response, error) { return f(next, req) })
	}
}

func TestRelayResponseCap(t *testing.T) {
	t.Parallel()
	const reply = "0123456789"
	upstream := newUpstream(t, func(w http.ResponseWriter, req *http.Request) {
		if req.URL.Path == "/chunked" {
			_, _ = io.WriteString(w, reply[:4])
			_ = http.NewResponseController(w).Flush()
			_, _ = io.WriteString(w, reply[4:])
			return
		}
		_, _ = io.WriteString(w, reply)
	})

	cases := map[string]struct {
		global, attempt int64
		path            string
		status          int
		truncated       bool
	}{
		"unlimited":                         {0, 0, "/declared", 200, false},
		"exact global cap":                  {10, 0, "/chunked", 200, false},
		"global cap, declared length":       {9, 0, "/declared", 502, false},
		"global cap, chunked":               {9, 0, "/chunked", 200, true},
		"attempt tightens the global cap":   {10, 9, "/chunked", 200, true},
		"attempt caps an unlimited relay":   {0, 9, "/declared", 502, false},
		"attempt cannot raise the cap":      {9, 100, "/declared", 502, false},
		"largest cap does not overflow":     {0, math.MaxInt64, "/chunked", 200, false},
		"largest global cap, tight attempt": {math.MaxInt64, 10, "/chunked", 200, false},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			r := newTestRelay(t, Config{AllowHTTP: true, AllowPrivate: true, MaxResponseBytes: tc.global})
			mustSetProvider(t, r, "p", upstream.URL+tc.path, nil, nil, ProviderOptions{})
			status, body, err := sendAttempt(t, r, "p", AttemptOptions{MaxResponseBytes: tc.attempt}, "{}")
			if status != tc.status || (err != nil) != tc.truncated {
				t.Fatalf("got %d %q, read error %v", status, body, err)
			}
			capped := uint64(0)
			switch {
			case tc.status == http.StatusBadGateway:
				capped = 1
				if !strings.Contains(body, "response_too_large") {
					t.Fatalf("body = %q, want response_too_large", body)
				}
			case tc.truncated:
				capped = 1
				if !strings.HasPrefix(reply, body) || len(body) > 9 {
					t.Fatalf("forwarded %q past the 9 byte cap", body)
				}
			case body != reply:
				t.Fatalf("body = %q, want %q", body, reply)
			}
			if got := r.Status().ResponsesTooLarge; got != capped {
				t.Fatalf("ResponsesTooLarge = %d, want %d", got, capped)
			}
		})
	}

	t.Run("a wrapper that buffers the body is bounded and still sees the headers", func(t *testing.T) {
		t.Parallel()
		r := newTestRelay(t, Config{AllowHTTP: true, AllowPrivate: true, MaxResponseBytes: 9})
		mustSetProvider(t, r, "p", upstream.URL+"/declared", nil, nil, ProviderOptions{})
		var length string
		var read int
		status, _, _ := sendAttempt(t, r, "p", AttemptOptions{WrapTransport: wrapWith(func(next http.RoundTripper, req *http.Request) (*http.Response, error) {
			resp, err := next.RoundTrip(req)
			if err != nil {
				return nil, err
			}
			length = resp.Header.Get("Content-Length")
			b, err := io.ReadAll(resp.Body)
			read = len(b)
			return nil, errors.Join(err, resp.Body.Close())
		})}, "{}")
		if status != http.StatusBadGateway || length != "10" || read != 9 || r.Status().ResponsesTooLarge != 1 {
			t.Fatalf("status %d, length %q, wrapper read %d, status %+v", status, length, read, r.Status())
		}
	})

	t.Run("a HEAD reply has no body to cap", func(t *testing.T) {
		t.Parallel()
		r := newTestRelay(t, Config{AllowHTTP: true, AllowPrivate: true, MaxResponseBytes: 9})
		req, _ := http.NewRequestWithContext(t.Context(), http.MethodHead, upstream.URL+"/declared", http.NoBody)
		resp, err := r.RoundTripper("", AttemptOptions{}).RoundTrip(req)
		if err != nil {
			t.Fatalf("HEAD = %v", err)
		}
		_ = resp.Body.Close()
	})
}

func TestRelayAttemptEgress(t *testing.T) {
	var got atomic.Value
	upstream := newUpstream(t, func(_ http.ResponseWriter, req *http.Request) { got.Store(req.RequestURI) })
	target := upstream.URL + "/deployments/a%2Fb/chat?api-version=1"
	loopback := AttemptOptions{UpstreamURL: target, AllowPrivate: true, AllowHTTP: true}
	resolver := &stubResolver{fn: func(_ int, host string) ([]netip.Addr, error) {
		if host == "mixed.test" {
			return []netip.Addr{netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("93.184.216.34")}, nil
		}
		return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
	}}
	private := ProviderOptions{AllowPrivate: true}

	cases := map[string]struct {
		cfg      Config
		base     string
		cred     *CredentialConfig
		provider ProviderOptions
		attempt  AttemptOptions
		code     string // empty means delivered
	}{
		"replaces path and query":                {attempt: loopback},
		"needs AllowPrivate":                     {attempt: AttemptOptions{UpstreamURL: target, AllowHTTP: true}, code: "ssrf_blocked"},
		"needs AllowHTTP":                        {attempt: AttemptOptions{UpstreamURL: target, AllowPrivate: true}, code: "ssrf_blocked"},
		"provider allowance is not lent":         {provider: private, attempt: AttemptOptions{UpstreamURL: target, AllowHTTP: true}, code: "ssrf_blocked"},
		"deny_cidrs wins":                        {cfg: Config{DenyCIDRs: []string{"127.0.0.0/8"}}, attempt: loopback, code: "ssrf_blocked"},
		"allowed_hosts still applies":            {cfg: Config{AllowedHosts: []string{"api.test"}}, attempt: loopback, code: "ssrf_blocked"},
		"metadata stays blocked":                 {attempt: AttemptOptions{UpstreamURL: "http://169.254.169.254/latest", AllowPrivate: true, AllowHTTP: true}, code: "ssrf_blocked"},
		"plain HTTP to a public host":            {attempt: AttemptOptions{UpstreamURL: "http://public.test/", AllowPrivate: true, AllowHTTP: true}, code: "ssrf_blocked"},
		"plain HTTP to a partly public host":     {attempt: AttemptOptions{UpstreamURL: "http://mixed.test/", AllowPrivate: true, AllowHTTP: true}, code: "ssrf_blocked"},
		"credential stays on its origin":         {cred: &CredentialConfig{Value: "secret"}, attempt: loopback, code: "credential_origin_mismatch"},
		"provider AllowPrivate on its own URL":   {cfg: Config{AllowHTTP: true}, base: target, provider: private},
		"provider without AllowPrivate":          {cfg: Config{AllowHTTP: true}, base: target, code: "ssrf_blocked"},
		"attempt AllowPrivate on provider's URL": {cfg: Config{AllowHTTP: true}, base: target, attempt: AttemptOptions{AllowPrivate: true}},
		"AllowHTTP needs UpstreamURL":            {base: target, attempt: AttemptOptions{AllowPrivate: true, AllowHTTP: true}, code: "ssrf_blocked"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			got.Store("")
			tc.cfg.Egress = egress.Options{Resolver: resolver}
			if tc.base == "" {
				tc.base = "https://unrouted.test"
			}
			r := newTestRelay(t, tc.cfg)
			mustSetProvider(t, r, "p", tc.base, tc.cred, nil, tc.provider)
			status, body, _ := sendAttempt(t, r, "p", tc.attempt, "{}")
			if tc.code != "" {
				if status != http.StatusForbidden || !strings.Contains(body, tc.code) || got.Load() != "" {
					t.Fatalf("got %d %s, upstream saw %q, want 403 %s", status, body, got.Load(), tc.code)
				}
				return
			}
			if uri, _ := got.Load().(string); status != http.StatusOK || !strings.HasPrefix(uri, "/deployments/a%2Fb/chat") {
				t.Fatalf("got %d %s, upstream saw %q", status, body, uri)
			}
			if tc.attempt.UpstreamURL != "" && got.Load() != "/deployments/a%2Fb/chat?api-version=1" {
				t.Fatalf("upstream saw %q", got.Load())
			}
		})
	}

	r := newTestRelay(t, Config{})
	for _, bad := range []AttemptOptions{{MaxResponseBytes: -1}, {UpstreamURL: "not a url"}} {
		if _, err := r.BeginAttempt("p", bad); !errors.Is(err, ErrInvalidOptions) {
			t.Fatalf("BeginAttempt(%+v) = %v, want ErrInvalidOptions", bad, err)
		}
	}
}

func TestRelayWrapTransport(t *testing.T) {
	var hits atomic.Int32
	var landed atomic.Pointer[http.Header]
	other := newUpstream(t, func(_ http.ResponseWriter, req *http.Request) { landed.Store(&req.Header) })
	upstream := newUpstream(t, func(w http.ResponseWriter, req *http.Request) {
		hits.Add(1)
		_, _ = io.Copy(io.Discard, req.Body)
		w.Header().Set("X-Units", "7")
		if to := req.URL.Query().Get("to"); to != "" {
			http.Redirect(w, req, to, http.StatusSeeOther)
			return
		}
		_, _ = io.WriteString(w, "ok")
	})
	start := func(t *testing.T, path string) *Relay {
		t.Helper()
		r := newTestRelay(t, Config{AllowHTTP: true, AllowPrivate: true, MaxRedirects: 1})
		mustSetProvider(t, r, "p", upstream.URL+path, &CredentialConfig{Value: "secret"}, nil, ProviderOptions{})
		return r
	}

	t.Run("sees the final request, its digest and the reply headers", func(t *testing.T) {
		r := start(t, "")
		var auth, units string
		var digest [sha256.Size]byte
		status, body, err := sendAttempt(t, r, "p", AttemptOptions{WrapTransport: wrapWith(func(next http.RoundTripper, req *http.Request) (*http.Response, error) {
			auth = req.Header.Get("Authorization")
			digest, _ = BodyDigest(req.Context())
			resp, err := next.RoundTrip(req)
			if err == nil {
				units = resp.Header.Get("X-Units")
				if _, again := next.RoundTrip(req); !errors.Is(again, ErrDuplicateDial) {
					t.Errorf("second send = %v, want ErrDuplicateDial", again)
				}
			}
			return resp, err
		})}, "{}")
		if status != http.StatusOK || body != "ok" || err != nil || auth != "Bearer secret" || units != "7" || digest != sha256.Sum256([]byte("{}")) {
			t.Fatalf("got %d %q %v, auth %q, units %q, digest %x", status, body, err, auth, units, digest)
		}
	})

	t.Run("no digest for a body hashed only in part", func(t *testing.T) {
		r := start(t, "")
		known := true
		status, _, _ := sendAttempt(t, r, "p", AttemptOptions{WrapTransport: wrapWith(func(next http.RoundTripper, req *http.Request) (*http.Response, error) {
			_, known = BodyDigest(req.Context())
			return next.RoundTrip(req)
		})}, strings.Repeat("x", maxDedupBodyBytes+1))
		if status != http.StatusOK || known {
			t.Fatalf("status %d, digest reported %v", status, known)
		}
	})

	t.Run("refuses the send and cannot leave the checked target", func(t *testing.T) {
		for name, f := range map[string]func(http.RoundTripper, *http.Request) (*http.Response, error){
			"veto": func(http.RoundTripper, *http.Request) (*http.Response, error) {
				return nil, errors.New("refused")
			},
			"other origin": func(next http.RoundTripper, req *http.Request) (*http.Response, error) {
				req.URL.Host = strings.TrimPrefix(other.URL, "http://")
				return next.RoundTrip(req)
			},
			"fresh context": func(next http.RoundTripper, req *http.Request) (*http.Response, error) {
				return next.RoundTrip(req.WithContext(context.Background()))
			},
		} {
			r, before := start(t, ""), hits.Load()
			landed.Store(nil)
			status, body, _ := sendAttempt(t, r, "p", AttemptOptions{WrapTransport: wrapWith(f)}, "{}")
			want := http.StatusForbidden
			if name == "veto" {
				want = http.StatusBadGateway
			}
			if sent := r.Status().RequestsSent; sent != 0 {
				t.Errorf("%s counted %d requests_sent", name, sent)
			}
			if status != want || hits.Load() != before || landed.Load() != nil {
				t.Errorf("%s = %d %s, want %d and nothing sent", name, status, body, want)
			}
		}
	})

	t.Run("runs once per redirect hop without leaking what it added", func(t *testing.T) {
		r := start(t, "?to="+other.URL)
		var hop int
		var digest [sha256.Size]byte
		status, body, _ := sendAttempt(t, r, "p", AttemptOptions{WrapTransport: wrapWith(func(next http.RoundTripper, req *http.Request) (*http.Response, error) {
			if hop++; hop == 1 {
				req.Header.Set("X-Signature", "for the first origin")
			}
			digest, _ = BodyDigest(req.Context())
			return next.RoundTrip(req)
		})}, "{}")
		h := landed.Load()
		if status != http.StatusOK || hop != 2 || h == nil || digest != sha256.Sum256(nil) {
			t.Fatalf("got %d %s after %d hops, digest %x", status, body, hop, digest)
		}
		if h.Get("X-Signature") != "" || h.Get("Authorization") != "" {
			t.Fatalf("redirect target received %v", *h)
		}
	})

	t.Run("redirect targets stay checked", func(t *testing.T) {
		r := start(t, "?to=http://169.254.169.254/")
		hop := 0
		status, body, _ := sendAttempt(t, r, "p", AttemptOptions{AllowPrivate: true, WrapTransport: wrapWith(func(next http.RoundTripper, req *http.Request) (*http.Response, error) {
			hop++
			return next.RoundTrip(req)
		})}, "{}")
		if status != http.StatusForbidden || !strings.Contains(body, "ssrf_blocked") || hop != 1 {
			t.Fatalf("got %d %s after %d hops, want 403 ssrf_blocked after 1", status, body, hop)
		}
	})
}

func TestRelayProviderPrivateAccessStopsAtItsOrigin(t *testing.T) {
	var landed atomic.Bool
	other := newUpstream(t, func(http.ResponseWriter, *http.Request) { landed.Store(true) })
	upstream := newUpstream(t, func(w http.ResponseWriter, req *http.Request) {
		if to := req.URL.Query().Get("to"); to != "" {
			http.Redirect(w, req, to, http.StatusFound)
		}
	})
	r := newTestRelay(t, Config{AllowHTTP: true, MaxRedirects: 1})
	cases := map[string]struct {
		to      string
		attempt AttemptOptions
		status  int
		landed  bool
	}{
		"same origin":                       {to: "/done", status: http.StatusOK},
		"another loopback port":             {to: other.URL, status: http.StatusForbidden},
		"another private host":              {to: "http://10.0.0.1/", status: http.StatusForbidden},
		"attempt AllowPrivate covers a hop": {to: other.URL, attempt: AttemptOptions{AllowPrivate: true}, status: http.StatusOK, landed: true},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			landed.Store(false)
			mustSetProvider(t, r, "p", upstream.URL+"?to="+tc.to, nil, nil, ProviderOptions{AllowPrivate: true})
			status, body, _ := sendAttempt(t, r, "p", tc.attempt, "{}")
			if status != tc.status || landed.Load() != tc.landed || (status == http.StatusForbidden) != strings.Contains(body, "ssrf_blocked") {
				t.Fatalf("got %d %s, other origin reached %v", status, body, landed.Load())
			}
		})
	}
}

func TestRelayRequireAttempt(t *testing.T) {
	t.Parallel()
	var hits atomic.Int32
	upstream := newUpstream(t, func(http.ResponseWriter, *http.Request) { hits.Add(1) })
	for required, want := range map[bool]int{false: http.StatusOK, true: http.StatusForbidden} {
		r := newTestRelay(t, Config{AllowHTTP: true, AllowPrivate: true, RequireAttempt: required})
		reg := mustSetProvider(t, r, "p", upstream.URL, nil, nil, ProviderOptions{})
		req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, reg.RouteURL, http.NoBody)
		req.Header.Set(HeaderProviderToken, reg.ProviderToken)
		resp, err := (&http.Client{}).Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != want {
			t.Fatalf("RequireAttempt %v: provider token = %d, want %d", required, resp.StatusCode, want)
		}
		if status, body, _ := sendAttempt(t, r, "p", AttemptOptions{}, "{}"); status != http.StatusOK {
			t.Fatalf("RequireAttempt %v: attempt = %d %s", required, status, body)
		}
	}
	if hits.Load() != 3 {
		t.Fatalf("upstream hits = %d, want 3", hits.Load())
	}
}

func wantRefused(t *testing.T, rt http.RoundTripper, req *http.Request, want error) {
	t.Helper()
	resp, err := rt.RoundTrip(req)
	if err == nil {
		_ = resp.Body.Close()
	}
	if !errors.Is(err, want) {
		t.Fatalf("send = %v, want %v", err, want)
	}
}

type closeRecorder struct {
	io.Reader
	closed atomic.Bool
}

func (c *closeRecorder) Close() error { c.closed.Store(true); return nil }

func TestRelayRoundTripper(t *testing.T) {
	var auth atomic.Value
	upstream := newUpstream(t, func(w http.ResponseWriter, req *http.Request) {
		auth.Store(req.Header.Get("Authorization"))
		if b, err := io.ReadAll(req.Body); err == nil {
			_, _ = w.Write(b)
		}
	})
	r := newTestRelay(t, Config{MaxBodyBytes: maxDedupBodyBytes + 8})
	cred := &CredentialConfig{Value: "secret"}
	mustSetProvider(t, r, "p", upstream.URL, cred, nil, ProviderOptions{AllowPrivate: true})
	mustSetProvider(t, r, "elsewhere", "https://elsewhere.test", cred, nil, ProviderOptions{AllowPrivate: true})
	mustSetProvider(t, r, "keyless", "https://elsewhere.test", nil, nil, ProviderOptions{AllowPrivate: true})

	open := AttemptOptions{AllowPrivate: true, AllowHTTP: true}
	big := strings.Repeat("x", maxDedupBodyBytes+4)
	cases := map[string]struct {
		provider string
		opts     AttemptOptions
		body     string
		auth     string
		refused  error
		contains string
	}{
		"no provider":                         {opts: open, body: "{}"},
		"streams a large body":                {opts: open, body: big},
		"provider lends to its own origin":    {provider: "p", opts: AttemptOptions{AllowHTTP: true}, body: "{}", auth: "Bearer secret"},
		"credential stays on its origin":      {provider: "elsewhere", opts: open, body: "{}", refused: errCredentialOrigin},
		"private access stays on its origin":  {provider: "keyless", opts: AttemptOptions{AllowHTTP: true}, body: "{}", refused: egress.ErrBlocked},
		"no private access by default":        {opts: AttemptOptions{AllowHTTP: true}, body: "{}", refused: egress.ErrBlocked},
		"no plain HTTP by default":            {opts: AttemptOptions{AllowPrivate: true}, body: "{}", refused: egress.ErrBlocked},
		"unregistered provider":               {provider: "typo", opts: open, body: "{}", contains: "not registered"},
		"invalid options":                     {opts: AttemptOptions{MaxResponseBytes: -1}, body: "{}", refused: ErrInvalidOptions},
		"digest mismatch":                     {opts: AttemptOptions{AllowPrivate: true, AllowHTTP: true, ExpectedBodySHA256: sha256Hex([]byte("x"))}, body: "{}", contains: "digest mismatch"},
		"request body over the relay's limit": {opts: open, body: big + "xxxxx", contains: "request body too large"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			body := &closeRecorder{Reader: strings.NewReader(tc.body)}
			req, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, upstream.URL+"/v1/classify", body)
			resp, err := r.RoundTripper(tc.provider, tc.opts).RoundTrip(req)
			if tc.refused != nil || tc.contains != "" {
				if err == nil || (tc.refused != nil && !errors.Is(err, tc.refused)) || !strings.Contains(err.Error(), tc.contains) {
					t.Fatalf("err = %v, want %v %q", err, tc.refused, tc.contains)
				}
				if !body.closed.Load() {
					t.Fatal("request body left open")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = resp.Body.Close() }()
			got, err := io.ReadAll(resp.Body)
			if err != nil || string(got) != tc.body || auth.Load() != tc.auth || !body.closed.Load() {
				t.Fatalf("read %d bytes, %v, auth %q, body closed %v", len(got), err, auth.Load(), body.closed.Load())
			}
			if resp.Request != req || req.Header.Get("Authorization") != "" {
				t.Fatal("the reply exposes the provider credential")
			}
		})
	}
	if st := r.Status(); st.DigestMismatches != 1 || st.SSRFBlocked != 4 {
		t.Fatalf("direct sends are missing from status: %+v", st)
	}

	capped := AttemptOptions{AllowPrivate: true, AllowHTTP: true, MaxResponseBytes: 1}
	req, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, upstream.URL, strings.NewReader("{}"))
	wantRefused(t, r.RoundTripper("", capped), req, egress.ErrResponseTooLarge)

	unset := &closeRecorder{Reader: strings.NewReader("{}")}
	wantRefused(t, r.RoundTripper("", open), nil, errNoURL)
	wantRefused(t, r.RoundTripper("", open), &http.Request{Method: http.MethodPost, Body: unset}, errNoURL)
	if !unset.closed.Load() {
		t.Fatal("request body left open")
	}

	_ = r.Close()
	var off *Relay
	for _, closed := range []*Relay{r, off} {
		req, _ = http.NewRequestWithContext(t.Context(), http.MethodGet, upstream.URL, http.NoBody)
		wantRefused(t, closed.RoundTripper("", open), req, ErrClosed)
	}
}
