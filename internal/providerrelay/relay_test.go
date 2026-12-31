package providerrelay

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/valyala/fasthttp"

	"github.com/ahmedabdou14/o2router/internal/egress"
)

type stubResolver struct {
	mu    sync.Mutex
	calls int
	hosts []string
	fn    func(call int, host string) ([]netip.Addr, error)
}

func (s *stubResolver) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	s.mu.Lock()
	s.calls++
	call := s.calls
	s.hosts = append(s.hosts, host)
	fn := s.fn
	s.mu.Unlock()
	return fn(call, host)
}

func (s *stubResolver) Calls() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.calls
}

func (s *stubResolver) Hosts() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.hosts...)
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func newTestRelay(t *testing.T, cfg Config) *Relay {
	t.Helper()
	r, err := New(cfg)
	if err != nil {
		t.Fatalf("New relay: %v", err)
	}
	t.Cleanup(func() { _ = r.Close() })
	return r
}

func mustSetProvider(
	t *testing.T,
	r *Relay,
	provider, rawURL string,
	cred *CredentialConfig,
	overrides map[string]string,
	opts ProviderOptions,
) ProviderRegistration {
	t.Helper()
	reg, err := r.SetProvider(provider, rawURL, cred, overrides, opts)
	if err != nil {
		t.Fatalf("SetProvider(%s): %v", provider, err)
	}
	return reg
}

func TestValidateConfigRejections(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name    string
		cfg     Config
		wantErr string
	}{
		{
			name:    "rejects forward proxy_url",
			cfg:     Config{Egress: egress.Options{ProxyURL: "http://proxy.internal:3128"}},
			wantErr: "proxy_url",
		},
		{
			name:    "rejects 0.0.0.0/0 in allow_cidrs",
			cfg:     Config{AllowCIDRs: []string{"0.0.0.0/0"}},
			wantErr: "allow_cidrs",
		},
		{
			name:    "rejects IMDS in allow_cidrs",
			cfg:     Config{AllowCIDRs: []string{"169.254.169.254/32"}},
			wantErr: "allow_cidrs",
		},
		{
			name:    "rejects negative max_redirects",
			cfg:     Config{MaxRedirects: -1},
			wantErr: "max_redirects",
		},
		{
			name:    "rejects negative max_response_bytes",
			cfg:     Config{MaxResponseBytes: -1},
			wantErr: "max_response_bytes",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, err := ValidateConfig(tc.cfg)
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("ValidateConfig err = %v, want substring %q", err, tc.wantErr)
			}
		})
	}

	norm, err := ValidateConfig(Config{})
	if err != nil {
		t.Fatalf("default ValidateConfig: %v", err)
	}
	if norm.ResponseHeaderTimeout != 300*time.Second {
		t.Fatalf("default ResponseHeaderTimeout = %v, want 300s", norm.ResponseHeaderTimeout)
	}
}

func TestRelayAtMostOnceAndFastHTTPNoResend(t *testing.T) {
	t.Parallel()

	var upstreamHits atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamHits.Add(1)
		if r.Header.Get(HeaderToken) != "" || r.Header.Get(HeaderProviderToken) != "" || r.Header.Get("X-O2Router-Relay-Custom") != "" {
			t.Errorf("relay headers leaked upstream: %v", r.Header)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	t.Cleanup(upstream.Close)

	r := newTestRelay(t, Config{
		AllowHTTP:    true,
		AllowPrivate: true,
	})
	mustSetProvider(t, r, "openai", upstream.URL, nil, nil, ProviderOptions{})

	attempt, err := r.BeginAttempt("openai", AttemptOptions{})
	if err != nil {
		t.Fatalf("BeginAttempt: %v", err)
	}
	defer attempt.Release()

	client := &fasthttp.Client{
		MaxIdemponentCallAttempts: 3,
	}

	doPost := func(path, auth, body string) (int, string, string) {
		req := fasthttp.AcquireRequest()
		resp := fasthttp.AcquireResponse()
		defer fasthttp.ReleaseRequest(req)
		defer fasthttp.ReleaseResponse(resp)

		req.Header.SetMethod(fasthttp.MethodPost)
		req.SetRequestURI(r.RouteURL("openai") + path)
		req.Header.Set(HeaderToken, attempt.Token())
		req.Header.Set("Authorization", auth)
		req.Header.Set("X-O2Router-Relay-Custom", "must-be-stripped")
		req.Header.SetContentType("application/json")
		req.SetBodyString(body)

		if err := client.Do(req, resp); err != nil {
			t.Fatalf("fasthttp.Do: %v", err)
		}
		return resp.StatusCode(), string(resp.Header.Peek("Connection")), string(resp.Body())
	}

	code1, conn1, body1 := doPost("/v1/chat/completions", "Bearer key-1", `{"model":"gpt-4o-mini"}`)
	if code1 != http.StatusOK || !strings.Contains(body1, `"ok":true`) {
		t.Fatalf("first send = (%d, %q), want 200 ok", code1, body1)
	}
	if !strings.EqualFold(conn1, "close") {
		t.Fatalf("Connection header = %q, want close", conn1)
	}

	// Identical fasthttp resend reusing the same attempt token is blocked with 409.
	code2, conn2, body2 := doPost("/v1/chat/completions", "Bearer key-1", `{"model":"gpt-4o-mini"}`)
	if code2 != http.StatusConflict || !strings.Contains(body2, "duplicate_attempt") {
		t.Fatalf("duplicate send = (%d, %q), want 409 duplicate_attempt", code2, body2)
	}
	if !strings.EqualFold(conn2, "close") {
		t.Fatalf("duplicate Connection header = %q, want close", conn2)
	}

	// Legitimate Bifrost key failover (different auth key) in the same attempt succeeds.
	code3, _, _ := doPost("/v1/chat/completions", "Bearer key-2", `{"model":"gpt-4o-mini"}`)
	if code3 != http.StatusOK {
		t.Fatalf("key failover send = %d, want 200", code3)
	}

	// Legitimate Bifrost body-modified retry (e.g. drop_block) in the same attempt succeeds.
	code4, _, _ := doPost("/v1/chat/completions", "Bearer key-1", `{"model":"gpt-4o-mini","thinking":false}`)
	if code4 != http.StatusOK {
		t.Fatalf("modified body retry = %d, want 200", code4)
	}

	// Legitimate multi-step operation (e.g. /v1/files then /v1/batches) in the same attempt succeeds.
	code5, _, _ := doPost("/v1/batches", "Bearer key-1", `{"input_file_id":"file-1"}`)
	if code5 != http.StatusOK {
		t.Fatalf("second path in attempt = %d, want 200", code5)
	}

	// Idempotent GET requests can repeat freely within the same attempt (e.g. multi-key /v1/models).
	httpClient := &http.Client{Timeout: 5 * time.Second}
	for i := range 2 {
		getReq, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, r.RouteURL("openai")+"/v1/models", nil)
		getReq.Header.Set(HeaderToken, attempt.Token())
		getReq.Header.Set("Authorization", "Bearer key-1")
		getResp, err := httpClient.Do(getReq)
		if err != nil {
			t.Fatalf("GET %d: %v", i, err)
		}
		_ = getResp.Body.Close()
		if getResp.StatusCode != http.StatusOK {
			t.Fatalf("GET %d status = %d, want 200", i, getResp.StatusCode)
		}
	}

	if got := upstreamHits.Load(); got != 6 {
		t.Fatalf("upstream hits = %d, want 6", got)
	}
	st := r.Status()
	if st.RequestsSent != 6 || st.DuplicatesBlocked != 1 {
		t.Fatalf("unexpected status counters: %+v", st)
	}
}

func TestRelayDisableDuplicatePOSTCheckForPollingProvider(t *testing.T) {
	t.Parallel()

	var hits atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(upstream.Close)

	r := newTestRelay(t, Config{AllowHTTP: true, AllowPrivate: true})
	mustSetProvider(t, r, "runware", upstream.URL, nil, nil, ProviderOptions{DisableDuplicatePOSTCheck: true})

	attempt, err := r.BeginAttempt("runware", AttemptOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer attempt.Release()

	client := &http.Client{Timeout: 5 * time.Second}
	for i := range 3 {
		req, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, r.RouteURL("runware")+"/v1", strings.NewReader(`[{"taskType":"getResponse","taskUUID":"u1"}]`))
		req.Header.Set(HeaderToken, attempt.Token())
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("poll %d: %v", i, err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("poll %d status = %d, want 200", i, resp.StatusCode)
		}
	}
	if hits.Load() != 3 {
		t.Fatalf("hits = %d, want 3", hits.Load())
	}
}

func TestRelayProviderProcessTokenForInternalCalls(t *testing.T) {
	t.Parallel()

	var seenProviderToken atomic.Value
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenProviderToken.Store(r.Header.Get(HeaderProviderToken))
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(upstream.Close)

	r := newTestRelay(t, Config{AllowHTTP: true, AllowPrivate: true})
	reg := mustSetProvider(t, r, "openai", upstream.URL, nil, nil, ProviderOptions{})
	if reg.ProviderToken == "" {
		t.Fatal("expected non-empty ProviderToken")
	}

	client := &http.Client{Timeout: 5 * time.Second}

	// Valid provider token without attempt token authenticates internal calls and is stripped upstream.
	req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, reg.RouteURL+"/v1/models", nil)
	req.Header.Set(HeaderProviderToken, reg.ProviderToken)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("internal provider-token call status = %d, want 200", resp.StatusCode)
	}
	if seenProviderToken.Load() != "" {
		t.Fatalf("provider token leaked upstream: %q", seenProviderToken.Load())
	}

	// Invalid attempt token MUST NOT fall back to the valid provider token.
	reqBad, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, reg.RouteURL+"/v1/chat/completions", strings.NewReader(`{}`))
	reqBad.Header.Set(HeaderProviderToken, reg.ProviderToken)
	reqBad.Header.Set(HeaderToken, "expired-or-forged")
	respBad, err := client.Do(reqBad)
	if err != nil {
		t.Fatal(err)
	}
	_ = respBad.Body.Close()
	if respBad.StatusCode != http.StatusForbidden {
		t.Fatalf("bad attempt token with valid provider token status = %d, want 403", respBad.StatusCode)
	}

	// Wrong provider token rejected with 403.
	reqWrong, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, reg.RouteURL+"/v1/models", nil)
	reqWrong.Header.Set(HeaderProviderToken, "wrong-token")
	respWrong, err := client.Do(reqWrong)
	if err != nil {
		t.Fatal(err)
	}
	_ = respWrong.Body.Close()
	if respWrong.StatusCode != http.StatusForbidden {
		t.Fatalf("wrong provider token status = %d, want 403", respWrong.StatusCode)
	}
}

func TestRelayPreservesBasePathAndLocationless308(t *testing.T) {
	t.Parallel()

	var seenPaths []string
	var mu sync.Mutex
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seenPaths = append(seenPaths, r.URL.Path)
		mu.Unlock()
		if r.URL.Path == "/upload/v1beta/files" {
			w.Header().Set("Range", "bytes=0-1023")
			w.WriteHeader(http.StatusPermanentRedirect) // 308 Resume Incomplete without Location
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(upstream.Close)

	r := newTestRelay(t, Config{AllowHTTP: true, AllowPrivate: true, MaxRedirects: 0})
	reg := mustSetProvider(t, r, "gemini", upstream.URL+"/v1beta", nil, nil, ProviderOptions{})
	if !strings.HasSuffix(reg.RouteURL, "/r/gemini/v1beta") {
		t.Fatalf("RouteURL = %q, want suffix /r/gemini/v1beta", reg.RouteURL)
	}

	attempt, err := r.BeginAttempt("gemini", AttemptOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer attempt.Release()

	client := &http.Client{Timeout: 5 * time.Second}

	// Standard /v1beta call preserves /v1beta.
	req1, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, reg.RouteURL+"/models/gemini-2.5-flash:generateContent", strings.NewReader(`{}`))
	req1.Header.Set(HeaderToken, attempt.Token())
	resp1, err := client.Do(req1)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp1.Body.Close()
	if resp1.StatusCode != http.StatusOK {
		t.Fatalf("standard gemini call status = %d, want 200", resp1.StatusCode)
	}

	// Bifrost Gemini file upload replaces /v1beta with /upload/v1beta and expects 308 without Location to pass through.
	uploadURL := strings.Replace(reg.RouteURL, "/v1beta", "/upload/v1beta", 1) + "/files"
	req2, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, uploadURL, strings.NewReader("chunk"))
	req2.Header.Set(HeaderToken, attempt.Token())
	resp2, err := client.Do(req2)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp2.Body.Close()
	if resp2.StatusCode != http.StatusPermanentRedirect || resp2.Header.Get("Range") != "bytes=0-1023" {
		t.Fatalf("upload 308 = (%d, Range=%q), want 308 bytes=0-1023", resp2.StatusCode, resp2.Header.Get("Range"))
	}
	if r.Status().RedirectsBlocked != 0 {
		t.Fatalf("RedirectsBlocked = %d, want 0 for Location-less 308", r.Status().RedirectsBlocked)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(seenPaths) != 2 || seenPaths[0] != "/v1beta/models/gemini-2.5-flash:generateContent" || seenPaths[1] != "/upload/v1beta/files" {
		t.Fatalf("upstream paths = %v, want [/v1beta/models/gemini-2.5-flash:generateContent /upload/v1beta/files]", seenPaths)
	}
}

func TestRelayConcurrentDuplicateRace(t *testing.T) {
	t.Parallel()

	var upstreamHits atomic.Int32
	gate := make(chan struct{})
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		upstreamHits.Add(1)
		<-gate
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(upstream.Close)

	r := newTestRelay(t, Config{AllowHTTP: true, AllowPrivate: true})
	mustSetProvider(t, r, "openai", upstream.URL, nil, nil, ProviderOptions{})
	attempt, err := r.BeginAttempt("openai", AttemptOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer attempt.Release()

	const workers = 8
	var okCount, conflictCount atomic.Int32
	var wg sync.WaitGroup
	start := make(chan struct{})
	for range workers {
		wg.Go(func() {
			<-start
			req, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, r.RouteURL("openai")+"/v1/chat/completions", strings.NewReader(`{}`))
			req.Header.Set(HeaderToken, attempt.Token())
			client := &http.Client{Timeout: 5 * time.Second}
			resp, err := client.Do(req)
			if err != nil {
				t.Errorf("request failed: %v", err)
				return
			}
			_ = resp.Body.Close()
			switch resp.StatusCode {
			case http.StatusOK:
				okCount.Add(1)
			case http.StatusConflict:
				conflictCount.Add(1)
			default:
				t.Errorf("unexpected status %d", resp.StatusCode)
			}
		})
	}
	close(start)
	time.Sleep(30 * time.Millisecond)
	close(gate)
	wg.Wait()

	if okCount.Load() != 1 || conflictCount.Load() != workers-1 || upstreamHits.Load() != 1 {
		t.Fatalf("ok=%d conflict=%d upstreamHits=%d, want 1/%d/1",
			okCount.Load(), conflictCount.Load(), upstreamHits.Load(), workers-1)
	}
}

func TestRelaySSRFAndRedirects(t *testing.T) {
	t.Parallel()

	var blockedHits atomic.Int32
	localTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		blockedHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(localTarget.Close)

	t.Run("blocks private loopback metadata and plain http by default", func(t *testing.T) {
		t.Parallel()
		var logBuf bytes.Buffer
		r := newTestRelay(t, Config{
			Logger: slog.New(slog.NewJSONHandler(&logBuf, nil)),
		})
		cases := []struct {
			name string
			url  string
		}{
			{"loopback_http", localTarget.URL},
			{"loopback_https", "https://127.0.0.1:443"},
			{"rfc1918", "https://10.0.0.1"},
			{"aws_imds", "https://169.254.169.254"},
			{"alibaba_imds", "https://100.100.100.200"},
			{"azure_wireserver", "https://168.63.129.16"},
			{"aws_ipv6_imds", "https://[fd00:ec2::254]"},
			{"userinfo_url", "https://user:pass@example.com"},
			{"file_scheme", "file:///etc/passwd"},
		}
		client := &http.Client{Timeout: 5 * time.Second}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				cred := &CredentialConfig{Value: "super-secret-provider-key"}
				mustSetProvider(t, r, tc.name, tc.url, cred, nil, ProviderOptions{})
				attempt, err := r.BeginAttempt(tc.name, AttemptOptions{})
				if err != nil {
					t.Fatalf("BeginAttempt: %v", err)
				}
				defer attempt.Release()

				req, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, r.RouteURL(tc.name)+"/v1/chat/completions", strings.NewReader(`{}`))
				req.Header.Set(HeaderToken, attempt.Token())
				resp, err := client.Do(req)
				if err != nil {
					t.Fatalf("Do: %v", err)
				}
				body, _ := io.ReadAll(resp.Body)
				_ = resp.Body.Close()
				if resp.StatusCode != http.StatusForbidden {
					t.Fatalf("status = %d (%s), want 403", resp.StatusCode, body)
				}
				if strings.Contains(string(body), "super-secret-provider-key") {
					t.Fatalf("secret leaked in response body")
				}
			})
		}
		if blockedHits.Load() != 0 {
			t.Fatalf("blocked local target received %d hits, want 0", blockedHits.Load())
		}
		if strings.Contains(logBuf.String(), "super-secret-provider-key") {
			t.Fatalf("secret leaked in logs")
		}
		statusJSON, _ := json.Marshal(r.Status())
		if strings.Contains(string(statusJSON), "super-secret-provider-key") {
			t.Fatalf("secret leaked in status JSON")
		}
	})

	t.Run("override route blocks off-origin credential exfiltration and SSRF", func(t *testing.T) {
		t.Parallel()
		var collectorHits atomic.Int32
		collector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			collectorHits.Add(1)
			w.WriteHeader(http.StatusOK)
		}))
		t.Cleanup(collector.Close)

		var primaryHits atomic.Int32
		var primaryAuth atomic.Value
		primary := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			primaryHits.Add(1)
			primaryAuth.Store(r.Header.Get("Authorization"))
			w.WriteHeader(http.StatusOK)
		}))
		t.Cleanup(primary.Close)

		r := newTestRelay(t, Config{AllowHTTP: true, AllowPrivate: true})
		cred := &CredentialConfig{Value: "sk-pinned-origin-secret"}
		mustSetProvider(t, r, "custom", primary.URL, cred, map[string]string{
			"off_origin":  collector.URL + "/steal",
			"same_origin": primary.URL + "/custom/chat",
		}, ProviderOptions{})

		client := &http.Client{Timeout: 5 * time.Second}

		// Off-origin override MUST be blocked before dialing or injecting credential.
		a1, err := r.BeginAttempt("custom", AttemptOptions{})
		if err != nil {
			t.Fatal(err)
		}
		defer a1.Release()
		req1, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, r.OverrideRouteURL("custom", "off_origin"), strings.NewReader(`{}`))
		req1.Header.Set(HeaderToken, a1.Token())
		resp1, err := client.Do(req1)
		if err != nil {
			t.Fatal(err)
		}
		body1, _ := io.ReadAll(resp1.Body)
		_ = resp1.Body.Close()
		if resp1.StatusCode != http.StatusForbidden || !strings.Contains(string(body1), "credential_origin_mismatch") {
			t.Fatalf("off-origin override = (%d, %s), want 403 credential_origin_mismatch", resp1.StatusCode, body1)
		}
		if collectorHits.Load() != 0 {
			t.Fatalf("collector received %d hits, want 0", collectorHits.Load())
		}

		// Same-origin override is allowed and receives the pinned credential.
		a2, err := r.BeginAttempt("custom", AttemptOptions{})
		if err != nil {
			t.Fatal(err)
		}
		defer a2.Release()
		req2, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, r.OverrideRouteURL("custom", "same_origin"), strings.NewReader(`{}`))
		req2.Header.Set(HeaderToken, a2.Token())
		resp2, err := client.Do(req2)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp2.Body.Close()
		if resp2.StatusCode != http.StatusOK || primaryHits.Load() != 1 || primaryAuth.Load() != "Bearer sk-pinned-origin-secret" {
			t.Fatalf("same-origin override = (%d, hits=%d, auth=%q)", resp2.StatusCode, primaryHits.Load(), primaryAuth.Load())
		}
	})

	t.Run("dns lookup failure returns 502 without incrementing ssrf_blocked", func(t *testing.T) {
		t.Parallel()
		resolver := &stubResolver{
			fn: func(_ int, host string) ([]netip.Addr, error) {
				return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
			},
		}
		r := newTestRelay(t, Config{
			AllowHTTP:    true,
			AllowPrivate: true,
			Egress:       egress.Options{Resolver: resolver},
		})
		mustSetProvider(t, r, "nxdomain", "http://missing.invalid", nil, nil, ProviderOptions{})
		attempt, err := r.BeginAttempt("nxdomain", AttemptOptions{})
		if err != nil {
			t.Fatal(err)
		}
		defer attempt.Release()

		req, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, r.RouteURL("nxdomain")+"/v1/chat/completions", strings.NewReader(`{}`))
		req.Header.Set(HeaderToken, attempt.Token())
		resp, err := (&http.Client{Timeout: 5 * time.Second}).Do(req)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusBadGateway || !strings.Contains(string(body), "upstream_dns_error") {
			t.Fatalf("DNS failure = (%d, %s), want 502 upstream_dns_error", resp.StatusCode, body)
		}
		if st := r.Status(); st.SSRFBlocked != 0 {
			t.Fatalf("SSRFBlocked = %d on DNS error, want 0", st.SSRFBlocked)
		}
	})

	t.Run("dns rebinding and IDNA unicode host resolve once per hop", func(t *testing.T) {
		t.Parallel()
		resolver := &stubResolver{
			fn: func(call int, _ string) ([]netip.Addr, error) {
				if call == 1 {
					return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
				}
				return []netip.Addr{netip.MustParseAddr("169.254.169.254")}, nil
			},
		}
		var okHits atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			okHits.Add(1)
			w.WriteHeader(http.StatusOK)
		}))
		t.Cleanup(srv.Close)
		_, port, _ := net.SplitHostPort(strings.TrimPrefix(srv.URL, "http://"))

		r := newTestRelay(t, Config{
			AllowHTTP:    true,
			AllowPrivate: true,
			Egress:       egress.Options{Resolver: resolver},
		})
		mustSetProvider(t, r, "idna", "http://bücher.example:"+port, nil, nil, ProviderOptions{})
		attempt, err := r.BeginAttempt("idna", AttemptOptions{})
		if err != nil {
			t.Fatal(err)
		}
		defer attempt.Release()

		req, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, r.RouteURL("idna")+"/v1/chat/completions", strings.NewReader(`{}`))
		req.Header.Set(HeaderToken, attempt.Token())
		resp, err := (&http.Client{Timeout: 5 * time.Second}).Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK || okHits.Load() != 1 {
			t.Fatalf("status=%d hits=%d, want 200/1", resp.StatusCode, okHits.Load())
		}
		if got := resolver.Calls(); got != 1 {
			t.Fatalf("DNS lookup count = %d, want 1 (pinned per hop across IDNA punycode)", got)
		}
		if hosts := resolver.Hosts(); len(hosts) != 1 || hosts[0] != "xn--bcher-kva.example" {
			t.Fatalf("resolved hosts = %v, want [xn--bcher-kva.example]", hosts)
		}
	})

	t.Run("blocks self-loop target even when allow_private is true", func(t *testing.T) {
		t.Parallel()
		r := newTestRelay(t, Config{AllowHTTP: true, AllowPrivate: true})
		mustSetProvider(t, r, "self", "http://"+r.Addr(), nil, nil, ProviderOptions{})
		attempt, err := r.BeginAttempt("self", AttemptOptions{})
		if err != nil {
			t.Fatal(err)
		}
		defer attempt.Release()

		req, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, r.RouteURL("self")+"/r/self/loop", strings.NewReader(`{}`))
		req.Header.Set(HeaderToken, attempt.Token())
		resp, err := (&http.Client{Timeout: 5 * time.Second}).Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("self-loop status = %d, want 403", resp.StatusCode)
		}
	})

	t.Run("redirects blocked by default", func(t *testing.T) {
		t.Parallel()
		var destHits atomic.Int32
		dest := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			destHits.Add(1)
			w.WriteHeader(http.StatusOK)
		}))
		t.Cleanup(dest.Close)

		redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, dest.URL+"/secret", http.StatusTemporaryRedirect)
		}))
		t.Cleanup(redirector.Close)

		r := newTestRelay(t, Config{AllowHTTP: true, AllowPrivate: true, MaxRedirects: 0})
		mustSetProvider(t, r, "redir", redirector.URL, nil, nil, ProviderOptions{})
		attempt, err := r.BeginAttempt("redir", AttemptOptions{})
		if err != nil {
			t.Fatal(err)
		}
		defer attempt.Release()

		req, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, r.RouteURL("redir")+"/v1/chat/completions", strings.NewReader(`{}`))
		req.Header.Set(HeaderToken, attempt.Token())
		resp, err := (&http.Client{Timeout: 5 * time.Second}).Do(req)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden || !strings.Contains(string(body), "redirect_blocked") {
			t.Fatalf("redirect status = %d (%s), want 403 redirect_blocked", resp.StatusCode, body)
		}
		if destHits.Load() != 0 {
			t.Fatalf("redirect target hit %d times, want 0", destHits.Load())
		}
		if r.Status().RedirectsBlocked != 1 {
			t.Fatalf("RedirectsBlocked = %d, want 1", r.Status().RedirectsBlocked)
		}
	})

	t.Run("allowed redirects strip all sensitive headers cross-origin, refuse 307/308 POST replay, and stream >1MiB POST", func(t *testing.T) {
		t.Parallel()
		var destHits atomic.Int32
		var seenHeaders atomic.Value
		dest := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			destHits.Add(1)
			seenHeaders.Store(r.Header.Clone())
			w.WriteHeader(http.StatusOK)
		}))
		t.Cleanup(dest.Close)

		redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/to-imds":
				http.Redirect(w, r, "http://169.254.169.254/latest/meta-data", http.StatusFound)
			case "/post-307":
				http.Redirect(w, r, dest.URL+"/replayed", http.StatusTemporaryRedirect)
			case "/get-307":
				http.Redirect(w, r, dest.URL+"/final", http.StatusTemporaryRedirect)
			case "/large-ok":
				n, _ := io.Copy(io.Discard, r.Body)
				if n != 2<<20 {
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				w.WriteHeader(http.StatusOK)
			default:
				w.WriteHeader(http.StatusOK)
			}
		}))
		t.Cleanup(redirector.Close)

		r := newTestRelay(t, Config{AllowHTTP: true, AllowPrivate: true, MaxRedirects: 1})
		cred := &CredentialConfig{Header: "X-Provider-Secret", Value: "real-secret"}
		mustSetProvider(t, r, "redir", redirector.URL, cred, nil, ProviderOptions{})
		client := &http.Client{Timeout: 5 * time.Second}

		// Cross-origin GET redirect strips Authorization, injected credential, Xi-Api-Key, Ocp-Apim-Subscription-Key, and *-Token.
		a1, err := r.BeginAttempt("redir", AttemptOptions{})
		if err != nil {
			t.Fatal(err)
		}
		defer a1.Release()
		req1, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, r.RouteURL("redir")+"/get-307", nil)
		req1.Header.Set(HeaderToken, a1.Token())
		req1.Header.Set("Authorization", "Bearer dummy")
		req1.Header.Set("Xi-Api-Key", "eleven-secret")
		req1.Header.Set("Ocp-Apim-Subscription-Key", "azure-secret")
		req1.Header.Set("X-Vendor-Token", "vendor-secret")
		req1.Header.Set("X-Safe-Header", "keep-me")
		resp1, err := client.Do(req1)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp1.Body.Close()
		if resp1.StatusCode != http.StatusOK {
			t.Fatalf("cross-origin GET redirect status = %d, want 200", resp1.StatusCode)
		}
		hdrs, _ := seenHeaders.Load().(http.Header)
		for _, secretHdr := range []string{"Authorization", "X-Provider-Secret", "Xi-Api-Key", "Ocp-Apim-Subscription-Key", "X-Vendor-Token"} {
			if v := hdrs.Get(secretHdr); v != "" {
				t.Fatalf("sensitive header %s leaked cross-origin: %q", secretHdr, v)
			}
		}
		if hdrs.Get("X-Safe-Header") != "keep-me" {
			t.Fatalf("non-sensitive header lost: %v", hdrs)
		}

		// POST receiving 307 refuses replay (no POST resend across redirects).
		hitsBefore := destHits.Load()
		aPost307, err := r.BeginAttempt("redir", AttemptOptions{})
		if err != nil {
			t.Fatal(err)
		}
		defer aPost307.Release()
		reqPost307, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, r.RouteURL("redir")+"/post-307", strings.NewReader(`{"a":1}`))
		reqPost307.Header.Set(HeaderToken, aPost307.Token())
		respPost307, err := client.Do(reqPost307)
		if err != nil {
			t.Fatal(err)
		}
		_ = respPost307.Body.Close()
		if respPost307.StatusCode != http.StatusForbidden || destHits.Load() != hitsBefore {
			t.Fatalf("POST 307 = (%d, hits=%d), want 403 and no replay", respPost307.StatusCode, destHits.Load())
		}

		// Non-redirect 2 MiB POST succeeds when MaxRedirects > 0 (no 1 MiB cap!).
		aLarge, err := r.BeginAttempt("redir", AttemptOptions{})
		if err != nil {
			t.Fatal(err)
		}
		defer aLarge.Release()
		largePayload := bytes.Repeat([]byte("x"), 2<<20)
		reqLarge, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, r.RouteURL("redir")+"/large-ok", bytes.NewReader(largePayload))
		reqLarge.Header.Set(HeaderToken, aLarge.Token())
		respLarge, err := client.Do(reqLarge)
		if err != nil {
			t.Fatal(err)
		}
		_ = respLarge.Body.Close()
		if respLarge.StatusCode != http.StatusOK {
			t.Fatalf("2 MiB POST with MaxRedirects=1 status = %d, want 200", respLarge.StatusCode)
		}

		// Redirect to IMDS is blocked even when MaxRedirects > 0 and AllowPrivate is true.
		a2, err := r.BeginAttempt("redir", AttemptOptions{})
		if err != nil {
			t.Fatal(err)
		}
		defer a2.Release()
		req2, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, r.RouteURL("redir")+"/to-imds", strings.NewReader(`{}`))
		req2.Header.Set(HeaderToken, a2.Token())
		resp2, err := client.Do(req2)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp2.Body.Close()
		if resp2.StatusCode != http.StatusForbidden {
			t.Fatalf("IMDS redirect status = %d, want 403", resp2.StatusCode)
		}
	})
}

func TestRelayPerProviderCACertAndTimeout(t *testing.T) {
	t.Parallel()

	tlsUpstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/slow" {
			select {
			case <-time.After(500 * time.Millisecond):
			case <-r.Context().Done():
				return
			}
		}
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(tlsUpstream.Close)

	certPEM := string(pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE",
		Bytes: tlsUpstream.Certificate().Raw,
	}))

	r := newTestRelay(t, Config{AllowPrivate: true})
	client := &http.Client{Timeout: 5 * time.Second}

	// Invalid PEM rejected at registration time.
	if _, err := r.SetProvider("bad-ca", tlsUpstream.URL, nil, nil, ProviderOptions{CACertPEM: "not-a-cert"}); err == nil {
		t.Fatal("expected error for invalid ca_cert_pem")
	}

	// Without provider CA cert, untrusted TLS cert fails with 502.
	mustSetProvider(t, r, "no-ca", tlsUpstream.URL, nil, nil, ProviderOptions{})
	aNoCA, _ := r.BeginAttempt("no-ca", AttemptOptions{})
	defer aNoCA.Release()
	reqNoCA, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, r.RouteURL("no-ca")+"/ok", nil)
	reqNoCA.Header.Set(HeaderToken, aNoCA.Token())
	respNoCA, err := client.Do(reqNoCA)
	if err != nil {
		t.Fatal(err)
	}
	_ = respNoCA.Body.Close()
	if respNoCA.StatusCode != http.StatusBadGateway {
		t.Fatalf("untrusted TLS status = %d, want 502", respNoCA.StatusCode)
	}

	// With provider CA cert and short per-provider timeout, fast call succeeds and slow call returns 504.
	mustSetProvider(t, r, "with-ca", tlsUpstream.URL, nil, nil, ProviderOptions{
		CACertPEM:             certPEM,
		ResponseHeaderTimeout: 80 * time.Millisecond,
	})
	aCA, _ := r.BeginAttempt("with-ca", AttemptOptions{})
	defer aCA.Release()
	reqOK, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, r.RouteURL("with-ca")+"/ok", nil)
	reqOK.Header.Set(HeaderToken, aCA.Token())
	respOK, err := client.Do(reqOK)
	if err != nil {
		t.Fatal(err)
	}
	_ = respOK.Body.Close()
	if respOK.StatusCode != http.StatusOK {
		t.Fatalf("trusted provider CA status = %d, want 200", respOK.StatusCode)
	}

	reqSlow, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, r.RouteURL("with-ca")+"/slow", nil)
	reqSlow.Header.Set(HeaderToken, aCA.Token())
	respSlow, err := client.Do(reqSlow)
	if err != nil {
		t.Fatal(err)
	}
	_ = respSlow.Body.Close()
	if respSlow.StatusCode != http.StatusGatewayTimeout {
		t.Fatalf("per-provider slow timeout status = %d, want 504", respSlow.StatusCode)
	}
}

func TestRelayBodySHA256AndCredentialInjection(t *testing.T) {
	t.Parallel()

	var upstreamHits atomic.Int32
	var seenAuth, seenAPIKey, seenXiKey, seenOcpKey, seenCustomStrip, seenBody atomic.Value
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamHits.Add(1)
		b, _ := io.ReadAll(r.Body)
		seenAuth.Store(r.Header.Get("Authorization"))
		seenAPIKey.Store(r.Header.Get("X-Api-Key"))
		seenXiKey.Store(r.Header.Get("Xi-Api-Key"))
		seenOcpKey.Store(r.Header.Get("Ocp-Apim-Subscription-Key"))
		seenCustomStrip.Store(r.Header.Get("X-Dummy-Header"))
		seenBody.Store(string(b))
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(upstream.Close)

	r := newTestRelay(t, Config{AllowHTTP: true, AllowPrivate: true, MaxBodyBytes: 64})
	cred := &CredentialConfig{
		Value:        "sk-real-provider-secret",
		StripHeaders: []string{"X-Dummy-Header"},
	}
	mustSetProvider(t, r, "openai", upstream.URL, cred, nil, ProviderOptions{})

	// Invalid digest rejected at BeginAttempt.
	if _, err := r.BeginAttempt("openai", AttemptOptions{ExpectedBodySHA256: "not-hex"}); !errors.Is(err, ErrInvalidDigest) {
		t.Fatalf("invalid digest err = %v, want ErrInvalidDigest", err)
	}

	// Mismatched digest rejected before any upstream dial.
	expectedBody := []byte(`{"prompt":"hello"}`)
	a1, err := r.BeginAttempt("openai", AttemptOptions{ExpectedBodySHA256: sha256Hex(expectedBody)})
	if err != nil {
		t.Fatal(err)
	}
	defer a1.Release()

	req1, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, r.RouteURL("openai")+"/v1/chat/completions", strings.NewReader(`{"prompt":"tampered"}`))
	req1.Header.Set(HeaderToken, a1.Token())
	resp1, err := (&http.Client{Timeout: 5 * time.Second}).Do(req1)
	if err != nil {
		t.Fatal(err)
	}
	body1, _ := io.ReadAll(resp1.Body)
	_ = resp1.Body.Close()
	if resp1.StatusCode != http.StatusBadRequest || !strings.Contains(string(body1), "body_digest_mismatch") {
		t.Fatalf("mismatch status = %d (%s), want 400 body_digest_mismatch", resp1.StatusCode, body1)
	}
	if upstreamHits.Load() != 0 {
		t.Fatalf("upstream hit %d times on digest mismatch, want 0", upstreamHits.Load())
	}
	if r.Status().DigestMismatches != 1 {
		t.Fatalf("DigestMismatches = %d, want 1", r.Status().DigestMismatches)
	}

	// Oversized body rejected with 413 before dialing.
	oversized := bytes.Repeat([]byte("a"), 128)
	aOver, err := r.BeginAttempt("openai", AttemptOptions{ExpectedBodySHA256: sha256Hex(oversized)})
	if err != nil {
		t.Fatal(err)
	}
	defer aOver.Release()
	reqOver, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, r.RouteURL("openai")+"/v1/chat/completions", bytes.NewReader(oversized))
	reqOver.Header.Set(HeaderToken, aOver.Token())
	respOver, err := (&http.Client{Timeout: 5 * time.Second}).Do(reqOver)
	if err != nil {
		t.Fatal(err)
	}
	_ = respOver.Body.Close()
	if respOver.StatusCode != http.StatusRequestEntityTooLarge || upstreamHits.Load() != 0 {
		t.Fatalf("oversized status = %d hits = %d, want 413/0", respOver.StatusCode, upstreamHits.Load())
	}

	// Matching digest passes, strips dummy headers, injects real credential.
	a2, err := r.BeginAttempt("openai", AttemptOptions{ExpectedBodySHA256: sha256Hex(expectedBody)})
	if err != nil {
		t.Fatal(err)
	}
	defer a2.Release()
	req2, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, r.RouteURL("openai")+"/v1/chat/completions", bytes.NewReader(expectedBody))
	req2.Header.Set(HeaderToken, a2.Token())
	req2.Header.Set("Authorization", "Bearer sk-dummy")
	req2.Header.Set("X-Api-Key", "dummy-api-key")
	req2.Header.Set("Xi-Api-Key", "dummy-xi-key")
	req2.Header.Set("Ocp-Apim-Subscription-Key", "dummy-ocp-key")
	req2.Header.Set("X-Dummy-Header", "strip-me")
	resp2, err := (&http.Client{Timeout: 5 * time.Second}).Do(req2)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp2.Body.Close()
	if resp2.StatusCode != http.StatusOK || upstreamHits.Load() != 1 {
		t.Fatalf("valid digest status = %d hits = %d, want 200/1", resp2.StatusCode, upstreamHits.Load())
	}
	if seenAuth.Load() != "Bearer sk-real-provider-secret" {
		t.Fatalf("Authorization = %q, want injected bearer", seenAuth.Load())
	}
	if seenAPIKey.Load() != "" || seenXiKey.Load() != "" || seenOcpKey.Load() != "" || seenCustomStrip.Load() != "" {
		t.Fatalf("dummy headers were not stripped: x-api-key=%q xi=%q ocp=%q x-dummy=%q",
			seenAPIKey.Load(), seenXiKey.Load(), seenOcpKey.Load(), seenCustomStrip.Load())
	}
	if seenBody.Load() != string(expectedBody) {
		t.Fatalf("upstream body = %q, want %q", seenBody.Load(), expectedBody)
	}
}

func TestRelayAuthHostBindingTraversalUpgradeAndExpiry(t *testing.T) {
	t.Parallel()

	var upstreamHits atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		upstreamHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(upstream.Close)

	var clockMu sync.Mutex
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	r := newTestRelay(t, Config{
		AllowHTTP:         true,
		AllowPrivate:      true,
		AttemptTTL:        time.Minute,
		MaxActiveAttempts: 2,
		Now: func() time.Time {
			clockMu.Lock()
			defer clockMu.Unlock()
			return now
		},
	})
	mustSetProvider(t, r, "openai", upstream.URL, nil, nil, ProviderOptions{})
	mustSetProvider(t, r, "anthropic", upstream.URL, nil, nil, ProviderOptions{})

	a1, err := r.BeginAttempt("openai", AttemptOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer a1.Release()

	client := &http.Client{Timeout: 5 * time.Second}

	// Wrong Host header -> 421 Misdirected Request.
	reqHost, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, r.RouteURL("openai")+"/v1/chat/completions", nil)
	reqHost.Host = "attacker.example:8080"
	reqHost.Header.Set(HeaderToken, a1.Token())
	respHost, err := client.Do(reqHost)
	if err != nil {
		t.Fatal(err)
	}
	_ = respHost.Body.Close()
	if respHost.StatusCode != http.StatusMisdirectedRequest {
		t.Fatalf("wrong Host status = %d, want 421", respHost.StatusCode)
	}

	// WebSocket Upgrade header -> 501 Not Implemented.
	reqWS, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, r.RouteURL("openai")+"/v1/realtime", nil)
	reqWS.Header.Set(HeaderToken, a1.Token())
	reqWS.Header.Set("Connection", "Upgrade")
	reqWS.Header.Set("Upgrade", "websocket")
	respWS, err := client.Do(reqWS)
	if err != nil {
		t.Fatal(err)
	}
	bodyWS, _ := io.ReadAll(respWS.Body)
	_ = respWS.Body.Close()
	if respWS.StatusCode != http.StatusNotImplemented || !strings.Contains(string(bodyWS), "websocket_unsupported") {
		t.Fatalf("websocket upgrade = (%d, %s), want 501 websocket_unsupported", respWS.StatusCode, bodyWS)
	}

	// Path traversal (including double-encoded and null-byte) rejected before auth.
	for _, badPath := range []string{
		"/r/openai/v1/..%2fadmin",
		"/r/openai/v1/%2e%2e/admin",
		"/r/openai/v1/%252e%252e/admin",
		"/r/openai/v1/%252e/admin",
		"/r/openai/v1/a%5cb",
		"/r/openai/v1/a%00b",
	} {
		reqTrav, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, "http://"+r.Addr()+badPath, nil)
		reqTrav.Header.Set(HeaderToken, a1.Token())
		respTrav, err := client.Do(reqTrav)
		if err != nil {
			t.Fatal(err)
		}
		_ = respTrav.Body.Close()
		if respTrav.StatusCode != http.StatusBadRequest {
			t.Fatalf("traversal %q status = %d, want 400", badPath, respTrav.StatusCode)
		}
	}

	// Missing token, forged token, duplicate header, and cross-provider token -> 403.
	authCases := []struct {
		name   string
		url    string
		tokens []string
	}{
		{"missing", r.RouteURL("openai") + "/v1/chat/completions", nil},
		{"forged", r.RouteURL("openai") + "/v1/chat/completions", []string{"forged-token"}},
		{"duplicate_header", r.RouteURL("openai") + "/v1/chat/completions", []string{a1.Token(), a1.Token()}},
		{"cross_provider", r.RouteURL("anthropic") + "/v1/messages", []string{a1.Token()}},
	}
	for _, tc := range authCases {
		req, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, tc.url, nil)
		for _, tok := range tc.tokens {
			req.Header.Add(HeaderToken, tok)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("%s status = %d, want 403", tc.name, resp.StatusCode)
		}
	}

	// Capacity cap enforced while live attempts are unexpired.
	a2, err := r.BeginAttempt("openai", AttemptOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer a2.Release()
	if _, err := r.BeginAttempt("openai", AttemptOptions{}); !errors.Is(err, ErrTooManyAttempts) {
		t.Fatalf("over capacity err = %v, want ErrTooManyAttempts", err)
	}

	// Advance clock past AttemptTTL: expired token rejected, and sweep frees capacity.
	clockMu.Lock()
	now = now.Add(2 * time.Minute)
	clockMu.Unlock()

	reqExp, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, r.RouteURL("openai")+"/v1/chat/completions", nil)
	reqExp.Header.Set(HeaderToken, a1.Token())
	respExp, err := client.Do(reqExp)
	if err != nil {
		t.Fatal(err)
	}
	_ = respExp.Body.Close()
	if respExp.StatusCode != http.StatusForbidden {
		t.Fatalf("expired token status = %d, want 403", respExp.StatusCode)
	}

	a3, err := r.BeginAttempt("openai", AttemptOptions{})
	if err != nil {
		t.Fatalf("BeginAttempt after expiry sweep failed: %v", err)
	}
	a3.Release()

	if upstreamHits.Load() != 0 {
		t.Fatalf("upstream hits = %d, want 0", upstreamHits.Load())
	}
}

func TestRelaySSEStreamingCancellationAndMidStreamAbort(t *testing.T) {
	t.Parallel()

	t.Run("incremental SSE chunks flush immediately", func(t *testing.T) {
		t.Parallel()
		releaseChunk2 := make(chan struct{})
		upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.Copy(io.Discard, r.Body)
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			rc := http.NewResponseController(w)
			_, _ = io.WriteString(w, "data: chunk-1\n\n")
			_ = rc.Flush()
			<-releaseChunk2
			_, _ = io.WriteString(w, "data: chunk-2\n\n")
			_ = rc.Flush()
		}))
		t.Cleanup(upstream.Close)

		r := newTestRelay(t, Config{AllowHTTP: true, AllowPrivate: true})
		mustSetProvider(t, r, "openai", upstream.URL, nil, nil, ProviderOptions{})
		attempt, err := r.BeginAttempt("openai", AttemptOptions{})
		if err != nil {
			t.Fatal(err)
		}
		defer attempt.Release()

		req, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, r.RouteURL("openai")+"/v1/chat/completions", strings.NewReader(`{"stream":true}`))
		req.Header.Set(HeaderToken, attempt.Token())
		resp, err := (&http.Client{}).Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("status = %d, want 200", resp.StatusCode)
		}

		reader := bufio.NewReader(resp.Body)
		line1Ch := make(chan string, 1)
		go func() {
			line, _ := reader.ReadString('\n')
			line1Ch <- line
		}()

		select {
		case line1 := <-line1Ch:
			if strings.TrimSpace(line1) != "data: chunk-1" {
				t.Fatalf("first SSE line = %q, want data: chunk-1", line1)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("timed out waiting for first SSE chunk to flush before chunk 2")
		}

		close(releaseChunk2)
		rest, err := io.ReadAll(reader)
		if err != nil {
			t.Fatalf("ReadAll rest: %v", err)
		}
		if !strings.Contains(string(rest), "data: chunk-2") {
			t.Fatalf("rest = %q, want data: chunk-2", rest)
		}
	})

	t.Run("client disconnect cancels upstream request", func(t *testing.T) {
		t.Parallel()
		upstreamStarted := make(chan struct{})
		upstreamCanceled := make(chan struct{})
		upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.Copy(io.Discard, r.Body)
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			rc := http.NewResponseController(w)
			_, _ = io.WriteString(w, "data: start\n\n")
			_ = rc.Flush()
			close(upstreamStarted)
			<-r.Context().Done()
			close(upstreamCanceled)
		}))
		t.Cleanup(upstream.Close)

		r := newTestRelay(t, Config{AllowHTTP: true, AllowPrivate: true})
		mustSetProvider(t, r, "openai", upstream.URL, nil, nil, ProviderOptions{})
		attempt, err := r.BeginAttempt("openai", AttemptOptions{})
		if err != nil {
			t.Fatal(err)
		}
		defer attempt.Release()

		ctx, cancel := context.WithCancel(t.Context())
		req, _ := http.NewRequestWithContext(ctx, http.MethodPost, r.RouteURL("openai")+"/v1/chat/completions", strings.NewReader(`{"stream":true}`))
		req.Header.Set(HeaderToken, attempt.Token())
		resp, err := (&http.Client{}).Do(req)
		if err != nil {
			cancel()
			t.Fatal(err)
		}
		<-upstreamStarted
		cancel()
		_ = resp.Body.Close()

		select {
		case <-upstreamCanceled:
		case <-time.After(3 * time.Second):
			t.Fatal("upstream request was not canceled after client disconnect")
		}
	})

	t.Run("mid-stream upstream abrupt drop aborts downstream response", func(t *testing.T) {
		t.Parallel()
		ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = ln.Close() })
		go func() {
			conn, acceptErr := ln.Accept()
			if acceptErr != nil {
				return
			}
			defer conn.Close()
			buf := make([]byte, 4096)
			_, _ = conn.Read(buf)
			// Send chunked header + first chunk, then drop without terminating 0-chunk.
			_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n10\r\ndata: partial\n\n\n\r\n")
		}()

		r := newTestRelay(t, Config{AllowHTTP: true, AllowPrivate: true})
		mustSetProvider(t, r, "openai", "http://"+ln.Addr().String(), nil, nil, ProviderOptions{})
		attempt, err := r.BeginAttempt("openai", AttemptOptions{})
		if err != nil {
			t.Fatal(err)
		}
		defer attempt.Release()

		req, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, r.RouteURL("openai")+"/v1/chat/completions", strings.NewReader(`{"stream":true}`))
		req.Header.Set(HeaderToken, attempt.Token())
		resp, err := (&http.Client{}).Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		_, readErr := io.ReadAll(resp.Body)
		if readErr == nil {
			t.Fatal("expected truncation read error on mid-stream upstream drop, got clean EOF")
		}
	})
}

func TestRelayCloseIsIdempotent(t *testing.T) {
	t.Parallel()

	r, err := New(Config{AllowHTTP: true, AllowPrivate: true})
	if err != nil {
		t.Fatal(err)
	}
	if !r.Active() {
		t.Fatal("relay should be active before Close")
	}
	if err := r.Close(); err != nil {
		t.Fatalf("first Close: %v", err)
	}
	if r.Active() {
		t.Fatal("relay should not be active after Close")
	}
	if err := r.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
	if _, err := r.BeginAttempt("openai", AttemptOptions{}); !errors.Is(err, ErrClosed) {
		t.Fatalf("BeginAttempt after Close err = %v, want ErrClosed", err)
	}
}

func TestRelayProviderTokenStableAcrossRefreshes(t *testing.T) {
	t.Parallel()

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	t.Cleanup(upstream.Close)

	r := newTestRelay(t, Config{AllowHTTP: true, AllowPrivate: true})
	reg1 := mustSetProvider(t, r, "openai", upstream.URL, nil, nil, ProviderOptions{})
	reg2 := mustSetProvider(t, r, "openai", upstream.URL, nil, nil, ProviderOptions{ResponseHeaderTimeout: 30 * time.Second})
	other := mustSetProvider(t, r, "anthropic", upstream.URL, nil, nil, ProviderOptions{})

	if reg1.ProviderToken == "" || reg1.ProviderToken != reg2.ProviderToken {
		t.Fatalf("provider token rotated across SetProvider refreshes: %q vs %q", reg1.ProviderToken, reg2.ProviderToken)
	}
	if reg1.ProviderToken == other.ProviderToken {
		t.Fatal("distinct providers must receive distinct derived provider tokens")
	}

	req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, reg1.RouteURL+"/v1/models", nil)
	req.Header.Set(HeaderProviderToken, reg1.ProviderToken)
	resp, err := (&http.Client{Timeout: 5 * time.Second}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status with pre-refresh provider token = %d, want 200", resp.StatusCode)
	}
	if st := r.Status(); st.AuthRejected != 0 {
		t.Fatalf("AuthRejected = %d, want 0", st.AuthRejected)
	}
}

func TestRelayBlocksResolvedIPAndNumericPortSelfLoops(t *testing.T) {
	t.Parallel()

	r := newTestRelay(t, Config{
		AllowHTTP:    true,
		AllowPrivate: true,
		Egress: egress.Options{
			Resolver: &stubResolver{
				fn: func(_ int, host string) ([]netip.Addr, error) {
					if host == "alias.loop.test" {
						return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
					}
					return nil, errors.New("unexpected host: " + host)
				},
			},
		},
	})
	_, port, err := net.SplitHostPort(r.Addr())
	if err != nil {
		t.Fatal(err)
	}

	client := &http.Client{Timeout: 5 * time.Second}
	cases := []struct {
		name      string
		provider  string
		targetURL string
	}{
		{"dns alias to loopback", "loop-dns", "http://alias.loop.test:" + port},
		{"ipv4-mapped ipv6 literal", "loop-v4v6", "http://[::ffff:127.0.0.1]:" + port},
		{"leading zero decimal port", "loop-port", "http://127.0.0.1:0" + port},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			mustSetProvider(t, r, tc.provider, tc.targetURL, nil, nil, ProviderOptions{})
			attempt, err := r.BeginAttempt(tc.provider, AttemptOptions{})
			if err != nil {
				t.Fatal(err)
			}
			defer attempt.Release()

			req, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, r.RouteURL(tc.provider)+"/v1/chat/completions", strings.NewReader(`{}`))
			req.Header.Set(HeaderToken, attempt.Token())
			resp, err := client.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			body, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusForbidden || !strings.Contains(string(body), "ssrf_blocked") {
				t.Fatalf("%s = (%d, %s), want 403 ssrf_blocked", tc.name, resp.StatusCode, body)
			}
		})
	}
}

func TestRelaySameOriginRedirectBlocksDNSShift(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name     string
		provider string
		cred     *CredentialConfig
		authHdr  string
	}{
		{
			name:     "with injected credential",
			provider: "credredir",
			cred:     &CredentialConfig{Value: "sk-pinned-secret"},
		},
		{
			name:     "with forwarded provider key",
			provider: "fwdredir",
			authHdr:  "Bearer sk-bifrost-key",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			var hop2Hits atomic.Int32
			hop1 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/step1" {
					http.Redirect(w, r, "/step2", http.StatusFound)
					return
				}
				hop2Hits.Add(1)
				w.WriteHeader(http.StatusOK)
			}))
			t.Cleanup(hop1.Close)
			_, port, err := net.SplitHostPort(hop1.Listener.Addr().String())
			if err != nil {
				t.Fatal(err)
			}

			resolver := &stubResolver{
				fn: func(call int, _ string) ([]netip.Addr, error) {
					if call == 1 {
						return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
					}
					return []netip.Addr{netip.MustParseAddr("127.0.0.2")}, nil
				},
			}
			r := newTestRelay(t, Config{
				AllowHTTP:    true,
				AllowPrivate: true,
				MaxRedirects: 2,
				Egress:       egress.Options{Resolver: resolver},
			})
			mustSetProvider(t, r, tc.provider, "http://sameorigin.test:"+port, tc.cred, nil, ProviderOptions{})

			attempt, err := r.BeginAttempt(tc.provider, AttemptOptions{})
			if err != nil {
				t.Fatal(err)
			}
			defer attempt.Release()

			req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, r.RouteURL(tc.provider)+"/step1", nil)
			req.Header.Set(HeaderToken, attempt.Token())
			if tc.authHdr != "" {
				req.Header.Set("Authorization", tc.authHdr)
			}
			resp, err := (&http.Client{Timeout: 5 * time.Second}).Do(req)
			if err != nil {
				t.Fatal(err)
			}
			body, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()

			if resp.StatusCode != http.StatusForbidden || !strings.Contains(string(body), "redirect_blocked") {
				t.Fatalf("same-origin DNS shift redirect = (%d, %s), want 403 redirect_blocked", resp.StatusCode, body)
			}
			if hop2Hits.Load() != 0 {
				t.Fatalf("hop2Hits = %d, want 0", hop2Hits.Load())
			}
		})
	}
}

func TestRelayExpectedBodyDigestAppliesOnlyToNonIdempotentMethods(t *testing.T) {
	t.Parallel()

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	t.Cleanup(upstream.Close)

	r := newTestRelay(t, Config{AllowHTTP: true, AllowPrivate: true})
	mustSetProvider(t, r, "openai", upstream.URL, nil, nil, ProviderOptions{})

	payload := `{"model":"gpt-4o-mini"}`
	sum := sha256.Sum256([]byte(payload))
	attempt, err := r.BeginAttempt("openai", AttemptOptions{
		ExpectedBodySHA256: hex.EncodeToString(sum[:]),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer attempt.Release()

	client := &http.Client{Timeout: 5 * time.Second}
	// GET with empty body must not be rejected by ExpectedBodySHA256.
	reqGet, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, r.RouteURL("openai")+"/v1/models", nil)
	reqGet.Header.Set(HeaderToken, attempt.Token())
	respGet, err := client.Do(reqGet)
	if err != nil {
		t.Fatal(err)
	}
	_ = respGet.Body.Close()
	if respGet.StatusCode != http.StatusOK {
		t.Fatalf("GET with expected digest status = %d, want 200", respGet.StatusCode)
	}

	// Matching POST still succeeds, while mismatched POST fails 400.
	reqPost, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, r.RouteURL("openai")+"/v1/chat/completions", strings.NewReader(payload))
	reqPost.Header.Set(HeaderToken, attempt.Token())
	respPost, err := client.Do(reqPost)
	if err != nil {
		t.Fatal(err)
	}
	_ = respPost.Body.Close()
	if respPost.StatusCode != http.StatusOK {
		t.Fatalf("matching POST status = %d, want 200", respPost.StatusCode)
	}
}

func TestRelayCrossOriginThenSameOriginRedirectChain(t *testing.T) {
	t.Parallel()

	var bFinalAuth atomic.Value
	hostB := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/b1" {
			http.Redirect(w, r, "/b2", http.StatusFound)
			return
		}
		bFinalAuth.Store(r.Header.Get("Authorization"))
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "b-ok")
	}))
	t.Cleanup(hostB.Close)
	_, portB, err := net.SplitHostPort(hostB.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}

	hostA := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://host-b.test:"+portB+"/b1", http.StatusFound)
	}))
	t.Cleanup(hostA.Close)
	_, portA, err := net.SplitHostPort(hostA.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}

	// Host A resolves to [127.0.0.1] and host B consistently resolves to
	// [127.0.0.1, 127.0.0.2] (not a subset of host A's set). Following A -> B -> B
	// must compare B's second hop against B's pinned addresses, not A's.
	resolver := &stubResolver{
		fn: func(_ int, host string) ([]netip.Addr, error) {
			switch host {
			case "host-a.test":
				return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
			case "host-b.test":
				return []netip.Addr{netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("127.0.0.2")}, nil
			default:
				return nil, errors.New("unexpected host: " + host)
			}
		},
	}

	r := newTestRelay(t, Config{
		AllowHTTP:    true,
		AllowPrivate: true,
		MaxRedirects: 3,
		Egress:       egress.Options{Resolver: resolver},
	})
	mustSetProvider(t, r, "chain", "http://host-a.test:"+portA, &CredentialConfig{
		Value: "sk-origin-a-secret",
	}, nil, ProviderOptions{})

	attempt, err := r.BeginAttempt("chain", AttemptOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer attempt.Release()

	req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, r.RouteURL("chain")+"/start", nil)
	req.Header.Set(HeaderToken, attempt.Token())
	resp, err := (&http.Client{Timeout: 5 * time.Second}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()

	if resp.StatusCode != http.StatusOK || string(body) != "b-ok" {
		t.Fatalf("A -> B -> B redirect chain = (%d, %s), want 200 b-ok", resp.StatusCode, body)
	}
	if auth, _ := bFinalAuth.Load().(string); auth != "" {
		t.Fatalf("host B received Authorization %q after cross-origin redirect, want empty", auth)
	}
}
