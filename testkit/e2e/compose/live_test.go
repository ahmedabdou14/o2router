//go:build live_compose

// Package compose_test checks the running images from a peer on their private network.
package compose_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func listen(t *testing.T, address string) net.Listener {
	t.Helper()
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp4", address)
	require.NoError(t, err)
	return ln
}

func proxy(target string) *httputil.ReverseProxy {
	return httputil.NewSingleHostReverseProxy(&url.URL{Scheme: "http", Host: target})
}

func serve(t *testing.T, address string, handler http.Handler, tls bool) *httptest.Server {
	t.Helper()
	s := httptest.NewUnstartedServer(handler)
	require.NoError(t, s.Listener.Close())
	s.Listener = listen(t, address)
	if tls {
		s.StartTLS()
	} else {
		s.Start()
	}
	t.Cleanup(s.Close)
	return s
}

type metadata struct {
	Header   http.Header
	cookies  []*http.Cookie
	location *url.URL
}

func request(t *testing.T, client *http.Client, method, target, body string, headers map[string]string, status int) (metadata, []byte) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), method, target, strings.NewReader(body))
	require.NoError(t, err)
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	r, err := client.Do(req)
	require.NoError(t, err)
	defer r.Body.Close()
	require.Equal(t, status, r.StatusCode, "%s %s", method, req.URL.Path)
	data, err := io.ReadAll(r.Body)
	require.NoError(t, err)
	m := metadata{Header: r.Header, cookies: r.Cookies()}
	if status == http.StatusFound {
		m.location, err = r.Location()
		require.NoError(t, err)
	}
	return m, data
}

func chat(t *testing.T, prompt string) string {
	t.Helper()
	front := serve(t, "127.0.0.1:0", proxy("api:8080"), false)
	body, err := json.Marshal(map[string]any{
		"model": "openai/mock-gpt-4o", "messages": []map[string]string{{"role": "user", "content": prompt}},
	})
	require.NoError(t, err)
	r, data := request(t, front.Client(), "POST", front.URL+"/v1/chat/completions", string(body),
		map[string]string{"Content-Type": "application/json", "Authorization": "Bearer sk-bf-e2e-test"}, 200)
	require.True(t, bytes.Contains(data, []byte("mock-gpt-4o echoing: "+prompt)), "mock did not echo the probe")
	id := r.Header.Get("X-Bifrost-Request-Id")
	require.NotEmpty(t, id)
	return id
}

func TestDrain(t *testing.T) {
	upstream := proxy("mock:8090")
	serve(t, ":8091", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/chat/completions" {
			// The host is blocked reading this FIFO. It can stop only this project's API.
			if err := os.WriteFile("/tmp/request-held", []byte("ready\n"), 0o600); err != nil {
				t.Error(err)
				return
			}
			ctx, cancel := context.WithTimeout(r.Context(), 25*time.Second)
			defer cancel()
			for {
				c, err := (&net.Dialer{Timeout: time.Second}).DialContext(ctx, "tcp", "api:8080")
				if errors.Is(err, syscall.ECONNREFUSED) {
					break
				}
				if c != nil {
					_ = c.Close()
				}
				select {
				case <-ctx.Done():
					t.Error("public listener did not close while the request was in flight")
					return
				case <-time.After(100 * time.Millisecond):
				}
			}
		}
		upstream.ServeHTTP(w, r)
	}), false)
	id := chat(t, "finish the admitted request")
	require.NoError(t, os.WriteFile("/tmp/drain-id", []byte(id), 0o600))
}
