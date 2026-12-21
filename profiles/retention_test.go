package profiles_test

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/maximhq/bifrost/framework/logstore"
	"github.com/tidwall/gjson"
	"github.com/valyala/fasthttp"

	"github.com/ahmedabdou14/o2router/gateway"
	"github.com/ahmedabdou14/o2router/testkit"
)

func TestSovereignProviderRequestPolicy(t *testing.T) {
	setEnv(t)
	var chatCalls atomic.Int32
	mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/chat/completions" {
			chatCalls.Add(1)
			var captured bytes.Buffer
			var body struct {
				Store *bool `json:"store"`
				TopK  int   `json:"top_k"`
			}
			if _, err := captured.ReadFrom(r.Body); err != nil {
				t.Error(err)
				http.Error(w, "unreadable fixture", http.StatusBadRequest)
				return
			}
			if err := json.Unmarshal(captured.Bytes(), &body); err != nil || body.Store == nil || *body.Store || body.TopK != 5 {
				t.Error("provider did not receive store=false and the allowed sampling parameter")
			}
			r.Body = io.NopCloser(&captured)
		}
		testkit.DefaultMockUpstream().ServeHTTP(w, r)
	}))
	t.Cleanup(mock.Close)
	dir, cfg := appDir(t, "sovereign", mock.URL, true)
	// Exercise the deployed provider, edge and cachesalt without depending on
	// the profile's separately deployed Presidio, Valkey or usage sink.
	policy, ok := cfg.Plugins["cachesalt"].(map[string]any)
	if !ok || policy["enabled"] != true {
		t.Fatal("cachesalt must be enabled in the sovereign profile")
	}
	cfg.Plugins = map[string]any{"cachesalt": policy}
	gw, err := gateway.New(append(options(t, "sovereign", cfg), gateway.WithAppDir(dir))...)
	if err != nil {
		t.Fatal(err)
	}
	if err := gw.Bootstrap(t.Context()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = gw.Close() })
	h := &testkit.Harness{Gateway: gw}
	headers := map[string]string{"Content-Type": "application/json", "x-bf-vk": profileEnv["O2ROUTER_DEMO_VK"]}
	for _, tc := range []struct {
		extra string
		want  int
	}{
		{`"top_k":5,"store":true`, http.StatusOK},
		{`"fixture_option":5`, http.StatusBadRequest},
	} {
		body := `{"model":"openai/mock-gpt-4o","messages":[{"role":"user","content":"hello"}],` + tc.extra + `}`
		resp := h.Do(http.MethodPost, "/v1/chat/completions", headers, []byte(body))
		if resp.StatusCode() != tc.want {
			t.Errorf("chat status %d, want %d: %s", resp.StatusCode(), tc.want, resp.Body())
		}
	}
	if chatCalls.Load() != 1 {
		t.Errorf("got %d provider calls, want only the allowed request", chatCalls.Load())
	}
}

func checkSQLiteRetention(t *testing.T, store logstore.LogStore, dir, prompt string, resp *fasthttp.Response) {
	t.Helper()
	requestID := string(resp.Header.Peek("X-Bifrost-Request-Id"))
	output := gjson.GetBytes(resp.Body(), "choices.0.message.content").String()
	if store == nil || requestID == "" || output == "" {
		t.Fatal("expected a mock completion, a request ID and a live log store")
	}
	// A sweep before the async logger writes the final row can pass vacuously.
	deadline := time.Now().Add(10 * time.Second)
	for {
		rows, err := store.FindAll(t.Context(), map[string]any{"id": requestID, "status": "success"})
		if err != nil {
			t.Fatal(err)
		}
		if len(rows) == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("successful request row was not persisted")
		}
		time.Sleep(20 * time.Millisecond)
	}
	for _, file := range []string{"config.db", "logs.db"} {
		for _, suffix := range []string{"", "-wal"} {
			b, err := os.ReadFile(filepath.Join(dir, file+suffix))
			if suffix != "" && errors.Is(err, os.ErrNotExist) {
				continue
			}
			if err != nil {
				t.Fatal(err)
			}
			for _, text := range []string{prompt, output} {
				for _, marker := range []string{text, hex.EncodeToString([]byte(text)), base64.StdEncoding.EncodeToString([]byte(text))} {
					if bytes.Contains(b, []byte(marker)) {
						t.Errorf("%s%s retained synthetic request or response content", file, suffix)
					}
				}
			}
		}
	}
}
