package compose_test

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func retained(data []byte, marker string) bool {
	raw := []byte(marker)
	for _, form := range []string{marker, hex.EncodeToString(raw), strings.ToUpper(hex.EncodeToString(raw))} {
		if bytes.Contains(data, []byte(form)) {
			return true
		}
	}
	// A store may encode the whole message, not just the marker. Only complete
	// three-byte groups are independent of the bytes before and after it.
	for offset := range 3 {
		n := (len(raw) - offset) / 3 * 3
		if n > 0 && bytes.Contains(data, []byte(base64.StdEncoding.EncodeToString(raw[offset:offset+n]))) {
			return true
		}
	}
	return false
}

func linked(t *testing.T, hits []json.RawMessage, id string) bool {
	t.Helper()
	type span struct {
		Request string `json:"bifrost_request_id"`
		Trace   string `json:"trace_id"`
		ID      string `json:"span_id"`
		Parent  string `json:"reference_parent_span_id"`
	}
	var spans []span
	for _, raw := range hits {
		var s span
		require.NoError(t, json.Unmarshal(raw, &s))
		spans = append(spans, s)
	}
	for _, root := range spans {
		if root.Request != id || root.Trace == "" || root.ID == "" {
			continue
		}
		for _, child := range spans {
			if child.Trace == root.Trace && child.Parent == root.ID && child.ID != "" && child.ID != root.ID {
				return true
			}
		}
	}
	return false
}

func TestCanaryEvidence(t *testing.T) {
	for _, encoded := range []string{"probe", "70726f6265", "70726F6265", "cHJvYmU="} {
		require.True(t, retained([]byte("row:"+encoded), "probe"))
	}
	require.False(t, retained([]byte(`{"text":null}`), "probe"))
	for _, prefix := range []string{"a", "ab", "abc"} {
		b64 := base64.StdEncoding.EncodeToString([]byte(prefix + "test-marker-1234567" + ":suffix"))
		require.True(t, retained([]byte(b64), "test-marker-1234567"))
	}

	root := json.RawMessage(`{"bifrost_request_id":"req","trace_id":"a","span_id":"1"}`)
	child := json.RawMessage(`{"trace_id":"a","span_id":"2","reference_parent_span_id":"1"}`)
	require.True(t, linked(t, []json.RawMessage{child, root}, "req"))
	for _, row := range []string{
		`{}`, `{"bifrost_request_id":null}`, `{"trace_id":"b","span_id":"2","reference_parent_span_id":"1"}`,
		`{"trace_id":"a","span_id":"1","reference_parent_span_id":"1"}`,
	} {
		require.False(t, linked(t, []json.RawMessage{root, json.RawMessage(row)}, "req"))
	}
	require.False(t, linked(t, []json.RawMessage{root, child}, "other-request"))
}
