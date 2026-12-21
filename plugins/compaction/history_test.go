package compaction

import (
	"bytes"
	"encoding/json/jsontext"
	"errors"
	"slices"
	"testing"

	"github.com/maximhq/bifrost/core/schemas"
)

func TestClosedTurns(t *testing.T) {
	tests := []struct {
		name     string
		messages []jsontext.Value
		cuts     []int
		bad      bool
	}{
		{
			name: "parallel tools keep one call group",
			messages: []jsontext.Value{
				[]byte(`{"role":"system","content":"rules"}`),
				[]byte(`{"role":"user","content":"look up both"}`),
				[]byte(`{"role":"assistant","tool_calls":[{"id":"a","type":"function","function":{"name":"get","arguments":"{}"}},{"id":"b","type":"function","function":{"name":"get","arguments":"{}"}}]}`),
				[]byte(`{"role":"tool","tool_call_id":"b","content":"result B"}`),
				[]byte(`{"role":"tool","tool_call_id":"a","content":"result A"}`),
				[]byte(`{"role":"user","content":"next"}`),
				[]byte(`{"role":"assistant","tool_calls":[{"id":"c","type":"function","function":{"name":"get","arguments":"{}"}}]}`),
			},
			cuts: []int{5},
		},
		{
			name: "an interleaved instruction blocks later cuts",
			messages: []jsontext.Value{
				[]byte(`{"role":"user","content":"old"}`),
				[]byte(`{"role":"assistant","content":"answer"}`),
				[]byte(`{"role":"user","content":"keep"}`),
				[]byte(`{"role":"assistant","content":"reply"}`),
				[]byte(`{"role":"developer","content":"new instructions"}`),
				[]byte(`{"role":"user","content":"latest"}`),
			},
			cuts: []int{2, 0},
		},
		{
			name: "orphaned old tool result",
			messages: []jsontext.Value{
				[]byte(`{"role":"user","content":"earlier"}`),
				[]byte(`{"role":"tool","tool_call_id":"not-in-history","content":"result"}`),
				[]byte(`{"role":"user","content":"latest"}`),
			},
			bad: true,
		},
		{
			name: "native compaction is not readable input",
			messages: []jsontext.Value{
				[]byte(`{"role":"user","content":"latest","encrypted_content":"native-checkpoint"}`),
			},
			bad: true,
		},
		{
			name: "adjacent user messages form one live turn",
			messages: []jsontext.Value{
				[]byte(`{"role":"user","content":"old"}`),
				[]byte(`{"role":"assistant","content":"done"}`),
				[]byte(`{"role":"user","content":"read this background"}`),
				[]byte(`{"role":"user","content":[{"type":"text","text":"now act on it"}]}`),
			},
			cuts: []int{2},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, cuts, err := closedTurns(tt.messages)
			if tt.bad {
				if !errors.Is(err, errHistory) {
					t.Fatalf("want history error, got %v", err)
				}
			} else if err != nil || !slices.Equal(cuts, tt.cuts) {
				t.Fatalf("want cuts %v, got %v (%v)", tt.cuts, cuts, err)
			}
		})
	}
}

func TestRecompactPreservesTheLastTwoTurns(t *testing.T) {
	raw := []byte(`{
		"model": "vllm/tiny",
		"messages": [
			{"role":"system","content":"instructions"},
			{"role":"user","content":"Prior summary"},
			{ "role": "user", "content": "new closed turn" },
			{"role":"assistant","content":"reply"},
			{"role":"user","content":"recent request"},
			{"role":"assistant","content":"recent answer"},
			{
				"role": "user",
				"content": "live request"
			}
		]
	}`)
	req, errResp := readCompactRequest(&schemas.HTTPRequest{Body: raw})
	if errResp != nil {
		t.Fatal(string(errResp.Body))
	}
	head, cuts, err := closedTurns(req.Messages)
	if err != nil {
		t.Fatal(err)
	}
	budget := requestBytes(req, withSummary(req.Messages, head, 4, ""))
	cut := selectCut(req, head, cuts, 2, budget)
	if cut != 4 {
		t.Fatalf("want cut before the two recent turns, got %d from %v", cut, cuts)
	}
	if !bytes.Contains(req.Messages[cut-1], []byte("reply")) || selectCut(req, head, cuts, 2, budget-1) != 0 {
		t.Fatal("planner cut into protected context")
	}
}
