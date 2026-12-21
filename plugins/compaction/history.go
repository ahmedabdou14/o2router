package compaction

import (
	"encoding/json/jsontext"
	json "encoding/json/v2"
	"errors"
	"slices"
	"strings"

	providerUtils "github.com/maximhq/bifrost/core/providers/utils"
	"github.com/maximhq/bifrost/core/schemas"
)

const (
	maxRequestBytes = 2 << 20
	maxMessages     = 2048
)

var errHistory = errors.New("supply readable chat messages with ordered tool calls and results")

type compactRequest struct {
	Model          string           `json:"model"`
	Messages       []jsontext.Value `json:"messages"`
	Tools          jsontext.Value   `json:"tools,omitempty"`
	ResponseFormat jsontext.Value   `json:"response_format,omitempty"`
}

type textMessage struct {
	Role    schemas.ChatMessageRole `json:"role"`
	Content string                  `json:"content"`
}

type inputMessage struct {
	Role       schemas.ChatMessageRole `json:"role"`
	Content    jsontext.Value          `json:"content"`
	Name       string                  `json:"name,omitempty"`
	ToolCallID string                  `json:"tool_call_id,omitempty"`
	ToolCalls  []toolCall              `json:"tool_calls,omitempty"`
}

type toolCall struct {
	ID       string `json:"id"`
	Type     string `json:"type"`
	Function struct {
		Name      string `json:"name"`
		Arguments string `json:"arguments"`
	} `json:"function"`
}

// Analyze the history without converting any of the messages the caller will
// keep. A tear between parallel tool calls and their results is never a cut.
func closedTurns(messages []jsontext.Value) (leading int, cuts []int, err error) {
	if len(messages) == 0 || len(messages) > maxMessages {
		return 0, nil, errHistory
	}
	tools := toolSequence{pending: map[string]bool{}, seen: map[string]bool{}}
	started, answered, barrier := false, false, false
	for i, raw := range messages {
		m, ok := readMessage(raw)
		if !ok || !tools.accept(m) {
			return 0, nil, errHistory
		}
		switch m.Role {
		case schemas.ChatMessageRoleSystem, schemas.ChatMessageRoleDeveloper:
			if !started {
				leading++
			} else {
				barrier = true
			}
		case schemas.ChatMessageRoleUser:
			if answered && barrier {
				cuts = append(cuts, 0)
			} else if answered {
				cuts = append(cuts, i)
			}
			started, answered = true, false
		case schemas.ChatMessageRoleAssistant, schemas.ChatMessageRoleTool:
			if !started {
				return 0, nil, errHistory
			}
			answered = true
		default:
			return 0, nil, errHistory
		}
	}
	if !started {
		return 0, nil, errHistory
	}
	return leading, cuts, nil
}

func readMessage(raw jsontext.Value) (inputMessage, bool) {
	var m inputMessage
	if json.Unmarshal(raw, &m, json.RejectUnknownMembers(true)) != nil {
		return m, false
	}
	if (m.Role != schemas.ChatMessageRoleAssistant && len(m.ToolCalls) != 0) ||
		(m.Role != schemas.ChatMessageRoleTool && m.ToolCallID != "") {
		return m, false
	}
	toolOnly := m.Role == schemas.ChatMessageRoleAssistant && len(m.ToolCalls) > 0 &&
		(m.Content == nil || m.Content.Kind() == 'n')
	return m, toolOnly || readableParts(m.Content)
}

type toolSequence struct {
	pending, seen map[string]bool
}

func signedToolID(id string) bool {
	return providerUtils.StripThoughtSignature(id) != id
}

func (s toolSequence) accept(m inputMessage) bool {
	if m.Role == schemas.ChatMessageRoleTool {
		if !s.pending[m.ToolCallID] {
			return false
		}
		delete(s.pending, m.ToolCallID)
		return true
	}
	if len(s.pending) > 0 {
		return false
	}
	for _, call := range m.ToolCalls {
		if call.ID == "" || signedToolID(call.ID) || s.seen[call.ID] || call.Type != "function" || call.Function.Name == "" {
			return false
		}
		s.pending[call.ID], s.seen[call.ID] = true, true
	}
	return true
}

func readableParts(content jsontext.Value) bool {
	if content.Kind() == '"' {
		return true
	}
	if content.Kind() != '[' {
		return false
	}
	var parts []struct {
		Type string  `json:"type"`
		Text *string `json:"text"`
	}
	if json.Unmarshal(content, &parts, json.RejectUnknownMembers(true)) != nil || len(parts) == 0 {
		return false
	}
	for _, part := range parts {
		if part.Type != "text" || part.Text == nil {
			return false
		}
	}
	return true
}

func withSummary(messages []jsontext.Value, head, cut int, summary string) []jsontext.Value {
	raw, _ := json.Marshal(textMessage{Role: schemas.ChatMessageRoleUser, Content: summary})
	return slices.Concat(messages[:head], []jsontext.Value{raw}, messages[cut:])
}

func requestBytes(req compactRequest, messages []jsontext.Value) int {
	req.Messages = messages
	raw, _ := json.Marshal(req)
	return len(raw)
}

func selectCut(req compactRequest, head int, cuts []int, keep, budget int) int {
	remaining := requestBytes(req, withSummary(nil, 0, 0, ""))
	for _, raw := range req.Messages {
		remaining += len(raw) + 1
	}
	previous := head
	// Each cut is the start of a retained user turn; the last keep-1 cuts
	// would remove turns we promised to retain.
	for _, cut := range cuts[:max(0, len(cuts)-keep+1)] {
		if cut == 0 {
			break
		}
		for _, raw := range req.Messages[previous:cut] {
			remaining -= len(raw) + 1
		}
		if remaining <= budget {
			return cut
		}
		previous = cut
	}
	return 0
}

func summaryPrompt(prefix []jsontext.Value) (string, error) {
	var out strings.Builder
	for _, raw := range prefix {
		normalized := raw.Clone()
		if err := normalized.Canonicalize(); err != nil {
			return "", errHistory
		}
		out.Write(normalized)
		out.WriteByte('\n')
	}
	return out.String(), nil
}
