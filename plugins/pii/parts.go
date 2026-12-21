package pii

import "github.com/maximhq/bifrost/core/schemas"

type textPart struct {
	text    *string
	json    bool
	trusted bool
}

type partCollector []textPart

func (c *partCollector) add(text *string) {
	if text != nil && *text != "" {
		*c = append(*c, textPart{text: text})
	}
}

func (c *partCollector) addTrusted(text *string) {
	if text != nil && *text != "" {
		*c = append(*c, textPart{text: text, trusted: true})
	}
}

func (c *partCollector) addJSON(text *string) {
	if text != nil && *text != "" {
		*c = append(*c, textPart{text: text, json: true})
	}
}

func partsOf(req *schemas.BifrostRequest, allowNonText bool) ([]textPart, error) {
	var c partCollector
	switch {
	case req.ListModelsRequest != nil:
	case req.ChatRequest != nil:
		if !c.chat(req.ChatRequest, allowNonText) {
			return nil, ErrNotSupported
		}
	case req.TextCompletionRequest != nil:
		c.prompts(req.TextCompletionRequest.Input)
		if p := req.TextCompletionRequest.Params; p != nil {
			c.add(p.Suffix)
			c.add(p.User)
		}
	case req.ResponsesRequest != nil:
		if !c.responses(req.ResponsesRequest, allowNonText) {
			return nil, ErrNotSupported
		}
	case req.CountTokensRequest != nil:
		if !c.responses(req.CountTokensRequest, allowNonText) {
			return nil, ErrNotSupported
		}
	case req.EmbeddingRequest != nil:
		if !c.embeddings(req.EmbeddingRequest.Input) {
			return nil, ErrNotSupported
		}
	case req.RerankRequest != nil:
		c.add(&req.RerankRequest.Query)
		for i := range req.RerankRequest.Documents {
			c.add(&req.RerankRequest.Documents[i].Text)
		}
	default:
		return nil, ErrNotSupported
	}
	return c, nil
}

func (c *partCollector) chat(r *schemas.BifrostChatRequest, allowNonText bool) bool {
	if p := r.Params; p != nil {
		if p.Prediction != nil {
			return false
		}
		c.add(p.User)
	}
	for i := range r.Input {
		if !c.chatMessage(&r.Input[i], allowNonText) {
			return false
		}
	}
	return true
}

func (c *partCollector) prompts(in *schemas.TextCompletionInput) {
	if in == nil {
		return
	}
	c.add(in.PromptStr)
	for i := range in.PromptArray {
		c.add(&in.PromptArray[i])
	}
}

func (c *partCollector) embeddings(items []schemas.EmbeddingInputItem) bool {
	for i := range items {
		for j := range items[i].Content {
			p := &items[i].Content[j]
			if len(p.Tokens) > 0 {
				return false
			}
			c.add(p.Text)
		}
	}
	return true
}

func (c *partCollector) chatMessage(m *schemas.ChatMessage, allowNonText bool) bool {
	trusted := m.Role == schemas.ChatMessageRoleSystem || m.Role == schemas.ChatMessageRoleDeveloper
	addPlain := c.add
	if trusted {
		addPlain = c.addTrusted
	}
	addPlain(m.Name)
	if m.Content != nil {
		add := addPlain
		if m.ChatToolMessage != nil {
			add = c.addJSON
		}
		add(m.Content.ContentStr)
		for i := range m.Content.ContentBlocks {
			b := &m.Content.ContentBlocks[i]
			if !allowNonText && (b.ImageURLStruct != nil || b.InputAudio != nil || b.File != nil) {
				return false
			}
			add(b.Text)
			addPlain(b.Refusal)
		}
	}
	a := m.ChatAssistantMessage
	if a == nil {
		return true
	}
	c.add(a.Refusal)
	c.add(a.Reasoning)
	for i := range a.ReasoningDetails {
		c.add(a.ReasoningDetails[i].Text)
		c.add(a.ReasoningDetails[i].Summary)
	}
	for i := range a.ToolCalls {
		c.addJSON(&a.ToolCalls[i].Function.Arguments)
	}
	return true
}

func (c *partCollector) responses(r *schemas.BifrostResponsesRequest, allowNonText bool) bool {
	if r.Params != nil {
		c.addTrusted(r.Params.Instructions)
		c.add(r.Params.User)
	}
	for i := range r.Input {
		m := &r.Input[i]
		trusted := m.Role != nil && (*m.Role == schemas.ResponsesInputMessageRoleSystem || *m.Role == schemas.ResponsesInputMessageRoleDeveloper)
		if m.Content != nil {
			if trusted {
				c.addTrusted(m.Content.ContentStr)
			} else {
				c.add(m.Content.ContentStr)
			}
			if !c.contentBlocks(m.Content.ContentBlocks, false, trusted, allowNonText) {
				return false
			}
		}
		if m.ResponsesReasoning != nil {
			for j := range m.Summary {
				c.add(&m.Summary[j].Text)
			}
		}
		t := m.ResponsesToolMessage
		if t == nil {
			continue
		}
		if !c.responsesToolMessage(t, allowNonText) {
			return false
		}
	}
	return true
}

func (c *partCollector) responsesToolMessage(t *schemas.ResponsesToolMessage, allowNonText bool) bool {
	c.addJSON(t.Arguments)
	if t.ResponsesCustomToolCall != nil {
		c.addJSON(&t.ResponsesCustomToolCall.Input)
	}
	if t.ResponsesApplyPatchCall != nil && t.Operation != nil {
		c.add(&t.Operation.Path)
		c.add(t.Operation.Diff)
	}
	if t.ResponsesCodeInterpreterToolCall != nil && !c.responsesCodeInterpreter(t, allowNonText) {
		return false
	}
	if t.Action != nil && !c.responsesToolAction(t.Action, allowNonText) {
		return false
	}
	if t.Output != nil && !c.responsesToolOutput(t.Output, allowNonText) {
		return false
	}
	return allowNonText || !hasUnsupportedResponsesTool(t)
}

func (c *partCollector) responsesCodeInterpreter(t *schemas.ResponsesToolMessage, allowNonText bool) bool {
	c.add(t.Code)
	for j := range t.Outputs {
		out := &t.Outputs[j]
		if out.ResponsesCodeInterpreterOutputLogs != nil {
			c.add(&out.Logs)
		}
		if !allowNonText && out.ResponsesCodeInterpreterOutputImage != nil {
			return false
		}
	}
	return true
}

func (c *partCollector) responsesToolAction(a *schemas.ResponsesToolMessageActionStruct, allowNonText bool) bool {
	c.add(a.ResponsesToolCallActionStr)
	if a.ResponsesShellToolCallAction != nil {
		for j := range a.ResponsesShellToolCallAction.Commands {
			c.add(&a.ResponsesShellToolCallAction.Commands[j])
		}
	}
	if a.ResponsesLocalShellToolCallAction != nil {
		for j := range a.ResponsesLocalShellToolCallAction.Command {
			c.add(&a.ResponsesLocalShellToolCallAction.Command[j])
		}
		for j := range a.ResponsesLocalShellToolCallAction.Env {
			c.add(&a.ResponsesLocalShellToolCallAction.Env[j])
		}
	}
	if allowNonText {
		return true
	}
	return a.ResponsesComputerToolCallAction == nil &&
		a.ResponsesWebSearchToolCallAction == nil &&
		a.ResponsesWebFetchToolCallAction == nil
}

func (c *partCollector) responsesToolOutput(o *schemas.ResponsesToolMessageOutputStruct, allowNonText bool) bool {
	c.addJSON(o.ResponsesToolCallOutputStr)
	if !c.contentBlocks(o.ResponsesFunctionToolCallOutputBlocks, true, false, allowNonText) {
		return false
	}
	for j := range o.ResponsesShellCallOutput {
		c.add(&o.ResponsesShellCallOutput[j].Stdout)
		c.add(&o.ResponsesShellCallOutput[j].Stderr)
	}
	return allowNonText || o.ResponsesComputerToolCallOutput == nil
}

func hasUnsupportedResponsesTool(t *schemas.ResponsesToolMessage) bool {
	return t.ResponsesFileSearchToolCall != nil ||
		t.ResponsesComputerToolCall != nil ||
		t.ResponsesComputerToolCallOutput != nil ||
		t.ResponsesImageGenerationCall != nil ||
		t.ResponsesAdvisorCall != nil ||
		t.ResponsesToolSearchCall != nil ||
		t.ResponsesWebFetchCall != nil ||
		t.ResponsesCodeExecutionCall != nil
}

func (c *partCollector) contentBlocks(blocks []schemas.ResponsesMessageContentBlock, output, trusted, allowNonText bool) bool {
	for i := range blocks {
		b := &blocks[i]
		if !allowNonText && (b.FileID != nil || b.ResponsesInputMessageContentBlockImage != nil || b.ResponsesInputMessageContentBlockFile != nil || b.Audio != nil) {
			return false
		}
		switch {
		case output:
			c.addJSON(b.Text)
		case trusted:
			c.addTrusted(b.Text)
		default:
			c.add(b.Text)
		}
		if b.ResponsesOutputMessageContentRefusal != nil {
			if trusted {
				c.addTrusted(&b.Refusal)
			} else {
				c.add(&b.Refusal)
			}
		}
	}
	return true
}
