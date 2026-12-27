package usage

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/maximhq/bifrost/core/providers/openai"
	"github.com/maximhq/bifrost/core/schemas"
	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"

	"github.com/ahmedabdou14/o2router/internal/egress"
	"github.com/ahmedabdou14/o2router/internal/websearchctx"
)

const (
	defaultTokenizeTimeout = 2 * time.Second
	defaultMaxTextBytes    = 64 << 10
	maxTokenizeAnswerBytes = 2 << 20
)

// TokenCountRequest carries the resolved route and transient assistant text for exact tokenization.
type TokenCountRequest struct {
	Provider string
	Model    string
	Text     string
}

// TokenCounter counts exact output tokens for assistant text emitted before stream cancellation.
type TokenCounter interface {
	CountTokens(ctx context.Context, req TokenCountRequest) (int, error)
}

// PromptTokenCounter optionally counts the engine's chat-template or text prompt.
// The JSON body is transient and must not be retained after the call.
type PromptTokenCounter interface {
	CountPromptTokens(ctx context.Context, provider string, body json.RawMessage) (int, error)
}

// Bifrost can resolve a model alias after PreLLMHook. Use the same served
// model for both counts even when the prompt snapshot predates key selection.
func countServedPrompt(ctx context.Context, pc PromptTokenCounter, ev *Event, body []byte) (int, error) {
	if model := ev.tokenizerModel(); gjson.GetBytes(body, "model").String() != model {
		updated, err := sjson.SetBytes(body, "model", model)
		if err != nil {
			return 0, err
		}
		defer clear(updated)
		body = updated
	}
	return pc.CountPromptTokens(ctx, ev.Provider, body)
}

// CancelTokenizerConfig configures optional engine tokenization for cancelled streams.
type CancelTokenizerConfig struct {
	Enabled      bool              `json:"enabled,omitempty" yaml:"enabled,omitempty"`
	Endpoint     string            `json:"endpoint,omitempty" yaml:"endpoint,omitempty"`
	Endpoints    map[string]string `json:"endpoints,omitempty" yaml:"endpoints,omitempty"`
	Timeout      time.Duration     `json:"timeout,omitempty" yaml:"timeout,omitempty"`
	MaxTextBytes int               `json:"max_text_bytes,omitempty" yaml:"max_text_bytes,omitempty"`
	AllowHTTP    bool              `json:"allow_http,omitempty" yaml:"allow_http,omitempty"`
	Headers      map[string]string `json:"headers,omitempty" yaml:"headers,omitempty"`
}

// HTTPTokenCounter calls vLLM or SGLang compatible POST /tokenize endpoints.
type HTTPTokenCounter struct {
	client          *http.Client
	defaultEndpoint string
	endpoints       map[string]string
	headers         map[string]string
}

// NewHTTPTokenCounter validates cfg and builds an HTTPTokenCounter.
func NewHTTPTokenCounter(cfg CancelTokenizerConfig, client *http.Client) (*HTTPTokenCounter, error) {
	defaultEndpoint := strings.TrimSpace(cfg.Endpoint)
	endpoints := make(map[string]string, len(cfg.Endpoints))
	for k, v := range cfg.Endpoints {
		prov := strings.ToLower(strings.TrimSpace(k))
		if prov == "" {
			return nil, errors.New("usage: cancel_tokenizer provider key cannot be empty")
		}
		rawURL := strings.TrimSpace(v)
		if err := validateHTTPURL("cancel_tokenizer", rawURL, "", cfg.AllowHTTP); err != nil {
			return nil, fmt.Errorf("usage: %w", err)
		}
		endpoints[prov] = rawURL
	}
	if defaultEndpoint == "" && len(endpoints) == 0 {
		return nil, errors.New("usage: cancel_tokenizer requires endpoint or endpoints")
	}
	if defaultEndpoint != "" {
		if err := validateHTTPURL("cancel_tokenizer", defaultEndpoint, "", cfg.AllowHTTP); err != nil {
			return nil, fmt.Errorf("usage: %w", err)
		}
	}
	if client == nil {
		var err error
		client, err = egress.NewClient(egress.ApplyOperator(egress.Options{}, 15*time.Second))
		if err != nil {
			return nil, err
		}
	}
	return &HTTPTokenCounter{
		client:          client,
		defaultEndpoint: defaultEndpoint,
		endpoints:       endpoints,
		headers:         maps.Clone(cfg.Headers),
	}, nil
}

type tokenizeRequest struct {
	Model            string `json:"model,omitempty"`
	Prompt           string `json:"prompt"`
	AddSpecialTokens bool   `json:"add_special_tokens"`
}

type tokenizeResponse struct {
	Count  *int              `json:"count"`
	Tokens []json.RawMessage `json:"tokens"`
}

// CountTokens posts transient text to the configured /tokenize endpoint and parses count or tokens.
func (c *HTTPTokenCounter) CountTokens(ctx context.Context, req TokenCountRequest) (int, error) {
	if req.Text == "" {
		return 0, nil
	}
	body, err := json.Marshal(tokenizeRequest{
		Model:  req.Model,
		Prompt: req.Text,
	})
	if err != nil {
		return 0, fmt.Errorf("usage: cancel_tokenizer: marshal request: %w", err)
	}
	defer clear(body)
	return c.CountPromptTokens(ctx, req.Provider, body)
}

func (c *HTTPTokenCounter) CountPromptTokens(ctx context.Context, provider string, body json.RawMessage) (int, error) {
	endpoint, err := c.endpointFor(provider)
	if err != nil {
		return 0, err
	}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return 0, errors.New("usage: cancel_tokenizer: build request failed")
	}
	httpReq.Header.Set("Content-Type", "application/json")
	for k, v := range c.headers {
		httpReq.Header.Set(k, v)
	}

	resp, err := c.client.Do(httpReq)
	if err != nil {
		if ue, ok := errors.AsType[*url.Error](err); ok {
			err = ue.Err
		}
		return 0, fmt.Errorf("usage: cancel_tokenizer: post failed: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxSinkAnswerBytes))
		return 0, fmt.Errorf("usage: cancel_tokenizer: endpoint answered %d", resp.StatusCode)
	}
	return decodeTokenCount(io.LimitReader(resp.Body, maxTokenizeAnswerBytes))
}

func (c *HTTPTokenCounter) endpointFor(provider string) (string, error) {
	key := strings.ToLower(strings.TrimSpace(provider))
	if ep, ok := c.endpoints[key]; ok {
		return ep, nil
	}
	if c.defaultEndpoint != "" {
		return c.defaultEndpoint, nil
	}
	return "", fmt.Errorf("usage: cancel_tokenizer: no endpoint configured for provider %q", provider)
}

func decodeTokenCount(r io.Reader) (int, error) {
	var parsed tokenizeResponse
	if err := json.NewDecoder(r).Decode(&parsed); err != nil {
		return 0, fmt.Errorf("usage: cancel_tokenizer: decode response: %w", err)
	}
	if parsed.Count != nil {
		if *parsed.Count < 0 {
			return 0, fmt.Errorf("usage: cancel_tokenizer: negative token count %d", *parsed.Count)
		}
		return *parsed.Count, nil
	}
	if parsed.Tokens != nil {
		return len(parsed.Tokens), nil
	}
	return 0, errors.New("usage: cancel_tokenizer: response missing count or tokens")
}

func appendStreamDeltas(rec *usageRecord, resp *schemas.BifrostResponse, maxBytes int) {
	if resp == nil || maxBytes <= 0 {
		return
	}
	switch {
	case resp.ChatResponse != nil:
		appendChatChoiceDeltas(rec, resp.ChatResponse.Choices, maxBytes)
	case resp.TextCompletionResponse != nil:
		appendTextChoiceDeltas(rec, resp.TextCompletionResponse.Choices, maxBytes)
	case resp.ResponsesStreamResponse != nil:
		appendResponsesDelta(rec, resp.ResponsesStreamResponse, maxBytes)
	}
}

func appendChatChoiceDeltas(rec *usageRecord, choices []schemas.BifrostResponseChoice, maxBytes int) {
	for i := range choices {
		c := &choices[i]
		if t := c.TextCompletionResponseChoice; t != nil {
			appendPtrText(rec, t.Text, maxBytes)
		}
		s := c.ChatStreamResponseChoice
		if s == nil || s.Delta == nil {
			continue
		}
		d := s.Delta
		appendPtrText(rec, d.Content, maxBytes)
		appendPtrText(rec, d.Refusal, maxBytes)
		if d.Reasoning != nil && *d.Reasoning != "" {
			rec.appendStreamText(*d.Reasoning, maxBytes)
		} else {
			for j := range d.ReasoningDetails {
				appendPtrText(rec, d.ReasoningDetails[j].Text, maxBytes)
				appendPtrText(rec, d.ReasoningDetails[j].Summary, maxBytes)
			}
		}
		for j := range d.ToolCalls {
			appendPtrText(rec, d.ToolCalls[j].Function.Name, maxBytes)
			rec.appendStreamText(d.ToolCalls[j].Function.Arguments, maxBytes)
		}
	}
}

func appendTextChoiceDeltas(rec *usageRecord, choices []schemas.BifrostResponseChoice, maxBytes int) {
	for i := range choices {
		if t := choices[i].TextCompletionResponseChoice; t != nil {
			appendPtrText(rec, t.Text, maxBytes)
		}
	}
}

func appendResponsesDelta(rec *usageRecord, e *schemas.BifrostResponsesStreamResponse, maxBytes int) {
	if e.Type == schemas.ResponsesStreamResponseTypeOutputItemAdded && e.Item != nil && e.Item.ResponsesToolMessage != nil {
		appendPtrText(rec, e.Item.Name, maxBytes)
	}
	if e.Delta == nil || !isResponsesTextDelta(e.Type) {
		return
	}
	rec.appendStreamText(*e.Delta, maxBytes)
}

func isResponsesTextDelta(t schemas.ResponsesStreamResponseType) bool {
	switch t {
	case schemas.ResponsesStreamResponseTypeOutputTextDelta,
		schemas.ResponsesStreamResponseTypeRefusalDelta,
		schemas.ResponsesStreamResponseTypeReasoningTextDelta,
		schemas.ResponsesStreamResponseTypeReasoningSummaryTextDelta,
		schemas.ResponsesStreamResponseTypeFunctionCallArgumentsDelta,
		schemas.ResponsesStreamResponseTypeCustomToolCallInputDelta,
		schemas.ResponsesStreamResponseTypeMCPCallArgumentsDelta,
		schemas.ResponsesStreamResponseTypeCodeInterpreterCallCodeDelta,
		schemas.ResponsesStreamResponseTypeShellCallCommandDelta,
		schemas.ResponsesStreamResponseTypeApplyPatchCallOperationDiffDelta:
		return true
	default:
		return false
	}
}

func appendPtrText(rec *usageRecord, s *string, maxBytes int) {
	if s != nil && *s != "" {
		rec.appendStreamText(*s, maxBytes)
	}
}

// truncateUTF8Bytes trims s to at most limit bytes without splitting a multi-byte UTF-8 rune.
func truncateUTF8Bytes(s string, limit int) string {
	if limit <= 0 || len(s) == 0 {
		return ""
	}
	if len(s) <= limit {
		return s
	}
	n := limit
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

// Snapshot only the post-PII input used by the engine's template, not the
// raw transport body or the pooled Bifrost request. The caller owns the bytes.
func tokenizerPrompt(ctx *schemas.BifrostContext, req *schemas.BifrostRequest, model string) ([]byte, error) {
	var chat *openai.OpenAIChatRequest
	switch req.RequestType {
	case schemas.TextCompletionStreamRequest:
		r := req.TextCompletionRequest
		if r == nil || r.Input == nil {
			return nil, nil
		}
		prompt := r.Input.PromptStr
		if prompt == nil && len(r.Input.PromptArray) == 1 {
			prompt = &r.Input.PromptArray[0]
		}
		if prompt == nil {
			return nil, nil
		}
		return json.Marshal(tokenizeRequest{Model: model, Prompt: *prompt, AddSpecialTokens: true})
	case schemas.ChatCompletionStreamRequest:
		chat = openai.ToOpenAIChatRequest(ctx, req.ChatRequest)
	case schemas.ResponsesStreamRequest, schemas.WebSocketResponsesRequest:
		chat = responsesPrompt(ctx, req.ResponsesRequest)
	default:
		return nil, nil
	}
	if chat == nil {
		return nil, nil
	}
	prompt := &openai.OpenAIChatRequest{Model: model, Provider: chat.Provider, Messages: chat.Messages}
	prompt.Tools = chat.Tools
	return json.Marshal(prompt)
}

func responsesPrompt(ctx *schemas.BifrostContext, r *schemas.BifrostResponsesRequest) *openai.OpenAIChatRequest {
	if r == nil || len(r.Input) == 0 {
		return nil
	}
	// Counting only the visible suffix must not replace the provider's estimate.
	if r.Params != nil && (r.Params.PreviousResponseID != nil || r.Params.Conversation != nil) {
		return nil
	}
	chat := openai.ToOpenAIChatRequest(ctx, r.ToChatRequest())
	if chat == nil || schemas.ResolveBaseProvider(ctx, r.Provider) != schemas.VLLM || r.Params == nil || len(r.Params.Tools) == 0 {
		return chat
	}
	// Native Responses renders strict:false even when it was omitted.
	// Responses-to-chat engines instead render the chat tool as sent.
	sent := openai.ToOpenAIResponsesRequest(ctx, r)
	if sent == nil {
		return nil
	}
	chat.Tools = nil
	for _, tool := range sent.Tools {
		if t := tool.ToChatTool(); t != nil {
			chat.Tools = append(chat.Tools, *t)
		}
	}
	return chat
}

func exactStreamRequest(ctx *schemas.BifrostContext, req *schemas.BifrostRequest) (*schemas.BifrostRequest, *schemas.LLMPluginShortCircuit) {
	provider, _, _ := req.GetRequestFields()
	base := schemas.ResolveBaseProvider(ctx, provider)
	runningUsage := base == schemas.VLLM || base == schemas.SGL
	var multi bool
	switch {
	case req.RequestType == schemas.ChatCompletionStreamRequest && req.ChatRequest != nil:
		r := *req.ChatRequest
		var params schemas.ChatParameters
		if r.Params != nil {
			params = *r.Params
		}
		multi = params.N != nil && *params.N > 1
		if runningUsage {
			dup := *req
			params.ExtraParams = continuousUsage(params.ExtraParams)
			websearchctx.RebindProtectedExtraParams(ctx, params.ExtraParams)
			r.Params, dup.ChatRequest, req = &params, &r, &dup
		}
	case req.RequestType == schemas.TextCompletionStreamRequest && req.TextCompletionRequest != nil:
		r := *req.TextCompletionRequest
		var params schemas.TextCompletionParameters
		if r.Params != nil {
			params = *r.Params
		}
		multi = (params.N != nil && *params.N > 1) || (r.Input != nil && len(r.Input.PromptArray) > 1)
		if runningUsage {
			dup := *req
			params.ExtraParams = continuousUsage(params.ExtraParams)
			websearchctx.RebindProtectedExtraParams(ctx, params.ExtraParams)
			r.Params, dup.TextCompletionRequest, req = &params, &r, &dup
		}
	}
	if multi {
		return req, &schemas.LLMPluginShortCircuit{Error: &schemas.BifrostError{
			StatusCode: new(http.StatusBadRequest), AllowFallbacks: new(false),
			Error: &schemas.ErrorField{Message: "Cancelled stream tokenization requires a single prompt and a single choice."},
		}}
	}
	return req, nil
}

func continuousUsage(extra map[string]any) map[string]any {
	out := map[string]any{}
	maps.Copy(out, extra)
	options := map[string]any{}
	if current, ok := extra["stream_options"].(map[string]any); ok {
		maps.Copy(options, current)
	}
	options["continuous_usage_stats"] = true
	out["stream_options"] = options
	return out
}
