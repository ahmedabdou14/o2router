package usage

import (
	"context"
	"errors"
	"time"
)

// CloudEvents 1.0 attributes emitted by CloudEventsSink.
const (
	CloudEventSpecVersion    = "1.0"
	CloudEventSource         = "o2router/gateway"
	CloudEventType           = "o2router.usage.v1"
	CloudEventDataType       = "application/json"
	CloudEventMediaType      = "application/cloudevents+json"
	CloudEventBatchMediaType = "application/cloudevents-batch+json"
)

const timeLayout = "2006-01-02T15:04:05.000000Z07:00"

// Outcome constants recorded on settled usage events.
const (
	OutcomeSuccess   = "success"
	OutcomePartial   = "partial"
	OutcomeCancelled = "cancelled"
	OutcomeFailed    = "failed"
	OutcomeUnknown   = "unknown"
)

// TokenSource values name how a settled Event's token counts were produced
// when the provider did not report them. Empty means the provider did.
const (
	// TokenSourceEngineTokenize is an exact count of a cancelled stream's
	// output by the configured cancel_tokenizer engine.
	TokenSourceEngineTokenize = "engine_tokenize"
	// TokenSourceEstimate includes Bifrost estimates and output extrapolated
	// from a capped tokenizer sample.
	TokenSourceEstimate = "estimate"
)

// Event is one settled usage record (metadata, token counts, and catalog cost, never prompt content).
// ID is minted by O2 Router for each settled event and stays the same across delivery retries, so
// receivers deduplicate on it. RequestID is the request ID Bifrost carried, which a caller can set
// with x-request-id, so it must never be used to deduplicate. One logical request emits one event
// unless per_attempt is on, in which case each attempt has its own ID and the same RequestID.
type Event struct {
	ExecutionID        string    `json:"execution_id,omitempty"`
	ServedModel        string    `json:"served_model,omitempty"`
	ServedKey          string    `json:"served_key,omitempty"`
	ID                 string    `json:"id"`
	RequestID          string    `json:"request_id,omitempty"`
	ParentRequestID    string    `json:"parent_request_id,omitempty"`
	VirtualKeyID       string    `json:"virtual_key_id,omitempty"`
	TeamID             string    `json:"team_id,omitempty"`
	CustomerID         string    `json:"customer_id,omitempty"`
	UserID             string    `json:"user_id,omitempty"`
	CallSiteID         string    `json:"call_site_id,omitempty"`
	MCPToolCall        string    `json:"mcp_tool_call,omitempty"`
	SessionID          string    `json:"session_id,omitempty"`
	Tags               []string  `json:"tags,omitempty"`
	PIIEntities        int       `json:"pii_entities,omitempty"`
	Provider           string    `json:"provider"`
	Model              string    `json:"model"`
	RequestType        string    `json:"request_type"`
	Outcome            string    `json:"outcome"`
	AttemptIndex       int       `json:"attempt_index,omitempty"`
	InputTokens        int       `json:"input_tokens"`
	CachedInputTokens  int       `json:"cached_input_tokens"`
	CachedInputUnknown bool      `json:"cached_input_unknown,omitempty"`
	OutputTokens       int       `json:"output_tokens"`
	CountedTokens      int       `json:"counted_tokens,omitempty"`
	AudioSeconds       float64   `json:"audio_seconds,omitempty"`
	Characters         int       `json:"characters,omitempty"`
	ImageCount         int       `json:"image_count,omitempty"`
	WebSearchCalls     int       `json:"web_search_calls,omitempty"`
	CostMicroUSD       int64     `json:"cost_micro_usd"`
	WastedInputTokens  int       `json:"wasted_input_tokens,omitempty"`
	WastedOutputTokens int       `json:"wasted_output_tokens,omitempty"`
	WastedCostMicroUSD int64     `json:"wasted_cost_micro_usd,omitempty"`
	TokenSource        string    `json:"token_source,omitempty"`
	StartedAt          time.Time `json:"started_at"`
	EndedAt            time.Time `json:"ended_at"`
	LatencyMs          int64     `json:"latency_ms"`
}

// Subject returns the primary billing subject identifier for CloudEvents and metering systems.
func (e Event) Subject() string {
	for _, s := range []string{e.CustomerID, e.TeamID, e.VirtualKeyID, e.UserID} {
		if s != "" {
			return s
		}
	}
	return "default"
}

// HasTokens reports whether this event recorded any billable tokens.
func (e Event) HasTokens() bool {
	return e.InputTokens > 0 || e.CachedInputTokens > 0 || e.OutputTokens > 0 ||
		e.WastedInputTokens > 0 || e.WastedOutputTokens > 0
}

// CloudEvent represents a CloudEvents 1.0 JSON envelope compatible with OpenMeter and Kong Metering.
type CloudEvent struct {
	SpecVersion     string         `json:"specversion"`
	ID              string         `json:"id"`
	Source          string         `json:"source"`
	Type            string         `json:"type"`
	Subject         string         `json:"subject"`
	Time            string         `json:"time"`
	DataContentType string         `json:"datacontenttype"`
	Data            CloudEventData `json:"data"`
}

// CloudEventData is the o2router.usage.v1 payload inside a CloudEvent.
type CloudEventData struct {
	ExecutionID        string   `json:"execution_id,omitempty"`
	ServedModel        string   `json:"served_model,omitempty"`
	ServedKey          string   `json:"served_key,omitempty"`
	RequestID          string   `json:"request_id,omitempty"`
	ParentRequestID    string   `json:"parent_request_id,omitempty"`
	VirtualKeyID       string   `json:"virtual_key_id,omitempty"`
	TeamID             string   `json:"team_id,omitempty"`
	CustomerID         string   `json:"customer_id,omitempty"`
	UserID             string   `json:"user_id,omitempty"`
	CallSiteID         string   `json:"call_site_id,omitempty"`
	MCPToolCall        string   `json:"mcp_tool_call,omitempty"`
	SessionID          string   `json:"session_id,omitempty"`
	Tags               []string `json:"tags,omitempty"`
	PIIEntities        int      `json:"pii_entities,omitempty"`
	Provider           string   `json:"provider"`
	Model              string   `json:"model"`
	RequestType        string   `json:"request_type"`
	Outcome            string   `json:"outcome"`
	AttemptIndex       int      `json:"attempt_index,omitempty"`
	InputTokens        int      `json:"input_tokens"`
	CachedInputTokens  int      `json:"cached_input_tokens"`
	CachedInputUnknown bool     `json:"cached_input_unknown,omitempty"`
	OutputTokens       int      `json:"output_tokens"`
	CountedTokens      int      `json:"counted_tokens,omitempty"`
	AudioSeconds       float64  `json:"audio_seconds,omitempty"`
	Characters         int      `json:"characters,omitempty"`
	ImageCount         int      `json:"image_count,omitempty"`
	WebSearchCalls     int      `json:"web_search_calls,omitempty"`
	CostMicroUSD       int64    `json:"cost_micro_usd"`
	WastedInputTokens  int      `json:"wasted_input_tokens,omitempty"`
	WastedOutputTokens int      `json:"wasted_output_tokens,omitempty"`
	WastedCostMicroUSD int64    `json:"wasted_cost_micro_usd,omitempty"`
	TokenSource        string   `json:"token_source,omitempty"`
	StartedAt          string   `json:"started_at"`
	EndedAt            string   `json:"ended_at"`
	LatencyMs          int64    `json:"latency_ms"`
}

// NewCloudEvent converts a settled Event into a CloudEvents 1.0 envelope.
func NewCloudEvent(e Event) CloudEvent {
	ended := e.EndedAt.UTC().Format(timeLayout)
	return CloudEvent{
		SpecVersion:     CloudEventSpecVersion,
		ID:              e.ID,
		Source:          CloudEventSource,
		Type:            CloudEventType,
		Subject:         e.Subject(),
		Time:            ended,
		DataContentType: CloudEventDataType,
		Data: CloudEventData{
			ExecutionID:        e.ExecutionID,
			ServedModel:        e.ServedModel,
			ServedKey:          e.ServedKey,
			RequestID:          e.RequestID,
			ParentRequestID:    e.ParentRequestID,
			VirtualKeyID:       e.VirtualKeyID,
			TeamID:             e.TeamID,
			CustomerID:         e.CustomerID,
			UserID:             e.UserID,
			CallSiteID:         e.CallSiteID,
			MCPToolCall:        e.MCPToolCall,
			SessionID:          e.SessionID,
			Tags:               e.Tags,
			PIIEntities:        e.PIIEntities,
			Provider:           e.Provider,
			Model:              e.Model,
			RequestType:        e.RequestType,
			Outcome:            e.Outcome,
			AttemptIndex:       e.AttemptIndex,
			InputTokens:        e.InputTokens,
			CachedInputTokens:  e.CachedInputTokens,
			CachedInputUnknown: e.CachedInputUnknown,
			OutputTokens:       e.OutputTokens,
			CountedTokens:      e.CountedTokens,
			AudioSeconds:       e.AudioSeconds,
			Characters:         e.Characters,
			ImageCount:         e.ImageCount,
			WebSearchCalls:     e.WebSearchCalls,
			CostMicroUSD:       e.CostMicroUSD,
			WastedInputTokens:  e.WastedInputTokens,
			WastedOutputTokens: e.WastedOutputTokens,
			WastedCostMicroUSD: e.WastedCostMicroUSD,
			TokenSource:        e.TokenSource,
			StartedAt:          e.StartedAt.UTC().Format(timeLayout),
			EndedAt:            ended,
			LatencyMs:          e.LatencyMs,
		},
	}
}

// ErrBatchRefused indicates a receiver permanently rejected a batch (e.g. 400/413/422)
// without naming individual offending event IDs.
var ErrBatchRefused = errors.New("usage: batch refused")

// Sink delivers batches of settled usage events to a downstream metering or analytics system.
// Send returns the events the receiver refused, keyed by Event.ID, with the reason.
type Sink interface {
	Send(ctx context.Context, events []Event) (refused map[string]string, err error)
	Close() error
}
