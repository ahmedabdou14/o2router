// Package websearchbridge defines the narrow interface between gateway/ and
// plugins/websearch so gateway can wire Bifrost seams without importing any
// plugin package.
package websearchbridge

import (
	"github.com/maximhq/bifrost/core/schemas"

	"github.com/ahmedabdou14/o2router/internal/livepolicy"
)

// ModelCapabilities holds ModelCatalog forced-choice predicates exposed via Bridge.
type ModelCapabilities struct {
	SupportsForcedToolChoice  func(defaultVal bool) bool
	ToolChoiceStructSupported func(defaultVal bool) bool
}

// SyntheticTool describes one gateway-injected web search tool anchored on
// Bifrost's internal MCP client.
type SyntheticTool struct {
	Name        string
	Description string
	ChatTool    schemas.ChatTool
}

// BootAlias captures one boot-pinned provider key alias target for a requested
// model so websearch can enforce wire-format capabilities and constraints before
// Bifrost resolves the key alias inside the worker.
type BootAlias struct {
	ModelID     string
	ModelName   string
	ModelFamily schemas.ModelFamily
}

// Bridge connects plugins/websearch to gateway-owned services without violating
// package import boundaries.
type Bridge interface {
	CurrentPolicySnapshot() *livepolicy.Snapshot
	BaseProvider(ctx *schemas.BifrostContext, p schemas.ModelProvider) schemas.ModelProvider
	BootAliases(ctx *schemas.BifrostContext, p schemas.ModelProvider, model string) []BootAlias
	PinReviewedBootAliases(ctx *schemas.BifrostContext, p schemas.ModelProvider, model string) []BootAlias
	RestoreReviewedBootKeys(ctx *schemas.BifrostContext)
	ModelCaps(ctx *schemas.BifrostContext, p schemas.ModelProvider, model string) ModelCapabilities
	HasPIIOutputGate() bool
	HasExpectedBodySHA256(ctx *schemas.BifrostContext) bool
	HasCodeModeMCPClients() bool
	StampCacheIsolation(ctx *schemas.BifrostContext)
	RestoreCacheIsolation(ctx *schemas.BifrostContext)
	IsCacheIsolated(ctx *schemas.BifrostContext) bool
	MaxAgentDepth() int
}

// Host is implemented by *websearch.Plugin so gateway/ can wire Bifrost seams
// without importing plugins/websearch directly.
type Host interface {
	SetBridge(b Bridge)
	AllowWebRTCRealtime() bool
	RequiresGatewayExecution() bool
	SyntheticTools() []SyntheticTool
	IsSyntheticToolName(name string) bool
	IsReservedToolName(name string) bool
	IsGatewayPolicyRestrictive() bool
	AllowsGatewayExecutionAnyPolicy(ctx *schemas.BifrostContext) bool
	ConsumeDiscovery(ctx *schemas.BifrostContext) []string
	InspectCacheGuard(ctx *schemas.BifrostContext, req *schemas.BifrostRequest)
	VerifyPostBuiltin(ctx *schemas.BifrostContext, req *schemas.BifrostRequest) (*schemas.BifrostRequest, *schemas.LLMPluginShortCircuit)
}
