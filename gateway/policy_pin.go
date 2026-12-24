package gateway

import (
	"math"

	"github.com/maximhq/bifrost/core/schemas"

	"github.com/ahmedabdou14/o2router/internal/livepolicy"
)

// policyPin shows every plugin hook of a request the same policy revision. It is
// registered only with live policy, ahead of every other plugin, and its response
// hooks do nothing, so scrub still has the last word on errors.
type policyPin struct{ active *livepolicy.Publisher }

var (
	_ schemas.HTTPTransportPlugin = policyPin{}
	_ schemas.LLMPlugin           = policyPin{}
)

func (p policyPin) entry() pluginEntry {
	return pluginEntry{plugin: p, placement: schemas.PluginPlacementPreBuiltin, order: math.MinInt}
}

func (policyPin) GetName() string { return "o2router.policy" }
func (policyPin) Cleanup() error  { return nil }

// pinTransport copies the pin of the HTTP request onto the hook context. Bifrost
// hides the values of the pooled request from transport hooks, because only the
// pre hooks run while it is certain to belong to this caller.
func (p policyPin) pinTransport(ctx *schemas.BifrostContext) {
	s := livepolicy.From(ctx.Root().GetParentCtxWithUserValues())
	if s == nil {
		s = p.active.Current()
	}
	ctx.SetValue(livepolicy.Key, s)
}

// pinTurn covers contexts that Bifrost builds without the values of the HTTP
// request: WebSocket turns, and the setup steps of Realtime and Live sessions.
// Each one runs under the revision active when it starts.
func (p policyPin) pinTurn(ctx *schemas.BifrostContext) {
	if livepolicy.From(ctx) == nil {
		ctx.SetValue(livepolicy.Key, p.active.Current())
	}
}

func (p policyPin) HTTPTransportPreAuthHook(ctx *schemas.BifrostContext, _ *schemas.HTTPRequest) (*schemas.HTTPResponse, error) {
	p.pinTransport(ctx)
	return nil, nil
}

func (p policyPin) HTTPTransportPreHook(ctx *schemas.BifrostContext, _ *schemas.HTTPRequest) (*schemas.HTTPResponse, error) {
	p.pinTransport(ctx)
	return nil, nil
}

func (policyPin) HTTPTransportPostHook(*schemas.BifrostContext, *schemas.HTTPRequest, *schemas.HTTPResponse) error {
	return nil
}

func (policyPin) HTTPTransportResponseHeadersHook(*schemas.BifrostContext, *schemas.HTTPRequest, *schemas.HTTPResponseMetadata) error {
	return nil
}

func (policyPin) HTTPTransportStreamChunkHook(_ *schemas.BifrostContext, _ *schemas.HTTPRequest, chunk *schemas.BifrostStreamChunk) (*schemas.BifrostStreamChunk, error) {
	return chunk, nil
}

func (p policyPin) PreRequestHook(ctx *schemas.BifrostContext, _ *schemas.BifrostRequest) error {
	p.pinTurn(ctx)
	return nil
}

func (p policyPin) PreLLMHook(ctx *schemas.BifrostContext, req *schemas.BifrostRequest) (*schemas.BifrostRequest, *schemas.LLMPluginShortCircuit, error) {
	p.pinTurn(ctx)
	return req, nil, nil
}

func (policyPin) PostLLMHook(_ *schemas.BifrostContext, resp *schemas.BifrostResponse, err *schemas.BifrostError) (*schemas.BifrostResponse, *schemas.BifrostError, error) {
	return resp, err, nil
}
