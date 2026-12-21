package usage

import (
	"time"
	"uuid"

	"github.com/maximhq/bifrost/core/schemas"

	"github.com/ahmedabdou14/o2router/internal/identity"
)

type toolRecordKey struct{}

func (p *Plugin) PreMCPHook(ctx *schemas.BifrostContext, req *schemas.BifrostMCPRequest) (*schemas.BifrostMCPRequest, *schemas.MCPPluginShortCircuit, error) {
	ctx.SetValue(toolRecordKey{}, nil)
	if req == nil || !req.RequestType.IsExecuteTool() {
		return req, nil, nil
	}
	id := identity.FromContext(ctx)
	rec := &usageRecord{
		eventID: uuid.NewV7().String(), requestID: id.RequestID, startedAt: time.Now().UTC(),
		requestType: schemas.RequestType("mcp_tool_call"), tool: req.GetToolName(),
	}
	if parent, ok := ctx.Value(usageRecKey{}).(*usageRecord); ok {
		if id.VirtualKeyRaw == "" {
			id.VirtualKeyRaw = parent.headerVK
		}
		rec.callSiteID = parent.callSiteID
	}
	rec.id = id
	rec.state.Store(stateWaiting)
	ctx.SetValue(toolRecordKey{}, rec)
	root := ctx.Root()
	p.open.add(rec, root)
	rec.abandon.Watch(root, func() { p.abandon(root, rec) })
	return req, nil, nil
}

func (p *Plugin) PostMCPHook(ctx *schemas.BifrostContext, resp *schemas.BifrostMCPResponse, err *schemas.BifrostError) (*schemas.BifrostMCPResponse, *schemas.BifrostError, error) {
	rec, ok := ctx.Value(toolRecordKey{}).(*usageRecord)
	if !ok {
		return resp, err, nil
	}
	if _, won := rec.transitionToEnded(); won {
		defer p.release(rec)
		outcome := OutcomeSuccess
		switch {
		case ctx.Err() != nil:
			outcome = OutcomeCancelled
		case err != nil || toolFailed(resp):
			outcome = OutcomeFailed
		}
		p.emit(p.buildEvent(ctx, rec, outcome, nil))
	}
	return resp, err, nil
}

func toolFailed(resp *schemas.BifrostMCPResponse) bool {
	if resp == nil {
		return true
	}
	if m := resp.ChatMessage; m != nil && m.ChatToolMessage != nil && m.IsError != nil {
		return *m.IsError
	}
	if m := resp.ResponsesMessage; m != nil && m.ResponsesToolMessage != nil {
		return m.Error.IsError() || (m.Status != nil && *m.Status == "failed")
	}
	return false
}
