package limits

import (
	"crypto/rand"

	"github.com/maximhq/bifrost/core/schemas"

	"github.com/ahmedabdou14/o2router/internal/budgetsubject"
	"github.com/ahmedabdou14/o2router/internal/identity"
	"github.com/ahmedabdou14/o2router/internal/livepolicy"
)

type toolRecordKey struct{}

func (p *Plugin) PreMCPHook(ctx *schemas.BifrostContext, req *schemas.BifrostMCPRequest) (*schemas.BifrostMCPRequest, *schemas.MCPPluginShortCircuit, error) {
	ctx.SetValue(toolRecordKey{}, nil)
	if req == nil || !req.RequestType.IsExecuteTool() {
		return req, nil, nil
	}
	if skip, _ := ctx.Value(schemas.BifrostContextKeySkipBudgetAndRateLimits).(bool); skip {
		return req, nil, nil
	}
	id := identity.FromContext(ctx)
	var tier string
	if parent, ok := ctx.Value(recordKey{}).(*trackedRequest); ok {
		tier = parent.priorityTier
		if id.VirtualKeyRaw == "" {
			id.VirtualKeyRaw = parent.headerVK
		}
	}
	scopes := toolScopes(livepolicy.Part(livepolicy.From(ctx), PluginName, p.policy).resolveScopes(id, budgetsubject.From(ctx)))
	if len(scopes) == 0 {
		return req, nil, nil
	}
	// Parallel tools may share their caller's request ID but never a lease.
	id.RequestID = rand.Text()
	rec := &trackedRequest{requestType: schemas.MCPToolExecutionRequest, priorityTier: tier}
	if sc := p.admitAndRecord(ctx, &schemas.BifrostRequest{RequestType: rec.requestType}, rec, id, scopes); sc != nil {
		return req, &schemas.MCPPluginShortCircuit{Error: sc.Error}, nil
	}
	ctx.SetValue(toolRecordKey{}, rec)
	return req, nil, nil
}

func toolScopes(scopes []ScopeLimit) []ScopeLimit {
	out := scopes[:0]
	for _, s := range scopes {
		var windows []WindowLimit
		for _, w := range s.Windows {
			if w.MaxRequests > 0 {
				windows = append(windows, WindowLimit{Window: w.Window, MaxRequests: w.MaxRequests})
			}
		}
		s.Windows, s.TokensPerMinute = windows, 0
		if s.RequestsPerMinute > 0 || s.MaxInFlight > 0 || len(s.Windows) > 0 {
			out = append(out, s)
		}
	}
	return out
}

func (p *Plugin) PostMCPHook(ctx *schemas.BifrostContext, resp *schemas.BifrostMCPResponse, err *schemas.BifrostError) (*schemas.BifrostMCPResponse, *schemas.BifrostError, error) {
	if rec, ok := ctx.Value(toolRecordKey{}).(*trackedRequest); ok {
		p.finishOnce(ctx, rec, 0, 0)
	}
	return resp, err, nil
}
