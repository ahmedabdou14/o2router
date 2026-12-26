package websearch

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	bifrost "github.com/maximhq/bifrost/core"
	"github.com/maximhq/bifrost/core/schemas"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"

	"github.com/ahmedabdou14/o2router/internal/identity"
	"github.com/ahmedabdou14/o2router/internal/websearchctx"
)

type searchToolArgs struct {
	Query      string   `json:"query"`
	MaxResults int      `json:"max_results"`
	Domains    []string `json:"domains"`
	TimeRange  string   `json:"time_range"`
	Country    string   `json:"country"`
}

type backendCallResult struct {
	resp SearchResponse
	err  error
}

// PreMCPHook authorizes and executes gateway-managed synthetic web search tools,
// short-circuiting before limits (-500), mcpguard (-400), and real MCP servers.
func (p *Plugin) PreMCPHook(
	ctx *schemas.BifrostContext,
	req *schemas.BifrostMCPRequest,
) (outReq *schemas.BifrostMCPRequest, outSC *schemas.MCPPluginShortCircuit, outErr error) {
	if ctx == nil || req == nil || !req.RequestType.IsExecuteTool() {
		return req, nil, nil
	}
	rawTool := req.GetToolName()
	modelTool, matched := p.matchSyntheticMCPTool(req.ClientName, rawTool)
	if !matched {
		return req, nil, nil
	}

	defer func() {
		if r := recover(); r != nil {
			p.logger.Error("websearch PreMCPHook recovered panic", "tool", modelTool)
			outReq = req
			outSC = buildMCPToolResult(req, rawTool, "web search failed due to an internal error", true)
			outErr = nil
		}
	}()

	decision, sc := p.authorizeMCPCall(ctx, req, rawTool, modelTool)
	if sc != nil {
		return req, sc, nil
	}

	eff, toolSpec, deniedMsg := p.tightenMidLoopPolicy(ctx, decision, modelTool)
	if deniedMsg != "" {
		p.recordBackendCall(modelTool, "", "policy_denied")
		return req, buildMCPToolResult(req, rawTool, deniedMsg, true), nil
	}

	if !p.consumeSearchBudget(ctx, decision, eff, toolSpec) {
		p.recordBackendCall(modelTool, "", "budget_exceeded")
		return req, buildMCPToolResult(req, rawTool, "search budget exceeded", true), nil
	}

	if tracker := websearchctx.Tracker(ctx); tracker != nil {
		tracker.MarkExecuted()
	}

	searchReq, parseErr := p.parseSearchToolArgs(req, decision, eff, toolSpec)
	if parseErr != nil {
		p.recordBackendCall(modelTool, "", "invalid_args")
		return req, buildMCPToolResult(req, rawTool, parseErr.Error(), true), nil
	}

	chain := p.resolveToolChain(decision, eff, toolSpec)
	backends := p.filterEligibleBackends(chain, eff.VPCOnly)
	if len(backends) == 0 {
		msg := "no search backend available"
		if eff.VPCOnly {
			msg = "no VPC-safe search backend available"
		}
		p.recordBackendCall(modelTool, "", "no_backend")
		return req, buildMCPToolResult(req, rawTool, msg, true), nil
	}

	return req, p.executeBoundedSearch(ctx, req, decision, rawTool, modelTool, eff, searchReq, backends), nil
}

// PostMCPHook passes MCP responses through unchanged.
func (p *Plugin) PostMCPHook(
	_ *schemas.BifrostContext,
	resp *schemas.BifrostMCPResponse,
	bifrostErr *schemas.BifrostError,
) (*schemas.BifrostMCPResponse, *schemas.BifrostError, error) {
	return resp, bifrostErr, nil
}

func (p *Plugin) matchSyntheticMCPTool(clientName, rawTool string) (string, bool) {
	prefix := websearchctx.ReservedMCPClientKey + "-"
	if modelTool, ok := strings.CutPrefix(rawTool, prefix); ok {
		if _, exists := p.toolByName[modelTool]; exists {
			return modelTool, true
		}
	}
	if clientName == websearchctx.ReservedMCPClientKey {
		if _, exists := p.toolByName[rawTool]; exists {
			return rawTool, true
		}
	}
	return "", false
}

func (p *Plugin) authorizeMCPCall(
	ctx *schemas.BifrostContext,
	req *schemas.BifrostMCPRequest,
	rawTool, modelTool string,
) (*attemptDecision, *schemas.MCPPluginShortCircuit) {
	kind := bifrost.MCPToolCallKindOf(ctx, websearchctx.ReservedMCPClientKey, rawTool)
	decision := decisionFromContext(ctx)
	if kind != schemas.MCPToolCallKindInjected || decision == nil || !decision.isExecutable(ctx) {
		return nil, denyMCPDirectCall("Direct execution of internal websearch tools is forbidden.")
	}
	if _, ok := decision.authorizedTools[modelTool]; !ok {
		return nil, denyMCPDirectCall(fmt.Sprintf("Tool %q is not authorized for this attempt.", modelTool))
	}
	_ = req
	return decision, nil
}

func denyMCPDirectCall(msg string) *schemas.MCPPluginShortCircuit {
	code := "policy_websearch_direct_call_denied"
	return &schemas.MCPPluginShortCircuit{
		Error: &schemas.BifrostError{
			IsBifrostError: true,
			StatusCode:     new(http.StatusForbidden),
			AllowFallbacks: new(false),
			Error: &schemas.ErrorField{
				Type:    new(code),
				Code:    new(code),
				Message: msg,
			},
		},
	}
}

func (p *Plugin) tightenMidLoopPolicy(
	ctx *schemas.BifrostContext,
	decision *attemptDecision,
	modelTool string,
) (EffectivePolicy, SyntheticToolSpec, string) {
	spec := decision.authorizedTools[modelTool]
	eff := decision.pinnedPolicy

	liveCP := p.currentPolicy()
	if liveCP != nil {
		liveEff := liveCP.Evaluate(identity.Resolved(ctx), decision.targetProvider)
		eff = Tighten(eff, liveEff)
	}
	if eff.SearchDenied() {
		return eff, spec, "search denied by live policy"
	}
	if denied, unknown := CheckSensitivity(eff, decision.jwtSensitivity, decision.edgeInput); denied || unknown {
		return eff, spec, "search denied by sensitivity policy"
	}
	if len(spec.AllowedDomains) > 0 {
		eff.AllowedDomains, eff.AllowedDomainsDenyAll = intersectDomainLists(
			eff.AllowedDomains, eff.AllowedDomainsDenyAll, spec.AllowedDomains,
		)
	}
	if len(spec.BlockedDomains) > 0 {
		eff.BlockedDomains = unionDomainLists(eff.BlockedDomains, spec.BlockedDomains)
	}
	if eff.AllowedDomainsDenyAll {
		return eff, spec, "search denied by domain policy"
	}
	return eff, spec, ""
}

func (p *Plugin) consumeSearchBudget(
	ctx *schemas.BifrostContext,
	decision *attemptDecision,
	eff EffectivePolicy,
	spec SyntheticToolSpec,
) bool {
	budget := eff.GatewayBudget()
	if spec.MaxUses != nil && *spec.MaxUses < budget {
		budget = *spec.MaxUses
	}
	if decision != nil && decision.clientOpts.maxUses != nil && *decision.clientOpts.maxUses < budget {
		budget = *decision.clientOpts.maxUses
	}
	if budget <= 0 {
		return false
	}
	if state, _ := ctx.Value(requestStateKey{}).(*requestState); state != nil {
		return int(state.usesCount.Add(1)) <= budget
	}
	return int(decision.fallbackUses.Add(1)) <= budget
}

func (p *Plugin) parseSearchToolArgs(
	req *schemas.BifrostMCPRequest,
	decision *attemptDecision,
	eff EffectivePolicy,
	spec SyntheticToolSpec,
) (SearchRequest, error) {
	args, err := decodeToolArgs(req.GetToolArguments())
	if err != nil {
		return SearchRequest{}, errors.New("invalid search arguments")
	}
	query := strings.TrimSpace(args.Query)
	if query == "" {
		return SearchRequest{}, errors.New("search query is required")
	}
	var clientOpts clientSearchOptions
	if decision != nil {
		clientOpts = decision.clientOpts
	}
	maxRes := contextSizeMaxResults(clientOpts.contextSize, p.cfg.MaxResults)
	if args.MaxResults > 0 && args.MaxResults < maxRes {
		maxRes = args.MaxResults
	}
	allowed := slices.Clone(eff.AllowedDomains)
	denyAll := eff.AllowedDomainsDenyAll
	if len(args.Domains) > 0 {
		allowed, denyAll = intersectDomainLists(allowed, denyAll, args.Domains)
		if denyAll {
			return SearchRequest{}, errors.New("requested domains are disallowed by policy")
		}
	}
	country := strings.TrimSpace(args.Country)
	if country == "" {
		country = clientOpts.country
	}
	timeRange := normalizeTimeRange(args.TimeRange)
	if timeRange == "" {
		timeRange = clientOpts.timeRange
	}
	_ = spec
	return SearchRequest{
		Query:          query,
		MaxResults:     maxRes,
		AllowedDomains: allowed,
		BlockedDomains: slices.Clone(eff.BlockedDomains),
		Country:        country,
		TimeRange:      timeRange,
	}, nil
}

func decodeToolArgs(raw any) (searchToolArgs, error) {
	var args searchToolArgs
	switch v := raw.(type) {
	case nil:
		return args, nil
	case *string:
		if v == nil || strings.TrimSpace(*v) == "" {
			return args, nil
		}
		err := json.Unmarshal([]byte(*v), &args)
		return args, err
	case string:
		if strings.TrimSpace(v) == "" {
			return args, nil
		}
		err := json.Unmarshal([]byte(v), &args)
		return args, err
	case []byte:
		if len(v) == 0 {
			return args, nil
		}
		err := json.Unmarshal(v, &args)
		return args, err
	default:
		b, err := json.Marshal(v)
		if err != nil {
			return args, err
		}
		err = json.Unmarshal(b, &args)
		return args, err
	}
}

func normalizeTimeRange(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case timeRangeDay, timeRangeWeek, timeRangeMonth, timeRangeYear:
		return strings.ToLower(strings.TrimSpace(raw))
	default:
		return ""
	}
}

func (p *Plugin) resolveToolChain(decision *attemptDecision, eff EffectivePolicy, spec SyntheticToolSpec) []string {
	if !spec.IsCanonical && len(spec.Chain) > 0 {
		if len(decision.overrideChain) > 0 {
			return intersectChain(spec.Chain, decision.overrideChain)
		}
		return spec.Chain
	}
	if len(decision.overrideChain) > 0 {
		return decision.overrideChain
	}
	return eff.Chain
}

func (p *Plugin) executeBoundedSearch(
	ctx *schemas.BifrostContext,
	req *schemas.BifrostMCPRequest,
	decision *attemptDecision,
	rawTool, modelTool string,
	eff EffectivePolicy,
	searchReq SearchRequest,
	backends []registeredBackend,
) *schemas.MCPPluginShortCircuit {
	start := time.Now()
	callCtx, cancel := context.WithTimeout(ctx, p.cfg.PerCallTimeout)
	defer cancel()

	select {
	case p.searchSem <- struct{}{}:
	case <-callCtx.Done():
		p.recordBackendCall(modelTool, "", "cancelled")
		return buildMCPToolResult(req, rawTool, cancelledErrorText(callCtx.Err()), true)
	}

	chain := applyMiddlewares(&chainBackend{backends: backends, cooldowns: p.cooldowns}, p.chainMWs)
	ch := make(chan backendCallResult, 1)
	go func() {
		defer func() {
			if r := recover(); r != nil {
				p.logger.Error("websearch backend recovered panic", "tool", modelTool)
				ch <- backendCallResult{err: errors.New("search backend panicked")}
			}
			// Hold the semaphore slot until the backend goroutine genuinely exits
			// so misbehaving backends that ignore ctx.Done() cannot spawn unboundedly.
			<-p.searchSem
		}()
		resp, err := chain.Search(callCtx, searchReq)
		ch <- backendCallResult{resp: resp, err: err}
	}()

	select {
	case res := <-ch:
		return p.finishSearchResult(ctx, req, decision, rawTool, modelTool, eff, searchReq, res, time.Since(start))
	case <-callCtx.Done():
		p.abandonedCount.Add(1)
		if p.metrics.backendAbandonedTotal != nil {
			p.metrics.backendAbandonedTotal.Add(context.Background(), 1,
				metric.WithAttributes(attribute.String("tool", modelTool)))
		}
		p.logger.Warn("websearch backend call abandoned after context deadline or cancellation",
			"tool", modelTool,
			"latency_ms", time.Since(start).Milliseconds())
		p.recordBackendCall(modelTool, "", "abandoned")
		return buildMCPToolResult(req, rawTool, cancelledErrorText(callCtx.Err()), true)
	}
}

func (p *Plugin) finishSearchResult(
	ctx *schemas.BifrostContext,
	req *schemas.BifrostMCPRequest,
	decision *attemptDecision,
	rawTool, modelTool string,
	eff EffectivePolicy,
	searchReq SearchRequest,
	res backendCallResult,
	latency time.Duration,
) *schemas.MCPPluginShortCircuit {
	callID := ""
	if ptr := extractToolCallID(req); ptr != nil {
		callID = *ptr
	}
	if res.err != nil {
		status := "error"
		msg := "web search backend error"
		if errors.Is(res.err, context.DeadlineExceeded) {
			status = "timeout"
			msg = "search timed out"
		} else if errors.Is(res.err, context.Canceled) {
			status = "cancelled"
			msg = "search cancelled"
		}
		decision.recordSearchCall(callID, searchReq.Query, "failed", nil)
		p.recordBackendCall(modelTool, res.resp.Provider, status)
		p.logSearchAudit("gateway", res.resp.Provider, modelTool, 0, status, latency)
		return buildMCPToolResult(req, rawTool, msg, true)
	}

	encoded, kept := sanitizeResultsDetailed(
		res.resp,
		searchReq.AllowedDomains,
		eff.AllowedDomainsDenyAll,
		searchReq.BlockedDomains,
		searchReq.MaxResults,
		p.cfg.MaxOutputBytes,
	)
	decision.recordSearchCall(callID, searchReq.Query, "completed", kept)
	if state, _ := ctx.Value(requestStateKey{}).(*requestState); state != nil {
		state.setOutcome("gateway", res.resp.Provider, modelTool)
	}
	p.recordBackendCall(modelTool, res.resp.Provider, "ok")
	p.logSearchAudit("gateway", res.resp.Provider, modelTool, len(kept), "ok", latency)
	return buildMCPToolResult(req, rawTool, encoded, false)
}

func cancelledErrorText(err error) string {
	if errors.Is(err, context.DeadlineExceeded) {
		return "search timed out"
	}
	return "search cancelled"
}

func buildMCPToolResult(req *schemas.BifrostMCPRequest, rawTool, text string, isErr bool) *schemas.MCPPluginShortCircuit {
	callID := extractToolCallID(req)
	var isErrPtr *bool
	if isErr {
		isErrPtr = new(true)
	}
	toolMsg := &schemas.ChatMessage{
		Role:    schemas.ChatMessageRoleTool,
		Content: &schemas.ChatMessageContent{ContentStr: new(text)},
		ChatToolMessage: &schemas.ChatToolMessage{
			ToolCallID: callID,
			IsError:    isErrPtr,
		},
	}

	var resp *schemas.BifrostMCPResponse
	if req.RequestType == schemas.MCPRequestTypeResponsesToolCall {
		resp = &schemas.BifrostMCPResponse{
			ResponsesMessage: schemas.ToolResultForResponses(toolMsg).ToResponsesToolMessage(),
		}
	} else {
		resp = &schemas.BifrostMCPResponse{
			ChatMessage: toolMsg,
		}
	}
	resp.PopulateExtraFields(req.RequestType, websearchctx.ReservedMCPClientKey, rawTool)
	return &schemas.MCPPluginShortCircuit{Response: resp}
}

func extractToolCallID(req *schemas.BifrostMCPRequest) *string {
	if req == nil {
		return nil
	}
	if req.ChatAssistantMessageToolCall != nil && req.ID != nil {
		return new(*req.ID)
	}
	if req.ResponsesToolMessage != nil && req.CallID != nil {
		return new(*req.CallID)
	}
	return nil
}

func (p *Plugin) recordBackendCall(tool, provider, status string) {
	if p.metrics.backendCallsTotal == nil {
		return
	}
	p.metrics.backendCallsTotal.Add(context.Background(), 1,
		metric.WithAttributes(
			attribute.String("tool", tool),
			attribute.String("provider", provider),
			attribute.String("outcome", status),
		))
}

func (p *Plugin) logSearchAudit(mode, provider, tool string, resultCount int, status string, latency time.Duration) {
	p.logger.Info("websearch execution completed",
		"mode", mode,
		"provider", provider,
		"tool", tool,
		"result_count", resultCount,
		"status", status,
		"latency_ms", latency.Milliseconds())
}
