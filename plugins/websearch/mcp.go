package websearch

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	bifrost "github.com/maximhq/bifrost/core"
	"github.com/maximhq/bifrost/core/schemas"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"

	"github.com/ahmedabdou14/o2router/internal/identity"
	"github.com/ahmedabdou14/o2router/internal/websearchctx"
)

const statusPolicyDenied = "policy_denied"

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
func (p *Plugin) PreMCPHook(ctx *schemas.BifrostContext, req *schemas.BifrostMCPRequest) (outReq *schemas.BifrostMCPRequest, outSC *schemas.MCPPluginShortCircuit, outErr error) {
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
			p.logger.Error("websearch PreMCPHook recovered panic", "tool", modelTool, "panic_type", fmt.Sprintf("%T", r))
			outReq, outSC, outErr = req, buildMCPToolResult(req, rawTool, "web search failed due to an internal error", true), nil
		}
	}()

	decision, sc := p.authorizeMCPCall(ctx, rawTool, modelTool)
	if sc != nil {
		return req, sc, nil
	}
	eff, toolSpec, status, deniedMsg := p.tightenMidLoopPolicy(ctx, decision, modelTool)
	if deniedMsg != "" {
		p.recordBackendCall(modelTool, "", status)
		return req, buildMCPToolResult(req, rawTool, deniedMsg, true), nil
	}
	used, ok := p.consumeSearchBudget(ctx, decision, eff, toolSpec)
	if !ok {
		p.recordBackendCall(modelTool, "", "budget_exceeded")
		return req, buildMCPToolResult(req, rawTool, "search budget exceeded", true), nil
	}
	searchReq, parseErr := p.parseSearchToolArgs(req, decision, eff)
	if parseErr != nil {
		p.recordBackendCall(modelTool, "", "invalid_args")
		return req, buildMCPToolResult(req, rawTool, parseErr.Error(), true), nil
	}
	if _, _, _, status, msg := p.checkLiveExecution(ctx, decision, modelTool, used, searchReq, ""); msg != "" {
		p.recordBackendCall(modelTool, "", status)
		return req, buildMCPToolResult(req, rawTool, msg, true), nil
	}
	return req, p.executeBoundedSearch(ctx, req, decision, rawTool, modelTool, searchReq, used), nil
}

// PostMCPHook passes MCP responses through unchanged.
func (p *Plugin) PostMCPHook(_ *schemas.BifrostContext, resp *schemas.BifrostMCPResponse, bifrostErr *schemas.BifrostError) (*schemas.BifrostMCPResponse, *schemas.BifrostError, error) {
	return resp, bifrostErr, nil
}

func (p *Plugin) matchSyntheticMCPTool(clientName, rawTool string) (string, bool) {
	if modelTool, ok := strings.CutPrefix(rawTool, websearchctx.ReservedMCPClientKey+"-"); ok {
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

func (p *Plugin) authorizeMCPCall(ctx *schemas.BifrostContext, rawTool, modelTool string) (*attemptDecision, *schemas.MCPPluginShortCircuit) {
	kind := bifrost.MCPToolCallKindOf(ctx, websearchctx.ReservedMCPClientKey, rawTool)
	decision := decisionFromContext(ctx)
	if kind != schemas.MCPToolCallKindInjected || decision == nil || !decision.isExecutable(ctx) {
		return nil, p.denyMCPDirectCall(modelTool, "Direct execution of internal websearch tools is forbidden.")
	}
	if _, ok := decision.authorizedTools[modelTool]; !ok {
		return nil, p.denyMCPDirectCall(modelTool, fmt.Sprintf("Tool %q is not authorized for this attempt.", modelTool))
	}
	return decision, nil
}

func (p *Plugin) denyMCPDirectCall(tool, msg string) *schemas.MCPPluginShortCircuit {
	p.deniedCount.Add(1)
	p.recordBackendCall(tool, "", "direct_call_denied")
	code := "policy_websearch_direct_call_denied"
	return &schemas.MCPPluginShortCircuit{
		Error: &schemas.BifrostError{
			IsBifrostError: true, StatusCode: new(http.StatusForbidden), AllowFallbacks: new(false),
			Error: &schemas.ErrorField{Type: new(code), Code: new(code), Message: msg},
		},
	}
}

func checkMidLoopPolicyAllowed(eff EffectivePolicy, decision *attemptDecision, live bool) string {
	if eff.IdentityUnresolved {
		if live {
			return "search denied: caller identity unresolved under live policy"
		}
		return "search denied: caller identity unresolved"
	}
	if eff.SearchDenied() || modeBits(eff.Mode, eff.VPCOnly)&modeBitGateway == 0 {
		if live {
			return "search denied by live policy"
		}
		return "search denied by policy"
	}
	if denied, unknown := CheckSensitivity(eff, decision.jwtSensitivity, decision.edgeInput); denied || unknown {
		if live {
			return "search denied by live sensitivity policy"
		}
		return "search denied by sensitivity policy"
	}
	return ""
}

func (p *Plugin) tightenMidLoopPolicy(ctx *schemas.BifrostContext, decision *attemptDecision, modelTool string) (EffectivePolicy, SyntheticToolSpec, string, string) {
	if decision == nil {
		return EffectivePolicy{}, SyntheticToolSpec{}, statusPolicyDenied, "search denied: missing attempt authorization"
	}
	spec := decision.authorizedTools[modelTool]
	if msg := checkMidLoopPolicyAllowed(decision.pinnedPolicy, decision, false); msg != "" {
		return decision.pinnedPolicy, spec, statusPolicyDenied, msg
	}
	liveCP := p.currentPolicyStrict()
	liveEff := liveCP.Evaluate(identity.Resolved(ctx), resolvePolicyTarget(liveCP, decision.actualProvider, decision.baseProvider))
	if msg := checkMidLoopPolicyAllowed(liveEff, decision, true); msg != "" {
		return liveEff, spec, statusPolicyDenied, msg
	}
	eff := Tighten(decision.pinnedPolicy, liveEff)
	if eff.SearchDenied() || modeBits(eff.Mode, eff.VPCOnly)&modeBitGateway == 0 {
		return eff, spec, statusPolicyDenied, "search denied by live policy"
	}
	if len(spec.AllowedDomains) > 0 {
		eff.AllowedDomains, eff.AllowedDomainsDenyAll = intersectDomainLists(eff.AllowedDomains, eff.AllowedDomainsDenyAll, spec.AllowedDomains)
	}
	if len(spec.BlockedDomains) > 0 {
		eff.BlockedDomains = unionDomainLists(eff.BlockedDomains, spec.BlockedDomains)
	}
	eff.AllowedDomains, eff.AllowedDomainsDenyAll, eff.BlockedDomains = pruneDomainFilters(eff.AllowedDomains, eff.AllowedDomainsDenyAll, eff.BlockedDomains)
	if eff.AllowedDomainsDenyAll {
		return eff, spec, statusPolicyDenied, "search denied by domain policy"
	}
	return eff, spec, "", ""
}

// checkLiveExecution enforces live policy, budget, domain narrowing, and backend/VPC
// eligibility across every execution checkpoint (pre-queue, post-queue, per-failover, pre-return).
func (p *Plugin) checkLiveExecution(ctx *schemas.BifrostContext, decision *attemptDecision, modelTool string, used int, req SearchRequest, requireProvider string) (SearchRequest, []string, bool, string, string) {
	eff, spec, status, msg := p.tightenMidLoopPolicy(ctx, decision, modelTool)
	if msg != "" {
		return req, nil, false, status, msg
	}
	if used > effectiveSearchBudget(decision, eff, spec) {
		return req, nil, false, "budget_exceeded", "search budget exceeded under live policy"
	}
	allowed, denyAll := slices.Clone(req.AllowedDomains), eff.AllowedDomainsDenyAll
	if len(eff.AllowedDomains) > 0 {
		allowed, denyAll = intersectDomainLists(allowed, denyAll, eff.AllowedDomains)
	}
	blocked := unionDomainLists(req.BlockedDomains, eff.BlockedDomains)
	if allowed, denyAll, blocked = pruneDomainFilters(allowed, denyAll, blocked); denyAll {
		return req, nil, false, statusPolicyDenied, "search denied by live domain policy"
	}
	req.AllowedDomains, req.BlockedDomains = allowed, blocked
	chain := resolveToolChainFor(eff.Chain, spec, decision.overrideChain)
	if requireProvider != "" {
		if !p.registry.HasProvider(requireProvider) || !slices.Contains(chain, requireProvider) || (eff.VPCOnly && !p.registry.IsVPCSafe(requireProvider)) {
			return req, nil, false, statusPolicyDenied, "search provider denied by live policy"
		}
		return req, []string{requireProvider}, eff.VPCOnly, "", ""
	}
	if !p.registry.HasEligible(chain, eff.VPCOnly) {
		if eff.VPCOnly {
			return req, nil, false, "no_backend", "no VPC-safe search backend available"
		}
		return req, nil, false, "no_backend", "no search backend available"
	}
	return req, chain, eff.VPCOnly, "", ""
}

func effectiveSearchBudget(decision *attemptDecision, eff EffectivePolicy, spec SyntheticToolSpec) int {
	budget := eff.GatewayBudget()
	if spec.MaxUses != nil && *spec.MaxUses < budget {
		budget = *spec.MaxUses
	}
	if decision != nil && decision.clientOpts.maxUses != nil && *decision.clientOpts.maxUses < budget {
		budget = *decision.clientOpts.maxUses
	}
	return budget
}

func (p *Plugin) consumeSearchBudget(ctx *schemas.BifrostContext, decision *attemptDecision, eff EffectivePolicy, spec SyntheticToolSpec) (int, bool) {
	budget := effectiveSearchBudget(decision, eff, spec)
	if budget <= 0 {
		return 0, false
	}
	if state, _ := ctx.Value(requestStateKey{}).(*requestState); state != nil {
		used := int(state.usesCount.Add(1))
		return used, used <= budget
	}
	used := int(decision.fallbackUses.Add(1))
	return used, used <= budget
}

func (p *Plugin) parseSearchToolArgs(req *schemas.BifrostMCPRequest, decision *attemptDecision, eff EffectivePolicy) (SearchRequest, error) {
	args, err := decodeToolArgs(req.GetToolArguments())
	if err != nil {
		return SearchRequest{}, errors.New("invalid search arguments")
	}
	query := strings.TrimSpace(args.Query)
	if query == "" {
		return SearchRequest{}, errors.New("search query is required")
	}
	var co clientSearchOptions
	if decision != nil {
		co = decision.clientOpts
	}
	maxRes := contextSizeMaxResults(co.contextSize, p.cfg.MaxResults)
	if args.MaxResults > 0 && args.MaxResults < maxRes {
		maxRes = args.MaxResults
	}
	allowed, denyAll, blocked := slices.Clone(eff.AllowedDomains), eff.AllowedDomainsDenyAll, slices.Clone(eff.BlockedDomains)
	if len(args.Domains) > 0 {
		valid, err := validateAndNormalizeDomainList(args.Domains)
		if err != nil {
			return SearchRequest{}, err
		}
		allowed, denyAll = intersectDomainLists(allowed, denyAll, valid)
	}
	if allowed, denyAll, blocked = pruneDomainFilters(allowed, denyAll, blocked); denyAll {
		return SearchRequest{}, errors.New("requested domains are disallowed by policy")
	}
	country, err := normalizeCountryCode(args.Country)
	if err != nil {
		return SearchRequest{}, err
	}
	if country == "" {
		country = co.country
	}
	tr := normalizeTimeRange(args.TimeRange)
	if tr == "" {
		tr = co.timeRange
	}
	return SearchRequest{Query: query, MaxResults: maxRes, AllowedDomains: allowed, BlockedDomains: blocked, Country: country, TimeRange: tr}, nil
}

func decodeToolArgs(raw any) (searchToolArgs, error) {
	var args searchToolArgs
	var data []byte
	switch v := raw.(type) {
	case nil:
		return args, nil
	case *string:
		if v == nil || strings.TrimSpace(*v) == "" {
			return args, nil
		}
		data = []byte(*v)
	case string:
		if strings.TrimSpace(v) == "" {
			return args, nil
		}
		data = []byte(v)
	case []byte:
		if len(v) == 0 {
			return args, nil
		}
		data = v
	default:
		b, err := json.Marshal(v)
		if err != nil {
			return args, err
		}
		data = b
	}
	return args, json.Unmarshal(data, &args)
}

func normalizeTimeRange(raw string) string {
	switch s := strings.ToLower(strings.TrimSpace(raw)); s {
	case timeRangeDay, timeRangeWeek, timeRangeMonth, timeRangeYear:
		return s
	default:
		return ""
	}
}

func attemptOutcome(err error) string {
	switch {
	case err == nil:
		return "ok"
	case errors.Is(err, context.DeadlineExceeded):
		return "timeout"
	case errors.Is(err, context.Canceled):
		return "cancelled"
	default:
		return "error"
	}
}

func (p *Plugin) executeBoundedSearch(ctx *schemas.BifrostContext, req *schemas.BifrostMCPRequest, decision *attemptDecision, rawTool, modelTool string, searchReq SearchRequest, used int) *schemas.MCPPluginShortCircuit {
	start := p.registry.Now()
	callCtx, cancel := context.WithTimeout(ctx, p.cfg.PerCallTimeout)
	defer cancel()

	if err := p.searchSem.Acquire(callCtx, 1); err != nil {
		p.recordBackendCall(modelTool, "", "cancelled")
		return buildMCPToolResult(req, rawTool, cancelledErrorText(err), true)
	}
	var releaseOnce sync.Once
	release := func() {
		releaseOnce.Do(func() {
			p.recordInFlight(-1)
			p.searchSem.Release(1)
		})
	}
	handedOff := false
	p.recordInFlight(1)
	defer func() {
		if !handedOff {
			release()
		}
	}()

	// Re-check live policy after semaphore wait before marking executed or launching work.
	searchReq, chain, vpcOnly, status, msg := p.checkLiveExecution(ctx, decision, modelTool, used, searchReq, "")
	if msg != "" {
		p.recordBackendCall(modelTool, "", status)
		return buildMCPToolResult(req, rawTool, msg, true)
	}
	if tracker := websearchctx.Tracker(ctx); tracker != nil {
		tracker.MarkExecuted()
	}

	var attemptRecorded atomic.Bool
	checkLive := func(backendName string, baseReq SearchRequest) (SearchRequest, bool, error) {
		narrowed, _, _, st, errMsg := p.checkLiveExecution(ctx, decision, modelTool, used, baseReq, backendName)
		if errMsg != "" {
			if st == statusPolicyDenied && errMsg == "search provider denied by live policy" {
				return SearchRequest{}, false, nil
			}
			return SearchRequest{}, false, errors.New(errMsg)
		}
		return narrowed, true, nil
	}
	onAttempt := func(provider string, elapsed time.Duration, err error) {
		attemptRecorded.Store(true)
		outcome := attemptOutcome(err)
		p.recordBackendCall(modelTool, provider, outcome)
		p.recordBackendLatency(modelTool, provider, outcome, elapsed)
	}

	ch := make(chan backendCallResult, 1)
	handedOff = true
	go func() {
		var res backendCallResult
		// Hold the semaphore slot until the backend goroutine genuinely exits,
		// then publish res so callers never observe stale in_flight counts.
		defer func() {
			if r := recover(); r != nil {
				p.logger.Error("websearch backend recovered panic", "tool", modelTool, "panic_type", fmt.Sprintf("%T", r))
				res = backendCallResult{err: errors.New("search backend panicked")}
			}
			release()
			ch <- res
		}()
		res.resp, res.err = p.registry.Execute(callCtx, chain, vpcOnly, searchReq, checkLive, onAttempt)
	}()

	select {
	case res := <-ch:
		return p.finishSearchResult(ctx, req, decision, rawTool, modelTool, searchReq, used, res, p.registry.Now().Sub(start), attemptRecorded.Load())
	case <-callCtx.Done():
		p.abandonedCount.Add(1)
		if p.metrics.backendAbandonedTotal != nil {
			p.metrics.backendAbandonedTotal.Add(context.Background(), 1, metric.WithAttributes(attribute.String("tool", modelTool)))
		}
		p.logger.Warn("websearch backend call abandoned after context deadline or cancellation",
			"tool", modelTool, "latency_ms", p.registry.Now().Sub(start).Milliseconds())
		p.recordBackendCall(modelTool, "", "abandoned")
		return buildMCPToolResult(req, rawTool, cancelledErrorText(callCtx.Err()), true)
	}
}

func (p *Plugin) finishSearchResult(ctx *schemas.BifrostContext, req *schemas.BifrostMCPRequest, decision *attemptDecision, rawTool, modelTool string, searchReq SearchRequest, used int, res backendCallResult, latency time.Duration, attemptRecorded bool) *schemas.MCPPluginShortCircuit {
	callID := mcpToolCallID(req)
	provider := ""
	if p.registry.HasProvider(res.resp.Provider) {
		provider = res.resp.Provider
	}
	fail := func(status, msg string, recordBackend bool) *schemas.MCPPluginShortCircuit {
		decision.recordSearchCall(callID, searchReq.Query, "failed", nil)
		if recordBackend {
			p.recordBackendCall(modelTool, provider, status)
		}
		p.logSearchAudit(provider, modelTool, 0, status, latency)
		return buildMCPToolResult(req, rawTool, msg, true)
	}
	if res.err != nil {
		st := attemptOutcome(res.err)
		msg := "web search backend error"
		switch st {
		case "timeout":
			msg = "search timed out"
		case "cancelled":
			msg = "search cancelled"
		}
		return fail(st, msg, !attemptRecorded)
	}
	if provider == "" {
		return fail("invalid_provider", "web search backend returned unregistered provider", true)
	}
	finalReq, _, _, failStatus, failMsg := p.checkLiveExecution(ctx, decision, modelTool, used, searchReq, provider)
	if failMsg != "" {
		return fail(failStatus, failMsg, true)
	}
	encoded, kept := SanitizeResults(res.resp, finalReq.AllowedDomains, false, finalReq.BlockedDomains, finalReq.MaxResults, p.cfg.MaxOutputBytes)
	decision.recordSearchCall(callID, searchReq.Query, "completed", kept)
	if state, _ := ctx.Value(requestStateKey{}).(*requestState); state != nil {
		state.setOutcome(outcomeModeGateway, provider, modelTool)
	}
	if !attemptRecorded {
		p.recordBackendCall(modelTool, provider, "ok")
		p.recordBackendLatency(modelTool, provider, "ok", latency)
	}
	p.logSearchAudit(provider, modelTool, len(kept), "ok", latency)
	return buildMCPToolResult(req, rawTool, encoded, false)
}

func cancelledErrorText(err error) string {
	if errors.Is(err, context.DeadlineExceeded) {
		return "search timed out"
	}
	return "search cancelled"
}

func mcpToolCallID(req *schemas.BifrostMCPRequest) string {
	if req == nil {
		return ""
	}
	if req.ChatAssistantMessageToolCall != nil && req.ID != nil {
		return *req.ID
	}
	if req.ResponsesToolMessage != nil && req.CallID != nil {
		return *req.CallID
	}
	return ""
}

func buildMCPToolResult(req *schemas.BifrostMCPRequest, rawTool, text string, isErr bool) *schemas.MCPPluginShortCircuit {
	var callID *string
	if id := mcpToolCallID(req); id != "" {
		callID = new(id)
	}
	var isErrPtr *bool
	if isErr {
		isErrPtr = new(true)
	}
	toolMsg := &schemas.ChatMessage{
		Role:            schemas.ChatMessageRoleTool,
		Content:         &schemas.ChatMessageContent{ContentStr: new(text)},
		ChatToolMessage: &schemas.ChatToolMessage{ToolCallID: callID, IsError: isErrPtr},
	}
	var resp *schemas.BifrostMCPResponse
	if req.RequestType == schemas.MCPRequestTypeResponsesToolCall {
		resp = &schemas.BifrostMCPResponse{ResponsesMessage: schemas.ToolResultForResponses(toolMsg).ToResponsesToolMessage()}
	} else {
		resp = &schemas.BifrostMCPResponse{ChatMessage: toolMsg}
	}
	resp.PopulateExtraFields(req.RequestType, websearchctx.ReservedMCPClientKey, rawTool)
	return &schemas.MCPPluginShortCircuit{Response: resp}
}

func (p *Plugin) recordBackendCall(tool, provider, status string) {
	if p.metrics.backendCallsTotal != nil {
		p.metrics.backendCallsTotal.Add(context.Background(), 1, metric.WithAttributes(
			attribute.String("tool", tool), attribute.String("provider", provider), attribute.String("outcome", status),
		))
	}
}

func (p *Plugin) recordBackendLatency(tool, provider, status string, d time.Duration) {
	if p.metrics.backendLatency != nil {
		p.metrics.backendLatency.Record(context.Background(), d.Seconds(), metric.WithAttributes(
			attribute.String("tool", tool), attribute.String("provider", provider), attribute.String("outcome", status),
		))
	}
}

func (p *Plugin) logSearchAudit(provider, tool string, resultCount int, status string, latency time.Duration) {
	p.logger.Info("websearch execution completed",
		"mode", outcomeModeGateway, "provider", provider, "tool", tool,
		"result_count", resultCount, "status", status, "latency_ms", latency.Milliseconds())
}
