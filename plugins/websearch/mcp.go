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
			p.logger.Error("websearch PreMCPHook recovered panic",
				"tool", modelTool,
				"panic_type", fmt.Sprintf("%T", r))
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

	used, ok := p.consumeSearchBudget(ctx, decision, eff, toolSpec)
	if !ok {
		p.recordBackendCall(modelTool, "", "budget_exceeded")
		return req, buildMCPToolResult(req, rawTool, "search budget exceeded", true), nil
	}

	searchReq, parseErr := p.parseSearchToolArgs(req, decision, eff, toolSpec)
	if parseErr != nil {
		p.recordBackendCall(modelTool, "", "invalid_args")
		return req, buildMCPToolResult(req, rawTool, parseErr.Error(), true), nil
	}

	chain := resolveToolChainFor(eff.Chain, toolSpec, decision.overrideChain)
	backends := p.filterEligibleBackends(chain, eff.VPCOnly)
	if len(backends) == 0 {
		msg := "no search backend available"
		if eff.VPCOnly {
			msg = "no VPC-safe search backend available"
		}
		p.recordBackendCall(modelTool, "", "no_backend")
		return req, buildMCPToolResult(req, rawTool, msg, true), nil
	}

	return req, p.executeBoundedSearch(ctx, req, decision, rawTool, modelTool, searchReq, used), nil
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
		return nil, p.denyMCPDirectCall(modelTool, "Direct execution of internal websearch tools is forbidden.")
	}
	if _, ok := decision.authorizedTools[modelTool]; !ok {
		return nil, p.denyMCPDirectCall(modelTool, fmt.Sprintf("Tool %q is not authorized for this attempt.", modelTool))
	}
	_ = req
	return decision, nil
}

func (p *Plugin) denyMCPDirectCall(tool, msg string) *schemas.MCPPluginShortCircuit {
	p.deniedCount.Add(1)
	p.recordBackendCall(tool, "", "direct_call_denied")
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

func checkMidLoopPolicyAllowed(eff EffectivePolicy, decision *attemptDecision, live bool) string {
	suffix := ""
	if live {
		suffix = " under live policy"
	}
	if eff.IdentityUnresolved {
		return "search denied: caller identity unresolved" + suffix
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

func (p *Plugin) tightenMidLoopPolicy(
	ctx *schemas.BifrostContext,
	decision *attemptDecision,
	modelTool string,
) (EffectivePolicy, SyntheticToolSpec, string) {
	if decision == nil {
		return EffectivePolicy{}, SyntheticToolSpec{}, "search denied: missing attempt authorization"
	}
	spec := decision.authorizedTools[modelTool]
	pinned := decision.pinnedPolicy
	if msg := checkMidLoopPolicyAllowed(pinned, decision, false); msg != "" {
		return pinned, spec, msg
	}

	liveCP := p.currentPolicyStrict()
	target := resolvePolicyTarget(liveCP, decision.actualProvider, decision.baseProvider)
	liveEff := liveCP.Evaluate(identity.Resolved(ctx), target)
	if msg := checkMidLoopPolicyAllowed(liveEff, decision, true); msg != "" {
		return liveEff, spec, msg
	}

	eff := Tighten(pinned, liveEff)
	if eff.SearchDenied() || modeBits(eff.Mode, eff.VPCOnly)&modeBitGateway == 0 {
		return eff, spec, "search denied by live policy"
	}
	eff = applySpecDomainFilters(eff, spec)
	if eff.AllowedDomainsDenyAll {
		return eff, spec, "search denied by domain policy"
	}
	return eff, spec, ""
}

func applySpecDomainFilters(eff EffectivePolicy, spec SyntheticToolSpec) EffectivePolicy {
	if len(spec.AllowedDomains) > 0 {
		eff.AllowedDomains, eff.AllowedDomainsDenyAll = intersectDomainLists(
			eff.AllowedDomains, eff.AllowedDomainsDenyAll, spec.AllowedDomains,
		)
	}
	if len(spec.BlockedDomains) > 0 {
		eff.BlockedDomains = unionDomainLists(eff.BlockedDomains, spec.BlockedDomains)
	}
	eff.AllowedDomains, eff.AllowedDomainsDenyAll, eff.BlockedDomains = pruneDomainFilters(
		eff.AllowedDomains, eff.AllowedDomainsDenyAll, eff.BlockedDomains,
	)
	return eff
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

func (p *Plugin) consumeSearchBudget(
	ctx *schemas.BifrostContext,
	decision *attemptDecision,
	eff EffectivePolicy,
	spec SyntheticToolSpec,
) (int, bool) {
	budget := effectiveSearchBudget(decision, eff, spec)
	if budget <= 0 {
		return 0, false
	}
	var used int
	if state, _ := ctx.Value(requestStateKey{}).(*requestState); state != nil {
		used = int(state.usesCount.Add(1))
	} else {
		used = int(decision.fallbackUses.Add(1))
	}
	return used, used <= budget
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
	blocked := slices.Clone(eff.BlockedDomains)
	if len(args.Domains) > 0 {
		validDomains, err := validateAndNormalizeDomainList(args.Domains)
		if err != nil {
			return SearchRequest{}, err
		}
		allowed, denyAll = intersectDomainLists(allowed, denyAll, validDomains)
	}
	allowed, denyAll, blocked = pruneDomainFilters(allowed, denyAll, blocked)
	if denyAll {
		return SearchRequest{}, errors.New("requested domains are disallowed by policy")
	}
	country, err := normalizeCountryCode(args.Country)
	if err != nil {
		return SearchRequest{}, err
	}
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
		BlockedDomains: blocked,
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

func narrowSearchRequestForPolicy(req SearchRequest, eff EffectivePolicy) (SearchRequest, bool) {
	allowed := slices.Clone(req.AllowedDomains)
	denyAll := eff.AllowedDomainsDenyAll
	if len(eff.AllowedDomains) > 0 {
		allowed, denyAll = intersectDomainLists(allowed, denyAll, eff.AllowedDomains)
	}
	blocked := unionDomainLists(req.BlockedDomains, eff.BlockedDomains)
	allowed, denyAll, blocked = pruneDomainFilters(allowed, denyAll, blocked)
	if denyAll {
		return req, true
	}
	req.AllowedDomains = allowed
	req.BlockedDomains = blocked
	return req, false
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

func (p *Plugin) recheckLiveBackends(
	ctx *schemas.BifrostContext,
	req *schemas.BifrostMCPRequest,
	decision *attemptDecision,
	rawTool, modelTool string,
	searchReq SearchRequest,
	used int,
) (EffectivePolicy, SearchRequest, []registeredBackend, *schemas.MCPPluginShortCircuit) {
	liveEff, liveSpec, deniedMsg := p.tightenMidLoopPolicy(ctx, decision, modelTool)
	if deniedMsg != "" {
		p.recordBackendCall(modelTool, "", "policy_denied")
		return liveEff, searchReq, nil, buildMCPToolResult(req, rawTool, deniedMsg, true)
	}
	if used > effectiveSearchBudget(decision, liveEff, liveSpec) {
		p.recordBackendCall(modelTool, "", "budget_exceeded")
		return liveEff, searchReq, nil, buildMCPToolResult(req, rawTool, "search budget exceeded under live policy", true)
	}
	var denyAll bool
	searchReq, denyAll = narrowSearchRequestForPolicy(searchReq, liveEff)
	if denyAll {
		p.recordBackendCall(modelTool, "", "policy_denied")
		return liveEff, searchReq, nil, buildMCPToolResult(req, rawTool, "search denied by live domain policy", true)
	}
	chain := resolveToolChainFor(liveEff.Chain, liveSpec, decision.overrideChain)
	backends := p.filterEligibleBackends(chain, liveEff.VPCOnly)
	if len(backends) == 0 {
		msg := "no search backend available"
		if liveEff.VPCOnly {
			msg = "no VPC-safe search backend available"
		}
		p.recordBackendCall(modelTool, "", "no_backend")
		return liveEff, searchReq, nil, buildMCPToolResult(req, rawTool, msg, true)
	}
	return liveEff, searchReq, backends, nil
}

func (p *Plugin) buildLiveChainDispatch(
	ctx *schemas.BifrostContext,
	decision *attemptDecision,
	modelTool string,
	backends []registeredBackend,
	used int,
	attemptRecorded *atomic.Bool,
) *chainDispatch {
	return &chainDispatch{
		backends: backends,
		checkLive: func(backendName string, baseReq SearchRequest) (SearchRequest, bool, error) {
			curEff, curSpec, msg := p.tightenMidLoopPolicy(ctx, decision, modelTool)
			if msg != "" {
				return SearchRequest{}, false, errors.New(msg)
			}
			if used > effectiveSearchBudget(decision, curEff, curSpec) {
				return SearchRequest{}, false, errors.New("search budget exceeded under live policy")
			}
			curChain := resolveToolChainFor(curEff.Chain, curSpec, decision.overrideChain)
			if !slices.Contains(curChain, backendName) {
				return SearchRequest{}, false, nil
			}
			entry, ok := p.backends[backendName]
			if !ok || (curEff.VPCOnly && !entry.vpcSafe) {
				return SearchRequest{}, false, nil
			}
			narrowed, empty := narrowSearchRequestForPolicy(baseReq, curEff)
			if empty {
				return SearchRequest{}, false, errors.New("search denied by live domain policy")
			}
			return narrowed, true, nil
		},
		onAttempt: func(provider string, elapsed time.Duration, err error) {
			attemptRecorded.Store(true)
			outcome := attemptOutcome(err)
			p.recordBackendCall(modelTool, provider, outcome)
			p.recordBackendLatency(modelTool, provider, outcome, elapsed)
		},
	}
}

func (p *Plugin) executeBoundedSearch(
	ctx *schemas.BifrostContext,
	req *schemas.BifrostMCPRequest,
	decision *attemptDecision,
	rawTool, modelTool string,
	searchReq SearchRequest,
	used int,
) *schemas.MCPPluginShortCircuit {
	start := p.now()
	callCtx, cancel := context.WithTimeout(ctx, p.cfg.PerCallTimeout)
	defer cancel()

	select {
	case p.searchSem <- struct{}{}:
	case <-callCtx.Done():
		p.recordBackendCall(modelTool, "", "cancelled")
		return buildMCPToolResult(req, rawTool, cancelledErrorText(callCtx.Err()), true)
	}

	var releaseOnce sync.Once
	release := func() {
		releaseOnce.Do(func() {
			p.recordInFlight(-1)
			<-p.searchSem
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
	eff, searchReq, backends, denied := p.recheckLiveBackends(ctx, req, decision, rawTool, modelTool, searchReq, used)
	if denied != nil {
		return denied
	}

	if tracker := websearchctx.Tracker(ctx); tracker != nil {
		tracker.MarkExecuted()
	}

	var attemptRecorded atomic.Bool
	dispatch := p.buildLiveChainDispatch(ctx, decision, modelTool, backends, used, &attemptRecorded)
	dispatchCtx := context.WithValue(callCtx, chainDispatchKey{}, dispatch)

	ch := make(chan backendCallResult, 1)
	handedOff = true
	go func() {
		defer func() {
			if r := recover(); r != nil {
				p.logger.Error("websearch backend recovered panic",
					"tool", modelTool,
					"panic_type", fmt.Sprintf("%T", r))
				release()
				ch <- backendCallResult{err: errors.New("search backend panicked")}
				return
			}
			// Hold the semaphore slot until the backend goroutine genuinely exits
			// so misbehaving backends that ignore ctx.Done() cannot spawn unboundedly.
			release()
		}()
		resp, err := p.chainExec.Search(dispatchCtx, searchReq)
		release()
		ch <- backendCallResult{resp: resp, err: err}
	}()

	select {
	case res := <-ch:
		return p.finishSearchResult(ctx, req, decision, rawTool, modelTool, eff, searchReq, used, res, p.now().Sub(start), attemptRecorded.Load())
	case <-callCtx.Done():
		p.abandonedCount.Add(1)
		if p.metrics.backendAbandonedTotal != nil {
			p.metrics.backendAbandonedTotal.Add(context.Background(), 1,
				metric.WithAttributes(attribute.String("tool", modelTool)))
		}
		p.logger.Warn("websearch backend call abandoned after context deadline or cancellation",
			"tool", modelTool,
			"latency_ms", p.now().Sub(start).Milliseconds())
		p.recordBackendCall(modelTool, "", "abandoned")
		return buildMCPToolResult(req, rawTool, cancelledErrorText(callCtx.Err()), true)
	}
}

func (p *Plugin) failSearchResult(
	req *schemas.BifrostMCPRequest,
	decision *attemptDecision,
	callID, rawTool, modelTool, provider, query, status, msg string,
	latency time.Duration,
	recordBackend bool,
) *schemas.MCPPluginShortCircuit {
	decision.recordSearchCall(callID, query, "failed", nil)
	if recordBackend {
		p.recordBackendCall(modelTool, provider, status)
	}
	p.logSearchAudit("gateway", provider, modelTool, 0, status, latency)
	return buildMCPToolResult(req, rawTool, msg, true)
}

func (p *Plugin) validateLiveResultPolicy(
	ctx *schemas.BifrostContext,
	decision *attemptDecision,
	modelTool, provider string,
	searchReq SearchRequest,
	used int,
) (SearchRequest, string, string) {
	liveEff, liveSpec, deniedMsg := p.tightenMidLoopPolicy(ctx, decision, modelTool)
	if deniedMsg != "" {
		return SearchRequest{}, "policy_denied", deniedMsg
	}
	if used > effectiveSearchBudget(decision, liveEff, liveSpec) {
		return SearchRequest{}, "budget_exceeded", "search budget exceeded under live policy"
	}
	liveChain := resolveToolChainFor(liveEff.Chain, liveSpec, decision.overrideChain)
	if entry, ok := p.backends[provider]; !ok || !slices.Contains(liveChain, provider) || (liveEff.VPCOnly && !entry.vpcSafe) {
		return SearchRequest{}, "policy_denied", "search provider denied by live policy"
	}
	finalReq, denyAll := narrowSearchRequestForPolicy(searchReq, liveEff)
	if denyAll {
		return SearchRequest{}, "policy_denied", "search denied by live domain policy"
	}
	return finalReq, "", ""
}

func (p *Plugin) finishSearchResult(
	ctx *schemas.BifrostContext,
	req *schemas.BifrostMCPRequest,
	decision *attemptDecision,
	rawTool, modelTool string,
	eff EffectivePolicy,
	searchReq SearchRequest,
	used int,
	res backendCallResult,
	latency time.Duration,
	attemptRecorded bool,
) *schemas.MCPPluginShortCircuit {
	_ = eff
	callID := ""
	if ptr := extractToolCallID(req); ptr != nil {
		callID = *ptr
	}
	provider := ""
	if _, ok := p.backends[res.resp.Provider]; ok {
		provider = res.resp.Provider
	}
	if res.err != nil {
		status := attemptOutcome(res.err)
		msg := "web search backend error"
		switch status {
		case "timeout":
			msg = "search timed out"
		case "cancelled":
			msg = "search cancelled"
		}
		return p.failSearchResult(req, decision, callID, rawTool, modelTool, provider, searchReq.Query, status, msg, latency, !attemptRecorded)
	}
	if provider == "" {
		return p.failSearchResult(req, decision, callID, rawTool, modelTool, "", searchReq.Query, "invalid_provider", "web search backend returned unregistered provider", latency, true)
	}

	// Re-tighten live policy, budget, and provider/VPC eligibility before returning
	// results so mid-flight revocations cannot leak disallowed URLs or providers.
	finalReq, failStatus, failMsg := p.validateLiveResultPolicy(ctx, decision, modelTool, provider, searchReq, used)
	if failMsg != "" {
		return p.failSearchResult(req, decision, callID, rawTool, modelTool, provider, searchReq.Query, failStatus, failMsg, latency, true)
	}

	encoded, kept := sanitizeResultsDetailed(
		res.resp,
		finalReq.AllowedDomains,
		false,
		finalReq.BlockedDomains,
		finalReq.MaxResults,
		p.cfg.MaxOutputBytes,
	)
	decision.recordSearchCall(callID, searchReq.Query, "completed", kept)
	if state, _ := ctx.Value(requestStateKey{}).(*requestState); state != nil {
		state.setOutcome("gateway", provider, modelTool)
	}
	if !attemptRecorded {
		p.recordBackendCall(modelTool, provider, "ok")
		p.recordBackendLatency(modelTool, provider, "ok", latency)
	}
	p.logSearchAudit("gateway", provider, modelTool, len(kept), "ok", latency)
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

func (p *Plugin) recordBackendLatency(tool, provider, status string, d time.Duration) {
	if p.metrics.backendLatency == nil {
		return
	}
	p.metrics.backendLatency.Record(context.Background(), d.Seconds(),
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
