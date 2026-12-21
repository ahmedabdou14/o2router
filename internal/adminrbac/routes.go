package adminrbac

import (
	"strings"

	"github.com/ahmedabdou14/o2router/internal/routetree"
)

// ScrubMode says what a response must have removed for a caller without the
// matching secret permission.
type ScrubMode uint8

const (
	ScrubNone ScrubMode = iota
	// ScrubVirtualKeys removes virtual key values unless the caller holds
	// VirtualKeysReadSecrets.
	ScrubVirtualKeys
)

// rule is a route's permission for reads (GET, HEAD, OPTIONS) and for every
// other method.
type rule struct{ read, write Permission }

const api = "/api"

// Each group is a path prefix, its read and write permissions, and the route
// templates under it, space separated and written as Bifrost's router
// registers them. "/" is the prefix itself. A route missing here needs All.
var groups = []struct {
	prefix      string
	read, write Permission
	routes      string
}{
	{"/api/o2router", StatusRead, StatusRead, `/status /me`},
	{"/api/o2router", AuditRead, AuditRead, `/audit /cluster/events`},
	{"/api/session", StatusRead, StatusRead, `/me /is-auth-enabled /logout`},
	{"/api/session", All, All, `/login /setup`},
	{"/api/session/ws-ticket", WSConnect, WSConnect, `/`},
	{"/ws", WSConnect, WSConnect, `/`},
	// The UI shell reads /config on every page; Bifrost redacts its secrets.
	{api, StatusRead, ConfigWrite, `/config /version /notifications /rss/feeds /rss/feeds/{id} /rss/items /rss/settings`},

	{"/api/logs", LogsRead, LogsWrite, `/ /{id} /{id}/trace /search /sessions/{session_id} /sessions/{session_id}/summary`},
	{"/api/logs", LogsStats, LogsWrite, `
		/dashboard /dropped /filterdata /stats /rankings /rankings/by-dimension /histogram /histogram/models
		/histogram/throughput /histogram/throughput/by-provider /histogram/cost /histogram/cost/by-dimension
		/histogram/cost/by-provider /histogram/latency /histogram/latency/by-dimension
		/histogram/latency/by-provider /histogram/tokens /histogram/tokens/by-dimension
		/histogram/tokens/by-provider /recalculate-cost /recalculate-cost/cancel /recalculate-cost/status
		/user-agent-mappings /user-agent-mappings/{id} /app-icons
	`},
	{"/api/mcp-logs", LogsRead, LogsWrite, `/ /{id}`},
	{"/api/mcp-logs", LogsStats, LogsWrite, `/filterdata /stats /histogram /histogram/cost /histogram/latency /histogram/top-tools`},
	{"/api/relay-logs", LogsRead, LogsWrite, `/ /{id}`},
	{"/api/relay-logs", LogsStats, LogsWrite, `/filterdata /stats /histogram /histogram/latency /top-endpoints`},
	{"/api/agents/history", LogsRead, LogsWrite, `/ /{id}`},
	{"/api/agents/history", LogsStats, LogsWrite, `/filterdata /stats /histogram /top-agents`},

	{api, ProvidersRead, ProvidersWrite, `
		/keys /providers /providers/{provider} /providers/{provider}/keys
		/providers/{provider}/keys/{key_id} /providers/{provider}/keys/{key_id}/refresh-models
		/providers/{provider}/refresh-models /providers/{provider}/sign-in
		/providers/{provider}/sign-in/poll
	`},
	{api, ModelsRead, ModelsWrite, `
		/pricing/force-sync /models /models/base /models/catalog /models/details /models/newest
		/models/parameters /models/datasheet /models/datasheet/entry /models/datasheet/overrides
		/models/datasheet/overrides/{id}
	`},
	{"/api/governance", GovernanceRead, GovernanceWrite, `
		/budgets /rate-limits /providers /providers/{provider_name} /model-configs /model-configs/{mc_id}
		/pricing-overrides /pricing-overrides/{id} /customers /customers/{customer_id} /teams
		/teams/{team_id} /users/me/limits /users/{user_id}/limits /virtual-keys /virtual-keys/quota
		/virtual-keys/rotate /virtual-keys/{vk_id} /virtual-keys/{vk_id}/rotate
		/virtual-keys/{vk_id}/budgets/{budget_id}/override
	`},
	{"/api/governance", RoutingRead, RoutingWrite, `
		/routing-rules /routing-rules/{rule_id} /complexity-analyzer-config
		/complexity-analyzer-config/reset
	`},
	{"/api/routing", RoutingRead, RoutingWrite, `
		/rules /rules/{rule_id} /complexity-analyzer-config /complexity-analyzer-config/reset
		/complexity-analyzer-generations /complexity-analyzer-generations/{namespace}
		/complexity-analyzer-status /complexity-analyzer-status/retry /model-routers /model-routers/defaults
		/model-routers/{router_id} /model-routers/{router_id}/classify /model-routers/{router_id}/phrases
		/model-routers/{router_id}/reset /model-routers/{router_id}/routing
		/model-routers/{router_id}/status /model-routers/{router_id}/status/retry
		/model-routers/{router_id}/targets /model-routers/{router_id}/suggestions
		/model-routers/{router_id}/suggestions/impact /model-routers/{router_id}/suggestions/runs
		/model-routers/{router_id}/suggestions/runs/estimate
		/model-routers/{router_id}/suggestions/runs/{run_id}/cancel
		/model-routers/{router_id}/suggestions/test /model-routers/{router_id}/suggestions/{suggestion_id}
		/model-routers/{router_id}/suggestions/{suggestion_id}/status
	`},
	{api, MCPRead, MCPWrite, `
		/mcp/clients /mcp/client /mcp/client/{id} /mcp/client/{id}/complete-oauth
		/mcp/client/{id}/initiate-verification /mcp/client/{id}/openapi-spec /mcp/client/{id}/reauthorize
		/mcp/client/{id}/reconnect /mcp/client/{id}/refresh-tools /mcp/client/{id}/reregister
		/mcp/client/{id}/verify-exchange /mcp/client/{id}/verify-headers /mcp/library
		/mcp/library/filterdata /mcp/library/force-sync /mcp/library/{id} /mcp/openapi/preview
		/mcp/per-user-headers/credential/{id} /mcp/per-user-headers/flows/{id} /mcp/sessions
		/mcp/sessions/{id} /mcp/sessions/{id}/reauth /mcp/sessions/{id}/refresh /mcp/virtual-mcps
		/mcp/virtual-mcps/{id} /mcp/virtual-mcps/{id}/virtual-keys/{vkId} /oauth/client-metadata.json
		/oauth/config/{id} /oauth/config/{id}/status /oauth/per-user/flows/{id} /oauth2/consent/flows/{id}
		/oauth2/sessions /oauth2/sessions/{id}
	`},
	// GETs that complete or start an OAuth flow change state.
	{"/api/oauth", MCPWrite, MCPWrite, `/callback /per-user/flows/{id}/start`},
	// Self-service requires a verified caller at the session owner, not the
	// dashboard's shared upstream credential.
	{"/api/mcp/sessions", All, All, `/connect`},
	{"/api/prompt-repo", PromptsRead, PromptsWrite, `
		/folders /folders/{id} /prompts /prompts/{id} /prompts/{id}/sessions /prompts/{id}/versions
		/sessions/{id} /sessions/{id}/commit /sessions/{id}/rename /versions/{id}
	`},
	{"/api/skills", SkillsRead, SkillsWrite, `/ /{id} /{id}/shift-version /{id}/versions /all/version /files/orphans /files/upload`},
	// Skill downloads and git fetches; git-upload-pack is a POST that only reads.
	{"/api/skills/serve", SkillsRead, SkillsRead, `
		/all/download.zip /{skill-name}/download.zip /{skill-name}/files/{filepath:*}
		/claude-code.git/info/refs /claude-code.git/git-upload-pack
		/claude-code/.claude-plugin/marketplace.json /claude-code/plugins/{skill-name}/info/refs
		/claude-code/plugins/{skill-name}/git-upload-pack /codex/info/refs /codex/git-upload-pack
		/codex/.agents/plugins/marketplace.json /codex/plugins/{skill-name}/info/refs
		/codex/plugins/{skill-name}/git-upload-pack
	`},
	{"/api/agents", AgentsRead, AgentsWrite, `/ /{name} /inspect /{name}/inspect /push-configs /push-configs/{agent}/{task}/{config}`},
	{"/api/relays", RelaysRead, RelaysWrite, `/ /{name} /openapi-spec /usage-preview`},
	{"/api/cache", CacheWrite, CacheWrite, `/clear/{cacheId} /clear-by-key/{cacheKey}`},
	{"/api/plugins", PluginsRead, PluginsWrite, `/ /builtins /loaded /{name}`},
	{api, ConfigRead, ConfigWrite, `
		/config/metadata /proxy-config /feature-flags /feature-flags/{id} /sidekiq/jobs
		/sidekiq/jobs/{id}/cancel
	`},
	{"/api/webhooks", WebhooksRead, WebhooksWrite, `/ /{id} /{id}/deliveries /{id}/rotate-secret /{id}/test /deliveries /deliveries/{id}/redeliver`},
	{"/api/warp", WarpUse, WarpUse, `
		/chat /config /conversations /conversations/{id} /log-index/status /log-index/backfill
		/log-index/backfill/cancel /log-index/backfill/status /log-index/topics /log-index/topics/cancel
		/log-index/topics/status
	`},
	{"/api/dev/pprof", PprofRead, PprofRead, `/ /goroutines`},
}

// routes uses the radix tree behind Bifrost's own router, so a path matches
// the same template here as it does upstream.
var routes, templates = buildRoutes()

func buildRoutes() (*routetree.Tree[*rule], map[string]struct{}) {
	tree, all := routetree.New[*rule](), map[string]struct{}{}
	for _, g := range groups {
		r := &rule{read: g.read, write: g.write}
		for t := range strings.FieldsSeq(g.routes) {
			t = strings.TrimSuffix(g.prefix+t, "/")
			all[t] = struct{}{}
			if err := tree.Add(t, r); err != nil {
				panic(err)
			}
		}
	}
	return tree, all
}

// HasTemplate reports whether the table holds this exact route template, as
// Bifrost's router registers it.
func HasTemplate(template string) bool {
	_, ok := templates[template]
	return ok
}

// Classify returns the permission a request needs and what its response must
// have removed. rawPath is the path as sent, without the query. known is false
// for a route the table does not hold and for any path that could be read two
// ways: empty segments, a trailing slash, dot segments, encoded slashes, dots
// or backslashes, and control characters.
func Classify(method, rawPath string) (perm Permission, scrub ScrubMode, known bool) {
	if !canonical(rawPath) {
		return "", ScrubNone, false
	}
	r, ok := routes.Get(rawPath)
	if !ok {
		return "", ScrubNone, false
	}
	perm = r.write
	switch method {
	case "GET", "HEAD", "OPTIONS":
		perm = r.read
	}
	// Teams, customers and virtual keys carry key values, and other governance
	// reads are redacted too in case a later Bifrost adds keys to them.
	if r.read == GovernanceRead {
		scrub = ScrubVirtualKeys
	}
	return perm, scrub, true
}

func canonical(p string) bool {
	if len(p) < 2 || p[0] != '/' {
		return false
	}
	for seg := range strings.SplitSeq(p[1:], "/") {
		if seg == "" || seg == "." || seg == ".." {
			return false
		}
	}
	for i := range len(p) {
		if c := p[i]; c < 0x20 || c == 0x7f || c == '\\' || c == '?' || c == '#' {
			return false
		}
	}
	lower := strings.ToLower(p)
	for _, bad := range []string{"%2f", "%2e", "%5c", "%00"} {
		if strings.Contains(lower, bad) {
			return false
		}
	}
	return true
}
