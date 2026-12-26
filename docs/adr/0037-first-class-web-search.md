# ADR-0037: First-class web search, fail-closed search policy, and authoritative settlement

Status: Accepted

## Context

LLM providers expose web search through heterogeneous native tools (`web_search`, `web_search_preview`, `web_search_20250305`, `google_search`, `nova_grounding`, `x_search`, `web_fetch`), implicit search models (`sonar*`, `compound*`, `*-search-api*`, `*-search-preview*`, `*deep-research*`, `:online`, `@preset/*`), and side channels (raw-body passthrough, provider-stored context and container reuse, WebRTC sessions, and long-lived WebSocket streams). Operators in air-gapped, VPC-only, or multi-tenant deployments need one policy boundary that:

1. Passes native provider search through when permitted, or blocks and strips every native and implicit search surface fail-closed when disallowed.
2. Falls back to or enforces gateway-managed search backends (`searxng`, `brave`, `tavily`, `exa`, `custom` HTTPS JSON, or Go SDK `sdk`) over `internal/egress` without colliding with client-declared `function.name == "web_search"`.
3. Preserves unforked Bifrost OSS (`ADR-0001`), compile-time plugins (`ADR-0002`), single settlement across retries/fallbacks/streams/shutdown (`ADR-0003`, `ADR-0021`), PII output guardrails (`ADR-0034`), and package isolation (`ADR-0006`).

## Decision

Add an opt-in `plugins/websearch` plugin paired with internal `gateway/` seams, shared `internal/websearchctx` helpers, dial-only private egress controls in `internal/egress`, and an authoritative `Lifecycle` settlement coordinator in `internal/settle`. When `plugins.websearch` is disabled, no `LiveStore`, `MCPConfig`, or client tracer hooks are installed; only inbound private-header stripping at the edge remains active.

### Plugin placement and zero-fork Bifrost seams

When `plugins.websearch` is enabled, O2 Router installs the following hooks in strict onion order alongside existing plugins:

- `o2router.websearch_settle_guard` (`gateway/`, `PreBuiltin`, `math.MinInt+2`): clears per-stream and per-attempt non-reserved context keys on sequential Go `BifrostContext` reuse, manages per-request `settle.Lifecycle`, assigns private `"o2ws-notrace-"` synthetic IDs for explicit untraced streams, and coordinates tentative skipped-hook settlement and fallback cancellation.
- `plugins/websearch` (`PreBuiltin`, `-190`, immediately after `pii -200`): evaluates live-reloaded policy across all teams and customers on `Grant().Identity()`, inspects and normalizes/strips all search surfaces copy-on-write (including `openrouter:web_search`), preserves client search options (`allowed_domains`, `blocked_domains`, `max_uses`, `search_context_size`, `user_location.approximate.country`, `time_range_filter`, Perplexity `search_recency_filter`/`search_domain_filter`, and Responses `include: ["web_search_call.action.sources"]`) across gateway-managed execution, isolates `semanticcache`, validates forced tool choices against `ModelCatalog`, executes authorized synthetic search tools (`o2_web_search` plus optional operator-configured extra names) in `PreMCPHook` with a 3-factor authorization check, bounded concurrency/timeout, `429`/`Retry-After` per-backend cooldown failover, top-level panic recovery, and 3-stage hostile-result sanitization, attaches grounded `url_citation` annotations (UTF-8 byte offsets) and Responses `web_search_call` items in `PostLLMHook` after pre-PII accounting capture, and applies post-response domain filtering to native citations and sources.
- `o2router.websearch_cache_guard` (`gateway/`, `Builtin`, `6`, after `prompts 2` and before `semanticcache 7`): forces direct-key `semanticcache` bypass and `CacheNoStoreKey: true` when `prompts` injected tools or search policy isolated the attempt, rejecting unsafe `semantic_cache` placement at startup, admin API, and cluster sync.
- `o2router.websearch_post_builtin` (`gateway/`, `PostBuiltin`, `-520`): clears TTFT conservatively when gateway search is possible, re-verifies post-builtin policy after `prompts`/`compat`/`maxim`, records resolved attempt route, and runs pre-PII accounting capture.

Gateway search injection uses Bifrost's native two-phase MCP injected-tool path without calling `SetMCPManager`: a shared `livestore.New` builder composes provider/proxy/key/MCP interning (quarantining reserved synthetic client keys and deep-cloning boot-pinned key aliases), a post-bootstrap `RegisterMCPTool` anchor registers the synthetic tools, and a passive per-attempt discovery store exposes synthetic tools only inside a commit-gated discovery window.

### Fail-closed policy, egress, and transport boundaries

- **Default `on_denied: reject` (`403`)**: denials return `LLMPluginShortCircuit` with `AllowFallbacks: false`, never a bare `error`. Opt-in `strip` removes optional search tools while still rejecting forced or unstrippable surfaces (such as Bedrock Nova 2 replayed `web_search_call` history).
- **Hidden and implicit surfaces**: raw-body allowlist scanning (`tidwall/gjson`), strict `encoding/json/v2` + case-fold checks on `rawPreserved`, Bedrock Mantle `"web"` namespaces, `Container`/`code_interpreter`/`shell`, `context_management`, `MCPServers`, `ExtraParams` default-deny, implicit-search model suffixes and boot-pinned aliases, safeguard classifier headers/stages, and stored-context or container-reuse blocking. A reflection test (`TestBifrostRequestSchemaCoverage`) fails if a Bifrost upgrade adds an unhandled field path on `schemas.BifrostRequest`.
- **WebRTC and open WebSockets**: WebRTC session-creation endpoints return `403` by default (`allow_webrtc_realtime: false` opt-in). Public WebSocket upgrades (including Codex passthrough WS) are gated by active policy, tracked in a bounded connection tracker (failing closed `503` without eviction when full), and closed synchronously in `Gateway.ReloadPolicy` whenever policy tightens to restrictive.
- **VPC and air-gap egress**: `internal/egress` adds dial-only `RequirePrivate` (enforcing RFC 1918 / ULA destinations, clearing `ProxyURL`, disabling redirects, and blocking metadata/link-local ranges) and `AllowLoopback`, combined with `vpc_safe: true` backend filtering across live reloads.
- **Citations, PII safety, and usage metering**:
  - Gateway search synthesizes grounded `url_citation` annotations on Chat Completions (unary and streaming) and Responses (unary and streaming), plus `web_search_call` items (with `action.sources` when requested via `include: ["web_search_call.action.sources"]`, or on Anthropic `/anthropic/v1/messages` and Gemini wire endpoints so Bifrost's wire converters emit `server_tool_use`/`web_search_tool_result` and `groundingMetadata`). Only URLs present in the attempt's sanitized search catalog are emitted; uncited URLs are never fabricated as zero-width spans on Chat. Citation offsets use UTF-8 byte indices, matching Bifrost's Anthropic and Gemini adapters.
  - `plugins/pii` treats Anthropic `encrypted_index` as opaque metadata (same identifier guard as `encrypted_content`) and remaps `url_citation` `start_index`/`end_index` byte offsets copy-on-write across both `OutputRedact` and `Masking.Restore`.
  - `internal/websearchctx.ExecutionTracker` counts gateway search calls per attempt, and `plugins/usage` records both gateway and provider-native search calls in `Event.WebSearchCalls` / `CloudEventData.WebSearchCalls` without mutating provider `ToolUsage` (preserving native surcharge pricing).
- **Public Go SDK**: `o2router.WithFactory(plugin.Factory)` lets embedders supply custom or wrapped factories such as `websearch.Factory(WithBackend(...), WrapBackend(...), WrapChain(...))` using `ErrFallback` for ordered failover.

### Authoritative settlement across retries, streams, and shutdown

`gateway/websearch.go` wraps the client tracer via `g.srv.Client.SetTracer(newSettleTracer(inner))` (embedding `*tracing.Tracer` so all optional streaming/A2A interfaces promote automatically). `settleTracer` tracks worker entry (`"worker-setup"`), `key.selection`, `SpanKindRetry`, `SpanKindFallback`, and bounded `activeStreams` turn usage/pricing-tier state under strict total lock order `lc.mu -> t.mu`, keeping `internal/settle` free of runtime/transport dependencies (`noRuntime` in `internal/archtest`).

`internal/settle` provides lifecycle-lock-free, panic-safe `CalculateCost` / `CalculateCostWithFlag` (preserving key-scoped overrides after Core clears `SelectedKeyID`, overlaying Turn-1 `ServiceTier`/`Speed`/`InferenceGeo` without mutating live responses, and gating `callAcrossKeys` lookups on `EnteredWorker()` and a per-attempt `providerRequiresKey` snapshot), single-writer `AccountingSnapshot` deferral and fallback settlement, and pure-leaf `pubMu` coordination across all asynchronous backstops (`abandon`, `HTTPTransportPostHook`, `EndRequests`).

## Alternatives and evaluated packages

- **JSON path inspection (`github.com/tidwall/gjson`, MIT)**: already a direct dependency in `go.mod`; adopted for raw-body allowlist scanning and `custom` backend JSON path extraction instead of hand-rolling JSON path traversal.
- **Strict JSON decoding (`encoding/json/v2`, Go stdlib)**: already used in `internal/cfgutil`; adopted for `rawPreserved` duplicate-key and case-sensitive checks.
- **IDNA normalization (`golang.org/x/net/idna`, BSD-3-Clause)**: already in `go.mod`; adopted for canonical domain allow/deny and result-URL normalization instead of hand-rolling Punycode.
- **Random trace/tool tokens (`crypto/rand.Text`, Go stdlib)**: adopted over adding a UUID library.
- **Forking Bifrost for injected-tool settlement and cache skip**: rejected per `ADR-0001`. Upstream improvements (file-only `LiveStore` load hook, streaming `InjectedToolsExecuted` reset, Responses stream gate reset across turns, zero-read cache skip, and `RunPostLLMHooks` slice consistency) are tracked as a follow-up upstream PR.
- **Hijacking client `function.name == "web_search"`**: rejected because callers routinely define custom tools named `web_search`; `o2_web_search` avoids collisions.

## Limits

- `trigger: always` on plain prompts, gateway `web_fetch`, and a standalone `/v1/search` HTTP endpoint are deferred out of v1 (embedders can attach custom behavior via `WrapBackend`/`WrapChain`).
- File-only mode without a `ConfigStore` permits policy enforcement and `native_only` mode, and fails closed at startup if gateway search execution is configured.
- `ResponsesStreamRequest` with gateway search and enforcing `plugins/pii` output guardrails is rejected `400` because Bifrost's Responses stream gate closes across injected turns (`ADR-0034`).
- Sequential Go `BifrostContext` reuse after an injected tool run still inherits Core's reserved `BifrostContextKeyInjectedToolsExecuted` on streaming retries until fixed upstream.
