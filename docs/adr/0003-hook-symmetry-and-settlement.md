# ADR-0003: Hook Symmetry, Placement Ordering, and Single Settlement

Status: Accepted
Date: 2026-11-25

## Context

Inland runs stateful plugins (in-flight concurrency leases and token reconciliation in `plugins/limits`, billable usage settlement in `plugins/usage`, reversible PII state in `plugins/pii`, EWMA/circuit breaker tracking in `plugins/routing`, and error scrubbing in `plugins/scrub`) inside Bifrost's request lifecycle.

Two subtle classes of bugs happen in LLM gateways if hook semantics are not enforced strictly:

1. **Asymmetric transport hooks leak resources.** Bifrost's HTTP transport hooks (`HTTPTransportPreHook` / `HTTPTransportPostHook`) do not have the same strict pairing guarantees across early short-circuits, stream setup failures, retries, and fallback loops. Acquiring a Valkey concurrency lease or opening a billing record in `HTTPTransportPreHook` risks either leaking slots or double-counting fallback attempts.
2. **Wrong plugin ordering leaks data or misattributes traffic.** If PII masking runs after Bifrost's built-in logging or semantic cache, raw PII is written to logs or cached across callers. If rate limiting runs before Bifrost governance, virtual key, team, and customer identities are not resolved yet. If error scrubbing runs before other plugins' `PostLLMHook`, internal errors from later plugins escape unscrubbed.

## Decision

### 1. Never acquire resources in asymmetric transport hooks

- Stateful acquisition happens strictly in `PreLLMHook`. Bifrost runs `PostLLMHook` in reverse onion order, but a successful pre-hook does not guarantee a terminal post-hook. For example, a Responses stream can close on `[DONE]` without a terminal Responses event.
- `HTTPTransportPreHook` is used only for stateless request shaping (`plugins/routing` parsing `models`/`provider`/`@preset/*`) or allocating a lightweight per-request tracking pointer (`trackedRequest` in [plugins/limits/limits.go](../../plugins/limits/limits.go), `usageRecord` in [plugins/usage/usage.go](../../plugins/usage/usage.go), `maskingHolder` in [plugins/pii/pii.go](../../plugins/pii/pii.go)) without acquiring external leases or emitting records.

### 2. Fixed placement and order across Bifrost's onion

Bifrost executes `PreLLMHook` in ascending `(Placement, Order)` and `PostLLMHook` in reverse order:

| Plugin | Placement | Order | Why this slot |
|--------|-----------|-------|---------------|
| `plugins/scrub` | `PreBuiltin` | `math.MinInt` | Outermost `PostLLMHook` so internal Go network/host errors from any plugin or provider are scrubbed last, after Bifrost logs/traces capture the raw error. |
| `plugins/jwtauth` | `PreBuiltin` | `-1000` | Runs `HTTPTransportPreAuthHook` before Bifrost auth to verify bearer JWTs and inject `x-bf-vk` plus user context keys. |
| `plugins/routing` | `PreBuiltin` | `-300` | Expands `@preset/*`, filters/sorts candidates, and applies circuit breaker admission before downstream plugins inspect the request. |
| `plugins/pii` | `PreBuiltin` | `-200` | Strictly before Bifrost's built-in logging and semantic cache plugins so raw PII is masked before logging or caching, and restored on the way back out. |
| *(Bifrost built-ins)* | `Builtin` | *(upstream)* | Governance (resolves `ctx.Grant()` virtual key, team, customer), logging, semantic cache, model catalog resolver, telemetry. |
| `plugins/limits` | `PostBuiltin` | `-500` | Runs after Bifrost governance populates native identity scopes (`vk`, `team`, `customer`) and before `usage` opens a billing record. |
| `plugins/cachesalt` | `PostBuiltin` | `-450` | Stamps HMAC-derived per-tenant `cache_salt` into `ExtraParams`, guards disallowed engine fields, and blocks `/v1/async/*` + `x-bf-async` for strict ZDR after governance. |
| `plugins/mcpguard` | `PostBuiltin` | `-400` | Enforces SSRF-validated loopback MCP relaying (`PreMCPConnectionHook`) and per-scope tool allowlists/timeouts (`PreMCPHook`) keyed on resolved governance identity. |
| `plugins/usage` | `PostBuiltin` | `math.MaxInt` | Innermost `PostBuiltin` so `PreLLMHook`/`PostLLMHook` observe resolved model aliases (`schemas.GetResolvedAlias`) and final provider token usage first. |

### 3. Single-settlement state machine across fallbacks, streams, cancels, and drain

`plugins/limits` and `plugins/usage` each keep one atomic request record on `ctx.Root()` and share the rules below through [internal/settle](../../internal/settle/settle.go):

- **One admission / one settlement across fallback chains**: `PreLLMHook` admits or opens the record once (`reqStateNew -> reqStateAdmitted` in `limits`; `stateNew -> stateWaiting` in `usage`). Subsequent fallback attempts update the active `(provider, model)` route without double-counting. Bifrost sets `BifrostContextKeyFallbackIndex` on every attempt, 0 for the primary, so `PostLLMHook` leaves the record open for the next attempt only when the index is short of the fallbacks the request carries, `AllowFallbacks` is not false, the client has not cancelled, output has not committed, and Bifrost would not skip its own inferred fallbacks after the primary refused the request.

When neither an intermediate measurement nor a cancel tokenizer is available:

- **Streaming chunks and abandonment**: non-final chunks (`BifrostContextKeyStreamEndIndicator` false) mark output as `committed` (and move `usage` from `stateWaiting` to `stateStreaming` once real output arrives) without settling. A client disconnect cancels `ctx.Root()` before Bifrost runs `PostLLMHook` with the usage the stream billed, so a `context.AfterFunc` callback on the root waits one second for that hook and settles the abandoned request without usage only if it never comes.
- **`HTTPTransportPostHook` backstop**: if Bifrost exits without calling a final `PostLLMHook`, `HTTPTransportPostHook` settles once when no attempt is active. The native SSE writer runs deferred post-hooks after the stream channel closes. Bifrost does not expose the completion marker to plugins, so this exception requires both a recorded streaming request and an HTTP 200 SSE response snapshot. The backstop warns and checks the inference root for cancellation only on this path. Other responses use the transport context: a unary handler cancels its inference context on return even when the caller did not disconnect.
- **Graceful shutdown drain**: `plugins/usage` implements `pluginsdk.Drainer` ([drain.go](../../gateway/drain.go)). After `drain_timeout` elapses on `SIGINT`/`SIGTERM`, `EndRequests` cancels open request roots and waits (bounded by `settleTimeout`) for every open request to settle into its delivery queue before `Cleanup` flushes and closes sinks and spools.

- **MCP agent turns**: the pinned core executes synchronous Chat and Responses continuations on the route that served turn one. Only the reserved `BifrostContextKeyMCPAgentServedRoute` permits opening a fresh record on an ended request. Each admitted turn gets its own limits lease and server-derived event ID. The continuation carries the first turn's `parent_request_id`, including when Bifrost reuses the request ID. A refused continuation does not reach the provider or produce a usage charge.

### 4. Stream termination

| End path | Before committed output | After committed output |
|---|---|---|
| Normal terminal response | `success` with usage, `unknown` without it | Same |
| Client disconnect or drain cut | `cancelled`, zero delivered tokens | `partial` |
| Bifrost request deadline or stream idle timeout | `failed`, zero delivered tokens | `partial` |
| Provider read error, reset or error event | `failed`, zero delivered tokens | Same |
| Gateway internal error (including recovered provider panic) | `failed`, zero delivered tokens | Same |
| No terminal Responses event | `failed` if the backstop runs, `cancelled` on caller cancellation | `failed` if the backstop runs, `partial` on caller cancellation |

Only a stream the gateway ends is `partial`. A stream the provider fails bills nothing, even after output, matching [Bifrost](https://github.com/maximhq/bifrost/issues/10823). A stream that ends without a terminal event was cut by the provider, so the backstop treats it the same way. For `partial`, prefer the terminal `BilledUsage`; otherwise use a copy of the last observed provider measurement. Never read the provider's mutable in-progress accumulator on a backstop goroutine. Use the configured cancel tokenizer for missing or estimated output when possible. A missing measurement is not proof of zero work. Exact prompt retokenization and the unknown cached-input split are tracked separately from the basic stream backstop. Delivered token counts do not discard provider spend: limits reconciles consumed tokens, and [ADR-0021](0021-usage-cost-and-gateway-boundary.md) governs catalog cost and wasted fallback attempts.

At the drain cutoff, [Run](../../gateway/drain.go) closes active HTTP client sockets before the plugins cancel inference. An interrupted chunked SSE response therefore ends with a transport error, not `[DONE]` or a synthetic `response.failed`. Limits allows the terminal hook to reconcile the lease. Hijacked WebSocket sessions are not active HTTP responses.

The native SSE backstop covers the zero-chunk case where no hook has cleared `attemptActive`. Neither a deferred HTTP hook nor the leak guard is permission to emit a second event.

The [WebSocket wire test](../../testkit/conformance/responses_ws_test.go) distinguishes native Responses from the HTTP bridge behind the same upgrade route. Both admit and settle each turn, but Bifrost 2.8 constructs the native outbound bytes before pre-hooks. The bridge sends masked input and the cache salt; native does not. Strict profiles must keep the `realtime` group excluded until the upstream request builder carries those changes. The dashboard WebSocket is unrelated.

## Consequences

- Every logical request is counted once for RPM/TPM/concurrency and billed once for usage, regardless of fallback depth, streaming chunk count, client disconnects, or process shutdown.
- Changing any plugin's `Placement` or `Order` is a breaking architectural change and requires updating this ADR and its tests.
