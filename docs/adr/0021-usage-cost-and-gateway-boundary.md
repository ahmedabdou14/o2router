# ADR-0021: Usage events carry catalog cost, and Inland stays the provider layer

- **Status:** Accepted
- **Date:** 2026-11-29

## Context

Inland prices a request for budgets in `plugins/limits` with `ctx.CalculateCost` and charges failed attempts when the logical request settles. The usage export did not. It dropped intermediate fallback failures, omitted the dollar amount, and metered only eight request types while the catalog prices speech, images, video, and the rest.

A comparison with an application gateway that sits in front of Inland settled the layering. That gateway is the API its callers use. Inland is the provider-plumbing layer: many providers, failover, budgets, rate limits, masking, and a usage export. The two do not replace each other.

## Packages evaluated

| Capability | Candidates | Decision |
| --- | --- | --- |
| Dollar amount on a usage event | `ctx.CalculateCost` (already used by `plugins/limits`) vs. a vendored models.dev fetch on the request path | `ctx.CalculateCost`, converted with `settle.MicroUSD`, the same rounding budgets use. A missing catalog row is zero. No network call on the request path. The catalog already embedded in Bifrost is the air-gap price table. |
| Failed-attempt visibility | Drop the attempt, add its tokens into the winner, or keep them in separate fields | Separate `wasted_*` fields on the one event the caller received, so a meter that sums `cost_micro_usd` is not charged twice. Opt-in `per_attempt` emits one event per attempt instead. |

## Decision

1. A settled usage event carries `cost_micro_usd` from `ctx.CalculateCost` on the response, or on the provider's billed usage when the attempt failed. GPU time is not invented from a token price. A deployment that measures GPU-seconds keeps that calculation outside Inland.
2. The default export is one event per logical request: the attempt the caller received. Attempts that did not win contribute `wasted_input_tokens`, `wasted_output_tokens`, and `wasted_cost_micro_usd`. `per_attempt: true` emits one event per attempt, each with its own `id`, the same `request_id`, and `attempt_index` starting at 1. Those events do not also fill `wasted_*`.
3. `isBilledRequestType` follows the request types the catalog prices, including the stream forms Bifrost folds into those types.
4. `X-Inland-Call-Site` is copied onto the event as `call_site_id`, capped and stripped of control characters. Inland does not resolve it to a model, a pin, or an alias.

### Measuring work that is not inference

Speech characters, audio seconds and completed image counts come from the native response, without deriving a token price. Counting a prompt is a measured operation, not inference: it has a separate per-key request limit and its reported size does not go into billable tokens. Each actual MCP tool execution uses Bifrost's paired `PreMCPHook` and `PostMCPHook` and a call-local record. It consumes requests and concurrency but not inference tokens or dollars. Discovery is not tool execution. An LLM continuation is a separate model request, not the tool call. Both use the existing limits store and usage queues.

Private session labels travel as typed context values. Bifrost's transport hook copies changed request headers but does not remove deleted headers, so the gateway strips these labels before handing the request to Bifrost. An explicit CloudEvents label list controls both data and subject; existing receivers retain their identity labels when the list is absent.

### What Inland does not take

- Schema-repair retries. Rewriting a prompt until it matches a schema is application logic. Inland passes `response_format` through.
- Classifiers, ML invoke, GPU servers, LoRA adapters, and a model registry. An OpenAI-compatible GPU server is one more provider. Which deployment exists, and whether it is cold, stays with the platform that serves it.
- Call-site resolution, run pins, replay, and a routes screen. A call-site id is a label. Choosing the model for a named place in workflow code stays with the caller.
- Replacing the caller's identity provider. Virtual keys remain an optional Inland feature for apps that must not hold a provider key. A verified claim is not turned into a second secret stored in config.
- Loading provider configuration from Valkey or Redis. Counters, breakers, cache salts, and the cluster bus may use Valkey. Provider keys live in the Bifrost config store. `inland.yaml` stays bootstrap. See [ADR-0013](0013-pluggable-cluster-sync-and-horizontal-scaling.md).

The admin audit log and the usage event stay separate. Audit records admin mutations. Usage records requests. A webhook spool for the audit sink, so a full queue is written to SQLite instead of dropped, continues [ADR-0020](0020-observability-readiness-and-pluggable-audit-sink.md) and is not part of this change.

## Consequences

- A billing meter can sum `cost_micro_usd` once per logical request. Wasted spend is visible beside it.
- Speech, image, video, and the other catalog types show up in the export. A type the catalog cannot price still contributes an event with `cost_micro_usd` of 0 when Inland meters it.
- Operators who want every attempt as its own row turn on `per_attempt` and accept that summing those rows counts every attempt.
