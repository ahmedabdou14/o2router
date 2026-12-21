# ADR-0018: Reserve an Estimated Cost at Budget Admission

Status: Accepted (Option 1, with drop-in reservation seam)
Date: 2026-11-26
Updated: 2026-11-28

## Context

`plugins/limits` charges USD budgets after the fact. Admission refuses a request only once the spend already settled in the window has reached the limit (`windowRefusal` in [store.go](../../plugins/limits/store.go) and the first check in [admit.lua](../../plugins/limits/admit.lua)). The cost is priced in `PostLLMHook` and added by `finish.lua` when the request settles ([ADR-0013](0013-pluggable-cluster-sync-and-horizontal-scaling.md), Distributed Budgets and Quotas).

So every request admitted while the budget still has room runs to completion and is charged in full. With a budget of 10 USD and 9.90 USD spent, 50 concurrent long requests that each cost 0.50 USD are all admitted and the window settles at 34.90 USD. The overshoot is bounded only by how many requests a scope runs at once and how much each one costs. `max_in_flight` bounds the first, and nothing bounds the second, because a request's cost depends on its output length, which nobody knows at admission.

Token quotas already avoid part of this: admission reserves the request's input estimate (bytes / 4, capped at `max_tokens`) in the window, and `finish.lua` swaps it for the real count in the window it was reserved in. Budgets have no such step.

### What peers do

- **LiteLLM** reserves by default. Before the call it estimates the request's maximum cost from the request body and the model's pricing, using `max_tokens` or `max_completion_tokens` when set and the model's configured limits otherwise. It refuses the request if the reservation would exceed the budget, and replaces the reservation with the priced cost after the response. Routes without token pricing (some image and audio routes) fall back to recorded spend. `general_settings.disable_budget_reservation: true` turns it off, which the docs say lets concurrent requests exceed a budget. The counter lives in Redis and is reconciled to Postgres in the background ([docs](https://docs.litellm.ai/docs/proxy/users), section "Budget reservation").
- **Bifrost governance v1.12.3** checks budgets against current usage before the call (`CheckBudgets` in its resolver) and adds the cost after, with no reservation, like Inland today.

### What Bifrost gives us

Bifrost stamps its model catalog on every request context. `ctx.CalculateCost` prices a response, and `ctx.GetModelInfo` returns the model's `MaxOutputTokens`. `plugins/limits` already prices a failed attempt's billed usage by building a response around it (`costedResponse`), so the same call can price an estimated usage before the request runs. No new dependency is needed for any option below.

## Goals

- Bound how far concurrent requests can push a scope past its USD budget, with a bound an operator can state.
- Keep one rule set for `MemoryStore` and the Lua scripts, as ADR-0013 requires.
- Keep admission one Valkey round trip per hash tag group, and keep a crashed node from holding budget it never settles.

## Non-Goals

- Exact cost prediction. Any estimate is either an upper bound (refuses requests that would have fit) or a guess (still overshoots).
- Pricing request types the catalog cannot price before the response, such as image, audio and video generation.
- Changing token quotas or per-minute limits.

## Options Considered

The options are not ranked. Each one names when it fails.

### 1. Keep settle-only budgets and document the bound

- **Mechanism.** No code change. The docs state that a budget can be exceeded by up to `max_in_flight` times the cost of the costliest request a scope can make, and recommend setting `max_in_flight` and provider-side `max_tokens` on budgeted scopes.
- **Trade-offs.** Nothing new to test or keep in parity between `MemoryStore` and Lua. Admission stays as fast as it is. The bound is real but loose, and operators must reason about it themselves.
- **Fails when** a scope has no `max_in_flight` (the overshoot is unbounded), or when a budget is a hard contractual ceiling, such as a prepaid customer balance.

### 2. Reserve an estimate in the window counter

- **Mechanism.** `PreLLMHook` prices an estimated usage with `ctx.CalculateCost`: the input estimate limits already computes, plus `max_tokens` from the request or else the model's `MaxOutputTokens`. Admission refuses when `micro_usd + reserved_micro_usd + estimate > limit`, and otherwise adds the estimate to a `reserved_micro_usd` field in the window's hash. `finish.lua` subtracts the reservation, if the request settles in the window it was reserved in, and adds the real cost, the same way token quotas reconcile today. Requests the catalog cannot price reserve nothing and fall back to today's check, as LiteLLM does.
- **Trade-offs.** The smallest change: one more field in a hash that already exists, the same reconcile path as tokens, and no new keys, so Valkey Cluster hash tags are unchanged. Close to LiteLLM's behavior, so operators coming from it get what they expect.
- **Fails when** a node dies between admission and settlement: the reservation stays in the counter until the window ends, which for a `monthly` budget can block spend for weeks. It also refuses early when the estimate is loose: a request without `max_tokens` on a model with a large output limit reserves that whole limit. A fallback to a costlier model is not covered by the primary's estimate.

### 3. Reserve an estimate tied to the in-flight lease

- **Mechanism.** Same estimate and the same refusal rule as option 2, but each reservation is stored per request slot, next to the in-flight lease that `admit.lua` already writes (the random slot ID of ADR-0013). Admission keeps a running sum per window and, before checking it, drops the reservations whose lease expired, as it already drops expired in-flight members with `ZREMRANGEBYSCORE`. The existing lease renewal keeps live reservations alive. `finish.lua` and `rollback.lua` remove the slot's reservation with its lease.
- **Trade-offs.** A crashed node's reservation is released one lease after it stops renewing, not at the end of the window. It reuses the lease, renewal and end-mark machinery that is already tested against partial outages. It costs more: a per-slot record and a sweep in `admit.lua`, the same in `MemoryStore`, and every budgeted request needs a lease even on scopes without `max_in_flight`, which today skip renewal entirely.
- **Fails when** Valkey is down under `fail_open`, as every option does, since nothing is counted. Like option 2 it refuses early on loose estimates and does not cover a costlier fallback.

## Decision

Option 1 for the built-in stores, paired with an explicit extension seam in `plugins/limits` so Option 2, Option 3, or a custom reservation policy can replace settle-only admission without changing `Plugin`'s hook lifecycle, fallback tracking, stream abandonment, or shutdown draining.

- **Built-in behavior (Option 1).** `MemoryStore` and `ValkeyStore` keep settle-only budgets with no extra Lua state or admission overhead. The configuration docs and [ADR-0013](0013-pluggable-cluster-sync-and-horizontal-scaling.md) state the overshoot bound (up to `max_in_flight` times the costliest request a scope can make) and recommend setting `max_in_flight` and provider-side `max_tokens` (or `max_completion_tokens`) on budgeted scopes.
- **Drop-in extension seam.**
  - `limits.CostEstimator` computes a request's micro-USD reservation at admission with access to `*schemas.BifrostContext` (including `ctx.CalculateCost` and `ctx.GetModelInfo`), `*schemas.BifrostRequest`, and the resolved `[]ScopeLimit`. Leaving it unset (or returning 0) preserves Option 1.
  - `limits.BudgetReserver` (`AdmitBudget`) is an optional `Store` capability alongside `LeaseRefresher`. When the active `Store` implements `BudgetReserver`, `Plugin` calls `AdmitBudget` with the estimated micro-USD reservation instead of `Admit`.
  - `limits.Held` carries `ReservedMicroUSD`, `RenewLease` (so a lease-backed Option 3 reservation joins `Plugin`'s `LeaseRefresher` loop even on scopes with no `max_in_flight`), and an opaque `State` field handed back to `Refresh` and `Finish` for single-settlement reconciliation.
  - `limits.WithCostEstimator`, `limits.WithStore`, and `limits.WithStoreWrapper` configure `limits.New`, `limits.NewWithStore`, and `limits.Factory(opts ...Option)`.

## Open Questions for Future Reservation Implementations

If Inland later ships built-in Option 2 or Option 3 behind `inland.yaml`, these choices remain to be settled:

- **The estimate when the request sets no `max_tokens`.** Options: the model's `MaxOutputTokens` (safe but often refuses early), a per-budget `reserve_usd` floor set by the operator, or refusing budgeted requests that set no output limit. This matters for options 2 and 3 alike.
- **Fallback chains.** Reserve for the primary only, or for the costliest model the request names? Bifrost can add inferred fallbacks the caller never named.
- **Streams.** A stream's cost is only known at the end, so its reservation is held for the whole stream. Long agent streams would hold budget for minutes.
- **Status and alerts.** Whether `budget.threshold` alerts fire on reserved plus settled spend or on settled spend only, and whether `/api/inland/status` reports reservations.

## Consequences

- Built-in `MemoryStore` and `ValkeyStore` stay unchanged in behavior and performance; the configuration docs and [ADR-0013](0013-pluggable-cluster-sync-and-horizontal-scaling.md) state the overshoot bound.
- Custom Go binaries and future built-in reservation modes can drop in Option 2, Option 3, or an external prepaid balance check via `limits.Factory(limits.WithCostEstimator(...), limits.WithStoreWrapper(...))` or `limits.WithStore(...)` without modifying `Plugin` hooks or breaking single-settlement guarantees.
- Built-in Lua scripts (`admit.lua`, `finish.lua`, `rollback.lua`) need no changes until a built-in reservation mode is added.

## Libraries Evaluated

No library replaces the reserve-and-reconcile step. The engines reviewed for ADR-0013 (`go-redis/redis_rate`, `ulule/limiter`, gubernator, Envoy ratelimit, `mennanov/limiters`) count one key per call and have no reservation that is reconciled later with a different amount. Bifrost's model catalog already provides the pricing every option needs.
