# ADR-0035: PostgreSQL limits, rolling windows, and adaptive pressure

- **Status:** Accepted
- **Date:** 2026-12-24

## Context

`plugins/limits` already shares exact counters through Valkey and keeps an in-process store for single-node use ([ADR-0013](0013-pluggable-cluster-sync-and-horizontal-scaling.md)). Many deployments already run PostgreSQL for `plugins/apikeys` or their own control plane and do not want a second datastore just for limits. Those same deployments also see two admission problems that a fixed one-minute bucket does not solve:

- A fixed minute resets on the clock, so a full quota at second 59 and another full quota at second 0 both pass. That is a 2x burst across the boundary.
- Under load, batch traffic and interactive traffic draw from the same ceiling. A burst of batch calls can crowd out the calls a person is waiting on. Upstream `429` responses then arrive after the gateway has already admitted the work.

Budgets stay settle-only on the memory and Valkey stores ([ADR-0018](0018-reserve-estimated-cost-at-admission.md)). A PostgreSQL store can reserve an estimate because a crashed replica's reservation is a row with an expiry, not a counter that lives until the window ends.

## Libraries considered

- **`github.com/jackc/pgx/v5`** is already required by `plugins/apikeys`. The pool, advisory locks, and `pgx.Identifier` quoting cover this store without a new driver. `database/sql` plus `lib/pq` would add a second Postgres stack and a less direct way to take a transaction-scoped advisory lock.
- **`go-redis/redis_rate`, `ulule/limiter`, `mennanov/limiters`, gubernator, and Envoy ratelimit** were already rejected for budgets in [ADR-0018](0018-reserve-estimated-cost-at-admission.md). They count one key per call. They do not reserve an estimate and replace it with a different settled amount, and they do not split one ceiling into a protected floor and a shared remainder.
- **`SELECT ... FOR UPDATE` on a single scope summary row** serializes writers, but every admission for that scope rewrites the same hot row. A ring of one-second rows spreads the writes. The lock is a transaction advisory lock on the scope key instead of a row lock, taken in sorted scope order so two requests that name the same scopes cannot wait on each other.
- **In-process `time` and integer thousandths** implement AIMD. No rate-limit library models "halve, then add a fixed step after a clean interval" against an injected clock.

## Decision

Add an opt-in `backend: postgres` that implements `Store`, `BudgetReserver`, and `LeaseRefresher`. Memory remains the default when neither Valkey nor Postgres is configured. `postgres.dsn` and `valkey_url` cannot both be set. `fail_mode` matches Valkey: `fail_open` admits without counting, `fail_closed` returns `503`, and `local_fallback` counts on the in-process store until Postgres answers. A refused connection at startup does not stop the process. A rejected login or a schema error does.

### Locking and settlement

Each admission, finish, and release runs in one transaction:

1. Take `pg_advisory_xact_lock` on a length-prefixed scope key, in sorted order. The key is plain text: PostgreSQL rejects a NUL byte in `text`.
2. Read `clock_timestamp()` after those locks. Admission must not use a clock sample from before the wait, or a request that waited can miss a bucket written while it waited.
3. Take the member lock after the scope locks on finish and release.
4. Drop expired leases and return expired budget reservations before the decision. Bucket rows older than the rolling window are deleted for that scope. A hold stays until `max_hold` plus the finish retry, including when the scope has no in-flight lease, so a request that outlives the minute still has a row for `Finish` to charge. `max_hold` does not end the request. If that row is already gone, `Finish` charges from the tier and the estimate kept on the admission, one scope at a time, so a deleted shared scope is still charged when another scope's row remains. A periodic prune deletes those expired rows for scopes the current request does not name, and it deletes more settlement rows than one batch of admissions inserts. The prune measures age with `clock_timestamp()`, the same clock that wrote the rows, and the window cutoff is floored to milliseconds so a fraction of a millisecond cannot round into the next window.
5. Insert or refuse. A refusal commits only the expiry sweep. A finish whose commit cannot be confirmed is retried in the background for one minute, and a later success still reports the charge. `Close` stops that loop on the first cancelled call instead of walking the queue against a hung server. Schema creation takes one advisory lock so replicas starting together do not trip over `CREATE TABLE IF NOT EXISTS`. A duplicate-object error rolls back to a savepoint, because the transaction is already aborted. A caller's cancel does not start the schema backoff, a probe that finds the backoff already set does not probe again, and a waiter leaves as soon as the probe fails, including a permanent schema error such as a missing privilege. That error still pauses later probes for the connect timeout, and startup still rejects the store. A caller's own deadline does not count as a server failure. After the schema is ready, a timeout while a query is running, or an unreachable server, pauses new admissions for the connect timeout. A timeout counts as contention only for the time after this store last held every pool slot, compared with half of the smaller of the query budget and the caller's remaining time. A deadline within 50ms of the store timeout, or within half of that timeout when it is shorter, is still the whole budget, because reading the deadline already takes a little time, so a store timeout below 200ms still detects a hung server. The 200ms floor applies only when the caller left more than that slack. A few milliseconds left on a 50ms timeout is contention, not an outage. A dial or ping that had the store budget to answer is a server failure, including on a readiness probe. The probe does not report ready while the outage gate is refusing traffic, while the last failure is still marked degraded, or until the schema is usable. An inconclusive probe does not clear that degraded flag. It skips its ping only when the time left is under 200ms and shorter than the query budget by that same slack, so a deadline that matches the store timeout still pings and can clear a recovered store. A probe whose deadline was already gone does not record a failure, and neither does a deadline that expires while schema setup is succeeding, because the pool was not asked. The query budget starts once that connection is held. Prune uses one of those counted connections. An idle-connection ping is at most half the query budget and at most 1s. With one pool connection, a dead socket keeps that slot until pgxpool finishes closing it, which takes up to 15s. One failed lease refresh leaves the request in the renew loop. A retry of that refresh starts again from no rows updated.

Finish and release insert one settlement row keyed by the random member id. The first commit wins. A retry sees the row and does not change counters or charge the budget again. `lock_timeout` is half the transaction budget, so a lock wait returns `55P03` while the caller still has time to retry the transaction once. A deadlock (`40P01`) retries the same way. Finish and release detach the caller's cancel, the same way the Valkey store keeps only the trace span, so a client disconnect still settles.

Per-minute usage is one row per scope per second. The hot write is that second's row, not a single counter for the whole minute. Longer quota and budget windows stay on their own rows, as they do in memory and Valkey.

`AdmitBudget` with a non-zero estimate adds that amount to `reserved_micro` and stores a reservation that expires with the lease. Finish subtracts the reservation and adds the priced cost. Alerts still fire on settled spend. Refresh extends the lease and the reservation up to `max_hold`. A replica that stops refreshing loses the reservation at expiry, so a crash cannot hold a monthly budget until the month ends.

### Rolling 61 second window and 11 second burst

The minute window is 61 one-second buckets. A bucket stays visible while its age is less than 61 seconds, which is the current second plus the previous 60. The ring length is 61 so the current second and the second that is exactly 60 seconds old do not share a slot. Age 61 overwrites that slot and is already outside the window.

The burst window is the newest 11 of those seconds (age less than 11). Its ceiling is `requests_per_minute * 11 / 61`, and at least 1 when the minute cap is positive. A caller cannot spend the whole minute quota inside 11 seconds. Both windows are configurable. The burst must be a whole number of seconds and shorter than the rolling window, which itself is at most 5 minutes.

The memory and Valkey stores use the same buckets when `rolling.enabled` is set, and Valkey also supports `priority.enabled` and idempotent `Release` through single-slot Lua scripts (`admit_rolling.lua`, `finish_rolling.lua`, `rollback_rolling.lua`, and `refresh_rolling.lua`). Postgres always uses rolling windows. Fixed one-minute buckets stay the memory and Valkey default so existing rules keep their current behavior.

### Priority floors

`priority.enabled` is off until set. The protected tier, `interactive` by default, may use a reserved floor (30 percent unless `reserved_floor_percent` says otherwise) and then idle shared capacity. Other tiers, `batch` by default, use only the shared remainder. A tier with `shed_above` is refused with `429` and `Retry-After` while utilization is above that fraction, even when some shared capacity remains. The tier is the `X-O2-Priority` header, or the `o2_priority` chat extra parameter when the header is empty. An unknown value uses the default tier, which does not draw on the floor.

### AIMD

`pressure.enabled` is off until set. After an upstream `429` that this plugin did not generate, the headroom for that provider and model is halved, to a floor of 0.25, and it does not halve again for 10 seconds. Each clean minute adds 0.05, up to 1. The factor is thousandths, so 0.5, 0.25, and 0.05 stay exact. Admission multiplies `requests_per_minute`, `tokens_per_minute`, and `max_in_flight` by that factor and keeps at least 1. Budgets and long-window quotas are not scaled. With Postgres (a locked row per provider and model) or Valkey (`pressure.lua` keyed per `{provider:model}`), replicas share one multiplier. The status snapshot reports the multiplier, the latest rolling utilization, and the shed counter. It does not include DSNs, passwords, or tenant identifiers.

Cluster readiness treats `backend: postgres` as distributed, including its budgets, and reports it degraded while Postgres cannot be reached. That matches Valkey.

## Consequences

- A deployment can share limits across replicas with the Postgres it already runs.
- Memory and Valkey behavior is unchanged until `rolling`, `priority`, or `pressure` is enabled.
- AIMD and shedding are per gateway until `pressure` or `priority` is turned on. Enabling them changes who is admitted under load. Leave them off until the ceilings are known.
- Settlement rows are kept so a retry cannot double-charge. The store deletes a small batch of rows older than 24 hours during admission.
- Postgres tests run when `O2ROUTER_TEST_POSTGRES_DSN` or `TEST_POSTGRES_DSN` is set, in the same way as `plugins/apikeys`. The rolling, floor, and AIMD tests do not need a server.
