# ADR-0010: Inland API Keys, Hashed Local Store, and Grant Bridge

Status: Accepted
Date: 2026-11-25

Amends AGENTS.md invariants 4 and 6, and [ADR-0005](0005-generic-opt-in-plugin-boundaries.md) decision 4.

## Context

Operators want gateway API keys they can issue, scope and revoke without running Bifrost's admin API or giving callers Bifrost virtual keys. Bifrost v2.6.0 already enforces what a request may reach through the request's `Grant`: governance reads `Grant.Access()` when it is set, routing narrows providers from it, logging and object ownership read `Grant.Identity()`. What was missing is a credential Inland verifies itself and a way to express its permissions in those native types.

Three traps in Bifrost decide the shape:

- Governance resolves access only from virtual keys. A credential of any other kind that carries no recorded access is refused as access not found.
- Routing a bare model name such as `gpt-4o` asks `Access.GrantedProvidersForModel`. An access with no provider permits answers with no providers, and the model catalog resolver then picks none.
- Governance unions a permit for default-allowed agents into the caller's permits before checking agents, which would widen any key.

## Options Considered

1. **Mint a Bifrost virtual key per Inland key.** Reuses governance as is, but puts a second secret per key in Bifrost's config store and couples key issuance to the admin API.
2. **Translate `sk-inl-` keys into an `x-bf-vk` header (as `jwtauth` does).** Needs a matching virtual key row anyway, so it is option 1 with an extra hop.
3. **Verify the key in Inland and install its Identity and Access on the Grant.** No Bifrost rows, and every Bifrost consumer of the Grant enforces it unchanged.

## Decision

Option 3, as opt-in `plugins/apikeys` (`enabled: false` by default).

1. **Key format.** `sk-inl-` followed by base62 of 32 random bytes (43 characters) and base62 of their CRC32 (6 characters), each left padded, 56 characters in all. Length, alphabet and checksum are checked offline so garbage never reaches the store. The store holds only the SHA-256 hex digest of the whole secret, with no pepper. Secrets and digests are never logged or reported. `apikeys.GenerateKey` returns a secret and its digest for a stateless `inland keys generate` command.
2. **Key IDs** carry the fixed prefix `inlk_`, so they never collide with Bifrost virtual key IDs in logs, ownership records or limits.
3. **Store.** A local SQLite replica in WAL mode (`synchronous=NORMAL`) with one writer connection and a pool of read-only, memory-mapped reader connections (`mode=ro`, `_query_only`, one per `GOMAXPROCS`). The request path runs one prepared primary key lookup by digest. No key set is held in Go memory. Rows carry the allow lists, routing policy, four network scopes, `expires_at`, `revoked_at` and `row_version`.
4. **Backends.** `backend` is required and is `static` or `postgres`. `static` loads pre-hashed keys from `inland.yaml` into the same SQLite schema at startup, so tests exercise the production lookup. `postgres` makes Postgres the only writer. Each replica reads a full snapshot after establishing `LISTEN`, including on reconnect, so missed hard deletes and a reset `row_version` cannot survive reconnection. Ordinary notifications fetch only newer versions. [ADR-0013](0013-pluggable-cluster-sync-and-horizontal-scaling.md) chose periodic full reloads over an XOR fingerprint for drift during an uninterrupted connection.
5. **Phase one, `HTTPTransportPreAuthHook` (`PreBuiltin`, `-950`).** Reads the key from `Authorization: Bearer`, `x-api-key`, `x-goog-api-key`, `api-key` or `x-bf-vk`. A key alongside any other credential (a different key, a non-Inland bearer, `x-bf-vk`, `x-bf-direct-key`) is refused with `400 ambiguous_credentials`. In the default `mode: exclusive` a request without a valid key gets `401`; in `mode: hybrid` it goes on to Bifrost auth untouched. The key headers and `X-Inland-Client-IP` are blanked so neither reaches a provider. The hook records `BifrostContextKeyAuthCredential` as kind `inland_key` with the key ID, never the secret, plus the resolved key and its `internal/keypolicy` routing policy.
6. **Network scopes.** Customer, team, user and key each may list CIDRs. Every scope that lists any must contain the client address from `X-Inland-Client-IP`, which `front` resolves (ADR-0007). A missing or invalid address with any scope set is `403 address_not_allowed`. CIDRs follow `front`'s rules: no host bits, no IPv4-mapped ranges.
7. **Phase two, `ensureGrant`.** `PreRequestHook`, `PreLLMHook`, `PreMCPHook` and `PreMCPConnectionHook` install, once per request, an Identity (credential, user, team, customer, and `VirtualKey` set to the key so object ownership isolates files and batches per key) and an Access, before governance runs. The deprecated governance context keys are stamped for code that predates the Grant.
8. **Access shape.**
   - One provider permit per provider, holding the key's `allowed_models` (`[]` allows none, `["*"]` all) and all of that provider's keys. A `provider/model` entry applies to that provider only. Providers come from `providers` in config, else an injected `ConfiguredProviders` callback, else every built-in Bifrost provider. Providers that are not configured are harmless, since Bifrost intersects with its own.
   - The key's permit is also the scoping permit under `intersect`. Every answer is unchanged, and the default agent permit governance unions in cannot widen the key.
   - MCP tools come from `allowed_mcp_tools` in Bifrost's `<client>-<tool>` and `<client>-*` syntax (`[]` allows none, `["*"]` all), answered by a thin wrapper over the stock access. Nothing hardcodes a tool as allowed.
9. **Model listings** are filtered to allowed models in `PostLLMHook`, on top of governance's own filter.
10. **Status** reports `enabled`, `backend`, `mode`, `keys_cached`, `stale`, `last_sync_age_ms` and counters. Never secrets, digests or DSNs.
11. **Postgres outage policy**. Start only after a full read succeeds. After startup, warn at `stale_after` and refuse managed keys with a retryable HTTP 503 at `max_stale` until a sync succeeds. The [configuration reference](../../site/src/content/docs/docs/configuration.mdx) defines the timing bounds.

An unbounded replica could keep accepting a revoked key for the entire outage. Cap the grace period at 15 minutes. Zero selects the default and cannot disable the bound. Static keys do not depend on a replica.

## Consequences

- AGENTS.md invariant 4 gains `plugins/apikeys` at `PreBuiltin`, `-950`. Invariant 6 allows this one hashed key store because it projects into the native Grant rather than standing beside it.
- ADR-0005 decision 4 said Inland bundles no Postgres. The `postgres` backend uses an operator's existing Postgres; Inland still ships none, and `static` needs no service at all.
- The Access is enforced by Bifrost's built-in governance plugin, which loads whenever a config store or governance section exists (the default). Without it nothing checks the allow lists.
- A replica follows the current Postgres primary, including after point-in-time recovery. Before reconnecting gateways to a restored primary, replay revocations made after the restore point. A full snapshot repairs replica drift; it cannot recover a revocation missing from Postgres itself.
- Paths where governance evaluates before any plugin hook runs (the `/mcp` gateway and realtime upgrades) find no recorded access for an `inland_key` credential and refuse it as access not found. They fail closed until a later change covers them.
- `front` stamps `X-Inland-Client-IP` only when the gateway sets `front.Config.EmitClientIPHeader`. Wiring that flag when `apikeys` has scopes belongs to the gateway; until then scoped keys fail closed.
- Allow lists match model names as written, not through Bifrost's catalog aliases.
