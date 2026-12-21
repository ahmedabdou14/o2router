# ADR-0005: Generic Opt-In Plugin Boundaries and Zero Mandatory Infra

Status: Accepted
Date: 2026-11-25

## Context

AI gateway stacks frequently accumulate heavy mandatory dependencies (Postgres, Keycloak, dedicated billing servers, external policy engines, and custom tenant portals) that turn a lightweight proxy into a fragile monolith and lock adopters into one vendor's control plane.

Inland aims to stay a small, composable Go gateway that works out of the box on a laptop or single VM while scaling cleanly into clustered production deployments.

## Options Considered

1. **Bundle a full control plane (IdP, billing database, tenant portal) alongside the gateway.**
   - Pros: single-repo batteries-included SaaS experience.
   - Cons: forces every user to run and upgrade Keycloak, Postgres, and a billing engine even if they only want PII masking or smart routing; duplicates identity and billing systems enterprises already operate.
2. **Allow plugins to share direct Go dependencies and custom tenant models.**
   - Pros: quick cross-plugin shortcuts.
   - Cons: enabling one plugin drags in transitive dependencies and runtime assumptions from others; coupling breaks independent testing and third-party reuse via the Go SDK.
3. **Independent opt-in plugins keyed on Bifrost native identity with zero mandatory external infrastructure.**
   - Pros: every capability can be enabled alone, tested in isolation, and integrated with any existing IdP, Valkey cluster, Presidio deployment, or CloudEvents/billing pipeline.
   - Cons: cross-cutting features (like custom multi-tenant billing portals) live outside Inland and connect through standard interfaces (OIDC, JWKS, CloudEvents 1.0, webhooks, OTel).

## Decision

1. **Key every plugin on Bifrost native identity.**
   - [internal/identity/identity.go](../../internal/identity/identity.go) reads `ctx.Grant().Identity()` (virtual key, team, customer, user) with fallback to Bifrost's context keys (`BifrostContextKeyGovernance*`, `BifrostContextKeyUserID`, `BifrostContextKeyUserEmail`, `BifrostContextKeyVirtualKey`, `BifrostContextKeyRequestID`).
   - `plugins/jwtauth` maps verified JWT claims into Bifrost's native `x-bf-vk` header and user context keys rather than inventing a parallel auth table.
   - `plugins/limits`, `plugins/pii`, and `plugins/usage` all consume `identity.FromContext(ctx)` uniformly.
2. **Strict package boundaries.**
   - Plugins under `plugins/<name>/` never import each other and never import `github.com/maximhq/bifrost/transports/v2`.
   - Plugins depend only on `bifrost/core`, `bifrost/core/schemas`, `pluginsdk` (for `Factory`, `Deps`, `DecodeSection`, `Duration`, `Drainer`), and `internal/*` (`internal/identity`, `internal/oidcutil`). [ADR-0006](0006-single-go-module-pluginsdk-and-repo-layout.md) moved these types out of root `inland` and enforces the boundary in `internal/archtest`.
3. **Zero mandatory external infrastructure by default.**
   - With no `inland.yaml`, Inland runs stock Bifrost OSS with zero extra services.
   - `plugins/scrub` and `plugins/routing` require zero external dependencies.
   - `plugins/limits` defaults to process-local exact `MemoryStore`; Valkey (`valkey_url`) is opt-in behind the `Store` interface ([plugins/limits/store.go](../../plugins/limits/store.go)).
   - `plugins/pii` defaults to in-process `RegexAnalyzer` (built-in PII and secret detectors with Luhn, IBAN and IPv4 checks); Microsoft Presidio (`presidio_endpoints`) is opt-in behind the `Analyzer` interface ([plugins/pii/types.go](../../plugins/pii/types.go)).
   - `plugins/usage` buffers in memory and ships `jsonl` (stdout/file), `cloudevents` (CloudEvents 1.0), and `webhook` sinks; on-disk SQLite WAL spooling (`spool_dir` / `spool_path`) is opt-in and auto-deletes its database file once drained.
4. **No bundled SaaS monoliths.**
   - Inland does not bundle Keycloak, Lago, Postgres, or a multi-tenant billing UI. Operators plug in their own OIDC IdP (`bff/`, `plugins/jwtauth`) and billing/analytics receiver (`plugins/usage`).

## Consequences

- Each plugin can be imported standalone via Go SDK (`inland.WithPlugin`) or enabled individually in `inland.yaml` without pulling in unrelated infrastructure.
- Operators start with a single binary in minutes and graduate selectively to Valkey, Presidio, OIDC SSO, or CloudEvents metering only when traffic or compliance requires them.
