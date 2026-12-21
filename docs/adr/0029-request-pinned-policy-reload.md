# ADR-0029: Pin one operator policy revision per HTTP request

Status: Proposed

## Context

Operators need live policy updates, including promoting a revision behind a stable model alias. The edge decides network access before Bifrost builds a request context. Routing expands an alias in a transport hook, PII runs before governance, and limits charges the scopes admitted after governance. Looking up the latest policy separately at each step can mix revisions on a single request.

## Decision

Use the existing `inland.yaml` grammar and one trusted source of complete operator configurations. The source is not an inference dependency. A reload is explicit: the CLI can reread its startup file on SIGHUP, or an embedder can call `Gateway.ReloadPolicy`. The embedder supplies its startup configuration and a `gateway.PolicyProvider` that reads the authoritative configuration. A database notification can trigger that call; it is not itself a policy or an ordered change to apply.

Compile every supported section before publishing a single immutable snapshot with `atomic.Pointer`. Compare the remainder with startup configuration and reject changes that require restart. Publish nothing on error. Keep plugin instances, analyzer clients, breakers, stores and outstanding leases. An unchanged policy keeps its original load time. The admin status reports a SHA-256 hash of only the selected policy inputs, not a digest of credentials or the entire file.

Pin the snapshot as a typed fasthttp user value before the public edge, like the client address in [ADR-0007](0007-edge-client-ip.md). The synchronous alias expansion hook reads the pin from the transport parent. It does not retain the pooled HTTP context. Bifrost copies user values onto the inference context. Stream restoration and settlement use state established at admission.

The [operator guide](../../site/src/content/docs/docs/settings/process-and-egress.mdx) lists reloadable fields. A new complete revision replaces the last: no patch merging, implicit source priorities or last-writer-wins updates by independent plugins. Scope resolution for limits is unchanged: an exact override replaces that scope's rule, and all applicable scopes are enforced. The request's explicit routing and key defaults retain their existing precedence.

Earlier PII policy review established a strict monotonicity rule: a key can add protection but cannot weaken a customer requirement. PII therefore unions entity sets and uses the strongest required action across all matching scopes. It does not interpret omission or an empty list as permission to clear protection. With scoped rules configured it refuses inspection when it cannot identify the relevant scopes from the resolved Grant. This decision applies to PII only.

## Alternatives

- Rebuild the middleware and plugin stack on reload: resets counters, shadow workers, analyzer clients and in-flight leases.
- `sync.Map` or independent `atomic.Pointer`s per plugin: individually race-free but can admit one request under conflicting revisions.
- `fsnotify` (BSD-3-Clause): detects file events, not complete revisions. The explicit `os/signal` trigger works with atomic file replacement and adds no dependency.
- Extend the cluster event bus or add a new `pgx` listener: [ADR-0013](0013-pluggable-cluster-sync-and-horizontal-scaling.md) already covers change propagation for Bifrost management writes and the key replica. Neither supplies a committed, multi-section Inland policy. Do not treat either as a second writer.

## Boundaries still open

- The API key remains one lookup of its existing SQLite row, including its four network scopes and routing defaults ([ADR-0010](0010-apikeys-hashed-store-and-grant-bridge.md)). Its database version is not part of the operator file hash. Atomic publication across a separate key database and the operator file would require a shared source transaction.
- Updating an alias is not creating a new tenant-level default fallback list. Fallback precedence is request over key over customer, with unset inheriting and an empty key list disabling defaults. The v2 key projection currently reads both as an empty list. A tenant-default feature needs to preserve that distinction in the source and replica; no team or user precedence is inferred here.
- MCP settings are restart-only. Current allow rules can combine across scopes. Live MCP grants must not widen a tenant's ceiling, for either discovery or invocation.
- This is a node-local publication, not a fleet-wide commit. There is no new HTTP write route, database schema, built-in subscriber or propagation SLA.
