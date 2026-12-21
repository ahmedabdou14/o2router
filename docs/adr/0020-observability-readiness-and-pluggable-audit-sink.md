# ADR-0020: Observability Metrics, `/readyz` Readiness Probe, and Pluggable Gateway Audit Sink

- **Status:** Accepted
- **Date:** 2026-11-29

## Context

Inland passes `pluginsdk.Deps.Meter` (`otel.Meter("inland")`) to every plugin and exposes `/livez` at the edge, yet three operational gaps remained:

1. **Readiness vs. liveness:** Kubernetes probes in `charts/inland/values.yaml` pointed both `livenessProbe` and `readinessProbe` at `/livez`, which always returns `200 OK`. A pod draining during shutdown, running `limits` with `fail_mode: fail_closed` while Valkey is unavailable, holding a stale Postgres API key cache, or running strict multi-node cluster mode with an unhealthy event bus still advertised itself as ready to receive traffic.
2. **Metric coverage:** Eight of nine plugins, `edge/`, `gateway/audit`, and `dashboard/auth` emitted no OpenTelemetry metrics, leaving operators without Prometheus or OTLP visibility into refusals, auth denials, PII detections, circuit trips, MCP guard decisions, or usage spool lag.
3. **Ephemeral admin audit trail:** `gateway/audit.go` recorded admin mutations only in a 500-entry in-memory ring, stdout structured logs, and the optional cluster event bus. Compliance deployments need durable local JSONL export, asynchronous SIEM webhook delivery, or a drop-in Go sink without blocking admin API responses.

## Packages Evaluated

| Capability | Candidates evaluated | Decision |
| --- | --- | --- |
| Metrics instrumentation | `go.opentelemetry.io/otel/metric` (already in `go.mod` v1.47.0), `github.com/prometheus/client_golang` | Adopted `go.opentelemetry.io/otel/metric`. Pure Go (`CGO_ENABLED=0`), already imported by `pluginsdk` and `cluster`, bridges into both OTLP and Prometheus exporters configured by the host/Bifrost, and stays testable deterministically via `go.opentelemetry.io/otel/sdk/metric.ManualReader`. |
| Go runtime measurements | Standard library `runtime/metrics`, `go.opentelemetry.io/contrib/instrumentation/runtime` (Apache-2.0) | The OTel collector already maps Go runtime samples to standard names, units and instrument kinds. Both command entrypoints register it once with the process meter provider. The host still owns export and shutdown; embedded gateways do not add process-wide callbacks. |
| Audit log sinks | Custom 2-method `gateway.AuditSink` interface + stdlib `os`/`encoding/json` + `internal/egress` HTTP client vs. vendor SIEM SDKs or `gopkg.in/natefinch/lumberjack.v2` | Adopted a 2-method `gateway.AuditSink` interface with two small built-in sinks (`JSONLAuditSink` and async `WebhookAuditSink`). Vendor SIEM SDKs pull heavy dependency trees and vary per operator; Go embedders plug any custom sink via `gateway.WithAuditSink`. Log file rotation belongs to standard OS/container tooling (`logrotate`, DaemonSet collectors) rather than an embedded rotator dependency. |
| Readiness aggregation | `pluginsdk.StatusRegistry.RegisterReady` vs. `github.com/alexliesenfeld/health` | Adopted a 30-line extension on `pluginsdk.StatusRegistry`. Readiness is already bounded by a 2-second probe timeout and requires zero caching threads or extra dependencies, while keeping `edge/` and `dashboard/` completely decoupled from Bifrost. |

## Decision

### 1. Pluggable `/readyz` Readiness Probe

- `pluginsdk.StatusRegistry` gains `RegisterReady(name string, fn ReadyCheck)` and `Readiness(ctx context.Context) (bool, map[string]string)`.
- `edge.Middleware` accepts variadic `Option`s (`WithMeter`, `WithReadyCheck`, `WithListenerName`) and serves `GET /readyz` directly at the edge without hitting Bifrost or auth, with `Cache-Control: no-store` and a 2-second check timeout:
  - `200 OK` with `{"ready":true}` when every registered check succeeds (or no checks are registered).
  - `503 Service Unavailable` with `{"ready":false,"not_ready":{"<name>":"<reason>"}}` when any check fails.
- A `ReadyCheck` error produces the public reason `unavailable` unless it carries a `pluginsdk.NotReadyError` constant. Embedders that previously returned a plain error for a public reason should return that type to preserve the code. Wrapped errors expose only the marked code, never the outer error text.
- Built-in readiness checks:
  - `gateway`: returns not ready (`draining`) once shutdown or `Close()` begins.
  - `cluster`: when `cluster.enabled` is true with a non-noop bus and `on_non_scalable` is not `warn`, checks `bus.Healthy(ctx)`.
  - `dashboard`: returns not ready (`draining`) once shutdown or `Close()` begins.
  - `plugins/limits`: in `fail_closed` mode, reports `valkey_unavailable` during the store's outage backoff or when a bounded, keyless script cannot run on Valkey (on every primary for a cluster). Probes briefly share the result. A replica can detect an outage and recover without receiving inference traffic. `fail_open` and `local_fallback` keep serving and do not probe Valkey.
  - `plugins/apikeys`: returns not ready (`key_cache_stale`) when Postgres replication is active and the cache age exceeds `stale_after`.
- `charts/inland/values.yaml` switches `gateway.readinessProbe` and `dashboard.readinessProbe` to `/readyz` while keeping `startupProbe` and `livenessProbe` on `/livez`.

### 2. Pluggable `gateway.AuditSink`

- `gateway` exports `AuditSink` (`Write(ctx context.Context, entry AuditEntry) error` and `Close() error`), `AuditSinkFunc`, and `WithAuditSink(sink AuditSink)`.
- `AdminAPIConfig` gains an optional `audit:` block (`file_path`, `webhook_url`, `webhook_token`, `allow_http`, `webhook_timeout`, `include_snapshots`).
- `NewJSONLAuditSink` appends one JSON line per entry to a `0600` file, refusing symlinks and creating parent directories with `0700`.
- `NewWebhookAuditSink` validates `webhook_url` with `egress.CheckEndpointURL`, uses `internal/egress` transport settings (inheriting `egress:` CA bundle and proxy via `gateway.WithEgress`), and delivers asynchronously from a bounded queue (capacity 512) so SIEM outages never stall admin writes. When the queue is full, or a POST fails, the entry is appended to a SQLite spool (`webhook_spool_path`, 32 MiB cap, WAL, `synchronous=NORMAL`), the same durability choices as the usage spool. The gateway does not import that package. A full spool is the only drop. An empty `webhook_spool_path` uses a temp file that does not survive a restart.
- Built-in declarative sinks omit `Before`/`After` snapshots by default unless `include_snapshots: true`; programmatic `WithAuditSink` receives the full `AuditEntry`.

### 3. Zero-Alloc OpenTelemetry Metrics with Bounded Cardinality

- Every Inland component instruments `go.opentelemetry.io/otel/metric` using pre-allocated `metric.AddOption` attribute sets on hot paths.
- Instruments declare units. Counts use singular annotations such as `{request}` and `{token}`, Boolean gauges use `1`, and the edge body budget uses `By`. `inland.edge.handler.duration` measures seconds to handler return, not the lifetime of a streamed response. Like the request counter it excludes health probes.
- `inland.compaction.requests` counts explicit compact operations by final `inland.outcome` (`completed`, `refused`, `failed`). Ordinary inference and fallback attempts do not count as compact operations.
- Attribute values are strictly bounded enumerations (`listener`, `status_class`, `reason`, `outcome`, `code`, `kind`, `action`, `scope`, `entity`, `sink`). High-cardinality labels (tenant IDs, virtual keys, user IDs, raw paths, model names) are never attached to metrics.
- Every `RegisterCallback` observable gauge stores its `metric.Registration` and unregisters it in `Cleanup()` or `Close()` so tests and recreated instances never leak callbacks.

## Consequences

- Kubernetes rollouts drain traffic cleanly via `/readyz` before pods stop, and pods with fail-closed Valkey outages or stale API key caches stop receiving traffic automatically.
- Operators get OpenTelemetry metrics across edge, gateway audit, dashboard auth, and the compiled-in plugins without adding an exporter dependency to each plugin.
- Compliance deployments can persist admin audit records to local JSONL files, forward them to any HTTP SIEM webhook, or attach a custom Go `AuditSink` without changing gateway code.
