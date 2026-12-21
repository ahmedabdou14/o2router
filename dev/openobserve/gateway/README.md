# Gateway operator pack

Import [dashboard.json](dashboard.json) in OpenObserve for public traffic, Valkey health, rate denials, spool backlog, drops and refusals, PII analyzer errors, circuit trips, blocked MCP connections, and stale key replicas. No panel or rule groups by caller, tenant, key or prompt.

[rules.json](rules.json) is a Prometheus rule group in JSON (valid YAML). The streams use OpenObserve's OTLP names: `.` becomes `_`, without a counter suffix. [openobserve.jq](openobserve.jq) renders the same expressions, thresholds and pending periods as OpenObserve v2 alert objects. This group does not include the separate Valkey-degraded or usage-dropped rules in [../alerts](../alerts/README.md); the dashboard shows their signals too.

Enable the relevant plugins and Bifrost's cumulative OTLP metrics exporter, and create the `o2router-alerts` destination. A referenced stream must exist before OpenObserve accepts its rule. Usage queue metrics need a configured usage sink; the spool gauge also needs a configured spool. From this directory, import the dashboard and create the rules once:

```bash
set -eo pipefail
curl -fsS -u "$OPENOBSERVE_LOGIN" -H 'Content-Type: application/json' \
  --data-binary @dashboard.json "$OPENOBSERVE_URL/api/default/dashboards"
jq -c -f openobserve.jq rules.json | while IFS= read -r rule; do
  curl -fsS -u "$OPENOBSERVE_LOGIN" -H 'Content-Type: application/json' \
    --data-binary "$rule" "$OPENOBSERVE_URL/api/v2/default/alerts" || exit 1
done
```

## What pages

| Signal | Trigger | First check |
|---|---|---|
| Rate or concurrency denials | New request, token or in-flight refusals over 5m | Inspect the relevant limit. An expected quota refusal is not an availability error. |
| Spool backlog | A sink reports waiting rows for 5m | Inspect delivery errors and disk capacity. This measures a sustained backlog, not the age of an individual row. |
| Sink refusals | New permanent receiver refusals over 5m | Inspect sink acceptance and its refused spool. |
| PII analyzer failures | New analyzer errors over 5m | Check analyzer connectivity and the configured fail mode. Masked content alone does not fire. |
| Circuit breakers | New trips over 5m | Check provider health and fallback availability. |
| MCP connection blocks | New blocks over 5m | Check the target against SSRF policy. The producer also counts blocked transports, so a firing does not identify SSRF on its own. |
| Key cache stale | The latest stale flag remains set for 2m | Check Postgres sync and readiness. The flag uses the configured `stale_after`; the additional pending period exceeds the 10s LISTEN heartbeat. Key freshness and spool depth callbacks read in-memory state, not SQL. |

Counters need two samples to detect an increase. A first event before a baseline is not detectable with `increase`. An absent optional producer does not page and is not evidence that the dependency is healthy. OpenObserve has one pending clock per rule, not per replica. Its 1m evaluation cadence can add a minute to the pending period.

## Availability SLI

Use the **public edge**, after handling a request. The denominator is all recorded public requests, including caller errors, 429s and client cancellations returned as 4xx. The numerator is public 5xx, including open circuits, body-budget 503s, fail-closed 503s and gateway/upstream timeouts returned as 5xx. Aggregate rates across replicas before dividing so a quiet replica does not receive equal weight with a busy one. Admin and dashboard requests and the `/livez` and `/readyz` probes do not count.

The example objective is 99.9% availability over 30 days: a fast burn requires **both** 1h and 5m error fractions above 1.44% (14.4 times budget); a slow burn requires **both** 6h and 30m above 0.6% (6 times budget). No traffic or no series does not page. This is a handler-level SLI, not a network or streaming-completion probe: pre-handler timeouts, failures after headers, and connections that never reach the gateway are not observable here. A caller body-read 408 is a 4xx; the existing counter cannot distinguish different causes within that class.

## Checks

- `go test -run TestGatewayOperatorMetricParity ./testkit/conformance` from the repository root checks SDK instrument registrations and types for every rule and panel.
- `promtool test rules rules_test.yml` here checks absent inputs, quiet, fault, pending time and recovery against the shipped expressions, including asymmetric burn windows.
- `python3 delivery.py` uses the image pinned in the adjacent [Compose file](../compose.yaml) (must already be pulled), Python 3, Docker Compose and jq. It starts one disposable OpenObserve on a random loopback port, imports the dashboard, and checks all rules against absent, quiet, fault and recovered historical OTLP samples. It then pushes a fresh fault and waits for **each scheduled rule** to deliver to a local webhook log. No external notifications or manual triggers. The timeout is the longest configured pending period plus three evaluation intervals. `--queries-only` skips the scheduled wait. This checks OpenObserve delivery; it does not simulate real plugin faults.

## Audit logs over OTLP

For OTLP logs, ship the durable `admin_api.audit.file_path` with [audit-collector.yaml](audit-collector.yaml), a standalone Collector Contrib logs pipeline. Set `O2ROUTER_AUDIT_OTLP_LOGS_URL` to the full HTTPS logs endpoint and `O2ROUTER_AUDIT_OTLP_AUTHORIZATION` to its authorization value. Mount the JSONL directory at `/var/log/o2router` read-only with permission to read the gateway's `0600` file, and persist `/var/lib/otelcol/audit` for file offsets and queued exports. This is at-least-once forwarding, not transactionally coupled to the admin database. It does not change gateway defaults or enable inference trace export.
