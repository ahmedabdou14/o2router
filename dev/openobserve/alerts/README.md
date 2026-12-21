# OpenObserve alert rules

Alert rules for O2 Router's own OpenTelemetry metrics, one OpenObserve v2 alert per JSON file. O2 Router's metrics reach OpenObserve when Bifrost's `otel` plugin runs with `metrics_enabled`, as in [`dev/config/config.json`](../../config/config.json). OpenObserve stores a metric name with each `.` as `_` and adds no `_total` to counters. The OTLP resource adds `service_name` and `service_instance_id` to every series, so each alert names the replica.

| Rule | Fires when | Why |
|---|---|---|
| [`o2router-limits-valkey-degraded`](o2router-limits-valkey-degraded.json) | Each evaluation finds a degraded sample in the last 2 minutes for a 3-minute pending period. | The limiter reports the outcome of Valkey calls, not an independent health probe. While degraded, it applies the configured fail mode. |
| [`o2router-usage-events-dropped`](o2router-usage-events-dropped.json) | A sink's cumulative drop count increases within the last 10 minutes. | The usage queue lost one or more events before delivery. Check the sink's queue status and logs. |

The usage rule needs cumulative OTLP counters (Bifrost's default) and at least two samples. A quiet queue exports zero. Drops before the first sample or after the last sample before shutdown are not visible to `increase()`. In the fixtures, a replica that stops pushing stops firing once its last sample leaves the query's range. A gateway without `limits` or without a usage sink has no corresponding series, and that rule stays quiet.

## Loading them

Create an alert destination named `o2router-alerts`, push metrics once so the streams exist (OpenObserve refuses a rule on a missing stream), then post each file:

```sh
for f in dev/openobserve/alerts/o2router-*.json; do
  curl -fsS -u "$OPENOBSERVE_LOGIN" -H 'Content-Type: application/json' \
    -d @"$f" "$OPENOBSERVE_URL/api/v2/default/alerts"
done
```

OpenObserve runs a rule once per `frequency` and sends it at the first run after `pending_period_sec` has passed, so a rule can fire up to a minute later than its fixture says. It keeps one pending clock per rule, not per series: while one replica holds a rule pending, another replica that starts failing is sent with it at once. In a local run it also kept a replica that had stopped pushing in the Valkey rule's result for longer than the 2 minute range.

## Tests

- `go test -run TestGatewayOperatorMetricParity ./testkit/conformance` checks that every metric a rule reads is a registered O2 Router instrument of the right type.
- `task dev:alerts` runs the `alerts-test` bake target: [`to-prometheus.jq`](to-prometheus.jq) turns the rule files into a Prometheus rule file, and `promtool test rules` runs the quiet, fault, absent series and recovery fixtures in [`rules_test.yml`](rules_test.yml) against the exact queries. Prometheus evaluates them, not OpenObserve.

A new rule is named `o2router-` and then lowercase words and gets a fixture with its `alertname:` in [`rules_test.yml`](rules_test.yml).
