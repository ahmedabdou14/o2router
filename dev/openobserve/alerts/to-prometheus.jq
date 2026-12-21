# Turns OpenObserve alert rules (one JSON object per input) into a Prometheus rule file, so
# promtool can test the exact query, comparison and pending period each rule holds.
{groups: [{name: "o2router", rules: [inputs | {
  alert: .name,
  expr: "\(.query_condition.promql) \(.query_condition.promql_condition.operator) \(.query_condition.promql_condition.value)",
  for: "\(.pending_period_sec)s"
}]}]}
