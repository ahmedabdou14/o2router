# One OpenObserve v2 alert per line. Each PromQL expression already filters
# breaches and returns a positive value, not a 0/1 bool.
.groups[].rules[] | {
  name: .alert,
  stream_type: "metrics",
  stream_name: (.expr | match("o2router_[a-z0-9_]+").string),
  is_real_time: false,
  query_condition: {
    type: "promql", promql: .expr,
    promql_condition: {column: "value", operator: ">", value: 0}
  },
  trigger_condition: {period: 1, operator: ">=", threshold: 1, frequency: 1, frequency_type: "minutes", silence: 10},
  destinations: ["o2router-alerts"], enabled: true,
  pending_period_sec: ((.for // "0s") | rtrimstr("s") | tonumber)
}
