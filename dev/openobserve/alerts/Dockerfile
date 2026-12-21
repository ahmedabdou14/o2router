# syntax=docker/dockerfile:1.29@sha256:572cebbc2b15e6f84c077742952674889cb63cd5e9b80abdffcbe587b6f19183

# promtool tests of the OpenObserve alert rules, built from the repository root by the bake
# "alerts-test" target.

FROM ghcr.io/jqlang/jq:1.8.2@sha256:b9c68867e5766576263a222e91db3de422d802069c7af70440e667a95344e486 AS jq

FROM prom/prometheus:v3.16.0@sha256:e04987641b57704f408e31f6373ba4138ecf27cb4a165d24aabb6c38fddd0f06 AS test
COPY --from=jq /jq /bin/jq
WORKDIR /tmp/alerts
COPY dev/openobserve/alerts/ ./
RUN --network=none jq -n -f to-prometheus.jq o2router-*.json > rules.yml \
    && promtool check rules rules.yml \
    && promtool test rules rules_test.yml
