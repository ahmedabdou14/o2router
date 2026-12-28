# syntax=docker/dockerfile:1.29@sha256:572cebbc2b15e6f84c077742952674889cb63cd5e9b80abdffcbe587b6f19183

# Headless gateway image, built from the repository root.

FROM golangci/golangci-lint:v2.16.0@sha256:8e228091f8898f4c47250baee41ec2a45efe3a4e8d34872a3d041b05ce86ff93 AS golangci-lint
FROM postgres:19.0-alpine3.24@sha256:cac45fb483caee3668946088a1c0532db89d5285c28dbfeac889b4068296e06f AS postgres

# Tests and lint run on glibc, where the race detector and cgo SQLite are supported upstream.
FROM golang:1.27.5-bookworm@sha256:d545147393d9f53226bb60624f0f53a6173493c9d3eb456ec800e15b9152036e AS deps
ENV GOTOOLCHAIN=local GOFLAGS=-mod=readonly CGO_ENABLED=1
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download && go mod verify

FROM deps AS source
COPY . .

# The dashboard packages are tested by cmd/o2router-ui/Dockerfile.
FROM source AS test
RUN --network=none --mount=type=cache,id=o2router-go-api-test,target=/root/.cache/go-build \
    pkgs=$(go list ./... | grep -vE '/(cmd/o2router-ui|dashboard(/.*)?)$') \
    && go test -race -shuffle=on $pkgs

# Build the live tests here: the Valkey server needs a newer glibc than this stage has.
FROM source AS valkey-test-build
RUN --network=none --mount=type=cache,id=o2router-go-api-test,target=/root/.cache/go-build \
    go test -c -race -o /out/ ./cluster ./plugins/limits ./plugins/routing ./testkit/conformance

# Runs them against a standalone Valkey and a three-shard Valkey Cluster on loopback.
FROM valkey/valkey:9.2.2@sha256:1789cb9924bde095461d6d1f4543deefa5929aaff7808a86f4b8f0f275a60b91 AS valkey-test
COPY --from=valkey-test-build /out /tests
RUN --network=none <<'SH'
set -eu
valkey-server --port 6379 --save '' --appendonly no --daemonize yes
for port in 7000 7001 7002; do
  valkey-server --port "$port" --cluster-enabled yes --cluster-config-file "/tmp/nodes-$port.conf" \
    --save '' --appendonly no --daemonize yes
done
for port in 6379 7000 7001 7002; do
  until valkey-cli -p "$port" ping >/dev/null 2>&1; do sleep 0.1; done
done
valkey-cli --cluster create 127.0.0.1:7000 127.0.0.1:7001 127.0.0.1:7002 --cluster-yes >/dev/null
for port in 7000 7001 7002; do
  until valkey-cli -p "$port" cluster info | grep -q cluster_state:ok; do sleep 0.1; done
done
export O2ROUTER_TEST_VALKEY_URL=redis://127.0.0.1:6379 \
  O2ROUTER_TEST_VALKEY_CLUSTER_URL='redis://127.0.0.1:7000?cluster=true'
cd /tmp
for t in /tests/*.test; do
  out=$("$t" -test.run '_Live$' -test.shuffle=on -test.v -test.timeout 2m 2>&1) || { echo "$out"; exit 1; }
  echo "$out"
  # Every live test must run: none skipped, at least one passed.
  if echo "$out" | grep -q -- '--- SKIP' || ! echo "$out" | grep -q -- '--- PASS'; then exit 1; fi
done
SH

# The tests that skip without O2ROUTER_TEST_POSTGRES_DSN. Postgres runs from its own image's root
# file system under chroot, so its musl binaries need nothing from this glibc image and the step
# stays offline. chroot leaves out /dev and /proc, and pg_ctl needs /dev/null. It shares the
# api-test build cache, a superset of what it compiles; shared cache mounts never wait.
FROM source AS postgres-test
RUN --network=none \
    --mount=type=bind,from=postgres,target=/postgres,rw \
    --mount=type=cache,id=o2router-go-api-test,target=/root/.cache/go-build <<'SH'
set -eu
mknod -m 666 /postgres/dev/null c 1 3
pg() { chroot --userspec=postgres:postgres /postgres "$@"; }
pg initdb -D /tmp/pgdata -U o2router -E UTF8 --no-locale --auth=trust --no-sync >/dev/null
pg pg_ctl -D /tmp/pgdata -w -s \
    -o "-c listen_addresses=127.0.0.1 -c unix_socket_directories= -c fsync=off -c log_min_messages=warning" start
O2ROUTER_TEST_POSTGRES_DSN="postgres://o2router:o2router@127.0.0.1:5432/postgres?sslmode=disable" \
    go test -race -shuffle=on -run '^TestPostgresSource_Live$|^TestProfiles_Boot$/^cluster$' ./plugins/apikeys ./profiles
SH

FROM source AS lint
# Not offline: tidy also reads modules that only dependencies' tests import, which deps skips.
RUN go mod tidy -diff
COPY --from=golangci-lint /usr/bin/golangci-lint /usr/local/bin/golangci-lint
RUN --network=none \
    --mount=type=cache,id=o2router-go-api-lint,target=/root/.cache/go-build \
    --mount=type=cache,id=o2router-golangci-api,target=/root/.cache/golangci-lint \
    golangci-lint run ./...

# The runtime is musl, so the cgo binary is built on musl too.
FROM golang:1.27.5-alpine3.24@sha256:73ccbb50bd7aee45389a12248d61e76f144a841429551fd6208201b535b09868 AS build
ENV GOTOOLCHAIN=local GOFLAGS=-mod=readonly CGO_ENABLED=1
RUN apk add --no-cache gcc musl-dev git
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG VERSION=dev
RUN --mount=type=cache,id=o2router-go-api-build,target=/root/.cache/go-build \
    go build -trimpath \
    -ldflags "-s -w -X github.com/ahmedabdou14/o2router/internal/version.Version=${VERSION}" \
    -o /out/o2router ./cmd/o2router
RUN --network=none sh dev/security/go-notices.sh /out/notices/go ./cmd/o2router

FROM alpine:3.24@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf AS runtime
RUN --mount=type=bind,source=dev/security/alpine-notices.sh,target=/alpine-notices.sh \
    apk upgrade --no-cache \
    && apk add --no-cache tzdata \
    && sh /alpine-notices.sh \
    && mkdir -p /app/data \
    && chown -R 1000:0 /app \
    && chmod -R g=u /app
WORKDIR /app
COPY --from=build /out/o2router /usr/local/bin/o2router
COPY LICENSE /usr/share/doc/o2router/LICENSE
COPY THIRD_PARTY_NOTICES.md /usr/share/doc/o2router/THIRD_PARTY_NOTICES.md
COPY --from=build /out/notices /usr/share/doc/o2router/notices
ENV APP_DIR=/app/data \
    APP_HOST=0.0.0.0 \
    APP_PORT=8080 \
    LOG_LEVEL=info
EXPOSE 8080
USER 1000:0
HEALTHCHECK --interval=10s --timeout=3s --start-period=10s --start-interval=1s --retries=3 \
    CMD wget -qO /dev/null "http://127.0.0.1:${APP_PORT}/livez" || exit 1
ENTRYPOINT ["/usr/local/bin/o2router"]
