# syntax=docker/dockerfile:1.29@sha256:572cebbc2b15e6f84c077742952674889cb63cd5e9b80abdffcbe587b6f19183

# Dashboard end-to-end test, built from the repository root by the bake "dashboard-e2e" target,
# which also supplies the "ui" context (the o2router-ui image).

# Same steps as cmd/o2router/Dockerfile, so BuildKit shares the module download.
FROM golang:1.27.5-bookworm@sha256:d545147393d9f53226bb60624f0f53a6173493c9d3eb456ec800e15b9152036e AS deps
ENV GOTOOLCHAIN=local GOFLAGS=-mod=readonly CGO_ENABLED=1
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download && go mod verify

FROM deps AS compose-build
COPY testkit/e2e/compose/*.go ./testkit/e2e/compose/
RUN --network=none --mount=type=cache,id=o2router-go-e2e-build,target=/root/.cache/go-build \
    CGO_ENABLED=0 go test -c -tags live_compose -o /suite ./testkit/e2e/compose

FROM alpine:3.24@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf AS compose-suite
COPY --from=compose-build /suite /suite
USER 65534:65534

# The gateway image is musl; the Playwright image is glibc, so the gateway is built on glibc here.
FROM deps AS build
COPY --exclude=testkit/e2e . .
RUN --network=none --mount=type=cache,id=o2router-go-e2e-build,target=/root/.cache/go-build \
    go build -trimpath -o /out/o2router ./cmd/o2router \
    && CGO_ENABLED=0 go build -trimpath -o /out/mock-upstream ./dev/mock-upstream

FROM mcr.microsoft.com/playwright:v1.65.2-noble@sha256:d25b33f3d4d72b7cdc149823ebe8ced8df5d9cd2ceb543cfc92e1bfac071d2e5 AS test
WORKDIR /e2e
COPY testkit/e2e/package.json testkit/e2e/package-lock.json ./
RUN --mount=type=cache,id=o2router-npm-e2e,target=/root/.npm \
    npm ci --ignore-scripts --no-audit --no-fund && npm audit signatures
COPY --from=build /out/ /usr/local/bin/
COPY --from=ui /usr/local/bin/o2router-ui /usr/local/bin/o2router-ui
COPY testkit/e2e/ ./
RUN --network=none npx playwright test
