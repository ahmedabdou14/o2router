# syntax=docker/dockerfile:1.29@sha256:572cebbc2b15e6f84c077742952674889cb63cd5e9b80abdffcbe587b6f19183

# Built from the repository root.

# The mock imports only the standard library, so it needs no module download.
FROM golang:1.27.5-alpine3.24@sha256:73ccbb50bd7aee45389a12248d61e76f144a841429551fd6208201b535b09868 AS source
ENV GOTOOLCHAIN=local GOFLAGS=-mod=readonly CGO_ENABLED=0
WORKDIR /src
COPY go.mod go.sum ./
COPY dev/mock-upstream dev/mock-upstream

FROM source AS build
RUN --network=none --mount=type=cache,id=o2router-go-mock-build,target=/root/.cache/go-build \
    go build -trimpath -ldflags "-s -w" -o /out/mock-upstream ./dev/mock-upstream

FROM alpine:3.24@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf AS runtime
COPY --from=build /out/mock-upstream /usr/local/bin/mock-upstream
EXPOSE 8090
USER 65534:65534
HEALTHCHECK --interval=10s --timeout=3s --start-period=10s --start-interval=1s --retries=3 \
    CMD wget -qO /dev/null http://127.0.0.1:8090/health || exit 1
ENTRYPOINT ["/usr/local/bin/mock-upstream", "-addr", ":8090"]
