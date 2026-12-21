# syntax=docker/dockerfile:1.29@sha256:572cebbc2b15e6f84c077742952674889cb63cd5e9b80abdffcbe587b6f19183

# A custom gateway image, built from the repository root:
#   docker build -f examples/custom-image/Dockerfile .
# main.go is built in a module of its own that requires O2 Router, as yours would be, so the build
# fails if the example ever reaches into O2 Router's internal packages. In your own repository,
# require a released O2 Router version instead of the local replace. Go applies replace directives
# only in the main module, so your go.mod must copy the ones in O2 Router's go.mod.

FROM golang:1.27.5-alpine3.24@sha256:73ccbb50bd7aee45389a12248d61e76f144a841429551fd6208201b535b09868 AS build
ENV GOTOOLCHAIN=local CGO_ENABLED=1
RUN apk add --no-cache gcc musl-dev git
WORKDIR /src/o2router
COPY go.mod go.sum ./
RUN go mod download
COPY . .
WORKDIR /src/custom
RUN cp /src/o2router/examples/custom-image/main.go . \
    && go mod init example.com/custom-o2router \
    && go mod edit -require=github.com/ahmedabdou14/o2router@v0.0.0 \
        -replace=github.com/ahmedabdou14/o2router=../o2router \
    && sed -n 's/^replace //p' ../o2router/go.mod | while read -r from _ to version; do \
        go mod edit -replace="${from}=${to}@${version}"; \
    done \
    && go mod tidy
ARG VERSION=dev
RUN --mount=type=cache,id=o2router-go-custom-build,target=/root/.cache/go-build \
    go build -trimpath \
    -ldflags "-s -w -X github.com/ahmedabdou14/o2router/internal/version.Version=${VERSION}" \
    -o /out/custom-o2router .
RUN --network=none sh /src/o2router/dev/security/go-notices.sh /out/notices/go . \
    && test -s /out/notices/go/github.com/maximhq/bifrost/transports/v2@*/LICENSE

FROM alpine:3.24@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf AS runtime
RUN --mount=type=bind,source=dev/security/alpine-notices.sh,target=/alpine-notices.sh \
    apk add --no-cache tzdata \
    && sh /alpine-notices.sh \
    && mkdir -p /app/data \
    && chown -R 1000:0 /app \
    && chmod -R g=u /app
WORKDIR /app
COPY --from=build /out/custom-o2router /usr/local/bin/o2router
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
