# syntax=docker/dockerfile:1.29@sha256:572cebbc2b15e6f84c077742952674889cb63cd5e9b80abdffcbe587b6f19183

# Dashboard server image, built from the repository root.

FROM golangci/golangci-lint:v2.16.0@sha256:8e228091f8898f4c47250baee41ec2a45efe3a4e8d34872a3d041b05ce86ff93 AS golangci-lint

# The pinned upstream Bifrost UI on its own, so an overlay edit does not fetch it again.
FROM node:26-alpine@sha256:6bd9ab43c0ec0190ca7b2d193906cb8b7edf6e7f4afa43ddeccd6452710bffb5 AS ui-upstream
RUN apk add --no-cache git
WORKDIR /src
COPY dashboard/web/build.mjs dashboard/web/upstream.json dashboard/web/
RUN node dashboard/web/build.mjs --fetch-only

FROM ui-upstream AS ui-assets
COPY dashboard/web dashboard/web
COPY site/package-lock.json site/
ENV IS_ENTERPRISE=false
RUN --mount=type=cache,id=o2router-npm-ui,target=/root/.npm \
    node dashboard/web/build.mjs \
    && npm audit signatures --prefix .tmp/bifrost-ui-build/ui

FROM golang:1.27.5-bookworm@sha256:d545147393d9f53226bb60624f0f53a6173493c9d3eb456ec800e15b9152036e AS deps
ENV GOTOOLCHAIN=local GOFLAGS=-mod=readonly
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download && go mod verify

FROM deps AS source
COPY . .

# With the real bundle in place, the dashboard CSP test also checks the shipped index.html.
FROM source AS test
COPY --from=ui-assets /src/cmd/o2router-ui/ui cmd/o2router-ui/ui
RUN --network=none --mount=type=cache,id=o2router-go-ui-test,target=/root/.cache/go-build \
    CGO_ENABLED=1 go test -race -shuffle=on ./cmd/o2router-ui ./dashboard/... ./edge \
    && CGO_ENABLED=0 go vet ./cmd/o2router-ui ./dashboard/... ./edge

FROM source AS lint
COPY --from=golangci-lint /usr/bin/golangci-lint /usr/local/bin/golangci-lint
RUN --network=none \
    --mount=type=cache,id=o2router-go-ui-lint,target=/root/.cache/go-build \
    --mount=type=cache,id=o2router-golangci-ui,target=/root/.cache/golangci-lint \
    CGO_ENABLED=0 golangci-lint run ./cmd/o2router-ui/... ./dashboard/...

FROM source AS build
COPY --from=ui-assets /src/cmd/o2router-ui/ui cmd/o2router-ui/ui
ARG VERSION=dev
RUN --network=none --mount=type=cache,id=o2router-go-ui-build,target=/root/.cache/go-build \
    CGO_ENABLED=0 go build -trimpath \
    -ldflags "-s -w -X github.com/ahmedabdou14/o2router/internal/version.Version=${VERSION}" \
    -o /out/o2router-ui ./cmd/o2router-ui
RUN --network=none CGO_ENABLED=0 sh dev/security/go-notices.sh /out/notices/go ./cmd/o2router-ui

FROM alpine:3.24@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf AS runtime
RUN --mount=type=bind,source=dev/security/alpine-notices.sh,target=/alpine-notices.sh \
    apk upgrade --no-cache && sh /alpine-notices.sh
COPY --from=build /out/o2router-ui /usr/local/bin/o2router-ui
COPY LICENSE /usr/share/doc/o2router/LICENSE
COPY THIRD_PARTY_NOTICES.md /usr/share/doc/o2router/THIRD_PARTY_NOTICES.md
COPY --from=build /out/notices /usr/share/doc/o2router/notices
COPY --from=ui-assets /src/cmd/o2router-ui/ui/notices /usr/share/doc/o2router/notices/ui
ENV O2ROUTER_UI_LISTEN=0.0.0.0:8082 \
    LOG_LEVEL=info
EXPOSE 8082
USER 1000:0
HEALTHCHECK --interval=10s --timeout=3s --start-period=10s --start-interval=1s --retries=3 \
    CMD wget -qO /dev/null "http://127.0.0.1:${O2ROUTER_UI_LISTEN##*:}/livez" || exit 1
ENTRYPOINT ["/usr/local/bin/o2router-ui"]
