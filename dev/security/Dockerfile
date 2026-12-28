# syntax=docker/dockerfile:1.29@sha256:572cebbc2b15e6f84c077742952674889cb63cd5e9b80abdffcbe587b6f19183

# Security scans, built from the repository root by the bake "security" group. The trivy target
# also reads the runtime images through the "api", "ui" and "site" named contexts bake passes in.

FROM golang:1.27.5-bookworm@sha256:d545147393d9f53226bb60624f0f53a6173493c9d3eb456ec800e15b9152036e AS govulncheck-bin
ENV GOTOOLCHAIN=local CGO_ENABLED=0
RUN go install golang.org/x/vuln/cmd/govulncheck@v1.10.0

# BuildKit revalidates the URL on every build, so a database update reruns the scan.
FROM alpine:3.25@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e AS vulndb
ADD https://vuln.go.dev/vulndb.zip /vulndb.zip
RUN unzip -q /vulndb.zip -d /vulndb

# The first four lines match the deps stage of cmd/o2router/Dockerfile, so the two share its cache.
FROM golang:1.27.5-bookworm@sha256:d545147393d9f53226bb60624f0f53a6173493c9d3eb456ec800e15b9152036e AS govulncheck
ENV GOTOOLCHAIN=local GOFLAGS=-mod=readonly CGO_ENABLED=1
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download && go mod verify
COPY --from=govulncheck-bin /go/bin/govulncheck /usr/local/bin/govulncheck
COPY --from=vulndb /vulndb /vulndb
COPY . .
RUN --network=none sh dev/security/controls.sh govulncheck
RUN --network=none ["govulncheck", "-db", "file:///vulndb", "./..."]

FROM ghcr.io/betterleaks/betterleaks:v2.0.3@sha256:71cbc4c4a4e5778ee99f178c0ddd1cfd5c7df2619c95b159fe3514e0dab27cf3 AS betterleaks
WORKDIR /repo
COPY . .
RUN --network=none sh dev/security/controls.sh betterleaks
RUN --network=none ["betterleaks", "filesystem", "--config", ".gitleaks.toml", "--redact", "--no-banner", "--no-color", "."]

FROM aquasec/trivy:0.77.0@sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36 AS trivy-base
ENV TRIVY_CACHE_DIR=/trivy \
    TRIVY_NO_PROGRESS=true \
    TRIVY_SKIP_VERSION_CHECK=true \
    TRIVY_DISABLE_TELEMETRY=true

# A per-Bake argument rechecks freshness without no-cache-filter, which prunes cache mounts.
FROM trivy-base AS trivy-db
ARG TRIVY_REFRESH
RUN --mount=type=cache,id=o2router-trivy-db,target=/trivy,sharing=locked \
    trivy image --download-db-only && cp /trivy/db/metadata.json /db-metadata.json

# Fixed HIGH and CRITICAL findings fail the build unless .trivyignore.yaml holds an unexpired
# exception. Go modules are left to govulncheck, which reports only the code O2 Router can reach.
FROM trivy-base AS scan
COPY --from=trivy-db /db-metadata.json /db-metadata.json
COPY dev/security/.trivyignore.yaml /trivyignore.yaml
COPY dev/security/controls.sh /controls.sh
COPY site/package-lock.json /lockfiles/site/
RUN --network=none \
    --mount=type=cache,id=o2router-trivy-db,target=/trivy,sharing=locked \
    --mount=type=bind,from=api,target=/images/api \
    --mount=type=bind,from=ui,target=/images/ui \
    --mount=type=bind,from=site,target=/images/site <<'SH'
set -eu
sh /controls.sh trivy /trivyignore.yaml
status=0
scan() {
  trivy "$@" --scanners vuln --skip-db-update --offline-scan --ignore-unfixed \
    --ignorefile /trivyignore.yaml --severity HIGH,CRITICAL --exit-code 1 || status=1
}
for image in api ui site; do
  echo "== $image image"
  scan rootfs --pkg-types os "/images/$image"
done
echo "== npm lockfiles"
scan fs /lockfiles
exit "$status"
SH

RUN --network=none \
    --mount=type=bind,source=LICENSE,target=/o2router-license \
    --mount=type=cache,id=o2router-trivy-db,target=/trivy,sharing=locked \
    --mount=type=bind,from=api,target=/images/api \
    --mount=type=bind,from=ui,target=/images/ui <<'SH'
set -eu
mkdir /sbom
for image in api ui; do
  cmp /o2router-license "/images/$image/usr/share/doc/o2router/LICENSE"
  test -s "/images/$image/usr/share/doc/o2router/THIRD_PARTY_NOTICES.md"
  docs="/images/$image/usr/share/doc/o2router/notices"
  test -s "$docs/go/modules.txt"
  test -s "$docs/go/Go-LICENSE"
  grep -q '"busybox"' "$docs/alpine/packages.json"
  test -s "$docs/alpine/SOURCES.txt"
  test -s "/images/$image/usr/share/spdx/text/GPL-2.0-only.txt"
  sbom="/sbom/$image.cdx.json"
  trivy rootfs --format cyclonedx --offline-scan --skip-db-update --output "$sbom" "/images/$image"
  grep -q 'pkg:apk/' "$sbom"
  grep -q 'pkg:golang/' "$sbom"
done
test -s /images/api/usr/share/doc/o2router/notices/go/github.com/maximhq/bifrost/transports/v2@*/LICENSE
test -s /images/ui/usr/share/doc/o2router/notices/ui/Bifrost-LICENSE
test -s /images/ui/usr/share/doc/o2router/notices/ui/Bifrost-CHANGES.txt
test -s /images/ui/usr/share/doc/o2router/notices/ui/npm.json
grep -q 'pkg:npm/' /sbom/ui.cdx.json
SH

FROM scratch AS trivy
COPY --from=scan /sbom/ /
