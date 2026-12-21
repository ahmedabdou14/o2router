# syntax=docker/dockerfile:1.29@sha256:572cebbc2b15e6f84c077742952674889cb63cd5e9b80abdffcbe587b6f19183

# Build from site/ with the named contexts in docker-bake.hcl.

FROM lycheeverse/lychee:0.24.2-alpine@sha256:2255c0b916cc8fc4193f59a4549358a6bae0f7d4ea16b5e1dd4c3b2733c35504 AS lychee

FROM node:26-alpine@sha256:6bd9ab43c0ec0190ca7b2d193906cb8b7edf6e7f4afa43ddeccd6452710bffb5 AS deps
WORKDIR /app
COPY package.json package-lock.json ./
RUN --mount=type=cache,id=o2router-npm-site,target=/root/.npm \
    npm ci && npm audit signatures

FROM deps AS build
COPY . .
COPY --from=openapi o2router-public.yaml /openapi/o2router-public.yaml
COPY --from=profiles --exclude=**/.env --exclude=**/data . /profiles
COPY --from=branding *.svg /branding/
# The chart carries the repository license, checked by charts/check.sh.
COPY --from=chart LICENSE /LICENSE
ENV OPENAPI_SPEC_PATH=/openapi/o2router-public.yaml \
    O2ROUTER_PROFILES_DIR=/profiles \
    O2ROUTER_BRANDING_DIR=/branding
ARG PUBLIC_CONTACT_EMAIL
RUN npm run build

FROM build AS verify
COPY --from=lychee /usr/local/bin/lychee /usr/local/bin/lychee
RUN --network=none npm run check && \
    lychee --offline --include-fragments --index-files index.html --no-progress --root-dir /app/dist '/app/dist/**/*.html'

# The checked static site on its own, for `docker buildx bake site-build`.
FROM scratch AS dist
COPY --from=verify /app/dist /

# The nginx image is rebuilt weeks after Alpine ships fixes. bake rebuilds this stage every run
# (no-cache-filter), so the image always carries the current packages.
FROM nginxinc/nginx-unprivileged:1.31-alpine@sha256:b5047b9b76845eac124358373c6852377c52e4b05834a47647e955dd91cb8f1e AS runtime
USER root
RUN apk upgrade --no-cache
USER 101
COPY nginx.conf /etc/nginx/conf.d/default.conf
COPY --from=verify /app/dist /usr/share/nginx/html

EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
  CMD wget -qO- http://127.0.0.1:8080/livez | grep -qx ok || exit 1

# Boots the runtime image and checks the headers it sends. A location with its own add_header
# silently drops every server-level header, which only a live request shows.
FROM runtime AS test
RUN --network=none <<'SH'
set -eu
nginx -t -q
nginx
html=/usr/share/nginx/html
headers() { curl -s -o /dev/null -D - "http://127.0.0.1:8080$1"; }
expect() { headers "$1" | grep -qiF "$2" || { echo "$1: missing \"$2\"" >&2; headers "$1" >&2; exit 1; }; }
astro="/_astro/$(ls "$html/_astro" | head -n 1)"
fragment="/pagefind/fragment/$(ls "$html/pagefind/fragment" | head -n 1)"
for path in / /contact/ /docs/quickstart/ /docs/guides/model-catalog/ /docs/operations/release-notice/ "$astro" /pagefind/pagefind.js "$fragment" /livez /missing; do
  status=200
  if [ "$path" = /missing ]; then status=404; fi
  expect "$path" "HTTP/1.1 $status "
  for header in "Content-Security-Policy: default-src 'none';" "X-Content-Type-Options: nosniff" \
      "X-Frame-Options: DENY" "Referrer-Policy: no-referrer" "Permissions-Policy: camera=()"; do
    expect "$path" "$header"
  done
done
test "$(curl -fsS http://127.0.0.1:8080/livez)" = ok
expect "$astro" "Cache-Control: public, max-age=31536000, immutable"
expect "$fragment" "Cache-Control: public, max-age=31536000, immutable"
expect /pagefind/pagefind.js "Cache-Control: no-cache"
expect /livez "Cache-Control: no-store"
for path in / /missing; do
  if headers "$path" | grep -qi "Cache-Control"; then echo "$path: unexpected Cache-Control" >&2; exit 1; fi
done
nginx -s quit
SH
