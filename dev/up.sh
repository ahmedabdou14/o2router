#!/bin/sh
set -eu

# "$@" is the same Compose command used by dev:down.
trap '"$@" stop; exit 0' INT TERM
"$@" up --wait --build --remove-orphans
trap '"$@" stop' EXIT
trap 'exit 0' INT TERM
O2ROUTER_ENDPOINTS_ONLY=1 task dev:urls
"$@" watch --no-up
