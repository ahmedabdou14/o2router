#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")"
project="o2router-e2e-$(date +%s)-$$-$RANDOM"
random_secret() { od -An -N32 -tx1 /dev/urandom | tr -d '[:space:]'; }
O2ROUTER_ADMIN_PASSWORD=$(random_secret)
O2ROUTER_COOKIE_SECRET=$(random_secret)
export O2ROUTER_ADMIN_PASSWORD O2ROUTER_COOKIE_SECRET
compose() { docker compose --parallel 1 -p "$project" -f compose.yaml "$@"; }
cleanup() {
  local status=$? filter="label=com.docker.compose.project=$project" left
  compose down --volumes --remove-orphans --rmi local || status=1
  left=$(docker ps -aq --filter "$filter" &&
    docker network ls -q --filter "$filter" &&
    docker volume ls -q --filter "$filter") || status=1
  if [[ -n "$left" ]]; then
    echo "Resources still labeled for $project: $left" >&2
    status=1
  fi
  exit "$status"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
echo "Compose project: $project"
compose build
compose up --no-build --wait --wait-timeout 180

network="${project}_default"
[[ "$(docker network inspect -f '{{.Internal}}' "$network")" == true ]]
for service in api ui fixture mock openobserve; do
  id=$(compose ps -q "$service")
  attached=$(docker inspect -f '{{range $name, $_ := .NetworkSettings.Networks}}{{$name}}{{end}}' "$id")
  [[ "$attached" == "$network" && -z "$(docker port "$id")" ]] || {
    echo "$service must have exactly the internal network and no published ports" >&2
    exit 1
  }
done
outside=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$(compose ps -q outside)")
control="http://$outside:8090/health"
compose exec -T outside wget -Y off -qO /dev/null "$control"
for service in api ui; do
  compose exec -T "$service" wget -Y off -T 5 -qO /dev/null http://mock:8090/health
  if compose exec -T "$service" wget -Y off -T 3 -qO /dev/null "$control"; then
    echo "$service reached the off-network control" >&2
    exit 1
  fi
done
echo "In-network and off-network controls checked from both runtime images"

suite() { compose exec -T fixture /suite -test.v -test.timeout 4m -test.run "^$1$"; }
suite TestDashboard
suite TestProxy
suite TestTraceCanary

# Only signal the gateway once the provider has received and held the request.
compose exec -T fixture mkfifo /tmp/request-held
(
  compose exec -T fixture timeout 60 cat /tmp/request-held >/dev/null
  compose stop -t 45 api
) &
stopper=$!
suite TestDrain
wait "$stopper"
api=$(compose ps -aq api)
[[ "$(docker inspect -f '{{.State.Status}}:{{.State.ExitCode}}:{{.State.OOMKilled}}' "$api")" == exited:0:false ]]
compose logs --no-log-prefix api ui | suite TestRetainedData
