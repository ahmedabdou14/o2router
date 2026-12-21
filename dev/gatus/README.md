# Dev stack status

Alongside `task dev`, run `docker compose --profile gatus up -d gatus`.
Open http://127.0.0.1:8083 (or set `GATUS_PORT`). Stop just the watcher with
`docker compose stop gatus`.

Gatus checks the gateway, dashboard and OpenObserve over the Compose network.
It waits `GATUS_DELAY_START_SECONDS` (default 30) before starting. It does not
start or depend on any target: absent or unhealthy services appear as failed
checks. Status history lives in memory.
