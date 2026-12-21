# Live Compose checks

Run `task e2e` from the repository root with BuildKit and a Docker Compose version that supports `!reset` and `up --wait`. The build needs network access; the running services do not. The runner prints a unique project name, publishes no host ports, and verifies that no containers, networks or volumes with the project label remain after teardown. It does not use the dev stack or mount the Docker socket in a container.

## What a passing run proves

| Check | Evidence |
|---|---|
| Container egress | Docker reports exactly one internal network per application container. Both images reach the in-network mock. Neither can reach a second healthy mock by IP on a separate internal bridge. No public internet endpoint or DNS failure is used as the negative control. |
| Dashboard | A TLS reverse proxy carries OIDC login and callback to the UI image. The test checks PKCE S256, the flow and session cookie attributes, the signed-in identity, the branded HTML title, and refused and successful WebSocket ticket requests with different `Sec-Fetch-Site` values. |
| Public proxy | Two loopback clients reach the gateway through the same reverse proxy. The gateway applies the configured CIDR and CORS policies, and the proxy cannot serve an admin resource from the public listener. |
| Retention | A fresh canary goes through mock inference and comes back in the answer. The fixture searches DEBUG container logs, SQLite files and present sidecars, and usage JSONL for literal, hex and base64 forms. It enumerates the default OpenObserve trace stream's schema, selects its columns explicitly, and requires the actual request ID with a linked child span. A missing stream, missing evidence columns, empty result or incomplete page cannot pass. This does not test OpenObserve log ingestion. |
| Shutdown | The test holds a request at the provider. Only then does the host send SIGTERM. After the public listener stops accepting connections, the provider releases the response. The client must receive the complete answer, the gateway must exit zero, and its JSONL sink must contain exactly one successful usage event with output tokens for that request. |

The Go test binary uses the standard HTTP test server, reverse proxy and cookie jar, plus the same `mockoidc` library used by dashboard auth tests. Compose handles the real image and network lifecycle. A second container-management library is not needed.

## Serial integration queue

Run these separately, in order, from the checkout being integrated:

```bash
docker compose -p o2router-e2e-config -f testkit/e2e/compose/compose.yaml config --quiet
go test -race -count=1 ./testkit/e2e/compose
go vet -tags live_compose ./testkit/e2e/compose
task e2e
docker buildx bake -f docker-bake.hcl dashboard-e2e
```

The first three lines do not start a container. Keep the output and commit SHA of the `task e2e` run as the live evidence. The bake target is the existing offline browser suite for CSP, outside requests, dashboard pages, and direct listener and password-session cases. It does not substitute for the Compose run.

## Remaining acceptance fixtures

The following scenarios are **not** implied by a green `task e2e`:

- **MCP refusal and tool errors:** Register a controllable MCP server with a known allowed failing tool and a denied tool. Enable OTLP metrics. Require a before/after increase of `o2router.mcpguard.calls` with `outcome=blocked` in OpenObserve. Send a distinct canary through the allowed tool's error, witness that call, and sweep the corresponding traces and ingested logs.
- **Alerts:** Load the rules from `dev/openobserve/alerts` into the fixture's OpenObserve instance and supply test notification and Valkey endpoints. Observe healthy, degraded, firing and recovered states. Derive the polling deadline from the push interval, evaluation interval and pending duration with load slack. Missing or stale samples are not a firing alert.
- **Retention matrix:** Coordinate the allowlisting collector and log ingestion separately. This fixture uses the current direct trace exporter on an isolated network. Exercise log levels and tracing off/on, provider error bodies, cancellation, and refused spool rows with positive store-specific witnesses. The shipped [sovereign conformance test](../../conformance/sovereign_test.go) covers in-process stream/error and spool paths, not this live matrix.
- **Loaded Responses cancellation:** The shipped mock serves chat, not a paced Responses stream. The fixture needs a Responses provider that acknowledges disconnects and records whether generation stopped. Cancel after a positive first-event barrier under concurrent load, then verify the upstream stop and one partial settlement.

Bruno, coding agents, Gatus, Presidio and dev-stack ergonomics are validated separately outside this suite.
