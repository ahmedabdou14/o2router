# ADR-0009: Decoupled UI and admin listener

Status: Accepted
Date: 2026-11-25
Supersedes: [ADR-0004](0004-zero-fork-ui-overlay-and-oidc-bff.md) for where the UI, the BFF and the management API are served. The zero-fork overlay build in ADR-0004 stands.

_Names below are historical: [ADR-0014](0014-clean-layout-naming-profiles-and-taskfiles.md) later renamed `front` to `edge`, `dashboard:` to `auth:` in `inland-ui.yaml`, `uiserver/` to `dashboard/`, `ui/build.mjs` to `dashboard/web/build.mjs` and `ui_modules.dashboard_bff` to `ui_modules.auth`._

## Context

`cmd/inland` served inference, Bifrost's management API (`/api`, `/ws`, `/metrics`), the dashboard UI and the OIDC BFF on one port. `front` in its default passthrough mode forwarded every route, so the management API sat on the inference port, and a path blocklist could not close it:

- `/v1/mcp` serves the management API as MCP tools under `/v1/`.
- Bifrost strips `server.base_path` after Inland's wrappers run, so `/<base>/api/...` passed any raw-path check.

The BFF also read Bifrost's admin change records from the in-process request, which ends when the UI moves to its own process.

## Decision

### Listeners

- The public listener serves routes through a route table built from Bifrost's registered routes. The UI, `/api`, `/ws`, `/metrics` and `/v1/mcp` are refused with JSON `404` and `Connection: close` in every mode. `front.mode: passthrough` (the default) serves every other route, so stock Bifrost clients, MCP, OAuth and IDE integrations work unchanged.
- `front.mode: allowlist` serves only the route groups in `allowed_groups` (`health`, `inference`, `anthropic`, `mcp`, `stateful`, `audio`, `images`, `realtime`, `agents`, `provider_passthrough`) and single routes in `extra_routes`. Both settings fail startup in passthrough mode.
- An opt-in admin listener (`admin_api`, or `-admin-listen` / `INLAND_ADMIN_LISTEN`) serves `/api/*`, `/ws`, `/metrics`, `/health` and `/livez`, and `/v1/mcp` only with `admin_api.bifrost_mcp: true`. It is off by default, defaults to `127.0.0.1:8081`, refuses a non-loopback address unless `allow_non_loopback: true`, and fails startup on a port collision with the public listener.
- Both listeners belong to Bifrost's one `fasthttp.Server`. The admin listener is bound before `Start` and served with `Server.Serve`, so the `Shutdown` that `Start` runs on SIGTERM drains both listeners before Bifrost closes its client and stores. The root handler picks the chain from the socket's local address, which a client cannot choose. Each chain has its own `front`; server-wide bounds (header and idle timeouts, connection cap, send timeout) come from the public `front` and are rejected in `admin_api.front`.
- Startup fails when Bifrost's `server.base_path` is set. Operators strip prefixes at their proxy.

### Route table

- [front/routes.go](../../edge/routes.go) classifies every route template as public (with a group for allowlist mode), admin, admin MCP, probe or never served. Matching mirrors Bifrost's router (static, then parameter, then catch-all segments on the raw path), and denied routes stay in the table so an allowed catch-all never wins over a denied static route the router would pick. A catch-all template is classified again on the request path, so an Azure deployment path cannot carry an image call into the `inference` group.
- Paths are refused first when they hold control characters, `\`, `%5c`, `%00`, a dot segment, or `%2f` in the first segment or the second under `/v1`. Later segments keep `%2f` for Bedrock ARN model ids.
- A route-inventory test walks `Server().Router.List()` and sends a sample path for every route through both listeners.

### Audit

- The admin listener drains `configstore.AuditChangesUserValueKey` after each authenticated `/api` write and serves `GET /api/inland/audit` and `GET /api/inland/status` behind Bifrost's setup lock and API auth. Each entry records the Bifrost credential kind that authorized the request (sessions only as a fingerprint) and the `X-Inland-Actor-Sub` / `X-Inland-Actor-Email` headers as claimed attribution, never for authorization.
- Tool calls through `/v1/mcp` run on Bifrost's in-memory server and skip this drain, which is why `bifrost_mcp` is opt-in and logs a warning.

### UI

- `cmd/inland` is headless. It embeds no UI, and `inland.Main` and the `inland` options no longer take a UI, branding or air-gap setting. `dashboard:`, `branding:` and `air_gap_ui:` in `inland.yaml` fail startup and name `inland-ui.yaml` as their new home.
- `cmd/inland-ui` ([uiserver/](../../dashboard/server.go)) is a separate binary with no Bifrost dependency, built without cgo. It embeds the bundle `ui/build.mjs` writes to `cmd/inland-ui/ui/` and reads an optional, strictly decoded `inland-ui.yaml` ([uiserver/config.go](../../dashboard/config.go)) holding `front`, `dashboard`, `branding`, `air_gap_ui` and `egress`. Flags override the file.
- Each request passes `front` edge hardening, security headers, an Origin check on `/api` and `/ws` (a browser Origin must name the request host, and be `https` when the BFF issues Secure cookies, which also blocks cross-site WebSocket hijacking), removal of inbound `X-Inland-Actor-*` headers, the optional OIDC BFF and branding. Then `/api/*` is a streamed reverse proxy to `api_url` that passes redirects back, `/ws` is a raw WebSocket proxy, and everything else is the static bundle with SPA fallback.
- Every response carries `X-Frame-Options: DENY`, `nosniff`, `Referrer-Policy: no-referrer`, `Cross-Origin-Resource-Policy: same-origin`, a `Permissions-Policy` for features the bundle never uses, HSTS when the BFF issues Secure cookies, and a CSP ([uiserver/static.go](../../dashboard/static.go)) that allows same-origin resources, `data:` and `blob:` where the bundle needs them, and only the inline scripts of that exact HTML response, hashed after branding rewrote it. The stock release-check origin is allowed only when air-gap mode is off. There is no `Cross-Origin-Opener-Policy`: Bifrost's MCP OAuth popup returns to `/workspace/mcp-registry/oauth-callback` and posts to `window.opener`, and any value other than `unsafe-none` cuts that link when the popup comes back from the provider.
- `air_gap_ui` defaults to true. With it on, and with Inland branding, which self-hosts its fonts, the dashboard makes no external requests.
- The [overlay build](../../dashboard/web/build.mjs) bundles Monaco from its installed package and removes the loader's external fallback. A runtime CSP alone would block the CDN but leave the editor unable to load offline.
- `api_url` must be `scheme://host[:port]`. Plain `http://` to a non-loopback host fails startup unless `allow_insecure_upstream: true`, and `https://` verifies TLS 1.2 or later against system roots plus the egress CA bundle before any admin credential is sent, carrying forward the upstream TLS rule from legacy #344.
- `GET /api/inland/status` is forwarded. A 200 gets the UI server's own `ui_modules` (`branding`, `dashboard_bff`, `ui_server`) and `api_reachable` merged in; any other upstream status passes through untouched. An unreachable gateway gets a local answer with `api_reachable: false` only behind a BFF session, and `502` otherwise. `GET /api/inland/audit` is the gateway's log; the BFF keeps none.
- With the BFF on, it holds the only upstream credential (`setup_token`, or `admin_username` and `admin_password`), strips browser credentials, and stamps `X-Inland-Actor-Sub` and, only for a verified email, `X-Inland-Actor-Email` from the session on every forwarded `/api` and `/ws` request. `/ws` needs the session cookie, and `POST /api/session/ws-ticket` is answered locally with a short-lived single-use ticket bound to the session, so the upstream session token never reaches the browser.

## Consequences

- Breaking: the management API is unreachable until the admin listener is enabled, and the dashboard needs `cmd/inland-ui` pointed at that listener. The `admin` and `ui` route groups are removed with migration errors.
- Renamed with startup errors that name the new spelling: `front.strip_bifrost_headers` and `front.preserve_bifrost_headers` to `strip_upstream_headers` and `preserve_upstream_headers`; `dashboard.bifrost_setup_token`, `bifrost_admin_username` and `bifrost_admin_password` to `setup_token`, `admin_username` and `admin_password`; and the `BIFROST_SETUP_TOKEN` environment variable to `INLAND_SETUP_TOKEN`. `dashboard.audit_ring_size` is removed. The `X-Bifrost-Setup-Token` header is Bifrost's wire protocol and stays.
- Dashboards that relied on the old `air_gap_ui: false` default must set it in `inland-ui.yaml`.
- The UI server and the gateway are separate processes, so a dashboard can be up while the gateway is down. The status view reports this through `api_reachable`.
- `max_connections` is shared by both listeners, so a public flood can hold connection slots the admin listener needs.
- A route Bifrost registers after startup is not in the table and is refused.
- Groups are decided from the route and path. Gemini's `generateContent` route picks speech or image output from the request body (`responseModalities`), so on that route the `audio` and `images` opt-ins cannot be enforced by path.
- MCP OAuth (`/oauth2`, `/.well-known`) is public in passthrough mode. For interactive consent through the dashboard without exposing the admin listener to the browser, see [ADR-0025](0025-split-listener-mcp-oauth-consent.md).
