# ADR-0012: Role-based admin access

Status: Accepted
Date: 2026-11-26
Supersedes: the admin-only limitation of [ADR-0004](0004-zero-fork-ui-overlay-and-oidc-bff.md). Where the BFF runs stays as [ADR-0009](0009-decoupled-ui-and-admin-listener.md) decided.

## Context

The dashboard BFF signed in only admins: every user it let in could do anything the upstream admin credential allows, including reading every virtual key in plain text. Operators want read-only auditors, operators who change routing and providers but not governance, and viewers who see aggregate dashboards but no prompts. Many also already run a forward-auth proxy (Tailscale Serve, Cloudflare Access, oauth2-proxy, Authelia, Authentik) and want the dashboard to trust it instead of running a second OIDC client.

Bifrost OSS `v2.6.0` has no roles on `/api`; every caller is an admin. Inland must keep Bifrost unforked, never set `BifrostContextKeyIsEnterprise`, never create `ui/app/enterprise/`, and keep `cmd/inland-ui` pure Go without Bifrost imports.

## Options Considered

1. **Enable Bifrost Enterprise RBAC.** Not available in OSS, and toggling enterprise flags breaks the zero-fork invariant.
2. **Enforce roles in the gateway's admin listener.** The gateway would need the caller's roles, which only the UI server knows, and any other admin client (automation with the setup token) is an admin by design. Splitting authorization across two processes doubles the surface.
3. **Enforce roles in the BFF from a route classification of Bifrost's `/api`.** The BFF already holds the only upstream credential, so whatever it refuses never reaches the gateway. A route inventory test keeps the classification in step with Bifrost upgrades.

## Decision

Option 3.

### Principals

- `auth_mode: oidc` (the default) keeps the OIDC + PKCE (`S256`) flow. `allowed_emails`, `allowed_subjects` and `admin_claim` + `admin_values` keep working unchanged and are compiled into one binding that grants `admin`.
- `auth_mode: trusted_headers` reads the user from a forward-auth proxy's headers. The headers are believed only when the TCP peer (`ctx.RemoteAddr()`, unmapped) is in `trusted_headers.trusted_proxies`; `X-Forwarded-For` is never read, and any other peer gets `403 untrusted_proxy` on every path. `preset` (`tailscale`, `cloudflare_access`, `oauth2_proxy`, `authelia`, `authentik`) fills header names, and explicit `subject_header`, `email_header`, `groups_header` and `groups_separator` win. CIDRs follow `front`'s rules: no host bits, no IPv4-mapped IPv6, no catch-all. OIDC-only settings fail startup in this mode, and the identity headers are removed before the request goes upstream. `groups_separator` is not escaped, so directory group names must not contain it, and a binding with `groups` fails startup when the proxy sends no `groups_header`.
- Cloudflare forwards requests that Access did not authenticate (an unprotected hostname or a Bypass policy) from the same addresses, so a peer check alone lets anyone send `Cf-Access-Authenticated-User-Email`. `preset: cloudflare_access` therefore reads no identity header. It requires `cloudflare_team_domain` and `cloudflare_audience`, verifies `Cf-Access-Jwt-Assertion` through `internal/oidcutil` against `<team_domain>/cdn-cgi/access/certs` with `iss` equal to the team domain and `aud` containing the application's AUD tag, and takes `sub` and `email` from the verified claims. A missing or invalid assertion is `401`, and both Cloudflare headers are removed before forwarding.
- `role_bindings` grant `roles` to users matching `emails` (case-insensitive, and with OIDC only when verified), `subjects`, `claim` + `values` (OIDC) or `groups` (trusted headers). `custom_roles` define roles as lists of permissions. Unknown roles, unknown permissions, a custom role reusing a built-in name, and a configuration with no binding or allowlist all fail startup. A user no binding matches is refused.
- The session cookie stores `roles`, and `role` keeps the most privileged one. A cookie from before roles holds only `role: admin` and reads as `roles: [admin]`. Roles removed from the configuration grant nothing.
- Cookie keys are derived with HKDF-SHA256 (`crypto/hkdf`). Cookies sealed with the earlier `SHA-256(purpose + cookie_secret)` keys still open, so an upgrade signs nobody out; new cookies are sealed only with the HKDF keys.
- Cookies are sealed with AES-256-GCM from `cipher.NewGCMWithRandomNonce`, so the dashboard runs under `GODEBUG=fips140=only`. It writes the same `nonce || ciphertext || tag` as the earlier `cipher.NewGCM` code, so existing cookies still open.

### Capability engine

- [internal/adminrbac](../../internal/adminrbac/adminrbac.go) imports nothing from Bifrost and needs no cgo (enforced by `internal/archtest`). Permissions are `resource:action` strings, with `*` for everything. Built-in roles are `admin` (`*`), `operator`, `auditor` and `viewer`.
- [Classify](../../internal/adminrbac/routes.go) maps each `/api` route template and `/ws` to a read and a write permission. It matches the raw path with `github.com/fasthttp/router/radix`, the tree Bifrost's own router uses, so static, parameter and catch-all precedence cannot drift from upstream. `GET /api/config` needs only `status:read` because the UI shell loads it on every page and Bifrost redacts its secrets; its writes and the other configuration routes keep `config:read` and `config:write`. A path that could be read two ways (empty segment, trailing slash, dot segment, encoded `/`, `.` or `\`, control characters) or a route not in the table needs `*`.
- `logs:stats` covers aggregate log endpoints; individual log, trace and session records need `logs:read`. Plugins (whose config can hold raw credentials), Warp (which runs management writes in-process, past this policy) and pprof are admin-only among the built-in roles. `ws:connect` gates both `/ws` and `POST /api/session/ws-ticket`.
- `rbac_inventory_test.go` boots a gateway with the config and log stores on and fails when any admin `/api` or `/ws` route Bifrost registers is not an exact template in the table (`HasTemplate`), so a new static route cannot pass as a sibling parameter. A Bifrost upgrade that adds routes therefore fails tests until each new route is placed, and until then the route needs `*`.

### Enforcement

- After the CSRF check, every authenticated `/api` and `/ws` request is decided against the union of the user's role permissions. A denial is logged with subject, roles, method, path and required permission, and answered `403 forbidden`. A signed-in user whose roles are all gone is treated as signed out by `/login` and `GET /api/session/is-auth-enabled`, so the UI does not loop, while other routes still answer `403`. `GET /api/inland/me` is answered locally for every signed-in user with `auth_mode`, `role`, `roles` and sorted `permissions`. The BFF's status adds `auth_mode`, `rbac_roles`, `trusted_headers_preset`, and the counters `rbac_denied_total`, `untrusted_proxy_total` (each also logged with the peer and path) and `scrub_failed_total`.
- Every governance route is marked for virtual key redaction. For a caller without `virtual_keys:read_secrets`, the BFF drops `Accept-Encoding` before forwarding, reads the answer up to 32 MiB, and replaces the `value` of every object under a `virtual_key` or `virtual_keys` field, and any string or member name containing `sk-bf-` once unescaped, with `<redacted>`, keeping a secret reference's `ref` and `type`. Every `2xx` answer is redacted; any other answer is redacted only when it holds `sk-bf-` or a JSON `\u` escape, so plain error answers pass unchanged. A compressed, oversized or unparsable answer that needs redaction is withheld with `502 scrub_failed`. Teams and customers embed virtual keys, so they are covered too, and mutation answers are redacted the same way.
- The BFF sends `X-Inland-Actor-Roles` (sorted, comma-joined) next to the actor subject and email. The gateway's audit log records it as `actor_roles`, as claimed attribution like the other actor headers, with control characters removed.

### Libraries evaluated

- `github.com/fasthttp/router/radix` (BSD-3-Clause): adopted for route matching. It is the tree Bifrost's router uses, it is pure Go, and it was already in the module graph.
- `golang.org/x/net/http/httpguts` (BSD-3-Clause): adopted for header name validation.
- `crypto/hkdf` (standard library): adopted for cookie key derivation, with a fallback that opens cookies sealed before it.
- `cipher.NewGCMWithRandomNonce` (standard library): adopted for cookie sealing. FIPS 140-only mode refuses `cipher.NewGCM` with a nonce the caller makes.
- `internal/oidcutil` on `github.com/coreos/go-oidc/v3` (Apache-2.0): adopted for OIDC ID tokens and Cloudflare Access assertions.
- `encoding/json/jsontext` (standard library): adopted for redaction. It streams tokens, so member names are checked like strings and numbers keep their text without building a tree.
- `github.com/casbin/casbin/v3` (Apache-2.0): rejected. It adds a policy language and still needs the same table of Bifrost routes. Its move to the Apache Incubator does not change that.
- `github.com/cedar-policy/cedar-go` (Apache-2.0, pure Go): not adopted while roles are static permission sets. It is the engine to revisit if roles ever need conditions, such as a team lead who manages only their own team's keys.
- `github.com/gorilla/securecookie` (BSD-3-Clause): rejected. AES-CTR with HMAC adds a dependency for no gain over standard library AES-GCM.
- `net/http.CrossOriginProtection` (standard library): rejected. The BFF could call its `Check` with a converted request, but its policy is weaker than the BFF's own check: it passes a request with neither `Sec-Fetch-Site` nor `Origin`, always passes `Sec-Fetch-Site: none` (which `strict_csrf` refuses), and otherwise trusts an `Origin` that matches the `Host` header.
- `github.com/zitadel/oidc/v3` `rp` (Apache-2.0): rejected. Its handlers are `net/http`, its cookies are `gorilla/securecookie`, and the session cookie format would change, signing everyone out.
- `github.com/oauth2-proxy/mockoidc` (MIT): adopted in tests only, as an independent provider that checks the PKCE verifier against the challenge.

## Consequences

- The stock Bifrost UI still shows every page; actions a role lacks fail with `403`. Virtual key tables render with `<redacted>` values.
- Only the dashboard is governed. Any client holding the setup token or admin credentials on the admin listener remains an admin, so the admin listener must stay private to the UI server and trusted automation.
- A custom role with `governance:write` but without `virtual_keys:read_secrets` can create or rotate keys without seeing their values.
- With OIDC, roles are fixed at sign-in: a changed binding takes effect at the next sign-in or when the session expires (`session_ttl`). Removing a role from the configuration takes effect at once. Trusted headers resolve roles on every request.
- Redaction holds one governance answer in memory per request, up to 32 MiB.
- With trusted headers, the proxy is the authentication boundary: anything that can open a TCP connection from a trusted proxy address can claim any user. Keep `trusted_proxies` to the proxy's own address. Cloudflare Access is the exception, since its assertion is verified.
