# ADR-0004: Zero-Fork UI Overlay and In-Process OIDC BFF

Status: Superseded in part by [ADR-0009](0009-decoupled-ui-and-admin-listener.md) (where the UI, BFF and management API are served) and [ADR-0012](0012-role-based-admin-access.md) (role-based access replaces the admin-only allowlist)
Date: 2026-11-25

_Names below are historical: [ADR-0014](0014-clean-layout-naming-profiles-and-taskfiles.md) later renamed `front` to `edge`, `dashboard:` to `auth:` in `inland-ui.yaml`, `bff/` to `dashboard/auth/` and `ui/build.mjs` to `dashboard/web/build.mjs`._

## Context

Stock Bifrost OSS (`v2.6.0`) ships a capable React management UI backed by `/api/*`, using basic single-admin password or setup-token authentication. Operators deploying Inland want:

1. Visibility in the existing Bifrost UI into Inland's active modules (PII guardrails, routing and circuit breakers, runtime branding, and admin audit events) without maintaining a forked React codebase.
2. Standards-compliant OIDC Single Sign-On (Clerk, Auth0, WorkOS, Okta, Entra ID, Google Workspace, Zitadel, Ory, Authentik, Keycloak) with audit trails for admin changes, without deploying an external auth proxy or leaking Bifrost admin credentials to browsers.
3. Optional runtime whitelabeling (`branding:`) and air-gapped UI serving with zero external preconnect hints.

## Options Considered

1. **Fork Bifrost's `ui/` directory into this repository.**
   - Pros: complete freedom over every page and route.
   - Cons: massive ongoing merge burden on every Bifrost release and divergence from upstream UX improvements.
2. **Put `oauth2-proxy` or an external reverse proxy in front of Bifrost.**
   - Pros: offloads OIDC flow outside Go.
   - Cons: extra container and routing configuration, still requires bridging Bifrost's own `/api/session/login` or `X-Bifrost-Setup-Token`, cannot drain Bifrost's in-process `configstore.AuditChangesUserValueKey` diffs, and cannot serve `/api/inland/me` or `/api/inland/audit` coherently inside the UI.
3. **Build-time sparse checkout UI overlay + opt-in in-process OIDC BFF.**
   - Pros: zero forked upstream UI files, single binary deployment, direct access to Bifrost's in-process audit context and `StatusRegistry`, and clean separation between inference paths and dashboard auth.
   - Cons: v1 BFF is scoped to admin-only allowlists rather than per-team RBAC over Bifrost's `/api/*` surface.

## Decision

### 1. Zero-fork UI overlay (`ui/build.mjs` -> `cmd/inland/ui/`)

- `ui/build.mjs` derives the upstream Bifrost UI release tag automatically from `go.mod` (`github.com/maximhq/bifrost/transports/v2`), performs a sparse checkout of that release, copies Inland's overlay components into Bifrost's `_fallbacks/enterprise` slots, and compiles static assets into `cmd/inland/ui/` (matching Bifrost `UIHandler`'s expectation of `ui/index.html` inside `embed.FS`).
- `app/enterprise/` is **never** created and `IS_ENTERPRISE` remains `false`, preserving strict separation from Bifrost Enterprise.
- Overlay panels read exclusively from secret-free read-only endpoints registered behind dashboard auth: the Guardrails, Circuit Breaker, and Branding overlays read `GET /api/inland/status`, and the Audit Logs overlay reads `GET /api/inland/audit` (not `GET /api/inland/me`, which exposes the active admin identity and auth mode for session inspection).
- Runtime whitelabeling (`branding:` in `inland.yaml`, implemented in [branding/branding.go](../../dashboard/branding/branding.go)) and `air_gap_ui: true` hook into Bifrost's `ShellRewriter` and a fast-path asset handler to serve Inland's default SVG marks (or custom logos, title, accent color, and CSS; set `branding.use_stock_bifrost_brand: true` for stock Bifrost assets), strip `https://getbifrost.ai` `dns-prefetch` and `preconnect` link tags, and inject a `connect-src 'self';` CSP meta tag without rebuilding the UI.

### 2. In-process admin-only OIDC + PKCE BFF (`bff/`)

When `dashboard.enabled: true`, [bff/bff.go](../../dashboard/auth/auth.go) wraps Bifrost's root `fasthttp` handler inside `front/`:

- **Strict path separation**: inference and probe paths (`/v1/`, `/openai/`, `/anthropic/`, `/genai/`, `/bedrock/`, `/litellm/`, `/langchain/`, `/mcp`, `/health`, `/livez`, `/metrics`) bypass the BFF immediately with zero cookie or OIDC overhead.
- **OIDC Authorization Code + PKCE (`S256`)**: `/login` generates cryptographic `state`, `nonce`, and PKCE verifier, seals them in an AES-256-GCM encrypted `HttpOnly` cookie ([bff/session.go](../../dashboard/auth/session.go)), and verifies the returned ID token against the provider's JWKS via [internal/oidcutil/verifier.go](../../internal/oidcutil/verifier.go). When `secure_cookies: true`, cookies use the `Secure` attribute and `__Host-` prefix (`__Host-inland_session`, `__Host-inland_oidc_flow`).
- **Fail-closed admin allowlist**: v1 refuses startup unless at least one of `allowed_emails`, `allowed_subjects`, or `admin_claim` + `admin_values` is configured. Password login (`/api/session/login`) and setup (`/api/session/setup`) return `403 sso_enabled`.
- **CSRF protection**: mutating `/api/*` requests must present `Sec-Fetch-Site: same-origin` or `none`.
- **BFF-held Bifrost credentials**: before forwarding `/api/*` calls to Bifrost, the BFF strips any client-supplied `Authorization`, `X-Bifrost-Setup-Token`, `token`, or `bifrost_setup_session` headers/cookies and injects its own `bifrost_setup_token` or an internally refreshed Bifrost admin session (`bifrost_admin_username`/`bifrost_admin_password`). Browsers never see upstream Bifrost credentials.
- **Native audit draining**: after every mutating `/api/*` request, [bff/audit.go](../../gateway/audit.go) drains Bifrost's `configstore.AuditChangesUserValueKey` (`[]configstore.AuditChange` with secret-free before/after snapshots), enriches each record with `actor_sub` and `actor_email`, emits a structured `slog` JSON log line, and appends to a bounded best-effort in-memory ring (`audit_ring_size`, default `500`) exposed on `GET /api/inland/audit`.

## Consequences

- Upgrading Bifrost's UI requires bumping `github.com/maximhq/bifrost/transports/v2` in `go.mod` and the matching version and commit SHA in [ui/upstream.json](../../dashboard/web/upstream.json) (`internal/archtest` fails if the two disagree), running `node ui/build.mjs`, and verifying the `_fallbacks/enterprise` overlay slots still compile. `task bifrost:dev` does the bump ([ADR-0030](0030-track-bifrost-dev-during-development.md)). See [ADR-0006](0006-single-go-module-pluginsdk-and-repo-layout.md).
- Because Bifrost OSS `/api/*` endpoints assume admin privilege (including reading/managing virtual keys and provider keys), keeping v1 BFF strictly admin-only prevents privilege escalation by construction. Multi-role dashboard RBAC was a deliberate non-goal for v1; [ADR-0012](0012-role-based-admin-access.md) adds it.
- The in-memory audit ring is best-effort per instance; operators requiring durable, cross-replica audit archives should collect the structured `slog` audit logs into their SIEM or log store.
