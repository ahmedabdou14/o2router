# ADR-0025: Interactive MCP consent on separate listeners

Status: Accepted
Date: 2026-12-08
Amends: [ADR-0009](0009-decoupled-ui-and-admin-listener.md) for the opt-in browser authorization route. [Dashboard RBAC](0012-role-based-admin-access.md) is unchanged.

## Context

Bifrost OSS 2.8 has separate issuer and browser origins, its own consent UI, scoped temporary tokens, virtual key verification and a PKCE authorization server. Its discovery document puts both the authorization endpoint and consent page on `browser_base_url`, but the dashboard normally serves a static page for `/oauth2/authorize`. The public edge already permits registered OAuth routes in passthrough mode. Stock Bifrost disables issuance and discovery in headers mode.

## Decision

- On the public origin, keep discovery, registration, token exchange and `/mcp` under the existing route policy. No `/api` route or dashboard page moves to this origin.
- On the dashboard origin, opt in to forwarding exactly `GET /oauth2/authorize` to the private admin listener. Enable this one route separately on that listener. The dashboard sends only the authorization query to its configured `api_url`, passes the native redirect back without caching it and does not send browser credentials. Bifrost constructs the consent URL from its configured browser origin, with the temporary credential in the fragment.
- Serve `/oauth/consent` from the stock UI. It reads and submits the native flow on the same origin. With the BFF, require the usual sign-in, read/write permission and CSRF checks. Forward the flow's temporary token, **not** the BFF's admin credential. The grant belongs to the validated virtual key. Without the BFF, Bifrost's own admin authentication and consent modes apply.
- `/api/oauth/callback` is a different transaction: Bifrost is the client of an upstream provider. Keep it on the dashboard/admin path with its existing permission. Make its private-origin workspace landing relative so the browser returns to the dashboard. The native provider still owns state validation and any authorized exchange. This change enables no new upstream authentication or egress policy, and grants no viewer access to MCP credentials.

Opening `/api/oauth*` on the inference port would break listener isolation. Sending the browser back to the public issuer for authorization would require browser access to a potentially client-only network. Use Bifrost's existing handlers and the dashboard's fixed `fasthttp.HostClient` instead. No new OAuth library, issuer, token store, outbound discovery client or proxy target is needed.

See the [operator settings](../../site/src/content/docs/docs/settings/dashboard-access.mdx) and the [three-listener authorization test](../../gateway/oauth_consent_test.go).
