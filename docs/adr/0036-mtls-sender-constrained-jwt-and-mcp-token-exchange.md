# ADR-0036: Sender-Constrained mTLS JWT Validation and Per-Call MCP Token Exchange

Status: Accepted
Date: 2026-12-25

## Context

Two complementary zero-trust identity gaps existed in O2 Router:

1. **Sender-constrained mTLS JWTs (RFC 8705 Section 3).** `edge/` resolves and sanitizes trusted client IP addresses ([ADR-0007](0007-edge-client-ip.md)) and `plugins/jwtauth` verifies OIDC/JWKS bearer JWTs, but O2 Router did not extract the peer TLS client certificate SHA-256 thumbprint (`x5t#S256`) or verify JWT `cnf["x5t#S256"]` confirmation claims. Without sender constraining, a stolen bearer JWT can be replayed from any network peer that lacks the client's private key.
2. **Per-call MCP credential isolation (RFC 8693 token exchange).** `plugins/mcpguard` already forces outbound HTTP and SSE MCP connections through an in-process loopback SSRF relay, but had no opt-in per-call credential injection or token-exchange hook. Embedders integrating an RFC 8693 Security Token Service (STS) needed short-lived, caller-scoped credentials per MCP call without risking raw caller JWT bleed across tenants, and boot-time MCP dials needed to pass through `MCPConnectionPlugin` hooks from the very first dial.

Both capabilities must be strictly opt-in, require zero mandatory external infrastructure, keep stock drop-in mode untouched when disabled, and obey O2 Router's `internal/archtest` package boundaries (`edge/` must not import any Bifrost package, and plugins must stay isolated from `edge/`, `gateway/`, `bifrost/transports`, and each other).

## Evaluated Stdlib Primitives and Open-Source Packages

### RFC 8705 Thumbprint, PEM, and Envoy XFCC Parsing

- **Adopted:** Go standard library (`crypto/sha256`, `crypto/subtle`, `crypto/x509`, `encoding/base64`, `encoding/hex`, `encoding/pem`, `net/url`), `encoding/json/v2` (via `internal/oidcutil.VerifyStrictClaims` to reject duplicate JSON claim keys), and `golang.org/x/net/http/httpguts` (BSD-3-Clause, already a direct dependency) for RFC 9110 header field validation.
- **Rejected:**
  - `github.com/alecholmes/xfccparser` (MIT): audited its `parser.go` and `lexer.go`. It silently overwrites duplicate `Hash=` or `Cert=` fields instead of failing closed, rejects RFC 9110 comma-space separators (`", "`), and rejects standard X.509 `Subject` DN attributes such as `DC=` or semicolons inside quoted subjects.
  - `github.com/spiffe/go-spiffe/v2` (Apache-2.0) and `github.com/envoyproxy/go-control-plane` (Apache-2.0): pull large gRPC/protobuf dependency trees, whereas keeping `internal/clientcert` pure stdlib preserves leaf-package isolation in `internal/archtest` in ~230 lines.

### RFC 8693 OAuth 2.0 Token Exchange Client

- **Adopted:** `github.com/hstern/go-token-exchange` (Apache-2.0, zero non-test dependencies, `CGO_ENABLED=0`) layered over O2 Router's hardened `internal/egress` HTTP client ([ADR-0008](0008-hardened-outbound-egress.md)). A small `stsRoundTripper` adds RFC 6749 Section 2.3.1 form-encoded HTTP Basic auth or rotating `AuthTokenFile` bearer auth, enforces HTTP `200` on success and JSON `4xx` for OAuth error bodies, refuses `3xx` redirects (`http.ErrUseLastResponse`), and caps response body reads at 64 KiB so `io.ReadAll` inside the library cannot OOM.
- **Rejected:** `golang.org/x/oauth2` (BSD-3-Clause, no RFC 8693 grant and oriented around cached `TokenSource` reuse) and `github.com/zitadel/oidc/v3` (Apache-2.0, full OIDC server/RP framework with a heavy transitive dependency graph compared to `hstern/go-token-exchange`'s zero-dependency focused RFC 8693 client).

### SSE Endpoint Rewriting and Shared-Route JSON-RPC Inspection

- **Adopted:** `github.com/tidwall/gjson` (MIT, already a direct dependency in `go.mod`) for the fail-closed discovery-only JSON-RPC guard on shared `/r/<token>` routes when token exchange is enabled.
- **Evaluated and rejected for SSE rewriting:** `github.com/tmaxmax/go-sse` (MIT). Its `sse.Read` iterator discards an unterminated final event at EOF, drops `retry:` fields, comments, and empty `id:` resets, and buffers entire non-endpoint events in memory instead of streaming pass-through. `plugins/mcpguard/sse_rewrite.go` instead uses a bounded 64 KiB stdlib `bufio.Reader` streaming pass-through rewriter invoked strictly for `connection_type: "sse"` routes (Streamable HTTP routes bypass SSE rewriting entirely).

## Decision

### 1. Bifrost-Free Client Certificate Seam (`internal/clientcert` and `internal/identity`)

Bifrost's `TransportPreAuthInterceptorMiddleware` wraps `*fasthttp.RequestCtx` in a `schemas.BifrostContext` without copying fasthttp user values, and `BifrostContext.Value` avoids delegating lookups to a pooled `*fasthttp.RequestCtx`. To bridge `edge/` and `plugins/jwtauth` cleanly without violating `internal/archtest`:

- `internal/clientcert` (standard library only, enforced Bifrost-free by `internal/archtest`) defines:
  - `Header = "X-Bf-O2Router-Client-Cert-S256"`: an internal header stamped by `edge/` only when `edge.client_cert.enabled` is true, a valid peer certificate thumbprint was resolved, and `edge.Config.EmitClientCertHeader` is enabled by `gateway` (set only when `plugins/jwtauth` is installed, mirroring `EmitClientIPHeader`).
  - `Key`: an unexported context and fasthttp user-value key.
  - Strict canonical RFC 8705 base64url-no-pad validation (43 ASCII bytes, exact re-encoding check rejecting non-canonical trailing bits), constant-time `[32]byte` comparison via `crypto/subtle.ConstantTimeCompare`, single-leaf PEM parsing (`url.PathUnescape` preserving `+` in base64 PEM bodies), and quote-aware fixed-hop Envoy XFCC parsing.
- `internal/identity.ClientCertThumbprint(ctx)` reads the validated thumbprint from `clientcert.Key` so downstream plugins (including `plugins/mcpguard` token exchangers) can observe it through the standard identity layer.

### 2. Edge Extraction and Header Spoofing Defenses

- `edge.Wrap` unconditionally deletes `clientcert.Header` on every inbound request at entry, even when `edge.client_cert.enabled` is false.
- Direct TLS mode reads `ctx.TLSConnectionState().PeerCertificates[0]` only when `HandshakeComplete` is true. Optional `require_verified_chain: true` additionally requires `len(VerifiedChains) > 0`; leaving it false supports RFC 8705 Section 2.2 self-signed mTLS certificates. The shipped `cmd/o2router` binary serves plain HTTP, so direct TLS mTLS applies to Go SDK embedders serving `Gateway.Handler()` on a TLS listener; `cmd/o2router` deployments terminate mTLS at a trusted reverse proxy.
- Optional trusted-proxy header mode (`edge.client_cert.header` + `header_format`: `"thumbprint"`, `"pem"`, or `"xfcc"`) requires non-empty `trusted_proxies`, rejects reserved header names, is consulted only when the TCP peer IP matches `trusted_proxies`, never falls back to the proxy's own TLS client certificate, and unconditionally strips the configured proxy header from inbound requests.
- `forwardClientCert` stamps `clientcert.Header` after `stripInboundHeaders` (only when `EmitClientCertHeader` is true), so `strip_upstream_headers: true` does not erase the edge-verified thumbprint.

### 3. RFC 8705 `cnf["x5t#S256"]` Enforcement in `plugins/jwtauth`

- `plugins/jwtauth` adds `mtls_binding: "off" | "optional" | "required"` globally (`Config.MTLSBinding`, default `"off"`) with per-issuer overrides (`IssuerMapping.MTLSBinding`).
- At startup, `gateway` logs a warning if `jwtauth` has any issuer in `required` mode while `edge.client_cert.enabled` is false. `jwtauth.Status()` exposes `mtls_binding_required` and per-issuer modes in `mtls_binding_issuers`.
- `HTTPTransportPreAuthHook` always extracts and blanks every casing of `clientcert.Header` before any early return (including missing tokens and non-JWT passthrough). Conflicting header casings or conflicts between `ctx` and header fail closed. Valid thumbprints read from `clientcert.Header` are stored on `ctx` under `clientcert.Key`.
- Whenever effective `mtls_binding != "off"`, token verification uses `oidcutil.Verifier.VerifyStrictClaims` (`encoding/json/v2`) so duplicate `"cnf"` or `"x5t#S256"` JSON keys are rejected.
- `optional` enforces constant-time matching whenever `cnf["x5t#S256"]` is present, rejects malformed confirmation claims, and permits tokens without `x5t#S256` (including other confirmation claims such as DPoP `cnf.jkt`).
- `required` rejects missing `cnf`, missing `x5t#S256`, malformed claims, missing peer client certificates, or mismatched thumbprints with HTTP `401` (`mtls_binding_failed`), emitting only bounded static reason enums in warning logs and never logging JWTs or thumbprints.

### 4. Pre-Bootstrap MCP Plugin Registration (`gateway/`)

Unforked `BifrostHTTPServer.Bootstrap` calls `lib.LoadConfig`, then `s.LoadPlugins`, `bifrost.Init`, and `go s.DialBootMCPClients`. Instead of letting boot dials run unprotected and tearing them down afterward:

- During `gateway.bootstrap`, `installPreBootstrapMCPPlugins` uses Bifrost's native `lib.RegisterLiveStoreLoadHook` (cleared immediately after `bootstrapWithRelay` under `bootstrapGlobalMu`) to pre-register every compiled-in `schemas.MCPConnectionPlugin` onto `lib.Config` (`ReloadPlugin`, `SetPluginOrderInfo`, `UpdatePluginOverallStatus`), rejecting built-in (`lib.IsBuiltinPlugin` / `lib.IsFixedBuiltinPlugin`) and enabled `.so` collisions while tolerating stale path-less or disabled `PluginConfigs` rows and keeping compiled-in plugins out of `PluginConfigs`.
- `s.LoadPlugins` sorts all plugins, `bifrost.Init` loads them into `s.Client`, and `DialBootMCPClients` starts with `mcpguard` (and any custom `MCPConnectionPlugin`) already active in the pipeline. Every boot-time MCP client (`http`, `sse`, `stdio`, `openapi`, `oauth`) is governed from its very first dial without post-boot teardown, reconnect loops, or cluster sync overrides.
- `registerPlugins` skips calling `SyncLoadedPlugin` a second time for pre-registered plugins (which would invoke `Cleanup()` on the live instance) after verifying `FindPluginByName` still resolves to the exact registered plugin instance, and restores `PluginStatusActive` in case a stale path-less or disabled row caused `loadCustomPlugins` to overwrite the status entry.

### 5. Per-Call MCP Token Exchange on Bifrost Native Per-Call HTTP Connections (`plugins/mcpguard`)

Bifrost's default HTTP MCP transport (`needs_session_stickiness` unset or `false`) already dials an ephemeral per-call HTTP connection inside `AcquireClientConn` on the exact same `*schemas.BifrostContext` that ran `PreMCPHook`. Aligning with this native model eliminates ticket headers, `allowed_extra_headers` configuration, and upstream `401`/`403` trailer rewriting:

- Public opt-in API in `plugins/mcpguard` (no `internal/` types in exported signatures):
  - `TokenExchanger` / `TokenExchangerFunc`, `CallAuthRequest`, `CallerIdentity`, `CallCredentials`, `WithTokenExchanger`, and `WithMaxCallTickets`.
  - `NewRFC8693Exchanger(RFC8693Config)` wraps `github.com/hstern/go-token-exchange` over `internal/egress` with redirect refusal, 64 KiB response capping, RFC 6749 Section 2.3.1 Basic auth or rotating `AuthTokenFile`, query/userinfo/fragment stripping on default `resource`, RFC 8693 `issued_token_type`/`token_type` validation, subject and actor token echo rejection, and secret-free error mapping.
- Per-call lifecycle:
  1. `PreMCPHook` strips caller auth headers (`Authorization`, `Proxy-Authorization`, `Cookie`) from `BifrostContextKeyMCPExtraHeaders` when `strip_caller_headers` is active (default `true` with `WithTokenExchanger`), enforces tool/client policy, attaches `mcpCallState` (carrying `CallAuthRequest` and caller identity including `ClientCertThumbprint`) to `ctx`, and arms `tool_timeout`.
  2. In `PreMCPConnectionHook`:
     - Unsupported native auth modes (`client_credentials`, `aws_sigv4`, `token_exchange`) are always blocked, and `sse` connections are blocked when `WithTokenExchanger` is active (per-call token exchange requires per-call HTTP transport).
     - After SSRF validation, if `WithTokenExchanger` is active and `ctx` carries a live caller `mcpCallState` (and is not a Bifrost health-check context), `mcpguard` verifies `callSt.allowed && callSt.expectExchange && callSt.client == req.ClientName` (or, for Bifrost Code Mode `executeToolCode` nested dials which run before the nested `PreMCPHook`, evaluates client-level policy before exchanging a client-scoped token with empty `ToolName` and hands the pending route to the nested `PreMCPHook` where exact tool policy runs before wire `CallTool`), runs `TokenExchanger.Exchange` against the sanitized `TargetURL` under `token_exchange_timeout`, validates the returned headers, registers an ephemeral `/c/<token>` route in the loopback relay (`RegisterCallRoute`), and rewrites `*req.ConnectionString` to `/c/<token>`. Any exchange or validation error short-circuits with HTTP `403` (`mcp_token_exchange_failed`) before dialing upstream.
     - Background discovery and admin connects (no `mcpCallState` or health-check context) register a shared `/r/<token>` route.
  3. On `/c/<token>`, the loopback relay validates route liveness and TTL, strips `Authorization`, `Proxy-Authorization`, and `Cookie`, injects only that call's exchanged headers at the validated send boundary, and strips all injected headers on cross-origin redirects. Upstream `401`/`403` rejections affect only that caller's ephemeral connection.
  4. On shared `/r/<token>` routes while `WithTokenExchanger` is active, a fail-closed `tidwall/gjson` guard permits only discovery and lifecycle JSON-RPC methods (`initialize`, `server/discover`, `subscriptions/listen`, `notifications/initialized`, `notifications/cancelled`, `notifications/roots/list_changed`, `ping`, `*/list`, or valid client responses without `method`) and empty-body `GET`/`HEAD`/`DELETE`. Any tool, prompt, or resource call hitting a shared route (such as from a misconfigured `needs_session_stickiness: true` HTTP client, including upgraded clients backfilled to sticky mode by Bifrost) is rejected with an HTTP `200` JSON-RPC `-32001` error (`mcp call credential required`, or HTTP `400` without a JSON-RPC `id`) so Bifrost never triggers an upstream reconnect storm; `PostMCPHook` maps it to HTTP `403` (`mcp_token_exchange_failed`).
  5. `PostMCPHook`, `ctx.Root()` cancellation (`context.AfterFunc`), TTL expiry (enforced on lookup/capacity and bounded by call completion), retry replacement, and `relay.Close()` each revoke `/c/<token>` idempotently, wipe stored header entries, and invoke `CallCredentials.Cleanup` at most once. For nested Code Mode calls (whose `release()` runs immediately after nested `PostMCPHook`), completion or nested policy denial switches `/c/<token>` to a timer-backed close-only state (at most 5 seconds or remaining credential TTL, evicted immediately if call-route capacity is reached) that rejects every `POST`/`GET`/`HEAD` request and permits at most one empty-body `DELETE` to terminate the upstream session before wiping the route. Skipped maintenance hooks (`tools/list`, `resources/list`, `prompts/list`, `ping`) shadow any parent `mcpCallState` on their child context so nested discovery inside `<client>-connect` never revokes the outer connect route early. `PostMCPHook` maps exchange or missing-credential failures to HTTP `403` (`mcp_token_exchange_failed`), leaves successful non-dialed calls (internal tools, `connect`, short-circuits) and ordinary downstream errors untouched, and records accurate `tools_allowed` vs `tools_blocked` counts.

## Consequences

- Stock drop-in deployments with default settings see zero behavior change and require zero external services.
- Operators enabling `plugins/jwtauth` `mtls_binding` must also enable `edge.client_cert.enabled: true` (and `trusted_proxies` plus `edge.client_cert.header` when running `cmd/o2router` behind a TLS-terminating proxy); omitting edge configuration logs a startup warning and fails closed with HTTP `401`.
- Operators enabling `mcpguard.WithTokenExchanger` use Bifrost's default per-call HTTP MCP clients (`connection_type: "http"`, `needs_session_stickiness` unset or `false`) with zero extra header configuration. Legacy `sse` clients are blocked at connect time and misconfigured sticky HTTP clients fail closed at the relay with HTTP `403` (`mcp_token_exchange_failed`).
- Because each per-call connection registers a fresh `/c/<token>` relay URL, Bifrost's URL-keyed protocol-version cache does not reuse negotiated protocol version entries across calls on older MCP servers that require a `server/discover` probe.
- No raw JWTs, client certificate thumbprints, exchanged MCP tokens, URL query secrets, or STS error bodies are emitted to logs or `/api/o2router/status`.
