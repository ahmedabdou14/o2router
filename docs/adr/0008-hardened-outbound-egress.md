# ADR-0008: One hardened outbound HTTP client

Status: Accepted
Date: 2026-11-25
Amended: 2026-11-26 (special-purpose ranges, tenant allowlists, MCP relay transport)

## Context

Outbound calls (OIDC discovery, Presidio, usage sinks, shadow mirroring, and the loopback liveness probe) each built a bare `http.Client`. Those clients follow redirects, honor `HTTP_PROXY` and `HTTPS_PROXY`, and have no shared SSRF check or CA bundle.

`net/http` also copies a redirect `Location` into `*url.Error.URL`. A token in that header becomes part of the error string if a caller logs it.

## Decision

`internal/egress` is the only production constructor of `http.Client`.

- Ambient proxy variables are ignored. A proxy is used only when `egress.proxy_url` or the equivalent option is set, with an optional `proxy_bypass` list.
- Redirects are not followed. A wrapping `RoundTripper` turns 301, 302, 303, 307, and 308 into `ErrRedirectRefused` whose text is only `scheme://host` (truncated, with userinfo, path, and query removed). `CheckRedirect` returns `http.ErrUseLastResponse` so a 3xx that slips past the wrapper is not followed and is not copied into `*url.Error`.
- Dialing resolves the host and refuses the connection when any address is loopback, private, link-local, metadata, multicast, unspecified, or an IPv4 address embedded in IPv6, unless `AllowPrivate` or `AllowCIDRs` allows it. `AllowPrivate` does not allow link-local or metadata addresses.
- The blocked ranges follow the IANA IPv4 and IPv6 special-purpose registries. IPv6 outside global unicast (`2000::/3`) is refused, except loopback and ULA, which `AllowPrivate` unlocks, and forms that embed an IPv4 address, which get that address's verdict. Metadata endpoints outside link-local (Alibaba `100.100.100.200`, Azure WireServer `168.63.129.16`, AWS `fd00:ec2::254` and `fd00:ec2::23`, GCP `fd20:ce::254`) are blocked even under `AllowPrivate`.
- `AllowCIDRs` wins over every block so a client pinned to IMDS can reach it. Where tenants supply the URL, `CheckTenantCIDRs` refuses an allowlist entry that overlaps link-local or unspecified addresses or contains a metadata endpoint, so `0.0.0.0/0` is a configuration error.
- TLS is at least 1.2. `TLS_CA_FILE` or `egress.ca_file` adds a validated PEM bundle to the client trust pool. On Linux the same pool is installed with `x509.SetFallbackRoots`. The `inland` main package sets `x509usefallbackroots=1`. Darwin and Windows keep the platform verifier and still pass the bundle on Inland's own clients.
- `forbidigo` bans `http.DefaultClient` and `http.DefaultTransport`. Bare `&http.Client{}` literals are rejected by an AST test, which does not flag `*http.Client` parameters.
- `plugins/mcpguard` builds its relay transport with `NewTransport` from the process egress options and its own allowlists, so the CA bundle, header cap, TLS floor and HTTP/2 pings apply. The relay is still the MCP SSRF boundary:
  - It keeps its own redirect follower, which validates every hop and never hands a 3xx to Bifrost's MCP client.
  - It ignores `proxy_url`, because a proxy resolves names itself while the relay dials only the addresses it checked.
  - Bifrost's per-client `tls_config` stops at the loopback relay, so `egress.ca_file` is the way to trust a private MCP server CA.
  - It waits `tool_timeout` for response headers, since streamable HTTP may answer only when a tool finishes.
  - It refuses requests whose `Host` is not the relay address, which stops a page whose name rebinds to loopback.

## Libraries Evaluated

- **Go standard library `net/netip`, `net.Dialer.Control` and `http.Transport`** (adopted). Checking a parsed `netip.Addr` after resolution makes octal, hex and short-form IP tricks moot, and `Control` re-checks the address actually dialed. `url.URL.Clone` replaces a hand-written copy in the relay.
- **`code.dny.dev/ssrf`** (MIT, rejected). Its lists come from the IANA registries, but it has no host allowlist, no resolve-and-pin, lets allow beat deny, has no tier that unlocks private ranges while keeping metadata blocked, and blocks all 6to4 and NAT64 instead of unwrapping them. It has one maintainer. The registry rows are copied into a table test instead.
- **`doyensec/safeurl`** (Apache-2.0, rejected). One flat private list, `net.IP`, panics on custom dialers, and pulls `miekg/dns`.
- **Bifrost `core/network`** (Apache-2.0, not imported). `internal/archtest` keeps Bifrost out of `internal/egress`. Its metadata list and its rule that allowlists may not overlap link-local, unspecified or metadata ranges are borrowed.
- **Stripe Smokescreen** (MIT, rejected as a library). It pulls Prometheus, Datadog, goproxy and urfave/cli. It works as an external proxy through `egress.proxy_url`.
- **`hashicorp/go-cleanhttp`** (MPL-2.0, rejected). It gives default transports only, and `NewTransport` is stricter.
- **`hashicorp/go-retryablehttp`, `failsafe-go`, `cenkalti/backoff`, `sethvargo/go-retry`** (rejected). Nothing here retries.
- **`golang.org/x/net/http/httpproxy`** (BSD-3-Clause, not adopted). Standard `NO_PROXY` semantics would change what `proxy_bypass` matches.
- **`projectdiscovery/networkpolicy`, `go4.org/netipx`, `gaissmai/bart`** (rejected). A large dependency tree, or prefix tries for lists of under 20 entries.
- **`golang.org/x/crypto/x509roots/fallback`** (rejected). `x509.SetFallbackRoots` panics on a second call, and `UseFallbackRoots` already makes that call.
- **Official MCP Go SDK and `mark3labs/mcp-go`** (rejected for mcpguard). mcpguard never parses MCP messages; policy runs in Bifrost hooks, and one upstream connection is shared by every tenant.
- **agentgateway, IBM ContextForge, Docker MCP Gateway, ToolHive, Envoy AI Gateway** (rejected). Separate processes or platforms.
- **`cel-go`, `cedar-go`, OPA, Casbin** (rejected for now). Tool rules are name globs, and `path.Match`, whose `*` stops at `/`, matches the client and tool split.
- **`hashicorp/golang-lru/v2`** (MPL-2.0, rejected). The route LRU also keeps a reverse key to token map, in about 60 lines.
- **`net/http` client redirect following** (rejected for the relay). Without `GetBody` it returns a raw 307 or 308, and Bifrost's MCP client would follow `Location` with a dialer that allows private addresses, outside the relay. It also keeps `Authorization` on an https to http downgrade within the same host.

## Consequences

Callers that need an internal IdP, Presidio, or collector set `AllowPrivate`. Tests inject an `*http.Client` when they need a loopback server without the package policy. A positive `MaxRedirects` is a configuration error.

Dialing the checked addresses one at a time skips the standard library's Happy Eyeballs, so a host whose IPv6 route is blackholed waits for the dial timeout before IPv4 is tried.
