# ADR-0007: Edge Client IP Resolution and Propagation

Status: Accepted
Date: 2026-11-25

## Context

Network allowlists and later per-key network checks need the caller's real address. Behind a proxy, the connection address is the proxy's, and the caller is named in `X-Forwarded-For`, which any caller can also write.

`front` used to walk `X-Forwarded-For` from the right and skip every address inside `trusted_proxies`. Government and enterprise networks often reuse the same private ranges as the cluster. A client inside such a range was then skipped as if it were a proxy, and an address it wrote further left was believed.

Bifrost records the leftmost `X-Forwarded-For` entry (else `X-Real-IP`) as the client IP. Bifrost passthrough routes forward every client header to the provider except auth, cookie, hop-by-hop, and `x-bf-*` headers.

## Options Considered

1. **Skip every trusted address from the right.** Needs no hop count, but allows the overlap spoof above.
2. **A fixed count of trusted hops (Envoy's `xff_num_trusted_hops`), gated by the peer being a trusted proxy.** The client is the entry that many places from the right. A count of one is the legacy rule.
3. **PROXY protocol or mutual TLS from the proxy.** Proves the hop below HTTP, but needs a wrapper around the listener Bifrost opens.

## Decision

1. `front` uses option 2: `trusted_proxy_hops` (default 1) with `trusted_proxies`. A trusted peer with too few or unparseable entries yields no client address, so `allowed_cidrs` fails closed. Addresses are unmapped from IPv4-mapped IPv6. Ranges with host bits set, IPv4-mapped ranges, and `/0` are config errors.
2. The resolved `netip.Addr` is stored as a fasthttp user value under `clientip.Key`. Bifrost copies user values into the `BifrostContext`, so hooks read it with `identity.ClientIP`. `internal/clientip` imports only the standard library, so `front` links no Bifrost packages.
3. With `trusted_proxies` set, `front` rewrites `X-Forwarded-For` to the single resolved address and drops `X-Real-IP`, so Bifrost's own client IP matches. It also drops `X-Forwarded-*`, `Forwarded` and `x-bf-forwarded-proto` from any peer outside `trusted_proxies`, as Traefik does, because Bifrost decides HSTS, cookie `Secure` and public URLs from the forwarded scheme and passthrough sends the rest to providers.
4. `front` always strips inbound `X-Inland-Client-IP`. It stamps the header only when `Config.EmitClientIPHeader` is set, which is not settable from `inland.yaml`. Only code enabling a consumer that blanks the header in its `HTTPTransportPreAuthHook` may set it, so passthrough routes never send the end user's IP to a provider.

## Consequences

- Installs with more than one appending proxy must set `trusted_proxy_hops`; with the default of 1 they are judged by the inner proxy's address.
- `trusted_proxies` must name only the proxies, and nothing else may reach the gateway port; any other host in the range can name its own address.
- With no `trusted_proxies`, `X-Forwarded-For` reaches Bifrost unchanged, as in stock Bifrost.
