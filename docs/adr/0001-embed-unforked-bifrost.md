# ADR-0001: Embed Unforked Bifrost OSS

Status: Accepted
Date: 2026-11-25

## Context

Inland adds opt-in operational and developer capabilities (edge hardening, dashboard OIDC SSO, smart routing and circuit breaking, reversible PII masking, distributed Valkey limits, multi-issuer JWT auth, and durable usage metering) on top of [Bifrost OSS](https://github.com/maximhq/bifrost) (`v2.6.0`).

We need an integration boundary that stays current with upstream Bifrost releases, avoids maintaining a long-lived fork, and gives existing Bifrost users a zero-risk migration path.

## Options Considered

1. **Fork Bifrost and modify its server internals.**
   - Pros: unrestricted access to unexported handlers, config structs, and UI components.
   - Cons: ongoing rebase tax on every Bifrost release, diverged `config.json` semantics, and high risk of accidentally breaking upstream provider adapters or governance logic.
2. **Deploy a separate reverse-proxy sidecar in front of stock Bifrost.**
   - Pros: complete process isolation from Bifrost.
   - Cons: extra network hop and double JSON parsing on every request, no access to Bifrost's internal plugin onion (so PII masking cannot run before Bifrost's built-in logging/semantic cache, and usage metering cannot see resolved model aliases or per-attempt fallback outcomes), and two containers to configure and operate.
3. **Embed `github.com/maximhq/bifrost/transports/v2` directly in a single Go binary.**
   - Pros: zero fork maintenance, in-process access to `BifrostHTTPServer`, `SyncLoadedPlugin`, `ShellRewriter`, and `fasthttp` handlers, and stock Bifrost OSS inference and management behavior when no opt-in Inland modules are enabled.
   - Cons: limited to Bifrost's exported Go APIs (`core`, `framework`, `transports/v2`).

## Decision

Inland embeds unforked `github.com/maximhq/bifrost/transports/v2` (`v2.6.0`) directly in [inland.go](../../gateway/gateway.go):

- `inland.New` constructs `bifrostserver.NewBifrostHTTPServer(Version, o.ui)` and forwards the stock flags and environment variables (`-app-dir`/`APP_DIR`, `-host`/`APP_HOST`, `-port`/`APP_PORT`, `-log-level`/`LOG_LEVEL`) in [main_entry.go](../../gateway/main_entry.go).
- With no `inland.yaml`, every plugin stays disabled and `config.json` follows stock Bifrost OSS semantics, except that the public listener serves inference and probe routes only and the management API needs the opt-in admin listener ([ADR-0009](0009-decoupled-ui-and-admin-listener.md)).
- Compiled-in plugins are registered after `srv.Bootstrap` via `srv.SyncLoadedPlugin` so they participate natively in Bifrost's plugin pipeline without modifying upstream code.
- Edge hardening (`front/`) wraps `srv.Server.Handler` as a `fasthttp` middleware layer per listener.
- Inland **never** sets `BifrostContextKeyIsEnterprise` and never unlocks or spoofs Bifrost Enterprise features.
- Embedders may create more than one gateway in a process, but upstream bootstrap writes package-level loggers and collects startup audit changes in a process-wide list. [Inland serializes bootstrap](../../gateway/gateway.go) and drains the startup list under that lock, including on failure, so log setup cannot race another bootstrap and another instance cannot pick up the first instance's startup audit records.

## Consequences

- Upgrading Bifrost is a dependency bump of the Bifrost modules and the UI pin (`task bifrost:dev`, see [ADR-0030](0030-track-bifrost-dev-during-development.md)) followed by `task dashboard:web`, rather than resolving merge conflicts across a fork.
- Existing Bifrost operators can swap the container image without changing flags, volumes, or `config.json`, then opt into Inland modules one section at a time.
- Features that require modifying unexported Bifrost internals are intentionally out of scope unless Bifrost exposes a clean public hook.
