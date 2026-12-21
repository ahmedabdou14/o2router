# ADR-0002: Compile-Time Plugins Over Dynamic `.so` Loading

Status: Accepted
Date: 2026-11-25

## Context

Bifrost supports loading custom plugins at runtime via Go's `plugin` package (`.so` shared objects configured in `PluginConfigs`). Inland needs to ship six first-party plugins (`scrub`, `jwtauth`, `routing`, `pii`, `limits`, `usage`) and let users attach their own custom Bifrost plugins without inventing a second plugin framework.

## Options Considered

1. **Distribute Inland and third-party extensions as Go `.so` plugins.**
   - Pros: dynamic loading without rebuilding the gateway binary.
   - Cons: Go `.so` plugins require exact match of Go compiler version, build flags, and every shared dependency hash (including `bifrost/core` and `fasthttp`); they require cgo and glibc (breaking static or musl/Alpine containers), do not work on Windows and have platform caveats on macOS, cannot be unloaded, and complicate stack traces and debugging.
2. **Out-of-process plugins over gRPC or WebAssembly (Wasm).**
   - Pros: language-agnostic isolation.
   - Cons: serialization overhead and latency on every streaming chunk, awkward mapping of Bifrost's rich `schemas.BifrostRequest`/`BifrostResponse` structs and `BifrostContext` keys, and a second plugin API to learn and maintain alongside Bifrost's own `schemas.BasePlugin`.
3. **Compile-time `schemas.BasePlugin` composition via Go SDK + 2-file custom-image template.**
   - Pros: zero ABI fragility, works cleanly across Alpine/musl, Debian, macOS, and Linux, zero IPC overhead on streaming chunks, full Go compiler type-checking and race detector support, and standard Bifrost `schemas.BasePlugin` interfaces with zero custom plugin SDK to learn.
   - Cons: adding a brand-new Go plugin requires compiling a custom binary or container image (a few lines of Go and a `Dockerfile`).

## Decision

Inland uses compile-time Go plugin composition exclusively:

- Every Inland plugin implements standard Bifrost `schemas.BasePlugin` (`LLMPlugin` and/or `HTTPTransportPlugin`) and exposes a plain `New(...)` constructor plus a `pluginsdk.Factory` for `inland.yaml` wiring.
- `inland.Gateway.Bootstrap` ([inland.go](../../gateway/gateway.go)) registers plugins through `srv.SyncLoadedPlugin` and keeps them out of Bifrost's `PluginConfigs` so Bifrost's `loadCustomPlugins` never attempts to `plugin.Open` them as `.so` files.
- Go callers compose any mix of Inland, stock, or custom `schemas.BasePlugin` implementations with `inland.New(inland.WithPlugin(p, placement, order))`, or keep `inland.yaml` support with `inland.Main(ctx, factories...)`.
- A minimal 2-file custom image recipe lives in [examples/custom-image/](../../examples/custom-image/).

## Consequences

- Inland builds cleanly with standard `go test -race ./...`, runs in minimal container images without glibc/plugin-ABI coupling, and incurs zero serialization cost on hot streaming paths.
- Users who only need built-in Inland modules never write Go: they toggle plugins in `inland.yaml`. Users who need custom Go logic add one `main.go` and one `Dockerfile` to compile their `schemas.BasePlugin` directly into the binary.
