# ADR-0032: Public egress and live policy for external plugins

Status: Accepted
Date: 2026-12-24

Extends [ADR-0008](0008-hardened-outbound-egress.md), [ADR-0029](0029-request-pinned-policy-reload.md) and [ADR-0031](0031-o2-router-sdk.md).

## Context

A plugin compiled in another Go module could not use two gateway features, because their types live under `internal/`:

- **Egress.** `plugin.Deps.Egress` and `gateway.WithEgress` use `internal/egress.Options`. Another module can neither name that type nor build a client from it, so a plugin author falls back to a bare `http.Client` without the SSRF, redirect, proxy and CA policy.
- **Live policy.** `ReloadPolicy` matched compilers by the built-in `o2router.` name prefix and knew the reloadable fields of the built-in sections only. Any change to an external section was refused as restart-only, and only `internal/livepolicy` could read the pinned snapshot.

## Decision

All new API is in `plugin`, which stays off Bifrost transports and framework.

### Egress

- `plugin.EgressOptions` is an alias of `internal/egress.Options`. `gateway.WithEgress`, `gateway.LoadedConfig` and the root `o2router.WithEgress` use it. `gateway.EgressConfig` names the YAML section for typed `FileConfig` values.
- `Deps.NewHTTPClient` builds a client from `Deps.Egress`. `Deps` is passed by value, so a factory adjusts `Timeout` or `AllowPrivate` on its own copy and keeps the rest of the process policy.
- `plugin.ErrEgressBlocked` and `plugin.ErrRedirectRefused` let a plugin tell a policy refusal from an outage.
- `WithEgress` replaces the policy from the `egress` section and `TLS_CA_FILE`. To extend it, start from `gateway.LoadFileConfig`.

### Live policy

- `plugin.PolicyCompiler` is an optional interface on the plugin, so it works the same through a `Factory` and `WithPlugin`. It names the config section, lists the top-level fields that may change, and compiles them.
- `ReloadPolicy` compiles external and built-in sections into one snapshot and publishes only when all of them succeed. Startup runs the same path, so an invalid policy stops `New`.
- `plugin.PolicyFrom` returns the policy pinned to the request. It takes the plugin itself rather than a section name, so a typo cannot silently select the startup policy.

## Invariants

- A field is restart-only unless the plugin lists it. An unlisted change rejects the whole revision.
- `CompilePolicy` receives the section as `Factory.New` does, with `env.*` references unresolved, and decodes it with `Deps.DecodeSection`. Each reference is expanded once.
- The status hash is computed from the listed fields before the compiler runs, so a compiler that edits its input cannot hide a change. A listed field must never hold a credential, because the hash is visible to admins.
- Snapshot keys of external sections have their own prefix. A section named `edge` cannot replace the public listener's address policy.
- Two plugins cannot claim one section, and a nil policy is an error.
- `PolicyFrom` panics when the compiled type differs from the requested type, as `atomic.Value` does for an inconsistent type. Falling back would keep enforcing the startup policy after a reload that reported success.
- `mcpguard` keeps its own address and host lists for tenant-supplied URLs. `WithEgress` cannot widen them.
- Egress options guide trusted compiled-in code. They are not a sandbox: a plugin can still open its own sockets.

## Options considered

- **Move `internal/egress` and `internal/livepolicy` to public packages.** Rejected. It would commit us to the policy compiler, resolver, CA and snapshot internals as API. The aliases expose only what a plugin uses.
- **Copy the options into a new public struct.** Rejected. Two structs can drift, and a field missed in the conversion would silently weaken the policy.
- **Declare reloadable fields on `Factory`.** Rejected. A plugin added through `WithPlugin` has no factory.
- **Let a plugin split its own section with a callback.** Rejected. Forgetting to return a removed field would hide a change. A list of names fails closed.
- **Give each plugin its own `atomic.Pointer` and a reload callback.** Rejected in ADR-0029: one request could mix revisions.
- **Move the built-in plugins to the new interface.** Deferred. Their snapshot keys feed the published hash, and `routing` reloads a nested field that a list of top-level names cannot express.

## Libraries evaluated

- **Go standard library `net/http`, `sync/atomic` and `context`** (adopted). The existing client, publisher and request pin already use them. This change adds no dependency.
- **`code.dny.dev/ssrf` and `doyensec/safeurl`** (rejected). ADR-0008 records why the shared client does not use them. Offering one to plugins would add a second SSRF policy.
- **`knadh/koanf` (MIT), `spf13/viper` (MIT) and `fsnotify` (BSD-3-Clause)** (rejected). They watch and merge configuration sources. They do not compile several sections atomically or pin a revision to a request.
- **`hashicorp/go-plugin`** (MPL-2.0, rejected). It runs plugins in another process, which [ADR-0002](0002-compile-time-plugins-no-so.md) already excludes.

## Consequences

The change is backwards compatible. A gateway without a policy provider behaves as before, and built-in sections keep their keys and hashes.

`PolicyFrom` returns the startup policy on a context without a pin. `PreRequestHook`, the LLM hooks and `HTTPTransportStreamChunkHook` carry it. Bifrost runs the other transport hooks on a separate context whose pooled parent it deliberately hides:

- In `HTTPTransportPreAuthHook` and `HTTPTransportPreHook`, a plugin passes `ctx.Root().GetParentCtxWithUserValues()`, as `routing` does, and must not keep that context.
- For `HTTPTransportResponseHeadersHook` and `HTTPTransportPostHook`, it saves the policy earlier with `ctx.SetValue`. Reading the parent there is unsafe, because a streaming post hook runs after the parent is recycled. `PolicyFrom` therefore never reads the parent on its own.

A `StatusRegistry` callback has no request, so it should report counters and restart-only settings. `modules.policy.hash` identifies the active revision.
