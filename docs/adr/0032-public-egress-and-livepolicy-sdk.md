# ADR-0032: Public egress and live policy for external plugins

Status: Accepted
Date: 2026-12-24

Extends [ADR-0008](0008-hardened-outbound-egress.md), [ADR-0029](0029-request-pinned-policy-reload.md) and [ADR-0031](0031-o2-router-sdk.md).

## Context

A plugin compiled in another Go module could not use two gateway features, because their types live under `internal/`:

- **Egress.** `plugin.Deps.Egress` and `gateway.WithEgress` use `internal/egress.Options`. Another module can neither name that type nor build a client from it, so a plugin author falls back to a bare `http.Client` without the SSRF, redirect, proxy and CA policy.
- **Live policy.** `ReloadPolicy` matched compilers by the built-in `o2router.` name prefix and knew the reloadable fields of the built-in sections only. Any change to an external section was refused as restart-only, and only `internal/livepolicy` could read the pinned snapshot.

The pin itself had two gaps. Bifrost hides the values of the pooled HTTP request from transport hooks, and it starts WebSocket turns without them. A plugin there read its startup policy after a reload had succeeded, and so did the built-in `limits` and `pii` on WebSocket turns.

## Decision

All new API is in `plugin`, which stays off Bifrost transports and framework.

### Egress

- `plugin.EgressOptions` is an alias of `internal/egress.Options`. `gateway.WithEgress`, `gateway.LoadedConfig` and the root `o2router.WithEgress` use it. `gateway.EgressConfig` names the YAML section for typed `FileConfig` values.
- `Deps.NewHTTPClient` builds a client from `Deps.Egress`. Each factory receives its own copy, so it adjusts `Timeout` or `AllowPrivate` and keeps the rest of the process policy.
- `plugin.ErrEgressBlocked` and `plugin.ErrRedirectRefused` let a plugin tell a policy refusal from an outage.
- `WithEgress` replaces the policy from the `egress` section and `TLS_CA_FILE`. To extend it, start from `gateway.LoadFileConfig`.

### Live policy

- `plugin.PolicyCompiler` is an optional interface on the plugin, so it works the same through a `Factory` and `WithPlugin`. It names the config section, lists the top-level fields that may change, and compiles them.
- `ReloadPolicy` compiles external and built-in sections into one snapshot and publishes only when all of them succeed. Startup runs the same path, so an invalid policy stops `New`.
- `plugin.PolicyFrom` returns the policy pinned to the request. It takes the plugin itself rather than a section name, so a typo cannot silently select the startup policy.
- With live policy on, the gateway registers `o2router.policy` ahead of every other plugin. It copies the request's pin onto transport hook contexts, and pins the active revision on a context that Bifrost builds without the request's values. Its response hooks do nothing.

## Invariants

- A field is restart-only unless the plugin lists it. An unlisted change rejects the whole revision.
- `enabled` is always restart-only. If it could be listed, a reload that turned the section off would drop its policy while the plugin kept running.
- `CompilePolicy` receives only the listed fields, never `enabled` or a restart-only field. As in `Factory.New`, `env.*` references are unresolved and `Deps.DecodeSection` expands each one once.
- The status hash is computed from the listed fields before the compiler runs, so a compiler that edits its input cannot hide a change. A listed field must never hold a credential, because the hash is visible to admins.
- Snapshot keys of external sections have their own prefix. A section named `edge` cannot replace the public listener's address policy.
- Two plugins cannot claim one section.
- A compiler that panics, or returns nil or a nil pointer, rejects the revision. A nil slice or map is a valid empty policy.
- `PolicyFrom` panics when the compiled type differs from the requested type. Falling back would keep enforcing the startup policy after a reload that reported success. The gateway cannot know the requested type, so the check runs on the first read and not at publication. Bifrost recovers a panic in HTTP, LLM and WebSocket hooks: the request fails, or the rest of a `PostLLMHook` is skipped. It does not recover one in the goroutines of parallel MCP tool calls or of MCP event streams, where the panic ends the process. Plugin authors therefore need to test a reload through the gateway.
- `mcpguard` keeps its own address and host lists for tenant-supplied URLs. `WithEgress` cannot widen them.
- `NewHTTPClient` is for endpoints that the operator or the plugin chooses. For a caller-supplied URL a plugin first clears `AllowPrivate`, `AllowCIDRs` and `ProxyURL`. A proxy resolves the name again, so the address the gateway checked is not necessarily the one dialed.
- Egress options guide trusted compiled-in code. They are not a sandbox: a plugin can still open its own sockets.

## Options considered

- **Move `internal/egress` and `internal/livepolicy` to public packages.** Rejected. It would commit us to the policy compiler, resolver, CA and snapshot internals as API. The aliases expose only what a plugin uses. `go doc` does not list the fields of an aliased internal type, so the comment on `EgressOptions` names them.
- **Copy the options into a new public struct.** Rejected. Two structs can drift, and a field missed in the conversion would silently weaken the policy.
- **Declare reloadable fields on `Factory`.** Rejected. A plugin added through `WithPlugin` has no factory.
- **Tie the compiled and requested types with a generic policy handle.** Rejected for now. It would catch a type mismatch at build time, but adds a second generic type to the contract for a mistake that the first request reveals.
- **Tell plugin authors to read the pooled request themselves in transport hooks.** Rejected after review. It is only safe in the pre hooks, and forgetting it silently selects the startup policy.
- **Keep the upgrade request's revision for a whole WebSocket.** Rejected. A socket can stay open for hours, and a tightened limit has to reach it.
- **Let a plugin split its own section with a callback.** Rejected. Forgetting to return a removed field would hide a change. A list of names fails closed.
- **Give each plugin its own `atomic.Pointer` and a reload callback.** Rejected in ADR-0029: one request could mix revisions.
- **Move the built-in plugins to the new interface.** Deferred. Their snapshot keys feed the published hash, and `routing` reloads a nested field that a list of top-level names cannot express.

## Libraries evaluated

- **Go standard library `net/http`, `sync/atomic` and `context`** (adopted). The existing client, publisher and request pin already use them. This change adds no dependency.
- **`code.dny.dev/ssrf` and `doyensec/safeurl`** (rejected). ADR-0008 records why the shared client does not use them. Offering one to plugins would add a second SSRF policy.
- **`knadh/koanf` (MIT), `spf13/viper` (MIT) and `fsnotify` (BSD-3-Clause)** (rejected). They watch and merge configuration sources. They do not compile several sections atomically or pin a revision to a request.
- **`hashicorp/go-plugin`** (MPL-2.0, rejected). It runs plugins in another process, which [ADR-0002](0002-compile-time-plugins-no-so.md) already excludes.

## Consequences

The change is backwards compatible. A gateway without a policy provider behaves as before, and built-in sections keep their keys and hashes. With live policy on, WebSocket turns now follow reloads for built-in plugins too.

Bifrost builds separate contexts for each WebSocket turn and for the setup steps of Realtime and Live sessions, and carries no pin into them. Each one takes the revision active when it starts, so a reload in the middle of session setup can give two steps different revisions. Every step enforces a complete revision that is at least as new as the one before it. Carrying the pin over would also freeze the policy of an open socket.

`PolicyFrom` returns the startup policy only on a context that belongs to no request, such as background work, or when live policy is off.

A `StatusRegistry` callback has no request, so it should report counters and restart-only settings. `modules.policy.hash` identifies the active revision.
