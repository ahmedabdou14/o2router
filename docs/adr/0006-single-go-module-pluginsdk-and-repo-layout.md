# ADR-0006: Single Go Module, pluginsdk, and Repository Layout

Status: Accepted
Date: 2026-11-25

## Context

Every plugin imported the root `inland` package for `Factory`, `Deps`, `DecodeSection`, `Duration`, and `Drainer`. The root package embeds Bifrost transports, so each plugin transitively pulled in the whole HTTP server, Bifrost framework, and `go-sqlite3`, even `plugins/scrub` which needs none of it. `bff` imported `bifrost/framework/configstore` for one audit type, with the same effect.

Boundaries were enforced by a hand-written `depguard` matrix in `.golangci.yml`. It only checked direct imports, skipped tests, and had already drifted: it did not list `cachesalt` or `mcpguard`. Two plugin test files imported a sibling plugin.

`ui/build.mjs` found the Bifrost UI version by parsing `go.mod` with a regex and kept pinned commit SHAs in the script itself.

## Options Considered

1. **One Go module per plugin, joined with `go.work`.**
   - Pros: hard module boundaries.
   - Cons: version skew between modules, `replace` directives, and a release process per module for code that always ships together. `go.work` is ignored by `go install` and by downstream builds.
2. **Keep one module and keep tuning `depguard`.**
   - Pros: no code moves.
   - Cons: direct imports only, and every new plugin needs a new rule set.
3. **Keep one root `go.mod`, extract a leaf SDK package, and check the transitive import graph in a test.**
   - Pros: one version, one `go.sum`, and a guard that covers new packages automatically.
   - Cons: the guard is a Go test rather than a linter, so it runs with `task test`.

## Decision

We take option 3.

1. **Single root module.** `github.com/ahmedabdou14/inland` stays one `go.mod` with no `go.work`.
2. **`pluginsdk/`** holds the plugin contract: `Factory`, `Deps`, `Drainer`, `StatusRegistry`, `Duration`, and `DecodeSection`. It imports only `bifrost/core/schemas`, `otel/metric`, `internal/cfgutil`, and the standard library. Plugins import `pluginsdk`, never root `inland`. Root `inland` remains the gateway embedding API (`New`, `WithPlugin`, `Main`, `Gateway`, `FileConfig`, `ParseConfigBytes`) and uses `pluginsdk` types directly, with no aliases.
3. **`internal/cfgutil/`** holds strict YAML/JSON decoding, whole-value `env.*` and `vault.*` resolution, and duration parsing. It has no Bifrost or `fasthttp` imports; callers pass the vault lookup (`schemas.LookupVault`) in.
4. **`internal/version/`** holds the build version. Builds stamp it with `-X github.com/ahmedabdou14/inland/internal/version.Version=...`.
5. **`bff` is independent of Bifrost.** It defines its own `AuditChange` and takes an `AuditExtractor` callback. Root `inland` supplies the adapter that reads `configstore.AuditChangesUserValueKey`.
6. **`internal/archtest/`** runs `go list -json` with `CGO_ENABLED=1` and fails when:
   - any package under `plugins/<name>/` (discovered, not listed) depends transitively on root `inland`, Bifrost transports, another plugin, `front`, `bff`, `branding`, or `uiserver`, or when a plugin test depends on another plugin;
   - `pluginsdk` depends on Bifrost transports, framework, or `go-sqlite3`;
   - `front`, `bff`, `branding`, `internal/cfgutil`, `internal/version`, or `internal/oidcutil` depend on any Bifrost module or `go-sqlite3`;
   - anything under `examples/` imports `internal/...`;
   - `ui/upstream.json` disagrees with the Bifrost transports version in `go.mod`.

   The `depguard` matrix is removed. Tests that combine plugins live in `inlandtest/conformance/`.
7. **Plugin order is pinned by a table test.** `cmd/inland` builds its factory list in `factories()` and a test asserts every built-in plugin's name, placement, and order.
8. **`ui/upstream.json`** records the Bifrost repository, module, version, and commit SHA that `ui/build.mjs` checks out and verifies ([ADR-0030](0030-track-bifrost-dev-during-development.md) dropped the tag).
9. **Brand marks** have one source, `branding/assets/*.svg`. No other copy of a default mark is committed.
10. **Docs split.** `docs/` holds internal engineering records (ADRs, research, feature matrix). Public documentation lives under `site/src/content/docs/`.

## Consequences

- `go list -deps ./plugins/scrub` contains neither Bifrost transports nor `go-sqlite3`, and `go list -deps ./bff` contains no Bifrost package.
- A new plugin directory is covered by `internal/archtest` with no configuration change.
- Bumping Bifrost means updating `go.mod` and `ui/upstream.json` together (`task bifrost:dev`); the archtest fails otherwise.
- Plugin authors outside this repository depend on `pluginsdk` and `schemas.BasePlugin` only, and wire plugins through `inland.WithPlugin` or `inland.Main`.
- This is not backwards compatible for Go callers: `inland.Factory`, `inland.Deps`, `inland.Drainer`, `inland.StatusRegistry`, `inland.Duration`, `inland.DecodeSection`, and `inland.Version` move to `pluginsdk` and `internal/version`.
