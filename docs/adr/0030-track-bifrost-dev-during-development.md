# ADR-0030: Track Bifrost dev during development

- **Status:** Accepted
- **Date:** 2026-12-09

## Context

Inland embeds unforked Bifrost ([ADR-0001](0001-embed-unforked-bifrost.md)). Bifrost's `dev` branch is moving its in-memory state into one live store (`framework/livestore`): every write now makes memory follow the database, and reload methods take `...livestore.RefreshOption`, the retries a caller needs. That is the seam Inland's cluster sync ([ADR-0013](0013-pluggable-cluster-sync-and-horizontal-scaling.md)) needs. The tagged releases do not have it yet, so building on a release kept Inland on workarounds (`BifrostContextKeySkipDBUpdate`, raw provider config replay, in-memory Virtual MCP attach and detach, a hand-rolled provider removal) that the next release would break.

Inland is still in development. Building against `dev` surfaces upstream changes while they are cheap to adapt to, instead of in one large jump at the next release.

## Options considered

1. **Stay on tagged releases.** Stable and reproducible, but every release lands as a large migration, and the cluster workarounds stay until the live store ships.
2. **Track `dev` with pinned pseudo-versions.** Every Bifrost module and the UI pin sit on one exact `dev` commit, so builds stay reproducible and the Go checksum database still verifies each module. Bumps are manual and reviewed.
3. **Fork Bifrost.** Rejected by ADR-0001.

## Decision

Track Bifrost `dev` (option 2) until development is finished.

- Every `github.com/maximhq/bifrost/*` module in `go.mod` requires the same `dev` commit as a pseudo-version. [`dashboard/web/upstream.json`](../../dashboard/web/upstream.json) pins the UI to that commit, and `build.mjs` fetches it by commit, so the UI and the API it calls always match. `internal/archtest` fails when the UI version differs from `go.mod`, when the UI commit is not the commit of that version, or when any Bifrost module sits on another commit.
- `task bifrost:dev` moves everything to the latest `dev` commit in one step: it resolves each module at that commit (retrying while the module proxy indexes it), runs `go mod tidy`, and rewrites `upstream.json`. Then run `task test`, `task lint`, `task dashboard:web` and `task act`, and fix what broke in the same pull request.
- Dependabot ignores `github.com/maximhq/bifrost/*`. Bumps are manual.
- The Bifrost invariants in `AGENTS.md` still hold: unforked OSS, no enterprise flags, plugin placement and order, `SyncLoadedPlugin`, and native identity.
- Cluster sync moves onto the live store: peers apply changes through Bifrost's own reload and remove methods and replicate its shared live-store tables. [ADR-0013](0013-pluggable-cluster-sync-and-horizontal-scaling.md) and [`gateway/cluster_apply.go`](../../gateway/cluster_apply.go) own the details.

## Exit criterion

Return to a tagged release when development is finished and a Bifrost transports release contains the live store and the commit Inland last tracked. Then pin every module to that release's tags, point `upstream.json` at the release commit, re-enable Dependabot for Bifrost if still wanted, and supersede this ADR.

## Consequences

- A `dev` commit can carry unreleased bugs. The full race suite and the two-node cluster tests are the acceptance check for every bump.
- `dev` changes behavior without a changelog. A bump pull request lists the upstream changes it had to adapt to.
- Pseudo-versions are immutable, so a pinned build stays reproducible even after `dev` moves on.
