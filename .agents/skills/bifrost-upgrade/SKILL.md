---
name: bifrost-upgrade
description: Review Bifrost OSS releases and upgrade the paired Go modules and dashboard in O2 Router. Use for upstream release tracking, compatibility checks and removal of local work that upstream now covers.
---

Read [the pin decision](../../../docs/adr/0030-track-bifrost-dev-during-development.md) and [the current pin](../../../dashboard/web/upstream.json). Fetch current main and compare it with the working branch. Reuse the matching GitHub issue or pull request. Stop without edits if the release is already covered.

1. Enumerate stable `transports/v*` releases from maximhq/bifrost. GitHub's latest release can be an enterprise base tag. Check each intervening release and the commits behind its module tags.
2. Verify ancestry in both directions. A higher tag can lack the current live store. Choose the earliest reviewed commit containing the old pin and new release, or report the conflict. Record the exact comparison, including direct commits and backports. Read the changes and tests for every pull request. Group them by the behavior they change and identify which local work to remove, retain with evidence, or migrate.
3. In a clean checkout run `BIFROST_COMMIT=<full-sha> task bifrost:dev`. Check the paired UI and Go diff, including replacements. Keep checksum verification on. If resolution fails, compare the files with the starting tree before retrying. Never publish a partial pin.
4. Build the [SDK example](../../../README.md#go-sdk-and-custom-images) in a [separate module](../../../site/src/content/docs/docs/guides/configure-with-go.mdx#set-up-a-separate-go-module) with `GOWORK=off`. Go ignores a dependency's replacements. Before removing the MCP replacement, verify request capabilities and isolation of inherited HTTP headers.
5. Check new routes against both listeners and the public API inventory. Exercise the affected SDK requests, hook order, fallback settlement, cluster reloads and UI overlay. Review upstream licenses and bundled notices. Run the [required checks](../../../AGENTS.md#checks-before-a-pr-or-merge) before opening the pull request. A focused rerun cannot clear a race reported by the full suite.
6. Push each branch with work normally, without force. Reuse or open its pull request into `main` and link the issue. Record the release, comparison, removed code, compatibility changes and checks. For failed or blocked checks, open or update a draft with reproducible evidence. Keep it unmerged until all required checks pass. Omit tool attribution.
