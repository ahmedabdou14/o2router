# Architecture Decision Records

These records document the architectural decisions behind O2 Router.

Records written before the public rename refer to the project by its earlier name ("Inland") and earlier pinned Bifrost versions. Live operator-visible identifiers (`sk-inl-` API keys, `inlk_` key IDs, `inland_api_keys` Postgres tables, and `inland:` Valkey key prefixes) remain stable by design so existing deployments do not break; see [ADR-0031](0031-o2-router-sdk.md) for the rename and migration rules.
