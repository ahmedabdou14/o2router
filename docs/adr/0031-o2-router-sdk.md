# ADR-0031 · O2 Router and the Go SDK

Accepted. This amends the root and package naming decisions in [ADR-0006](0006-single-go-module-pluginsdk-and-repo-layout.md) and [ADR-0014](0014-clean-layout-naming-profiles-and-taskfiles.md).

## Decision

Use `github.com/ahmedabdou14/o2router` as the module and the public entry point. The root assembles the same factories as the command. The smaller [plugin contract](../../plugin) deliberately has no dependency on the gateway or other plugins. This avoids import cycles and keeps transports out of standalone plugin builds. The [architecture tests](../../internal/archtest) enforce these boundaries.

Use the standard `flag` and `os` packages and the existing strict YAML decoder. Both constructors share validation, factory wiring and cleanup. Only the CLI parses command-line arguments. [caarlos0/env](https://github.com/caarlos0/env) supports typed environment fields without extra dependencies. It would add a second set of tags for the same settings. [Koanf](https://github.com/knadh/koanf) supports layered data sources, but we already need our decoder for strict fields, durations and whole-value secret references. Keep a single conversion from a plugin's typed configuration to its wire fields.

Register literal public routes on the pinned Bifrost router with its inference middleware. Additions must use an unclaimed method and path. [Overrides](../../gateway/routes.go) require an exact registered entry in Bifrost's `handlers.PathToTypeMapping`, using GET for model listing and POST for the other native HTTP inference routes. Replacing an upgrade or dedicated authentication handler would discard checks the inference middleware cannot reproduce. Keep the listener split and refuse reserved endpoints. A handler that invokes a model still needs the governed Bifrost client.

## Migration

This rename breaks compatibility. Back up the gateway data directory, persistent volumes, databases and configuration before changing the deployment. Keep the encryption keys available for restore. Drain and stop the old writers before taking the final snapshot or reusing their storage. Do not mix the two builds in one cluster.

### Configuration and clients

- Import `github.com/ahmedabdou14/o2router` for the gateway and use `/plugin` in place of `/pluginsdk` for factory contracts. Follow the [separate module setup](../../site/src/content/docs/docs/guides/configure-with-go.mdx#set-up-a-separate-go-module) to carry over the MCP replacement.
- Rename the binaries and image references to `o2router` and `o2router-ui`. Rename `inland.yaml` to `o2router.yaml` and `inland-ui.yaml` to `o2router-ui.yaml`, including mounted ConfigMap keys. Change `-inland-config` to `-o2router-config`. Without an explicit configuration path, the [gateway and SDK](../../gateway/main_entry.go) reject `INLAND_CONFIG` and refuse to start if the application directory has only the old YAML file. The [dashboard](../../cmd/o2router-ui/main.go) rejects `INLAND_UI_CONFIG` unless `-config` or `O2ROUTER_UI_CONFIG` supplies a path. It does not search for a default file.
- Update `INLAND_CONFIG`, `INLAND_UI_CONFIG`, `INLAND_ADMIN_LISTEN`, `INLAND_SETUP_TOKEN` and other `INLAND_` settings to `O2ROUTER_` names, including their `env.*` references. Remove `BIFROST_SETUP_TOKEN` entirely. Even an empty value fails bootstrap. Keep `config.json` and the `APP_` settings.
- Update metrics, dashboards and runbooks. Use `/api/o2router/` for private management routes formerly under `/api/inland/`. Sign in again after the cutover.
- Change private [usage labels](../../gateway/usage_labels.go) from `X-Inland-Session-Id` and `X-Inland-Tags` to `X-O2Router-Session-Id` and `X-O2Router-Tags`. Remove `x-bf-eh-X-Inland-Session-Id` and `x-bf-eh-X-Inland-Tags` from clients and proxies. Both retired names and their extra-header forms return `400` even when usage is disabled. Send new labels as ordinary headers with usage enabled.
- For [dashboard WebSocket tickets](../../dashboard/auth/wsticket.go), change the Valkey ACL key pattern from `~inland:ui:ws-ticket:*` to `~o2router:ui:ws-ticket:*`. Existing sessions and tickets must be renewed.
- Point [portable compaction](../../site/src/content/docs/docs/plugins/compaction.mdx) clients at `/v1/o2router/compact`. Replace the model history with the returned messages. Native Responses compaction stays at `/v1/responses/compact`.

Keep the existing `sk-inl-` API keys, database names, shared limits key prefixes and cluster key derivation labels. Changing those values would invalidate keys or disconnect a replica from existing state.

With multiple JWT issuers, assign non-overlapping `user_id_prefix` values before starting. Migrate per-user grants and accounting keys, invalidate any shared caches and reconnect user-bound tools. A single issuer can keep its identifiers. For Postgres-backed keys, review the [outage limit](0010-apikeys-hashed-store-and-grant-bridge.md) before rollout.

### Storage and cutover

- **Compose.** The [project and volume](../../compose.yaml) moved from `inland` and `inland_data` to `o2router` and `o2router_data`. With default project names this creates an empty `o2router_o2router_data` instead of opening `inland_inland_data`. Check the old mount at `/app/data`. In a Compose override set `volumes.o2router_data.external: true` and `volumes.o2router_data.name` to the actual [existing volume](https://docs.docker.com/reference/compose-file/volumes/#external), or restore the backup into the new volume.
- **Helm.** Move to [charts/o2router](../../charts/o2router) and rename `gateway.inlandYaml` and `dashboard.inlandUiYaml` to `gateway.o2routerYaml` and `dashboard.o2routerUiYaml`. Compare `helm template` with the installed manifests. Kubernetes [Deployment selectors are immutable](https://kubernetes.io/docs/concepts/workloads/controllers/deployment/#label-selector-updates). For an in-place upgrade, keep the release name, resource names and selectors. With the old chart defaults, `nameOverride: inland` preserves the name label and generated claim name. Otherwise use a separate release. For a single replica with persistent storage, retain the original chart-managed claim or set `gateway.persistence.enabled: true` and `gateway.persistence.existingClaim` to a retained or restored claim. Protect the claim before removing its owning release.

Before switching traffic, check the mounted data, existing providers, virtual keys, policy status and pending usage records against the backup. Run a test request with an existing key. Keep the backup and old manifests until verification succeeds.
