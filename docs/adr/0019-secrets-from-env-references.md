# ADR-0019: Secrets Come from env References, Not Native Vault Backends

Status: Accepted
Date: 2026-11-26
Supersedes: [ADR-0016](0016-native-kms-and-secrets-vault.md)

## Context

[ADR-0016](0016-native-kms-and-secrets-vault.md) added a `vault/` package that read secrets from HashiCorp Vault, OpenBao, AWS Secrets Manager, GCP Secret Manager and Azure Key Vault, and set Bifrost's `schemas.VaultResolveHook` so `config.json` and config store rows resolved through it. That was about 4,200 lines of security-critical code: five credential chains, a separate egress client for cloud metadata addresses, token login and renewal, a cache, and error redaction for SDKs that echo response bodies. Every backend is another set of auth flows and SDK upgrades that Inland owns.

The tools that already fetch secrets from these stores and hand them to a pod are maintained by the people who build the stores, and operators run them for other workloads anyway. The Helm chart already accepts `envFrom` on the gateway and the dashboard.

## Options Considered

1. **Keep the native backends.**
   - Pros: a rotated secret is seen within `cache_ttl`, and a key added in the dashboard can point at a new secret without a redeploy.
   - Cons: Inland owns the security of five credential chains, a process-wide Bifrost hook and about 7 MB of dashboard binary.
2. **Keep only Vault and OpenBao.**
   - Pros: about half the code.
   - Cons: keeps the hardest part (login, renewal, namespaces), and cloud users still need an external tool.
3. **Remove the backends. Secrets reach Inland as environment variables named by `env.*` references, fed by external tools.**
   - Pros: no secret store code in Inland, one reference syntax, smaller binaries.
   - Cons: the losses listed under Consequences.
4. **Add `file.*` references to read secrets that the CSI driver or an agent writes to disk.**
   - Pros: rotation without a restart, if each value is read on use.
   - Cons: new code to design and secure. It can come later and is not built here.

Libraries evaluated. These are the tools operators run next to Inland, not Go dependencies:

| Tool | License | How secrets reach Inland | Notes |
|---|---|---|---|
| External Secrets Operator | Apache-2.0 | Syncs a store secret into a Kubernetes Secret, loaded with the chart's `envFrom` | Covers Vault, OpenBao, AWS, GCP, Azure and more. Refreshes the Secret on `refreshInterval`. |
| Secrets Store CSI driver | Apache-2.0 | Mounts secrets as files; `secretObjects` syncs them into a Kubernetes Secret for `envFrom` | Providers for AWS, Azure, GCP and Vault. The synced Secret exists only while a pod mounts the volume. |
| OpenBao Agent | MPL-2.0 | Process supervisor mode (`env_template` with `exec`) starts Inland with secrets in its environment | Needs a custom image with the agent as entrypoint. Recommended where the license matters. |
| Vault Agent | Business Source License 1.1 since Vault 1.15 | Same as OpenBao Agent | Check the license terms before you ship it. |

Stakater Reloader (Apache-2.0) can roll the pods when a synced Secret changes.

## Decision

Option 3.

1. **Removed.** `vault/`, `gateway.WithVault`, `pluginsdk.Deps.Vault`, `cfgutil.VaultLookup`, `dashboard.Options.Vault`, the `vault:` section in `inland.yaml` and `inland-ui.yaml`, and the `modules.vault` and `ui_modules.vault` status entries. `egress.Options.OnlyAllowCIDRs` had no other user and is removed too.
2. **Bifrost seam.** Inland never writes `schemas.VaultResolveHook`, `VaultStoreHook`, `VaultRemoveHook` or `VaultPrefixHook`. They stay nil, as in stock Bifrost OSS.
3. **One-pass load.** Both binaries decode their file once with `env.*` resolved, then resolve the egress policy from it. Plugin sections are still kept as written and resolved once by `Deps.DecodeSection`, so a secret whose value starts with `env.` or `vault.` is never expanded again.
4. **Stale references fail loudly.** A whole value starting with `vault.` in `inland.yaml`, `inland-ui.yaml` or a plugin section stops startup. The error names the reference, never a value, and says to use an `env.*` reference. A `vault:` section is an unknown key and fails strict decoding.
5. **Kept from ADR-0016.** `Deps.DecodeSection` with resolve-once, and the AWS IPv6 metadata hard-blocks (`fd00:ec2::254`, `fd00:ec2::23`) in `internal/egress`.

### Bifrost `config.json` and the config store

Inland does not parse `config.json`; Bifrost does. With `VaultResolveHook` nil, Bifrost core (`schemas.SecretVar`, checked in core v1.15.2 and v1.16.0) still marks a `vault.*` value as a vault reference, but `LookupVault` reports it as not found, so the value becomes an empty string. This holds for `config.json`, config store rows and keys saved through the admin API. The literal reference is never sent upstream. Key selection skips a provider key with an empty value unless the provider can run without one (for example Bedrock, Vertex or Azure with their own key config), so a provider whose only keys are `vault.*` references fails requests with "no valid keys found". Bifrost logs nothing at load, and the dashboard shows the key as redacted.

Inland adds no guard. Bifrost has no load-time seam for this short of setting `VaultResolveHook`, which this decision keeps nil, or walking its config after `Bootstrap`, which would still miss keys written later through the admin API. Operators use `env.*` references in `config.json` as well.

## Consequences

- **Rotation needs a restart.** External Secrets Operator and the CSI driver refresh the Kubernetes Secret, but environment variables are read when the process starts. Roll the pods, or let Reloader do it.
- **No new secrets from the dashboard.** A key added in the dashboard can only use an `env.*` reference that is already in the pod's environment. A new secret needs a redeploy.
- **Not backwards compatible for configuration.** A `vault:` section or a `vault.*` value in `inland.yaml`, `inland-ui.yaml` or a plugin section stops startup. A `vault.*` value in `config.json` resolves to empty, as described above.
- **Not backwards compatible for Go callers.** `gateway.LoadFileConfig` and `dashboard.LoadFileConfig` take only the path and `TLS_CA_FILE`; `LoadedConfig` has no `Vault`; `ParseConfigBytes` in both packages takes only the bytes; `cfgutil.Decode`, `DecodeYAML` and `ResolveSecretRefs` take no lookup.
- **Status.** `/api/inland/status` no longer has `modules.vault` or `ui_modules.vault`.
- **Dependencies.** `azsecrets`, `keyvault/internal` and `service/secretsmanager` leave `go.mod`. The other cloud SDK modules stay as indirect Bifrost dependencies. At the time of this change the dashboard binary went from 22.5 MB to 15.6 MB and the gateway from 226.8 MB to 225.2 MB.
