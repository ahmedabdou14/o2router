# ADR-0016: Native KMS and Secrets Vault Backends

Status: Superseded by [ADR-0019](0019-secrets-from-env-references.md)
Date: 2026-11-26

## Context

Configuration accepts whole-value `vault.path` references, but nothing resolved them. In the gateway they went to Bifrost's `schemas.LookupVault`, which is a no-op in Bifrost OSS because only enterprise startup sets `schemas.VaultResolveHook`. The dashboard refused `vault.*` outright. Operators kept provider keys, OIDC client secrets, cookie secrets and DSNs in environment variables, Kubernetes CSI mounts or a vault agent sidecar.

Bifrost reads `schemas.VaultResolveHook` wherever it parses a `SecretVar`: `config.json`, provider keys, MCP headers and config store rows. Setting that hook is a public seam and does not touch `BifrostContextKeyIsEnterprise`.

## Options Considered

1. **Keep the sidecar story.** No code, but every deployment needs another moving part and Bifrost's own `vault.*` references stay dead.
2. **Hook only the gateway.** Leaves `inland-ui.yaml` secrets (cookie secret, OIDC client secret, setup token) outside the vault.
3. **A shared `vault/` package used by both binaries, with a two-pass config load.** One resolver, one reference syntax, one set of security rules.

Libraries evaluated:

| Backend | Choice | Why |
|---|---|---|
| AWS Secrets Manager | `aws-sdk-go-v2/service/secretsmanager` (Apache-2.0) | Official. `config.WithHTTPClient` takes the egress credential client and `secretsmanager.Options.HTTPClient` the egress API client, so proxy, CA and SSRF rules apply. |
| Azure Key Vault | `azsecrets` + `azidentity` (MIT) | Official. `ClientOptions.Transport` takes the egress credential client for `azidentity` and the egress API client for `azsecrets`. |
| GCP Secret Manager | `cloud.google.com/go/auth/credentials` and `cloud.google.com/go/compute/metadata` (Apache-2.0) plus one REST call | The generated `secretmanager` client and `auth/httptransport` link gRPC and protobuf, which grew the dashboard binary from 15.6 MB to about 48 MB. The official auth library still parses credential files and caches and refreshes tokens; the code Inland owns is one `GET .../versions/<v>:access` with a CRC32C check, the ADC search order, and a metadata token provider. `credentials.DetectDefault` is not used: on Google Cloud, or whenever `GCE_METADATA_HOST` is set, it calls the metadata server through the library's own unrestricted client, which follows redirects and dials any host. |
| HashiCorp Vault and OpenBao | Own client over `internal/egress` | `hashicorp/vault/api` and `openbao/api` are MPL-2.0, outside the MIT, Apache-2.0 and BSD set, and build their own transport. The surface needed (KV v1 and v2 reads, `X-Vault-Namespace`, token, AppRole and Kubernetes login, `renew-self`) is under 300 lines. |
| Cache stampede | `golang.org/x/sync/singleflight` (BSD-3-Clause) | Already in `go.mod`. |
| TTL cache | Own map bounded to 1024 entries and 16 MiB | `hashicorp/golang-lru` is MPL-2.0; a TTL map with soonest-expiry eviction is about 60 lines. |

All three SDKs were already in the module graph through Bifrost. The pinned versions (`secretsmanager v1.42.4`, `azsecrets v1.4.0`) upgrade no existing dependency. Every package in the new graph is pure Go, so `cmd/inland-ui` still builds with `CGO_ENABLED=0`; the binary grows by about 7 MB.

## Decision

Option 3.

1. **`vault/` package.** Imports no Bifrost module, `gateway`, `dashboard`, `edge`, `cluster`, `pluginsdk` or plugin. `internal/archtest` enforces this on the transitive graph.
2. **Configuration.** A `vault:` section in `inland.yaml` and `inland-ui.yaml` with `enabled` (default off), `providers` (named backends of type `vault`, `openbao`, `aws`, `gcp` or `azure`), `default_provider`, `cache_ttl` (default `5m`, `0s` turns caching off) and `timeout` (default `5s` per fetch, login included). Each provider accepts only the fields of its type. Addresses and endpoints must be `https://`, loopback included, unless `allow_insecure_http: true` (`vault`, `openbao`, `aws`, `gcp`); Azure is always `https://` because its SDK never sends credentials over plain http. `namespace` refuses control characters and GCP `project` must be one path segment. `Status()` and errors keep the configured type name, `openbao` included.
3. **Reference syntax.** `vault.<path>` or `vault.<provider>/<path>`, each with an optional `#<key>`. If the first path segment names a configured provider, the rest is the path in that provider. Otherwise the whole string is a path in `default_provider`, which is implied when there is one provider and required otherwise. References over 1024 bytes, empty paths, empty, `.` or `..` segments, and control characters are refused. `#key` selects one key of a KV secret or of a JSON object secret; a KV secret without `#key` must have exactly one key.
4. **Two-pass load.** `vault.Bootstrap` decodes only `egress` and `vault`, with `env.*` references, resolves the egress policy and builds the resolver. A `vault.*` reference inside those two sections is an error, since it would need the vault it configures. The second pass decodes the rest of the file with `cfgutil.Decode(raw, &cfg, resolver.Lookup)`, except `plugins:`, which `cfgutil.DecodeLiteral` keeps as written. Each plugin factory resolves its own section once with `pluginsdk.Deps.DecodeSection`, whose `Deps.Vault` is the resolver. Every value is therefore resolved exactly once: a secret whose plaintext starts with `env.` or `vault.` is never expanded again, so it cannot fail startup or appear in an error.
5. **Bifrost seam.** Bifrost reads `schemas.VaultResolveHook` without a lock, so Inland writes it once, through `sync.Once`, when the first gateway built `WithVault` bootstraps, and never again. The installed function is a dispatcher. Gateways register with it just before Bifrost loads `config.json` and leave it on `Close`; it sends each lookup to the newest open gateway, or to the hook set before Inland's when none is open, and with neither it fails, which `schemas.LookupVault` reports as not found. `VaultStoreHook`, `VaultRemoveHook` and `VaultPrefixHook` stay unset, so the vault is read only. Bifrost drops resolution errors, so the resolver logs each failure itself.
6. **Security invariants.**
   - Fail closed: an unknown provider, missing secret or key, empty value, backend error or timeout is an error, never an empty string. Errors are not cached.
   - Resolved secrets live only in memory and are dropped on `Close`, along with the Vault token and AppRole `secret_id`. The resolver keeps only provider names and types once its backends are built. Nothing is written to disk.
   - Errors, logs and `Status()` never carry secret values, tokens, AppRole `secret_id` or credentials. HashiCorp errors carry the HTTP status only; AWS, Azure and GCP SDK and credential errors are reduced to sentinel kinds, HTTP status codes and validated error codes, because the cloud SDKs and metadata libraries can include raw response bodies in their error text. The GCP auth library's debug logger is discarded.
   - Every call goes through `internal/egress`, on one of two clients per backend. The API client reads secrets from the configured `address`, `endpoint` or `vault_url` and never reaches a link-local or metadata address (including AWS IPv6 `fd00:ec2::254` and `fd00:ec2::23`). The credential client is wired only into the cloud SDK's credential chain and also allows that cloud's instance metadata and workload identity addresses (for example `169.254.169.254/32`). An endpoint pointed at a metadata address, or a name that rebinds to it, is refused at dial time.
   - GCP follows the Application Default Credentials order itself: `credentials_file`, `GOOGLE_APPLICATION_CREDENTIALS`, the gcloud well-known file, then the metadata server. Credential files must be one of the accepted types, and `external_account` certificate sources (whose mTLS path in the auth SDK drops the caller's HTTP client) are rejected. The metadata server is reached through `metadata.NewClient` on a third egress client that allows only the hosts `169.254.169.254` and `metadata.google.internal`, only `169.254.169.254/32` (`OnlyAllowCIDRs: true`), no proxy and no redirects, so `GCE_METADATA_HOST` cannot point token requests anywhere else. Nothing probes the metadata server at startup; a provider off Google Cloud with no credential file fails on its first resolve.
   - Login tokens are renewed with `renew-self` once two thirds of the lease has passed, and replaced by a fresh login when renewal fails, when the renewed lease is under half of the login lease (near its max TTL), or when a read answers 403. Logins and renewals run in one `singleflight` call outside the backend mutex, so they never hold it across network I/O.
7. **Status.** `modules.vault` on the gateway and `ui_modules.vault` on the dashboard report `enabled`, provider names and types, `cache_entries`, `resolves_total`, `cache_hits_total` and `errors_total`.

## Consequences

- Stock mode is unchanged: with no `vault:` section nothing is built and `vault.*` references fail as before.
- Not backwards compatible for Go callers. `gateway.LoadFileConfig` and `dashboard.LoadFileConfig` take a context, `TLS_CA_FILE` and a logger and return a `LoadedConfig`; `ParseConfigBytes` in both packages takes a `*vault.Resolver` (nil refuses `vault.*`); `cfgutil.VaultLookup` returns an error instead of a bool so startup errors say why a reference failed. `FileConfig.Plugins` now holds sections as written, and the package-level `pluginsdk.DecodeSection` is replaced by `Deps.DecodeSection`, so a factory that still calls the old function fails to compile instead of silently losing `vault.*` resolution. With `Deps.Vault` unset, `Deps.DecodeSection` resolves through a bootstrapped gateway's vault.
- Not backwards compatible for configuration: a plain `http://` vault, OpenBao, AWS or GCP address on a loopback host now needs `allow_insecure_http: true`.
- `inland-ui.yaml` now accepts `vault.*` references when its `vault:` section is enabled.
- A rotated secret is seen the next time a reference is resolved, at most `cache_ttl` late. `inland.yaml`, `inland-ui.yaml` and Bifrost's `config.json` are resolved at startup, and Bifrost resolves config store rows when it reads them, so rotating those values needs a restart or a config reload.
