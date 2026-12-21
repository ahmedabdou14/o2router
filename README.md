# O2 Router

O2 Router is a self-hosted Go AI gateway for teams that want one OpenAI- and Anthropic-compatible API inside their own network. It embeds unforked [Bifrost OSS](https://github.com/maximhq/bifrost) (Apache-2.0) at the commit pinned in [go.mod](go.mod) and [dashboard/web/upstream.json](dashboard/web/upstream.json). Bifrost handles provider adapters, wire protocols, and core governance under its own license. O2 Router does not enable Bifrost Enterprise, and it is not a fork.

O2 Router adds opt-in routing, reversible streaming PII masking, shared limits and budgets, an MCP SSRF relay, metered usage export, a separate air-gap dashboard, and a [Go embedding API](#go-sdk-and-custom-images). Every plugin is off until you enable it. One gateway process starts with no `o2router.yaml` and no external database or cache.

> **Status:** This repository is a development snapshot tracking a pinned Bifrost OSS `dev` commit ([ADR-0030](docs/adr/0030-track-bifrost-dev-during-development.md)). Bifrost publishes versioned Apache-2.0 releases directly; O2 Router publishes this source-available tree pinned to one reviewed upstream commit.

## License and Production Use

**Source-available, not an OSI open-source license.** You may read, modify, and redistribute this code under [LICENSE](LICENSE).

- **Free tier:** One production gateway process in total is free.
- **Paid agreement required:** A second production gateway process, or a second production cluster, requires a paid agreement covering every production cluster, even when cluster mode is off. Declare each production cluster's maximum replica ceiling, including autoscaling.
- **Exempt:** Non-production environments (development, test, staging, CI), dashboard (`o2router-ui`) processes, and passive disaster recovery processes that take no live traffic do not count toward the production limit.
- **Compliance on trust:** There is no license key, no activation check, no software replica limit, and no licensing telemetry. Payment is still required even though the software does not enforce it.
- **Third-party code:** Embedded Bifrost OSS modules and other third-party components remain under their own licenses. See [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

For a paid production agreement or multi-replica evaluation agreement, contact `ahmedabdou1410@gmail.com`. Full legal terms are in [LICENSE](LICENSE).

## Try It

Requires Git, Go 1.27.5, a C compiler (for CGO SQLite), and Python 3.

```bash
git clone https://github.com/ahmedabdou14/o2router.git
cd o2router
./profiles/run.sh minimal
```

The profile runner binds to loopback by default and starts a local mock upstream. Once the banner appears, send a request in another terminal:

```bash
curl http://127.0.0.1:8888/v1/chat/completions \
  --json '{"model":"openai/mock-gpt-4o","messages":[{"role":"user","content":"Hello"}]}'
```

The mock echoes the message with no provider API key needed. If you supply `O2ROUTER_DEMO_VK` or `O2ROUTER_ADMIN_PASSWORD`, the runner keeps those values out of the banner; when unset, it generates per-run credentials automatically. See the [quickstart](site/src/content/docs/docs/quickstart.mdx) for Python, TypeScript, and Anthropic SDK examples.

## What O2 Router Adds

| Capability | Package | What it provides |
|---|---|---|
| Edge hardening & listener split | `edge/`, `gateway/` | Public listener serves inference, MCP, `/livez`, and `/readyz` only; management routes require the opt-in private admin listener ([ADR-0009](docs/adr/0009-decoupled-ui-and-admin-listener.md)) |
| Routing & circuit breakers | `plugins/routing/` | Request `models[]`, `@preset/*`, provider ordering, ZDR provider filtering, first-token cutoffs, canary/shadow, and shared Valkey circuit breakers |
| Reversible PII & secret guard | `plugins/pii/` | Pre-log and pre-cache `mask_restore` or `block` using regex, Betterleaks secret rules, prompt-injection heuristics, and optional external Presidio analyzer |
| Shared limits & budgets | `plugins/limits/` | Atomic Valkey or in-memory RPM, TPM, concurrency, and USD/token budgets settled once across fallbacks, abandoned streams, and drain ([ADR-0003](docs/adr/0003-hook-symmetry-and-settlement.md)) |
| MCP SSRF relay & allowlists | `plugins/mcpguard/` | DNS-pinned loopback relay blocking `stdio`, `openapi`, private, and metadata targets by default, plus per-scope tool allowlists |
| Portable compaction | `plugins/compaction/` | History compaction with governed summary targets and input byte budgets |
| Cache isolation & ZDR guard | `plugins/cachesalt/` | Per-tenant HMAC-SHA256 `cache_salt`, `ExtraParams` guard, and strict `/v1/async/*` blocking |
| Auth & hashed API keys | `plugins/jwtauth/`, `plugins/apikeys/` | Multi-issuer OIDC/JWKS JWT auth and hashed `sk-inl-` keys backed by static config or Postgres with local SQLite replica |
| Metered usage export | `plugins/usage/` | Single-settled CloudEvents (`o2router.usage.v1`), webhook, or JSONL sinks with SQLite WAL spool and cancelled-stream tokenization |
| Cluster sync | `cluster/` | Opt-in Valkey Streams event bus syncing config, key revocations, MCP caches, sealed KV, and audit feeds across replicas ([ADR-0013](docs/adr/0013-pluggable-cluster-sync-and-horizontal-scaling.md)) |
| Air-gap dashboard & RBAC | `dashboard/`, `cmd/o2router-ui/` | Zero-fork Bifrost UI overlay, OIDC + PKCE or trusted-header SSO, per-route RBAC with fail-closed secret redaction, runtime branding, and `air_gap_ui` on by default |

See [docs/features.md](docs/features.md) for the complete module, hook placement, and configuration matrix.

## Run with an Existing Bifrost Configuration

Keep Bifrost's `config.json` for providers and governance. O2 Router's [startup settings](site/src/content/docs/docs/settings/process-and-egress.mdx) control the listeners and optional `o2router.yaml`. All O2 Router plugins are off by default. Use `edge.mode: allowlist` to restrict the public listener to selected route groups.

### Container Image (Docker)

There is no public container image registry yet; build the gateway and dashboard images directly from this checkout:

```bash
docker build -f cmd/o2router/Dockerfile -t o2router:local .
docker run --rm -p 127.0.0.1:8080:8080 \
  -v "$(pwd)/data:/app/data" \
  -e APP_DIR=/app/data \
  -e APP_HOST=0.0.0.0 \
  -e APP_PORT=8080 \
  -e LOG_LEVEL=info \
  o2router:local
```

Verify liveness on port `8080`:

```bash
curl http://127.0.0.1:8080/livez
```

To reach the management API, enable the admin listener (for example `-admin-listen 127.0.0.1:8081` or `O2ROUTER_ADMIN_LISTEN=127.0.0.1:8081`). On a fresh install without dashboard auth configured yet, Bifrost locks `/api` until you send the `O2ROUTER_SETUP_TOKEN` value in the `X-Bifrost-Setup-Token` header or create the first admin account.

### Kubernetes (Helm Chart)

The official Helm chart lives in [charts/o2router/](charts/o2router/) with no subcharts. Because no public image registry is published yet, build `o2router` and `o2router-ui` from source and push them to your private registry before installing. See [charts/o2router/README.md](charts/o2router/README.md) and the [Kubernetes guide](site/src/content/docs/docs/guides/kubernetes.mdx).

### Go SDK and Custom Images

Go ignores dependency `replace` directives ([go.dev/ref/mod#go-mod-file-replace](https://go.dev/ref/mod#go-mod-file-replace)). Because the pinned Bifrost client requires `github.com/maximhq/mcp-go` in place of `github.com/mark3labs/mcp-go`, add the matching replacement from [go.mod](go.mod) to your module before importing [o2router.go](o2router.go):

```bash
export GOWORK=off
go mod edit \
  -replace=github.com/mark3labs/mcp-go=github.com/maximhq/mcp-go@v0.0.0-20261201222051-03f9d89f8289
go get github.com/ahmedabdou14/o2router@main
go mod tidy
```

See the [separate module setup](site/src/content/docs/docs/guides/configure-with-go.mdx#set-up-a-separate-go-module) for local checkout replacement as well.

```go
package main

import (
    "context"
    "log"

    "github.com/ahmedabdou14/o2router"
)

func main() {
    ctx := context.Background()
    gw, err := o2router.New(ctx)
    if err != nil {
        log.Fatal(err)
    }
    if err := gw.Run(ctx); err != nil {
        log.Fatal(err)
    }
}
```

`New` reads the same environment variables and optional YAML as the CLI without parsing your program's flags. Use `Run` in a standalone command; inside a server that owns shutdown, use `Bootstrap`, `Handler`, and `Close`.

Use `o2router.WithPlugin` for a compiled plugin and `o2router.WithRoute` or `o2router.WithRouteOverride` for a [public handler](site/src/content/docs/docs/guides/extend-with-go.mdx). For a custom CLI binary, pass `append(o2router.Factories(), myFactory)...` to `gateway.Main`. Note that [examples/custom-image/main.go](examples/custom-image/main.go) intentionally registers a smaller subset of built-in factories than stock [o2router.go](o2router.go); its [Dockerfile](examples/custom-image/Dockerfile) copies the `replace` directive automatically from the repo root:

```bash
docker build -f examples/custom-image/Dockerfile .
```

## Operate

### Run from Source and CLI Flags

```bash
go run ./cmd/o2router \
  -app-dir ./data \
  -host 127.0.0.1 \
  -port 8080 \
  -log-level info
```

Supported CLI flags and environment variables (defined in [gateway/main_entry.go](gateway/main_entry.go)):

| Flag | Environment Variable | Default | Purpose |
|------|----------------------|---------|---------|
| `-app-dir` | `APP_DIR` | `./data` | Bifrost application data directory (`config.json` and local state) |
| `-host` | `APP_HOST` | `0.0.0.0` | HTTP listen address |
| `-port` | `APP_PORT` | `8080` | HTTP listen port |
| `-log-level` | `LOG_LEVEL` | `info` | Log level (`debug`, `info`, `warn`, `error`) |
| `-o2router-config` | `O2ROUTER_CONFIG` | `<APP_DIR>/o2router.yaml` (if present) | Optional path to `o2router.yaml` |
| `-reload-policy` | N/A | off | Reload [supported policy fields](site/src/content/docs/docs/settings/process-and-egress.mdx) on SIGHUP |
| `-admin-listen` | `O2ROUTER_ADMIN_LISTEN` | unset | Enables the admin API listener at this address, overriding `admin_api` in `o2router.yaml` |
| N/A | `O2ROUTER_SETUP_TOKEN` | unset | Bootstrap secret that unlocks the management API before the first admin account exists |
| N/A | `TLS_CA_FILE` | unset | Extra CA bundle for outbound TLS |

### Generate a Caller Key

For [O2 Router API keys](site/src/content/docs/docs/plugins/apikeys.mdx), run `o2router keys generate -out caller.key` in a private directory outside the checkout. The offline command creates an owner-only file, refuses to overwrite it, and prints only its SHA-256 digest. Configure the digest on the gateway and deliver the key through your secret store.

### Run the Dashboard (`cmd/o2router-ui`)

The dashboard is a separate `CGO_ENABLED=0` binary with no Bifrost dependency. It serves the zero-fork UI overlay and proxies `/api` and `/ws` to the gateway's private admin listener:

```bash
node dashboard/web/build.mjs   # builds the dashboard bundle into cmd/o2router-ui/ui/
go run ./cmd/o2router-ui -api-url http://127.0.0.1:8081
```

Then open `http://127.0.0.1:8082`. Its image is built by [cmd/o2router-ui/Dockerfile](cmd/o2router-ui/Dockerfile).

| Flag | Environment Variable | Default | Purpose |
|------|----------------------|---------|---------|
| `-listen` | `O2ROUTER_UI_LISTEN` | `0.0.0.0:8082` | Dashboard listen address |
| `-api-url` | `O2ROUTER_API_URL` | `http://127.0.0.1:8081` | Gateway admin listener, as `scheme://host[:port]` |
| `-config` | `O2ROUTER_UI_CONFIG` | unset | Optional path to `o2router-ui.yaml` |
| `-ui-dir` | `O2ROUTER_UI_DIR` | unset | Serve the bundle from this directory instead of the embedded one |
| `-log-level` | `LOG_LEVEL` | `info` | Log level (`debug`, `info`, `warn`, `error`) |
| N/A | `TLS_CA_FILE` | unset | Extra CA bundle for an `https://` API URL and the identity provider |

Flags override `o2router-ui.yaml` (`edge`, `auth`, `branding`, `air_gap_ui`, `egress`; schema in [dashboard/config.go](dashboard/config.go)). A plain `http://` API URL must target loopback unless `allow_insecure_upstream: true`.

### Opt-In Configuration (`o2router.yaml`)

Place an `o2router.yaml` file in `APP_DIR` (or point `O2ROUTER_CONFIG` to it) to enable only the modules you need (schema in [gateway/config.go](gateway/config.go)). Whole-value secret references `env.VAR_NAME` are resolved before decoding without touching regex patterns or inline `$` characters; `vault.*` references fail startup ([ADR-0019](docs/adr/0019-secrets-from-env-references.md)).

```yaml
drain_timeout: 30s

edge:
  mode: passthrough
  harden_headers: true
  max_body_bytes: 10485760

admin_api:
  enabled: true
  listen: 127.0.0.1:8081

plugins:
  scrub:
    enabled: true
  routing:
    enabled: true
    first_token_timeout: 5s
    zdr_providers: [anthropic, bedrock]
    presets:
      fast:
        models: [openai/gpt-4o-mini, anthropic/claude-3-5-haiku]
        provider:
          sort: latency
  pii:
    enabled: true
    mode: mask_restore
    backend: regex
  limits:
    enabled: true
    backend: memory
    rules:
      - scope: vk
        requests_per_minute: 120
        max_in_flight: 16
  usage:
    enabled: true
    sinks:
      - name: stdout
        type: jsonl
```

Runnable configuration profiles live in [profiles/](profiles/); `task profile:list` lists them and `task profile:run PROFILE=<name>` boots one locally against a mock upstream. Note that `profiles/openrouter` is an OpenRouter-style routing preset fixture and is not affiliated with OpenRouter.

Upgrading an existing deployment from the project's earlier name ("Inland") requires a coordinated cutover; see [ADR-0031](docs/adr/0031-o2-router-sdk.md#migration).

## Develop

### Local Docker Compose Stack

The root [compose.yaml](compose.yaml) runs the headless gateway on loopback (`127.0.0.1:8080`). The `o2router-ui` dashboard runs under the `ui` and `dev` profiles, and optional `dev/` services (`dev/inference-sim`, `dev/mock-upstream`, `dev/openobserve`, `dev/valkey`) run under `dev` with `develop.watch` hot reloading:

```bash
task dev   # waits for the dev stack, prints endpoints, and watches for changes until Ctrl-C
task urls  # prints local URLs and dev credentials
```

See the [Bruno workbench](dev/bruno/README.md), [`task dev:agents`](dev/agents/README.md), [Presidio](dev/presidio/README.md), and [Gatus](dev/gatus/README.md) for optional local test fixtures.

### Build and Security Checks

[docker-bake.hcl](docker-bake.hcl) defines every image, test, lint, and security build with digest-pinned base images ([ADR-0011](docs/adr/0011-container-base-images-and-bake-ci.md), [ADR-0017](docs/adr/0017-literal-image-pins-and-security-checks.md)):

```bash
task test          # Go tests with -race across the module
task lint          # golangci-lint checks
task dashboard:web # rebuild the zero-fork Bifrost UI overlay into cmd/o2router-ui/ui/
task site:check    # build and verify the docs and marketing site
task bake          # per-image tests, lint, workflow, Trivy, Betterleaks, and pin checks
task bake:images   # build the api, ui, mock-upstream, and site runtime images
```

### Zero-Fork Bifrost UI Overlay and Runtime Whitelabeling

O2 Router builds Bifrost's React dashboard without maintaining a fork and serves it from `cmd/o2router-ui` ([ADR-0009](docs/adr/0009-decoupled-ui-and-admin-listener.md)):

1. [dashboard/web/build.mjs](dashboard/web/build.mjs) fetches the pinned commit in [dashboard/web/upstream.json](dashboard/web/upstream.json) via sparse checkout and overlays O2 Router views (Guardrails, Circuit Breaker, Audit Logs, Branding, Local Info) into Bifrost's `_fallbacks/enterprise` slots with `IS_ENTERPRISE=false` and `app/enterprise/` absent.
2. Static assets build into `cmd/o2router-ui/ui/` for embedding into `cmd/o2router-ui`, alongside `notices/npm.json`, `notices/Bifrost-LICENSE`, `notices/Bifrost-THIRD_PARTY_NOTICES.md`, and `notices/Bifrost-CHANGES.txt`.
3. Runtime whitelabeling (`branding:` in `o2router-ui.yaml`) and zero-egress `air_gap_ui` (on by default) are enforced in [dashboard/branding/branding.go](dashboard/branding/branding.go).

## Documentation, Security, and Contributing

- [Feature Matrix](docs/features.md): every opt-in middleware, plugin, hook placement, `o2router.yaml` key, default, and external dependency.
- [Public Documentation Source](site/src/content/docs/docs/): quickstart, configuration, plugin recipes, Kubernetes guide, and portable compaction.
- [Architecture Decision Records](docs/adr/README.md): [ADR-0001](docs/adr/0001-embed-unforked-bifrost.md), [ADR-0002](docs/adr/0002-compile-time-plugins-no-so.md), [ADR-0003](docs/adr/0003-hook-symmetry-and-settlement.md), [ADR-0004](docs/adr/0004-zero-fork-ui-overlay-and-oidc-bff.md), [ADR-0005](docs/adr/0005-generic-opt-in-plugin-boundaries.md), [ADR-0009](docs/adr/0009-decoupled-ui-and-admin-listener.md), [ADR-0013](docs/adr/0013-pluggable-cluster-sync-and-horizontal-scaling.md), [ADR-0014](docs/adr/0014-clean-layout-naming-profiles-and-taskfiles.md), [ADR-0019](docs/adr/0019-secrets-from-env-references.md), [ADR-0030](docs/adr/0030-track-bifrost-dev-during-development.md), [ADR-0031](docs/adr/0031-o2-router-sdk.md).
- [Repository Rules](AGENTS.md): engineering conventions, Bifrost invariants, and PR checks.
- [Security Policy](SECURITY.md): private vulnerability reporting instructions.
- [Contributing Guide](CONTRIBUTING.md): contribution workflow, DCO, and inbound license terms.
- [Third-Party Notices](THIRD_PARTY_NOTICES.md): Bifrost OSS and dependency license attributions.
