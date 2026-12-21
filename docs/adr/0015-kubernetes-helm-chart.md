# ADR-0015: Kubernetes Helm Chart

Status: Accepted
Date: 2026-11-26

## Context

Inland ships two container images (`cmd/inland` and `cmd/inland-ui`) and a set of runnable profiles, but no supported way to run them on Kubernetes. Operators copy the image into their own manifests and rediscover the same details each time: the admin listener must bind a non-loopback address with `allow_non_loopback`, the dashboard refuses a plain `http://` admin URL off loopback, `config.json` must sit in the data directory, the root filesystem can be read-only only if `/app/data` and `/tmp` are writable volumes, and several replicas need cluster mode ([ADR-0013](0013-pluggable-cluster-sync-and-horizontal-scaling.md)).

Many of these clusters are air-gapped. An install there can pull only images an operator has mirrored, and cannot fetch chart dependencies at install time.

## Options Considered

1. **Plain manifests or Kustomize bases.** No templating engine, but every optional piece (dashboard, ingress, autoscaler, monitoring, network policy) becomes an overlay, and nothing checks that the pieces agree with each other.
2. **A Helm chart that bundles Postgres and Valkey as subcharts.** One command brings up a whole cluster, but the chart then pulls third-party charts and images at install time, which an air-gapped site has to mirror and keep patched, and the bundled databases are rarely the ones a production team wants to run.
3. **A Go operator with CRDs.** Could manage upgrades and cluster membership, but it is a new long-running component with its own RBAC, release cycle and tests, before anyone has asked for anything a chart cannot do.
4. **A Helm chart with no subcharts that points at the Postgres and Valkey you already run.** One artifact, no install-time pulls beyond the Inland images, and every values fixture validated in CI.

## Decision

Option 4, as `charts/inland/`.

1. **No subcharts.** `Chart.yaml` has no dependencies. Several replicas get their stores and event bus from `config.json` and `inland.yaml`, which the operator fills with their own Postgres and Valkey addresses through `env.NAME` references.
2. **Configuration as values.** `gateway.inlandYaml`, `gateway.configJson` and `dashboard.inlandUiYaml` are the files themselves, rendered into ConfigMaps and mounted read-only. A `checksum/config` annotation rolls pods when they change. `existingConfigMap` hands the files to the operator instead. Secrets never go in values or ConfigMaps; they come from Secrets through `envFrom`.
3. **Chart-owned admin settings.** When the admin listener is on (`gateway.adminApi.enabled` or `dashboard.enabled`), the chart sets `admin_api.enabled`, `listen` and `allow_non_loopback` in the rendered `inland.yaml`, because the admin Service, the dashboard URL and the NetworkPolicy depend on that port. It fails the render when `inlandYaml.admin_api` contradicts them, rather than overwrite an explicit setting, and it sets no `INLAND_ADMIN_LISTEN`, so an `existingConfigMap` owns its `admin_api`. The admin listener gets its own ClusterIP Service and is never behind the chart's Ingress. The dashboard defaults to that Service and gets `allow_insecure_upstream: true` only for that in-cluster default; an explicit `dashboard.apiUrl` or `inlandUiYaml.api_url` is left alone, and the two must agree.
4. **Hardened pods.** Both workloads run as UID 1000 and GID 0, as the images do, with `runAsNonRoot`, a read-only root filesystem, no privilege escalation, all capabilities dropped and the `RuntimeDefault` seccomp profile. The service account token is not mounted. `/app/data` and `/tmp` are `emptyDir` volumes, or a PersistentVolumeClaim for a single node.
5. **Shutdown.** A 5 second `preStop` sleep lets endpoints drop the pod before Inland starts draining. The gateway's 50 second grace period covers that, the default 30 second `drain_timeout`, the 5 second settlement after the drain and 10 seconds for shutdown and spool flushes; the dashboard's 45 seconds covers the sleep, the drain and 10 seconds to spare. With a data volume, the gateway updates with `Recreate`, so a ReadWriteOnce claim is never attached to two pods. All probes use `/livez`.
6. **The schema enforces the combinations.** `values.schema.json` rejects unknown keys, and refuses more than one replica (or autoscaling) without `cluster.enabled: true` in `inlandYaml`, a data volume shared by several replicas, an enabled Ingress without hosts and autoscaling without a utilization target. Names, paths and other strings spliced into manifests must match Kubernetes name or single-word patterns, and the templates quote them as well, so a value cannot add YAML keys. A template check refuses a ServiceMonitor without the admin listener.
7. **Optional pieces.** Dashboard, admin Service, Ingress, HorizontalPodAutoscaler, ServiceMonitor and NetworkPolicy are off by default. A PodDisruptionBudget and preferred node anti-affinity are added whenever more than one replica can run. The NetworkPolicy limits the admin port to dashboard pods and listed peers, and with `restrictEgress` allows only DNS (ports 53 and 5353), the admin port from the dashboard, and separate egress rules for the gateway and the dashboard, so the dashboard never inherits the gateway's upstream access.
8. **Helm test.** `helm test` runs the gateway image itself against `/livez`, so no extra image has to be mirrored.

### Validation

`charts/check.sh` runs `helm-unittest --strict` across the YAML test suites in `charts/inland/tests/`, runs `helm lint --strict`, renders the default values, five fixtures in `charts/inland/ci/` (single node, HA with dashboard and monitoring, air gap with NetworkPolicy, Ingress with TLS, existing ConfigMaps and Secrets) and the HA fixture under a 53 character release name, validates every rendered manifest with `kubeconform -strict` against the Kubernetes and CRD schemas (failing on any kind without a schema), scans all rendered manifests with `trivy config` (`MEDIUM`, `HIGH`, `CRITICAL`, with path-scoped exceptions in `charts/.trivyignore.yaml`), and checks schema and skip-schema injection refusals. It runs in the `chart-test` bake target, part of `check`, from digest-pinned `alpine/helm`, `kubeconform`, `helmunittest/helm-unittest` and `aquasec/trivy` images in `charts/Dockerfile`. `task chart:check` runs it locally.

## Libraries Evaluated

- **Helm** (adopted). The packaging format most Kubernetes operators already use, with JSON schema validation of values built in.
- **`kubeconform`** (adopted) over `kubeval`, which is no longer maintained. It validates against pinned schema commits of `yannh/kubernetes-json-schema` and `datreeio/CRDs-catalog`, so the ServiceMonitor is checked too.
- **`helm-unittest`** (adopted, MIT). Runs declarative YAML-path unit tests (`charts/inland/tests/`) against rendered manifests and expected template failures instead of shell `grep` checks.
- **`trivy config`** (adopted, Apache-2.0). Scans rendered Kubernetes manifests for pod security and configuration misconfigurations (`MEDIUM`, `HIGH`, `CRITICAL`) on every `task chart:check` run.
- **`chart-testing` (`ct`)** (not adopted). It adds install tests on a live cluster and version bump checks, which need a kind cluster in CI. Worth adding when the chart is published to a registry.
- **Bitnami Postgres and Valkey charts** (not adopted, see option 2).

## Consequences

- Kubernetes installs have one supported path, and the schema stops the misconfigurations ADR-0013 describes before any pod starts.
- The chart is not published to a chart registry yet, and the images are not published either. Operators build both with `task bake:images` and install the chart from the repository.
- There is still no Terraform provider or Kubernetes operator.
- The `chart-test` target needs network access to read the pinned schemas.
