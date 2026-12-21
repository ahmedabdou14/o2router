# O2 Router Helm chart

Runs the O2 Router gateway on Kubernetes, with the dashboard as an option. The chart has no subcharts and pulls nothing at install time beyond the two O2 Router images, so it installs the same way in an air-gapped cluster. A cluster of several replicas uses Postgres and Valkey that you run and point the chart at.

The [license](LICENSE) covers one production gateway process at no charge. More than one across all deployments requires a paid agreement. Declare each cluster's maximum replica count, including autoscaling. Dashboard replicas do not count.

Design notes are in [ADR-0015](../../docs/adr/0015-kubernetes-helm-chart.md). The operator guide is `site/src/content/docs/docs/guides/kubernetes.mdx`.

## Images

No public registry is set up yet. Build both images at the chart's `appVersion` and push them to a registry your cluster can reach:

```bash
VERSION=0.1.0 task bake:images
docker tag o2router:0.1.0 registry.example.internal/o2router/o2router:0.1.0
docker tag o2router-ui:0.1.0 registry.example.internal/o2router/o2router-ui:0.1.0
docker push registry.example.internal/o2router/o2router:0.1.0
docker push registry.example.internal/o2router/o2router-ui:0.1.0
```

Then set `gateway.image.repository` and `dashboard.image.repository`, or pin with `image.digest`.

## Single node

One replica with local stores on a volume. Secrets go in a Secret you create, never in values:

```bash
kubectl create secret generic o2router-secrets \
  --from-literal=O2ROUTER_SETUP_TOKEN="$(openssl rand -hex 32)" \
  --from-literal=OPENAI_API_KEY=...

helm install o2router charts/o2router \
  --set gateway.image.repository=registry.example.internal/o2router/o2router \
  --set gateway.persistence.enabled=true \
  --set 'gateway.envFrom[0].secretRef.name=o2router-secrets'
helm test o2router
```

## High availability

Several replicas need `cluster.enabled: true` in `gateway.o2routerYaml` and shared Postgres stores in `gateway.configJson`; the schema refuses more than one replica without the first, and the gateway refuses to start without the second. See `ci/ha-cluster-values.yaml` for a full example with the dashboard, autoscaling, disruption budgets and a ServiceMonitor:

```bash
helm install o2router charts/o2router -f my-ha-values.yaml
```

## Values

`values.yaml` documents every key, and `values.schema.json` rejects unknown keys and invalid combinations. The keys that matter most:

| Key | Purpose |
|---|---|
| `gateway.o2routerYaml` | Contents of `o2router.yaml`. Reference secrets as `env.NAME`. |
| `gateway.configJson` | Contents of `config.json` (stores, providers, governance). |
| `gateway.existingConfigMap` | Use your own ConfigMap instead of the two above. |
| `gateway.envFrom` | Secrets as environment variables, for example `O2ROUTER_SETUP_TOKEN`. |
| `gateway.adminApi.enabled` | Private admin listener and Service for `/api`, `/ws` and `/metrics`. |
| `dashboard.enabled` | Runs the dashboard and turns on the admin listener it needs. |
| `networkPolicy.enabled` | Limits the admin port to the dashboard and `adminFrom`; `restrictEgress` limits egress to DNS and `gatewayEgressRules` or `dashboardEgressRules`. |

The admin listener answers `/api` and `/metrics` only once O2 Router has a setup token (`O2ROUTER_SETUP_TOKEN`) or `governance.auth_config` in `config.json`. For a ServiceMonitor, pass the credentials through `gateway.serviceMonitor.endpointConfig`.

With `existingConfigMap`, the chart does not see your configuration, so it cannot check it or roll pods when it changes. Your ConfigMap must set `cluster.enabled: true` for more than one replica or autoscaling, and `admin_api` (`enabled: true`, `listen: 0.0.0.0:<adminApi.port>`, `allow_non_loopback: true`) when the admin listener or dashboard is on. A dashboard `existingConfigMap` must set `api_url` unless `dashboard.apiUrl` is set. Restart the pods after a change, or change a `podAnnotations` value.

## Checks

`task chart:check` lints the chart, renders every `ci/` fixture and validates the output with `kubeconform`, using the pinned images in `charts/Dockerfile`. `task chart:lint` runs only `helm lint` with your local Helm.
