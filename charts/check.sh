#!/bin/sh
# Lints the chart, runs helm-unittest suites, renders the default values and every ci/ values
# fixture, validates every manifest with kubeconform and trivy config, and checks schema and
# skip-schema refusal rules.
set -eu

charts_dir="$(dirname "$0")"
chart="$charts_dir/o2router"
k8s="${KUBERNETES_VERSION:-1.35.0}"
# Pinned commits of yannh/kubernetes-json-schema and datreeio/CRDs-catalog.
core='https://raw.githubusercontent.com/yannh/kubernetes-json-schema/e62c03bd5a52fd34ff6ac28d083e2a300e0ae7c1/{{.NormalizedKubernetesVersion}}-standalone{{.StrictSuffix}}/{{.ResourceKind}}{{.KindSuffix}}.json'
crds='https://raw.githubusercontent.com/datreeio/CRDs-catalog/04af58d740718c4dc719441bf39fb284c784f4a8/{{.Group}}/{{.ResourceKind}}_{{.ResourceAPIVersion}}.json'
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
mkdir "$tmp/cache" "$tmp/rendered" "$tmp/trivy-cache"

fail() {
  echo "$*" >&2
  exit 1
}

render() {
  helm template "$@" --kube-version "$k8s" --api-versions monitoring.coreos.com/v1
}

validate() {
  kubeconform -strict -summary -cache "$tmp/cache" \
    -kubernetes-version "$k8s" -schema-location "$core" -schema-location "$crds"
}

# Every object name must fit in 63 characters, the limit for Pods and Services.
check_names() {
  awk '/^metadata:/ { m = 1; next } m && /^  name:/ { n = $2; gsub(/"/, "", n); if (length(n) > 63) { print n; bad = 1 } m = 0 } END { exit bad }' \
    || fail "object names longer than 63 characters"
}

echo "== helm-unittest"
helm-unittest --strict "$chart"

helm lint --strict "$chart"
echo "== default values"
render o2router "$chart" >"$tmp/rendered/default.yaml"
validate <"$tmp/rendered/default.yaml"
for values in "$chart"/ci/*.yaml; do
  name="$(basename "$values")"
  echo "== $values"
  helm lint --strict "$chart" -f "$values"
  render o2router "$chart" -f "$values" >"$tmp/rendered/$name"
  validate <"$tmp/rendered/$name"
done

echo "== 53 character release name"
long=a-release-name-that-is-exactly-fifty-three-characters
[ "${#long}" -eq 53 ] || fail "release name is ${#long} characters"
render "$long" "$chart" -f "$chart/ci/ha-cluster-values.yaml" >"$tmp/rendered/long-release.yaml"
check_names <"$tmp/rendered/long-release.yaml"
validate <"$tmp/rendered/long-release.yaml"

echo "== trivy config (MEDIUM, HIGH, CRITICAL)"
trivy config --exit-code 1 --severity MEDIUM,HIGH,CRITICAL --misconfig-scanners kubernetes \
  --cache-dir "$tmp/trivy-cache" --ignorefile "$charts_dir/.trivyignore.yaml" "$tmp/rendered"

refuse() {
  if helm template o2router "$chart" "$@" >/dev/null 2>&1; then
    fail "expected the chart to refuse: $*"
  fi
}
refuse --set gateway.replicaCount=2
refuse --set gateway.autoscaling.enabled=true
refuse --set gateway.replicaCount=2 --set gateway.o2routerYaml.cluster.enabled=true --set gateway.persistence.enabled=true
refuse --set gateway.image.pullPolicy=Sometimes
refuse --set gateway.replicCount=1
refuse --set gateway.adminApi.port=8080
refuse --set gateway.serviceMonitor.enabled=true
refuse --set dashboard.apiUrl=http://admin:8081/api
refuse --set gateway.ingress.enabled=true
refuse --set dashboard.enabled=true --set dashboard.ingress.enabled=true
refuse --set gateway.autoscaling.enabled=true --set gateway.o2routerYaml.cluster.enabled=true \
  --set gateway.autoscaling.targetCPUUtilizationPercentage=null
refuse --set-json 'networkPolicy.egressRules=[]'

# Values that would splice extra keys into a manifest are refused by the schema.
cat >"$tmp/inject.yaml" <<'EOF'
gateway:
  priorityClassName: "high\nhostNetwork: true"
EOF
refuse -f "$tmp/inject.yaml"
cat >"$tmp/inject-path.yaml" <<'EOF'
gateway:
  ingress:
    enabled: true
    hosts:
      - host: ai.example.internal
        paths:
          - path: "/\n    hostNetwork: true"
            pathType: Prefix
EOF
refuse -f "$tmp/inject-path.yaml"
cat >"$tmp/inject-class.yaml" <<'EOF'
gateway:
  ingress:
    enabled: true
    className: "nginx\n  defaultBackend: {}"
    hosts:
      - host: ai.example.internal
        paths:
          - path: /
            pathType: Prefix
EOF
refuse -f "$tmp/inject-class.yaml"
# Without the schema, the templates still quote strings and reject non-numeric/non-boolean
# splices, so no sibling YAML key can be added.
cat >"$tmp/inject-quoted.yaml" <<'EOF'
fullnameOverride: "o2router\n  namespace: kube-system"
gateway:
  priorityClassName: "high\n      hostNetwork: true"
  pdb:
    enabled: true
    maxUnavailable: "1\n  hostNetwork: true"
dashboard:
  enabled: true
  pdb:
    enabled: true
    maxUnavailable: "1\n  hostNetwork: true"
EOF
render o2router "$chart" --skip-schema-validation -f "$tmp/inject-quoted.yaml" -f "$tmp/inject-path.yaml" >"$tmp/quoted.yaml"
if grep -q '^ *hostNetwork:\|^  namespace:' "$tmp/quoted.yaml"; then
  fail "an unquoted value added a key to the manifest"
fi
cat >"$tmp/inject-grace.yaml" <<'EOF'
gateway:
  terminationGracePeriodSeconds: "50\n      hostNetwork: true"
EOF
refuse --skip-schema-validation -f "$tmp/inject-grace.yaml"
cat >"$tmp/inject-dashboard-grace.yaml" <<'EOF'
dashboard:
  enabled: true
  terminationGracePeriodSeconds: "45\n      hostNetwork: true"
EOF
refuse --skip-schema-validation -f "$tmp/inject-dashboard-grace.yaml"
cat >"$tmp/inject-replicas.yaml" <<'EOF'
gateway:
  replicaCount: "1\n  hostNetwork: true"
EOF
refuse --skip-schema-validation -f "$tmp/inject-replicas.yaml"
cat >"$tmp/inject-bool.yaml" <<'EOF'
serviceAccount:
  automountServiceAccountToken: "false\n      hostNetwork: true"
EOF
refuse --skip-schema-validation -f "$tmp/inject-bool.yaml"
cat >"$tmp/inject-port.yaml" <<'EOF'
gateway:
  service:
    port: "8080\n      hostNetwork: true"
EOF
refuse --skip-schema-validation -f "$tmp/inject-port.yaml"

# Kubernetes binary Ki quantities and percentage PDBs are accepted; lowercase ki and whitespace in apiUrl are refused.
render o2router "$chart" --set gateway.tmpSizeLimit=512Ki --set gateway.pdb.enabled=true --set gateway.pdb.maxUnavailable=50% | validate
refuse --set gateway.tmpSizeLimit=512ki
refuse --set "dashboard.apiUrl=https://admin.example.internal bad"

echo "== helm package"
helm package "$chart" -d "$tmp" >/dev/null
tar -tzf "$tmp"/o2router-*.tgz >"$tmp/pkg.list"
tar -xOzf "$tmp"/o2router-*.tgz o2router/LICENSE >"$tmp/LICENSE"
cmp "$charts_dir/../LICENSE" "$tmp/LICENSE" || fail "packaged license differs from the repository license"
grep -q 'o2router/templates/tests/test-livez.yaml$' "$tmp/pkg.list" || fail "helm package dropped templates/tests/test-livez.yaml"
if grep -qE '^o2router/(ci|tests)/' "$tmp/pkg.list"; then
  fail "helm package included ci/ or tests/ files"
fi

echo "chart checks passed"
