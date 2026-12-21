// Every image, test, lint and security build. `docker buildx bake` runs the "check" group; see
// docs/adr/0011-container-base-images-and-bake-ci.md for the layout and cache policy, and
// docs/adr/0017-literal-image-pins-and-security-checks.md for base image pins and the security group.

variable "VERSION" { default = "dev" }
variable "PUBLIC_CONTACT_EMAIL" { default = "" }

group "default" {
  targets = ["check"]
}

// A test or lint target runs its checks while it builds, so a green build is a passing check.
group "check" {
  targets = ["check-gateway", "check-static", "check-delivery"]
}

group "check-gateway" {
  targets = ["api-test", "api-postgres-test", "valkey-test", "custom-image"]
}

group "check-static" {
  targets = ["workflows", "dockerfile", "api-lint", "govulncheck", "betterleaks", "alerts-test"]
}

// Keep the runtime scan and browser suite with the UI build they share.
group "check-delivery" {
  targets = ["ui-test", "ui-lint", "dashboard-e2e", "site-test", "chart-test", "trivy"]
}

// actionlint and zizmor on .github, shellcheck, Markdown links, and the base image pin check.
group "workflows" {
  targets = ["actionlint", "zizmor", "shellcheck", "lychee", "pins"]
}

// Go vulnerabilities, committed secrets, and the runtime images and npm lockfiles.
group "security" {
  targets = ["govulncheck", "betterleaks", "trivy"]
}

group "images" {
  targets = ["api", "ui", "mock-upstream", "site"]
}

target "_base" {
  context = "."
  args = {
    VERSION = VERSION
  }
}

target "_check" {
  inherits = ["_base"]
  output   = ["type=cacheonly"]
}

target "api" {
  inherits        = ["_base"]
  dockerfile      = "cmd/o2router/Dockerfile"
  target          = "runtime"
  tags            = ["o2router:${VERSION}"]
  no-cache-filter = ["runtime"]
}

target "api-test" {
  inherits   = ["_check"]
  dockerfile = "cmd/o2router/Dockerfile"
  target     = "test"
}

// apikeys and the cluster profile against a real Postgres.
target "api-postgres-test" {
  inherits   = ["_check"]
  dockerfile = "cmd/o2router/Dockerfile"
  target     = "postgres-test"
}

target "api-lint" {
  inherits   = ["_check"]
  dockerfile = "cmd/o2router/Dockerfile"
  target     = "lint"
}

// The live Valkey tests against a real standalone Valkey and a three-shard Valkey Cluster.
target "valkey-test" {
  inherits   = ["_check"]
  dockerfile = "cmd/o2router/Dockerfile"
  target     = "valkey-test"
}

target "ui" {
  inherits        = ["_base"]
  dockerfile      = "cmd/o2router-ui/Dockerfile"
  target          = "runtime"
  tags            = ["o2router-ui:${VERSION}"]
  no-cache-filter = ["runtime"]
}

target "ui-test" {
  inherits   = ["_check"]
  dockerfile = "cmd/o2router-ui/Dockerfile"
  target     = "test"
}

target "ui-lint" {
  inherits   = ["_check"]
  dockerfile = "cmd/o2router-ui/Dockerfile"
  target     = "lint"
}

// Runs the dashboard offline in Playwright and fails on any request that leaves the box or any
// CSP violation, which proves air_gap_ui end to end.
target "dashboard-e2e" {
  inherits   = ["_check"]
  dockerfile = "testkit/e2e/Dockerfile"
  target     = "test"
  contexts   = { ui = "target:ui" }
}

target "mock-upstream" {
  inherits   = ["_base"]
  dockerfile = "dev/mock-upstream/Dockerfile"
  target     = "runtime"
  tags       = ["o2router-mock-upstream:${VERSION}"]
}

// Builds examples/custom-image as an outside module would, without keeping the image.
target "custom-image" {
  inherits   = ["_check"]
  dockerfile = "examples/custom-image/Dockerfile"
  target     = "runtime"
}

// helm lint, helm-unittest, kubeconform and trivy config for charts/o2router.
target "chart-test" {
  inherits   = ["_check"]
  dockerfile = "charts/Dockerfile"
  target     = "test"
}

// promtool fixtures for the OpenObserve alert rules in dev/openobserve/alerts.
target "alerts-test" {
  inherits   = ["_check"]
  dockerfile = "dev/openobserve/alerts/Dockerfile"
  target     = "test"
}

target "_site" {
  inherits = ["_base"]
  context  = "site"
  args = {
    PUBLIC_CONTACT_EMAIL = PUBLIC_CONTACT_EMAIL
  }
  contexts = {
    openapi  = "openapi"
    profiles = "profiles"
    branding = "dashboard/branding/assets"
    chart    = "charts/o2router"
  }
  // site-test and site share the runtime stage and must use the same cache policy.
  no-cache-filter = ["runtime"]
}

target "site-test" {
  inherits = ["_site"]
  target   = "test"
  output   = ["type=cacheonly"]
}

// Writes the checked static site to .tmp/site-dist.
target "site-build" {
  inherits = ["_site"]
  target   = "dist"
  output   = ["type=local,dest=.tmp/site-dist"]
}

target "site" {
  inherits = ["_site"]
  target   = "runtime"
  tags     = ["o2router-site:${VERSION}"]
}

target "_workflows" {
  inherits   = ["_check"]
  dockerfile = "dev/workflows/Dockerfile"
}

target "actionlint" {
  inherits = ["_workflows"]
  target   = "actionlint"
}

target "zizmor" {
  inherits = ["_workflows"]
  target   = "zizmor"
}

target "shellcheck" {
  inherits = ["_workflows"]
  target   = "shellcheck"
}

target "lychee" {
  inherits = ["_workflows"]
  target   = "lychee"
}

target "pins" {
  inherits = ["_workflows"]
  target   = "pins"
}

// BuildKit's Dockerfile checks through one target of each Dockerfile; any warning fails the check.
target "dockerfile" {
  name     = "dockerfile-${src}"
  matrix   = { src = ["api", "ui", "dashboard-e2e", "mock-upstream", "custom-image", "site", "chart-test", "alerts-test", "pins", "govulncheck"] }
  inherits = [src]
  call     = "check"
}

target "_security" {
  inherits   = ["_check"]
  dockerfile = "dev/security/Dockerfile"
}

target "govulncheck" {
  inherits = ["_security"]
  target   = "govulncheck"
}

target "betterleaks" {
  inherits = ["_security"]
  target   = "betterleaks"
}

target "trivy" {
  inherits = ["_security"]
  target   = "trivy"
  output   = ["type=local,dest=.tmp/sbom"]
  contexts = { api = "target:api", ui = "target:ui", site = "target:site" }
  args     = { TRIVY_REFRESH = timestamp() }
}
