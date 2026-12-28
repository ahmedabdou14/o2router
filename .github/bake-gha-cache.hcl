// Separate scopes keep parallel builds from replacing one another's cache.
target "_gha" {
  matrix = {
    scope = [
      "api", "api-test", "api-postgres-test", "api-lint", "valkey-test",
      "ui", "ui-test", "ui-lint", "dashboard-e2e", "mock-upstream",
      "govulncheck", "custom-image", "site", "site-test",
    ]
  }
  name       = scope
  cache-from = ["type=gha,scope=${scope}"]
  cache-to   = ["type=gha,scope=${scope},mode=max,ignore-error=true"]
}
