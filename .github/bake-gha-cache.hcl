// CI only: each target keeps its layer cache in its own GitHub Actions cache scope, so parallel
// targets never overwrite each other's entries. ci.yml adds this file except under act.
function "gha_from" {
  params = [scope]
  result = ["type=gha,scope=${scope}"]
}

function "gha_to" {
  params = [scope]
  result = ["type=gha,scope=${scope},mode=max,ignore-error=true"]
}

target "api" {
  cache-from = gha_from("api")
  cache-to   = gha_to("api")
}

target "api-test" {
  cache-from = gha_from("api-test")
  cache-to   = gha_to("api-test")
}

target "api-postgres-test" {
  cache-from = gha_from("api-postgres-test")
  cache-to   = gha_to("api-postgres-test")
}

target "api-lint" {
  cache-from = gha_from("api-lint")
  cache-to   = gha_to("api-lint")
}

target "valkey-test" {
  cache-from = gha_from("valkey-test")
  cache-to   = gha_to("valkey-test")
}

target "ui" {
  cache-from = gha_from("ui")
  cache-to   = gha_to("ui")
}

target "ui-test" {
  cache-from = gha_from("ui-test")
  cache-to   = gha_to("ui-test")
}

target "ui-lint" {
  cache-from = gha_from("ui-lint")
  cache-to   = gha_to("ui-lint")
}

target "dashboard-e2e" {
  cache-from = gha_from("dashboard-e2e")
  cache-to   = gha_to("dashboard-e2e")
}

target "mock-upstream" {
  cache-from = gha_from("mock-upstream")
  cache-to   = gha_to("mock-upstream")
}

target "govulncheck" {
  cache-from = gha_from("govulncheck")
  cache-to   = gha_to("govulncheck")
}

target "custom-image" {
  cache-from = gha_from("custom-image")
  cache-to   = gha_to("custom-image")
}

target "site" {
  cache-from = gha_from("site")
  cache-to   = gha_to("site")
}

target "site-test" {
  cache-from = gha_from("site-test")
  cache-to   = gha_to("site-test")
}
