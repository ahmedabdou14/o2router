#!/bin/sh
# A tool error is not proof of detection: require the finding as well as a nonzero exit.
set -eu
repo=$PWD
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
cd "$tmp"

reject() {
  finding=$1
  shift
  status=0
  "$@" > result 2>&1 || status=$?
  case "$1:$status" in
    govulncheck:3|trivy:1|betterleaks:1|actionlint:1|zizmor:1[1-4])
      if grep -Fq "$finding" result; then return; fi ;;
  esac
  cat result >&2
  echo "expected $1 to reject the fixture with $finding (exit $status)" >&2
  exit 1
}

case "$1" in
govulncheck)
  mkdir db
  cat > db/GO-9999-9999.json <<'EOF'
{"schema_version":"1.3.1","id":"GO-9999-9999","modified":"2026-01-01T00:00:00Z","summary":"Synthetic reachability control","database_specific":{"url":"https://example.invalid/control"},"affected":[{"package":{"name":"stdlib","ecosystem":"Go"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"}]}],"ecosystem_specific":{"imports":[{"path":"fmt","symbols":["Println"]}]}}]}
EOF
  printf 'module example.invalid/control\n\ngo 1.27\n' > go.mod
  printf 'package main\nimport "fmt"\nfunc main(){fmt.Println(1)}\n' > main.go
  reject GO-9999-9999 govulncheck -db "file://$tmp/db" ./...
  ;;
trivy)
  # Package metadata only, not a vulnerable binary.
  mkdir -p rootfs/etc rootfs/lib/apk/db
  echo 3.24.4 > rootfs/etc/alpine-release
  printf 'P:musl\nV:1.2.6-r2\nA:aarch64\n\n' > rootfs/lib/apk/db/installed
  reject CVE-2026-107891 trivy rootfs --scanners vuln --pkg-types os --skip-db-update \
    --offline-scan --ignore-unfixed --severity HIGH,CRITICAL --exit-code 1 \
    --ignorefile "$2" rootfs
  ;;
betterleaks)
  mkdir fixture
  # Same fake value as the PII fuzz seed, outside its allowed path.
  printf 'ghp_%s%s\n' '9xK2mP8qR4vW7zN1bC' '5tY3hJ6fD0sL2aE8uI' > fixture/control.txt
  reject github-pat betterleaks dir --config "$repo/.gitleaks.toml" --redact --verbose --no-color fixture
  ;;
actionlint|zizmor)
  mkdir -p .github/workflows
  workflow=.github/workflows/control.yml
  cat > "$workflow" <<'EOF'
on: push
permissions: {}
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
EOF
  if [ "$1" = zizmor ]; then
    reject unpinned-uses zizmor --offline --config "$repo/.github/zizmor.yml" "$workflow"
  else
    echo '        typo_field: true' >> "$workflow"
    reject typo_field actionlint "$workflow"
  fi
  ;;
*) exit 2 ;;
esac
