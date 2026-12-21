# syntax=docker/dockerfile:1.29@sha256:572cebbc2b15e6f84c077742952674889cb63cd5e9b80abdffcbe587b6f19183

# Repository hygiene checks, built from the repository root by the bake "workflows" group.

FROM rhysd/actionlint:1.7.12@sha256:b1934ee5f1c509618f2508e6eb47ee0d3520686341fec936f3b79331f9315667 AS actionlint
WORKDIR /repo
COPY .github .github
RUN --network=none --mount=type=bind,source=dev/security/controls.sh,target=/controls.sh \
    sh /controls.sh actionlint
RUN --network=none actionlint -color .github/workflows/*.yml

# The actionlint image ships shellcheck.
FROM actionlint AS shellcheck
COPY . .
RUN --network=none find . -name '*.sh' -exec shellcheck {} +

# Offline: the online audits need a GitHub token, and the build has no network.
FROM ghcr.io/zizmorcore/zizmor:1.33.1@sha256:ecd3ffe6158de1322e05a044ed43749bee12b1dccb7e1a7859bc6ac4b2a1c516 AS zizmor
WORKDIR /repo
COPY .github .github
RUN --network=none --mount=type=bind,source=dev/security/controls.sh,target=/controls.sh \
    sh /controls.sh zizmor
RUN --network=none ["zizmor", "--offline", "--config", ".github/zizmor.yml", "."]

# Local links and fragments in every Markdown file.
FROM lycheeverse/lychee:0.24.2-alpine@sha256:2255c0b916cc8fc4193f59a4549358a6bae0f7d4ea16b5e1dd4c3b2733c35504 AS lychee
WORKDIR /repo
COPY . .
RUN --network=none ["lychee", "--offline", "--include-fragments", "--no-progress", "./**/*.md"]

# Dependabot bumps only literal "FROM image:tag@sha256:digest" lines, one directory per pull
# request. This keeps every base image pinned that way, listed in .github/dependabot.yml, and at
# one version and digest across the Dockerfiles. Compose images must be pinned too.
FROM alpine:3.24@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf AS pins
WORKDIR /repo
COPY . .
RUN --network=none <<'SH'
set -eu
status=0
pinned='^[a-z0-9][a-z0-9._/-]*:[A-Za-z0-9._-]+@sha256:[0-9a-f]{64}$'
dockerfiles=$(find . -name Dockerfile | sort)

if [ "$(for f in $dockerfiles; do head -n 1 "$f"; done | sort -u | wc -l)" -ne 1 ]; then
  echo "Dockerfiles differ in their # syntax= line:" >&2
  for f in $dockerfiles; do echo "$f: $(head -n 1 "$f")" >&2; done
  status=1
fi

# Prints "file image" for each FROM that is not an earlier stage or scratch.
awk -v pinned="$pinned" '
  FNR == 1 { split("", stages) }
  toupper($1) == "FROM" {
    i = 2
    while ($i ~ /^--/) i++
    ref = $i
    if (ref != "scratch" && !(tolower(ref) in stages)) {
      if (ref ~ pinned) print FILENAME, ref
      else { printf "%s:%d: FROM %s is not a literal image:tag@sha256:digest\n", FILENAME, FNR, ref > "/dev/stderr"; bad = 1 }
    }
    if (toupper($(i + 1)) == "AS") stages[tolower($(i + 2))] = 1
  }
  END { exit bad }
' $dockerfiles > /tmp/images || status=1

# One version per image name and one digest per tag, across every Dockerfile.
awk '
  function same(key, val) {
    if (!(key in first)) { first[key] = val; where[key] = $1; return }
    if (first[key] != val) { printf "%s uses %s, %s uses %s\n", $1, val, where[key], first[key] > "/dev/stderr"; bad = 1 }
  }
  {
    split($2, ref, "@"); name = ref[1]; sub(/:[^:\/]*$/, "", name)
    version = substr(ref[1], length(name) + 2); sub(/-.*/, "", version)
    same("version " name, name ":" version)
    same("digest " ref[1], $2)
  }
  END { exit bad }
' /tmp/images || status=1

for f in $(find . -name 'compose*.yaml' | sort); do
  sed -nE 's/^[[:space:]]*image:[[:space:]]*"?([^"[:space:]]+)"?.*/\1/p' "$f" | while IFS= read -r ref; do
    echo "$ref" | grep -qE "$pinned" || { echo "$f: image $ref is not image:tag@sha256:digest" >&2; exit 1; }
    grep -qF "\"/$(dirname "${f#./}")\"" .github/dependabot.yml || { echo "$f: its directory is missing from .github/dependabot.yml" >&2; exit 1; }
  done || status=1
done

for f in $dockerfiles; do
  grep -qF "\"/$(dirname "${f#./}")\"" .github/dependabot.yml || { echo "$f: its directory is missing from .github/dependabot.yml" >&2; status=1; }
done
exit "$status"
SH
