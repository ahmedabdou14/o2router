# ADR-0017: Literal Image Pins and Security Checks

Status: Accepted
Date: 2026-11-26
Supersedes: the "Base image pins" section of [ADR-0011](0011-container-base-images-and-bake-ci.md). The rest of ADR-0011 stands.

## Context

ADR-0011 kept each base image pin once, as a `variable` in `docker-bake.hcl`, and repeated it as an `ARG` default in every Dockerfile that wrote `FROM ${GO_IMAGE}`. Dependabot's Docker parser reads only literal `FROM image:tag@sha256:digest` lines and skips `ARG` lines, so its `docker` entry could never propose a bump. Golang, Alpine, Node, nginx and every tool image moved only by hand, and no image bump pull request appeared after that layout landed. The compose images in `dev/valkey`, `dev/openobserve` and `dev/inference-sim`, the site's npm lockfile, `charts/Dockerfile` and `testkit/e2e/Dockerfile` had no Dependabot entry at all.

CI also had gaps that needed no new product code:

- No vulnerability or secret scanning. `.gitleaks.toml` existed, but nothing ran it.
- No `go mod tidy` check, no Dockerfile lint and no shell lint.
- The Markdown link check ran in `docs.yml`, outside bake, so `task bake` did not cover it.
- `.actrc` used the floating `catthehacker/ubuntu:act-latest` tag.
- Tests always ran in source order, so a test that passes only after another one would go unnoticed.

## Options Considered

How base images get updated:

1. **Literal digest-pinned `FROM` lines that Dependabot reads, plus a consistency check.** No new tool. It gives up one place per pin: a bump edits every Dockerfile that uses the image, and a hand edit can miss one.
2. **Keep the bake variables and add updatecli (Apache-2.0).** A scheduled workflow with a manifest per image that bumps the bake file and the `ARG` lines. About 100 lines of YAML to maintain, and a new workflow that needs a token to open pull requests.
3. **Renovate.** It expands `ARG` defaults in `FROM` lines and reads bake files through a regex manager, so one place per pin would survive. It is AGPL-3.0, outside the MIT, Apache-2.0, BSD and ISC set the project uses, even for tools that only run in CI.

Scanners evaluated:

| Need | Choice | Why |
|---|---|---|
| Go vulnerabilities | govulncheck (BSD-3-Clause), official | Reports only vulnerable functions Inland's code can reach, so a finding is worth fixing. osv-scanner (Apache-2.0) and `trivy fs` on `go.mod` report every module with an advisory, reachable or not. |
| Secrets | betterleaks v1 (MIT) | Maintained by the original gitleaks author and reads the gitleaks config format. gitleaks v8 (MIT) is feature-complete and gets security fixes only. trufflehog is AGPL-3.0. |
| Image and npm packages | trivy (Apache-2.0) | Already pinned for `chart-test`, so no new image. grype (Apache-2.0) would be a second scanner with a second database. |
| npm supply chain | `npm audit signatures` | Ships with npm. Checks the registry signature, and the provenance attestation where one exists, of every installed package. |

## Decision

Option 1 for base images, and the scanners and checks below, all inside the bake `check` group so `task bake`, `task act` and CI run the same thing.

### Base image pins

1. **Literal pins.** Every Dockerfile names its base images in `FROM` lines pinned by tag and digest. `docker-bake.hcl` has no image variables and passes no image build args, so plain `docker build` and Compose use exactly what bake uses.
2. **Dependabot owns the bumps.** The `docker` entry lists every directory with a Dockerfile and groups by dependency name, so one pull request moves an image in every Dockerfile at once. A `docker-compose` entry covers the dev compose images and an `npm` entry covers `/site`, grouping its minor and patch updates. Every entry keeps the 7 day cooldown.
3. **The `pins` check keeps them honest.** It fails when:
   - a `FROM` is neither an earlier stage, `scratch`, nor a literal `image:tag@sha256:digest`;
   - one image name appears at two versions (the tag up to its first `-`, so `golang:1.27.4-bookworm` and `golang:1.27.4-alpine3.24` agree);
   - one tag appears with two digests;
   - a compose image is not pinned by digest;
   - a directory with a Dockerfile or a compose image is missing from `.github/dependabot.yml`;
   - the Dockerfiles disagree on the pinned `# syntax=` frontend.
4. **Still bumped by hand**, because Dependabot does not read them: the `# syntax=` line, the act image in `.actrc` (pinned to a dated tag and digest) and the `utility-image` in `ci.yml`.

### Security group

The `security` bake group blocks like any other check.

- **govulncheck** `v1.10.0`, installed with `go install`, which the Go checksum database verifies. The vulnerability database comes from `https://vuln.go.dev/vulndb.zip` through `ADD`; BuildKit checks that URL on every build, so a database update reruns the scan and an unchanged one reuses the cache. The scan itself runs with `--network=none` over the module's non-test packages, the standard library of the pinned Go included, and fails on any reachable vulnerability. The same zip works for an offline mirror.
- **betterleaks** `v1.10.1` scans the build context, which is the repository minus what `.gitignore` excludes, so `.env` files and `.tmp/` never reach the builder. The config is passed with `--config .gitleaks.toml` rather than auto-loaded. `--redact` keeps any secret it finds out of CI logs, and validation stays off, so nothing is sent anywhere. The allowlists in `.gitleaks.toml` cover `env.NAME` references, published dev-only defaults, credential URIs for throwaway test servers on loopback, and the generic rules in Go test files. The provider-specific rules still apply to tests, so a made-up token they flag, such as the GitHub token in the PII plugin's fuzz seeds, gets its own entry matched by exact value and path.
- **trivy** `0.76.2` checks its database for updates on every Bake run, then scans offline. It runs `rootfs --pkg-types os` on the `api`, `ui` and `site` runtime images, which bake passes in as named contexts, and `fs` on `site/package-lock.json`. Fixed HIGH and CRITICAL findings fail the build unless `dev/security/.trivyignore.yaml` holds an unexpired exception (see Consequences); findings with no released fix are reported nowhere, since nobody can act on them. Go modules are left to govulncheck.
- **Runtime images upgrade their Alpine packages.** The API, UI and site `runtime` stages run `apk upgrade`, and bake rebuilds those stages on every run. This picks up Alpine fixes released between base image rebuilds. It cannot move nginx itself, which the site base image pins to the nginx.org package version it was built with.
- **`npm audit signatures`** runs right after `npm ci` in the site `deps` stage, the dashboard `ui-assets` stage and the `dashboard-e2e` test stage.
- `ci.yml` runs the security checks daily on `main`, as part of the full workflow on Mondays and on their own on other days.

### Distribution evidence (December 2026 amendment)

- The [image scan](../../dev/security/Dockerfile) keeps one locked Trivy database cache per BuildKit builder, shared by worktrees. Only its metadata goes into a layer to invalidate the offline scan when advisories change. The same build exports the two runtime CycloneDX reports to `.tmp/sbom/`; hosted CI retains them as `runtime-sboms`. The UI supplies a component inventory from Vite's bundled modules and the separately embedded fonts, not the entire npm installation. Local SBOMs do not require a registry.
- Both runtime images carry `/usr/share/doc/inland/notices`. `go list -deps` supplies the exact module directories (including replacements) for collection. `go-licenses save` was evaluated but fails on licenses it cannot classify: we copy notice texts without classifying or refusing licenses. Vite's `build.license` collects bundled npm texts, and the dashboard includes Bifrost's own notices. Alpine's installed package metadata identifies versions, licenses and source commits; its SPDX text package supplies the license texts. These files travel with image exports. There is no separate release archive workflow.
- Each scanner also runs an [offline negative control](../../dev/security/controls.sh) against synthetic source, package metadata, a fake token or disposable workflow. A scanner error does not count as a finding.

### Other checks

- `go mod tidy -diff` in the `api-lint` stage. It needs the network, because tidy also reads modules that only dependencies' tests import, which the `deps` stage does not download.
- A `dockerfile-<target>` check for every Dockerfile through BuildKit's `call = "check"`; any warning fails it.
- shellcheck, which ships in the pinned actionlint image, on every `*.sh` file.
- lychee `0.24.2` in bake (`--offline --include-fragments` over every Markdown file). `docs.yml` is removed.
- `-shuffle=on` in the bake test stages and in the host `task test` tasks.

## Consequences

- Breaking for local builds: the bake `*_IMAGE` variables and build args are gone, so `--set '*.args.GO_IMAGE=...'` no longer overrides a base image. Edit the `FROM` lines instead.
- A base image bump touches several files. Dependabot's grouped pull request edits all of them; a hand edit that misses one fails `pins`.
- `task bake` now builds the `api`, `ui` and `site` runtime images inside the `check` group, because trivy scans them, and it needs network for the Go vulnerability database, the trivy database and the npm registry keys.
- The runtime base digests remain pinned, but the final Alpine package versions follow the stable branch's repositories at bake time. The same source revision can build different runtime images after Alpine publishes an update.
- A newly published advisory can turn an unrelated pull request red. Fix it with a bump. When no fixed image exists yet, `dev/security/.trivyignore.yaml` takes an exception scoped to the package version, with an `expired_at` a few weeks out, after which the finding fails again. The first entries cover nginx 1.30.6, fixed upstream on 2026-11-18 but not yet in any `nginx-unprivileged` image. govulncheck has no ignore file; a finding with no fixed version needs a code change or an ADR that accepts the risk.
- A customer running `trivy image` on Inland images will also see Go module advisories in code Inland cannot reach, which this gate ignores.
- `.gitleaks.toml` names betterleaks rules, so gitleaks itself no longer loads it.
- Publishing attestations and signing still wait for the first published image ([ADR-0015](0015-kubernetes-helm-chart.md)).
