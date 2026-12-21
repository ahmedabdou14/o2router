# ADR-0011: Container base images and Docker Bake CI

Status: Accepted. Superseded in part by [ADR-0017](0017-literal-image-pins-and-security-checks.md) (base image pins)
Date: 2026-11-25

## Context

One root `Dockerfile` built the gateway and the dashboard together from floating base image tags, and CI ran `go test`, `golangci-lint` and `node ui/build.mjs` on the runner host. Local checks, `task act` and GitHub Actions could disagree, and nothing bounded the BuildKit cache. Legacy issues carried here: per-target cache scopes (#241), one place per base image pin (#243), a cache GC bound (#299) and a base image evaluation (#387).

## Decision

### Build layout

- One Dockerfile per component: `cmd/inland/` (headless gateway, no Node stage), `cmd/inland-ui/` (dashboard), `dev/mock-upstream/`, `examples/custom-image/`, `site/`, and `dev/workflows/` for repository checks. Each has its own `Dockerfile.dockerignore` (`site/` keeps `.dockerignore` in its own context). The root `Dockerfile` is removed.
- [docker-bake.hcl](../../docker-bake.hcl) names every build. Test, lint and check targets run their checks while they build and export only cache (`type=cacheonly`), so a green build is a passing check. The `check` group runs them in parallel; the `images` group builds the four runtime images.
- Go tests and lint run on Debian bookworm (glibc) with `-race`, `GOTOOLCHAIN=local`, and `--network=none` after a `deps` stage has downloaded and verified the module graph into a layer. The gateway binary is built on Alpine because it links libc through cgo (SQLite) and its runtime is musl. The dashboard binary is built with `CGO_ENABLED=0` and runs anywhere.
- The dashboard Dockerfile fetches the pinned Bifrost UI (`node ui/build.mjs --fetch-only`) in its own `ui-upstream` stage, so an overlay edit rebuilds only `ui-assets`. `IS_ENTERPRISE=false` stays set.
- `custom-image` builds `examples/custom-image/main.go` in a fresh module that requires Inland through a local `replace`. It fails if the example imports an Inland `internal/` package, and it carries Inland's own `replace` directives, which Go does not apply outside the main module.
- `--mount=type=cache` IDs are per target and per kind (`inland-go-api-test`, `inland-go-api-lint`, `inland-go-api-build`, and so on), so parallel test, lint and build stages never wait on one Go build cache.

### Base image pins

_Superseded by [ADR-0017](0017-literal-image-pins-and-security-checks.md): Dependabot could not read these pins, so they never updated. Each Dockerfile now pins its images in literal `FROM` lines, and `pins` checks that they agree._

- Each base image is a `variable` in `docker-bake.hcl`, pinned by tag and `@sha256:` digest. Bake passes them as build args. The Dockerfiles repeat them as `ARG` defaults only so that plain `docker build` and Compose keep working.
- The `pins` target fails when a Dockerfile default differs from its bake variable, or when the Dockerfiles disagree on the pinned `# syntax=` frontend. Dependabot watches the Dockerfiles but cannot read the bake file, so a Dependabot bump fails `pins` until the same digest is copied into `docker-bake.hcl`.

### Base image choice (#387)

| Option | Gateway (cgo SQLite) | Dashboard (pure Go) | Healthcheck | Verdict |
|---|---|---|---|---|
| Digest-pinned Alpine | musl build, `mattn/go-sqlite3` bundles SQLite so no system library is needed | static binary | busybox `wget` on `/livez` | Taken |
| Distroless (`static`, `base`) | needs a glibc build and `distroless/base` | `distroless/static` | no shell; needs a binary probe | Later, with the probe below |
| Chainguard (`static`, `glibc-dynamic`) | as distroless | as distroless | no shell; needs a binary probe | Not taken: free images carry only `latest`, so every pin bump is a moving target with no version in the tag |
| `scratch` | not possible with dynamic cgo | possible with a CA bundle copied in | needs a binary probe | Not taken now |

Alpine keeps a shell for operators and a working `HEALTHCHECK` today, at a few megabytes over distroless. Runtime images run as `USER 1000:0` (the mock as `65534`) with `HEALTHCHECK` probing `/livez` (the mock probes `/health`), and Compose relies on those instead of its own healthchecks.

A built-in probe (`inland -healthcheck`, `inland-ui -healthcheck`) would let both images drop the shell. `cmd/inland` parses Bifrost's own flag set, so the flag has to be handled before Bifrost sees the arguments. It is worth doing when an image moves to distroless; until then `wget` costs nothing extra because busybox is already in the image.

### Cache and CI (#241, #299)

- CI runs the `check` group's subgroups on separate runners to bound cold-build resource use. The delivery job also builds `images`; `ci-success` requires the matrix to pass. Outside act it adds [.github/bake-gha-cache.hcl](../../.github/bake-gha-cache.hcl), which gives each target its own GitHub Actions cache scope (`mode=max`, `ignore-error=true`). `buildkit-cache-dance` carries the Go build cache mounts between runs, keyed by subgroup and `go.sum`. Under act (`ACT` set) both caches are skipped, because act has no cache service for BuildKit.
- GitHub evicts the Actions cache by least recent use at the repository limit, and runners are discarded after each job, so CI needs no further bound.
- Local caches are bounded by `task bake:prune` (`docker buildx prune --max-used-space`, `KEEP=20gb` by default). For an automatic bound, set the BuildKit garbage collection limit of the builder (`builder.gc` in the Docker daemon settings, or the worker `gc` settings in `buildkitd.toml` for a `docker-container` builder) to the same size.
- `actionlint` and `zizmor` (`1.33.1`, offline) run from digest-pinned images as the `actionlint` and `zizmor` targets, in the `workflows` group that `check` includes. Every action in the workflows is pinned by commit SHA.

## Consequences

- Breaking: `docker build .` and `--target inland-ui` no longer work. Build with `docker buildx bake api` or `ui`, or `docker build -f cmd/inland/Dockerfile .` and `-f cmd/inland-ui/Dockerfile .`.
- `task bake` is the local equivalent of CI, and `task ci` ends with it.
- Gateway tests run on glibc while the shipped binary links musl. A musl-only behavior difference would not show in `api-test`; the `api` image build still compiles and links the binary.
- The site initially took only the OpenAPI context. It now consumes the scoped inputs in the `_site` target and checks the rendered API contract and [brand asset parity](../../site/scripts/verify-dist.mjs) before exporting or serving the site. Private operator datasheets stay outside those contexts: [prepare the public catalog](../../site/model-catalog.md) before building an install-specific site.
