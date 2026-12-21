# ADR-0014: Repository Layout, Clear Naming, Runnable Profiles, and Nested Taskfiles

Status: Accepted
Date: 2026-11-26

## Context

The layout from [ADR-0006](0006-single-go-module-pluginsdk-and-repo-layout.md) and [ADR-0009](0009-decoupled-ui-and-admin-listener.md) grew in place:

- The gateway was the root package `inland`, so 18 Go files sat next to `go.mod`, `README.md` and the compose and bake files.
- The dashboard was spread over four top-level directories (`uiserver/`, `bff/`, `branding/`, `ui/`) with nothing grouping them.
- Some names did not say what the code does. `front` is edge hardening, `bff` is dashboard sign-in, `uiserver` is the dashboard, and `inlandtest` is a test kit. The YAML keys followed the package names (`front:`, `dashboard:` for sign-in).
- Profiles lived in two places. `examples/profiles/` held reference `inland.yaml` files that were parsed by a test but never booted. `dev/environments/` held one runnable demo with its own runner.
- One flat `Taskfile.yml` held every task, so subsystem tasks (profiles, dashboard, plugins) had no home.

## Options Considered

1. **Leave the layout and only rename.** Smallest diff, but the root stays crowded and the dashboard stays scattered.
2. **Split into several Go modules joined by `go.work`.** Rejected in ADR-0006 for version skew and release overhead; nothing here changes that.
3. **Keep one module and move code into named directories, with clearer names, one profiles directory, and Task `includes:` per subsystem.** Import paths change once; the archtest keeps the boundaries.

## Decision

Option 3.

1. **One root module, no Go files in the root.** `github.com/ahmedabdou14/inland` stays a single `go.mod` with no `go.work`. `internal/archtest` fails when a `*.go` file appears in the repository root.
2. **Directory and import path moves.**

   | Before | After | Package |
   |---|---|---|
   | root (`inland.go` and the rest) | `gateway/` (`inland.go` is `gateway/gateway.go`) | `gateway` |
   | `front/` | `edge/` | `edge` |
   | `uiserver/` | `dashboard/` | `dashboard` |
   | `bff/` | `dashboard/auth/` | `auth` |
   | `branding/` | `dashboard/branding/` | `branding` |
   | `ui/` (`build.mjs`, `upstream.json`, `overlay/`) | `dashboard/web/` | none (Node) |
   | `inlandtest/`, `inlandtest/conformance/` | `testkit/`, `testkit/conformance/` | `testkit` |
   | `examples/profiles/`, `dev/environments/` | `profiles/` | `profiles_test` |

   `cmd/inland/`, `cmd/inland-ui/`, `cluster/`, `plugins/`, `pluginsdk/`, `internal/`, `examples/custom-image/`, `dev/`, `site/`, `openapi/`, `docs/` and `design/` keep their place. `dashboard/web/build.mjs` still writes the bundle to `cmd/inland-ui/ui/`, which `cmd/inland-ui` embeds.
3. **Go identifiers follow the names.** `inland.WithFront` is `gateway.WithEdge`; `FileConfig.Front` and `AdminAPIConfig.Front` are `Edge`; the dashboard's `FileConfig.Dashboard` is `Auth`. Error and log prefixes follow their package (`edge:`, `auth:`, `dashboard:`).
4. **YAML keys.**

   | File | Before | After |
   |---|---|---|
   | `inland.yaml` | `front:` | `edge:` |
   | `inland.yaml` | `admin_api.front:` | `admin_api.edge:` |
   | `inland-ui.yaml` | `front:` | `edge:` |
   | `inland-ui.yaml` | `dashboard:` | `auth:` |

   An old key fails startup with an error naming its replacement. Old keys are found in the parsed YAML before strict decoding, so no Go config type keeps a legacy field and a Go caller still setting one fails to compile. This is the same pattern as the existing `dashboard`, `branding` and `air_gap_ui` errors in `inland.yaml`, which now point at `auth` in `inland-ui.yaml`. `branding:`, `air_gap_ui:` and `egress:` are unchanged. In `/api/inland/status`, the module key `front` is `edge` (also inside `admin_api` and `ui_modules.ui_server`), and `ui_modules.dashboard_bff` is `ui_modules.auth`.
5. **One `profiles/` directory.** Each of `minimal`, `enterprise`, `sovereign`, `openrouter`, `hosted-seller` and `cluster` holds `inland.yaml`, a mock-backed `config.json`, and where it has a dashboard, `inland-ui.yaml`. `cluster/config.json` is a template for Postgres config and logs stores with an encryption key, next to a Valkey bus in `inland.yaml`.
   - `profiles/run.sh` boots any profile locally: it builds the binaries (and the dashboard bundle when missing), maps `/app/data` to `.tmp/profile-<name>`, renders `config.json` against `dev/mock-upstream`, supplies dev-only values for every `env.*` reference, starts the dashboard only when the profile has `inland-ui.yaml`, and prints localhost and Tailscale URLs. It stays bash 3.2 safe for macOS.
   - Committed profiles stay production-safe. Only the `.tmp/` copies change, through `profiles/devcopy`: every non-empty `allowed_cidrs` gains `127.0.0.0/8`, a dashboard `auth` block is turned off so the gateway admin login works without an IdP, a production `egress.ca_file` missing locally is dropped, and the admin listener runs on `127.0.0.1:8081` (`-admin-listen`) for the dashboard. Each change is printed at launch.
   - `profiles/profiles_test.go` checks that no committed allowlist admits loopback and every committed `auth` block is on, decodes every profile strictly, builds every plugin, edge and dashboard section it enables, checks the cluster template, builds every dashboard both as committed and as its local copy, and boots the local copy of every profile that needs no external service against a mock upstream.
6. **Nested Taskfiles.** The root `Taskfile.yml` includes `gateway:`, `dashboard:`, `plugins:`, `profile:`, `dev:` and `site:`, each owned by its directory. Repository-wide tasks stay in the root, and the old names remain as aliases: `test`, `vet`, `lint`, `fmt`, `ui` (`dashboard:web`), `build`, `bench`, `bake`, `bake:images`, `bake:prune`, `workflows`, `dev` (`dev:up`), `down`, `urls`, `ci` and `act`. `task env` and `task env:enterprise` are replaced by `task profile:run` and `task profile:enterprise`.
7. **Boundaries on the new paths.** `internal/archtest` checks that:
   - `plugins/...` never depends on `gateway`, `edge`, `dashboard/...`, Bifrost transports or a sibling plugin;
   - `edge`, `dashboard/...`, `cluster`, `internal/adminrbac`, `internal/cfgutil`, `internal/version`, `internal/oidcutil` and `cmd/inland-ui` depend on no Bifrost module or SQLite;
   - `gateway` and `cmd/inland` never depend on `dashboard/...`;
   - `dashboard/...` and `cmd/inland-ui` build without cgo;
   - `dashboard/web/upstream.json` matches the Bifrost version in `go.mod`;
   - the repository root has no Go files.

## Libraries Evaluated

Nothing new is hand-rolled. Task's built-in `includes:` provides namespaced Taskfiles, so no wrapper script or Makefile is added. `profiles/run.sh` is the existing `dev/environments/run.sh`, generalized. `profiles/devcopy` edits the local copies with the YAML library the module already uses, so `run.sh` needs no `sed -i` (which differs between GNU and BSD) or extra tool.

## Consequences

- This is not backwards compatible. Go callers change `github.com/ahmedabdou14/inland` to `github.com/ahmedabdou14/inland/gateway` (and the other paths above), and `WithFront` to `WithEdge`. Operators rename the YAML keys; the startup errors name the new ones. Anything reading `modules.front` or `ui_modules.dashboard_bff` from `/api/inland/status` reads `modules.edge` and `ui_modules.auth`.
- A profile is now something you can run and that CI boots, not only parse.
- `task --list` groups tasks by subsystem, and a new subsystem adds its own Taskfile instead of growing the root one.
- ADR-0001 to ADR-0013 keep their original wording as historical records; their links point at the new paths.
