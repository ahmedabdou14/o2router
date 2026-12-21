# Third-Party Notices

O2 Router itself is licensed under [LICENSE](LICENSE). Third-party software included with or embedded by O2 Router remains under its own license. The Apache-2.0 and other open-source licenses listed below cover those third-party components only, not O2 Router.

## Embedded gateway engine and dashboard base

- **Bifrost OSS** (`github.com/maximhq/bifrost`, Apache License 2.0): O2 Router embeds unforked Bifrost OSS Go modules at the exact commit pinned in [go.mod](go.mod) (`v2.9.2-0.20261211132143-0908e823d40e`, commit `0908e823d40ed864b13ae7c869301353cbe5f7ac`) and builds the dashboard bundle from the matching upstream UI commit pinned in [dashboard/web/upstream.json](dashboard/web/upstream.json) with `IS_ENTERPRISE=false`. Upstream Bifrost's `LICENSE` and `THIRD_PARTY_NOTICES.md` are preserved in the dashboard build output and container images alongside `Bifrost-CHANGES.txt`, which lists every build-time patch and overlay file applied under Apache-2.0 Section 4(b).
- **maximhq/mcp-go** (`github.com/maximhq/mcp-go`, MIT License): Required by the pinned Bifrost client via the `replace` directive in [go.mod](go.mod) for `github.com/mark3labs/mcp-go`.

## Upstream Bifrost Go notices carried into gateway builds

From upstream Bifrost's `THIRD_PARTY_NOTICES.md` at the pinned commit:

- **`framework/migrator/migrator.go`**: Portions derived from [go-gormigrate/gormigrate](https://github.com/go-gormigrate/gormigrate) (`MIT License`, `Copyright (c) 2016 Andrey Nering`).
- **`github.com/cyphar/filepath-securejoin`**: Dual-licensed (mostly BSD-3-Clause, subset of files MPL-2.0 per package `COPYING.md`). Used unmodified as a Larger Work under MPL-2.0 Section 3.3. Source: <https://github.com/cyphar/filepath-securejoin>.
- **`github.com/hashicorp/go-version`**: Licensed under MPL-2.0, Copyright IBM Corp. Used unmodified as a Larger Work under MPL-2.0 Section 3.3. Source: <https://github.com/hashicorp/go-version>.
- **`dompurify`** (UI): Dual-licensed `MPL-2.0 OR Apache-2.0`; upstream Bifrost elects Apache-2.0.

## Embedded rules, test vectors, and self-hosted fonts

- **Betterleaks secret detection rules** (MIT License): Derived rules embedded in [plugins/pii/secretrules_gen.go](plugins/pii/secretrules_gen.go).
- **Google Wycheproof test vectors** (Apache License 2.0): Cryptographic verification test vectors under `internal/oidcutil/testdata/wycheproof/`.
- **Archivo Variable and Fragment Mono fonts** (SIL Open Font License 1.1): Self-hosted in `site/` and copied into the dashboard bundle by [dashboard/web/build.mjs](dashboard/web/build.mjs) together with their `OFL.txt` license files.

## Full distribution notices in container images

Container images built from [cmd/o2router/Dockerfile](cmd/o2router/Dockerfile) and [cmd/o2router-ui/Dockerfile](cmd/o2router-ui/Dockerfile) ship this file alongside `LICENSE` in `/usr/share/doc/o2router/` and collect complete third-party notices under `/usr/share/doc/o2router/notices/`:

- `/usr/share/doc/o2router/notices/go/`: Go standard library license (`Go-LICENSE`), `modules.txt`, and upstream license/notice files collected by [dev/security/go-notices.sh](dev/security/go-notices.sh).
- `/usr/share/doc/o2router/notices/alpine/`: Alpine package inventory (`packages.json`) and source references (`SOURCES.txt`) collected by [dev/security/alpine-notices.sh](dev/security/alpine-notices.sh), plus SPDX texts in `/usr/share/spdx/text/`.
- `/usr/share/doc/o2router/notices/ui/` (dashboard image): bundled npm licenses (`npm.json`), upstream `Bifrost-LICENSE`, `Bifrost-THIRD_PARTY_NOTICES.md`, `Bifrost-CHANGES.txt`, and CycloneDX SBOM (`ui.cdx.json`).
