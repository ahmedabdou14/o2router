# Security Policy

## Reporting a Vulnerability

Please report security vulnerabilities privately through [GitHub Private Vulnerability Reporting](https://github.com/ahmedabdou14/o2router/security/advisories/new). Do not open a public GitHub issue or pull request for an unpatched security vulnerability.

Include as much of the following as you can:

- The affected component (gateway, dashboard, plugin, Helm chart, or Dockerfile) and exact commit SHA or build version.
- Minimal reproduction steps or a proof of concept.
- Expected impact, affected threat boundary, and any suggested mitigation.

Never include live API keys, bearer tokens, cookies, TLS private keys, or confidential prompts in a report.

## Scope

This policy covers O2 Router itself (`gateway/`, `edge/`, `cluster/`, `plugins/`, `dashboard/`, `cmd/`, `charts/o2router/`, and the container build files in this repository).

O2 Router embeds unforked [Bifrost OSS](https://github.com/maximhq/bifrost) at the commit pinned in [go.mod](go.mod) and [dashboard/web/upstream.json](dashboard/web/upstream.json). If an issue originates in upstream Bifrost, report it to O2 Router via private advisory so we can coordinate an upstream fix and pin update, or report it directly through Bifrost's own security process.
