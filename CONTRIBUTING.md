# Contributing to O2 Router

Bug reports, reproducible test cases, and feature discussions are welcome via GitHub Issues. For security vulnerabilities, see [SECURITY.md](SECURITY.md) instead of opening a public issue.

## Before Opening a Pull Request

Open an issue first for non-trivial changes so we can confirm scope and architectural fit before you invest time in implementation. Read [AGENTS.md](AGENTS.md) and the relevant [ADRs](docs/adr/README.md) before modifying code.

Key invariants that every change must preserve:

- Keep [LICENSE](LICENSE) and [charts/o2router/LICENSE](charts/o2router/LICENSE) intact and keep licensing offline (no license keys, activation, software replica limits, or licensing telemetry).
- Preserve all Bifrost OSS invariants in [AGENTS.md](AGENTS.md) (never set `BifrostContextKeyIsEnterprise`, never create `dashboard/web/overlay/app/enterprise/`, keep `IS_ENTERPRISE=false`, keep plugins decoupled from `gateway` and other plugins, and preserve hook symmetry and single settlement).
- Write focused behavioral and edge-case tests rather than coverage padding.
- Run the verification checks in [AGENTS.md](AGENTS.md#checks-before-a-pr-or-merge) (`task test`, `task lint`, `task dashboard:web`, `task site:check`, and `task bake`).

## Contribution License Terms

O2 Router is source-available under [LICENSE](LICENSE), not an OSI-approved open-source license. Because the repository's default outbound license restricts production scale without a paid agreement, pull requests require an explicit inbound license grant and Developer Certificate of Origin sign-off (`git commit -s`).

By opening a pull request you agree that:

1. You keep the copyright in your contribution.
2. You grant the O2 Router copyright holders and their successors a perpetual, worldwide, non-exclusive, royalty-free, irrevocable license to use, copy, modify, distribute, and sublicense your contribution under the O2 Router Source-Available License or any other terms, including paid agreements.
3. You grant them and everyone who receives O2 Router from them a matching patent license for claims your contribution infringes alone or combined with O2 Router.
4. The contribution is your original work or you have the right to submit it, including any required employer permission, and you have identified any third-party material and its license.
5. Your `Signed-off-by` line certifies the [Developer Certificate of Origin 1.1](https://developercertificate.org/) and your agreement to these terms.

These terms are the separate agreement referred to in Section D.6 of the GitHub Terms of Service.
