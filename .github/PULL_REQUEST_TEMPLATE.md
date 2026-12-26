## Summary

- What changed and why.
- Linked issue (if applicable):

## Verification

- [ ] `task test`
- [ ] `task lint`
- [ ] `task dashboard:web` (if UI/dashboard changed)
- [ ] `task site:check` (if site/docs changed)
- [ ] `task bake` (or targeted bake checks)

## Checklist

- [ ] Preserves all Bifrost OSS invariants in `AGENTS.md` (no `BifrostContextKeyIsEnterprise`, no `app/enterprise/`, `IS_ENTERPRISE=false`, offline trust-based licensing).
- [ ] No secrets, tokens, private prompts, or personal emails included.
- [ ] Commits include `Signed-off-by` certifying the DCO and contribution terms in [CONTRIBUTING.md](../CONTRIBUTING.md).
