# Constraints

Last reviewed: 2026-12-05 by @0xTariq-dev

## Floor (always enforced, no setup required)

- No new suppression comments: `@ts-ignore`, `eslint-disable`, `# noqa`, `# type: ignore`
- No unimplemented stubs: `throw new Error("Not implemented")`, empty `catch {}`
- No skipped or deleted tests without a reason in the commit message
- No secrets in source
- This file does not get weakened to make a change pass

## Enforced with numbers (installed & working)

| Dimension | Rule | Checked by | Runs at |
|-----------|------|-----------|---------|
| Types | Zero type errors | `pnpm run typecheck` | every edit |

## Pending enforcement

| Dimension | Rule | What is needed |
|-----------|------|----------------|
| Lint | Zero errors from our config | Install Biome and wire up the lint script |
| Coverage | Changed lines ≥ current baseline | Install Vitest and its coverage provider, establish a baseline, and wire up a changed-line check in CI |

## Enforced with numbers (need external tools)

| Dimension | Rule | Checked by | Runs at |
|-----------|------|-----------|---------|
| Secrets | No secrets in source | `gitleaks detect --redact` | every edit |
| Security: code | No high findings | `semgrep scan --config p/default --config p/owasp-top-ten` | CI |
| Security: deps | Nothing at high or above | `osv-scanner scan source -r .` | CI |
| Accessibility | Zero critical or serious | `axe $PREVIEW_URL --tags wcag2a,wcag2aa,wcag21aa` | preview deploy |

Every row names the command that produces the verdict. A dimension with a
number and no command in this column is an aspiration, not a constraint.

## Measured, not yet enforced

| Metric | Today | Direction |
|--------|-------|-----------|
| Project coverage | TBD | must not fall |
| Bundle size (main) | TBD | must not grow |
| LCP | TBD | must not exceed |
| CLS | TBD | must not exceed |

## Exceptions

| ID | Rule | Path | Reason | Owner | Expires |
|----|------|------|--------|-------|---------|
| W1 | `no-explicit-any` | `src/legacy/**` | Rewrite tracked in ENG-441 | @0xTariq-dev | 2027-03-05 |
