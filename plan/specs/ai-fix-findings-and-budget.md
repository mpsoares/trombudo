# AI Fix findings and budget consistency (`AI-17`)

Status: built
Scope: `[backend]` `[cli]` `[docs]`
Depends on: AI-14, AI-15 ([AI-assisted fix](ai-assisted-fix.md))
Locks: `portal-contract`
Contract impact: GET findings and budget semantics only. Add `contracts/YYYY-MM-DD-ai-fix-findings-and-budget.md` when implemented. Preserve JSON shapes and status codes.

**Baseline (2026-12-31)** — `main` at `bf62efd`.

## Objective and scope

Make Portal lookup, local diff coverage and budget preflight predictable. Limit changes to `backend/src/Modules/Scanning/AiFix/`, CLI AI Fix code and reporting, affected tests, [AI Fix docs](../../docs/ai-fix.md) and the contract note. Keep `RequireAiFix`, current retention rules and the existing quota coordinator. No migration or new API.

## Rules and acceptance tests

1. **Branch lookup (AI14-R01).** On `GET /api/v1/projects/{slug}/ai-fix/findings`, match the short name and its `refs/heads/` form. Preserve case, full branch paths, explicit ID lookup and revision checks. In `AiFixEndpointsTests`, test both stored forms and exclude unrelated branches. In `AiFixSecurityTests`, confirm auto mode uses the matching Portal finding.
2. **Local coverage (AI15-R06).** In `AiFixGit`, keep separate excerpts for distant changes and merge overlapping windows. Respect existing file, excerpt and byte limits. Report omitted hunks even when none fit. In `AiFixSecurityTests`, change lines 20 and 800 in one file. Verify both excerpts are sent without the intervening source, then lower the budget and assert an omission warning.
3. **Preflight (AI14-R02).** On `GET /api/v1/ai-fix/budget`, return `hasBudget=false` if either monthly balance is at or below `maxOutputTokens`, since every prompt also needs input. Keep existing provider and daily checks. Explain insufficient capacity separately from an unassigned budget. Test both balances below, at and above the threshold. Proposal admission still checks the full prompt.
4. **Consistent usage (AI14-R03).** Read committed totals and pending reservations for the same UTC windows under the existing admission gate. Keep provider calls outside it. In `AiFixQuotaTests`, read the budget while a proposal completes and assert that it counts either the reservation or the committed usage exactly once.

## As Built

Portal branch filters accept both Git names. Budget preflight and admission share the same usage query under the quota gate. The CLI and TUI explain insufficient capacity and report omitted local hunks. See the [contract note](../../contracts/2026-12-31-ai-fix-findings-and-budget.md).
