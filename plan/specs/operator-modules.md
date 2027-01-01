# Plans and module controls (`OP-03`)

Status: built
Scope: `[operator]` `[backend]` `[frontend]` `[infra]` `[docs]`
Depends on: OP-CLOUD, OP-02, OP-PLANS
Locks: openapi-client, route:/admin, portal-contract
Contract impact: yes, CLI review and fix routes can return 403. See contracts/2027-01-01-managed-modules.md.

**Baseline (2027-01-01, main at 5e12fa6)** — `operator/src/TrombaOperator/Program.cs` runs in Kubernetes. See [tenant administration](tenant-admin.md) for existing lifecycle operations and isolation.

## 1. Objective

Enforce plan defaults and company overrides across UI, API and jobs.

## 2. Scope

Limit changes to plans and module controls within the scopes above. No cross-project references, tenant content access or upstream CLI edits.

## 3. Rules

Resolve Starter, Professional or Enterprise defaults then explicit overrides, then local opt-outs. Keep core access and existing self-host capabilities. Catalogue scanning, licenses, SLA, War Room, Watchlist, reviews, fixes, triage, reports, integrations, SSO and branding. Mark unavailable features explicitly. Commercial mapping needs approval. Reject conflicting dependencies and lockout of the last admin. No data deletion on disable.

## 4. Data, endpoints and jobs

Private Operator GET /api/module-plans supplies defaults and unavailable options to Owner and Operations. Existing policy JSON adds plan, overrides and resolved modules. Portal reads only generic module permissions, exposing disabledModules through GET /api/v1/auth/config. No new table or job. Core scan, license evaluation and account access remain available. Disable optional features by default for a managed installation without a policy. Preserve cleanup work that enforces retention. See contracts/2027-01-01-managed-modules.md.

## 7. UI, access and audit

Owner sees inherited and effective values and previews changed modules. Portal admin sees read-only ceilings. Check server-side before enqueue and execution, including previously queued work. Document any affected CLI response before implementation.

## 9. Docs to update

Update docs/operator.md and document any new storage or jobs in plan/ARCHITECTURE.md.

## 10. Acceptance criteria

1. Disable a module and verify direct requests, navigation and scheduled work are blocked.
2. Re-enable and verify previous data and local opt-outs survive.
3. An override affects only its target. Unmanaged regression suite passes.

## 12. As built

The Operator resolves defaults and overrides and validates the triage dependency. Starter retains advisory feed configuration. SSO and branding are unavailable. Core scanning, license checks and existing identity modes cannot be disabled. The portal gates optional routes and jobs and rechecks provider access at dispatch. Cleanup and the suppression-expiry part of SlaAlerts continue. Existing aggregate dashboard data and historical records remain. Navigation refreshes on the auth configuration poll. A current portal image and chart are needed before publishing the expanded document.
