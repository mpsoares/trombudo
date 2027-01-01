# Cloud AI budgets (`OP-04`)

Status: planned
Scope: `[operator]` `[backend]` `[frontend]` `[infra]` `[docs]`
Depends on: OP-BYOK, OP-PLANS, OP-CLOUD, OP-02, OP-03, AI-FIX
Locks: migrations, openapi-client, route:/admin, portal-contract
Contract impact: Review affected CLI surfaces under the lock before coding. Add a dated contracts/ note for any change.

**Baseline (2027-01-01, main at 5e12fa6)** — `operator/src/TrombaOperator/Program.cs` runs in Kubernetes. See [tenant administration](tenant-admin.md) for existing lifecycle operations and isolation.

## 1. Objective

Bound managed AI spend per tenant, workload and fleet.

## 2. Scope

Limit changes to cloud ai budgets within the scopes above. No cross-project references, tenant content access or upstream CLI edits.

## 3. Rules

Reserve monthly UTC allowances for Review, Fix and Triage separately. Allocate tenant ceilings from the fleet budget before publishing, never double-allocate during reductions or outages. Preserve developer caps and separate Fix and CI ledgers. Apply the lowest remaining applicable limit, including concurrent reservations. Use integer tokens and fixed-point currency, versioned per-model input, cached and output prices. Reject unpriced managed models. Reconcile exactly once and keep uncertain charges reserved. Separate BYOK usage from platform spend. Never export prompts, patches or keys.

## 4. Data, endpoints and jobs

BYOK only. No platform key or billing. The Operator reserves each installation's monthly EUR ceiling in its persistent audit volume before publication. Owner and Finance can read monthly totals at GET /api/ai-allocations. Policy revisions carry the UTC month, workload limits and model rates per million tokens. Raising a ceiling is a top-up expiring at month end. Manual triage has no model calls. Per-tenant aggregate and outstanding reservations persist next to the last good policy. GET /api/v1/admin/ai-costs requires RequireAdmin. No new database table or background job. Existing provider outcomes cover refusals. See contracts/2027-01-01-byok.md.

## 7. UI, access and audit

Owner sets allowed models, provider mode, token and cost caps, expiring credits and emergency pause. Finance reads spend, forecast and history. Show pause propagation and stale tenants. Notify once at 70, 90 and 100 percent. Confirm currency, BYOK attribution and outage rules before implementation.

## 9. Docs to update

Update docs/operator.md and document any new storage or jobs in plan/ARCHITECTURE.md.

## 10. Acceptance criteria

1. Concurrent calls cannot overspend or borrow from CI. Zero cap and pause prevent new provider calls.
2. Test UTC reset, credit expiry, missing usage, cached cost, duplicate settlement and price changes.
3. Verify totals across two tenants including an offline tenant and BYOK. Preserve CLI compatibility.
