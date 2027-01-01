# Controlled upgrades (`OP-09`)

Status: planned
Scope: `[operator]` `[infra]` `[docs]`
Depends on: OP-CLOUD, OP-05
Locks: none
Contract impact: none

**Baseline (2027-01-01, main at 5e12fa6)** — `operator/src/TrombaOperator/Program.cs` runs in Kubernetes. See [tenant administration](tenant-admin.md) for existing lifecycle operations and isolation.

## 1. Objective

Roll out versions in stages with maintenance windows.

## 2. Scope

Limit changes to controlled upgrades within the scopes above. No cross-project references, tenant content access or upstream CLI edits.

## 3. Rules

Group by Stable, Preview and Beta. Require pinned compatible chart and image, explicit selection and a successful backup per tenant. Respect existing single-operation lock. Stop after failed canary. Never roll back migrated databases automatically.

## 4. Data, endpoints and jobs

No new public API or job is approved here. Specify exact persistence, internal API and job changes before implementation. Keep the portal independent of Operator availability.

## 7. UI, access and audit

Operations previews versions and schedule and sees per-company results. Preserve current manual upgrade path.

## 9. Docs to update

Update docs/operator.md and document any new storage or jobs in plan/ARCHITECTURE.md.

## 10. Acceptance criteria

1. A failed canary prevents the next batch. A failed backup prevents upgrade.
2. Restart during a batch and verify completed tenants are skipped and interrupted work is visible.
