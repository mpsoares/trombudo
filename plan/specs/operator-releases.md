# Controlled upgrades (`OP-09`)

Status: built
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

Use the existing private, managed Kubernetes Operator and its PostgreSQL
database. Store immutable JSON plans in upgrade_plans (UUID primary key,
creation time, document). Add nullable operations.rollout_id referencing
the plan and a unique index on (rollout_id, company) for planned operations.
The existing operation identity, lock, outcomes and startup interruption
handling remain authoritative. No new public API, job or portal dependency.

GET /api/companies/rollouts lists recent plans with their operation results.
POST to the same route saves a previewed selection and UTC start and end.
POST /api/companies/rollouts/{id}/next/{name} admits only the next named
company. Require managed Owner or Operations, audit each request and use
the same backup, lock and Helm path as manual upgrades. Require fresh
confirmation after an interruption. Do not retry failed steps automatically.

The first selected company is the canary. Beta, Preview and Stable are
ordered deployment groups for the same bundled release. Pin its full
version and chart SHA-256, verify chart metadata and recheck source version,
namespace UID, readiness and window before work. Check the window again
after backup before applying the upgrade. Never interrupt a running migration.

## 7. UI, access and audit

Operations previews versions and schedule and sees per-company results. Preserve current manual upgrade path.

## 9. Docs to update

Update docs/operator.md and document any new storage or jobs in plan/ARCHITECTURE.md.

## 10. Acceptance criteria

1. A failed canary prevents the next batch. A failed backup prevents upgrade.
2. Restart during a batch and verify completed tenants are skipped and interrupted work is visible.

## As built

The managed Kubernetes dashboard lists 20 recent plans and advances one
explicitly confirmed company per request. A channel is a deployment group,
not a source of prerelease images. The release tag must be immutable in the
registry. Only the bundled chart has a pinned digest. A failed or interrupted
step stops its plan. Recovery uses the manual path and a new plan for the
remaining eligible installations. No scheduled execution or rollback.
