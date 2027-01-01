# Resource quotas and retention (`OP-08`)

Status: planned
Scope: `[operator]` `[backend]` `[infra]` `[docs]`
Depends on: OP-CLOUD, OP-02
Locks: migrations, portal-contract
Contract impact: Review affected CLI surfaces under the lock before coding. Add a dated contracts/ note for any change.

**Baseline (2027-01-01, main at 5e12fa6)** — `operator/src/TrombaOperator/Program.cs` runs in Kubernetes. See [tenant administration](tenant-admin.md) for existing lifecycle operations and isolation.

## 1. Objective

Apply resource ceilings without removing existing data.

## 2. Scope

Limit changes to resource quotas and retention within the scopes above. No cross-project references, tenant content access or upstream CLI edits.

## 3. Rules

Separate CPU, memory and storage from project, user, scan, concurrency, active scan interval, integration and retention limits. Enforce at admission under concurrency. Show over-limit state after downgrade and allow reads. Require explicit retention and deletion policy approval before cleanup.

## 4. Data, endpoints and jobs

No new public API or job is approved here. Specify exact persistence, internal API and job changes before implementation. Keep the portal independent of Operator availability.

## 7. UI, access and audit

Owner previews impact. Operations sees utilization, rejected work and unsupported limits per runtime.

## 9. Docs to update

Update docs/operator.md and document any new storage or jobs in plan/ARCHITECTURE.md.

## 10. Acceptance criteria

1. Race the last available slot and verify only one operation succeeds.
2. Lower limits below usage and verify no automatic deletion or cross-tenant impact.
