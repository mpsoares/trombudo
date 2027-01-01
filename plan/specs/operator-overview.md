# Fleet dashboard (`OP-06`)

Status: planned
Scope: `[operator]` `[docs]`
Depends on: OP-CLOUD, OP-05
Locks: none
Contract impact: none

**Baseline (2027-01-01, main at 5e12fa6)** — `operator/src/TrombaOperator/Program.cs` runs in Kubernetes. See [tenant administration](tenant-admin.md) for existing lifecycle operations and isolation.

## 1. Objective

Show aggregated health, version, AI spend and operational alerts.

## 2. Scope

Limit changes to fleet dashboard within the scopes above. No cross-project references, tenant content access or upstream CLI edits.

## 3. Rules

Use installation metadata and aggregate counters only. Show observation time, stale and unavailable states. Include backup failures, certificate expiry, failed jobs, capacity and anomalous spend when available.

## 4. Data, endpoints and jobs

No new public API or job is approved here. Specify exact persistence, internal API and job changes before implementation. Keep the portal independent of Operator availability.

## 7. UI, access and audit

Support and Operations see permitted health and maintenance details. Restrict costs to Finance and Owner.

## 9. Docs to update

Update docs/operator.md and document any new storage or jobs in plan/ARCHITECTURE.md.

## 10. Acceptance criteria

1. Simulate stale and failed tenants alongside healthy ones. Counts reconcile.
2. Verify no findings, project identifiers or unauthorized costs appear.
