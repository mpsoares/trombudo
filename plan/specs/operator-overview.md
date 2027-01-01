# Fleet dashboard (`OP-06`)

Status: built
Scope: `[operator]` `[docs]`
Depends on: OP-CLOUD, OP-05, OP-FLEET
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

Use the existing company and allocation queries only. No new storage or job. Treat the last refresh as stale on failure or after 45 seconds. Reconcile all installations into running, suspended, unavailable and attention groups. Track updates and last failed operations independently. In Compose verify the browser proxy, frontend root and backend readiness separately.

## 7. UI, access and audit

Support and Operations see permitted health and maintenance details. Restrict costs to Finance and Owner.

## 9. Docs to update

Update docs/operator.md and document any new storage or jobs in plan/ARCHITECTURE.md.

## 10. Acceptance criteria

1. Simulate stale and failed tenants alongside healthy ones. Counts reconcile.
2. Verify no findings, project identifiers or unauthorized costs appear.

## 12. As built

The overview uses existing snapshots and the last operation visible to the role. Filterable groups reconcile to the total. Allocation figures are reserved estimates. No source exists for centralized actual spend, certificates, tenant job history or capacity. No additional cluster or tenant privileges are requested. Fleet tests cover grouping, overlap, stale and recovery. AccessTests cover redaction and ComposeTests cover an isolated proxy failure.
