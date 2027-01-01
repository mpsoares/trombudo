# Regional deployments (`OP-11`)

Status: planned
Scope: `[operator]` `[infra]` `[docs]`
Depends on: OP-CLOUD, OP-07, OP-09
Locks: none
Contract impact: none

**Baseline (2027-01-01, main at 5e12fa6)** — `operator/src/TrombaOperator/Program.cs` runs in Kubernetes. See [tenant administration](tenant-admin.md) for existing lifecycle operations and isolation.

## 1. Objective

Manage isolated regions without automatic data movement.

## 2. Scope

Limit changes to regional deployments within the scopes above. No cross-project references, tenant content access or upstream CLI edits.

## 3. Rules

Retain one private Operator per cluster and scoped credentials. Aggregate only approved metadata by region and installation identity. No shared kubeconfig. Enforce placement for portal, backups and AI independently. Migration requires a separate approved runbook.

## 4. Data, endpoints and jobs

No new public API or job is approved here. Specify exact persistence, internal API and job changes before implementation. Keep the portal independent of Operator availability.

## 7. UI, access and audit

Owner selects eligible placement. Operations sees unreachable regions without automatic failover.

## 9. Docs to update

Update docs/operator.md and document any new storage or jobs in plan/ARCHITECTURE.md.

## 10. Acceptance criteria

1. Identical tenant slugs in two regions stay distinct.
2. Reject disallowed placement and confirm an outage does not reroute data.
