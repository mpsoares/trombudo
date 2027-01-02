# Regional deployments (`OP-11`)

Status: built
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

No public API or job. Keep the portal independent of Operator availability.
Managed Kubernetes clusters opt in with a regional ID, the local hosting
location, allowed backup and AI locations, a private signing key and
per-peer verification keys. Validate the three selections on the existing
create and publish paths. Preserve existing installations on activation.

Private GET /api/regions returns placement options and imported observations
to Owner and Operations. Owner-only POST /api/regions/export signs local
observations and POST /api/regions/import verifies a trusted peer and
atomically replaces its older snapshot on the private audit volume.
Use region plus namespace UID as identity. Retain only region, UID, slug,
health and observation timestamp. Mark absent observations unknown and
expired observations stale. No remote action, routing or fallback.

## 7. UI, access and audit

Owner selects eligible placement. Operations sees unreachable regions without automatic failover.

## 9. Docs to update

Update docs/operator.md and document any new storage or jobs in plan/ARCHITECTURE.md.

## 10. Acceptance criteria

1. Identical tenant slugs in two regions stay distinct.
2. Reject disallowed placement and confirm an outage does not reroute data.

## As built

Managed Kubernetes only, disabled by default. Regional creation requires
an explicit cluster initial plan and publishes the selected locations in
revision one. Existing tenants retain their policies. The next publication
checks all three locations. This validates declared placement, without
provider verification, migration or traffic control. Owner transfers signed
JSON snapshots manually. Owner and Operations see freshness and last
observed health. Missing updates do not prove an outage.
