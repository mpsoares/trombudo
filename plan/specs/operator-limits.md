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

No new public API or job is approved here. Keep the portal independent of Operator availability.

### Proposed admission design

Extend the optional schema 1 policy with per-installation limits. Use existing
Owner publication, revision validation and last-good policy persistence. A
missing limit adds no restriction. Do not assign new commercial values from
the plan name. Separate runtime resource constraints from application counts.
Never shrink a volume or enable cleanup during a policy change.

Check positive growth inside the database transaction that saves a project,
activates a user or enables a project integration. Serialize checks for the
same resource with a transaction-scoped PostgreSQL advisory lock in the
tenant database. Include implicit project creation by scan ingestion. Allow
reads, deactivation and unrelated edits when existing counts exceed a limit.

For scan uploads, use database transaction locks for simultaneous admissions
and count accepted work by server time in UTC months. A duplicate upload or
rolled-back transaction consumes no additional allowance. Return HTTP 429
ProblemDetails on POST /api/v1/scans when a configured limit blocks growth.
The CLI request and successful response formats stay unchanged. Document
the additional rejection in contracts/ before shipping.

Proposed persistence is one tenant-local PostgreSQL table
`resource_quota_months` keyed by UTC month (first day as date), with
`accepted_uploads` as a nonnegative bigint. Increment conditionally in
the ingestion transaction. Do not count client-provided ScannedAt values,
reconstruct usage from retained scan rows or reset the counter on project
deletion. Start counting when the feature is installed for managed tenants.
Active scans use the existing JobRunner lock and cadence, independently of
upload counts. Project totals use Projects, user totals use active Users,
and integration totals count enabled Teams and Azure DevOps connections.

The existing private Operator policy PUT and company GET carry optional
limits. A preview compares proposed limits with available totals without
publishing or running a job. Scope any aggregate transport to the specific
installation. Its authorization and transport require owner confirmation.

Retention settings are advisory until separate deletion approval. Keep the
existing cleanup jobs and their schedules unchanged. No project names,
user identities, findings or costs belong in utilization data. Distinguish
unknown utilization from zero and unsupported controls from enforced ones.

## 7. UI, access and audit

Owner previews impact. Operations sees utilization, rejected work and unsupported limits per runtime.

## 9. Docs to update

Update docs/operator.md and document any new storage or jobs in plan/ARCHITECTURE.md.

## 10. Acceptance criteria

1. Race the last available slot and verify only one operation succeeds.
2. Lower limits below usage and verify no automatic deletion or cross-tenant impact.
