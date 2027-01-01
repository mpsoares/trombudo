# Publish per-tenant settings (`OP-02`)

Status: built
Scope: `[operator]` `[backend]` `[infra]` `[docs]`
Depends on: OP-CLOUD, OP-01, OP-05
Locks: none
Contract impact: none

**Baseline (2027-01-01, main at 5e12fa6)** — `operator/src/TrombaOperator/Program.cs` runs in Kubernetes. See [tenant administration](tenant-admin.md) for existing lifecycle operations and isolation.

## 1. Objective

Apply versioned settings independently of Operator availability.

## 2. Scope

Limit changes to publish per-tenant settings within the scopes above. No cross-project references, tenant content access or upstream CLI edits.

## 3. Rules

Keep cluster inventory authoritative. Publish one validated, non-secret JSON document per installation via Helm ConfigMap or dedicated Compose volume mounted read-only in the portal. Include schema version, revision and target installation. Validate before atomic replacement. Compare expected revision and serialize changes per tenant. Never upgrade the installed chart to change settings. Last valid policy survives restarts. Managed startup without valid settings must deny managed features. Unmanaged installations keep current defaults.

## 4. Data, endpoints and jobs

Private Operator PUT /api/companies/{name}/policy accepts schemaVersion 1, installation, revision (expected current plus one) and displayName. The first field managed here is a display label. Module and AI settings follow in OP-03 and OP-04. Owner publishes, Operations can see the desired document and applied revision through GET /api/companies. The portal reads policy.json and retains a validated last-good copy on its own volume. Its readiness response carries X-Tromba-Policy-Revision for Compose. Helm uses a revision annotation and rollout readiness. No new public routes, tables or jobs.

## 7. UI, access and audit

Company settings show desired and applied revisions, validation errors and retry. Owner writes, Operations reads. Record actor, target and revisions. No portal callback or shared assemblies.

## 9. Docs to update

Update docs/operator.md and document any new storage or jobs in plan/ARCHITECTURE.md.

## 10. Acceptance criteria

1. Reject stale, incompatible and wrong-company documents without changing live settings.
2. Stop Operator and restart portal with last good settings. Verify another tenant and unmanaged defaults are unchanged.
3. Retry a failed deployment with the same revision without duplicating audit success.

## 12. As built

The display label exercises the document path before module controls. Helm publishes a ConfigMap with the installed chart and reports a confirmed revision after the backend rollout is ready. Compose uses an optional managed override, a shared directory and the readiness header. Repeated local publication returns 204 without a second write. An already-applied Helm revision returns 409. Each request remains visible in access audit. An unavailable installation shows no confirmed revision.
