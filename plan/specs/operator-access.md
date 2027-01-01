# Private Operator access and audit (`OP-05`)

Status: planned
Scope: `[operator]` `[infra]` `[docs]`
Depends on: OP-CLOUD, OP-01, TENANT-ADMIN
Locks: none
Contract impact: none

**Baseline (2027-01-01, main at 5e12fa6)** — `operator/src/TrombaOperator/Program.cs` runs in Kubernetes. See [tenant administration](tenant-admin.md) for existing lifecycle operations and isolation.

## 1. Objective

Protect managed access before enabling tenant writes.

## 2. Scope

Limit changes to private operator access and audit within the scopes above. No cross-project references, tenant content access or upstream CLI edits.

## 3. Rules

Keep private networking. Use OIDC with MFA enforced by the identity provider. Confirm issuer, claims, role mapping and recovery with owner before coding. Deny unmapped identities. No portal session reuse. Existing private port-forward mode remains separate from managed access. Compose stays read-only until protected.

## 4. Data, endpoints and jobs

No new public API or job is approved here. Specify exact persistence, internal API and job changes before implementation. Keep the portal independent of Operator availability.

## 7. UI, access and audit

Owner administers settings and destructive actions. Operations handles approved maintenance, Support reads health, Finance reads costs. Enforce each permission server-side including downloads. Protect mutations against CSRF. Audit actor, action, tenant, time, outcome and correlation ID without credentials, payloads or backup contents.

## 9. Docs to update

Update docs/operator.md and document any new storage or jobs in plan/ARCHITECTURE.md.

## 10. Acceptance criteria

1. Test anonymous, wrong issuer, missing MFA evidence and every role against direct API calls.
2. A failed login never falls back to private legacy access. Verify logout and expiry.
3. Verify denied and successful mutations produce redacted audit records.
