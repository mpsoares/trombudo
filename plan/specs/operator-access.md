# Private Operator access and audit (`OP-05`)

Status: built
Scope: `[operator]` `[infra]` `[docs]`
Depends on: OP-ACCESS, OP-IDENTITY, OP-CLOUD, OP-01, TENANT-ADMIN
Locks: none
Contract impact: none

**Baseline (2027-01-01, main at 5e12fa6)** — `operator/src/TrombaOperator/Program.cs` runs in Kubernetes. See [tenant administration](tenant-admin.md) for existing lifecycle operations and isolation.

## 1. Objective

Protect managed access before enabling tenant writes.

## 2. Scope

Limit changes to private operator access and audit within the scopes above. No cross-project references, tenant content access or upstream CLI edits.

## 3. Rules

Keep private networking. Managed mode uses generic OIDC with provider-enforced MFA. Configure the issuer, client ID, secret reference and callback per deployment. Validate the issuer and audience. Identify the actor by issuer and subject. Read only the validated `roles` claim. No email, group, request header or portal session grants access. Reject missing or unknown-only roles. A provider failure never switches modes or grants a session. Compose remains read-only in OP-01.

### Approved permission matrix for managed mode

| Surface | Owner | Operations | Support | Finance |
| --- | --- | --- | --- | --- |
| Company health and version | Yes | Yes | Yes | No |
| Detailed operation history and backup list | Yes | Yes | No | No |
| Start backup and upgrade | Yes | Yes | No | No |
| Create, suspend, resume and remove | Yes | No | No | No |
| Download or delete backup | Yes | No | No | No |
| Change tenant policy or read access audit | Yes | No | No | No |
| Read aggregate spend | Yes | No | No | Yes |

Filter the existing company response for health-only readers. It can include operation errors, management details and removed companies with backups. No role grants portal data browsing. New endpoints require an explicit policy.

### Emergency access

Provide a separate, deliberately selected local sign-in for one emergency account. Both factors must work without the identity provider. Never create a default password or expose enrolment through anonymous registration. Record attempts, successful use, rotation, revocation and each privileged action. Limit attempts and invalidate existing emergency sessions on rotation. No password-only or automatic fallback.

Use a validated ID token with amr=mfa or exact configured acr. Emergency Owner requires a password hash and TOTP seed supplied through separate mounted secrets. Expire after 15 minutes without renewal. Fail closed if neither PostgreSQL nor the dedicated audit volume can durably record access.

## 4. Data, endpoints and jobs

Private routes GET /auth/session, GET /auth/login, OIDC callback /signin-oidc and same-origin POST /auth/emergency and /auth/logout. Keep the portal independent. Store events in tromba_operator.operator_access_audit (id bigint identity primary key, event jsonb not null) with append-only JSON lines on a separate persistent volume when unavailable. No new job. Use a single replica with ephemeral session keys so restart invalidates sessions.

## 7. UI, access and audit

Owner administers settings and destructive actions. Operations handles approved maintenance, Support reads health, Finance reads costs. Enforce each permission server-side including downloads. Protect mutations against CSRF. Audit actor, action, tenant, time, outcome and correlation ID without credentials, payloads or backup contents.

## 9. Docs to update

Update docs/operator.md and document any new storage or jobs in plan/ARCHITECTURE.md.

## 10. Acceptance criteria

1. Test anonymous, wrong issuer, insufficient MFA assurance and every role against direct API calls, including a guessed backup URL.
2. A failed login never falls back to private legacy access. Verify logout and expiry.
3. Verify denied and successful mutations produce redacted audit records.
4. With the issuer offline, verify that one local factor fails and both valid factors allow only the approved emergency actions. Check throttling, expiry, rotation and audit.
5. Verify the Support response excludes operation errors, deleted tenants and backup metadata. Finance alone cannot list companies.
6. Verify missing managed configuration cannot silently select legacy mode. Existing private Kubernetes and read-only Docker installations remain usable.

## 12. As built

The managed mode is opt-in. AccessTests exercise the role matrix, signed-token claim projection, HTTP authorization, emergency login, throttling, rotation, audit failure and ticket duration. Audit history is read from the database and volume by the infrastructure owner. No web audit viewer or automatic replay is included. Rotation and revocation are detected on use. The single process holds the attempt and TOTP replay counters. See docs/operator.md for deployment and restart behavior.
