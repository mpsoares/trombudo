# Docker UAT password (`OP-LOCAL`)

Status: built
Scope: `[operator]` `[backend]` `[infra]` `[docs]`
Depends on: OP-01, OP-05, OP-08
Locks: none
Contract impact: none

## 1. Objective

Let the owner test the existing local installation without an OIDC issuer
or a second factor. Keep private cloud access unchanged.

## 3. Rules

Only explicit Compose Development accepts a password-only Owner. Require
loopback host and origin, throttle sign-in, expire cookies, audit on a
persistent local volume and reject mixed managed configuration. Do not
enable Kubernetes, tenant lifecycle or backup functions. Preserve volumes.

## 4. Data, endpoints and jobs

Extend GET /auth/session with localPassword. Add POST /auth/local for the
password login. Use existing policy publication and audit storage. Provision
the password outside the repository. No new database or job.

The local overlay sets Policy:LocalDevelopment only for the local Docker
Development portal. Keep portal AI limits until the first BYOK allocation.
Reject removal of an existing budget from the cached local policy. Cloud
and managed policies retain the existing budget requirement.

## 9. Docs to update

Update docs/operator.md with the local startup and access steps.

## 10. Acceptance criteria

Verify wrong password, Origin, logout, session, policy editing and refusal
outside Compose Development. Verify the current UAT with existing data.
