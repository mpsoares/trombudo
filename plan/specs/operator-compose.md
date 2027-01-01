# Run the Operator in Docker for dev and UAT (`OP-01`)

Status: built
Scope: `[operator]` `[infra]` `[docs]`
Depends on: OP-CLOUD, ENV, TENANT-ADMIN
Locks: none
Contract impact: none

**Baseline (2027-01-01, main at 5e12fa6)** — `operator/src/TrombaOperator/Program.cs` runs in Kubernetes. See [tenant administration](tenant-admin.md) for existing lifecycle operations and isolation.

## 1. Objective

Show one local portal and its live readiness without cluster access.

## 2. Scope

Limit changes to run the operator in docker for dev and uat within the scopes above. No cross-project references, tenant content access or upstream CLI edits.

## 3. Rules

Use the existing image and opt-in operator profile. Publish 127.0.0.1:${OPERATOR_PORT:-8090}. Only the explicit Compose mode can listen on the container network. Never register Kubernetes, Helm, backups or database administration there. Keep host and origin checks. No Docker socket, credentials or tenant content. Probe backend /readyz and frontend / (the nginx /health path proxies the backend) with bounded timeouts and redirects disabled. Keep the local portal link usable on partial failure.

## 4. Data, endpoints and jobs

Reuse CompaniesResponse. No storage, new routes or background jobs.

## 7. UI, access and audit

GET /api/companies returns one local entry with no management actions. Keep /healthz independent of portal state. Show Docker Compose and read-only status on the companies page.

## 9. Docs to update

Update docs/operator.md and document any new storage or jobs in plan/ARCHITECTURE.md.

## 10. Acceptance criteria

1. Default Compose excludes the service. Profile builds and starts without kubeconfig.
2. Test healthy, failed, timed out and recovered probes. Reject writes and foreign Host headers.
3. Existing Kubernetes tests pass and default listener stays loopback-only.

## 12. As built

The opt-in profile sets OPERATOR_MODE=Compose. The local dashboard probes the frontend root because nginx delegates /health to the backend. It has no management routes or image version source. Kubernetes is still the default. See ComposeTests and docs/operator.md.
