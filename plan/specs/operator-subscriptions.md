# Trials and subscriptions (`OP-10`)

Status: built
Scope: `[operator]` `[docs]`
Depends on: OP-CLOUD, OP-03, OP-05
Locks: none
Contract impact: none

**Baseline (2027-01-01, main at 5e12fa6)** — `operator/src/TrombaOperator/Program.cs` runs in Kubernetes. See [tenant administration](tenant-admin.md) for existing lifecycle operations and isolation.

## 1. Objective

Track plan validity, trials and billing state.

## 2. Scope

Limit changes to trials and subscriptions within the scopes above. No cross-project references, tenant content access or upstream CLI edits.

## 3. Rules

Keep commercial records in Operator. Model trial, active, grace and expired states. Agree grace period, downgrade and billing provider before activation. Expiry never deletes tenant data. Deduplicate external events.

## 4. Data, endpoints and jobs

Keep the portal independent of Operator availability. No new public API or job.
Persist the subscription snapshot, processed event IDs and previous
entitlements in subscriptions.json on the private Operator audit volume.
Serialize writes in the single replica and replace the file atomically.
Keep commercial metadata out of the installation policy and portal.

GET /api/subscriptions returns billing state and validity dates to Finance
and Owner. Owner sees a preview of the current and proposed modules.
After a trial or paid period ends, retain access for seven days UTC. At
the end of grace propose Starter. A renewal before confirmation invalidates
the proposal. Require explicit Owner confirmation and the current policy
revision. Preserve tenant overrides, non-commercial fields and data. A
recorded event ID cannot change the subscription a second time.

Owner-only POST /api/subscriptions/{name}/sync takes a subscription ID
for association or refresh and an optional Stripe event ID for import.
POST /api/subscriptions/{name}/confirm requires the expected commercial
version, target plan and policy revision. Fetch the live subscription
again before publishing. Use restricted read-only Stripe access, mapped
price IDs and test mode only in Compose. Bind Kubernetes records to the
namespace UID. Do not retain payment data or raw provider payloads.

## 7. UI, access and audit

Owner previews changes to entitlements. Finance sees dates and billing state. No payment credentials stored.

## 9. Docs to update

Update docs/operator.md and document any new storage or jobs in plan/ARCHITECTURE.md.

## 10. Acceptance criteria

1. Replay an event and verify one change. Test renewal at expiry.
2. A downgrade preserves data and records the previous entitlements.

## As built

Owner links a single-item subscription with a mapped Stripe price and
imports events by ID or refreshes directly. The snapshot is evaluated on
read. Confirmation rechecks Stripe, records previous entitlements and
dispatches the policy change. Applied revision remains the source of truth
for publication. Existing manual plan edits are independent. Finance can
read the summary without subscription IDs or change history. Compose
accepts test keys only. No polling job, webhook or payment writes.
