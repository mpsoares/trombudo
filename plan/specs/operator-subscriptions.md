# Trials and subscriptions (`OP-10`)

Status: planned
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

No new public API or job is approved here. Specify exact persistence, internal API and job changes before implementation. Keep the portal independent of Operator availability.

## 7. UI, access and audit

Owner previews changes to entitlements. Finance sees dates and billing state. No payment credentials stored.

## 9. Docs to update

Update docs/operator.md and document any new storage or jobs in plan/ARCHITECTURE.md.

## 10. Acceptance criteria

1. Replay an event and verify one change. Test renewal at expiry.
2. A downgrade preserves data and records the previous entitlements.
