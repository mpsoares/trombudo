# Operator Developer Sandbox (`OP-12`)

Status: built
Scope: `[operator]` `[infra]` `[docs]`
Depends on: OP-10, OP-11, OP-LOCAL, OP-SANDBOX
Locks: none
Contract impact: none

**Baseline (2027-01-02, main at e8e2518)** — Docker UAT supports a local
Owner, but subscription sync contacts Stripe and regional management
requires a managed Kubernetes cluster.

## 1. Objective

Exercise both workflows in Docker without provider credentials or a cluster.

## 2. Scope and rules

Require explicit OPERATOR_SANDBOX=true, Compose, Development and LocalPassword.
Reject activation elsewhere. Keep real UAT and demo screens separate.
Reuse subscription, policy, placement and signature checks. Simulate provider
state, a clock and regional observations. No remote calls from sandbox actions.

## 4. Data

Use a private temporary directory per demo, a process-local clock and
ephemeral per-region signing keys. Reset and restart discard the demo.
Serialize commands. Never use portal mounts, real policies or billing records.

## 5. Private endpoints

Owner only. GET /api/sandbox returns SandboxView. POST /api/sandbox accepts
SandboxAction for trial, payment, renewal, cancellation, advancing time,
confirmation, placement, outage, signed import and reset. POST
/api/sandbox/export/{region} returns SignedRegion. Use ProblemDetails for
invalid commands and unavailable simulated regions. No job or public API.

## 7. UI and audit

Show SANDBOX throughout the demo and retain a distinct route back to UAT.
Show current and proposed plans, dates, modules, peer freshness and
placement errors. Require confirmation to reset. Apply normal local
authentication, origin checks and auditing to GetSandbox, RunSandbox and
ExportSandbox. Never export private keys.

## 9. Docs

Update docs/operator.md and plan/ARCHITECTURE.md.

## 10. Acceptance criteria

1. Off by default. Reject non-local activation and anonymous or cross-origin mutations.
2. Exercise Starter, Professional and Enterprise, trial, payment, renewal,
   cancellation, +1/7/30 days, grace and confirmed Starter downgrade.
3. West Europe, North Europe and East US have distinct installations.
   Reject invalid placements, tampering and replay. Outages do not reroute.
4. Reset restores demo defaults, invalidates old keys and preserves UAT.
5. Build the client from OpenAPI and verify the flows without Stripe or Kubernetes.

## 12. As built

The opt-in local Owner session opens the sandbox first and can switch
to the existing UAT controls. A process-wide demo starts on Professional
with a reports override. Trials last seven virtual days and payments last
30. Snapshot freshness lasts one virtual day. Only the demo subscription
source and peer observations are simulated. No live Stripe import or
cluster operation is offered in this view. Reset rotates peer keys and
discards demo state while retaining the normal access audit.
