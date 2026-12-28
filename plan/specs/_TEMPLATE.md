# <Title> (`<TASK-ID>`)

Status: planned
Scope: `[backend]` `[frontend]` `[infra]` `[cli]` (keep the ones that apply)
Depends on: <task IDs or decisions from `plan/DECISIONS.md` that must land first, or "none">
Locks: <`migrations` | `openapi-client` | `cli-flags` | `portal-contract` | `report-schema` | `route:/path`, or "none">
Contract impact: <none | yes: which surface in `contracts/README.md`, and the note `contracts/YYYY-MM-DD-<slug>.md` to add>

<!--
How to use this template (delete this comment in a real spec):
* Copy to `plan/specs/<kebab-topic>.md` (no `-spec` suffix). Add a line to the Specs Index in `plan/TODO.md`.
* Keep every header line above. Write "none" rather than deleting a line.
* Short is fine. Drop a section only when it has nothing to say, and say so in one line.
* Name things exactly as the code will: route, DTO, table, enum value, audit action, job name, config key.
* One auth policy per endpoint: `RequireDev`, `RequireLicenseAuditor`, `RequireAppSecAuditor`, `RequireAnyAuditor`, `RequireAdmin` or `RequirePipeline` (`Auditor` and `Admin` pass all three auditor policies).
* A new background job takes the next advisory lock key from the registry in `plan/specs/background-jobs.md` (section 3) and registers it there in the same PR.
* Best existing example of the level of detail expected: `plan/specs/openapi-client-regeneration.md`.
-->

**Baseline (<YYYY-MM-DD>, `main` at `<short sha>`):** what exists today that this task builds on or must keep working (routes, tables, components). Name files.

## 1. Objective

One paragraph: the problem and the outcome.

## 2. Scope

* **Allowed:** paths and surfaces this task may change.
* **Forbidden:** what it must not touch (other modules, unrelated refactors, the other side of the contract unless it holds `portal-contract`).
* **Non-goals:** what is deliberately left out.

## 3. Rules

Business rules, invariants and precedence, as testable statements.

## 4. Data Model (claim `migrations`)

Tables and columns with types, nullability, defaults, indexes and uniqueness. Say whether the change is an EF migration or `BackgroundJobs.sql`.

## 5. Endpoints

`METHOD /api/v1/...` (`RequireX`): request, response, status codes (`ProblemDetails` on errors), pagination, idempotency.

## 6. Background Jobs

Job name, config keys under `BackgroundJobs:<Name>` with defaults, advisory lock key, manual-run (yes/no), what it writes to `job_runs`.

## 7. UI

Route, who sees it (role), components reused, empty/error/loading states, nav placement.

## 8. Audit, Security & Observability

Audit actions written to `AuditLogs` (exact names), secrets that must never be returned or logged, metrics or log fields added.

## 9. Docs to Update

Per `plan/WORKFLOW.md` section 3: `docs/<page>.md`, `plan/ARCHITECTURE.md`, `contracts/` note.

## 10. Acceptance Criteria

Numbered, each one verifiable by a test or a command. Name the test class where possible.

1. ...

## 11. Out of Scope / Follow-ups

Items for later tasks (not created here).

## 12. As Built

Filled in when the spec becomes `built`, `partial` or `cut`: what differs from the above and what was left out.
