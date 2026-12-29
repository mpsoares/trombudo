# Project selection and package approvals (`BUG-03`)

Status: built
Scope: `[frontend]` `[docs]`
Depends on: `BUG-02`
Locks: `route:/admin`, `route:/admin/integrations`, `route:/ai-reviews`, `route:/licenses`, `route:/reports`, `route:/sla`, `route:/settings/sla`, `route:/suppressions`
Contract impact: none

**Baseline** — At `9da1aba` the Reports selector reads every page, but seven callers cache only the first 200 projects. License reviews can use old rows during filter changes and keep an obsolete preview after a conflict.

## 1. Objective

Show complete and unambiguous active project choices. Keep license decisions tied to the packages and scope the reviewer actually sees.

## 2. Scope

Allow shared project lookup code and its callers, license review screens, regression tests and documentation. Preserve all role checks, existing defaults and backend contracts. No changes to permission precedence, policy evaluation or review token validation.

## 3. Rules

- Use the existing paged project API, preserve each query's enable conditions, signal errors and allow retry. Display the slug where names alone are ambiguous.
- Keep submitted filters, visible rows and bulk actions consistent. Refresh package permission results when a policy changes. Do not retry a stale review token after a conflict. Require a new preview or a return to the refreshed list.
- Recover a valid license list page when a change removes the final row.

## 4. Acceptance tests

Check a portfolio over 200 with duplicate names, interrupted loading and retry. Exercise unsent searches, delayed queue changes, decision conflicts and last-page removal in a browser using controlled responses. Run the frontend suite, type check and production build.

## 5. As Built

- The project selectors share the paged loader and the `projects` cache prefix, including Reports and SLA. A failed page has a retry action. The forms identify removed choices and duplicate names by availability and slug.
- Approval actions require applied search text and current results. A policy edit invalidates cached permissions. On HTTP 409 a list review requires reopening and a pattern requires a new preview.
- The policy, inventory, queue and decisions lists recover the last available page. The underlying API, role checks and project defaults are unchanged.
