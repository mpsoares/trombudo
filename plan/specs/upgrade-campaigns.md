# Dependency sprawl and upgrade campaign corrections (`BUG-05`)

Status: built
Scope: `[backend]` `[frontend]` `[docs]`
Depends on: `P4-03`
Locks: `route:/sprawl`, `route:/campaigns`
Contract impact: none

**Baseline** — At `6b15958`, `UpgradeEndpoints`, `UpgradeCampaignProgress` and the two pages in `frontend/src/features/upgrades` implement the behavior described in `docs/upgrade-campaigns.md`.

## 1. Objective

Keep version counts and campaign progress consistent with the current active inventory. Show a campaign action only when the server supports it and its result is clear to the user.

## 2. Scope

Limit changes to fragmentation and campaign reads, their two screens, tests and documentation. Keep existing API shapes, permission checks, supported campaign ecosystems and campaign membership rules.

## 3. Rules

- Count a project once per package version, including mixed-case package spellings. Direct use takes precedence when the same version is also transitive. Group and filter owner teams consistently.
- Use deterministic version suggestions and paging. An out-of-range page cannot repeat earlier packages.
- Preserve visibility of imported ecosystems. Offer campaigns for npm and NuGet only. Let authorized reviewers supply a target when the inventory offers no parseable suggestion.
- Keep visible summaries, expanded projects, filters and pending edits consistent after inventory or campaign changes.

## 10. Acceptance Criteria

Exercise case variants, equivalent SemVer spellings, team filters and page boundaries on isolated fixtures. In Chrome, check the Versions dialog, campaign creation from a filtered list, changing progress and delayed writes. Run affected backend tests, frontend type checking, tests and production build.

## As Built

The version breakdown and campaign calculations share one entry per project and version. Direct use wins ties. Equal SemVer versions use ordinal text order for the suggestion. Equal package names and counts use ecosystem order for paging.

Opening a campaign refreshes project rows and totals together. Creating from the Closed list switches to Active, while All stays unfiltered. The UI keeps the existing campaign permissions and requires a target even when it cannot suggest one. No API or schema changes were needed.
