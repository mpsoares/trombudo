# License Auditor and AppSec Auditor Roles (`AUTH-03`) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Give license and security decisions to separate roles, and stop auditors from approving their own suppressions.

**Architecture:** Two areas, license and appsec, derive from the role claims in one helper. Three policies replace `RequireAuditor`; suppressions, audit log, reports and notifications also ask the helper in code. The frontend derives the same areas in one tested file and replaces `isAuditor`.

**Tech Stack:** ASP.NET Core (.NET 10), EF Core, PostgreSQL, xUnit; React, TypeScript, TanStack Query, `node --test`.

**Spec:** `plan/specs/auditor-roles.md`. Numbers such as "3.2" refer to it.

## Global Constraints

- Role names: `LicenseAuditor` (3), `AppSecAuditor` (4). Labels: "License Auditor", "AppSec Auditor". One role per user. No migration.
- `Package` suppressions need both areas. `Admin` is exempt from the own-request rule, and nobody else is.
- Every refusal is a `403` `ProblemDetails` titled `Not your area` or `Own request`. Order: `404`, area, own request, then the existing `409` and `400`.
- Report content never depends on the reader.
- Nothing in `cli/**` or `operator/**` changes. Never type API types by hand: regenerate `schema.d.ts`.
- Branch `feat/auth-03-auditor-roles`. Do not stage `docs/README.md`, `docs/cli-guide.md`, `docs/uat-reset.md` or `tromba-audit.html`; they are the owner's.
- Integration tests use the environment variables in `AGENTS.md`. After one `dotnet build`, run independent test classes at the same time with `dotnet test --no-build`, at most three at once.

## Review Focus

1. A bulk review that mixes one's own request with other people's: nothing changes, and the message names only one's own. (Task 2)
2. The requester's name differs only in upper and lower case: still their own request. (Task 2)
3. A `LicenseAuditor` who searches the audit log by `action=CraCase` or by the ID of a case: no rows and `totalCount` 0. (Task 3)
4. An `AppSecAuditor` who filters the report history by `license-compliance`: an empty list, not an error. (Task 3)
5. A developer who picks a new role in the role switch and reloads the page: the role stays, instead of falling back to `Dev`. (Task 4)

## Files

| File | Change |
| :--- | :--- |
| `backend/src/TrombaPortal.Infrastructure/Security/AuditorAreas.cs` | New: who may decide what |
| `backend/tests/TrombaPortal.UnitTests/AuditorAreasTests.cs` | New: the helper |
| `backend/tests/TrombaPortal.IntegrationTests/AuditorRoleTests.cs` | New: endpoints, suppressions, audit log, reports |
| `frontend/src/lib/roles.ts`, `roles.test.ts` | New: the same areas for the UI |
| Existing files | Named in each task |

---

### Task 1: Roles, areas and policies

**Files:**
- Create: `AuditorAreas.cs`, `AuditorAreasTests.cs`, `AuditorRoleTests.cs`
- Modify: `UserEntities.cs`, `AuthConstants.cs`, `AuthExtensions.cs`, `DevAuthHandler.cs`, `AdminUserEndpoints.cs`, and every endpoint file in table 5.2
- Test: also `AuthIntegrationTests.cs`, `LocalAuthTests.cs`

**Interfaces — produces:**

```csharp
// namespace TrombaPortal.Infrastructure.Security
public static class AuditorAreas
{
    public static bool CanDecideLicenses(this ClaimsPrincipal user);
    public static bool CanDecideAppSec(this ClaimsPrincipal user);
    public static bool CanDecide(this ClaimsPrincipal user, SuppressionTargetType type);
}
// AuthRoles.LicenseAuditor, AuthRoles.AppSecAuditor
// AuthPolicies.RequireLicenseAuditor, RequireAppSecAuditor, RequireAnyAuditor (RequireAuditor is deleted)
```

- [ ] **Step 1: Create the branch and commit the approved spec, decisions, TODO rows and this plan**

Set the `AUTH-03` row to `[~]` with branch and owner, and claim the `openapi-client` lock in `plan/TODO.md`.

```bash
git switch -c feat/auth-03-auditor-roles
git add plan/specs/auditor-roles.md plan/plans/2026-12-28-auditor-roles.md plan/DECISIONS.md plan/TODO.md
git commit -m "docs(plan): specify license and AppSec auditor roles (AUTH-03)"
```

- [ ] **Step 2: Write the failing unit tests**

`AuditorAreasTests`, with a principal built from role claims:

```csharp
[Theory]
[InlineData("Dev", false, false, false)]
[InlineData("LicenseAuditor", false, true, false)]
[InlineData("AppSecAuditor", true, false, false)]
[InlineData("Auditor", true, true, true)]
[InlineData("Admin", true, true, true)]
[InlineData("Pipeline", false, false, false)]
[InlineData("LicenseAuditor,AppSecAuditor", true, true, true)]
public void ARoleDecidesOnlyInItsArea(string roles, bool cve, bool license, bool package)
{
    var user = Principal(roles.Split(','));
    Assert.Equal(cve, user.CanDecide(SuppressionTargetType.Cve));
    Assert.Equal(license, user.CanDecide(SuppressionTargetType.License));
    Assert.Equal(package, user.CanDecide(SuppressionTargetType.Package));
}
```

Add `EveryRoleFitsItsColumn`: each `UserRole` name has at most 16 characters and is in `AuthRoles.UserRoles`.

- [ ] **Step 3: Write the failing endpoint matrix**

In `AuditorRoleTests`, copy the schema-per-class setup of `SuppressionRuleStatusTests`. `EachEndpoint_AcceptsOnlyItsRoles(string method, string path, string area)` has one `InlineData` for every route of table 5.2, with `area` one of `license`, `appsec`, `any`, `admin`. It sends an empty JSON body and random IDs as each of the five roles. A role outside the area gets exactly `403`. A role inside gets neither `401` nor `403`.

- [ ] **Step 4: Extend the sign-in tests**

- `LocalAuthTests.AdminUserEndpoints_AreForbiddenForNonAdmins`: add `InlineData` for both roles, and assert `200` on `GET /api/v1/projects` and that `GET /api/v1/policy?project=none` is not `403`.
- `AuthIntegrationTests.AuthMe...`: add `InlineData` for both roles next to `"Auditor"`.
- `RolePolicies_EnforceDevAuditorAdminHierarchy`: the test host maps `/test/license`, `/test/appsec` and `/test/any-auditor` in place of `/test/auditor`; assert all five roles on each.

- [ ] **Step 5: Run them and see them fail**

Run: `dotnet build backend/TrombaPortal.sln`
Expected: FAIL, `AuditorAreas` and the new roles do not exist.

- [ ] **Step 6: Implement**

- Add the enum values, role constants, `UserRoles` entries, policies and `AuditorAreas`. `CanDecide` throws `ArgumentOutOfRangeException` for an unknown type, so a new type cannot pass unnoticed.
- Add both roles to `RequireSession`, `RequireDev` and `RequirePolicyRead`.
- Delete `RequireAuditor`, and give each endpoint the policy of table 5.2. The compiler finds them all.
- `DevAuthHandler` and `AdminUserEndpoints` list the roles from `Enum.GetNames<UserRole>()`.

- [ ] **Step 7: Run the tests**

Run at the same time: the unit test project; `--filter "FullyQualifiedName~AuditorRoleTests"`; `--filter "FullyQualifiedName~AuthIntegrationTests|FullyQualifiedName~LocalAuthTests"`
Expected: PASS

- [ ] **Step 8: Commit** — `feat(auth): add license and AppSec auditor roles (AUTH-03)`

### Task 2: Suppressions by area, and no approval of one's own

**Files:**
- Modify: `backend/src/Modules/Governance/Endpoints/SuppressionEndpoints.cs`
- Test: `AuditorRoleTests.cs`; adapt `SuppressionRuleStatusTests.cs`, `GovernanceEndpointsTests.cs`, `WorkItemContextTests.cs`

**Interfaces:**
- Consumes: `CanDecide(SuppressionTargetType)`, `AuthPolicies.RequireAnyAuditor`
- Produces, private in `SuppressionEndpoints`:

```csharp
// Null when allowed. Checks the area first, then, when approving, own requests.
static IResult? Refusal(ClaimsPrincipal user, IReadOnlyCollection<Suppression> rules, bool approving);
static bool IsOwnRequest(ClaimsPrincipal user, Suppression rule); // 3.3 rule 6
```

- [ ] **Step 1: Write the failing tests** in `AuditorRoleTests`. A helper `Seed(type, requestedBy, status, branch)` writes the row directly. The caller's name comes from `X-Dev-User`.

| Test | Asserts |
| :--- | :--- |
| `ASuppression_IsDecidedOnlyInItsArea` (theory: 3 target types × 3 auditor roles) | Review, `PUT` and `DELETE` give `403` titled `Not your area` or succeed, as in 3.2. After `403` the row is unchanged |
| `ABulkReviewAcrossAreas_ChangesNothing` | `AppSecAuditor`, one `Cve` and one `License`: `403`, `detail` contains only the license target, both `Pending`, no new row in `audit_logs` |
| `NobodyApprovesTheirOwnRequest` | `Auditor` `a@x`, `RequestedBy` `A@X`: approving by review, by bulk review and by `PUT` with `Approved` gives `403` titled `Own request`. Extending an approved own rule by `PUT` gives `403`. `Reject` gives `200`, `DELETE` gives `204` |
| `ABulkReviewWithAnOwnRequest_ChangesNothing` | One own and one other request: `403`, `detail` contains only the own target, both `Pending` |
| `AnAdminMayApproveTheirOwn_AndItIsMarked` | Create, review and `PUT` succeed, and the details of each audit entry have `selfApproved: true`. Approving someone else's request has no such field |
| `ARequestFromARuleFile_IsNotAnOwnRequest` | `RequestedFromBranch = "main"` and the caller's own name: `200` |
| `AMissingSuppression_IsNotFound_BeforeAnyRefusal` | Bulk review with one unknown ID: `404` |

- [ ] **Step 2: Run** `--filter "FullyQualifiedName~AuditorRoleTests"`. Expected: the new tests FAIL.

- [ ] **Step 3: Implement**

- `POST /api/v1/suppressions` already has `RequireAdmin` from Task 1; add `selfApproved = true` to its audit details.
- `DecideAsync`: call `Refusal` after the `404` check and before the check for decided requests.
- `UpdateAsync`: `approving` is `targetStatus == Approved`. Call `Refusal` before validation, and pass the stored entity.
- `DeleteAsync`: `approving` is `false`.
- Leave `selfApproved` out of the JSON when it is not true, so other entries keep their form.
- Messages, exactly: `Nothing was changed. {targets} can only be decided by {roles}.` and `Nothing was changed. Another person has to approve {targets}, because you requested it.` The roles are "an AppSec Auditor, Auditor or Admin" for `Cve`, "a License Auditor, Auditor or Admin" for `License`, and "an Auditor or Admin" for `Package`. With several types, one sentence for each.

- [ ] **Step 4: Adapt existing tests.** Direct creation as `AuthRoles.Auditor` becomes `AuthRoles.Admin`. `GovernanceEndpointsTests` uses one `actor` for every call, so give the reviewer a second name where it reviews its own request.

- [ ] **Step 5: Run at the same time:** `AuditorRoleTests`; `SuppressionRuleStatusTests|SuppressionApprovalTests|GovernanceEndpointsTests`; `SlaLifecycleTests|IncidentTests|WorkItemContextTests`. Expected: PASS

- [ ] **Step 6: Commit** — `feat(governance): decide suppressions by area, never one's own (AUTH-03)`

### Task 3: Audit log, reports and notifications

**Files:**
- Modify: `AuditLogEndpoints.cs`, `ReportWorkspaceEndpoints.cs`, `NotificationEndpoints.cs`
- Test: `AuditorRoleTests.cs`, `ReportingWorkspaceTests.cs`, `NotificationsTests.cs`

**Interfaces — consumes:** `CanDecideLicenses`, `CanDecideAppSec`, `CanDecide`

- [ ] **Step 1: Write the failing tests**

| Test | Asserts |
| :--- | :--- |
| `AuditorRoleTests.CasesStayOutOfTheAuditLog_ForALicenseAuditor` | With entries for `CraCase`, `ExploitationSignal` and `LicensePolicy`: a `LicenseAuditor` gets one row and `totalCount` 1. With `entityType=CraCase`, `action=CraCase` or the case's `entityId`: no rows and `totalCount` 0. An `AppSecAuditor` gets all three |
| `ReportingWorkspaceTests.EachReport_IsOnlyForItsReaders` | Table 3.5 for both new roles over export, request, list, details and download. An `AppSecAuditor` listing `reportType=license-compliance` gets `200` and no items |
| `NotificationsTests.ASuppressionRequest_IsListedForThoseWhoCanDecide` | One pending request of each type, same project and day: count 1 for each specialist, with its own `subject`; 3 for `Auditor`; none for `Dev` |
| `NotificationsTests.SignalsAboutReleases_AreForAppSec` | A signal without a finding: listed for `AppSecAuditor`, not for `LicenseAuditor` |

Add a `LicenseAuditor` (none) and an `AppSecAuditor` (listed) assertion to the CRA deadline test in `CraCaseTests` that reads `/api/v1/notifications`.

- [ ] **Step 2: Run and see them fail**

- [ ] **Step 3: Implement**

- Audit log: without `CanDecideAppSec`, exclude `nameof(CraCase)` and `nameof(ExploitationSignal)` before `CountAsync`.
- Reports: `IsAuthorizedForReport` follows table 3.5, and the list query uses the same rule as a filter. Replace `IsAuditorOrAdmin`. The two `403` texts name the roles that may open the requested type.
- Notifications: `reviews` becomes `appSec` for signals and deadlines. For requests, pass the target types that the caller can decide on as a text array and compare `s."TargetType" = ANY(...)` inside the join, because the count is grouped there.

- [ ] **Step 4: Run at the same time:** `AuditorRoleTests`; `ReportingWorkspaceTests|DecisionRegisterTests|ProductEvidenceTests`; `NotificationsTests|CraCaseTests|EmailTests|ExploitationSignalTests`. Expected: PASS

- [ ] **Step 5: Commit** — `feat(portal): limit audit log, reports and notifications by area (AUTH-03)`

### Task 4: API client and role flags in the frontend

**Files:**
- Create: `frontend/src/lib/roles.ts`, `frontend/src/lib/roles.test.ts`
- Modify: `schema.d.ts` (generated), `lib/auth.ts`, `lib/auth-context.tsx`, `AppShell.tsx`, `UsersPage.tsx`, `AuditLogsPage.tsx`, `CompliancePage.tsx`, `IdentificationRules.tsx`, `LicensePoliciesPage.tsx`, `PackageApprovals.tsx`, `NotificationsPage.tsx`, `ProjectComponentsTab.tsx`, `ReportsCenterPage.tsx`, `ReportsHistoryTab.tsx`, `SlaSettingsPage.tsx`, `DependencySprawlPage.tsx`, `UpgradeCampaignsPage.tsx`, `WatchlistPage.tsx`

**Interfaces — produces** (`roles.ts` has no `@/` imports, so `node --test` can load it):

```ts
export const USER_ROLES = ['Dev', 'LicenseAuditor', 'AppSecAuditor', 'Auditor', 'Admin'] as const
export type UserRole = (typeof USER_ROLES)[number]
export const ROLE_LABELS: Record<UserRole, string>
export const ROLE_HELP: Record<UserRole, string>
export interface Areas { canDecideLicenses: boolean; canDecideAppSec: boolean; isAnyAuditor: boolean; isAdmin: boolean }
export function areasOf(roles: readonly string[]): Areas // ignores case
export function canDecide(areas: Areas, type: 'Cve' | 'Package' | 'License'): boolean
export function queueTargetType(areas: Areas): 'Cve' | 'License' | undefined // undefined: all types
export function isOwnRequest(rule: { requestedBy: string; requestedFromBranch?: string | null }, user: string | null): boolean
export function parseRole(value: string | null | undefined): UserRole | null
```

`useAuth()` returns the fields of `Areas` in place of `isAuditor`.

- [ ] **Step 1: Regenerate the client.** Start the backend from this branch on port 5080 (steps in `plan/specs/openapi-client-regeneration.md`), run `npm run gen:api`, and stop the backend. Expected: `UserRole` gains two values and nothing else changes.

- [ ] **Step 2: Write the failing tests** in `roles.test.ts`:

```ts
test('a role decides only in its area', () => {
  const decides = (...roles: string[]) => (['Cve', 'License', 'Package'] as const).filter((t) => canDecide(areasOf(roles), t))
  assert.deepEqual(decides('Dev'), [])
  assert.deepEqual(decides('LicenseAuditor'), ['License'])
  assert.deepEqual(decides('AppSecAuditor'), ['Cve'])
  assert.deepEqual(decides('Auditor'), ['Cve', 'License', 'Package'])
  assert.deepEqual(decides('Admin'), ['Cve', 'License', 'Package'])
  assert.deepEqual(decides('licenseauditor', 'AppSecAuditor'), ['Cve', 'License', 'Package'])
})
test('a specialist queue asks for one type', () => {
  assert.equal(queueTargetType(areasOf(['LicenseAuditor'])), 'License')
  assert.equal(queueTargetType(areasOf(['AppSecAuditor'])), 'Cve')
  assert.equal(queueTargetType(areasOf(['Auditor'])), undefined)
})
test('a request from a rule file is not an own request', () => {
  assert.equal(isOwnRequest({ requestedBy: 'A@x.test' }, 'a@x.test'), true)
  assert.equal(isOwnRequest({ requestedBy: 'a@x.test', requestedFromBranch: '' }, 'a@x.test'), false)
  assert.equal(isOwnRequest({ requestedBy: 'a@x.test' }, null), false)
})
test('every stored role is read back', () => {
  for (const role of USER_ROLES) assert.equal(parseRole(role), role)
  assert.equal(parseRole('Root'), null)
})
```

- [ ] **Step 3: Run** `npm test`. Expected: FAIL, `roles.ts` is missing.

- [ ] **Step 4: Implement `roles.ts`, then replace `isAuditor`** as in the table of section 7. `npm run typecheck` lists the places left.

- `auth.ts`: `DevRole` is `UserRole`, and `getDevRole` uses `parseRole` for storage and environment.
- `AppShell`: `NavItem.auditorOnly` becomes `area?: 'appsec' | 'any'`, with the badge "AppSec" or "Auditor". The role switch shows `ROLE_LABELS`.
- `UsersPage`: options show `ROLE_LABELS`, and the create form shows `ROLE_HELP` of the selected role.
- `ReportsCenterPage`: the license tab's artifacts and the decision register use `canDecideLicenses`. Executive and multi-project options use `isAnyAuditor`.
- `ReportsHistoryTab`: the `license-compliance` filter uses `canDecideLicenses`.
- Texts that say "Auditor or Admin" name the roles of that page.
- `SuppressionsPage` uses `isAnyAuditor` for now. Task 5 finishes it.

- [ ] **Step 5: Run at the same time:** `npm run typecheck`, `npm test`, `npm run build`. Expected: PASS

- [ ] **Step 6: Commit** — `feat(frontend): show pages and actions by auditor area (AUTH-03)`

### Task 5: Suppressions page

**Files:**
- Modify: `SuppressionsPage.tsx`, `SuppressionModal.tsx`, `RequestSuppressionModal.tsx`, `FindingSuppression.tsx`, `lib/roles.ts`, `lib/roles.test.ts`

**Interfaces:**
- Consumes: everything from Task 4
- Produces: `export function reviewersOf(type: 'Cve' | 'Package' | 'License'): string` in `roles.ts`, with the same role lists as the server messages in Task 2

- [ ] **Step 1: Write the failing test** `each type names who reviews it`: `reviewersOf('Cve')` is `an AppSec Auditor, Auditor or Admin`, `reviewersOf('License')` is `a License Auditor, Auditor or Admin`, `reviewersOf('Package')` is `an Auditor or Admin`. Run `npm test`. Expected: FAIL

- [ ] **Step 2: Implement `reviewersOf`.** Run `npm test`. Expected: PASS

- [ ] **Step 3: The queue**

- Send `targetType: queueTargetType(auth)`, and put it in the query key.
- Description: "Vulnerability requests waiting for your decision.", "License requests waiting for your decision." or "Requests waiting for your decision."
- An own request shows the badge "Your request". For everyone but `Admin`, **Approve** is disabled with the title "Another person has to approve this". Its checkbox is disabled, and "select all" and `allSelected` leave it out.

- [ ] **Step 4: The list and the form**

- Edit and delete show only where `canDecide(auth, sup.targetType)`.
- `SuppressionModal` gets the prop `mode: 'create' | 'request'`. `Admin` gets `create`; the other auditors get `request`, which posts the same body to `/api/v1/suppressions/request`. Its title and buttons say "Request suppression", with the line "{reviewersOf(targetType)} other than you has to approve it."
- `RequestSuppressionModal` and `FindingSuppression` use `reviewersOf` in place of "Auditor".

- [ ] **Step 5: Run at the same time:** `npm run typecheck`, `npm test`, `npm run build`. Expected: PASS

- [ ] **Step 6: Commit** — `feat(frontend): review suppressions by area, never one's own (AUTH-03)`

### Task 6: Texts, docs and UAT

**Files:**
- Modify: the page tours that name Auditors (`admin`, `audit`, `dashboard`, `licenses`, `notifications`, `projects`, `reports`, `sla`, `suppressions`, `upgrades`, `watchlist`), the docs in section 9, `plan/ARCHITECTURE.md`, `plan/specs/_TEMPLATE.md`, `plan/specs/auditor-roles.md`, `plan/TODO.md`

- [ ] **Step 1: Update the tours and docs.** `docs/local-auth.md` has the full table of 3.1 and 5.2, and the other pages link to it. `docs/suppression-review.md` explains the own-request rule, its `Admin` exemption and the limit for rule files. The audit log text says that a License Auditor does not see entries about exploited vulnerabilities and cases.

- [ ] **Step 2: Check that nothing old is left**

Run: `git grep -nE "RequireAuditor|isAuditor|auditorOnly" -- backend/src frontend/src plan/specs/_TEMPLATE.md`
Expected: no output

- [ ] **Step 3: Full verification.** Build once, then at the same time: unit tests, the affected integration classes of Tasks 1 to 3 in two groups, and `npm run typecheck`, `npm test`, `npm run build`. Expected: PASS. CI runs the full suite.

- [ ] **Step 4: UAT.** From the main checkout run `docker compose up -d --build --wait backend frontend`, then restart all services. As each new role, open every page of section 7. As `Auditor`, request a suppression and see that **Approve** is disabled; as `Admin`, approve it.

- [ ] **Step 5: Close the task.** Spec `Status: built` with its As Built section, `AUTH-03` row `[x]`, `openapi-client` lock released.

- [ ] **Step 6: Commit** — `docs: describe the license and AppSec auditor roles (AUTH-03)`

- [ ] **Step 7: Ask the owner** before pushing or opening a pull request.
