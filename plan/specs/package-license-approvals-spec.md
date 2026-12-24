# Package Approvals & License Identification (`B3-APP`)

Status: partial
Scope: `[backend]` `[frontend]`. The CLI half (asking the portal and gating on the answer) is the separate task `CLI-05`.
Depends on: decision `PKG-GATE` (replaces `B3`).
Locks: `migrations`, `openapi-client`, `portal-contract`.
Contract impact: yes. New `POST /api/v1/policy/packages`; `GET /api/v1/policy` is unchanged. Note: `contracts/2026-12-23-package-decisions-portal.md`.

**Baseline (2026-12-23, `main` at `0a0645e`):** license policies decide per license ID; nothing assigns a license to a package, so a package reported as `UNKNOWN` cannot be covered by a policy. Readers resolve a package's license in three different ways. There is no record of who audited a package.

## 1. Objective

Two independent questions get two independent answers. **May this package be used?** is decided by its license, or by a decision on the package itself, and gates the build only when the answer is no. **Has someone audited it?** is answered only by a decision on the package. A new MIT package therefore builds and still waits for approval. Vulnerability gating is a third, separate question and is never touched.

## 2. Scope

* **Allowed:** Governance endpoints and services, shared rules in `TrombaPortal.Infrastructure`, license reads in Ingestion and Scanning, `/licenses` UI.
* **Forbidden:** vulnerability findings, suppressions, scores and SLA rules; `cli/`.
* **Non-goals:** CLI enforcement (`CLI-05`), notifications per package, editing a rule in place (delete and add).

## 3. Rules

### 3.1 License identification

1. A rule maps `ecosystem:pattern` (optional version) to one license ID, with a category, a reason and an optional reference. Rules are global.
2. Matching equals the CLI's `licenses.yaml`: `nuget` or `npm`; `*` and `?` wildcards after a literal prefix; NuGet names ignore case, npm names do not; a version is exact or a numeric prefix ending in `.*`; no version means every version.
3. When several rules match, an exact name wins over a pattern, then an exact version, then the longer version prefix, then the longer pattern. Two rules cannot have the same selector.
4. A rule only fills a **missing** license: empty, `UNKNOWN`, `NOASSERTION` or `NONE`. A license from the project's own scan, or from the package registry, always wins, including `UNLICENSED` and `SEE LICENSE IN ...`. One that only another project reported does not: a scan or a local override elsewhere must not undo an auditor's rule.
5. The result is stored on the shared package (`IdentifiedLicense`), next to the detected license and never over it. It is recomputed for every package when a rule is added or removed, and for the uploaded packages on each ingest. Removing a rule restores the previous state.
6. **Effective license**, everywhere: the project dependency's license if known, else the package's if known, else the identified license, else whatever was reported.

### 3.2 Package decisions

1. A decision is `Approved` or `Denied` for one version, all versions of a name, or a name pattern, in all projects or in one.
2. A project's decision wins over a global one. In the same scope `Denied` wins over `Approved`.
3. An approval records the effective licenses it was given for and applies only while the package's effective license is one of them. A later license change, including one made by an identification rule, returns the package to review. A denial applies whatever the license is.
4. An approval must match at least one package in use. A denial may be made in advance.
5. A new decision for the same scope and selector replaces the earlier one. Replaced and revoked decisions are kept as history.

### 3.3 Permission (the gate)

First match wins: package `Denied` → **Denied**; package `Approved` → **Approved**; license policy, with the SPDX expression rules of `sbom-import.md` §3.9 → **Denied** when it violates, **Approved** when the license satisfies the approved rules; anything else → **Pending**. Only **Denied** gates. Approving a package can therefore permit a package whose license is denied.

### 3.4 Audit status

`Approved`, `Denied` or `Pending`, from package decisions only. An approved license never clears it. The queue covers packages in use by active projects. Without a project filter only global decisions count. Everything already in the inventory starts as `Pending`.

### 3.5 Findings

Import-fed projects: `LicenseEvaluation` uses the effective license, adds a `High` license finding with external ID `package-denied` for a denied package, and none for an approved package. CLI-fed projects keep the CLI as evaluator until `CLI-05`.

## 4. Data Model (claim `migrations`)

EF migration `AddPackageApprovals`:

* `packages`: `IdentifiedLicense varchar(100) null`, `IdentificationRuleId uuid null` (FK, set null).
* `license_identification_rules`: `Id`, `Ecosystem`, `NamePattern`, `VersionPattern null`, `LicenseId`, `Category`, `Reason`, `Reference null`, `CreatedBy`, `CreatedAt`. Unique `(Ecosystem, NamePattern, VersionPattern)`, nulls equal.
* `package_decisions`: `Id`, `ProjectId null` (FK, cascade), `Ecosystem`, `NamePattern`, `VersionPattern null`, `Decision`, `LicensesAtReview text[]`, `Notes null`, `EvidenceRef null`, `ReviewedBy`, `ReviewedAt`, `RevokedAt null`, `RevokedBy null`. Unique `(ProjectId, Ecosystem, NamePattern, VersionPattern)` while not revoked, nulls equal.
* SQL function `effective_license(dependency, package, identified)`: the one definition of rule 3.1.6 for queries.

## 5. Endpoints

Reads need `RequireDev`, writes `RequireAuditor`. A missing or unknown decision is `400`.

* `GET|POST /api/v1/license-identification-rules`, `DELETE …/{id}`, `POST …/preview` (what a rule would identify, and matches it leaves alone because they declare a license).
* `GET /api/v1/package-approvals`: paged queue; filters `status`, `permission`, `ecosystem`, `license`, `projectId`, `search`.
* `POST /api/v1/package-approvals/review`: up to 500 `packages`, each with its `reviewToken`, or a filter with the `reviewToken` of the list; `409` when licenses, permission or decisions changed since. One version or all versions.
* `GET|POST /api/v1/package-decisions` (creating one sends the `reviewToken` of its preview), `POST …/preview`, `DELETE …/{id}` (revoke). The list can include history.
* `POST /api/v1/policy/packages?project=<slug>` (`RequirePolicyRead`, same project-scoped key checks as `GET /policy`): up to 20,000 `{ecosystem, name, version, license}`; answers per package `decision`, `needsReview`, `effectiveLicense`, `decidedBy` and `reason`. Read-only.

## 6. Background Jobs

None new. Every write requests a `LicenseEvaluation` run.

## 7. UI

`/licenses` gains **Package approvals** (queue, bulk approve or deny, decisions) and **Identification rules** (list, add with preview, delete). `Dev` sees both read-only. The page says that decisions reach pipelines only with `CLI-05`, and warns before an approval overrides a denied license.

## 8. Audit, Security & Observability

`LicenseIdentificationRule.Created|Deleted`, `PackageDecision.Approved|Denied|Revoked`.

## 9. Docs to Update

`docs/license-compliance.md`, `plan/ARCHITECTURE.md`, `contracts/README.md` and the contract note.

## 10. Acceptance Criteria

1. A new MIT package with MIT approved: permission `Approved`, audit status `Pending`.
2. A denied package with an approved license is `Denied`; an approved package with a denied license is `Approved`.
3. An approved package keeps its vulnerability findings unchanged.
4. A `nuget:DevExpress.*` rule identifies existing packages and those a later scan brings, survives a rescan, and is undone by deleting it.
5. A rule never replaces a license from the project's own scan or the registry. (A scan that declares a license still replaces the registry's, `sbom-import.md` rule 3.10.4.) One that only another project reported does not beat a rule.
   A scan that finds no license keeps the known one.
6. An approval stops applying when the license changes.
7. A project decision wins over a global one.
8. A project-scoped API key cannot ask for another project.
9. A decision is refused when the packages, their licenses or a colleague's decision changed since the reviewer saw them.
10. Approving all versions covers only the licenses of the chosen versions.

## 11. Out of Scope / Follow-ups

* `CLI-05`: in portal mode the CLI asks `POST /api/v1/policy/packages` once per scan and gates on `Denied` only; the portal's answer replaces local license settings; unreachable portal keeps today's cached or local fallback, and `--portal-strict` fails. It must send the **detected** license: today a local `licenses.yaml` override is uploaded as the package's license and would beat a portal rule. Released from upstream (`CLI-REL`).
* Export of the audit register.

## 12. As Built

Built on `feat/b3-app-package-approvals`: identification rules, package decisions, the approval list and `POST /api/v1/policy/packages`, with both screens.

* Shared logic is in `backend/src/TrombaPortal.Infrastructure/Governance` (`EffectiveLicense`, `PackageIdentification`, `PackagePermission`, `PackageSelector`). SQL readers use the function `effective_license`, created by the migration `AddPackageApprovals` and reordered by `RankIdentifiedLicenseAboveOtherProjects`.
* Identification rules cannot be edited, only deleted and added again.
* Import-fed projects get license findings from package denials and identified licenses. CLI-fed projects get them from a CLI that has `CLI-05`.
* A scan that leaves out a denial still in force does not resolve its finding (`GOV-04`): the CLI may not have been able to ask. This covers package denials and denied licenses the package does not declare (from an identification rule or the registry). When the reason for a denial changes, the old finding stays until a scan reports the new one, and an expired suppression no longer covers a kept finding. Licenses a package declares are checked by the CLI itself, so leaving those out still resolves them.

The CLI half is `CLI-05`, see `cli-package-permission-spec.md`.

Left out: the export of the audit register.
