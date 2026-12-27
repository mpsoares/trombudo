# CycloneDX 1.6 SBOM Export (`REP-08`)

Status: built
Scope: `[backend]` `[frontend]` `[docs]`
Depends on: none open. Uses `ADM-02` (company details) and `REP-07` (`plan/specs/spdx3-export.md`)
Locks: `openapi-client`, `route:/reports`
Contract impact: none. The report endpoints are not called by the CLI.

**Baseline (2026-12-27, `main` at `07d859a`):**

* `ComplianceReportBuilder.BuildCycloneDxJson` writes CycloneDX 1.5 for the instant download (`GET /api/v1/reports/sbom/{projectId}`) and the workspace (`/reports/export`, `/reports/artifacts`). The two differ: the workspace file lacks the repository address and the `tromba:` properties about the assessment.
* `Spdx3Source` loads the company, the baseline scan, both licenses and the completeness for the SPDX 3 export.
* `SbomParser` imports CycloneDX 1.4 to 1.6.

## 1. Objective

Write CycloneDX 1.6 instead of 1.5, with the same facts as the SPDX 3 file. BSI TR-03183-2 v2.1.0, section 4, accepts CycloneDX from 1.6. The newest version is 1.7, but our own import does not read it and support in other tools is still uneven. The file is **not** a BSI-compliant SBOM, for the reasons in `plan/specs/spdx3-export.md`, section 5, and no text in the product may say so.

## 2. Scope

* **Allowed:** `backend/src/Modules/Ingestion/**` (reports only), its tests, `frontend/src/features/reports/**`, `frontend/src/api/**` (generated), the docs in section 7.
* **Forbidden:** any change to the output of SPDX 2.3, SPDX 3.0.1 or the JSON report.
* **Non-goals:** CycloneDX 1.7, changes to SBOM import, the SBOM of the Tromba CLI (`cli/`), storing new data about packages.

## 3. Format and endpoints

No new route, format name or migration. `cyclonedx` and `cyclonedx-json` now mean 1.6. The portal is unreleased, so 1.5 is not kept. Content type and file names stay.

**One project per file**, as for `spdx3`: `cyclonedx` without a `projectId` is a `400` with an error on `format`. This is a change. Today such a file lists a package once for each project that uses it, all with the same `bom-ref`, which CycloneDX does not allow. The portal's own pages always send a project.

## 4. Content

Unless this section says otherwise, the content stays as it is today.

| Part | Content |
| :--- | :--- |
| `metadata.timestamp` | UTC, whole seconds |
| `metadata.lifecycles` | `pre-build` when a CLI scan fed the inventory, else left out |
| `metadata.tools` | `tools.components` with `Tromba Portal`. The list used today is deprecated, and its version `1.0` is made up, so it goes |
| `metadata.manufacturer` | The company (4.1) |
| `metadata.component` | The project. Version: the scanned commit, else the default branch, as in SPDX 3. Repository address only if it is `http(s)`, without a user name. `manufacturer` is the company |
| `components[]` | As today, with the license rules of 4.2. `scope` stays `required` for production and `optional` for development and test |
| `dependencies` | The project and its direct dependencies, as today |
| `compositions` | How complete the dependencies are (4.3) |
| `tromba:` properties | As today, plus `tromba:license-declared` (4.2). Both paths now write all of them |

### 4.1 Company

`manufacturer` has the name from the company details and the contact e-mail (`contact[].email`), or the website (`url`) if there is no e-mail. Without company details both `manufacturer` fields are left out. The project's `OwnerEmail` is never written. BSI's table shows `manufacturer` as a list; the official schema has a single object, and the schema wins.

### 4.2 Licenses

CycloneDX 1.6 allows a list of single licenses **or** exactly one expression, never two expressions. Two licenses with different roles therefore do not always fit.

1. `licenses` holds only the **concluded** license, the one the portal works with, marked `acknowledgement: concluded`. It has one entry at most, so a tool that ignores the mark does not take two licenses as both applying.
2. The **declared** license goes into the property `tromba:license-declared`, when it is known, whether or not it equals the concluded one. It holds the stored value unchanged. What counts as declared: `plan/specs/spdx3-export.md`, section 4.3.
3. `license.id` is used only for an ID in the license list of the CycloneDX 1.6 schema, which is SPDX 3.24.0. Our list is 3.29.0 and has 81 newer IDs. Those are written as `expression`, which the schema does not check against a list. They are marked in `spdx-license-list.txt`, and a test compares the marks with the schema.
4. Everything else as today: expressions as `expression`, free text as `license.name`, unknown licenses left out.

### 4.3 Completeness

| Entry in `compositions` | `aggregate` |
| :--- | :--- |
| The project | `complete`, `incomplete` or `unknown`, by the rules of `plan/specs/spdx3-export.md`, section 4.1 (`noAssertion` there is `unknown` here) |
| All packages together | `unknown`: their own dependencies are not stored |

Packages get no entry in `dependencies`. An empty entry would claim that they have none.

### 4.4 One source

`Spdx3Source` becomes `SbomSource`, with `IsExcluded` added per package, and feeds both formats from both paths. An instant download and a workspace export without filters then have the same content, apart from serial number and time.

## 5. UI

`/reports`, tab **SBOM & Interop**: the button and description say 1.6. The hint about missing company details covers both formats.

## 6. Test files

Unchanged copies of `bom-1.6.schema.json`, `spdx.schema.json` and `jsf-0.82.schema.json` from release 1.6.2 of `CycloneDX/specification` (Apache-2.0), in `Fixtures/cyclonedx`. `JsonSchema.Net` is already a test dependency.

## 7. Docs to Update

* `docs/reporting.md`: version, creator, licenses, completeness, one project per file.
* `docs/assessment-metadata.md`: the CycloneDX paragraph. `docs/admin-console.md`: the company is in both formats.
* `plan/specs/cra.md`: baseline, "Newer SBOM formats" and the BSI row. `plan/specs/reporting.md`: version.
* `plan/TODO.md`: task row and Specs Index.

## 8. Acceptance Criteria

Tests in `CycloneDxExportTests` (unit) and `ReportingWorkspaceTests` / `Phase3ComplianceReportsTests` (integration).

1. Exports validate against the official 1.6 schema: with every kind of license and hash, without packages, and without company details. A file with a deliberate mistake fails.
2. Every `bom-ref` is unique, and every reference in `dependencies` and `compositions` resolves.
3. `licenses` has at most one entry, marked `concluded`. The declared license is in the property, and left out when only a rule or another project's scan knows the license.
4. Every ID in our license list is either in the schema's list or marked as newer.
5. Completeness follows 4.3 for a complete, partial, unreported and filtered inventory.
6. Both paths give the same content.
7. `cyclonedx` without a project is a `400`; `spdx` without a project still works.
8. The manufacturer follows 4.1 with an e-mail, with only a website, and without company details.
9. No vulnerability data and no `OwnerEmail` in the file.
10. `SbomParser` reads an exported file and finds the same packages, direct or indirect use, and SPDX licenses.
11. The SPDX and JSON report tests pass unchanged.

## 9. Out of Scope / Follow-ups

* **SBOM import and `acknowledgement`.** Other tools may write a declared and a concluded license side by side. `SbomParser` ignores the mark and joins them with `AND`. It should take the concluded one. Done in `SBOM-05`.
* CycloneDX 1.7, for export and import.
* The Tromba CLI writes CycloneDX 1.5 in its own SBOM.

## 10. As Built

Built as described. `CycloneDxBuilder` replaces `BuildCycloneDxJson`; `ReportFormats.NeedsOneProject` names the formats that describe one project.

* The texts in Admin → Company also name CycloneDX now, outside the scope of section 2.
* The commit, repository address and completeness rules moved from the SPDX 3 builder to `SbomSource`. The SPDX 3 output is the same.
