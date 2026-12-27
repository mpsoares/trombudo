# SPDX 3.0.1 SBOM Export (`REP-07`)

Status: built
Scope: `[backend]` `[frontend]` `[docs]`
Depends on: `ADM-02` (company details, `plan/specs/company-profile.md`)
Locks: `openapi-client`, `route:/reports`
Contract impact: none. The report endpoints are not called by the CLI.

**Baseline (2026-12-27, `main` at `e051a91`):**

* `ComplianceReportBuilder.BuildSpdxJson` writes SPDX 2.3 and `BuildCycloneDxJson` writes CycloneDX 1.5.
* There are two ways to an SBOM file: the instant download (`GET /api/v1/reports/sbom/{projectId}`) and the workspace (`POST /api/v1/reports/export` and `/artifacts`, through `ReportRenderers`). The workspace path builds a stand-in `Project` without repository address or assessment status, and can cover several projects.
* `SbomParser` imports SPDX 2.2 and 2.3 only.

## 1. Objective

Offer SPDX 3.0.1 (JSON-LD) next to SPDX 2.3, which stays as it is because many tools read nothing newer. BSI TR-03183-2 v2.1.0, section 4, accepts only SPDX 3.0.1 or higher and CycloneDX 1.6 or higher. The new file fills the BSI fields that the portal has data for, and invents nothing for the others. It is **not** a BSI-compliant SBOM, and no text in the product may say so (section 5).

## 2. Scope

* **Allowed:** `backend/src/Modules/Ingestion/**` (reports only), its tests, `frontend/src/features/reports/**`, `frontend/src/api/**` (generated), the docs in section 7.
* **Forbidden:** any change to the SPDX 2.3, CycloneDX or JSON report output.
* **Non-goals:** import of SPDX 3, SPDX 3.1, CycloneDX 1.6, storing new data about packages.

## 3. Format and endpoints

No new route and no migration (`ReportArtifact.Format` is free text up to 32 characters).

| | Value |
| :--- | :--- |
| Format name | `spdx3`, alias `spdx3-json`. `spdx` and `spdx-json` stay 2.3 |
| Report type | `sbom` only |
| Content type | `application/spdx+json`. This is the type registered for SPDX JSON; SPDX 3 defines no other that we found |
| File name | `<slug>-sbom-spdx3-<date>.json` for the instant download, extension `spdx3.json` for the workspace, so it never replaces the 2.3 file |

* **One project per file.** `spdx3` without a `projectId` is a `400` with an error on `format`. BSI wants one SBOM per software version, and a file for several projects would have no single subject.
* Roles, audit actions and retention are those of the other SBOM formats.

## 4. Content

The document is `@context` plus `@graph`. Every element has a unique `spdxId` under `https://tromba-portal.local/spdx/<slug>/<new uuid>#`, like the namespace of the 2.3 file. All elements share one `CreationInfo`, with `specVersion` `3.0.1` and the time in UTC whole seconds.

**Profiles:** `core`, `software`, `simpleLicensing`. Not `lite`: it requires a supplier and a copyright text for every package, and the portal has neither.

| Element | Content |
| :--- | :--- |
| `SpdxDocument` | One. Root is the `software_Sbom`. Data license `CC0-1.0` |
| `software_Sbom` | Root is the project's package; lists all packages. `software_sbomType` `source` when a CLI scan fed the inventory, left out for an imported SBOM, whose type is unknown |
| `software_Package`, project | Name, purpose `application`, repository address if it is `http(s)`. Version: the scanned commit, else the default branch |
| `software_Package`, dependency | Name, version, purpose `library`, purl (as `software_packageUrl` and as external identifier), hashes |
| `Tool` | `Tromba Portal`, in `createdUsing` |

### 4.1 Dependencies

1. The project's package has `dependsOn` relationships to its **direct** dependencies.
2. Where the scan said how a package is used, the relationship carries a scope: `test`, `development` or `runtime`. A package the scan could not classify gets no scope. One relationship per scope, not per package.
3. **Transitive** packages are listed in the SBOM without a relationship to the project, with a comment that they are indirect. The portal does not store which package brings them in, and `DYNAMIC_LINK`, which the 2.3 file uses, would claim something else.
4. Every relationship states its `completeness`. For the project: `incomplete` when the assessment was partial or failed, the report view was filtered or split, or the export left out development, test or excluded packages. `complete` only when the assessment was reported as complete with a full view. Otherwise `noAssertion`.
5. Each dependency gets a `dependsOn` to `NoAssertionElement` with completeness `noAssertion`: its own dependencies are not known.

`complete` refers to what the package managers declare. Copied-in code is never in the inventory (`plan/specs/cra.md`, section 11); the document comment says this.

### 4.2 Hashes

Lockfile digests go on the package as `verifiedUsing`, with all stored algorithms (`sha1`, `sha256`, `sha384`, `sha512`). BSI places the SHA-512 on a separate `software_File` with the real file name. The portal has no file name, and a lockfile digest is not always the hash of the delivered file, so no such file element is written.

### 4.3 Licenses

1. **Concluded** (`hasConcludedLicense`): the license the portal works with, as in every other report. It includes curations and identification rules. BSI calls this the distribution licence.
2. **Declared** (`hasDeclaredLicense`): what the package itself says; BSI's original licence. If a curation replaced a license, this is the one detected before. A license from an identification rule, or one known only from another project's scan, is never written as declared. The 2.3 file writes one value for both and stays that way.
3. Expressions come from `SpdxLicenseExporter`. Equal expressions share one `simplelicensing_LicenseExpression`, with the license list version read from the header of `spdx-license-list.txt`.
4. Each `LicenseRef-` gets one `simplelicensing_SimpleLicensingText` with the wording of the 2.3 file. An expression maps exactly the references it contains (`simplelicensing_customIdToUri`).
5. An unknown license, concluded or declared, points to SPDX's "no assertion" license, `https://spdx.org/rdf/3.0.1/terms/ExpandedLicensing/NoAssertionLicense` in the official context.

### 4.4 Company

1. The creator of the SBOM is an `Organization` with the name from the company details (`ADM-02`). It is identified by the contact e-mail if there is one, else by the website; BSI wants one of the two, e-mail first.
2. The project's package names the same organization as `originatedBy`, which is BSI's component creator. Dependencies get none.
3. Without company details the creator is a `SoftwareAgent` "Tromba Portal", and the project has no `originatedBy`.
4. The project's `OwnerEmail` is never written. It can be a personal address, and SBOMs are handed to customers. The repository address is not used to identify the company.

### 4.5 One result from both paths

The instant download and a workspace export without filters contain the same elements, apart from IDs and time. The workspace path therefore has to carry the repository address, the assessment status and view, the scan source and the declared licenses to the renderer. These fields are not added to the JSON report.

## 5. BSI TR-03183-2 v2.1.0

Read in the [document itself](https://www.bsi.bund.de/SharedDocs/Downloads/EN/BSI/Publications/TechGuidelines/TR03183/BSI-TR-03183-2_v2_1_0.pdf?__blob=publicationFile), sections 3 to 6 and 8.2. Its SPDX examples contain keys that SPDX 3.0.1 does not define (`simpleLicensing_LicenseExpression`, `externalIdentifers`, `packageURL`). The official SPDX schema wins.

| Field | BSI | In the file |
| :--- | :--- | :--- |
| SBOM creator | Required | Yes, once the company details are entered (4.4) |
| Timestamp | Required | Yes |
| SBOM-URI | If it exists | Yes: the ID of the SBOM. It is an identifier, not a page |
| Component name | Required | Yes |
| Component version | Required | Dependencies yes. For the project a commit or branch until releases exist (`CRA-04`) |
| Component creator | Required | Partly: the project yes (4.4). Dependencies no, the portal does not store who publishes a package |
| File name | Required | **No.** Not stored |
| Dependencies and their completeness | Required, recursive | Partly: direct ones, and the completeness. Links between packages are not stored |
| Distribution licences | Required | Partly: SPDX IDs yes. Our `LicenseRef-` IDs do not name who assigned them, and the ScanCode license list is not consulted |
| SHA-512 of the deployable file | Required | Partly: lockfile digests, on the package (4.2) |
| Executable, archive, structured | Required | **No.** Needs the files |
| Source code URI | If it exists | Only for the project, as the repository address |
| URI of the deployable form | If it exists | **No.** Not stored |
| Other identifiers | If they exist | Yes: purl |
| Original licences | If they exist | Yes (4.3) |
| Effective licence, source hash, `security.txt` | Optional | No |
| No vulnerability information | Required | Yes: none is written |

## 6. UI

`/reports`, tab **SBOM & Interop**: a button **SPDX 3.0.1 JSON** beside **SPDX 2.3 JSON**, `spdx3` in the row of saved snapshots, and the description and page tour name both versions and say that 2.3 is the one most tools read. Without company details a line says that the file will not name the company, with a link to `/admin/company` for Admins.

## 7. Docs to Update

* `docs/reporting.md`: formats, which SPDX version to choose, the BSI gaps of section 5 in plain words, and that the portal cannot import SPDX 3 files.
* `plan/specs/reporting.md`: list of formats. `plan/specs/cra.md`: baseline, "Newer SBOM formats" in section 11, and the BSI row in section 12.
* `plan/TODO.md`: task row and Specs Index.

## 8. Acceptance Criteria

Tests in `Spdx3ExportTests` (unit) and `Phase3ComplianceReportsTests` / `ReportingWorkspaceTests` (integration).

1. Exports validate against the official SPDX 3.0.1 JSON schema in the unit tests: with every kind of license and hash, and for a project without packages.
2. A sample export also passes the official SHACL rules (`spdx-model.ttl`) in a one-off run, reported in the pull request. SPDX counts a file as conformant only if it passes both.
3. All `spdxId`s are unique and every reference resolves inside the document or to an SPDX-defined individual.
4. Every `LicenseRef-` in an expression is mapped, and no expression maps one it does not contain.
5. A curated license is concluded but not declared; the detected one is declared. A license from an identification rule has no declared counterpart.
6. Completeness follows 4.1 for a complete, partial, unreported and filtered inventory.
7. Both paths give the same elements (4.5). The JSON report does not change.
8. `spdx3` without a project is a `400`. `spdx` and `spdx-json` still give 2.3, and the existing `SpdxExportTests` pass unchanged.
9. No vulnerability data and no `OwnerEmail` in the file.
10. The creator follows 4.4 with an e-mail, with only a website, and without company details.

## 9. Out of Scope / Follow-ups

* CycloneDX 1.6, SPDX 3 import, SPDX 3.1 once it is released.
* Links between packages, publishers and file names. They need new data from the CLI (`portal-contract`).
* The frozen SBOM of a release (`CRA-04`) can use this format later.

## 10. As Built

Built as described. `SbomSource` (first named `Spdx3Source`) loads the data for both paths and `Spdx3Builder` writes the file. Details that sections 1 to 6 leave open:

* The data license `CC0-1.0` is a license expression inside the document, so every reference resolves without a network.
* `SpdxDocument` lists the SBOM, creator, tool and data license. `software_Sbom` lists everything else: packages, relationships and licenses.
* The website is written as `urlScheme`, as in the BSI examples. The repository is an external reference of type `vcs`, without a user name (Azure DevOps puts one into its addresses).
* A project without packages depends on `NoneElement` only when the inventory is complete, otherwise on `NoAssertionElement`.
* "Left out" in 4.1 means that a package really was left out, not only that a filter was set.
* An SBOM import without a commit gets a made-up commit in the portal. The file then has the default branch as version.
* An archived project can be exported in both ways.
* The unit tests check with `JsonSchema.Net` 7.3.4 against an unchanged copy of the official schema (`Fixtures/spdx`). The SHACL rules were run once with `pyshacl`.
