# Company Details (`ADM-02`)

Status: partial
Scope: `[backend]` `[frontend]` `[docs]`
Depends on: none
Locks: `migrations`, `openapi-client`, `route:/admin`
Contract impact: none

**Baseline (2026-12-27, `main` at `e051a91`):** the portal does not know which company runs it. One installation holds one company (`plan/specs/multi-tenancy.md`). `/admin` has five sections (`frontend/src/features/admin/admin-sections.ts`). The manufacturer of a product is typed in for each product (`Product.Manufacturer`).

## 1. Objective

An Admin enters once who the company is. The SPDX 3 export (`REP-07`) names it as the creator of the SBOM, which BSI TR-03183-2 requires as an e-mail or web address. New products suggest its name as the manufacturer.

## 2. Approaches

* **A page in Admin with one database row (chosen, proposed by the owner):** editable without a restart, with an audit entry.
* **Environment variables:** no migration, but only the operator could change them.
* **Fields per project or product:** allows several legal entities, but repeats the same data everywhere. Can be added later as an override.

## 3. Rules

1. Three fields, and only these, because each has a use today:

| Field | Rule | Used for |
| :--- | :--- | :--- |
| `Name` | Required, at most 200 characters | SBOM creator; suggested manufacturer |
| `Website` | Optional, absolute `http(s)` address without user name or password, at most 500 characters | SBOM creator when there is no e-mail |
| `ContactEmail` | Optional, a valid address, at most 254 characters | SBOM creator |

2. At least one of `Website` and `ContactEmail` is required.
3. The page says that these details appear in SBOM files that customers receive, and recommends a shared mailbox over a personal address.
4. Until the details are entered everything keeps working. The SPDX 3 file then names the portal as its creator.
5. A changed name does not change existing products or saved report files.

## 4. Data Model (claim `migrations`)

Table `company_profile`: `Id` (fixed key, so there is at most one row), `Name`, `Website` (null), `ContactEmail` (null), `UpdatedBy`, `UpdatedAtUtc`. EF migration, no data to convert.

## 5. Endpoints

* `GET /api/v1/company-profile` (`RequireDev`): `200`, with null fields when nothing was entered. Every role can export SBOMs that contain these details.
* `PUT /api/v1/company-profile` (`RequireAdmin`): `200`, or `400` with an error per field.

They live in the `Governance` module, next to products. `Ingestion` reads the table for the export; that read is recorded in `plan/ARCHITECTURE.md`.

## 6. UI

* `/admin/company`, a new section **Company** with the three fields, **Save**, and who changed it last. It gets a page tour entry like the other sections.
* **Compliance → Products:** a new product starts with the company name as manufacturer. It can be changed.
* `/reports`, SBOM tab (built with `REP-07`): without company details a line says that the SPDX 3 file will not name the company. Admins get a link.

## 7. Audit

`CompanyProfile.Updated`, with the old and new values.

## 8. Docs to Update

`docs/admin-console.md`, `docs/cra.md`, `plan/specs/admin-console.md`, `plan/ARCHITECTURE.md`, `plan/TODO.md`.

## 9. Acceptance Criteria

Tests in `CompanyProfileTests` (integration).

1. An Admin saves and reads the details; saving again changes the same row.
2. `Dev` and `Auditor` can read, and get `403` on `PUT`.
3. A missing name, both addresses missing, a bad e-mail, an address that is not `http(s)` and one with a password each give a `400` on the right field.
4. Saving writes one audit entry.
5. The form for a new product suggests the name; editing an existing product does not change its manufacturer.

## 10. Out of Scope / Follow-ups

* Postal address and a contact for reporting vulnerabilities. The user information under the CRA needs both, but nothing in the portal prints them yet. They fit with `CRA-04` or `CRA-05`.
* Company details in CycloneDX and SPDX 2.3 files, whose output stays unchanged for now.
* Logo on reports, and several legal entities.

## 11. As Built

Built as described, with these notes:

* The section is the first one in Admin; `/admin` still opens **Access & Identity**.
* The line on `/reports` about missing details comes with `REP-07`, as planned in section 6. Until then no file contains the details.
