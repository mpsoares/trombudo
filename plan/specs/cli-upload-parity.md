# VEX Kinds and Package Digests from the CLI (`CLI-02`)

Status: built
Scope: `[cli]` `[backend]`
Depends on: none. `P4-06` and `P4-08` (portal side) are built
Locks: `portal-contract`, `openapi-client`
Contract impact: yes: `POST /api/v1/scans`, `GET /api/v1/policy` and `POST /api/v1/policy/sync`. Note: `contracts/2026-12-29-vex-kinds-and-digests.md`

**Baseline (2026-12-27, `main` at `f031ee8`):**

* **VEX kinds:** the portal sends `vexKind` with each suppression in `GET /api/v1/policy` and accepts `kind` in `localSuppressions`. The CLI uses neither. It translates with its own tables, `MapReasonToKind` and `MapKindToReason` in `PortalClient.cs`. `POST /api/v1/policy/sync` accepts only `reasonType`.
* **Digests:** the CLI reads and checks package digests from lockfiles (`PackageHashes`) and writes them to its own SBOM. It does not upload them, so SBOM files from the portal have none for projects scanned by the CLI. The portal accepts `packages[].hashes` (`docs/assessment-metadata.md`).
* **`portal:` config block:** it does not exist. `RepoConfig` refuses it as an unknown key. The settings are options and `TROMBA_PORTAL_*` environment variables.

## 1. Objective

The portal and the CLI use one translation of VEX kinds, the one in the portal, and SBOM files from the portal contain the digests that the lockfiles have.

## 2. Scope

* **Allowed:** `cli/src/Tromba.Core/Portal/**`, `RepositorySyncEndpoint.cs` and its contract.
* **Forbidden:** what a suppression covers, the build gate, the JSON and SARIF reports of the CLI.
* **Non-goals:**
  * License evidence (obligations, curation, texts): frozen (`B2`).
  * The `portal:` block. The environment variables already cover CI. An address in a file of the repository would also let anyone who can open a pull request send the API key to another server.

## 3. Rules

### 3.1 VEX kinds

1. The CLI takes the kind of an approved suppression from `vexKind`. If it is missing or not one of `false-positive`, `not-affected`, `mitigated` and `risk-accepted`, the kind is `risk-accepted`, the weakest claim.
2. Rules of the repository are sent with `kind`, in a scan and in `tromba sync`, and without `reasonType`. A rule without a kind is sent as `risk-accepted`, which is what the CLI already takes it for.
3. `MapReasonToKind` and `MapKindToReason` are deleted. A cached policy that has a suppression without `vexKind` counts as no cache: the CLI fetches without the stored ETag. Otherwise the portal would answer `304` and the old copy would stay.
4. `POST /api/v1/policy/sync` reads `kind` and `reasonType` as `POST /api/v1/scans` does: either, or both if they agree. With neither, the rule is a `Temporary` one. An unknown value, or two that disagree, is `400` and names the rule.

### 3.2 Digests

1. The CLI sends the digests of each package version as `hashes`: algorithm, and lowercase hex.
2. If a package is in several lockfiles, their digests are combined without duplicates and in a fixed order (algorithm, then value).
3. At most 8 are sent, because the portal stores no more and refuses a scan with more than 16 for one package. SHA-512 goes first, then SHA-384, SHA-256 and SHA-1.
4. Only digests that `PackageHashes` accepted are sent. A malformed digest in a lockfile never makes the portal refuse the scan.
5. A package without digests is sent without the field, not with an empty list.
6. Digests are information. They change no finding, gate or permission.

## 4. Data Model

No change. `project_dependencies.Hashes` exists.

## 5. Endpoints

`POST /api/v1/policy/sync`: `rules[]` gets the optional `kind`. Nothing else changes.

## 6. Background Jobs

None.

## 7. UI

None. The **Integrity** column of the Dependencies tab, and the hashes in CycloneDX and SPDX 3 files, get values for projects scanned by the CLI.

## 8. Audit, Security & Observability

No new audit actions. Digests are public values, not secrets.

## 9. Docs to Update

`docs/assessment-metadata.md` (remove both notes that the CLI does not send `hashes`), `docs/suppression-taxonomy.md` (section "For the CLI"), `cli/docs/configuration.md` if it names the translation, and the contract note.

## 10. Acceptance Criteria

CLI (`PortalSuppressionTests`, `PortalSyncTests`, `PortalComponentPayloadTests`):

1. A policy with `vexKind: mitigated` gives a rule of the kind `mitigated`, whatever `reasonType` says. Without `vexKind` it is `risk-accepted`.
2. Each of the four kinds in `suppressions.yaml` is sent as `kind`, in a scan and in a sync.
3. A package in two lockfiles with the same digest is sent with one, and with different digests with both.
4. A package with 20 different digests is sent with 8, SHA-512 first. A malformed digest is left out and the rest are sent.
5. A cached policy without `vexKind` is fetched again without `If-None-Match`.
6. Two scans of the same files send the digests in the same order.

Portal (`SuppressionApprovalTests`):

7. A sync with `kind: not-affected` requests a `NotExploitable` suppression. An unknown kind, and a kind that disagrees with `reasonType`, are `400` and request nothing.

Both together, once by hand:

8. After a scan of a project with a `package-lock.json`, its CycloneDX file from the portal has the digests of the lockfile.

## 11. Out of Scope / Follow-ups

* Comparing digests between projects or with the registry, to notice a replaced package.
* From the original task and not planned: advisory summary, upgrade type, scan coverage, `--baseline portal` and requesting suppressions from the TUI.

## 12. As Built

The CLI reads approved dispositions from `vexKind` and sends repository rules with `kind` alone. Repository sync validates both vocabularies before requesting any rules. Scan uploads combine validated digests per package version and send up to eight in deterministic order. The existing portal inventory, CycloneDX and SPDX 3 exports consume them without a migration.
