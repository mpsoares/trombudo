# Compare a repository's rules with the portal (`CLI-09`)

Status: built
Scope: `[backend]` `[cli]`
Depends on: `PORTAL-WINS`, `GOV-07`, `GOV-08`
Locks: `portal-contract`, `cli-flags`, `openapi-client`
Contract impact: yes: `POST /api/v1/policy/sync`, note `contracts/2026-12-25-repository-sync.md`

**Baseline (2026-12-25, `main` at `5d10ab2`):** the CLI fetches the policy for each scan (`GET /api/v1/policy`), and a scan upload turns repository rules into requests (`ScanIngestionService`). A repository cannot see what was decided without a scan.

## 1. Objective

In portal mode, a developer can see what the portal decided on the repository's own rules, keep a readable copy of the portal's decisions next to them, and request the missing ones without a scan.

## 2. Scope

* **Allowed:** `backend/src/Modules/Governance`, the request import in `backend/src/TrombaPortal.Infrastructure/Governance`, `cli/`.
* **Non-goals:** writing portal decisions into `suppressions.yaml`, `licenses.yaml` or `config.yaml`; sending license rules or overrides from a repository (only the portal sets them); a UI.

## 3. Rules

* The copy, `.tromba/portal-policy.yaml`, is for reading. Scans never use it: whoever can change the repository can change it, and an approval that ended in the portal would live on in it.
* It names no reviewer and carries no review comments. It changes only when a decision does.
* It goes into the nearest `.tromba/` folder that a scan of the same target uses, or else into the repository root.
* A sync that could not ask the portal changes nothing and exits 2.
* `--push` requests only rules the portal does not know, one request per advisory whichever of its IDs the rules use. A rejected rule that has not changed is not requested again. It never replaces a waiting request, because nothing shows that the folder is the current state of its branch.
* A request hides nothing until an auditor approves it.

## 4. Data Model (claim `migrations`)

None.

## 5. Endpoints

`POST /api/v1/policy/sync?project={slug}` (`RequirePipeline`): `{ branch, submit, rules[] }`, at most 5,000 rules. Answers `200` with `requested`, `rules[]` (`targetValue`, `state`: `NotRequested`, `Pending`, `Approved`, `Rejected`; same order), `packageDecisions[]` and `licenseIdentifications[]`. `400` names the rule that is not valid and requests nothing, `403` for a key of another project, `404` for an unknown project. Repeating a call adds nothing.

A package rule counts as approved only when an approval covers all of it: an approval for `npm:lib@1.0.0` does not cover a rule for `npm:lib`.

## 6. Background Jobs

None.

## 7. UI

None. Requests appear in the existing queue with their branch.

## 8. Audit, Security & Observability

`Suppression.ImportedFromCli`, by the API key, as for a scan.

## 9. Docs to Update

`docs/suppression-review.md`, `cli/docs/configuration.md`, `cli/README.md`, `contracts/`.

## 10. Acceptance Criteria

1. `SuppressionApprovalTests.Sync_*` (portal) and `PortalSyncTests` (CLI) pass.
2. A scan gives the same result with and without the file.

## 11. Out of Scope / Follow-ups

None.

## 12. As Built

As above. A scan also recognises a waiting, approved or rejected request under another ID of the same advisory, so a request made before the first scan is not repeated by it.
