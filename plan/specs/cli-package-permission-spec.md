# CLI Package Permission (`CLI-05`)

Status: built
Scope: `[cli]`, plus the docs and contract note.
Depends on: `B3-APP` (merged), decision `PKG-GATE`.
Locks: `portal-contract`, `report-schema`, `cli-flags`.
Contract impact: yes, CLI side. The CLI starts calling `POST /api/v1/policy/packages`, sends the detected license in `POST /api/v1/scans`, and reports gain the rule `deny-package`. Note: `contracts/2026-12-23-package-decisions-cli.md`.

**Baseline (2026-12-23, `main` at `647a0c7`):** the CLI merges the portal's license policy into the repository's own settings and decides alone. Package decisions and identified licenses never reach a pipeline, a local exception can lift a portal denial, and a local license override is uploaded as if the package declared it.

## 1. Objective

In portal mode the portal decides whether each package may be used. A denied package fails the build. An approved, unknown or new one does not, and the output says how many still wait for review.

## 2. Scope

* **Allowed:** `cli/**`, `cli/docs/**`, `docs/license-compliance.md`, `contracts/**`.
* **Forbidden:** vulnerability gating; `backend/`; `frontend/`.
* **Non-goals:** `tromba licenses` and the interactive license editors, which stay local; caching the portal's answers; showing the portal's license in the local inventory (violations do show it).

## 3. Rules

1. After the license inventory is built, the CLI sends every distinct package once, with its **detected** license (the strictest by the portal's rules when projects declare different ones), in requests of at most 20,000.
2. When the portal has no such project, the question is asked without a project, so global rules apply, as for the license policy.
3. A complete answer **replaces** the local license verdict. `licenses.fail_on`, `deny_licenses`, `allow_licenses`, `allow`, `overrides` and the matching options neither add nor remove a violation. If any gating setting is present the CLI warns that it is not used.
4. Only `Denied` is a violation. A denial by package decision has the rule `deny-package`; one by license keeps `deny-license`.
5. Approved portal suppressions still lift a denial, because the endpoint does not consider them. A `Package` suppression lifts any denial of the packages it matches, including its version. npm names are matched with their case, NuGet names without. A `License` suppression lifts only a denial by license, when the license passes the portal's rules without the suppressed ID. The portal's own evaluation of imported projects does the same.
6. The flag `--ignore-dev-in-policy` (or `--prod-only` with `--filter-affects-policy`) still exempts dev-only packages. The same settings in the config file do not: the repository must not exempt itself. The CLI warns when it ignores them.
7. The scan upload sends the detected license, never a local override. A package denial is uploaded as a `High` license finding with external ID `package-denied`; a license denial keeps the matched license ID. A lifted denial is uploaded as suppressed. A package approved by a package decision gets no finding.
8. **Fallback.** If the policy sync already failed, the packages are not asked. If the portal cannot be reached or refuses the key (`401`, `403`, `429`, `502`-`504`, timeout), the CLI warns that package decisions were not checked and uses the license policy as before. With `--portal-strict` it stops with `PORTAL_SYNC_ERROR` and exit code 2. A portal that rejects the list, fails on it (`400`, `413`, `500`) or answers it wrongly is not an outage: the scan reports `PORTAL_CHECK_REJECTED` and is incomplete, also without `--portal-strict`, so that repository content cannot switch the check off. For the same reason a config file cannot set a portal timeout below 30 seconds (`--timeout` can), and the portal policy is never cached inside the repository, in a config `cache_dir`, or for a lifetime set by the config.
9. A portal without the endpoint (`404` or `405`) is not a failure: the CLI uses the license policy as before.
10. Vulnerabilities are never affected by the answer.

## 4. Output

`portal: licenses checked for N packages: D denied, W waiting for review` on stderr, for every report format.

## 5. Docs to Update

`cli/docs/configuration.md`, `cli/docs/licenses.md`, `docs/license-compliance.md`, `contracts/README.md` and the contract note.

## 6. Acceptance Criteria

1. An approved package that needs review builds, and the count is shown.
2. A denied package fails the build and is uploaded as `High` / `package-denied`.
3. An approved package with a denied license builds.
4. Local exceptions and overrides cannot lift a denial; local `fail_on` and deny settings cannot block a package the portal does not deny.
5. Each kind of approved suppression lifts a denial it covers and no other.
6. Both requests carry the detected license when a local override exists.
7. An old portal, an unreachable portal and `--portal-strict` behave as in rules 8 and 9.
8. An approved package with a vulnerability still fails the vulnerability gate.

## 7. Out of Scope / Follow-ups

* Pipelines get this only with a CLI release from upstream `mpsoares/tromba` (`CLI-REL`).

## 8. As Built

Built on `feat/cli-05-portal-package-check`. The question, the answer checks and the verdict are in `cli/src/Tromba.Core/Portal/PortalPackageCheck.cs`; `ScanPipeline` calls them after the license inventory. Not released: see section 7.
