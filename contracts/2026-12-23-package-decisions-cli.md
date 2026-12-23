# Package permission check (CLI)

* **Change:** in portal mode the CLI calls `POST /api/v1/policy/packages` once per scan, in requests of at most 20,000 packages (gzip when large), and gates licenses on `Denied` only. `POST /api/v1/scans` keeps its shape, with these new values: `packages[].license` is the detected license, never a local override; a denied package is a `License` finding with `externalId` `package-denied` and severity `High`; a denial lifted by an approved suppression is sent with `isSuppressed: true`. Report JSON, SARIF and CycloneDX gain the license rule `deny-package`.
* **Side:** CLI (`CLI-05`). The Portal half is `B3-APP`, note `2026-12-23-package-decisions-portal.md`.
* **Compatibility:** old CLI with new portal: unchanged. New CLI with old portal: `404` or `405` without a project problem means the portal has no check, so the CLI uses `GET /api/v1/policy` as before. A timeout, `401`, `403`, `429` or `502`-`504` warns and falls back, or exits 2 with `--portal-strict`. Any other status, or an answer that does not match the list, makes the scan incomplete.
* **Suppressions:** the endpoint does not consider them, so the CLI applies the approved ones from `GET /api/v1/policy`.
* **Report readers:** a strict reader of `policyViolations[].rule` must accept `deny-package`.
