# Scan assessment on upload (CLI)

* **Change:** `POST /api/v1/scans` now carries `assessment`: `id`, `sourceRevision` (left out when the CLI does not know it), `status` (`complete`, `partial` or `failed`) and `reportView` (`kind`, `total`, `visible`, `filters`). No new portal field: the portal has accepted it since `P4-08`.
* **Side:** CLI (`CLI-06`).
* **Meaning:** `reportView` describes the upload, not the report the user sees. The upload always holds every active finding, so a display filter such as `--min-severity` still sends `full`. A license-only scan sends `filtered` with the filter `licenses-only`. A scan that assessed no package inventory (Trivy only) sends `failed`, so the portal keeps the package list it has.
* **Compatibility:** new CLI with a portal older than `P4-08`: the field is ignored. Old CLI with new portal: unchanged, so an upload from CLI 0.36.0 or older whose advisory source failed still resolves the findings it missed.
