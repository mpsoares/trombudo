# Contract Note: Scans Keep Known KEV and EPSS (`ING-05`)

- **Date:** 2026-12-22
- **Task:** `ING-05`
- **Side changed:** Portal (`backend/`)

## Surface Affected

- `POST /api/v1/scans`: no change to the request or response shape. For a finding the project already has:
  - `isKev: false` (or absent) no longer clears a known KEV flag. `isKev: true` still sets it.
  - `epssScore: null` (or absent) no longer clears a known score. Any score, including `0`, still replaces it.
- The CLI sends `false` and `null` when it runs without `--enrich`, so the portal cannot tell "not checked" from "not listed". The portal's active scan already follows the same rule.

## Compatibility

- **CLI impact:** None. A CVE that CISA removes from the KEV catalog keeps its flag, as it already does with the active scan.
