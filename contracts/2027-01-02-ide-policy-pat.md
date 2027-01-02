# IDE-01: Read-only policy access with User Personal Access Tokens

- **Change:**
  - `GET /api/v1/policy` and `POST /api/v1/policy/packages` (`AuthPolicies.RequirePolicyRead`) now accept valid user Personal Access Tokens (`Authorization: Bearer tromba_pat_*`, `UserPat` scheme) in addition to `X-Api-Key`, cookie sessions, JWT bearer tokens, and Dev auth. All mutating, admin, triage, scan upload (`POST /api/v1/scans`), and repository sync (`POST /api/v1/policy/sync`) endpoints remain closed to `UserPat`.
  - CLI read-only policy sync (`PortalClient.FetchPolicyAsync`, `PortalClient.CheckPackagesAsync`, `PortalClient.ProbeAsync`, `ScanPipeline`, and `DoctorCommand`) accepts `TROMBA_USER_TOKEN` when `TROMBA_API_KEY` / `--api-key` is absent (`TROMBA_API_KEY` continues to take precedence). When authenticated with `TROMBA_USER_TOKEN`, `ScanPipeline` and `PortalClient.PushScanAsync` skip scan uploads and never send `TROMBA_USER_TOKEN` to `POST /api/v1/scans`.
- **Side:** Both (Portal and CLI), task `IDE-01`.
- **Compatibility:**
  - **Old CLI with new Portal:** fully compatible; `X-Api-Key` precedence, payloads, ETag handling, and status codes are unchanged.
  - **New CLI with old Portal:** `X-Api-Key` pipelines are unchanged. A new CLI configured with only `TROMBA_USER_TOKEN` against an older portal receives `403 Forbidden` on `GET /api/v1/policy` and falls back cleanly to cached or local policy with a clear warning.
