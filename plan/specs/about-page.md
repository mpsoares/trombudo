# About Page (`UX-02`)

Status: built
Scope: `[backend]` `[frontend]` `[infra]` `[docs]`
Depends on: none
Locks: `openapi-client`, `route:/about`
Contract impact: none

**Baseline (2026-12-31, `main` at `09cad09`):**
* Root `LICENSE` holds the MIT license for Tromba Portal.
* `frontend/src/components/layout/AppShell.tsx` renders the sidebar footer (`Vulnerability data` and `API Status`); `frontend/src/lib/routes.ts` and `frontend/src/App.tsx` own client-side routes.
* `.github/workflows/release-images.yml` already passes `VERSION` as a Docker build arg to `backend/Dockerfile` and `frontend/Dockerfile`.
* `tromba licenses --format notices` generates consolidated `THIRD-PARTY-NOTICES.txt` from lockfiles and package metadata.

## 1. Objective

Add a discreet `/about` page accessible to any signed-in user with collapsible sections for product overview, software versions, enabled modules, Tromba Portal's license, and generated third-party notices (produced with Tromba itself). Keep the main navigation uncluttered while giving users, operators, and auditors quick visibility into running versions, active capabilities, and open-source attributions without exposing sensitive configuration.

## 2. Scope

* **Allowed:**
  * `backend/src/TrombaPortal.Api/AboutEndpoints.cs` (and registration in `Program.cs`, plus embedded/bundled `LICENSE` and `THIRD-PARTY-NOTICES.txt` resources in `TrombaPortal.Api.csproj`), `backend/tests/TrombaPortal.IntegrationTests/AboutEndpointTests.cs`.
  * `frontend/src/features/about/**`, `frontend/src/components/layout/AppShell.tsx`, `frontend/src/lib/routes.ts`, `frontend/src/App.tsx`, `frontend/src/api/schema.d.ts` (regenerated), and unit tests.
  * `backend/Dockerfile`, `frontend/Dockerfile`, `.github/workflows/release-images.yml` (pass `VERSION` and `GIT_SHA` build args into runtime metadata), and checked-in `THIRD-PARTY-NOTICES.txt` generated via `tromba licenses`.
  * `docs/about.md` and `docs/README.md`.
* **Forbidden:**
  * No database schema changes or migrations.
  * No changes to `cli/` or `contracts/`.
  * No exposure of secrets, hostnames, connection strings, API keys, tenant IDs, provider URLs, or internal IPs.
* **Non-goals:**
  * Anonymous/unauthenticated access to `/about` or `GET /api/v1/about`.
  * Runtime SBOM/license re-scanning on every request (third-party notices are generated at build/maintenance time via `tromba licenses --format notices` and bundled as a static asset).

## 3. Rules

1. **Authentication:** `GET /api/v1/about` requires `RequireDev` (any signed-in user: `Dev`, `LicenseAuditor`, `AppSecAuditor`, `Auditor`, `Admin`; rejects anonymous callers with `401` and PAT/pipeline keys with `403`).
2. **Non-sensitive summary only:** Enabled modules and versions return strictly safe identifiers, booleans, and high-level enum labels. Never include provider URLs, mail hosts, database connection strings, Azure/GitHub org names, API keys, or tenant IDs.
3. **Version sourcing:**
   * Backend API version and optional short commit SHA come from `AssemblyInformationalVersionAttribute` (populated via `-p:InformationalVersion` from `VERSION` and `GIT_SHA` Docker build args, defaulting to `0.0.0-dev` locally).
   * Frontend version comes from `import.meta.env.VITE_APP_VERSION` (populated from `VERSION` Docker build arg, defaulting to `0.0.0-dev`).
   * Runtime metadata includes `.NET` runtime description (`RuntimeInformation.FrameworkDescription`) and PostgreSQL server major/minor version queried safely via `SELECT current_setting('server_version')` (major.minor only, e.g. `17.x`, falling back to `null` if unavailable).
4. **Enabled modules list:** Derived live from backend configuration and persisted feature settings (read-only):
   * `authMode`: `Local` | `EntraId` | `Hybrid` | `Dev`
   * `activeVulnerabilityScanning`: enabled/disabled (`Scanning:EnableBackgroundWorker`)
   * `outboxDelivery`: enabled/disabled (`Integrations:EnableOutboxWorker`)
   * `ticketProvider`: `AzureDevOps` | `GitHub` | `None` (from active provider setting)
   * `emailDelivery`: configured/unconfigured (true only when mail host is configured and non-empty; never returns host/address)
   * `aiPrReview`: enabled/disabled (`ai_review_settings.Enabled` and provider configured)
   * `aiAssistedFix`: enabled/paused (`ai_review_settings.AiFixMonthlyTokenLimit > 0` and provider configured)
   * `packageHealth`: enabled/disabled (`BackgroundJobs:PackageHealthSync:Enabled`)
   * `watchlist`: enabled/disabled (`BackgroundJobs:WatchlistSync:Enabled`)
   * `slaEngine`: enabled/disabled (`BackgroundJobs:SlaAlerts:Enabled`)
   * `craCompliance`: enabled (`true`, built-in)
   * `telemetry`: enabled/disabled (`OTEL_EXPORTER_OTLP_ENDPOINT` set; never returns URL)
5. **License & Third-Party Notices:**
   * `licenseText` is loaded from the bundled root `LICENSE` file (MIT License).
   * `thirdPartyNotices` is loaded from a bundled `THIRD-PARTY-NOTICES.txt` generated with Tromba (`tromba licenses backend --format notices` + `tromba licenses frontend --format notices`, merged with clear Backend / Frontend section headers, or `tromba licenses . --exclude-path cli/** --exclude-path operator/** --format notices`). If absent in a local dev checkout, return a clear placeholder string rather than failing with `500`.
6. **Caching:** Version, license text, and third-party notices are loaded once and cached in memory; enabled module states reflect live settings on request.

## 4. Data Model

None. Reads existing `company_profiles` (name only, if set), `ai_review_settings` (booleans/limits only), and active integration settings read-only.

## 5. Endpoints

* `GET /api/v1/about` (`RequireDev`):
  * Returns `200 OK` JSON (camelCase):
    ```json
    {
      "product": {
        "name": "Tromba Portal",
        "description": "Centralized dependency vulnerability, license compliance, and security governance platform for Tromba.",
        "repositoryUrl": "https://github.com/mpsoares/trombudo",
        "companyName": "Acme Corp"
      },
      "versions": {
        "portalApi": "0.41.0",
        "commitSha": "09cad09",
        "dotnetRuntime": ".NET 10.0.x",
        "postgresVersion": "17.4"
      },
      "modules": [
        { "key": "authMode", "label": "Authentication", "enabled": true, "detail": "Local" },
        { "key": "activeVulnerabilityScanning", "label": "Active Vulnerability Scanning", "enabled": true, "detail": null }
      ],
      "license": {
        "spdxId": "MIT",
        "text": "MIT License..."
      },
      "thirdPartyNotices": {
        "generatedBy": "Tromba",
        "text": "..."
      }
    }
    ```
  * Returns `401` for unauthenticated callers and `403` for PAT or pipeline API key callers.

## 6. Background Jobs

None.

## 7. UI

* **Discreet entry point:** At the bottom of the sidebar footer in `AppShell.tsx` (below `API Status`), render a subtle muted link (`Info` icon + `About` + short frontend/API version tag when available) navigating to `/about`. Active state highlights quietly without adding a top-level sidebar category.
* **Route & access:** `/about` (`AboutPage`), accessible to all signed-in users (`RequireDev`).
* **Layout:** Centered single-column page (`max-w-4xl`) with five collapsible `<details>` / disclosure cards (accessible keyboard toggle with `ChevronDown`/`ChevronRight` indicator):
  1. **About** *(expanded by default)*: Tromba brand mark, concise product summary, configured organization name (if present), and repository link.
  2. **Versions** *(collapsed by default)*: Key/value list showing Portal API version, commit SHA (when present), Frontend build version (`VITE_APP_VERSION`), .NET runtime, and PostgreSQL version, plus a one-click **Copy version summary** button for bug reports.
  3. **Enabled Modules** *(collapsed by default)*: Clean grid/list of modules with `Enabled` / `Disabled` (or mode/provider label) badges.
  4. **License** *(collapsed by default)*: `MIT` badge and scrollable monospace viewer for Tromba Portal's license text.
  5. **Third-Party Notices** *(collapsed by default)*: Generated-with-Tromba attribution note, client-side text filter input (matches package or license lines), **Copy** and **Download `THIRD-PARTY-NOTICES.txt`** buttons, and scrollable monospace viewer.
* **States:** Loading skeleton, non-blocking error banner with retry if `GET /api/v1/about` fails, and clean fallback if third-party notices are empty.

## 8. Audit, Security & Observability

* No audit log entries (read-only page).
* **Security:** Must never return secrets, credentials, internal URLs, connection strings, mail servers, tenant/client IDs, or external org names. Verify in `AboutEndpointTests` that configured secrets/URLs (e.g. AI provider URL/key, mail host, DB password) never appear anywhere in the `GET /api/v1/about` response body.

## 9. Docs to Update

* `docs/about.md`: brief operator/user doc describing `/about`, Docker `VERSION`/`GIT_SHA` build args, and how to regenerate `THIRD-PARTY-NOTICES.txt` with `tromba licenses --format notices`.
* `docs/README.md`: add `about.md` to the index table.

## 10. Acceptance Criteria

1. `AboutEndpointTests` verifies `GET /api/v1/about` returns `200` for signed-in `Dev`, `LicenseAuditor`, and `Admin` sessions; returns `401` for anonymous callers; returns `403` for PAT and pipeline `X-Api-Key` callers.
2. `AboutEndpointTests` verifies response includes non-empty product, versions, enabled modules reflecting live settings (including `aiAssistedFix` toggled by pool limit > `0`), MIT license text, and third-party notices text, while asserting zero secret/URL/connection-string leakage.
3. `THIRD-PARTY-NOTICES.txt` is generated using `tromba licenses` covering `backend/` and `frontend/` (excluding `cli/` and `operator/`) and bundled cleanly in the backend build/image.
4. Frontend OpenAPI client (`frontend/src/api/schema.d.ts`) is regenerated with zero manual DTO typing.
5. Frontend unit tests verify `/about` renders all five collapsible sections (**About** open by default, others collapsed), toggles sections cleanly, filters third-party notices, and shows the discreet sidebar footer link in `AppShell`.
6. `docker compose config -q`, backend `dotnet build` + `AboutEndpointTests`, and frontend `npm run typecheck`, `npm test`, and `npm run build` all pass.

## 11. Out of Scope / Follow-ups

* Exporting a live CycloneDX/SPDX SBOM of the portal itself from `/about`.
* Automated CI drift check failing PRs when `THIRD-PARTY-NOTICES.txt` is out of date.

## 12. As Built

Implemented `GET /api/v1/about` (`AboutEndpoints.cs`, `RequireDev`) returning product metadata, parsed `InformationalVersion` + `.NET` runtime + PostgreSQL version, live non-sensitive enabled module states, embedded MIT `LICENSE`, and embedded `THIRD-PARTY-NOTICES.txt` generated via `tromba licenses . --prod-only --exclude-test-projects --exclude-path "cli/**,operator/**" --allow-restore --format notices`. Wired `VERSION`/`GIT_SHA` through `backend/Dockerfile`, `frontend/Dockerfile`, and `.github/workflows/release-images.yml`, regenerated `frontend/src/api/schema.d.ts`, added discreet sidebar footer link in `AppShell.tsx` and collapsible `/about` UI (`AboutPage.tsx`) with version copy and notice filter/download, documented in `docs/about.md`, and verified with `AboutEndpointTests` and frontend unit tests.
