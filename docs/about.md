# About Page

Signed-in users can open `/about` from the discreet **About** link at the bottom of the sidebar footer (`AppShell`).

## What it shows

The page presents five collapsible sections (**About** open by default; the others collapsed):

1. **About:** Product overview, copyright, repository link, and configured organization name (if set under **Admin → Company Profile**).
2. **Versions:** Portal API version, optional build commit SHA, frontend build version, `.NET` runtime version, and PostgreSQL server version, plus a one-click **Copy version summary** button.
3. **Enabled Modules:** Live read-only active/inactive status of portal modules (`Authentication` mode, `Active Vulnerability Scanning`, `Outbox Delivery`, `Ticket & PR Integration`, `E-mail Delivery`, `AI PR Security Review`, `Developer AI-Assisted Fix`, `Package Health Sync`, `Package Scoring`, `Product Watchlist Sync`, `SLA Engine & Alerts`, `EU CRA Compliance`, and `OpenTelemetry Export`).
4. **License:** Tromba Portal's MIT license text (embedded from the repository root `LICENSE`) alongside a brief notice and link to the [Editions & Roadmap](editions-and-roadmap.md) page.
5. **Third-Party Notices:** Consolidated open-source notices for backend (NuGet) and frontend (npm) runtime dependencies, with instant line filtering, copy, and `THIRD-PARTY-NOTICES.txt` download.

## Access & privacy

* `GET /api/v1/about` requires a signed-in user session (`RequireDev`, which covers `Dev`, `LicenseAuditor`, `AppSecAuditor`, `Auditor`, and `Admin`).
* Unauthenticated requests receive `401`; Personal Access Tokens and pipeline `X-Api-Key` credentials receive `403`.
* No secrets, internal URLs, provider endpoints, mail hosts, tenant IDs, or connection strings are returned.

## Build version metadata

`release-images.yml` passes `VERSION` and `GIT_SHA` Docker build arguments into both images:

* `backend/Dockerfile` sets `-p:InformationalVersion=${VERSION}+${GIT_SHA}` during `dotnet publish`.
* `frontend/Dockerfile` sets `VITE_APP_VERSION=${VERSION}` during `npm run build`.

Local builds without these build arguments fall back to `0.0.0-dev`.

## Regenerating `THIRD-PARTY-NOTICES.txt`

The bundled notices file is generated with Tromba itself across `backend/` and `frontend/` (production dependencies only, excluding `cli/`, `operator/`, and test projects):

```powershell
tromba licenses . --prod-only --exclude-test-projects --exclude-path "cli/**,operator/**" --allow-restore --format notices --output THIRD-PARTY-NOTICES.txt
Copy-Item -Force THIRD-PARTY-NOTICES.txt backend\src\TrombaPortal.Api\Resources\THIRD-PARTY-NOTICES.txt
```
