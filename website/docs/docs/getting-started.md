---
title: Getting Started & Local UAT Setup
description: Launch Tromba Portal locally with Docker Compose, install the Tromba CLI, upload your first scan, or import a CycloneDX/SPDX SBOM.
---

# Getting Started & Local UAT Setup

You can run the full Tromba Portal locally — PostgreSQL 17, .NET 10 API, React/Vite UI, and Mailpit test mail server — in a few minutes using Docker Compose.

## 1. Prerequisites

- Docker Engine + Docker Compose v2
- Optional for local CLI builds: `.NET 10 SDK` (or download a prebuilt `cli-v*` binary from [GitHub Releases](https://github.com/mpsoares/trombudo/releases))

## 2. Launch Local UAT with Docker Compose

Clone the repository and configure a local `.env` file (starting from `.env.example`). Never commit real secrets or passwords.

```bash
git clone https://github.com/mpsoares/trombudo.git
cd trombudo
cp .env.example .env
```

For production-like interactive sign-in locally (`AUTH_MODE=Local`), set the bootstrap administrator credentials via environment variables on the first boot:

```powershell
$env:AUTH_MODE = "Local"
$env:AUTH_BOOTSTRAP_ADMIN_EMAIL = "admin@example.com"
$env:AUTH_BOOTSTRAP_ADMIN_PASSWORD = "<strong-password-min-12-chars>"
$env:AUTH_COOKIE_SECURE = "false" # loopback HTTP only
docker compose up -d --build --wait backend frontend
```

::: warning Loopback Binding Only
The bundled `docker-compose.yml` binds all ports exclusively to `127.0.0.1` (`5173` frontend, `5080` backend API, `5433` PostgreSQL, `8025` Mailpit). Never expose `AUTH_MODE=Dev` or `AUTH_COOKIE_SECURE=false` on public interfaces.
:::

### Local Service Endpoints

| Service | Local URL | Purpose |
| :--- | :--- | :--- |
| **Tromba Portal UI** | `http://127.0.0.1:5173` | Interactive React portal (proxies `/api/v1/*` to backend) |
| **Backend API & OpenAPI** | `http://127.0.0.1:5080/openapi/v1.json` | REST API and OpenAPI specification |
| **Mailpit (Test SMTP)** | `http://127.0.0.1:8025` | Captures password reset, invitation, and CRA deadline emails locally |
| **Aspire Dashboard (Optional)** | `http://127.0.0.1:18888` | Live local OpenTelemetry traces, metrics, and logs (`--profile observability`) |

## 3. Install the Tromba CLI

Install a tagged CLI release (`cli-v0.40.0` or later for full AI PR review and VEX upload support) from the [Tromba Releases page](https://github.com/mpsoares/trombudo/releases), or run directly from source in the monorepo:

```bash
dotnet run -c Release --project cli/src/Tromba.Cli -- --help
```

## 4. Run Your First Scan

1. Open `http://127.0.0.1:5173`, navigate to **Admin Console → Repositories & Projects**, and click **New Project** (for example, slug `acme-payments-api`).
2. Open the project's **Settings & Onboarding** tab and create a **project-scoped API key** (default 90-day expiry).
3. Export the runtime environment variables and execute a strict scan from your repository root:

```bash
export TROMBA_PORTAL_URL="http://127.0.0.1:5173"
export TROMBA_PORTAL_PROJECT="acme-payments-api"
export TROMBA_API_KEY="$YOUR_SCOPED_PIPELINE_KEY"

tromba scan . --portal-strict --enrich kev,epss
```

The CLI syncs your effective global and project license policies (`ETag`-cached), checks approved VEX suppressions, scans manifests and lockfiles, evaluates local build gates, and uploads the baseline SBOM and findings to the portal.

## 5. Import CycloneDX or SPDX SBOMs (Python, Go, Maven, Cargo)

For ecosystems scanned by third-party SBOM generators (`cdxgen`, `syft`, `Trivy`, `dotnet CycloneDX`, or Maven/Gradle plugins), import CycloneDX 1.4–1.6 or SPDX 2.2–2.3 JSON directly via the UI or pipeline API:

```bash
curl -fsS -X POST "$TROMBA_PORTAL_URL/api/v1/sbom-imports" \
  -H "X-Api-Key: $TROMBA_API_KEY" \
  -F "file=@sbom.cdx.json" \
  -F "projectSlug=contoso-worker-svc" \
  -F "branch=main" \
  -F "commitSha=$GITHUB_SHA"
```

The portal computes and records the SHA-256 hash in memory, imports supported `purl` ecosystems (`nuget`, `npm`, `pypi`, `maven`, `golang`, `cargo`), and automatically queues `ActiveScan` and `LicenseEvaluation` background jobs.

<ScreenshotFigure
  src="/screenshots/03-project-onboarding-sbom.png"
  alt="Contoso Worker Service synthetic demo project showing CycloneDX 1.6 SBOM import provenance and scan history in Tromba Portal"
  caption="Scan History & Diffs for contoso-worker-svc (synthetic demo) showing CycloneDX 1.6 SBOM import provenance, generator metadata, and SHA-256 fingerprint."
/>

## Next Steps

- Configure roles and local accounts in [Authentication & RBAC](/docs/authentication).
- Follow [Tutorial 1: Onboarding a Repository & Generating SBOM/VEX](/tutorials/01-onboarding-sbom-vex) for a complete walkthrough.
