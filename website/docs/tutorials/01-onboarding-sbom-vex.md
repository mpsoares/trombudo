---
title: "Tutorial 1: Onboarding a Repository & Generating SBOM/VEX"
description: Step-by-step guide to creating a Tromba project, minting scoped pipeline keys, uploading CLI scans with monorepo components, and importing CycloneDX 1.6 SBOMs.
---

# Tutorial 1: Onboarding a Repository & Generating SBOM/VEX

In this tutorial, you will onboard two synthetic demo repositories into Tromba Portal using both supported ingestion paths:

- **Native Tromba CLI (`acme-payments-api`)** — for `.NET` and `npm` repositories that want local CI policy gating, component attribution, static reachability, and VEX suppression sync.
- **CycloneDX 1.6 JSON SBOM Import (`contoso-worker-svc`)** — for Python (`pypi`), Go (`golang`), Maven, and Cargo services whose builds already generate CycloneDX or SPDX SBOMs.

## Step 1: Create the Project & Set Protected Branches

1. Sign in as an **Admin** and navigate to **Projects** (`/projects`) or **Admin Console → Repositories & Projects** (`/admin/projects`).
2. Click **+ New Project** and enter:
   - **Slug:** `acme-payments-api` (immutable identifier used by pipelines)
   - **Name:** `Acme Payments API (Demo)`
   - **Default Branch:** `main`
   - **Protected Branches:** `main`, `release/*` (only protected branches update the project's baseline inventory and active findings)
   - **Criticality Tier:** `Tier 1 · Critical`
   - **Product Group:** `Synthetic Demo Scenarios`

::: tip Explicit Project Creation by Default
Tromba never auto-creates projects on unknown slugs during CI uploads (`404 project_not_found`) unless you explicitly pass `--portal-create-project` with a global key. Pre-creating projects prevents typo-created shadow repositories.
:::

## Step 2: Mint a Project-Scoped Pipeline Key

1. Open the project and select the **Settings & Onboarding** tab.
2. Under **Project-Scoped API Keys**, enter a descriptive name (for example, `github-actions-main`), keep the default **Expires in 90 days** lifetime, and click **+ Mint API Key**.
3. Copy the displayed secret once and save it as a masked CI/CD variable named `TROMBA_API_KEY`.

## Step 3: Run a CLI Scan & Sync VEX Suppressions

In your repository's CI workflow (or locally against `http://127.0.0.1:5173`), supply `TROMBA_PORTAL_URL`, `TROMBA_PORTAL_PROJECT`, and `TROMBA_API_KEY` via runtime environment variables:

```bash
export TROMBA_PORTAL_URL="https://portal.tromba.dev"
export TROMBA_PORTAL_PROJECT="acme-payments-api"
export TROMBA_API_KEY="$TROMBA_API_KEY"

# Sync centralized license policy & approved VEX suppressions, scan, and upload
tromba scan . --portal-strict --enrich kev,epss
```

What happens under the hood:
1. The CLI calls `GET /api/v1/policy?project=acme-payments-api` with `If-None-Match` (`ETag`) caching to pull active license policies and approved, unexpired VEX suppressions.
2. The CLI scans production and test manifests (`Acme.Payments.Api.csproj` and `Acme.Payments.Tests.csproj`), tagging non-production components so test-only dependencies do not distort production SLA clocks.
3. The CLI uploads the normalized package inventory and findings to `POST /api/v1/scans`.

## Step 4: Import a CycloneDX 1.6 SBOM (`contoso-worker-svc`)

For polyglot Python and Go services such as our synthetic `contoso-worker-svc`, generate a CycloneDX 1.6 JSON SBOM (for example with `cdxgen` or `syft`) and upload it either through **Scan History & Diffs → Import SBOM** or via the pipeline API:

```bash
curl -fsS -X POST "$TROMBA_PORTAL_URL/api/v1/sbom-imports" \
  -H "X-Api-Key: $TROMBA_API_KEY" \
  -F "file=@contoso-worker-svc.cdx.json" \
  -F "projectSlug=contoso-worker-svc" \
  -F "branch=main" \
  -F "commitSha=$GITHUB_SHA"
```

Tromba validates the SBOM strictly from file content, computes its SHA-256 fingerprint in memory, imports every supported `purl` (`pypi`, `golang`, `maven`, `cargo`, `nuget`, `npm`), and immediately queues `ActiveScan` (OSV/GHSA/NVD/KEV/EPSS matching) and `LicenseEvaluation` (SPDX policy evaluation).

<ScreenshotFigure
  src="/screenshots/03-project-onboarding-sbom.png"
  alt="Contoso Worker Service synthetic demo project SBOM Dependencies tab showing imported Python and Go packages from CycloneDX 1.6"
  caption="SBOM Dependencies tab for contoso-worker-svc (synthetic demo): Python (pypi) and Go (golang) packages imported from CycloneDX 1.6 JSON with direct/transitive lineage and SPDX licenses."
/>

## Step 5: Export CycloneDX 1.6, SPDX 3.0.1 & VEX Registers

Once the baseline is populated, navigate to **Reports Center** (`/reports`) to export:
- **CycloneDX 1.6 JSON** and **SPDX 3.0.1 JSON-LD** SBOMs populated with your organization's manufacturer details from **Admin Console → Company**.
- **Risk-Acceptance (VEX) Register** documenting every approved suppression (`not-affected`, `false-positive`, `mitigated`, `risk-accepted`) with reviewer audit metadata.

---

**Next Tutorial:** [Configuring & Running AI Review on Findings →](/tutorials/02-ai-review-setup)
