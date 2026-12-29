---
title: "Tutorial 5: EU CRA & NIS2 Compliance Evidence and Deadline Tracking"
description: Register EU products, freeze 10-year immutable CycloneDX 1.6 release SBOMs, assess CISA KEV exploitation signals, and manage 24h / 72h / 14d Article 14 deadlines.
---

# Tutorial 5: EU CRA & NIS2 Compliance Evidence and Deadline Tracking

Under the **EU Cyber Resilience Act (CRA)** and **NIS2 Directive**, manufacturers of products with digital elements must maintain machine-readable SBOMs, monitor shipped releases for actively exploited vulnerabilities, and submit an **Early Warning within 24 hours** of becoming aware of active exploitation in their product, followed by a **72-hour Notification** and a **14-day Final Report**.

This tutorial uses our synthetic **EU Grid Telemetry Platform (Demo)** (`eu-grid-telemetry`) and **Acme Payments Gateway (Demo)** (`acme-payments-api` + `northwind-web-portal`) products.

## Step 1: Register Products & EU Scope

1. Sign in as an **Admin** and navigate to **Governance → Compliance → Products** (`/compliance?tab=products`).
2. Create a product grouping the repositories shipped together:
   - **Name:** `EU Grid Telemetry Platform (Demo)`
   - **Manufacturer:** Prefilled from **Admin Console → Company**
   - **Scope:** `In scope` with a recorded scope reason (e.g., commercial software with digital elements deployed to EU grid operators)
   - **Member States:** `DE`, `FR`, `ES`, `NL`, `PT`
   - **Linked Projects:** `eu-grid-telemetry`

Once a project belongs to a product (or a release), Tromba blocks permanent deletion to preserve statutory audit trails — archive retired projects instead.

## Step 2: Freeze an Immutable Release SBOM (10-Year Retention)

For every version distributed to customers:

1. Open **Compliance → Releases** (`/compliance?tab=releases`), select the product, and click **Create release**.
2. Enter the release version (`3.1.0`), release date, and support end date (support periods shorter than 5 years require a documented reason).
3. Select **The latest scan** of each project's default branch (or upload a historical CycloneDX/SPDX SBOM file). Tromba freezes the exact package inventory and generates a permanent **CycloneDX 1.6 SBOM** with a SHA-256 digest (`keptUntil`: 10 years after release, or end of support if later).
4. `ActiveScan` automatically checks every non-withdrawn release every 6 hours — even after projects are archived or reach end of support — separating production vulnerabilities from dev/test-only packages while always surfacing exploited KEV advisories.

## Step 3: Monitor CISA KEV Exploitation Signals

Open **Compliance → Exploited vulnerabilities** (`/compliance?tab=signals`) as an `AppSecAuditor`, `Auditor`, or `Admin`:

- Each entry flags a CISA KEV advisory affecting either an active project baseline or an immutable shipped release (for example, `CVE-2024-38095` in `System.Formats.Asn1@8.0.0` on `EU Grid Telemetry (Demo)` and **Release 3.1.0**).
- New signals trigger instant in-app notifications, summary count emails to configured compliance contacts (`CraDeadlines` / `email.md`), and optional Azure DevOps work items.

<ScreenshotFigure
  src="/screenshots/11b-cra-exploitation-signals.png"
  alt="Tromba Portal Compliance Exploited Vulnerabilities tab listing four CISA KEV signals mapped to active baselines and frozen releases 3.1.0 and 2.4.0"
  caption="Compliance → Exploited vulnerabilities: live CISA KEV signals correlated against both active repositories and immutable product releases."
/>

## Step 4: Open a CRA Case & Track 24h / 72h / 14d Deadlines

An exploitation signal is a prompt to investigate — not an automatic legal verdict. Click **Open a case** beside `CVE-2024-38095`:

1. Click **Decide** and inspect the portal's embedded context (`System.Formats.Asn1 8.0.0`, status `Open`, reachability `Reachable`, affected `Release 3.1.0`).
2. Select **Has to be reported** (`Reportable`) and enter the exact UTC timestamp when your organization became reasonably aware of active exploitation in the product (`Aware since`).
3. Tromba's `CraClock` immediately starts statutory countdown clocks and schedules reminders (at 50% elapsed, 4 hours before the 24h deadline, and on breach):
   - **Early warning:** `24 hours` after awareness
   - **72-hour notification:** `72 hours` after awareness
   - **Final report (vulnerability):** `14 days` after a fix or mitigation becomes available to users
4. Use **Prepare the text** on each step to pre-fill ENISA CRA Single Reporting Platform fields, submit on ENISA's portal, and click **Record** with the submission timestamp and platform reference. Every edit requires a reason and is preserved in the immutable case timeline.

<ScreenshotFigure
  src="/screenshots/11-cra-nis2-compliance.png"
  alt="Tromba Portal Compliance Case 2 for CVE-2024-38095 on EU Grid Telemetry Platform showing live 18h 56min countdown to Early Warning deadline and Release 3.1.0 context"
  caption="Compliance → Case 2 (synthetic demo): live 24-hour Early Warning countdown alongside reachability context, Release 3.1.0 provenance, and ENISA reporting steps."
/>

## Step 5: Export the Product Evidence Report

When preparing for a regulatory inquiry, NIS2 audit, or customer security review, open **Compliance → Products** and click **Evidence report** (`PDF`, `HTML`, or `JSON`) for any date range:

- Product scope, EU member states, and manufacturer details
- All supported releases in the period with dates and CycloneDX 1.6 SBOM SHA-256 digests
- Known release vulnerabilities (clearly separating production vs. dev/test) and first clean subsequent releases
- Full CRA case timelines, decisions, submission references, and risk acceptances

---

**Next Tutorial:** [Adding Live Status Badges to GitHub READMEs →](/tutorials/06-readme-badges)
