---
title: "Tutorial 7: Multi-Project Portfolio Overview"
description: Monitor organization-wide security posture, vulnerability burn-down, license distribution, and remediation leverage across Tromba, Tromba Portal, and synthetic demo services.
---

# Tutorial 7: Multi-Project Portfolio Overview

Security leaders and platform engineers need more than single-repository lists — they need a real-time executive portfolio view showing where risk is concentrated, which single upgrades eliminate the most findings, and whether governance queues are falling behind.

## Step 1: Review Executive Security Posture

Open **Posture → Executive Dashboard** (`/dashboard`) to inspect the entire portfolio across a `30d`, `90d`, or `180d` window, filterable by **Product Group**, **Criticality Tier**, or **Owner Team**:

- **Security Health Grade:** Weighted portfolio health score across all `6` active projects.
- **Open Findings & KEV Count:** Immediate severity totals (`Critical`, `High`, `Medium`) plus live CISA KEV callout (`4 KEV`).
- **SLA Overdue / MTTR:** Production SLA adherence and mean time to remediate over the last 30 days.
- **Fixable Findings:** Percentage of open vulnerabilities with an available upstream fixed version (`98% fixable`) with one-click jump to the fixable triage queue.
- **Governance & Radar:** Pending suppressions (`1`), expiring suppressions (`≤14d`), and stale projects (`>14d` without a scan).
- **Org License & SBOM Posture:** Breakdown of all `650` tracked dependencies across Denied (`GPL-3.0`, `AGPL-3.0-only`), Approved (`MIT`, `Apache-2.0`), and `UNKNOWN` licenses.
- **Quick-Win Remediation Leaderboard & Blast-Radius Hotspots:** Highlights the single package upgrades that eliminate the highest number of Critical/High/KEV findings across multiple repositories.

<ScreenshotFigure
  src="/screenshots/01-dashboard-overview.png"
  alt="Tromba Portal Executive Security Posture dashboard displaying 6 active projects, 4 KEV alerts, 650 tracked dependencies, vulnerability burn-down chart, and organization license posture"
  caption="Executive Security Posture dashboard across Trombudo, tromba, and all four synthetic demo projects."
/>

## Step 2: Compare Real & Synthetic Projects in the Portfolio Directory

Navigate to **Inventory → Projects** (`/projects`) to compare repositories side-by-side by criticality tier, product group, owner team, last scan source, dependency count, and open finding severity:

| Project | Group | Type | Dependencies | Scenario Role |
| :--- | :--- | :--- | :---: | :--- |
| **Trombudo** (`trombudo`) | `Internal` | Real Open Source (Tromba Portal) | `401` | Clean zero-finding production baseline |
| **tromba** (`tromba`) | `Internal` | Real Open Source (Tromba CLI) | `215` | Real CLI codebase with test-project separation and partial assessment badge |
| **Acme Payments API (Demo)** | `Synthetic Demo Scenarios` | Synthetic Demo (`.NET 10`) | `12` | Tier 1 PCI-scoped API with KEV, reachability call chains, AI PR #142 review & CRA Release `v2.4.0` |
| **Northwind Web Portal (Demo)** | `Synthetic Demo Scenarios` | Synthetic Demo (`React / npm`) | `9` | Tier 2 web app with license curation conflict, pending suppression & AI PR #87 triage |
| **Contoso Worker Service (Demo)** | `Synthetic Demo Scenarios` | Synthetic Demo (`Python / Go`) | `7` | Multi-ecosystem CycloneDX 1.6 SBOM import with automated OSV/NVD/GHSA enrichment |
| **EU Grid Telemetry (Demo)** | `Synthetic Demo Scenarios` | Synthetic Demo (`.NET 10 / mTLS`) | `6` | Tier 1 NIS2/CRA product with CISA KEV signal, Release `v3.1.0` & active Case #2 deadline clock |

<ScreenshotFigure
  src="/screenshots/02-portfolio-projects.png"
  alt="Tromba Portal Projects portfolio directory listing all 6 active repositories: Acme Payments API, Contoso Worker Service, EU Grid Telemetry, Northwind Web Portal, tromba, and Trombudo"
  caption="Multi-project portfolio directory displaying both real repositories (Trombudo, tromba) and all four synthetic demo services."
/>

## Step 3: Turn Portfolio Insights into Action

From the portfolio view, teams can pivot directly into specialized cross-project workflows:
- **Zero-Day War Room (`/war-room`):** Search any newly disclosed CVE across all `650` dependencies and queue Azure DevOps incident tickets in one batch.
- **Dependency Sprawl & Upgrade Campaigns (`/sprawl`, `/campaigns`):** Spot version fragmentation (for example, multiple versions of `Newtonsoft.Json` or `lodash` across teams) and track coordinated upgrade rollouts.
- **Reports Center (`/reports`):** Schedule or download executive summaries, full findings exports, Decision Registers, and CycloneDX 1.6 / SPDX 3.0.1 SBOM bundles.

---

**Back to:** [All Tutorials](/tutorials/) · [Platform Documentation](/docs/)
