---
title: Scenario Tutorials
description: Seven step-by-step Tromba walkthroughs backed by real portal screenshots — from repository onboarding and AI Review to EU CRA compliance and live README badges.
---

# Scenario Tutorials

Each tutorial below walks through a complete, repeatable workflow using real screenshots captured from a live Tromba Portal environment.

::: info About the Projects in These Tutorials
To illustrate realistic enterprise workflows without exposing private data, these tutorials showcase two real open-source repositories (**Trombudo** / Tromba Portal and **tromba** / Tromba CLI) alongside four **clearly labeled synthetic demo projects**:

| Project Slug | Ecosystem / Stack | Primary Scenarios Demonstrated |
| :--- | :--- | :--- |
| `acme-payments-api` *(Synthetic Demo)* | `.NET 10` / NuGet (monorepo components) | Static reachability call chains, KEV/EPSS triage, approved VEX suppression, Financial AI Review guidance, live PR #142 review, README badges |
| `northwind-web-portal` *(Synthetic Demo)* | React / TypeScript / npm | License curation conflict (`AGPL-3.0-only`), pending suppression review, Web Application AI Review, PR #87 triage & precision |
| `contoso-worker-svc` *(Synthetic Demo)* | Python + Go (`CycloneDX 1.6` SBOM import) | Multi-ecosystem SBOM import (`pypi`, `golang`), automatic OSV/GHSA/NVD enrichment, background `LicenseEvaluation` |
| `eu-grid-telemetry` *(Synthetic Demo)* | `.NET 10` / mTLS telemetry | CISA KEV exploitation signal (`CVE-2024-38095`), immutable EU CRA Release `v3.1.0`, active Article 14 Reportable Case #2 |
| `trombudo` *(Real Open Source)* | `.NET 10` + React (Tromba Portal) | Clean zero-finding production baseline (`401` tracked dependencies) |
| `tromba` *(Real Open Source)* | `.NET 10` (Tromba CLI) | Real-world CLI repository with partial assessment metadata and test-dependency scoping |
:::

## Tutorial Path

1. **[Onboarding a Repository & Generating SBOM/VEX](/tutorials/01-onboarding-sbom-vex)** — Register projects, mint scoped pipeline keys, push CLI scans with monorepo components, or import CycloneDX 1.6 / SPDX 2.3 SBOMs.
2. **[Configuring & Running AI Review on Findings](/tutorials/02-ai-review-setup)** — Connect an OpenAI-compatible model, enforce privacy/retention guardrails, approve project guidance profiles, and review PR findings with bounded code context.
3. **[Triaging Critical & High Findings](/tutorials/03-triaging-findings)** — Combine static reachability, CISA KEV & EPSS scores, AI Review findings, and four-eyes VEX suppressions to prioritize remediation.
4. **[License Policy Curation & CI/CD Gating](/tutorials/04-license-policy-gate)** — Enforce Approved / ReviewRequired / Denied SPDX policies with audit reasons, resolve curation conflicts, and gate CI builds with `--portal-strict`.
5. **[EU CRA & NIS2 Compliance Evidence and Deadline Tracking](/tutorials/05-cra-nis2-compliance)** — Register EU products, freeze 10-year CycloneDX 1.6 release SBOMs, assess KEV exploitation signals, and manage 24h / 72h / 14d Article 14 reporting cases.
6. **[Adding Live Status Badges to GitHub READMEs](/tutorials/06-readme-badges)** — Enable token-protected live SVG badges for Security Health, Critical/High findings, and License status with zero secret leakage.
7. **[Multi-Project Portfolio Overview](/tutorials/07-portfolio-overview)** — Monitor executive security posture, vulnerability burn-down, license distribution, and remediation leverage across your entire portfolio.
