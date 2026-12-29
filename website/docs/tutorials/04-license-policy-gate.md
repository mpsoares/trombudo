---
title: "Tutorial 4: License Policy Curation & CI/CD Gating"
description: Enforce SPDX license policies with mandatory audit reasons, inspect compliance obligations and curation conflicts, and block non-compliant builds in CI/CD.
---

# Tutorial 4: License Policy Curation & CI/CD Gating

Managing open-source licenses across hundreds of direct and transitive packages requires separating three distinct governance questions: **which license a package has**, **whether policy permits using it**, and **what compliance obligations apply when shipping it**.

## Step 1: Author SPDX Policies with Mandatory Audit Reasons

Open **Governance → License Policies** (`/licenses?view=policies`) as a `LicenseAuditor`, `Auditor`, or `Admin`:

1. Click **+ Add License Policy**.
2. Choose the **SPDX ID** (e.g., `BSD-3-Clause`, `AGPL-3.0-only`, `LGPL-2.1-only`, or a custom `LicenseRef-` identifier), scope (**Global** or a specific project override), and decision:
   - `Approved` — Permitted in CI builds (e.g., `MIT`, `Apache-2.0`, `BSD-3-Clause`, `ISC`).
   - `ReviewRequired` — Creates a `Medium` review finding for legal/license verification (e.g., `LGPL-2.1-only`, `MPL-2.0`).
   - `Denied` — Creates a `High` violation and **fails CI/CD builds** (e.g., `GPL-3.0`, `AGPL-3.0-only`).
3. Enter a **Reason** (`3–1,000` characters). Tromba requires an audit reason on every policy creation, update, and deletion so your exported **Decision Register** is always audit-ready.

<ScreenshotFigure
  src="/screenshots/09-license-policy-gate.png"
  alt="Tromba Portal License Policies table listing global Approved, ReviewRequired, and Denied SPDX rules with recorded audit reasons"
  caption="License Policies table: global SPDX rules with recorded governance justifications for AGPL-3.0-only (Denied), LGPL-2.1-only (ReviewRequired), and BSD-3-Clause (Approved)."
/>

## Step 2: Inspect Obligations & Curation Conflicts

Switch to **License Policies → Inventory & curation** (`/licenses?view=inventory`) to examine obligations across all `650` tracked packages:

- **Summary cards:** Highlight total packages in scope, **Curation conflicts (`1`)**, **Reviews overdue (`1`)**, expired rules, and uploaded upstream `LICENSE` / `NOTICE` texts.
- **Compliance obligation chips:** Filter instantaneously by `attribution`, `include-notice`, `disclose-source`, `dynamic-linking`, `network-copyleft`, `commercial-review`, or `manual-review`.
- **Conflict detection:** In our synthetic `northwind-web-portal` project, `northwind-chart-engine@2.0.1` declares `AGPL-3.0-only`, conflicting with a legacy curation rule and flagging an overdue review date — surfaced immediately on the inventory dashboard.

<ScreenshotFigure
  src="/screenshots/10-license-inventory-curation.png"
  alt="Tromba Portal License Inventory & Curation view displaying 650 packages, 1 curation conflict, 1 overdue review, and compliance obligation filter chips"
  caption="License Inventory & Curation: derived compliance obligations (attribution, include-notice, disclose-source, network-copyleft) and live curation conflict detection."
/>

## Step 3: Fill Unknown Licenses & Approve Specific Packages

When vendor packages ship without SPDX metadata (`UNKNOWN`):
1. Open the **Identification rules** tab to map package patterns (e.g., `nuget:DevExpress.*` → `LicenseRef-DevExpress`), preview affected packages, and save.
2. Open the **Package approvals** tab to bulk-approve or deny specific package versions (or patterns) per project or globally. Package decisions take precedence over general license policies, and approvals automatically invalidate if a future package version changes its license.

## Step 4: Enforce License Gating in CI/CD

Run Tromba CLI with `--portal-strict` in your pull request and release pipelines:

```bash
tromba scan . --portal-strict
```

- With Tromba CLI `0.36.0+`, the CLI queries `POST /api/v1/policy/packages?project=<slug>` for authoritative per-package permissions (`package denied > package approved > license policy > pending`).
- Any package resolving to **Denied** (such as `Acme.LegacyPdfRenderer@1.4.2` under `GPL-3.0` or `northwind-chart-engine@2.0.1` under `AGPL-3.0-only`) fails the CI gate with a clear non-zero exit code unless covered by an active, approved suppression or package approval.
- With `--portal-strict`, network/auth outages fail closed (exit code `2`) so pipelines cannot silently bypass license governance.

## Step 5: Export Third-Party Notices & Decision Register

From **Reports Center → License & Compliance**, generate:
- **Third-Party Notices** (Markdown / HTML) with obligation summaries and deduplicated upstream `LICENSE`/`NOTICE` appendices (internal reviewer notes are automatically stripped for customer distribution).
- **Complete Decision Register** (HTML / CSV / JSON) capturing every active and historical license policy, identification rule, and package decision.

---

**Next Tutorial:** [EU CRA & NIS2 Compliance Evidence and Deadline Tracking →](/tutorials/05-cra-nis2-compliance)
