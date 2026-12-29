---
title: "Tutorial 3: Triaging Critical & High Findings"
description: Prioritize real production risk by combining static reachability call chains, CISA KEV and EPSS intelligence, AI Review triage queues, and four-eyes VEX suppressions.
---

# Tutorial 3: Triaging Critical & High Findings (Reachability + KEV/EPSS + AI Review)

Raw dependency scanners bury teams under hundreds of transitive CVEs. Tromba pairs **static reachability**, **CISA KEV & EPSS exploit intelligence**, **AI PR Security Review**, and **four-eyes VEX suppressions** so AppSec and engineering teams fix what actually matters first.

## Step 1: Prioritize Reachable & KEV-Flagged SCA Findings

Open **Acme Payments API (Demo) → Findings** (`/projects/<id>?tab=findings`) or the cross-project **Findings Inbox** (`/findings`).

Look at how three high-severity vulnerabilities in `acme-payments-api` separate immediately:

| CVE | Package | Severity | KEV / EPSS | Reachability | Recommended Action |
| :--- | :--- | :---: | :--- | :--- | :--- |
| `CVE-2024-21319` | `Microsoft.IdentityModel.JsonWebTokens@7.1.2` | **Critical** | **KEV** · EPSS `91.2%` | **Reachable** (`ValidateTokenAsync`) | **Immediate hotfix** to `7.1.3` (SLA + CRA signal) |
| `CVE-2024-43485` | `System.Text.Json@8.0.4` | **High** | EPSS `3.05%` | **Reachable** (`JsonSerializer.Deserialize`) | **Schedule patch** to `8.0.5` inside SLA window |
| `CVE-2024-21907` | `Newtonsoft.Json@13.0.1` | **High** | EPSS `43.1%` | **Unreachable** (transitive only) | **VEX `NotExploitable` suppression** (90-day expiry) |

<ScreenshotFigure
  src="/screenshots/08-findings-reachability-kev.png"
  alt="Acme Payments API Findings table displaying CVE-2024-21319 marked Critical KEV Reachable, CVE-2024-21907 marked Unreachable with Suppression approved, and CVE-2024-43485 marked High Reachable"
  caption="Project Findings for acme-payments-api (synthetic demo): KEV badge, EPSS percentages, static reachability verdicts, and active suppression status in one view."
/>

### Uploading Surgical Async Reachability from CI

Because deep call-graph reachability can run asynchronously after initial lockfile scanning, pipelines can push symbol-level verdicts and call chains without re-uploading the full SBOM:

```bash
curl -fsS -X POST "$TROMBA_PORTAL_URL/api/v1/projects/acme-payments-api/reachability" \
  -H "X-Api-Key: $TROMBA_API_KEY" \
  -H "Content-Type: application/json" \
  -d '[{
    "externalId": "CVE-2024-21319",
    "ecosystem": "nuget",
    "packageName": "Microsoft.IdentityModel.JsonWebTokens",
    "version": "7.1.2",
    "status": "Reachable",
    "sourceRevision": "a1c9e47f82b31d0e56a7c89b1203f4d5e6a7b8c9",
    "level": "Symbol",
    "symbols": ["JsonWebTokenHandler.ValidateTokenAsync"],
    "callChain": ["Program.Main", "TenantJwtMiddleware.InvokeAsync", "JsonWebTokenHandler.ValidateTokenAsync"]
  }]'
```

## Step 2: Triage AI PR Review Findings & Track Model Precision

Switch to **AI Review Triage** (`/ai-reviews`) to manage deduplicated code-level findings across all opted-in repositories alongside real-time precision telemetry:

1. Filter by project, triage status (`Open`, `Confirmed`, `Fixed`, `FalsePositive`, `RiskAccepted`), severity, category, or confidence.
2. Review each finding's file path, line range, CWE identifier, flagged snippet, explanation, and suggested fix.
3. Record a human-in-the-loop decision and triage note:
   - **Developers (`Dev`)** can mark findings `Confirmed`, `Fixed`, `FalsePositive`, or reopen them, and set the independent `Validation` outcome.
   - **AppSec Auditors / Auditors / Admins** can additionally mark findings `RiskAccepted` (and protect accepted decisions from unauthorized edits) or click **Create Work Item** on confirmed issues to push an Azure DevOps ticket (metadata + deep-link only; source code is never copied into tickets).
4. Monitor **Precision (30d / 90d)** by model and project — in our synthetic demo environment, `google/gemini-2.5-flash` sits at **80% precision** (`4 Confirmed`, `1 False positive`, `1 Open`, including findings already fixed or risk-accepted).

<ScreenshotFigure
  src="/screenshots/07-ai-review-triage.png"
  alt="Tromba Portal AI Review Triage page showing 80% 30-day precision across google/gemini-2.5-flash, breakdown by project, and an open High CWE-601 Unvalidated Redirect finding"
  caption="Cross-project AI Review Triage queue: 80% model precision across validated findings, per-project accuracy, and human-in-the-loop review queue."
/>

## Step 3: Record Four-Eyes VEX Suppressions for Unreachable Findings

For `CVE-2024-21907` (`Newtonsoft.Json@13.0.1`), static reachability proves production entrypoints never invoke `JsonConvert.DeserializeObject`:

1. An engineer opens **Suppressions** (`/suppressions`) and submits a suppression request with target `CVE-2024-21907`, reason `NotExploitable` (maps to VEX `not-affected`), justification, and a mandatory 90-day expiry.
2. An independent **AppSec Auditor** opens the **Pending Approvals Queue**, verifies the reachability call graph, and clicks **Approve**.
3. On the next CI run, `tromba scan --portal-strict` automatically syncs the approved VEX suppression so the build stays green while `AuditLogs` preserves full four-eyes traceability.

<ScreenshotFigure
  src="/screenshots/13-suppressions-audit.png"
  alt="Tromba Portal Suppressions page displaying Pending Approvals Queue for CVE-2021-23337 and Approved NotExploitable VEX suppression for CVE-2024-21907"
  caption="Suppressions & Pending Approvals Queue: four-eyes review enforces independent approval with VEX taxonomy tags and mandatory expiry dates."
/>

---

**Next Tutorial:** [License Policy Curation & CI/CD Gating →](/tutorials/04-license-policy-gate)
