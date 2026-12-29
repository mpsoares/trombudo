---
title: "Tutorial 2: Configuring & Running AI Review on Findings"
description: Configure an OpenAI-compatible AI provider, set retention and code-context guardrails, approve project guidance, and inspect live AI PR security reviews.
---

# Tutorial 2: Configuring & Running AI Review on Findings

Tromba's opt-in **AI PR Security Review** catches code-level vulnerabilities (SQL injection, authorization bypasses, SSRF, XSS, unsafe deserialization) directly on pull requests — informed by your repository's live SBOM/advisory context and approved architecture guidance.

## Step 1: Configure the Global AI Provider & Guardrails (Admin)

1. Open **Admin Console → AI Review** (`/admin/ai-review`).
2. Enter your OpenAI-compatible **Base URL** (e.g. `https://ai-gateway.kilo.ai/api/v1`, Azure OpenAI deployment URL, or internal Ollama endpoint) and **Model** (e.g. `google/gemini-2.5-flash`).
3. Supply your provider API key (encrypted at rest via ASP.NET Core Data Protection; never returned by `GET`).
4. Configure guardrails before enabling:
   - **Snippet Retention Mode:** Select `MetadataOnly` for zero code persistence, or `FlaggedSnippets` (with `30`-day auto-expiry via `AiReviewCleanup`) if authorized teams may review flagged code hunks and suggested fixes.
   - **Intelligent Code Context:** Optionally enable **Allow opt-in intelligent code context** (`16,384` bytes / `10` snippets max) so opted-in projects can attach committed `HEAD` enclosing methods and referenced security helpers.
   - **Budgets & Cost Tracking:** Set the monthly global token cap (`2,000,000` tokens), max diff bytes (`40,960`), max files (`15`), and per-million token USD pricing for live spend estimates.
   - **Organization Guidance:** Add mandatory cross-company security priorities (e.g., tenant boundary checks, injection prevention, SSRF).
5. Click **Test connection** (sends a 16-token probe with zero source code) and confirm `ok: true`, then enable AI reviews and click **Save AI Review settings**.

<ScreenshotFigure
  src="/screenshots/04-ai-review-config.png"
  alt="Tromba Portal Admin Console AI Review configuration page showing live token usage, spend estimates, provider endpoint, and google/gemini-2.5-flash model"
  caption="Admin Console → AI Review: live token usage, per-project spend estimates, provider URL, and global guardrails."
/>

## Step 2: Opt In a Project & Approve Project Guidance

Every project starts with AI Review **disabled**. To opt in `acme-payments-api` (synthetic demo):

1. Open **Acme Payments API (Demo) → Settings & Onboarding**.
2. Under **AI Reviews**, check **Enable AI reviews for this project**, pick scope `All production changes`, set daily/monthly caps, and enable **Store flagged snippets** and **Include bounded code context** (if allowed globally).
3. Scroll to **AI review guidance** and click **Propose guidance**:
   - Choose the built-in **Financial application** profile (`finance-v1`) to attach transaction authorization, currency validation, and audit integrity checklists.
   - Fill in application purpose, technology stack, authentication model, data sensitivity, exposure, and custom instructions (avoiding credentials — the portal rejects credential patterns automatically).
4. Submit the proposal. An **AppSec Auditor**, **Auditor**, or **Admin** reviews the diff and clicks **Approve** to activate **Version 1**.

<ScreenshotFigure
  src="/screenshots/05-ai-review-project-guidance.png"
  alt="Project Settings for Acme Payments API showing AI Reviews enabled, Financial application guidance profile, and bounded code context settings"
  caption="Project Settings → AI Reviews & Guidance on acme-payments-api (synthetic demo): Financial application profile and bounded code context configured."
/>

## Step 3: Submit a Pull Request Review from CI/CD

Add the advisory `tromba ai-review` step to your pull request pipeline using a project-scoped `TROMBA_API_KEY`:

```yaml
- name: Run advisory AI PR security review
  if: github.event_name == 'pull_request'
  env:
    TROMBA_PORTAL_URL: ${{ vars.TROMBA_PORTAL_URL }}
    TROMBA_PORTAL_PROJECT: acme-payments-api
    TROMBA_API_KEY: ${{ secrets.TROMBA_API_KEY }}
  run: tromba ai-review --target-branch origin/main
```

The CLI filters out tests, lockfiles, docs, and sensitive artifacts, scrubs common secret patterns, attaches bounded committed `HEAD` code context (such as `TenantClaimsExtensions.GetTenantId`), and posts the payload to `POST /api/v1/projects/acme-payments-api/pr-reviews`.

## Step 4: Inspect Coverage & Real AI Findings

Open **Acme Payments API (Demo) → AI Reviews** and select **PR #142**:

- **Review coverage banner:** Shows `All eligible files (1 of 1)` reviewed, CLI exclusions (`2`), portal package context (`17 selected`), bounded code context (`1 snippet · 167 bytes included · 0 omitted`), `Prompt v1`, `Organization guidance v1`, and expandable **Project guidance v1**.
- **Actionable findings:** On synthetic PR #142 (`RefundsController.cs`), `google/gemini-2.5-flash` detected **SQL Injection (`CWE-89`)**, **Authorization Bypass due to missing tenant ownership validation**, and **SSRF via unvalidated callback URL**, complete with line numbers, confidence levels, explanations, and parameterized remediation snippets.

<ScreenshotFigure
  src="/screenshots/06-ai-review-detail.png"
  alt="AI Review detail page for synthetic PR #142 on acme-payments-api showing coverage breakdown, code context count, project guidance v1, and Critical Confirmed SQL Injection CWE-89 finding"
  caption="AI Review detail for acme-payments-api PR #142 (synthetic demo): transparent coverage accounting alongside high-confidence CWE-89 SQL Injection analysis."
/>

---

**Next Tutorial:** [Triaging Critical & High Findings (Reachability + KEV/EPSS + AI Review) →](/tutorials/03-triaging-findings)
