---
title: AI Review & Guardrails
description: Configure opt-in AI pull request security reviews, retention modes, secret redaction, project guidance, bounded code context, triage precision, and model benchmarks.
---

# AI Review & Guardrails

Tromba's **AI-assisted Pull Request Security Review** adds advisory, context-aware code review directly alongside your SBOM and vulnerability posture — designed with strict opt-in boundaries, secret redaction, token caps, and human-in-the-loop precision tracking.

::: warning Advisory by Design
Both the installation and every individual project start with AI Review **disabled**. AI Review results are strictly advisory: they never alter SBOM inventories, SCA findings, SLA deadlines, CRA exploitation signals, or CI build gates.
:::

## Supported Providers

Configure any OpenAI-compatible `/chat/completions` endpoint under **Admin Console → AI Review** (`/admin/ai-review`):

- **OpenAI-compatible gateways & cloud models** (e.g. OpenAI, Kilo AI Gateway, Gemini OpenAI endpoint): HTTPS public endpoints with `Authorization: Bearer` header.
- **Azure OpenAI:** Use `https://<resource>.openai.azure.com/openai/deployments/<deployment>`, `api-key` auth header, and `apiVersionQuery`.
- **Self-hosted Ollama / internal vLLM:** Set `AiReview__AllowPrivateEndpoints=true` on the backend only for trusted internal deployments. Plain HTTP is restricted to local/private addresses; redirects, proxies, cookies, and cloud metadata IPs (`169.254.169.254`) are blocked in all modes.

<ScreenshotFigure
  src="/screenshots/04-ai-review-config.png"
  alt="Tromba Portal Admin Console AI Review settings showing provider URL, model google/gemini-2.5-flash, FlaggedSnippets retention, code context guardrails, token budgets, and usage tracking"
  caption="Admin Console → AI Review: configure provider endpoint, encrypted API key, retention mode, token caps, cost estimates, organization guidance, and live usage."
/>

## Privacy, Retention & Redaction Guardrails

1. **Two retention modes:**
   - `MetadataOnly` (default): Processes diffs strictly in memory and discards code snippets, explanations, and suggested fixes immediately after scoring.
   - `FlaggedSnippets`: Retains only flagged hunks (capped at 4,096 UTF-8 bytes each), explanations, and suggested fixes for projects that explicitly opt in, auto-expiring after `1–365` days (default `30`) via the daily `AiReviewCleanup` job. Admins can run **Purge all stored code and explanations now** at any time.
2. **Double opt-in for Intelligent Code Context:**
   - Disabled by default. Requires both global **Allow opt-in intelligent code context** and project **Include bounded code context**.
   - The CLI reads committed Git `HEAD` blobs only (never uncommitted worktree files), skips excluded artifacts (`.env*`, private keys, lockfiles, tests, binaries), and sends bounded `EnclosingMethod`, `ClassDeclaration`, and `SecurityHelper` blocks within global byte and entry caps (`MaxContextBytes`, `MaxContextEntries`).
   - Code context is wrapped inside a per-request random untrusted delimiter, never stored in PostgreSQL or logs, and cannot expand findings outside submitted diff hunks.
3. **Secret redaction & prompt injection defenses:**
   - Both CLI and Portal scrub common credential patterns prior to prompting.
   - Project guidance fields reject common credential patterns on save.
   - Untrusted model text is sanitized before rendering in the UI or Azure DevOps PR comments (HTML-encoded, mentions broken, forged markers stripped).
4. **Budget & concurrency protection:**
   - Global monthly token cap (default `2,000,000` tokens) plus optional per-project daily review and monthly token caps.
   - Deterministic cache hits cost zero tokens and bypass quotas.
   - In-flight requests reserve estimated prompt + max output tokens atomically; actual provider usage replaces estimates when the call finishes.

## Approved Project Guidance & Built-In Profiles

Teams can supply structured architecture context (purpose, technology stack, authentication model, data sensitivity, exposure, and custom review instructions) plus a built-in review profile (`Web application`, `REST API`, `Desktop application`, `Financial application`, `Multi-tenant SaaS`, or `Infrastructure as Code`) and up to 20 per-manifest component overrides.

- Any `Dev`, `AppSecAuditor`, `Auditor`, or `Admin` can propose a revision.
- Only an `AppSecAuditor`, `Auditor`, or `Admin` can **Approve** or **Reject** it.
- Approved revisions are versioned immutably and recorded on every review for full auditability.

<ScreenshotFigure
  src="/screenshots/05-ai-review-project-guidance.png"
  alt="Acme Payments API project settings showing AI Reviews enabled, Financial application profile, approved guidance v1, and bounded code context settings"
  caption="Project Settings → AI Reviews & Guidance: approved Financial application checklist and tenant-isolation checks for acme-payments-api (synthetic demo)."
/>

## Human-in-the-Loop Triage & Precision Metrics

Cross-project findings are deduplicated per PR across pushes in **AI Review Triage** (`/ai-reviews`):

- **Workflow statuses:** `Open`, `Confirmed`, `Fixed`, `FalsePositive`, and `RiskAccepted` (only `AppSecAuditor`, `Auditor`, or `Admin` can accept risk or modify accepted findings).
- **Independent validation outcome:** Precision (`Confirmed / (Confirmed + FalsePositive)`) tracks true model quality even after a confirmed issue is later marked `Fixed`.
- **Recurring false-positive patterns:** Aggregates repeated false positives across pull requests and offers one-click draft additions to project guidance.
- **Model benchmarking:** Compare 1–5 candidate models against AppSec-approved labeled evaluation sets (`Precision`, `Recall`, `F1`, latency, token cost) completely isolated from live production metrics and usage logs.
- **Safe work-item creation:** Confirmed findings can enqueue an Azure DevOps work item containing metadata and a portal deep-link only — stored code snippets and explanations are never copied into issue trackers.
