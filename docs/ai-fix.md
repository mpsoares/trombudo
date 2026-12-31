# AI-Assisted Local Auto-Fix

Portal AI Fix (`AUTH-04`, `AI-14`) lets developers with an assigned monthly token budget route local CLI remediation proposals through Tromba Portal using a Personal Access Token (`tromba_pat_*`).

## Privacy and storage

- **Zero code persistence in Tromba Portal:** Source excerpts, compiler diagnostics, findings context, prompts, and returned patches are processed strictly in memory during the synchronous HTTP request and are never written to PostgreSQL, disk, or application logs.
- **Secret scrubbing:** Both the CLI and the portal scrub high-confidence secrets (`[REDACTED_SECRET]`) before sending prompts and scrub model output before returning it.
- **External provider retention:** Check your configured OpenAI-compatible provider's own data retention policy before enabling Portal AI Fix budgets.
- **Metadata-only ledger:** `ai_fix_usage_logs` stores only `UserId`, optional `ProjectId`, `Scope`, `Model`, `InputTokens`, `OutputTokens`, `EstimatedCostUsd`, `Outcome`, `Reason`, `DurationMs`, and `OccurredAtUtc`.

## Setup (Admins)

1. Configure your OpenAI-compatible provider URL, credentials, and model under **Admin Console → AI Review** (`/admin/ai-review`). Note that Portal AI Fix works independently of the CI **Enable AI reviews** toggle.
2. In **Developer AI Fix Pool** on `/admin/ai-review`:
   - Set **Global AI Fix monthly token cap** (defaults to `0`, which pauses Portal AI Fix globally without clearing individual developer budgets).
   - Optionally set a dedicated **AI Fix model** (leave blank to reuse the main AI Review model), plus output token, file count, and payload byte limits.
3. In **Admin Console → Access → User Accounts** (`/admin/users`):
   - Assign a monthly token budget and optional UTC daily request cap (default `50`, `1–500`, or blank for unlimited within monthly tokens) to each eligible developer (`Dev`, `AppSecAuditor`, `Auditor`, or `Admin`).
   - Users default to `0` tokens (no Portal AI Fix access). `LicenseAuditor`-only accounts and pipeline `X-Api-Key` keys cannot use AI Fix.

## Developer setup

1. Sign in to Tromba Portal with your local account and open **Tokens** (`/account/tokens`) from the top bar.
2. Create a Personal Access Token (`tromba_pat_...`), copy it once, and export it as `TROMBA_USER_TOKEN`.
3. PATs have a single fixed permission: `GET /api/v1/auth/me` and the three CLI AI Fix endpoints (`budget`, `propose`, `findings`).

## Quotas and accounting

- **Separate pool:** AI Fix usage and quotas are completely separate from CI PR review (`ai_usage_logs` and `ai_review_settings.MonthlyTokenLimit`). Local developer fixes can never exhaust CI review capacity.
- **Worst-case admission reservation:** Before calling the provider, the portal reserves `UTF-8 prompt bytes + AiFixMaxOutputTokens` under a single admission lock across both the developer's monthly cap and the global AI Fix pool (plus the daily request count). Set developer monthly budgets comfortably above the maximum payload size (e.g., at least 100,000 tokens when `AiFixMaxPayloadBytes` is 65,536).
- **One request in flight per developer:** Concurrent proposals from the same developer receive `429` (`ai_fix_busy`) without charging usage.
- **Usage estimation:** If a request is dispatched to the provider and completes without reliable token counts (for example timeout or client cancellation mid-flight), the conservative reservation is billed with reason `UsageEstimated`.

## Endpoints

See [contracts/2026-12-31-ai-assisted-fix.md](../contracts/2026-12-31-ai-assisted-fix.md) for full request/response schemas and `ProblemDetails` error codes.
