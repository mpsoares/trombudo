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

The CLI and TUI check the remaining developer and global monthly balances before collecting source. Both must exceed the maximum output reservation so there is room for prompt tokens. For example, with a 4,000-token output limit, a balance of 4,000 is insufficient. A larger balance still has to cover the actual prompt. Pending requests count once, including while usage is committed.

- **Separate pool:** AI Fix usage and quotas are completely separate from CI PR review (`ai_usage_logs` and `ai_review_settings.MonthlyTokenLimit`). Local developer fixes can never exhaust CI review capacity.
- **Worst-case admission reservation:** Before calling the provider, the portal reserves `UTF-8 prompt bytes + AiFixMaxOutputTokens` under a single admission lock across both the developer's monthly cap and the global AI Fix pool (plus the daily request count). Set developer monthly budgets comfortably above the maximum payload size (e.g., at least 100,000 tokens when `AiFixMaxPayloadBytes` is 65,536).
- **One request in flight per developer:** Concurrent proposals from the same developer receive `429` (`ai_fix_busy`) without charging usage.
- **Usage estimation:** If a request is dispatched to the provider and completes without reliable token counts (for example timeout or client cancellation mid-flight), the conservative reservation is billed with reason `UsageEstimated`.

## Endpoints

See [contracts/2026-12-31-ai-assisted-fix.md](../contracts/2026-12-31-ai-assisted-fix.md) for full request/response schemas and `ProblemDetails` error codes.

The [AI-17 compatibility note](../contracts/2026-12-31-ai-fix-findings-and-budget.md) covers branch lookup and budget checks.

## Local CLI usage (`tromba fix --ai`)

AI-assisted auto-fix is strictly opt-in and local-only (never run in CI pipelines). Deterministic dependency planning remains unchanged; AI only proposes source edits after explicit developer approval and mandatory `--verify` rollback.

### Portal-routed mode

```bash
export TROMBA_PORTAL_URL="https://portal.example.com"
export TROMBA_PORTAL_PROJECT="payments-api"
export TROMBA_USER_TOKEN="tromba_pat_..."

# Preview (read-only: never writes files or runs build/test commands)
tromba fix . --ai --ai-scope upgrades

# Apply deterministic upgrades + AI compile repair + tests + re-scan (rolls back on any failure)
tromba fix . --ai --ai-scope upgrades --verify

# Remediate code security findings (auto: Portal open/confirmed findings first, then local Git diff)
tromba fix . --ai-scope security --verify

# Run both upgrades (Phase 1) and security (Phase 2) with independent rollback checkpoints
tromba fix . --ai-scope all --verify
```

### Direct OpenAI-compatible provider mode (no Portal required)

```bash
export TROMBA_AI_ENDPOINT="http://127.0.0.1:11434/v1" # https:// or loopback http:// only
export TROMBA_AI_MODEL="qwen2.5-coder:14b"
export TROMBA_AI_API_KEY="..." # optional for local endpoints

tromba fix . --ai-scope security --ai-provider direct --verify
```

### Key CLI flags

| Flag | Purpose |
| :--- | :--- |
| `--ai` | Enable AI assistance (defaults to `--ai-scope upgrades`). Refuses `--apply` without `--verify`. |
| `--ai-scope upgrades\|security\|all` | Choose dependency upgrade compile repair, code security remediation, or both sequentially. |
| `--ai-provider portal\|direct` | Explicit destination (required if both Portal and Direct settings are configured; no silent fallback). |
| `--ai-security-source auto\|portal\|local-diff` | Option C security sourcing (default `auto`). |
| `--finding <uuid>` | Target specific Portal AI review finding IDs (repeatable; Portal mode only). |
| `--target-branch <ref>` | Base branch/ref for `local-diff` (defaults to `HEAD`, capturing staged + unstaged tracked changes). |
| `--ai-max-retries <0-3>` | Bounded AI repair attempts after build/test failure (default `2`). |
| `--ai-run-tests` / `--no-tests` | Require detected tests to run, or explicitly skip tests (mutually exclusive). |
| `--json` | Emit parseable JSON including the `ai` summary object on stdout; progress and prompts go to stderr. |

## Which changes are included

Portal lookup treats `feature/Checkout` and `refs/heads/feature/Checkout` as the same branch. Names are case-sensitive. Explicit finding IDs still select those findings directly, and Tromba checks the review commit and local edits before proposing a patch.

Local diff mode merges overlapping context and submits distant hunks separately. Each excerpt counts against the configured file limit, even when two hunks belong to the same file. Check the notes in the CLI, TUI or JSON for omitted hunks. When none fit, Tromba skips the provider call. Reduce the size of the diff or ask an Admin to review the limits.

## What verification checks

Tromba checks the original file bytes again after approval. If another editor saved changes, Tromba stops and preserves them. Check any paths reported as an incomplete rollback before retrying.

Every affected project needs a supported build. JavaScript projects need a package build script. Tromba builds detected .NET test projects before running tests and reports skipped tests. Use `--ai-run-tests` to fail when no tests are detected.

Verification requires a complete dependency re-scan with no new active vulnerabilities, including transitive dependencies. Upgrades must also pass the standard `tromba fix` checks. An empty local scan with no findings needs no edits. If a repair is required and the provider returns no patch, the phase fails and rolls back. Review security edits manually even when checks pass.

## CLI TUI parity (`tromba tui`)

- Open **F3 (Options)** and scroll to **AI Fix (per run)** to configure provider (`off` / `portal` / `direct`), scope, upgrade limit, security source, project, branch/base, finding IDs, URL, endpoint, model, test mode, and retries. All fields are run-only (`ConfigKey = null`) and are never written to `.tromba/config.yaml`. Only credential presence (`set` / `not set`) is displayed; raw tokens and keys are never rendered.
- From **Results**, press `Space` (Actions) to keep using the offline **Preview fix · read only**, or launch **AI fix preview (dry-run)…** / **AI fix + verify (apply with rollback)…**.
- Both TUI flows confirm destination, scope, potential token cost, and available Portal budget before requesting proposals. **AI fix + verify** pauses on every proposed diff for explicit approval (`y`/`Enter` to apply, `n`/`Esc` to decline and roll back), cancels with byte-for-byte rollback on `Esc`/`Ctrl+C`, and always displays the manual security review notice for security edits.
