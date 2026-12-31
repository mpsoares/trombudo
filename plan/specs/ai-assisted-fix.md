# AI-Assisted Local Auto-Fix (`AUTH-04`, `AI-14`, `AI-15`)

Status: built
Scope: `[backend]` `[frontend]` `[cli]` `[docs]`
Depends on: `AUTH-01` (`plan/specs/local-auth.md`), `AI-01`..`AI-06` (`plan/specs/ai-pr-security-review.md`), `AI-FIX`, `CLI-REL-HERE`
Locks: `migrations`, `openapi-client`, `portal-contract`, `cli-flags`, `route:/admin`, `route:/account` (claimed per task as built)
Contract impact: yes: adds `GET /api/v1/ai-fix/budget`, `POST /api/v1/ai-fix/propose`, and `GET /api/v1/projects/{slug}/ai-fix/findings` to `contracts/README.md` with a compatibility note in `contracts/YYYY-MM-DD-ai-assisted-fix.md` when `AI-14` lands.

**Baseline** at `182f90b` uses deterministic `FixCommand` and `FixExecutor`, session/JWT and pipeline authentication, and single-replica AI review admission.

## 1. Objective

Developers can repair a failed dependency upgrade or propose a source fix for a code-security finding. Tromba chooses dependency versions deterministically. AI can suggest source edits only. Portal calls use a developer PAT and a separate budget. Direct calls use an explicitly configured OpenAI-compatible endpoint.

## 2. Scope and build order

| Task | Allowed changes | Locks |
| :--- | :--- | :--- |
| AUTH-04 | Backend user entities, persistence, auth and account lifecycle, frontend account menu and User Accounts | `migrations`, `openapi-client`, `route:/admin`, `route:/account` |
| AI-14 after AUTH-04 | User and AI settings, persistence, authorization, Scanning module registration, AI Fix endpoints and existing provider helpers, Admin UI | `migrations`, `openapi-client`, `portal-contract`, `route:/admin` |
| AI-15 after AI-14 for Portal mode | CLI fix planner/executor integration, provider clients, arguments, help, diff collection and TUI | `cli-flags`, `portal-contract` |

Each task includes its tests and §9 documentation. Portal tasks regenerate the frontend client. Keep CLI and Portal independent. AI Fix never updates PR review findings, CI usage, SCA inventories, SLA or CRA records.

## 3. Rules

### 3.1 Personal access tokens (`AUTH-04`)

- Use a single fixed permission. A PAT can call `GET /api/v1/auth/me` and the three CLI AI Fix routes in §5 only. Deny every other route, including for Admin PATs. No scope picker or new role model.
- Only a signed-in local session with a completed password change can manage tokens. Keep existing cookie origin checks. All active roles can manage their own tokens. Admins can inspect metadata and revoke others' tokens. Reject PAT management via either route group with `403 pat_cannot_manage_tokens`.
- Generate `tromba_pat_` plus 32 random bytes in unpadded Base64url. Store only `ApiKeyHasher.Hash` and the prefix through six random characters. Return the secret once with `Cache-Control: no-store`. Trim names and require 1–100 characters. Expiry is mandatory, 1–365 days, default 90. Serialize creation per user so at most ten unexpired, unrevoked tokens exist.
- Preserve API key precedence. Route Bearer values beginning with `tromba_pat_` to `UserPat`, other Bearer values to JWT. Never retry a failed PAT as another identity. On every request check expiry, revocation, current role, active account and completed password change. Invalid tokens return 401. Update last use at most once per minute.
- Revoke active tokens in the same transaction as account disablement or password reset, including forced password change. Reactivation never restores revoked tokens.

### 3.2 Portal gateway (`AI-14`)

- `RequireAiFix` checks both `UserPat` and the existing AI review triage roles (Dev, AppSecAuditor, Auditor, Admin) against the current user. Missing or invalid credentials return 401. Other authenticated identities, including pipeline keys, sessions, JWTs, Dev headers and LicenseAuditor-only users, receive 403. Apply this to findings too.
- Allow one in-flight proposal per developer (429 `ai_fix_busy` while occupied). Reuse the configured provider, transport safeguards and timeout. Use `AiFixModel` when set, otherwise the review model. The CI enable switch and ledger remain independent. Setting either monthly limit to zero disables proposals. Budget and findings remain readable by eligible PATs. Separate accounting does not guarantee dedicated provider capacity.
- Use the existing single-replica admission pattern. Under one lock, check both UTC monthly balances and the UTC daily request count, then reserve all three together. Admit only if `used + reserved + incoming <= limit` for each applicable limit. Daily usage counts all non-quota outcomes plus pending requests. Use admission time for all windows. Never hold the lock during network I/O.
- Reserve the complete serialized prompt's UTF-8 byte count plus the maximum output tokens as a conservative estimate. Enforce limits on admission. Actual provider billing can differ. Make one provider attempt per proposal. Charge reported usage even on invalid output. If dispatched without reliable usage, charge the reservation and mark the reason `UsageEstimated`. Before dispatch a cancelled request costs nothing.
- Commit usage before releasing the reservation, including after cancellation or timeout. If persistence fails, keep that reservation counted and return 503. Reservations are process-local and lost on restart. Log denied quota requests as `QuotaExceeded` with zero tokens.
- Enforce §4 limits over all request content including diagnostics, findings and hunks. Scrub input, delimit untrusted content with a random per-request marker and request JSON only. Validate the response against §5 and scrub output. Never execute provider instructions or tools.

### 3.3 CLI (`AI-15`)

**Selection.** Without `--ai` or `--ai-scope`, preserve existing behaviour even if credentials are set. Either flag enables AI. Default to `upgrades`.

- `upgrades` uses the existing planner and `--max-upgrade patch|minor|major`. Request repair only after an upgrade is followed by a build or test failure. Send upgrade deltas, scrubbed diagnostics and small source excerpts around failures. Restore, install and scan failures stop the phase.
- `security` runs even without manifest changes. Use `--ai-security-source auto|portal|local-diff`. Portal selects by current branch or repeatable `--finding <uuid>`. Require `--portal-project` or `TROMBA_PORTAL_PROJECT` and a branch or explicit IDs. Skip stale or missing locations with a manual-review message if the review commit differs from HEAD or the file has local changes. Never send retained Portal content to Direct.
- `local-diff` uses `git diff --unified=5 <base>` against the working tree, including staged and unstaged tracked edits once. Base is HEAD by default or the merge base of HEAD and an explicit `--target-branch`. Exclude untracked, generated, secret and non-production files using AI review filters. Detached HEAD supports local diff. Invalid explicit base is an error. Empty input makes no provider call.
- `auto` uses Portal when routed through Portal with a project, otherwise local diff. Only a successful empty lookup may fall back to local diff. Never broaden explicit IDs or fall back after errors. Print the chosen source. Reject `--finding` with local-diff or Direct.
- `all` runs upgrades then security. Stop on failure. A successful upgrade becomes the security phase's starting state.

**Routing.** Use `--ai-provider portal|direct` or infer a single configured destination. Missing or ambiguous selection exits 2. Never switch providers on error. Display the sanitized destination and source before sending code. Require HTTPS except for loopback HTTP and disable redirects in both modes.

- Portal uses `--portal-url` or `TROMBA_PORTAL_URL` and `TROMBA_USER_TOKEN` (warn on `--user-token`). Validate PAT format locally. Never send `TROMBA_API_KEY`. Check budget before collecting source, stop on disabled or exhausted limits and explain the reason.
- Direct uses `--ai-endpoint` / `TROMBA_AI_ENDPOINT` and `--ai-model` / `TROMBA_AI_MODEL`. Call `/chat/completions` with JSON output and bounded completion tokens. Use `TROMBA_AI_API_KEY` (optional on loopback), default Bearer or `TROMBA_AI_AUTH_HEADER`. Use §4 default bounds and §5 response validation. Reject Portal finding selection in Direct mode.

**Preview and apply.** Default preview never writes files or runs builds/tests. Show deterministic upgrade diffs and explain that compile repair requires `--verify`. Security preview may call the provider and spend tokens. Reject AI `--apply` without `--verify` (exit 2).

1. For `--verify`, snapshot original bytes and existence of every managed file before its first edit in each phase, including lockfiles and restore outputs. Preserve pre-existing edits. Use the existing deterministic verification steps where applicable. Keep the checkpoint through repair attempts, before the existing executor would roll back.
2. Validate the full patch set before writing. Allow only existing regular source files (`.cs`, `.js`, `.jsx`, `.ts`, `.tsx`, `.mjs`, `.cjs`, `.mts`, `.cts`, `.razor`, `.cshtml`, `.vue`) in the submitted excerpts under the repository root. Reject links, traversal, secrets, generated files, CI, manifests, lockfiles, creations, deletions and renames. Require exact unique non-overlapping matches inside submitted context. Reject redaction markers in edits. Preserve encoding and line endings. Limit each phase across attempts to eight distinct files and 400 added plus removed lines, respecting lower provider limits.
3. Show the complete proposed diff and require approval before writing or running generated changes on every attempt. Decline or unavailable confirmation stops and rolls back. Warn that builds and tests execute local code. Remove AI and Portal credentials from child environments. Apply existing verification timeouts.
4. Build affected projects even for source-only fixes. Run detected tests by default (`dotnet test --no-build` or the package test script). `--ai-run-tests` requires tests, `--no-tests` skips them, both together exit 2. Report skipped checks. Allow `--ai-max-retries` (0–3, default 2) additional proposals after build/test failure. Re-scan against the phase baseline, requiring targeted dependency fixes and no new dependency vulnerabilities. Report source fixes as requiring manual security review. Never close findings automatically.
5. On cancellation, rejection or failure, restore all managed files for that phase, removing only outputs created by the run. Check for intervening edits before writes and rollback. Preserve conflicting changes and report affected paths as incomplete rollback. Exit 1 on failure. Do not promise recovery from process termination or arbitrary build-script side effects.

Keep `--json` parseable. Send prompts and progress to stderr. Add an optional `ai` object with provider, scope, source, model and per-phase attempts, usage, checks, changed paths, rollback result and reason. Never include credentials or raw provider responses.

### 3.4 TUI (`AI-15`)

Reuse the CLI workflow. Keep the existing offline deterministic preview. In F3 expose run-only provider (default off), scope, upgrade limit, source, project, branch/base, finding IDs, URL, endpoint, model, tests and retries with `ConfigKey = null`. Show only credential presence. Never save AI options or credentials.

- **AI fix preview** shows the destination and potential token cost before requesting a proposal. Follow the same read-only preview rules as the CLI.
- **AI fix + verify** confirms destination, scope and available Portal budget, then shows sanitized diffs for approval. Esc/Ctrl-C cancels with the same rollback rules. Show phase progress, checks, usage and rollback results.

## 4. Data Model (claim `migrations`)

All changes use standard EF Core migrations (no `BackgroundJobs.sql` changes).

### `AUTH-04` migration (`AddUserPersonalTokens`)
* Table `user_personal_tokens`:
  * `Id` (`uuid`, PK)
  * `UserId` (`uuid`, FK → `users.Id`, cascade delete, not null)
  * `Name` (`varchar(100)`, not null)
  * `TokenPrefix` (`varchar(24)`, not null — e.g. `tromba_pat_AbCd12`)
  * `TokenHash` (`varchar(64)`, not null — hex SHA-256)
  * `CreatedAtUtc` (`timestamptz`, not null)
  * `ExpiresAtUtc` (`timestamptz`, not null)
  * `LastUsedAtUtc` (`timestamptz`, null)
  * `RevokedAtUtc` (`timestamptz`, null)
  * `RevokedBy` (`varchar(200)`, null)
* Indexes:
  * Unique index on `TokenHash`
  * Index on `(UserId, RevokedAtUtc)`

### `AI-14` migration (`AddAiFixBudgetsAndUsage`)
* Columns added to `ai_review_settings`:
  * `AiFixMonthlyTokenLimit` (`bigint`, not null, default `0`)
  * `AiFixModel` (`varchar(120)`, null)
  * `AiFixMaxOutputTokens` (`int`, not null, default `4000`)
  * `AiFixMaxPatchFiles` (`int`, not null, default `8`)
  * `AiFixMaxPayloadBytes` (`int`, not null, default `65536`)
* Columns added to `users`:
  * `AiFixMonthlyTokenLimit` (`bigint`, not null, default `0`)
  * `AiFixDailyRequestLimit` (`int`, null, default `50`)
* Table `ai_fix_usage_logs` (metadata only — zero code, prompts, or patches):
  * `Id` (`uuid`, PK)
  * `UserId` (`uuid`, FK → `users.Id`, restrict deletion)
  * `ProjectId` (`uuid`, null, FK → `projects.Id` with `OnDelete(DeleteBehavior.SetNull)`)
  * `Scope` (`varchar(32)`, not null — `UpgradeRepair` | `SecurityFix` | `LocalSecurityScan`)
  * `Model` (`varchar(120)`, not null)
  * `InputTokens` (`int`, not null, default `0`)
  * `OutputTokens` (`int`, not null, default `0`)
  * `EstimatedCostUsd` (`numeric(12,6)`, null)
  * `Outcome` (`varchar(32)`, not null — `Completed` | `QuotaExceeded` | `ProviderError` | `OutputTruncated` | `InvalidOutput`)
  * `Reason` (`varchar(64)`, null)
  * `DurationMs` (`bigint`, null)
  * `OccurredAtUtc` (`timestamptz`, not null)
* Indexes on `ai_fix_usage_logs`:
  * Index on `OccurredAtUtc` (global monthly pool sum)
  * Index on `(UserId, OccurredAtUtc)` (per-user monthly & daily quota queries)

Pool and developer monthly limits are nonnegative. Daily limits default to 50, allow 1–500 or null. Output tokens allow 256–32000, patch files 1–25 and payload bytes 4096–262144. For estimated usage record the reserved input and output separately.

## 5. Endpoints

### `AUTH-04` — Personal Access Tokens
* `GET /api/v1/auth/tokens` (`RequireDev` + session) — lists the signed-in user's PAT metadata (`Id`, `Name`, `TokenPrefix`, `CreatedAtUtc`, `ExpiresAtUtc`, `LastUsedAtUtc`, `RevokedAtUtc`, `Status`). Rejects PAT callers (`403` `pat_cannot_manage_tokens`).
* `POST /api/v1/auth/tokens` (`RequireDev` + session) — body `{ name, expiresInDays }` (`1..365`, default `90`). Returns `201 Created` with token metadata + one-time `token` string. Returns `409` if user already has `10` active tokens; `403` if called with a PAT.
* `DELETE /api/v1/auth/tokens/{tokenId:guid}` (`RequireDev` + session) — revokes caller's own PAT (`204`, idempotent). `404` if not owned by caller; `403` if called with a PAT.
* `GET /api/v1/admin/users/{userId:guid}/tokens` (`RequireAdmin` + session) — lists PAT metadata for a user.
* `DELETE /api/v1/admin/users/{userId:guid}/tokens/{tokenId:guid}` (`RequireAdmin` + session) — revokes a user's PAT (`204`).

### AI-14

All three CLI routes require `RequireAiFix`. Use JSON camelCase and ProblemDetails with a stable `code`. AI-14 supplies success, empty and error examples in the contract note for AI-15 tests.

- `GET /api/v1/ai-fix/budget` returns 200 with `{ configured, hasBudget, model, userMonthlyTokenLimit, userMonthlyTokensUsed, userMonthlyTokensRemaining, userDailyRequestLimit, userDailyRequestsUsed, globalMonthlyTokenLimit, globalMonthlyTokensRemaining, maxPatchFiles, maxPayloadBytes, maxOutputTokens }`. Remaining balances include reservations. A null daily cap means unlimited. Set hasBudget false when any applicable limit is zero or exhausted.
- `GET /api/v1/projects/{slug}/ai-fix/findings` returns an array of open or confirmed CodeSecurity findings. Filter by source branch, pullRequestKey, repeated findingId or minSeverity. Return 404 for an unknown project. Use the latest matching review sighting for coordinates and revision. Each item contains `{ id, reviewId, commitSha, filePath, startLine, endLine, cweId, severity, confidence, title, triageStatus }`. Include explanation, suggestedFix and flaggedSnippet only when current global and project retention allow it and content has not expired.
- `POST /api/v1/ai-fix/propose` takes `{ projectSlug?, mode, files, upgrades?, diagnostics?, finding? }`. Each file is `{ path, startLine, text }` with a repository-relative path and one-based line number. Require nonempty excerpts. For local diff, use changed hunks as excerpts without diff markers. All paths must refer to submitted files.
  - `UpgradeRepair` requires upgrades (array of `{ ecosystem, package, from, to }`) and diagnostics (string array).
  - `SecurityFix` requires projectSlug and one finding from the lookup. Validate its ID against the project.
  - `LocalSecurityScan` uses the local diff excerpts in files. Return high-confidence findings and proposed edits together.
  - Diagnostics may accompany any retry. Reject incompatible fields. Return 200 with `{ model, mode, patches, findings, usage, remainingUserMonthlyTokens }`. The model supplies only patches and findings. Patches contain `{ path, search, replace, rationale }`, local findings contain `{ path, startLine, endLine, title, severity, cweId? }`, usage contains `{ inputTokens, outputTokens, estimatedCostUsd }`. Empty arrays are valid. No patch for a requested repair leaves it unresolved.
  - Return 429 for `ai_fix_busy` without charging usage. Return 400 for invalid or oversized input, 403 for `ai_fix_unconfigured` or `ai_fix_no_budget`, 429 for `ai_fix_user_quota_exceeded`, `ai_fix_global_quota_exceeded` or `ai_fix_daily_limit_exceeded`. Return 502 for `ai_fix_provider_error`, `ai_fix_output_truncated` or `ai_fix_invalid_model_output`, 503 for `ai_fix_usage_unavailable` and 504 for `ai_fix_provider_timeout`.

Admin routes use existing `RequireAdmin` and exclude PATs.
* `PUT /api/v1/admin/users/{userId:guid}/ai-fix-budget` (`RequireAdmin`) — body `{ monthlyTokenLimit, dailyRequestLimit }` (`monthlyTokenLimit >= 0`, `dailyRequestLimit` null or `1..500`). Updates user's AI Fix quota and writes an audit entry.
* `GET /api/v1/admin/ai-fix/usage` (`RequireAdmin`) — query `?days=30` (`1..90`). Returns global AI Fix monthly tokens, cap, estimated cost, per-developer usage breakdown, and daily trend (kept completely separate from `GET /api/v1/admin/ai-review/usage`).
* Existing `GET/PUT /api/v1/admin/ai-review/settings` (`RequireAdmin`) — extended with optional `aiFixMonthlyTokenLimit`, `aiFixModel`, `aiFixMaxOutputTokens`, `aiFixMaxPatchFiles`, `aiFixMaxPayloadBytes` (preserving backwards-compatible defaults when omitted).

## 6. Background Jobs

None. AI Fix requests execute synchronously in memory so the CLI receives patches immediately and zero source code or patches are ever queued or persisted in PostgreSQL.

## 7. UI

* **Header / Account — Personal Access Tokens (`AUTH-04`, `RequireDev`):** Accessible from the signed-in user menu (alongside **Password** and **E-mails**). Lists tokens (name, prefix, created, expires, last used, status), allows creating a token with a one-time copy dialog ("Shown once — store in `TROMBA_USER_TOKEN`"), and revoking tokens.
* **Admin → User Accounts (`/admin/users`, `RequireAdmin`):**
  * `AUTH-04`: View a user's active PAT count and revoke individual PATs.
  * `AI-14`: Show and edit each user's **AI Fix monthly token budget** (default `0` / disabled) and **daily request limit**, plus current UTC-month tokens used.
* **Admin → AI Review (`/admin/ai-review`, `RequireAdmin`, `AI-14`):**
  * Add a clearly separated **Developer AI Fix Pool** section (Global AI Fix monthly token cap, optional dedicated AI Fix model, max output tokens / patch bounds) with clear note that setting the global cap to `0` pauses Portal AI Fix for all developers without clearing individual budgets.
  * Add a **Developer AI Fix Usage** table (developer, assigned monthly budget, tokens used this month, requests, estimated cost) strictly separated from CI PR review usage.
* **CLI TUI (`AI-15`):** Run-only `"AI Fix (per run)"` section in `F3` config (`ConfigForm.cs`) and `"AI fix preview (dry-run)…"` / `"AI fix + verify (apply with rollback)…"` actions in `TuiActions.cs` + `TuiPreview.cs` (see §3.4).

## 8. Audit, Security & Observability

* **Audit actions written to `AuditLogs` (metadata only — never raw tokens, keys, prompts, diffs, or patches):**
  * `UserPat.Created` (`tokenId`, `name`, `expiresAtUtc`)
  * `UserPat.Revoked` (`tokenId`, `targetUserId`, `revokedByAdmin`)
  * `User.AiFixBudgetUpdated` (`targetUserId`, `oldMonthlyTokenLimit`, `newMonthlyTokenLimit`, `oldDailyRequestLimit`, `newDailyRequestLimit`)
  * `AiReviewSettings.Updated` (existing action, records changed AI Fix pool property names)
* **Secrets & redaction:**
  * Raw `tromba_pat_*` tokens, `TROMBA_AI_API_KEY`, provider `ApiKeyProtected`, code snippets, compiler diagnostics, and model responses are never logged, audited, cached to disk, or saved to `.tromba/config.yaml`.
  * Secret scrubbing runs on both CLI (before Portal or Direct send) and Portal (before provider call and on response text).
  * Disable request/response body capture for AI Fix, including telemetry. Portal processes source in memory only. Disclose that external providers apply their own retention policies before sending source.
* **SSRF & transport:**
  * Portal AI Fix reuses `ProviderConnection` (DNS check in `ConnectCallback`, link-local/metadata block, no redirects, no proxy).
  * Both CLI modes forbid non-loopback `http://` endpoints and disable HTTP redirects.
* **Observability:** Structured log fields on Portal AI Fix calls include `UserId`, `Scope`, `Model`, `Outcome`, `InputTokens`, `OutputTokens`, and `DurationMs` only.

## 9. Docs to Update

* `AUTH-04`: `docs/local-auth.md` (Personal Access Tokens section), `plan/ARCHITECTURE.md` (new `UserPat` scheme and `user_personal_tokens` table).
* `AI-14`: `docs/ai-fix.md` (new guide covering Portal budgets, PAT setup, direct mode, and guardrails), `docs/README.md`, `contracts/README.md`, `contracts/YYYY-MM-DD-ai-assisted-fix.md`, `plan/ARCHITECTURE.md`.
* `AI-15`: `docs/cli-guide.md` (`tromba fix --ai` flags, env vars, TUI actions), `docs/ai-fix.md` (CLI & TUI examples), `contracts/YYYY-MM-DD-ai-assisted-fix.md` (CLI side confirmed).

## 10. Acceptance criteria

### AUTH-04

- `UserPatAuthTests` covers one-time issuance, no-store, expiry boundaries, immediate revocation, disable/reactivate, reset, role changes and concurrent creation at the ten-token limit. Verify owner isolation, Admin revocation and secret-free audit entries.
- Verify /me, mixed credentials and invalid PATs. Even an Admin PAT cannot manage tokens, change settings, submit scans or access unrelated APIs. Test the one-time copy and revoke UI.

### AI-14

- `AiFixEndpointsTests` exercises all three routes with valid PATs, ineligible users, sessions, JWTs, Dev headers and pipeline keys. Verify zero-budget preflight and no provider calls when disabled.
- `AiFixQuotaTests` covers exact fit, oversized reservations, concurrent monthly and daily limits, UTC rollover, cancellation, missing usage, malformed output and ledger failure. Check CI accounting stays unchanged.
- Verify all three modes, redaction, payload limits, empty responses, errors, project and revision filters, expired content and metadata-only storage. Check Admin budget edits and separate usage totals. Register the routes and contract examples.

### AI-15

- Preserve existing `FixTests`. Test flag conflicts, PAT validation before network access, JSON output, transport rules, redaction, provider selection and no silent fallback with fake providers.
- Test staged, unstaged and committed changes, empty diffs, stale findings and security-only verification. Confirm preview leaves files untouched and never executes generated code.
- Test disallowed files, ambiguous anchors, overlapping edits, cumulative limits, declined approval and retry exhaustion. Verify byte-for-byte restoration after cancellation, failed tests or failed scan, preservation of concurrent edits and explicit reporting of incomplete rollback.
- Test that failed security work preserves a verified upgrade. Verify CLI/TUI parity for confirmation, cancellation, hidden credentials, run-only settings and manual security review status.

## 11. Out of Scope / Follow-ups

* Automatic PR creation or PR suggestion-block posting from CI pipelines.
* Entra ID device-code CLI login (`B6` remains deferred until Entra browser sign-in lands).
* Per-organization policy allowing Admins to disable Direct provider mode in managed CLI distributions.

## 12. As Built

* **`AUTH-04` (built):** Implemented `user_personal_tokens` (`AddUserPersonalTokens` migration), `UserPat` authentication scheme (`Authorization: Bearer tromba_pat_*` after `X-Api-Key` precedence, before JWT), fixed single permission (`GET /api/v1/auth/me` only until `AI-14` adds the AI Fix routes; denied across all other policies even for Admin PATs), session-only self-service and Admin PAT endpoints (`403 pat_cannot_manage_tokens` for PAT callers), transactional PAT revocation on account disablement and password reset (Admin reset and e-mail reset link), `/account/tokens` self-service UI, and Admin **User Accounts** active PAT count + metadata/revocation dialog.
* **`AI-14` (built):** Implemented `AddAiFixBudgetsAndUsage` migration (`ai_fix_usage_logs`, AI Fix pool columns on `ai_review_settings`, per-developer AI Fix budget columns on `users`), `RequireAiFix` PAT-only policy, synchronous single-attempt `AiFix` endpoints (`GET /api/v1/ai-fix/budget`, `POST /api/v1/ai-fix/propose`, `GET /api/v1/projects/{slug}/ai-fix/findings`) with single-lock admission, per-developer concurrency (`429 ai_fix_busy`), conservative UTF-8 prompt byte + output reservations, `UsageEstimated` billing, commit-before-release `503` reservation retention, Admin user budget (`PUT /api/v1/admin/users/{userId}/ai-fix-budget`) and separate usage (`GET /api/v1/admin/ai-fix/usage`) endpoints, Admin UI panels, contract registration (`contracts/2026-12-31-ai-assisted-fix.md`), and `docs/ai-fix.md`.
* **`AI-15` (built):** Implemented CLI `tromba fix --ai` (`AiFixOptions`, `AiFixRouting`, `AiFixPatchGuard`, `AiFixPhaseSnapshot`, `AiFixGit`, `PortalAiFixClient`, `DirectOpenAiFixClient`, `AiFixOrchestrator`, `FixCommand`) with Portal PAT + Direct OpenAI-compatible routing, strict source allowlist (`.cs`, `.js`, `.jsx`, `.ts`, `.tsx`, `.mjs`, `.cjs`, `.mts`, `.cts`, `.razor`, `.cshtml`, `.vue`), Option C security sourcing (`auto`/`portal`/`local-diff`), secret scrubbing, interactive diff approval, mandatory `--verify` rollback with per-phase checkpoints and concurrent-edit preservation, plus full CLI TUI parity (`ConfigForm` run-only `AI Fix (per run)` section with `ConfigKey = null`, credential presence-only display, `TuiActions` preview/verify actions, and `TuiAiFix` confirmation/diff-approval/cancellation/summary state machine). Verified with `AiFixCliTests`, `AiFixUpgradeRepairTests`, `AiFixSecurityTests`, `TuiAiFixTests`, and existing `FixTests` / `TuiTests`.
