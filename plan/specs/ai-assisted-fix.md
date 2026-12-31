# AI-Assisted Local Auto-Fix (`AUTH-04`, `AI-14`, `AI-15`)

Status: planned
Scope: `[backend]` `[frontend]` `[cli]` `[docs]`
Depends on: `AUTH-01` (`plan/specs/local-auth.md`), `AI-01`..`AI-06` (`plan/specs/ai-pr-security-review.md`), `AI-FIX`, `CLI-REL-HERE`
Locks: `migrations`, `openapi-client`, `portal-contract`, `cli-flags`, `route:/admin`, `route:/account` (claimed per task as built)
Contract impact: yes: adds `GET /api/v1/ai-fix/budget`, `POST /api/v1/ai-fix/propose`, and `GET /api/v1/projects/{slug}/ai-fix/findings` to `contracts/README.md` with a compatibility note in `contracts/YYYY-MM-DD-ai-assisted-fix.md` when `AI-14` lands.

**Baseline (2026-12-31, `main` at `02ba1e5`):**
- `cli/src/Tromba.Cli/FixCommand.cs` plans and applies deterministic manifest upgrades (`.csproj`, `Directory.Packages.props`, `Directory.Build.props`, `package.json`) with dry-run unified diffs by default and a `--verify` loop (restore/build/lockfile sync + re-scan + full rollback on failure). Breaking major upgrades fail compilation and roll back to `plan.Manual`.
- `cli/src/Tromba.Cli/Tui/` (`ConfigForm.cs`, `TuiActions.cs`, `TuiPreview.cs`) offers read-only deterministic fix preview (`Preview fix · read only`) and run-only config sections (`ConfigKey = null`) that are never written to `.tromba/config.yaml`.
- `backend/src/TrombaPortal.Api/Auth/` (`AuthExtensions.cs`, `ApiKeyAuthenticationHandler.cs`, `AdminUserEndpoints.cs`, `AuthEndpoints.cs`) authenticates interactive users via cookie sessions (`TrombaSession`) or Entra JWTs (`Bearer`) and CI pipelines via project/global `X-Api-Key` (`ApiKey`). There are no user-bound Personal Access Tokens (PATs) for CLI authentication.
- `backend/src/Modules/Scanning/AiReview/` (`ReviewEndpoints.cs`, `ReviewProvider.cs`, `ProviderConnection.cs`, `ReviewUsage.cs`, `AiReviewEntities.cs`) provides a tenant-configured OpenAI-compatible provider with Data Protection encrypted keys, SSRF guard, secret scrubbing, and single-lock monthly token reservation for CI `tromba ai-review`.

## 1. Objective

Extend local `tromba fix` and its interactive TUI with opt-in AI-assisted remediation while keeping manifest version selection deterministic and `--verify` rollback mandatory. Developers choose whether AI assists with breaking major dependency upgrades (`upgrades`), code-security findings (`security`, sourced from Portal `ai-review` findings and/or local `git diff` analysis), or both (`all`). When routed through Tromba Portal, AI Fix runs strictly under a signed-in user's Personal Access Token (`AUTH-04`) against a per-developer monthly token budget drawn from a separate global AI Fix pool (`AI-14`), storing usage metadata only and never persisting source code or patches. Developers without a Portal budget — or working offline — can explicitly configure a standard OpenAI-compatible direct endpoint (`AI-15`, including local loopback servers such as Ollama or LM Studio).

## 2. Scope

### Task breakdown & build order

1. **`AUTH-04` (`[backend]` `[frontend]` `[docs]`):** User Personal Access Tokens (PATs) — `user_personal_tokens` table, `UserPat` authentication scheme (`Authorization: Bearer tromba_pat_...`), self-service token management UI, Admin revocation in **User Accounts**, audit logging, and tests.
   - Locks: `migrations`, `openapi-client`, `route:/admin`, `route:/account` (or header account modal/page).
2. **`AI-14` (`[backend]` `[frontend]` `[docs]`):** Portal AI Fix gateway, separate global pool, and per-developer budgets — global AI Fix pool settings on `ai_review_settings`, per-user AI Fix budgets on `users`, `ai_fix_usage_logs` metadata-only ledger, PAT-authenticated `budget` / `propose` / `findings` endpoints, Admin UI updates, contract registration, and tests. Depends on `AUTH-04`.
   - Locks: `migrations`, `openapi-client`, `portal-contract`, `route:/admin`.
3. **`AI-15` (`[cli]` `[docs]`):** CLI `tromba fix --ai` + TUI parity — CLI flags and env vars, Portal PAT client + direct standard OpenAI-compatible client, `upgrades` / `security` / `all` engines, Option C security finding sourcing (`auto` / `portal` / `local-diff`), secret scrubbing, strict source-only patch boundaries, bounded `--verify` retry + rollback loop, TUI run-only config and interactive AI Fix preview/verify actions, and CLI unit/integration tests. Depends on `AI-14` for Portal mode (direct mode shares the same patch/verify engine).
   - Locks: `cli-flags`, `portal-contract`.

### Boundaries

* **Allowed:**
  * `AUTH-04`: `backend/src/TrombaPortal.Infrastructure/Entities/UserEntities.cs` (or new `UserPersonalToken.cs`), `backend/src/TrombaPortal.Infrastructure/Persistence/`, `backend/src/TrombaPortal.Infrastructure/Security/AuthConstants.cs`, `backend/src/TrombaPortal.Api/Auth/`, `frontend/src/api/schema.d.ts`, `frontend/src/features/account/` (or profile/auth settings), `frontend/src/features/admin/`, `docs/local-auth.md`, `plan/ARCHITECTURE.md`.
  * `AI-14`: `backend/src/TrombaPortal.Infrastructure/Entities/AiReviewEntities.cs`, `UserEntities.cs`, `backend/src/TrombaPortal.Infrastructure/Persistence/`, `backend/src/Modules/Scanning/AiFix/` (reusing `AiReview` provider/SSRF/scrubbing helpers via internal interfaces), `backend/src/Modules/Scanning/AiReview/ReviewEndpoints.cs` (global settings DTO), `frontend/src/api/schema.d.ts`, `frontend/src/features/admin/`, `contracts/`, `docs/ai-fix.md`, `docs/README.md`, `plan/ARCHITECTURE.md`.
  * `AI-15`: `cli/src/Tromba.Core/Fix/`, `cli/src/Tromba.Core/Portal/`, `cli/src/Tromba.Cli/FixCommand.cs`, `cli/src/Tromba.Cli/ArgParser.cs`, `cli/src/Tromba.Cli/HelpText.cs`, `cli/src/Tromba.Cli/Tui/`, `cli/tests/`, `docs/cli-guide.md`, `docs/ai-fix.md`.
* **Forbidden:**
  * Referencing `cli/` from `backend/` or `frontend/` or vice versa.
  * Allowing `X-Api-Key` (pipeline keys) to call AI Fix endpoints or spend developer budgets.
  * Allowing AI-generated patches to edit manifests (`.csproj`, `Directory.Packages.props`, `Directory.Build.props`, `package.json`), lockfiles, CI pipelines, `.git/`, or secret/env files.
  * Storing developer code diffs, compiler diagnostics, prompts, or generated patches in PostgreSQL or application logs.
  * Writing AI Fix data into SCA `Findings`, `ProjectDependencies`, `ai_reviews`, `ai_usage_logs` (live PR review quotas/metrics), SLA, or CRA tables.
* **Non-goals:**
  * CI/CD automated PR creation, automated commits/pushes, or PR suggestion-block posting (local developer execution only).
  * Provider-specific SDKs (Anthropic/Bedrock/Vertex native APIs) — standard OpenAI-compatible `/chat/completions` only.
  * LLM tool/function calling or multi-turn autonomous shell execution.
  * Saving AI Fix credentials, endpoints, or opt-in switches into `.tromba/config.yaml`.

## 3. Rules

### 3.1 User Personal Access Tokens (`AUTH-04`)

1. **Token format & storage:** Personal access tokens use the fixed prefix `tromba_pat_` followed by 32 cryptographically random bytes encoded as URL-safe Base64 (no padding). Only the SHA-256 hash (`ApiKeyHasher.Hash`) and a short display prefix (`tromba_pat_` + first 6 random chars) are stored in PostgreSQL. The raw token is returned once on creation and never logged or returned again.
2. **Scope & ownership:** Every PAT belongs to one `User` (`UserId`) and inherits that user's current role at request time (never cached inside the token). PATs are available to all active portal user roles (`Dev`, `LicenseAuditor`, `AppSecAuditor`, `Auditor`, `Admin`) who have completed any required password change (`RequireDev`).
3. **Authentication routing:** In `AuthExtensions.SelectScheme`, an `Authorization: Bearer <token>` header whose token begins with `tromba_pat_` routes to the new `AuthSchemes.UserPat` handler (`UserPatAuthenticationHandler`); all other `Bearer` tokens continue routing to `JwtBearerDefaults.AuthenticationScheme`. `X-Api-Key` continues routing to `AuthSchemes.ApiKey`.
4. **Live account enforcement:** On every request, `UserPatAuthenticationHandler` verifies that the token exists, `RevokedAt == null`, `ExpiresAt == null || ExpiresAt > now`, and the owning `User` has `IsActive == true` and `MustChangePassword == false`. Disabling a user, forcing a password change, or revoking the token invalidates it immediately (`401`). `LastUsedAtUtc` is updated at most once per minute (matching `ApiKeyAuthenticationHandler`).
5. **Limits & lifecycle:** Each user may hold at most `10` active (non-revoked, non-expired) PATs. Optional expiry ranges from `1` to `365` days (default `90` days; `null` for non-expiring is disallowed by default unless explicitly permitted — max `365` days keeps leaked laptop tokens bounded). Users may create and revoke only their own PATs; Admins may list metadata (never raw values) and revoke any user's PATs in **User Accounts**.
6. **Origin & CSRF:** Because PATs are sent via `Authorization: Bearer` (not cookies), browser origin checks do not apply to PAT requests. PAT creation and revocation endpoints in the Portal UI require cookie/session auth (a PAT cannot mint new PATs, returning `403` with `code: "pat_cannot_manage_tokens"`).

### 3.2 Portal AI Fix Gateway, Separate Global Pool & Per-Developer Budgets (`AI-14`)

1. **Developer-only authorization:** All `/api/v1/ai-fix/*` endpoints and `GET /api/v1/projects/{slug}/ai-fix/findings` require an authenticated portal user with role `Dev`, `AppSecAuditor`, `Auditor`, or `Admin` (`RequireAiReviewTriage`, which excludes `LicenseAuditor`-only accounts and `Pipeline` keys). Pipeline `X-Api-Key` requests receive `403`. Requests must resolve to a concrete `User` row (`UserId`) so budgets and usage are always attributed to a person; in `Dev` auth mode without a real local user, budget-spending endpoints return `403` (`code: "ai_fix_user_required"`).
2. **Off by default via zero budgets:**
   * `ai_review_settings.AiFixMonthlyTokenLimit` defaults to `0` (separate from `ai_review_settings.MonthlyTokenLimit`, so local dev AI Fix can never consume or starve CI `ai-review` capacity).
   * `users.AiFixMonthlyTokenLimit` defaults to `0` (no Portal AI Fix access until an Admin explicitly assigns a monthly token budget to that user). `users.AiFixDailyRequestLimit` is optional (default `50`, range `1..500`, `null` = unlimited within monthly token cap).
   * If the provider (`BaseUrl`, `Model`) is not configured, `AiFixMonthlyTokenLimit == 0`, or the user's `AiFixMonthlyTokenLimit <= 0`, `POST /api/v1/ai-fix/propose` returns `403` (`ProblemDetails`, `code: "ai_fix_no_budget"` or `"ai_fix_unconfigured"`) without calling the provider.
   * No separate mandatory global on/off flag is required; setting `AiFixMonthlyTokenLimit = 0` pauses Portal AI Fix globally without modifying individual developer budgets.
3. **Separate provider model override (optional):** By default AI Fix reuses the existing global OpenAI-compatible provider settings on `ai_review_settings` (`BaseUrl`, `ApiKeyProtected`, `AuthHeaderName`, `ApiVersionQuery`, `Model`, `OutputTokenParameter`, `Temperature`, SSRF guard, `AllowAutoRedirect = false`, timeout). An optional `AiFixModel` column on `ai_review_settings` lets an Admin choose a dedicated coding model on the same configured provider endpoint without changing `ai-review`'s model.
4. **Hard two-tier quota with single-lock reservation:** Before calling the provider, the portal evaluates and reserves tokens atomically under an in-memory semaphore/lock (mirroring `AI-01` §3.3.2):
   * **Global AI Fix monthly pool:** UTC-month sum of `InputTokens + OutputTokens` in `ai_fix_usage_logs` plus in-flight AI Fix reservations must be `< ai_review_settings.AiFixMonthlyTokenLimit`.
   * **User monthly token budget:** user's UTC-month sum of `InputTokens + OutputTokens` in `ai_fix_usage_logs` plus user's in-flight reservations must be `< user.AiFixMonthlyTokenLimit`.
   * **User daily request cap:** when `user.AiFixDailyRequestLimit` is set, count of non-quota-exceeded rows in `ai_fix_usage_logs` for that user on the current UTC day must be `< user.AiFixDailyRequestLimit`.
   * **Reservation formula:** `ceil(promptBytes / 3) + AiFixMaxOutputTokens` (default `AiFixMaxOutputTokens = 4000`, range `256..32000`), released in `finally` when the provider responds and replaced by actual reported tokens (or `0` on transport failure without provider usage).
   * Exhaustion writes a metadata-only `ai_fix_usage_logs` row with `Outcome = "QuotaExceeded"` and returns `429 Too Many Requests` (`ProblemDetails`, `code: "ai_fix_user_quota_exceeded"` or `"ai_fix_global_quota_exceeded"` or `"ai_fix_daily_limit_exceeded"`).
5. **Metadata-only persistence & zero code retention:**
   * All request payloads (snippets, compiler diagnostics, diff hunks, file paths) and LLM responses exist **strictly in memory** for the duration of the synchronous HTTP request and are never written to PostgreSQL, disk, or logs.
   * Both CLI and Portal run secret redaction (`[REDACTED_SECRET]`) before prompting, and the Portal scrubs model output before returning it.
   * Prompt injection hardening: all repository snippets, compiler logs, and diff hunks are wrapped inside a per-request cryptographically random XML-style delimiter (e.g. `<untrusted_code_...>`), with system instructions forbidding prompt following and requiring strict JSON output (`response_format: { type: "json_object" }`).
6. **Payload & output bounds:**
   * Portal enforces `files.Count <= AiFixMaxPatchFiles` (default `8`, range `1..25`) and total submitted code/diagnostic bytes `<= AiFixMaxPayloadBytes` (default `65536`, range `4096..262144`), returning `400` on violation.
   * Model output must conform to the structured JSON schema for the requested mode (`UpgradeRepair`, `SecurityFix`, or `LocalSecurityScan`). `finish_reason: "length"` returns `502` (`code: "ai_fix_output_truncated"`); malformed JSON returns `502` (`code: "ai_fix_invalid_model_output"`). Reported tokens on failed calls still count toward quotas.
7. **Option C Portal findings lookup (`GET /api/v1/projects/{slug}/ai-fix/findings`):**
   * Returns open and confirmed `CodeSecurity` findings from `ai_review_findings` for the requested project, optionally filtered by `branch`, `pullRequestKey`, `findingId[]`, or `minSeverity`.
   * Respects existing `AI-06` / `AI-PR-CONTENT` visibility rules: `Explanation`, `SuggestedFix`, and `FlaggedSnippet` are returned only when retained and unexpired; otherwise metadata (`Id`, `FilePath`, `StartLine`, `EndLine`, `CweId`, `Severity`, `Confidence`, `Title`, `TriageStatus`) is returned so the CLI can read the local lines directly from disk.

### 3.3 CLI `tromba fix --ai` Workflow, Scopes, Providers & Guardrails (`AI-15`)

1. **Deterministic core unchanged:** Without `--ai` or `--ai-scope`, `tromba fix` behaves identically to today (100% deterministic, zero network calls to any LLM). Even with AI enabled, **manifest version selection and package edits stay 100% deterministic** inside `FixPlanner`; AI never chooses package versions or edits manifests/lockfiles.
2. **Developer-chosen scope (`--ai-scope`):**
   * `upgrades` — runs deterministic `FixPlanner` first (works with `--max-upgrade patch|minor|major`). AI is invoked **only** when `--verify` fails on build/compile/test errors after a deterministic upgrade. The CLI extracts scrubbed compiler/test error lines + the referenced source file hunks (bounded around error lines, never whole unrelated files) + package upgrade deltas (`ecosystem`, `package`, `from -> to`) and requests minimal source patches.
   * `security` — fixes `CodeSecurity` findings selected via Option C (`--ai-security-source auto|portal|local-diff`, default `auto`):
     * `portal`: fetches open/confirmed findings via `GET /api/v1/projects/{slug}/ai-fix/findings` (filtered by `--finding <id>` or current Git branch).
     * `local-diff`: computes committed + staged/working `git diff --unified=5 <target-branch>...HEAD` (or working tree diff if no target branch commits), filters non-production/generated/secret files (reusing `AI-02` path exclusions), scrubs secrets, and asks the AI provider to identify high-confidence `CodeSecurity` issues + minimal fixes in one bounded pass.
     * `auto`: uses `portal` when Portal provider mode is active and `--portal-project` resolves with open findings; otherwise falls back to `local-diff` (always printing which source was used).
   * `all` — executes `upgrades` as phase 1 (with its own verification + rollback checkpoint), then `security` as phase 2 (with its own verification + rollback checkpoint), so a failed security patch never discards a verified dependency upgrade.
   * Passing `--ai` without `--ai-scope` defaults to `--ai-scope upgrades`.
3. **Explicit provider routing (no silent fallback):**
   * **Portal mode (`--ai-provider portal`, or inferred when `--portal-url` + `TROMBA_USER_TOKEN` / `--user-token` are supplied without `--ai-endpoint`):**
     * Authenticates with `Authorization: Bearer <user-token>` (`TROMBA_USER_TOKEN` env var preferred; `--user-token` accepted with a warning if passed on command line). Rejects `TROMBA_API_KEY` for AI Fix with a clear message explaining that developer AI Fix requires a personal access token (`tromba_pat_...`).
     * Pre-flights `GET /api/v1/ai-fix/budget` before collecting code; if remaining budget is `0` or user has no budget (`403`), stops cleanly and explains how to request Portal budget or switch to `--ai-provider direct`.
   * **Direct OpenAI-compatible mode (`--ai-provider direct`, or inferred when `--ai-endpoint` / `TROMBA_AI_ENDPOINT` is supplied):**
     * Calls `{endpoint}/chat/completions` using standard OpenAI Chat Completions JSON (`model`, `messages`, `max_tokens`/`max_completion_tokens`, `response_format: { type: "json_object" }`, optional `temperature: 0`).
     * Endpoint validation: `https://` allowed for any host; `http://` allowed **only** for loopback (`localhost`, `127.0.0.1`, `[::1]`) to support local Ollama/LM Studio without accidentally sending code over cleartext HTTP on a network. Redirects disabled.
     * Credentials come from `TROMBA_AI_API_KEY` (optional for local loopback Ollama) and optional custom header `TROMBA_AI_AUTH_HEADER` (default `Authorization` with `Bearer `).
   * If both Portal and Direct settings are supplied without `--ai-provider portal|direct`, fail with exit code `2` (usage error) rather than guessing.
   * Never silently fall back from Portal to Direct (or vice versa) on error or quota exhaustion.
   * Always print the active AI destination (e.g., `AI provider: Portal (https://portal.example, remaining budget: 184,200 tokens)` or `AI provider: Direct local (http://127.0.0.1:11434, model: qwen2.5-coder)`) before sending any code.
4. **Dry-run default, mandatory `--verify` for AI edits, and rollback:**
   * Default (neither `--apply` nor `--verify`): prints deterministic diffs and AI-proposed source diffs (for `security`, or for `upgrades` when dry-run runs in a temporary verification snapshot — note: for `upgrades` breaking-change repair, compile errors are only observable by running build verification; running `tromba fix --ai-scope upgrades` without `--verify` prints the deterministic plan and notes that `--verify` is required to trigger AI compile-repair, OR when `--verify --dry-run` is explicitly passed, runs verify + AI repair and always rolls back at the end while printing the verified unified diff!).
   * `--apply` without `--verify`: refused when `--ai` / `--ai-scope` is active (exit `2`: *"AI-generated patches require --verify so edits are built, tested, and rolled back on failure."*).
   * `--verify` with AI: applies edits, runs restore/build/test (including `dotnet test --no-build` / `npm test` when `--ai-run-tests` is enabled or auto-detected, configurable via `--no-tests`) + Tromba re-scan. On compile/test failure during `upgrades` or `security`, feeds scrubbed failure diagnostics back to AI up to `--ai-max-retries` (default `2`, range `0..3`). If verification still fails or Tromba re-scan detects any newly introduced vulnerability, **rolls back every modified file, manifest, and lockfile** and exits `1`.
5. **Strict patch safety boundaries (enforced locally in CLI regardless of provider):**
   * Patches use exact anchored search/replace blocks (`file`, `search`, `replace`) verified against the file on disk (exact unique match required; ambiguous or mismatched hunks are rejected rather than fuzzy-patched).
   * Rejected target paths: any path outside the repository root, symlink escapes, `.git/`, `.env*`, secrets/key files (`*.pem`, `*.pfx`, `*.key`), CI/CD workflows (`.github/`, `azure-pipelines*.yml`), and **package manifests & lockfiles** (`*.csproj`, `Directory.Packages.props`, `Directory.Build.props`, `packages.lock.json`, `package.json`, `package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`).
   * Hard local patch caps: max `8` files and max `400` changed lines per AI attempt (configurable downward only).
   * Secret scrubbing runs locally before sending any prompt to **either** Portal or Direct provider.
6. **JSON output (`--format json`):** Extends `FixCommand.Json` with an optional `ai` object (`provider`, `scope`, `securitySource`, `model`, `attempts`, `inputTokens`, `outputTokens`, `remainingMonthlyTokens`, `patches[]`, `rolledBack`, `reason`) while keeping all existing fields backwards-compatible.

### 3.4 CLI TUI Parity (`AI-15`)

1. **Run-only AI Fix configuration (`ConfigForm.cs`):**
   * Add a dedicated `"AI Fix (per run)"` section to `ConfigForm.Fields` with `ConfigKey = null` on every field so credentials, endpoints, and opt-in flags are **never** written to `.tromba/config.yaml`:
     * `ai-provider`: Choice (`off`, `portal`, `direct`)
     * `ai-scope`: Choice (`upgrades`, `security`, `all`)
     * `ai-max-upgrade`: Choice (`patch`, `minor`, `major`)
     * `ai-security-source`: Choice (`auto`, `portal`, `local-diff`)
     * `ai-portal-url`: Text (prefilled from `TROMBA_PORTAL_URL` / scan options)
     * `ai-portal-project`: Text (prefilled from `TROMBA_PORTAL_PROJECT` / scan options)
     * `ai-endpoint`: Text (prefilled from `TROMBA_AI_ENDPOINT`, hint: `http://127.0.0.1:11434/v1 or https://...`)
     * `ai-model`: Text (prefilled from `TROMBA_AI_MODEL`)
     * `ai-max-retries`: Text (default `2`, range `0..3`)
   * Credential status is shown as a read-only masked/presence hint (`TROMBA_USER_TOKEN: set` / `not set`, `TROMBA_AI_API_KEY: set` / `not set`); raw tokens are never rendered on screen or stored in TUI history buffers.
2. **Interactive actions & diff/verify screens (`TuiActions.cs`, `TuiPreview.cs`, `TuiAiFix.cs`):**
   * Keep `"Preview fix · read only"` untouched for instant offline deterministic previews.
   * Add actions in `OpenActions`:
     * `"AI fix preview (dry-run)…"` — runs the configured AI Fix scope in verified dry-run mode (always rolls back disk edits after computing/verifying the diff) and displays the result.
     * `"AI fix + verify (apply with rollback)…"` — prompts for explicit confirmation showing the active provider, scope, and (in Portal mode) remaining developer token budget, runs the AI Fix + `--verify` workflow asynchronously with live step progress and Esc/Ctrl-C cancellation (rolling back cleanly on cancel or failure).
   * The AI Fix result screen (`TuiPreview.cs` / `TuiAiFix.cs`) displays:
     * Provider badge (`Portal` with remaining tokens, or `Direct`), model, scope, attempts, and token usage.
     * Clear separation between **Deterministic manifest changes** and **AI-generated source patches** (with sanitized syntax-colored unified diffs via `TerminalText.SanitizeCodeLine`).
     * Expandable `[v] Verification steps` showing exit codes, durations, re-scan result, and rollback status.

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
  * `UserId` (`uuid`, FK → `users.Id`, restrict/set-null or keep with cascade-safe FK; use `OnDelete(DeleteBehavior.Restrict)` since users are disabled, never deleted)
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

## 5. Endpoints

### `AUTH-04` — Personal Access Tokens
* `GET /api/v1/auth/tokens` (`RequireDev`) — lists the signed-in user's PAT metadata (`Id`, `Name`, `TokenPrefix`, `CreatedAtUtc`, `ExpiresAtUtc`, `LastUsedAtUtc`, `RevokedAtUtc`, `Status`). Rejects PAT callers (`403` `pat_cannot_manage_tokens`).
* `POST /api/v1/auth/tokens` (`RequireDev`) — body `{ name, expiresInDays }` (`1..365`, default `90`). Returns `201 Created` with token metadata + one-time `token` string. Returns `409` if user already has `10` active tokens; `403` if called with a PAT.
* `DELETE /api/v1/auth/tokens/{tokenId:guid}` (`RequireDev`) — revokes caller's own PAT (`204`, idempotent). `404` if not owned by caller; `403` if called with a PAT.
* `GET /api/v1/admin/users/{userId:guid}/tokens` (`RequireAdmin`) — lists PAT metadata for a user.
* `DELETE /api/v1/admin/users/{userId:guid}/tokens/{tokenId:guid}` (`RequireAdmin`) — revokes a user's PAT (`204`).

### `AI-14` — Portal AI Fix Gateway & Budgets
* `GET /api/v1/ai-fix/budget` (`RequireAiReviewTriage`, user-bound — rejects `ApiKey` with `403`) — returns `{ configured, hasBudget, model, userMonthlyTokenLimit, userMonthlyTokensUsed, userMonthlyTokensRemaining, userDailyRequestLimit, userDailyRequestsUsed, globalMonthlyTokenLimit, globalMonthlyTokensRemaining, maxPatchFiles, maxPayloadBytes, maxOutputTokens }`.
* `POST /api/v1/ai-fix/propose` (`RequireAiReviewTriage`, user-bound — rejects `ApiKey` with `403`) — body `{ projectSlug?, mode: "UpgradeRepair" | "SecurityFix" | "LocalSecurityScan", upgrades?, diagnostics?, finding?, files[], diffHunks? }`.
  * `200 OK`: `{ model, mode, patches: [{ path, search, replace, rationale }], findings?: [...], usage: { inputTokens, outputTokens, estimatedCostUsd }, remainingUserMonthlyTokens }`.
  * `400 Bad Request`: invalid schema, unsafe path, oversized payload.
  * `403 Forbidden`: `ai_fix_unconfigured`, `ai_fix_no_budget`, `ai_fix_user_required`, or pipeline key rejected.
  * `429 Too Many Requests`: `ai_fix_user_quota_exceeded`, `ai_fix_global_quota_exceeded`, `ai_fix_daily_limit_exceeded`.
  * `502 Bad Gateway` / `504 Gateway Timeout`: `ai_fix_provider_error`, `ai_fix_provider_timeout`, `ai_fix_output_truncated`, `ai_fix_invalid_model_output`.
* `GET /api/v1/projects/{slug}/ai-fix/findings` (`RequireAiReviewTriage`, user-bound) — query `?branch=&pullRequestKey=&findingId=&minSeverity=`. Returns open/confirmed `CodeSecurity` findings for Option C Portal mode (respecting `FlaggedSnippets` retention rules). `404` if project not found.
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
* **SSRF & transport:**
  * Portal AI Fix reuses `ProviderConnection` (DNS check in `ConnectCallback`, link-local/metadata block, no redirects, no proxy).
  * CLI Direct mode forbids non-loopback `http://` endpoints and disables HTTP redirects.
* **Observability:** Structured log fields on Portal AI Fix calls include `UserId`, `Scope`, `Model`, `Outcome`, `InputTokens`, `OutputTokens`, and `DurationMs` only.

## 9. Docs to Update

* `AUTH-04`: `docs/local-auth.md` (Personal Access Tokens section), `plan/ARCHITECTURE.md` (new `UserPat` scheme and `user_personal_tokens` table).
* `AI-14`: `docs/ai-fix.md` (new guide covering Portal budgets, PAT setup, direct mode, and guardrails), `docs/README.md`, `contracts/README.md`, `contracts/YYYY-MM-DD-ai-assisted-fix.md`, `plan/ARCHITECTURE.md`.
* `AI-15`: `docs/cli-guide.md` (`tromba fix --ai` flags, env vars, TUI actions), `docs/ai-fix.md` (CLI & TUI examples), `contracts/YYYY-MM-DD-ai-assisted-fix.md` (CLI side confirmed).

## 10. Acceptance Criteria

### `AUTH-04`
1. A signed-in user can create a PAT, receive the raw `tromba_pat_...` value once, authenticate `GET /api/v1/auth/me` with `Authorization: Bearer tromba_pat_...`, and revoke it (`UserPatAuthTests`).
2. A PAT is immediately rejected (`401`) when revoked, expired, when its owning user is disabled, or when `MustChangePassword` is `true` (`UserPatAuthTests`).
3. A PAT cannot create or revoke PATs (`403` `pat_cannot_manage_tokens`), and creating an 11th active PAT returns `409` (`UserPatAuthTests`).
4. Admin can list metadata and revoke another user's PAT; `AuditLogs` records `UserPat.Created` and `UserPat.Revoked` without the raw token (`UserPatAuthTests`).
5. Frontend `npm run gen:api`, `npm run typecheck`, `npm test`, and `npm run build` pass with zero errors.

### `AI-14`
6. Pipeline `X-Api-Key` and `LicenseAuditor`-only users are rejected (`403`) on `/api/v1/ai-fix/*` (`AiFixEndpointsTests`).
7. A developer with default budget (`0`) or when global `AiFixMonthlyTokenLimit == 0` receives `403` (`ai_fix_no_budget`) without invoking the LLM provider (`AiFixEndpointsTests`).
8. Concurrent `POST /api/v1/ai-fix/propose` requests cannot bypass either the developer's monthly budget or the separate global AI Fix monthly pool; exhaustion returns `429` with the specific quota code and does not touch `ai_usage_logs` or CI `ai-review` quotas (`AiFixQuotaTests`).
9. `POST /api/v1/ai-fix/propose` scrubs secrets before calling the provider, wraps untrusted code in a random per-request delimiter, returns structured patches + token usage, and stores **no** code, diagnostics, prompts, or patches in PostgreSQL (`AiFixEndpointsTests`).
10. `GET /api/v1/projects/{slug}/ai-fix/findings` returns open/confirmed `CodeSecurity` findings filtered by branch/PR/ID while respecting `MetadataOnly` vs. `FlaggedSnippets` retention (`AiFixEndpointsTests`).
11. `GET /api/v1/admin/ai-fix/usage` reports per-developer usage separately from `GET /api/v1/admin/ai-review/usage`; `contracts/README.md` and `contracts/` note are updated (`AiFixEndpointsTests`).

### `AI-15`
12. `tromba fix` without AI flags preserves 100% existing deterministic behavior and tests (`FixTests`).
13. `tromba fix --ai --apply` (without `--verify`) exits `2`; mixing Portal and Direct provider flags without `--ai-provider` exits `2`; passing `TROMBA_API_KEY` instead of a user PAT for Portal AI Fix fails clearly without calling the server (`AiFixCliTests`).
14. `--ai-scope upgrades --verify` performs deterministic manifest bump first, triggers AI repair only on compile/test failure, rejects patches touching manifests/lockfiles/outside-root/secret paths, re-verifies up to `--ai-max-retries`, and rolls back every file on failure (`AiFixUpgradeRepairTests`).
15. `--ai-scope security --verify` supports Option C (`--ai-security-source portal | local-diff | auto`), scrubs secrets in both Portal and Direct OpenAI-compatible modes, blocks non-loopback `http://` in Direct mode, and rolls back on verification or re-scan failure (`AiFixSecurityTests`).
16. `--ai-scope all --verify` runs `upgrades` and `security` in separate rollback boundaries so a failed security patch preserves a verified upgrade (`AiFixCliTests`).
17. TUI `ConfigForm` exposes all run-only AI Fix options with `ConfigKey = null` (never saved to `.tromba/config.yaml`, credentials never displayed in clear text), and `TuiActions` / `TuiPreview` support both dry-run AI preview and confirmed verified AI apply with rollback (`TuiAiFixTests`).

## 11. Out of Scope / Follow-ups

* Automatic PR creation or PR suggestion-block posting from CI pipelines.
* Entra ID device-code CLI login (`B6` remains deferred until Entra browser sign-in lands).
* Per-organization policy allowing Admins to disable Direct provider mode in managed CLI distributions.

## 12. As Built

*Pending implementation (`AUTH-04`, `AI-14`, `AI-15`).*
