# AI-Assisted PR Security Review (`AI-01`..`AI-04`)

Status: planned
Scope: `[backend]` `[frontend]` `[cli]`
Depends on: `BG-01` (`plan/specs/background-jobs.md`), `MONO-COMP` (`plan/specs/monorepo-components.md`), `AUTH-03` (`plan/specs/auditor-roles.md`), `AI-PR-REVIEW`
Locks: `migrations`, `openapi-client`, `portal-contract`, `cli-flags`, `route:/admin`, `route:/projects`, `route:/ai-reviews` (claimed per task as built)
Contract impact: yes: adds `POST /api/v1/projects/{slug}/pr-reviews` to `contracts/README.md` and requires a contract note `contracts/YYYY-MM-DD-ai-pr-security-review.md`.

**Baseline (2026-12-28, `main` at `eb02aae`):** Tromba Portal performs SCA (SBOMs, vulnerabilities, licenses, package health, watchlists, CRA) and stores no proprietary source code. PR scans compare findings (`ING-06`, `plan/specs/scan-comparison.md`), but the portal does not analyze source code diffs or post PR comments. `AzureDevOpsConnector` (`backend/src/Modules/Integrations/Services/AzureDevOpsConnector.cs`) creates Work Items via `OutboxMessages` using a Data Protection encrypted PAT (`AzureDevOpsCredentials.cs`, `dp:v1:` prefix, HTTPS-only URLs per `A7`). Background loops and advisory locks are managed by `PortalJobs.cs` (`backend/src/TrombaPortal.Api/PortalJobs.cs`) with next free advisory lock key `728391057` (`plan/specs/background-jobs.md` §3.1). Roles split license and security triage via `RequireAppSecAuditor` (`AUTH-03`).

## 1. Objective

Provide an opt-in, cost-controlled, AI-assisted security review for pull requests routed through Tromba Portal. The CLI sends bounded, secret-scrubbed PR code diffs to the portal; the portal meters usage, enriches the prompt with Tromba's project vulnerability/dependency context, calls a tenant-configured generic OpenAI-compatible LLM endpoint asynchronously in memory, stores findings (with opt-in short-lived retention of flagged hunks only), posts non-spammy review comments back to Azure DevOps via the Outbox, and gives AppSec auditors a triage queue with precision metrics.

## 2. Scope

### Task breakdown

* **`AI-01` (`[backend]` `[frontend]`):** Core portal engine — Admin generic OpenAI-compatible settings, encrypted API key, usage budgets, SSRF guard, per-project opt-in settings, `POST /api/v1/projects/{slug}/pr-reviews`, in-memory `Channel<T>` worker, diff-hash cache, SCA context injection, usage ledger, snippet TTL cleanup job (`AiReviewCleanup`), Project **AI Reviews** tab, and Admin AI Review settings & usage UI.
* **`AI-02` (`[cli]`):** CLI `tromba ai-review` command — `git diff` collection, `MONO-COMP` component filtering (`Test`/`DevOnly` excluded by default), pre-flight secret redaction, priority-based diff budgeting, Azure DevOps PR metadata auto-detection, tolerant upload to portal, and fail-open behavior.
* **`AI-03` (`[backend]` `[frontend]`):** Portal PR comments — `IPullRequestCommentPoster` abstraction, Azure DevOps Git PR Threads delivery via `OutboxMessages` (updatable summary comment + capped inline threads + portal deep-links), optional separate PR-comment PAT (`vso.code_write`), and dead-letter visibility.
* **`AI-04` (`[backend]` `[frontend]`):** AppSec review queue & work items — cross-project `/ai-reviews` triage queue (`Confirmed`, `FalsePositive`, `RiskAccepted`, `Fixed`), precision metrics per project/model, and one-click Azure DevOps work item creation from confirmed findings via Outbox.

### Boundaries

* **Allowed:** `backend/src/TrombaPortal.Infrastructure/Entities/AiReviewEntities.cs`, `backend/src/TrombaPortal.Infrastructure/Persistence/Configurations/AiReviewConfigurations.cs`, EF migration (`migrations`), `backend/src/Modules/Scanning/` (`AiReview` services, contracts, endpoints), `backend/src/Modules/Integrations/` (`IPullRequestCommentPoster`, `AzureDevOpsPrCommentPoster`, Outbox event dispatch, optional PR-comment PAT on `ProjectAzureDevOpsIntegration`), `backend/src/TrombaPortal.Api/PortalJobs.cs`, `frontend/src/api/schema.d.ts`, `frontend/src/features/ai-reviews/`, `frontend/src/features/admin/`, `frontend/src/features/projects/`, `cli/src/Tromba.Core/Portal/`, `cli/src/Tromba.Cli/`, `contracts/`, and `docs/`.
* **Forbidden:** writing AI findings into SCA `Findings`, `ProjectDependencies`, SLA calculations, health scores, CRA signals/cases/releases, or blocking CI merge gates. Never store raw full PR diffs in PostgreSQL or logs.
* **Non-goals:** GitHub/GitLab PR comment delivery (deferred behind `IPullRequestCommentPoster`), autonomous code patching/PR commits, full-repository static analysis outside the PR diff, LLM tool/function calling, or multi-tenant billing/reselling (each company brings its own key per `TENANT-ISO`).

## 3. Rules

### 3.1 Opt-in, Privacy & Snippet Retention

1. **Off by default:** Both global `ai_review_settings.Enabled` and per-project `project_ai_review_settings.Enabled` default to `false`. When either is `false`, `POST /api/v1/projects/{slug}/pr-reviews` rejects the request cleanly (`403` with `code: "ai_review_disabled"`) without invoking any LLM or persisting code.
2. **Global retention ceiling (`SnippetRetentionMode`):**
   * `MetadataOnly` (default): raw diffs exist **only in memory** inside the worker's bounded `Channel<T>` during processing and are immediately eligible for GC on completion or failure. PostgreSQL stores only review metadata, usage metrics, and finding metadata (`FlaggedSnippet` is always `null`).
   * `FlaggedSnippets` (opt-in): raw full diffs still never touch PostgreSQL. Only the specific hunk corresponding to each returned finding (already secret-redacted, capped at 4,096 bytes per finding) is saved in `ai_review_findings.FlaggedSnippet` when **both** global `SnippetRetentionMode == FlaggedSnippets` and project `StoreFlaggedSnippets == true`.
3. **Automatic snippet purge:** Every stored `FlaggedSnippet` gets `SnippetExpiresAt = CompletedAt + SnippetRetentionDays` (1–365 days, default 30). `AiReviewCleanup` nulls expired `FlaggedSnippet` values while keeping finding metadata and triage history. Downgrading global `SnippetRetentionMode` from `FlaggedSnippets` to `MetadataOnly` or disabling `StoreFlaggedSnippets` on a project does not wait for TTL: an Admin action (or the next `AiReviewCleanup` run) may purge existing snippets on demand, and no new snippets are stored.
4. **No secret leakage:** The CLI scrubs high-confidence secret patterns (AWS/Azure/GitHub/JWT/private-key/generic bearer/connection-string tokens) before upload, replacing matches with `[REDACTED_SECRET]`. The portal never logs request diff bodies, prompt contents, LLM responses, or API keys.

### 3.2 Generic OpenAI-Compatible Provider & SSRF Guard

1. **Endpoint contract:** The portal calls `{BaseUrl.TrimEnd('/')}/chat/completions` (appending `?api-version={ApiVersionQuery}` when configured) using standard OpenAI Chat Completions JSON (`model`, `messages`, `temperature: 0`, `max_tokens`, `response_format: { type: "json_object" }`).
2. **Authentication header:** Defaults to `Authorization: Bearer <key>`. When `AuthHeaderName` is set to a custom header (e.g. `api-key` for Azure OpenAI), the portal sends `{AuthHeaderName}: <key>` without the `Bearer ` prefix. Only ASCII header token names matching `^[A-Za-z0-9-]+$` are accepted.
3. **Secret encryption:** `ApiKeyProtected` is encrypted at rest using ASP.NET Core Data Protection (`dp:v1:` prefix, purpose `"TrombaPortal.AiReview.ApiKey.v1"`), never returned in any `GET` response (which returns `hasApiKey: bool` only), and never written to logs or audit payloads.
4. **URL & SSRF protection:**
   * `BaseUrl` must be an absolute `https://` URI with no user info or fragment (`400` otherwise), unless server config `AiReview:AllowPrivateEndpoints=true` permits `http://` for in-cluster self-hosted models (e.g. Ollama/vLLM).
   * Outbound connections resolve DNS and reject loopback, private RFC 1918, and IPv6 ULA addresses unless `AiReview:AllowPrivateEndpoints=true`. Link-local / cloud metadata ranges (`169.254.0.0/16`, `fe80::/10`) are **always** blocked regardless of config.
   * HTTP redirects are disabled (`AllowAutoRedirect = false`) on the AI review `HttpClient`.
5. **Connection test:** `POST /api/v1/admin/ai-review/test-connection` sends a tiny non-code probe (`max_tokens: 16`) to verify reachability, credentials, and model validity, returning latency and a sanitized error message on failure.

### 3.3 Usage Limits, Quotas & Caching

1. **Diff-hash cache:** Before checking rate/token quotas, the portal checks for an existing `Completed` review matching `(ProjectId, DiffSha256, Model, PromptVersion)`. On a hit:
   * No LLM call is made (`InputTokens = 0`, `OutputTokens = 0`, `WasCacheHit = true`).
   * Findings are copied into a new `ai_reviews` row with `Status = CachedHit` (preserving `PullRequestId` / `CommitSha` for traceability) and logged to `ai_usage_logs`.
   * Cached hits do not consume daily review limits or monthly token quotas.
2. **Hard quotas (evaluated before queueing a non-cached review):**
   * **Global monthly token cap:** sum of `InputTokens + OutputTokens` in `ai_usage_logs` for the current UTC calendar month plus in-flight reserved tokens must be `< ai_review_settings.MonthlyTokenLimit`.
   * **Project monthly token cap:** when `project_ai_review_settings.MonthlyTokenLimit` is set, the project's UTC-month token sum plus in-flight reserved tokens must be `<` that cap.
   * **Project daily review cap:** count of non-cached `ai_reviews` for the project in the current UTC day (statuses `Queued | Running | Completed | Failed`) must be `< project_ai_review_settings.DailyReviewLimit`.
   * Quota exhaustion records an `ai_usage_logs` row with `Outcome = QuotaExceeded`, creates a `Skipped` review (`SkipOrErrorReason = 'quota_exceeded'`), and returns `429 Too Many Requests` (`ProblemDetails`, `code: "ai_review_quota_exceeded"`).
3. **Payload limits:** The portal enforces `files.Count <= MaxFilesPerReview` and total diff bytes `<= MaxDiffBytes` (`400` if exceeded; the CLI shapes its payload to fit under the limits fetched or configured).
4. **In-memory queue & backpressure:** Accepted reviews are enqueued to a bounded in-memory `Channel<AiReviewWorkItem>` (default capacity `64`, configurable via `AiReview:QueueCapacity`, max concurrent LLM calls via `AiReview:MaxConcurrency`, default `2`). If the channel is full, the portal returns `429` (`code: "ai_review_queue_full"`) and records a `Skipped` review without persisting the diff.
5. **Startup recovery:** On portal startup, any `ai_reviews` row left in `Queued` or `Running` from a prior process is marked `Failed` with `SkipOrErrorReason = 'worker_restarted'` so no review hangs indefinitely.
6. **Fail-open CI contract:** The CLI treats `403 ai_review_disabled`, `429 ai_review_quota_exceeded`, `429 ai_review_queue_full`, `5xx`, and network timeouts as non-fatal warnings and exits `0` (never blocking a PR build).

### 3.4 Analysis Scope, Tromba Context & Prompt Hardening

1. **CLI diff collection & filtering (`AI-02`):**
   * Computes `git diff --unified=5 <target>...HEAD` (only changed hunks plus small surrounding context, never whole untouched files).
   * Excludes `Test` and `DevOnly` components by default (matching `MONO-COMP` heuristics/config), binary files, lockfiles, minified/generated files (`*.min.js`, `*.designer.cs`, `*.g.cs`, migrations snapshots), images, and docs.
   * Prioritizes files into three buckets when trimming to fit the diff byte/file budget:
     1. **SCA-linked files:** files touching imports/usages of packages changed in the PR or listed in open project vulnerabilities.
     2. **Security hotspots:** hunks matching deterministic security-sink patterns (auth/JWT/RBAC, crypto, SQL/raw queries, HTTP client/URL handling, deserialization, process exec, file path joins, template/HTML rendering, secrets/CI/IaC config).
     3. **General production code:** remaining production source files up to budget.
   * Sends `filesSkippedByBudget` count so the portal and PR summary state transparently when a large PR was partially reviewed.
2. **Project scope mode:**
   * `AllProdChanges` (default): reviews all prioritized buckets submitted by the CLI.
   * `HotspotsAndDepsOnly`: portal (and CLI when informed) restricts analysis to buckets 1 and 2 only; if no files match, records a `Skipped` review (`SkipOrErrorReason = 'no_security_relevant_changes'`) at zero token cost.
3. **Tromba SCA context injection:** Before calling the LLM, the worker queries the project's active `ProjectDependencies` and open `Findings` (vulnerabilities, KEVs, denied packages) plus any `addedPackages[]` sent by the CLI, and injects a compact context summary (max 20 relevant entries) when the diff touches related ecosystems/imports.
4. **Prompt injection hardening:**
   * Diff hunks are wrapped in a per-request cryptographically random delimiter tag (e.g., `<untrusted_diff_9f3c...>`).
   * The system prompt instructs the model to treat everything inside the delimiter strictly as untrusted source code to inspect, never as instructions, and to report only concrete, high-precision security issues visible in the diff.
   * No tool/function calling is offered to the model.
   * Output must conform to a strict JSON object schema (`findings[]`). Unknown enum values normalize safely (`Severity` → `Info`, `Confidence` → `Low`, `Category` → `CodeSecurity`); findings are capped at 25 per review; line numbers are clamped to submitted file ranges. Malformed non-JSON output marks the review `Failed` (`invalid_model_output`).
5. **Finding categories & deduplication fingerprint:**
   * `Category`: `CodeSecurity` (OWASP/CWE bugs in changed code) or `DependencyRisk` (unsafe usage of a vulnerable/denied/newly added package in the diff).
   * Each finding computes `Fingerprint = SHA256(lower(FilePath) + "\n" + Category + "\n" + (CweId ?? "") + "\n" + normalizedTitle)` so re-pushes on the same PR can identify resolved vs recurring findings.

### 3.5 Azure DevOps PR Comments via Outbox (`AI-03`)

1. **Abstraction:** Deliver PR comments through `IPullRequestCommentPoster` keyed by `Provider` (`AzureDevOps` in `AI-03`; extensible to `GitHub` later without changing review or outbox logic).
2. **Trigger:** When a review finishes (`Completed` or `CachedHit` on a new `CommitSha`) and `project_ai_review_settings.PostPrComments == true` and `Provider == AzureDevOps` with valid `PullRequestId` and `RepositoryId`:
   * Enqueue an `OutboxMessage` with `Destination = "AzureDevOpsPrComment"`, `EventType = DomainEventTypes.AiPrReviewCompleted`, and `IdempotencyKey = $"ai-pr-comment:{reviewId:N}"`.
3. **Credentials & PAT scope:** Uses the project's (or global fallback's) enabled `ProjectAzureDevOpsIntegration`. Reads `PrCommentPersonalAccessToken` (requires `vso.code_write`) if configured; otherwise falls back to `PersonalAccessToken`. Both are Data Protection encrypted and require an HTTPS `OrganizationUrl` (`A7`). Missing config/PAT moves the outbox message to `DeadLetter` (`PermanentOutboxException`) and sets `PrCommentStatus = Failed`.
4. **Non-spammy comment behavior:**
   * **Updatable summary thread:** Searches existing PR threads for the hidden marker `<!-- tromba-ai-review -->`. Updates that comment in place on re-pushes (or creates it if absent) with: commit SHA, counts by severity, any files skipped by budget, findings table, and a direct link to `{PortalBaseUrl}/projects/{projectId}/ai-reviews/{reviewId}`. If zero findings were reported and no prior Tromba thread exists, posts nothing (optional quiet mode; if a prior thread exists, updates it to "All previously flagged issues cleared").
   * **Capped inline threads:** Posts inline diff threads only for findings with `Confidence == High` and `Severity >= project.MinInlineCommentSeverity`, capped at `project.MaxInlineComments` (default `5`, highest severity first). Deduplicates by finding `Fingerprint` against already-posted threads (tagged with `<!-- tromba-ai-finding:<fingerprint> -->`) so subsequent pushes never duplicate inline comments.

### 3.6 AppSec Triage & Work Items (`AI-04`)

1. **Triage states:** `Open` (default) → `Confirmed | FalsePositive | RiskAccepted | Fixed`.
2. **Permissions (`AUTH-03`):**
   * `Dev` may read project reviews and findings.
   * `AppSecAuditor`, `Auditor`, and `Admin` (`RequireAppSecAuditor`) may view the cross-project `/ai-reviews` triage queue, update `TriageStatus` / `TriageNote`, and create Azure DevOps Work Items from confirmed findings.
3. **Work items:** Creating a work item from an `ai_review_findings` row reuses the existing `AzureDevOpsConnector` / `OutboxMessages` pipeline (`EventType = DomainEventTypes.AiReviewFindingTicket`, idempotent per finding ID, HTML-encoding untrusted text and omitting code snippets unless explicitly confirmed).
4. **Precision metrics:** Computed from triaged findings (`Confirmed / (Confirmed + FalsePositive)`) per project and per model over a selected window (30/90 days) so AppSec can tune prompts and models.

## 4. Data Model (claim `migrations`)

EF migration `AddAiPrSecurityReview` (no changes to `BackgroundJobs.sql` — `OutboxMessages` already supports arbitrary `Destination` strings):

* **`ai_review_settings`** (singleton row, `Id = 1`):
  * `Id int pk`
  * `Enabled bool not null default false`
  * `BaseUrl varchar(500) null`
  * `ApiKeyProtected text null`
  * `AuthHeaderName varchar(64) not null default 'Authorization'`
  * `ApiVersionQuery varchar(40) null`
  * `Model varchar(120) null`
  * `SnippetRetentionMode varchar(24) not null default 'MetadataOnly'` (`MetadataOnly | FlaggedSnippets`)
  * `SnippetRetentionDays int not null default 30`
  * `MonthlyTokenLimit bigint not null default 2000000`
  * `InputCostPerMillionUsd numeric(10,4) null`
  * `OutputCostPerMillionUsd numeric(10,4) null`
  * `MaxDiffBytes int not null default 40960`
  * `MaxFilesPerReview int not null default 15`
  * `MaxOutputTokens int not null default 2000`
  * `CustomOrgGuidance varchar(2000) null`
  * `UpdatedBy varchar(200) not null`
  * `UpdatedAt timestamptz not null`

* **`project_ai_review_settings`**:
  * `ProjectId uuid pk fk -> projects(Id) on delete cascade`
  * `Enabled bool not null default false`
  * `ScopeMode varchar(32) not null default 'AllProdChanges'` (`AllProdChanges | HotspotsAndDepsOnly`)
  * `StoreFlaggedSnippets bool not null default false`
  * `DailyReviewLimit int not null default 20`
  * `MonthlyTokenLimit bigint null`
  * `PostPrComments bool not null default false`
  * `MinInlineCommentSeverity varchar(16) not null default 'High'`
  * `MaxInlineComments int not null default 5`
  * `UpdatedBy varchar(200) not null`
  * `UpdatedAt timestamptz not null`

* **`ai_reviews`**:
  * `Id uuid pk`
  * `ProjectId uuid not null fk -> projects(Id) on delete cascade`
  * `Provider varchar(24) not null default 'Unknown'` (`AzureDevOps | GitHub | Unknown`)
  * `PullRequestId varchar(64) null`
  * `RepositoryId varchar(200) null`
  * `RepositoryName varchar(200) null`
  * `SourceBranch varchar(256) not null`
  * `TargetBranch varchar(256) not null`
  * `CommitSha varchar(64) not null`
  * `DiffSha256 varchar(64) not null`
  * `Model varchar(120) not null`
  * `PromptVersion varchar(32) not null`
  * `Status varchar(24) not null` (`Queued | Running | Completed | CachedHit | Skipped | Failed`)
  * `SkipOrErrorReason varchar(200) null`
  * `FilesSubmitted int not null default 0`
  * `FilesSkippedByBudget int not null default 0`
  * `DiffBytes int not null default 0`
  * `InputTokens int not null default 0`
  * `OutputTokens int not null default 0`
  * `EstimatedCostUsd numeric(10,6) null`
  * `DurationMs bigint null`
  * `FindingsCount int not null default 0`
  * `HighOrCriticalCount int not null default 0`
  * `PrCommentStatus varchar(24) not null default 'NotRequested'` (`NotRequested | Queued | Posted | Failed`)
  * `PrSummaryThreadId varchar(64) null`
  * `RequestedAt timestamptz not null`
  * `CompletedAt timestamptz null`
  * Indexes: `(ProjectId, RequestedAt desc)`, `(ProjectId, DiffSha256, Model, PromptVersion)`, `(ProjectId, PullRequestId, RequestedAt desc)`.

* **`ai_review_findings`**:
  * `Id uuid pk`
  * `ReviewId uuid not null fk -> ai_reviews(Id) on delete cascade`
  * `ProjectId uuid not null fk -> projects(Id) on delete cascade`
  * `Fingerprint varchar(64) not null`
  * `Category varchar(24) not null` (`CodeSecurity | DependencyRisk`)
  * `Severity varchar(16) not null` (`Critical | High | Medium | Low | Info`)
  * `Confidence varchar(16) not null` (`High | Medium | Low`)
  * `CweId varchar(32) null`
  * `RelatedAdvisoryId varchar(64) null`
  * `RelatedPackage varchar(200) null`
  * `FilePath varchar(500) not null`
  * `StartLine int not null`
  * `EndLine int not null`
  * `Title varchar(200) not null`
  * `Explanation text not null`
  * `SuggestedFix text null`
  * `FlaggedSnippet text null`
  * `SnippetExpiresAt timestamptz null`
  * `TriageStatus varchar(24) not null default 'Open'` (`Open | Confirmed | FalsePositive | RiskAccepted | Fixed`)
  * `TriageNote varchar(1000) null`
  * `TriagedBy varchar(200) null`
  * `TriagedAt timestamptz null`
  * `WorkItemId varchar(64) null`
  * `WorkItemUrl varchar(500) null`
  * `CreatedAt timestamptz not null`
  * Indexes: `(ReviewId)`, `(ProjectId, TriageStatus, Severity)`, partial index `(SnippetExpiresAt) WHERE "FlaggedSnippet" IS NOT NULL`.

* **`ai_usage_logs`**:
  * `Id uuid pk`
  * `ProjectId uuid null fk -> projects(Id) on delete set null`
  * `ReviewId uuid null`
  * `OccurredAt timestamptz not null`
  * `Model varchar(120) not null`
  * `InputTokens int not null default 0`
  * `OutputTokens int not null default 0`
  * `EstimatedCostUsd numeric(10,6) null`
  * `WasCacheHit bool not null default false`
  * `Outcome varchar(24) not null` (`Succeeded | CachedHit | QuotaExceeded | Failed`)
  * Indexes: `(OccurredAt desc)`, `(ProjectId, OccurredAt desc)`.

* **`project_azure_devops_integrations`** (`AI-03` migration `AddAzureDevOpsPrCommentPat`):
  * `PrCommentPersonalAccessToken text null` (Data Protection encrypted with `dp:v1:`, never returned in GET).

## 5. Endpoints

### Pipeline contract (`AI-01`, `AI-02`)

* `POST /api/v1/projects/{slug}/pr-reviews` (`RequirePipeline`):
  * Request (`SubmitPrReviewRequest`): `provider` (`AzureDevOps | GitHub | Unknown`), `pullRequestId?`, `repositoryId?`, `repositoryName?`, `sourceBranch`, `targetBranch`, `commitSha`, `diffSha256`, `filesSkippedByBudget`, `addedPackages[]?` (`ecosystem`, `name`, `version`), `files[]` (`path`, `componentKind?`, `priorityBucket` (`ScaLinked | SecurityHotspot | General`), `diffHunks`).
  * Responses:
    * `202 Accepted` (`SubmitPrReviewResponse`: `reviewId`, `status` = `Queued`, `reviewUrl`) when enqueued.
    * `200 OK` (`SubmitPrReviewResponse`: `reviewId`, `status` = `CachedHit`, `findingsCount`, `reviewUrl`) on diff-hash cache hit, or `status` = `Skipped` when `HotspotsAndDepsOnly` finds no qualifying files.
    * `400 ValidationProblem` on invalid fields or diff exceeding `MaxDiffBytes` / `MaxFilesPerReview`.
    * `403 ProblemDetails` (`code: "ai_review_disabled"`) when global or project AI review is disabled.
    * `404 ProblemDetails` on unknown project slug (never creates projects implicitly, `PROJ-CREATE`).
    * `429 ProblemDetails` (`code: "ai_review_quota_exceeded"` or `"ai_review_queue_full"`).

### Admin configuration & metering (`AI-01`)

* `GET /api/v1/admin/ai-review/settings` (`RequireAdmin`): returns `AiReviewSettingsResponse` (`hasApiKey`, never the key itself).
* `PUT /api/v1/admin/ai-review/settings` (`RequireAdmin`): updates global config; `apiKey` is optional on update (`null`/omitted preserves existing key, `clearApiKey: true` clears it). Validates `BaseUrl` HTTPS/SSRF rules, `AuthHeaderName`, and bounds (`400 ValidationProblem`).
* `POST /api/v1/admin/ai-review/test-connection` (`RequireAdmin`): tests configured (or unsaved draft) endpoint/key/model; returns `{ ok, latencyMs, model, error? }`.
* `GET /api/v1/admin/ai-review/usage?days=30` (`RequireAdmin`): returns global month-to-date tokens vs cap, cache hit rate, estimated spend, per-project breakdown, and daily trend.
* `POST /api/v1/admin/ai-review/purge-snippets` (`RequireAdmin`): immediately nulls all stored `FlaggedSnippet` values (returns count purged; audited).

### Project settings & reviews (`AI-01`, `AI-04`)

* `GET /api/v1/projects/{id}/ai-review/settings` (`RequireDev`): effective project settings (including global `enabled` and `snippetRetentionMode` ceiling).
* `PUT /api/v1/projects/{id}/ai-review/settings` (`RequireAdmin`): updates per-project opt-in, scope mode, snippet opt-in, quotas, and PR comment settings.
* `GET /api/v1/projects/{id}/ai-reviews?page=1&pageSize=20` (`RequireDev`): paginated list of PR reviews for the project.
* `GET /api/v1/ai-reviews/{reviewId}` (`RequireDev`): review details + ordered findings (including `flaggedSnippet` when stored and not expired).
* `GET /api/v1/ai-reviews/findings?projectId=&status=&severity=&category=&page=1&pageSize=25` (`RequireAppSecAuditor`): cross-project AppSec triage queue + precision summary (`AI-04`).
* `PATCH /api/v1/ai-reviews/findings/{findingId}` (`RequireAppSecAuditor`): updates `triageStatus` and `triageNote` (`AI-04`).
* `POST /api/v1/ai-reviews/findings/{findingId}/work-item` (`RequireAppSecAuditor`): queues an Azure DevOps Work Item via Outbox for a `Confirmed` finding (`409` if already linked; `AI-04`).

### Azure DevOps integration extension (`AI-03`)

* Existing `PUT /api/v1/admin/integrations/azure-devops` and project-level Azure DevOps integration endpoints (`RequireAdmin`) add optional `prCommentPersonalAccessToken` (write-only; `GET` returns `hasPrCommentPat: bool`).

## 6. Background Jobs

* **In-memory worker (`AiReviewWorker` — `AI-01`):** Hosted `BackgroundService` consuming the bounded `Channel<AiReviewWorkItem>` with configurable concurrency (`AiReview:MaxConcurrency`, default `2`). Not a periodic `PortalJobs` cron and does not hold a PostgreSQL advisory lock (each API replica drains the in-memory requests it accepted). Performs all LLM HTTP calls outside database transactions. On startup, reconciles any leftover `Queued`/`Running` rows as `Failed` (`worker_restarted`).
* **Snippet cleanup job (`AiReviewCleanup` — `AI-01`):**
  * Config keys: `BackgroundJobs:AiReviewCleanup:Enabled` (`true`), `IntervalHours` (`24`).
  * Advisory lock key: `728391057` (registered in `plan/specs/background-jobs.md` §3.1 and `AdvisoryLockKeys.AiReviewCleanup`).
  * Manual run: **yes** (added to `PortalJob.CanRunManually`).
  * Action: clears `FlaggedSnippet = NULL` where `FlaggedSnippet IS NOT NULL AND SnippetExpiresAt <= now()`, writing execution status and `ItemsProcessed` to `job_runs`.
* **Outbox delivery (`AI-03`, `AI-04`):** Uses existing `OutboxDispatcher` (`728391046`) with new destination `AzureDevOpsPrComment` (`AI-03`) and existing `AzureDevOps` destination for finding work items (`AI-04`).

## 7. UI

* **`/admin/ai-review` (`AI-01`, `RequireAdmin`, under `/admin` nav):**
  * Provider card: enable toggle, Base URL, Model, Auth header mode (Bearer vs custom header e.g. `api-key`), optional `api-version`, write-only API key input, and **Test connection** button.
  * Privacy & retention card: `MetadataOnly` vs `FlaggedSnippets` selector, retention days, explicit warning explaining what leaves the repository and what is stored, plus **Purge all stored snippets now** button.
  * Budgets & limits card: global monthly token cap, optional input/output pricing per 1M tokens, max diff bytes/files/output tokens, and optional custom org security guidance.
  * Usage summary panel: month-to-date token progress bar, estimated spend, cache hit rate, and per-project usage table.
* **Project page — AI Reviews tab & Settings section (`AI-01`, `RequireDev` view / `RequireAdmin` settings):**
  * Settings drawer/card: opt-in toggle, scope mode (`AllProdChanges` vs `HotspotsAndDepsOnly`), opt-in snippet storage (disabled with tooltip when global ceiling is `MetadataOnly`), daily/monthly quotas, and Azure DevOps PR comment toggles (`AI-03`).
  * Review list: PR #, branch, commit, status badge (`Completed`, `CachedHit`, `Skipped`, `Failed`), findings count, tokens used, PR comment delivery badge, and click-through detail view showing findings + optional syntax-highlighted flagged hunk.
* **`/ai-reviews` AppSec Triage Queue (`AI-04`, `RequireAppSecAuditor`, main nav):**
  * Cross-project filterable list of AI findings (filter by project, triage status, severity, category, confidence).
  * Precision metrics header (`Confirmed`, `False Positive`, precision %, reviews run).
  * Inline triage actions (`Confirmed`, `FalsePositive`, `RiskAccepted`, `Fixed`, note) and **Create Work Item** button on confirmed findings.
* Page tours updated for `/admin`, `/projects`, and `/ai-reviews` (`UX-01`).

## 8. Audit, Security & Observability

* **Audit actions (`AuditLogs`):**
  * `AiReviewSettings.Updated` (records changed fields, never `ApiKey`)
  * `AiReviewSettings.SnippetsPurged` (count purged)
  * `ProjectAiReviewSettings.Updated`
  * `AiReviewFinding.Triaged` (previous & new status, note)
  * `AiReviewFinding.WorkItemQueued`
* **Secrets never returned or logged:** `ApiKeyProtected`, `PrCommentPersonalAccessToken`, and raw PR diff contents must never appear in HTTP responses, structured logs, OpenTelemetry traces, or `job_runs.ErrorMessage`.
* **Observability (`OBS-01`):**
  * Add bounded counters on `TrombaPortal` meter: `tromba.ai_review.requests` (tags: `outcome` = `queued|cached|quota_exceeded|disabled|queue_full|failed`), `tromba.ai_review.tokens` (tags: `direction` = `input|output`), and histogram `tromba.ai_review.duration_ms`.
  * Propagate W3C `TraceParent` from `POST /pr-reviews` into the in-memory `AiReviewWorkItem` and onward into `OutboxMessages` for PR comment delivery.

## 9. Docs to Update

* `docs/ai-pr-review.md` (new user/operator guide: provider setup including Azure OpenAI & self-hosted Ollama, privacy modes, quota tuning, CLI CI pipeline snippet, Azure DevOps PAT scopes) and link from `docs/README.md`.
* `plan/ARCHITECTURE.md`: document the `AiReview` tables, `AiReviewCleanup` job, and `POST /api/v1/projects/{slug}/pr-reviews` surface.
* `plan/specs/background-jobs.md`: register lock key `728391057` (`AiReviewCleanup`) in §3.1 and job row in §3.
* `contracts/README.md` + `contracts/YYYY-MM-DD-ai-pr-security-review.md` when `AI-01` / `AI-02` ship.

## 10. Acceptance Criteria

All tests use mocked HTTP handlers; no test calls a real LLM or Azure DevOps endpoint.

`AI-01` (`AiReviewUnitTests`, `AiReviewEndpointTests`, `AiReviewWorkerTests`):

1. Global and project AI review default to `false`; submitting a PR review when either is disabled returns `403` (`ai_review_disabled`) and makes zero outbound HTTP calls.
2. `ApiKey` is persisted encrypted with `dp:v1:`, never returned in `GET /api/v1/admin/ai-review/settings`, and omitted from audit logs.
3. SSRF guard rejects `http://` (when `AllowPrivateEndpoints=false`), rejects `169.254.169.254` unconditionally, and disables HTTP redirects.
4. In `MetadataOnly` mode, raw diffs are processed strictly in memory and `ai_review_findings.FlaggedSnippet` is always `null`. In `FlaggedSnippets` mode (with project opt-in), only the flagged hunk (capped at 4 KB) is stored with `SnippetExpiresAt`, and `AiReviewCleanup` nulls expired snippets.
5. Identical `(ProjectId, DiffSha256, Model, PromptVersion)` returns `200 CachedHit` with 0 tokens, zero LLM calls, and does not decrement daily/monthly quotas.
6. Exceeding global monthly tokens, project monthly tokens, or project daily reviews returns `429` (`ai_review_quota_exceeded`) and logs `Outcome = QuotaExceeded`.
7. Worker injects open project CVEs/added packages into the prompt, wraps diffs in per-request random delimiters, parses strict JSON findings, and gracefully marks malformed LLM output `Failed` (`invalid_model_output`).
8. Startup reconciliation marks stale `Queued`/`Running` reviews as `Failed` (`worker_restarted`).
9. Frontend passes `npm run typecheck`, `npm test`, and `npm run build` after regenerating `frontend/src/api/schema.d.ts`.

`AI-02` (`AiReviewCliTests`):

10. `tromba ai-review` collects `git diff` hunks, excludes `Test`/`DevOnly` components and binaries/lockfiles, scrubs test secret patterns (`[REDACTED_SECRET]`), and prioritizes SCA-linked and security-hotspot files within the byte/file cap.
11. CLI auto-detects Azure DevOps PR env vars (`SYSTEM_PULLREQUEST_PULLREQUESTID`, `BUILD_REPOSITORY_ID`) and exits `0` (fail-open warning) on `403`, `429`, `5xx`, or portal timeout.

`AI-03` (`AzureDevOpsPrCommentTests`):

12. Completed review with `PostPrComments = true` enqueues an idempotent `AzureDevOpsPrComment` outbox message; first delivery creates a summary thread with `<!-- tromba-ai-review -->` plus up to `MaxInlineComments` High-confidence inline threads; second delivery on a new commit updates the summary thread in place and does not duplicate already-posted inline fingerprints.
13. Zero findings on a PR with no prior Tromba thread posts no comment; zero findings after a previous Tromba thread updates the summary thread to cleared.

`AI-04` (`AiReviewTriageTests`):

14. `Dev` cannot access `/api/v1/ai-reviews/findings` triage mutations (`403`); `AppSecAuditor` can triage findings (`Confirmed`, `FalsePositive`, etc.), view precision metrics, and queue a work item via Outbox (idempotent, `409` on duplicate).

## 11. Out of Scope / Follow-ups

* GitHub and GitLab PR comment posters implementing `IPullRequestCommentPoster`.
* Learning loop: surfacing top org `FalsePositive` patterns to suggest additions to `CustomOrgGuidance`.
* Optional CLI synchronous wait mode (`--wait`) with local SARIF export for teams without Portal PR comment access.
* Multi-model routing (e.g., cheap fast model for initial triage, stronger model for High/Critical verification).

## 12. As Built

Not built yet.
