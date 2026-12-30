# AI-Assisted PR Security Review (`AI-01`..`AI-13`)

Status: built
Scope: `[backend]` `[frontend]` `[cli]` `[docs]`
Depends on: `BG-01` (`plan/specs/background-jobs.md`), `MONO-COMP` (`plan/specs/monorepo-components.md`), `AUTH-03` (`plan/specs/auditor-roles.md`), `AI-PR-REVIEW`, `AI-PR-CONTENT`, `AI-DEV-TRIAGE`, `AI-PROJECT-GUIDANCE`, `CLI-REL-HERE`
Locks: `migrations`, `openapi-client`, `portal-contract`, `cli-flags`, `route:/admin`, `route:/projects`, `route:/ai-reviews` (claimed per task as built)
Contract impact: yes: adds `POST /api/v1/projects/{slug}/pr-reviews` and `GET /api/v1/projects/{slug}/pr-reviews/config` to `contracts/README.md` with [the initial contract](../../contracts/2026-12-28-ai-pr-security-review.md), [coverage extensions](../../contracts/2026-12-29-ai-review-coverage.md) and [intelligent code context](../../contracts/2026-12-29-ai-review-code-context.md).

**Baseline (2026-12-28, `main` at `eb02aae`):** Tromba Portal performs SCA (SBOMs, vulnerabilities, licenses, package health, watchlists, CRA) and stores no proprietary source code. PR scans compare findings (`ING-06`, `plan/specs/scan-comparison.md`), but the portal does not analyze source code diffs or post PR comments. The CLI does post them: `tromba ado pr-comment` (`cli/src/Tromba.Core/Ci/AzureDevOps.cs`) creates or updates one PR thread per key, finds it by a hidden marker and edits only comments of its own identity. `AzureDevOpsConnector` (`backend/src/Modules/Integrations/Services/AzureDevOpsConnector.cs`) creates Work Items via `OutboxMessages` using a Data Protection encrypted PAT (`AzureDevOpsCredentials.cs`, `dp:v1:` prefix, HTTPS-only URLs per `A7`). `outbox_messages.Destination` and `IdempotencyKey` are generated columns in `BackgroundJobs.sql`: a producer sets only `EventType` and `DeduplicationKey`, and an unknown event type becomes `Unsupported` and is dead-lettered. Background loops and advisory locks are managed by `PortalJobs.cs` (`backend/src/TrombaPortal.Api/PortalJobs.cs`) with next free advisory lock key `728391057` (`plan/specs/background-jobs.md` §3.1). Roles split license and security triage via `RequireAppSecAuditor` (`AUTH-03`).

## 1. Objective

Provide an opt-in, cost-controlled, AI-assisted security review for pull requests routed through Tromba Portal. The CLI sends bounded, secret-scrubbed PR code diffs to the portal; the portal meters usage, enriches the prompt with Tromba's project vulnerability/dependency context, calls a tenant-configured generic OpenAI-compatible LLM endpoint asynchronously in memory, stores findings (with opt-in short-lived retention of flagged hunks and explanations), posts non-spammy review comments back to Azure DevOps via the Outbox, and gives developers and AppSec reviewers a triage queue with precision metrics.

## 2. Scope

### Task breakdown

* **`AI-01` (`[backend]` `[frontend]`, the latter only to regenerate `schema.d.ts`):** Core portal engine and contract — Admin generic OpenAI-compatible settings, encrypted API key, usage budgets, SSRF guard, per-project opt-in settings, `POST /api/v1/projects/{slug}/pr-reviews` and its `config` endpoint, in-memory `Channel<T>` worker, result cache, finding identity across pushes, SCA context injection, usage ledger, and content cleanup job (`AiReviewCleanup`).
* **`AI-02` (`[cli]`):** CLI `tromba ai-review` command — `git diff` collection, `MONO-COMP` component filtering (`Test`/`DevOnly` excluded by default), pre-flight secret redaction, priority-based diff budgeting, Azure DevOps PR metadata auto-detection, tolerant upload to portal, and fail-open behavior. Needs the `AI-01` contract, and `CLI-11` to reach users.
* **`AI-03` (`[backend]` `[frontend]`):** Portal PR comments — `IPullRequestCommentPoster` abstraction, Azure DevOps Git PR Threads delivery via `OutboxMessages` (updatable summary comment + capped inline threads + portal deep-links), repository binding, optional separate PR-comment PAT (`vso.code_write`), and dead-letter visibility. Needs `AI-01`, and the project settings card of `AI-05`.
* **`AI-04` (`[backend]` `[frontend]`):** AppSec review queue & work items — cross-project `/ai-reviews` triage queue (`Confirmed`, `FalsePositive`, `RiskAccepted`, `Fixed`), precision metrics per project/model, and one-click Azure DevOps work item creation from confirmed findings via Outbox. Needs `AI-01`, and the review detail view of `AI-05`.
* **`AI-05` (`[backend]` `[frontend]`):** Portal UI — Admin AI Review settings page, usage endpoint and panel, project **AI Reviews** tab and project settings. Needs `AI-01`.

* **`AI-06` (`[backend]` `[frontend]` `[docs]`):** Developer access to AI triage and retained content across the company. Extends AI-04 and AI-05. Includes the API authorization policies, navigation, shared UI permissions, generated API client, tests and guides. Locks `route:/ai-reviews`, `route:/projects` and `openapi-client`. No pipeline contract changes.

**Build order:** `AI-01`, then `AI-02` and `AI-05`, then `AI-03` and `AI-04` one after the other (both change `BackgroundJobs.sql`).

### Project context and review quality roadmap

* **AI-07** (`[backend]` `[frontend]` `[docs]`) adds project guidance after AI-06. Claim migrations, openapi-client and route:/projects. No pipeline contract change.
* **AI-08** (`[backend]` `[frontend]` `[docs]`) adds reusable security review profiles and component overrides after AI-07. Select profiles explicitly, resolve matching components deterministically and show the effective guidance. Preserve approval and cache rules. Test mixed-component PRs and unmatched paths.
* **AI-09** (`[backend]` `[frontend]` `[cli]` `[docs]`) reports review coverage. Show eligible, excluded, submitted and reviewed files, budget omissions, omitted context and applied guidance versions. Distinguish partial coverage from a clean result. Test a mixed PR, a skipped review and old clients with unknown counts.
* **AI-10** (`[backend]` `[frontend]` `[docs]`) separates validation from remediation. Preserve confirmed outcomes after a fix, deduplicate pushes and identify recurring false-positive patterns for human review. Suggestions require AI-07 approval and never silently suppress findings. Test fixed, reopened and reclassified findings and unknown historic outcomes.
* **AI-11** (`[cli]` `[backend]` `[frontend]` `[docs]`) adds opt-in bounded enclosing methods, class declarations and relevant security helpers. Restrict paths, scrub secrets, treat context as untrusted evidence, include it in cost and cache inputs and report omissions via AI-09. Test exclusions, oversized contexts and findings restricted to changed lines.
* **AI-12** (`[backend]` `[frontend]` `[docs]`) compares models against a versioned, labeled, approved evaluation set using equivalent inputs. Report precision, recall, latency, failures and token cost separately from live traffic. Verify reproducible scoring with known expected results and no automatic use of retained code.

AI-09 and AI-11 require the portal-contract lock and a compatibility note before changing the pipeline contract. Split portal and CLI work or hold the shared lock for both.

### Boundaries

* **Allowed:** `backend/src/TrombaPortal.Infrastructure/Entities/AiReviewEntities.cs`, `backend/src/TrombaPortal.Infrastructure/Persistence/Configurations/AiReviewConfigurations.cs`, EF migration (`migrations`), `backend/src/Modules/Scanning/` (`AiReview` services, contracts, endpoints), `backend/src/Modules/Integrations/` (`IPullRequestCommentPoster`, `AzureDevOpsPrCommentPoster`, Outbox event dispatch, `Persistence/BackgroundJobs.sql`, optional PR-comment PAT on `ProjectAzureDevOpsIntegration`), `backend/src/TrombaPortal.Api/PortalJobs.cs`, `frontend/src/api/schema.d.ts`, `frontend/src/features/ai-reviews/`, `frontend/src/features/admin/`, `frontend/src/features/projects/`, `cli/src/Tromba.Core/Portal/`, `cli/src/Tromba.Cli/`, `contracts/`, and `docs/`.
* **Forbidden:** writing AI findings into SCA `Findings`, `ProjectDependencies`, SLA calculations, health scores, CRA signals/cases/releases, or blocking CI merge gates. Never store raw full PR diffs in PostgreSQL or logs.
* **Non-goals:** GitHub/GitLab PR comment delivery (deferred behind `IPullRequestCommentPoster`), autonomous code patching/PR commits, full-repository static analysis outside the PR diff, LLM tool/function calling, or multi-tenant billing/reselling (each company brings its own key per `TENANT-ISO`).

## 3. Rules

### 3.1 Opt-in, Privacy & Snippet Retention

1. **Off by default:** Both global `ai_review_settings.Enabled` and per-project `project_ai_review_settings.Enabled` default to `false`. When either is `false`, `POST /api/v1/projects/{slug}/pr-reviews` rejects the request cleanly (`403` with `code: "ai_review_disabled"`) without invoking any LLM or persisting code.
2. **Global retention ceiling (`SnippetRetentionMode`):**
   * `MetadataOnly` (default): raw diffs exist **only in memory** inside the worker's bounded `Channel<T>` during processing and are immediately eligible for GC on completion or failure. PostgreSQL stores only review metadata, usage metrics and, per finding: title, category, severity, confidence, CWE, related advisory/package, file path and lines. `Explanation`, `SuggestedFix` and `FlaggedSnippet` are always `null`, because free model text can quote source code.
   * `FlaggedSnippets` (opt-in): raw full diffs still never touch PostgreSQL. When **both** global `SnippetRetentionMode == FlaggedSnippets` and project `StoreFlaggedSnippets == true`, each finding also stores its *content*: `Explanation`, `SuggestedFix` and the flagged hunk (`FlaggedSnippet`, capped at 4,096 bytes).
3. **Titles carry no code:** the prompt forbids quoting code in `title`. The portal also replaces a title with a generic one (the CWE ID, or the category without one) when it contains 20 or more consecutive characters of the submitted diff, whitespace ignored. This holds in every mode.
4. **Automatic content purge:** Stored content gets `ContentExpiresAt = CompletedAt + SnippetRetentionDays` (1–365 days, default 30). `AiReviewCleanup` nulls expired `Explanation`, `SuggestedFix` and `FlaggedSnippet` values while keeping finding metadata and triage history. After global `SnippetRetentionMode` goes back to `MetadataOnly`, or `StoreFlaggedSnippets` is switched off on a project, no new content is stored and the next `AiReviewCleanup` run purges the affected content without waiting for the TTL. An Admin can purge at once.
5. **Who reads content:** `Explanation`, `SuggestedFix` and `FlaggedSnippet` are available across all projects to `Dev`, `AppSecAuditor`, `Auditor` and `Admin` while global and project retention allow it and the content has not expired. A `LicenseAuditor` without one of those roles gets only metadata and `hasContent` in project reviews.
6. **No secret leakage:** The CLI scrubs high-confidence secret patterns (AWS/Azure/GitHub/JWT/private-key/generic bearer/connection-string tokens) before upload, replacing matches with `[REDACTED_SECRET]`. The portal applies its own copy of the patterns to the received diff before prompting and to model text before storing or posting it, since it cannot trust the client. The portal never logs request diff bodies, prompt contents, LLM responses, or API keys.

### 3.2 Generic OpenAI-Compatible Provider & SSRF Guard

1. **Endpoint contract:** The portal calls `{BaseUrl.TrimEnd('/')}/chat/completions` (appending `?api-version={ApiVersionQuery}` when configured) using standard OpenAI Chat Completions JSON (`model`, `messages`, an output token limit, `response_format: { type: "json_object" }`). Providers differ, so the name of the limit is a setting (`OutputTokenParameter`: `max_tokens` by default, or `max_completion_tokens`), and `temperature` is sent only when `Temperature` is set (default `0`, `null` omits it).
2. **Authentication header:** Defaults to `Authorization: Bearer <key>`. When `AuthHeaderName` is set to a custom header (e.g. `api-key` for Azure OpenAI), the portal sends `{AuthHeaderName}: <key>` without the `Bearer ` prefix. Only ASCII header token names matching `^[A-Za-z0-9-]+$` are accepted.
3. **Secret encryption:** `ApiKeyProtected` is encrypted at rest using ASP.NET Core Data Protection (`dp:v1:` prefix, purpose `"TrombaPortal.AiReview.ApiKey.v1"` plus the normalized `BaseUrl` as sub-purpose, as `AzureDevOpsCredentials` does with the organization URL), never returned in any `GET` response (which returns `hasApiKey: bool` only), and never written to logs or audit payloads. The stored key goes only to the `BaseUrl` it was saved for: changing `BaseUrl` without a new `apiKey` (or `clearApiKey: true`) is a `400`.
4. **URL & SSRF protection:**
   * `BaseUrl` must be an absolute `https://` URI with no user info or fragment (`400` otherwise), unless server config `AiReview:AllowPrivateEndpoints=true` permits `http://` for in-cluster self-hosted models (e.g. Ollama/vLLM). Even then `http://` works only when every resolved address is loopback or private, never to a public host.
   * Outbound connections resolve DNS and reject loopback, private RFC 1918, shared (`100.64.0.0/10`), and IPv6 ULA addresses unless `AiReview:AllowPrivateEndpoints=true`. Link-local / cloud metadata ranges (`169.254.0.0/16`, `fe80::/10`), unspecified and multicast addresses are **always** blocked regardless of config. IPv4-mapped IPv6 addresses are checked as IPv4.
   * The check runs in the `ConnectCallback` of the `HttpClient` handler, and the socket connects to the address that was checked, so a second DNS answer cannot bypass it. The client uses no proxy.
   * HTTP redirects are disabled (`AllowAutoRedirect = false`) on the AI review `HttpClient`.
5. **Connection test:** `POST /api/v1/admin/ai-review/test-connection` sends a tiny non-code probe (output limit `16`, where `finish_reason: "length"` counts as success) to verify reachability, credentials, and model validity, returning latency and a sanitized error message on failure. The stored key is used only when the tested `BaseUrl` equals the saved one; otherwise the request must carry an `apiKey` (`400`). The error never echoes the response body. Its tokens are logged to `ai_usage_logs` without a project.
6. **Timeout and retry:** each attempt times out after `AiReview:RequestTimeoutSeconds` (default `120`). A `429`, a `5xx` or a connection failure is retried once, after `Retry-After` when given (at most 30 seconds). A timeout is not retried. After that the review is `Failed` with `provider_timeout`, `provider_rate_limited`, `provider_rejected` (other `4xx`) or `provider_error`.
7. **Truncated output:** `finish_reason: "length"` marks the review `Failed` (`output_truncated`), never a partial result. Tokens of failed calls count towards the quotas when the provider reports them.

### 3.3 Usage Limits, Quotas & Caching

1. **Result cache:** The portal computes `DiffSha256` itself over the received files (sorted by path, after its own redaction); the client sends no hash. `CacheKey` is the SHA-256 of `DiffSha256`, `BaseUrl`, `Model`, `Temperature`, `MaxOutputTokens`, `PromptVersion`, `CustomOrgGuidance`, the approved project guidance and version (§3.7), the project's `ScopeMode` and the injected SCA context, so a new CVE or changed guidance leads to a new review. Before checking rate/token quotas, the portal looks for a `Completed` review with the same `(ProjectId, CacheKey)`. On a hit:
   * No LLM call is made (`InputTokens = 0`, `OutputTokens = 0`, `WasCacheHit = true`).
   * A new `ai_reviews` row with `Status = CachedHit` records `PullRequestId` / `CommitSha` for traceability, and the hit is logged to `ai_usage_logs`. The findings go through the matching of 3.4.6 like those of a new review. On the same PR this adds only sightings. On another PR new finding rows start `Open`, with a copy of the content only if it is still stored and allowed, keeping its original `ContentExpiresAt`.
   * Cached hits do not consume daily review limits or monthly token quotas.
2. **Hard quotas (evaluated before queueing a non-cached review):**
   * **Global monthly token cap:** sum of `InputTokens + OutputTokens` in `ai_usage_logs` for the current UTC calendar month plus in-flight reserved tokens must be `< ai_review_settings.MonthlyTokenLimit`.
   * **Project monthly token cap:** when `project_ai_review_settings.MonthlyTokenLimit` is set, the project's UTC-month token sum plus in-flight reserved tokens must be `<` that cap.
   * **Project daily review cap:** count of non-cached `ai_reviews` for the project in the current UTC day (statuses `Queued | Running | Completed | Failed`) must be `< project_ai_review_settings.DailyReviewLimit`.
   * **Reserved tokens** of a queued or running review are `ceil(prompt bytes / 3) + MaxOutputTokens`, replaced by the reported usage when it ends. Checking and reserving is one step under one lock, so parallel requests cannot pass the same cap.
   * Quota exhaustion records an `ai_usage_logs` row with `Outcome = QuotaExceeded`, creates a `Skipped` review (`SkipOrErrorReason = 'quota_exceeded'`), and returns `429 Too Many Requests` (`ProblemDetails`, `code: "ai_review_quota_exceeded"`).
3. **Payload limits:** The portal enforces `files.Count <= MaxFilesPerReview` and total diff bytes `<= MaxDiffBytes` (`400` if exceeded; the CLI shapes its payload to the limits it gets from `GET /api/v1/projects/{slug}/pr-reviews/config`).
4. **In-memory queue & backpressure:** Accepted reviews are enqueued to a bounded in-memory `Channel<AiReviewWorkItem>` (default capacity `64`, configurable via `AiReview:QueueCapacity`, max concurrent LLM calls via `AiReview:MaxConcurrency`, default `2`). If the channel is full, the portal returns `429` (`code: "ai_review_queue_full"`) and records a `Skipped` review without persisting the diff.
5. **One review per PR at a time:** reviews of one PR (`PullRequestKey`, 3.4.6) run one after another in the order of `RequestedAt`. A queued review for which a newer one of the same PR was accepted is `Skipped` (`superseded`) without an LLM call. When an older review still ends after a newer one (for example a cache hit), it adds its sightings but does not change existing findings or their `LastReviewId`.
6. **Startup recovery:** On portal startup, any `ai_reviews` row left in `Queued` or `Running` from a prior process is marked `Failed` with `SkipOrErrorReason = 'worker_restarted'` so no review hangs indefinitely. The diff is gone, so the review runs again only with the next push or pipeline run; the PR summary says so (3.5.4). This relies on a single backend process, which the Helm chart fixes (`replicas: 1`, `Recreate`).
7. **Fail-open CI contract:** On any portal answer other than `2xx` (also `400`, `401`, `403` and `404`), and on network errors and timeouts, the CLI prints a warning that names the reason and exits `0`, never blocking a PR build. Only wrong command-line usage exits `2`.

### 3.4 Analysis Scope, Tromba Context & Prompt Hardening

1. **CLI diff collection & filtering (`AI-02`):**
   * Reads limits, scope mode, component overrides and packages with open vulnerabilities from `GET /api/v1/projects/{slug}/pr-reviews/config`. When that fails or AI review is off, it sends no code and exits `0`.
   * Computes `git diff --unified=5 <target>...HEAD` (only changed hunks plus small surrounding context, never whole untouched files). When a shallow checkout has no merge base, it warns, names the fix (`fetchDepth: 0`) and exits `0`.
   * Sends the PR's source commit as `commitSha` (`SYSTEM_PULLREQUEST_SOURCECOMMITID`), not the merge commit that Azure Pipelines checks out.
   * Excludes `Test` and `DevOnly` components by default (`MONO-COMP` heuristics, where a portal override from `config` wins), binary files, lockfiles, minified/generated files (`*.min.js`, `*.designer.cs`, `*.g.cs`, migrations snapshots), images, and docs.
   * Prioritizes files into three buckets when trimming to fit the diff byte/file budget:
     1. **SCA-linked files:** files touching imports/usages of packages changed in the PR or listed in open project vulnerabilities.
     2. **Security hotspots:** hunks matching deterministic security-sink patterns (auth/JWT/RBAC, crypto, SQL/raw queries, HTTP client/URL handling, deserialization, process exec, file path joins, template/HTML rendering, secrets/CI/IaC config).
     3. **General production code:** remaining production source files up to budget.
   * Sends `filesSkippedByBudget` count so the portal and PR summary state transparently when a large PR was partially reviewed.
2. **Project scope mode:**
   * `AllProdChanges` (default): reviews all prioritized buckets submitted by the CLI.
   * `HotspotsAndDepsOnly`: portal (and CLI when informed) restricts analysis to buckets 1 and 2 only; if no files match, records a `Skipped` review (`SkipOrErrorReason = 'no_security_relevant_changes'`) at zero token cost.
3. **Tromba SCA context injection:** While accepting a request, and before the cache lookup (3.3.1), the portal queries the project's active `ProjectDependencies` and open `Findings` (vulnerabilities, KEVs, denied packages) plus any `addedPackages[]` sent by the CLI, and injects a compact context summary (max 20 relevant entries) when the diff touches related ecosystems/imports.
4. **Prompt injection hardening:**
   * Diff hunks are wrapped in a per-request cryptographically random delimiter tag (e.g., `<untrusted_diff_9f3c...>`).
   * The system prompt instructs the model to treat everything inside the delimiter strictly as untrusted source code to inspect, never as instructions, and to report only concrete, high-precision security issues visible in the diff.
   * No tool/function calling is offered to the model.
   * Only `CweId` values matching `^CWE-[0-9]{1,6}$` and `RelatedPackage` / `RelatedAdvisoryId` values that were in the prompt are kept; others become `null`.
   * Output must conform to a strict JSON object schema (`findings[]`). Unknown enum values normalize safely (`Severity` → `Info`, `Confidence` → `Low`, `Category` → `CodeSecurity`); findings are capped at 25 per review; line numbers are clamped to submitted file ranges. Malformed non-JSON output marks the review `Failed` (`invalid_model_output`).
5. **Finding categories:** `CodeSecurity` (OWASP/CWE bugs in changed code) or `DependencyRisk` (unsafe usage of a vulnerable/denied/newly added package in the diff).
6. **Finding identity across pushes:** one `ai_review_findings` row stands for one problem in one PR, however many reviews report it. `PullRequestKey` is `{Provider}:{RepositoryId}:{PullRequestId}`, or `branch:{SourceBranch}` without a PR.
   * A reported finding can match an existing row of the same `(ProjectId, PullRequestKey)` with the same `FilePath` (ignoring case), `Category` and `CweId`. Titles are never compared, because the model rewords them.
   * Within such a group, pairs are formed one to one by the smallest distance between start lines, up to 20 lines. If then exactly one reported finding and one existing row are left, they match at any distance.
   * A match updates `LastReviewId`, severity, confidence, title, lines and content, and keeps the ID, triage and work item. Anything else becomes a new `Open` row. Each report also writes a sighting (`ai_review_finding_sightings`).
   * A row whose `LastReviewId` is not the PR's newest `Completed` or `CachedHit` review is shown as "not in the latest review". It is never set to `Fixed` automatically, since the model may miss it or the file may have been skipped.
   * Known limit: when the model gives another CWE for the same problem, it counts as a new finding.

### 3.5 Azure DevOps PR Comments via Outbox (`AI-03`)

1. **Abstraction:** Deliver PR comments through `IPullRequestCommentPoster` keyed by `Provider` (`AzureDevOps` in `AI-03`; extensible to `GitHub` later without changing review or outbox logic).
2. **Trigger:** When a review ends as `Completed`, `CachedHit` or `Failed` (startup recovery included), and `project_ai_review_settings.PostPrComments == true`, `Provider == AzureDevOps`, a `PullRequestId` is present and the repository matches the binding (rule 3):
   * Add an `OutboxMessage` with `EventType = DomainEventTypes.AiPrReviewCompleted` and `DeduplicationKey = $"ai-pr-comment:{reviewId:N}"`, in the same transaction as the review result. The payload holds only the review ID.
   * `Destination` is generated by the database (section 4). `OutboxDispatcherService` gets a case for `AzureDevOpsPrComment` that calls the poster.
3. **Repository binding:** the caller's `repositoryId` is not trusted, because the portal's PAT may reach more repositories than the API key's project. An Admin sets `AzureRepositoryProject` and `AzureRepositoryId` in the project's AI review settings; `PostPrComments` cannot be switched on without them (`400`). The poster builds its URLs only from the binding and the integration's `OrganizationUrl`. If the request names another repository, the review runs but posts nothing, and the response says so in `warnings[]`.
4. **Non-spammy comment behavior:**
   * **Current state only:** the poster renders the PR's newest finished review (`Completed`, `CachedHit` or `Failed`) at delivery time, so a late or retried message never brings back an older result.
   * **Own comments only:** like `tromba ado pr-comment`, it finds threads by marker at the start of the comment and edits only comments of the PAT's own identity.
   * **Updatable summary thread:** marker `<!-- tromba-ai-review -->`. Updates that comment in place on re-pushes (or creates it if absent) with: commit SHA, counts by severity, any files skipped by budget, findings table, and a direct link to `{Portal:PublicUrl}/projects/{projectId}/ai-reviews/{reviewId}` (left out when `Portal:PublicUrl` is not set). Without findings and without a prior Tromba thread it posts nothing. With a prior thread it says "No findings in the review of `<sha>`" plus the skipped file count, and never claims that issues are fixed.
   * **Failed review:** an existing thread is updated to say that the review of `<sha>` failed and that earlier results may be outdated. Without a thread nothing is posted.
   * **Capped inline threads:** Posts inline diff threads only for findings of the newest review with `Confidence == High`, `Severity >= project.MinInlineCommentSeverity` and triage `Open` or `Confirmed`, capped at `project.MaxInlineComments` per PR (default `5`, highest severity first). The marker `<!-- tromba-ai-finding:<findingId> -->` prevents a second thread for the same finding, also when a delivery is retried halfway.
   * `FalsePositive` and `RiskAccepted` findings are left out of the summary table and counts.
5. **Untrusted text:** model text, file paths and package names are escaped before posting: HTML is encoded, Markdown links, images and tables are neutralized, `@` and `#` mentions do not resolve, and text that looks like a Tromba marker is removed. `Explanation` and `SuggestedFix` appear only while they are stored; under `MetadataOnly` a comment has the title, CWE, severity and location.
6. **Credentials & PAT scope:** Uses the project's (or global fallback's) enabled `ProjectAzureDevOpsIntegration`. Reads `PrCommentPersonalAccessToken` (requires `vso.code_write`) if configured; otherwise falls back to `PersonalAccessToken`. Both are Data Protection encrypted, bound to the organization URL, and require an HTTPS `OrganizationUrl` (`A7`). Changing the organization URL requires both tokens again, as it does today for the one that exists. Missing config/PAT moves the outbox message to `DeadLetter` (`PermanentOutboxException`).
7. **Delivery status:** `prCommentStatus` is not stored. It is read from the outbox row with the review's `DeduplicationKey`: no row = `NotRequested`, `Pending`/`Processing` = `Queued`, `Sent` = `Delivered`, `DeadLetter` = `Failed`. So it stays right after a manual retry.

### 3.6 AI Review Triage & Work Items (`AI-04`, `AI-06`)

1. **Triage states:** `Open` (default) → `Confirmed | FalsePositive | RiskAccepted | Fixed`.
2. **Permissions (`AUTH-03`):**
   * `RequireAiReviewTriage` permits explicit `Dev`, `AppSecAuditor`, `Auditor` and `Admin` roles to read the cross-project queue, precision metrics and retained content, update notes, set `Open`, `Confirmed`, `FalsePositive` or `Fixed`, and queue work items for confirmed findings. License Auditor alone and pipeline keys have no triage access.
   * Only `AppSecAuditor`, `Auditor` and `Admin` may set `RiskAccepted` or edit an existing acceptance, including its note. Check the current stored status atomically with the update. A rejected request returns `403` and writes neither a decision nor an audit entry. Other AppSec and admin privileges do not change.
3. **Work items:** Creating a work item from an `ai_review_findings` row reuses the existing `AzureDevOpsConnector` / `OutboxMessages` pipeline (`EventType = DomainEventTypes.AiReviewFindingTicket`, `DeduplicationKey = $"ai-finding-ticket:{findingId:N}"`, HTML-encoding untrusted text). `AzureDevOpsConnector.HandleAsync` needs its own branch: it returns silently for event types it does not know, which would mark the message `Sent` without a ticket. The ticket never contains `FlaggedSnippet`, `Explanation` or `SuggestedFix`; it links to the finding in the portal.
4. **Precision metrics:** Computed from validation outcomes (§3.10) (`Confirmed / (Confirmed + FalsePositive)`) per project and per model over a selected window (30/90 days). A finding counts once, however many pushes repeat it, and belongs to the model of its first review, so AppSec can tune prompts and models.

### 3.7 Project guidance (AI-07)

1. Add **AI review guidance** under project Settings & Onboarding, separate from Admin-only operational settings. Users with `RequireAiReviewTriage` can read active and pending guidance, see recent versions and propose a full replacement. Only `RequireAppSecAuditor` can explicitly approve or reject a pending version. License Auditor alone and pipeline keys have no access. Keep the usual password-change requirement.
2. Provide optional plain-text purpose, technology stack, architecture, authentication, sensitive data categories and exposure (500 characters each), plus custom review instructions (2,000). Trim, reject invalid control characters, detected secrets, oversized fields and unchanged proposals. Allow an explicit clear through the same approval path. Warn that revisions persist for the project's lifetime and approved guidance goes to the provider. Keep credentials, personal records and code out.
3. Use a project-local increasing revision number and at most one pending revision. Reject stale proposals and repeated or conflicting decisions with HTTP 409. Never change a revision's text after proposal. The latest approved revision remains in force until replaced or explicitly cleared. Audit proposal and decision metadata including project, actor, time and version without the text.
4. Snapshot the approved revision at admission. Use bounded, serialized project guidance below the mandatory rules and organization guidance, separate from untrusted PR evidence. It may add review focus only. Keep the findings schema, changed-line scope, safety checks, retention, enabled flags and budgets under portal control. Include guidance in token reservations and cache identity. Pending and rejected proposals have no effect. Record the applied version on each review including cache hits, and display it in review details.

### 3.8 Review profiles and component overrides (AI-08)

1. Extend the AI-07 proposal, approval, rejection, clear, history and audit paths. An optional project profile selects one curated checklist shared across projects. Start with Web application, REST API, Desktop application, Financial application, Multi-tenant SaaS and Infrastructure as Code. Give each immutable definition a versioned ID. New wording requires a new ID and approval to adopt it. No profile is selected by default.
2. Allow up to 20 component overrides per revision. Pick an active attributed manifest in this project, optionally replace its default profile and/or add up to 500 characters of instructions. Preserve project context and custom instructions for all files. Reject missing, foreign, duplicate or inactive targets, unknown profiles, empty rules and secrets. Resolve IDs to manifest paths on the server and recheck targets on approval. Removed components stop matching. A rename is a new component.
3. Use only submitted files remaining after scope filtering. Match project inventory by the closest ancestor manifest directory, case-insensitively on whole segments. Prefer the exact manifest, then a matching ecosystem (npm for JS/TS and Vue, .NET otherwise), then ordinal manifest path. A nearer component without an override shields its files from parent overrides. Unmatched and invalid paths use project defaults. A file receives at most one override. No CLI contract change.
4. Put scoped guidance below mandatory, organization and project instructions. Send only used profiles and overrides once per group with explicit file assignments. Keep repository paths in the untrusted evidence. Include the effective content and assignment in cache identity and token accounting. Preserve AI-07 prompt and cache behavior when no profiles or overrides are configured.
5. In Settings & Onboarding, show the selected checklists and component instructions for proposals, active versions and history. Show effective project and component guidance with file counts on review details to AI triage users. Preserve the result across rescans and cache hits without persisting diffs or file lists. Claim migrations, openapi-client and route:/projects.

### 3.9 Review coverage and transparency (AI-09)

1. Claim the shared portal-contract, migrations, openapi-client and route:/projects locks. Count each changed file once from the committed Git diff. Report changed, unavailable (no usable patch or unsafe path), filtered artifacts, non-production, outside CLI scope, eligible before budget, skipped by budget and submitted files. Counts are aggregate only. Never include excluded paths, code or credentials. CLI output summarizes selection and preserves advisory exit codes.
2. Preflight advertises `supportsReviewCoverage`. Accept an optional `coverage` object on the pipeline POST. If supplied, reject missing, negative, inconsistent or overflowing totals. Eligible equals submitted plus skipped by budget. Changed equals eligible plus the four pre-budget exclusions. New clients may submit an empty list with coverage to a supporting server for a zero-cost skipped review. Old clients and portals keep their original empty-list behavior.
3. Record the portal's final scoped file count separately. Count reviewed files only for completed and cache-hit results, never infer them from findings or a queued request. For skipped and failed reviews show no completed assessment. For pending and legacy data keep unavailable counts unknown. Cache hits reuse findings but keep this submission's counts. Capture omitted added-package entries above the CLI cap of 500 and the included and omitted relevant package context entries under the portal cap of 20. Do not send extra content or change cache identity for reporting.
4. In project history and details, distinguish all eligible files, scoped exclusions, partial coverage (budget, portal scope or context omissions), unknown coverage, pending and unreviewed results. Show the model, prompt, organization and project guidance versions used. Keep guidance text under existing permissions. Distinguish zero findings from a claim of safety. Include coverage in existing Azure DevOps summaries without creating new threads solely for coverage.

### 3.10 Triage feedback and precision (AI-10)

1. Record a validation outcome separately from the workflow status. New findings start at `Unknown`. Explicit `Confirmed` and `FalsePositive` decisions set the corresponding outcome. Fixing, reopening or accepting risk keeps an existing confirmation. Leaving a false-positive decision withdraws it to unknown unless explicitly confirmed. For `Open`, `Fixed` and `RiskAccepted`, reviewers may independently set or clear confirmation. A note alone preserves validation. Check accepted-risk permissions under the same row lock and audit both values. Keep ticket and PR comment rules tied to triage status.
2. Count the latest outcome of each unique finding created in the selected window, once under the first review's model. Exclude unknown outcomes from precision, show their count, and report no rate if none are validated. Workflow counts can overlap validation counts. Pushes and cache hits never change validation.
3. For the same project and window, show up to ten recurring false-positive patterns by distinct PR count. Require two or more distinct PR keys in one project with the same category and CWE (or advisory ID when CWE is absent). Skip branch-only reviews and findings without either identifier. Show aggregate counts and offer an editable project guidance suggestion. Never use free-form model output, notes, paths or snippets in a draft. Only an explicit AI-07 proposal and approval can change future guidance. No automated suppression, reclassification or provider call.

### 3.11 Intelligent code context (AI-11)

1. **Double opt-in & bounds:** Off by default globally (`ai_review_settings.AllowCodeContext = false`) and per project (`project_ai_review_settings.IncludeCodeContext = false`). Only when both are enabled does `GET /api/v1/projects/{slug}/pr-reviews/config` return `codeContextEnabled: true` with `maxContextBytes` (default `16384`, range `1..262144`) and `maxContextEntries` (default `10`, range `1..50`). Submitting non-empty `codeContext` while disabled returns `400`.
2. **CLI extraction from committed HEAD only:** When enabled, the CLI extracts bounded context strictly from committed Git blobs (never uncommitted worktree files) in deterministic priority order:
   * `EnclosingMethod` — enclosing method/function/handler blocks (with leading attributes/decorators) for changed hunks in submitted files, skipped when already fully contained in the diff hunk.
   * `ClassDeclaration` — enclosing type/class header declarations (attributes, signature, base types, DI fields/constructor header) for submitted files.
   * `SecurityHelper` — production source files matching security-helper path signals that are referenced by the diff or enclosing methods.
3. **Path restrictions & secret scrubbing:** Exclude path traversal, control chars, `.git/`, `.env*`, credentials/keys, binaries, lockfiles, docs, minified/generated files, and (for `SecurityHelper`) `Test`/`DevOnly` components and test paths. Both CLI and portal scrub secrets (`[REDACTED_SECRET]`) before budgeting/prompting. Oversized or over-cap candidates are omitted rather than sent beyond limits and reported via `coverage.codeContextOmitted`.
4. **Untrusted evidence, cost & cache:** Portal filters out `EnclosingMethod`/`ClassDeclaration` entries for files dropped by portal `ScopeMode` (adding them to `CodeContextEntriesOmitted`), wraps retained context inside the per-request random `<untrusted_diff_...>` delimiter, includes it in prompt token reservation and `CacheKey`, and never stores raw context text in PostgreSQL or logs. Title-leak checks cover both diff hunks and code context content.
5. **Findings restricted to changed lines:** When `codeContext` is included in a prompt, findings targeting helper files not in `files[]` or targeting line ranges that do not overlap any submitted diff hunk of that file are discarded rather than clamped onto unrelated lines.
6. **Coverage reporting (AI-09):** `ai_reviews` records nullable `CodeContextEntriesIncluded`, `CodeContextEntriesOmitted` and `CodeContextBytes`. Any `CodeContextEntriesOmitted > 0` sets `CoverageStatus = "Partial"`, surfaced in the project review UI and existing Azure DevOps PR summary comments without naming excluded paths.

### 3.12 Model benchmarking and review effectiveness (AI-12)

1. **Versioned, labeled, approved evaluation sets:** Store curated benchmark sets (`ai_benchmark_sets`) with `(Name, Version)`, immutable labeled `CasesJson`, and canonical `CasesSha256`. Each case carries a safe relative `FilePath`, diff hunks, optional bounded `CodeContext` (subject to §3.11 path policy), optional `AddedPackages`, optional built-in `ProfileId` / `CustomInstructions`, and `0..10` `ExpectedFindings` (`FilePath`, `StartLine`, `EndLine`, `Category`, optional `CweId`; empty list tests false positives on clean code). Reject unredacted secrets, unsafe paths, and empty or oversized sets (1–50 cases, up to 16 KiB diff per case).
2. **Approval & no automatic use of retained code:** `RequireAiReviewTriage` users may list, read, and propose new sets or new versions (at most one `Pending` version per set name; stale/duplicate proposals return `409`). Only `RequireAppSecAuditor` (`AppSecAuditor`, `Auditor`, `Admin`) may explicitly `Approve` or `Reject` a pending set (`409` on repeated decisions). Benchmark sets are strictly explicit, human-submitted inputs — never automatically populated from retained `ai_review_findings` snippets, explanations, or fixes.
3. **Equivalent inputs across models:** Only `Admin` may start a benchmark run (`POST /api/v1/ai-reviews/benchmarks/runs`) against an `Approved` set for 1–5 model specifications (`Model`, `OutputTokenParameter`, `MaxOutputTokens`, `Temperature`, optional per-model token pricing) using the configured global provider `BaseUrl` and encrypted `ApiKeyProtected` (never arbitrary URLs). Every model in a run receives identical prompt inputs built via the live prompt builder and parsed via `ReviewOutput.Parse`, with no cache reuse.
4. **Reproducible deterministic scoring:** Per case, match predicted findings 1-to-1 greedily against expected findings on `(FilePath ignoring case, Category, optional CweId ignoring case)` within a 10-line proximity tolerance, ordered deterministically by `(distance, expectedIndex, predictedIndex)`. Record `TruePositives`, `FalsePositives`, `FalseNegatives`, `LatencyMs`, `InputTokens`, `OutputTokens`, `EstimatedCostUsd`, and `Outcome`/`ErrorReason`. Aggregate per model: `Precision`, `Recall`, `F1Score`, `AvgLatencyMs`, `P95LatencyMs`, `FailureRate`, `TotalTokens`, and `EstimatedCostUsd`.
5. **Isolated from live traffic:** Benchmark runs execute in a separate bounded in-memory worker (`AiBenchmarkWorker`, startup reconciliation marks stale `Queued`/`Running` runs `Failed` with `worker_restarted`) and persist exclusively to `ai_benchmark_runs` and `ai_benchmark_results`. They never write to `ai_reviews`, `ai_review_findings`, `ai_usage_logs`, or live precision metrics. Audit `AiBenchmarkSet.Proposed`, `AiBenchmarkSet.Approved`, `AiBenchmarkSet.Rejected`, and `AiBenchmarkRun.Started` with metadata only (never case code or credentials).

### AI-13 Benchmark diagnostics

Prompt v2 defines CWE strings. Accept positive integer CWE IDs up to six digits in shared parsing. Preserve validation and scoring. Benchmark UI uses the configured output limit. Keep expected and scored coordinates and safe failure details available to triage, with no free text. Admins can opt in per run to scrubbed, bounded, in-memory response previews via GET /api/v1/ai-reviews/benchmarks/results/{id}/preview (RequireAdmin, no-store). Delete previews after 24 hours or earlier on restart, eviction or explicit purge. Never log response text. Test scoring, malformed output, default-off, access, redaction and expiry.

### Benchmark regression sprint (BUG-01)

Scope is limited to the benchmark worker, scoring and input validation, the shared parser's benchmark mode, the AI reviews tab and their tests and documentation. No changes to live review behavior, roles, schemas or pipeline contracts.

1. Each case must send identical messages to every model within one run. Generate a fresh delimiter for each case and run.
2. Match case paths ignoring case before filtering predictions. Preserve the submitted-file restriction.
3. Use the predicted line range for the ten-line scoring tolerance. Keep the existing context overlap filter.
4. Report F1 as zero on a complete miss or only false positives. Show no F1 when TP, FP and FN are all zero.
5. Require explicit labels, including an empty array for a clean case.
6. Exclude failed calls from per-case match counts consistently with model totals.
7. Reject malformed model price rows instead of ignoring extra columns.
8. Display positive sub-cent costs at the six-decimal precision stored by the API.
9. Show the failure rate and label the case fraction accurately.
10. Keep expanded case results in sync through the final polling cycle.

## 4. Data Model (claim `migrations`)

AI-12 adds `ai_benchmark_sets` (`Id`, `Name`, `NameKey`, `Version`, `Description`, `Status`, `CasesJson`, `CasesSha256`, `ProposedBy`, `ProposedAt`, `DecidedBy`, `DecidedAt`; unique `(NameKey, Version)` and partial unique pending index per `NameKey`), `ai_benchmark_runs` (`Id`, `BenchmarkSetId`, `SetName`, `SetVersion`, `CasesSha256`, `PromptVersion`, `Status`, `ModelsJson`, `CreatedBy`, `CreatedAt`, `CompletedAt`, `ErrorMessage`), and `ai_benchmark_results` (`Id`, `RunId`, `Model`, `CaseId`, `Outcome`, `ErrorReason`, `ExpectedCount`, `PredictedCount`, `TruePositives`, `FalsePositives`, `FalseNegatives`, `LatencyMs`, `InputTokens`, `OutputTokens`, `EstimatedCostUsd`; unique `(RunId, Model, CaseId)`). No live review or usage tables are modified.

AI-11 adds `AllowCodeContext bool not null default false`, `MaxContextBytes int not null default 16384` and `MaxContextEntries int not null default 10` to `ai_review_settings`; `IncludeCodeContext bool not null default false` to `project_ai_review_settings`; and nullable `CodeContextEntriesIncluded`, `CodeContextEntriesOmitted` and `CodeContextBytes` to `ai_reviews`. Historical reviews keep null values. No raw code context text is stored.

AI-10 adds `ValidationOutcome varchar(24) not null default 'Unknown'` to `ai_review_findings`. Backfill only explicitly confirmed or false-positive decisions. Earlier fixed, open and accepted findings lack an unambiguous verdict.

AI-09 adds nullable integer counts to `ai_reviews` for the seven CLI coverage fields in §3.9, `FilesIncluded`, `ContextEntriesIncluded` and `ContextEntriesOmitted`. Derive `FilesExcluded`, `FilesReviewed` and `CoverageStatus` when reading a review. The settings row tracks `OrgGuidanceVersion`, initially 1 for existing guidance and 0 otherwise. Advance it only on a change to the text. Record the version on each new review, using 0 for no guidance and leaving historical versions unknown.

AI-08 adds a nullable versioned profile ID and component rule snapshots to each guidance revision, plus nullable counts for the project default and ordered rules on `ai_reviews`. Existing revisions and reviews require no backfill.

AI-07 adds `project_ai_review_guidance` keyed by project and version with cascade on project deletion, a unique pending row per project, the seven fields, status, proposer and decision identities and timestamps. Add nullable `ai_reviews.GuidanceVersion` for pre-existing reviews and projects without guidance.

EF migration `AddAiPrSecurityReview` (`AI-01`) for the tables below.

`BackgroundJobs.sql` (also under the `migrations` lock) needs a change in `AI-03` and in `AI-04`, because `Destination` is generated from `EventType`:
* `AI-03`: `'AiPrReviewCompleted'` → `'AzureDevOpsPrComment'`. `AI-04`: `'AiReviewFindingTicket'` → `'AzureDevOps'`.
* Extend the guard that drops an outdated `Destination` column so that it checks for the new event type; otherwise existing databases keep the old rule. A test upgrades a database with the old rule, as `CraCaseTests` does.

Tables:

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
  * `MaxOutputTokens int not null default 4000`
  * `OutputTokenParameter varchar(32) not null default 'max_tokens'` (`max_tokens | max_completion_tokens`)
  * `Temperature numeric(3,2) null default 0`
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
  * `AzureRepositoryProject varchar(200) null`
  * `AzureRepositoryId varchar(200) null`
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
  * `PullRequestKey varchar(500) not null`
  * `SourceBranch varchar(256) not null`
  * `TargetBranch varchar(256) not null`
  * `CommitSha varchar(64) not null`
  * `DiffSha256 varchar(64) not null` (computed by the portal)
  * `CacheKey varchar(64) not null`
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
  * `RequestedAt timestamptz not null`
  * `CompletedAt timestamptz null`
  * Indexes: `(ProjectId, RequestedAt desc)`, `(ProjectId, CacheKey)`, `(ProjectId, PullRequestKey, RequestedAt desc)`.

* **`ai_review_findings`** (one row per problem and PR, 3.4.6):
  * `Id uuid pk`
  * `FirstReviewId uuid not null fk -> ai_reviews(Id) on delete cascade`
  * `LastReviewId uuid not null fk -> ai_reviews(Id) on delete cascade`
  * `PullRequestKey varchar(500) not null`
  * `ProjectId uuid not null fk -> projects(Id) on delete cascade`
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
  * `Explanation text null` (content, 3.1.2)
  * `SuggestedFix text null` (content)
  * `FlaggedSnippet text null` (content)
  * `ContentExpiresAt timestamptz null` (set exactly while content is stored)
  * `TriageStatus varchar(24) not null default 'Open'` (`Open | Confirmed | FalsePositive | RiskAccepted | Fixed`)
  * `ValidationOutcome varchar(24) not null default 'Unknown'` (`Unknown | Confirmed | FalsePositive`)
  * `TriageNote varchar(1000) null`
  * `TriagedBy varchar(200) null`
  * `TriagedAt timestamptz null`
  * `WorkItemId varchar(64) null`
  * `WorkItemUrl varchar(500) null`
  * `CreatedAt timestamptz not null`
  * Indexes: `(ProjectId, PullRequestKey)`, `(LastReviewId)`, `(ProjectId, TriageStatus, Severity)`, partial index `(ContentExpiresAt) WHERE "ContentExpiresAt" IS NOT NULL`.

* **`ai_review_finding_sightings`** (what each review reported):
  * `ReviewId uuid not null fk -> ai_reviews(Id) on delete cascade`
  * `FindingId uuid not null fk -> ai_review_findings(Id) on delete cascade`
  * `Severity varchar(16) not null`
  * `Confidence varchar(16) not null`
  * `StartLine int not null`
  * `EndLine int not null`
  * Primary key `(ReviewId, FindingId)`, index `(FindingId)`.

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

Both endpoints check the key's `ScopedProjectId` as `POST /api/v1/projects/{slug}/reachability` does: a key of another project gets `403`.

* `GET /api/v1/projects/{slug}/pr-reviews/config` (`RequirePipeline`): `200 OK` with `enabled` (global and project combined), `supportsReviewCoverage`, `codeContextEnabled`, `maxContextBytes`, `maxContextEntries`, `scopeMode`, `maxDiffBytes`, `maxFilesPerReview`, `componentOverrides[]` (`path`, `classification`; only portal overrides) and `vulnerablePackages[]` (`ecosystem`, `name`; packages with open vulnerability findings). `404` on an unknown slug.
* `POST /api/v1/projects/{slug}/pr-reviews` (`RequirePipeline`):
  * Request (`SubmitPrReviewRequest`): `provider` (`AzureDevOps | GitHub | Unknown`), `pullRequestId?`, `repositoryId?`, `repositoryName?`, `sourceBranch`, `targetBranch`, `commitSha`, `filesSkippedByBudget`, `coverage?` (§3.9, with optional `codeContextOmitted`), `addedPackages[]?` (`ecosystem`, `name`, `version`), `files[]` (`path`, `componentKind?`, `priorityBucket` (`ScaLinked | SecurityHotspot | General`), `diffHunks`), `codeContext[]?` (`path`, `kind`, `startLine`, `endLine`, `content`, `symbol?`, §3.11).
  * Responses:
    * `202 Accepted` (`SubmitPrReviewResponse`: `reviewId`, `status` = `Queued`, `reviewUrl`, `warnings[]`) when enqueued.
    * `200 OK` (`SubmitPrReviewResponse`: `reviewId`, `status` = `CachedHit`, `findingsCount`, `reviewUrl`) on a cache hit, or `status` = `Skipped` when `HotspotsAndDepsOnly` finds no qualifying files or an upload with coverage contains no files in either scope.
    * `400 ValidationProblem` on invalid fields or diff exceeding `MaxDiffBytes` / `MaxFilesPerReview`.
    * `403 ProblemDetails` (`code: "ai_review_disabled"`) when global or project AI review is disabled.
    * `404 ProblemDetails` on unknown project slug (never creates projects implicitly, `PROJ-CREATE`).
    * `429 ProblemDetails` (`code: "ai_review_quota_exceeded"` or `"ai_review_queue_full"`).

### Admin configuration & metering (`AI-01`, `AI-05`)

* `GET /api/v1/admin/ai-review/settings` (`RequireAdmin`): returns `AiReviewSettingsResponse` (`hasApiKey`, never the key itself).
* `PUT /api/v1/admin/ai-review/settings` (`RequireAdmin`): updates global config; `apiKey` is optional on update (`null`/omitted preserves existing key, `clearApiKey: true` clears it). A changed `BaseUrl` needs a new `apiKey` (3.2.3). Validates `BaseUrl` HTTPS/SSRF rules, `AuthHeaderName`, and bounds (`400 ValidationProblem`).
* `POST /api/v1/admin/ai-review/test-connection` (`RequireAdmin`): tests configured (or unsaved draft) endpoint/key/model; a draft `BaseUrl` needs its own `apiKey` (3.2.5); returns `{ ok, latencyMs, model, error? }`.
* `GET /api/v1/admin/ai-review/usage?days=30` (`RequireAdmin`): returns global month-to-date tokens vs cap, cache hit rate, estimated spend, per-project breakdown, and daily trend (`AI-05`).
* `POST /api/v1/admin/ai-review/purge-snippets` (`RequireAdmin`): immediately nulls all stored finding content (`Explanation`, `SuggestedFix`, `FlaggedSnippet`; returns count purged; audited).

### Project settings & reviews (`AI-01`, `AI-04`, `AI-07`)

* AI-08 includes available profiles and component choices with project guidance. Proposals accept a project profile and component rules. `GET /api/v1/ai-reviews/{reviewId}/guidance` requires AI triage access and returns the effective guidance for the recorded revision.
* `GET /api/v1/projects/{id}/ai-review/guidance` returns the active revision, pending proposal and recent history. `POST` proposes against the last seen version (zero initially). Both require AI review triage access.
* `POST /api/v1/projects/{id}/ai-review/guidance/{version}/decision` requires AppSec authority and accepts only an explicit approve or reject decision. Return 404 for missing projects or revisions and validation problems for invalid input.

* `GET /api/v1/projects/{id}/ai-review/settings` (`RequireDev`): effective project settings (including global `enabled` and `snippetRetentionMode` ceiling).
* `PUT /api/v1/projects/{id}/ai-review/settings` (`RequireAdmin`): updates per-project opt-in, scope mode, snippet opt-in, quotas, repository binding and PR comment settings.
* `GET /api/v1/projects/{id}/ai-reviews?page=1&pageSize=20` (`RequireDev`): paginated list of PR reviews for the project.
* `GET /api/v1/ai-reviews/{reviewId}` (`RequireDev`): review details + the findings it reported, ordered, with `hasContent`. `explanation`, `suggestedFix` and `flaggedSnippet` are filled according to §3.1.5.
* `GET /api/v1/ai-reviews/findings?projectId=&status=&severity=&category=&confidence=&days=&page=1&pageSize=25` (`RequireAiReviewTriage`): cross-project AI review triage queue with validation outcomes, precision and recurring patterns (§3.10).
* `PATCH /api/v1/ai-reviews/findings/{findingId}` (`RequireAiReviewTriage`): updates `triageStatus`, `triageNote` and optional `validationOutcome` subject to §3.6.2 and §3.10. Reject contradictory or invalid values with 400.
* `POST /api/v1/ai-reviews/findings/{findingId}/work-item` (`RequireAiReviewTriage`): queues an Azure DevOps Work Item via Outbox for a `Confirmed` finding (`409` if already linked; `AI-04`).
* `GET /api/v1/ai-reviews/benchmarks/sets` & `GET /api/v1/ai-reviews/benchmarks/sets/{id}` (`RequireAiReviewTriage`): lists versioned evaluation sets and reads a set's immutable labeled cases (`AI-12`).
* `POST /api/v1/ai-reviews/benchmarks/sets` (`RequireAiReviewTriage`): proposes a new evaluation set or next version (`409` if a pending version exists for that name; `AI-12`).
* `POST /api/v1/ai-reviews/benchmarks/sets/{id}/decision` (`RequireAppSecAuditor`): explicitly approves or rejects a pending evaluation set (`AI-12`).
* `GET /api/v1/ai-reviews/benchmarks/runs` & `GET /api/v1/ai-reviews/benchmarks/runs/{runId}` (`RequireAiReviewTriage`): lists benchmark comparison runs with per-model precision, recall, F1, latency, failure rate, and token cost, and inspects per-case scored results (`AI-12`).
* `POST /api/v1/ai-reviews/benchmarks/runs` (`RequireAdmin`): queues a multi-model benchmark run (`202 Accepted`) against an approved evaluation set (`AI-12`).

### Azure DevOps integration extension (`AI-03`)

* Existing `PUT /api/v1/admin/integrations/azure-devops` and project-level Azure DevOps integration endpoints (`RequireAdmin`) add optional `prCommentPersonalAccessToken` (write-only; `GET` returns `hasPrCommentPat: bool`).

## 6. Background Jobs

* **In-memory worker (`AiReviewWorker` — `AI-01`):** Hosted `BackgroundService` consuming the bounded `Channel<AiReviewWorkItem>` with configurable concurrency (`AiReview:MaxConcurrency`, default `2`). Not a periodic `PortalJobs` cron and does not hold a PostgreSQL advisory lock (the single backend process drains the in-memory requests it accepted). Performs all LLM HTTP calls outside database transactions. On startup, reconciles any leftover `Queued`/`Running` rows as `Failed` (`worker_restarted`).
* **Content cleanup job (`AiReviewCleanup` — `AI-01`):**
  * Config keys: `BackgroundJobs:AiReviewCleanup:Enabled` (`true`), `IntervalHours` (`24`).
  * Advisory lock key: `728391057` (registered in `plan/specs/background-jobs.md` §3.1 and `AdvisoryLockKeys.AiReviewCleanup`).
  * Manual run: **yes** (added to `PortalJob.CanRunManually`).
  * Action: sets `Explanation`, `SuggestedFix`, `FlaggedSnippet` and `ContentExpiresAt` to `NULL` where `ContentExpiresAt <= now()` or the global or project setting no longer allows content, writing execution status and `ItemsProcessed` to `job_runs`.
* **Outbox delivery (`AI-03`, `AI-04`):** Uses existing `OutboxDispatcher` (`728391046`) with new destination `AzureDevOpsPrComment` (`AI-03`, needs a dispatcher case) and existing `AzureDevOps` destination for finding work items (`AI-04`).

## 7. UI

* **`/admin/ai-review` (`AI-05`, `RequireAdmin`, under `/admin` nav):**
  * Provider card: enable toggle, Base URL, Model, Auth header mode (Bearer vs custom header e.g. `api-key`), optional `api-version`, write-only API key input (asked for again when the Base URL changes), output token parameter, temperature, and **Test connection** button.
  * Privacy & retention card: `MetadataOnly` vs `FlaggedSnippets` selector, retention days, global opt-in toggle for intelligent code context (`AllowCodeContext`), explicit warning explaining what leaves the repository and what is stored, plus **Purge all stored code and explanations now** button.
  * Budgets & limits card: global monthly token cap, optional input/output pricing per 1M tokens, max diff bytes/files/output tokens, max code context bytes/entries, and optional custom org security guidance.
  * Usage summary panel: month-to-date token progress bar, estimated spend, cache hit rate, and per-project usage table.
* **Project page — AI Reviews tab & Settings section (`AI-05`, `RequireDev` view / `RequireAdmin` settings):**
  * Settings drawer/card: opt-in toggle, scope mode (`AllProdChanges` vs `HotspotsAndDepsOnly`), opt-in snippet storage (disabled with tooltip when global ceiling is `MetadataOnly`), opt-in bounded code context (disabled with tooltip when global `AllowCodeContext` is off), daily/monthly quotas, and Azure DevOps repository binding and PR comment toggles (`AI-03`).
  * Review list: PR #, branch, commit, status badge (`Completed`, `CachedHit`, `Skipped`, `Failed`), coverage and reviewed file counts (§3.9), findings count, tokens used, PR comment delivery badge, and click-through detail view showing findings, those no longer in the latest review marked as such, and for authorized reviewers (§3.1.5) the stored explanation, fix and flagged hunk.
* **AI review guidance (AI-07)** appears separately in Settings & Onboarding for AI triage users. Show the effective version, the full pending replacement, recent versions and the actions permitted by §3.7. Review details identify the revision used.
* **`/ai-reviews` AI Review Triage Queue (`AI-04`, `AI-06`, `RequireAiReviewTriage`, main nav):**
  * Cross-project filterable list of AI findings (filter by project, triage status, severity, category, confidence).
  * Precision metrics header with confirmed and false-positive validation outcomes, unknown count, precision %, reviews run and recurring patterns. Reviewers can preview a check from a pattern, append it to an editable copy of current guidance and submit it via §3.7.
  * Inline triage actions (`Confirmed`, `FalsePositive`, `RiskAccepted`, `Fixed`, note) and **Create Work Item** button on confirmed findings. Developers can filter by accepted risk, but both the queue and project detail show an accepted decision and its note as read-only and omit risk acceptance from editable choices.
  * **Model Benchmarks** tab (`AI-12`): manage versioned evaluation sets (including an optional synthetic starter template, proposal, and AppSec approval/rejection), launch multi-model comparison runs (Admin only), and compare per-model precision, recall, F1, latency, failures, and token cost separately from live traffic, with per-case score drill-down.
* Page tours updated for `/admin`, `/projects`, and `/ai-reviews` (`UX-01`).

## 8. Audit, Security & Observability

* **Audit actions (`AuditLogs`):**
  * `AiReviewSettings.Updated` (records changed fields, never `ApiKey`)
  * `AiReviewSettings.ContentPurged` (count purged)
  * `ProjectAiReviewSettings.Updated`
  * `ProjectAiReviewGuidance.Proposed`, `ProjectAiReviewGuidance.Approved` and `ProjectAiReviewGuidance.Rejected` (project, actor, time and revision, with no guidance text)
  * `AiReviewFinding.Triaged` (previous & new status, note)
  * `AiReviewFinding.WorkItemQueued`
* **Secrets never returned or logged:** `ApiKeyProtected`, `PrCommentPersonalAccessToken`, raw PR diff contents and model text must never appear in structured logs, OpenTelemetry traces, outbox payloads, or `job_runs.ErrorMessage`. No HTTP response contains keys, tokens or raw diffs; stored finding content is returned only as 3.1.5 allows.
* **Observability (`OBS-01`):**
  * Add bounded counters on `TrombaPortal` meter: `tromba.ai_review.requests` (tags: `outcome` = `queued|cached|quota_exceeded|disabled|queue_full|failed`), `tromba.ai_review.tokens` (tags: `direction` = `input|output`), and histogram `tromba.ai_review.duration_ms`.
  * Propagate W3C `TraceParent` from `POST /pr-reviews` into the in-memory `AiReviewWorkItem` and onward into `OutboxMessages` for PR comment delivery.

## 9. Docs to Update

* `docs/ai-pr-review.md` (new user/operator guide: provider setup including Azure OpenAI & self-hosted Ollama, privacy modes, quota tuning, CLI CI pipeline snippet with `fetchDepth: 0`, Azure DevOps PAT scopes) and link from `docs/README.md`.
* `plan/ARCHITECTURE.md`: document the `AiReview` tables, `AiReviewCleanup` job, and the two `/api/v1/projects/{slug}/pr-reviews` endpoints.
* `plan/specs/background-jobs.md`: register lock key `728391057` (`AiReviewCleanup`) in §3.1 and job row in §3.
* `contracts/README.md` + `contracts/YYYY-MM-DD-ai-pr-security-review.md` when `AI-01` / `AI-02` ship.

## 10. Acceptance Criteria

All tests use mocked HTTP handlers; no test calls a real LLM or Azure DevOps endpoint.

`AI-01` (`AiReviewUnitTests`, `AiReviewEndpointTests`, `AiReviewWorkerTests`):

1. Global and project AI review default to `false`; submitting a PR review when either is disabled returns `403` (`ai_review_disabled`) and makes zero outbound HTTP calls.
2. `ApiKey` is persisted encrypted with `dp:v1:`, never returned in `GET /api/v1/admin/ai-review/settings`, and omitted from audit logs. Changing `BaseUrl` without a new key returns `400`, and test-connection never sends the stored key to another `BaseUrl`.
3. SSRF guard rejects `http://` (when `AllowPrivateEndpoints=false`), rejects `169.254.169.254` unconditionally (also as an IPv4-mapped IPv6 address), rejects `http://` to a public address even with `AllowPrivateEndpoints=true`, connects to the address it checked, and disables HTTP redirects.
4. In `MetadataOnly` mode, a model response that quotes a 20-character or longer piece of the diff in every text field leaves no diff text in any table: `Explanation`, `SuggestedFix` and `FlaggedSnippet` are `null` and the title is replaced. In `FlaggedSnippets` mode (with project opt-in), content is stored with `ContentExpiresAt`, and `AiReviewCleanup` nulls it when it expires or is no longer allowed. `Dev` gets retained content under §3.1.5. `LicenseAuditor` alone never gets content.
5. The same diff with unchanged settings and SCA context returns `200 CachedHit` with 0 tokens, zero LLM calls, and does not count towards quotas. A new open CVE in the context, changed guidance or another model causes a new review.
6. Exceeding global monthly tokens, project monthly tokens, or project daily reviews returns `429` (`ai_review_quota_exceeded`) and logs `Outcome = QuotaExceeded`. Parallel requests cannot exceed a cap together.
7. Worker injects open project CVEs/added packages into the prompt, wraps diffs in per-request random delimiters, parses strict JSON findings, and gracefully marks malformed LLM output `Failed` (`invalid_model_output`), cut-off output `output_truncated` and a timeout `provider_timeout`.
8. Startup reconciliation marks stale `Queued`/`Running` reviews as `Failed` (`worker_restarted`).
9. A second push with a reworded title and shifted lines keeps the finding's ID and triage; two findings with the same file, category and CWE stay separate; a finding that is missing from the newest review stays in its triage state.
10. For three quick pushes on one PR, a queued older review ends `Skipped` (`superseded`) and never runs after a newer one.
11. An API key of another project gets `403` from both pipeline endpoints. `config` returns limits, scope mode, overrides and vulnerable packages to a pipeline key.

`AI-02` (`AiReviewCliTests`):

12. `tromba ai-review` collects `git diff` hunks within the limits from `config`, excludes `Test`/`DevOnly` components (portal overrides win) and binaries/lockfiles, scrubs test secret patterns (`[REDACTED_SECRET]`), and prioritizes SCA-linked and security-hotspot files.
13. CLI auto-detects Azure DevOps PR env vars (`SYSTEM_PULLREQUEST_PULLREQUESTID`, `SYSTEM_PULLREQUEST_SOURCECOMMITID`, `BUILD_REPOSITORY_ID`) and exits `0` with a warning on `400`, `401`, `403`, `404`, `429`, `5xx`, portal timeout and a missing merge base. With AI review off it uploads no code.

`AI-03` (`AzureDevOpsPrCommentTests`):

14. Completed review with `PostPrComments = true` enqueues one `AzureDevOpsPrComment` outbox message, also on a database upgraded from the old `Destination` rule. First delivery creates a summary thread with `<!-- tromba-ai-review -->` plus up to `MaxInlineComments` High-confidence inline threads; second delivery on a new commit, with reworded titles, updates the summary in place and adds no second thread for a known finding.
15. Zero findings on a PR with no prior Tromba thread posts no comment; after a previous Tromba thread the summary says that this review has no findings and reports omission counts without naming excluded files. A failed review updates an existing thread.
16. A request that names a repository other than the bound one posts nothing and returns a warning. `PostPrComments` without a binding is a `400`.
17. Model text with HTML, a link, an image, a mention and a forged Tromba marker is posted as inert text. Comments of other identities are never edited.
18. A dead-lettered comment shows `prCommentStatus = Failed`, and `Delivered` after a successful retry.

`AI-04` (`AiReviewTriageTests`):

19. `Dev` and `AppSecAuditor` can triage findings (`Confirmed`, `FalsePositive`, etc.), view precision metrics, and queue a work item via Outbox (idempotent, `409` on duplicate) that is really created on delivery.
20. A finding reported by five pushes counts once in the queue and in precision, and a `FalsePositive` stays one on the next push.

`AI-05`:

21. Frontend passes `npm run typecheck`, `npm test`, and `npm run build` after regenerating `frontend/src/api/schema.d.ts`. The Admin page asks for the key again when the Base URL changes.

`AI-06`:

22. Dev can inspect retained content across projects, see precision, triage and reopen findings, add notes and queue a confirmed ticket. Retention and expiry apply to the queue and review details.
23. Dev cannot accept risk, reopen an accepted finding or rewrite its note, even with a stale page. AppSecAuditor, Auditor and Admin retain those rights. Test the API and both UI views.
24. LicenseAuditor alone remains limited to project metadata. An explicit additional Dev role permits AI triage. Neither API keys nor this change confer general AppSec rights.

`AI-07`:

25. A Dev can propose and inspect guidance without changing operational settings or approving. AppSec Auditor, Auditor and Admin can decide. Exercise denied roles, stale revisions, simultaneous submissions, rejection, replacement, clearing, validation and metadata-only audit.
26. Inspect mock provider messages. Only current approved guidance from the selected project is sent, separate from the diff. Pending changes preserve cache hits. Approval changes cache identity and reservations, old review versions remain stable, and the CLI config excludes guidance.
27. Verify the settings and review detail screens, role gates, visible pending and active text, history, validation and approval actions.

`AI-08`:

28. Propose, approve, replace and clear profiles and component rules through the existing role gates. Verify validation, pending isolation, audit metadata, immutable history and a profile-only proposal.
29. Inspect a mixed PR with nested, shared-directory and unmatched paths. Each file gets only the appropriate checklist and instructions. Unused guidance stays out of the prompt. Changing an effective mapping invalidates the cache. A cache hit preserves the effective selection.
30. Check the settings preview and historical review details, including role restrictions. Projects without profiles retain AI-07 behavior.

`AI-09`:

31. Test a mixed Git PR, including exclusions, scope and budget omissions. Validate count identities and verify excluded content stays local. A skipped review has zero reviewed files and no provider usage.
32. Test old clients, old portals, historic rows, cache reuse with different omissions, truncated context, portal scope changes, guidance revisions and malformed reports.
33. Verify partial and unreviewed results in the UI and existing PR comments. Include a partial review with zero findings.

`AI-10`:

34. Confirm, fix and reopen a finding without losing precision. Reclassify it, correct a historical unknown, and verify total, project and model precision. Check invalid combinations, accepted-risk protection, audit and repeat pushes.
35. Verify the migration leaves ambiguous outcomes unknown. Verify recurring patterns respect the window, project and PR boundary. Drafting a suggestion preserves active guidance and requires explicit proposal and approval.

`AI-11`:

36. Global and project code context opt-ins default to `false`; submitting `codeContext` while disabled returns `400`. When enabled, `config` advertises `codeContextEnabled: true` and byte/entry caps.
37. CLI extracts bounded `EnclosingMethod`, `ClassDeclaration`, and `SecurityHelper` entries from committed Git blobs only, excludes tests/docs/secrets/untracked/unsafe paths, scrubs secrets before budgeting, drops oversized/over-cap candidates and reports omissions via `coverage.codeContextOmitted`.
38. Portal validates paths and limits, independently scrubs secrets, filters context for files dropped by `ScopeMode`, wraps context inside the per-request untrusted delimiter, includes it in token reservations and cache identity, blocks title leaks from context, discards findings targeting helper files or unchanged lines outside diff hunks, and surfaces omissions as `Partial` coverage in review details and existing PR comments without persisting raw context text.

`AI-12`:

39. Propose, approve, reject, and version labeled evaluation sets through role gates (`RequireAiReviewTriage` proposes/reads; only `RequireAppSecAuditor` approves/rejects). Reject pending/rejected set execution, unredacted secrets, invalid paths, and concurrent pending versions (`409`). Verify zero automatic reads or copies from retained `ai_review_findings`.
40. Deterministic scoring matches predicted findings against known expected findings (positive and negative cases) within line tolerance, yielding exact reproducible TP/FP/FN, precision, recall, F1, average/p95 latency, failure rate, and token cost per model.
41. Running a multi-model benchmark against an approved set sends equivalent prompt inputs to each model through the configured provider, handles partial/provider failures cleanly, keeps `ai_reviews`, `ai_review_findings`, and `ai_usage_logs` completely untouched, and reconciles interrupted runs as `Failed` (`worker_restarted`) on restart.

## 11. Out of Scope / Follow-ups

**Delivery of `AI-02`:** `tromba ai-review` reaches pipelines through CLI releases from this repository (`CLI-REL-HERE`, task `CLI-11`). `AI-02` can be built before `CLI-11`, but nobody can install it until then.

* GitHub and GitLab PR comment posters implementing `IPullRequestCommentPoster`.
* Optional CLI synchronous wait mode (`--wait`) with local SARIF export for teams without Portal PR comment access.
* Multi-model routing (e.g., cheap fast model for initial triage, stronger model for High/Critical verification).

## 12. As Built

AI-13 adds PredictionsJson for scored metadata and a separate process-local preview cache bounded to 1,000 entries at 16 KiB each. The benchmark form reads output settings and shows recorded limits. Existing results keep their original scores.

BUG-01 covers the ten benchmark regressions listed after §3.12. Benchmarks preserve predicted coordinates for scoring and use case-insensitive file matching. Invalid line ranges fail the case. Live review anchoring and path matching stay unchanged. Failed calls have no match counts in the UI, including historical failures. Existing successful results are not rescored. The shared prompt is built once per case within a run.

AI-12 implements §3.12 across backend, frontend, and docs. EF migration `AddAiReviewBenchmarks` adds `ai_benchmark_sets`, `ai_benchmark_runs`, and `ai_benchmark_results`. Evaluation sets follow an explicit proposal (`RequireAiReviewTriage`) and approval (`RequireAppSecAuditor`) lifecycle with immutable versioned `CasesJson`, canonical `CasesSha256`, secret/path validation, and zero automatic use of retained `ai_review_findings`. Admins launch multi-model comparison runs (`POST /api/v1/ai-reviews/benchmarks/runs`) executed by an isolated `AiBenchmarkWorker` (reconciling interrupted runs as `worker_restarted` on startup) using `ReviewPrompt.CreateForBenchmark`, `ReviewProvider` (without writing `ai_usage_logs` or live metrics), `ReviewOutput.Parse`, and deterministic 1-to-1 greedy scoring (`BenchmarkScoring`). The `/ai-reviews` **Model benchmarks** tab exposes set management (with an optional synthetic starter template), Admin run launching, side-by-side model scorecards, and per-case breakdowns. Verified with `AiReviewUnitTests` (31/31), `AiReviewBenchmarkTests` (3/3), frontend `typecheck`/`test` (43/43)/`build`, and a live Kilo.ai (`google/gemini-2.5-flash`) end-to-end benchmark run (`2/2` cases, `Precision=100%`, `Recall=100%`, `0` live usage tokens).

AI-11 implements §3.11 across the portal backend, embedded CLI, frontend UI, contract notes and docs. EF migration `AddAiReviewCodeContext` adds global `AllowCodeContext`/`MaxContextBytes`/`MaxContextEntries`, project `IncludeCodeContext`, and nullable `CodeContextEntriesIncluded`/`CodeContextEntriesOmitted`/`CodeContextBytes` on `ai_reviews`. The CLI (`ReviewCodeContextCollector` + `ReviewGit` via `ls-tree -r -z` and `cat-file blob`) extracts bounded `EnclosingMethod`, `ClassDeclaration`, and referenced `SecurityHelper` snippets strictly from committed `HEAD` blobs when enabled, excluding artifacts/secrets/tests and reporting omissions via `coverage.codeContextOmitted`. The portal enforces path and limit policy (`ReviewCodeContextPolicy`), drops context for files excluded by portal `ScopeMode`, scrubs secrets, places context inside the per-request untrusted delimiter, includes it in token reservation, cache key and title-leak checks, restricts findings to submitted diff hunks when code context is present, and surfaces omissions as `Partial` coverage in the UI and existing Azure DevOps PR summaries without storing raw context text. Live end-to-end verification against Kilo.ai (`google/gemini-2.5-flash`) also tightened the prompt's JSON object instruction (`{"findings": [...]}`) and added optional markdown fence unwrapping and nullable `endLine` handling in `ReviewOutput`.

AI-10 implements §3.10. The migration preserves explicit verdicts and leaves ambiguous outcomes unknown. The queue and project detail share validation controls. The suggestion link selects a fixed template or validated CWE number. Adding it to a draft keeps the active fields, profile and component rules. If the combined text exceeds the limit, the reviewer must edit the instructions manually.

AI-09 implements §3.9. The embedded CLI sends aggregate counts to supporting portals. Project history, details and existing Azure DevOps summaries distinguish partial coverage from a full review. Coverage measures the inputs included in a successful result. Historical reviews retain unknown counts where evidence is missing.

AI-08 implements §3.8 with six built-in checklists and up to 20 component rules. The portal matches included files against its active manifest inventory. The provider receives one-based file numbers for each effective group and no manifest metadata in the guidance. Review details reconstruct the applied selection from the recorded revision and counts. Profiles and overrides follow the existing approval workflow.

AI-07 implements §3.7. Proposals use the latest revision number as their base, including rejected revisions. The portal shows the ten latest revisions plus the active version even if older. Removal is an approved empty revision. The provider receives the seven approved fields as JSON before the untrusted evidence. Projects without guidance keep their original cache identity.

`AI-01` implements the portal engine, settings, pipeline and review read APIs, metering, retention, recovery and cleanup. The generated portal API client includes these contracts.

`AI-02` implements `tromba ai-review` in the embedded CLI. It reads committed changes with Git, applies component and scope rules, scrubs secrets and fits complete file diffs to the portal budget. The CLI limits each Git command to 33,554,432 characters of output and 60 seconds. Larger inputs skip review with a warning. A published CLI still depends on `CLI-11`.

`AI-05` adds Admin AI Review settings and usage, project settings, review history, linked detail views and tours. Usage aggregates the UTC month and a separate 1–90 day trend. Cache rates exclude connection tests and quota denials. Project settings save Azure DevOps preferences. The cross-project queue, its tour, triage and work items remain with `AI-04`.

`AI-03` adds portal-driven Azure DevOps PR comment delivery via the Outbox: EF migration `AddAzureDevOpsPrCommentPat` adds `PrCommentPersonalAccessToken` (`text`, Data Protection encrypted, optional with fallback to `PersonalAccessToken`, requiring re-entry or explicit clear on organization URL change); `BackgroundJobs.sql` routes `AiPrReviewCompleted` to `AzureDevOpsPrComment` with an upgraded drop-column guard; `ReviewPrComments` enqueues comments atomically on `Completed`, `CachedHit`, and `Failed` reviews (including startup recovery) only when matching the bound repository and derives live `prCommentStatus` (`NotRequested | Queued | Delivered | Failed`) from `outbox_messages`; `IPullRequestCommentPoster` / `AzureDevOpsPrCommentPoster` renders the PR's newest finished review, updates its own `<!-- tromba-ai-review -->` summary in place, caps and deduplicates High-confidence inline threads (`<!-- tromba-ai-finding:<id> -->`), excludes `FalsePositive`/`RiskAccepted`, and sanitizes untrusted model text via `PrCommentSanitizer`. Regenerated `frontend/src/api/schema.d.ts` (+6 lines), updated `ProjectAiReviews.tsx`, `ProjectAiReviewSettings.tsx`, `AzureDevOpsCard.tsx`, tours, and `docs/ai-pr-review.md`. Verified by `PrCommentSanitizerTests` + `AiReviewUnitTests` + `ObservabilityTests` (26/26), `AzureDevOpsPrCommentTests` + `AiReviewEndpointTests` + `AiReviewWorkerTests` + `BackgroundJobsTests` (19/19), and frontend `typecheck`, `test` (36/36), and `build`.

`AI-04` introduced the cross-project AI review triage queue (`/ai-reviews`), precision metrics, and Azure DevOps work item creation for confirmed findings: `ReviewTriage` exposes `GET /api/v1/ai-reviews/findings` (paginated, filterable by project/status/severity/category/confidence, with 30/90-day precision metrics counting each deduplicated finding once under its first review's model), `PATCH /api/v1/ai-reviews/findings/{findingId}` (audited as `AiReviewFinding.Triaged`), and `POST /api/v1/ai-reviews/findings/{findingId}/work-item` (authorization updated by `AI-06`, requiring `Confirmed` status, idempotent `409` on duplicates, audited as `AiReviewFinding.WorkItemQueued`); `BackgroundJobs.sql` routes `AiReviewFindingTicket` to `AzureDevOps` with an upgraded drop-column guard; `AzureDevOpsConnector` creates the work item with HTML-encoded metadata and a portal link only (never copying `FlaggedSnippet`, `Explanation`, or `SuggestedFix`) and records `AiReviewFinding.WorkItemCreated`. Regenerated `frontend/src/api/schema.d.ts` (+283 lines), added `/ai-reviews` (`AiReviewTriagePage.tsx`, `AiReviewTriageControls.tsx`, `ai-reviews.tour.ts`), wired inline triage and work-item controls into `ProjectAiReviews.tsx`, and updated `docs/ai-pr-review.md` and `plan/ARCHITECTURE.md`. Verified by `PrCommentSanitizerTests` + `AiReviewUnitTests` + `ObservabilityTests` (26/26), `AiReviewTriageTests` + `AzureDevOpsPrCommentTests` + `AiReviewEndpointTests` + `AiReviewWorkerTests` + `BackgroundJobsTests` (21/21), and frontend `typecheck`, `test` (36/36), and `build`.

`AI-06` adds `RequireAiReviewTriage` for the queue, retained content, triage and confirmed work items. It includes explicit Dev claims and keeps the existing password change requirement. The API locks the finding before checking its current status and any requested change. Only AppSec Auditors, Auditors and Admins may accept risk or revise an accepted decision or note. A forbidden update returns `403` and leaves the finding and audit history unchanged. The queue and project detail use the same controls and show accepted findings as read-only to developers. Retention settings and the pipeline contract are unchanged.

Sightings preserve lines, severity and confidence. The title and triage belong to the shared finding. If a later report replaces its content for a different cache key, the older review no longer returns that content. This also applies when replaying a cached result. See [the operator guide](../../docs/ai-pr-review.md) for configured limits.
