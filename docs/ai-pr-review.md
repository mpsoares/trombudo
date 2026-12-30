# AI-assisted pull request review

Both the installation and the project start with reviews off. An Admin can enable the API for selected projects. The provider receives changed lines, nearby context, paths, organization guidance, approved project guidance, up to 20 relevant package and advisory entries, and—only when separately opted in—bounded code context snippets. Check the provider's data policy before enabling it. Redaction catches common credential patterns and can miss secrets. Review results are advisory and have no effect on scan findings or build gates.

Install a `cli-v<version>` CLI release (starting from `cli-v0.40.0`) from `https://github.com/mpsoares/trombudo/releases`, or run directly from `cli/` in this checkout.

## Set up reviews in the portal

1. As an Admin, open **Admin Console → AI Review** (`/admin/ai-review`). Enter the base URL, model, authentication and model parameters. **Test connection** sends a short prompt without code. A changed address needs a fresh key or explicit removal of the previous key. For a keyless provider, save the address with reviews disabled before testing.
2. Check the provider's data policy. Select **Metadata only** unless projects may retain flagged code, explanations and suggested fixes. Set the token cap, request limits and optional prices. Enable reviews and choose **Save AI Review settings**.
3. In the project, open **Settings & Onboarding → AI Reviews**. Enable the project, choose the scope and quotas and save. Snippet storage requires global permission. A previously saved project opt-in becomes effective again if the global policy allows it. To post Azure DevOps PR comments, bind the Azure DevOps project and repository ID, enable **Post PR comments**, and ensure an Azure DevOps connection with Code (Read & write) PAT scope is configured under **Admin Console → Integrations**.
4. Open **AI Reviews** in the project or follow a pipeline link to `/projects/{projectId}/ai-reviews/{reviewId}`. Select a review to check locations, severity, confidence and the PR comment delivery badge (`Not requested`, `Queued`, `Delivered`, `Skipped` with the reason, or `Failed`). **Not in latest review** means a subsequent successful review of this PR did not report the finding. Verify the fix in source.

To clear retained content across all projects, save **Metadata only** first, then choose **Purge all stored code and explanations now** and confirm. The purge also removes suggested fixes and shows how many findings were affected.

## Add project guidance

Open **Settings & Onboarding → AI review guidance** in the project. Developers, AppSec Auditors, Auditors and Admins can read and propose guidance across company projects. The provider, opt-in, quotas and retention controls remain Admin-only.

1. Choose **Propose guidance**. Describe the application purpose, technology stack, architecture, authentication, sensitive data categories and exposure. Use up to 500 characters per field. Each field is optional.
2. In **Custom review instructions**, describe the checks that matter to your project in up to 2,000 characters. For a billing service, for example, you could write “Check that every export verifies tenant membership. Flag changes that allow a user to export records for a different tenant.”
3. Choose **Submit proposal**. One proposal can wait for approval at a time. An AppSec Auditor, Auditor or Admin can compare it with the active version and choose **Approve** or **Reject**. Approval replaces all fields. Rejection leaves the active version in place. If someone else submitted a change first, review it before resubmitting.
4. Open **Recent versions** for the last ten proposals and their decisions. To stop sending project guidance, choose **Propose removal** and have the removal approved. The project keeps its version history, including rejected proposals, until project deletion.

**Keep credentials, personal records and source code out of these fields.** The portal rejects some common credential patterns. Guidance is configuration and persists independently of snippet retention and purges. The AI provider receives the approved text with future review requests. The CLI configuration, audit events and PR comments do not include a copy of the guidance.

Mandatory review rules and organization guidance take priority. Guidance can direct the model's attention but cannot change portal permissions, retention, review scope or CI gates. Review details show the revision selected at submission, including on cache hits. An approved change or removal starts a fresh cache entry. Queued work keeps the revision it started with. Pending and rejected proposals have no effect on token reservations or cache reuse.

### Choose review profiles and component overrides

In **Propose guidance**, select an optional **Project review profile**. Each built-in profile adds a checklist to the existing security review. There is no default selection. You can use a profile on its own or combine it with your project context and custom instructions.

| Profile | Focus |
| --- | --- |
| Web application | Output encoding, cross-site requests, session cookies and redirects |
| REST API | Object and operation authorization, input binding, data exposure and limits |
| Desktop application | Local credentials, files, updates and privilege boundaries |
| Financial application | Transaction authorization, currency, duplicates and audit integrity |
| Multi-tenant SaaS | Tenant identity, data access, caches, background jobs and exports |
| Infrastructure as Code | Exposure, permissions, secrets, encryption and deployment identities |

For a mixed project, choose **REST API** as the default. Under **Add component override**, select `client/package.json` and choose **Web application**. Add instructions such as “Check tenant membership before offering a download.” Only files matched to that manifest get the web checklist and local instructions. Project context and project-wide instructions still apply to every reviewed file.

- Use up to 20 active component manifests from the project's inventory. If none are available, first upload a scan with components. Each override needs a profile or instructions of up to 500 characters. Leave the component profile at **Use project default** to add instructions without changing the checklist.
- The portal uses the closest active manifest directory in its latest inventory. At the same level it prefers the exact manifest, then npm for JS, TS and Vue files or a non-npm manifest for other files, then path order. A nested component without an override uses the project default. Unmatched files also use that default. Keep the inventory current when adding or moving components.
- Submit and approve as for any guidance change. Removing a component from inventory stops its override from matching. A renamed manifest needs a new override. To remove an override, edit the guidance, choose **Remove override** and submit the replacement. **Propose removal** clears all project guidance after approval.
- On the review detail page, expand **Project guidance** to see the applied checklists, instructions and counts of included files. These reflect the selection at submission, including for cache hits. Counts do not measure how thoroughly the model examined each file. Older reviews may have project text without component counts.

## Understand review coverage

Open **AI Reviews** on the project and select a review. Coverage describes the inputs available for a successful assessment. It cannot measure how thoroughly the model considered each line.

| Coverage | Meaning |
| --- | --- |
| All changed files | Every reported changed file was included, with no known budget or package context omissions. |
| All eligible files | The CLI excluded some changes before budgeting and the review covered all eligible files. |
| Partial coverage | The file budget, portal scope or package context limits omitted some input. Check the breakdown even if there were zero findings. |
| Coverage unknown | An older client or historical review lacks enough information to verify coverage. A known omission still shows partial coverage. |
| Pending | The review is queued or running. |
| Not reviewed | A skipped or failed request has no completed assessment. |

The CLI counts files in the committed Git diff. Each file is counted once. Unavailable includes binary changes, changes without usable hunks and unsafe paths. The CLI then excludes filtered artifacts, non-production files and changes outside its configured scope. The remaining files are eligible. Subtract the files skipped by budget to get the submitted count. The portal checks scope again, so the final number can be smaller if settings changed. A cache hit reuses the result and reports the current submission's counts.

For example, if six files changed, three were excluded by the CLI and one exceeded the budget, the portal can review at most two of three eligible files. Check the omitted changes separately before relying on the result.

The CLI reports added packages beyond its 500-entry limit. The portal reports how many relevant package and advisory entries it selected and how many exceeded its 20-entry limit. When intelligent code context is enabled, the portal also reports how many code context snippets (and bytes) were included and how many were omitted by caps or portal scope filtering. These counts describe separate stages. A partial review can cover every eligible file and still lack package or code context. The portal retains aggregate counts without collecting excluded paths or storing raw context snippets.

## Enable intelligent code context

By default, the CLI sends only unified diff hunks (`--unified=5`). An Admin can optionally allow bounded code context so the model can see surrounding authorization attributes, method bodies, and referenced security helpers without sending the entire repository.

1. In **Admin Console → AI Review**, enable **Allow opt-in intelligent code context** under **Privacy & retention**. Under **Budgets & limits**, tune **Maximum code context bytes** (default `16,384`, max `262,144`) and **Code context snippets per review** (default `10`, max `50`), then save.
2. In the project's **Settings & Onboarding → AI Reviews**, enable **Include bounded code context** and save. Both global and project toggles must be enabled before the CLI collects or uploads code context.
3. When enabled, `tromba ai-review` reads committed Git `HEAD` blobs only (never uncommitted worktree files) and collects up to the configured limits in priority order:
   * **Enclosing methods** (`EnclosingMethod`): enclosing method/function blocks (including leading attributes/decorators) for changed hunks not already fully contained in the diff.
   * **Class declarations** (`ClassDeclaration`): enclosing type headers (attributes, base types, fields and DI constructor signatures, capped at 30 lines).
   * **Security helpers** (`SecurityHelper`): production source files whose paths match security helper keywords (such as auth, policy, guard, sanitizer, validator, crypto, session, tenant, middleware) and that are referenced by the diff or enclosing methods.
4. Excluded artifacts (`.env*`, private keys, docs, lockfiles, binaries, minified/generated files, `.git/`) and test/dev-only paths are never collected or accepted. Both the CLI and portal scrub secret patterns before budgeting and prompting.
5. Code context is wrapped inside the same per-request random untrusted delimiter as the diff, counted in token reservations and cache keys, never persisted in PostgreSQL or logs, and never allowed to expand findings beyond changed diff hunks (findings on helper files or outside submitted diff hunks are discarded). Any omitted context entries surface as **Partial coverage** in project review details and existing Azure DevOps PR summary comments without naming excluded paths.

Details show the prompt version and organization guidance revision. Existing organization guidance starts at version 1 when the portal is upgraded. Only changes to the guidance text advance the counter. Earlier review rows keep unknown values. Project guidance has its own approval history and version.

## Read usage

**Review usage** and `GET /api/v1/admin/ai-review/usage?days=30` show actual recorded tokens for the current UTC month. The cap also accounts for in-flight reservations when accepting requests. The trend covers 1–90 UTC days including today, independently of the monthly totals. Connection tests and deleted projects share a row. Cache hit rate divides hits by logged reviews, including failures and excluding tests and quota denials. Missing prices can make estimates incomplete. A dash means no estimate or rate is available.

## Set up the provider

1. As an Admin, read `GET /api/v1/admin/ai-review/settings`. Save with `PUT` to the same URL. Use a full settings document because omitted options take defaults. Keep `enabled` false while testing. A minimal example follows.
2. Supply `apiKey` through your secured administration client. GET returns only `hasApiKey`. Omitting the key or sending null keeps it. Use `clearApiKey: true` to remove it. Changing the base URL requires a fresh key or an explicit clear. Keep the installation's Data Protection key ring persistent.
3. Send `{}` to `POST /api/v1/admin/ai-review/test-connection`. The probe sends no code and limits output to 16 tokens. Check `ok`, `model`, `latencyMs` and `error`. A draft with a different base URL needs its own key. Probe tokens count toward global usage.
4. Save the settings again with `enabled: true`. Then use `PUT /api/v1/projects/{id}/ai-review/settings` with the project settings below. Use the project UUID here and its slug in pipelines.

```json
{
  "enabled": false,
  "baseUrl": "https://provider.example/v1",
  "model": "deployment-name",
  "authHeaderName": "Authorization",
  "outputTokenParameter": "max_tokens",
  "temperature": 0,
  "snippetRetentionMode": "MetadataOnly",
  "monthlyTokenLimit": 2000000
}
```

The portal appends `/chat/completions` and expects JSON object output. Use `max_completion_tokens` where required and set `temperature` to null to omit it. Authorization uses Bearer. Custom headers send the key directly.

* For [Azure OpenAI deployment URLs](https://learn.microsoft.com/en-us/azure/foundry/openai/reference?view=foundry-classic), use `https://<resource>.openai.azure.com/openai/deployments/<deployment>`, the deployment name as model, `api-key` as header and the supported API version in `apiVersionQuery`.
* For [Ollama](https://docs.ollama.com/api/openai-compatibility), use a reachable address such as `http://ollama:11434/v1` and an installed model supporting JSON output. Set `AiReview__AllowPrivateEndpoints=true` on the backend only for trusted internal deployments. Plain HTTP requires all resolved addresses to be local or private. Prefer HTTPS. The default allows only public HTTPS. The client disables redirects, proxies and cookies and blocks link-local metadata addresses in both modes.

Example project settings follow. The default scope accepts all submitted files. `HotspotsAndDepsOnly` excludes files marked General.

```json
{
  "enabled": true,
  "scopeMode": "AllProdChanges",
  "storeFlaggedSnippets": false,
  "dailyReviewLimit": 20,
  "monthlyTokenLimit": 100000
}
```

## Submit a pull request

Use a project-scoped pipeline key. Store it as a secret pipeline variable and make the portal URL and project slug part of the trusted pipeline configuration. Only run this step for PRs that are allowed to use that credential and send code to the provider.

The Azure Pipelines example assumes the agent has a build of Tromba that includes `ai-review`. The command detects the PR ID, repository ID and name, source branch, target branch and source commit from Azure Pipelines. It uses the PR's source SHA for the review even when the checkout is a merge commit.

```yaml
steps:
  - checkout: self
    fetchDepth: 0
  - script: tromba ai-review
    displayName: Submit advisory PR review
    condition: and(succeeded(), eq(variables['Build.Reason'], 'PullRequest'))
    env:
      TROMBA_PORTAL_URL: $(TrombaPortalUrl)
      TROMBA_PORTAL_PROJECT: $(TrombaProjectSlug)
      TROMBA_API_KEY: $(TrombaPipelineKey)
```

For a local review, set the same three environment variables and run `tromba ai-review --target-branch origin/main` in the repository. To use the embedded source build, run `dotnet run -c Release --project cli/src/Tromba.Cli -- ai-review <repository> --target-branch origin/main` from this checkout. See `tromba ai-review --help` for metadata overrides and the per-request timeout.

The CLI checks [project configuration](../contracts/2026-12-28-ai-pr-security-review.md) first. If enabled, it collects committed changes from the merge base to HEAD with five context lines. It ignores uncommitted changes, binary files, lockfiles, generated files, images, documentation and test or development components. Portal component overrides take precedence. Review the changes before submitting. Scrubbing common secrets cannot guarantee that every sensitive value is removed.

Files linked to changed or vulnerable packages get priority, followed by security-sensitive changes, then other production files. The CLI fits complete files within both limits and reports the count skipped by budget. `HotspotsAndDepsOnly` leaves out the last group. With coverage support on both sides, the portal records a skipped review in either mode when no files qualify or none fit the budget.

If Git cannot find a merge base, make sure the target ref is available locally and fetch full history. Disabled reviews, Git failures, timeouts and portal errors print a warning and exit 0. Incorrect command-line usage exits 2. A queued response confirms submission only.

No Azure DevOps PAT or GitHub credential is needed for review submission. For GitHub Actions see [GitHub](github.md#post-review-comments).

## Post Azure DevOps PR comments

Comments go to the provider that an Admin selected under **Integrations & System**. This section applies when that is Azure DevOps. For GitHub see [Post review comments](github.md#post-review-comments).

1. As an Admin, configure an Azure DevOps integration (global default or project override) under **Admin Console → Integrations**. Supply a PAT with [PR thread write access](https://learn.microsoft.com/en-us/rest/api/azure/devops/git/pull-request-threads/create?view=azure-devops-rest-7.1) (`vso.code_write`) either in the optional **PR Comment PAT** field (preferred when keeping work-item and PR scopes separate) or in the main PAT field. Changing the organization URL requires re-entering or clearing stored PATs.
2. In the project's **Settings & Onboarding → AI Reviews**, enable **Post PR comments** and set both **Azure DevOps project** and **Repository ID** (matching `BUILD_REPOSITORY_ID`). Both fields are required when PR comments are enabled. Choose the minimum inline severity (default `High`) and inline thread cap (default `5`, or `0` for summary only).
3. When a review ends (`Completed`, `CachedHit`, or `Failed`) for a pull request matching the bound repository, the portal enqueues an `AzureDevOpsPrComment` outbox message. Submissions naming a different repository still run the review, return a `repository_mismatch` warning, and post nothing.
4. On delivery, the portal always renders the PR's newest finished review:
   * Maintains one summary thread marked `<!-- tromba-ai-review -->` (updated in place on re-pushes; edits only comments authored by the PAT's own identity).
   * Posts nothing when a PR has zero findings and no prior Tromba thread. Updates an existing thread when a later review finds no issues (reporting omission counts without naming excluded files or claiming fixes) or fails.
   * Posts at most `maxInlineComments` inline diff threads per PR for `High`-confidence findings meeting the severity threshold, deduplicated by finding ID (`<!-- tromba-ai-finding:<id> -->`) and excluding `FalsePositive` / `RiskAccepted` findings.
   * Sanitizes all untrusted model text, file paths, and package names (HTML-encoded, links/images/tables neutralized, `@`/`#`/`!` mentions broken, forged Tromba markers stripped). Under `MetadataOnly`, comments omit explanations and suggested fixes.
5. Delivery status is derived live from the Outbox (`Not requested`, `Queued`, `Delivered`, `Failed`; for GitHub also `Skipped` with the reason). If delivery fails permanently (e.g., expired PAT or missing `vso.code_write` scope), fix the token and retry the dead-lettered `AzureDevOpsPrComment` message under **Admin Console → Operations**.

## Triage findings and create work items

1. As a `Dev`, `AppSecAuditor`, `Auditor` or `Admin`, open **AI Review Triage** (`/ai-reviews`) or any project review detail page (`/projects/{projectId}/ai-reviews/{reviewId}`). These roles can triage findings across all projects in the company. A user with only the `LicenseAuditor` role can see review metadata on project pages.
2. Filter the queue by project, triage status, severity, category, or confidence. Each finding is deduplicated per pull request across pushes and appears once in the queue with its sighting count.
3. Confirm a finding, mark it as a false positive or fixed, or reopen it. Add an optional note of up to 1,000 characters. Only an `AppSecAuditor`, `Auditor` or `Admin` can accept risk or change an accepted finding, including its note. Developers can filter for **Risk accepted** and read the decision. Decisions persist across pushes on the same PR. PR comment summaries omit false positives and accepted risks.
4. Check **Validation** when you save a decision. Confirming an issue or marking it as a false positive sets its validation outcome. Fixing, reopening or accepting risk keeps a confirmation. Withdrawing a false positive resets validation to **Unknown** unless you confirm the issue. For open, fixed and accepted findings, you can correct the validation outcome independently. The same risk acceptance restrictions apply.
5. Once the triage status is `Confirmed`, select **Create Work Item** (`POST /api/v1/ai-reviews/findings/{findingId}/work-item`) to enqueue an idempotent `AiReviewFindingTicket` outbox message (`409` if already queued or linked). Outbox delivery creates the Azure DevOps work item or [GitHub issue](github.md) with metadata and a portal deep-link only — `FlaggedSnippet`, `Explanation`, and `SuggestedFix` are never copied into tickets.

### Read precision and recurring false positives

Precision is the number of confirmed issues divided by the total confirmed and false-positive findings. Select 30 or 90 days to include findings first reported in that window. The project filter applies to the metrics. The other queue filters only change the findings list. Every finding counts once under the first review’s model, even after repeat pushes or cache hits.

For example, one confirmed issue that has since been fixed and two false positives give 33% precision. Unknown outcomes are excluded. A dash means no finding in the window has been validated. On upgrade, only existing **Confirmed** and **False positive** decisions establish an outcome. You can validate an older fixed issue without reopening it. Workflow counts can overlap validation counts.

**Recurring false positives** shows up to ten patterns with the most distinct pull requests. At least two PRs in a project must have false positives with the same category and CWE, or the same advisory ID if no CWE is present. Branch-only reviews do not qualify. Review the matching project’s false positives before deciding whether more context would help.

Select **Review guidance suggestion** to preview a check in project settings. **Add to editable draft** appends the suggested check to the current instructions and keeps the other fields, profile and component rules. Edit the draft and select **Submit proposal**. Only an AppSec Auditor, Auditor or Admin can approve the change. Until then the current guidance remains active. Suggestions never hide findings or copy notes or snippets into a prompt.

## Benchmark models against labeled evaluation sets

Open **AI Review Triage** (`/ai-reviews`) and switch to the **Model benchmarks** tab to compare candidate models on equivalent inputs without affecting live review metrics or token budgets.

1. **Propose a labeled evaluation set:** Any `Dev`, `AppSecAuditor`, `Auditor` or `Admin` can propose a named set containing 1–50 labeled cases (positive cases with expected `filePath`, line range, `category`, and optional `cweId`, plus clean negative cases with `expectedFindings: []` to measure false positives). Every case must include an `expectedFindings` array. Use **Load synthetic starter template** for an immediate OWASP/CWE starting point. Proposals are immutable once submitted, reject unredacted secrets and disallowed paths, and never import retained PR snippets automatically.
2. **Approve the set:** Only an `AppSecAuditor`, `Auditor` or `Admin` can explicitly **Approve** or **Reject** a pending version. Proposing an existing name creates the next version once no pending version exists.
3. **Run a model comparison:** An `Admin` selects an **Approved** evaluation set and lists 1–5 models (with optional per-million input/output USD pricing). Enter one model per line with up to two optional prices, for example `model-a,0.30,2.50`. Use a decimal point and separate columns with commas. Each case uses identical system and user messages across all models in the run, with a fresh delimiter for each case. The portal uses the configured provider and encrypted key.
4. **Read results:** Predicted findings are scored deterministically 1-to-1 against expected findings within a 10-line proximity tolerance. The scorecard reports **Precision**, **Recall**, **F1**, **Avg / P95 Latency**, **Failure rate**, **Tokens**, and **Estimated cost** per model, with an expandable per-case breakdown. Benchmark runs persist only in `ai_benchmark_runs` / `ai_benchmark_results` and never write to `ai_reviews`, `ai_review_findings`, or `ai_usage_logs`.

The form uses the output token limit and parameter from AI Review settings. The scorecard shows the limit recorded for each model, including historical runs. Prompt v2 asks for CWE strings such as `CWE-89`. The shared parser also accepts positive integer IDs up to six digits.

Expand the case breakdown and open **Case details** to compare paths, line ranges, categories and CWEs. A dash means the response could not be scored. A successful response with no predictions shows zero. Older results lack prediction details and cannot be replayed from stored responses.

Admins can check **Keep scrubbed response previews for this run** before starting. Open **View scrubbed response** in a case to inspect up to 16 KiB of assistant text, including partial output when available. Previews can contain evaluation code. Secret detection is best effort. Only Admins can read previews. They stay in the API process for up to 24 hours, with room for 1,000 responses. A full cache, a restart, a different API instance, a purge or a missing provider message can make previews unavailable. The admin content purge also clears the local preview cache. Live PR responses never enter this cache.

**How to interpret the scorecard**

- The scorer compares paths without regard to capitalization and measures the distance from the model’s original line range. A prediction more than ten lines away cannot match a label merely because the portal could move it to the nearest diff hunk. Live PR comment locations are unchanged.
- Only successful cases contribute to true positives, false positives and false negatives. An unsuccessful provider call counts toward the failure rate. The breakdown shows a dash for its match counts. The case fraction is successful calls divided by all finished calls.
- F1 is zero if there were misses or false positives and no matches. A dash means there were neither predictions nor expected findings among successful cases.
- Expanded results refresh until their final case arrives. Estimates below one cent use six decimal places, so small positive costs stay visible.

Previously recorded matches retain their original scores. Start a new run to compare models with the corrected location matching.

## Read results and manage retention

Use `GET /api/v1/projects/{id}/ai-reviews?page=1&pageSize=20` and `GET /api/v1/ai-reviews/{reviewId}`. The detail response pairs each finding with `hasContent` and `inLatestReview`. A missing finding on a later push keeps its triage state. A newer report can replace the title and content of a shared finding. Earlier sightings preserve the original lines, severity and confidence.

The portal processes full input in memory. In `MetadataOnly`, it discards explanations, fixes and code. To keep them, set the global mode to `FlaggedSnippets` and enable `storeFlaggedSnippets` for the project. Enabling retention lets `Dev`, `AppSecAuditor`, `Auditor` and `Admin` users throughout the company read that project’s unexpired snippets, explanations and suggested fixes. Each flagged hunk is capped at 4,096 UTF-8 bytes. Set `snippetRetentionDays` to 1–365 (default 30). Reusing a cached result never extends the original expiry.

Expired or disallowed content is hidden and cleared by `AiReviewCleanup` every 24 hours. Configure `BackgroundJobs__AiReviewCleanup__Enabled` and `BackgroundJobs__AiReviewCleanup__IntervalHours` or run it from Admin jobs. To remove all stored content immediately, an Admin can call `POST /api/v1/admin/ai-review/purge-snippets`. Disable storage first to prevent new content. The purge preserves metadata and returns the number of findings cleared.

## Limits and troubleshooting

* The global monthly budget defaults to two million tokens. Project monthly limits are optional. Days and months use UTC. Each in-flight request reserves one token per three prompt bytes rounded up, plus the output limit. Leave room for concurrent requests. Reported usage replaces the estimate even for failed calls. Optional `inputCostPerMillionUsd` and `outputCostPerMillionUsd` estimate cost.
* Defaults are 40,960 diff bytes, 15 files and 4,000 output tokens. The maximums are 1 MiB, 500 files and 128,000 output tokens. Increase the output allowance if reviews end in `output_truncated`. Invalid model JSON yields `invalid_model_output`.
* A cache hit costs zero tokens and bypasses quotas. Changes to model, guidance or injected context can cause a cache miss. Check 429 responses for quota exhaustion or a full queue.
* `AiReview__QueueCapacity` defaults to 64, `AiReview__MaxConcurrency` to 2 and `AiReview__RequestTimeoutSeconds` to 120 per attempt. Keep one backend replica. A newer push can supersede a queued review. Restarting loses pending input and marks interrupted reviews `worker_restarted`. Submit again on the next pipeline run.
