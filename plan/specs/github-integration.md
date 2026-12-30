# GitHub Issues and pull request comments (`GH-01`)

Status: partial
Scope: `[backend]` `[frontend]` `[cli]` `[docs]`
Depends on: A6, A7, AI-PR-REVIEW, AI-PR-CONTENT, AI-DEV-TRIAGE, MONO-01, GH-PROVIDER
Locks: implementation only, `migrations`, `openapi-client`, `portal-contract`, `cli-flags`, `route:/admin`, `route:/ai-reviews` and affected project routes
Contract impact: yes, `POST /api/v1/projects/{slug}/pr-reviews` in `contracts/README.md`. Add `contracts/YYYY-MM-DD-github-pr-reviews.md` on implementation.

**Baseline (2026-12-30, main at 9500014)**

* One installation and database serve one company. `IntegrationsEndpoints.cs` and `AzureDevOpsConnector.cs` support a global Azure DevOps configuration and project overrides. Ordinary findings have a `WorkItemId` and can derive links from today's settings. System advisories and AI findings also store URLs.
* `BackgroundJobs.sql` derives outbox destinations from event types and payloads. `OutboxDispatcherService.cs` selects Azure explicitly. `ReviewPrComments.cs` checks Azure bindings before enqueueing. Adding a second `IPullRequestCommentPoster` alone would leave these paths unchanged.
* `cli/src/Tromba.Core/Portal/PortalReview.cs` labels an explicit PR ID as Azure DevOps. The existing upload already carries provider, repository, PR and commit fields.

## 1. Objective

An Admin selects one company provider for both tickets and AI review comments. A GitHub company can file an issue where developers work or route sensitive findings to a central backlog. Comments stay with the reviewed code. Ship both workflows together.

## 2. Scope

* Portal Integrations, AI review admission and delivery, watchlist, affected finding projections, persistence, generated client, UI, tests and guides. Pair with a separate CLI task for `ai-review` and its tests under the shared contract lock.
* Support github.com including Enterprise Cloud hosted there. Exclude custom domains, Enterprise Server, repository import, sign-in, two-way status sync, GitHub Projects boards, Checks, SARIF uploads and changes to standalone `tromba ado`.
* Leave advisory data feeds, email, Teams, scanner policy and AI model selection independent of this setting.

## 3. Rules

### Company selection

Allow `None`, `AzureDevOps` or `GitHub`. Only the active provider may receive writes. Projects can disable features and configure destinations within that provider. No per-project provider selector, dual writes or fallback on errors. Keep Azure project overrides intact. Configuring or testing an inactive connection never activates it.

### Where work goes

| Example for company Acme | New issue | AI PR comments |
| --- | --- | --- |
| Payments binds `acme/payments`, default routing | `acme/payments` | `acme/payments` |
| Shop binds `acme/shop`, selects Central | `acme/security` | `acme/shop` |
| Inventory-only project explicitly selects Central | `acme/security` | Unavailable |
| Company watchlist advisory | `acme/security` | Unavailable |

* Admin binds one source repository per project. Issue target is `Source` (default), `Central` or `Disabled`. One optional company central repository. Missing required binding blocks the action. Never infer a destination from a scan, git remote, project slug or PR payload.
* Preserve existing eligibility, roles and SLA content for single and shared findings, automatic alerts, incident tickets, confirmed AI findings and watchlist advisories. Automatic creation and PR posting require independent opt-ins. Start GitHub automation off. A company advisory without Central remains visible without an outbound ticket. Explain missing configuration before enabling automation.
* Preserve current grouping restrictions. Reject a shared request spanning different destinations before any write. Incident preview lists each project's target and groups. Revalidate at approval and delivery. A shared ticket uses the earliest applicable SLA. An existing link wins even after switching providers.

### PR delivery

* Preserve AI global and project opt-ins, quotas, retention, triage permissions and advisory-only behavior. Explicitly enable GitHub comments on a bound project. Require provider, numeric repository ID and positive PR number. Mismatch allows review with a warning and no post. Include provider and repository identity in cache, deduplication and delivery keys.
* At delivery resolve the bound repository and fetch the PR from GitHub. Verify base repository ID, open state and current head SHA against the review. Skip stale, closed or mismatched reviews with a visible reason. Never post to the fork. First release skips fork PRs.
* Via `GitHubPrCommentPoster`, update one bot-owned summary per project, repository and PR across commits. Preserve coverage, partial-review warnings and safe failure summaries on Completed, CachedHit and Failed. Respect severity and inline cap (zero means summary only). Only comment on verified changed lines at the reviewed SHA. Deduplicate per commit and finding. Include unplaceable findings in summary counts. Never edit human comments.

### Changing provider

* Admin previews affected projects, missing bindings, outstanding deliveries and existing links before confirmation. Serialize switches against outbound writes. Block while a send is in flight. Increment routing revision on change. Recheck it before sending, including manual retries. Park obsolete queued work visibly with `destination_changed`. Switching back does not revive it. Require fresh approval for a new destination.
* Preserve past tickets, including closed ones. No bulk migration, automatic duplicates or rewriting old URLs. Keep inactive settings manageable for rollback. Explicitly allow credential removal. Disabling integrations leaves scanning and portal triage available.

## 4. Data Model

Proposed EF migration. Use the existing company database boundary.

* `integration_provider` singleton (`Id smallint PK CHECK (Id=1)`, `Provider varchar(24) NOT NULL DEFAULT 'None'`, `Revision bigint NOT NULL DEFAULT 1`, `CentralRepositoryId bigint NULL`). Initialize AzureDevOps when any Azure configuration exists, including project-only installations. Honor existing disabled settings. Otherwise initialize None.
* `github_project_bindings` (`ProjectId uuid PK FK Projects`, `RepositoryId bigint NULL`, `IssueTarget varchar(12) NOT NULL DEFAULT 'Source'`, `PostPrComments boolean NOT NULL DEFAULT false`). Reuse existing severity/cap controls and mirror Azure auto-create fields and defaults independently. Store verified owner ID and display name alongside each bound repo ID. Refuse transfers until rebound.
* Add nullable `WorkItemProvider varchar(24)`, `WorkItemRepositoryId bigint` and where absent `WorkItemUrl text` to findings, AI findings and system advisories. Keep `WorkItemId` for compatibility. Store GitHub issue number as a string. Many findings can share one link. Backfill legacy IDs as AzureDevOps. Keep known URLs, show ID only where original destination cannot be established.
* `github_deliveries` (`DeliveryKey text PK`, `RepositoryId bigint NOT NULL`, `State varchar(24) NOT NULL`, `RemoteId bigint NULL`, `UpdatedAt timestamptz NOT NULL`) records claims and uncertain sends. Never persist comment bodies here. Update generated destination logic and its upgrade guard in `BackgroundJobs.sql` separately from EF.

## 5. Endpoints

Under `/api/v1`. Return ProblemDetails for errors. New Admin settings writes require the expected revision. Return 400 invalid input, 404 unknown project, 409 stale revision or blocked switch, 502 sanitized upstream failure.

* `GET` and `PUT /integrations/provider`, `POST /integrations/provider/preview` (RequireAdmin). Return 200 with selection, revision and impact counts. PUT requires confirmation of the previewed revision and target.
* `GET` and `PUT /integrations/github`, `POST /integrations/github/test` (RequireAdmin). Return 200 with redacted configuration, verified identity and capability checks. Test reads metadata only and reports unverified write access explicitly. No test issue or comment.
* `GET` and `PUT /integrations/github/projects/{id}` (RequireAdmin). Return 200 with source, target choice, effective destinations and automation settings. Keep `PUT /projects/{id}/ai-review/settings` (RequireAdmin) provider-aware with a single stored GitHub posting toggle.
* Keep `POST /findings/{findingId}/work-item`, `/findings/work-items`, `/findings/work-items/preview` and `/system-advisories/{id}/work-item` (RequireDev). Preserve success codes and add provider and canonical links to responses and read models. Preserve Azure link bases for compatibility. Return 409 on conflicting targets or uncertain delivery.
* Keep `POST /incidents/preview` (RequireDev), `POST /incidents/respond` (RequireAdmin) and `POST /ai-reviews/findings/{findingId}/work-item` (RequireAiReviewTriage) with existing response semantics. Resolve destinations server-side.
* `POST /projects/{slug}/pr-reviews` (RequirePipeline) already accepts `GitHub`. Document decimal base repository ID and PR number as strings, owner/name for display and exact PR head SHA. Preserve Azure and Unknown. No new required JSON fields. Release Portal first.
* CLI `ai-review` reads GitHub Actions pull_request event metadata via GITHUB_EVENT_PATH when GITHUB_ACTIONS=true. Add `--provider GitHub|AzureDevOps` for explicit CI use. Reject contradictory metadata. Collect the diff from the checked-out head against the fetched base, never label the synthetic merge commit as head. Fail before upload if head and checkout disagree. Preserve existing Azure behavior. Document trusted same-repository CI with scoped pipeline keys and no secrets in fork jobs.

## 6. Background Jobs

Reuse the existing dispatcher, schedule, dead letters and Admin retry. No new job. Snapshot provider, repository ID and revision on enqueue. Map GitHub ticket events to `GitHubIssue` and review events to `GitHubPrComment`. Untagged legacy Azure events remain Azure only. Preserve internal events and unrelated destinations.

Use the same issue service for manual and queued requests. Serialize overlapping finding sets, recheck links and persist a claim before outbound HTTP outside transactions. Use a stable marker derived from company, repository, operation and sorted subject IDs. Reconcile against bot-authored issues including closed ones, excluding PRs. After a lost response or crashed send, recover a unique match or require manual reconciliation. Never blindly repeat a possibly successful POST. Respect Retry-After and rate limits. Surface revoked access and missing repositories without revealing payloads.

## 7. UI

On `/admin/integrations` show the company selector, connection check, central repository, project mappings and switch preview. Show loading, unconfigured, inaccessible and disabled states separately. Admins see setup actions. Other authorized users see the resolved destination before creation and a reason when blocked. Label GitHub links `owner/repo#123` and Azure links by work item ID. Update findings, incident preview, watchlist, AI Reviews, dead letters and diagnostics. Regenerate the TypeScript client.

## 8. Audit, Security & Observability

Use one company-managed GitHub App installation with selected repositories. Store `AppId bigint`, `InstallationId bigint` and Data Protection encrypted `ProtectedPrivateKey text` as nullable fields on the singleton. Require all three for activation. Support write-only replacement and removal. Mint short-lived installation tokens in memory restricted to the destination and operation. Require repository metadata read, Issues write for tickets and Pull requests write for PR comments. No user PAT or advisory-feed token reuse.

Private repositories are the default. For each public destination require explicit Admin consent separately for Issues and PR comments. Show the repository and a sample of exposed fields before confirmation, including the risk of publishing unpatched findings. Store consent in `github_public_consents` keyed by (`RepositoryId bigint`, `Operation varchar(16)`) with `OwnerId bigint`, `Actor text` and `GrantedAt timestamptz`, all required. Audit grants and revocations as `GitHub.PublicConsentChanged`. Recheck before every write, including automated delivery. Invalidate on installation change, transfer, removal, observed visibility change or revocation. Block pending sends on revocation. A public central repo needs its own Issues consent. Never disclose private source repo names or internal URLs in public output. Use a reduced public template with advisory ID, package and remediation for dependency issues, and severity, category and location for AI results. Exclude internal project, owner and SLA details from public posts. Block unknown or internal visibility in this release.

Restrict outbound requests to api.github.com with redirects disabled. Verify installation membership, repository ID, owner, current visibility and capability before writes. Block archived repos and disabled Issues for tickets. Never publish raw diffs, prompts, snippets, model explanations, suggested fixes or secrets. Escape untrusted Markdown and suppress mentions. Use trusted GitHub links only.

Audit `Integration.ProviderChanged`, `GitHub.ConnectionChanged`, `GitHub.BindingChanged`, `GitHub.IssueCreated` and `GitHub.PrCommentUpdated` with actor, target IDs and result. Keep provider, operation and outcome as bounded metric labels. Exclude credentials, headers, raw provider errors and bodies from logs, audit, outbox and diagnostics.

API references include [installation tokens](https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/generating-an-installation-access-token-for-a-github-app), [Issues](https://docs.github.com/en/rest/issues/issues), [summary comments](https://docs.github.com/en/rest/issues/comments) and [inline reviews](https://docs.github.com/en/rest/pulls/comments).

## 9. Docs to Update

At implementation update `docs/ai-pr-review.md`, `docs/background-jobs.md`, `docs/README.md`, `plan/ARCHITECTURE.md` and the contract note. Add `docs/github.md` covering setup, permissions, GitHub Actions example, central routing, troubleshooting and rollback.

## 10. Acceptance Criteria

1. `IntegrationProviderTests` upgrades global, project-only, disabled and empty Azure fixtures. Existing Azure flows pass. Direct API calls cannot bypass selection. Switching during delivery is blocked. Old retries never reach the new provider.
2. `GitHubIssueTests` exercises the routing table, shared tickets, concurrent manual and automatic creation, lost responses, closed issues, incident approval drift, watchlist and AI ticket privacy. Identical issue numbers in different repos link correctly.
3. `GitHubPrCommentTests` covers updated summaries, replay, stale commits, wrong repository, forks, inline caps and invalid lines. Central receives no PR comments. Human comments remain intact.
4. `GitHubConnectionTests` checks authorization, secret redaction, inaccessible or transferred repositories, visibility changes, independent public consent and revocation, public template redaction, permission errors and rate limiting. Test sends no writes.
5. CLI tests use GitHub Actions fixtures, explicit flags, mismatched SHA and Azure regression cases. Verify new and old client payloads against the Portal.
6. Frontend tests verify destination previews, role visibility, disabled states and historical links. Run repository checks for affected scopes. Before release use dedicated test repositories to verify a single issue after replay and an updated summary after a second commit. Repeat an Azure smoke test after switching back.

## 11. Out of Scope / Follow-ups

Revisit mixed providers only if a customer needs separate backlog and code hosts. Split selection by capability first. Dual ticket creation would need explicit ownership and reconciliation rules.

## 12. As Built

`GH-01` built the portal side. The CLI part of section 5 and acceptance 5 belong to `GH-02`. The check against dedicated GitHub test repositories (acceptance 6) has not been run, because it needs a GitHub App. All automated tests use a fake GitHub server.

* **Routing.** `IntegrationRouting` decides every destination. `WorkItemService` runs manual and queued tickets, `GitHubIssueService` and `GitHubPrCommentPoster` write to GitHub, `ProviderSettingsService` holds the Admin side. One session lock covers all provider writes and settings changes.
* **Data model additions.** `integration_provider` also has `SettingsRevision` (settings edits must not invalidate queued work, a provider switch must), `CompanyId` (random, part of the markers) and `AutoCreateAdvisoryIssues` (the opt-in for watchlist issues, off by default). `github_deliveries` also has `SubjectIds`, so that overlapping sets of findings find each other's claims.
* **Endpoints added.** `POST /integrations/github/deliveries/release` gives up a delivery with an unknown result after an Admin looked in GitHub. `GET /work-items/link-bases` also returns the provider and the destination per project, so that every role sees where a ticket goes.
* **Stricter than specified.** An inline comment is posted once per finding, not once per commit and finding. A delivery with an unknown result blocks a provider switch until it is settled.
* **Users guide:** `docs/github.md`. **Contract note:** `contracts/2026-12-30-github-pr-reviews.md`.
