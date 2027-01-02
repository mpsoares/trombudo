# ARCHITECTURE.md — Tromba Portal

## 1. High-Level Design
Tromba Portal is a **Modular Monolith** designed for low operational overhead today and clean horizontal scaling tomorrow.

```text
[Tromba CLI in CI/CD]
   │  GET /api/v1/policy?project=X   (Fetch approved licenses & active suppressions)
   │  POST /api/v1/scans             (Push findings + full package inventory / SBOM)
   │  POST /api/v1/projects/{slug}/reachability (Async reachability verdicts)
   │  GET /api/v1/projects/{slug}/pr-reviews/config and POST /api/v1/projects/{slug}/pr-reviews (opt-in PR review)
   │  (X-Api-Key; full contract list: contracts/README.md)
   ▼
[ASP.NET Core API (.NET 10)] ◄──► [PostgreSQL]
   ▲   ▲
   │   └── POST /api/v1/sbom-imports & POST /api/v1/projects/{id}/sbom-imports (CycloneDX/SPDX JSON SBOM import)
   │  REST (OpenAPI-typed) + AUTH_MODE: Local cookie session (default) | EntraId (browser login deferred, B6) | Hybrid | Dev
[React + Vite + shadcn/ui]
```

## 2. Monorepo Structure
```text
/
├── AGENTS.md               # Rules for every agent (CLAUDE.md and GEMINI.md import it)
├── plan/
│   ├── TODO.md             # Live task status & active locks only
│   ├── WORKFLOW.md         # Git, worktrees, locks, docs discipline, done & handoff
│   ├── ARCHITECTURE.md     # This file
│   ├── DECISIONS.md        # Owner decisions cited by ID (A4, B6, MONO-01, ...)
│   ├── specs/              # Topic specs (Status: planned|partial|built|cut); new ones from specs/_TEMPLATE.md
│   └── archive/            # Superseded plans and drafts (read-only history)
├── docs/                   # User/operator pages for shipped behavior (index: docs/README.md)
├── .github/workflows/      # ci.yml (Portal build/test/compose), cli-ci.yml (cli/ only), cli-release.yml (CLI GitHub releases on cli-v* tags), isolation.yml (two companies and the tenant admin tool on Kubernetes), release-images.yml (Portal images & charts on v* tags)
├── cli/                    # Tromba CLI, one-way pull of mpsoares/tromba (plan/specs/cli-embedding.md); never referenced by backend/ or frontend/
├── contracts/              # Diff notes for Portal/CLI contract changes
├── docker-compose.yml
├── backend/
│   ├── TrombaPortal.sln
│   ├── src/
│   │   ├── TrombaPortal.Api/           # Host, DI, Auth (local accounts, cookie session), OpenAPI, Middleware, PortalJobs (job scheduler + /admin/jobs)
│   │   ├── TrombaPortal.Infrastructure/# EF Core DbContext, Migrations, Postgres
│   │   └── Modules/
│   │       ├── Ingestion/              # Scan upload, SBOM storage, Finding deduplication, reports, dashboards
│   │       ├── Governance/             # License policies, Suppressions, AuditLogs, Policy Sync, SLA
│   │       ├── Scanning/               # Active scan worker, OSV/EPSS/KEV sync
│   │       └── Integrations/           # Outbox, JobRunner, provider selection, Azure DevOps, GitHub, e-mail (Teams not extended, A6)
│   └── tests/
│       ├── TrombaPortal.UnitTests/
│       └── TrombaPortal.IntegrationTests/
├── frontend/
│   ├── package.json
│   ├── src/
│   │   ├── api/                        # Auto-generated OpenAPI client (DO NOT EDIT MANUALLY)
│   │   ├── components/                 # shadcn/ui & shared components
│   │   ├── features/                   # projects, findings, licenses, suppressions, audit, sla, reports, integrations, auth, admin
│   │   └── lib/                        # auth, query client, utils
├── operator/                           # Tenant admin tool: API and page in one image, private, shares no code with the portal (plan/specs/tenant-admin.md)
└── deploy/
    ├── helm/tromba-portal/             # Helm chart: one company per namespace (guide: deploy/helm/README.md)
    ├── helm/tromba-operator/           # Helm chart: the tenant admin tool, once per cluster
    └── minikube/                       # UAT environment on one computer: database server, tool, companies, telemetry
```

**Licensing boundary:** Future commercial, managed-service, or multi-tenant orchestration code stays isolated from the core MIT portal (`backend/`, `frontend/`, `cli/`) under `operator/`, `deploy/`, or dedicated packages (`docs/editions-and-roadmap.md`).

## 3. Core Database Schema (PostgreSQL)
Design Phase 0 migrations to support Phase 2 Active Scanning without breaking refactors:

- **`Projects`**: `Id (uuid)`, `Slug (unique)`, `Name`, `DefaultBranch`, `RepositoryUrl`, `LastScanAt`, `CreatedAt`.
- **`Scans`**: `Id (uuid)`, `ProjectId (fk)`, `Branch`, `CommitSha`, `Source (CI|ActiveScan)`, `ScannedAt`, `SummaryJson`.
- **`scan_finding_lists`**: `ScanId (pk, fk)`, `FindingsJson` — what one uploaded scan found, on any branch, for comparing scans (`ING-06`). `Findings` stays the state of the protected branches.
- **`Packages`** (Normalized catalog): `Id (uuid)`, `Ecosystem (nuget|npm|...)`, `Name`, `Version`.
  - *Unique Index:* `(Ecosystem, Name, Version)`
- **`ProjectDependencies`** (Current SBOM for default/prod branch): `ProjectId (fk)`, `PackageId (fk)`, `IsTransitive (bool)`, `LastSeenScanId (fk)`.
  - *Index:* `(PackageId)` — enables instant lookup of *"which projects use package X@Y?"* and fast Phase 2 Active Scans.
- **`Findings`**: `Id (uuid)`, `ProjectId (fk)`, `PackageId (fk)`, `Type (Vulnerability|License)`, `ExternalId (CVE/GHSA/SPDX)`, `Severity`, `FixedVersion`, `EpssScore (nullable)`, `IsKev (bool)`, `Status (Open|Suppressed|Resolved)`, `FirstSeenAt`, `LastSeenAt`, `WorkItemId (nullable)`.
  - *Unique Index:* `(ProjectId, PackageId, ExternalId)` — guarantees deduplication across scans.
- **`LicensePolicies`**: `Id (uuid)`, `SpdxId`, `ProjectId (nullable = global)`, `Decision (Approved|ReviewRequired|Denied)`, `UpdatedBy`, `UpdatedAt`.
- **`ExploitationSignals`**: `Id (uuid)`, `ProjectId (fk)`, `AdvisoryId`, `Ids (text[])`, `Source (CisaKev)`, `RaisedAt`, `IsInitial`, `IsReleaseOnly`, `AlertBatchId` (the e-mail that covers it). Unique (`ProjectId`, `AdvisoryId`). Written by `ActiveScan`, and `AlertBatchId` by `CraDeadlines` (`plan/specs/cra.md`)
- **`Products`**: `Id (uuid)`, `Name (unique, ignoring case)`, `Manufacturer`, `Scope`, `ScopeReason`, `MemberStates (text[])`, `Version`. With **`ProductProjects`** (`ProductId`, `ProjectId`). A project in a product cannot be deleted
- **`CraCases`**: `Id (uuid)`, `Number`, `ProductId (fk)`, `Kind`, `Title`, `AdvisoryId`, `Status`, `Decision`, `AwareAt`, `MeasureAvailableAt`, `FieldsJson`, `Version`. With **`CraCaseSteps`** (`CaseId`, `Step`) and the append-only **`CraCaseEvents`**. Deadlines are computed by `CraClock` and never stored. Integrations reads cases for `CraDeadlines`, Scanning for the signals
- **`Releases`**: `Id (uuid)`, `ProductId (fk)`, `Version`, `ReleasedOn`, `SupportEndsOn`, `SupportReason`, `IsSubstantialModification`, `WithdrawnAt`, `WithdrawnReason`, `CheckedAt`, `CreatedBy`, `CreatedAt`. Unique (`ProductId`, `Version`). With **`ReleaseProjects`** (`ReleaseId`, `ProjectId`; the kept SBOM as `text` with its SHA-256) and **`ReleasePackages`** (`ReleaseId`, `ProjectId`, `PackageId`). Never changed except for a withdrawal and `CheckedAt`, and nothing they refer to can be deleted. Ingestion owns them, because it owns the inventory and the SBOM code
- **`ReleaseFindings`**: `ReleaseId`, `PackageId`, `AdvisoryId`, `Ids (text[])`, `Severity`, `IsKev`, `FixedVersion`, `FirstSeenAt`, `LastSeenAt`. Primary key (`ReleaseId`, `PackageId`, `AdvisoryId`). Written by `ReleaseCheck` in `ActiveScan` only, which reads the releases for it
- **`CompanyProfile`**: at most one row: `Name`, `Website`, `ContactEmail`, `UpdatedBy`, `UpdatedAtUtc`. Written by Governance; Ingestion reads it for the SPDX 3 and CycloneDX exports (`plan/specs/company-profile.md`)
- **`EmailContacts`**: `Id (uuid)`, `Name`, `Address (unique)`, `CreatedAt`. Who gets e-mail reminders (`plan/specs/email.md`)
- **`Suppressions`**: `Id (uuid)`, `ProjectId (nullable = global)`, `TargetType (Cve|Package|License)`, `TargetValue`, `ReasonType (FalsePositive|NotExploitable|Mitigated|Temporary)`, `Justification`, `Status (Pending|Approved|Rejected|Expired)`, `ExpiresAt (required)`, `RequestedBy`, `RequestedByUserId` (only for a request made in the portal), `ReviewMailId` (the reviewer e-mail that covers it), `DecisionMailId` (the requester decision e-mail that covers it), `ReviewedBy`, `ReviewedAt`. **`LicenseReviewMails`** (`Key`, `MailId`) holds the undecided licenses that an e-mail covers; `ReportArtifacts.MailId` marks the requester report e-mail, and `Users.EmailReviews` / `EmailDecisions` / `EmailReports` store per-user preferences (`plan/specs/email-users.md`).
- **`AuditLogs`** (Append-only): `Id (uuid)`, `Actor`, `Action`, `EntityType`, `EntityId`, `DetailsJson`, `Timestamp`.

### Added after Phase 0
The list above is the original core. `backend/src/TrombaPortal.Infrastructure/Persistence/Migrations` and `TrombaDbContext` are the authoritative schema. Notable additions: `ProjectGroups`, `ApiKeys`, `LicenseTexts`, per-project Azure DevOps integration settings (plus legacy Teams settings, not extended per `A6`), `integration_provider` / `github_project_bindings` / `github_public_consents` / `github_deliveries` (`GH-01`), `AdvisoryFeedSettings`, `ExecutiveDigestSettings`, `UpgradeCampaigns`, `ProjectBadges`, `WatchlistRules` / `WatchlistSyncStates` / `SystemAdvisories` (`P4-10`, with the `WatchlistSync` background job over NVD API 2.0, ENISA EUVD, CISA KEV and ENISA KEV; plus optional local `Vendor`/`Product`/`VersionScope` refinements and `AffectedVersions`/`VersionMatch`, `WL-01`), SLA policies and checkpoints, `Users` (`AUTH-01`), `user_personal_tokens` (`AUTH-04`), finding reachability and assessment metadata, protected branches on `Projects`, `ReportArtifacts` / `ReportSettings` (`REP-01`, with `ReportGenerator` and `ReportCleanup` background jobs, plus `REP-09` `interactive-html` reports, `Findings.Summary`/`CvssScore`, and `ProjectDependencies`/`ComponentDependencies.DependencyPath`), `package_health` / `package_health_settings` (`PH-01`, with the `PackageHealthSync` background job), `package_scores` / `package_score_settings` (`SBOM-14`, with the `PackageScoreSync` background job), and monorepo components (`project_components`, `component_dependencies`, `finding_components`, `COMP-01`: per-manifest components with an `Unattributed` backfill component for legacy projects, per-component baseline coverage for partial scans, and `ProjectDependencies` rebuilt as the union over active components), plus SBOM import provenance (`Scans.ImportFormat`, `ImportSpecVersion`, `ImportSha256`, `ImportFileName`, `ImportGenerator` and `ScanSource.SbomImport`, `SBOM-01`) and registry license fill-in tracking (`Packages.LicenseSource`, `SBOM-04`), and `LicenseIdentificationRules`, `PackageDecisions` and `Packages.IdentifiedLicense` (`B3-APP`).

**Advisory alerts (`SBOM-15`):** `advisory_alert_settings` (one row, `GET`/`PUT /api/v1/advisory-alerts/settings`) decides which findings of `ActiveScan` become a `NewAdvisoryAlert` outbox row (destination `Portal`). `AdvisoryAlerts` in Integrations then writes one `advisory_alert_batches` row (`CreatedAt`, `RecipientEmail`, `FindingIds`) per recipient group and queues its `EmailReminder`.

**Outside EF migrations:** `job_runs` (including `TraceParent`) and the hardened `outbox_messages` columns (`Destination`, attempts, `DeadLetter`, `TraceParent`) are created/ensured by the embedded script `backend/src/Modules/Integrations/Persistence/BackgroundJobs.sql`, run by `JobRunner` under `Database:AutoMigrate`. The model snapshot tracks `outbox_messages.TraceParent` (`AddOutboxTraceParent`) but does not know `job_runs` or the generated outbox columns. Treat `BackgroundJobs.sql` as part of the `migrations` lock (`plan/WORKFLOW.md`).

**Observability (`OBS-01`):** Structured JSON logging with secret redaction, W3C `traceparent` propagation (`frontend` → `backend` → PostgreSQL → `outbox_messages` / `job_runs`), bounded OTLP metrics (`TrombaPortal` meter + ASP.NET Core RED), `/healthz` + `/readyz` probes, and `GET /api/v1/admin/diagnostics` (`docs/monitoring.md`).

**Advisory lock keys:** every PostgreSQL advisory lock key (jobs and other serialized operations) is listed in the registry in `plan/specs/background-jobs.md`, section 3. Take new keys from there.

### AI-assisted pull request reviews (AI-01, AI-03, AI-04, AI-06, AI-07, AI-08, AI-09, AI-10, AI-11, AI-12, AI-13)
Scanning owns `ai_review_settings`, `project_ai_review_settings`, `ai_reviews`, `ai_review_findings`, `ai_review_finding_sightings` and `ai_usage_logs`. It reads Ingestion's projects, component overrides, current dependencies and open vulnerability and denied-package findings to supply pipeline configuration and up to 20 relevant context entries. AI results stay outside inventory, SCA findings, SLA, CRA, health and CI gates.

The two PR review endpoints require pipeline keys scoped to the project or global keys. The single backend process serializes admission, reserves tokens and queues scrubbed input in a bounded in-memory channel. `AiReviewWorker` makes provider calls outside database transactions. A restart marks unfinished rows failed because the diff is gone. Keep a single replica with Recreate deployment. `AiReviewCleanup` runs through PortalJobs daily and on demand. When `PostPrComments` is enabled and the submission matches the admin-bound repository, completed, cached, and failed reviews enqueue `AiPrReviewCompleted` into `outbox_messages` (routed to destination `AzureDevOpsPrComment` in `BackgroundJobs.sql`), delivered by Integrations (`IPullRequestCommentPoster` / `AzureDevOpsPrCommentPoster`) using the optional Data Protection encrypted `PrCommentPersonalAccessToken` (fallback `PersonalAccessToken`). `RequireAiReviewTriage` grants Dev, AppSecAuditor, Auditor and Admin access to retained content across projects. Only AppSecAuditor, Auditor and Admin can accept risk or change an accepted finding or note. `ReviewTriage` locks the finding row before checking the current decision and writing a change. All four roles triage deduplicated findings and view precision metrics on `/ai-reviews`, and can queue confirmed findings as `AiReviewFindingTicket` outbox messages (routed to `AzureDevOps` and created by `AzureDevOpsConnector` without copying stored code snippets or explanations). See [the guide](../docs/ai-pr-review.md) for privacy, delivery, and triage settings.

Scanning also owns `project_ai_review_guidance`. Each project has numbered revisions with immutable text, proposer and decision metadata, and a unique partial index for one pending proposal. AI triage users may propose revisions. Only AppSec Auditors, Auditors and Admins may approve or reject them. Decisions and review admission share the existing single-process queue lock. Admission records the latest approved version in `ai_reviews.GuidanceVersion`, accounts for it in the cache key and prompt budget, and passes the snapshot to the worker. Guidance stays within the portal and its configured model provider. Deleting a project cascades to its guidance history.

AI-08 keeps the versioned profile catalog in Scanning. Guidance revisions store an optional profile ID and an ordered JSON snapshot of component overrides. Scanning reads Ingestion's active project manifests to validate targets and assign submitted files after scope filtering. The cache includes the applied groups and assignments. Only the counts by rule and default are persisted on the review. The restricted guidance endpoint reconstructs the original selection from those counts and the approved revision, without consulting the current inventory.

AI-09 stores optional CLI selection counts, final scoped file counts, package context counts and organization guidance revision on each review. Admission validates the CLI totals, computes portal counts and records them even when the result is cached. The review entity derives coverage and reviewed counts from these snapshots and the current status for both the portal and Azure DevOps summaries. Unknown historical counts remain null. No excluded paths or source are stored for coverage.

AI-10 keeps `ValidationOutcome` on each deduplicated finding alongside `TriageStatus`. ReviewTriage audits both under the same row lock. Precision uses the validation outcome and first review’s model. Recurring false positives aggregate project, category and CWE or advisory across distinct PRs. The UI offers a template in the existing project guidance proposal flow. Reading metrics never changes prompts, comments or findings.

AI-11 adds double opt-in (`ai_review_settings.AllowCodeContext` + `project_ai_review_settings.IncludeCodeContext`) and global byte/entry limits (`MaxContextBytes`, `MaxContextEntries`) for bounded code context (`EnclosingMethod`, `ClassDeclaration`, `SecurityHelper`). The CLI reads only committed `HEAD` blobs, restricts paths, scrubs secrets, budgets deterministically and reports omissions via `coverage.codeContextOmitted`. The portal validates paths/limits (`ReviewCodeContextPolicy`), drops context for files filtered by portal `ScopeMode`, scrubs secrets, places context inside the per-request untrusted delimiter, includes it in token reservations, cache identity and title-leak checks, discards findings targeting helper files or unchanged lines outside submitted diff hunks, and persists only aggregate counts (`CodeContextEntriesIncluded`, `CodeContextEntriesOmitted`, `CodeContextBytes`) on `ai_reviews` (driving `CoverageStatus = Partial` when omitted).

AI-13 stores only normalized scoring fields in `ai_benchmark_results.PredictionsJson`. The process-local `BenchmarkPreviews` cache holds scrubbed assistant messages for opted-in benchmark runs for up to 24 hours. Only the Admin preview endpoint returns this text.

AI-12 adds `ai_benchmark_sets`, `ai_benchmark_runs`, and `ai_benchmark_results` in Scanning, driven by a separate bounded in-memory `AiBenchmarkWorker` with startup reconciliation. Versioned labeled evaluation sets are proposed explicitly by `RequireAiReviewTriage` users (never copied automatically from retained `ai_review_findings`) and approved by `RequireAppSecAuditor`. Admins launch multi-model comparison runs that feed equivalent prompts through `ReviewPrompt.CreateForBenchmark`, `ReviewProvider` (with live telemetry suppressed), and `ReviewOutput.Parse`, scoring deterministically (`BenchmarkScoring`) and reporting precision, recall, F1, latency, failures, and token cost completely separately from `ai_reviews` and `ai_usage_logs`.

AI-14 adds `ai_fix_usage_logs`, AI Fix pool columns on `ai_review_settings`, and per-developer AI Fix budget columns on `users`. The synchronous `AiFix` endpoints (`GET /api/v1/ai-fix/budget`, `POST /api/v1/ai-fix/propose`, `GET /api/v1/projects/{slug}/ai-fix/findings`) require `RequireAiFix` (`UserPat` owned by `Dev`, `AppSecAuditor`, `Auditor` or `Admin`; pipeline keys, sessions, JWTs, Dev headers and `LicenseAuditor`-only users receive `403`). `AiFixQuotaCoordinator` serializes admission under a single lock with one in-flight proposal per developer (`429 ai_fix_busy`), conservative UTF-8 prompt byte + output reservations across separate global and per-developer UTC monthly pools and UTC daily request limits, single-attempt provider calls via `AiFixProvider`, `UsageEstimated` billing when dispatched without reliable usage, and commit-before-release persistence (`503 ai_fix_usage_unavailable` holds the reservation). Zero code, diagnostics, prompts or patches are persisted. Admin manages developer budgets via `PUT /api/v1/admin/users/{userId}/ai-fix-budget` and inspects separate usage via `GET /api/v1/admin/ai-fix/usage`.

### Read-only policy simulation (P4-01)
Governance reads the current `ProjectDependencies` inventory with its `Project` and `Package` navigation properties for active projects. It compares exact license IDs (declared, or identified by a rule) to effective global and project rules and approved exceptions. This read-only projection does not write findings, re-run scans, or change policy sync.

### Portal license evaluation for import-fed projects (SBOM-03)
Scanning (`LicenseEvaluationCoordinator`, lock key `728391052`) reads `LicensePolicies`, `PackageDecisions` and approved `Suppressions` from the shared `TrombaDbContext` (the same documented cross-module read as policy simulation) and writes/reconciles `FindingType.License` findings for active projects whose current baseline scan has `Source == SbomImport`. CLI-fed projects are untouched.

### License identification and package approvals (B3-APP)
The rules live in `TrombaPortal.Infrastructure/Governance`, so every module gives the same answer: `EffectiveLicense` (which license a package has; also a SQL function `effective_license`), `PackageIdentification` (applies identification rules to `Packages`) and `PackagePermission` (package denied > package approved > license policy > pending). Governance owns the rules and decisions and reads the current inventory for the approval list. Ingestion applies identification after storing packages. Read a package's license only through `EffectiveLicense`, never from `Packages.License` alone.

### Incident impact and response (P4-02)
Integrations reads current project inventory, owner, criticality and vulnerability findings to preview exposure. Only Admins may queue incident tickets (selected provider; Teams cards are legacy and not extended, `A6`). Use the shared routing, audit log and outbox. Only matching open vulnerability findings can receive a new work item ID. An inventory match alone must never create a finding. `POST /api/v1/incidents/preview` can be limited by project origin and vendor and can list affected releases (read-only, `RequireAppSecAuditor`). `POST /api/v1/incidents/export` writes CSV, JSON or OpenVEX. `VexFacts` and `VexMapper` in Infrastructure judge findings for it and for the VEX reports of Ingestion.

## 4. Security & Roles

The private Operator is a separate process. Managed access uses OIDC and an
independent emergency cookie sign-in. Under the existing single-replica model,
the Operator writes access events to `tromba_operator.operator_access_audit`
(identity id, JSONB event), with a dedicated persistent audit volume as fallback.
The portal has no dependency on either store. See `docs/operator.md`.

The optional installation policy is a versioned, non-secret JSON document.
Managed Kubernetes upgrades store immutable selections and UTC windows in
tromba_operator.upgrade_plans. The optional operations.rollout_id links a
company result to a plan exactly once. Manual upgrades share the per-company
lock. A rollout has no scheduler or portal dependency.

OP-10 stores Stripe snapshots, processed event IDs and pre-change
entitlements in `subscriptions.json` on the private Operator audit volume.
The single writer replaces the file atomically. Keep this volume across
restarts. Records are scoped by Stripe mode and namespace UID (local
installation in Compose). Only explicit Owner requests contact Stripe.
Confirmation rechecks the subscription and uses the existing policy
publisher. The portal receives only policy changes.

OP-11 optionally validates managed Kubernetes placement against a local
hosting location and independent backup and AI allowlists. Initial and
subsequent placements use the existing installation policy. Each private
Operator signs its own regional observations with ECDSA/SHA-256. The
receiver verifies the pinned public key and atomically replaces one
`region-<id>.json` per peer on its private audit volume. The single replica
serializes imports, rechecks signatures on read and computes staleness
without a scheduler. Identity is region plus namespace UID. These files
never drive routing or local tenant actions.

OP-12 adds a local Owner sandbox under `/api/sandbox`. Only the explicit
Compose Development profile with LocalPassword can enable it. A singleton
serializes demo commands and checks a version token. A private temporary
directory, virtual clock, simulated subscription source and ephemeral peer
keys isolate these operations from the portal, real policy and provider.
The sandbox uses the normal access audit, subscription service, policy
publisher, regional checks and signed snapshot verifier. No background job.

The Operator publishes through the installed Helm chart or an atomic file
replacement in Compose. Each portal validates its installation and persists
its last accepted revision independently. The readiness check reports the
applied revision. There is no shared assembly or portal call to the Operator.
The optional Docker Development override uses a local password and a
loopback-only publication. Local policy and audit files are stored under
the current Windows user's LocalAppData. A separate cache volume keeps
this profile independent of the managed installation.
Optional formatting defaults and independently verified region labels travel
in this policy. Only formatting defaults reach the portal auth configuration.
The browser stores personal formatting overrides per user and origin in
localStorage. Server-side reports and mail read tenant defaults directly.

The managed portal checks growth in the transaction saving a project, active
user or enabled integration. PostgreSQL transaction advisory locks (76191, 1)
and (76192, slot) serialize growth and bound concurrent uploads respectively.
Each tenant database has a SQL-only resource_quota_months table keyed by UTC
month. Ingestion debits a successful upload immediately before transaction
commit. An optional private reader authenticates with a per-installation key
and returns aggregate counts. No portal callback or new job is required.
Plan names and overrides are resolved in the Operator. The portal uses the
resulting module list as a ceiling after authentication, at job dispatch
and before provider calls. No tenant identifier is added to portal tables.

Managed BYOK accounting uses the existing single-writer deployment model.
The Operator persists UTC monthly high-water allocations on its audit volume.
Each portal independently persists outstanding calls and settled totals
next to the policy cache. Neither store contains prompts or provider keys.
The Operator receives no tenant usage records. The EUR budget check is in
addition to the existing AI Fix and review counters.
- **User Auth** is selected by `AUTH_MODE` (`Local`, `EntraId`, `Hybrid`, `Dev`; details in `docs/local-auth.md` and `plan/specs/local-auth.md`). `Local` uses portal-owned accounts in `users` with a cookie session and an Origin check, and `password_links` holds hashes of links sent by e-mail that set a password once; `EntraId` is OIDC/JWT (browser login deferred, `B6`).
  - `Dev`: Read projects/scans/findings, search packages, request suppressions and triage AI findings across projects, including access to retained content.
  - `LicenseAuditor`: Standard project read and suppression request permissions, license policies, package approvals and license suppressions, view audit logs without CRA cases and exploitation signals. This role alone grants only AI review metadata access.
  - `AppSecAuditor`: All `Dev` permissions + vulnerability suppressions, CRA cases, SLA policies, component types, watchlist and upgrade campaigns, view audit logs.
  - `Auditor`: Both of the above + suppressions of whole packages. `AuditorAreas` answers in code who may decide what. Only an `Admin` can approve their own suppression (`FOUR-EYES`).
  - `Admin`: All permissions + manage projects, API keys, integrations, jobs and user accounts.
  - *Local Dev Bypass:* The `Dev` auth mode is enabled ONLY in the `Development` environment (the bundled compose binds to `127.0.0.1`), to test all roles without an identity provider.
- **User Personal Access Tokens (`AUTH-04`):** `Authorization: Bearer tromba_pat_*` routes to the `UserPat` scheme (after `X-Api-Key` precedence, before JWT `Bearer`), validated live against `user_personal_tokens` (SHA-256 hash) and `users` (`IsActive`, `MustChangePassword`, live `Role`). Fixed single permission: `GET /api/v1/auth/me` and CLI AI Fix routes only (denied on all other policies, even for Admin PATs). Managed strictly by local cookie sessions; active tokens are revoked transactionally on account disablement or password reset.
- **Pipeline Auth:** `X-Api-Key` header validated against SHA-256 hashed keys in DB (scoped globally or to a specific `ProjectId`). `ApiKey.Scope` decides the role: `Full` keys are `Pipeline`, `VendorIngest` keys (only for a `ThirdParty` project) are `VendorIngest`, which only `RequireSbomIngest` (`POST /api/v1/sbom-imports`) accepts.

## 5. Scalability Path (Do Not Over-Engineer Now)
- **High CI Concurrency:** `POST /api/v1/scans` can later enqueue payloads to a Postgres table (`FOR UPDATE SKIP LOCKED`) and return `202 Accepted`.
- **Worker Extraction:** `Modules/Scanning` and `Modules/Integrations` can be hosted in a separate .NET Worker Deployment / K8s CronJob without changing module logic.
- **Notification Reliability:** A PostgreSQL Outbox table (one row per destination, retries, `DeadLetter`) means Azure DevOps or GitHub outages never block scans or user requests. Teams is not extended (`A6`).
