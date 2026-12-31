# Bugs

Bugs found in the portal by the bug-hunting sprints. A bug counts as confirmed only when a test or fixed steps reproduce it.

## Sprint 1 (2026-12-31)

Each regression test failed before its fix and passes after it.

| ID | Severity | Location (at 07a56ac) | Root cause and effect | Regression test | Fix | Status |
|---|---|---|---|---|---|---|
| BUG-001 | High | backend/src/Modules/Scanning/Services/ActiveScanCoordinator.cs:159, :221 | Active Scan never checked approved suppressions. Accepted risks came back as Open, with a new-critical alert. | `ActiveScanApprovalTests` | e849f2c | Fixed, in review |
| BUG-002 | High | backend/src/TrombaPortal.Api/Auth/AdminUserEndpoints.cs:222 | The last-admin check and the save were not atomic. Two admins disabled at once left none, and nobody could get back in. | `LastAdminRaceTests` | 514a7c3 | Fixed, in review |
| BUG-003 | High | backend/src/Modules/Ingestion/Reporting/RemediationPlanBuilder.cs:464 | Version comparison ignored the fourth number and the prerelease label. The plan could recommend a version that does not fix every finding. | `RemediationTargetVersionTests` | 8d55c39 | Fixed, in review |
| BUG-004 | Medium | backend/src/TrombaPortal.Infrastructure/Persistence/TrombaDbContext.cs:61 | Timestamps with an offset other than UTC reached Npgsql unconverted: 500 on API keys, suppressions, scan uploads and audit filters. The Tromba CLI sends its rule expiries in UTC; other clients are affected. | `TimestampOffsetTests` | 83a6a24 | Fixed, in review |
| BUG-005 | Medium | backend/src/Modules/Ingestion/Reporting/ReportJobService.cs:48, :75 | A report interrupted by a restart stayed Running for ever. It was never generated, failed or cleaned up. | `InterruptedReportTests` | bba9dab | Fixed, in review |
| BUG-006 | Medium | backend/src/Modules/Ingestion/Endpoints/RemediationPlanEndpoints.cs:276 | The component filter compared only the path, so other projects with the same path were included. | `RemediationComponentFilterTests` | 7085aa6 | Fixed, in review |
| BUG-007 | Medium | backend/src/Modules/Ingestion/Endpoints/ReportWorkspaceEndpoints.cs (`RequestArtifactAsync`) | Report type plus a valid long project name exceeded the 200-character title column: 500. A long slug did the same to the file name, so the finished report could not be saved. | `ReportTitleLengthTests` | a9974fd, b854ff1 | Fixed, in review |
| BUG-008 | Low | backend/src/Modules/Ingestion/Reporting/ReportModelBuilder.cs:332 | Technical reports computed health signals themselves and showed them while package health is switched off. | `ReportHealthSignalTests` | 8ff2419 | Fixed, in review |
| BUG-009 | Low | backend/src/Modules/Ingestion/Endpoints/ProjectManagementEndpoints.cs, backend/src/Modules/Integrations/Endpoints/IntegrationsEndpoints.cs:466 | No length check on project, group description and Azure DevOps fields: 500 instead of 400. | `FieldLengthValidationTests` | dbd446b | Fixed, in review |
| BUG-010 | Low | backend/src/Modules/Governance/Endpoints/AuditLogEndpoints.cs:100 and the other lists with the same line | `(page - 1) * pageSize` overflowed into a negative offset: 500. | `PagingOverflowTests` | d884780 | Fixed, in review |

### Verification

| Check | Baseline (07a56ac) | After the fixes |
|---|---|---|
| Backend build (Release) | 0 warnings, 0 errors | 0 warnings, 0 errors |
| Backend unit tests | 870 passed, 0 failed | 877 passed, 0 failed |
| Backend integration tests | 720 passed, 0 failed | 749 passed, 0 failed (full run before the second BUG-007 commit, which adds one test; affected classes passed again after it) |
| Frontend typecheck, tests, build | passed, 76 tests | not run again, no frontend change |

### Coverage

**Covered:** ingestion, scan reads and diffs, suppressions, policies, package approvals, CRA cases, releases, upgrade campaigns, SLA, dashboard, reports and remediation plan, Active Scan, background jobs, outbox, API keys, users and sign-in.

**Not covered:** the frontend source, GitHub, Azure DevOps and Teams connectors, watchlist and NVD feeds, package health sync, AI review, SBOM parsing, compliance export endpoints, badges, report renderers.

## Backlog: unconfirmed

Found by reading the code. Nothing here is reproduced or fixed.

| Suspicion | Where |
|---|---|
| `%` and `_` act as wildcards in the team and search filters. Other searches escape them. | DashboardAndTriageEndpoints.cs, ReportModelBuilder.cs, ComplianceReportEndpoints.cs |
| Null elements in `packages`, `findings` or `localSuppressions`, and NUL characters in text, may give a 500. | ScanIngestionService.cs |
| Undefined numeric enum values (for example tier 99) may be accepted. | Project, suppression and digest requests |
| Pending suppression counts include requests that have already expired. | DashboardAndTriageEndpoints.cs, ExecutiveDigestService.cs |
| The dependency path may be lost when NuGet package names that differ only in case are merged. | ScanIngestionService.cs, `AlignNuGetPackageCasingAsync` |
| Two simultaneous baseline scans of one project take no row lock before the baseline is read. | ScanIngestionService.cs |
| EPSS-spike alerts are sent for suppressed findings. This may be intended. | ActiveScanCoordinator.cs |
| It was not checked whether a `javascript:` repository URL is rendered as a link. | Frontend |
