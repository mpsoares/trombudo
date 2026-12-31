# Bugs

Bugs found in the portal by the bug-hunting sprints. A bug counts as confirmed only when a test or fixed steps reproduce it.

## Sprint 2 (2026-12-31)

Each regression test failed before its fix and passes after it.

| ID | Severity | Location (at 02ba1e5) | Root cause and effect | Regression test | Fix | Status |
|---|---|---|---|---|---|---|
| BUG-011 | High | backend/src/Modules/Ingestion/Services/ScanIngestionService.cs (`lastBaselineScan`) | An Active Scan is stored under the default branch and counted as a baseline. An upload scanned before it but received after it was taken for an old one: its packages and findings were dropped without a warning. Uploads with components are not affected. | `ActiveScanBaselineTests` | eb63687, 44cfe7b | First commit merged in PR 166, second in review |
| BUG-012 | High | backend/src/Modules/Scanning/Services/Watchlist/WatchlistSyncService.cs:676-700 | A watchlist run sees only recent changes. A later EUVD record replaced the NVD rating (for example Critical 9.8 with High 7.1), and a CISA record turned a confirmed version match into an unconfirmed one. | `WatchlistSyncTests.LaterRunWithoutNvd_KeepsWhatNvdSaid` | f484ca7 | Fixed, merged in PR 166 |
| BUG-013 | Medium | backend/src/Modules/Ingestion/Sbom/SbomParser.cs:60 | The format check skipped a byte order mark but the JSON parser received it. A valid SBOM saved with the mark was refused. | `SbomParserTests.Parse_FileWithByteOrderMark_IsReadLikeOneWithout` | 1535ce1 | Fixed, merged in PR 166 |
| BUG-014 | Medium | backend/src/Modules/Integrations/Services/AzureDevOpsConnector.cs:449 | The title of a finding's work item had no length cap. Azure DevOps allows 255 characters, so a long package name meant no ticket. | `WorkItemContextTests.ATitle_FitsTheFieldInAzureDevOps` | e994326 | Fixed, merged in PR 166 |
| BUG-015 | Medium | backend/src/TrombaPortal.Api/Program.cs:119 | PostgreSQL refuses the character U+0000. A scan, SBOM, form or search that contained it gave a 500 instead of a 400. | `UnstorableTextTests` | 8c69ecb | Fixed, merged in PR 166 |
| BUG-016 | Medium | backend/src/Modules/Ingestion/Services/ScanRequestReader.cs | Null entries in the arrays of a scan, a property sent twice, or broken Unicode gave a 500 instead of a 400. | `MalformedScanTests` | 2d7212d | Fixed, merged in PR 166 |
| BUG-017 | Medium | backend/src/Modules/Ingestion/Endpoints/DashboardAndTriageEndpoints.cs:96, :668, :685, ComplianceReportEndpoints.cs:292, backend/src/Modules/Ingestion/Reporting/ReportModelBuilder.cs:36 | `_` and `%` acted as wildcards in the team and search filters. Lists, exports and reports could include other teams and packages. | `SearchWildcardTests` | 79429ca | Fixed, merged in PR 166 |
| BUG-018 | Low | Project, suppression, digest, Teams, Azure DevOps and system advisory endpoints | Numbers that name no enum value were stored. A digest on day 9 is never sent and a minimum severity of 99 silences alerts. | `UndefinedEnumTests` | 47d745d | Fixed, merged in PR 166 |
| BUG-019 | Low | backend/src/Modules/Ingestion/Services/ScanIngestionService.cs:1380 (`AlignNuGetPackageCasingAsync`) | Merging NuGet names that differ only in case dropped the dependency path of an SBOM import. | `SbomPackageCasingTests` | 827961d | Fixed, merged in PR 166 |
| BUG-020 | Low | frontend/src/lib/router.tsx:70 | An address such as `/projects/%` could not be decoded. The error came up while the router rendered and left the page empty. | `routes.test.ts` | 3a8fba5 | Fixed, merged in PR 166 |

**BUG-011 needed a second commit:** the first one trusted the scan source that the client sends. An upload labelled `ActiveScan` then no longer protected the inventory from an older upload.

**Known cost of BUG-012:** the portal does not store which source a rating came from. Once NVD has reported an advisory, a newer EUVD rating is ignored as long as the advisory has any rating. This also holds when NVD listed the CVE without rating it and the stored rating is EUVD's own: a rise from Medium to Critical at EUVD is then not shown until NVD rates the CVE. That case worked before the fix, and spec 3.4 rule 3 would follow EUVD there. A complete fix needs a column for the source of the rating, so a schema migration.

### Verification

| Check | Baseline (02ba1e5) | After the fixes |
|---|---|---|
| Backend build (Release) | 0 warnings, 0 errors | 0 warnings, 0 errors |
| Backend unit tests | 877 passed, 0 failed | 878 passed, 0 failed |
| Backend integration tests | 750 passed, 0 failed | 781 passed, 0 failed (after the second BUG-011 commit) |
| Frontend typecheck, tests, build | not run before the changes (76 tests in sprint 1) | passed, 78 tests |

### Coverage

**Covered:** scan and SBOM ingestion, scan diffs, exports (CycloneDX, SPDX, compliance), badges, watchlist and its feeds, NVD ratings, GitHub, Azure DevOps and Teams connectors, package fragmentation, upgrade campaigns, input validation of the write endpoints, the frontend router.

**Not covered:** most frontend pages, AI review, license evaluation, report renderers, review emails, OSV fixed-version selection.

## Sprint 1 (2026-12-31)

Each regression test failed before its fix and passes after it.

| ID | Severity | Location (at 07a56ac) | Root cause and effect | Regression test | Fix | Status |
|---|---|---|---|---|---|---|
| BUG-001 | High | backend/src/Modules/Scanning/Services/ActiveScanCoordinator.cs:159, :221 | Active Scan never checked approved suppressions. Accepted risks came back as Open, with a new-critical alert. | `ActiveScanApprovalTests` | e849f2c | Fixed, merged in PR 165 |
| BUG-002 | High | backend/src/TrombaPortal.Api/Auth/AdminUserEndpoints.cs:222 | The last-admin check and the save were not atomic. Two admins disabled at once left none, and nobody could get back in. | `LastAdminRaceTests` | 514a7c3 | Fixed, merged in PR 165 |
| BUG-003 | High | backend/src/Modules/Ingestion/Reporting/RemediationPlanBuilder.cs:464 | Version comparison ignored the fourth number and the prerelease label. The plan could recommend a version that does not fix every finding. | `RemediationTargetVersionTests` | 8d55c39 | Fixed, merged in PR 165 |
| BUG-004 | Medium | backend/src/TrombaPortal.Infrastructure/Persistence/TrombaDbContext.cs:61 | Timestamps with an offset other than UTC reached Npgsql unconverted: 500 on API keys, suppressions, scan uploads and audit filters. The Tromba CLI sends its rule expiries in UTC; other clients are affected. | `TimestampOffsetTests` | 83a6a24 | Fixed, merged in PR 165 |
| BUG-005 | Medium | backend/src/Modules/Ingestion/Reporting/ReportJobService.cs:48, :75 | A report interrupted by a restart stayed Running for ever. It was never generated, failed or cleaned up. | `InterruptedReportTests` | bba9dab | Fixed, merged in PR 165 |
| BUG-006 | Medium | backend/src/Modules/Ingestion/Endpoints/RemediationPlanEndpoints.cs:276 | The component filter compared only the path, so other projects with the same path were included. | `RemediationComponentFilterTests` | 7085aa6 | Fixed, merged in PR 165 |
| BUG-007 | Medium | backend/src/Modules/Ingestion/Endpoints/ReportWorkspaceEndpoints.cs (`RequestArtifactAsync`) | Report type plus a valid long project name exceeded the 200-character title column: 500. A long slug did the same to the file name, so the finished report could not be saved. | `ReportTitleLengthTests` | a9974fd, b854ff1 | Fixed, merged in PR 165 |
| BUG-008 | Low | backend/src/Modules/Ingestion/Reporting/ReportModelBuilder.cs:332 | Technical reports computed health signals themselves and showed them while package health is switched off. | `ReportHealthSignalTests` | 8ff2419 | Fixed, merged in PR 165 |
| BUG-009 | Low | backend/src/Modules/Ingestion/Endpoints/ProjectManagementEndpoints.cs, backend/src/Modules/Integrations/Endpoints/IntegrationsEndpoints.cs:466 | No length check on project, group description and Azure DevOps fields: 500 instead of 400. | `FieldLengthValidationTests` | dbd446b | Fixed, merged in PR 165 |
| BUG-010 | Low | backend/src/Modules/Governance/Endpoints/AuditLogEndpoints.cs:100 and the other lists with the same line | `(page - 1) * pageSize` overflowed into a negative offset: 500. | `PagingOverflowTests` | d884780 | Fixed, merged in PR 165 |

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
| Two simultaneous baseline scans of one project take no row lock before the baseline is read. | ScanIngestionService.cs |
| An upload that really is older than the baseline is recorded without a warning to the pipeline. This may be intended. | ScanIngestionService.cs |
| EPSS-spike alerts are sent for suppressed findings. This may be intended. | ActiveScanCoordinator.cs |
| The Azure DevOps pull request comment may be posted twice when the response has no user id. | Azure DevOps pull request poster |

## Checked, not a bug

| Suspicion | Result |
|---|---|
| Pending suppression counts include requests that have already expired. | By design. The count matches the review queue. |
| A `javascript:` repository URL is rendered as a link. | React 19 blocks such addresses. |
