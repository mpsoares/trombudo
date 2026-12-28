# Cyber Resilience Act (`CRA-01`)

Status: built
Scope: `[backend]` `[frontend]` `[docs]`
Depends on: decision `CRA`. `CRA-03` is not used for real before `NTF-02` (e-mail)
Locks: `migrations`, `openapi-client` (each task claims them when it starts)
Contract impact: none. A release created from a pipeline would be a new CLI-facing endpoint and is left out (section 11).

**Baseline (2026-12-26, `main` at `dac24cf`):**

* `Finding.IsKev` says that an advisory is in the CISA catalogue of exploited vulnerabilities. Two places set it: `ActiveScanCoordinator` and `ScanIngestionService.ApplyThreatIntel`. Only a *new* finding records an event (`NewCriticalFinding`). A known finding that becomes exploited later records none.
* `ProjectDependency` holds the current inventory only. The inventory of an earlier scan cannot be rebuilt.
* `ActiveScan` checks the current inventory of projects that are not archived.
* `ReportArtifact` files expire after at most 365 days. `ComplianceReportBuilder` writes CycloneDX 1.5 and SPDX 2.3; `REP-07` added SPDX 3.0.1 and `REP-08` moved CycloneDX to 1.6.
* `DeleteProjectAsync` deletes a project with everything that belongs to it.
* Nothing in the portal represents a product, a release or a support period.

## 1. Objective

A company that sells software in the EU has to report actively exploited vulnerabilities, know what is inside each version it sold, and prove both years later. The portal already knows the components and the vulnerabilities. This spec adds what is missing: a signal when a vulnerability becomes exploited, a case with the legal deadlines, releases that keep their SBOM, and a report as evidence.

The portal supports this work. It does not make a company compliant, gives no legal advice, and never decides on its own that something has to be reported.

### What the law says

"G" is a paragraph of the Commission guidance [C/2026/6013](https://eur-lex.europa.eu/eli/C/2026/6013) of 2026-11-17, which is not binding. Articles 13, 14, 69 and 71 were compared on 2026-12-26 with the official English text of Regulation (EU) 2024/2847 at the [Publications Office](http://publications.europa.eu/resource/celex/32024R2847), its three English corrections and its one amendment (2025/327). None of these changes the reporting duties. "P" is what [ENISA](https://www.enisa.europa.eu/topics/product-security/single-reporting-platform-srp) says about its reporting platform.

| Point | Consequence for the portal |
| :--- | :--- |
| Reporting applies since 2026-09-11, also to products sold before (G210). The other duties apply from 2027-12-11. | `CRA-02` and `CRA-03` come first. |
| A web application that is used only in a browser is not a product under the CRA, unless a product needs it to work (G21). | Each product states whether it is in scope, and why. |
| A vulnerability in a component has to be reported only if it is exploited *in the company's own product*. If the code cannot be reached, or was not exploited there, reporting is voluntary (G218). | A catalogue entry is a reason to assess, not a reason to report. |
| The company is aware once it is reasonably certain after a prompt first assessment (G213, G214). | A person records that time, and the deadlines run from it. |
| Exploitation that was known before 2026-09-11 does not have to be reported (G217). | It is a valid reason to close an assessment. |
| Reporting continues after the support period ends (G210). | Neither the end of support nor archiving a project stops signals for released versions. |
| Deadlines: 24 hours, 72 hours, then 14 days after a fix or mitigation is available. For a severe incident: one month after the 72-hour notification (G215). | Section 3.2. |
| The notification and the final report are not needed if "the relevant information has already been provided" (Art. 14(2) and (4)). The platform takes them in order and needs all three (P). | All three are steps, and none can be skipped. |
| The platform takes no voluntary reports yet (P). | `Voluntary` has no deadlines. |
| Authorities can ask for a report in between (Art. 14(6)). | Not a step. The guide mentions it. |
| Affected users have to be informed, in proportion to the risk (G219 to G221). The maintainer of the component has to be told, unless already aware or no longer there (G222 to G225). | Each is a step of the case, with a date or a reason why not. |
| Fixes may be limited to the newest version if users get it for free and without additional costs (G129 to G131). Each substantially modified version declares its own support period (G128). | A release has a support end date and a mark for a substantial modification. |
| An SBOM covers at least the top-level dependencies, in a common machine-readable format (Annex I Part II (1)). | A release keeps its SBOM. |
| Technical documentation is kept for 10 years, or for the support period if that is longer (Art. 13(13)). | Section 3.3, rule 7. |

Two points need a lawyer. Neither decides how `CRA-03` is built: from when the 14 days count if the maintainer of a component had a fix before the company knew of the attack (the portal shows a warning and no deadline, section 3.2 rule 6), and which versions that were sold before 2026-09-11 a company has to record (`CRA-04`).

## 2. Scope

* **Allowed:** `backend/src/Modules/Governance/**` (products, cases), `backend/src/Modules/Ingestion/**` (releases), the signal step and the release check in `backend/src/Modules/Scanning/**`, notifications, `DeleteProjectAsync`, a `/compliance` page, the reports workspace.
* **Forbidden:** changing findings, SLA dates, scores or the policy answer to the CLI. A signal or a case is information about a finding and never edits it.
* **Non-goals:** sending anything to an authority; the risk assessment, the EU declaration of conformity, CE marking and conformity assessment; a general engine for deadlines of any law.

### Tasks

Each task is useful without the next one.

| Task | Delivers | After |
| :--- | :--- | :--- |
| `CRA-02` | Signals: someone hears about it when a known finding becomes exploited | — |
| `CRA-03` | Products and cases with deadlines | `CRA-02` |
| `CRA-04` | Releases with a frozen SBOM, support period and monitoring | `CRA-03` |
| `CRA-05` | Evidence report per product | `CRA-04` |
| `CRA-06` | Vulnerabilities of dev and test packages in releases, told apart | `CRA-04`, `CRA-05` |
| `CRA-07` | E-mail about new exploited vulnerabilities (`email-accounts-alerts.md`) | `CRA-02`, `NTF-02` |

## 3. Rules

### 3.1 Signals (`CRA-02`)

1. A signal is raised once for each project and advisory that is in the KEV catalogue while the project has an open or suppressed vulnerability finding for it. Different IDs of one advisory count as one. `Finding.Aliases` is filled by CI scans only, so the step also uses the CVE and GHSA of the advisory data of the same run.
2. The check compares findings with stored signals at the end of each `ActiveScan` run. It does not depend on who set `IsKev`, so a flag that came with a CI scan is covered too.
3. A suppressed finding raises a signal as well. It shows the reason of the suppression, because "not reachable" is an answer that the assessment needs.
4. A signal never disappears because the finding was resolved or the catalogue changed.
5. A finding whose `NewCriticalFinding` event already said that it is exploited gets a signal but no second notification.
6. The first run after the upgrade stores all existing matches and records one event with their number, not one for each. The event is recorded even for zero matches, because later runs recognise by it that they are not the first. It never creates a ticket.
7. The event uses the Azure DevOps route and automatic ticket of `NewCriticalFinding`, and creates no second ticket for a finding that has one. If all findings of a signal are suppressed, there is a notification but no ticket, because someone accepted them.
8. Findings cover the current inventory of active projects. What was sold is covered by releases (section 3.3, rule 6).

### 3.2 Products and cases (`CRA-03`)

1. A product covers one or more projects, and a project can belong to several products. A product is `InScope`, `OutOfScope` or `Undecided`. The first two need a reason.
2. A case belongs to one product and is an `ExploitedVulnerability` or a `SevereIncident`. An Auditor opens it from a signal or by hand, also without a CVE, for example after a customer reported an attack. A severe incident is only opened by hand.
3. The portal suggests a case for each signal in a product that is `InScope` or `Undecided`. It opens none itself. A signal is *unassessed* while such a product has no case for its advisory, or while there is no product at all. The products are those that have the project, and those with an affected release. Its age is always shown. A case for one CVE does not cover another CVE of the same advisory.
4. A case starts in `Assessing`. The Auditor then decides: `Reportable`, `Voluntary` or `NotReportable`, the last with one of these reasons and a text: not exploited in our product, code not reachable, known before 2026-09-11, product out of scope, other. The decision can change until the case is closed.
5. `Reportable` needs `AwareAt`, the time the company became aware. It cannot be in the future. A later correction needs a reason, and the audit log keeps the old value.
6. Deadlines exist only for `Reportable`. They are computed in UTC from the stored times and never stored themselves:
   * early warning: `AwareAt` + 24 hours
   * notification: `AwareAt` + 72 hours
   * final report, vulnerability: `MeasureAvailableAt` + 14 days. This is the time when users of *the company's own product* can get a fix or a mitigation. A person records it, and it is never taken from `FixedVersion`, which is about the component. Without it the portal shows "waiting for a fix or mitigation", not "on time". If it is earlier than `AwareAt`, the portal shows a warning and no deadline
   * final report, severe incident: one calendar month after the 72-hour notification was submitted, and "waiting for the notification" before that
   * The final report cannot be recorded before the time that its deadline counts from
7. The early warning, the notification and the final report are done when a person records the time of submission and the reference from the [reporting platform of ENISA](https://www.enisa.europa.eu/topics/product-security/single-reporting-platform-srp). The platform has no interface for programs yet. A late step stays marked as late. They cannot be skipped.
8. The portal prepares the text of each report from the [glossary](https://www.enisa.europa.eu/topics/product-security/single-reporting-platform-srp/cra-srp-glossary2) of ENISA (1.8 of 2026-12-21). What the portal does not know is typed once per case, for example the summary and the version of the product, and used in every later report. Missing required fields are named. The portal never fills in a guess. The recorded step keeps the text as it was, so later changes do not touch the evidence.
9. More steps have a date or a reason why not: users informed, and for a vulnerability also maintainer informed, fix shared with the maintainer, and fixed vulnerability published.
10. A `Reportable` case closes when every step is done or has its reason. Other decisions can be closed at once, and a case without a decision cannot. A closed case cannot be changed, but opened again.
11. Decisions are never overwritten. Each change adds an entry with the old and new values to the history of the case. Correcting `AwareAt`, `MeasureAvailableAt` or a recorded step needs a reason.
12. A project in a product, and a product with a case, cannot be deleted (`409`).

### 3.3 Releases (`CRA-04`)

1. A release belongs to one product and has a version that is unique in it, a release date, a support end date and a mark for a substantial modification. For each project of the product it freezes either the current baseline or an uploaded SBOM.
2. **Uploaded SBOM:** for versions that were sold earlier, and for a fix from an older branch. It takes the formats of the SBOM import (`SbomParser`), and changes neither the baseline nor the findings of the project.
3. **Baseline:** the request names the scan that the person saw for each project. If the baseline has moved since, the answer is `409`. A failed or missing baseline is refused. A partial one needs `acceptPartial: true`, and the release says so permanently.
4. Freezing stores the packages as rows, and the SBOM that the portal writes from them in CycloneDX as a document with its SHA-256. For an upload it also stores the SHA-256 and name of the file, but not the file, which may contain vulnerabilities. Both are in PostgreSQL, not in the reports folder, so that a backup of the database contains them. Neither changes afterwards.
5. The SBOM contains no vulnerabilities. They change, and the SBOM of a version does not.
6. `ActiveScan` checks the packages of releases too, also of archived projects and after the end of support. Matches are stored for the release. They create no project findings, no SLA and no tickets, but they do raise signals. A signal lists the affected releases. A withdrawn release is not checked, because it was created by mistake.
7. A release is kept until the later of 10 years after its release date and its support end date. Until then neither the release, nor its product, nor a project in it can be deleted (`409`). Archiving stays possible. A case is kept as long as its product, and at least 10 years after it was closed.
8. A release created by mistake can be withdrawn with a reason. It stays visible, marked as withdrawn, and is still kept.
9. A support end date less than five years after the release needs a reason (Art. 13(8)). Nothing is refused, because a shorter expected use is allowed.
10. **Dev and test packages (`CRA-06`, decision `CRA-SCOPE`):** the vulnerabilities of a release are those of its production packages. Those only in dev and test packages are counted apart and listed on request. A package is production if any project of the release has it with `IsDev` false or unknown. An exploited one is always listed and raises a signal in either case. The SBOM, the check and the evidence report leave nothing out.

### 3.4 Evidence report (`CRA-05`)

One report per product and period, as PDF, HTML and JSON: scope and its reason, releases with support dates and SBOM hashes, cases with all times and references, open and fixed vulnerabilities of supported releases, and the approved suppressions with their reasons. Its first page lists what the portal does *not* contain, for example the risk assessment and the declaration of conformity.

## 4. Data Model (claim `migrations`)

EF migrations, one per task.

| Table | Task | Columns |
| :--- | :--- | :--- |
| `exploitation_signals` | `CRA-02` | `Id`, `ProjectId` (FK), `AdvisoryId` (text, the CVE if there is one), `Ids` (text[], every known ID of the advisory), `Source` (`CisaKev`), `RaisedAt`, `IsInitial` (bool), `IsReleaseOnly` (bool), `AlertBatchId` (uuid null, `CRA-07`). Unique (`ProjectId`, `AdvisoryId`) |
| `products` | `CRA-03` | `Id`, `Name` (unique, ignoring case), `Version` (concurrency), `Manufacturer`, `Scope`, `ScopeReason`, `MemberStates` (text[]), `CreatedAt` |
| `product_projects` | `CRA-03` | `ProductId`, `ProjectId`. Primary key on both, `Restrict` on the project |
| `cra_cases` | `CRA-03` | `Id`, `Number` (generated, the neutral name of the case), `ProductId` (`Restrict`), `Kind`, `Title`, `AdvisoryId` (null), `Status`, `Decision` (null), `DecisionReason` (null), `DecisionNote` (null), `AwareAt` (null), `MeasureAvailableAt` (null), `FieldsJson` (typed fields of the reports), `OpenedAt`, `ClosedAt` (null), `Version` (concurrency, grows with every change of the case or its steps). Unique (`ProductId`, `AdvisoryId`) while not closed |
| `cra_case_steps` | `CRA-03` | `CaseId`, `Step`, `DoneAt` (null), `Reference` (null), `NotDoneReason` (null), `Text` (null). Primary key (`CaseId`, `Step`) |
| `cra_case_events` | `CRA-03` | `Id`, `CaseId`, `At`, `By`, `Action`, `DetailsJson`. Only added to |
| `releases` | `CRA-04` | `Id`, `ProductId` (`Restrict`), `Version`, `ReleasedOn`, `SupportEndsOn` (dates), `SupportReason` (null), `IsSubstantialModification`, `WithdrawnAt` (null), `WithdrawnReason` (null), `CheckedAt` (null), `CreatedBy`, `CreatedAt`. Unique (`ProductId`, `Version`) |
| `release_projects` | `CRA-04` | `ReleaseId`, `ProjectId` (`Restrict`), `ScanId` (null for an upload), `CommitSha` (null), `UploadSha256` (null), `UploadFileName` (null), `IsPartial`, `SbomJson` (`text`, because `jsonb` would rewrite it), `SbomSha256`. Primary key (`ReleaseId`, `ProjectId`) |
| `release_packages` | `CRA-04` | `ReleaseId`, `ProjectId`, `PackageId` (FK), `IsTransitive`, `IsDev`, `License`. Index on `PackageId` |
| `release_findings` | `CRA-04` | `ReleaseId`, `PackageId`, `AdvisoryId`, `Ids` (text[], as for signals), `Severity`, `IsKev`, `FixedVersion`, `FirstSeenAt`, `LastSeenAt`. Primary key (`ReleaseId`, `PackageId`, `AdvisoryId`) |

`release_packages` is the largest: one row per package and release. `CRA-04` measures `ActiveScan` with 50 releases of 2,000 packages before it is merged. Equal packages are asked about once.

## 5. Endpoints

Errors are `ProblemDetails`. Dates without a time zone are refused.

| Endpoint | Policy | Answer |
| :--- | :--- | :--- |
| `GET /api/v1/exploitation-signals` | `RequireAuditor` | `200`, paged, newest first; filter by project. `CRA-03` adds the products and cases of each, and the filter `unassessed` |
| `GET /api/v1/products`, `GET /api/v1/products/{id}` | `RequireAuditor` | `200` |
| `POST /api/v1/products`, `PUT` and `DELETE /api/v1/products/{id}` | `RequireAdmin` | `201`, `200`, `204`; `409` for a used name, or for deleting what has to be kept |
| `GET /api/v1/products/{id}/evidence?from=&to=&format=` | `RequireAuditor` | `200`, a file as `pdf`, `html` or `json`; `400` for a wrong period or format |
| `GET /api/v1/cra-cases`, `GET /api/v1/cra-cases/{id}` | `RequireAuditor` | `200` with the deadlines and their state |
| `POST /api/v1/cra-cases` | `RequireAuditor` | `201`; `409` if the product has an open case for this advisory |
| `PUT /api/v1/cra-cases/{id}/decision`, `PUT .../details` (title and typed fields), `PUT .../measure`, `PUT .../steps/{step}`, `POST .../close`, `POST .../reopen` | `RequireAuditor` | `200`; `400` for a missing reason or time; `409` for an old `version`, a closed case or a second open case |
| `GET /api/v1/cra-cases/{id}/steps/{step}/draft` | `RequireAuditor` | `200` with the prepared text and the missing fields |
| `GET /api/v1/products/{id}/releases` | `RequireAuditor` | `200` |
| `POST /api/v1/products/{id}/releases` | `RequireAdmin` | Multipart, with a scan ID or a file for each project. `201`; `400` for a file that cannot be read; `409` for a used version or a moved baseline; `413` over 30 MiB in total; `422` for a failed or missing baseline, or for gaps that were not accepted |
| `POST /api/v1/releases/{id}/withdraw` | `RequireAdmin` | `200` |
| `GET /api/v1/releases/{id}/findings` | `RequireAuditor` | `200` |
| `GET /api/v1/releases/{id}/sbom/{projectId}` | `RequireAuditor` | `200`, the stored bytes, with the SHA-256 as `ETag` |

## 6. Background Jobs

* **Signals** and the check of releases are part of `ActiveScan`, under its lock.
* **`CraDeadlines`** (`CRA-03`): `BackgroundJobs:CraDeadlines` with `Enabled` (`true`) and `IntervalMinutes` (`15`), advisory lock key `728391054`, manual run: yes. It records one event when half of the time to a deadline is over, one at 4 hours before the 24-hour deadline, and one when a deadline has passed. If several of these times are over, it records only the latest. Each event is one entry in the portal (type `CraDeadline`) and one e-mail per contact. A corrected time gives new events, and waiting e-mails about the old deadline are not sent. `job_runs` gets the number of events. A restart repeats none. Since `CRA-07` the job also sends the e-mail about new signals (`email-accounts-alerts.md` 3.4), and `job_runs` counts those signals too.

## 7. UI

* **Compliance** (`/compliance`) in the navigation, for Auditor and Admin, with the tabs *Signals*, *Cases*, *Products* and *Releases*.
* A case shows the next deadline first, as time left and as date with time zone. State is written out, not shown by color alone.
* The decision form shows what the portal knows beside it: where the package is used, reachability, suppressions, affected releases. It says that a KEV entry alone does not make a case reportable.
* An empty *Products* tab explains in two sentences who needs this. A company that sells no software can ignore the page.
* The notification for a signal is visible to every role, like a critical finding. It opens the finding for a Dev, and the signal for Auditor and Admin. Notifications about cases go to Auditor and Admin, and name neither the product nor the vulnerability.
* A page tour step for each new section (`page-tours.md`).

## 8. Audit, Security & Observability

* Audit actions: `ExploitationSignal.Raised`, `Product.Created`, `Product.Updated`, `Product.Deleted`, `CraCase.Opened`, `CraCase.Decided`, `CraCase.DetailsChanged`, `CraCase.MeasureRecorded`, `CraCase.StepRecorded`, `CraCase.Closed`, `CraCase.Reopened`, `Release.Created`, `Release.Withdrawn`, `ProductEvidence.Exported`.
* **A case describes a hole that is open and being used.** Its text is never written to logs, traces, the outbox, tickets or the weekly digest, and a Dev cannot read it. The audit log gets the case ID and the decision, not the text.
* Metrics: `tromba.cra.open_cases`, `tromba.cra.overdue_steps`, `tromba.cra.unassessed_signals`, without names in labels.
* **Removing a company** deletes its database and with it these records. The tenant admin tool keeps only the last backups. The guide has to say that whoever needs the records exports the evidence report and the SBOMs first.

## 9. Docs to Update

`docs/cra.md` (new, with the limits of section 1), `docs/advisory-feeds.md`, `docs/background-jobs.md`, `docs/reporting.md`, `docs/projects.md` (what cannot be deleted), `deploy/helm/README.md` (removing a company), the lock registry in `plan/specs/background-jobs.md`, `plan/ARCHITECTURE.md`.

## 10. Acceptance Criteria

`CRA-02`, `ExploitationSignalTests`:

1. A finding that exists and then appears in KEV raises one signal and one notification. A second run raises none.
2. The same happens when a CI scan set the flag.
3. A finding under another ID of the same advisory raises no second signal.
4. The first run over many exploited findings records one event with their number.
5. A suppressed finding raises a signal that names the reason.

`CRA-03`, `CraCaseTests`:

6. The deadlines are right across a change to summer time, a leap day and the end of a month.
7. Without `MeasureAvailableAt` the final report of a vulnerability has no deadline and is not shown as done or on time. With a time before `AwareAt` there is a warning and no deadline.
8. `NotReportable` without a reason, and `AwareAt` in the future, get `400`.
9. A Dev gets `403` for each case endpoint. The outbox, the audit log and the notifications contain neither title nor text of a case.
10. Two people who change one case at the same time: the second gets `409`.
11. `CraDeadlines` records each event once, also after a restart. A corrected `AwareAt` gives new events, and an e-mail about the old deadline is not sent.
11a. A time without a time zone gets `400`.
11b. A second open case for the same product and advisory gets `409`, also when a closed one is opened again.

`CRA-04`, `ReleaseTests`:

12. After a later scan with other packages, the SBOM of the release is the same byte for byte, and its hash matches.
13. A new advisory for a package that only an old release contains raises a signal that names that release. No project finding is created.
14. The same holds for an archived project and after the end of support.
14a. A vulnerability only in dev and test packages is not in the count of the release, but in one of its own. If it is exploited, it raises a signal (`CRA-06`, in `ExploitationSignalTests`).
15. Deleting a project, product or release that has to be kept gets `409`, and nothing is deleted.
16. A baseline that moved gets `409`, a failed one `422`, a partial one works only with `acceptPartial`.
17. A release from an uploaded SBOM changes neither the baseline nor the findings, and its stored SBOM contains no vulnerabilities even if the file did.

`CRA-05`, `ProductEvidenceTests`:

18. The report has every release and case of the period, and names what the portal does not contain.

## 11. Out of Scope / Follow-ups

* **Creating a release from a pipeline.** People forget to do it by hand. It needs a new endpoint for API keys and a CLI command, with the lock `portal-contract`.
* **E-mail to named contacts.** `NTF-02`, section 13.
* **More sources than KEV.** KEV is a US list. ENISA's European vulnerability database is an obvious second source, and it publishes a list that joins CISA KEV with the EU's own (`GET /api/kev/dump`; 32 of 1,902 entries were in the EU list only on 2026-12-27). The watchlist will use it (`watchlist.md`), but not for signals.
* **Newer SBOM formats.** BSI TR-03183-2 asks for CycloneDX 1.6 or SPDX 3.0.1 and more fields. Both are built (`REP-07`, `REP-08`), but several fields need data the portal does not have (`plan/specs/spdx3-export.md`, section 5). The Commission may still prescribe a format (Art. 13(24)); none was found by 2026-12-26.
* **Sending to ENISA**, once its platform offers an interface.
* **A public page for fixed vulnerabilities** and advisories in CSAF or VEX.

**Limits that stay:** the SBOM contains the packages that a scan finds. Code that was copied in, the operating system and hardware are missing.

## 12. Other rules that need the same data

No second module is planned. Signals, releases and the evidence report serve these rules too. Only the deadlines of a case belong to the CRA.

| Rule | Applies to | The portal helps with | Missing |
| :--- | :--- | :--- | :--- |
| [NIS2](https://www.springlex.eu/en/packages/nis2/nis2-directive/article-23/), Directive (EU) 2022/2555, with [Regulation (EU) 2024/2690](https://www.springlex.eu/en/packages/nis2/cmsi-regulation/article-1/) for cloud, data centre, managed service and other digital providers | Operators of important services, not products | Which components are in use, how fast they are patched, and documented reasons for not patching (annex, 6.6). Not read: annex 6.10 on vulnerability handling, to be checked first | Its incident reports (24 hours, 72 hours, one month) concern the operation of a service. They belong in an incident tool |
| [DORA](https://www.springlex.eu/en/packages/dora/rts-rmf-regulation/article-10/), Delegated Regulation (EU) 2024/1774, Article 10 | Banks, insurers and other financial companies, since 2025-01-17. Their suppliers get it through contracts | Tracking third-party and open source libraries, scans at least weekly for critical functions, recording vulnerabilities until solved, deadlines for patches. **The closest fit today** | A mark for critical or important functions. The criticality tier of a project could serve |
| Product Liability, [Directive (EU) 2024/2853](https://single-market-economy.ec.europa.eu/single-market/goods/free-movement-sectors/liability-defective-products_en) | Products sold from 2026-12-09, software included | Proof of what a version contained and when a vulnerability was handled | Releases (`CRA-04`). Claims are possible for 10 years, for some injuries [25](https://www.mhc.ie/mhcapsule/latest/application-of-limitation-periods-under-the-pld), so a company may want to keep more than the CRA asks for |

Not EU law, but often asked for:

| Rule | Applies to | The portal helps with | Missing |
| :--- | :--- | :--- | :--- |
| BSI [TR-03183-2](https://www.bsi.bund.de/dok/TR-03183-en) 2.1.0 | Voluntary German guideline for SBOMs under the CRA | Component names, versions, licenses and dependencies, in SPDX 3.0.1 and CycloneDX 1.6 | Fields listed in `plan/specs/spdx3-export.md`, section 5. One SBOM per version, without vulnerabilities, is what `CRA-04` does |
| PCI DSS 4.0.1, 6.3.2 and 6.3.3 | Whoever handles payment cards | An inventory of third-party components, and [critical patches within one month](https://tuxcare.com/blog/pci-dss-6-3-2-software-inventory/) through the SLA. Read in vendor articles only | Nothing known |

Checked only by name: the Machinery Regulation (EU) 2023/1230 applies from 2027-01-20 and matters for software in machines (G255). A proposal for one EU entry point for all incident reports ("Digital Omnibus") is still being negotiated.

## 13. Decisions and open points

The owner decided on 2026-12-26 (`CRA` in `plan/DECISIONS.md`):

1. A product can cover several projects. One product often comes from several repositories, and changing this later means converting records that must not change.
2. Only Auditor and Admin see cases, because a case describes a hole that is open and being used.
3. Deadlines reach named contacts by e-mail. The portal sends no e-mail today, so this is a task of its own (`NTF-02`), needed before `CRA-03` is used for real. Spec: `plan/specs/email.md`.
4. Cases cover severe incidents as well, opened by hand only.

A lawyer has to answer whether Tromba itself is a product under the CRA. The portal is used in a browser, so on its own it is probably not. The CLI is installed by the customer. If it is sold, it may be one, together with the portal functions that it needs (G21).

## 14. As Built

**`CRA-02`** (2026-12-26), as in section 3.1, with these choices:

* `ExploitationSignalRecorder` raises one signal for each ID that is in the catalogue. An advisory with two listed CVEs gives two signals. If a scan sets `IsKev` and the catalogue has none of the IDs, the signal gets the CVE, or else the ID of the finding.
* The event type is `KnownExploited`. The rule of the generated column `outbox_messages."Destination"` had to change, so `BackgroundJobs.sql` drops and rebuilds that column when it does not know the type. Whoever adds the next event type has to change the check there.
* Findings that a CI scan reported first can now get an automatic ticket when they are exploited. Before, only findings of the active scan did.

**`CRA-03`** (2026-12-26), as in section 3.2, with these choices:

* The clock (`CraClock`), the fields of the reports (`CraReport`) and the rule for unassessed signals (`SignalAssessment`) are in `TrombaPortal.Infrastructure/Governance`, because the modules do not reference each other.
* `Voluntary` shows the same steps as optional, without deadlines, and closes at once.
* A recorded step can be taken back with a reason. The time of a fix, or the notification of an incident, cannot be taken back while the final report that counts from it is recorded.
* The draft offers the required fields of the glossary and the optional ones that belong to them. The form of ENISA has more optional fields, so the page links to the glossary.
* The steps of a case were not tried on the real platform of ENISA, and no reminder was sent through a real mail service.

**`CRA-04`, first part** (2026-12-27): rules 1 to 5 and 7 to 9 of section 3.3, with these choices:

* The endpoints and the freezing are in `Modules/Ingestion`, not in Governance. They need `SbomSource`, `CycloneDxBuilder` and `SbomParser`, and the modules do not reference each other.
* The request names every project of the product exactly once. A product without projects cannot have a release.
* A file with packages that the portal cannot read counts as partial, like a partial scan. Both need `acceptPartial`, and the refusal names the gaps of all projects at once. A baseline that came from an SBOM import does not count as partial, because only the audit log knows what the import skipped. Its SBOM says `unknown`.
* The SBOM of an uploaded file carries the version of the release. That of a baseline carries the commit, like the export of the project.
* New packages from a file get no license on the shared `packages` row, because approvals of other projects read it. The license is on `release_packages`. NuGet packages take the spelling that the portal already has, because later scans take theirs from the same table.
* `IsDev` is also true for packages that only tests use.
* A release has no endpoint to delete it, so rule 7 holds for good. A withdrawn release keeps its version.
* The audit log names the product, the version, the dates, the reasons and the hashes.

**`CRA-04`, second part** (2026-12-27): rule 6 of section 3.3, with these choices:

* `ReleaseCheck` runs as the last step of `ActiveScan`. If a feed fails there, the run fails, but the findings and signals of projects are saved already.
* A signal is still raised once for each project and advisory. If it exists already, an affected release is added to it without a new event.
* An event about releases names no finding. Only Auditor and Admin see it, because a Dev cannot open releases.
* Such a signal has `IsReleaseOnly`. When the advisory reaches the current code, the flag is cleared and the normal event is sent, with a ticket if configured. While it is set, only products with an affected release have to assess it, so withdrawing a mistaken release settles it.
* The single event for the first run (section 3.1) does not cover releases. They get one event each if they exist before the first run.
* `CheckedAt` tells "nothing found" from "not checked yet". A row that is older than `CheckedAt` was not found by the last check. It is kept, but not counted.
* A new release requests a run with the trigger `ReleaseCreated`, which does not wait for the interval of the job.
* The early warning of a case names the packages of affected releases as components.
* The tests for criteria 13 and 14 are in `ExploitationSignalTests`.
* **Measured** with 50 releases of 2,000 packages (100,000 rows) and feeds that answer at once: a run takes 1.2 to 2.6 seconds, and 0.2 seconds without releases. OSV gets one request for each 100 different packages, plus one for each vulnerability, so real runs depend on how much the releases have in common.

**`CRA-05`** (2026-12-27): section 3.4, with these choices:

* `GET /api/v1/products/{id}/evidence` builds the report on request. It is not a report of the reports workspace, because those are kept as files, and the texts of cases must not be. The audit log gets the product, the period and the format.
* The loader is `Infrastructure/Governance/ProductEvidence`. The endpoint and the renderers are in `Modules/Ingestion`, where the PDF code is. HTML and PDF are made from the same list of blocks. JSON has the data itself.
* The period chooses releases that came out by its end and were still supported at its start, and cases that were open in it. The start of a case is the earlier of `AwareAt` and `OpenedAt`. The number of the others is stated. All states are as of the time of creation, because the portal does not keep earlier ones.
* "Fixed" is not used. The report names the first release after all affected ones that lacks the advisory under each of its IDs. The release counts only if it was checked, was not withdrawn, has no gaps and has the same projects. An advisory that the feeds dropped is shown as no longer reported.
* A recorded step stays in the report after the decision changed to "does not have to be reported".
* Approvals are those of vulnerabilities and packages, for the projects of the product and of its releases, and for the whole company. Deleted ones are only in the audit log, and the report says so.
* No format shortens a list or a text, however long the PDF gets. Each vulnerability keeps what was found in each release: package version, project, severity, exploited or not, fixed version, first seen, and whether the last check still found it. Withdrawn releases are included, as of their last check.
* The PDF says on its first page if letters were replaced.
* **Measured** with 50 releases that have 400 vulnerabilities each (20,000 rows): under 0.5 seconds for each format.

**`CRA-06`** (2026-12-28): rule 10 of section 3.3, with these choices:

* No migration: `release_packages.IsDev` had it already. It does not tell dev from test, so the page says "Dev or test".
* The endpoint for the vulnerabilities of a release returns all of them with `isDevOnly`, and the page filters. `vulnerabilities` of a release counts production only, `devOnlyVulnerabilities` the rest, and `exploited` both.
* The evidence report marks each project on its own, because its lines name the project.
