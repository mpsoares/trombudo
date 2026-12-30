# Executive dashboard, triage inbox and digest

Use the dashboard to find where risk is concentrated, then use the findings inbox to assign work. Every signed-in user can read both views. Both exclude archived projects.

## Take a tour of a page

**Tour this page** in the header explains every section of the page that is open: what it shows, how to read it and what you can do there. It never starts by itself and changes nothing. Move with the buttons or the arrow keys, and close it with Esc.

The tour covers what is on screen for you. Sections that your role cannot see or that have no data are left out. On a page with tabs it explains the open tab, so start it again on another tab. A dot on the button marks a tour you have not opened yet. That is remembered per user in the browser.

For developers: the texts are in the `*.tour.ts` files next to each page. A step belongs to the element with the same `data-tour` value, and `npm test` fails when one is missing.

## Read the dashboard

Open `/dashboard` and select a product group, owner team or criticality tier. Choose 30, 90 or 180 days for the trend window. The dashboard starts at 30 days.

- Check the incomplete-scan banner (shown whenever any project has a partial, failed or filtered scan) and **Scan Gaps** before interpreting the health grade. **Scan Gaps** combines incomplete assessments with up to 15 projects that have no scan or a last scan older than 14 days, and **Highest-Risk Projects** marks incomplete projects with an inline badge. Projects that never reported an assessment status stay quiet on the dashboard. A recent feature branch scan can leave the [baseline](protected-branches.md) unchanged.
- Check **Vulnerability data** in the sidebar. An amber banner on finding pages says when stored packages were last checked against the vulnerability feeds if that check is out of date, failed or never ran. A low count means little until it is **Current**. See [feed freshness](background-jobs.md#check-feed-freshness).
- **No data** means the portal holds no package and no unresolved finding for a project, so it cannot tell whether the project is clean. Such a project has no grade, stays out of the organization, group and team scores, and is counted under the health grade (`noDataProjectsCount`). `healthScore` and `healthGrade` are `null` when nothing in scope can be scored. The digest and reports follow the same rule.
- The finding counts, burn-down trend, leaderboard and hotspots leave out development and test dependencies, unless a project's SLA settings include them. **Org License & SBOM Posture** shows the production, dev, test and excluded split for information. Their links open the inbox with the production scope, so for such a project the inbox lists fewer findings than the dashboard counts. The trend applies today's classification and settings to past days too, so reclassifying a component changes the whole chart.
- Compare open findings, known exploited vulnerabilities (KEV), [SLA and resolution metrics](sla-engine.md) and the burn-down trend. Check incomplete assessments before treating a drop in findings as a fix.
- **Resolved** counts each finding that is fixed now and whose latest fix falls in the window, once. A finding that came back does not count. The mean time to resolve (MTTR) is the average over those findings, each measured from its first sighting, or from when it came back, to its latest fix. The card, the trend, reports and the digest follow this rule; the digest covers the last seven days. [SLA analytics](sla-engine.md#sla-analytics) counts every fix instead, including ones that were later undone, so its figures can be higher.
- Use **Blast-Radius Hotspots** to identify advisories affecting several projects. Use the **Quick-Win Remediation Leaderboard** to find packages with reported fixes. The target is the newest fixed version among the counted findings, so upgrading to it covers all of them; it can be a prerelease or a new major version. The digest's suggested quick win uses the same rule. Check version compatibility in each repository before upgrading.

`GET /api/v1/dashboard/overview?days=90&staleDays=14` accepts `groupId`, `team` and `tier`. The API accepts a stale threshold from 1 to 365 days.

## Work the triage inbox

Open `/findings`. The UI starts with open findings. Use the KEV or overdue preset first, then narrow by team, project, fix availability or ticket status. Filters, search and page are kept in the address, so you can bookmark or share a view and use Back. Results put KEV first, then higher severity, higher EPSS and earlier first-seen dates. A project's **Findings** tab uses the same order.

For example, `GET /api/v1/findings?status=Open&isKev=true&hasWorkItem=false` lists open KEV findings without tickets. Set `status` explicitly in API calls when you want only open items. Additional filters include `severity`, `type`, `minEpss`, `fixableOnly`, `overdueSlaOnly`, `search`, `projectId`, `groupId`, `team` and `tier`. The API defaults to 25 rows per page and caps `pageSize` at 100.

**Export CSV** downloads every finding that matches the current filters, in the same order as the list. The API equivalent is `GET /api/v1/findings/export` with the same filters. In this and the other CSV exports, text starting with `=`, `+`, `-`, `@`, a tab or a carriage return gets a leading apostrophe so a spreadsheet does not run it as a formula. The same applies after a semicolon, tab or line break inside a cell, where some spreadsheets start a new cell. Scoped npm packages are affected: `@angular/core` is written as `'@angular/core`, so remove the apostrophe before matching names in a script.

An open finding has its own address, `/findings?finding={id}`. **Copy link** in the finding puts it on the clipboard. The link opens that finding whatever filters the reader has, also after it is resolved or its project is archived, and stops working when the project is deleted. Readers need to sign in. `GET /api/v1/findings/{id}` returns the same finding.

Open the finding to check [advisory details](advisory-feeds.md), the affected version, any proposed fix and [reachability](reachability.md). Check for an existing work item before [creating one](background-jobs.md). For an exception, [request a suppression](suppression-review.md). For a cross-project incident, [preview the impact](war-room.md).

**Ticket**, **Create work item** and the bulk **Create ticket for N findings** button first show which work items or issues would be created, in which Azure DevOps project or GitHub repository, and which findings are skipped and why. Selected findings share one work item per portal project, grouped by package, and each of them shows its number. Select findings separately if different people will fix them. Nothing is created until you confirm. Changing a filter or the page clears the selection. Tickets link to the provider that holds them: `#123` for Azure DevOps, `owner/repo#123` for [GitHub](github.md). The API equivalent of this check is `POST /api/v1/findings/work-items/preview` with up to 100 `findingIds`.

## Follow notifications

The bell in the header shows how many notifications are unread. It opens `/notifications`, which lists the last 30 days, at most 100 entries, newest first:

| Notification | When | Opens |
| --- | --- | --- |
| Close to or past the SLA date | First day a finding is [at risk or breached](sla-engine.md) | The finding, or the project's findings |
| New critical or known exploited finding | An active scan finds it first | The finding, or the project's findings |
| Known to be exploited (CISA KEV) | A vulnerability of a project [becomes known to be exploited](cra.md) | The finding. For AppSec Auditors, Auditors and Admins, the Compliance page. Only they are told if just a release is affected |
| High chance of being exploited (EPSS) | An active scan sees a high first score or a sharp rise | The finding, or the project's findings |
| Suppression request to review | Until it is decided or lapses. Only for those who [can decide on it](suppression-review.md#who-decides) | [Suppressions](suppression-review.md) |
| Suppression expires soon | First day of the expiry warning, until the approval is extended or ends | Suppressions |
| A legal deadline is near or has passed | A [case](cra.md#get-reminded) has a report due, until it is recorded. AppSec Auditors, Auditors and Admins only | The case |
| Executive digest | Each recorded snapshot, with its figures | The dashboard |

Events of the same kind, project and UTC day are one entry with a count. Archived projects are left out. If the portal was down for a whole UTC day, overdue findings are listed again. Opening the page marks everything listed as read. That is remembered per user in the browser, so another browser starts unread.

Notifications exist only in the portal, except new exploited vulnerabilities and legal deadlines, which also go to the [e-mail contacts](email.md), and new suppression requests, which the people who can decide on them also [get by e-mail](email.md#tell-reviewers). A critical finding that a CI scan reports first creates no notification unless it is known to be exploited, and neither does the decision on a suppression request. The API is `GET /api/v1/notifications`.

## Record an executive digest

As an Admin, open **Integrations & System → Weekly Executive Digest** (`/admin/integrations`). **Record snapshot** stores an organization-wide snapshot even when scheduling is disabled. It includes health, open and overdue counts, recent resolutions, suppressions, stale projects and a suggested quick win. It counts findings as the dashboard does, so development and test dependencies are left out. Dashboard filters do not carry over.

`POST /api/v1/integrations/executive-digest/send-now` returns the snapshot, an outbox message ID and `dispatched: false`. This is a portal record. **Last recorded** is when the latest snapshot was stored. Its figures appear in everyone's [notifications](#follow-notifications). Nothing is sent by email or Teams. Look for `ExecutiveDigest.Triggered` in the [audit log](suppression-review.md).

There are two separate settings to check.

- `GET` and `PUT /api/v1/integrations/executive-digest` read and save the Admin form. Defaults are disabled, Monday at 08:00 UTC and 14 stale days. The saved threshold is used when generating a snapshot.
- The [ReportsDigest job](background-jobs.md) runs on its own schedule or by manual trigger. Its host schedule defaults to disabled with a 168-hour interval. The worker calls the snapshot operation directly and ignores the form’s enabled flag, weekday and hour. Check job history to confirm when it ran.
