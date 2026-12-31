# Request, review and audit a suppression

A suppression is a time-limited exception. Use it when a finding needs a documented decision, for example when a vulnerable code path is unreachable. Include enough evidence for another person to review the decision before it expires.

## Submit a request

1. Open a finding under `/findings` or in the project's **Findings** tab. Choose **Request suppression**. The form scopes the request to that project.
2. Check the target. Use `Cve` for the recorded CVE or GHSA ID, `Package` for a package or `License` for a license ID. Check the [matching rules](suppression-taxonomy.md) before choosing a broad target.
3. Read how many current findings the rule would cover. A rule applies to every match in the project, not only the finding you opened. A known exploited vulnerability (KEV) shows an extra warning.
4. Select the reason (none is preselected), explain the evidence and mitigation, and choose a future expiry. Submit.

The finding then shows **Suppression pending** in the inbox and in the project's **Findings** tab, and offers no second request while that one waits. Open the finding to follow the decision: who reviewed it, the comment, and how long an approval lasts. When e-mail is set up, the portal also sends you a short [e-mail](email.md#tell-requesters) once somebody else decides on your portal requests (at most once every 15 minutes, without the comments or target details). An approved finding stays `Open` until the next scan of the project applies the rule. After a rejection you can read the reason there and request again.

If several rules match, the finding shows an approval in effect first, then a waiting request, then the latest decision that no longer covers it. Matching follows the [register's rules](suppression-taxonomy.md#how-a-rule-is-matched). The API returns the same information as `suppression` on each item of `GET /api/v1/findings` and `GET /api/v1/projects/{id}/findings`.

`GET /api/v1/suppressions/preview?projectId={id}&targetType=Cve&targetValue={cve}` returns the same count without saving anything. The API equivalent of the form is `POST /api/v1/suppressions/request`. Include `projectId` for a project exception. Omitting it requests a global exception. The target value is limited to 300 characters, justification to 2,000 and `expiresAt` must be a future UTC timestamp. A `409` means the same target already has a request waiting in that scope. A request past its expiry does not count. Eligible local rules of a scan also enter review as pending requests, whatever its branch.

**Rules in a repository are only requests.** A rule in `.tromba/suppressions.yaml` hides nothing until the request is approved: the finding stays `Open` in the portal and still fails the build. The first scan after the approval passes. Active scans follow approvals too: a finding they add or reopen under an approval in effect is `Suppressed` and sends no new-finding alert. A scan of any branch creates the request, once per target. An approval applies to the whole project. When a scan of a [protected branch](protected-branches.md) has a different rule for the same target, that rule replaces a request still waiting from another branch. The replacement is a new request, so an auditor who still has the old one open cannot approve the new text by mistake. Requests made in the portal and decisions are never replaced. After a rejection it stays open, and the same rule is not requested again. `exclude_advisories` in the CLI config has no effect with a portal. Changing its reason or expiry makes a new request. An advisory rule that matches nothing in the scan is not requested.

Developers can request the rules of a repository without a scan, and see what was decided on them, with `tromba sync --push` and `tromba sync` (see the CLI's configuration guide). `POST /api/v1/policy/sync` answers it, with an API key.

## Review and verify

### Who decides

| Target of the suppression | Who can approve, reject, change or delete it |
| --- | --- |
| `Cve` | AppSec Auditor, Auditor, Admin |
| `License` | License Auditor, Auditor, Admin |
| `Package`, which hides vulnerabilities **and** licenses of the package | Auditor, Admin |

**Nobody but an Admin can approve their own request.** Another person has to do it. The same holds for changing an approved suppression that you requested, for example to extend it. You can always reject or delete it, if your role can decide on it. An Admin is exempt, so that a company with one reviewer can work. The audit log then shows `selfApproved: true`.

**Limit:** this cannot be checked for a request from a rule file, because the name in the file is unverified. An auditor who wrote the rule can approve it, so look at the names marked **(unverified)**.

### Decide

Reviewers open **Pending Approvals Queue** in `/suppressions`. It shows the requests that they can decide on, and marks their own with **Your request**. Waiting requests also appear in their [notifications](dashboard.md#follow-notifications), and an [e-mail](email.md#tell-reviewers) tells them about new ones. Check the project or global scope, requester, evidence, expiry and any **Would override policy gate** warning. A requester marked **(unverified)** comes from a rule file in a repository: anyone who can edit that file can write any name there. The branch it came from is shown next to it. The suppression register and reports mark it too, and the API returns the branch as `requestedFromBranch` (`null` for a request made in the portal).

| Decision | Required input | Result |
| --- | --- | --- |
| Approve | Keep or set a future expiry | `Approved`. The active rule enters [policy sync](scan-upload.md) and can pause a matching [SLA](sla-engine.md). |
| Reject | Explain the decision in a comment | `Rejected`. The rule stays out of policy. |

`POST /api/v1/suppressions/{id}/review` accepts `decision` (`Approve` or `Reject`), `comment` (up to 1,000 characters) and an optional `expiresAt`. A `400` indicates invalid input, including a missing or unknown `decision`, and nothing is decided. A `403` means that your role cannot decide on the target, or that it is your own request; the message says which. A `409` means the request is no longer pending. Reload the register before acting again.

To give several requests the same decision, select them in the queue and choose **Approve selected** or **Reject selected**. The queue shows 50 requests per page and a selection covers one page. The dialog lists every request with its warnings. The comment is recorded for each one, and each approval keeps the expiry its request asked for. If one request can no longer be reviewed, or you may not decide on it, nothing changes and the message names it. To approve a request past its expiry, review it on its own and set a new date.

`POST /api/v1/suppressions/review` does the same with `ids` (1 to 100), `decision` and `comment`.

An Admin can also create an approved rule directly, with **New Suppression** or `POST /api/v1/suppressions`. For the auditor roles the button is **Request suppression**, and another person approves. Those who can decide on a suppression can update or delete it with `PUT` or `DELETE` on `/api/v1/suppressions/{id}`. Check the effective policy for the project's slug after a decision. A rule stops applying at expiry even if its stored status still says `Approved`. When an approval ends, its findings open again unless another approval covers them: at once when it is deleted or changed, and within minutes when it expires (the [`SlaAlerts` job](background-jobs.md), or the project's next protected-branch scan if that job is off). Use **Rule state → Expired rules** to find it.

## Trace a decision

The auditor roles and Admins can open `/audit`, filter by actor, entity type `Suppression`, action and date range, then inspect the details. Follow `Suppression.Requested` to `Suppression.Approved` or `Suppression.Rejected`. A request from a rule file starts with `Suppression.ImportedFromCli`, whose actor is the API key that uploaded the scan, not the name in the file. `Suppression.Replaced` records a request that a protected branch replaced. Direct administration produces `Suppression.Created`, `Suppression.Updated` and `Suppression.Deleted`.

For one rule use `GET /api/v1/audit-logs?entityType=Suppression&entityId={id}`. Results are newest first. `actor` and `action` accept partial matches. `from` and `to` are inclusive timestamps. A License Auditor gets no entries about exploited vulnerabilities and compliance cases, and no note that they are missing. Pagination starts at `page=1`, with `pageSize=50` by default and a maximum of 200.
