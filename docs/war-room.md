# Zero-Day War Room

Open **Zero-Day War Room** (`/war-room`), enter a CVE, a GHSA or a package with a version or range, and choose **Check impact**. The page lists every active project that uses an affected package, grouped by criticality tier (Tier 1 first) and owner team. Each package shows whether it is a direct or transitive dependency, its findings and any existing Azure DevOps ticket.

## What you can search

| Input | Example | How it is matched |
| --- | --- | --- |
| CVE or GHSA | `CVE-2021-44228` | Recorded open or suppressed vulnerability findings, plus package ranges and aliases from OSV and GitHub |
| Package and range | `lodash@<4.17.21` | Current inventory only. Prefix `npm:` or `nuget:` to limit the ecosystem |
| Any version | `nuget:Newtonsoft.Json@*` | Every version in inventory |
| Exact version | `pkg@1.2.3` | That version only |

Ranges accept comparator sets (`>=1.2.0 <1.10.0`, `>=1.0, <2.0`), alternatives (`<1.0 || >=2.0`) and NuGet interval notation (`[1.0,2.0)`).

During preview, the portal sends only validated CVE or GHSA identifiers to OSV and GitHub. Package searches never contact a provider. Archived projects are excluded. A warning appears when provider data is partial or unavailable. If no usable provider ranges are available, the results rely on recorded findings only.

## Responding

Every role that can read projects can search. Only an **Admin** can use **Review response**. The other roles see the results and receive 403 from the API if they try to respond.

Review the matching packages, owners and existing ticket numbers. **Queue response** adds one work item request per ready project, covering its eligible packages. The Teams count in the UI is a legacy field and stays at zero.

The preview shows the destination of each project. With Azure DevOps the portal uses the project's [settings](background-jobs.md), falling back to the global configuration only if no project override exists. A disabled override prevents delivery. With [GitHub](github.md) it uses the project's repository or the central one. The automatic creation thresholds for routine findings do not apply to this Admin action.

Select **Refresh impact** to check progress after the outbox dispatcher runs. An inventory match can justify a ticket even without a recorded finding. The portal never creates a finding from that match.

### Status values

| Status | Meaning |
| --- | --- |
| Ready | Will be queued on confirmation |
| Queued | Accepted and waiting for delivery or a retry |
| Sent | Delivered. A ticket also shows its work item number |
| Failed | The message is in [Outbox Dead Letters](background-jobs.md). Check the error before retrying. |
| Already linked | Each eligible package already has a linked advisory ticket |
| Suppressed | No eligible advisory package remains after excluding those with only suppressed matches. |
| Not configured | No enabled destination for this project |

## Safeguards

- **Preview ID.** The confirmation carries a hash of the impact and the messages that would be created. If inventory, findings, aliases or destinations change after you review, the API returns 409 and nothing is queued. Refresh and review again.
- **No repeats.** Each project and package set is queued once per incident. Confirming the same impact again returns 409. Two admins confirming at once cannot both succeed, because the outbox key is unique.
- **Revalidation at delivery.** Before sending, the worker checks that the project is still active, the packages are still in inventory, matching findings are still open and unticketed, and the provider and destination have not changed since approval. Otherwise the message fails and nothing is sent. Changing an integration after confirming therefore needs a new review. A failed message keeps its key, so the same incident cannot be queued again for that project and package set.
- **Audit.** Queuing writes an `Incident.ResponseQueued` audit record. A created work item writes `Incident.WorkItemCreated`.
- **Findings.** For advisory searches only matching open vulnerability findings on the selected packages receive the ticket number, and the ticket states their earliest [SLA](sla-engine.md) deadline as of ticket creation (or notes if the SLA is paused). Package-range searches are investigations and do not change findings or carry an SLA deadline.

## API

| Request | Role | Result |
| --- | --- | --- |
| `POST /api/v1/incidents/preview` with `{"query": "..."}` | Every signed-in user | 200 with impact and a `previewId`. 400 for unsupported input |
| `POST /api/v1/incidents/respond` with `{"query": "...", "previewId": "..."}` | Admin | 202 with the queued counts. 400 for invalid input, 403 for insufficient access, 409 for a changed preview or no new actions |
