# Zero-Day War Room

Open **Zero-Day War Room** (`/war-room`), enter a CVE, a GHSA or a package with a version or range, and choose **Check impact**. The page lists every active project that uses an affected package, grouped by criticality tier (Tier 1 first) and owner team. Each package shows whether it is a direct or transitive dependency, its findings and any existing Azure DevOps ticket.

## What you can search

| Input | Example | How it is matched |
| --- | --- | --- |
| CVE or GHSA | `CVE-2021-44228` | Recorded open or suppressed vulnerability findings, plus package ranges and aliases from OSV and GitHub |
| Package and range | `lodash@<4.17.21` | Current inventory only. Prefix `npm:` or `nuget:` to limit the ecosystem |
| Any version | `nuget:Newtonsoft.Json@*` | Every version in inventory |
| Exact version | `pkg@1.2.3` | That version only |
| Package URL | `pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1` | Current inventory only, for npm, NuGet, PyPI, Maven, Go and Cargo. Without a version, every version |

Ranges accept comparator sets (`>=1.2.0 <1.10.0`, `>=1.0, <2.0`), alternatives (`<1.0 || >=2.0`) and NuGet interval notation (`[1.0,2.0)`).

During preview, the portal sends only validated CVE or GHSA identifiers to OSV and GitHub. Package searches never contact a provider. Archived projects are excluded. A warning appears when provider data is partial or unavailable. If no usable provider ranges are available, the results rely on recorded findings only.

### Narrow it down

- **Origin** and **Vendor** limit the search to your own projects or to [third-party software](projects.md), also by part of the vendor name. A vendor project shows its vendor, product version and contact address.
- **Include CRA releases** also lists [releases](cra.md) that contain an affected package, including withdrawn ones. Only AppSec Auditors, Auditors and Admins can use it, others get `403`. It is information only: nothing is created for a release.

### Is a project really affected?

Each finding shows what a [VEX document](reporting.md) would say about it:

| Label | Meaning |
| --- | --- |
| Affected | The vulnerable code is reachable |
| Not affected | Somebody approved a suppression that says so, or reachability analysis found no path and the vulnerability is not known to be exploited |
| Under investigation | Not analyzed, not certain, or the risk was accepted |

A finding is not called "not affected" only because it is unreachable while it has not been compared with the CISA KEV catalog by an Active Scan.

### Export the impact

**CSV**, **JSON** and **OpenVEX** download what the search found, with the same origin and vendor filter. Every signed-in user can export, and the audit log records `Report.Exported`.

- Warnings about partial advisory data are in every format.
- CSV has one row per finding, and one for a package without a finding. If nothing matches but there are warnings, one row has the warnings. Releases are not in the export.
- OpenVEX has one statement per project, package and vulnerability. For an advisory search, a package in the affected range that no scan reported yet is `under_investigation`. OpenVEX needs at least one statement, so a search without a vulnerability gives `400`.
- OpenVEX names every matched project. Check whom you send it to. For one product, use the VEX export of the project or release.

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
| `POST /api/v1/incidents/preview` with `{"query": "..."}` and optional `origin` (`FirstParty`, `ThirdParty`), `vendor`, `includeReleases` | Every signed-in user. `includeReleases` needs AppSec Auditor, Auditor or Admin | 200 with impact and a `previewId`. 400 for unsupported input, 403 for releases without the role |
| `POST /api/v1/incidents/export` with `{"query": "...", "format": "csv"}` (or `json`, `openvex`) and optional `origin`, `vendor` | Every signed-in user | 200 with the file. 400 for unsupported input or an empty OpenVEX document |
| `POST /api/v1/incidents/respond` with `{"query": "...", "previewId": "..."}`, and the `origin` and `vendor` of the preview | Admin | 202 with the queued counts. 400 for invalid input, 403 for insufficient access, 409 for a changed preview or no new actions |
