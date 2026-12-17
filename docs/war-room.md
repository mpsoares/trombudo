# Zero-Day War Room

Open **Zero-Day War Room** and enter a CVE, a GHSA or a package with a version or range. The page lists every active project that uses an affected package, grouped by criticality tier (Tier 1 first) and owner team. Each package shows whether it is a direct or transitive dependency, its findings and any existing Azure DevOps ticket.

## What you can search

| Input | Example | How it is matched |
| --- | --- | --- |
| CVE or GHSA | `CVE-2021-44228` | Recorded open findings, plus package ranges and aliases from OSV and GitHub |
| Package and range | `lodash@<4.17.21` | Current inventory only. Prefix `npm:` or `nuget:` to limit the ecosystem |
| Any version | `nuget:Newtonsoft.Json@*` | Every version in inventory |
| Exact version | `pkg@1.2.3` | That version only |

Ranges accept comparator sets (`>=1.2.0 <1.10.0`, `>=1.0, <2.0`), alternatives (`<1.0 || >=2.0`) and NuGet interval notation (`[1.0,2.0)`).

Only a validated CVE or GHSA identifier leaves the portal, and only to OSV and GitHub. Package searches never contact a provider. Archived projects are excluded. A warning appears when provider data is partial or unavailable. The results then rely on recorded findings only.

## Responding

Every role that can read projects can search. Only an **Admin** can use **Review response**. Developers and auditors see the results and receive 403 from the API if they try to respond.

**Queue response** adds, for each project with a ready destination:

- one Azure DevOps work item per project, covering its affected packages, and
- one Teams alert per project.

The projects, packages and destinations in the confirmation are exactly what is queued. Delivery then runs through the outbox worker (`Integrations:EnableOutboxWorker`) or **Integrations → Dispatch Outbox**. Select **Refresh impact** to see the delivery status.

Destinations use the existing per-project Teams and Azure DevOps settings, falling back to the global ones. A project without an enabled destination shows **Not configured** and is skipped.

### Status values

| Status | Meaning |
| --- | --- |
| Ready | Will be queued on confirmation |
| Queued | Accepted and waiting for delivery or a retry |
| Sent | Delivered. A ticket also shows its work item number |
| Failed | Retries are exhausted. See the outbox error |
| Already linked | Every matching finding already has a ticket |
| Suppressed | Only suppressed or resolved findings remain |
| Not configured | No enabled destination for this project |

## Safeguards

- **Preview ID.** The confirmation carries a hash of the impact and the messages that would be created. If inventory, findings, aliases or destinations change after you review, the API returns 409 and nothing is queued. Refresh and review again.
- **No repeats.** Each project and package set is queued once per incident. Confirming the same impact again returns 409. Two admins confirming at once cannot both succeed, because the outbox key is unique.
- **Revalidation at delivery.** Before sending, the worker checks that the project is still active, the packages are still in inventory, matching findings are still open and unticketed, and the Teams or Azure DevOps destination has not changed since approval. Otherwise the message fails and nothing is sent. Changing an integration after confirming therefore needs a new review. A failed message keeps its key, so the same incident cannot be queued again for that project and package set.
- **Audit.** Queuing writes an `Incident.ResponseQueued` audit record. A created work item writes `Incident.WorkItemCreated`.
- **Findings.** For advisory searches the ticket number is stored on the matching findings. Package-range searches are investigations and do not change findings.

## API

| Request | Role | Result |
| --- | --- | --- |
| `POST /api/v1/incidents/preview` with `{"query": "..."}` | Developer | 200 with impact and a `previewId`. 400 for unsupported input |
| `POST /api/v1/incidents/respond` with `{"query": "...", "previewId": "..."}` | Admin | 202 with the queued counts. 400, 403, or 409 for a stale or repeated impact |

No migration is needed. The feature adds the `IncidentTicket` and `IncidentAlert` outbox event types.
