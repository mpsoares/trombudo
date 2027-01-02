# Exploited vulnerabilities and the EU Cyber Resilience Act

A company that sells software in the EU has to report a vulnerability that attackers exploit in its product, within 24 hours after it became aware of it. The portal helps you to notice such a vulnerability early. It does not decide whether you have to report it, sends nothing to an authority and gives no legal advice.

## See what is known to be exploited

AppSec Auditors, Auditors and Admins open **Governance → Compliance** (`/compliance`). It lists each vulnerability of a project, or of a [release](#keep-what-you-released), that is in the [KEV catalogue](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) of the US agency CISA, or that a scan reported as such. Each entry shows the packages, their status and reachability, why a suppressed finding was accepted, and the affected releases.

- **It is a reason to check, not a verdict.** The catalogue says that attackers use the vulnerability somewhere. Under the Act, a vulnerability in a component has to be reported if it was exploited in your own product.
- **An entry stays**, also when the finding is resolved or leaves the catalogue. It is deleted with its project.
- **First check** marks what the portal found when it looked for the first time. It may have been exploited for longer.
- **Different IDs** of one advisory (CVE, GHSA) are one entry.

## Get told

Each new entry creates one [notification](dashboard.md#follow-notifications) for everyone. It opens the finding for a Dev or License Auditor, and the Compliance page for AppSec Auditors, Auditors and Admins. If only releases are affected, a Dev or License Auditor gets none, because only the others can open releases. If the vulnerability later reaches the current code, everyone is told then. The first check creates a single notification with the total. There is none if the portal already announced the finding as new and exploited.

If [automatic work items](background-jobs.md#configure-azure-devops) are on and include KEV, each entry also gets one work item, for one of its open findings that has none yet. Other affected packages get none. This includes findings that a CI scan reported first. The first check, suppressed findings and releases create none.

The portal looks at the end of each active scan, every 6 hours by default. The [e-mail contacts](email.md) get one e-mail about all new entries that nobody has assessed yet, usually within 15 minutes. It gives only their number. While e-mail is off or has no contact, new entries wait and are mailed later. Entries from before the portal could do this are not mailed.

## Add your products

The obligations count per product, not per repository. An Admin opens the tab **Products** and adds what the company sells: name, manufacturer, the projects it is built from, the EU countries where it is available, and whether the Act covers it. The manufacturer is filled in from the [company details](admin-console.md#1-company) and can be changed. **In scope** and **Out of scope** need a reason. A product that is not decided is treated as in scope.

A company that sells no software can leave the list empty. A project in a product cannot be deleted, and neither can a product with a case or a release. Archive a project instead.

## Keep what you released

For each version you sell, an Admin opens the tab **Releases**, chooses the product and selects **Create release**. The release keeps the packages of every project in the product, and an SBOM of each in CycloneDX 1.6. Neither changes afterwards.

1. Enter the version, the release date and the end of support. Support of less than five years needs a reason.
2. For each project, choose where the packages come from:
   - **The latest scan** of the default branch. If a newer scan arrives before you save, the portal refuses with a `409`, so you never keep something you did not see. A failed scan cannot be used.
   - **An SBOM file**, for a version you sold earlier or a fix from another branch. The [formats of the SBOM import](sbom-import.md) work. The file changes nothing in the project. The portal keeps its name and SHA-256, but not the file or the vulnerabilities in it.
3. If the packages have gaps, because a scan was partial or packages in the file could not be read, you have to accept that. The portal names the gaps of every project first, and the release shows **Has gaps** permanently. A project whose latest scan is an [SBOM import](sbom-import.md) is an exception: the portal does not know anymore what that import left out, so its kept SBOM says that the completeness is unknown.

All files of one release can have 30 MiB together. **SBOM** downloads the kept file, which has the SHA-256 on the page.

- **A mistake** cannot be corrected or deleted. Withdraw the release with a reason, and create a new one with another version. The withdrawn one stays in the list.
- **How long it is kept:** for ten years after the release, or until the end of support if that is later. The page shows the date. Until then its product and projects cannot be deleted. The portal does not delete them afterwards either, and has no button for it yet.

### Vulnerabilities in a release

Each active scan also checks the packages of every release, including those of archived projects and after the end of support. A new release is checked soon after you create it. The column **Vulnerabilities** shows how many are known and when the portal last looked. **Not checked yet** does not mean that there are none. **Show** lists them with the fixed version.

The number is about the packages that the product runs with. Vulnerabilities that are only in dev and test packages are counted apart, and **Show** leaves them out until you select **Show dev and test packages too**. One that is known to be exploited is always listed.

- **What counts as dev or test** was fixed when the release was created. A package counts as production if one project of the release runs with it, or if nobody said what it is for. In an uploaded file, only a CycloneDX component with the scope `excluded` counts as dev or test.
- **Dev or test does not prove that it was not shipped.** A frontend build can put a `devDependency` of npm into the product. So look at both lists before you say that a release is not affected.

- **If one is known to be exploited**, it appears under **Exploited vulnerabilities** with the affected releases, and you can open a case. If there is an entry for the same project and vulnerability already, the release is added to it without a second notification, also when its case is closed.
- **Nothing else follows.** There is no finding in the project, no SLA and no work item. A release cannot be fixed, only followed by a new version.
- **A vulnerability that the feeds no longer report** stays in the list with a note, and is not counted.
- **A withdrawn release** is no longer checked, and is not named under **Exploited vulnerabilities**. An entry that was only about it has nothing left to assess.

## Assess a vulnerability

An entry in **Exploited vulnerabilities** is *not assessed* while a product in scope has no case for it, or while its project is in no product. One case does not cover another CVE of the same advisory.

1. Choose **Open a case** beside the entry. For an attack that no list knows of, or a severe incident, open one by hand in the tab **Cases**.
2. Choose **Decide**. Beside the form is what the portal knows: where the package is used, its reachability and why it was suppressed. It cannot see whether someone attacked you.

| Decision | Needs | Effect |
| :--- | :--- | :--- |
| Has to be reported | The time when the company became aware, which is when it was reasonably certain | The deadlines start |
| Reported voluntarily | Nothing | No deadline. The platform of ENISA takes no voluntary reports yet |
| Does not have to be reported | A reason and an explanation | The case can be closed |

Only AppSec Auditors, Auditors and Admins see cases. A [License Auditor](local-auth.md#roles) does not, also not in the audit log.

## Meet the deadlines

| Report | Due |
| :--- | :--- |
| Early warning | 24 hours after the company became aware |
| 72-hour notification | 72 hours after the company became aware |
| Final report, vulnerability | 14 days after users of **your** product can get a fix or mitigation. Record that time with **Record the fix date** |
| Final report, severe incident | One month after the 72-hour notification was sent |

1. Choose **Prepare the text**. The portal fills in what it knows and names each required field that is missing. What you type is kept for the later reports.
2. Copy the fields into the [reporting platform of ENISA](https://portal.cra-srp.enisa.europa.eu/). The portal cannot send them, because the platform has no interface for programs.
3. Choose **Record**, and enter the time, the reference of the platform and the text you sent.

The other steps are to tell your users, and for a vulnerability also the maintainer of the component, to share your fix with the maintainer, and to publish the fixed vulnerability. Each needs a date or a reason why not. A case that has to be reported closes when every step has one.

- **The platform has its own counter**, which can differ from the portal. It counts 48 hours for the notification after the early warning was sent. Follow the earlier of the two.
- **If the fix is older than the time you became aware**, the portal shows a warning and no deadline. Ask a lawyer from when the 14 days count.
- **An authority can ask for a report in between** (Article 14(6)). The portal has no step for it.
- **Corrections** of a time or a recorded step need a reason. The history of the case keeps the old value.
- **Two people at once:** the second one is told that the case has changed, and nothing is overwritten.

## Get reminded

When half of the time is over, 4 hours before the end of the first 24 hours, and when a deadline has passed, AppSec Auditors, Auditors and Admins get a [notification](dashboard.md#follow-notifications), and the contacts get an [e-mail](email.md). Both name only the number of the case and the step. The check runs every 15 minutes. It stops when the step is recorded, and starts again when the deadline moves.

## Keep the records

Cases and releases are in the database of the portal, so a backup of it contains them. They are not deleted. If a company is [removed](../deploy/helm/OPERATIONS.md#remove-a-company), they go with it, so download the evidence report of each product and the SBOMs first.

### Download the evidence report

On **Products**, choose **Evidence report**, a period and a format. AppSec Auditors, Auditors and Admins can do this. The report has:

- the product, its scope and the reason for it
- each release that was supported in the period, with its dates and the SHA-256 of its SBOMs
- the known vulnerabilities of these releases, with what was found in each one. For a withdrawn release this is from its last check. Those in dev and test packages are included and marked
- each case that was open in the period, with its times, references, texts and history
- the vulnerabilities that somebody accepted, with the reasons

Read it with these limits in mind:

- **It says first what the portal does not have**, such as the risk assessment and the declaration of conformity.
- **The period only chooses what is listed.** What the report says about it is as of the moment you create it. The first page has that time, and how many releases and cases are outside the period.
- **A release is never called fixed.** The report names the first later release that no longer has the vulnerability. That release has to be checked, without gaps, and with the same projects.
- **Deleted approvals are missing.** Only the audit log still has them.
- **PDF or JSON:** the PDF replaces letters that its font does not have, such as `ł`, and says so. HTML and JSON have the exact text.
- **Keep it confidential.** It has the full text of the cases. The portal keeps no copy. The audit log has only the product, the period and the format.

## What is not covered yet

- Versions that you sold and that are not in the portal as a release. Upload an SBOM of each one that customers still use.
- The risk assessment, the technical documentation and the declaration of conformity. Keep them elsewhere.

## API

All endpoints are for AppSec Auditors, Auditors and Admins. Only an Admin can change products and releases.

| Endpoint | Purpose |
| :--- | :--- |
| `GET /api/v1/exploitation-signals` | The entries, newest first. Optional: `projectId`, `unassessed`, `page`, `pageSize` (at most 100) |
| `/api/v1/products` | `GET`, `POST`, and `GET`, `PUT`, `DELETE` with `/{id}` |
| `GET /api/v1/products/{id}/evidence` | The evidence report. Needs `from` and `to` (days in UTC, both included). Optional: `format`, one of `pdf`, `html` and `json` |
| `GET` and `POST /api/v1/cra-cases` | List open cases by deadline (`closed=true` for closed ones), or open a case |
| `/api/v1/cra-cases/{id}` | `GET`, `PUT` on `/decision`, `/details`, `/measure`, `/steps/{step}`, `POST` on `/close`, `/reopen`, and `GET /steps/{step}/draft` |
| `/api/v1/products/{id}/releases` | `GET`, and `POST` as `multipart/form-data`: the details as JSON in the part `release`, and each SBOM file in a part named after the ID of its project |
| `POST /api/v1/releases/{id}/withdraw` | Withdraw a release. Needs a `reason` |
| `GET /api/v1/releases/{id}/findings` | The vulnerabilities of a release. `isCurrent` is `false` for one that the last check did not find, `isDevOnly` is `true` for one in a dev or test package |
| `GET /api/v1/releases/{id}/vex` | What is known now about the vulnerabilities in the release, as a [VEX document](vex.md) |
| `GET /api/v1/releases/{id}/sbom/{projectId}` | The kept SBOM, always the same bytes, with its SHA-256 as `ETag` |

A change of a product or a case sends the `version` that was read. Times need a time zone, such as `2026-12-01T10:00:00Z`.
