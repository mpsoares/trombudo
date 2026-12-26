# Exploited vulnerabilities and the EU Cyber Resilience Act

A company that sells software in the EU has to report a vulnerability that attackers exploit in its product, within 24 hours after it became aware of it. The portal helps you to notice such a vulnerability early. It does not decide whether you have to report it, sends nothing to an authority and gives no legal advice.

## See what is known to be exploited

Auditors and Admins open **Governance → Compliance** (`/compliance`). It lists each vulnerability of a project that is in the [KEV catalogue](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) of the US agency CISA, or that a scan reported as such. Each entry shows the packages, their status and reachability, and why a suppressed finding was accepted.

- **It is a reason to check, not a verdict.** The catalogue says that attackers use the vulnerability somewhere. Under the Act, a vulnerability in a component has to be reported if it was exploited in your own product.
- **An entry stays**, also when the finding is resolved or leaves the catalogue. It is deleted with its project.
- **First check** marks what the portal found when it looked for the first time. It may have been exploited for longer.
- **Different IDs** of one advisory (CVE, GHSA) are one entry.

## Get told

Each new entry creates one [notification](dashboard.md#follow-notifications) for everyone. It opens the finding for a Dev, and the Compliance page for Auditors and Admins. The first check creates a single notification with the total. There is none if the portal already announced the finding as new and exploited.

If [automatic work items](background-jobs.md#configure-azure-devops) are on and include KEV, each entry also gets one work item, for one of its open findings that has none yet. Other affected packages get none. This includes findings that a CI scan reported first. The first check and suppressed findings create none.

The portal looks at the end of each active scan, every 6 hours by default. There is no e-mail about new entries, so look at the bell. [E-mail reminders](email.md) are for deadlines, which come later.

## What is not covered yet

- Versions you sold earlier, if the current code no longer contains the package, and archived projects.
- Recording the assessment, the deadlines and the report. Plan: [`plan/specs/cra.md`](../plan/specs/cra.md).

## API

`GET /api/v1/exploitation-signals` (Auditor, Admin) returns the entries, newest first. Optional: `projectId`, `page`, `pageSize` (at most 100).
