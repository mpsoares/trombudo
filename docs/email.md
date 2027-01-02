# E-mail

The portal sends links to set a password, see [forgot password](local-auth.md#forgot-password). It also tells reviewers [what waits for their decision](#tell-reviewers) and tells requesters [when there is a result](#tell-requesters). The rest of this page is about the mail server and the reminders: the portal e-mails named contacts when a vulnerability in your software [becomes known to be exploited](cra.md#get-told), and when a legal deadline of the [EU Cyber Resilience Act](cra.md#get-reminded) is near or has passed. Set up the mail server, add contacts and send a test before you need it.

## Set up the mail server

This is a setting of the installation. It cannot be changed in the portal.

| Setting | Docker Compose | Chart `tromba-portal` | Meaning |
| :--- | :--- | :--- | :--- |
| `Email__Host` | `EMAIL_HOST` | `email.host` | Mail server. Empty: no e-mail |
| `Email__Port` | `EMAIL_PORT` | `email.port` | `587` by default |
| `Email__Security` | `EMAIL_SECURITY` | `email.security` | `StartTls` (default), or `Tls` for a server that encrypts from the start, usually on port 465 |
| `Email__From` | `EMAIL_FROM` | `email.from` | Address of the sender. The mail server has to allow it |
| `Email__UserName` | `EMAIL_USER_NAME` | `email.userName` | Empty for a server that knows the sender by its network |
| `Email__Password` | `EMAIL_PASSWORD` | key `smtp-password` in the Secret | Needed with a user name |

Kubernetes: see [e-mail for a company](../deploy/helm/README.md#e-mail).

- **The connection is always encrypted**, and the certificate has to be valid for the host and issued by a public authority. Otherwise nothing is sent.
- **For development only:** `Email__Security=None` works without a user name, in the environments `Development` and `Testing`, for a server on the same machine or for the [test server](#try-it-without-a-mail-server).
- **Microsoft 365:** Microsoft is [phasing out](https://techcommunity.microsoft.com/blog/exchange/updated-exchange-online-smtp-auth-basic-authentication-deprecation-timeline/4489835) sending with a user name and password. The portal cannot sign in with OAuth, so use a relay or a mail service that accepts a password.

Restart the portal after a change.

## Try it without a mail server

Docker Compose starts [Mailpit](https://mailpit.axllent.org), a test server, and the portal uses it by default. **It delivers nothing.** It accepts mail to any address and shows it at `http://127.0.0.1:8025` (another port: `MAILPIT_PORT`). Mails are kept in memory, so they are gone after a restart of Mailpit. Anyone who can open that address can read them; it is published only on your own machine.

To use a real server, set `EMAIL_HOST`, `EMAIL_PORT`, `EMAIL_SECURITY` and `EMAIL_FROM` in `.env`. To send nothing, set `EMAIL_HOST=`, empty. Kubernetes does not have the test server.

## Add contacts

As an Admin, open **Admin Console → Integrations & System → E-mail contacts**. Add a name and an address, and choose **Send test**. The answer tells you whether the mail server took the mail, not whether it arrived, so check the mailbox and the spam folder. Each contact can get one test a minute.

- Every contact gets every reminder. A contact needs no portal account, and a shared mailbox works too.
- There can be 20 contacts. To change one, remove it and add it again.
- A contact who is removed gets nothing more, not even mails that were waiting.

## What a reminder says

Deadline reminders give the step, case number, UTC deadline and portal link.
When a different [tenant time zone](operator.md#regional-defaults-and-verified-regions)
is configured, the reminder also shows local time. Email uses the tenant
language regardless of personal browser preferences.

Exploitation alerts give the new count and a link to the list. They omit the
vulnerability, package, project and product because mail passes through other
systems while a vulnerability may still be open. Links need `Portal__PublicUrl`.

## Alerts for stored SBOMs

An Admin can switch on e-mails about new vulnerabilities in packages that are already on record, under **Admin Console → Feeds → Continuous SBOM Alerts**. They are off by default. [Which vulnerabilities count](notifications.md#alerts-for-stored-sboms) is set there too.

- Each Active Scan sends at most one e-mail per recipient, and none when there is nothing new.
- Contacts get the numbers for all projects. The owner of a project (**Owner e-mail** in its settings) gets the numbers for their own projects only, unless this is switched off. An owner who is also a contact gets only the e-mail for contacts.
- The e-mail gives the number of vulnerabilities by severity, how many are known to be exploited, how many projects are affected and how many of those are from vendors. It names no project, vendor, package or vulnerability.
- What was solved, suppressed or archived before the e-mail is sent is not counted.
- Alerts from before you switched this on are not mailed. Saving the settings again starts over in the same way. While the mail server is not set up, alerts wait.
- A new exploited vulnerability can come in this e-mail and in the [exploitation alert](cra.md#get-told), which is about legal deadlines.

## Tell reviewers

Every active License Auditor, AppSec Auditor, Auditor and Admin with an account gets an e-mail when something new waits for a decision that [their role](local-auth.md#roles) can take: an AppSec Auditor about vulnerabilities, a License Auditor about licenses, an Auditor or Admin about everything. They need not be contacts, and contacts do not get these e-mails.

| E-mail | Sent when | At most |
| :--- | :--- | :--- |
| Suppression requests to review | Somebody [requested a suppression](suppression-review.md), in the portal or by a rule in a repository | once an hour |
| Licenses to review | A package in use has a license that no rule [approves or denies](license-compliance.md), or no known license | once a day |

- The limits in the table count for all reviewers together. An e-mail about a license request can so delay the one about a vulnerability request by up to an hour.
- An e-mail covers everything new for its reader since the last one. It gives numbers and a link, and no details.
- 40 new packages under one new license count as one license. A package without a known license counts by itself.
- There are no reminders. The e-mail about requests also gives the number of all that wait for the reader.
- Nobody gets an e-mail about only their own requests.
- The first e-mail after an upgrade, or after e-mail is set up, covers everything that waits already.
- **To switch them off for yourself,** choose **E-mails** at the top of the portal. If everybody who can decide on one kind of request has done that, `/suppressions` says so to AppSec Auditors, Auditors and Admins.
- In [Dev mode](local-auth.md#development-mode) nobody signs in with an account, so normally nobody gets these e-mails.

## Tell requesters

Every active user with an account gets an e-mail when a suppression request they made in the portal is decided, or when a report they requested fails or takes more than two minutes to finish.

| E-mail | Sent when | At most |
| :--- | :--- | :--- |
| Decisions on my requests | Somebody else approves or rejects one or more of your portal suppression requests | once every 15 minutes |
| My reports | A report you requested [fails or takes more than two minutes](reporting.md#synchronous-vs-asynchronous-generation) to finish | one per report |

- Decisions made together are counted in one e-mail (how many were approved and how many rejected). Nobody gets an e-mail about a request they decided themselves, or about a request from a repository rule file (`tromba sync` shows those).
- A report that finishes within two minutes is not e-mailed, because you are still on the page. The e-mail links to `/reports` and never attaches the report or names its title or error message.
- Like all portal e-mails, these leave out CVEs, packages, licenses, projects, justifications and review comments on purpose.
- After an upgrade, decisions and reports that already finished before the upgrade are not e-mailed.
- **To switch either kind off for yourself,** choose **E-mails** at the top of the portal. Every signed-in user with an account has this link.

## When something goes wrong

AppSec Auditors, Auditors and Admins see a warning on **Governance → Compliance**, and Admins also at the contacts, when e-mail is off or set up wrongly, when there is no contact, or when a mail could not be sent.

| Message | What to check |
| :--- | :--- |
| `Mail server not reachable`, `Timed out` | Host, port, firewall |
| `Encryption failed` | Certificate of the server, and whether `StartTls` or `Tls` fits the port |
| `Sign-in refused` | User name and password |
| `Sender refused` | Whether this account may send from `Email__From` |
| `Recipient refused` | Address of the contact. If all are refused, the server may not pass on mail for you |
| `Message refused` | Rules of the mail server |

The portal tries again for about a day, first after a minute and later every hour. If the server refuses a recipient or a message for good, it gives up at once. Afterwards an Admin can send the mail again under **Operations → Outbox Dead Letters**, see [background jobs](background-jobs.md#diagnose-and-retry-delivery).

**If the address was wrong,** remove the contact and add it again. The new contact gets only later reminders, so tell that person about the current deadline and any exploited vulnerabilities yourself. Then choose **Retry** for the old mail: it is not sent, because its contact is gone, and the warning disappears. Otherwise the warning stays for up to 30 days.

In rare cases, for example when the portal stops in the middle of sending, a mail arrives twice.

**A suspended company and a portal that is down send nothing, but legal deadlines go on.** Do not rely on e-mail alone.
