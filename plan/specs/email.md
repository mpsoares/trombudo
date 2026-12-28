# E-mail to Named Contacts (`NTF-02`)

Status: built
Scope: `[backend]` `[frontend]` `[infra]`
Depends on: decisions `CRA` and `EMAIL`, `CRA-02` (Compliance page)
Locks: `migrations`, `openapi-client`, `route:/admin`, `route:/compliance`
Contract impact: none. The endpoints are read by the portal UI only.

**Baseline (2026-12-26, `CRA-02` at `a74c9ad`):** the portal sends no e-mail. `OutboxDispatcherService` delivers rows of `outbox_messages` to Azure DevOps, one after the other. It tries 5 times with waits of 1, 2, 4 and 8 minutes, so it gives up after about 15 minutes. The chart takes passwords from an existing Secret (`secretName`). Nothing in the portal holds a list of contacts.

## 1. Objective

A legal deadline of 24 hours can start on a Friday evening, when nobody looks at the portal. The portal therefore e-mails named contacts. A mail that cannot be sent must be noticed. This task builds the sending, the contacts, a test mail and the visible failures. `CRA-03` creates the deadlines and decides when a reminder is due.

## 2. Scope

* **Allowed:** `backend/src/Modules/Integrations/**`, `BackgroundJobs.sql`, the Admin Console, `/compliance`, the chart `deploy/helm/tromba-portal`, `docker-compose.yml`.
* **Forbidden:** what creates events today, and the delivery to Azure DevOps.
* **Non-goals:** e-mail about findings, SLAs, suppressions or digests; password reset by e-mail (since then built, see `email-accounts-alerts.md`); HTML mail and attachments; own subscriptions of users; Teams (`A6`); OAuth sign-in to the mail server.

## 3. Rules

### 3.1 Contacts

1. An installation has one list of contacts: a name and an address. A contact needs no portal account, so a shared mailbox works too.
2. Admins change the list. Every contact gets every reminder.
3. An address is stored trimmed and in lower case, and occurs once. Exactly one address per contact. Line breaks and lists of addresses are refused.
4. At most 20 contacts.
5. While e-mail is off, an event queues nothing. While the settings are invalid it does, because they can be corrected within the day.

### 3.2 Sending

1. An event becomes one outbox row per contact, with the destination `Email`. A retry for one contact never mails the others again. The key is unique per event and contact, so a restart queues nothing twice.
2. The row holds the ID of the contact, not the address. The address is looked up when the mail is sent. A contact who was removed gets nothing more.
3. Just before sending, the source of the event builds the text or says that it is no longer needed, for example because the step was done meanwhile. Then nothing is sent, and the row ends as `Sent` with the note `No longer needed`.
4. A row of the destination `Email` gets 30 attempts. With waits of at most one hour, that covers about 24 hours without a mail server. Other destinations keep their number.
5. If the server refuses a recipient or the message for good (SMTP 5xx after sign-in), the row becomes a dead letter at once. A refused sign-in or sender is retried, because somebody can correct the setting.
6. One attempt takes at most 15 seconds. After a failure to connect or sign in, the other e-mails of the same batch wait for their next attempt without a new connection, so that a dead mail server does not hold up Azure DevOps.
7. A crash between sending and saving can send a mail twice. That is accepted: twice is better than never. Both have the same `Message-ID`, made from the ID of the row.
8. "Sent" means that the mail server took the mail. The portal cannot see whether it arrived or was read, and the page says so.

### 3.3 Content

1. Plain text in English: what kind of deadline it is, the neutral number of the case, the deadline as date and time in UTC, and a link made from `Portal:PublicUrl`.
2. It never contains a CVE or package, a project or product, a severity, or anything that a person typed, including the title of a case. The mail travels through other systems, and the hole may still be open.
3. The Integrations module writes every text. Since `CRA-07` (`email-accounts-alerts.md`) the source supplies subject and text in `EmailReminder`, whose comment repeats this rule.
4. Without a valid `Portal:PublicUrl` the mail has no link and says to open the portal.
5. The deadline is always the full date and time, never "in 4 hours", because a mail can arrive late.

### 3.4 Connection

1. The connection is always encrypted: STARTTLS, or TLS from the start. The certificate is checked. If the server offers no encryption, nothing is sent. There is no setting to switch this off.
2. Exception for development: `None` is allowed in the `Development` and `Testing` environments, without a user name, for a server on the loopback address or with the exact name `mailpit`, the test server of Docker Compose. Anywhere else it makes the settings invalid.
3. User name and password are optional together, for a relay that knows the sender by its network.

## 4. Settings

Set for the installation, not in the portal. No credential is stored in the database, and an Admin of a company cannot point the server at an internal address.

| Setting | Chart value | Meaning |
| :--- | :--- | :--- |
| `Email__Host` | `email.host` | Empty: e-mail is off. |
| `Email__Port` | `email.port` | `587` |
| `Email__Security` | `email.security` | `StartTls` (default) or `Tls` |
| `Email__From` | `email.from` | Address of the sender. Required with a host. |
| `Email__UserName` | `email.userName` | Optional. |
| `Email__Password` | key `smtp-password` in `secretName` | Optional key, like `github-token`. |

* Wrong or incomplete settings do not stop the portal. They are logged at the start and shown as "not set up correctly".
* `email__` joins the names that `extraEnv` refuses, so that there is one way to set it.
* **Tenant admin tool:** `companies.values.email` applies to new companies. The tool creates the Secret with two passwords only, and an upgrade keeps the stored values of a company. For now a person therefore adds `smtp-password` by hand, and also `email.*` for a company that exists already. `deploy/helm/README.md` describes both. Automating it is `[operator]` work of its own.
* The network policies limit incoming traffic only, so they do not change.

**Library:** [MailKit](https://www.nuget.org/packages/MailKit) (MIT, 5.2.0 on 2026-12-26; check again when building). Microsoft advises against [`SmtpClient`](https://learn.microsoft.com/dotnet/api/system.net.mail.smtpclient) of .NET for new code. `MailKitLite` is marked as obsolete.

**Microsoft 365:** user name and password for sending are being phased out. [Microsoft's page](https://techcommunity.microsoft.com/blog/exchange/updated-exchange-online-smtp-auth-basic-authentication-deprecation-timeline/4489835) (updated in December 2026) says: off by default for existing customers around the turn of the year 2026/2027, where an administrator can switch it on again; not available by default for new customers; the date of the final removal follows in the second half of 2027. This version therefore needs a mail service or relay that still accepts a password or the network of the sender.

## 5. Data Model (claim `migrations`)

* EF migration, table `email_contacts`: `Id` uuid, `Name` varchar(200), `Address` varchar(254) unique, `CreatedAt`.
* `BackgroundJobs.sql`: the event type `EmailReminder` goes to `Email`. The rule of the generated column `Destination` is replaced as in `CRA-02`. The check there has to look for `EmailReminder` from now on, which also covers databases from before `CRA-02`.
* Payload: `kind`, `sourceId`, `contactId`. No address and no text.

## 6. Endpoints

| Endpoint | Policy | Result |
| :--- | :--- | :--- |
| `GET /api/v1/email/status` | `RequireAuditor` | `200`: `state` (`Off`, `Invalid`, `Ready`), number of contacts, number of e-mails that are tried again and that failed for good in the last 30 days, reason of the latest of these. No host, user name or address. |
| `GET /api/v1/admin/email-contacts` | `RequireAdmin` | `200` |
| `POST /api/v1/admin/email-contacts` | `RequireAdmin` | `201`; `400` for an invalid address or more than 20; `409` for an address that exists |
| `DELETE /api/v1/admin/email-contacts/{id}` | `RequireAdmin` | `204`, `404` |
| `POST /api/v1/admin/email-contacts/{id}/test` | `RequireAdmin` | Sends at once, without the outbox. `200`; `409` when e-mail is off or invalid; `429` after more than one a minute per contact; `502` with the reason |

Changing a contact means removing and adding it.

## 7. Background Jobs

No new job. `OutboxDispatcher` gets the destination `Email`. The Integrations module defines an interface through which the source of an event supplies the text (3.2, rule 3). `CRA-03` implements it. This task has only an implementation in the tests.

## 8. UI

* **Admin Console, section Integrations:** card "E-mail contacts" with the state, the list, *Add*, *Remove* and *Send test e-mail*. When e-mail is off, the card says that the operator of the installation sets it up.
* **`/compliance`:** a warning for Auditors and Admins when e-mail is off or invalid, when there is no contact, or when a reminder could not be sent, also while the portal still tries. With a deadline of 24 hours, a warning after the last attempt would be too late. Admins also get a link to the card. The warning about failures stays until the row is sent again or is older than 30 days.
* Reminders are not entries of their own in `/notifications`. `CRA-03` creates a normal portal event as well.

## 9. Audit, Security & Observability

* Audit: `EmailContact.Created`, `EmailContact.Deleted`, `EmailContact.TestSent`. The details hold the ID of the contact, not the address.
* Reasons of failures are fixed texts: `Mail server not reachable`, `Encryption failed`, `Sign-in refused`, `Sender refused`, `Recipient refused`, `Message refused`, `Timed out`, `E-mail is not set up`, `Delivery failed`. The answer of the server is never stored or logged, because it can contain addresses. The password is never logged.
* The existing outbox metrics cover the destination `Email`. `/readyz` does not depend on the mail server.
* Contacts are personal data. Removing one deletes the row.
* A suspended company sends nothing, but its legal deadlines go on. The guide says so.

## 10. Docs to Update

`docs/email.md` (new), `docs/cra.md`, `docs/background-jobs.md`, `docs/admin-console.md`, `deploy/helm/README.md`, `deploy/helm/OPERATIONS.md`, `plan/ARCHITECTURE.md`, `plan/specs/background-jobs.md`.

## 11. Acceptance Criteria

Tests use a small SMTP server in the test process, class `EmailTests` unless named otherwise.

1. An event with three contacts sends three mails. If one recipient is refused, the other two are sent once and only that row is a dead letter.
2. A mail server that is away leaves the row waiting, with 30 attempts allowed. When the server is back, the mail is sent. A row for Azure DevOps keeps its 5.
3. A refused sign-in, a refused sender and a recipient who is refused for now are retried. A recipient who is refused for good is not.
4. A server without STARTTLS, or with an untrusted certificate, gets neither the password nor a mail.
5. With an unreachable server and several waiting e-mails, a batch connects once, and an Azure DevOps row in the same batch is delivered.
6. A contact who is removed after queueing gets nothing. An event that is no longer needed sends nothing.
7. Queueing the same event twice gives one row per contact.
8. The mail contains only what 3.3 allows: the test compares the whole text.
9. Neither the database nor the log contains the answer of the server or the password.
10. An address with a line break or a second address is refused.
11. Dev gets `403` on every endpoint, Auditor only reads the status. The status contains no address and no host.
12. A database from before this task, and one from before `CRA-02`, starts and routes `EmailReminder` to `Email`.
13. `helm template` sets the values, works without the key `smtp-password`, and refuses `extraEnv.Email__Host`.
14. `/readyz` is good while the mail server is away.

## 12. Out of Scope / Follow-ups

* The tenant admin tool sets up e-mail for a company by itself (`[operator]`).
* OAuth sign-in, needed for Microsoft 365 without a relay.
* E-mail for other events: `email-accounts-alerts.md`.
* A check from outside that an installation still sends. If the whole portal is down, no reminder goes out. The monitoring of the installation has to notice that (`docs/monitoring.md`).

## 13. Decisions and open points

The owner decided on 2026-12-26 (`EMAIL` in `plan/DECISIONS.md`): one mail service, run by the owner, sends for all companies. The mails come from an address of the owner. If a company ever needs its own server, an Admin needs a page for the settings, the password has to be stored encrypted (as in `A7`), and the portal has to refuse internal addresses as mail server.

## 14. As Built

Built on 2026-12-26 as described, with these notes:

* The reminders came with `CRA-03` (`CraDeadlineAlerts` and `CraReminderSource`). The `sourceId` names the case, the step and the deadline.
* A corrected address is a new contact, so it gets only later reminders.
* `Email:TimeoutSeconds` (default 15, at most 60) exists for the tests. The chart does not offer it.
* Whether a certificate was revoked is not checked, as in the other connections of the portal.
* The tests sign in and send over STARTTLS with a certificate of their own. `Tls` from the start and a real mail service were not tried.
* Docker Compose has the test server Mailpit since 2026-12-28 and uses it by default. The owner agreed to the exception for its name in rule 2.
