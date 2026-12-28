# E-mail for Accounts and Exploited Vulnerabilities (`AUTH-02`, `CRA-07`)

Status: built
Scope: `[backend]` `[frontend]`
Depends on: decision `EMAIL-USES`; `NTF-02`, `AUTH-01`, `CRA-03`, `CRA-04` (all built)
Locks: `migrations`, `openapi-client`, `route:/admin` (each task claims them when it starts)
Contract impact: none. The endpoints are used by the portal UI only.

**Baseline (2026-12-28, `main` at `ff30cd3`):**

* `EmailReminders` sends one kind of mail, a legal deadline, to every row of `email_contacts`. The outbox row (`EmailReminder`, destination `Email`) holds IDs only.
* A forgotten password needs an Admin, who sets a temporary one and has to pass it on (`AdminUserEndpoints`). A new user gets the first password the same way.
* `ExploitationSignalRecorder` records a signal for an exploited vulnerability at the end of a scan. People see it only in the portal, while the legal deadline of 24 hours can depend on it.

## 1. Objective

Someone who forgot the password gets back in without an Admin, and nobody has to pass on a password by hand. The contacts for legal deadlines also learn by e-mail that a vulnerability in their products became known to be exploited.

### Tasks

| Task | Content | Needs |
| :--- | :--- | :--- |
| `AUTH-02` | Password reset and invitation by e-mail (3.1 to 3.3) | none |
| `CRA-07` | E-mail about new exploited vulnerabilities (3.4) | none |

Each is a pull request of its own.

## 2. Scope

* **Allowed:** `backend/src/TrombaPortal.Api/Auth/**`, `backend/src/Modules/Integrations/**`, the entities and migrations, `frontend/src/features/auth/**`, `UsersPage.tsx`, the text of the contacts card in `frontend/src/features/admin/**`, `docs/**`.
* **Forbidden:** what raises a signal and what creates a ticket.
* **Non-goals:** attachments, HTML mail, own subscriptions of users, Entra ID accounts, changing the address of an account, MFA.

## 3. Rules

### 3.1 Links to set a password

1. A link holds a random value of 32 bytes. The portal stores only its SHA-256. The value is created when the mail is sent, so it is never in the outbox, in the database, in a log or in an answer of the API.
2. The hash is saved before the mail goes to the mail server, so a link that arrives always works. An account has at most one link for a reset and one invitation. A new one replaces the old one of the same purpose only, so a stranger who asks for a reset cannot end an invitation. A retry creates a new link too.
3. A link for a reset is valid for 1 hour, an invitation for 7 days, counted from the attempt to send it. It works once.
4. All links of an account end when its password changes in any way, or the account is disabled. Using a link and setting the password is one transaction, so of two uses at the same moment only one succeeds.
5. The value is in the part of the address after `#`. Browsers do not send that part to a server, so it reaches no proxy log. The page removes it from the address bar. Opening the page does not use up the link, because mail scanners open links. Only saving the password does.
6. The address comes from `Portal:PublicUrl` and never from the request. Otherwise an attacker could make the portal send a link to another server.
7. Setting a password by link ends all sessions, lifts a lock and clears *must change password*. It does not sign in. The person signs in with the new password.
8. An unknown, used and expired link get the same answer. A password that breaks the rules does not use up the link.

### 3.2 Forgot password

1. The sign-in page shows **Forgot password?** when a reset is available: local sign-in is on, e-mail is `Ready`, and `Portal:PublicUrl` is valid and uses `https`. In `Development` and `Testing`, `http` is enough.
2. The answer is the same for every address, and comes after the same fixed time of one second, because an existing account takes more work: *If there is an account for this address, a mail is on its way.* Whether an account exists is never shown.
3. Only an active local account gets a mail. No mail goes to an address without an account.
4. An account gets at most one reset mail in 5 minutes and 5 in 24 hours. Further requests get the same answer and send nothing. The `AccountEmail` rows of the outbox are the history, counted while the row of the user is locked. A stranger can use up the five requests of a day; then an Admin helps, as today.
5. The mail goes through the outbox. If the mail server is away for more than an hour, the request has lapsed and nothing is sent. The outbox row then ends with the note *No longer needed*.
6. A request changes nothing about the account. The old password works until a new one is set, so nobody can lock out others.
7. After a password was set by link, or changed by its owner, the owner gets a mail that says so, with the time. It tells them to contact an Admin if it was not them. While e-mail is not `Ready`, this mail is not queued.

### 3.3 Invitation and reset by an Admin

1. In **New user** and **Reset password**, the Admin chooses between *Send a link by e-mail*, the default when it is available, and *Temporary password*, as today.
2. With a link, the account gets a random password that nobody knows. For a reset, the old password and all sessions end at once, as today.
3. The mail is sent directly and not through the outbox, like the test mail to a contact. So the Admin sees at once whether the mail server took it. If it did not, the account stays, and the answer has the reason. The Admin can send again or set a temporary password.
4. *Reset password* with a link sends somebody who never signed in a new invitation, valid for 7 days. A disabled account gets no link, because it could not use it (`409`).

### 3.4 Exploited vulnerabilities

1. Every contact gets one mail when there are new signals that nobody assessed yet (`SignalAssessment.Unassessed`). It covers all new signals together, however many a scan raised. The number in it counts advisories, so one vulnerability in three projects counts once.
2. The basis is the stored signal and not the event in the portal. A signal without a second notification (`cra.md` 3.1, rule 5) is therefore mailed too, and so is one that affects only a release.
3. The job `CraDeadlines` does this, every 15 minutes. It marks the signals in the same transaction in which it queues the mails, so none is mailed twice and none is lost. The mark is the ID of the batch, and the mail finds its signals by it.
4. While e-mail is off or there is no contact, signals are not marked. They are mailed when that changes, if they are still not assessed.
5. The number is taken when the mail is sent. If all signals of the batch were assessed by then, nothing is sent.
6. The upgrade marks all stored signals. It sends nothing about old ones.
7. The mail is a reason to check, not a verdict. It says so, and names no deadline, because the deadline starts only when the company knows that its own product was attacked.

### 3.5 Content

Rule 3.3 of `email.md` stays: plain English text without CVE, package, project, product, severity, or anything that a person typed. Account mails do not contain the display name for that reason. The texts:

> **Tromba Portal: set a new password**
> Somebody asked for a new password for your account at `<address of the portal>`.
> Set it here: `<link>`
> The link works once, until `<date and time>` UTC.
> If it was not you, ignore this e-mail. Your password stays as it is.

> **Tromba Portal: your account**
> An Admin created an account for you at `<address of the portal>`.
> Choose your password here: `<link>`
> The link works once, until `<date and time>` UTC. If it has expired, ask your Admin for a new one.

The mail after a reset by an Admin has the subject of the first and says that an Admin reset the password and that the old one no longer works.

> **Tromba Portal: your password was changed**
> The password of your account at `<address of the portal>` was changed on `<date and time>` UTC.
> If it was not you, tell your Admin at once.

> **Tromba Portal: exploited vulnerabilities to check**
> New since the last e-mail: `<number>` known vulnerabilities in your software that attackers use somewhere.
> Check whether your own products were attacked. If they were, the EU Cyber Resilience Act can require a report within 24 hours.
> Open the list: `<link to /compliance>`
> This e-mail leaves out the details on purpose. Sign in to the portal to see them.

## 4. Data Model (claim `migrations`)

**`AUTH-02`:** EF migration, table `password_links`: `UserId` uuid, foreign key to `users` (cascade), `Purpose` (`Reset`, `Invitation`), both together the primary key, `TokenHash` varchar(64) unique, `ExpiresAt` timestamptz. `BackgroundJobs.sql`: the new event type `AccountEmail` goes to `Email`. The rule of the generated column `Destination` is replaced as for `EmailReminder`, also in existing databases. Payload: `kind` (`Reset`, `Changed`), `userId`, `requestedAt`. No address and no link; the address comes from the account when the mail is sent.

**`CRA-07`:** EF migration, column `AlertBatchId` uuid null in `exploitation_signals`, with an index. Existing rows get one common value, which no mail uses. `IEmailReminderSource` now supplies the subject and the text, because its record fits deadlines only.

## 5. Endpoints

| Endpoint | Policy | Result |
| :--- | :--- | :--- |
| `GET /api/v1/auth/config` | anyone | New field `passwordResetEnabled` |
| `POST /api/v1/auth/forgot-password` | anyone | Body `email`. Always `202`, also for an unknown address; `400` without an address; `403` for a foreign `Origin`; `404` when a reset is not available |
| `POST /api/v1/auth/set-password` | anyone | Body `token`, `newPassword`. `204`; `400` for a password that breaks the rules, or for a link that is unknown, used or expired; `403` for a foreign `Origin`; `404` when local sign-in is off |
| `POST /api/v1/admin/users` | `RequireAdmin` | New field `sendLink`. The answer gets `emailError`, null when the mail server took the mail; `409` when e-mail is not available |
| `POST /api/v1/admin/users/{id}/reset-password` | `RequireAdmin` | The same |

`sendLink` together with `temporaryPassword` is refused with `400`. `GET /api/v1/email/status` counts only `EmailReminder` rows, so that a failed account mail raises no warning on `/compliance`. One that failed for good is listed under **Operations → Outbox Dead Letters**.

## 6. Background Jobs

No new job. `OutboxDispatcher` (every 30 seconds) sends `AccountEmail`, and `CraDeadlines` queues 3.4.

## 7. UI

* **`/login`:** link **Forgot password?** when available. Otherwise the page says to ask an Admin.
* **`/forgot-password`:** address and **Send link**. Afterwards the neutral answer of 3.2.
* **`/set-password`:** new password twice. If the link does not work, one message and a way to a new one.
* **`/admin/users`:** the choice of 3.3 in both dialogs. If a link is not available, the dialog says what it needs: a mail server, and `PORTAL_PUBLIC_URL` with `https`.
* **Admin Console, E-mail contacts:** the text says that contacts also get mails about exploited vulnerabilities.

## 8. Audit, Security & Observability

* Audit: `Auth.PasswordResetRequested` (only for an existing account), `Auth.PasswordSetByLink`, and `User.Created` and `User.PasswordReset` with `linkRequested`. The result of sending is an entry of its own, `User.LinkSent`, with the reason if it failed. Never the link, its hash or an address that somebody typed.
* A request for an unknown address is not recorded in the audit log, or anybody could fill it. The guide repeats the advice to limit the sign-in addresses at the proxy, and names the new ones.
* **Whoever reads someone's mail can take over the account, also that of an Admin.** This is so with every reset by e-mail. Limits: one hour, one use, and the mail after each change. The guide says it.
* The mail service of the owner (`EMAIL`) sees the links while it passes them on.

## 9. Docs to Update

`docs/local-auth.md`, `docs/email.md`, `docs/cra.md`, `docs/dashboard.md`, `docs/background-jobs.md`, `docs/admin-console.md`, `deploy/helm/README.md`, `.env.example`, `plan/ARCHITECTURE.md`, and the non-goals of `plan/specs/email.md`.

## 10. Acceptance Criteria

`AUTH-02`, `PasswordLinkTests` with the SMTP server of `EmailTests`:

1. The link of the mail sets a new password. The old password, other sessions and a second use of the link no longer work.
2. An address with an account, one without, and one of a disabled account get the same status and body. Only the first gets a mail.
3. A link that is expired, replaced, or older than a password change is refused, with the same answer as an unknown one. Of two uses at the same moment, exactly one succeeds. An invitation still works after somebody asked for a reset of that account.
4. A weak password is refused, and the same link then works with a good one.
5. A sixth request in a day, and a second one within 5 minutes, send nothing and get the usual answer.
6. The link starts with `Portal:PublicUrl`, also when the request has another `Host`.
7. Neither the outbox, the audit log, the application log nor an answer of the API contains the value of a link. The database has only the hash.
8. A mail server that is away for more than an hour leads to no reset mail.
9. An invitation lets a new user choose a password. If the mail server refuses, the account exists and the Admin sees the reason.
10. Without e-mail, without `Portal:PublicUrl`, or with `http` in `Production`, a reset is not offered and answers `404`. The temporary password works as before.
11. A changed password leads to one mail that says so.
12. A database from before this task starts and routes `AccountEmail` to `Email`.

`CRA-07`, `ExploitationAlertTests`:

13. Four signals of one scan for three advisories, one of them in two projects, lead to one mail per contact, with the number 3 and none of the forbidden details: the test compares the whole text. A second run of the job sends nothing.
14. A signal that affects only a release, and one without its own notification, are mailed.
15. Signals that were assessed before sending lead to no mail.
16. Signals raised while e-mail is off are mailed once it is on. Signals from before the upgrade are not.

## 11. Out of Scope / Follow-ups

Agreed as later steps (`EMAIL-USES`), each with a spec of its own:

* Mails to a user, which each user can switch off: a report is ready or failed, a suppression request or an undecided license waits, a request was decided. Spec: `email-users.md`.
* The weekly digest, and errors for Admins such as feeds or scans that keep failing.
* Scheduled reports, sent as a link.

Not planned: attachments.

## 12. As Built

Built as specified: `AUTH-02` (`PasswordLinkService`, `PasswordLinkTests`) and `CRA-07` (`ExploitationAlerts`, `ExploitationAlertTests`). The signals of the upgrade have the batch ID with only zeros.
