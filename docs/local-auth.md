# Local accounts and sign-in

The portal can run without Microsoft Entra ID. In **Local** mode people sign in with an email and a password stored in the portal's own database. This suits offline, on-premises and evaluation installs. Entra ID, local accounts, or both together are selected with one setting. Pipeline API keys work in every mode and are not affected.

## Choose a mode

Set `AUTH_MODE` on the backend.

| Mode | Who can sign in | Notes |
| --- | --- | --- |
| `Local` | Local accounts with a password | No external identity provider is needed. |
| `EntraId` | Microsoft Entra ID | The default outside Development. Local accounts are off, so `POST /api/v1/auth/login` returns 404. |
| `Hybrid` | Local accounts and Entra ID | The sign-in page offers the password form and the Entra ID button. |
| `Dev` | Nobody signs in; the role is chosen with the **Dev Role** switcher | Development environment only. See [Development mode](#development-mode). |

If `AUTH_MODE` is empty the portal behaves as it did before local accounts existed: `Dev` when `ASPNETCORE_ENVIRONMENT=Development` and `AUTH_ENABLE_DEV_AUTH=true`, otherwise `EntraId`. An unknown value stops the backend at startup with a message that names the setting.

The Entra ID button on the sign-in page is a placeholder in this release. It is disabled and says so. Browser sign-in with Entra ID is a separate piece of work, so use `Local` for interactive sign-in for now.

## Settings

All settings are environment variables. They can also be set as `Auth:Mode`, `Auth:SessionHours` and so on in the backend configuration. When both exist, the environment variable wins. `docker-compose.yml` passes each one through, so you can put them in `.env`.

| Variable | Default | Meaning |
| --- | --- | --- |
| `AUTH_MODE` | empty | `Local`, `EntraId`, `Hybrid` or `Dev`. |
| `AUTH_SESSION_HOURS` | `12` | How long a sign-in lasts, from 1 to 720. The lifetime is fixed from the moment of sign-in and is not extended by activity. |
| `AUTH_COOKIE_SECURE` | `true` | Marks the session cookie `Secure`, so browsers only send it over HTTPS. Set `false` only for plain HTTP on a local machine. The bundled `docker-compose.yml` defaults it to `false` because it serves HTTP on 127.0.0.1. |
| `AUTH_LOCKOUT_MAX_ATTEMPTS` | `5` | Failed sign-ins before an account is locked. At least 1. |
| `AUTH_LOCKOUT_MINUTES` | `15` | How long the lock lasts. At least 1. |
| `AUTH_BOOTSTRAP_ADMIN_EMAIL` | empty | Email of the first Admin. Set together with the password. |
| `AUTH_BOOTSTRAP_ADMIN_PASSWORD` | empty | Password of the first Admin, at least 12 characters. |

There are no default users and no default passwords. Setting only one of the two bootstrap values, or a bootstrap password shorter than 12 characters, stops the backend at startup.

## First start

On an empty database nobody can sign in until an Admin exists, so supply the bootstrap pair on the first start.

```powershell
$env:AUTH_MODE = "Local"
$env:AUTH_BOOTSTRAP_ADMIN_EMAIL = "admin@example.com"
$env:AUTH_BOOTSTRAP_ADMIN_PASSWORD = "<at least 12 characters>"
docker compose up -d --build --wait backend frontend
```

1. The backend applies the `AddLocalUsers` migration if `Database:AutoMigrate` is on, then creates the account.
2. The account is created only when no Admin exists. Once any Admin exists, the two settings are ignored, and the log says so.
3. The account is marked **must change password**. Sign in once and the portal holds you on **Change password** until you choose a new one.
4. Remove the bootstrap password from your `.env` or deployment configuration. It is not needed again, and it is stored there in clear text.

If the email already belongs to a user who is not an Admin, no Admin is created and the log asks you to promote that user or pick another email.

## Sign in and out

Open the portal. Without a session you are sent to `/login` and returned to the page you asked for after signing in. Unknown email, wrong password, a disabled account and a locked account all produce the same message, **Invalid credentials**, so the page does not reveal which accounts exist.

A signed-in user sees **Password**, **E-mails**, **Tokens** and **Sign out** in the header. An account that must change its password cannot reach anything else until it does. This is enforced by the API, not just the page: every endpoint that needs a role, other than the `/api/v1/auth/*` ones, answers 403 until the password is changed.

### What a session is

- The browser holds a cookie named `tromba.session`. It is `HttpOnly`, `SameSite=Lax`, and `Secure` when `AUTH_COOKIE_SECURE` is `true`.
- The backend checks the account on every request. A session ends at once when the account is disabled, its role changes, an Admin resets its password, or its password changes elsewhere.
- When you change your own password, other sessions end and your current one continues.
- **Sign out** removes the cookie from the browser. It does not revoke a copy of the cookie held elsewhere. That copy stops working at the end of the session lifetime, or sooner if any of the events above happens.
- When a session ends mid-use, the next request returns 401 and the page returns to `/login`.

### Passwords and lockout

- A password has 12 to 128 characters. There are no composition rules, so a long passphrase is fine.
- Passwords are stored as ASP.NET Core `PasswordHasher` hashes. The portal never logs or audits a password, a hash, or a cookie value.
- After `AUTH_LOCKOUT_MAX_ATTEMPTS` wrong passwords in a row the account is locked for `AUTH_LOCKOUT_MINUTES`. A correct password during the lock is refused with the same generic message. A successful sign-in resets the counter.
- **Change password** also counts wrong current passwords and answers 429 while the account is locked, so a stolen session cannot be used to guess the password.
- A lock ends by waiting, by an Admin resetting the password, or by an Admin disabling and re-enabling the account.

## Forgot password

**Forgot password?** on the sign-in page sends a link that sets a new password. It is offered when all of this holds:

- Local sign-in is on.
- The [mail server](email.md#set-up-the-mail-server) is set up.
- `PORTAL_PUBLIC_URL` is the address people open, with `https`. In the environments `Development` and `Testing`, `http` works too. The link starts with this address and never with one from the request, so nobody can make the portal send a link to another server.

Otherwise the page says to ask an Admin.

- The answer is the same for every address, so the page does not reveal which accounts exist. Only an active local account gets a mail.
- The link works once, for one hour. A newer one replaces it. A password change or disabling the account ends it.
- The old password works until a new one is set. Setting it ends all sessions and clears a lock. Afterwards the person signs in with it.
- An account gets one mail in 5 minutes and 5 in 24 hours. More requests get the same answer and send nothing. A stranger can use these up; an Admin can then still reset the password.
- If the mail server is away for more than an hour, the request lapses.

After a password was set by link or changed by its owner, the owner gets a mail that says so.

**Whoever can read a person's mail can take over the account, also that of an Admin.** This is so with every reset by e-mail. Protect the mailboxes of Admins well. With Docker Compose you can do without it by leaving `PORTAL_PUBLIC_URL` empty. The Kubernetes chart always sets the address, so there it is on whenever e-mail is set up.

## Manage users

Admins open **User Accounts** (`/admin/users`). The page is shown only when local sign-in is on.

### Roles

| Role | Can do |
| --- | --- |
| `Dev` | Read projects, scans and findings, search packages, request suppressions and [triage AI findings](ai-pr-review.md#triage-findings-and-create-work-items) with retained content across all projects. Propose [project guidance](ai-pr-review.md#add-project-guidance). |
| `LicenseAuditor` | Read projects, scans and findings, search packages, request suppressions and decide on licenses. AI reviews are limited to project metadata. |
| `AppSecAuditor` | Everything `Dev` can, plus all decisions about vulnerabilities, including accepting risk and changing accepted AI findings and their notes. Approve or reject project guidance. |
| `Auditor` | Everything `LicenseAuditor` and `AppSecAuditor` can, plus suppressions of whole packages. |
| `Admin` | Everything `Auditor` can, plus projects, API keys, integrations and user accounts. |

A user has one role. What the auditor roles can do in detail:

| Decision or page | License Auditor | AppSec Auditor | Auditor, Admin |
| --- | :---: | :---: | :---: |
| [License policies](license-policy-preview.md), identification rules and [package approvals](license-compliance.md) | yes | – | yes |
| License report and decision register | yes | – | yes |
| Suppressions of a license | yes | – | yes |
| Suppressions of a vulnerability | – | yes | yes |
| Suppressions of a whole package, which hide both | – | – | yes |
| [Compliance](cra.md): exploited vulnerabilities, cases, product evidence, releases | – | yes | yes |
| [SLA policies](sla-engine.md), [component types](monorepo-components.md), [upgrade campaigns](upgrade-campaigns.md) and [watchlist](watchlist.md) decisions | – | yes | yes |
| Executive report, and reports on several projects | yes | yes | yes |
| Audit log | without exploited vulnerabilities and cases | yes | yes |

Nobody but an Admin can approve [their own suppression](suppression-review.md#who-decides). Existing accounts with the role `Auditor` keep all their rights. Change their role if they should decide on one area only.

### Accounts

- **New user:** email, display name and role, and how the user gets a password:
  - **Send a link by e-mail**, when [links are available](#forgot-password). The user chooses a password with it. The link works once, for 7 days. The portal says at once if the mail server refused the mail. The account exists then, so choose **Reset password** to send again.
  - **Temporary password.** Leave the field empty and the portal generates a 20-character temporary password. It is shown once, in a dialog, and is not stored in readable form, so copy it before closing the dialog. You may type a temporary password of your own (12 to 128 characters). Either way the user must change it at first sign-in.
- **Role:** changing a role ends that user's sessions.
- **Disable / Enable:** a disabled account cannot sign in and its sessions end at once. Enabling an account also clears any lock.
- **Reset password:** ends the old password and the user's sessions at once. The user gets a link by e-mail, valid for one hour, or you get a new temporary password, shown once, which has to be changed at next sign-in. Somebody who never signed in gets a new invitation, valid for 7 days. A disabled account gets no link (409), so enable it first. It also clears any lock. You cannot reset your own password here. Use **Password** in the header.
- The list shows each account's role and last sign-in time, with **Disabled**, **Locked** and **Must change password** badges.
- The portal refuses to disable or demote the last active Admin (409). Because the bootstrap account is only created while no Admin exists, losing the last one would leave no way back in.
- Emails are stored in lowercase and must be unique.

Accounts cannot be deleted in this release. Disable them instead.

## Behind a proxy or HTTPS

- **Secure cookie.** Keep `AUTH_COOKIE_SECURE=true` wherever users reach the portal over HTTPS. With `true` over plain HTTP the browser accepts the sign-in but never sends the cookie back, so the user is bounced to `/login`.
- **Allowed origins.** A browser session may only change data from the portal's own origin. The backend compares the `Origin` header (or the `Referer`, when `Origin` is absent) with the address it sees on the request, with `Portal:PublicUrl` and with `Cors:AllowedOrigins`. Behind a reverse proxy the backend may see a different host, scheme or port from the one in the browser. This applies to any proxy that ends HTTPS: the bundled nginx passes the host and port on, but reports its own scheme, `http`. Set `PORTAL_PUBLIC_URL` to the address people open, for example `https://portal.example.com`. Only further addresses need a line in `Cors__AllowedOrigins__0`. The bundled `docker-compose.yml` already lists `http://localhost:<port>` and `http://127.0.0.1:<port>`.
- A request that fails this check gets 403 **Cross-origin request rejected**. The same check protects the sign-in form against forged logins.
- API keys and bearer tokens are not affected by the origin check, because a browser never attaches them by itself.

## Pipelines and API keys

`X-Api-Key` works exactly as before in every mode. `POST /api/v1/scans` and `GET /api/v1/policy` need no session, no origin header and no password change. An API key is not a user, so it cannot sign in, appear in **User Accounts** or change a password.

## Personal access tokens

Signed-in local users can create personal access tokens (`tromba_pat_...`) under **Tokens** (`/account/tokens`) for local CLI / IDE identity, read-only policy sync, and AI Fix requests (`AUTH-04`, `IDE-01`).

- **Fixed permission:** A PAT can call `GET /api/v1/auth/me`, the read-only policy endpoints (`GET /api/v1/policy`, `POST /api/v1/policy/packages`), and the CLI AI Fix endpoints only. Every other endpoint denies PATs with `403` (or `401` on `X-Api-Key`-only pipeline routes such as `POST /api/v1/scans` and `POST /api/v1/policy/sync`), even when the owning user is an Admin.
- **Session-only management:** Only a signed-in local cookie session whose password change is complete can list, create, or revoke PATs (with the standard cookie `Origin` check on writes). Calling any PAT management route with a PAT returns `403` with `code: "pat_cannot_manage_tokens"`.
- **Issuance and limits:** Each token is `tromba_pat_` plus 32 random bytes (Base64url). Only its SHA-256 hash and display prefix are stored in `user_personal_tokens`. The raw secret is returned once with `Cache-Control: no-store` and never logged or audited. Expiry is mandatory (1 to 365 days, default 90). A user can hold at most 10 active (unexpired, unrevoked) tokens at once.
- **Live checks and revocation:** Every request checks expiry, revocation, current role, active account status, and completed password change (`401` on failure; never falls back to another auth scheme). Disabling an account or resetting its password (by an Admin or via a reset link) revokes all active tokens in the same transaction; re-enabling the account never restores them.
- **Admin visibility:** Admins see each user's active PAT count in **User Accounts** (`/admin/users`), can inspect token metadata (never raw secrets), and can revoke individual tokens.
- **Precedence:** `X-Api-Key` still takes precedence over `Authorization: Bearer`. A `Bearer` token starting with `tromba_pat_` always routes to `UserPat`; other `Bearer` tokens route to JWT.

## Development mode

`Dev` mode is the header-based role switch for working on the portal without any identity provider. It is refused outside the Development environment, and the backend will not start with `AUTH_MODE=Dev` anywhere else. The bundled `docker-compose.yml` publishes its ports on 127.0.0.1 only, so the switch is not reachable from other machines. Never publish those ports more widely while Dev mode is on.

Switching a Docker environment from `Dev` to `Local` removes the Dev Role switcher. Sign in with an account instead.

## API reference

The OpenAPI document at `/openapi/v1.json` is the authoritative description. This table is the short version.

| Endpoint | Access | Result |
| --- | --- | --- |
| `GET /api/v1/auth/config` | Anyone | The mode and what the sign-in page should offer: `mode`, `localLoginEnabled`, `entraIdEnabled`, `devAuthEnabled`, `minPasswordLength`, `sessionHours`, `passwordResetEnabled`. |
| `POST /api/v1/auth/login` | Anyone | Body `{ "email", "password" }`. 200 with the user and a session cookie. 400 when a field is missing. 401 `Invalid credentials`. 403 for a foreign `Origin`. 404 when local sign-in is off. |
| `POST /api/v1/auth/logout` | Anyone | 204. Safe to call twice. |
| `GET /api/v1/auth/me` | Any signed-in user, including one that must change its password | The caller: `user`, `roles`, `authScheme`, `email`, `displayName`, `mustChangePassword`, `authMode`. |
| `POST /api/v1/auth/change-password` | A signed-in local account | Body `{ "currentPassword", "newPassword" }`. 204 and a fresh cookie. 400 for a wrong current password or a weak or unchanged new one. 429 while locked. |
| `POST /api/v1/auth/forgot-password` | Anyone | Body `{ "email" }`. Always 202 after one second, also for an unknown address. 400 without an address. 403 for a foreign `Origin`. 404 when links are not available. |
| `POST /api/v1/auth/set-password` | Anyone with a link | Body `{ "token", "newPassword" }`. 204. 400 for a weak password, or a link that is unknown, used or expired. 403 for a foreign `Origin`. 404 when local sign-in is off. |
| `GET`, `PUT /api/v1/auth/email-settings` | Signed in | Body of `PUT`: any of `reviews`, `decisions`, `reports` (true or false). Which [e-mails](email.md#tell-reviewers) the caller gets. 404 without an account, for example with an API key or in `Dev` mode. |
| `GET /api/v1/auth/tokens` | Local session | Lists the caller's personal access token metadata (never raw secrets). `403 pat_cannot_manage_tokens` when called with a PAT. |
| `POST /api/v1/auth/tokens` | Local session | Body `{ "name", "expiresInDays"? }` (1–365, default 90). `201` with metadata and one-time `token` (`Cache-Control: no-store`). `409` at 10 active tokens. |
| `DELETE /api/v1/auth/tokens/{tokenId}` | Local session | Revokes the caller's own token (`204`, idempotent). `404` for unknown or other users' tokens. |
| `GET /api/v1/admin/users` | Admin | All accounts, without hashes or security stamps (includes `activePatCount`). |
| `GET /api/v1/admin/users/{userId}/tokens` | Admin local session | Lists personal access token metadata for a user. `403 pat_cannot_manage_tokens` for a PAT caller. |
| `DELETE /api/v1/admin/users/{userId}/tokens/{tokenId}` | Admin local session | Revokes a user's personal access token (`204`, idempotent). |
| `POST /api/v1/admin/users` | Admin | Body `{ "email", "displayName", "role", "temporaryPassword"?, "sendLink"? }`. 201 with the user and the generated `temporaryPassword`, if any. With `sendLink`, `emailError` is null when the mail server took the mail. 409 for a duplicate email, or when links are not available. |
| `PATCH /api/v1/admin/users/{id}` | Admin | Any of `displayName`, `role`, `isActive`. 200 with the user. 409 for the last active Admin. |
| `POST /api/v1/admin/users/{id}/reset-password` | Admin | Optional `{ "temporaryPassword" }` or `{ "sendLink": true }`. 200 with the user, and the generated password or `emailError`. 409 for your own account, a non-local account, or when links are not available. |

Errors are RFC 7807 problem documents. Anything that needs a role answers 401 without a session and 403 with the wrong role or while a password change is pending.

A session from a script needs the cookie and, for anything that changes data, an `Origin` header:

```bash
curl -c jar -H "Origin: http://localhost:5173" -H "Content-Type: application/json" \
  -d '{"email":"admin@example.com","password":"..."}' http://localhost:5173/api/v1/auth/login
curl -b jar http://localhost:5173/api/v1/admin/users
curl -b jar -H "Origin: http://localhost:5173" -H "Content-Type: application/json" -X PATCH \
  -d '{"isActive":false}' http://localhost:5173/api/v1/admin/users/<id>
```

For automation, prefer an API key over a user account.

## Audit trail

Every action below is written to the audit log in the same transaction as the change. Passwords, links, hashes, cookies and anything typed into the email field of a failed sign-in are never recorded.

| Action | When |
| --- | --- |
| `Auth.LoginSucceeded` | A user signs in. |
| `Auth.LoginFailed` | A sign-in is refused. Details hold the reason (`UnknownUser`, `WrongPassword`, `Disabled`, `LockedOut`), whether this failure locked the account, and the caller's address. |
| `Auth.Logout` | A signed-in user signs out. |
| `Auth.PasswordChanged` | A user changes their own password. |
| `Auth.PasswordChangeFailed` | The current password was wrong, or the account is locked. |
| `Auth.PasswordResetRequested` | A link was requested for an existing account. Requests for unknown addresses and those over the limit are not recorded. |
| `Auth.PasswordSetByLink` | A password was set with a link. |
| `User.BootstrapAdminCreated` | The first Admin is created at startup. The actor is `system:bootstrap`. |
| `User.Created`, `User.Updated`, `User.Enabled`, `User.Disabled` | An Admin changes an account. `User.Updated` lists the old and new display name or role. |
| `User.PasswordReset` | An Admin resets a password. Details say whether the portal generated it and whether a link was requested. |
| `User.LinkSent` | A link was sent for an Admin. Details hold the error if the mail server did not take it. |
| `User.EmailSettingsChanged` | A user chose which [e-mails](email.md#tell-reviewers) to get. Details hold the old and new choice. |
| `UserPat.Created` | A signed-in user created a personal access token. Details hold `tokenId`, `name` and `expiresAtUtc` (never the raw token). |
| `UserPat.Revoked` | A user or Admin revoked a personal access token. Details hold `tokenId`, `targetUserId` and `revokedByAdmin`. |

A repeated `Auth.LoginFailed` with reason `UnknownUser` from one address is the pattern of a password-guessing run against the sign-in page. The portal limits guesses per account, not per address. Put a rate limit on `/api/v1/auth/login`, `/api/v1/auth/forgot-password` and `/api/v1/auth/set-password` at your proxy if the portal is exposed beyond a trusted network.

## Troubleshooting

| Symptom | Likely cause |
| --- | --- |
| The sign-in page says "This portal does not use interactive sign-in" | Local sign-in is off: `AUTH_MODE` is empty, `Dev` or `EntraId`, or the backend was not restarted after changing it. |
| Backend exits at startup naming `AUTH_*` | A setting is invalid: unknown mode, `Dev` outside Development, an out-of-range number, or only one bootstrap value. |
| Nobody can sign in on a new install | No bootstrap admin was supplied, or an Admin already existed so it was ignored. Check the backend log for `bootstrap`. |
| Sign-in succeeds, then the page returns to `/login` | The cookie is `Secure` but the site is on HTTP, or the browser blocks it. Use HTTPS or, on a local machine only, `AUTH_COOKIE_SECURE=false`. |
| 403 **Cross-origin request rejected** | The browser's origin is not the one the backend sees and is not in `Cors:AllowedOrigins`. Add it. |
| A user is locked and cannot wait | Reset their password, or disable then enable the account. |
| **Forgot password?** is missing, or **Send a link by e-mail** cannot be chosen | See [Forgot password](#forgot-password) for what it needs. |
| A reset mail does not arrive | Spam folder, five minutes since the last request, five requests a day, a disabled account. Admins see mails that failed for good under **Operations → Outbox Dead Letters**. |
| The last Admin cannot be disabled | By design. Promote or create another Admin first. |

## Limits of this release

- Browser sign-in with Entra ID is not available yet. The button is disabled.
- There is no multi-factor authentication.
- Accounts cannot be deleted, only disabled.
- Sign-in attempts are limited per account, not per address or per email that does not exist.
