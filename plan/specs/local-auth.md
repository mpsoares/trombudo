# Local Authentication (Alternative to Entra ID) (`AUTH-01`)

Status: built
Operator reference: `docs/local-auth.md` (settings, first start, API, audit actions).
Owner: backend / frontend / admin (`ADM-01`)
Scope: Optional self-contained authentication mode with zero external IdP dependencies.

## 1. Goals & Non-Goals

### Goals
- Provide a **self-contained authentication mode** (`Local`) that works offline / on-prem without Entra ID or any external service.
- Coexist cleanly with **Entra ID (OIDC)** and **API Keys** behind a unified ASP.NET Core authorization model (`Dev`, `Auditor`, `Admin` roles).
- Reuse `/admin` (`ADM-01`) for user, role, and password lifecycle management.

### Non-Goals
- Replacing Entra ID / OIDC.
- Building a full external Identity Provider (no OAuth2/SAML server endpoints).
- Self-service public registration (invite/admin-created accounts only).

## 2. Configuration & Modes

```env
AUTH_MODE=Local           # Local | EntraId | Hybrid | Dev (loopback-only)
AUTH_SESSION_HOURS=12
AUTH_COOKIE_SECURE=true   # false only for local HTTP dev
AUTH_LOCKOUT_MAX_ATTEMPTS=5
AUTH_LOCKOUT_MINUTES=15

# First-run bootstrap admin (used only when no Admin user exists)
AUTH_BOOTSTRAP_ADMIN_EMAIL=
AUTH_BOOTSTRAP_ADMIN_PASSWORD=
```

- **`Local`:** Login form with username/email + password; cookie session.
- **`EntraId`:** Existing/planned OIDC flow (`B6`).
- **`Hybrid`:** Both login options available on `/login`.
- **`Dev`:** Existing loopback-only dev bypass (must refuse non-loopback requests).

## 3. Data Model (Coordinate `migrations` Lock)

Table: `Users`
- `Id` (`uuid`, PK)
- `Email` (`text`, unique, normalized lowercase)
- `DisplayName` (`text`)
- `AuthProvider` (`text`: `Local` | `EntraId`)
- `ExternalSubject` (`text`, nullable — Entra `oid`/`sub`)
- `PasswordHash` (`text`, nullable — only for `Local` users)
- `Role` (`text`: `Dev` | `Auditor` | `Admin`)
- `IsActive` (`bool`, default `true`)
- `MustChangePassword` (`bool`, default `false`)
- `FailedLoginCount` (`int`, default `0`)
- `LockoutUntilUtc` (`timestamptz`, nullable)
- `SecurityStamp` (`text` — rotated on password change/reset/disable)
- `LastLoginAtUtc` (`timestamptz`, nullable)
- `CreatedAtUtc` / `UpdatedAtUtc` (`timestamptz`)

## 4. Security Requirements
- **Password hashing:** ASP.NET Core `PasswordHasher<User>` (PBKDF2-HMAC-SHA512) or Argon2id. Minimum 12 characters.
- **Session cookie:** `HttpOnly`, `SameSite=Lax`, `Secure` in production, bounded by `AUTH_SESSION_HOURS`.
- **CSRF protection:** Antiforgery token or strict `SameSite=Lax` + Origin check on state-changing cookie-authenticated endpoints.
- **Brute-force protection:** Lockout after `AUTH_LOCKOUT_MAX_ATTEMPTS` failed attempts for `AUTH_LOCKOUT_MINUTES` + generic `"Invalid credentials"` error.
- **Bootstrap safety:** Initial `Admin` created from env vars has `MustChangePassword = true`. Never log passwords, hashes, or session cookies (`OBS-01`).
- **Audit logging:** Record login success/failure, logout, password change, and admin user lifecycle events in `AuditLogs`.

## 5. API Endpoints
- `GET  /api/v1/auth/config`
- `POST /api/v1/auth/login`
- `POST /api/v1/auth/logout`
- `GET  /api/v1/auth/me`
- `POST /api/v1/auth/change-password`
- `GET  /api/v1/admin/users` (`Admin`)
- `POST /api/v1/admin/users` (`Admin`)
- `PATCH /api/v1/admin/users/{id}` (`Admin`)
- `POST /api/v1/admin/users/{id}/reset-password` (`Admin`)

## 6. Acceptance Criteria
1. Empty DB + `AUTH_MODE=Local` + bootstrap env vars creates an initial `Admin` and forces password change on first login.
2. Invalid credentials return `401` with generic message and lock out after 5 consecutive failures.
3. Disabling a user or resetting their password invalidates active sessions on the next request.
4. `API Keys` continue to work independently for CI/CLI endpoints.
5. All auth and admin user actions are recorded in `AuditLogs` with zero leaked secrets.

## 7. As Built (2026-12-18)

Delivered by `AUTH-01` (PRs #7, #8). All five acceptance criteria hold; `Users` matches section 3 exactly (`AddLocalUsers` migration, table `users`). Additions and limits beyond this spec:

- **Added:** a role change, disable or password reset ends that user's sessions; the last active `Admin` cannot be disabled or demoted (`409`); `change-password` also counts failed attempts and answers `429` while locked; while a password change is pending every role-protected endpoint outside `/api/v1/auth/*` answers `403`; the CSRF check uses `Origin`/`Referer` with `Cors:AllowedOrigins` (`SameSite=Lax` alone is not relied on).
- **Not built:** browser sign-in with Entra ID (button disabled, `B6` stays deferred), self-service password reset (built later as `AUTH-02`, `email-accounts-alerts.md`), MFA, account deletion, per-address rate limiting.
- **UI:** `/login`, `/change-password` and `/admin/users` (User Accounts, shown only when local sign-in is on). `ADM-01` will absorb the users page into the unified `/admin` area.
