---
title: Authentication & RBAC
description: Configure AUTH_MODE=Local, session cookies, password policies, fine-grained auditor roles, four-eyes approvals, and pipeline API keys.
---

# Authentication & RBAC

Tromba Portal separates **interactive user authentication** (cookie sessions or OIDC/JWT) from **CI/CD pipeline authentication** (SHA-256 hashed `X-Api-Key` headers), ensuring pipelines remain resilient regardless of your identity provider configuration.

## Authentication Modes (`AUTH_MODE`)

Set `AUTH_MODE` on the backend container:

| Mode | Interactive Users | Intended Use |
| :--- | :--- | :--- |
| `Local` | Portal-owned email & password accounts (`tromba.session` cookie) | Production self-hosted, on-premises, air-gapped, and demo deployments without external IdP dependencies. |
| `EntraId` | Microsoft Entra ID (OIDC/JWT; interactive browser sign-in deferred) | API bearer token integration with Entra ID. |
| `Hybrid` | Local accounts + Entra ID | Transitioning between local accounts and enterprise SSO. |
| `Dev` | Header-based role switcher (`X-Dev-Role`) | **Development environment + loopback only.** Refused at startup outside `ASPNETCORE_ENVIRONMENT=Development`. |

### Essential `AUTH_MODE=Local` Settings

| Environment Variable | Default | Purpose |
| :--- | :--- | :--- |
| `AUTH_MODE` | — | Set to `Local` for portal-managed accounts. |
| `AUTH_SESSION_HOURS` | `12` | Fixed session lifetime (`1–720` hours, not extended by idle polling). |
| `AUTH_COOKIE_SECURE` | `true` | Keep `true` behind HTTPS. Set `false` only on loopback HTTP. |
| `AUTH_LOCKOUT_MAX_ATTEMPTS` | `5` | Consecutive failed logins before temporary lockout. |
| `AUTH_LOCKOUT_MINUTES` | `15` | Lockout duration (Admins can unlock immediately via password reset or toggle). |
| `AUTH_BOOTSTRAP_ADMIN_EMAIL` | — | First-run Admin email (ignored once any Admin exists). |
| `AUTH_BOOTSTRAP_ADMIN_PASSWORD` | — | First-run password (`12–128` chars; must be changed on first sign-in, then removed from config). |
| `PORTAL_PUBLIC_URL` | — | Canonical HTTPS address used by Origin/CSRF checks, onboarding commands, and email reset links. |

::: info CSRF & Origin Enforcement
Every state-changing browser request validates the `Origin` (or `Referer`) header against `PORTAL_PUBLIC_URL` and `Cors:AllowedOrigins`, rejecting cross-origin writes with `403`. Session cookies are `HttpOnly`, `SameSite=Lax`, and validated against the user's current active status and role on every request.
:::

## Role-Based Access Control (RBAC)

Tromba enforces **five distinct roles** with strict separation of duties between licensing, application security, and administration:

| Capability | `Dev` | `LicenseAuditor` | `AppSecAuditor` | `Auditor` | `Admin` |
| :--- | :---: | :---: | :---: | :---: | :---: |
| Read projects, scans, findings & packages | Yes | Yes | Yes | Yes | Yes |
| Request suppressions & propose AI project guidance | Yes | Yes | Yes | Yes | Yes |
| Triage AI PR findings & view retained snippets | Yes | Metadata only | Yes | Yes | Yes |
| Accept AI finding risk & approve AI guidance / benchmarks | — | — | Yes | Yes | Yes |
| Manage license policies, identification rules & package approvals | — | Yes | — | Yes | Yes |
| Approve/reject **License** suppressions | — | Yes | — | Yes | Yes |
| Approve/reject **Vulnerability** suppressions | — | — | Yes | Yes | Yes |
| Approve/reject **Whole-package** suppressions | — | — | — | Yes | Yes |
| Manage EU CRA cases, KEV signals, SLA policies & Watchlist | — | — | Yes | Yes | Yes |
| Manage projects, CRA products/releases, API keys, AI provider & users | — | — | — | — | Yes |

### Four-Eyes Suppression Enforcement

To satisfy internal audit and ISO 27001 / CRA governance controls, **nobody except an `Admin` can approve their own suppression request**. When a Developer requests a suppression (e.g., `NotExploitable` backed by static reachability), an independent `AppSecAuditor`, `LicenseAuditor`, or `Auditor` reviews and approves it, recording both actors in the append-only `AuditLogs` table.

<ScreenshotFigure
  src="/screenshots/13-suppressions-audit.png"
  alt="Tromba Portal Suppressions page showing a four-eyes approved NotExploitable suppression on acme-payments-api and a pending temporary suppression request on northwind-web-portal"
  caption="Four-eyes VEX suppression workflow: an engineer requests a suppression and an independent AppSec Auditor reviews and approves it with expiry and justification."
/>

## Pipeline API Keys (`X-Api-Key`)

CI/CD pipelines authenticate using `X-Api-Key` headers validated against SHA-256 hashes stored in PostgreSQL:

- **Project-scoped keys (recommended):** Restricted to a single project slug (`GET /api/v1/policy`, `POST /api/v1/scans`, `POST /api/v1/projects/{slug}/reachability`, `POST /api/v1/projects/{slug}/pr-reviews`, and `POST /api/v1/sbom-imports`). Cannot access other projects or create new ones.
- **Global keys:** Intended for centralized onboarding automation; require explicit opt-in (`createProject: true` / `--portal-create-project`) to create projects.
- **Key hygiene:** Default expiry is 90 days. Active keys expiring within 14 days (or created without expiry) are flagged in **Admin Console → Access & Identity**. Raw keys are displayed once at creation and never stored in plaintext.
