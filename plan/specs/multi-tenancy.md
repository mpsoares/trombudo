# Multi-tenancy: separate companies (`MT-01`)

Status: partial
Scope: `[infra]` `[backend]` `[docs]`
Depends on: `TENANT-ISO`, `TENANT-OPS`, `TENANT-DB`
Locks: none
Contract impact: none

**Baseline (2026-12-26, `main` at `71022a8`):** the portal has no notion of a tenant. One installation is one database, one encryption key folder, one report folder and one set of users. Null `ProjectId` means "global" for policies, suppressions, decisions, API keys and integrations. `docker-compose.yml` is the UAT stack (fixed container names, Development, `Dev` auth). `deploy/helm/` holds only a placeholder README.

## 1. Objective

Several companies can use Tromba Portal, and no company can see, change or influence anything of another: not through the UI, the API, a pipeline key, a background job, a cache, a report file, a ticket or an operator's mistake in one query. This is settled now, before the first customer has data.

## 2. Decision (`TENANT-ISO`, approved 2026-12-26)

**Model A. Each company gets its own installation with its own database. The application stays single-tenant.**

| | A. Installation per company | B. Shared app, database per company | C. Shared tables with `TenantId` |
| :--- | :--- | :--- | :--- |
| What separates companies | Process, database, files and secrets | Database; the app picks it per request | A condition in every query |
| One forgotten check causes | Nothing across companies | A leak through a cache, job or file | A leak of findings between companies |
| Application changes | Almost none | Tenant lookup, connections, jobs, caches, keys, files | Nearly every table and every raw SQL statement |
| Sign-in per company | Own users today; own Entra ID settings once browser sign-in exists (`B6`) | Needs settings per tenant | Needs settings per tenant and unique emails solved |
| Back up, restore, remove one company | One database and its files | One database, plus shared files | Row by row across all tables |
| Noisy neighbour | Separate limits | Shared app | Shared app and tables |
| Cost per company | Highest: one app, plus its own feed downloads | Medium | Lowest |
| Upgrades | One per company, can be staged | One app, one migration per database | One |

### 2.1 Why not `TenantId` in shared tables

EF query filters cover LINQ reads only. The code also has:

* **Raw SQL.** About 30 statements, among them the notification list and the outbox claim. Filters do not reach them. Filters do not check inserts either.
* **Company data in the shared package catalogue.** `packages.IdentifiedLicense` holds the result of a license identification rule. A rule of one company would change the license, and so the build result, of another company that uses the same package.
* **Unique values.** Project and group slugs and user emails are unique across the database. Two companies could not both have a project `web`, and the error would reveal that the other one exists.
* **Settings with a single row.** Digest, report, feed and package health settings exist once.
* **Lookups before the tenant is known.** API key hash, sign-in email and badge token.
* **Caches and jobs.** `PolicyCache` keys carry no tenant, and every job reads all projects.
* **Portal-wide Admin.** The `Admin` role also controls jobs, feeds and dead letters for everyone.

PostgreSQL row-level security could be a second barrier, but not as deployed today. The portal connects as the database superuser, and a superuser always bypasses row-level security. It would need a separate role that is neither owner nor superuser, and the tenant set on every transaction.

### 2.2 Does waiting cost more later?

Not with model A. Each company's rows are already apart, so A can grow into B by letting one app choose between existing databases. C is the choice that is hard to undo: splitting mixed rows apart again is a migration of every table.

Reconsider A when one of these is true:

1. Companies must be able to sign up without an operator.
2. Upgrading all installations no longer fits in a normal release.
3. Running costs per company matter more than separation.

## 3. Scope

* **Allowed:** `deploy/**`, `.github/workflows/release-images.yml`, the small backend changes in section 5, `docs/**`, `plan/**`.
* **Forbidden:** `cli/**`, the UAT compose file and its volumes, a `TenantId` column.
* **Non-goals:** billing, a view across the findings of companies, self-service sign-up, business units inside one company (`ProjectGroups` cover those today).

## 4. Rules

1. One installation serves exactly one company. It shares no database, database role, encryption key folder, report folder or secret with another.
2. The database role of an installation owns only its own database and is not a superuser. When companies share a PostgreSQL server, `CONNECT` on each database is revoked from `PUBLIC`.
3. Every installation has its own hostname. Browsers do not separate cookies by port, so two installations on one host would share `tromba.session`.
4. An installation runs as `Production`, with `AUTH_MODE=Local` (`EntraId` or `Hybrid` once `B6` is lifted), secure cookies and HTTPS. `Dev` auth and the bootstrap API key are off.
5. All installations run the same published images. Differences are configuration only.
6. Telemetry names the installation, so logs of two companies can be told apart. It never contains the company's findings.
7. A backup covers the database, the encryption keys and the report files together. Without the keys, a restored database cannot decrypt the Azure DevOps and GitHub tokens.

## 5. Work

Each line is a task of its own.

| Task | Scope | Done when |
| :--- | :--- | :--- |
| **MT-02** Release images build | `[infra]` | The API image builds in `release-images.yml`. Before, it used the repository root as context, while `backend/Dockerfile` copies `Directory.Build.props` and `src/`, which exist only under `backend/`. |
| **MT-03** Correct address behind HTTPS | `[backend]` | The onboarding commands use `Portal:PublicUrl`. Before, they were built from the request, and nginx replaces `X-Forwarded-Proto` with its own scheme, so behind an HTTPS proxy they told pipelines to send the API key to an `http://` address. The origin check accepts the public address without a second setting. |
| **MT-04** Production installation | `[infra]` `[docs]` | One Helm chart under `deploy/helm/` installs a company into its own Kubernetes namespace from one values file: name, hostname, database and the names of its secrets. It meets section 4 and refuses to install with a missing value. Nothing is done by hand after the install, so `MT-07` can do the same later. |
| **MT-05** Isolation test | `[infra]` | CI starts two installations from `MT-04` and proves section 8. |
| **MT-06** Operations guide | `[infra]` `[docs]` | For the operator: how to add a company, upgrade all of them in stages, back up, restore one, and remove one with its data. |

`MT-02` and `MT-03` come first; `MT-04` builds on both, `MT-05` on `MT-04`, and `MT-07` on all of them.

### 5.1 Tenant admin interface (`MT-07`)

The owner wants this later (`TENANT-OPS`). It needs a spec of its own, which confirms or changes these proposals:

* It is a separate application for the operator, not a page in a company's portal. It holds rights to create installations, and no company's `Admin` may reach those rights.
* It installs, upgrades, suspends and removes companies with the chart of `MT-04`, and lists them with their version and health.
* It does not read a company's projects, findings or reports.

## 6. Data Model, Endpoints, Background Jobs and UI

No table, endpoint, job or screen is added. Background jobs run per installation. Their PostgreSQL advisory locks are per database, so installations on one server do not block each other.

## 7. Security & Observability

* Secrets of an installation come from the environment or a secret store, never from the repository or an image.
* An `Admin` stays an administrator of one company. The operator who installs the portal needs no account in it after the first Admin exists.
* Sibling hostnames under one domain count as the same site, so `SameSite=Lax` does not separate them. The `Origin` check in `SessionCsrfMiddleware` does, so `Portal:PublicUrl` and `Cors:AllowedOrigins` must hold only the installation's own address.

## 8. Acceptance Criteria

With two installations X and Y running side by side from the same images:

1. An API key of X gets a `401` from Y, for a scan upload and for `GET /api/v1/policy`.
2. A session cookie of X is refused by Y.
3. Both have a project with the same slug. A scan uploaded to X leaves the projects, findings, reports, notifications and audit log of Y unchanged.
4. A license identification rule in X does not change the license or the permission answer for the same package in Y.
5. The database role of X cannot connect to the database of Y, and is not a superuser.
6. Restoring X from a backup brings back its integrations and leaves Y unchanged.
7. Neither accepts the `X-Dev-Role` header or the bootstrap API key.

## 9. Docs to Update

`deploy/helm/OPERATIONS.md` (`MT-06`), `plan/ARCHITECTURE.md` (`MT-04`).

## 10. Open Questions

Which ingress controller and secret store the production cluster has. The chart works with any ingress class and reads ordinary Kubernetes Secrets, so neither blocks it.

## 11. Out of Scope / Follow-ups

* Sharing downloaded advisory feeds between installations. Only worth it when the number of installations makes the downloads a problem.
* Model B, when a trigger in section 2.2 is met.

## 12. As Built

`MT-02` and `MT-03`. `Cors:AllowedOrigins` is no longer needed for the portal's own address when `Portal:PublicUrl` is set. `MT-07` is open.

`MT-04`: the chart `deploy/helm/tromba-portal`, with its guide in `deploy/helm/README.md`. PostgreSQL is a managed server by default and can run in the namespace for demos (`TENANT-DB`). Tried by hand on minikube with several companies side by side: section 8 points 1, 2 and 7.

`MT-05`: `deploy/helm/tests/isolation.py` installs two companies on one PostgreSQL server, prepared with the SQL of the guide, and checks section 8. `.github/workflows/isolation.yml` runs it for changes to the backend, the chart or the web server. It covers what the API shows and does not test Entra ID or a public ingress.

`MT-06`: `deploy/helm/OPERATIONS.md`. The chart got `suspended`, which stops the API, and `maintenance.enabled`, a pod with `backup.sh` and `restore.sh`. A restore needs an empty database and moves existing files aside, so it cannot overwrite anything. The isolation test removes a company completely and restores it (section 8 point 6). Backups are started by hand; a schedule is left open.
