# Tenant admin interface (`MT-07`)

Status: planned
Scope: `[backend]` `[frontend]` `[infra]` `[docs]`
Depends on: `TENANT-ISO`, `TENANT-OPS`, `TENANT-DB`; `MT-04` to `MT-06`; the owner's answers in section 13
Locks: none
Contract impact: none

**Baseline (2026-12-26, `main` at `4053343`):** the owner adds, upgrades, suspends, backs up, restores and removes a company by hand with `helm`, `kubectl` and SQL (`deploy/helm/README.md`, `deploy/helm/OPERATIONS.md`). One chart, `deploy/helm/tromba-portal`, installs one company into one namespace. `deploy/helm/tests/isolation.py` proves that companies share nothing.

## 1. Objective

The owner manages all companies in one place, without typing commands: who is installed, in which version and state, and the steps create, upgrade, suspend, back up and remove. The tool must not become the way around the separation of the companies: it can delete all of them, so it gets as few rights and as little exposure as possible.

## 2. Scope

* **Allowed:** a new top-level folder `operator/` (API and web), `deploy/helm/tromba-operator/`, small changes to `deploy/helm/tromba-portal/`, workflows, docs.
* **Forbidden:** `cli/**`; code references between `operator/` and `backend/` or `frontend/`; any screen or endpoint for this in a company's portal.
* **Non-goals:** self-service sign-up, billing, several operators with different rights, a view of a company's projects or findings, restore (stays in the guide: it is rare, and a person should look at each step).

## 3. Approach

| | A. App on the owner's computer | B. App in the cluster, no public address | C. GitOps (for example Argo CD) |
| :--- | :--- | :--- | :--- |
| Rights | Everything the owner's `kubectl` may do, on every cluster it knows | Company namespaces of one cluster only | Those of the GitOps tool, usually the whole cluster |
| Laptop closes during an upgrade | The upgrade stops halfway | It goes on | It goes on |
| Create a database and passwords | Yes | Yes | No, needs something extra |
| To build | Least | More | Little, but one more product to run |

**Proposal: B.** The owner opens it with `kubectl port-forward`, so whoever cannot reach the cluster cannot reach the tool. It has no public hostname and therefore no sign-in of its own in the first version. Because other pods in the cluster must not reach it either, it listens on `127.0.0.1` inside its pod only.

## 4. Rules

1. The tool acts only on namespaces that start with `company-`. The cluster enforces this (section 7), not only the code.
2. One version of the tool installs one version of the portal, with the chart of the same release. *Upgrade* brings a company to that version. So the owner upgrades the tool first, and then one company after the other.
   **Every other action keeps the chart version and the `image.tag` that the company has.** Otherwise suspending an older company would half upgrade it. For this, each release publishes its chart next to the images, with the same version.
3. A company has a short name: `^[a-z][a-z0-9-]{1,29}$`. It gives the namespace `company-<name>`, the database and its user `company_<name>` with `_` for `-`, and by default the hostname `<name>.<base domain>`. It cannot be changed later.
4. One operation at a time per company. A second one gets a `409`.
5. An upgrade makes a backup first and does not start when that fails. A failed upgrade stays visible as failed. The tool never rolls back by itself, because the database may already be migrated.
6. Only a suspended company can be removed. The owner types its name, and a last backup is made unless the owner declines it.
7. Creating is repeatable: after a failure in the middle, the same request continues and leaves no second database. The passwords are saved in the Secret before the database user is created, so that a repeat knows them.
   When the tool restarts during any operation, it marks that operation as interrupted. Helm then can leave the release in a `pending-` state, which blocks every later change. The tool shows this, and the owner starts the action again; only then does it clear that state, after checking that no other operation runs.
8. Passwords are generated. The database password is never shown. The first Admin password is shown once, and only the Secret in the company's namespace holds it afterwards.
9. The tool shows no projects, findings or reports of a company, and has no function to read them. Technically it could: it may read the Secrets of a company, run commands in its pods, and it stores the backups. The backup volume is therefore the one place where data of several companies lies together, against rule 1 of `multi-tenancy.md` section 4. That exception is part of what the owner approves here.

## 5. Data

What exists in the cluster is the truth. There is no table of companies that could disagree with it:

| Shown | Read from |
| :--- | :--- |
| Company, hostname, suspended | Namespaces `company-*` and the values of their Helm release |
| Version, last change, failed or unfinished | The Helm release |
| Running, not ready, restarting | The Deployments and their pods |

A history of operations is the only own data: table `operations` in a database `tromba_operator` on the same PostgreSQL server, with company, action, portal version, start, end, result and error text. It holds no secret. It survives the removal of a company.

Backups are written to a volume of the tool, one folder per company, and can be downloaded. The tool keeps the last 5 per company, and the last one of a removed company until the owner deletes it. They contain encryption keys, so the volume has to be encrypted by the provider. Object storage is a follow-up.

## 6. Endpoints

In the tool, not in the portal:

* `GET /api/companies`, `GET /api/companies/{name}`: list and details with the history.
* `POST /api/companies`: name, hostname, email of the first Admin.
* `POST /api/companies/{name}/upgrade`, `/suspend`, `/resume`, `/backup`; `GET .../backups/{id}`.
* `DELETE /api/companies/{name}`: repeats the name in the body.

Actions answer `202` with the operation, and the page follows it. Errors are `ProblemDetails`. Every request needs the `Host` `localhost` or `127.0.0.1`, and every change a matching `Origin`. Without this, any web page that the owner has open could send commands through the forwarded port. These headers do not stop another pod, which can send any value; listening on `127.0.0.1` does.

## 7. Security

Tried on minikube with a trial service account on 2026-12-26: with the rights below it installed and backed up a company with the unchanged chart. It was refused a namespace with another name, deleting a system namespace, reading secrets elsewhere, and giving itself rights elsewhere or a stronger role.

* The tool listens on `127.0.0.1` in its pod and has no Service. Tried as well: `kubectl port-forward` reaches such a pod, and another pod gets `Connection refused`. This does not depend on network policies. The kubelet cannot reach it either, so its probes are commands and not HTTP requests.
* The service account may, in the whole cluster, only list, create and delete namespaces and create role bindings to one role, `tromba-company`. That role holds what the chart needs, and applies only in namespaces where the tool has bound it.
* A `ValidatingAdmissionPolicy` (Kubernetes 1.30 or later) refuses every change by this account outside `company-*`. It also refuses a company namespace without the `restricted` pod security standard, so the tool cannot start a pod that takes over a node.
* The account on the PostgreSQL server may create databases and roles, and is not a superuser. **This right cannot be limited to companies.** Whoever takes over the tool can reach every company's database. That is the reason for no public address, and for keeping the tool small.
* Neither passwords nor the SQL that contains them are logged or stored in the history.

## 8. UI

React with the same tools as the portal, one page: a table of companies with state, version and address, and a warning where the version is behind. Details open beside it with the history, the backups and the actions. Removing is a dialog that says what will be lost. Every state is written out and not shown by color alone.

## 9. Tasks

Each one is useful by itself, and the guide keeps working next to it.

| Task | Contents |
| :--- | :--- |
| **MT-08** Names | Guide only: a company gets the namespace `company-<name>` with the `restricted` label, and the database `company_<name>`. Needed before the first real company, whenever the tool is built, because a namespace and a database cannot simply be renamed later. |
| **MT-09** See | `operator/`, its image and chart with the rights of section 7, publishing the portal chart, the list and details. Read only. |
| **MT-10** Create | Create, suspend, resume, and the history. |
| **MT-11** Change and remove | Backup, upgrade, remove. |

## 10. Docs to Update

`AGENTS.md` (the new folder and its boundary), `plan/ARCHITECTURE.md`, `deploy/helm/README.md`, `deploy/helm/OPERATIONS.md`.

## 11. Acceptance Criteria

1. `isolation.py` passes for two companies that the tool created.
2. With the service account of the tool, CI tries the refused actions of section 7, and each one is refused.
3. Creating is interrupted after each step and repeated. There is one namespace, one database and one release. An upgrade that is interrupted is shown, and can be repeated.
4. An upgrade with a failing backup changes nothing. An upgrade that fails is shown as failed, and other companies are unchanged.
5. A company that is not suspended, or a wrong name, cannot be removed. After a removal, the namespace, the database and the role are gone.
6. A request with a foreign `Host` or `Origin` is refused, and another pod cannot connect to the tool.
7. No generated password appears in a log, the history or a response, apart from the one display of the first Admin password.
8. Suspending, resuming and backing up a company that is one version behind changes neither its chart version nor its images.

## 12. Out of Scope / Follow-ups

Restore from the tool, scheduled backups, object storage, a public address with sign-in, several clusters or database servers, moving companies that were installed without the prefix.

## 13. Open Questions

For the owner:

1. **Approach and access:** a tool in the cluster that is only reached with `kubectl port-forward` (B, proposed), or with a public address? A public address needs a sign-in with a second factor first.
2. **Addresses:** one domain with a wildcard certificate, for example `acme.portal.example` (proposed), or a domain of its own for each company?
3. **When:** `MT-08` now and the tool later (proposed), or all of it now? The guide covers a few companies, and the tool would be the most powerful part of the whole system.

## 14. As Built

Nothing yet.
