# Tenant admin interface (`MT-07`)

Status: built
Scope: `[operator]` `[infra]` `[docs]`
Depends on: `TENANT-ISO`, `TENANT-OPS`, `TENANT-DB`, `TENANT-ADMIN`, `TENANT-NOW`; `MT-04` to `MT-06`
Locks: none
Contract impact: none

**Baseline (2026-12-26, `main` at `4053343`):** the owner adds, upgrades, suspends, backs up, restores and removes a company by hand with `helm`, `kubectl` and SQL (`deploy/helm/README.md`, `deploy/helm/OPERATIONS.md`). One chart, `deploy/helm/tromba-portal`, installs one company into one namespace. `deploy/helm/tests/isolation.py` proves that companies share nothing.

The cluster rules below apply to Kubernetes. [OP-01](operator-compose.md) adds a separate read-only local Docker mode without cluster credentials.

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

**Chosen: B (`TENANT-ADMIN`).** The owner opens it with `kubectl port-forward`, so whoever cannot reach the cluster cannot reach the tool. It has no public hostname and therefore no sign-in of its own in the first version. Because other pods in the cluster must not reach it either, it listens on `127.0.0.1` inside its pod only.

For testing, the chart can give it an address with a password in front (`UAT-K8S`, section 7). This is off unless `ingress.host` is set, and a real environment does not use it.

## 4. Rules

1. The tool acts only on namespaces that start with `company-`. The cluster enforces this (section 7), not only the code.
2. One version of the tool installs one version of the portal, with the chart of the same release. *Upgrade* brings a company to that version. So the owner upgrades the tool first, and then one company after the other.
   **Every other action keeps the chart version and the `image.tag` that the company has.** Otherwise suspending an older company would half upgrade it. The chart for this comes from the Helm release of the company, which holds it completely.
3. A company has a short name: `^[a-z][a-z0-9-]{0,28}[a-z0-9]$`. It gives the namespace `company-<name>`, the database and its user `company_<name>` with `_` for `-`, and by default the hostname `<name>.<base domain>`. It cannot be changed later.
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
| Company | Namespaces `company-*` |
| Address | The Ingress |
| Version, suspended | The Deployment `backend`: its image tag, and no replicas |
| Running, not ready, problems | The Deployments and their pods |
| Last change, failed or unfinished (from `MT-10`) | The history below |

Helm keeps its releases in Secrets, and Kubernetes cannot allow reading only those. So the read-only tool of `MT-09` does not use them, and cannot read a password either. The tool does not call `/readyz`: the network policy admits only the web pod to the API, and the readiness of the Deployment already comes from there.

A history of operations is the only own data: table `operations` in a database `tromba_operator` on the same PostgreSQL server, with company, action, portal version, start, end, result and error text. It holds no secret. It survives the removal of a company.

Backups are written to a volume of the tool, one folder per company, and can be downloaded. The tool keeps the last 5 per company, and those of a removed company until the owner deletes them. They contain encryption keys, so the volume has to be encrypted by the provider. Object storage is a follow-up.

## 6. Endpoints

In the tool, not in the portal:

* `GET /api/companies`: the list with the last operation of each. `GET /api/companies/{name}/operations`: the history of one.
* `POST /api/companies`: name, hostname, email of the first Admin.
* `POST /api/companies/{name}/upgrade`, `/suspend`, `/resume`, `/backup`.
* `GET /api/companies/{name}/backups`; `GET` and `DELETE .../backups/{id}`. They work for removed companies too, whose names are in the list of companies as `removedWithBackups`.
* `DELETE /api/companies/{name}`: repeats the name in the body.

Actions answer `202` with the operation, and the page follows it. Errors are `ProblemDetails`. Every request needs the `Host` `localhost` or `127.0.0.1`, and every change a matching `Origin`. Without this, any web page that the owner has open could send commands through the forwarded port. These headers do not stop another pod, which can send any value; listening on `127.0.0.1` does.

## 7. Security

The rights below are those of the finished tool. Without a database server it has far fewer (section 14).

Tried on minikube with a trial service account on 2026-12-26: with the rights below it installed and backed up a company with the unchanged chart. It was refused a namespace with another name, deleting a system namespace, reading secrets elsewhere, and giving itself rights elsewhere or a stronger role.

* The tool listens on `127.0.0.1` in its pod and has no Service. Tried as well: `kubectl port-forward` reaches such a pod, and another pod gets `Connection refused`. This does not depend on network policies. The kubelet cannot reach it either, so its probes are commands and not HTTP requests.
* With `ingress.host` set, for testing only, an nginx in the same pod is the way in. The tool still listens on `127.0.0.1` only. The nginx asks for a password on every path, refuses requests from other web pages, and holds only the hash of the password, not the token of the service account. The chart does not install without that Secret. One shared password does not say who did what, and nothing limits how often someone may guess, so this is not a sign-in for a real environment.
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
| **MT-09** See | `operator/`, its image and chart with rights to read only, publishing the portal chart, the list and details. Read only. |
| **MT-10** Create | Create, suspend, resume, and the history. The rights of section 7 and the admission policy. |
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

None. The owner answered on 2026-12-26 (`TENANT-ADMIN`): private access through `kubectl`, and one shared domain. The tool is built now (`TENANT-NOW`).

## 14. As Built

`MT-08`: the guides use the names of rule 3, and the isolation test runs its companies with the `restricted` label. 

`MT-09`: `operator/` (API and page in one image) and the chart `deploy/helm/tromba-operator`.

* One endpoint, `GET /api/companies`, and one page that refreshes every 15 seconds. There are no details beside the table yet, because without a history the table already shows everything.
* The account may list namespaces in the whole cluster. The portal chart lets it list deployments, pods and ingresses in the namespace of its company (`operatorAccess`, on by default). It can read no Secret and no log, and change nothing. When the portal is not installed yet, the tool therefore shows *No access*.
* `deploy/helm/tests/tenant_admin.py` checks this on a cluster with companies in five states, and CI runs it. It covers criterion 6 for `Host` and for other pods; `Origin` follows with the first change that the tool can make.
* A release publishes both charts to `oci://ghcr.io/<owner>/charts` with the version of the images. This has not run yet, because there was no release since.

`MT-10`: create, suspend, resume and the history.

* **Off by default.** Only `database.host` in the chart of the tool switches it on, together with the rights of section 7 and the admission policy. Otherwise the tool stays as in `MT-09`.
* The rights are smaller than in section 7: no deleting of namespaces, no commands in pods, no logs, and no deleting of volumes. `MT-11` adds what it needs. They include Roles and RoleBindings, because the portal chart has one of each for this tool.
* Kubernetes rights alone do not confine the account: without the policy it can let itself into `kube-system` and read the Secrets there. That was tried. So the tool asks the cluster before every change to create a namespace with a foreign name, as a dry run, and does nothing unless that is refused.
* The tool binds `tromba-company` at the start of an operation and removes the binding at its end, so between two operations it cannot read the Secrets of a company. After an interruption the binding stays until the next operation.
* The policy also requires the `restricted` label for changes in a namespace, not only when it is created.
* Creating refuses a name whose database or user exists without its company, and a namespace that the tool did not create.
* Helm writes the number of the operation into its release. A `pending-` state is cleared only when it has the number of an operation of this tool; otherwise somebody may be working on the company by hand.
* The database server gets the password as a SCRAM verifier, because many servers log `CREATE ROLE`.
* The tool image contains Helm and the portal chart of the same release.
* `deploy/helm/tests/manage_companies.py` covers criteria 1, 2, 3 (creating), 6, 7 and 8 (suspending) on a cluster, and CI runs it. The unit tests repeat creating after a failure in every step.

`MT-11`: back up, upgrade and remove.

* **Rights.** Deleting the namespace and running commands in a pod belong to `tromba-company`, so they apply only in one company and only during an operation. The policy allows commands only in the pod `maintenance-0`. Reading logs and deleting volumes stay refused.
* **Backup.** The tool does what the guide describes: it switches on the maintenance pod with the chart and values of the company, runs `backup.sh`, copies the file, and switches the pod off again. A pod that the owner switched on is left alone, and backup, upgrade and removal are refused meanwhile, because the owner may be in the middle of a restore. The newest Helm release says who switched it on.
* **Copying in parts of 16 MB.** Kubernetes cut off a copy of 900 MB after about 70 MB, for `kubectl` too. Each part is checked by its size and repeated up to five times, and the whole file by its checksum before it counts as a backup. Tried with 900 MB: the tool used 100 MB of memory.
* **After a stopped upgrade** the tool goes by the version that the API really has, because that one has migrated the database. No later action brings the old version back, and a repeated upgrade makes no second backup, which would push out the one from before.
* **Remove** deletes the database, then its user, then the namespace. The namespace comes last because the list is read from it: until then the company is visible, the same request continues, and it cannot be resumed, backed up or upgraded without its database. It refuses before anything is gone when the database is not `company_<name>` on the server of the tool, or when the user has other databases, such as one that a restore set aside.
* The backups can be downloaded while the database server is away.
* A new company cannot get the name of a removed one while there are backups of that one.
* `manage_companies.py` covers criteria 3 (upgrade), 4, 5 and 8 on a cluster, and restores a removed company from its last backup with the steps of the guide.

Not covered: an upgrade between two real releases with a migration, because there is only one so far (CI uses the same images under two tags), and a managed PostgreSQL server. A company whose creation never finished cannot be suspended, so by rule 6 it is removed by hand.

`operatorAccess: false` is a rule in the code of the tool, not in the cluster.
