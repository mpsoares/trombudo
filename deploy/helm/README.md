# Installing Tromba Portal on Kubernetes

The chart `tromba-portal` installs the portal for **one company**. Each company gets its own namespace, hostname, database, secrets and volumes (why: `plan/specs/multi-tenancy.md`). It needs Helm 3 or later, an ingress controller, and a storage class for `ReadWriteOnce` volumes.

To back up, upgrade, restore, suspend or remove a company, see [OPERATIONS.md](OPERATIONS.md).

## Add a company

The [tenant admin tool](#the-tenant-admin-tool) can do steps 1 to 4 for you. This section is the way without it.

The example uses the company `acme`. The short name has 2 to 30 small letters, digits and hyphens, starts with a letter, does not end with a hyphen, and gives all other names. Keep to them: a namespace or database cannot simply be renamed later, and the tool finds companies by them.

| | Name | For `acme` |
| :--- | :--- | :--- |
| Namespace | `company-<name>` | `company-acme` |
| Database and its user | `company_<name>`, with `_` for `-` | `company_acme` |
| Address | `<name>.<your domain>` | `acme.portal.example` |

All companies share one domain. Create once a DNS entry `*.portal.example` that points to the ingress controller, and a wildcard certificate for it that the controller uses by default.

1. **Database.** On the managed PostgreSQL server, as its admin, create a user that is not a superuser, and a database that only this user can open:

   ```sql
   CREATE ROLE company_acme LOGIN PASSWORD '<password>';
   GRANT company_acme TO CURRENT_USER;  -- a managed admin is not a superuser and needs this for the next two lines
   CREATE DATABASE company_acme OWNER company_acme;
   REVOKE ALL ON DATABASE company_acme FROM PUBLIC;
   ```

   The last line keeps the users of other companies on the same server out. If it prints a warning, it did nothing.

2. **Secrets.** Create the namespace and one Secret in it. Use files, so that no password ends up in the command history:

   ```sh
   kubectl create namespace company-acme
   kubectl label namespace company-acme pod-security.kubernetes.io/enforce=restricted
   kubectl -n company-acme create secret generic tromba-portal \
     --from-file=database-password --from-file=bootstrap-admin-password
   ```

   The label makes Kubernetes refuse pods with more rights than the portal needs. A line break at the end of a file becomes part of the password. The Admin password needs 12 to 128 characters. An optional `github-token` is used for GitHub advisories, an optional `nvd-api-key` for [severities from NVD](../../docs/advisory-feeds.md), and `smtp-password` for [e-mail](#e-mail).

3. **Values.** Create `acme.yaml`. It holds no passwords, so it can be kept in a private repository:

   ```yaml
   hostname: acme.portal.example
   image:
     tag: "1.0.0"
   secretName: tromba-portal
   bootstrapAdminEmail: admin@acme.example
   database:
     host: postgres.example.com
     name: company_acme
     user: company_acme
   ingress:
     className: nginx
   ```

4. **Install.** Check first that `kubectl config current-context` names the right cluster.

   ```sh
   helm upgrade --install tromba deploy/helm/tromba-portal -n company-acme -f acme.yaml --wait --timeout 6m
   ```

   A company with an address of its own needs its own DNS entry, and its certificate as a Secret named in `ingress.tlsSecretName`.

5. Sign in as the first Admin. The portal asks for a new password at once.

The same command upgrades the company after a change of `image.tag`. The API stops for a moment, because the old one ends before the new one migrates the database. A change to a Secret is picked up after `kubectl -n company-acme rollout restart deployment/backend`.

All settings are described in [`values.yaml`](tromba-portal/values.yaml). The install is refused when a required value is missing, when TLS to a managed database is switched off, and when `extraEnv` tries to change sign-in, the address or the database.

## E-mail

The portal can [e-mail reminders](../../docs/email.md) about exploited vulnerabilities and legal deadlines, and links to [reset a password](../../docs/local-auth.md#forgot-password) or invite a user. It also tells Auditors and Admins [what waits for review](../../docs/email.md#tell-reviewers). Setting up e-mail turns on all of these. One mail service can send for all companies. Add it to the values of the company:

```yaml
email:
  host: smtp.example.com
  from: tromba@portal.example
  userName: tromba   # leave out for a server that knows the sender by its network
```

With a user name, the Secret also needs the password. Put it in a file named `smtp-password`, without a line break at the end:

```sh
kubectl -n company-acme create secret generic tromba-portal --from-file=smtp-password --dry-run=client -o yaml \
  | kubectl apply --server-side --field-manager=smtp -f -
kubectl -n company-acme rollout restart deployment/backend
```

This adds the key and leaves the other passwords as they are.

**With the tenant admin tool:** put `email` into `companies.values` and every new company gets it. The tool does not know the password, so add it to each new company with the commands above. Until then the portal works, and shows that e-mail is not set up correctly. A company that exists already keeps its values, also in an upgrade: get its values file as described [below](#manage-companies), add `email`, and apply it.

## The tenant admin tool

The chart `tromba-operator` installs a small tool, once per cluster. Its page lists every namespace that starts with `company-`, with the address, version, state and problems of the portal in it. With [access to the database server](#manage-companies) it also creates, suspends, backs up, upgrades and removes companies. It needs Kubernetes 1.30 or later.

```sh
kubectl create namespace tromba-operator
kubectl label namespace tromba-operator pod-security.kubernetes.io/enforce=restricted
helm upgrade --install tromba-operator deploy/helm/tromba-operator -n tromba-operator --set-string image.tag=1.0.0 --wait
```

It has no sign-in and, unless you set one for testing, no address. To open it, run this command, keep it running, and go to `http://localhost:8080`:

```sh
kubectl -n tromba-operator port-forward deployment/tromba-operator 8080
```

Whoever may forward ports in the namespace `tromba-operator` can use the page, so give that right to nobody else.

For testing only, `ingress.host` with `ingress.signInSecretName` gives the page an address with one shared password. The [UAT environment](../minikube/README.md) uses it. Leave both empty in a real environment.

- **Version.** The tool compares companies with its own version, so upgrade it first. A tag that is not a release, such as `dev`, cannot be compared.
- **Access.** The chart of each company lets the tool list its deployments, pods and ingresses. Installed as above, it changes nothing and cannot read passwords, logs or data. `operatorAccess: false` hides one company, which it then shows as *No access*. A namespace without an installed portal looks the same.

### Manage companies

For this the tool needs an account on the managed PostgreSQL server that may create databases and users (`CREATEDB CREATEROLE`), and is not a superuser.

**Think about this first.** With this account and its rights in the cluster, whoever takes over the tool can reach the data of every company. That is why it has no address and no way in but `kubectl`.

1. Create the Secret with the password of that account. Use a file, as for a company:

   ```sh
   kubectl -n tromba-operator create secret generic database --from-file=database-admin-password
   ```

2. Create `operator.yaml`, and install the tool with `-f operator.yaml` instead of `--set-string`:

   ```yaml
   image:
     tag: "1.0.0"
   database:
     host: postgres.example.com
     user: cloudadmin
     secretName: database
   backups:
     size: 20Gi
     # A storage class whose disks the provider encrypts.
     className: ""
   companies:
     domain: portal.example
     # Any value of the chart tromba-portal, for every new company.
     values:
       ingress:
         className: nginx
   ```

*Add company* then asks for the short name and the email of the first Admin, and does the rest. It shows the first password of that Admin **once**. Later only the Secret `tromba-portal` in the namespace of the company has it, under `bootstrap-admin-password`.

- **When something fails,** the page shows the reason. *Finish creating* continues where it stopped, and makes nothing twice.
- **Old data.** The tool refuses a name whose database or database user is still there from a removed company. The new company would get the old data otherwise.
- **Values file.** A company from the tool has none. Before you change it by hand, get it: `helm get values tromba -n company-acme -o yaml`, and save the output as `acme.yaml`.
- **Back up** saves the database, the encryption keys and the reports in the volume `backups` of the tool, while the portal keeps running. The tool keeps the last five backups of each company. **This volume holds the data and the keys of all companies in one place,** so its disk has to be encrypted. It needs room for six backups of each company. It stays when you uninstall the tool.
- **Upgrade** brings a company to the version of the tool. It makes a backup first, and changes nothing when that fails. Nothing goes back by itself: when an upgrade fails, try it again, or [restore](OPERATIONS.md#restore-one-company) the backup from before.
- **Remove** is possible only for a suspended company, and you type its name. It deletes the database, the database user and the namespace. The backups stay on the page until you delete them, and until then no new company can get this name. A company whose creation never finished, or whose database is on another server or has another name, has to be removed [by hand](OPERATIONS.md#remove-a-company).
- **Suspend and resume** keep the version of the company, also when the tool is newer. They work for companies that you installed by hand too. Set `suspended` in their values file as well, or the next change by hand undoes it.
- **Limits.** The cluster refuses every change of the tool outside namespaces that start with `company-` and have the label from step 2 above. The tool gives itself access to a company only while it changes something there. `operatorAccess: false` makes it leave a company alone, but the cluster does not enforce that.
- **History.** The tool keeps it in the database `tromba_operator` on the same server. It holds no passwords.
- **Private registry.** The tool does not copy registry secrets. Create the one named in `companies.values.image.pullSecrets` in the namespace of the new company, and then use *Finish creating*.

## Good to know

- **Database TLS.** `database.sslMode` is `VerifyFull`: the certificate has to be valid for `database.host` and issued by a public authority. `Require` encrypts without checking the server. Use it only on a network that you trust. The chart cannot load a private certificate authority yet.
- **Ingress.** Scans and SBOM files can be up to 32 MB. The chart sets that limit for ingress-nginx; for another controller, set its own annotation under `ingress.annotations`. The controller must send HTTP to HTTPS.
- **One API pod.** Do not scale `backend`. Encryption keys and reports are files, and some caches and job queues are in memory.
- **Network.** Network policies let only the web pod reach the API. They work only when the network plugin of the cluster enforces them.
- **Uninstall.** `helm uninstall` keeps the volumes, and the same install command picks them up again. Deleting the volume `portal-data` makes the stored Azure DevOps and GitHub tokens unreadable, also in a restored database.

## Demo, testing and development

To try everything together, with the tenant admin tool and several companies, use the [UAT environment in minikube](../minikube/README.md). This section is about one portal alone.

`postgresql.enabled: true` runs PostgreSQL in the namespace instead. It has no backups, no failover and no TLS, so do not keep a company's data in it. Leave out `database.host`, skip step 1, and add a `postgres-superuser-password` to the Secret. The database password is only read on the first start with an empty volume.

On minikube, with images built from this repository:

```sh
minikube addons enable ingress
docker build -t ghcr.io/mpsoares/tromba-portal-api:dev backend
docker build -t ghcr.io/mpsoares/tromba-portal-web:dev --build-arg VITE_ENABLE_DEV_AUTH=false frontend
minikube image load ghcr.io/mpsoares/tromba-portal-api:dev ghcr.io/mpsoares/tromba-portal-web:dev
```

Load a changed image under a new tag; the old one stays in use otherwise.

Install with `image.tag: dev`, `hostname: acme.tromba.test` and `postgresql.enabled: true`. With the Docker driver on Windows or macOS, run `minikube tunnel` and point `acme.tromba.test` to `127.0.0.1` in the hosts file. The browser warns about the certificate, because the ingress controller uses its own.

## Cluster tests

`tests/isolation.py` installs two companies next to each other and checks that neither sees or changes anything of the other. Then it deletes one of them completely and restores it from a backup. CI runs it. To run it on minikube, after loading the images as above:

```sh
python deploy/helm/tests/isolation.py --context minikube --tag dev
```

It accepts only a kind or minikube context, creates three namespaces that start with `isolation-`, and deletes them at the end.

`tests/tenant_admin.py` installs the tenant admin tool next to companies in different states, and checks what it shows and that its account may do nothing else. `tests/manage_companies.py` lets the tool create two companies, compares them with the checks of `isolation.py`, upgrades, backs up, removes and restores them, interrupts the tool while it works, and tries what the cluster has to refuse. Both use the same options, and need the image of the tool:

```sh
docker build -t ghcr.io/mpsoares/tromba-operator:dev --build-context charts=deploy/helm operator
```

`manage_companies.py` upgrades from one version to another, so it needs all three images with two release tags, and the tool built with `--build-arg VERSION=<tag>`. Give them as `--older-tag 1.0.0 --tag 1.1.0`. The portal images can be the same ones under both tags.

They create namespaces that start with `company-optest-` and `company-mgtest-`, and the namespace `tromba-operator`, and delete them at the end.
