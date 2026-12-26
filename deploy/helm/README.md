# Installing Tromba Portal on Kubernetes

The chart `tromba-portal` installs the portal for **one company**. Each company gets its own namespace, hostname, database, secrets and volumes (why: `plan/specs/multi-tenancy.md`). It needs Helm 3 or later, an ingress controller, and a storage class for `ReadWriteOnce` volumes.

To back up, upgrade, restore, suspend or remove a company, see [OPERATIONS.md](OPERATIONS.md).

## Add a company

The example uses the company `acme`. The short name has small letters, digits and hyphens, starts with a letter, and gives all other names. Keep to them: a namespace or database cannot simply be renamed later, and the [tenant admin tool](#see-all-companies) finds companies by them.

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

   The label makes Kubernetes refuse pods with more rights than the portal needs. A line break at the end of a file becomes part of the password. The Admin password needs 12 to 128 characters. An optional `github-token` is used for GitHub advisories.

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

## See all companies

The chart `tromba-operator` installs a small tool, once per cluster. Its page lists every namespace that starts with `company-`, with the address, version, state and problems of the portal in it. It changes nothing.

```sh
kubectl create namespace tromba-operator
kubectl label namespace tromba-operator pod-security.kubernetes.io/enforce=restricted
helm upgrade --install tromba-operator deploy/helm/tromba-operator -n tromba-operator --set-string image.tag=1.0.0 --wait
```

It has no sign-in and no address. To open it, run this command, keep it running, and go to `http://localhost:8080`:

```sh
kubectl -n tromba-operator port-forward deployment/tromba-operator 8080
```

Whoever may forward ports in the namespace `tromba-operator` can see the page, so give that right to nobody else.

- **Version.** The tool compares companies with its own version, so upgrade it first. A tag that is not a release, such as `dev`, cannot be compared.
- **Access.** The chart of each company lets the tool list its deployments, pods and ingresses. It cannot read passwords, logs or data. `operatorAccess: false` keeps it out of one company, which it then shows as *No access*. A namespace without an installed portal looks the same.

## Good to know

- **Database TLS.** `database.sslMode` is `VerifyFull`: the certificate has to be valid for `database.host` and issued by a public authority. `Require` encrypts without checking the server. Use it only on a network that you trust. The chart cannot load a private certificate authority yet.
- **Ingress.** Scans and SBOM files can be up to 32 MB. The chart sets that limit for ingress-nginx; for another controller, set its own annotation under `ingress.annotations`. The controller must send HTTP to HTTPS.
- **One API pod.** Do not scale `backend`. Encryption keys and reports are files, and some caches and job queues are in memory.
- **Network.** Network policies let only the web pod reach the API. They work only when the network plugin of the cluster enforces them.
- **Uninstall.** `helm uninstall` keeps the volumes, and the same install command picks them up again. Deleting the volume `portal-data` makes the stored Azure DevOps and GitHub tokens unreadable, also in a restored database.

## Demo, testing and development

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

`tests/tenant_admin.py` installs the tenant admin tool next to companies in different states, and checks what it shows and that its account may do nothing else. Build its image with `docker build -t ghcr.io/mpsoares/tromba-operator:dev operator`, load it, and use the same options. It creates namespaces that start with `company-optest-` and the namespace `tromba-operator`, and deletes them at the end.
