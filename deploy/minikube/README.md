# UAT in minikube

A whole environment on one computer, built from this checkout: a PostgreSQL server for all companies, the tenant admin tool, companies that the tool creates, and a dashboard for logs, traces and metrics. It runs next to the UAT stack of `docker-compose.yml` and shares nothing with it.

It needs Docker, Helm, Python and minikube with its ingress addon, about 2 GB of free memory, and the free port 443. The script uses only the context `minikube`, whatever the current one is.

## Start

```powershell
minikube start --keep-context
minikube addons enable ingress
python deploy/minikube/uat.py up 0.0.1
python deploy/minikube/uat.py open
```

`open` keeps running, so give it a terminal of its own. Until you end it:

| What | Address |
| :--- | :--- |
| Tenant admin tool | `https://tromba-admin.localhost` |
| A company | `https://<name>.uat.localhost` |
| Dashboard | `https://tromba-telemetry.localhost` |

The browser warns about the certificate until this computer trusts it. Run this once, compare the fingerprint in the dialog of Windows, and restart the browser:

```powershell
python deploy/minikube/uat.py trust
```

It is one certificate for exactly these addresses, valid for two years, and trusted for your Windows user only. It is no certificate authority, so its key is of no use for other sites. Edge, Chrome and the Tromba CLI accept it then, so scans can be uploaded to a company with `TROMBA_PORTAL_URL=https://<name>.uat.localhost`. To stop trusting it: `certutil -user -delstore Root <fingerprint>`.

The tool and the dashboard ask for a name and a password: the name is `admin`, and this shows the password:

```powershell
python deploy/minikube/uat.py sign-in
```

Neither has a sign-in of its own. An nginx in the pod of each asks for the password, and nothing else can reach them. `up` makes the password once and keeps it.

Create a company with *Add company* in the tool. To read the first password of its Admin again: `python deploy/minikube/uat.py password <name>`. It has to be changed at the first sign-in.

After a restart of the computer, run `minikube start --keep-context` and `open` again. Everything but the dashboard keeps its data. The tool then lists the restarts of the pods, which is no problem.

## Try a new version

1. `python deploy/minikube/uat.py up 0.0.2`. Every change of the code needs a new number. Without one, the old build stays in use.
2. Use *Upgrade* in the tool for each company.

Keep the numbers below `1.0.0`, so that a real release counts as newer.

## Dashboard

It is the Aspire dashboard of `docs/monitoring.md`. It keeps the last entries in memory, and a restart empties it. Every company has the same name in it, `tromba-portal-api`, with a random number. Open an entry to see its company under `service.namespace`. Metrics are shown for all companies together only: choose `tromba-portal-api (application)`. The tenant admin tool sends nothing to it.

## Not as in a real environment

- **The tool has an address.** In a real environment it has none, and only `kubectl port-forward` reaches it. That works here too: `kubectl --context minikube -n tromba-operator port-forward deployment/tromba-operator 8090:8080`, then `http://localhost:8090`.
- **The certificate** is self-signed. As in a real environment, the ingress uses one certificate for all companies. The database connection is encrypted, but the server is not checked (`sslMode: Require`).
- **PostgreSQL** runs in the cluster, without automatic backups. As on a managed server, the account of the tool is not a superuser.
- **The disk** with the backups is not encrypted, and there is one node only.
- `minikube delete` deletes everything, also the backups in the tool and the certificate. Afterwards remove the old certificate as above, and run `trust` again.

The tests `tenant_admin.py` and `manage_companies.py` in `deploy/helm/tests` need the namespace of the tool for themselves, and refuse to run here. Use a kind cluster for them.
