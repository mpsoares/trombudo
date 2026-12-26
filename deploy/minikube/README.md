# UAT in minikube

A whole environment on one computer, built from this checkout: a PostgreSQL server for all companies, the tenant admin tool, companies that the tool creates, and a dashboard for logs, traces and metrics. It runs next to the UAT stack of `docker-compose.yml` and shares nothing with it.

It needs Docker, Helm, Python and minikube with its ingress addon, about 2 GB of free memory, and the free ports 443, 8090 and 18889. The script uses only the context `minikube`, whatever the current one is.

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
| Tenant admin tool | `http://localhost:8090` |
| A company | `https://<name>.uat.localhost` |
| Dashboard | `http://localhost:18889` |

Create a company with *Add company* in the tool. To read the first password of its Admin again: `python deploy/minikube/uat.py password <name>`. It has to be changed at the first sign-in.

After a restart of the computer, run `minikube start --keep-context` and `open` again. Everything but the dashboard keeps its data. The tool then lists the restarts of the pods, which is no problem.

## Try a new version

1. `python deploy/minikube/uat.py up 0.0.2`. Every change of the code needs a new number. Without one, the old build stays in use.
2. Use *Upgrade* in the tool for each company.

Keep the numbers below `1.0.0`, so that a real release counts as newer.

## Dashboard

It is the Aspire dashboard of `docs/monitoring.md`. It keeps the last entries in memory, and a restart empties it. Every company has the same name in it, `tromba-portal-api`, with a random number. Open an entry to see its company under `service.namespace`. Metrics are shown for all companies together only: choose `tromba-portal-api (application)`. The tenant admin tool sends nothing to it.

## Not as in a real environment

- **Certificates.** The browser warns about the certificate of a company, and the Tromba CLI will probably refuse it. The database connection is encrypted, but the server is not checked (`sslMode: Require`).
- **PostgreSQL** runs in the cluster, without automatic backups. As on a managed server, the account of the tool is not a superuser.
- **The disk** with the backups is not encrypted, and there is one node only.
- `minikube delete` deletes everything, also the backups in the tool.

The tests `tenant_admin.py` and `manage_companies.py` in `deploy/helm/tests` need the namespace of the tool for themselves, and refuse to run here. Use a kind cluster for them.
