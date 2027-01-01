# Operator in local Docker Compose

For single-owner development and UAT, from the checkout that runs the portal, start the optional dashboard alongside the usual services.

```sh
docker compose --profile operator up -d --build --wait
```

If the portal is already running, start just the dashboard with
`docker compose --profile operator up -d --build --wait operator`.
Open [the Operator](http://127.0.0.1:8090). Set `OPERATOR_PORT` to change this port.
The portal link uses `FRONTEND_PORT` (default 5173). To stop only the dashboard run
`docker compose --profile operator stop operator`.

The page refreshes every 15 seconds. **Running** requires HTTP 200 from both the
backend readiness check (including database connectivity) and the frontend home
page. If either fails, the page lists the failed checks. Check the service logs
with `docker compose logs --tail 50 backend frontend` and refresh.
The Operator's own `/healthz` stays healthy during a portal outage.
No image version is inferred from these checks.

The profile sets `OPERATOR_MODE=Compose`. This mode has no sign-in and only shows
readiness. Docker publishes it on IPv4 loopback. Other containers on the same
network can reach the listener, so use a trusted local network. Never publish it
through an external proxy. It needs no Docker socket, database credentials or
cluster access. Creation, edits, upgrades, backups and deletion are unavailable.

Kubernetes remains the default when the mode is unset. Its private listener and
[deployment procedure](../deploy/helm/README.md) are unchanged.
