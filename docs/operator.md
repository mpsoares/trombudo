# Operator

## Local Docker Compose

### Editable UAT with a local password

Run these commands from the main checkout with PowerShell 7 on Windows.

```powershell
./deploy/start-local-operator.ps1
./deploy/start-local-operator.ps1 -ShowPassword
```

Open [Local Operator](http://127.0.0.1:8090) using **127.0.0.1** and the
published port. Enter the password, open **Local portal → Tenant settings**,
change the desired settings and select **Publish settings**. Check the
applied revision after refreshing. One local portal is expected. Cluster
upgrades, backups and company creation are unavailable in Docker.

The script generates a random password and an independent usage-reader
key under `%LOCALAPPDATA%\Tromba\OperatorUat`. Keep that directory private.
Only the password file is mounted as a Compose secret. The policy and
audit directories are separate. The script seeds all available modules
on first use and preserves existing settings and data volumes on later runs.
Local AI limits remain in effect until the first BYOK allocation. To allocate
credit, configure AI_FLEET_EUR before starting. The default is zero.

This opt-in Development profile uses HTTP on IPv4 loopback, a four-hour
session and a password without MFA. Do not expose it on a shared network.
The deployment refuses the password mode on Kubernetes and in Production.
Five wrong passwords throttle local sign-in for a minute. Restart the
Operator after rotating the local secret. The ordinary Compose command
below starts the read-only profile. Use the script for subsequent editable
UAT starts.

### Read-only dashboard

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
page, plus a working frontend proxy to `/health`. If a check fails, the
page lists the problem. Check the service logs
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

## Controlled upgrades

On a managed Kubernetes installation, Owner and Operations can use
**Companies → Controlled upgrades**. The private Operator verifies the
bundled portal chart name, version and appVersion against its full image
release tag. Use immutable release tags. The chart SHA-256 is recorded
with each plan. An unknown version or incompatible package cannot start
a rollout. Docker Compose keeps its single local installation.

1. Assign eligible running companies explicitly to Beta, Preview or Stable.
   These groups determine deployment order for one release. Within a group,
   the order follows selection. The first company in the preview is the canary.
2. Set the UTC start and end and check the proposed versions. Save the plan.
   Saving does not authorize unattended work. The dashboard lists the most
   recent 20 plans. No timer starts an upgrade.
3. During the window, confirm **Back up and upgrade** for the canary. Wait
   for success and check tenant health. Confirm each following company
   separately. The existing per-company lock also covers manual operations.
4. If the backup fails, the target version is never applied. If the window
   closes during backup, the upgrade stops before applying the new chart.
   A running migration is allowed to finish. There is no automatic rollback.

On restart, completed companies retain their successful results. An
unfinished operation appears as Interrupted and blocks later companies.
Investigate the actual API version and operation history. Use the existing
manual upgrade recovery path when a migration may already have run.
Create a new plan for the remaining eligible companies after recovery.
Never restore a database solely because an upgrade reported an error.

## Fleet overview

Select a count to filter the company list. **Running** covers running
installations without reported problems. **Attention** includes incomplete,
starting or removing installations and running installations with reported
problems. **Suspended** and **Unavailable** (no access or no response) are
separate groups. Each installation belongs to one group.

Version and last-operation filters can overlap those groups. An alert about
a failed or interrupted backup appears when it is the last operation for a
company and the viewer can see history. Other failures remain in history.
An observation becomes stale on a failed refresh or after 45 seconds. Use
**Refresh** to retry. The timestamp is the browser's last successful read.

Only Owner and Finance can see aggregate BYOK reservations. Only Owner
receives the company budget. Operations can still read plans and revision
status. Actual spend, certificate expiry, tenant job results and storage
capacity are not collected by this dashboard.

## Private managed access

Use a private TLS proxy in front of the loopback listener. Forward the request
to localhost:8080 with Host set to localhost:8080 and the browser Origin intact.
The existing test ingress retains its additional Basic authentication.
Do not expose the Operator publicly. Register the exact callback
`https://<private-host>/signin-oidc` with the provider. Use the authorization
code flow. Include `sub`, `roles` and either `amr` containing `mfa` or the
configured `acr` in the signed ID token. Require MFA at the provider.

Example Helm values for a private installation

```yaml
access:
  managed: true
  origin: https://operator.internal.example
  authority: https://identity.internal.example
  clientId: tromba-operator
  acr: ""
  clientSecretName: operator-oidc
  passwordSecretName: recovery-password
  totpSecretName: recovery-otp
  auditClaim: operator-audit
```

Create these Secrets separately in the Operator namespace before deployment.
Use key `client-secret` for the OIDC client, `password-hash` for an ASP.NET Core
Identity PasswordHasher hash, and `seed` for a Base32 TOTP seed of at least
20 random bytes. Provision the authenticator offline using six digits, SHA-1
and 30-second periods. Store the recovery password and authenticator separately.
Never put credentials in Helm values. Mount a dedicated writable, persistent
claim for audit, separate from backups. Restrict its access and monitor disk usage.

| Role | Access |
| --- | --- |
| Owner | All company actions including downloading and deleting backups |
| Operations | Health, version, history, backup list, start backups and upgrades |
| Support | Health and version only |
| Finance | Aggregate monthly BYOK allocations only |

Sign out ends the Operator cookie session. The provider may retain its own
session. Normal sessions last one hour. **Emergency access** works independently
of the provider, gives Owner for 15 minutes without renewal and allows five
attempts per five minutes per process. Rotate either mounted secret to revoke
emergency sessions after the new files reach the pod. Restarting the single
replica invalidates all cookies and resets in-memory throttling and replay state.

Inspect `operator_access_audit` in `tromba_operator` and the separate
`/audit/access.jsonl` file. The file receives events during database outages
or when database management is disabled. Read both stores by time and
correlation ID. There is no automatic replay. If both stores are unavailable,
protected operations and sign-ins are refused. HTTP 202 records acceptance.
The operations history records the eventual background result.

## Publishing tenant settings

Open **Companies → Tenant settings** in managed mode. Owner can publish a
display name. Operations can inspect it. This label does not rename a namespace,
database, hostname or legal entity. A revision is scoped to one installation.
Refresh after a conflict. Retry the pending revision if deployment failed.
An applied revision is shown only when the portal confirms readiness.

Use the portal chart with policy schema 1 and its matching backend image.
Upgrade older installations explicitly first. Publishing reuses the installed
chart and image and restarts the single backend pod. Expect a short interruption.
Preserve the installationPolicy values on manual Helm upgrades.

For private managed Compose, supply the existing HTTPS proxy and OIDC settings
through OPERATOR_ORIGIN, OPERATOR_AUTHORITY, OPERATOR_CLIENT_ID,
OPERATOR_CLIENT_SECRET and optional OPERATOR_ACR. Set OPERATOR_PASSWORD_FILE
and OPERATOR_SEED_FILE to separate absolute secret file paths. Set
OPERATOR_POLICY_DIR and OPERATOR_AUDIT_DIR to separate, persistent private
directories writable by UID 1654. Keep secrets outside both directories.
Avoid printing resolved Compose settings, which include the client secret.

```sh
docker compose -f docker-compose.yml -f deploy/compose.operator-managed.yml --profile operator up -d --build --wait
```

The local installation ID is `local`. The backend mounts the policy directory
read-only and stores its last good document in the policy_cache volume. The
default Compose profile remains read-only. On either runtime, a missing or
malformed update never replaces a validated document. The policy contains no
secrets.

## Developer Sandbox in local Docker

Run these commands in PowerShell from the main checkout with the local
Docker UAT stack running. The override recreates only the Operator.

```powershell
& ./deploy/start-local-operator.ps1 -PrepareOnly
$env:OPERATOR_SANDBOX = 'true'
docker compose -f docker-compose.yml -f deploy/compose.operator-local.yml --profile operator up -d --no-deps --build --wait operator
```

Open [Local Operator](http://127.0.0.1:8090) and sign in with the local
Owner password. The amber **SANDBOX** banner identifies the demo. **Leave
sandbox · Open real UAT** returns to the real controls, where changes
affect the UAT tenant. Use **Open Developer Sandbox** to return.
To disable the demo set `$env:OPERATOR_SANDBOX = 'false'` and repeat the
Compose command. The flag defaults to false and only works with Compose,
Development and LocalPassword. No Stripe account, cloud key or cluster is needed.

### Try subscriptions

1. Select Enterprise and **Start 7-day trial**. Review the proposed modules
   and confirm the plan change. Starting another trial replaces the demo period.
2. Advance **+7 days** to enter Grace. Advance **+7 days** again to reach
   Expired. The applied plan stays Enterprise until you confirm Starter.
   The reports override survives the downgrade.
3. Simulate a payment on any plan for 30 days. **Renew current subscription**
   extends the period by 30 days from its end or the virtual present,
   whichever is later. **Cancel now** starts grace immediately. Renew to
   clear a pending downgrade. Only the demo clock advances.

### Try regional isolation

1. Each region has an independent installation named acme. In West Europe,
   choose North Europe for backups and apply. Try East US instead to see
   rejection. Hosting and AI must stay local. East US backups stay in East US.
2. Export a signed JSON file, import it and check **Current**. A second
   import of the same observation is rejected. Simulate an outage and
   advance **+1 day**. The snapshot becomes **Stale** and placement stays
   unchanged. Restore the region and import a newly exported snapshot.
3. **Reset demo** after testing. All local Owner sessions share one demo
   per process. Reset or restart discards demo data and signing keys.
   Previously exported files remain on your computer and cannot be reused
   with the new keys. Local access audit records remain intact.

## Regional deployments

Run one private managed Operator per Kubernetes cluster. Each cluster keeps
its own Kubernetes credentials, database and backup volume. Regional
management is optional and disabled by default. Local Docker keeps the
existing manual location fields.

Before enabling it, verify the actual cluster, backup storage and AI provider
locations. These controls validate the Owner's declaration at creation and
policy publication. They do not provision storage, inspect provider traffic
or move tenant data. Use a separate approved migration procedure for moves.

Add these values to the managed Operator release, adapting the example to
the verified locations. Choose the initial plan explicitly and remove any
shared `companies.values.installationPolicy` first.

```yaml
regional:
  enabled: true
  keySecret: operator-region-keys
  settings:
    region: west
    hosting: West Europe
    backup: [West Europe, North Europe]
    aiProcessing: [West Europe]
    initialPlan: Professional
    maxAgeMinutes: 60
    peers: [north]
```

Use unique region IDs of up to 63 lowercase ASCII letters, digits or
hyphens, starting with a letter or digit. Set the observation lifetime
between 1 and 10080 minutes. Provision a separate ECDSA P-256 key pair
per region outside the repository. Mount an existing Kubernetes Secret
containing the local private key as `signing.pem` (PKCS#8 PEM) and each
trusted peer's public key as `<region>.public.pem` (SubjectPublicKeyInfo
PEM). For the example above, west gets its own signing key and
`north.public.pem`. Verify public keys through a trusted channel. Never
copy a peer's private key or kubeconfig. After rotation update the public
key at receivers and import a newer snapshot.

1. As Owner open **Add a company**, confirm the local hosting location and
   choose allowed backup and AI locations independently. The first policy
   uses the configured initial plan. Activation leaves existing tenants
   unchanged. Their next policy publication requires all three eligible
   locations under **Tenant settings → Regional defaults**.
2. On the source cluster select **Export signed snapshot**. Transfer the
   JSON file over an approved private channel. Signing protects integrity,
   not confidentiality. Only region, observation time, installation UIDs,
   slugs and health states are shared.
3. On the receiving cluster select **Import peer snapshot** as Owner.
   Keep files under 1 MiB. Imports require a trusted signature, a fresh
   timestamp and a newer observation than the last accepted one. Keep
   cluster clocks synchronized.
4. Owner and Operations can expand each region to inspect the last known
   health. **Unknown** means no observation, **Unavailable** means it
   could not be verified and **Stale** means it expired. A current snapshot
   describes the observation time only. If a region stops reporting,
   investigate locally and import a new observation after recovery.
   There is no automatic failover or remote management.

## Regional defaults and verified regions

Upgrade the portal first. Earlier portal versions reject new policy fields
and retain their last valid revision. In the managed Operator, an Owner
opens **Tenant settings → Regional defaults**, selects English (UK) or
Portuguese (Portugal), enters an IANA zone such as `Europe/Lisbon`, and
selects EUR, GBP or USD. Publish and check that the applied revision matches.
Until configured, the portal uses English and UTC. Existing installations
keep their legacy email timestamps when no locale has been published.

Enter hosting, backup and AI processing locations separately after checking
the corresponding provider records. A blank entry appears as **Unknown**.
**Verified** means the Owner confirmed the label. The Operator does not
query providers or move workloads, backups or AI traffic.

In the portal, open **Region** or **Região** beside the signed-in user.
Each field inherits the tenant value unless overridden for this user in
this browser. Save after finishing other edits because the page reloads.
Choose the tenant option to restore inheritance. The preview shows the
currency format. Amounts with a known currency retain that currency, with
no exchange rates or relabelling. BYOK estimates stay in EUR.

Shared report headers and notification emails use the tenant policy when
rendered. Existing artifacts are unchanged. Deadlines retain a UTC reference.
Stored timestamps, quota months, evidence date ranges and machine exports
keep their original semantics. Technical report content and much of the
portal interface remain in English.

## Resource quotas

Upgrade the portal and apply its migrations first. On Kubernetes, upgrade
the portal chart before publishing quotas. In managed **Tenant settings**,
the Owner can preview the impact and publish a new revision. Operations
can inspect published quotas. No plan adds automatic limits.

- Leave a field blank to remove the tenant limit. Zero blocks new projects,
  integrations or uploads. Keep at least one active user and one concurrent
  upload slot if you set these limits.
- All projects count, including archived projects. Active accounts count
  on creation and reactivation. Each enabled Teams or Azure DevOps project
  connection counts separately. Over-limit tenants keep read access and
  can reduce usage. Existing records are never removed by a quota change.
- CLI uploads and SBOM imports share the monthly allowance. Counting begins
  when the upgraded managed portal starts, even before you set a limit.
  The database uses UTC at admission. Active scans have a separate minimum
  interval between starts, including manual triggers. HTTP 429 indicates
  a blocked admission. Rejected request counts reset on portal restart.
- **Retention preview** records a proposed number of days only. Existing
  cleanup policies continue unchanged. No new deletion is authorized.
- Kubernetes CPU and memory fields set backend container limits. Use values
  at least as large as the chart requests. Blank values restore the chart
  limits. Publishing can restart the backend. The portal storage request
  is informational. Manage capacity with the storage provider. Compose
  resource settings remain under the control of the host and Compose file.

### Optional private utilization reader

Provision a different random secret per installation (at least 32 characters)
outside the policy. Do not put keys in chart values or source control. For
managed Compose, supply `OPERATOR_QUOTA_READ_KEY` to the managed overlay.
The reader connects directly to the backend over the private Compose
network. Keep the network isolated.

For Helm, create Secrets in the portal and Operator namespaces with the
same installation-specific value under `quota-read-key`. Set the portal
value `quotaReadSecretName` to the tenant Secret name. On the managed
Operator, set `quotaReaders.<company>.secretName` to the Operator Secret
name and `quotaReaders.<company>.origin` to a trusted private HTTPS origin
for that backend. Use the company name without the namespace prefix.
Allow the Operator to reach that origin privately. Keep
`/internal/operator/usage` out of public ingress and do not log the
`X-Quota-Key` header. The reader does not follow redirects.

Missing credentials, an unavailable portal or a different installation
in the response result in unavailable usage. Counts include no project
or user names, findings or costs. Admission works without the Operator.

## Trials and subscriptions

Owner and Finance can see plan, billing status, validity and last lookup in
**Subscriptions**. Dates are UTC. Finance has read access only. The Operator
never charges a card, changes Stripe or exposes a webhook.

Mount a restricted Stripe key as a read-only secret with read permissions for
Events and Subscriptions only. Set `Stripe__KeyFile`, `Stripe__Mode` and a
distinct price ID per supported plan. Kubernetes supports Test and Live with
matching restricted keys. Docker Compose accepts only Test and `rk_test_`.
Leave these settings absent to keep using manual policies without Stripe.

For local Docker, save this override outside the checkout as
`$HOME/stripe-operator.yml`. Replace the example with your test price ID
and set `STRIPE_TEST_KEY_FILE` to an absolute path to the key file.

```yaml
services:
  operator:
    secrets: [stripe-test]
    environment:
      Stripe__Mode: Test
      Stripe__KeyFile: /run/secrets/stripe-test
      Stripe__Prices__Professional: price_replace_me
secrets:
  stripe-test:
    file: "${STRIPE_TEST_KEY_FILE:?Set the path to the restricted test key}"
```

```powershell
& ./deploy/start-local-operator.ps1 -PrepareOnly
docker compose -f docker-compose.yml -f deploy/compose.operator-local.yml -f "$HOME/stripe-operator.yml" --profile operator up -d --build --wait operator
```

Add `Stripe__Prices__Starter` or `Stripe__Prices__Enterprise` for those
products. Use a subscription with one item. An unknown price, wrong mode
or failed lookup leaves the last snapshot intact.

1. As Owner open **Tenant settings**, enter the tenant's `sub_…` and select
   **Link subscription**. Check the tenant carefully before linking. A new
   ID can replace an expired subscription.
2. Select **Refresh from Stripe** or enter a matching `customer.subscription.*`
   event ID and select **Import event**. The Operator fetches the
   [event by ID](https://docs.stripe.com/api/events/retrieve) and reads the
   current subscription. Replaying a processed ID has no effect. Refresh
   directly for events older than Stripe's 30-day retrieval window.
3. Check the module preview and confirm explicitly. Only the published policy
   is used. Save pending edits first. If Stripe changed, review the new
   snapshot. Verify the applied revision after publication. The last
   confirmation records intent even if publication failed.

There is no background sync. Trial ends at the trial deadline and Active
at the subscription item's period end, shortened by an earlier scheduled
cancellation. Ended subscriptions use their end time. For past due, unpaid,
paused or incomplete subscriptions the period start is the cutoff. Grace
lasts seven days from cutoff. Expired proposes Starter and keeps the current
policy until Owner confirms. Tenant data, quotas and overrides survive the
change. Existing manual plan edits remain independent of Stripe.

## Cloud plans and overrides

Under **Tenant settings**, choose a plan and review the **After publication**
column before publishing. **Use plan** clears a tenant override. Operations
can inspect the published settings. A portal Admin sees the disabled modules
under **Admin → Company**. Navigation refreshes on the next settings poll
or page reload. Server checks apply independently.

* Starter keeps dependency scanning, active scanning, license evaluation,
  account access and advisory feeds.
* Professional adds SLA, War Room, Watchlist, AI reviews, AI Fix, review
  triage, advanced reports and external integrations.
* Enterprise currently adds no usable modules beyond Professional. SSO and
  branding are listed as unavailable. Existing sign-in settings stay intact.

Triage requires review. Turning off review also requires turning off triage.
Disabling a module retains its data and local settings. Expiration of
approved suppressions and scheduled retention cleanup continue. Enabling
a module does not switch on a locally disabled feature. Managed installations
without a valid policy have only the core modules. Ordinary self-hosted
installations have no plan restrictions.

Upgrade both the portal and its chart before publishing plan settings. The
previous policy reader rejects documents containing the new fields.

## BYOK budgets

The managed portal uses credentials configured by the tenant. These limits
control estimated cost for requests dispatched by the portal. They do not
cap the provider invoice or calls made directly with the same key.
Self-hosted portals without a managed policy retain their existing behavior.

1. Set the Operator's monthly EUR ceiling in `access.fleetEur` (Helm) or
   `AI_FLEET_EUR` (managed Compose). Default zero prevents new allocations.
   One Operator manages one fleet. Preserve its audit volume across restarts.
2. Upgrade the tenant backend and chart before sending budget fields. As Owner,
   open **Tenant settings → Set BYOK budget**. Select the current UTC month.
   Set separate review and fix token and EUR allowances. Zero blocks the pool.
   Add exact model IDs and input, cached input and output rates in EUR per
   million tokens. Cached input must not exceed the regular rate.
3. Clear **Pause provider calls**, publish and verify the applied revision.
   Review includes connection probes, benchmarks and each retry. Triage is
   manual. The tenant's existing settings, developer limits and PAT rules still
   apply. A missing, paused, expired or unpriced budget denies dispatch.
4. To top up, raise the affected allowance and publish again. To stop new
   requests, pause and publish. Offline installations retain the last applied
   grant until month end. **Publish a fresh grant each UTC month.** Unused
   credit does not roll over. Reducing the fleet ceiling limits new grants,
   without revoking existing ones.

**Pause AI across installations** submits one revision per visible unpaused
budget. Keep the page open until all requests have been sent. This is a batch
operation, not an instantaneous global switch. A Kubernetes policy rollout
restarts the backend. Check pending and unavailable installations, retry
failures, and resume each installation separately.

Owner and Finance see the fleet's monthly reserved totals. The Operator
persists the highest amount granted per workload and installation in
`/audit/byok-reservations.json` before deployment, even if deployment later
fails. Kubernetes reservations include the namespace UID so a recreated
company receives a separate allocation. Preserve this ledger and the
installation's own cache across restarts.

Tenant Admins see estimates in **Admin → AI review**. The forecast extrapolates
settled spend using UTC calendar days. The local ledger next to the cached
policy stores totals and outstanding reservations. Keep it with the tenant
volume. Budget admission estimates prompt cost using UTF-8 bytes plus 256
framing tokens and the maximum output. It reserves full input rates and
settles cached tokens at the price in effect on dispatch. Missing reliable
usage leaves the reservation outstanding. Thresholds at 70%, 90% and 100%
include reservations and are reported once per workload and month through
structured logs and the peak alert indicator. Existing USD estimates are
independent. No automatic exchange-rate conversion takes place.
