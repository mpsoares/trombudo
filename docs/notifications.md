# Notifications

The bell at the top of the portal opens `/notifications`: what happened in the last 30 days, at most 100 entries. Events of one kind, project and day share an entry. Some events are also [sent by e-mail](email.md). Design: [`plan/specs/notifications.md`](../plan/specs/notifications.md).

## Alerts for stored SBOMs

The portal keeps the packages of every project, from scans, imported SBOMs and [vendor SBOMs](sbom-import.md). Each `ActiveScan` [job](background-jobs.md) checks them against the latest advisories, so a new vulnerability is found without a new upload.

An alert is raised when an Active Scan

- finds a new open vulnerability that meets the limit, or
- raises the severity of an open one from below the limit to the limit or above, for example when NVD rates it.

An Admin sets the limit under **Admin Console → Feeds → Continuous SBOM Alerts**:

| Setting | Default | Meaning |
| :--- | :--- | :--- |
| Alert from severity | `Critical` | Lowest severity that alerts. `KEV only` ignores the severity |
| Also alert for known exploited | On | Also alert below that severity when CISA lists a new vulnerability as exploited |
| Include third-party projects | On | Whether vendor projects alert too |
| Send e-mails | Off | See [e-mail](email.md#alerts-for-stored-sboms). Needs the mail server |
| Also e-mail project owners | On | Counts only when e-mails are on |

- Suppressed findings never alert. Each vulnerability alerts once per severity.
- Changing the limit raises no alerts for what is already known.
- A new critical or exploited vulnerability already has a notification of its own, and a ticket if the project has a [ticket system](background-jobs.md). It is then shown once, not twice.
- A stored finding that becomes known to be exploited is told about as "known to be exploited", whatever the limit is.
- Entries of vendor projects carry the name of the vendor.

Every signed-in user can read the settings at `GET /api/v1/advisory-alerts/settings`. Admins change them with `PUT`, which the audit log records as `AdvisoryAlerts.SettingsUpdated`.
