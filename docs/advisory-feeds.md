# Advisory feeds and finding details

In **Project Findings** or **Global Findings**, select **Details**. The drawer shows the finding's package, reported fix, SLA, KEV and EPSS data. Open findings support creating a work item or requesting a suppression. An existing ticket is shown in place of the create action.

Opening a supported public advisory sends its identifier to OSV and, for GHSA or CVE identifiers, to GitHub. No project name, package inventory or repository URL is required for the lookup. A CVE also links to NVD. Licenses have no live advisory lookup. Simple license identifiers link to SPDX. Review custom licenses and expressions separately.

Scans take a severity from OSV, then from the GitHub advisory that OSV names, then from [NVD](https://nvd.nist.gov/). NVD receives only the CVE identifiers that the first two do not rate, up to 100 in one request, and its answers are kept in memory for 6 hours. No key is needed; an [NVD API key](#nvd-api-key) is optional. NIST's own rating is used if there is one, otherwise the highest rating that NVD lists from others. If NVD fails, scans continue without it, findings keep the severity they have, and the portal tries again after 30 minutes. Set `Scanning__NvdEnabled=false` on the API if it may not reach NVD.

**Severity from** in the finding details says who gave the current severity: an uploaded report, OSV or GitHub, or NVD. **Not recorded** means that the severity is from before the portal stored this; the next upload that rates the finding, or the next scan that sets its severity, fills it in. **Not rated** means that nobody has rated the vulnerability yet. The API returns it as `severitySource` (`Report`, `Advisory`, `Nvd` or `null`).

This product uses the NVD API but is not endorsed or certified by the NVD. The [product watchlist](watchlist.md) also contains data from ENISA (EUVD).

The API caches complete results in memory for 30 minutes. Partial results identify the unavailable source and are retried on reopening. A lookup failure leaves the local finding and its available actions visible.

## Operator setup

1. Apply EF migration `20261217062256_AddAdvisoryFeedSettings` ahead of the API update or use the existing automatic migration option. Deploy the matching frontend.
2. Before supplying real credentials, require HTTPS and authenticated admin access. Disable the development role switch and backend development authentication. Use synthetic credentials in local development.
3. Preserve the ASP.NET Core Data Protection key ring. Compose mounts the named volume `tromba_keys` at `/var/lib/tromba/keys`. For other deployments set `DataProtection__KeyDirectory` to a persistent directory writable only by the API identity. Share it across instances of the same portal and retain the application name `TrombaPortal`.
4. Protect and back up the ring separately from the database. The volume provides persistence. Configure storage encryption and restrict key access, since [explicit filesystem persistence disables automatic key encryption at rest](https://learn.microsoft.com/en-us/aspnet/core/security/data-protection/configuration/overview?view=aspnetcore-10.0#persist-keys-to-the-file-system-persistkeystofilesystem). Deleting the volume can make saved credentials unreadable.
5. Under **Integrations → Advisory feeds**, save an optional GitHub token and choose **Test current access**. The saved token takes precedence over the server's `GITHUB_TOKEN`, followed by anonymous access. In Compose, explicitly set `TROMBA_GITHUB_TOKEN` to supply this server variable. The host shell’s general-purpose GitHub token is never forwarded automatically. **Clear saved token** restores that fallback. A broken key ring or rejected token does not silently switch credentials. Restore the keys, replace the token or explicitly clear it.
6. Allow outbound HTTPS to `api.osv.dev`, `api.github.com`, `services.nvd.nist.gov`, and (for the [product watchlist](watchlist.md)) `euvdservices.enisa.europa.eu`. Only GitHub receives the bearer token, and only NVD the NVD key; ENISA EUVD requires no key and can be turned off with `Scanning__EuvdEnabled=false`. Keep tokens out of checked-in files and request-body logs.

## NVD API key

NVD allows 5 requests in 30 seconds from one internet address without a key, and 50 with one. One portal stays below 5, because one request covers 100 CVEs. A key helps when several portals share an address.

1. [Request a key from NVD](https://nvd.nist.gov/developers/request-an-api-key) for your own organization. NVD does not allow a key to be shared with other organizations, so each company uses its own.
2. Under **Integrations → Advisory feeds**, enter it as **NVD API key**, choose **Save key**, then **Test current access**. The test can take some seconds, because it waits for its turn between the requests of a running scan.

The saved key is used first, then the server's `NVD_API_KEY`, then no key. In Compose, set `TROMBA_NVD_API_KEY` to supply the server variable. In Kubernetes, add `nvd-api-key` to the portal's Secret. The key is encrypted like the GitHub token, needs the same key ring, and is sent only to NVD.

A rejected or unreadable key counts as a failure of NVD: scans continue without new ratings, and the portal does not switch to another key or to no key. After you replace or clear the key, a successful **Test current access** ends the 30 minute pause at once.

## API checks

| Request | Expected result |
| --- | --- |
| Admin `GET /api/v1/integrations/advisory-feeds` | Only `hasSavedToken`, `hasEnvironmentToken`, `hasSavedNvdKey` and `hasEnvironmentNvdKey` |
| Admin `PUT /api/v1/integrations/advisory-feeds` | Supply `gitHubToken` or `{"clearSavedToken":true}`. Returns the same status flags |
| Admin `POST /api/v1/integrations/advisory-feeds/test` | 204 on successful GitHub access, 502 on upstream failure, 503 for unreadable credentials |
| Admin `PUT /api/v1/integrations/advisory-feeds/nvd` | Supply `apiKey` or `{"clearSavedKey":true}`. Returns the same status flags, 400 for an invalid key |
| Admin `POST /api/v1/integrations/advisory-feeds/nvd/test` | 204 on success, 409 if NVD is turned off, 502 if NVD fails or rejects the key (the title says which), 503 for an unreadable key |
| Developer `GET /api/v1/advisories/{externalId}` | 200 with sources and unavailable sources, 400 for unsupported IDs, 404 if absent, 502 if no provider succeeds during an outage, 503 for unreadable credentials |

Testing the connection uses the currently effective credential. It does not submit unsaved text from the form.

When a vulnerability of a project appears in the KEV catalogue, the portal records it and creates a notification. See [exploited vulnerabilities](cra.md).
