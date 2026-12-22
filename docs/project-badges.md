# README badges

Live badges for a project's README on GitHub or Azure DevOps: security health, open Critical and High findings, and license status. They read the portal's current data on every request, so they update after each scan.

## Turn badges on

A README cannot sign in, so badges are the one part of the portal that does not use a login. To keep that safe, badges are **off for every project** until an Admin enables them.

1. Open the project, then **Settings & Onboarding**, then **README Badges** (Admin only).
2. Select **Enable badges**. The portal creates a secret token and shows the three badges with a Markdown block to copy into the README.
3. The link uses the address you are browsing from. If GitHub or Azure DevOps cannot reach it, replace the host with the portal's public address.

**Anyone who holds the badge URL can see that project's grade and counts.** Treat it like a link to a private report: do not put it in a public README for a private project. Findings, package names and CVE details are never in a badge.

- **Rotate token** issues a new token. The portal refuses the old URL from that moment, but a badge image already cached by a browser or by GitHub's image proxy can keep showing for a few minutes (see Caching). Use it if a URL leaked or you want to expire old READMEs.
- **Disable badges** deletes the token and the portal refuses every badge URL from that moment, with the same cache delay for images already fetched. Enable again later and you get a new token.
- Archiving a project switches its badges off. Un-archiving brings them back with the same token.
- Deleting a project deletes its badge settings.

## What the badges show

| Badge | `badge=` | Text | Color |
| --- | --- | --- | --- |
| Security health | `health` (default) | Grade and score, for example `B · 83` | A green, B yellow-green, C yellow, D orange, F red |
| Critical / high | `findings` | `critical / high` counts, for example `1 / 3` | Red with any Critical, orange with any High, green otherwise |
| Licenses | `licenses` | `compliant`, `63 unknown` or `2 violations` | Green, yellow or red |

The grade is the same one the dashboard shows for the project, from its open findings (see the health score rules in the posture dashboard). Suppressed and resolved findings are not counted. A license violation is an open finding of type License. With no violation, the badge shows how many packages have an unknown license, because nobody can call those compliant.

Three states are never graded:

- **not scanned** (grey): the project has no scan yet, so there is nothing honest to grade.
- **no data** (grey): the project was scanned, but the portal holds no package and no unresolved finding for it.
- **`· stale`** (grey): the last scan is more than 14 days old, so a broken pipeline cannot keep showing a green badge.

## Use in a README

Markdown (GitHub, Azure DevOps wiki and repository READMEs):

```markdown
![Security health](https://portal.example.com/api/v1/badges/my-project.svg?token=tbg_...&badge=health)
![Critical and high findings](https://portal.example.com/api/v1/badges/my-project.svg?token=tbg_...&badge=findings)
![License compliance](https://portal.example.com/api/v1/badges/my-project.svg?token=tbg_...&badge=licenses)
```

GitHub fetches images through its own proxy, and so does Azure DevOps in some views. Both can only reach a portal that is open to them, so a portal on a private network shows a broken image in a hosted README. The badge itself is correct. This is a network limit, not a portal setting.

## Caching

The server keeps a project's counts for 60 seconds (`Badges:CacheSeconds`, `0` turns it off) and sends `Cache-Control: public, max-age=300`. GitHub's image proxy may hold a badge for longer, so a README can lag the portal by a few minutes. Refused requests are sent `no-store`, so a revoked or rotated token stops working as soon as a cached copy expires.

## API

| Request | Role | Result |
| --- | --- | --- |
| `GET /api/v1/badges/{slug}.svg?token=&badge=` | None (token) | The SVG. `badge` is `health`, `findings` or `licenses` |
| `GET /api/v1/projects/{id}/badges` | Admin | `enabled`, `slug`, `token`, `enabledAt`, `rotatedAt` |
| `PUT /api/v1/projects/{id}/badges` | Admin | Enables badges. Returns the existing token if already enabled |
| `POST /api/v1/projects/{id}/badges/rotate` | Admin | New token. 409 if badges are not enabled |
| `DELETE /api/v1/projects/{id}/badges` | Admin | Disables badges. 204 even if already off |

The public route answers an unknown project, a project without badges, an archived project, a missing token and a wrong token with the same grey `unavailable` badge and status 404, so a slug cannot be probed. A valid token with an unknown `badge` value gets a 400 badge.

Enabling, rotating and disabling are written to the audit log as `Badge.Enabled`, `Badge.TokenRotated` and `Badge.Disabled`. The token is never written to the audit log.

## Security notes

- Tokens are 192 random bits with a `tbg_` prefix, so secret scanners can recognize a leaked one. They are stored as plain text because the Admin screen shows them again. They only allow reading one project's badge.
- Tokens are compared in constant time.
- The SVG response sets `X-Content-Type-Options: nosniff` and a Content-Security-Policy that blocks scripts and external loads. Badge text is escaped.
- The token is in the URL, so it appears in access logs of anything that fetches the badge, including GitHub's proxy. Rotate it if that matters to you.
- There is no rate limit on the public route. Each request is one indexed lookup plus a cached count.
