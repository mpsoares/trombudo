---
title: Live README Status Badges
description: Embed real-time Security Health, Critical/High Findings, and License Compliance SVG badges in GitHub and Azure DevOps READMEs safely.
---

# Live README Status Badges

Tromba generates live, dynamically rendered SVG badges reflecting each project's current baseline posture — without exposing vulnerability details, package lists, or CVE identifiers.

## Security Model

Because a GitHub or Azure DevOps README cannot present a login cookie, badges are **disabled by default for every project** until an Admin explicitly enables them:

- Each enabled project receives a cryptographically random 192-bit token prefixed with `tbg_` (detectable by secret scanners).
- Tokens are compared in constant time. Unknown slugs, disabled projects, archived projects, and invalid tokens all return the same neutral grey `unavailable` SVG with HTTP `404` to prevent project enumeration.
- SVG responses enforce `X-Content-Type-Options: nosniff` and a strict `Content-Security-Policy` blocking scripts and external loads.
- Tokens can be **rotated** (immediately invalidating old URLs once caches expire) or **disabled** at any time; all lifecycle events are written to `AuditLogs` without recording the token value.

## Available Badge Variants

| Badge | Query Param | Displayed Value | Color Coding |
| :--- | :--- | :--- | :--- |
| **Security Health** | `badge=health` (default) | Grade & score (e.g., `B · 83`) | `A` green, `B` yellow-green, `C` yellow, `D` orange, `F` red |
| **Critical / High** | `badge=findings` | `critical / high` count (e.g., `1 / 3`) | Red if any Critical, orange if any High, green if `0 / 0` |
| **Licenses** | `badge=licenses` | `compliant`, `N unknown`, or `N violations` | Green, yellow, or red |

Projects with no scans (`not scanned`), empty inventories (`no data`), or baselines older than 14 days (`· stale`) render in neutral grey so broken pipelines cannot advertise stale green badges.

## README Markdown Syntax

Always wrap badge images in closed Markdown link syntax pointing back to your project in Tromba Portal, and replace the placeholder token with your project's generated badge token (for public repositories, only expose badges if you intend to share the repository's aggregate posture):

```markdown
[![Security health](https://portal.tromba.dev/api/v1/badges/acme-payments-api.svg?token=tbg_demo_placeholder_token_000000&badge=health)](https://portal.tromba.dev/projects/acme-payments-api)
[![Critical and high findings](https://portal.tromba.dev/api/v1/badges/acme-payments-api.svg?token=tbg_demo_placeholder_token_000000&badge=findings)](https://portal.tromba.dev/projects/acme-payments-api)
[![License compliance](https://portal.tromba.dev/api/v1/badges/acme-payments-api.svg?token=tbg_demo_placeholder_token_000000&badge=licenses)](https://portal.tromba.dev/projects/acme-payments-api)
```

<ScreenshotFigure
  src="/screenshots/12-badges-integration.png"
  alt="Tromba Portal README Badges configuration card for acme-payments-api showing live SVG previews for Security Health, Critical/High Findings, and License status with masked placeholder token"
  caption="Project Settings → README Badges for acme-payments-api (synthetic demo; badge token sanitized for documentation)."
/>

## Caching & Network Reachability

- The backend caches per-project badge counts for 60 seconds (`Badges:CacheSeconds`) and emits `Cache-Control: public, max-age=300` for valid responses (`no-store` for refused requests).
- GitHub and Azure DevOps fetch badge SVGs via their own image proxies (`camo.githubusercontent.com`), so the portal URL must be publicly reachable over HTTPS for hosted READMEs to render live badges.
