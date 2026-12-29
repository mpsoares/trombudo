---
title: "Tutorial 6: Adding Live Status Badges to GitHub READMEs"
description: Enable token-protected live SVG status badges for Security Health, Critical/High findings, and License compliance, and embed them in GitHub READMEs safely.
---

# Tutorial 6: Adding Live Status Badges to GitHub READMEs

Live README status badges give engineering teams and repository visitors immediate visibility into security health, open Critical/High findings, and license compliance — updated automatically after every baseline scan.

## Step 1: Enable Badges for a Project (Admin)

Badges are **disabled by default** on every project so no project metadata is exposed unintentionally.

1. Open your project (for example, synthetic demo project **Acme Payments API (Demo)**) and navigate to **Settings & Onboarding**.
2. Scroll to the **README Badges** card and click **Enable badges**.
3. Tromba generates a unique 192-bit token prefixed with `tbg_` and immediately displays live previews of all three SVG badges:
   - **Security health** (`badge=health`) — e.g., `D · 61` or `A · 96`
   - **Critical / high** (`badge=findings`) — e.g., `1 / 3` or `0 / 0`
   - **Licenses** (`badge=licenses`) — e.g., `1 violation`, `compliant`, or `N unknown`

<ScreenshotFigure
  src="/screenshots/12-badges-integration.png"
  alt="Tromba Portal README Badges configuration card on acme-payments-api showing live SVG previews for Security Health, Critical/High Findings, and License compliance with sanitized placeholder token"
  caption="Project Settings → README Badges for acme-payments-api (synthetic demo; token replaced with placeholder in this capture)."
/>

## Step 2: Embed Closed Markdown Links in `README.md`

Use closed Markdown link syntax (`[![alt](badge-url)](target-url)`) so clicking any badge opens the project directly in Tromba Portal. Replace `tbg_demo_placeholder_token_000000` with your project's generated token:

```markdown
[![Security health](https://portal.tromba.dev/api/v1/badges/acme-payments-api.svg?token=tbg_demo_placeholder_token_000000&badge=health)](https://portal.tromba.dev/projects/acme-payments-api)
[![Critical and high findings](https://portal.tromba.dev/api/v1/badges/acme-payments-api.svg?token=tbg_demo_placeholder_token_000000&badge=findings)](https://portal.tromba.dev/projects/acme-payments-api)
[![License compliance](https://portal.tromba.dev/api/v1/badges/acme-payments-api.svg?token=tbg_demo_placeholder_token_000000&badge=licenses)](https://portal.tromba.dev/projects/acme-payments-api)
```

::: warning Treat Badge Tokens Like Report Links
Anyone holding the badge URL can read the project's aggregate grade and counts (though never CVE IDs, package names, or finding details). Only embed badges in public GitHub READMEs for projects whose aggregate posture you intend to share publicly.
:::

## Step 3: Rotate or Revoke Tokens Safely

- **Rotate token:** Issues a fresh `tbg_` token immediately and audits `Badge.TokenRotated`. Old URLs return HTTP `404` (`unavailable` SVG) with `Cache-Control: no-store` as soon as image proxy caches expire.
- **Disable badges:** Deletes the token immediately (`Badge.Disabled`). Archiving a project also switches badges off automatically without losing the token if un-archived later.
- **Staleness protection:** If a project has not been scanned in more than 14 days, its badge automatically turns grey (`· stale`) so a broken CI pipeline cannot continue displaying a green grade.

---

**Next Tutorial:** [Multi-Project Portfolio Overview →](/tutorials/07-portfolio-overview)
