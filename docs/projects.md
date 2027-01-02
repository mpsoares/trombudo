# Projects and product groups

A project holds a repository's scan history, current package inventory (SBOM) and findings. Use the **slug** in CI and the **project ID** in workspace URLs and management API calls. A product group collects related projects for reporting and filtering.

Project selectors in API keys, Azure DevOps, AI review triage, license management, suppressions, reports and SLA screens load every page of active projects. Use the slug to tell projects with the same name apart. If a page fails to load, choose **Retry projects**. A project that disappears from a refreshed list is marked unavailable so you can select another scope.

## Onboard a repository

1. Open **Projects** (`/projects`) as an Admin. If you want a group, choose **Product Groups** and create it with a unique slug, name and optional description.
2. Choose **New Project**. Enter a unique slug such as `shop-api`, a display name and the actual default branch. The portal trims and lowercases slugs. The edit form keeps the slug fixed.
3. Assign a group, owner team, owner email, repository URL and tags as needed. Choose Tier 1 (Critical), Tier 2 (Standard) or Tier 3 (Low). The tier affects [SLA policy selection](sla-engine.md).
4. Check the [protected branches](protected-branches.md) before the first upload. Open **Settings & Onboarding** for CLI, Azure Pipelines and GitHub Actions snippets. They use the address in `PORTAL_PUBLIC_URL`. Set it when the portal is behind an HTTPS proxy: without it they show the address the backend sees, which can be `http://` and would send the API key unencrypted. Configure a [project-scoped key](scan-upload.md) in CI.
5. Scan the default branch. Open `/projects/{id}` and check the commit under **Scan History & Diffs**, then verify the expected packages and findings. A recent scan on a feature branch can leave the current inventory unchanged.

## Software from a vendor

A project has an **origin**: first party (you make it) or third party (a vendor makes it). For a third-party project you can enter the vendor's name, a contact address and the product version. The version changes by itself when the vendor sends an SBOM with a new one. Making a project first-party removes this data, and is refused (`409`) while the project has active vendor keys.

The project list can be filtered by origin and by vendor (`GET /api/v1/projects?origin=third-party&vendor=acme`). Findings, the package search and the [War Room](war-room.md) have the same filters. Every signed-in user sees the vendor data in the portal. The contact address is never part of an exported SBOM or VEX file.

In the API, `origin`, `vendorName`, `vendorContactEmail` and `vendorProductVersion` are fields of `POST` and `PUT /api/v1/projects`. A `PUT` without `origin` keeps all four. To let the vendor send the SBOM, see [SBOMs from a vendor](sbom-import.md#sboms-from-a-vendor).

## Review pull requests

Open **AI Reviews** for the review history, then select a PR or local review to see the findings for that commit. The results are advisory. Admins can opt in under **Settings & Onboarding → AI Reviews** after checking [provider and privacy settings](ai-pr-review.md).

## Find and compare scans

Every signed-in user can search the directory and filter by product group, team or tier. Open a project to inspect dependencies, findings and scans.

**Compare** under **Scan History & Diffs** names the findings a scan adds and the ones it no longer has:

- A CI scan, feature branches included, is compared with the latest earlier CI scan of a protected branch. That scan must be complete and cover the same folder, because a partial scan or another folder would make findings look new or fixed. A scan of a protected branch prefers earlier scans of its own branch.
- An active scan is compared with the previous active scan and lists what it reported first.
- Findings match by package, version and advisory, like the CLI's `--baseline`. Upgrading a package that keeps a vulnerability shows as one new and one resolved finding. The CLI also looks at which project uses the package and at advisory aliases, so its pull request comment can differ slightly.
- If the scan was incomplete, findings it did not list are shown as "Not listed by this scan", not as resolved.
- Finding lists are stored from the upgrade that added them. Older scans and SBOM imports say that no finding list is stored. The first CI scan of a protected branch after the upgrade makes later scans comparable.

**Copy link** on a comparison copies `/projects/{id}?tab=scans&compare={scanId}`, for example to paste into a pull request. The comparison is worked out when the link is opened, not saved.

For an explicit comparison use `GET /api/v1/projects/{id}/scans/{scanId}/diff?compareTo={otherScanId}` with two scans from that project. For an active scan, `compareTo` changes only the counts: the introduced findings are always those that scan reported first. Comparing never changes the live inventory or findings: only protected branches do.

## Manage membership and retirement

Admins can edit project metadata under **Settings & Onboarding**. Each project belongs to at most one group. Removing a group leaves its projects ungrouped. Group counts include active projects only.

Archive a repository to keep its history and hide it from the default directory, dashboard and triage inbox. Select **Show archived projects** to find and restore it. Stop CI uploads and revoke unused keys separately. **Delete** permanently removes the project with its scans, components, dependencies and findings. If the delete fails, nothing is removed. A project that belongs to a [product](cra.md#add-your-products) cannot be deleted (`409`), and neither can one that is part of a [release](cra.md#keep-what-you-released), also after it left the product. Archive it instead.

| Operation | API |
| --- | --- |
| List groups or projects | `GET /api/v1/project-groups` or `GET /api/v1/projects?includeArchived=true` |
| Create | `POST /api/v1/project-groups` or `POST /api/v1/projects`. Duplicate slugs return `409` |
| Edit or remove | `PUT` or `DELETE` on `/api/v1/project-groups/{id}` or `/api/v1/projects/{id}` |
| Archive or restore | `POST /api/v1/projects/{id}/archive` with `{"archived":true}` or `{"archived":false}` |

Review administrative changes in the [audit log](suppression-review.md) under `Project` or `ProjectGroup`.
