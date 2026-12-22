# Projects and product groups

A project holds a repository's scan history, current package inventory (SBOM) and findings. Use the **slug** in CI and the **project ID** in workspace URLs and management API calls. A product group collects related projects for reporting and filtering.

## Onboard a repository

1. Open **Projects** (`/projects`) as an Admin. If you want a group, choose **Product Groups** and create it with a unique slug, name and optional description.
2. Choose **New Project**. Enter a unique slug such as `shop-api`, a display name and the actual default branch. The portal trims and lowercases slugs. The edit form keeps the slug fixed.
3. Assign a group, owner team, owner email, repository URL and tags as needed. Choose Tier 1 (Critical), Tier 2 (Standard) or Tier 3 (Low). The tier affects [SLA policy selection](sla-engine.md).
4. Check the [protected branches](protected-branches.md) before the first upload. Open **Settings & Onboarding** for CLI, Azure Pipelines and GitHub Actions snippets. Configure a [project-scoped key](scan-upload.md) in CI.
5. Scan the default branch. Open `/projects/{id}` and check the commit under **Scan History & Diffs**, then verify the expected packages and findings. A recent scan on a feature branch can leave the current inventory unchanged.

## Find and compare scans

Dev, Auditor and Admin users can search the directory and filter by product group, team or tier. Open a project to inspect dependencies, findings and scans. A scan diff compares summary counts against the preceding scan **across branches** by default. Introduced findings use the project's first-seen timestamps in the comparison window. Check both branch names before attributing a change to a release.

For an explicit comparison use `GET /api/v1/projects/{id}/scans/{scanId}/diff?compareTo={otherScanId}` with two scans from that project. The comparison has no effect on the live inventory.

## Manage membership and retirement

Admins can edit project metadata under **Settings & Onboarding**. Each project belongs to at most one group. Removing a group leaves its projects ungrouped. Group counts include active projects only.

Archive a repository to keep its history and hide it from the default directory, dashboard and triage inbox. Select **Show archived projects** to find and restore it. Stop CI uploads and revoke unused keys separately. **Delete** permanently removes the project with its scans, components, dependencies and findings. If the delete fails, nothing is removed.

| Operation | API |
| --- | --- |
| List groups or projects | `GET /api/v1/project-groups` or `GET /api/v1/projects?includeArchived=true` |
| Create | `POST /api/v1/project-groups` or `POST /api/v1/projects`. Duplicate slugs return `409` |
| Edit or remove | `PUT` or `DELETE` on `/api/v1/project-groups/{id}` or `/api/v1/projects/{id}` |
| Archive or restore | `POST /api/v1/projects/{id}/archive` with `{"archived":true}` or `{"archived":false}` |

Review administrative changes in the [audit log](suppression-review.md) under `Project` or `ProjectGroup`.
