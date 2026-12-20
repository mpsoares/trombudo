# Create a project before the first scan

For normal CI onboarding, have an Admin create the project, then give the pipeline a **project-scoped key**. A scan for an unknown slug fails by default. Check the slug before trying to create anything.

## Create in the portal

1. Open **Admin Console → Repositories & Projects** (`/admin/projects`) and choose **New Project**. Set the repository's slug, name and default branch. See [projects and product groups](projects.md).
2. Alternatively, as an Admin, send `POST /api/v1/projects` with a JSON body like `{"slug":"shop-api","name":"Shop API","defaultBranch":"main"}`. A duplicate slug returns `409`.
3. Create a [pipeline key](scan-upload.md) scoped to the project. Set `TROMBA_PORTAL_PROJECT=shop-api` or pass `--portal-project shop-api`. Upload a scan of a [protected branch](protected-branches.md) and check the commit and inventory.

In a monorepo, pass `--portal-project` explicitly for each sub-project scan. A local directory name or CI repository variable can select a different slug than intended. A protected branch upload to an existing project can replace its entire inventory. If the project represents the whole repository, scan the whole repository for that baseline.

## Create during an upload

Use a **global API key** only when the pipeline is meant to provision a project. Send `createProject: true` in the [scan request](scan-upload.md). For example, this first upload creates a project and records a scan of its default branch.

```json
{
  "projectSlug": "shop-api",
  "projectName": "Shop API",
  "defaultBranch": "main",
  "branch": "main",
  "commitSha": "1a2b3c4",
  "createProject": true,
  "packages": [{ "ecosystem": "npm", "name": "lodash", "version": "4.17.21" }],
  "findings": []
}
```

On CLI versions that support `--portal-create-project`, use `tromba scan . --portal-project shop-api --portal-create-project` for that first upload. The CLI bundled with this portal change does **not** yet support the flag. With older versions, create the project in the portal first.

A `201` response includes `projectCreated`. When true, the portal used the normalized slug as the name if none was supplied, defaulted the branch to `main` if omitted, and protected the default branch. The [audit log](suppression-review.md) records `Project.Created` with the API key principal, key ID and `Source` of `scan-ingest`. Switch to a project-scoped key for routine uploads.

When the project already exists, an authorized upload returns `projectCreated: false` regardless of the flag. Inspect `defaultBranchUpdated` separately to see whether the scan advanced the baseline.

## Diagnose an upload failure

| Response | Meaning and action |
| --- | --- |
| `404` with `code: "project_not_found"` | Check `projectSlug` in the problem details. The portal trims and lowercases it. Correct the slug or create the project. No project, scan, package or audit record was written. |
| `403` | A scoped key can upload only to its own existing project. Asking to create a project cannot expand that scope. |
| `409 Duplicate project` | Another upload raced to create the same slug and the retry also conflicted. Verify the project and retry the upload against the existing slug. |

An older CLI can still fetch global policy after a project policy lookup returns `404`. That fallback does not authorize creation. With the default settings, the upload then produces an HTTP 404 warning, or exit code `2` (`PORTAL_UPLOAD_ERROR`) in strict mode.

## Temporary compatibility for older clients

`Ingestion:ImplicitProjectCreation` defaults to `false`. If older pipelines cannot be migrated immediately, set `Ingestion__ImplicitProjectCreation=true` on the API host and restart it. This temporarily allows **any global key** to create a missing project when `createProject` is absent or null. Each implicit creation adds a deprecation warning to `warnings[]` and the API log. Explicit `false` still blocks creation, and scoped keys still cannot create.

Review the audit log for unexpected slugs, provision the intended projects or upgrade the clients, then remove the override and restart the API. The compatibility setting is deprecated.
